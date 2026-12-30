//! Backup files: the user's setup sealed under a passphrase, and that setup put in place of the one here. The layout
//! (version 1) and its cryptography are the ones the Android and Mac apps write, all integers big-endian:
//!
//! ```text
//! magic "UNBRAID-BACKUP\n" (15) | format 1 (1) | kdf 1 = scrypt (1) | log2 N, r, p (1 each) | salt (16) |
//! nonce (12) | check (16) | length of what follows (4) | AES-256-GCM ciphertext + tag | SHA-256 of all before (32)
//! ```
//!
//! scrypt turns the passphrase (NFC, UTF-8) into 64 bytes: the first 32 are the AES key, the last 32 key an HMAC whose
//! first 16 bytes are the check, so a wrong passphrase is told apart from a damaged file. The header is the cipher's
//! additional data. The plain SHA-256 at the end tells a damaged or cut file apart before any key is derived.
//!
//! What is sealed is JSON with the setup under `linux` ([`Contents`]). The other apps keep theirs under `setup` (Android)
//! and `mac`: they name apps in ways that mean nothing here, so those files are refused by name.

use crate::compiler::NbNets;
use crate::model::{
    BLOCK, CABLE, DIRECT, Home, Location, MAX_PROFILES, MAX_WIFI_RULES, OwnServer, Route, Server, Setup, Socks5Profile,
    SsProfile, VERSION, WIFI, WITH_NETBIRD, WgPeer, is_ipv4, take_graphemes, wifi_name,
};
use crate::ui::picker;
use crate::{
    apps, compiler, dns_rules, fortinet, link_picker, manual, providers, restore_traffic, sites, socks5, wg_conf,
};
use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use hmac::{Hmac, Mac};
use icu_normalizer::ComposingNormalizerBorrowed;
use indexmap::{IndexMap, IndexSet};
use regex::Regex;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::fmt;
use std::fs;
use std::io::Write as _;
use std::net::Ipv6Addr;
use std::os::unix::fs::OpenOptionsExt as _;
use std::path::Path;
use std::sync::LazyLock;

mod strength;
pub use strength::{MIN_PASS, pass_problem, strength};

const MAGIC: &[u8] = b"UNBRAID-BACKUP\n";
const FORMAT: u8 = 1;
const SCRYPT: u8 = 1;
/// log2 N, r and p: 64 MiB and two passes, an OWASP-listed scrypt setting.
const COST: Cost = Cost(16, 8, 2);
const SALT: usize = 16;
const NONCE: usize = 12;
const CHECK: usize = 16;
const TAG: usize = 16;
const SUM: usize = 32;
const HEAD: usize = MAGIC.len() + 5 + SALT + NONCE + CHECK + 4;
/// No setup comes near this; a larger file is refused before it is read whole.
pub const MAX: usize = 8 << 20;
/// The most routes, and the most own servers, a setup in a backup may hold.
pub const MAX_EACH: usize = 500;
/// The characters people see that a text from a file that is only shown keeps.
const SHOWN: usize = 64;
/// Apps restored but not on this computer keep their route this long, to be installed meanwhile.
pub const WAIT_MS: i64 = 30 * 86_400_000;
/// The profile a restore keeps the setup in use as.
pub const BEFORE_RESTORE: &str = "Old setup";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reason {
    NotBackup,
    TooLarge,
    Newer,
    Damaged,
    Passphrase,
    Invalid,
    TooBig,
    Android,
    Mac,
    Unrestorable,
}

impl Reason {
    pub fn text(self) -> &'static str {
        match self {
            Reason::NotBackup => "This file isn't an unbraid backup.",
            Reason::TooLarge => "This file is too large to be an unbraid backup.",
            Reason::Newer => "This backup was made by a newer unbraid. Update unbraid, then restore it.",
            Reason::Damaged => "This backup is damaged or incomplete. Use another copy of it.",
            Reason::Passphrase => "That passphrase doesn't open this backup. Check it and try again.",
            Reason::Invalid => "This backup can't be restored.",
            Reason::TooBig => "Your setup is too large for one backup file. Remove some own servers, then try again.",
            Reason::Android => {
                "This backup was made by unbraid for Android. Its apps have other names here, so moving a setup between \
                 Android and Linux isn't supported."
            }
            Reason::Mac => {
                "This backup was made by unbraid for Mac. Its apps have other names here, so moving a setup between Mac \
                 and Linux isn't supported."
            }
            Reason::Unrestorable => "Nothing was saved, because this backup couldn't be restored",
        }
    }
}

/// Why a backup can't be made or opened, with what in it is wrong where that can be said.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Failed {
    pub reason: Reason,
    pub detail: Option<String>,
}

impl fmt::Display for Failed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let text = self.reason.text();
        match &self.detail {
            Some(d) => write!(f, "{}: {d}", text.trim_end_matches('.')),
            None => f.write_str(text),
        }
    }
}

impl From<Reason> for Failed {
    fn from(reason: Reason) -> Failed {
        Failed { reason, detail: None }
    }
}

type Result<T> = std::result::Result<T, Failed>;

// ---- the file ----------------------------------------------------------------------------------------------------

/// scrypt's log2 N, r and p.
#[derive(Clone, Copy, Debug)]
struct Cost(u8, u8, u8);

impl Cost {
    /// What a file may ask for: at most 128 MiB and twice the default's work, so a hostile one can't exhaust the computer.
    fn allowed(self) -> bool {
        let Cost(log_n, r, p) = self;
        if !(10..=20).contains(&log_n) || !(1..=16).contains(&r) || !(1..=4).contains(&p) {
            return false;
        }
        let blocks = u64::from(r) << log_n;
        // scrypt itself takes no higher N than its block size allows (RFC 7914).
        u32::from(log_n) < 16 * u32::from(r) && blocks * 128 <= 128 << 20 && u64::from(p) * blocks <= 1 << 21
    }
}

/// Whether `b` starts like a backup: worth asking for its passphrase.
pub fn looks_like(b: &[u8]) -> bool {
    b.starts_with(MAGIC)
}

/// What can be said of file `b` without its passphrase: an error when it can't open.
pub fn precheck(b: &[u8]) -> Result<()> {
    if b.len() > MAX {
        return Err(Reason::TooLarge.into());
    }
    if !looks_like(b) {
        return Err(Reason::NotBackup.into());
    }
    match b.get(MAGIC.len()) {
        Some(v) if *v > FORMAT => return Err(Reason::Newer.into()),
        Some(&FORMAT) if b.len() >= HEAD + TAG + SUM => {}
        _ => return Err(Reason::Damaged.into()),
    }
    let (body, sum) = b.split_at(b.len() - SUM);
    if Sha256::digest(body).as_slice() != sum {
        return Err(Reason::Damaged.into());
    }
    Ok(())
}

/// The AES key and the HMAC with the check in it.
fn derive(pass: &str, salt: &[u8], Cost(log_n, r, p): Cost) -> ([u8; 32], Hmac<Sha256>) {
    let pass = ComposingNormalizerBorrowed::new_nfc().normalize(pass);
    let mut k = [0u8; 64];
    let params = scrypt::Params::new(log_n, r.into(), p.into(), 32).expect("an allowed cost");
    scrypt::scrypt(pass.as_bytes(), salt, &params, &mut k).expect("a length scrypt gives");
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(&k[32..]).expect("any length");
    mac.update(b"unbraid backup check");
    (k[..32].try_into().expect("32 bytes"), mac)
}

fn seal(plain: &[u8], pass: &str, cost: Cost) -> Result<Vec<u8>> {
    let (salt, nonce): ([u8; SALT], [u8; NONCE]) = (rand::random(), rand::random());
    let (key, mac) = derive(pass, &salt, cost);
    let length = u32::try_from(plain.len() + TAG).map_err(|_| Reason::TooBig)?;
    let mut b = [MAGIC, &[FORMAT, SCRYPT, cost.0, cost.1, cost.2], &salt, &nonce].concat();
    b.extend(&mac.finalize().into_bytes()[..CHECK]);
    b.extend(length.to_be_bytes());
    let sealed = Aes256Gcm::new(&key.into()).encrypt(&Nonce::from(nonce), Payload { msg: plain, aad: &b });
    b.extend(sealed.map_err(|_| Reason::TooBig)?);
    b.extend(Sha256::digest(&b));
    // Never a file that restoring would refuse.
    if b.len() > MAX { Err(Reason::TooBig.into()) } else { Ok(b) }
}

fn unseal(b: &[u8], pass: &str) -> Result<Vec<u8>> {
    precheck(b)?;
    let (head, rest) = b.split_at(HEAD);
    let sealed = &rest[..rest.len() - SUM];
    let mut at = MAGIC.len() + 1;
    let mut take = |n: usize| {
        at += n;
        &head[at - n..at]
    };
    let (kdf, cost) = (take(1)[0], take(3));
    let cost = Cost(cost[0], cost[1], cost[2]);
    let (salt, nonce, check) = (take(SALT), take(NONCE), take(CHECK));
    let length = u32::from_be_bytes(take(4).try_into().expect("4 bytes"));
    if kdf != SCRYPT || !cost.allowed() || length as usize != sealed.len() {
        return Err(Reason::Damaged.into());
    }
    let (key, mac) = derive(pass, salt, cost);
    mac.verify_truncated_left(check).map_err(|_| Reason::Passphrase)?;
    let nonce: [u8; NONCE] = nonce.try_into().expect("12 bytes");
    let opened = Aes256Gcm::new(&key.into()).decrypt(&Nonce::from(nonce), Payload { msg: sealed, aad: head });
    opened.map_err(|_| Reason::Damaged.into())
}

/// The backup of `s` made now by this version, sealed with `pass`. It is read back as a restore would read it, so a
/// setup that couldn't be restored is said while it can still be mended. Slow: about half a second of work.
pub fn make(s: &Setup, keys: bool, pass: &str) -> Result<Vec<u8>> {
    let plain = export(s, crate::VERSION_NAME, chrono::Utc::now().timestamp_millis(), keys);
    let sealed = seal(&plain, pass, COST)?;
    read(&plain).map_err(|e| {
        let why = e.detail.unwrap_or_else(|| e.reason.text().trim_end_matches('.').into());
        Failed { reason: Reason::Unrestorable, detail: Some(why) }
    })?;
    Ok(sealed)
}

/// What backup file `b` holds, all of it checked ([`valid`]). As slow as [`make`].
pub fn open(b: &[u8], pass: &str) -> Result<Contents> {
    read(&unseal(b, pass)?)
}

/// Why [`write`] didn't write.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Unwritten {
    /// Something of that name is there: it is left as it was.
    Taken,
    Failed,
}

/// Writes backup `sealed` to `path`, only as a new file and only for this user. One that couldn't be written whole is
/// removed again.
pub fn write(path: &Path, sealed: &[u8]) -> std::result::Result<(), Unwritten> {
    let new = fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(path);
    let mut f = new.map_err(|e| match e.kind() {
        std::io::ErrorKind::AlreadyExists => Unwritten::Taken,
        _ => Unwritten::Failed,
    })?;
    f.write_all(sealed).and_then(|()| f.sync_all()).map_err(|_| {
        let _ = fs::remove_file(path);
        Unwritten::Failed
    })
}

/// The name a backup made now is offered under.
pub fn file_name() -> String {
    format!("unbraid-backup-{}.unbraid", chrono::Local::now().format("%Y-%m-%d-%H%M"))
}

// ---- what it holds -----------------------------------------------------------------------------------------------

/// The plaintext: a format of its own, so the setup inside can change format with the app ([`Setup::version`]).
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct Contents {
    #[serde(default)]
    format: i32,
    /// The version that made it; empty when it says nothing usable.
    #[serde(default)]
    pub app: String,
    /// When (ms since 1970).
    #[serde(default)]
    pub created: i64,
    /// False: saved without own servers' keys and passwords and without the home WireGuard peer ([`contents`]).
    #[serde(default = "yes")]
    pub keys: bool,
    #[serde(rename = "linux")]
    pub setup: Setup,
    /// The website rules left out when reading, as they cover shared endings; never in the file.
    #[serde(skip)]
    pub dropped_sites: Vec<String>,
}

fn yes() -> bool {
    true
}

const CONTENTS: i32 = 1;

/// What a backup of `s` holds: routes, app and website choices, favourites, profiles (the one in use as it stands now)
/// and the networks they go with, own servers, the home WireGuard peer, the domains reached through Tailscale and the
/// settings. Never sign-ins (they live outside [`Setup`]) nor anything of Tailscale's (its auth key, server and subnets
/// belong to this computer's sign-in), nor the trusted Wi-Fi names, nor the statistics consent. Without `keys`, own
/// servers and the routes through them keep only what isn't secret ([`OwnServer::without_secrets`]), and the home peer
/// is left out.
fn contents(s: &Setup, keys: bool) -> Setup {
    let mut c = trimmed_server_names(Setup { profiles: s.saved(), ..s.with_saved_servers() });
    c.home = Home { wg: c.home.wg.filter(|_| keys), domains: c.home.domains, ..Home::default() };
    (c.prefs.stats, c.prefs.stats_sites) = (false, None);
    c.pristine = false;
    c.waiting.clear();
    c.testing.clear();
    if !keys {
        c.servers = c.servers.iter().map(OwnServer::without_secrets).collect();
        c.routes = on_their_servers(c.routes, &c.servers);
    }
    named(Setup { version: VERSION, ..c }.stamped())
}

/// Older versions could cut a server's name just after a space. It is taken off alike when saving and when matching this
/// computer's copies.
fn trimmed_server_names(mut s: Setup) -> Setup {
    let trim = |n: &mut String| n.truncate(n.trim_end().len());
    let own = |v: &mut OwnServer| {
        v.wg.iter_mut().for_each(|x| trim(&mut x.name));
        v.ovpn.iter_mut().for_each(|x| trim(&mut x.name));
        v.ss.iter_mut().for_each(|x| trim(&mut x.name));
        v.forti.iter_mut().for_each(|x| trim(&mut x.name));
        v.socks5.iter_mut().for_each(|x| trim(&mut x.name));
    };
    s.servers.iter_mut().for_each(own);
    for r in s.routes.iter_mut().filter(|r| r.own_server()) {
        let mut v = r.server();
        own(&mut v);
        (r.wg, r.ovpn, r.ss, r.forti, r.socks5) = (v.wg, v.ovpn, v.ss, v.forti, v.socks5);
    }
    s.home.wg.iter_mut().for_each(|w| trim(&mut w.name));
    s
}

/// `routes`, those through one of `servers` with its config.
fn on_their_servers(routes: Vec<Route>, servers: &[OwnServer]) -> Vec<Route> {
    let by_id: HashMap<&str, &OwnServer> = servers.iter().map(|v| (v.id.as_str(), v)).collect();
    routes
        .into_iter()
        .map(|r| match r.own.as_deref().and_then(|own| by_id.get(own)) {
            Some(v) => v.on(r),
            None => r,
        })
        .collect()
}

/// Whether `s` holds anything a backup without keys leaves out: own servers or a home peer.
pub fn has_secrets(s: &Setup) -> bool {
    !s.servers.is_empty() || s.home.wg.is_some() || s.routes.iter().any(Route::own_server)
}

fn export(s: &Setup, app: &str, now: i64, keys: bool) -> Vec<u8> {
    let c = Contents {
        format: CONTENTS,
        app: app.into(),
        created: now,
        keys,
        setup: contents(s, keys),
        dropped_sites: vec![],
    };
    serde_json::to_vec(&c).expect("a setup is plain JSON")
}

static APP_VERSION: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^[0-9][0-9A-Za-z.+-]{0,31}$").unwrap());

/// `plain` read and checked whole; changes nothing.
fn read(plain: &[u8]) -> Result<Contents> {
    let mut c: Contents = serde_json::from_slice(plain).map_err(|_| foreign(plain))?;
    if c.format > CONTENTS || c.setup.version > WITH_NETBIRD {
        return Err(Reason::Newer.into());
    }
    need(c.format == CONTENTS, "its backup format is invalid")?;
    need(c.keys || c.setup.home.wg.is_none(), "a backup without keys holds a home WireGuard config")?;
    let netbird = c.setup.clone().migrated().stamped().version == WITH_NETBIRD;
    need(!netbird || c.setup.version == WITH_NETBIRD, "NetBird needs the newer setup format")?;
    let h = &c.setup.home;
    need(h.nb_setup_key.is_none() && h.nb_private_key.is_none(), "it holds a NetBird key")?;
    // An older version left a server's link in the name of one saved without keys.
    let servers = c.setup.servers.iter_mut().filter(|v| v.keyless).filter_map(|v| v.ss.as_mut());
    let routes = c.setup.routes.iter_mut().filter(|r| r.keyless).filter_map(|r| r.ss.as_mut());
    servers.chain(routes).for_each(|x| x.name = x.label());
    // Without keys every server is as saving left it: stripped again, nothing changes.
    let bare = |v: &OwnServer| v.without_secrets() == *v;
    need(c.keys || c.setup.servers.iter().all(bare), "a backup without keys holds an own server's")?;
    let mut s = shown(named(c.setup.migrated()));
    let mut dropped = std::collections::BTreeSet::new();
    for sites in s.profiles.iter_mut().map(|p| &mut p.sites).chain([&mut s.sites]) {
        sites.retain(|name, _| {
            let shared = sites::shared(name);
            if shared {
                dropped.insert(name.clone());
            }
            !shared
        });
    }
    c.setup = valid(s)?;
    c.dropped_sites = dropped.into_iter().collect();
    if !APP_VERSION.is_match(&c.app) {
        c.app.clear();
    }
    Ok(c)
}

/// Why `plain`, which isn't a Linux setup, can't be read: another app's backup is named.
fn foreign(plain: &[u8]) -> Failed {
    let has = |v: &serde_json::Value, key: &str| v.get(key).is_some_and(serde_json::Value::is_object);
    match serde_json::from_slice::<serde_json::Value>(plain) {
        Ok(v) if v.get("linux").is_some() => bad("its contents can't be read"),
        Ok(v) if has(&v, "mac") => Reason::Mac.into(),
        Ok(v) if has(&v, "setup") => Reason::Android.into(),
        _ => bad("its contents can't be read"),
    }
}

/// `s` as a backup may hold it. A pinned server by its name and host only: its provider's own list says where it is, so a
/// backup never supplies the address or key of a provider's tunnel. Nor does it choose a provider's blocking resolvers:
/// IVPN's block list is saved as a pair of addresses, so it starts again from the standard one.
fn named(mut s: Setup) -> Setup {
    s.routes.iter_mut().for_each(|r| r.loc = bare(&r.loc));
    s.favorites = s.favorites.iter().map(bare).collect();
    if let Some(o) = s.opts.get_mut("ivpn") {
        o.shift_remove("list");
    }
    s.opts.retain(|_, o| !o.is_empty());
    s
}

/// `l` with its pin kept by name and host.
fn bare(l: &Location) -> Location {
    let pin = |p: &Server| Server { ip: String::new(), public_key: String::new(), load: -1, ..p.clone() };
    Location { pinned: l.pinned.as_ref().map(pin), ..l.clone() }
}

/// Letters, digits and the dots shown for a country without a code: nothing a request could read as its own.
static CODE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^[\p{L}\p{N}·]{0,3}\z").unwrap());
static ID: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^[A-Za-z0-9._-]{1,64}\z").unwrap());

/// `s` with every text from a file that is only shown cleaned ([`safe`]): a pinned server's city and country, Tailscale
/// nodes' names, FortiGate servers' names. Texts that pick or match something stay as the file has them. The two that
/// also go into a provider's request are kept only in a shape that can't carry a request: a country code, and a group.
fn shown(mut s: Setup) -> Setup {
    let place = |l: &mut Location| {
        l.country_code = l.country_code.take().filter(|c| CODE.is_match(c));
        l.group = l.group.take().filter(|g| ID.is_match(g));
        if let Some(p) = &mut l.pinned {
            (p.city, p.country) = (safe(&p.city, SHOWN), safe(&p.country, SHOWN));
        }
    };
    s.favorites.iter_mut().for_each(place);
    for r in &mut s.routes {
        place(&mut r.loc);
        r.ts_name = r.ts_name.take().map(|n| safe(&n, SHOWN));
        // One without a name shows its network ID, which is refused only for control characters.
        r.nb_name = r.nb_name.take().or_else(|| r.nb_exit.clone()).map(|n| safe(&n, SHOWN));
    }
    for f in s.servers.iter_mut().map(|v| &mut v.forti).chain(s.routes.iter_mut().map(|r| &mut r.forti)).flatten() {
        f.name = manual::clean_name(&f.name, 256);
    }
    s
}

/// Formatting characters and line separators, but for the two that only join or keep apart the letters around them.
static UNSEEN: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"[\p{Cc}\p{Zl}\p{Zp}\p{Cf}--\x{200C}\x{200D}]").unwrap());
/// Characters that show nothing on their own: spaces, joiners and the other default-ignorable ones.
static BLANK: LazyLock<Regex> = LazyLock::new(|| {
    let more =
        r"\x{34F}\x{115F}\x{1160}\x{17B4}\x{17B5}\x{180B}-\x{180F}\x{3164}\x{FE00}-\x{FE0F}\x{FFA0}\x{E0000}-\x{E0FFF}";
    Regex::new(&format!(r"^[\s\p{{Z}}\p{{Cf}}{more}]*\z")).unwrap()
});

/// Text from a file as the app shows it: no control, direction or other invisible characters, at most `n` characters.
pub fn safe(s: &str, n: usize) -> String {
    take_graphemes(&UNSEEN.replace_all(s, ""), n)
}

/// A name from a file as a sentence prints it: [`safe`], and `or` when nothing visible is left.
pub fn label(name: &str, or: &str) -> String {
    let n = safe(name, 60);
    if BLANK.is_match(&n) { or.into() } else { n.trim().into() }
}

/// "1 route", "2 routes".
pub(crate) fn count(n: usize, what: &str) -> String {
    format!("{n} {what}{}", if n == 1 { "" } else { "s" })
}

/// "a, b and c".
pub(crate) fn list<S: AsRef<str>>(parts: &[S]) -> String {
    let parts: Vec<&str> = parts.iter().map(S::as_ref).collect();
    match &parts[..] {
        [] => String::new(),
        [one] => one.to_string(),
        [first @ .., last] => format!("{} and {last}", first.join(", ")),
    }
}

// ---- its checks --------------------------------------------------------------------------------------------------

fn bad(what: &str) -> Failed {
    Failed { reason: Reason::Invalid, detail: Some(safe(what, 300)) }
}

fn need(ok: bool, what: &str) -> Result<()> {
    if ok { Ok(()) } else { Err(bad(what)) }
}

/// A name as the importers leave it: visible, no control or direction characters, not padded.
fn plain_name(n: &str) -> bool {
    !n.trim().is_empty() && manual::clean_name(n, 256) == n
}

/// An app as the setup names it: a desktop entry's id, or a program's path.
fn app_key(k: &str) -> bool {
    !k.trim().is_empty() && k.len() <= 4096 && !k.chars().any(char::is_control)
}

/// A Tailscale exit node as unbraid saves it: its tailnet address, or its name as typed in the picker.
fn ts_node(a: &str) -> bool {
    picker::valid_node(a) || is_ipv4(a) || a.parse::<Ipv6Addr>().is_ok()
}

/// `s` if every part of it is as unbraid itself would save it: own servers pass the same checks as an import, every
/// reference names something that exists, profiles follow their rules, and the engine can build it.
fn valid(mut s: Setup) -> Result<Setup> {
    let few = s.routes.len() <= MAX_EACH && s.servers.len() <= MAX_EACH && s.favorites.len() <= 2000;
    need(few && s.profiles.len() <= MAX_PROFILES, "it holds more than unbraid keeps")?;
    let ids: HashSet<&str> = s.routes.iter().map(|r| r.id.as_str()).collect();
    let routes = s.routes.iter().all(|r| ID.is_match(&r.id) && r.id != DIRECT && r.id != BLOCK);
    need(routes && ids.len() == s.routes.len(), "a route has a missing or repeated name")?;
    let servers: HashMap<&str, &OwnServer> = s.servers.iter().map(|v| (v.id.as_str(), v)).collect();
    let named = s.servers.iter().all(|v| ID.is_match(&v.id)) && servers.len() == s.servers.len();
    need(named, "an own server has a missing or repeated name")?;
    for v in &s.servers {
        need(configs(v) == 1, "an own server has no configuration")?;
        server(v)?;
    }
    for r in &s.routes {
        let own = r.own.as_deref().and_then(|id| servers.get(id));
        let n = configs(&r.server()) + usize::from(r.ts_exit.is_some()) + usize::from(r.nb_exit.is_some());
        need(n <= 1, "a route has more than one exit")?;
        let known = n == 1 || providers::get(&r.loc.provider).is_some();
        need(known, "a route uses a provider this unbraid doesn't know")?;
        need(r.ts_exit.as_deref().is_none_or(ts_node), "a Tailscale route is damaged")?;
        let network = |n: &String| !n.trim().is_empty() && n.len() <= 253 && !n.chars().any(char::is_control);
        need(r.nb_exit.as_ref().is_none_or(network), "a NetBird route is damaged")?;
        // A route saved without keys gets them back only through its own server, saved without them too.
        need(r.keyless == own.is_some_and(|v| v.keyless), "a route and its own server don't match")?;
        need(!r.keyless || own.is_some_and(|v| v.on(r.clone()) == *r), "a route and its own server don't match")?;
        // A proxy is this computer's own: only its server's page says whose program it is.
        let proxy = r.socks5.is_none() || own.is_some();
        need(proxy && own.is_none_or(|v| v.socks5 == r.socks5), "a proxy and its route don't match")?;
        if r.own_server() {
            server(&r.server())?;
        }
        let places = compiler::destinations(&r.destinations.join(" ")).is_some_and(|d| d == r.destinations);
        need(places, "a route's domains and networks are damaged")?;
    }
    if let Some(w) = &s.home.wg {
        server(&OwnServer { wg: Some(w.clone()), ..Route::new("home", Location::default()).server() })?;
    }
    need(s.home.domains.iter().all(|d| compiler::is_domain(d)), "a domain reached through Tailscale is damaged")?;

    // An app or a website may be on Block; a default route never is.
    let ok = |id: &String| id == DIRECT || id == BLOCK || ids.contains(id.as_str());
    let apps = |m: &IndexMap<String, String>| m.iter().all(|(k, id)| app_key(k) && ok(id));
    let webs = |m: &IndexMap<String, String>| {
        m.len() <= sites::MAX && m.iter().all(|(site, id)| ok(id) && sites::clean(site).as_ref() == Ok(site))
    };
    let blocked = s.default_route == BLOCK || s.profiles.iter().any(|p| p.default_route == BLOCK);
    need(!blocked, "a default route can't be Block")?;
    let there = ok(&s.default_route) && apps(&s.apps) && s.added.iter().all(ok);
    need(there, "an app or the default route names a route that isn't there")?;
    need(webs(&s.sites), "a website's route is damaged")?;
    for p in &s.profiles {
        let name = s.profile_name(&p.name, Some(&p.name));
        let once = s.profiles.iter().filter(|o| o.name == p.name).count() == 1;
        need(once && name.as_ref() == Some(&p.name), "a profile has a name unbraid can't use")?;
        let there = (!p.ready() || ok(&p.default_route)) && apps(&p.apps) && p.added.iter().all(ok) && webs(&p.sites);
        need(there, &format!("profile {} names a route that isn't there", p.name))?;
    }
    let profile = |name: &String| s.profiles.iter().any(|p| p.name == *name);
    let in_use = s.profile.as_ref().is_none_or(|n| s.profiles.iter().any(|p| p.name == *n && p.ready()));
    need(in_use, "the profile in use is missing")?;
    let kinds = s.on_net.iter().all(|(k, p)| (k == WIFI || k == CABLE) && profile(p));
    need(kinds && s.on_wifi.values().all(profile), "a profile to switch to isn't there")?;
    // Never shown in the reason: a Wi-Fi name is the user's surroundings.
    let wifi = s.on_wifi.len() <= MAX_WIFI_RULES && s.on_wifi.keys().all(|n| wifi_name(n));
    need(wifi, "a Wi-Fi name for a profile can't be used")?;

    let f = &s.prefs.filter;
    need(f.id.is_none() || !f.servers().is_empty(), "the DNS filter is damaged")?;
    need(f.apps.keys().all(|k| app_key(k)), "the DNS filter's app choices are damaged")?;
    need(s.prefs.custom_dns.iter().all(|d| is_ipv4(d)), "a DNS server is damaged")?;
    need(dns_rules::valid(&s.prefs.dns_rules), "a local names rule is damaged")?;
    let small = |o: &IndexMap<String, String>| o.len() <= 64 && o.iter().all(|(k, v)| k.len() <= 64 && v.len() <= 256);
    need(s.opts.len() <= 64 && s.opts.values().all(small), "a provider page setting is damaged")?;

    // Built as the engine would get it with no provider signed in: own servers get their tunnels, the rest is blocked.
    // Every ready profile too: one that can't run would only fail once the user switches to it.
    let saved = s.profiles.iter().filter(|p| p.ready() && Some(&p.name) != s.profile.as_ref()).map(|p| Some(&p.name));
    for name in [None].into_iter().chain(saved) {
        if let Err(e) = runs(s.view_as(name.map(String::as_str))) {
            let what = name.map_or("its setup".into(), |n| format!("profile {n}"));
            return Err(bad(&format!("{what} can't run ({e})")));
        }
    }
    // A route copied from an own server that is gone keeps its config, no longer tied to it.
    let gone = |own: &String| !s.servers.iter().any(|v| v.id == *own);
    s.routes.iter_mut().filter(|r| r.own.as_ref().is_some_and(gone)).for_each(|r| r.own = None);
    Ok(s)
}

fn runs(s: Setup) -> crate::error::Result<String> {
    let none = IndexMap::new();
    let p = link_picker::pick(
        &s,
        &IndexMap::new(),
        None,
        &none,
        &none,
        &IndexMap::new(),
        &IndexSet::new(),
        &IndexMap::new(),
        true,
        &IndexMap::new(),
        &providers::get,
    );
    let blocked = p.blocked.keys().cloned().collect();
    compiler::compile(&compiler::Input { blocked, ..compiler::Input::new(s, p.links, "app.unbraid", false, "", "") })
}

fn configs(v: &OwnServer) -> usize {
    [v.wg.is_some(), v.ovpn.is_some(), v.ss.is_some(), v.forti.is_some(), v.socks5.is_some()]
        .into_iter()
        .filter(|x| *x)
        .count()
}

/// Checks an own server as an import would, or, saved without keys, that it holds nothing secret and the rest is as an
/// import leaves it. The reason names the server, never a key or a password.
fn server(v: &OwnServer) -> Result<()> {
    let name = v.name();
    let why = if !plain_name(&name) {
        Some("its name can't be used".to_string())
    } else if v.keyless {
        let plain = |t: &str, n: usize| t.len() <= n && !t.chars().any(char::is_control);
        let wg = v.wg.as_ref().is_none_or(|w| plain(&w.endpoint, 300) && plain(&w.public_key, 64));
        let ss = v.ss.as_ref().is_none_or(|x| {
            let port = (1..=65535).contains(&x.port);
            port && plain(&x.server, 253) && plain(&x.method, 64) && plain(x.plugin.as_deref().unwrap_or(""), 64)
        });
        // With a login in its place, the rest is what any other has to be.
        let forti = v.forti.as_ref().is_none_or(|f| {
            let mut f = f.clone();
            (f.username, f.password) = ("-".into(), "-".into());
            fortinet::check(&f).is_ok()
        });
        let proxy = v.socks5.as_ref().is_none_or(proxy);
        (v.without_secrets() != *v || !(wg && ss && forti && proxy)).then(|| "it is damaged".to_string())
    } else {
        let wg = v.wg.as_ref().map(|w| (wireguard(w), "its WireGuard settings are damaged"));
        let ss = v.ss.as_ref().map(|x| (shadowsocks(x), "its Shadowsocks settings are damaged"));
        let proxy = v.socks5.as_ref().map(|p| (proxy(p), "its proxy settings are damaged"));
        let said = [wg, ss, proxy].into_iter().flatten().find(|(ok, _)| !ok).map(|(_, why)| why.to_string());
        let ovpn = v.ovpn.as_ref().and_then(|o| {
            if o.config.len() > 256 * 1024 || o.username.len() > 1024 || o.password.len() > 1024 {
                return Some("it is damaged".into());
            }
            manual::ovpn_endpoint("check", o).err().map(|e| e.to_string())
        });
        said.or(ovpn).or_else(|| fortinet::check(v.forti.as_ref()?).err().map(|e| e.to_string()))
    };
    match why {
        Some(why) => {
            let name = label(&name, "with no visible name");
            Err(bad(&format!("own server {name}: {}", why.trim_end_matches('.'))))
        }
        None => Ok(()),
    }
}

fn proxy(p: &Socks5Profile) -> bool {
    socks5::checked(p.clone()).is_ok_and(|c| c == *p) && p.program.as_deref().is_none_or(app_key)
}

/// `w` is what its own config file would import as.
fn wireguard(w: &WgPeer) -> bool {
    let line = |k: &str, v: Option<String>| v.map(|v| format!("{k} = {v}\n")).unwrap_or_default();
    let text = [
        "[Interface]\n".into(),
        line("PrivateKey", Some(w.private_key.clone())),
        line("Address", Some(w.address.join(", "))),
        line("MTU", Some(w.mtu.to_string())),
        "[Peer]\n".into(),
        line("PublicKey", Some(w.public_key.clone())),
        line("PresharedKey", w.preshared_key.clone()),
        line("Endpoint", Some(w.endpoint.clone())),
        line("AllowedIPs", Some(w.allowed_ips.join(", "))),
        line("PersistentKeepalive", w.keepalive.map(|k| k.to_string())),
    ]
    .concat();
    // Older versions kept DNS entries an import now drops; no compiled config has them.
    let dns = w.dns.len() <= 16 && w.dns.iter().all(|d| d.len() <= 253 && !d.chars().any(char::is_control));
    dns && wg_conf::parse(&text, &w.name).is_ok_and(|p| WgPeer { dns: w.dns.clone(), ..p } == *w)
}

/// `x` is what its own link would import as.
fn shadowsocks(x: &SsProfile) -> bool {
    let login = URL_SAFE_NO_PAD.encode(format!("{}:{}", x.method, x.password));
    let host = if x.server.contains(':') { format!("[{}]", x.server) } else { x.server.clone() };
    let plugin = x.plugin.as_ref().map(|p| {
        let opts = x.plugin_opts.as_ref().map(|o| format!(";{o}")).unwrap_or_default();
        let escaped: String = format!("{p}{opts}").bytes().map(|b| format!("%{b:02X}")).collect();
        format!("/?plugin={escaped}")
    });
    let link = format!("ss://{login}@{host}:{}{}", x.port, plugin.unwrap_or_default());
    manual::read_ss(&link, "").is_ok_and(|p| SsProfile { name: x.name.clone(), ..p } == *x)
}

/// Own servers in `s` an import would warn about, unless `accepted` (the setup here, which accepted them at their
/// import) has the very same config: "name: what is weak", once each.
pub fn weak(s: &Setup, accepted: &Setup) -> Vec<String> {
    let all = |s: &Setup| s.servers.iter().cloned().chain(s.routes.iter().map(Route::server)).collect::<Vec<_>>();
    let known = all(accepted);
    let mut out = IndexSet::new();
    for v in all(s).iter().filter(|v| !v.keyless) {
        let ovpn = v.ovpn.as_ref().filter(|o| !known.iter().any(|k| k.ovpn.as_ref() == Some(o)));
        let ss = v.ss.as_ref().filter(|x| !known.iter().any(|k| k.ss.as_ref() == Some(x)));
        let why = ovpn.and_then(|o| manual::ovpn_weakness(o).ok().flatten()).or(ss.and_then(manual::ss_weakness));
        if let Some(why) = why {
            // The import's first sentence says what is weak; what it risks is said once for all.
            let first = why.split(". ").next().unwrap_or_default().trim_end_matches('.');
            let first = first.strip_prefix("This config ").unwrap_or(first);
            out.insert(format!("{}: {first}", label(&v.name(), "An own server")));
        }
    }
    out.into_iter().collect()
}

// ---- restoring it ------------------------------------------------------------------------------------------------

/// `here` replaced by the setup in backup `c`. Tailscale, its trusted Wi-Fi and the statistics consent stay as they are
/// here. Apps in it wait for [`WAIT_MS`] to be installed. With `keep` (and something set up here), the setup in use is
/// kept as a profile called [`BEFORE_RESTORE`] (or that and a number), with its routes and every own server: one whose
/// name the backup uses for something else gets a new one. None when the two together are more than a setup may hold.
pub fn restored(here: &Setup, c: &Contents, keep: bool, now: i64) -> Option<Setup> {
    let here = &trimmed_server_names(here.clone());
    let mut b = c.setup.clone();
    // Only the very same proxy here says whose a port on this computer is: another's UDP has to be allowed again.
    let ours = |p: &Socks5Profile| here.servers.iter().any(|v| v.socks5.as_ref() == Some(p));
    // One saved without keys has them back from the same server here, everything the file keeps being the same. A
    // WireGuard server's name and address say too little of its settings to know it by.
    let full = |v: &OwnServer| {
        // A name that was hidden for the link in it says nothing either.
        let named = |h: &OwnServer| v.ss.as_ref().zip(h.ss.as_ref()).is_none_or(|(a, b)| a.name == b.name);
        let same = |h: &&OwnServer| v.keyless && v.wg.is_none() && !h.keyless && named(h) && h.without_secrets() == *v;
        here.servers.iter().find(same).cloned()
    };
    for v in &mut b.servers {
        if let Some(h) = full(v) {
            *v = h;
        }
        if let Some(p) = v.socks5.as_mut().filter(|p| !ours(p)) {
            p.allow_udp = false;
        }
    }
    let refilled: Vec<OwnServer> = b.servers.iter().filter(|v| v.socks5.is_some() || !v.keyless).cloned().collect();
    let tied = |r: &Route| r.keyless || r.socks5.is_some();
    b.routes = b
        .routes
        .into_iter()
        .flat_map(|r| if tied(&r) { on_their_servers(vec![r], &refilled) } else { vec![r] })
        .collect();
    b.routes.iter_mut().filter_map(|r| r.socks5.as_mut()).filter(|p| !ours(p)).for_each(|p| p.allow_udp = false);

    let wg = if c.keys { b.home.wg.take() } else { here.home.wg.clone() };
    b.home = Home { wg, domains: std::mem::take(&mut b.home.domains), ..here.home.clone() }.trust_following(&here.home);
    (b.prefs.stats, b.prefs.stats_sites) = (here.prefs.stats, here.prefs.stats_sites);
    b.pristine = false;
    b.waiting = all_apps(&b).map(|k| (k.clone(), now + WAIT_MS)).collect();
    if keep && !here.untouched() {
        b = keeping(here, b)?;
    }
    Some(b.proxies_direct())
}

/// The apps with a choice in `s` or in one of its profiles.
fn all_apps(s: &Setup) -> impl Iterator<Item = &String> {
    s.apps.keys().chain(s.profiles.iter().flat_map(|p| p.apps.keys()))
}

/// The restored setup `r` with the one in use `here` as one more profile ([`restored`]).
fn keeping(here: &Setup, mut r: Setup) -> Option<Setup> {
    if r.profiles.len() >= MAX_PROFILES {
        return None;
    }
    let numbered = (2..=MAX_PROFILES + 1).map(|n| format!("{BEFORE_RESTORE} {n}"));
    let name = [BEFORE_RESTORE.to_string()].into_iter().chain(numbered).find_map(|n| r.profile_name(&n, None))?;
    let ok = |id: &String| id == DIRECT || id == BLOCK || here.route(Some(id)).is_some();
    // A choice whose route is gone is blocked here: dropped, it would go to the kept default, maybe Direct.
    let kept = |m: &IndexMap<String, String>| -> IndexMap<String, String> {
        m.iter().map(|(k, id)| (k.clone(), if ok(id) { id.clone() } else { BLOCK.into() })).collect()
    };
    // Without profiles every route here shows, those nothing uses too: all of them are kept, as saving a first profile does.
    let mut mine = if here.profiles.is_empty() { here.save_as(&name).live() } else { here.live() };
    (mine.name, mine.apps, mine.sites) = (name, kept(&mine.apps), kept(&mine.sites));
    mine.added.retain(ok);
    if !ok(&mine.default_route) {
        mine.default_route.clear();
    }

    let ids = here.servers.iter().chain(&r.servers).map(|v| &v.id);
    let mut taken: HashSet<String> = ids.chain(here.routes.iter().chain(&r.routes).map(|x| &x.id)).cloned().collect();
    let mut fresh = |prefix: &str| {
        loop {
            let id = format!("{prefix}{:08x}", rand::random::<u32>());
            if taken.insert(id.clone()) {
                return id;
            }
        }
    };
    // Every own server here stays, one no route uses too: keeping replaces only profiles, favourites and settings.
    let mut servers: HashMap<&str, String> = HashMap::new();
    for v in &here.servers {
        let id = match r.servers.iter().find(|o| o.id == v.id) {
            Some(same) if same == v => v.id.clone(),
            there => {
                let id = if there.is_none() { v.id.clone() } else { fresh("s") };
                r.servers.push(OwnServer { id: id.clone(), ..v.clone() });
                id
            }
        };
        servers.insert(&v.id, id);
    }
    // A kept route's Via entry is kept with it, entries first: the route then points at the entry's id as kept.
    let own = mine.own();
    let vias: HashSet<&String> =
        here.routes.iter().filter(|x| own.contains(&x.id)).filter_map(|x| x.via.as_ref()).collect();
    let mut used: Vec<&Route> = here.routes.iter().filter(|x| own.contains(&x.id) || vias.contains(&x.id)).collect();
    used.sort_by_key(|x| x.via.is_some());
    // An entry gone from the backup keeps its id to itself: the route that names it stays blocked, as it was.
    let named: HashSet<String> = r.routes.iter().filter_map(|x| x.via.clone()).collect();
    let mut routes: HashMap<String, String> = HashMap::new();
    for x in used {
        let mut x = x.clone();
        x.own = x.own.map(|own| servers.get(own.as_str()).cloned().unwrap_or(own));
        if let Some(via) = x.via.take() {
            // An entry gone here gets an id nothing has, so the route stays blocked instead of going through the backup's
            // route of that id.
            x.via = Some(match routes.get(&via) {
                Some(id) => id.clone(),
                None => routes.entry(via).or_insert_with(|| fresh("r")).clone(),
            });
        }
        let was = x.id.clone();
        match r.routes.iter_mut().find(|o| o.id == x.id) {
            // The same route: it keeps the pin this computer trusts (address and key from the provider's list).
            Some(o) if as_saved(&x) == *o => o.loc = x.loc,
            there => {
                if there.is_some() || named.contains(&x.id) {
                    x.id = fresh("r");
                }
                r.routes.push(x.clone());
            }
        }
        routes.insert(was, x.id);
    }
    let to = |id: &mut String| {
        if let Some(n) = routes.get(id) {
            id.clone_from(n);
        }
    };
    mine.apps.values_mut().chain(mine.sites.values_mut()).chain(&mut mine.added).for_each(to);
    to(&mut mine.default_route);
    // The first profile: every route of the backup stays listed, as when the first profile is saved.
    if r.profiles.is_empty() {
        let own = r.live().own();
        let of_backup =
            r.routes.iter().map(|x| &x.id).filter(|id| !own.contains(*id) && !routes.values().any(|k| k == *id));
        let of_backup: Vec<String> = of_backup.cloned().collect();
        r.added.extend(of_backup);
    }
    // shortcut: one deadline per app, so a choice kept from here waits as long as the backup's for the same app. Give
    // each profile its own when that matters.
    for (app, until) in here.waiting.iter().filter(|(app, _)| mine.apps.contains_key(*app)) {
        r.waiting.entry(app.clone()).or_insert(*until);
    }
    r.profiles.push(mine);
    // Kept, it must still fit a backup of its own.
    let fits = r.routes.len() <= MAX_EACH && r.servers.len() <= MAX_EACH && export(&r, "", 0, true).len() + 1024 <= MAX;
    fits.then_some(r)
}

/// `r` as a backup has it.
fn as_saved(r: &Route) -> Route {
    shown(named(Setup { routes: vec![r.clone()], ..Setup::default() })).routes.remove(0)
}

/// `s` once the apps in `installed` are found: they wait no more ([`Setup::waiting`]), and those still missing after
/// their time are given up.
pub fn waited(s: &mut Setup, installed: impl Fn(&str) -> bool, now: i64) {
    let chosen: HashSet<String> = all_apps(s).cloned().collect();
    s.waiting.retain(|app, until| now < *until && !installed(app) && chosen.contains(app));
}

/// What a restore of a backup over the setup here comes to, worked out before it is confirmed.
#[derive(Clone, Debug, PartialEq)]
pub struct Review {
    /// The setup here it was worked out for.
    pub here: Setup,
    /// What replaces it.
    pub target: Setup,
    /// Servers an import would warn about ([`weak`]): the restore waits until they are accepted.
    pub weak: Vec<String>,
    /// The name the setup here can be kept under; none when there is nothing to keep, or no room.
    pub keep_as: Option<String>,
    /// How many own servers are left without their config.
    pub missing: usize,
    /// What it makes weaker for each app and website, in sentences ([`restore_traffic::notes`]).
    pub notes: Vec<String>,
}

/// `nb_nets`: the networks NetBird reported here ([`crate::store::Store::nb_nets`]). Slow for a large setup: never on the
/// window's thread.
pub fn review(here: &Setup, c: &Contents, keep: bool, now: i64, nb_nets: &NbNets) -> Review {
    let plain = restored(here, c, false, now).expect("only keeping can lack room");
    let tidy = &trimmed_server_names(here.clone());
    let kept = restored(here, c, true, now).filter(|_| !here.untouched());
    let target = kept.as_ref().filter(|_| keep).unwrap_or(&plain);
    Review {
        notes: restore_traffic::notes(tidy, target, &apps::sharing, nb_nets),
        here: here.clone(),
        weak: weak(&plain, tidy),
        keep_as: kept.as_ref().and_then(|s| Some(s.profiles.last()?.name.clone())),
        missing: plain.servers.iter().filter(|v| v.keyless).count(),
        target: kept.filter(|_| keep).unwrap_or(plain),
    }
}

#[cfg(test)]
pub(crate) mod tests;
