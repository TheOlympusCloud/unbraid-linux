//! Everything unbraid persists. Plain JSON files in private storage; secrets AES-GCM sealed with a key from the desktop
//! keyring ([`crate::keyring`]). The folder and the key can be swapped for tests. The files are the ones the earlier
//! app wrote: an IV of 12 bytes, then AES-256-GCM with a 128-bit tag, over the same JSON.

use crate::compiler::NbNets;
use crate::error::{Error, Result};
use crate::inbound::Node;
use crate::keyring::Ask;
use crate::model::{CarriesDefault, Country, Home, Link, Setup, VERSION, WITH_NETBIRD};
use crate::nb_status::NbStatus;
use crate::providers::{Provider, encode, expressvpn, ivpn, key_provider, mullvad, nord, pia, proton, windscribe};
use crate::ts_login::{self, SignIn};
use crate::updates::Updates;
use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce};
use indexmap::{IndexMap, IndexSet};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::borrow::Cow;
use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, Weak, mpsc};
use std::time::{Duration, Instant};
use tokio::sync::watch;

/// Where the key comes from: the keyring, or a test's own.
pub type KeySource = Box<dyn Fn(Ask) -> Result<[u8; 32]> + Send + Sync>;

pub const SETUP: &str = "setup.bin";
const ACCOUNTS: &str = "accounts.bin";
const NB_MAP: &str = "netbird.bin";
const TS_NODE: &str = "tailscale.used";
const TS_INCOMING: &str = "tailscale.incoming";

/// In a saved tunnel's record: the [`fingerprint`] of the account that selected it.
const OWNER: &str = "cacheOwner";

/// A saved tunnel's owner tag: SHA-256 over the provider and the account blob that selected the tunnel, so a record
/// proves which account it came from without a second copy of that account.
fn fingerprint(provider: &str, blob: &str) -> String {
    let text = format!("unbraid.link-cache.1\n{provider}\n{}", without_intent(provider, blob));
    Sha256::digest(text.as_bytes()).iter().map(|b| format!("{b:02x}")).collect()
}

/// `blob` as the account it stands for: without what a provider notes of a new key before it has it
/// ([`Provider::rotate`]), AirVPN's that it was asked for and IVPN's the key itself. Until then the tunnels are still
/// that account's. Proton's goes without what it may take its servers from: each route is checked against that
/// ([`Provider::allows`]).
fn without_intent<'b>(provider: &str, blob: &'b str) -> Cow<'b, str> {
    let plain = match provider {
        "airvpn" => key_provider::account(blob)
            .ok()
            .filter(|a| a.renewing != 0)
            .and_then(|a| encode(&key_provider::Account { renewing: 0, renewal_key_seen: false, ..a }).ok()),
        "ivpn" => ivpn::account(blob)
            .ok()
            .filter(|a| a.pending.is_some())
            .and_then(|a| encode(&ivpn::Account { pending: None, ..a }).ok()),
        "proton" | "proton-free" => proton::without_lists(blob),
        _ => None,
    };
    plain.map_or(Cow::Borrowed(blob), Cow::Owned)
}

/// Whether `a` and `b` are one account of `provider`, so a tunnel made with one is the other's.
pub fn same_account(provider: &str, a: Option<&String>, b: Option<&String>) -> bool {
    a.map(|a| without_intent(provider, a)) == b.map(|b| without_intent(provider, b))
}

/// Whether a record without an [`OWNER`] tag, as older versions wrote them, proves that `blob`'s account selected it:
/// only where that account's own key or login is inside the tunnel. Anything else (an AirVPN OpenVPN profile, a NordVPN
/// one signed in by token alone, an account that can't be read) is no account's until a new pick tags it.
fn owns(provider: &str, blob: &str, link: &Link) -> bool {
    let (peer, profile) = match link {
        Link::Wg { peer, .. } => (Some(peer), None),
        Link::Ovpn { profile, .. } => (None, Some(profile)),
        _ => (None, None),
    };
    let key = |k: &str| !k.trim().is_empty() && peer.is_some_and(|p| p.private_key == k);
    let login = |user: &str, pass: &str| {
        !user.trim().is_empty()
            && !pass.trim().is_empty()
            && profile.is_some_and(|p| p.username == user && p.password == pass)
    };
    let preshared = |k: Option<&str>| peer.is_some_and(|p| p.preshared_key.as_deref() == k);
    match provider {
        "nord" => nord::account(blob).is_ok_and(|a| key(&a.key) || login(&a.user, &a.pass)),
        "expressvpn" => expressvpn::account(blob).is_ok_and(|a| login(&a.username, &a.password)),
        "pia" => pia::account(blob).is_ok_and(|a| key(&a.private_key)),
        "mullvad" => mullvad::account(blob).is_ok_and(|a| key(&a.private_key)),
        "ivpn" => ivpn::account(blob).is_ok_and(|a| key(&a.private_key)) && ivpn::Ivpn.trusts(link, blob),
        "windscribe" => windscribe::account(blob).is_ok_and(|a| {
            key(&a.private_key) && preshared(Some(&a.preshared_key)) && peer.is_some_and(|p| p.address == a.address)
        }),
        "proton" | "proton-free" | "airvpn" | "surfshark" => {
            key_provider::account(blob).is_ok_and(|a| key(&a.private_key) && preshared(a.preshared_key.as_deref()))
        }
        _ => false,
    }
}

/// Why the saved settings can't be opened.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Trouble {
    /// A newer unbraid saved them.
    Newer,
    /// The key that sealed them can't be had: the keyring is locked or gone.
    Key,
    /// This file is damaged, or another key sealed it.
    File(&'static str),
}

enum Job {
    Save,
    Flush(mpsc::Sender<()>),
}

/// Which routes are about to be removed from a setup.
pub type Going = fn(&Setup) -> IndexSet<String>;

/// Routes held for a removal under way ([`Store::reserve`]) until this is dropped, however the removal ends.
pub struct Hold {
    store: Arc<Store>,
    number: u64,
}

impl Drop for Hold {
    fn drop(&mut self) {
        self.store.reserved.lock().unwrap().remove(&self.number);
    }
}

pub struct Store {
    dir: PathBuf,
    key_of: KeySource,
    key: Mutex<Option<[u8; 32]>>,
    /// Set when a change applied but couldn't be written: it would be gone after a restart, so the window says so.
    pub unsaved: watch::Sender<bool>,
    /// Set while the saved settings can't be opened: nothing in memory or on disk changes until [`Store::reopen`] or
    /// [`Store::start_fresh`].
    pub unreadable: watch::Sender<Option<Trouble>>,
    /// An older version's setup still to be put aside, by the name it is kept under ([`Store::keep_older`]).
    older: Mutex<Option<(String, Vec<u8>)>>,
    failures: Mutex<(bool, bool)>,
    // Sealed: it can hold imported WireGuard private keys and a Tailscale auth key.
    setup: watch::Sender<Setup>,
    /// Signed-in providers: provider id → the sealed account blob its sign-in returned.
    accounts: watch::Sender<IndexMap<String, String>>,
    /// When each gluetun catalogue last read was published (epoch seconds); kept across restarts.
    pub catalog_dates: watch::Sender<IndexMap<String, i64>>,
    /// The Tailscale node kept for this user, by how it signed in; none without one. On Linux its state lives in the
    /// engine's own root-only folder, so the app only notes that it started one, until the engine forgets it.
    pub ts_node: watch::Sender<Option<SignIn>>,
    /// The tailnet's devices may reach programs here ([`crate::inbound`]), and the node that was chosen for; none while they
    /// may not. For this computer only, so it isn't in the setup, which a backup holds.
    pub incoming: watch::Sender<Option<Node>>,
    /// What the Kotlin store's @Synchronized methods held: one writer of files at a time.
    sync: Mutex<()>,
    // Its own lock, not the one saves hold: a tap's edit never waits for a write under way. Changes still apply one at a time.
    changing: Mutex<()>,
    /// The routes about to be removed, each set as [`Store::reserve`] named it, by its [`Hold`]'s number.
    reserved: Mutex<BTreeMap<u64, Going>>,
    /// Set when a change was dropped because it would make one of them a default, for a command to say so.
    pub held_back: AtomicBool,
    pub updates: Updates,
    queued: Arc<AtomicBool>,
    writer: Mutex<mpsc::Sender<Job>>,
}

impl Store {
    /// The store in `dir`, sealed with the key `key_of` gives; it reads the saved setup and accounts at once.
    pub fn new(dir: &Path, key_of: KeySource) -> Arc<Store> {
        let (tx, rx) = mpsc::channel::<Job>();
        let queued = Arc::new(AtomicBool::new(false));
        let store = Arc::new_cyclic(|weak: &Weak<Store>| {
            let weak = weak.clone();
            let flag = queued.clone();
            std::thread::Builder::new()
                .name("store".into())
                .spawn(move || {
                    for job in rx {
                        match job {
                            Job::Save => {
                                flag.store(false, Ordering::SeqCst);
                                if let Some(s) = weak.upgrade() {
                                    let _g = s.sync.lock().unwrap();
                                    s.save_setup();
                                }
                            }
                            Job::Flush(ack) => {
                                let _ = ack.send(());
                            }
                        }
                    }
                })
                .expect("start the store's writer");
            Store {
                dir: dir.to_path_buf(),
                key_of,
                key: Mutex::new(None),
                unsaved: watch::Sender::new(false),
                unreadable: watch::Sender::new(None),
                older: Mutex::new(None),
                failures: Mutex::new((false, false)),
                setup: watch::Sender::new(Setup::default()),
                accounts: watch::Sender::new(IndexMap::new()),
                catalog_dates: watch::Sender::new(IndexMap::new()),
                ts_node: watch::Sender::new(None),
                incoming: watch::Sender::new(None),
                sync: Mutex::new(()),
                changing: Mutex::new(()),
                reserved: Mutex::default(),
                held_back: AtomicBool::new(false),
                updates: Updates::open(dir.join("updates.properties")),
                queued,
                writer: Mutex::new(tx),
            }
        });
        store.read_saved();
        let dates = store
            .read("catalog-dates.json")
            .and_then(|t| serde_json::from_str::<IndexMap<String, i64>>(&t).ok())
            .unwrap_or_default();
        store.catalog_dates.send_replace(dates);
        store.ts_node.send_replace(store.read(TS_NODE).map(|t| SignIn::of(&t)));
        store.incoming.send_replace(store.read(TS_INCOMING).and_then(|t| serde_json::from_str(&t).ok()));
        store
    }

    /// Reads the saved setup and accounts into memory, then says what couldn't be opened ([`Store::unreadable`]): that
    /// stays on disk as it is, and what does open still loads.
    fn read_saved(&self) {
        // Once for both files: asking may wait on an unlock prompt.
        let trouble = if self.sealed()
            && let Err(e) = self.key()
        {
            crate::log::e("Unbraid", &format!("store: no key: {}", crate::redact::log(&e)));
            self.setup.send_replace(Setup::fresh());
            self.accounts.send_replace(IndexMap::new());
            Some(Trouble::Key)
        } else {
            let (setup, accounts) = (self.read_setup(), self.read_accounts());
            let trouble = setup.as_ref().err().into_iter().chain(accounts.as_ref().err()).next().copied();
            self.setup.send_replace(setup.ok().flatten().unwrap_or_else(Setup::fresh));
            self.accounts.send_replace(accounts.unwrap_or_default());
            trouble
        };
        if let Some(t) = trouble {
            crate::log::e("Unbraid", &format!("store: saved settings not opened: {t:?}"));
        }
        self.unreadable.send_if_modified(|u| std::mem::replace(u, trouble) != trouble);
    }

    /// The saved setup, brought to this version's format; none when there is none.
    fn read_setup(&self) -> std::result::Result<Option<Setup>, Trouble> {
        // Read on its own: a newer format may not fit this version's setup at all.
        #[derive(serde::Deserialize)]
        struct Format {
            #[serde(default)]
            version: i64,
        }
        let Some(text) = self.unseal(SETUP)? else { return Ok(None) };
        let format: Format = serde_json::from_str(&text).map_err(|_| Trouble::File(SETUP))?;
        if format.version > WITH_NETBIRD.into() {
            return Err(Trouble::Newer);
        }
        let setup: Setup = serde_json::from_str(&text).map_err(|_| Trouble::File(SETUP))?;
        if setup.version < VERSION {
            let sealed = fs::read(self.dir.join(SETUP)).map_err(|_| Trouble::File(SETUP))?;
            *self.older.lock().unwrap() = Some((format!("{SETUP}.v{}", setup.version), sealed));
            self.keep_older();
        }
        Ok(Some(setup.migrated()))
    }

    fn read_accounts(&self) -> std::result::Result<IndexMap<String, String>, Trouble> {
        match self.unseal(ACCOUNTS)? {
            Some(text) => serde_json::from_str(&text).map_err(|_| Trouble::File(ACCOUNTS)),
            None => Ok(self.migrate_nord()),
        }
    }

    /// Puts the setup an older version saved beside the new one, as `setup.bin.v1`, so that version can be used again.
    /// Before the first save: false, which fails that save, while the copy can't be written.
    fn keep_older(&self) -> bool {
        let mut older = self.older.lock().unwrap();
        let kept = older.as_ref().is_none_or(|(name, sealed)| self.durable(name, sealed));
        if kept {
            *older = None;
        }
        kept
    }

    /// The copy [`Store::keep_older`] made last, by its name.
    pub fn older_setup(&self) -> Option<String> {
        (0..VERSION).rev().map(|v| format!("{SETUP}.v{v}")).find(|f| self.dir.join(f).exists())
    }

    /// The folder it keeps its files in.
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// Reads the saved settings again. True when they are open, now or already.
    pub fn reopen(&self) -> bool {
        let _g = self.sync.lock().unwrap();
        if self.locked() {
            *self.key.lock().unwrap() = None; // asked again: the one it gave may not have been the right one
            self.read_saved();
        }
        !self.locked()
    }

    /// The reset the user confirmed over settings that can't be opened: routes, sign-ins and settings go, with every
    /// copy and the key; statistics and what the window remembers stay. False while a file or the old key can't be
    /// replaced. The Tailscale node is the engine's: whoever calls this has it forgotten first.
    pub fn start_fresh(&self) -> bool {
        let _g = self.sync.lock().unwrap();
        if !self.locked() {
            return true; // they opened meanwhile: nothing to reset
        }
        self.set_incoming(false);
        self.remove(&[
            SETUP,
            ACCOUNTS,
            "token.bin",
            "nlk.bin",
            "servers.json",
            "tssuffix",
            "expiry",
            "cache.db",
            NB_MAP,
        ]);
        self.remove_copies();
        if self.sealed() {
            return false;
        }
        // Memory as a new install whatever comes next: nothing read before the reset comes back with a later reopen.
        self.setup.send_replace(Setup::fresh());
        self.accounts.send_replace(IndexMap::new());
        *self.older.lock().unwrap() = None;
        self.failed(Some(false), Some(false));
        // The key too: with nothing left that it opens, a broken one would only fail every save to come.
        let key = (self.key_of)(Ask::New).ok();
        *self.key.lock().unwrap() = key;
        if key.is_some() {
            self.unreadable.send_replace(None);
        }
        key.is_some()
    }

    /// True while the saved settings can't be opened.
    fn locked(&self) -> bool {
        self.unreadable.borrow().is_some()
    }

    /// True when there are settings a key has sealed.
    fn sealed(&self) -> bool {
        [SETUP, ACCOUNTS].iter().any(|f| self.dir.join(f).exists())
    }

    fn remove(&self, names: &[&str]) {
        for f in names {
            let _ = fs::remove_file(self.dir.join(f));
        }
    }

    /// Removes the copies that hold accounts and keys too: the last servers, the setups older versions wrote, and the
    /// files they couldn't open.
    fn remove_copies(&self) {
        self.remove(&["links.bin", "setup.bin.bad", "accounts.bin.bad", "links.bin.bad"]);
        for v in 0..VERSION {
            self.remove(&[&format!("{SETUP}.v{v}")]);
        }
    }

    fn key(&self) -> Result<[u8; 32]> {
        let mut k = self.key.lock().unwrap();
        if let Some(key) = *k {
            return Ok(key);
        }
        let ask = if self.sealed() { Ask::Saved } else { Ask::Any };
        let start = Instant::now();
        let key = (self.key_of)(ask).or_else(|e| {
            // Once more for a keyring still starting; not after a prompt the user closed or left open.
            if start.elapsed() > Duration::from_secs(1) {
                return Err(e);
            }
            std::thread::sleep(Duration::from_millis(200));
            (self.key_of)(ask)
        })?;
        *k = Some(key);
        Ok(key)
    }

    fn failed(&self, setup: Option<bool>, accounts: Option<bool>) {
        let mut f = self.failures.lock().unwrap();
        if let Some(s) = setup {
            f.0 = s;
        }
        if let Some(a) = accounts {
            f.1 = a;
        }
        self.unsaved.send_replace(f.0 || f.1);
    }

    /// The setup as it stands, and its changes to come.
    pub fn setup(&self) -> watch::Receiver<Setup> {
        self.setup.subscribe()
    }

    pub fn current(&self) -> Setup {
        self.setup.borrow().clone()
    }

    pub fn accounts(&self) -> watch::Receiver<IndexMap<String, String>> {
        self.accounts.subscribe()
    }

    pub fn current_accounts(&self) -> IndexMap<String, String> {
        self.accounts.borrow().clone()
    }

    /// Applies `f`; false when it was dropped (see `held_back`) or couldn't be written (see `unsaved`), so callers keep
    /// a pasted secret on the clipboard. While the saved settings can't be opened nothing changes: false, as it is for
    /// every change here.
    pub fn update(&self, f: impl FnOnce(&Setup) -> Setup) -> bool {
        if self.locked() {
            return false;
        }
        let _g = self.sync.lock().unwrap();
        self.change(f) && self.save_setup()
    }

    /// Applies `f` at once and writes it on the store's writer, so a tap never waits for the keyring and the disk. Each
    /// write takes the newest setup, so the last one on disk is always the latest; a failed one shows `unsaved`, as
    /// [`Store::update`].
    pub fn edit(&self, f: impl FnOnce(&Setup) -> Setup) {
        if self.locked() {
            return;
        }
        self.change(f);
        if !self.queued.swap(true, Ordering::SeqCst) {
            let _ = self.writer.lock().unwrap().send(Job::Save);
        }
    }

    /// Puts `target`, a restored setup, in place of the one here, only while that is still `here`: whether it was
    /// written, or none when it changed meanwhile and nothing was done.
    pub fn restore(&self, here: &Setup, target: Setup) -> Option<bool> {
        if self.locked() {
            return None;
        }
        let _g = self.sync.lock().unwrap();
        let mut same = false;
        let applied = self.change(|s| {
            same = s == here;
            if same { target } else { s.clone() }
        });
        (same && applied).then(|| self.save_setup())
    }

    /// Waits for the writes [`Store::edit`] queued so far.
    pub fn flush(&self) {
        let (ack, done) = mpsc::channel();
        if self.writer.lock().unwrap().send(Job::Flush(ack)).is_ok() {
            let _ = done.recv();
        }
    }

    // Wherever a route is removed, the profiles that used it are mended here. A change that makes a [`Store::reserve`]d
    // route a default is dropped: false.
    fn change(&self, f: impl FnOnce(&Setup) -> Setup) -> bool {
        let _c = self.changing.lock().unwrap();
        let applied = self.setup.send_if_modified(|s| {
            let new = f(s);
            let gone = s.routes.iter().map(|r| r.id.clone()).filter(|id| new.route(Some(id)).is_none()).collect();
            let mut new = new.tidy(&gone).proxies_direct().after(s);
            new.home = std::mem::take(&mut new.home).trust_following(&s.home);
            let servers = new.prefs.filter.servers();
            let netbird = new.home.netbird && new.home.netbird_ready();
            new.home.nb_filter.retain(|ip| netbird && servers.iter().any(|d| d.ip == *ip));
            let applies =
                self.reserved.lock().unwrap().values().all(|going| new.refuses_removing(&going(&new), "").is_none());
            if applies {
                *s = new.stamped();
            } else {
                self.held_back.store(true, Ordering::SeqCst);
            }
            applies
        });
        if self.incoming.borrow().is_some() && !self.setup.borrow().home.tailscale {
            self.set_incoming(false);
        }
        applied
    }

    /// Holds the routes `going` names, which are about to be removed (as `name`): why they can't go
    /// ([`Setup::refuses_removing`]), with nothing held; else no change can make one of them a default until the
    /// [`Hold`] is dropped.
    pub fn reserve(self: &Arc<Self>, going: Going, name: &str) -> std::result::Result<Hold, CarriesDefault> {
        let _c = self.changing.lock().unwrap();
        let s = self.current();
        if let Some(refused) = s.refuses_removing(&going(&s), name) {
            return Err(refused);
        }
        let mut held = self.reserved.lock().unwrap();
        let number = held.last_key_value().map_or(0, |(n, _)| n + 1);
        held.insert(number, going);
        Ok(Hold { store: self.clone(), number })
    }

    // A keyring hiccup must not crash a tap: the change stays in memory, the banner says so, and a retry writes it.
    fn save_setup(&self) -> bool {
        let text = serde_json::to_string(&*self.setup.borrow()).ok();
        let ok = text.is_some_and(|t| self.keep_older() && self.seal(SETUP, &t));
        if !ok {
            crate::log::e("Unbraid", "store: setup not saved");
        }
        self.failed(Some(!ok), None);
        ok
    }

    fn save_accounts(&self) -> bool {
        self.write_accounts(&self.current_accounts())
    }

    fn write_accounts(&self, accounts: &IndexMap<String, String>) -> bool {
        let text = serde_json::to_string(accounts).ok();
        let ok = text.is_some_and(|t| self.seal(ACCOUNTS, &t));
        if !ok {
            crate::log::e("Unbraid", "store: accounts not saved");
        }
        self.failed(None, Some(!ok));
        ok
    }

    /// Writes what is in memory again, after a failed save (the user's retry). True if all of it is on disk now.
    pub fn save_again(&self) -> bool {
        if self.locked() {
            return false;
        }
        let _g = self.sync.lock().unwrap();
        let setup = self.save_setup();
        let accounts = self.save_accounts();
        setup && accounts
    }

    /// Cached server catalogue per provider.
    pub fn countries(&self, provider: &str) -> Vec<Country> {
        self.read(&format!("countries-{provider}.json")).and_then(|t| serde_json::from_str(&t).ok()).unwrap_or_default()
    }

    /// True when `provider`'s cached catalogue is under a day old.
    pub fn countries_fresh(&self, provider: &str) -> bool {
        fs::metadata(self.dir.join(format!("countries-{provider}.json")))
            .and_then(|m| m.modified())
            .ok()
            .and_then(|t| t.elapsed().ok())
            .is_some_and(|age| age.as_millis() < 86_400_000)
    }

    pub fn set_countries(&self, provider: &str, v: &[Country]) -> bool {
        let _g = self.sync.lock().unwrap();
        serde_json::to_string(v).is_ok_and(|t| self.write(&format!("countries-{provider}.json"), &t))
    }

    pub fn catalog_date(&self, name: &str, epoch_seconds: i64) {
        let _g = self.sync.lock().unwrap();
        let d = self.catalog_dates.borrow().clone();
        if d.get(name) != Some(&epoch_seconds) {
            let mut next = d;
            next.insert(name.into(), epoch_seconds);
            if serde_json::to_string(&next).is_ok_and(|t| self.write("catalog-dates.json", &t)) {
                self.catalog_dates.send_replace(next);
            }
        }
    }

    /// Last tunnel that worked per "provider|location", used when a provider's API is unreachable: only those selected by
    /// the account in `accounts`, the sign-ins a pick is made with. Holds keys, so sealed.
    pub fn last_links(&self, accounts: &IndexMap<String, String>) -> IndexMap<String, Link> {
        let read = |(k, record)| Some((k, serde_json::from_value(record).ok()?));
        self.link_records(accounts).into_iter().filter_map(read).collect()
    }

    /// The records [`Store::last_links`] reads, as written. Each is judged on its own, so one that is damaged or another
    /// account's leaves the rest readable.
    fn link_records(&self, accounts: &IndexMap<String, String>) -> IndexMap<String, Value> {
        let all = self.unseal("links.bin").ok().flatten().and_then(|t| serde_json::from_str(&t).ok());
        let mut all: IndexMap<String, Value> = all.unwrap_or_default();
        all.retain(|k, record| {
            let provider = k.split('|').next().unwrap_or(k);
            let Some(blob) = accounts.get(provider) else { return false };
            match record.get(OWNER) {
                Some(tag) => *tag == fingerprint(provider, blob),
                None => serde_json::from_value(record.clone()).is_ok_and(|l| owns(provider, blob, &l)),
            }
        });
        all
    }

    /// Merges `add`, each tunnel tagged with the account that selected it: `selecting` is the sign-ins the pick was made
    /// with, and a tunnel is kept only while its provider still has that same account, so a pick that arrives after a
    /// new sign-in is never saved as the new account's. Those another account selected go. Only a cache: never fails.
    pub fn remember_links(&self, add: &IndexMap<String, Link>, selecting: &IndexMap<String, String>) {
        if self.locked() {
            return;
        }
        let _g = self.sync.lock().unwrap();
        self.remember_links_locked(add, selecting);
    }

    fn remember_links_locked(&self, add: &IndexMap<String, Link>, selecting: &IndexMap<String, String>) {
        let live = self.current_accounts();
        let mut all = self.link_records(&live);
        for (k, link) in add {
            let provider = k.split('|').next().unwrap_or(k);
            let Some(blob) = selecting.get(provider).filter(|b| live.get(provider) == Some(*b)) else { continue };
            let Ok(mut record) = serde_json::to_value(link) else { continue };
            record[OWNER] = fingerprint(provider, blob).into();
            all.insert(k.clone(), record);
        }
        let ok = serde_json::to_string(&all).is_ok_and(|t| self.seal("links.bin", &t));
        if !ok {
            crate::log::w("Unbraid", "store: last servers not saved");
        }
    }

    /// False when the change couldn't be written. It applies in memory anyway: a new sign-in holds a device slot the
    /// provider just gave, which only this copy knows; `unsaved` tells the user, and [`Store::save_again`] retries.
    pub fn account(&self, provider: &str, blob: Option<&str>) -> bool {
        if self.locked() {
            return false;
        }
        let _g = self.sync.lock().unwrap();
        self.account_locked(provider, blob)
    }

    fn account_locked(&self, provider: &str, blob: Option<&str>) -> bool {
        self.accounts.send_modify(|a| match blob {
            Some(b) => {
                a.insert(provider.into(), b.into());
            }
            None => {
                a.shift_remove(provider);
            }
        });
        let ok = self.save_accounts();
        if blob.is_none() {
            self.remember_links_locked(&IndexMap::new(), &IndexMap::new());
        }
        ok
    }

    /// Replaces `provider`'s account with `blob` only while it is still `expect`, so a sign-out or a new sign-in
    /// meanwhile wins. False, with nothing changed, when it wasn't or the change couldn't be written.
    pub fn replace_account(&self, provider: &str, expect: &str, blob: &str) -> bool {
        if self.locked() {
            return false;
        }
        let _g = self.sync.lock().unwrap();
        let mut next = self.current_accounts();
        if next.get(provider).map(String::as_str) != Some(expect) {
            return false;
        }
        next.insert(provider.into(), blob.into());
        let ok = self.write_accounts(&next);
        if ok {
            self.accounts.send_replace(next);
        }
        ok
    }

    /// Changes `provider`'s account in place, to what `f` makes of the one it is by now; false when there is none or `f`
    /// has nothing for it. Applies in memory even if it couldn't be written, as [`Store::account`] does: what the old one
    /// held may already be spent.
    pub fn edit_account(&self, provider: &str, f: impl FnOnce(&str) -> Option<String>) -> bool {
        if self.locked() {
            return false;
        }
        let _g = self.sync.lock().unwrap();
        let Some(blob) = self.current_accounts().get(provider).and_then(|b| f(b)) else { return false };
        self.account_locked(provider, Some(&blob));
        true
    }

    /// Preview builds kept the Nord token and key in their own files.
    fn migrate_nord(&self) -> IndexMap<String, String> {
        let (Ok(Some(token)), Ok(Some(key))) = (self.unseal("token.bin"), self.unseal("nlk.bin")) else {
            return IndexMap::new();
        };
        let account = serde_json::json!({ "token": token, "key": key }).to_string();
        let m: IndexMap<String, String> = [("nord".to_string(), account)].into_iter().collect();
        if serde_json::to_string(&m).is_ok_and(|t| self.seal(ACCOUNTS, &t)) {
            self.remove(&["token.bin", "nlk.bin", "servers.json"]);
        }
        m
    }

    /// The tailnet's MagicDNS domain, learned once Tailscale is signed in.
    pub fn ts_suffix(&self) -> Option<String> {
        self.read("tssuffix")
    }

    pub fn set_ts_suffix(&self, v: Option<&str>) {
        match v {
            None => {
                let _ = fs::remove_file(self.dir.join("tssuffix"));
            }
            Some(v) => {
                self.write("tssuffix", v);
            }
        }
    }

    /// What a running NetBird last said for `account` ([`Home::nb_account`]), so the next start has its networks from the
    /// first packet. Sealed: it lists the devices of a private network.
    pub fn nb_map(&self, account: &str) -> Option<String> {
        let text = self.unseal(NB_MAP).ok()??;
        let (of, status) = text.split_once('\n')?;
        (of == account).then(|| status.to_string())
    }

    /// The networks the NetBird account of `s` reported last ([`Store::nb_map`]); none without an account.
    pub fn nb_nets(&self, s: &Setup) -> NbNets {
        let status = s.home.nb_account().and_then(|a| self.nb_map(&a));
        status.map(|t| NbStatus::parse(&t).networks()).unwrap_or_default()
    }

    pub fn save_nb_map(&self, account: &str, status: &str) -> bool {
        self.seal(NB_MAP, &format!("{account}\n{status}"))
    }

    pub fn drop_nb_map(&self) {
        self.remove(&[NB_MAP]);
    }

    /// Notes `node` as [`Store::ts_node`].
    pub fn set_ts_node(&self, node: Option<SignIn>) {
        match node {
            None => self.remove(&[TS_NODE]),
            Some(n) => _ = self.write(TS_NODE, n.id()),
        }
        self.ts_node.send_replace(node);
        // Only now: until then the choice could be made again, and would stay for whoever signs in next.
        if node.is_none() {
            self.set_incoming(false);
        }
    }

    /// Lets the tailnet's devices reach programs here, or no longer ([`Store::incoming`]). False when that couldn't be saved,
    /// which leaves it off for now, or when it can't be on: that takes a signed-in Tailscale with Reach your tailnet on.
    pub fn set_incoming(&self, on: bool) -> bool {
        let mut saved = true;
        self.incoming.send_if_modified(|v| {
            if on && v.is_none() {
                let can = self.setup.borrow().home.tailscale && ts_login::signed_in(*self.ts_node.borrow()).is_some();
                saved = can && !self.locked() && self.save_incoming(&Node::default());
                *v = saved.then(Node::default);
                return saved;
            }
            if !on {
                self.remove(&[TS_INCOMING]);
                saved = !self.dir.join(TS_INCOMING).exists();
                return v.take().is_some();
            }
            false
        });
        saved
    }

    /// The tailnet says this computer is `node`: noted with the choice, so that the next start has its address. Another one
    /// than the choice was made for turns it off.
    pub fn incoming_node(&self, node: &Node) {
        let Some(was) = self.incoming.borrow().clone().filter(|was| was != node) else { return };
        if !was.id.is_empty() && (&was.id, was.user) != (&node.id, node.user) {
            self.set_incoming(false);
            return;
        }
        self.incoming.send_if_modified(|v| {
            let still = *v == Some(was);
            if still {
                self.save_incoming(node); // unsaved, the next start learns it again
                *v = Some(node.clone());
            }
            still
        });
    }

    fn save_incoming(&self, node: &Node) -> bool {
        serde_json::to_string(node).is_ok_and(|t| self.write(TS_INCOMING, &t))
    }

    /// Which block of the fake-IP pool the engine's last domain table used ([`crate::compiler::fake_ranges`]).
    pub fn fake_block(&self) -> i32 {
        self.read("fakeblock")
            .and_then(|t| t.parse().ok())
            .unwrap_or_else(|| crate::compiler::block_after_half(self.read("fakehalf").and_then(|t| t.parse().ok())))
    }

    pub fn set_fake_block(&self, v: i32) -> Result<()> {
        if self.write("fakeblock", &v.to_string()) { Ok(()) } else { Err(Error::State("Check failed.".into())) }
    }

    /// The user agreed to M-Lab's terms for speed tests (results, with the exit's IP address, are published).
    pub fn mlab_consent(&self) -> bool {
        self.dir.join("mlab").exists()
    }

    /// False when it couldn't be saved.
    pub fn set_mlab_consent(&self, v: bool) -> bool {
        if v { self.write("mlab", "1") } else { fs::remove_file(self.dir.join("mlab")).is_ok() || !self.mlab_consent() }
    }

    fn epoch_day() -> i64 {
        let today = chrono::Local::now().date_naive();
        (today - chrono::NaiveDate::from_ymd_opt(1970, 1, 1).unwrap()).num_days()
    }

    /// Speed tests run today, for M-Lab's limit of 40 a day per user: "epochDay count".
    pub fn tests_today(&self) -> i32 {
        let day = Self::epoch_day().to_string();
        self.read("mlabday")
            .and_then(|t| {
                let parts: Vec<&str> = t.split(' ').collect();
                (parts.first() == Some(&day.as_str())).then(|| parts.get(1).and_then(|n| n.parse().ok())).flatten()
            })
            .unwrap_or(0)
    }

    pub fn set_tests_today(&self, v: i32) {
        self.write("mlabday", &format!("{} {v}", Self::epoch_day()));
    }

    /// A speed test switched Tailscale to another exit node and hasn't switched it back yet: the stable ID of the node in
    /// use before ("" for none); none when nothing is to be undone. Older versions wrote "1", which is no node ID.
    pub fn ts_test_from(&self) -> Option<String> {
        match self.read("tstest") {
            Some(t) if t != "1" => Some(t),
            _ if self.dir.join("tstest").exists() => Some(String::new()),
            _ => None,
        }
    }

    /// Whether it is saved, or gone for none.
    pub fn set_ts_test_from(&self, v: Option<&str>) -> bool {
        match v {
            Some(v) => self.write("tstest", v),
            None => {
                let _ = fs::remove_file(self.dir.join("tstest"));
                self.ts_test_from().is_none()
            }
        }
    }

    pub fn sign_out_all(&self) {
        if self.locked() {
            return;
        }
        *self.older.lock().unwrap() = None; // goes too, so it is no longer made
        self.set_incoming(false);
        {
            let _g = self.sync.lock().unwrap();
            let providers: Vec<String> = self.accounts.borrow().keys().cloned().collect();
            for p in providers {
                self.account_locked(&p, None);
            }
            // Written once more: a removal above whose save failed must not bring that account back after a restart.
            self.accounts.send_replace(IndexMap::new());
            self.save_accounts();
        }
        self.update(|s| {
            let mut s = s.clone();
            s.home.ts_auth_key = None;
            s.home.ts_dns = None;
            // NetBird's identity too: nothing signs this computer in again. The server stays chosen, as Tailscale's does.
            let server = s.home.nb_management_url.clone();
            s.home = Home { nb_management_url: server, ..s.home.without_netbird() };
            s
        });
        self.set_ts_suffix(None);
        self.drop_nb_map();
        self.remove(&["expiry", "cache.db"]); // expiry: left by older versions
        self.remove_copies();
    }

    fn read(&self, name: &str) -> Option<String> {
        fs::read_to_string(self.dir.join(name)).ok()
    }

    fn write(&self, name: &str, text: &str) -> bool {
        self.durable(name, text.as_bytes())
    }

    /// Replaces `name` with `bytes` in one rename, the data synced to disk first so a crash can't leave it half written.
    fn durable(&self, name: &str, bytes: &[u8]) -> bool {
        let tmp = self.dir.join(format!("{name}.tmp"));
        let ok = (|| -> std::io::Result<()> {
            let mut f = fs::File::create(&tmp)?;
            f.write_all(bytes)?;
            f.sync_all()?;
            fs::rename(&tmp, self.dir.join(name))
        })()
        .is_ok();
        let _ = fs::remove_file(&tmp);
        ok
    }

    pub(crate) fn seal(&self, name: &str, value: &str) -> bool {
        let Ok(key) = self.key() else { return false };
        let cipher = Aes256Gcm::new(&key.into());
        let iv: [u8; 12] = rand::random();
        let Ok(sealed) = cipher.encrypt(&Nonce::from(iv), value.as_bytes()) else { return false };
        let mut bytes = iv.to_vec();
        bytes.extend(sealed);
        self.durable(name, &bytes)
    }

    /// What the sealed file `name` holds; none when there is no such file.
    pub(crate) fn unseal(&self, name: &'static str) -> std::result::Result<Option<String>, Trouble> {
        let b = match fs::read(self.dir.join(name)) {
            Ok(b) => b,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(_) => return Err(Trouble::File(name)),
        };
        let (iv, sealed) = b.split_first_chunk::<12>().ok_or(Trouble::File(name))?;
        let cipher = Aes256Gcm::new(&self.key().map_err(|_| Trouble::Key)?.into());
        let plain = cipher.decrypt(&Nonce::from(*iv), sealed).map_err(|_| Trouble::File(name))?;
        String::from_utf8(plain).map(Some).map_err(|_| Trouble::File(name))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Home, Location, OvpnProfile, Profile, Route, Server, WgPeer};
    use std::os::unix::fs::PermissionsExt;

    fn key() -> [u8; 32] {
        static KEY: std::sync::OnceLock<[u8; 32]> = std::sync::OnceLock::new();
        *KEY.get_or_init(rand::random)
    }

    fn store(dir: &Path) -> Arc<Store> {
        Store::new(dir, Box::new(|_| Ok(key())))
    }

    fn writable(dir: &Path, yes: bool) {
        fs::set_permissions(dir, fs::Permissions::from_mode(if yes { 0o755 } else { 0o555 })).unwrap();
    }

    #[test]
    fn unreadable_link_cache_is_empty() {
        let dir = tempfile::tempdir().unwrap();
        let s = store(dir.path());
        fs::create_dir(dir.path().join("links.bin")).unwrap();
        assert!(s.last_links(&s.current_accounts()).is_empty());
    }

    const A: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
    const B: &str = "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=";

    fn wg(key: &str, preshared: Option<&str>) -> Link {
        let server =
            Server { name: "s".into(), host: "s.example".into(), ip: "198.51.100.7".into(), ..Server::default() };
        let all = vec!["0.0.0.0/0".to_string()];
        let peer = WgPeer::new("s", key, vec!["10.64.0.1/32".into()], "p", "198.51.100.7:51820", all);
        let peer = WgPeer { preshared_key: preshared.map(String::from), ..peer };
        Link::Wg {
            server,
            peer,
            ports: vec![],
            entries: vec![],
            port_entry: Default::default(),
            ways: Default::default(),
        }
    }

    fn ovpn(username: &str, password: &str) -> Link {
        let profile = OvpnProfile {
            name: "o".into(),
            config: "client".into(),
            username: username.into(),
            password: password.into(),
        };
        Link::Ovpn { server: Server { name: "o".into(), ..Server::default() }, profile }
    }

    /// The keys of the saved tunnels the accounts signed in now can use, read afresh from the disk.
    fn usable(dir: &Path) -> Vec<String> {
        let s = store(dir);
        s.last_links(&s.current_accounts()).into_keys().collect()
    }

    fn one(k: &str, v: &str) -> IndexMap<String, String> {
        IndexMap::from([(k.to_string(), v.to_string())])
    }

    /// Lets devices in, as signed in with Reach your tailnet on.
    fn letting_in(s: &Store) {
        s.update(|v| Setup { home: Home { tailscale: true, ..v.home.clone() }, ..v.clone() });
        s.set_ts_node(Some(SignIn::Browser));
        assert!(s.set_incoming(true));
    }

    /// The choice goes only after the sign-out is published: in between it could be made again, for whoever signs in next.
    #[test]
    fn a_sign_out_is_published_before_the_choice_goes() {
        let dir = tempfile::tempdir().unwrap();
        let s = store(dir.path());
        letting_in(&s);
        std::thread::scope(|threads| {
            let _unpublished = s.ts_node.borrow();
            threads.spawn(|| s.set_ts_node(None));
            std::thread::sleep(Duration::from_millis(200)); // it waits to publish by now
            assert!(s.incoming.borrow().is_some());
        });
        assert_eq!((None, None), (*s.ts_node.borrow(), s.incoming.borrow().clone()));
    }

    /// Letting the tailnet's devices in takes a sign-in with Reach your tailnet on, is still on after a restart, and ends
    /// with either, or when this computer is another one in its tailnet.
    #[test]
    fn devices_are_let_in_until_the_sign_in_ends() {
        let dir = tempfile::tempdir().unwrap();
        let s = store(dir.path());
        s.set_ts_node(Some(SignIn::Browser));
        assert!(!s.set_incoming(true), "Reach your tailnet is off");
        s.update(|v| Setup { home: Home { tailscale: true, ..Home::default() }, ..v.clone() });
        for node in [None, Some(SignIn::Listed)] {
            s.set_ts_node(node);
            assert!(!s.set_incoming(true) && s.incoming.borrow().is_none(), "{node:?}");
        }
        let kept = || store(dir.path()).incoming.borrow().clone();
        assert_eq!(None, kept());

        let node = Node { id: "n1".into(), user: 7, ips: vec!["100.64.0.5".into()] };
        let moved = Node { ips: vec!["100.64.0.6".into()], ..node.clone() };
        letting_in(&s);
        assert_eq!(Some(Node::default()), kept());
        for n in [&node, &moved] {
            s.incoming_node(n);
            assert_eq!((Some(n.clone()), Some(n.clone())), (s.incoming.borrow().clone(), kept()));
        }
        assert!(s.set_incoming(true) && *s.incoming.borrow() == Some(moved), "on already: as it was");

        let ends: [(&str, &dyn Fn()); 7] = [
            ("the switch", &|| assert!(s.set_incoming(false))),
            ("Reach your tailnet off", &|| _ = s.update(|v| Setup { home: Home::default(), ..v.clone() })),
            ("signed out", &|| s.set_ts_node(None)),
            ("signed out of everything", &|| s.sign_out_all()),
            ("another node", &|| s.incoming_node(&Node { id: "n2".into(), ..node.clone() })),
            ("another user", &|| s.incoming_node(&Node { user: 8, ..node.clone() })),
            ("the switch, again", &|| assert!(s.set_incoming(false))),
        ];
        for (what, end) in ends {
            letting_in(&s);
            s.incoming_node(&node);
            end();
            assert_eq!((None, None), (s.incoming.borrow().clone(), kept()), "{what}");
            s.incoming_node(&node);
            assert_eq!(None, *s.incoming.borrow(), "a late status turns nothing on");
        }
    }

    /// The choice is this computer's: neither the setup nor a backup holds it.
    #[test]
    fn a_backup_doesnt_let_devices_in() {
        let dir = tempfile::tempdir().unwrap();
        let s = store(dir.path());
        letting_in(&s);
        let on = s.current();
        s.set_incoming(false);
        assert_eq!(on, s.current());
        let sealed = crate::backup::make(&on, true, "a long password").unwrap();
        let there = tempfile::tempdir().unwrap();
        let there = store(there.path());
        letting_in(&there);
        there.set_incoming(false);
        let contents = crate::backup::open(&sealed, "a long password").unwrap();
        there.update(|here| crate::backup::restored(here, &contents, true, 0).unwrap());
        assert_eq!((true, None), (there.current().home.tailscale, there.incoming.borrow().clone()));
    }

    /// One that can't be saved is off, and the caller is told.
    #[test]
    fn an_unsaved_choice_lets_nobody_in() {
        let dir = tempfile::tempdir().unwrap();
        let s = store(dir.path());
        letting_in(&s);
        s.set_incoming(false);
        fs::create_dir(dir.path().join(TS_INCOMING)).unwrap();
        assert!(!s.set_incoming(true) && s.incoming.borrow().is_none());
    }

    /// A saved tunnel is read only by the account that selected it, and a pick that ends after another account signed in
    /// is never saved as that account's. The record keeps its own fields, so an older version still reads it, and never
    /// holds the account.
    #[test]
    fn a_saved_tunnel_is_only_its_accounts() {
        let dir = tempfile::tempdir().unwrap();
        let s = store(dir.path());
        let nl = IndexMap::from([("nord|NL".to_string(), wg(A, None))]);
        assert!(s.account("nord", Some("blob-a")));
        s.remember_links(&nl, &one("nord", "blob-a"));
        assert_eq!(vec!["nord|NL"], usable(dir.path()));
        let text = s.unseal("links.bin").unwrap().unwrap();
        assert_eq!(nl, serde_json::from_str::<IndexMap<String, Link>>(&text).unwrap());
        assert_eq!(64, serde_json::from_str::<Value>(&text).unwrap()["nord|NL"][OWNER].as_str().unwrap().len());
        assert!(!text.contains("blob-a"));
        // Another account of the same provider.
        assert!(s.account("nord", Some("blob-b")));
        assert!(usable(dir.path()).is_empty());
        s.remember_links(&IndexMap::from([("nord|DE".to_string(), wg(B, None))]), &one("nord", "blob-b"));
        assert_eq!(vec!["nord|DE"], usable(dir.path()));
        s.remember_links(&nl, &one("nord", "blob-a")); // picked under the sign-in before
        s.remember_links(&nl, &IndexMap::new());
        assert_eq!(vec!["nord|DE"], usable(dir.path()));
        assert!(s.account("nord", None));
        assert_eq!(Some("{}".into()), s.unseal("links.bin").unwrap());
    }

    /// A renewed key replaces only the account it was made for, and nothing changes when it can't be saved. Its request,
    /// noted before the key is there, doesn't make it another account.
    #[test]
    fn a_replaced_account_is_still_the_one_it_was() {
        let blob = |key: &str, renewing: i64| {
            let a = key_provider::Account::new(key, vec!["10.0.0.2/32".into()], vec![], 1637, 1320);
            encode(&key_provider::Account { renewing, renewal_key_seen: renewing > 0, ..a }).unwrap()
        };
        let (old, asked, new) = (blob(A, 0), blob(A, 5), blob(B, 0));
        let dir = tempfile::tempdir().unwrap();
        let s = store(dir.path());
        assert!(!s.replace_account("airvpn", &old, &new), "signed out");
        assert!(s.account("airvpn", Some(&old)));
        let nl = IndexMap::from([("airvpn|NL".to_string(), wg(A, None))]);
        s.remember_links(&nl, &one("airvpn", &old));
        assert!(!s.replace_account("airvpn", &asked, &new) && s.current_accounts() == one("airvpn", &old));
        writable(dir.path(), false);
        assert!(!s.replace_account("airvpn", &old, &asked) && s.current_accounts() == one("airvpn", &old));
        writable(dir.path(), true);

        assert!(s.replace_account("airvpn", &old, &asked));
        assert_eq!(one("airvpn", &asked), store(dir.path()).current_accounts());
        assert_eq!(vec!["airvpn|NL"], usable(dir.path()));
        assert!(same_account("airvpn", Some(&old), Some(&asked)) && !same_account("airvpn", Some(&old), None));
        assert!(!same_account("mullvad", Some(&old), Some(&asked)), "AirVPN's note only");
        assert!(s.replace_account("airvpn", &asked, &new));
        assert!(usable(dir.path()).is_empty() && !same_account("airvpn", Some(&asked), Some(&new)));
    }

    /// IVPN's new key is saved before the request that registers it. The tunnels made with the key still in use stay the
    /// account's, also once the change is withdrawn, and go when the new key and its quantum-safe key are saved.
    #[test]
    fn a_staged_ivpn_key_keeps_the_tunnels_it_will_replace() {
        let blob = |key: &str, psk: &str| {
            format!(
                r#"{{"accountId":"i","sessionToken":"t","privateKey":"{key}","ipAddress":"10.64.0.1","psk":"{psk}"}}"#
            )
        };
        let old = blob(A, "psk");
        let pending = format!(r#"{{"privateKey":"{B}","publicKey":"p","kemPublic":"k","kemPrivate":"q"}}"#);
        let staged = old.replace(r#""psk":"psk""#, &format!(r#""psk":"psk","pending":{pending}"#));
        assert!(ivpn::key_pending(&staged) && !ivpn::key_pending(&old));
        let dir = tempfile::tempdir().unwrap();
        let s = store(dir.path());
        let at = |place: &str| IndexMap::from([(format!("ivpn|{place}"), wg(A, Some("psk")))]);
        assert!(s.account("ivpn", Some(&old)));
        s.remember_links(&at("CH"), &one("ivpn", &old));
        assert!(s.replace_account("ivpn", &old, &staged));
        assert_eq!(vec!["ivpn|CH"], usable(dir.path()));
        s.remember_links(&at("DE"), &one("ivpn", &staged));
        assert_eq!(vec!["ivpn|CH", "ivpn|DE"], usable(dir.path()));
        assert!(s.replace_account("ivpn", &staged, &old));
        assert_eq!(vec!["ivpn|CH", "ivpn|DE"], usable(dir.path()));
        assert!(s.replace_account("ivpn", &old, &blob(B, "other")));
        assert!(usable(dir.path()).is_empty());
        s.remember_links(&at("CH"), &one("ivpn", &old)); // picked under the key before
        assert!(usable(dir.path()).is_empty());
    }

    /// Records from older versions carry no tag: one is kept only where the account's own key or login is in it. A tag
    /// that isn't this account's, malformed or not, is never read as if there were none.
    #[test]
    fn an_older_cache_is_kept_only_where_it_proves_its_account() {
        let nord = |key: &str, user: &str| format!(r#"{{"token":"t","key":"{key}","user":"{user}","pass":"{user}"}}"#);
        let mullvad =
            |k: &str| format!(r#"{{"account":"1","privateKey":"{k}","ipv4Address":"10.64.0.1/32","deviceId":"d"}}"#);
        let ivpn =
            |k: &str| format!(r#"{{"accountId":"i","sessionToken":"t","privateKey":"{k}","ipAddress":"10.64.0.1"}}"#);
        let pia = |k: &str| {
            format!(r#"{{"username":"p","password":"p","token":"t","tokenTime":0,"privateKey":"{k}","publicKey":"q"}}"#)
        };
        let wind =
            |k: &str, psk: &str| format!(r#"{{"privateKey":"{k}","address":["10.64.0.1/32"],"presharedKey":"{psk}"}}"#);
        let express = |u: &str| format!(r#"{{"username":"{u}","password":"{u}"}}"#);
        let own = |k: &str, psk: Option<&str>| {
            let mut a = key_provider::Account::new(k, vec!["10.64.0.1/32".into()], vec![], 51820, 1420);
            a.preshared_key = psk.map(String::from);
            serde_json::to_string(&a).unwrap()
        };
        let cases = [
            ("nord", wg(A, None), nord(A, ""), vec![nord(B, ""), "blob".into()]),
            ("nord", ovpn("svc", "svc"), nord(A, "svc"), vec![nord(A, "other"), nord(A, "")]),
            ("expressvpn", ovpn("ev", "ev"), express("ev"), vec![express("other")]),
            ("mullvad", wg(A, None), mullvad(A), vec![mullvad(B)]),
            ("ivpn", wg(A, None), ivpn(A), vec![ivpn(B)]),
            ("pia", wg(A, None), pia(A), vec![pia(B)]),
            ("windscribe", wg(A, Some("psk")), wind(A, "psk"), vec![wind(B, "psk"), wind(A, "other")]),
            ("airvpn", wg(A, Some("psk")), own(A, Some("psk")), vec![own(B, Some("psk")), own(A, None)]),
            ("proton", wg(A, None), own(A, None), vec![own(B, None)]),
            ("surfshark", wg(A, None), own(A, None), vec![own(B, None)]),
        ];
        for (provider, link, mine, others) in cases {
            assert!(owns(provider, &mine, &link), "{provider}");
            for other in others {
                assert!(!owns(provider, &other, &link), "{provider}: {other}");
            }
        }
        assert!(!owns("airvpn", &own(A, None), &ovpn("", "")));
        // As the store reads them.
        let dir = tempfile::tempdir().unwrap();
        let s = store(dir.path());
        assert!(s.account("mullvad", Some(&mullvad(A))));
        let write = |tag: Option<&str>| {
            let mut record = serde_json::to_value(wg(A, None)).unwrap();
            if let Some(t) = tag {
                record[OWNER] = t.into();
            }
            let all = serde_json::json!({"mullvad|se": record, "mullvad|no": {"type": "?"}, "nord|NL": wg(A, None)});
            assert!(s.seal("links.bin", &all.to_string()));
            usable(dir.path())
        };
        assert_eq!(vec!["mullvad|se"], write(None));
        assert_eq!(vec!["mullvad|se"], write(Some(&fingerprint("mullvad", &mullvad(A)))));
        assert!(write(Some(&fingerprint("mullvad", &mullvad(B)))).is_empty());
        assert!(write(Some("not-a-fingerprint")).is_empty());
    }

    #[test]
    fn catalog_date_retries_after_failed_write() {
        let dir = tempfile::tempdir().unwrap();
        let s = store(dir.path());
        let target = dir.path().join("catalog-dates.json");
        fs::create_dir(&target).unwrap();
        fs::write(target.join("block"), "x").unwrap();
        s.catalog_date("provider", 123);
        assert!(s.catalog_dates.borrow().is_empty());
        fs::remove_dir_all(&target).unwrap();
        s.catalog_date("provider", 123);
        assert_eq!(Some(&123), s.catalog_dates.borrow().get("provider"));
        assert_eq!(Some(&123), store(dir.path()).catalog_dates.borrow().get("provider"));
    }

    /// A list saved a day ago or more is read again, and so is one dated in the future (the clock was wrong).
    #[test]
    fn countries_are_fresh_for_a_day() {
        let dir = tempfile::tempdir().unwrap();
        let s = store(dir.path());
        assert!(!s.countries_fresh("nord"));
        assert!(s.set_countries("nord", &[]) && s.countries_fresh("nord"));
        let (file, now) = (dir.path().join("countries-nord.json"), std::time::SystemTime::now());
        let hour = std::time::Duration::from_secs(3_600);
        for at in [now - 25 * hour, now + hour] {
            fs::File::options().write(true).open(&file).unwrap().set_modified(at).unwrap();
            assert!(!s.countries_fresh("nord"));
        }
    }

    #[test]
    fn sealed_files_round_trip_and_no_temp_file_stays() {
        let dir = tempfile::tempdir().unwrap();
        {
            let s = store(dir.path());
            assert!(s.account("nord", Some("blob-1")));
            assert!(s.update(|s| Setup { default_route: "x".into(), ..s.clone() }));
        }
        let again = store(dir.path());
        assert_eq!(
            vec![("nord".to_string(), "blob-1".to_string())],
            again.current_accounts().into_iter().collect::<Vec<_>>()
        );
        assert_eq!("x", again.current().default_route);
        assert!(fs::read_dir(dir.path()).unwrap().all(|e| !e.unwrap().file_name().to_string_lossy().ends_with(".tmp")));
        let raw = fs::read(dir.path().join("accounts.bin")).unwrap();
        assert!(!raw.windows(6).any(|w| w == b"blob-1")); // sealed, not plain
    }

    /// A tap's edit applies at once and reaches the disk on the writer thread; the newest setup is the one saved.
    #[test]
    fn edits_apply_at_once_and_the_last_one_is_saved() {
        let dir = tempfile::tempdir().unwrap();
        let s = store(dir.path());
        s.edit(|s| Setup { default_route: "a".into(), ..s.clone() });
        assert_eq!("a", s.current().default_route);
        for i in 0..50 {
            s.edit(|s| Setup { default_route: format!("r{i}"), ..s.clone() });
        }
        s.flush();
        assert_eq!("r49", store(dir.path()).current().default_route);
        assert!(!*s.unsaved.borrow());
        // A failed background write says so, as a failed update does, and a later one that works clears it.
        writable(dir.path(), false);
        s.edit(|s| Setup { default_route: "b".into(), ..s.clone() });
        s.flush();
        assert!(*s.unsaved.borrow());
        writable(dir.path(), true);
        s.edit(|s| Setup { default_route: "c".into(), ..s.clone() });
        s.flush();
        assert!(!*s.unsaved.borrow());
        assert_eq!("c", store(dir.path()).current().default_route);
    }

    /// A failed write keeps the change in memory (a new sign-in's device slot lives only there), says so, and retries.
    #[test]
    fn a_failed_save_is_kept_shown_and_retried() {
        let dir = tempfile::tempdir().unwrap();
        let s = store(dir.path());
        assert!(s.account("a", Some("one")));
        // Make the next write fail: the folder refuses new files.
        writable(dir.path(), false);
        assert!(!s.account("b", Some("two")));
        assert!(*s.unsaved.borrow());
        let keys = |s: &Store| s.current_accounts().keys().cloned().collect::<Vec<_>>();
        assert_eq!(vec!["a", "b"], keys(&s));
        // A later setup change that saves doesn't hide the unsaved account.
        writable(dir.path(), true);
        assert!(s.update(|s| Setup { default_route: "y".into(), ..s.clone() }));
        assert!(*s.unsaved.borrow());
        assert!(s.save_again());
        assert!(!*s.unsaved.borrow());
        assert_eq!(vec!["a", "b"], keys(&store(dir.path())));
        // The link cache never fails.
        writable(dir.path(), false);
        s.remember_links(&IndexMap::new(), &IndexMap::new());
        writable(dir.path(), true);
    }

    /// Signing out of everything takes the copies too, an older version's setup among them: they hold accounts and keys.
    #[test]
    fn sign_out_all_removes_copies() {
        let dir = tempfile::tempdir().unwrap();
        let copies =
            ["accounts.bin.bad", "setup.bin.bad", "links.bin.bad", "links.bin", "setup.bin.v0", "setup.bin.v1"];
        for f in copies {
            fs::write(dir.path().join(f), "sealed").unwrap();
        }
        store(dir.path()).sign_out_all();
        for f in copies {
            assert!(!dir.path().join(f).exists(), "{f}");
        }
    }

    /// Saved with [`key`]: the default route "x", signed in to NordVPN.
    fn saved(dir: &Path) {
        let s = store(dir);
        assert!(s.update(|s| Setup { default_route: "x".into(), ..s.clone() }));
        assert!(s.account("nord", Some("blob")));
    }

    fn accounts(s: &Store) -> Vec<(String, String)> {
        s.current_accounts().into_iter().collect()
    }

    fn nord() -> Vec<(String, String)> {
        vec![("nord".into(), "blob".into())]
    }

    fn bytes(dir: &Path) -> [Vec<u8>; 2] {
        [SETUP, ACCOUNTS].map(|f| fs::read(dir.join(f)).unwrap())
    }

    fn sealed(text: &str) -> Vec<u8> {
        let iv: [u8; 12] = rand::random();
        let mut b = iv.to_vec();
        b.extend(Aes256Gcm::new(&key().into()).encrypt(&Nonce::from(iv), text.as_bytes()).unwrap());
        b
    }

    fn no_key<T>() -> Result<T> {
        Err(Error::State("no key".into()))
    }

    /// A key that can't be had once (a keyring still starting) is asked for again: the settings open, nothing is marked.
    #[test]
    fn a_key_that_fails_once_is_asked_again() {
        let dir = tempfile::tempdir().unwrap();
        saved(dir.path());
        let first = AtomicBool::new(true);
        let s = Store::new(
            dir.path(),
            Box::new(move |_| if first.swap(false, Ordering::SeqCst) { no_key() } else { Ok(key()) }),
        );
        assert_eq!(None, *s.unreadable.borrow());
        assert_eq!("x", s.current().default_route);
        assert_eq!(nord(), accounts(&s));
    }

    /// Settings that can't be opened change nothing, in memory or on disk, until they open again.
    #[test]
    fn unreadable_files_change_nothing_until_reopened() {
        let dir = tempfile::tempdir().unwrap();
        saved(dir.path());
        let before = bytes(dir.path());
        let locked = Arc::new(AtomicBool::new(true));
        let l = locked.clone();
        let s = Store::new(dir.path(), Box::new(move |_| if l.load(Ordering::SeqCst) { no_key() } else { Ok(key()) }));
        assert_eq!(Some(Trouble::Key), *s.unreadable.borrow());
        let shown = s.current();
        assert!(!s.update(|s| Setup { default_route: "y".into(), ..s.clone() }));
        s.edit(|s| Setup { default_route: "z".into(), ..s.clone() });
        s.flush();
        assert!(!s.account("other", Some("b")) && !s.save_again());
        s.remember_links(&IndexMap::new(), &IndexMap::new());
        s.sign_out_all();
        assert_eq!(shown, s.current());
        assert!(accounts(&s).is_empty() && !*s.unsaved.borrow());
        assert!(!s.reopen()); // still no key
        assert_eq!(before, bytes(dir.path()));
        assert_eq!(2, fs::read_dir(dir.path()).unwrap().count(), "no other file is made");
        locked.store(false, Ordering::SeqCst);
        assert!(s.reopen());
        assert_eq!(None, *s.unreadable.borrow());
        assert_eq!("x", s.current().default_route);
        assert_eq!(nord(), accounts(&s));
        assert!(s.update(|s| Setup { default_route: "y".into(), ..s.clone() }));
        assert_eq!("y", store(dir.path()).current().default_route);
    }

    /// One file opens, the other is cut short or was sealed with another key: the readable one loads, and still nothing
    /// changes. A file that can't be read at all counts too.
    #[test]
    fn one_corrupt_file_marks_the_store() {
        let dir = tempfile::tempdir().unwrap();
        saved(dir.path());
        fs::write(dir.path().join(ACCOUNTS), [1, 2, 3]).unwrap();
        let s = store(dir.path());
        assert_eq!(Some(Trouble::File(ACCOUNTS)), *s.unreadable.borrow());
        assert_eq!("x", s.current().default_route);
        assert!(!s.update(|s| Setup { default_route: "y".into(), ..s.clone() }));
        assert!(!s.reopen());
        assert_eq!(vec![1, 2, 3], fs::read(dir.path().join(ACCOUNTS)).unwrap());
        assert_eq!("x", store(dir.path()).current().default_route);

        let other = tempfile::tempdir().unwrap();
        saved(other.path());
        let before = bytes(other.path());
        let s = Store::new(other.path(), Box::new(|_| Ok([9; 32])));
        assert_eq!(Some(Trouble::File(SETUP)), *s.unreadable.borrow());
        assert_eq!(before, bytes(other.path()));

        let folder = tempfile::tempdir().unwrap();
        fs::create_dir(folder.path().join(SETUP)).unwrap();
        assert_eq!(Some(Trouble::File(SETUP)), *store(folder.path()).unreadable.borrow());
    }

    /// The keyring gave another key at first: trying again asks for it again, not the one it gave before.
    #[test]
    fn trying_again_asks_for_the_key_again() {
        let dir = tempfile::tempdir().unwrap();
        saved(dir.path());
        let first = AtomicBool::new(true);
        let s = Store::new(
            dir.path(),
            Box::new(move |_| Ok(if first.swap(false, Ordering::SeqCst) { [9; 32] } else { key() })),
        );
        assert_eq!(Some(Trouble::File(SETUP)), *s.unreadable.borrow());
        assert!(s.reopen());
        assert_eq!("x", s.current().default_route);
    }

    /// Start fresh removes settings, sign-ins and every copy; statistics and onboarding stay, and saving works again.
    #[test]
    fn start_fresh_then_saving_works() {
        let dir = tempfile::tempdir().unwrap();
        saved(dir.path());
        fs::write(dir.path().join(SETUP), "garbage").unwrap();
        let gone = ["token.bin", "links.bin", "setup.bin.bad", "setup.bin.v1", "tssuffix", "cache.db"];
        for f in gone.into_iter().chain(["stats.db", "unbraid_ui.properties"]) {
            fs::write(dir.path().join(f), "x").unwrap();
        }
        let s = store(dir.path());
        assert_eq!(Some(Trouble::File(SETUP)), *s.unreadable.borrow());
        assert_eq!(nord(), accounts(&s)); // these opened
        assert!(s.start_fresh());
        assert_eq!(None, *s.unreadable.borrow());
        for f in gone.into_iter().chain([SETUP, ACCOUNTS]) {
            assert!(!dir.path().join(f).exists(), "{f}");
        }
        assert!(dir.path().join("stats.db").exists() && dir.path().join("unbraid_ui.properties").exists());
        assert_eq!(Setup::fresh(), s.current());
        assert!(accounts(&s).is_empty());
        assert!(s.update(|s| Setup { default_route: "new".into(), ..s.clone() }));
        assert!(s.account("nord", Some("b2")));
        let again = store(dir.path());
        assert_eq!("new", again.current().default_route);
        assert_eq!(vec![("nord".to_string(), "b2".to_string())], accounts(&again));
    }

    /// A key that is broken or gone is replaced by Start fresh. Where no new one can be made the page stays, and nothing
    /// read before the reset comes back.
    #[test]
    fn start_fresh_replaces_a_broken_key() {
        let dir = tempfile::tempdir().unwrap();
        saved(dir.path());
        let s = Store::new(dir.path(), Box::new(|ask| if ask == Ask::New { Ok([3; 32]) } else { no_key() }));
        assert_eq!(Some(Trouble::Key), *s.unreadable.borrow());
        assert!(s.start_fresh());
        assert!(s.update(|s| Setup { default_route: "new".into(), ..s.clone() }));
        assert_eq!("new", Store::new(dir.path(), Box::new(|_| Ok([3; 32]))).current().default_route);

        let never = tempfile::tempdir().unwrap();
        saved(never.path());
        fs::write(never.path().join(SETUP), "garbage").unwrap();
        let s = Store::new(never.path(), Box::new(|ask| if ask == Ask::New { no_key() } else { Ok(key()) }));
        assert_eq!(nord(), accounts(&s));
        assert!(!s.start_fresh());
        assert!(s.unreadable.borrow().is_some());
        assert!(s.reopen());
        assert!(accounts(&s).is_empty());
        assert_eq!(Setup::fresh(), s.current());
    }

    /// While a removal is under way (Tailscale's sign-out), no edit can make one of its routes a default.
    #[test]
    fn a_reserved_route_cant_become_a_default() {
        let dir = tempfile::tempdir().unwrap();
        let s = store(dir.path());
        let ts = Route { ts_exit: Some("100.64.0.1".into()), ..Route::new("t", Location::default()) };
        let nl = Route::new("nl", Location::default());
        assert!(s.update(|_| Setup {
            routes: vec![ts, nl],
            default_route: "nl".into(),
            apps: IndexMap::from([("app".into(), "t".into())]),
            ..Setup::default()
        }));
        fn gone(s: &Setup) -> IndexSet<String> {
            s.routes.iter().filter(|r| r.ts_exit.is_some()).map(|r| r.id.clone()).collect()
        }
        let make_default = |id: &'static str| s.update(move |s| Setup { default_route: id.into(), ..s.clone() });
        let hold = s.reserve(gone, "Tailscale").expect("only an app's route: may go");
        let other = s.reserve(gone, "Tailscale").expect("a second removal of the same routes");
        make_default("t"); // from another page or a command, meanwhile
        assert_eq!("nl", s.current().default_route);
        s.update(|s| {
            s.clone().add("Trip", false).editing(Some("Trip"), |p| Profile { default_route: "t".into(), ..p })
        });
        assert_eq!(Vec::<Profile>::new(), s.current().profiles);
        s.update(|s| {
            let mut s = s.clone();
            s.apps.insert("other".into(), "t".into());
            s
        }); // anything else still applies
        assert_eq!("t", s.current().apps["other"]);
        drop(hold);
        make_default("t");
        assert_eq!("nl", s.current().default_route, "the other one still holds them");
        drop(other);
        make_default("t");
        assert_eq!("t", s.current().default_route);
        // Now a default: refused, with nothing held.
        assert_eq!("Tailscale", s.reserve(gone, "Tailscale").err().unwrap().name);
        make_default("nl");
        make_default("t");
        assert_eq!("t", s.current().default_route);
    }

    /// A reset confirmed after the settings opened again deletes nothing.
    #[test]
    fn start_fresh_after_recovery_keeps_the_data() {
        let dir = tempfile::tempdir().unwrap();
        saved(dir.path());
        let good = fs::read(dir.path().join(SETUP)).unwrap();
        fs::write(dir.path().join(SETUP), "garbage").unwrap();
        let s = store(dir.path());
        fs::write(dir.path().join(SETUP), good).unwrap();
        assert!(s.reopen() && s.start_fresh());
        assert_eq!("x", s.current().default_route);
        let again = store(dir.path());
        assert_eq!("x", again.current().default_route);
        assert_eq!(nord(), accounts(&again));
    }

    /// A reset that can't delete the files fails, and the page stays.
    #[test]
    fn start_fresh_fails_while_the_files_stay() {
        let dir = tempfile::tempdir().unwrap();
        saved(dir.path());
        fs::write(dir.path().join(SETUP), "garbage").unwrap();
        let s = store(dir.path());
        writable(dir.path(), false);
        assert!(!s.start_fresh());
        writable(dir.path(), true);
        assert!(s.unreadable.borrow().is_some());
        assert_eq!(b"garbage", &bytes(dir.path())[0][..]);
        assert!(s.start_fresh());
    }

    /// A key may be made only while nothing sealed is there to be orphaned.
    #[test]
    fn no_new_key_beside_sealed_files() {
        let dir = tempfile::tempdir().unwrap();
        let asked = Arc::new(Mutex::new(vec![]));
        let open = |dir: &Path| {
            let a = asked.clone();
            Store::new(
                dir,
                Box::new(move |ask| {
                    a.lock().unwrap().push(ask);
                    Ok(key())
                }),
            )
        };
        assert!(open(dir.path()).update(Setup::clone));
        assert_eq!(vec![Ask::Any], std::mem::take(&mut *asked.lock().unwrap()));
        open(dir.path());
        assert_eq!(vec![Ask::Saved], std::mem::take(&mut *asked.lock().unwrap()));
    }

    /// The preview builds' Nord files move only into a missing accounts file, never over one that can't be opened.
    #[test]
    fn old_nord_files_are_not_migrated_over_an_unreadable_accounts_file() {
        let dir = tempfile::tempdir().unwrap();
        let file = |f: &str| dir.path().join(f);
        fs::write(file("token.bin"), sealed("t")).unwrap();
        fs::write(file("nlk.bin"), sealed("k")).unwrap();
        fs::write(file(ACCOUNTS), "garbage").unwrap();
        let s = store(dir.path());
        assert_eq!(Some(Trouble::File(ACCOUNTS)), *s.unreadable.borrow());
        assert!(accounts(&s).is_empty());
        assert_eq!(b"garbage", &fs::read(file(ACCOUNTS)).unwrap()[..]);
        assert!(file("token.bin").exists() && file("nlk.bin").exists());
        fs::remove_file(file(ACCOUNTS)).unwrap();
        assert!(store(dir.path()).current_accounts().contains_key("nord"));
        assert!(!file("token.bin").exists());
    }

    /// The setup an older version saved opens as it was, and its sealed file stays beside the new one, for going back.
    /// While that copy can't be made nothing is written over it.
    #[test]
    fn older_format_opens_the_same_and_is_kept() {
        let old = r#"{"routes":[{"id":"nl","loc":{"countryId":153,"countryCode":"NL","country":"Netherlands"},"filter":true},{"id":"us","loc":{"provider":"mullvad","countryCode":"US","region":"us-nyc"},"hue":1}],"apps":{"mail":"us"},"version":1,"added":["us"]}"#;
        let dir = tempfile::tempdir().unwrap();
        let (setup, copy) = (dir.path().join(SETUP), dir.path().join("setup.bin.v1"));
        fs::write(&setup, sealed(old)).unwrap();
        let was = fs::read(&setup).unwrap();
        writable(dir.path(), false);
        let s = store(dir.path());
        assert_eq!(None, *s.unreadable.borrow());
        // Only the tailnet's DNS rules are off, which that version didn't know.
        let mut as_read: Setup = serde_json::from_str(old).unwrap();
        as_read.prefs.tailnet_dns = false;
        assert_eq!(Setup { version: VERSION, ..as_read }, s.current());
        assert!(!s.update(|s| Setup { default_route: "us".into(), ..s.clone() }));
        assert!(*s.unsaved.borrow() && !copy.exists());
        assert_eq!(was, fs::read(&setup).unwrap());
        // The copy alone fails: a folder stands in its place.
        writable(dir.path(), true);
        fs::create_dir(&copy).unwrap();
        assert!(!s.save_again());
        assert_eq!(was, fs::read(&setup).unwrap());
        fs::remove_dir(&copy).unwrap();
        assert!(s.save_again());
        assert_eq!(was, fs::read(&copy).unwrap());
        assert_ne!(was, fs::read(&setup).unwrap());
        assert_eq!("us", store(dir.path()).current().default_route);
        // The new format's own starts leave the copy alone; an older setup put back replaces it when it is next opened.
        assert_eq!(was, fs::read(&copy).unwrap());
        let later = sealed(&old.replace("us-nyc", "us-lax"));
        fs::write(&setup, &later).unwrap();
        store(dir.path());
        assert_eq!(later, fs::read(&copy).unwrap());
        assert_eq!(later, fs::read(&setup).unwrap()); // a start alone writes nothing over it
        // Damaged later on, the setup from before the update opens in its place.
        fs::write(&setup, "garbage").unwrap();
        let s = store(dir.path());
        assert_eq!(
            (Some(Trouble::File(SETUP)), Some("setup.bin.v1".into())),
            (*s.unreadable.borrow(), s.older_setup())
        );
        fs::copy(&copy, &setup).unwrap();
        assert!(s.reopen() && s.current().routes.len() == 2);
    }

    /// NetBird's settings take the newer format, and a setup without any goes back to the one earlier versions open. A
    /// filter server reached through it is remembered until the server or NetBird's switch changes.
    #[test]
    fn only_netbird_is_saved_in_the_newer_format() {
        use crate::model::{Filter, OWN};
        let dir = tempfile::tempdir().unwrap();
        let ip = "192.168.77.53";
        let filter = |ip: &str| Filter { id: Some(OWN.into()), value: ip.into(), routes: true, ..Filter::default() };
        let home = Home {
            netbird: true,
            nb_management_url: Some("https://nb.example.org".into()),
            nb_private_key: Some("key".into()),
            nb_filter: vec![ip.into()],
            ..Home::default()
        };
        let mut with = Setup { version: VERSION, home: home.clone(), ..Setup::default() };
        with.prefs.filter = filter(ip);
        let s = store(dir.path());
        assert!(s.update(|_| with.clone()));
        let s = store(dir.path());
        assert_eq!(None, *s.unreadable.borrow());
        assert_eq!((WITH_NETBIRD, vec![ip.to_string()]), (s.current().version, s.current().home.nb_filter));
        let mut other = with.clone();
        other.prefs.filter = filter("192.168.77.1");
        let off = Setup { home: Home { netbird: false, ..home }, ..with.clone() };
        for changed in [other, off] {
            assert!(s.update(|_| with.clone()) && s.update(|_| changed));
            assert!(s.current().home.nb_filter.is_empty());
        }
        assert!(s.update(|_| Setup { version: VERSION, ..Setup::default() }));
        assert_eq!(VERSION, store(dir.path()).current().version);
    }

    /// The networks NetBird reported open for the account they are of alone, and go with a sign-out.
    #[test]
    fn netbirds_networks_belong_to_an_account() {
        let dir = tempfile::tempdir().unwrap();
        let s = store(dir.path());
        assert!(s.save_nb_map("one", "{\n\"routes\":[\"192.168.77.0/24\"]}"));
        assert!(!String::from_utf8_lossy(&fs::read(dir.path().join(NB_MAP)).unwrap()).contains("192.168"));
        let s = store(dir.path());
        assert_eq!(Some("{\n\"routes\":[\"192.168.77.0/24\"]}"), s.nb_map("one").as_deref());
        assert_eq!(None, s.nb_map("two"));
        s.drop_nb_map();
        assert_eq!(None, s.nb_map("one"));
    }

    /// Settings saved by a newer version, even in a shape this one can't read, are not opened: kept as they are.
    #[test]
    fn newer_format_is_refused_and_kept() {
        for next in [
            format!(r#"{{"routes":[],"defaultRoute":"nl","version":{},"futureField":true}}"#, WITH_NETBIRD + 1),
            format!(r#"{{"routes":{{"nl":1}},"version":{}}}"#, i64::from(i32::MAX) + 1),
        ] {
            let dir = tempfile::tempdir().unwrap();
            fs::write(dir.path().join(SETUP), sealed(&next)).unwrap();
            fs::write(dir.path().join(ACCOUNTS), sealed(r#"{"nord":"blob"}"#)).unwrap();
            let before = bytes(dir.path());
            let s = store(dir.path());
            assert_eq!(Some(Trouble::Newer), *s.unreadable.borrow());
            assert!(!s.update(|s| Setup { default_route: "y".into(), ..s.clone() }));
            s.edit(|s| Setup { default_route: "z".into(), ..s.clone() });
            s.flush();
            assert!(!s.reopen());
            assert_eq!(before, bytes(dir.path()));
            assert_eq!(2, fs::read_dir(dir.path()).unwrap().count());
            assert!(s.start_fresh());
            assert!(!dir.path().join(SETUP).exists());
        }
    }

    /// What the earlier (JVM) app sealed opens here as it was: the setup, the accounts, the link cache, the countries.
    /// The fixture was written by that app's own store with the key 0, 1, …, 31.
    #[test]
    fn opens_what_the_earlier_app_sealed() {
        let dir = tempfile::tempdir().unwrap();
        for e in fs::read_dir(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/store/kotlin")).unwrap() {
            let e = e.unwrap();
            fs::copy(e.path(), dir.path().join(e.file_name())).unwrap();
        }
        let key: [u8; 32] = std::array::from_fn(|i| i as u8);
        let s = Store::new(dir.path(), Box::new(move |_| Ok(key)));
        let setup = s.current();
        assert_eq!("us", setup.default_route);
        assert_eq!(vec!["nl", "us"], setup.routes.iter().map(|r| r.id.as_str()).collect::<Vec<_>>());
        assert_eq!(1, setup.routes[1].hue);
        assert_eq!(Some(&"nl".to_string()), setup.apps.get("firefox"));
        assert_eq!(Some(&crate::model::DIRECT.to_string()), setup.apps.get("code"));
        assert_eq!("Home", setup.profiles[0].name);
        assert_eq!(Some(&"us".to_string()), setup.profiles[0].apps.get("firefox"));
        assert_eq!(VERSION, setup.version);
        assert_eq!(Some(&r#"{"token":"t","key":"k"}"#.to_string()), s.current_accounts().get("nord"));
        // Saved without its account, so only the one whose key is in it gets it.
        assert!(s.last_links(&s.current_accounts()).is_empty());
        let its = IndexMap::from([("nord".to_string(), r#"{"token":"t","key":"priv"}"#.to_string())]);
        match s.last_links(&its).get("nord|nl") {
            Some(Link::Wg { server, peer, ports, .. }) => {
                assert_eq!("nl1", server.name);
                assert_eq!("1.2.3.4:51820", peer.endpoint);
                assert_eq!(vec![51820, 443], *ports);
            }
            other => panic!("not the saved WireGuard link: {other:?}"),
        }
        assert_eq!("Amsterdam", s.countries("nord")[0].cities[0].name);
        assert!(!dir.path().join("setup.bin.bad").exists());
    }

    /// Linux keeps the Tailscale node in the engine: the store only remembers that one is there and how it signed in,
    /// until the engine has forgotten it. An older version's note says no more than that there is one.
    #[test]
    fn the_tailscale_node_is_noted_with_its_sign_in() {
        let dir = tempfile::tempdir().unwrap();
        let s = store(dir.path());
        let noted = || *store(dir.path()).ts_node.borrow();
        assert_eq!(None, noted());
        for how in [SignIn::Asks, SignIn::Listed, SignIn::Key, SignIn::Browser, SignIn::Unknown] {
            s.set_ts_node(Some(how));
            assert_eq!((Some(how), Some(how)), (*s.ts_node.borrow(), noted()));
        }
        assert_eq!("1", fs::read_to_string(dir.path().join(TS_NODE)).unwrap()); // as older versions wrote it
        s.sign_out_all();
        assert!(noted().is_some());
        s.set_ts_node(None);
        assert_eq!((None, None), (*s.ts_node.borrow(), noted()));
    }

    /// The trusted networks belong to the home tunnel they were chosen for: its name or address can change, not its key.
    /// Whatever changes the tunnel, they go in the same save.
    #[test]
    fn trusted_wifi_goes_with_the_home_tunnel() {
        let dir = tempfile::tempdir().unwrap();
        let s = store(dir.path());
        let with = |key: &str, endpoint: &str| Some(WgPeer::new("Home", A, vec![], key, endpoint, vec![]));
        let trusts = || {
            let h = store(dir.path()).current().home;
            (h.pause_on_wifi, h.trusted_wifi.len())
        };
        let set = |wg: Option<WgPeer>| s.update(|x| Setup { home: Home { wg, ..x.home.clone() }, ..x.clone() });
        assert!(set(with("one", "h:1")));
        s.update(|x| {
            let home = Home { pause_on_wifi: true, trusted_wifi: vec!["My house".into()], ..x.home.clone() };
            Setup { home, ..x.clone() }
        });
        assert_eq!((true, 1), trusts());
        assert!(set(with("one", "h:2")));
        assert_eq!((true, 1), trusts());
        assert!(set(with("two", "h:2")));
        assert_eq!((false, 0), trusts());
        s.update(|x| Setup { home: Home { pause_on_wifi: true, ..x.home.clone() }, ..x.clone() });
        assert_eq!((true, 0), trusts());
        assert!(set(None));
        assert_eq!((false, 0), trusts());
    }
}
