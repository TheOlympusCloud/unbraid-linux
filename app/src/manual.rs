//! Imported servers: WireGuard and OpenVPN files, Shadowsocks links, and the engine's endpoints for them.
//!
//! Manually configured servers: OpenVPN (.ovpn) and Shadowsocks (ss:// links) → sing-box JSON. Input that can't be
//! used fails with [`Error::Invalid`] and a readable reason.

use crate::error::{Error, Result};
use crate::model::{OvpnProfile, SsProfile, eq_ignore_case, take_graphemes};
use base64::Engine;
use base64::alphabet::URL_SAFE;
use base64::engine::{DecodePaddingMode, GeneralPurpose, GeneralPurposeConfig};
use indexmap::IndexMap;
use regex::Regex;
use serde_json::{Map, Value, json};
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::sync::LazyLock;
use unicode_segmentation::UnicodeSegmentation;

/// Fails with [`Error::Invalid`] and the formatted reason unless `ok`.
macro_rules! require {
    ($ok:expr, $($why:tt)+) => {
        if !$ok {
            return Err($crate::error::Error::Invalid(format!($($why)+)));
        }
    };
}
pub(crate) use require;

pub(crate) fn invalid(why: impl Into<String>) -> Error {
    Error::Invalid(why.into())
}

/// A text's length as the size limits count it: in UTF-16 units.
pub(crate) fn length(s: &str) -> usize {
    s.encode_utf16().count()
}

/// Whether `c` could disguise a name or break it over two lines: a control or text-direction character.
fn disguises(c: char) -> bool {
    c.is_control()
        || matches!(c, '\u{200E}' | '\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}' | '\u{061C}' | '\u{2028}' | '\u{2029}')
}

/// `raw` without the characters that [`disguises`] names, trimmed.
fn plain(raw: &str) -> String {
    raw.chars().filter(|c| !disguises(*c)).collect::<String>().trim().into()
}

/// A name typed or read from a file, cleaned and cut to at most `max` characters people see, never inside one.
pub fn clean_name(raw: &str, max: usize) -> String {
    take_graphemes(&plain(raw), max).trim_end().into()
}

/// `name` cut to at most `max` UTF-16 units, the measure a saved Shadowsocks name is held to ([`length`]), never inside
/// a character people see.
fn fit_name(name: &str, max: usize) -> &str {
    let mut used = 0;
    let end = name.grapheme_indices(true).find(|(_, g)| {
        used += length(g);
        used > max
    });
    end.map_or(name, |(i, _)| &name[..i])
}

static LINE_BREAK: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\r\n|\n|\r").unwrap());

/// The lines of `s`, broken at "\r\n", "\n" or "\r"; a text that ends with a line break ends with an empty line.
pub(crate) fn lines(s: &str) -> impl Iterator<Item = &str> {
    LINE_BREAK.split(s)
}

const MAX_OVPN: usize = 256 * 1024;
const DEFAULT_CIPHERS: [&str; 3] = ["AES-256-GCM", "AES-128-GCM", "CHACHA20-POLY1305"];
static CIPHERS: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^(?:AES-(128|192|256)-(CBC|GCM)|CHACHA20-POLY1305|(CAMELLIA|ARIA)-(128|192|256)-CBC)$").unwrap()
});
const DIGESTS: &[&str] = &["SHA1", "SHA224", "SHA256", "SHA384", "SHA512"];
static PEM_MARK: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"-----(BEGIN|END) ([A-Za-z0-9 ]+)-----").unwrap());
const TLS_VERSIONS: &[&str] = &["1.0", "1.1", "1.2", "1.3"];
const PROFILES: &[&str] = &["legacy", "preferred", "insecure", "suiteb"];
const MAX_SS_LINK: usize = 8 * 1024;
const MAX_SS_USERINFO: usize = 1024;
const MAX_SS_NAME: usize = 128;
const MAX_HOST: usize = 253;

/// The TLS 1.2 suites sing-openvpn's `tls.cipher` accepts, by OpenSSL and by IANA name.
const TLS_CIPHERS: &str = concat!(
    "RC4-SHA DES-CBC3-SHA AES128-SHA AES256-SHA AES128-SHA256 AES128-GCM-SHA256 AES256-GCM-SHA384 ",
    "ECDHE-ECDSA-AES128-SHA ECDHE-ECDSA-AES256-SHA ECDHE-ECDSA-RC4-SHA ECDHE-RSA-RC4-SHA ECDHE-RSA-DES-CBC3-SHA ",
    "ECDHE-RSA-AES128-SHA ECDHE-RSA-AES256-SHA ECDHE-ECDSA-AES128-SHA256 ECDHE-RSA-AES128-SHA256 ",
    "ECDHE-ECDSA-AES128-GCM-SHA256 ECDHE-RSA-AES128-GCM-SHA256 ECDHE-ECDSA-AES256-GCM-SHA384 ECDHE-RSA-AES256-GCM-SHA384 ",
    "ECDHE-ECDSA-CHACHA20-POLY1305 ECDHE-RSA-CHACHA20-POLY1305 ",
    "TLS_RSA_WITH_RC4_128_SHA TLS_RSA_WITH_3DES_EDE_CBC_SHA TLS_RSA_WITH_AES_128_CBC_SHA TLS_RSA_WITH_AES_256_CBC_SHA ",
    "TLS_RSA_WITH_AES_128_CBC_SHA256 TLS_RSA_WITH_AES_128_GCM_SHA256 TLS_RSA_WITH_AES_256_GCM_SHA384 ",
    "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA TLS_ECDHE_ECDSA_WITH_RC4_128_SHA ",
    "TLS_ECDHE_RSA_WITH_RC4_128_SHA TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA ",
    "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256 TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256 ",
    "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256 TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256 TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384 ",
    "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384 TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256 TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256",
);

#[rustfmt::skip]
const USED: &[&str] = &[
    "client", "tls-client", "pull", "remote", "remote-random", "port", "rport", "proto", "dev", "dev-type", "ca", "cert", "key",
    "tls-auth", "tls-crypt", "tls-crypt-v2", "key-direction", "auth-user-pass", "auth-retry", "cipher", "data-ciphers", "ncp-ciphers",
    "data-ciphers-fallback", "ncp-disable", "auth", "remote-cert-tls", "remote-cert-eku", "remote-cert-ku", "ns-cert-type", "x509-username-field",
    "verify-x509-name", "tls-version-min", "tls-version-max", "tls-cert-profile", "comp-lzo", "compress", "allow-compression",
    "mssfix", "fragment", "tun-mtu", "reneg-sec", "reneg-bytes", "reneg-pkts", "ping", "ping-restart", "keepalive", "tls-timeout",
    "hand-window", "explicit-exit-notify", "replay-window", "peer-fingerprint", "key-method", "tls-cipher", "pull-filter", "compat-mode",
    "dhcp-option", "dns", "route-nopull",
];

/// Directives that only affect the host OS, routing, logging or scripts; sing-box decides routing itself, scripts never run.
#[rustfmt::skip]
const IGNORED: &[&str] = &[
    "nobind", "persist-key", "persist-tun", "persist-local-ip", "persist-remote-ip", "resolv-retry", "verb", "mute", "mute-replay-warnings",
    "connect-retry", "connect-retry-max", "connect-timeout", "server-poll-timeout", "auth-nocache", "fast-io", "float", "sndbuf", "rcvbuf",
    "socket-flags", "tcp-nodelay", "tcp-queue-limit", "txqueuelen", "user", "group", "daemon", "log", "log-append", "syslog", "status",
    "suppress-timestamps", "script-security", "up", "down", "up-restart", "down-pre", "route-up", "route-pre-down", "ipchange", "setenv",
    "setenv-safe", "route", "route-ipv6", "route-gateway", "route-metric", "route-delay", "route-method", "route-noexec",
    "redirect-gateway", "redirect-private", "block-outside-dns", "dhcp-renew", "dhcp-release", "register-dns",
    "ifconfig-noexec", "ifconfig-nowarn", "push-peer-info", "disable-occ", "ignore-unknown-option", "remote-random-hostname",
    "tls-exit", "ping-exit", "ping-timer-rem", "inactive", "lport", "local", "bind", "topology",
    "tun-ipv6", "mlock", "mtu-disc", "mtu-test", "link-mtu", "tun-mtu-extra", "dev-node", "ip-win32", "win-sys", "keysize",
    "opt-verify", "allow-pull-fqdn", "tran-window", "auth-token", "show-ciphers",
];

const REJECTED: &[(&str, &str)] = &[
    ("pkcs12", "PKCS#12 bundles aren't supported; use a .ovpn with inline <ca>, <cert> and <key> blocks"),
    ("secret", "Static-key (secret) profiles aren't supported"),
    ("mode", "Only client profiles are supported"),
    ("tls-server", "Only client profiles are supported"),
    ("server", "Only client profiles are supported"),
    ("http-proxy", "OpenVPN over an HTTP proxy isn't supported"),
    ("socks-proxy", "OpenVPN over a SOCKS proxy isn't supported"),
    ("plugin", "OpenVPN plugins aren't supported"),
    ("crl-verify", "crl-verify isn't supported"),
    ("static-challenge", "Interactive (2FA) logins aren't supported"),
    ("auth-user-pass-verify", "Only client profiles are supported"),
    ("ifconfig", "Static tunnel addresses aren't supported"),
    ("connection", "<connection> blocks aren't supported"),
    ("askpass", "Encrypted private keys aren't supported"),
    ("capath", "capath isn't supported; embed the CA in a <ca> block"),
    ("cryptoapicert", "Windows certificate store isn't supported"),
    ("management", "Management interface isn't supported"),
    (
        "tls-ciphersuites",
        "tls-ciphersuites (a TLS 1.3 cipher restriction) can't be enforced; remove it from the profile",
    ),
];

fn rejected(k: &str) -> Option<&'static str> {
    REJECTED.iter().find(|(name, _)| *name == k).map(|(_, why)| *why)
}

const BLOCKS: &[&str] = &[
    "ca",
    "cert",
    "key",
    "tls-auth",
    "tls-crypt",
    "tls-crypt-v2",
    "dh",
    "extra-certs",
    "auth-user-pass",
    "peer-fingerprint",
];

const PULL_ACTIONS: &[&str] = &["accept", "ignore", "reject"];
const SERVER_EKU: &[&str] = &["serverauth", "tls web server authentication", "1.3.6.1.5.5.7.3.1"];
const CLIENT_EKU: &[&str] = &["clientauth", "tls web client authentication", "1.3.6.1.5.5.7.3.2"];

static COMPAT: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})$").unwrap());
static FINGERPRINT: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^[0-9a-f]{64}$").unwrap());
static KU: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^(0x)?[0-9a-fA-F]+$").unwrap());

/// `seq` keeps every directive in file order, for options where a later one overrides an earlier one of another name;
/// `line` the line each directive, or block as "<name>", first appears on.
#[derive(Default)]
struct Cfg {
    d: IndexMap<String, Vec<Vec<String>>>,
    blocks: IndexMap<String, String>,
    seq: Vec<(String, Vec<String>)>,
    line: HashMap<String, usize>,
}

impl Cfg {
    fn has(&self, k: &str) -> bool {
        self.d.contains_key(k)
    }
    fn arg(&self, k: &str) -> Option<&str> {
        self.arg_at(k, 0)
    }
    fn arg_at(&self, k: &str, i: usize) -> Option<&str> {
        self.d.get(k)?.last()?.get(i).map(String::as_str)
    }
    /// The last of every `k` directive, all names together.
    fn last(&self, k: &[&str]) -> Option<&(String, Vec<String>)> {
        self.seq.iter().rev().find(|(name, _)| k.contains(&name.as_str()))
    }
    /// Where an unsupported line is, by its number: the line itself is never quoted, since a stray line of a key or a
    /// password can look just like an option name.
    fn at(&self, name: &str) -> String {
        self.line.get(name).map(|n| format!(" at line {n}")).unwrap_or_default()
    }
    fn all(&self, k: &str) -> impl Iterator<Item = &Vec<String>> {
        self.d.get(k).into_iter().flatten()
    }
    fn problem(&self) -> Option<&'static str> {
        (self.arg_at("fragment", 1) == Some("mtu")).then_some("The mtu option on a fragment line isn't supported.")
    }
}

fn tokens(line: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut quote: Option<char> = None;
    let mut active = false;
    let mut chars = line.chars();
    while let Some(c) = chars.next() {
        if let Some(q) = quote {
            if c == q {
                quote = None;
            } else if c == '\\' {
                cur.push(chars.next().unwrap_or(c));
            } else {
                cur.push(c);
            }
        } else if c == '"' || c == '\'' {
            quote = Some(c);
            active = true;
        } else if c.is_whitespace() {
            if active {
                out.push(std::mem::take(&mut cur));
                active = false;
            }
        } else if !active && (c == '#' || c == ';') {
            return out;
        } else if c == '\\' {
            cur.push(chars.next().unwrap_or(c));
            active = true;
        } else {
            cur.push(c);
            active = true;
        }
    }
    if active {
        out.push(cur);
    }
    out
}

fn read(text: &str) -> Result<Cfg> {
    let mut c = Cfg::default();
    let mut open: Option<String> = None;
    let mut opened = 0;
    let mut buf = String::new();
    for (n, raw) in lines(text.strip_prefix('\u{FEFF}').unwrap_or(text)).enumerate() {
        let line = raw.trim();
        if let Some(o) = &open {
            if line == format!("</{o}>") {
                c.blocks.insert(o.clone(), std::mem::take(&mut buf));
                open = None;
            } else {
                buf.push_str(if o == "auth-user-pass" { raw } else { line });
                buf.push('\n');
            }
            continue;
        }
        let t = tokens(line);
        if t.is_empty() {
            continue;
        }
        if t.len() == 1 && t[0].starts_with('<') && t[0].ends_with('>') && !t[0].starts_with("</") {
            open = Some(t[0][1..t[0].len() - 1].to_string());
            opened = n + 1;
            c.line.entry(t[0].clone()).or_insert(opened);
            continue;
        }
        let name = t[0].strip_prefix("--").unwrap_or(&t[0]).to_string();
        let args = t[1..].to_vec();
        c.line.entry(name.clone()).or_insert(n + 1);
        c.d.entry(name.clone()).or_default().push(args.clone());
        c.seq.push((name, args));
    }
    require!(open.is_none(), "Unterminated block at line {opened}");
    Ok(c)
}

/// The PEM sections of `block`, each from its BEGIN line to the first END line of the same label, none overlapping. The
/// END lines are found once and each BEGIN only moves forward through them, so a hostile block of thousands of BEGIN
/// lines that never close costs no more than an ordinary one.
pub(crate) fn pem_sections(block: &str) -> Vec<&str> {
    let mut begins = Vec::new();
    let mut ends: HashMap<&str, VecDeque<regex::Match>> = HashMap::new();
    let mut at = 0;
    while let Some(c) = PEM_MARK.captures_at(block, at) {
        let (mark, label) = (c.get(0).unwrap(), c.get(2).unwrap().as_str());
        if &c[1] == "END" {
            ends.entry(label).or_default().push_back(mark);
        } else {
            begins.push((mark, label));
        }
        // Two markers may share their dashes.
        at = mark.end() - 5;
    }
    let mut found = Vec::new();
    let mut done = 0;
    for (begin, label) in begins {
        let Some(ends) = ends.get_mut(label).filter(|_| begin.start() >= done) else { continue };
        while ends.front().is_some_and(|e| e.start() < begin.end()) {
            ends.pop_front();
        }
        if let Some(end) = ends.front() {
            done = end.end();
            found.push(&block[begin.start()..done]);
        }
    }
    found
}

fn pems(name: &str, block: &str) -> Result<String> {
    require!(!block.contains("ENCRYPTED") && !block.contains("Proc-Type"), "Encrypted private keys aren't supported");
    let found: Vec<String> =
        pem_sections(block).into_iter().map(|p| lines(p).map(str::trim).collect::<Vec<_>>().join("\n")).collect();
    require!(!found.is_empty(), "The <{name}> block is empty or malformed");
    Ok(found.join("\n"))
}

fn network(s: &str) -> Result<String> {
    let n = s.to_lowercase();
    let n = n.strip_suffix("-client").unwrap_or(&n);
    require!(["udp", "udp4", "udp6", "tcp", "tcp4", "tcp6"].contains(&n), "Unsupported protocol (use udp or tcp)");
    Ok(n.to_string())
}

fn seconds(k: &str, v: &str) -> Result<String> {
    match v.parse::<i32>() {
        Ok(n) if n >= 0 => Ok(format!("{n}s")),
        _ => Err(invalid(format!("Invalid {k} value"))),
    }
}

fn ciphers(k: &str, v: &str) -> Result<Vec<String>> {
    v.to_uppercase()
        .split(':')
        .filter(|c| !c.is_empty())
        .map(|c| {
            require!(
                CIPHERS.is_match(c),
                "Unsupported cipher in {k} (use AES-GCM, ChaCha20 or an AES/Camellia/ARIA CBC cipher)"
            );
            Ok(c.to_string())
        })
        .collect()
}

fn put(o: &mut Map<String, Value>, k: &str, v: impl Into<Value>) {
    o.insert(k.to_string(), v.into());
}

/// Validates a .ovpn and keeps it with its login.
pub fn parse_ovpn(text: &str, name: &str, username: &str, password: &str) -> Result<OvpnProfile> {
    let p =
        OvpnProfile { name: name.into(), config: text.into(), username: username.into(), password: password.into() };
    build("check", &p, true)?;
    Ok(p)
}

/// What to say of a saved `p` that an import would refuse now: its fragment line has an mtu option, which the engine
/// leaves out. It connects as before.
pub fn ovpn_note(p: &OvpnProfile) -> Option<&'static str> {
    ovpn_problem(p).map(|_| "The mtu option on its fragment line isn't supported and does nothing.")
}

/// Why `p` can't be imported although one saved by an older version still connects: the engine takes a fragment line's
/// size only, without its mtu option.
fn ovpn_problem(p: &OvpnProfile) -> Option<&'static str> {
    read(&p.config).ok()?.problem()
}

const RISK: &str = " Someone between you and this server may be able to read or change your traffic. Import it only if the server can't be updated.";

/// What weakens `p`'s encryption, or none. Old servers can need it, so the user is warned and may import anyway.
pub fn ovpn_weakness(p: &OvpnProfile) -> Result<Option<String>> {
    let c = read(&p.config)?;
    let issues: Vec<&str> = [
        ("allows TLS 1.0 or 1.1", matches!(c.arg("tls-version-min"), Some("1.0" | "1.1"))),
        (
            "allows the broken RC4 or 3DES ciphers",
            c.arg("tls-cipher").unwrap_or("").split(':').any(|s| s.contains("RC4") || s.contains("3DES") || s.contains("DES-CBC3")),
        ),
        ("accepts weak server certificates (tls-cert-profile insecure)", c.arg("tls-cert-profile") == Some("insecure")),
        ("doesn't check that it reaches the right server (no remote-cert-tls server, verify-x509-name or peer-fingerprint)", !checks_server(&c)),
    ]
    .into_iter()
    .filter_map(|(issue, applies)| applies.then_some(issue))
    .collect();
    Ok((!issues.is_empty()).then(|| format!("This config {}.{RISK}", issues.join(", "))))
}

/// Whether the server's certificate must be a server's (by its key usage, the last of remote-cert-tls and
/// remote-cert-eku deciding) or this one by name or fingerprint. The CA alone also signs every customer's certificate.
fn checks_server(c: &Cfg) -> bool {
    let role = c.last(&["remote-cert-eku", "remote-cert-tls"]).is_some_and(|(k, a)| match &a[..] {
        [v] if k == "remote-cert-tls" => v.to_lowercase() == "server",
        [v] => SERVER_EKU.contains(&v.to_lowercase().as_str()),
        _ => false,
    });
    role || c.arg("ns-cert-type") == Some("server")
        || c.arg("verify-x509-name").is_some_and(|v| !v.is_empty())
        || c.all("peer-fingerprint").any(|a| !a.is_empty())
        || c.blocks.get("peer-fingerprint").is_some_and(|b| !b.trim().is_empty())
}

/// Stream ciphers have no integrity check (see [`ovpn_weakness`] for OpenVPN).
pub fn ss_weakness(p: &SsProfile) -> Option<String> {
    if p.method.contains("gcm") || p.method.contains("poly1305") {
        None
    } else {
        Some(format!("{} has no integrity check.{RISK}", p.method))
    }
}

/// A sing-box `openvpn-client` endpoint for `p`.
pub fn ovpn_endpoint(tag: &str, p: &OvpnProfile) -> Result<Map<String, Value>> {
    build(tag, p, false)
}

/// The DNS a profile names itself: the first plain IPv4 server the engine can ask when the tunnel pushes none, and
/// whether what the server pushes is to be ignored when the file names one of its own (`route-nopull`).
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct OvpnDns {
    pub fallback: Option<String>,
    pub no_pull: bool,
}

/// `p`'s own DNS: its numbered `dns server` groups in priority order, then `dhcp-option DNS`.
pub(crate) fn ovpn_dns(p: &OvpnProfile) -> OvpnDns {
    let Ok(c) = read(&p.config) else { return OvpnDns { fallback: None, no_pull: false } };
    let ipv4 = |s: &&str| !s.contains('/') && crate::compiler::ipv4(s).is_some();
    let mut servers: BTreeMap<i32, Vec<&[String]>> = BTreeMap::new();
    for a in c.all("dns") {
        if let [kind, n, rest @ ..] = &a[..]
            && kind == "server"
            && rest.len() >= 2
            && let Ok(n) = n.parse()
        {
            servers.entry(n).or_default().push(rest);
        }
    }
    // Only a group for every name, over plain DNS and without DNSSEC required, can stand in for the pushed one.
    let general = |group: &&Vec<&[String]>| {
        group.iter().all(|a| match (a[0].as_str(), &a[1..]) {
            ("address", _) => true,
            ("transport", [v]) => v == "plain",
            ("dnssec", [v]) => ["no", "optional"].contains(&v.to_lowercase().as_str()),
            _ => false,
        })
    };
    let numbered = servers.values().filter(general).find_map(|group| {
        let addresses = group.iter().filter(|a| a[0] == "address").flat_map(|a| &a[1..]);
        addresses.map(|a| a.strip_suffix(":53").unwrap_or(a)).find(ipv4)
    });
    let option = || c.all("dhcp-option").filter(|a| a.first().is_some_and(|k| k == "DNS")).filter_map(|a| a.get(1));
    let fallback = numbered.or_else(|| option().map(String::as_str).find(ipv4)).map(String::from);
    OvpnDns { fallback, no_pull: c.has("route-nopull") }
}

/// The hosts of a profile's remotes, as parsed (inline blocks never count).
pub fn ovpn_hosts(p: &OvpnProfile) -> Vec<String> {
    let Ok(c) = read(&p.config) else { return vec![] };
    c.all("remote").map(|a| a.first().cloned().unwrap_or_default()).collect()
}

/// Where a profile connects: its remotes plus the default port and protocol, as parsed (inline blocks never count).
pub fn ovpn_servers(p: &OvpnProfile) -> Vec<String> {
    let Ok(c) = read(&p.config) else { return vec![] };
    let mut servers: Vec<String> = c.all("remote").map(|a| a.join(" ")).collect();
    servers.extend(c.last(&["port", "rport"]).and_then(|(_, a)| a.first()).cloned());
    servers.extend(c.arg("proto").map(String::from));
    servers
}

/// Whether all `p` connects to is `ip`, on `port` over `net` ("udp" or "tcp"), its handshake wrapped with `wrap`
/// ("tls-auth", …), as the engine will: a default left unsaid counts, and nothing else can be dialled.
pub fn reaches_only(p: &OvpnProfile, ip: &str, port: i32, net: &str, wrap: &str) -> bool {
    let Ok(o) = ovpn_endpoint("check", p) else { return false };
    o.get("server").and_then(Value::as_str) == Some(ip)
        && o["server_port"] == port
        && o["network"].as_str().is_some_and(|n| n.starts_with(net))
        && o["tls"]["control_wrap"]["type"] == wrap.replace('-', "_")
}

/// The login to use: what was typed wins; otherwise the profile's inline `<auth-user-pass>` block (username line, password line).
fn login(p: &OvpnProfile, inline: Option<&str>) -> (String, String) {
    let Some(inline) = inline.filter(|_| p.username.trim().is_empty() && p.password.is_empty()) else {
        return (p.username.clone(), p.password.clone());
    };
    let l: Vec<&str> = lines(inline).filter(|l| !l.trim().is_empty()).collect();
    if l.len() >= 2 { (l[0].trim().to_string(), l[1].to_string()) } else { (String::new(), String::new()) }
}

/// `importing`: refuses what a file must not bring in any more. A saved profile that has it goes on connecting.
fn build(tag: &str, p: &OvpnProfile, importing: bool) -> Result<Map<String, Value>> {
    require!(length(&p.config) <= MAX_OVPN, "That file is too large for an OpenVPN config");
    let c = read(&p.config)?;
    for k in c.d.keys() {
        if let Some(why) = rejected(k) {
            return Err(invalid(why));
        }
        require!(USED.contains(&k.as_str()) || IGNORED.contains(&k.as_str()), "Unsupported OpenVPN option{}", c.at(k));
    }
    for k in c.blocks.keys() {
        if let Some(why) = rejected(k) {
            return Err(invalid(why));
        }
        require!(BLOCKS.contains(&k.as_str()), "Unsupported OpenVPN block{}", c.at(&format!("<{k}>")));
    }
    require!(c.has("client") || (c.has("tls-client") && c.has("pull")), "Not a client profile (no 'client' line)");
    let dev = c.arg("dev");
    let dev_type = c.arg("dev-type");
    require!(
        matches!(dev_type, None | Some("tun")) && dev.map_or(dev_type == Some("tun"), |d| d.starts_with("tun")),
        "Only tun (layer 3) profiles are supported"
    );
    require!(matches!(c.arg("key-method"), None | Some("2")), "Unsupported key-method");

    let default_port = match c.last(&["port", "rport"]).and_then(|(_, a)| a.first()) {
        Some(it) => it.parse::<i32>().map_err(|_| invalid("Invalid port"))?,
        None => 1194,
    };
    let default_net = network(c.arg("proto").unwrap_or("udp"))?;
    let mut remotes = Vec::new();
    for a in c.all("remote") {
        let host = a.first().map_or("", String::as_str);
        require!(!host.trim().is_empty(), "Empty remote host");
        require!(
            !importing || !eq_ignore_case(host, "YOUR_SERVER_IP"),
            "Replace YOUR_SERVER_IP in the file with your NAS address or DDNS name"
        );
        let port = match a.get(1) {
            Some(it) => it.parse::<i32>().map_err(|_| invalid("Invalid remote port"))?,
            None => default_port,
        };
        require!((1..=65535).contains(&port), "Remote port out of range");
        let net = match a.get(2) {
            Some(n) => network(n)?,
            None => default_net.clone(),
        };
        remotes.push((host.to_string(), port, net));
    }
    require!(!remotes.is_empty(), "The profile has no 'remote' server");

    require!(!c.has("ca") || c.blocks.contains_key("ca"), "The CA must be inline (<ca> block), not a file path");
    for k in ["cert", "key", "tls-auth", "tls-crypt", "tls-crypt-v2"] {
        require!(!c.has(k) || c.blocks.contains_key(k), "{k} must be inline (<{k}> block), not a file path");
    }
    let mut fingerprints: Vec<String> = c.all("peer-fingerprint").filter_map(|a| a.first().cloned()).collect();
    fingerprints.extend(
        lines(c.blocks.get("peer-fingerprint").map_or("", String::as_str))
            .map(str::trim)
            .filter(|l| !l.is_empty())
            .map(String::from),
    );
    require!(c.blocks.contains_key("ca") || !fingerprints.is_empty(), "The profile has no <ca> block");
    require!(
        c.blocks.contains_key("cert") == c.blocks.contains_key("key"),
        "The profile needs both <cert> and <key>, or neither"
    );
    let wraps: Vec<&str> =
        ["tls-auth", "tls-crypt", "tls-crypt-v2"].into_iter().filter(|w| c.blocks.contains_key(*w)).collect();
    require!(wraps.len() <= 1, "Use only one of tls-auth, tls-crypt and tls-crypt-v2");

    require!(
        !c.blocks.contains_key("extra-certs") || c.blocks.contains_key("cert"),
        "<extra-certs> needs a <cert> block"
    );

    let needs_login = c.has("auth-user-pass") || c.blocks.contains_key("auth-user-pass");
    let (user, pass) = login(p, c.blocks.get("auth-user-pass").map(String::as_str));
    require!(
        !needs_login || (!user.trim().is_empty() && !pass.is_empty()),
        "This profile needs a username and password"
    );

    let compat = match c.arg("compat-mode") {
        Some(v) => match COMPAT.captures(v) {
            Some(m) => {
                let n = |i: usize| m[i].parse::<i32>().unwrap_or(0);
                n(1) * 10000 + n(2) * 100 + n(3)
            }
            None => return Err(invalid("Invalid compat-mode")),
        },
        None => 0,
    };
    let before24 = (1..20400).contains(&compat);
    let before25 = (1..20500).contains(&compat);
    let single = |k: &str, v: &str| -> Result<String> {
        match &ciphers(k, v)?[..] {
            [one] => Ok(one.clone()),
            _ => Err(invalid(format!("Invalid {k} value"))),
        }
    };
    // OpenVPN stores `cipher` and `data-ciphers-fallback` in one slot, so whichever comes last names the cipher.
    let named = c
        .seq
        .iter()
        .filter(|(k, _)| k == "cipher" || k == "data-ciphers-fallback")
        .map(|(k, a)| single(k, a.first().map_or("", String::as_str)))
        .collect::<Result<Vec<_>>>()?
        .pop();
    let explicit = c.arg("data-ciphers").or(c.arg("ncp-ciphers")).map(|v| ciphers("data-ciphers", v)).transpose()?;
    if let Some(why) = c.problem().filter(|_| importing) {
        return Err(invalid(why));
    }
    let pinned = if c.has("ncp-disable") {
        let cipher = c.arg("cipher").map(|v| single("cipher", v)).transpose()?;
        Some(vec![cipher.ok_or_else(|| invalid("ncp-disable needs a cipher line"))?])
    } else {
        None
    };
    require!(
        !before24 || named.is_some(),
        "compat-mode below 2.4.0 needs a cipher line (the old BF-CBC default isn't supported)"
    );
    // OpenVPN 2.6 negotiates only from data-ciphers; a lone `cipher` is the fallback only for compat-mode < 2.4.0 or data-ciphers-fallback.
    let fallback = match &pinned {
        Some(p) => Some(p[0].clone()),
        None => named.clone().filter(|_| c.has("data-ciphers-fallback") || before24),
    };
    let base = explicit.clone().unwrap_or_else(|| DEFAULT_CIPHERS.map(String::from).to_vec());
    let data_ciphers = match pinned {
        Some(p) => Some(p),
        None => {
            let list = match &named {
                Some(n) if before25 && !base.contains(n) => [base, vec![n.clone()]].concat(),
                _ => base,
            };
            (explicit.is_some() || list != DEFAULT_CIPHERS).then_some(list)
        }
    };
    let tls_cipher = c.arg("tls-cipher");
    require!(
        tls_cipher.is_none_or(|v| v.split(':').all(|s| TLS_CIPHERS.split(' ').any(|t| t == s))),
        "Unsupported tls-cipher (only the TLS 1.2 suites sing-box implements, by OpenSSL or IANA name)"
    );
    let auth = c.arg("auth").map(str::to_uppercase);
    if let Some(a) = &auth {
        require!(DIGESTS.contains(&a.as_str()), "Unsupported auth digest");
    }

    let lzo = if c.has("comp-lzo") {
        let v = c.arg("comp-lzo").unwrap_or("adaptive").to_lowercase();
        require!(["yes", "no", "adaptive", "asym"].contains(&v.as_str()), "Unsupported comp-lzo value");
        Some(v)
    } else {
        None
    };
    let compress = if c.has("compress") {
        let v = c.arg("compress").unwrap_or("stub").to_lowercase();
        require!(["stub", "stub-v2", "lz4", "lz4-v2"].contains(&v.as_str()), "Unsupported compression");
        Some(v)
    } else {
        None
    };
    let compressing =
        lzo.as_deref().is_some_and(|l| l != "no") || compress.as_deref().is_some_and(|v| v.starts_with("lz4"));
    let allow = c.arg("allow-compression");
    if let Some(a) = allow {
        require!(["no", "asym", "yes"].contains(&a), "Invalid allow-compression");
    }
    require!(
        !compressing || allow != Some("no"),
        "allow-compression no conflicts with the compression in this profile"
    );

    let tcp = remotes.iter().any(|(_, _, net)| net.starts_with("tcp"));
    let fragment = c
        .arg("fragment")
        .map(|f| f.parse::<i32>().ok().filter(|n| *n >= 68).ok_or_else(|| invalid("Invalid fragment value")))
        .transpose()?;
    require!(fragment.is_none() || !tcp, "fragment only works over UDP");
    let mtu = c
        .arg("tun-mtu")
        .map(|m| {
            m.parse::<i32>().ok().filter(|n| (576..=9000).contains(n)).ok_or_else(|| invalid("Invalid tun-mtu value"))
        })
        .transpose()?;

    let mut o = Map::new();
    put(&mut o, "type", "openvpn-client");
    put(&mut o, "tag", tag);
    if let [(host, port, net)] = &remotes[..] {
        put(&mut o, "server", host.as_str());
        put(&mut o, "server_port", *port);
        put(&mut o, "network", net.as_str());
    } else {
        put(
            &mut o,
            "servers",
            remotes
                .iter()
                .map(|(host, port, net)| json!({"server": host, "server_port": port, "network": net}))
                .collect::<Vec<_>>(),
        );
        if c.has("remote-random") {
            put(&mut o, "remote_random", true);
        }
    }
    if needs_login {
        put(&mut o, "username", user);
        put(&mut o, "password", pass);
    }
    if let Some(r) = c.arg("auth-retry") {
        require!(["none", "nointeract", "interact"].contains(&r), "Invalid auth-retry");
        // Nobody can be asked for another login while a connection is being made.
        put(&mut o, "auth_retry", if r == "interact" { "none" } else { r });
    }

    let mut t = Map::new();
    if let Some(a) = c.d.get("verify-x509-name").and_then(|v| v.last()) {
        put(&mut t, "server_name", a.first().ok_or_else(|| invalid("Invalid verify-x509-name"))?.as_str());
        let kind = a.get(1).map_or("subject", String::as_str);
        require!(["subject", "name", "name-prefix"].contains(&kind), "Invalid verify-x509-name type");
        put(&mut t, "server_name_type", kind);
        // The engine compares a name with the certificate's CN only: a profile asking for another field would
        // pass certificates it means to refuse.
        if let Some(f) = c.d.get("x509-username-field").and_then(|v| v.last()) {
            require!(
                kind == "subject" || matches!(&f[..], [one] if eq_ignore_case(one, "CN")),
                "verify-x509-name with this x509-username-field isn't supported: only the certificate's CN can be checked"
            );
        }
    }
    if let Some(b) = c.blocks.get("ca") {
        put(&mut t, "certificate", pems("ca", b)?);
    }
    // A client certificate chain is the leaf followed by its intermediates, which is how <extra-certs> is meant.
    if let Some(b) = c.blocks.get("cert") {
        let mut chain = vec![pems("cert", b)?];
        if let Some(x) = c.blocks.get("extra-certs") {
            chain.push(pems("extra-certs", x)?);
        }
        put(&mut t, "client_certificate", chain.join("\n"));
    }
    if let Some(b) = c.blocks.get("key") {
        put(&mut t, "client_key", pems("key", b)?);
    }
    if !fingerprints.is_empty() {
        let fingerprints = fingerprints
            .iter()
            .map(|f| {
                let v = f.replace(':', "").to_lowercase();
                require!(FINGERPRINT.is_match(&v), "Invalid peer-fingerprint");
                Ok(v)
            })
            .collect::<Result<Vec<_>>>()?;
        put(&mut t, "peer_fingerprint", fingerprints);
    }
    let ku = c.d.get("remote-cert-ku").and_then(|v| v.last());
    if let Some(k) = ku.filter(|k| !k.is_empty()) {
        for v in k {
            require!(KU.is_match(v), "Invalid remote-cert-ku value");
        }
        put(&mut t, "remote_certificate_ku", k.clone());
    }
    // The last of remote-cert-tls / remote-cert-eku sets the EKU; remote-cert-tls and a bare remote-cert-ku also require a KU extension.
    let role = c.last(&["remote-cert-eku", "remote-cert-tls"]);
    if let Some((k, a)) = role {
        let [v] = &a[..] else { return Err(invalid(format!("Invalid {k}"))) };
        let needs_ku = ku.is_some_and(|k| k.is_empty()) || c.has("remote-cert-tls");
        let no_ku = ku.is_none_or(|k| k.is_empty());
        let shorthand = if k == "remote-cert-tls" {
            Some(v.clone())
        } else if SERVER_EKU.contains(&v.to_lowercase().as_str()) {
            (needs_ku && no_ku).then(|| "server".to_string())
        } else if CLIENT_EKU.contains(&v.to_lowercase().as_str()) {
            (needs_ku && no_ku).then(|| "client".to_string())
        } else {
            None
        };
        match shorthand {
            Some(s) => {
                require!(s == "server" || s == "client", "Invalid remote-cert-tls");
                put(&mut t, "remote_certificate_tls", s);
            }
            None if needs_ku && no_ku => {
                return Err(invalid(
                    "This remote-cert-eku can't be combined with remote-cert-tls or a bare remote-cert-ku (which require a key-usage extension); list the key usages (remote-cert-ku a0 88) or drop one",
                ));
            }
            None => put(&mut t, "remote_certificate_eku", v.as_str()),
        }
    }
    // Alone, a bare remote-cert-ku only demands that a key-usage extension exist: no engine field says that.
    if ku.is_some_and(|k| k.is_empty()) && role.is_none() {
        return Err(invalid(
            "A bare remote-cert-ku isn't supported on its own; list the key usages (remote-cert-ku a0 88) or add remote-cert-tls server",
        ));
    }
    if let Some(v) = c.arg("ns-cert-type") {
        require!(v == "server" || v == "client", "Invalid ns-cert-type");
        put(&mut t, "ns_certificate_type", v);
    }
    if let Some(v) = c.arg("tls-version-min") {
        require!(TLS_VERSIONS.contains(&v), "Invalid tls-version-min");
        put(&mut t, "version_min", v);
    }
    if let Some(v) = c.arg("tls-version-max") {
        require!(TLS_VERSIONS.contains(&v), "Invalid tls-version-max");
        put(&mut t, "version_max", v);
    }
    if let Some(v) = tls_cipher {
        put(&mut t, "cipher", v);
    }
    if let Some(v) = c.arg("tls-cert-profile") {
        require!(PROFILES.contains(&v), "Unsupported tls-cert-profile");
        put(&mut t, "certificate_profile", v);
    }
    if let [w] = wraps[..] {
        let mut wrap = Map::new();
        put(&mut wrap, "type", w.replace('-', "_"));
        put(&mut wrap, "key", pems(w, &c.blocks[w])?);
        if w == "tls-auth"
            && let Some(d) = c.arg_at("tls-auth", 1).filter(|d| *d != "[inline]").or(c.arg("key-direction"))
        {
            let direction = match d {
                "0" => "server",
                "1" => "client",
                _ => return Err(invalid("Invalid key-direction")),
            };
            put(&mut wrap, "direction", direction);
        }
        put(&mut t, "control_wrap", wrap);
    }
    put(&mut o, "tls", t);

    if let Some(d) = data_ciphers {
        put(&mut o, "data_ciphers", d);
    }
    if let Some(f) = fallback {
        put(&mut o, "data_ciphers_fallback", f);
    }
    if let Some(a) = auth {
        put(&mut o, "auth", a);
    }
    if let Some(l) = &lzo {
        put(&mut o, "compression_lzo", l.as_str());
    }
    if let Some(v) = &compress {
        put(&mut o, "compression", v.as_str());
    }
    if compressing || matches!(allow, Some("yes" | "asym")) {
        put(&mut o, "allow_compression", "asym");
    }
    if let Some(a) = c.d.get("mssfix").and_then(|v| v.last()) {
        let n = a
            .first()
            .map(|v| v.parse::<i32>().ok().filter(|n| *n >= 0).ok_or_else(|| invalid("Invalid mssfix value")))
            .transpose()?;
        if n == Some(0) {
            put(&mut o, "mss_fix_disabled", true);
        } else if let Some(n) = n {
            put(&mut o, "mss_fix", n);
            if let Some(m) = a.get(1) {
                require!(m == "mtu" || m == "fixed", "Invalid mssfix mode");
                put(&mut o, "mss_fix_mode", m.as_str());
            }
        }
    }
    if let Some(f) = fragment {
        put(&mut o, "fragment", f);
    }
    if let Some(m) = mtu {
        put(&mut o, "mtu", m);
    }
    if let Some(r) = c.arg("reneg-sec") {
        if r.parse::<i32>() == Ok(0) {
            put(&mut o, "renegotiate_disabled", true);
        } else {
            put(&mut o, "renegotiate_interval", seconds("reneg-sec", r)?);
        }
    }
    if let Some(b) = c.arg("reneg-bytes") {
        put(
            &mut o,
            "renegotiate_bytes",
            b.parse::<i64>().ok().filter(|n| *n >= 0).ok_or_else(|| invalid("Invalid reneg-bytes"))?,
        );
    }
    if let Some(b) = c.arg("reneg-pkts") {
        put(
            &mut o,
            "renegotiate_packets",
            b.parse::<i64>().ok().filter(|n| *n >= 0).ok_or_else(|| invalid("Invalid reneg-pkts"))?,
        );
    }
    let ka = c.d.get("keepalive").and_then(|v| v.last());
    if let Some(v) = c.arg("ping").or(ka.and_then(|k| k.first()).map(String::as_str)).filter(|v| *v != "0") {
        put(&mut o, "ping_interval", seconds("ping", v)?);
    }
    if let Some(v) = c.arg("ping-restart").or(ka.and_then(|k| k.get(1)).map(String::as_str)) {
        if v.parse::<i32>() == Ok(0) {
            put(&mut o, "ping_restart_disabled", true);
        } else {
            put(&mut o, "ping_restart", seconds("ping-restart", v)?);
        }
    }
    if let Some(v) = c.arg("tls-timeout") {
        put(&mut o, "tls_timeout", seconds("tls-timeout", v)?);
    }
    if let Some(v) = c.arg("hand-window") {
        put(&mut o, "handshake_window", seconds("hand-window", v)?);
    }
    if c.has("explicit-exit-notify") {
        let n = c.arg("explicit-exit-notify").unwrap_or("1").parse::<i32>().ok().filter(|n| *n >= 0);
        put(&mut o, "explicit_exit_notify", n.ok_or_else(|| invalid("Invalid explicit-exit-notify"))?);
    }
    if let Some(w) = c.arg("replay-window") {
        put(
            &mut o,
            "replay_window",
            w.parse::<i32>()
                .ok()
                .filter(|n| (1..=65536).contains(n))
                .ok_or_else(|| invalid("Invalid replay-window"))?,
        );
        if let Some(v) = c.arg_at("replay-window", 1) {
            put(&mut o, "replay_window_time", seconds("replay-window", v)?);
        }
    }
    if let Some(filters) = c.d.get("pull-filter").filter(|f| !f.is_empty()) {
        let filters = filters
            .iter()
            .map(|a| {
                require!(
                    a.len() == 2 && PULL_ACTIONS.contains(&a[0].as_str()) && !a[1].is_empty(),
                    "Invalid pull-filter: expected accept, ignore or reject and one text"
                );
                Ok(json!({"action": a[0], "text": a[1]}))
            })
            .collect::<Result<Vec<_>>>()?;
        put(&mut o, "pull_filters", filters);
    }
    put(&mut o, "route_no_pull", true);
    Ok(o)
}

#[rustfmt::skip]
const SS_METHODS: &[&str] = &[
    "2022-blake3-aes-128-gcm", "2022-blake3-aes-256-gcm", "2022-blake3-chacha20-poly1305",
    "aes-128-gcm", "aes-192-gcm", "aes-256-gcm", "chacha20-ietf-poly1305", "xchacha20-ietf-poly1305",
    "aes-128-ctr", "aes-192-ctr", "aes-256-ctr", "aes-128-cfb", "aes-192-cfb", "aes-256-cfb", "rc4-md5", "chacha20-ietf", "xchacha20",
];

fn ss_plugin(name: &str) -> Option<&'static str> {
    match name {
        "obfs-local" | "simple-obfs" => Some("obfs-local"),
        "v2ray-plugin" => Some("v2ray-plugin"),
        _ => None,
    }
}

/// `s` with its %-escapes decoded as UTF-8; a `+` stays a `+`.
fn unpercent(s: &str) -> Result<String> {
    let mut out = Vec::with_capacity(s.len());
    let mut i = 0;
    while i < s.len() {
        if s.as_bytes()[i] == b'%' {
            let byte = s.get(i + 1..i + 3).and_then(|h| u8::from_str_radix(h, 16).ok());
            out.push(byte.ok_or_else(|| invalid("The link has a malformed %-escape"))?);
            i += 3;
        } else {
            out.push(s.as_bytes()[i]);
            i += 1;
        }
    }
    Ok(String::from_utf8_lossy(&out).into_owned())
}

/// Base64 of either alphabet, padded or not; bits left over at the end are ignored.
const B64: GeneralPurpose = GeneralPurpose::new(
    &URL_SAFE,
    GeneralPurposeConfig::new()
        .with_decode_padding_mode(DecodePaddingMode::RequireNone)
        .with_decode_allow_trailing_bits(true),
);

fn b64(s: &str) -> Option<String> {
    let bytes = B64.decode(s.replace('+', "-").replace('/', "_").trim_end_matches('=')).ok()?;
    Some(String::from_utf8_lossy(&bytes).into_owned())
}

/// Whether `s` starts with `prefix`, letter case aside.
fn starts_with_ignore_case(s: &str, prefix: &str) -> bool {
    eq_ignore_case(&s.chars().take(prefix.chars().count()).collect::<String>(), prefix)
}

/// Parses a SIP002 (`ss://base64(method:password)@host:port/?plugin=…#name`, or with plain userinfo) or legacy `ss://base64(method:password@host:port)#name` link.
pub fn parse_ss(link: &str, name: &str) -> Result<SsProfile> {
    let p = read_ss(link, name)?;
    ss_mode_problem(&p).map_or(Ok(p), |why| Err(invalid(why)))
}

/// Whether `s` holds a link to a server, which may carry its password: a scheme and "://", unless it is a web address.
pub(crate) fn has_link(s: &str) -> bool {
    let web = |before: &str| {
        let before = before.to_ascii_lowercase();
        before.ends_with("http") || before.ends_with("https")
    };
    s.match_indices("://").any(|(i, _)| !web(&s[..i]))
}

/// [`parse_ss`] without refusing a plugin mode: a server saved by an older version stays readable in a backup.
pub(crate) fn read_ss(link: &str, name: &str) -> Result<SsProfile> {
    require!(length(link) <= MAX_SS_LINK, "That link is too long to be a Shadowsocks key");
    let s = link.trim();
    require!(!starts_with_ignore_case(s, "ssconf://"), "Dynamic ssconf:// keys aren't supported; use the ss:// key");
    require!(starts_with_ignore_case(s, "ss://"), "Not a Shadowsocks link (expected ss://…)");
    let rest = &s[s.char_indices().nth(5).map_or(s.len(), |(i, _)| i)..];
    let tag = plain(&unpercent(rest.split_once('#').map_or("", |(_, t)| t))?);
    require!(!has_link(rest) && !has_link(&tag), "Paste one Shadowsocks link at a time");
    let no_frag = rest.split_once('#').map_or(rest, |(r, _)| r);
    let query = no_frag.split_once('?').map_or("", |(_, q)| q);
    let body = no_frag.split_once('?').map_or(no_frag, |(b, _)| b).trim_end_matches('/');

    let (userinfo, host_port) = match body.rsplit_once('@') {
        Some((userinfo, host_port)) => {
            let userinfo = unpercent(userinfo)?;
            let userinfo = if userinfo.contains(':') {
                userinfo
            } else {
                b64(&userinfo).ok_or_else(|| invalid("Can't decode the link's credentials"))?
            };
            (userinfo, host_port.to_string())
        }
        None => {
            let decoded = b64(&unpercent(body)?).ok_or_else(|| invalid("Can't decode the link"))?;
            let Some((userinfo, host_port)) = decoded.rsplit_once('@') else {
                return Err(invalid("The link has no server address"));
            };
            (userinfo.to_string(), host_port.to_string())
        }
    };
    require!(length(&userinfo) <= MAX_SS_USERINFO, "The link's credentials are too long");
    let Some((method, password)) = userinfo.split_once(':') else {
        return Err(invalid("The link has no method or password"));
    };
    let method = method.to_lowercase();
    require!(SS_METHODS.contains(&method.as_str()), "Unsupported Shadowsocks cipher");
    require!(!password.is_empty(), "The link has an empty password");

    let host = match host_port.strip_prefix('[') {
        Some(bracketed) => bracketed.split_once(']').map_or(bracketed, |(h, _)| h),
        None => host_port.rsplit_once(':').map_or(host_port.as_str(), |(h, _)| h),
    };
    let port = host_port.rsplit_once(':').map_or("", |(_, p)| p).parse::<i32>().ok();
    require!(!host.trim().is_empty(), "The link has no server host");
    // Control and direction characters have no place in a host name and would carry into the name shown for it.
    require!(
        !host.chars().any(|c| c.is_whitespace() || c == '/' || disguises(c)),
        "The link has an invalid server host"
    );
    require!(length(host) <= MAX_HOST, "The link's server host is too long");
    let Some(port) = port.filter(|p| (1..=65535).contains(p)) else {
        return Err(invalid("The link has an invalid port"));
    };

    let mut params = HashMap::new();
    for p in query.split('&').filter(|p| !p.is_empty()) {
        let (k, v) = p.split_once('=').unwrap_or((p, ""));
        let (k, v) = (unpercent(k)?, unpercent(v)?);
        let is = |allowed: &[&str]| allowed.contains(&v.to_lowercase().as_str());
        match k.to_lowercase().as_str() {
            "type" => require!(is(&["", "tcp", "raw"]), "Unsupported Shadowsocks transport type. Use TCP or raw"),
            "security" => require!(is(&["", "none"]), "This Shadowsocks security setting isn't supported"),
            "uot" => {
                require!(is(&["false", "0", "off", "no"]), "UDP over TCP (uot) isn't supported for Shadowsocks links")
            }
            _ => {}
        }
        params.insert(k, v);
    }
    require!(!params.contains_key("prefix"), "Outline connection prefixes aren't supported");
    let spec = params.get("plugin").filter(|s| !s.trim().is_empty());
    let plugin = match spec {
        Some(s) => {
            let n = s.split_once(';').map_or(s.as_str(), |(n, _)| n);
            let known = ss_plugin(n);
            Some(known.ok_or_else(|| invalid("Unsupported Shadowsocks plugin (only obfs-local and v2ray-plugin)"))?)
        }
        None => None,
    };
    // Only the link's own name is shortened, so the link still imports. A long host name can be the server's own name.
    let given = plain(name);
    require!(
        length(&given) <= MAX_SS_NAME || given == host,
        "The server name is too long (at most {MAX_SS_NAME} characters)"
    );
    let label = [given.as_str(), fit_name(&tag, MAX_SS_NAME).trim()].into_iter().find(|l| !l.is_empty());
    let opts = spec.and_then(|s| s.split_once(';')).map(|(_, o)| o).filter(|o| !o.is_empty());
    // v2ray-plugin's cert= names a file on this computer, which the engine would read: only an inline certificate is
    // taken. SIP003 escapes with backslashes; they're dropped first so "c\ert=" can't slip past.
    require!(
        opts.is_none_or(|o| !o
            .replace('\\', "")
            .split(';')
            .any(|it| it.split_once('=').map_or(it, |(k, _)| k).trim() == "cert")),
        "The plugin's cert= option reads a file on this computer; paste the certificate as certRaw= instead"
    );
    Ok(SsProfile {
        name: label.unwrap_or(host).into(),
        server: host.into(),
        port,
        method,
        password: password.into(),
        plugin: plugin.map(String::from),
        plugin_opts: opts.map(String::from),
    })
}

/// Why `p`'s plugin can't run, or none: the engine's v2ray-plugin only has WebSocket. Read as SIP003 has it: the first
/// `mode` counts, and a backslash takes the next character as it is.
pub fn ss_mode_problem(p: &SsProfile) -> Option<&'static str> {
    let opts = p.plugin_opts.as_ref().filter(|_| p.plugin.as_deref() == Some("v2ray-plugin"))?;
    let (mut key, mut part) = (None, String::new());
    let mut chars = opts.chars().chain([';']);
    while let Some(c) = chars.next() {
        match c {
            '\\' => part.extend(chars.next()),
            '=' if key.is_none() => key = Some(std::mem::take(&mut part)),
            ';' => {
                let last = std::mem::take(&mut part);
                let websocket = key.is_some() && last == "websocket";
                if key.take().unwrap_or(last) == "mode" {
                    return (!websocket).then_some("Use WebSocket mode for v2ray-plugin");
                }
            }
            c => part.push(c),
        }
    }
    None
}

/// A sing-box `shadowsocks` outbound for `p`.
pub fn ss_outbound(tag: &str, p: &SsProfile) -> Map<String, Value> {
    let mut o = Map::new();
    put(&mut o, "type", "shadowsocks");
    put(&mut o, "tag", tag);
    put(&mut o, "server", p.server.as_str());
    put(&mut o, "server_port", p.port);
    put(&mut o, "method", p.method.as_str());
    put(&mut o, "password", p.password.as_str());
    if let Some(v) = &p.plugin {
        put(&mut o, "plugin", v.as_str());
    }
    if let Some(v) = &p.plugin_opts {
        put(&mut o, "plugin_opts", v.as_str());
    }
    o
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
    use std::path::Path;
    use std::time::Duration;

    fn fixture(name: &str) -> String {
        std::fs::read_to_string(format!("{}/tests/fixtures/manual/{name}", env!("CARGO_MANIFEST_DIR"))).unwrap()
    }

    /// A value as text: a string as it is, a number or a boolean as JSON writes it.
    fn str(o: &Map<String, Value>, k: &str) -> String {
        match &o[k] {
            Value::String(s) => s.clone(),
            other => other.to_string(),
        }
    }
    fn obj<'a>(o: &'a Map<String, Value>, k: &str) -> &'a Map<String, Value> {
        o[k].as_object().unwrap()
    }
    fn strings(o: &Map<String, Value>, k: &str) -> Vec<String> {
        o[k].as_array().unwrap().iter().map(|v| v.as_str().unwrap().to_string()).collect()
    }

    /// The smallest full sing-box config that routes everything through `tag`; checked with `sing-box check` after the run.
    fn write(file: &str, tag: &str, endpoint: Option<&Map<String, Value>>, outbound: Option<&Map<String, Value>>) {
        let mut cfg = Map::new();
        cfg.insert("log".into(), json!({"level": "info"}));
        if let Some(e) = endpoint {
            cfg.insert("endpoints".into(), json!([e]));
        }
        let mut outbounds = vec![json!({"type": "direct", "tag": "direct"})];
        outbounds.extend(outbound.map(|o| Value::Object(o.clone())));
        cfg.insert("outbounds".into(), Value::Array(outbounds));
        cfg.insert("route".into(), json!({"final": tag}));
        let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("target/manual");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join(format!("{file}.json")), serde_json::to_string_pretty(&cfg).unwrap()).unwrap();
    }

    fn ovpn(file: &str, text: &str) -> Map<String, Value> {
        let p = parse_ovpn(text, file, "u", "p").unwrap();
        assert_eq!(text, p.config);
        let e = ovpn_endpoint(&format!("ovpn-{file}"), &p).unwrap();
        write(file, &format!("ovpn-{file}"), Some(&e), None);
        e
    }

    fn rejects<T: std::fmt::Debug>(why: &str, r: Result<T>) {
        match r {
            Err(Error::Invalid(m)) => {
                assert!(m.to_lowercase().contains(&why.to_lowercase()), "'{m}' should mention '{why}'")
            }
            other => panic!("expected rejection mentioning '{why}', got {other:?}"),
        }
    }

    #[test]
    fn express_vpn() {
        let e = ovpn("expressvpn", &fixture("expressvpn.ovpn"));
        assert_eq!("openvpn-client", str(&e, "type"));
        assert_eq!("usa-new-york-1-ca-version-2.expressnetw.com", str(&e, "server"));
        assert_eq!("1195", str(&e, "server_port"));
        assert_eq!("udp", str(&e, "network"));
        assert_eq!("u", str(&e, "username"));
        assert_eq!("p", str(&e, "password"));
        assert_eq!("SHA512", str(&e, "auth"));
        assert_eq!(None, e.get("data_ciphers"));
        assert_eq!(None, e.get("data_ciphers_fallback"));
        assert_eq!("no", str(&e, "compression_lzo"));
        assert_eq!(None, e.get("allow_compression"));
        assert_eq!("1300", str(&e, "fragment"));
        assert_eq!("1200", str(&e, "mss_fix"));
        assert_eq!("1500", str(&e, "mtu"));
        assert_eq!("true", str(&e, "route_no_pull"));
        let tls = obj(&e, "tls");
        assert_eq!("Server", str(tls, "server_name"));
        assert_eq!("name-prefix", str(tls, "server_name_type"));
        assert_eq!("server", str(tls, "ns_certificate_type"));
        assert!(str(tls, "certificate").starts_with("-----BEGIN CERTIFICATE-----"));
        assert_eq!(None, tls.get("client_certificate"));
        let wrap = obj(tls, "control_wrap");
        assert_eq!("tls_auth", str(wrap, "type"));
        assert_eq!("client", str(wrap, "direction"));
        assert!(str(wrap, "key").starts_with("-----BEGIN OpenVPN Static key V1-----"));
        assert!(!str(wrap, "key").contains('#'));
    }

    #[test]
    fn cyber_ghost() {
        let e = ovpn("cyberghost", &fixture("cyberghost.ovpn"));
        assert_eq!("87-1-nl.cg-dialup.net", str(&e, "server"));
        assert_eq!("443", str(&e, "server_port"));
        assert_eq!(None, e.get("data_ciphers_fallback"));
        assert_eq!(None, e.get("data_ciphers"));
        assert_eq!("SHA256", str(&e, "auth"));
        assert_eq!("5s", str(&e, "ping_interval"));
        assert_eq!("20s", str(&e, "ping_restart"));
        assert_eq!("true", str(&e, "renegotiate_disabled"));
        assert_eq!("2", str(&e, "explicit_exit_notify"));
        assert_eq!("adaptive", str(&e, "compression_lzo"));
        assert_eq!("asym", str(&e, "allow_compression"));
        let tls = obj(&e, "tls");
        assert_eq!("server", str(tls, "remote_certificate_tls"));
        assert!(str(tls, "client_certificate").contains("BEGIN CERTIFICATE"));
        assert!(str(tls, "client_key").contains("BEGIN PRIVATE KEY"));
        let wrap = obj(tls, "control_wrap");
        assert_eq!("tls_crypt", str(wrap, "type"));
        assert_eq!(None, wrap.get("direction"));
    }

    #[test]
    fn self_hosted() {
        let e = ovpn("selfhosted", &fixture("selfhosted.ovpn"));
        assert_eq!(None, e.get("server"));
        let servers: Vec<&Map<String, Value>> =
            e["servers"].as_array().unwrap().iter().map(|s| s.as_object().unwrap()).collect();
        assert_eq!(
            vec!["vpn.example.net", "vpn2.example.net", "203.0.113.10"],
            servers.iter().map(|s| str(s, "server")).collect::<Vec<_>>()
        );
        assert_eq!(vec!["443", "8443", "1194"], servers.iter().map(|s| str(s, "server_port")).collect::<Vec<_>>());
        assert_eq!(vec!["tcp", "tcp", "udp"], servers.iter().map(|s| str(s, "network")).collect::<Vec<_>>());
        assert_eq!("true", str(&e, "remote_random"));
        assert_eq!(vec!["AES-256-GCM", "AES-128-GCM", "CHACHA20-POLY1305"], strings(&e, "data_ciphers"));
        assert_eq!("AES-128-CBC", str(&e, "data_ciphers_fallback"));
        assert_eq!("3600s", str(&e, "renegotiate_interval"));
        assert_eq!("10s", str(&e, "ping_interval"));
        assert_eq!("60s", str(&e, "ping_restart"));
        let tls = obj(&e, "tls");
        assert_eq!("vpn.example.net", str(tls, "server_name"));
        assert_eq!("name", str(tls, "server_name_type"));
        assert_eq!("1.2", str(tls, "version_min"));
        assert_eq!("client", str(obj(tls, "control_wrap"), "direction"));
        assert_eq!(None, e.get("redirect_gateway"));
    }

    #[test]
    fn ovpn_rejections() {
        let ex = fixture("expressvpn.ovpn");
        let with = |extra: &str| format!("{ex}\n{extra}");
        let without = |re: &str| Regex::new(re).unwrap().replace_all(&ex, "").into_owned();
        let parse = |text: &str| parse_ovpn(text, "x", "u", "p");
        rejects("username and password", parse_ovpn(&ex, "x", "", ""));
        rejects("username and password", parse_ovpn(&ex, "x", "u", ""));
        rejects("too large", parse(&(ex.clone() + &"#".repeat(300_000))));
        rejects("no 'remote'", parse(&without("remote [^\\n]+\\n")));
        rejects("client profile", parse(&without("tls-client\\n")));
        rejects("<ca>", parse(&without("(?s)<ca>.*?</ca>\\n")));
        rejects("tun", parse(&ex.replace("dev tun", "dev tap")));
        rejects("cipher", parse(&ex.replace("AES-256-CBC", "BF-CBC")));
        rejects("auth digest", parse(&ex.replace("SHA512", "MD5")));
        rejects("PKCS#12", parse(&with("<pkcs12>\nAAAA\n</pkcs12>")));
        rejects("PKCS#12", parse(&with("pkcs12 client.p12")));
        rejects("inline", parse(&(without("(?s)<ca>.*?</ca>\\n") + "\nca ca.crt")));
        rejects("inline", parse(&with("cert client.crt")));
        rejects(
            "both <cert> and <key>",
            parse(&with("<cert>\n-----BEGIN CERTIFICATE-----\nAA==\n-----END CERTIFICATE-----\n</cert>")),
        );
        rejects("Unsupported compression", parse(&with("compress lzo")));
        rejects("proxy", parse(&with("http-proxy 10.0.0.1 8080")));
        rejects("2FA", parse(&with("static-challenge \"Code\" 1")));
        rejects("fragment only works over UDP", parse(&ex.replace("proto udp", "proto tcp")));
        rejects("Unsupported OpenVPN option at line", parse(&with("frobnicate 1")));
        rejects(
            "Encrypted private key",
            parse(&with(
                "<cert>\n-----BEGIN CERTIFICATE-----\nAA==\n-----END CERTIFICATE-----\n</cert>\n<key>\n-----BEGIN RSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\nAA==\n-----END RSA PRIVATE KEY-----\n</key>",
            )),
        );
        rejects("Unterminated", parse(&with("<ca>\nxx")));
    }

    #[test]
    fn tls_cipher_is_enforced_and_tls13_suites_are_refused() {
        let ex = fixture("expressvpn.ovpn");
        let e = ovpn(
            "tls-cipher",
            &format!("{ex}\ntls-cipher ECDHE-RSA-AES256-GCM-SHA384:TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256"),
        );
        assert_eq!(
            "ECDHE-RSA-AES256-GCM-SHA384:TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256",
            str(obj(&e, "tls"), "cipher")
        );
        assert_eq!(None, obj(&ovpn("no-tls-cipher", &ex), "tls").get("cipher"));
        rejects("tls-cipher", parse_ovpn(&format!("{ex}\ntls-cipher DEFAULT"), "x", "u", "p"));
        rejects(
            "tls-cipher",
            parse_ovpn(&format!("{ex}\ntls-cipher TLS-DHE-RSA-WITH-AES-256-GCM-SHA384"), "x", "u", "p"),
        );
        rejects(
            "tls-ciphersuites",
            parse_ovpn(&format!("{ex}\ntls-ciphersuites TLS_AES_256_GCM_SHA384"), "x", "u", "p"),
        );
    }

    #[test]
    fn ncp_disable_wins_over_an_explicit_cipher_list() {
        let ex = fixture("expressvpn.ovpn");
        let e = ovpn(
            "ncp-disable",
            &format!(
                "{ex}\nncp-disable\ndata-ciphers AES-128-GCM:CHACHA20-POLY1305\ndata-ciphers-fallback AES-128-CBC"
            ),
        );
        assert_eq!(vec!["AES-256-CBC"], strings(&e, "data_ciphers"));
        assert_eq!("AES-256-CBC", str(&e, "data_ciphers_fallback"));
        let gcm =
            ovpn("ncp-disable-gcm", &format!("{}\nncp-disable\nncp-ciphers AES-128-GCM", fixture("cyberghost.ovpn")));
        assert_eq!(vec!["AES-256-GCM"], strings(&gcm, "data_ciphers"));
        assert_eq!("AES-256-GCM", str(&gcm, "data_ciphers_fallback"));
        rejects(
            "ncp-disable needs a cipher",
            parse_ovpn(
                &format!("{}\nncp-disable", Regex::new("cipher AES-256-CBC\\n").unwrap().replace_all(&ex, "")),
                "x",
                "u",
                "p",
            ),
        );
    }

    #[test]
    fn ping_restart_zero_disables_the_restart_timeout() {
        let ex = fixture("expressvpn.ovpn");
        let off = ovpn("ping-restart-0", &format!("{ex}\nping-restart 0"));
        assert_eq!("true", str(&off, "ping_restart_disabled"));
        assert_eq!(None, off.get("ping_restart"));
        let keepalive = ovpn("keepalive-0", &format!("{ex}\nkeepalive 10 0"));
        assert_eq!("true", str(&keepalive, "ping_restart_disabled"));
        assert_eq!("10s", str(&keepalive, "ping_interval"));
        assert_eq!(None, ovpn("ping-restart-default", &ex).get("ping_restart_disabled"));
        assert_eq!(None, ovpn("ping-restart-30", &format!("{ex}\nping-restart 30")).get("ping_restart_disabled"));
    }

    #[test]
    fn ovpn_without_login_needs_none() {
        let text = fixture("cyberghost.ovpn").replace("auth-user-pass\n", "");
        let e = ovpn_endpoint("t", &parse_ovpn(&text, "x", "", "").unwrap()).unwrap();
        assert_eq!(None, e.get("username"));
    }

    #[test]
    fn inline_login_is_used_when_nothing_was_typed() {
        let base = fixture("cyberghost.ovpn");
        let text = base.replace("auth-user-pass\n", "<auth-user-pass>\n  alice \npass word \n</auth-user-pass>\n");
        let e = ovpn_endpoint("t", &parse_ovpn(&text, "x", "", "").unwrap()).unwrap();
        assert_eq!("alice", str(&e, "username"));
        assert_eq!("pass word ", str(&e, "password"));
        write("inline-login", "t", Some(&e), None);
        let typed = ovpn_endpoint("t", &parse_ovpn(&text, "x", "bob", " s p ").unwrap()).unwrap();
        assert_eq!("bob", str(&typed, "username"));
        assert_eq!(" s p ", str(&typed, "password"));
        rejects(
            "username and password",
            parse_ovpn(&base.replace("auth-user-pass\n", "<auth-user-pass>\nalice\n</auth-user-pass>\n"), "x", "", ""),
        );
        rejects("username and password", parse_ovpn(&base, "x", "", ""));
    }

    #[test]
    fn extra_certs_extend_the_client_chain() {
        let base = fixture("cyberghost.ovpn");
        let ca = Regex::new(r"(?s)<ca>\s*(.*?)\s*</ca>").unwrap().captures(&base).unwrap()[1].to_string();
        let e = ovpn("extra-certs", &base.replace("<key>", &format!("<extra-certs>\n{ca}\n</extra-certs>\n<key>")));
        let chain = str(obj(&e, "tls"), "client_certificate");
        assert_eq!(2, chain.matches("BEGIN CERTIFICATE").count());
        assert!(chain.ends_with(lines(&ca).last().unwrap().trim()));
        assert_eq!(
            1,
            str(obj(&ovpn("no-extra-certs", &base), "tls"), "client_certificate").matches("BEGIN CERTIFICATE").count()
        );
        let ex = fixture("expressvpn.ovpn");
        rejects("extra-certs", parse_ovpn(&format!("{ex}\n<extra-certs>\n{ca}\n</extra-certs>"), "x", "u", "p"));
    }

    fn key16() -> String {
        STANDARD.encode((0..16u32).map(|i| (i * 11 + 5) as u8).collect::<Vec<_>>())
    }
    fn key32() -> String {
        STANDARD.encode((0..32u32).map(|i| (i * 13 + 1) as u8).collect::<Vec<_>>())
    }

    fn ss(file: &str, link: &str) -> Map<String, Value> {
        let p = parse_ss(link, "").unwrap();
        let o = ss_outbound(&format!("ss-{file}"), &p);
        write(file, &format!("ss-{file}"), None, Some(&o));
        o
    }

    fn base() -> String {
        fixture("expressvpn.ovpn").replace("ns-cert-type server\n", "")
    }

    fn tls(name: &str, extra: &str) -> Map<String, Value> {
        obj(&ovpn(name, &format!("{}\n{extra}", base())), "tls").clone()
    }

    #[test]
    fn bare_remote_cert_ku_keeps_the_extension_requirement_alongside_eku() {
        let server = tls("ku-eku-server", "remote-cert-ku\nremote-cert-eku \"TLS Web Server Authentication\"");
        assert_eq!("server", str(&server, "remote_certificate_tls"));
        assert_eq!(None, server.get("remote_certificate_eku"));
        let client = tls("ku-eku-client", "remote-cert-eku 1.3.6.1.5.5.7.3.2\nremote-cert-ku");
        assert_eq!("client", str(&client, "remote_certificate_tls"));
        assert_eq!(None, client.get("remote_certificate_eku"));
        let tls_plus_eku = tls("tls-eku", "remote-cert-tls client\nremote-cert-eku clientAuth");
        assert_eq!("client", str(&tls_plus_eku, "remote_certificate_tls"));
        assert_eq!(None, tls_plus_eku.get("remote_certificate_eku"));
        rejects(
            "can't be combined",
            parse_ovpn(&format!("{}\nremote-cert-ku\nremote-cert-eku 1.3.6.1.5.5.7.3.3", base()), "x", "u", "p"),
        );
        // Alone, a bare remote-cert-ku demands a key-usage extension the engine can't express: refused, not dropped.
        rejects("bare remote-cert-ku", parse_ovpn(&format!("{}\nremote-cert-ku", base()), "x", "u", "p"));
        rejects(
            "can't be combined",
            parse_ovpn(
                &format!("{}\nremote-cert-tls server\nremote-cert-eku 1.3.6.1.5.5.7.3.3", base()),
                "x",
                "u",
                "p",
            ),
        );
        let values = tls("ku-values-eku", "remote-cert-ku a0 88\nremote-cert-eku 1.3.6.1.5.5.7.3.3");
        assert_eq!(vec!["a0", "88"], strings(&values, "remote_certificate_ku"));
        assert_eq!("1.3.6.1.5.5.7.3.3", str(&values, "remote_certificate_eku"));
        let eku = tls("eku-only", "remote-cert-eku 1.3.6.1.5.5.7.3.3");
        assert_eq!("1.3.6.1.5.5.7.3.3", str(&eku, "remote_certificate_eku"));
        assert_eq!(None, eku.get("remote_certificate_tls"));
        assert_eq!("server", str(&tls("tls-only", "remote-cert-tls server"), "remote_certificate_tls"));
        assert_eq!(
            "1.3.6.1.5.5.7.3.3",
            str(
                &tls(
                    "eku-after-tls-ku",
                    "remote-cert-tls server\nremote-cert-ku a0\nremote-cert-eku 1.3.6.1.5.5.7.3.3"
                ),
                "remote_certificate_eku"
            )
        );
    }

    #[test]
    fn cipher_alone_never_widens_negotiation() {
        let lone = ovpn("cipher-only", &base());
        assert_eq!(None, lone.get("data_ciphers"));
        assert_eq!(None, lone.get("data_ciphers_fallback"));
        let with_list = ovpn("cipher-list", &format!("{}\ndata-ciphers AES-128-GCM", base()));
        assert_eq!(vec!["AES-128-GCM"], strings(&with_list, "data_ciphers"));
        assert_eq!(None, with_list.get("data_ciphers_fallback"));
        let fb = ovpn("cipher-fallback", &format!("{}\ndata-ciphers-fallback AES-128-CBC", base()));
        assert_eq!(None, fb.get("data_ciphers"));
        assert_eq!("AES-128-CBC", str(&fb, "data_ciphers_fallback"));
        let flipped = ovpn(
            "fallback-then-cipher",
            &format!(
                "{}\ndata-ciphers-fallback AES-128-CBC\ncipher AES-192-CBC",
                base().replace("cipher AES-256-CBC\n", "")
            ),
        );
        assert_eq!("AES-192-CBC", str(&flipped, "data_ciphers_fallback"));
        let only_fallback = ovpn(
            "fallback-only",
            &format!("{}\ndata-ciphers-fallback AES-128-CBC", base().replace("cipher AES-256-CBC\n", "")),
        );
        assert_eq!("AES-128-CBC", str(&only_fallback, "data_ciphers_fallback"));
    }

    #[test]
    fn compat_mode_restores_the_legacy_cipher_only_where_open_vpn_does() {
        let c24 = ovpn("compat-2.4.0", &format!("{}\ncompat-mode 2.4.0", base()));
        assert_eq!(
            vec!["AES-256-GCM", "AES-128-GCM", "CHACHA20-POLY1305", "AES-256-CBC"],
            strings(&c24, "data_ciphers")
        );
        assert_eq!(None, c24.get("data_ciphers_fallback"));
        let c24_fixed = ovpn("compat-2.4.0-list", &format!("{}\ncompat-mode 2.4.0\ndata-ciphers AES-128-GCM", base()));
        assert_eq!(vec!["AES-128-GCM", "AES-256-CBC"], strings(&c24_fixed, "data_ciphers"));
        let c24_gcm =
            ovpn("compat-2.4.0-gcm", &format!("{}\ncompat-mode 2.4.0", base().replace("AES-256-CBC", "AES-256-GCM")));
        assert_eq!(None, c24_gcm.get("data_ciphers"));
        let c25 = ovpn("compat-2.5.0", &format!("{}\ncompat-mode 2.5.0", base()));
        assert_eq!(None, c25.get("data_ciphers"));
        assert_eq!(None, c25.get("data_ciphers_fallback"));
        let c23 = ovpn("compat-2.3.0", &format!("{}\ncompat-mode 2.3.0", base()));
        assert_eq!("AES-256-CBC", str(&c23, "data_ciphers_fallback"));
        assert_eq!(
            vec!["AES-256-GCM", "AES-128-GCM", "CHACHA20-POLY1305", "AES-256-CBC"],
            strings(&c23, "data_ciphers")
        );
        rejects("compat-mode", parse_ovpn(&format!("{}\ncompat-mode 2.4", base()), "x", "u", "p"));
        rejects(
            "needs a cipher",
            parse_ovpn(&format!("{}\ncompat-mode 2.3.0", base().replace("cipher AES-256-CBC\n", "")), "x", "u", "p"),
        );
        rejects(
            "Invalid data-ciphers-fallback",
            parse_ovpn(&format!("{}\ndata-ciphers-fallback AES-128-CBC:AES-256-CBC", base()), "x", "u", "p"),
        );
    }

    #[test]
    fn pull_filters_keep_their_order_and_route_no_pull_stays_on() {
        let e = ovpn(
            "pull-filters",
            &format!(
                "{}\npull-filter accept \"dhcp-option DNS 10.\"\npull-filter ignore \"dhcp-option\"\npull-filter reject redirect-gateway",
                base()
            ),
        );
        let f: Vec<(String, String)> = e["pull_filters"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_object().unwrap())
            .map(|o| (str(o, "action"), str(o, "text")))
            .collect();
        let expected = [("accept", "dhcp-option DNS 10."), ("ignore", "dhcp-option"), ("reject", "redirect-gateway")];
        assert_eq!(expected.map(|(a, t)| (a.to_string(), t.to_string())).to_vec(), f);
        assert_eq!("true", str(&e, "route_no_pull"));
        assert_eq!(None, ovpn("no-pull-filters", &base()).get("pull_filters"));
        let shipped = ovpn("selfhosted-filters", &fixture("selfhosted.ovpn"));
        let [shipped] = &shipped["pull_filters"].as_array().unwrap()[..] else { panic!("one pull-filter expected") };
        assert_eq!("ignore", str(shipped.as_object().unwrap(), "action"));
        assert_eq!("route-ipv6", str(shipped.as_object().unwrap(), "text"));
        rejects("pull-filter", parse_ovpn(&format!("{}\npull-filter drop foo", base()), "x", "u", "p"));
        rejects("pull-filter", parse_ovpn(&format!("{}\npull-filter ignore", base()), "x", "u", "p"));
        rejects("pull-filter", parse_ovpn(&format!("{}\npull-filter ignore a b", base()), "x", "u", "p"));
    }

    #[test]
    fn port_and_rport_follow_directive_order_for_remotes_without_a_port() {
        let no_port = base().replace(
            "remote usa-new-york-1-ca-version-2.expressnetw.com 1195",
            "remote a.example.net\nremote b.example.net 8443",
        );
        let ports = |extra: &str| -> Vec<String> {
            ovpn("ports", &format!("{no_port}\n{extra}"))["servers"]
                .as_array()
                .unwrap()
                .iter()
                .map(|s| str(s.as_object().unwrap(), "server_port"))
                .collect()
        };
        assert_eq!(vec!["1194", "8443"], ports(""));
        assert_eq!(vec!["443", "8443"], ports("port 1194\nrport 443"));
        assert_eq!(vec!["1194", "8443"], ports("rport 443\nport 1194"));
        assert_eq!(vec!["443", "8443"], ports("rport 443"));
        assert_eq!(vec!["1195", "8443"], ports("port 1195"));
        assert_eq!(vec!["443", "8443"], ports("port 1194\nremote-random\nrport 443"));
        rejects("Invalid port", parse_ovpn(&format!("{no_port}\nrport x"), "x", "u", "p"));
    }

    #[test]
    fn ovpn_requires_the_nas_address_before_login() {
        let text = "tls-client\npull\ndev tun\nremote YOUR_SERVER_IP 1194\nauth-user-pass\n<ca>\n-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n</ca>\n";
        rejects("Replace YOUR_SERVER_IP", parse_ovpn(text, "NAS", "check", "check"));
        rejects("NAS address", parse_ovpn(text, "NAS", "", ""));
        let ready = text.replace("YOUR_SERVER_IP", "nas.example");
        rejects("YOUR_SERVER_IP", parse_ovpn(&format!("{ready}remote your_server_ip 443\n"), "NAS", "u", "p"));
        rejects("username and password", parse_ovpn(&ready, "NAS", "", ""));
        assert_eq!(vec!["nas.example"], ovpn_hosts(&parse_ovpn(&ready, "NAS", "u", "p").unwrap()));
        // One saved before that was asked for stays as it is.
        let saved = OvpnProfile { name: "NAS".into(), config: text.into(), username: "u".into(), password: "p".into() };
        assert!(ovpn_endpoint("t", &saved).is_ok());
    }

    /// A fragment line's mtu option is refused in a file; a server saved with one goes on as before, with a note.
    #[test]
    fn a_saved_fragment_mtu_still_connects() {
        let text = base().replace("fragment 1300", "fragment 1300 mtu");
        assert!(text.contains("fragment 1300 mtu"));
        rejects("mtu option on a fragment line", parse_ovpn(&text, "x", "u", "p"));
        let plain = parse_ovpn(&base(), "x", "u", "p").unwrap();
        assert_eq!(None, ovpn_note(&plain));
        let saved = OvpnProfile { config: text, ..plain.clone() };
        let e = ovpn_endpoint("ovpn-saved-fragment-mtu", &saved).unwrap();
        assert_eq!(ovpn_endpoint("ovpn-saved-fragment-mtu", &plain).unwrap(), e);
        assert!(ovpn_note(&saved).is_some_and(|n| n.contains("mtu option")));
        write("ovpn-saved-fragment-mtu", "ovpn-saved-fragment-mtu", Some(&e), None);
    }

    #[test]
    fn interactive_login_stops_on_rejection() {
        let retry = |mode: &str| {
            let p = parse_ovpn(&format!("{}\nauth-retry {mode}", base()), "x", "u", "p")?;
            ovpn_endpoint("t", &p).map(|e| str(&e, "auth_retry"))
        };
        assert_eq!("none", retry("interact").unwrap());
        assert_eq!("none", retry("none").unwrap());
        assert_eq!("nointeract", retry("nointeract").unwrap());
        rejects("auth-retry", retry("unknown"));
    }

    /// The DNS a file names itself: groups by number, plain and for every name, then dhcp-option.
    #[test]
    fn a_profiles_own_dns() {
        let dns = |lines: &str| {
            let d = ovpn_dns(&parse_ovpn(&format!("{}\n{lines}", base()), "x", "u", "p").unwrap());
            (d.fallback, d.no_pull)
        };
        let is = |s: &str, no_pull| (Some(s.to_string()), no_pull);
        let pulls = base().contains("route-nopull");
        assert_eq!((None, pulls), dns(""));
        assert_eq!(is("10.0.0.53", true), dns("route-nopull\ndhcp-option DNS 10.0.0.53\ndhcp-option DNS 10.0.0.54"));
        assert_eq!(is("10.0.0.1", pulls), dns("dhcp-option DNS fd00::1\ndhcp-option DNS 10.0.0.1"));
        let numbered = "dns server 2 address 10.0.0.2\ndns server 1 address [fd00::1] 10.0.0.1:53";
        assert_eq!(is("10.0.0.1", pulls), dns(&format!("dhcp-option DNS 10.0.0.9\n{numbered}")));
        for special in ["resolve-domains corp.example", "transport DoT", "dnssec yes"] {
            let split = format!("dns server 1 address 10.0.0.1\ndns server 1 {special}\ndns server 2 address 10.0.0.2");
            assert_eq!(is("10.0.0.2", pulls), dns(&split), "{special}");
        }
    }

    #[test]
    fn ss_requires_udp_over_tcp_to_be_off() {
        let link = "ss://aes-256-gcm:pw@h.example:443/";
        rejects("uot", parse_ss(&format!("{link}?uot=true&hiddify=1"), ""));
        rejects("uot", parse_ss(&format!("{link}?uot=1"), ""));
        for off in ["false", "0", "off", "no"] {
            assert_eq!(parse_ss(link, "").unwrap(), parse_ss(&format!("{link}?uot={off}&hiddify=1"), "").unwrap());
        }
    }

    #[test]
    fn ss_checks_transport_and_security_settings() {
        let link = "ss://aes-256-gcm:pw@h.example:8388";
        rejects("transport type", parse_ss(&format!("{link}/?type=ws&path=%2Fss&host=h.example&security=tls"), ""));
        rejects("security", parse_ss(&format!("{link}/?type=tcp&security=tls"), ""));
        rejects("transport type", parse_ss(&format!("{link}/?type=%77s&type=tcp"), ""));
        for params in ["type=tcp&security=none", "type=raw", "outline=1"] {
            assert_eq!(parse_ss(link, "").unwrap(), parse_ss(&format!("{link}/?{params}"), "").unwrap());
        }
    }

    #[test]
    fn ss_takes_one_link_at_a_time() {
        let first = "ss://aes-256-gcm:pw@a.example:443";
        let second = "ss://aes-256-gcm:pw@b.example:443#Two";
        for pair in [
            format!("{first}#One\r\n{second}"),
            format!("{first}#One {second}"),
            format!("{first}\n{second}"),
            format!("{first}#One%20ss%3A%2F%2Ftwo"),
        ] {
            assert_eq!("Paste one Shadowsocks link at a time", parse_ss(&pair, "").unwrap_err().to_string());
        }
        assert_eq!("One box", parse_ss(&format!("{first}#One%20box"), "").unwrap().name);
        for name in ["https://example.org/one", "HTTPS%3A%2F%2Fone.example"] {
            let shown = name.replace("%3A", ":").replace("%2F", "/");
            assert_eq!(shown, parse_ss(&format!("{first}#{name}"), "").unwrap().label());
        }
    }

    #[test]
    fn ss_v2ray_plugin_uses_the_first_mode() {
        let link = "ss://aes-256-gcm:pw@h.example:443/?plugin=v2ray-plugin%3B";
        for opts in ["mode%3Dquic", "tls;mode=quic", "mode=hysteria2", "m%5Code=quic;mode=websocket", "mode"] {
            rejects("WebSocket", parse_ss(&format!("{link}{opts}"), ""));
        }
        for opts in ["tls", "mode=websocket;mode=quic", "path=/x\\;mode=quic", "mode\\=quic"] {
            let p = parse_ss(&format!("{link}{opts}"), "").unwrap();
            assert_eq!(Some(opts), p.plugin_opts.as_deref());
        }
    }

    #[test]
    fn ss_sip002_base64() {
        let userinfo = URL_SAFE_NO_PAD.encode("chacha20-ietf-poly1305:pa:ss/w0rd+1");
        let o = ss("ss-sip002-b64", &format!("ss://{userinfo}@ss.example.net:8388/?outline=1#Outline%20NL"));
        assert_eq!("shadowsocks", str(&o, "type"));
        assert_eq!("ss.example.net", str(&o, "server"));
        assert_eq!("8388", str(&o, "server_port"));
        assert_eq!("chacha20-ietf-poly1305", str(&o, "method"));
        assert_eq!("pa:ss/w0rd+1", str(&o, "password"));
        assert_eq!(None, o.get("plugin"));
        assert_eq!(
            "Outline NL",
            parse_ss(&format!("ss://{userinfo}@ss.example.net:8388#Outline%20NL"), "").unwrap().name
        );
        assert_eq!("Mine", parse_ss(&format!("ss://{userinfo}@ss.example.net:8388#x"), "Mine").unwrap().name);
        assert_eq!("ss.example.net", parse_ss(&format!("ss://{userinfo}@ss.example.net:8388"), "").unwrap().name);
        // v2ray-plugin's cert= would make the engine read a file on this computer.
        rejects(
            "certRaw",
            parse_ss(
                &format!("ss://{userinfo}@ss.example.net:8388/?plugin=v2ray-plugin%3Btls%3Bcert%3D%2Fdev%2Fzero#x"),
                "",
            ),
        );
        rejects(
            "certRaw",
            parse_ss(
                &format!("ss://{userinfo}@ss.example.net:8388/?plugin=v2ray-plugin%3Btls%3Bc%5Cert%3D%2Fdev%2Fzero#x"),
                "",
            ),
        );
        assert_eq!(
            Some("tls;host=a.example".to_string()),
            parse_ss(
                &format!("ss://{userinfo}@ss.example.net:8388/?plugin=v2ray-plugin%3Btls%3Bhost%3Da.example#x"),
                ""
            )
            .unwrap()
            .plugin_opts
        );
    }

    #[test]
    fn ss_sip002_plain_with_plugin() {
        let pw = crate::http::enc(&key32());
        let o = ss(
            "ss-sip002-plain",
            &format!(
                "ss://2022-blake3-aes-256-gcm:{pw}@[2001:db8::1]:443/?plugin=v2ray-plugin%3Bhost%3Dcdn.example.net%3Bpath%3D%2Fws#IPv6"
            ),
        );
        assert_eq!("2001:db8::1", str(&o, "server"));
        assert_eq!("443", str(&o, "server_port"));
        assert_eq!("2022-blake3-aes-256-gcm", str(&o, "method"));
        assert_eq!(key32(), str(&o, "password"));
        assert_eq!("v2ray-plugin", str(&o, "plugin"));
        assert_eq!("host=cdn.example.net;path=/ws", str(&o, "plugin_opts"));
    }

    #[test]
    fn ss_legacy() {
        let body = STANDARD.encode("aes-128-gcm:s3cret@legacy.example.net:8443");
        let o = ss("ss-legacy", &format!("ss://{body}#Legacy%20box"));
        assert_eq!("legacy.example.net", str(&o, "server"));
        assert_eq!("8443", str(&o, "server_port"));
        assert_eq!("aes-128-gcm", str(&o, "method"));
        assert_eq!("s3cret", str(&o, "password"));
        assert_eq!("Legacy box", parse_ss(&format!("ss://{body}#Legacy%20box"), "").unwrap().name);
    }

    #[test]
    fn ss_obfs() {
        let userinfo = STANDARD.encode(format!("2022-blake3-aes-128-gcm:{}", key16()));
        let o = ss(
            "ss-obfs",
            &format!("ss://{userinfo}@203.0.113.7:8388/?plugin=obfs-local%3Bobfs%3Dtls%3Bobfs-host%3Dcdn.example.com"),
        );
        assert_eq!("obfs-local", str(&o, "plugin"));
        assert_eq!("obfs=tls;obfs-host=cdn.example.com", str(&o, "plugin_opts"));
        assert_eq!(
            Some("obfs-local".to_string()),
            parse_ss(&format!("ss://{userinfo}@h.example:1/?plugin=simple-obfs%3Bobfs%3Dhttp"), "").unwrap().plugin
        );
    }

    #[test]
    fn ss_rejections() {
        let ok = STANDARD.encode("aes-256-gcm:pw");
        rejects("ss://", parse_ss("vmess://abc", ""));
        rejects("ssconf", parse_ss("ssconf://example.com/key", ""));
        rejects("cipher", parse_ss(&format!("ss://{}@h.example:1", STANDARD.encode("bf-cfb:pw")), ""));
        rejects("cipher", parse_ss("ss://none:pw@h.example:1", ""));
        rejects("port", parse_ss(&format!("ss://{ok}@h.example:0"), ""));
        rejects("port", parse_ss(&format!("ss://{ok}@h.example:70000"), ""));
        rejects("port", parse_ss(&format!("ss://{ok}@h.example"), ""));
        rejects("host", parse_ss(&format!("ss://{ok}@:8388"), ""));
        rejects("empty password", parse_ss("ss://aes-256-gcm:@h.example:1", ""));
        rejects("plugin", parse_ss(&format!("ss://{ok}@h.example:1/?plugin=kcptun%3Bkey%3Dx"), ""));
        rejects("prefix", parse_ss(&format!("ss://{ok}@h.example:1/?prefix=%16%03%01"), ""));
        rejects("malformed", parse_ss("ss://%%%@h.example:1", ""));
        rejects("decode", parse_ss("ss://!!!notbase64!!!", ""));
    }

    /// Eight times the text costs about eight times the work, not the 64 of a scan that starts over at each BEGIN. In the
    /// CPU time of this thread alone, the least of three runs, so other work on the computer doesn't count.
    #[test]
    fn pem_scan_is_linear() {
        let cpu = || {
            let mut t = libc::timespec { tv_sec: 0, tv_nsec: 0 };
            // SAFETY: `t` is a timespec of ours, written before it is read.
            assert_eq!(0, unsafe { libc::clock_gettime(libc::CLOCK_THREAD_CPUTIME_ID, &mut t) });
            Duration::new(t.tv_sec as u64, t.tv_nsec as u32)
        };
        let linear = |what: &str, scan: &dyn Fn(&str, usize), text: &dyn Fn(usize) -> String| {
            let cost = |n: usize| {
                let text = text(n);
                let once = |_| {
                    let started = cpu();
                    scan(&text, n);
                    cpu() - started
                };
                (0..3).map(once).min().unwrap()
            };
            let (small, large) = (cost(1_150), cost(9_200));
            assert!(large < small * 16, "{what}: {small:?}, then {large:?} for eight times the text");
        };
        let one = |t: &str, _| assert_eq!(1, pem_sections(t).len());
        // BEGIN lines that never close (250 KB of them), then one real certificate.
        let noise = |n: usize| "-----BEGIN CERTIFICATE-----\n".repeat(n);
        let real = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----";
        linear("one that closes", &one, &|n| noise(n) + real);
        let refused = |t: &str, _| rejects("The <ca> block is empty or malformed", parse_ovpn(t, "x", "u", "p"));
        linear("parse", &refused, &|n| format!("client\ndev tun\nremote h 1\n<ca>\n{}</ca>\n", noise(n)));
        // Many different labels, and many closed pairs.
        let labels = |n: usize, mark: &str| (1..=n).map(|i| format!("-----{mark} L{i}-----\n")).collect::<String>();
        linear("labels", &one, &|n| labels(n, "BEGIN") + &labels(n, "END"));
        let each = |t: &str, n| assert_eq!(n, pem_sections(t).len());
        linear("pairs", &each, &|n| "-----BEGIN A-----\nx\n-----END A-----\n".repeat(n));
    }

    #[test]
    fn pem_sections_pair_each_begin_with_its_first_end() {
        let whole = |t: &str| pem_sections(t) == [t];
        assert!(whole("-----BEGIN A-----\nx\n-----END A-----"));
        for (text, expected) in [
            ("-----BEGIN A-----\n-----BEGIN B-----\nx\n-----END B-----", vec!["-----BEGIN B-----\nx\n-----END B-----"]),
            ("-----BEGIN A-----\nx\n-----END B-----", vec![]),
            (
                "-----BEGIN A-----\n-----BEGIN A-----\nx\n-----END A-----\n-----END A-----",
                vec!["-----BEGIN A-----\n-----BEGIN A-----\nx\n-----END A-----"],
            ),
            (
                "-----BEGIN A B-----x-----END A B-----junk-----BEGIN C-----y-----END C-----",
                vec!["-----BEGIN A B-----x-----END A B-----", "-----BEGIN C-----y-----END C-----"],
            ),
            ("-----BEGIN A-----END A-----", vec![]),
            ("-----BEGIN -----\n-----END -----", vec![]),
            ("-----BEGIN A----\n-----END A-----", vec![]),
            ("", vec![]),
        ] {
            assert_eq!(expected, pem_sections(text), "{text}");
        }
    }

    #[test]
    fn server_names_are_cleaned() {
        assert_eq!("ab", clean_name("\u{202E}a\nb\u{200F} ", 40));
        // 39 letters, then a family emoji (several code points), then more: the cut is never inside it.
        let family = "\u{1F468}\u{200D}\u{1F469}\u{200D}\u{1F467}";
        let letters = "a".repeat(39);
        assert_eq!(format!("{letters}{family}"), clean_name(&format!("{letters}{family}bcd"), 40));
        let ss = parse_ss("ss://Y2hhY2hhMjAtaWV0Zi1wb2x5MTMwNTpwdw@h.example:8388#%E2%80%AEevil%0Aname", "").unwrap();
        assert_eq!("evilname", ss.name);
        let plain = "ss://aes-256-gcm:pw@host.invalid:8388";
        assert_eq!("host.invalid", parse_ss(plain, "").unwrap().name);
        assert_eq!("evil", parse_ss(plain, "\u{202E}evil").unwrap().name);
        // A name taken from the host can't carry a direction-override character: such a host is refused.
        let disguised = parse_ss("ss://aes-256-gcm:pw@\u{202E}host.invalid:8388", "").unwrap_err();
        assert_eq!("The link has an invalid server host", disguised.to_string());
    }

    #[test]
    fn import_messages_never_quote_the_file() {
        let secret = "hunter2hunter2hunter2";
        let msg =
            |rest: &str| parse_ovpn(&format!("client\ndev tun\n{rest}\n"), "x", "u", "p").unwrap_err().to_string();
        assert_eq!("Invalid remote port", msg(&format!("remote h {secret}")));
        assert_eq!("Unsupported protocol (use udp or tcp)", msg(&format!("proto {secret}\nremote h 1")));
        assert_eq!("Invalid port", msg(&format!("port {secret}\nremote h")));
        // A lowercase password or recovery word on a line of its own looks like an option name: it is never shown.
        for word in ["Pass1234Word abc", "frobnicate", "rosebud", "correct-horse-battery"] {
            assert_eq!("Unsupported OpenVPN option at line 4", msg(&format!("remote h 1\n{word}")));
        }
        assert_eq!("Unterminated block at line 4", msg("remote h 1\n<rosebud>\nabc"));
        assert_eq!("Unsupported OpenVPN block at line 4", msg("remote h 1\n<rosebud>\nabc\n</rosebud>"));
        let ca = "remote h 1\n<ca>\n-----BEGIN CERTIFICATE-----\nAA==\n-----END CERTIFICATE-----\n</ca>\n";
        for option in [
            "cipher",
            "data-ciphers",
            "auth",
            "tls-cipher",
            "comp-lzo",
            "compress",
            "compat-mode",
            "verify-x509-name x",
            "tls-cert-profile",
            "allow-compression",
            "tun-mtu",
            "remote-cert-tls",
            "remote-cert-ku",
            "ns-cert-type",
            "remote-cert-tls server\nremote-cert-eku",
            "verify-x509-name x name\nx509-username-field",
            "mssfix",
            "peer-fingerprint",
            "pull-filter",
            "reneg-sec",
            "tls-version-min",
            "auth-retry",
        ] {
            let why = msg(&format!("{ca}{option} {secret}"));
            assert!(!why.to_lowercase().contains(secret), "{option}: {why}");
        }
        for link in
            [format!("ss://{secret}:pw@h.example:8388"), format!("ss://aes-256-gcm:pw@h.example:8388/?plugin={secret}")]
        {
            let why = parse_ss(&link, "").unwrap_err().to_string();
            assert!(!why.contains(secret), "{why}");
        }
    }

    #[test]
    fn ss_size_limits() {
        let ok = STANDARD.encode("aes-256-gcm:pw");
        rejects("too long", parse_ss(&format!("ss://{ok}@h.example:1/?plugin={}", "a".repeat(9000)), ""));
        let long_pw = STANDARD.encode(format!("aes-256-gcm:{}", "p".repeat(2000)));
        rejects("credentials are too long", parse_ss(&format!("ss://{long_pw}@h.example:1"), ""));
        rejects(
            "credentials are too long",
            parse_ss(&format!("ss://aes-256-gcm:{}@h.example:1", "p".repeat(2000)), ""),
        );
        rejects("name is too long", parse_ss(&format!("ss://{ok}@h.example:1"), &"n".repeat(200)));
        rejects("host is too long", parse_ss(&format!("ss://{ok}@{}:1", "h".repeat(300)), ""));
        // The link's own name is shortened instead of refused, never inside a character; its host never is.
        let named = |tag: &str| parse_ss(&format!("ss://{ok}@h.example:1#{tag}"), "").unwrap().name;
        assert_eq!("n".repeat(128), named(&"n".repeat(128)));
        assert_eq!("n".repeat(128), named(&"n".repeat(200)));
        assert_eq!("n".repeat(127), named(&format!("{}%20more", "n".repeat(127))));
        assert_eq!("n".repeat(127), named(&format!("{}😀", "n".repeat(127))));
        assert_eq!("h.example", named(&format!("{}more", "%F0%9F%91%A8%E2%80%8D".repeat(60))));
        let host = "h".repeat(200);
        assert_eq!(host, parse_ss(&format!("ss://{ok}@{host}:1"), "").unwrap().name);
        assert_eq!(host, parse_ss(&format!("ss://{ok}@{host}:1#other"), &host).unwrap().name);
    }

    /// A profile that only trusts its CA (which signs every customer's certificate too) gets the warning; a server check clears it.
    #[test]
    fn a_profile_that_never_checks_the_server_is_flagged() {
        let no_check = lines(&base())
            .filter(|l| {
                !(l.starts_with("remote-cert-tls")
                    || l.starts_with("verify-x509-name")
                    || l.starts_with("ns-cert-type"))
            })
            .collect::<Vec<_>>()
            .join("\n");
        let w =
            |extra: &str| ovpn_weakness(&parse_ovpn(&format!("{no_check}\n{extra}"), "x", "u", "p").unwrap()).unwrap();
        assert!(w("").unwrap().contains("right server"));
        assert!(w("peer-fingerprint").unwrap().contains("right server")); // a bare directive checks nothing
        for ok in [
            "remote-cert-tls server",
            "remote-cert-eku \"TLS Web Server Authentication\"",
            "remote-cert-eku serverAuth",
            "ns-cert-type server",
            "verify-x509-name vpn.example name",
        ] {
            assert_eq!(None, w(ok), "{ok}");
        }
        // The client's role, or a later EKU overriding a server check, is no server check.
        assert!(w("remote-cert-tls client").unwrap().contains("right server"));
        assert!(
            w("remote-cert-tls server\nremote-cert-eku clientAuth\nremote-cert-ku a0")
                .unwrap()
                .contains("right server")
        );
        // Weak crypto and no server check are both named.
        assert!(w("tls-version-min 1.0").is_some_and(|m| m.contains("TLS 1.0") && m.contains("right server")));
    }

    /// The engine checks a name against the CN only: a profile asking for another certificate field is refused.
    #[test]
    fn x509_username_field_other_than_cn_is_refused() {
        let unnamed = lines(&base()).filter(|l| !l.starts_with("verify-x509-name")).collect::<Vec<_>>().join("\n");
        let named = format!("{unnamed}\nverify-x509-name gw.example name");
        parse_ovpn(&named, "x", "u", "p").unwrap();
        parse_ovpn(&format!("{named}\nx509-username-field CN"), "x", "u", "p").unwrap();
        for f in ["OU", "emailAddress", "ext:subjectAltName", "CN OU"] {
            rejects(
                "only the certificate's CN",
                parse_ovpn(&format!("{named}\nx509-username-field {f}"), "x", "u", "p"),
            );
        }
        // Without a name check the field changes nothing on the client.
        parse_ovpn(&format!("{unnamed}\nx509-username-field OU"), "x", "u", "p").unwrap();
    }

    #[test]
    fn weak_encryption_is_flagged_but_still_imports() {
        assert_eq!(None, ovpn_weakness(&parse_ovpn(&base(), "x", "u", "p").unwrap()).unwrap());
        for (extra, says) in [
            ("tls-version-min 1.0", "TLS 1.0"),
            ("tls-cipher AES128-SHA:DES-CBC3-SHA", "3DES"),
            ("tls-cert-profile insecure", "certificates"),
        ] {
            assert!(
                ovpn_weakness(&parse_ovpn(&format!("{}\n{extra}", base()), "x", "u", "p").unwrap())
                    .unwrap()
                    .unwrap()
                    .contains(says),
                "{extra}"
            );
        }
        assert_eq!(
            None,
            ovpn_weakness(&parse_ovpn(&format!("{}\ntls-version-min 1.2", base()), "x", "u", "p").unwrap()).unwrap()
        );
        let link =
            |userinfo: &str| parse_ss(&format!("ss://{}@h.example:1", URL_SAFE_NO_PAD.encode(userinfo)), "").unwrap();
        assert_eq!(None, ss_weakness(&link("chacha20-ietf-poly1305:pw")));
        assert_eq!(None, ss_weakness(&link(&format!("2022-blake3-aes-128-gcm:{}", key16()))));
        assert!(ss_weakness(&link("aes-256-cfb:pw")).unwrap().contains("aes-256-cfb"));
    }
}
