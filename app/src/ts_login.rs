//! Tailscale's sign-in: the link checked before it is opened, the control server's address, and how this computer signed in.
//!
//! Tailscale sign-in links come from the control server, so a malicious or compromised one could send any link: one into
//! another app, or a phishing page. Only an HTTPS link to the control server itself (or to Tailscale's own servers when
//! none is set) opens straight away; another web address is shown first; anything else never opens.

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    Open,
    Ask,
    Refuse,
}

/// `url` is the cleaned link to launch (lowercase scheme, no surrounding space), `destination` its host, with its port
/// unless that is HTTPS's own; none when refused.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Check {
    pub verdict: Verdict,
    pub url: Option<String>,
    pub destination: Option<String>,
}

pub const CONTROL_ERROR: &str = "Enter a valid https:// address for Headscale in Settings.";
pub const UNREADABLE: &str = "Couldn't open the saved Tailscale sign-in. Try again. If it keeps failing, sign out of \
                              Tailscale in Settings and sign in again.";
const TAILSCALE_CONTROL: [&str; 2] = ["controlplane.tailscale.com", "login.tailscale.com"];

/// An https:// address: `url` cleaned as [`Check::url`] is, `host` lowercase and without a final dot, a literal IPv6
/// address in its brackets.
pub struct HttpsEndpoint {
    pub url: String,
    pub host: String,
    pub port: u16,
}

/// How this computer signed in to Tailscale, or that it didn't: kept with its node ([`crate::store::Store::ts_node`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SignIn {
    Key,
    Browser,
    /// A node from an older version, never seen running or asking since: signed in, how isn't known.
    Unknown,
    /// New, and never seen past asking to sign in: not signed in, on no tailnet's list.
    Asks,
    /// Not signed in, but still on its tailnet's list: it waits for approval, or its sign-in expired.
    Listed,
}

impl SignIn {
    /// As the note of it is written; older versions wrote "1" for any node.
    pub fn id(self) -> &'static str {
        match self {
            SignIn::Key => "key",
            SignIn::Browser => "browser",
            SignIn::Unknown => "1",
            SignIn::Asks => "none",
            SignIn::Listed => "listed",
        }
    }

    pub fn of(id: &str) -> SignIn {
        let known = [SignIn::Key, SignIn::Browser, SignIn::Asks, SignIn::Listed];
        known.into_iter().find(|s| s.id() == id).unwrap_or(SignIn::Unknown)
    }
}

/// Whether a sign-in waits, from a Tailscale status: no once signed in (Running), yes with a sign-in link, else as
/// `was`. A restarted engine reports no link at first: that alone never ends a sign-in.
pub fn pending(auth_url: &str, backend: Option<&str>, was: bool) -> bool {
    backend != Some("Running") && (was || !auth_url.is_empty())
}

/// How this computer is signed in, from a Tailscale status and what was known: decided once the node runs (the way just
/// tried, else a saved key means the key), forgotten when it needs signing in, else kept. Waiting for approval, or for a
/// new sign-in after one that worked, it is listed in its tailnet.
pub fn sign_in(backend: &str, was: SignIn, trying: Option<SignIn>, key_saved: bool) -> SignIn {
    match (backend, was) {
        ("Running", SignIn::Unknown | SignIn::Asks | SignIn::Listed) => {
            trying.unwrap_or(if key_saved { SignIn::Key } else { SignIn::Browser })
        }
        ("NeedsMachineAuth", SignIn::Asks) => SignIn::Listed,
        ("NeedsLogin", SignIn::Key | SignIn::Browser | SignIn::Unknown) => SignIn::Listed,
        _ => was,
    }
}

/// How the `node` kept on this computer is signed in; none without one, or when it isn't now.
pub fn signed_in(node: Option<SignIn>) -> Option<SignIn> {
    node.filter(|n| !matches!(n, SignIn::Asks | SignIn::Listed))
}

/// Whether a tailnet lists this computer by the `node` kept on it, signed in now or not.
pub fn joined(node: Option<SignIn>) -> bool {
    node.is_some_and(|n| n != SignIn::Asks)
}

/// The engine's `error` says that it couldn't open the node's saved keys. It leaves them as they are, and doesn't start.
pub fn unreadable(error: &str) -> bool {
    error.contains("tsnet: ")
        && (error.contains("tailscaled.") || error.contains("NewLocalBackend: "))
        && !error.contains("no space left")
}

/// `official`: whose hosts open straight away when no server is set (the official service).
pub fn check(url: &str, control_url: Option<&str>, official: fn(&str) -> bool) -> Check {
    let Some(link) = https(url, false) else {
        return Check { verdict: Verdict::Refuse, url: None, destination: None };
    };
    // No server set, or Tailscale's own: the official hosts are trusted. A custom server (even one that can't be read)
    // trusts only its own address, so a typo never widens trust to them.
    let trusted = match control_url.map(control) {
        None => official(&link.host),
        Some(Some(c)) if TAILSCALE_CONTROL.contains(&c.host.as_str()) => official(&link.host),
        Some(c) => c.is_some_and(|c| (c.host, c.port) == (link.host.clone(), link.port)),
    };
    let destination = if link.port == 443 { link.host } else { format!("{}:{}", link.host, link.port) };
    Check {
        verdict: if trusted { Verdict::Open } else { Verdict::Ask },
        url: Some(link.url),
        destination: Some(destination),
    }
}

/// The control server at `url`, none if that isn't an address one can have.
pub fn control(url: &str) -> Option<HttpsEndpoint> {
    https(url, true)
}

/// Whether two control servers (none is Tailscale's own) are the same one, however written: host, port and path. An
/// address that can't be read is only the same as itself.
pub fn same_server(a: Option<&str>, b: Option<&str>) -> bool {
    let read = |url: Option<&str>| {
        let c = control(url.unwrap_or("https://controlplane.tailscale.com"))?;
        let path = c.url["https://".len()..].split_once('/').map_or("", |(_, path)| path).trim_end_matches('/');
        let host = if TAILSCALE_CONTROL.contains(&c.host.as_str()) { TAILSCALE_CONTROL[0] } else { &c.host };
        Some((host.to_string(), c.port, path.to_string()))
    };
    a == b || read(a).is_some_and(|a| Some(a) == read(b))
}

pub fn tailscale_host(host: &str) -> bool {
    host == "tailscale.com" || host.ends_with(".tailscale.com")
}

pub fn netbird_host(host: &str) -> bool {
    host == "netbird.io" || host.ends_with(".netbird.io")
}

/// `url` read as Java's `java.net.URI` reads one (RFC 2396), so what fails closed in the Android app fails closed here:
/// only ASCII characters a URI allows, and a server's name or address for a host.
fn https(url: &str, control: bool) -> Option<HttpsEndpoint> {
    let t = url.trim();
    let allowed = |c: char| c.is_ascii_graphic() && !"\"<>\\^`{|}".contains(c);
    let escape = |e: &str| e.get(..2).is_some_and(|h| h.chars().all(|c| c.is_ascii_hexdigit()));
    let (scheme, rest) = t.split_once("://")?;
    if !t.chars().all(allowed) || !t.split('%').skip(1).all(escape) || !scheme.eq_ignore_ascii_case("https") {
        return None;
    }
    let (server, path) = rest.split_at(rest.find(['/', '?', '#']).unwrap_or(rest.len()));
    // The control client appends its own paths to the address, including any configured path prefix.
    if control && path.contains(['?', '#']) {
        return None;
    }
    let (host, port) = match server.rfind(':').filter(|_| !server.ends_with(']')) {
        Some(c) => {
            let digits = Some(&server[c + 1..]).filter(|p| p.chars().all(|c| c.is_ascii_digit()));
            (&server[..c], digits?.parse().ok().filter(|p| *p != 0)?)
        }
        None => (server, 443),
    };
    if !(hostname(host) || ipv4(host) || ipv6(host)) {
        return None;
    }
    let host = host.to_lowercase().trim_end_matches('.').to_string();
    Some(HttpsEndpoint { url: format!("https{}", &t[scheme.len()..]), host, port })
}

/// `raw` as the name this computer asks a network to show it under: 1 to 63 letters, digits and hyphens, none of these at
/// either end. None when the network wouldn't take it.
pub fn computer_name(raw: &str) -> Option<String> {
    let name = raw.trim();
    let taken =
        name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') && !name.starts_with('-') && !name.ends_with('-');
    (taken && (1..=63).contains(&name.len())).then(|| name.to_string())
}

/// RFC 2396's hostname: dot-separated labels of letters, digits and inner hyphens, the last of several starting with a
/// letter, an optional final dot.
fn hostname(h: &str) -> bool {
    let labels: Vec<&str> = h.strip_suffix('.').unwrap_or(h).split('.').collect();
    let label = |l: &&str| {
        !l.is_empty()
            && l.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
            && !l.starts_with('-')
            && !l.ends_with('-')
    };
    labels.iter().all(label)
        && (labels.len() == 1 || labels.last().is_some_and(|l| l.starts_with(|c: char| c.is_ascii_alphabetic())))
}

fn ipv4(h: &str) -> bool {
    h.split('.').count() == 4
        && h.split('.').all(|o| o.chars().all(|c| c.is_ascii_digit()) && o.parse::<u32>().is_ok_and(|n| n <= 255))
}

/// A literal IPv6 address in its brackets, perhaps with a zone.
fn ipv6(h: &str) -> bool {
    let Some(address) = h.strip_prefix('[').and_then(|h| h.strip_suffix(']')) else { return false };
    let (ip, zone) = address.split_once('%').unwrap_or((address, "0"));
    ip.contains(':')
        && ip.chars().all(|c| c.is_ascii_hexdigit() || c == ':' || c == '.')
        && !zone.is_empty()
        && zone.chars().all(|c| c.is_ascii_alphanumeric() || "-._~".contains(c))
}

#[cfg(test)]
mod tests {
    use super::*;
    use SignIn::*;
    use Verdict::*;

    #[test]
    fn a_name_a_network_takes() {
        assert_eq!(Some("My-laptop2".to_string()), computer_name(" My-laptop2 "));
        assert_eq!(Some("a".repeat(63)), computer_name(&"a".repeat(63)));
        for bad in ["", " ", "-a", "a-", "a b", "a.b", "é", &"a".repeat(64)] {
            assert_eq!(None, computer_name(bad), "{bad}");
        }
    }

    fn v(url: &str, control: Option<&str>) -> Verdict {
        check(url, control, tailscale_host).verdict
    }

    /// NetBird's own pages open for its cloud; a server of yours opens its own only, as with Headscale.
    #[test]
    fn netbird_links_follow_the_same_rules() {
        let nb = |url, server| check(url, server, netbird_host).verdict;
        let own = Some("https://nb.example.org");
        assert_eq!(Open, nb("https://login.netbird.io/activate?user_code=AB-CD", None));
        assert_eq!(Ask, nb("https://login.tailscale.com/a/x", None));
        assert_eq!(Ask, nb("https://evilnetbird.io/a", None));
        assert_eq!(Open, nb("https://nb.example.org/oauth2/device", own));
        assert_eq!(Ask, nb("https://login.netbird.io/activate", own));
        assert_eq!(Refuse, nb("http://login.netbird.io/activate", None));
    }

    #[test]
    fn a_sign_in_waits_from_its_link_until_running() {
        assert!(pending("https://login.tailscale.com/a/1", Some("NeedsLogin"), false));
        // A restarted engine: no link yet, not signed in. The sign-in still waits.
        assert!(pending("", Some("NoState"), true));
        assert!(pending("", Some("Starting"), true));
        assert!(!pending("", Some("Running"), true));
        assert!(!pending("", Some("Starting"), false));
        // Signed in, whatever link still lingers.
        assert!(!pending("https://hs.example.net/login", Some("Running"), true));
    }

    #[test]
    fn a_custom_server_opens_only_on_its_own_port() {
        let custom = Some("https://hs.example.net:8443/Team");
        assert_eq!(Open, v("https://HS.example.net.:8443/login", custom));
        assert_eq!(Ask, v("https://hs.example.net:9443/login", custom));
        assert_eq!(Ask, v("https://hs.example.net/login", custom));
        assert_eq!(
            Some("hs.example.net:9443".into()),
            check("https://hs.example.net:9443/login", custom, tailscale_host).destination
        );
        assert_eq!(Open, v("https://hs.example.net/login", Some("https://hs.example.net:443")));
        assert_eq!(Ask, v("https://hs.example.net/login", Some("https://hs.example.net:/Team")));
    }

    #[test]
    fn a_blank_saved_server_is_not_the_default() {
        assert_eq!(Ask, v("https://login.tailscale.com/a/x", Some("  ")));
        assert!(!same_server(Some("  "), None) && same_server(Some("  "), Some("  ")));
    }

    #[test]
    fn a_server_is_the_same_however_it_is_written() {
        let hs = Some("https://hs.example.net/Team");
        for same in ["HTTPS://HS.example.net.:443/Team/", " https://hs.example.net/Team "] {
            assert!(same_server(hs, Some(same)), "{same}");
        }
        for other in ["https://hs.example.net", "https://hs.example.net/team", "https://hs.example.net:8443/Team"] {
            assert!(!same_server(hs, Some(other)), "{other}");
        }
        assert!(same_server(None, None) && !same_server(None, hs));
        assert!(same_server(Some("https://login.tailscale.com/"), None));
        assert!(!same_server(Some("https://hs.tailscale.com"), None));
    }

    /// The way just tried wins; with none (an older sign-in, or the app closed meanwhile) a saved key means the key.
    #[test]
    fn the_method_is_decided_once_the_node_runs() {
        let runs = |was, trying, key_saved| sign_in("Running", was, trying, key_saved);
        for new in [Unknown, Asks, Listed] {
            assert_eq!(Browser, runs(new, Some(Browser), true));
            assert_eq!(Key, runs(new, Some(Key), false));
            assert_eq!(Key, runs(new, None, true));
            assert_eq!(Browser, runs(new, None, false));
        }
        // Decided once: a later run never changes it.
        assert_eq!(Key, runs(Key, Some(Browser), false));
        assert_eq!(Browser, runs(Browser, None, true));
    }

    /// Needing to sign in again forgets it, but not that the tailnet lists this computer; starting, stopping or waiting
    /// for approval keeps what was known.
    #[test]
    fn the_method_is_forgotten_only_when_sign_in_is_needed() {
        for s in [Key, Browser, Unknown, Listed] {
            assert_eq!(Listed, sign_in("NeedsLogin", s, Some(Key), true), "{s:?}");
        }
        assert_eq!(Asks, sign_in("NeedsLogin", Asks, None, true));
        assert_eq!([Listed; 2], [Asks, Listed].map(|s| sign_in("NeedsMachineAuth", s, Some(Key), false)));
        for s in ["", "NoState", "Starting", "Stopped", "NeedsMachineAuth"] {
            assert_eq!(Key, sign_in(s, Key, Some(Browser), false), "{s}");
            assert_eq!(Unknown, sign_in(s, Unknown, Some(Key), true), "{s}");
        }
    }

    /// A node from an older version counts as signed in, never as signed out: signing in again would delete a node that
    /// works.
    #[test]
    fn an_older_sign_in_counts_as_signed_in() {
        assert_eq!(Some(Unknown), signed_in(Some(SignIn::of("1"))));
        assert_eq!(Some(Key), signed_in(Some(Key)));
        assert_eq!([None; 3], [None, Some(Asks), Some(Listed)].map(signed_in));
    }

    /// Only a computer that never got further than asking to sign in is on no tailnet's list.
    #[test]
    fn a_computer_stays_listed_when_its_sign_in_ends() {
        assert!([Key, Browser, Unknown, Listed].iter().all(|s| joined(Some(*s))));
        assert!(!joined(None) && !joined(Some(Asks)));
    }

    /// Only what the engine says of the node's own files, not every failure of a start with Tailscale.
    #[test]
    fn unreadable_keys_are_told_from_other_failures() {
        let start = "start service: post-start endpoint: post-start endpoint/tailscale[ts]: ";
        for e in [
            "tsnet: failed to migrate existing TPM-sealed state file to plaintext format: failed to unmarshal \"/x/tailscaled.state\": unexpected end of JSON input",
            "tsnet: starting backend: initMachineKeyLocked: invalid key in _machinekey key of FileStore(\"/x/tailscaled.state\")",
            "tsnet: NewLocalBackend: unmarshaling known profiles: invalid character 'g'",
            "tsnet: logpolicy.LoadConfig for /x/tailscaled.log.conf: invalid character 'g'",
        ] {
            assert!(unreadable(&format!("{start}{e}")), "{e}");
        }
        for e in ["tsnet: open /x/tailscaled.state.tmp1: no space left on device", "tsnet: netmon.New: no route", "TUN"]
        {
            assert!(!unreadable(&format!("{start}{e}")), "{e}");
        }
    }

    #[test]
    fn a_control_server_is_an_address_its_paths_can_follow() {
        for (url, host, port) in [
            (" https://HS.example.com:8443/Team%20East/ ", "hs.example.com", 8443),
            ("HTTPS://controlplane.Tailscale.com.", "controlplane.tailscale.com", 443),
            ("https://1hs", "1hs", 443),
            ("https://192.168.1.9:8080", "192.168.1.9", 8080),
            ("https://[2001:DB8::1]:8443", "[2001:db8::1]", 8443),
            ("https://[fe80::1%25eth0]", "[fe80::1%25eth0]", 443),
        ] {
            let c = control(url).expect(url);
            assert_eq!((host, port), (c.host.as_str(), c.port), "{url}");
            assert!(c.url.starts_with("https://") && c.url.ends_with(&url.trim()[8..]), "{url}");
        }
        for url in [
            "",
            "hs.example.com",
            "http://hs.example.com",
            "https://hs.example.com:",
            "https://hs.example.com:+80",
            "https://hs.example.com:65536",
            "https://hs.example.com:0",
            "https://hs.example.com/Team|East",
            "https://hs.example.com/a b",
            "https://hs.example.com/%zz",
            "https://hs.example.com/team?region=east",
            "https://hs.example.com/team#id",
            "https://me@hs.example.com",
            "https://hs..example.com",
            "https://hs.1",
            "https://300.1.1.1",
            "https://[::1",
            "https://[hs.example.com]",
            "https://[fe80::1%]",
        ] {
            assert!(control(url).is_none(), "{url}");
        }
    }

    #[test]
    fn tailscale_links_open_with_the_default_server() {
        assert_eq!(Open, v("https://login.tailscale.com/a/1a2b3c", None));
        assert_eq!(Open, v("https://LOGIN.Tailscale.com./a/1a2b3c", None));
        assert_eq!(Open, v("https://login.tailscale.com/a/x", Some("https://controlplane.tailscale.com")));
    }

    #[test]
    fn headscale_links_open_only_on_its_own_host() {
        assert_eq!(Open, v("https://hs.example.net/register/nodekey:abc", Some("https://hs.example.net")));
        assert_eq!(Open, v("https://hs.example.net:8443/oidc/register/x", Some("https://hs.example.net:8443/")));
        assert_eq!(Ask, v("https://login.tailscale.com/a/x", Some("https://hs.example.net")));
        assert_eq!(Ask, v("https://idp.example.org/auth", Some("https://hs.example.net")));
        assert_eq!(Ask, v("https://login.tailscale.com/a/x", Some("https://other.tailscale.com")));
    }

    #[test]
    fn an_unreadable_custom_server_trusts_nothing() {
        assert_eq!(Ask, v("https://login.tailscale.com/a/x", Some("hs example net")));
        assert_eq!(Ask, v("https://login.tailscale.com/a/x", Some("not-a-url")));
    }

    #[test]
    fn lookalike_hosts_ask() {
        assert_eq!(Ask, v("https://login.tailscale.com.evil.example/a/x", None));
        assert_eq!(Ask, v("https://eviltailscale.com/a/x", None));
        assert_eq!(Some("evil.example".to_string()), check("https://evil.example/a", None, tailscale_host).destination);
    }

    #[test]
    fn the_launched_link_is_the_cleaned_one() {
        let r = check("  HTTPS://login.tailscale.com/a/x?y=1  ", None, tailscale_host);
        assert_eq!(Open, r.verdict);
        assert_eq!(Some("https://login.tailscale.com/a/x?y=1".to_string()), r.url);
    }

    #[test]
    fn non_web_or_malformed_links_never_open() {
        for u in [
            "http://login.tailscale.com/a/x",
            "intent://scan/#Intent;scheme=zxing;package=com.example;end",
            "javascript:alert(1)",
            "market://details?id=x",
            "https://user:pw@login.tailscale.com/a/x",
            "https:///a/x",
            "not a url",
            "https://login.tailscale.com:65536/a",
            "https://login.tailscale.com:0/a",
        ] {
            let r = check(u, None, tailscale_host);
            assert_eq!(Refuse, r.verdict, "{u}");
            assert_eq!(None, r.url, "{u}");
        }
        assert_eq!(Open, v("https://login.tailscale.com:443/a", None));
        assert_eq!(Open, v("https://login.tailscale.com:1/a", None));
        assert_eq!(Open, v("https://login.tailscale.com:65535/a", None));
        // Internationalised hosts fail closed (java.net.URI gives no host); their punycode form works.
        assert_eq!(Refuse, v("https://bücher.example/auth", Some("https://bücher.example")));
        assert_eq!(Open, v("https://xn--bcher-kva.example/auth", Some("https://xn--bcher-kva.example")));
    }
}
