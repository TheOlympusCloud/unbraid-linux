//! Tailscale's sign-in: the link checked before it is opened, and the control server's address.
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
const TAILSCALE_CONTROL: [&str; 2] = ["controlplane.tailscale.com", "login.tailscale.com"];

/// An https:// address: `url` cleaned as [`Check::url`] is, `host` lowercase and without a final dot, a literal IPv6
/// address in its brackets.
pub struct HttpsEndpoint {
    pub url: String,
    pub host: String,
    pub port: u16,
}

/// Whether a sign-in waits, from a Tailscale status: no once signed in (Running), yes with a sign-in link, else as
/// `was`. A restarted engine reports no link at first: that alone never ends a sign-in.
pub fn pending(auth_url: &str, backend: Option<&str>, was: bool) -> bool {
    backend != Some("Running") && (was || !auth_url.is_empty())
}

pub fn check(url: &str, control_url: Option<&str>) -> Check {
    let Some(link) = https(url, false) else {
        return Check { verdict: Verdict::Refuse, url: None, destination: None };
    };
    // No control server set, or Tailscale's own: Tailscale's hosts are trusted. A custom server (even one that can't be
    // read) trusts only its own address, so a typo never widens trust to Tailscale.
    let trusted = match control_url.map(control) {
        None => tailscale_host(&link.host),
        Some(Some(c)) if TAILSCALE_CONTROL.contains(&c.host.as_str()) => tailscale_host(&link.host),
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

pub fn tailscale_host(host: &str) -> bool {
    host == "tailscale.com" || host.ends_with(".tailscale.com")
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
    use Verdict::*;

    fn v(url: &str, control: Option<&str>) -> Verdict {
        check(url, control).verdict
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
        assert_eq!(Some("hs.example.net:9443".into()), check("https://hs.example.net:9443/login", custom).destination);
        assert_eq!(Open, v("https://hs.example.net/login", Some("https://hs.example.net:443")));
        assert_eq!(Ask, v("https://hs.example.net/login", Some("https://hs.example.net:/Team")));
    }

    #[test]
    fn a_blank_saved_server_is_not_the_default() {
        assert_eq!(Ask, v("https://login.tailscale.com/a/x", Some("  ")));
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
        assert_eq!(Some("evil.example".to_string()), check("https://evil.example/a", None).destination);
    }

    #[test]
    fn the_launched_link_is_the_cleaned_one() {
        let r = check("  HTTPS://login.tailscale.com/a/x?y=1  ", None);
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
            let r = check(u, None);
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
