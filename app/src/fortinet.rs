//! FortiGate SSL VPN servers, the ones FortiClient and openfortivpn connect to: an openfortivpn config file read into
//! one, what a typed one must be, and the engine's endpoint for it. The engine connects with its own FortiGate client
//! (sing-box's OpenConnect endpoint, `fortinet` flavour), so no openfortivpn or pppd runs as root beside it; the
//! gateway's certificate is checked as openfortivpn's `trusted-cert` says (an engine patch), else by the system's
//! trusted authorities.

use crate::error::{Error, Result};
use crate::manual::require;
use crate::model::FortiProfile;
use regex::Regex;
use serde_json::{Map, Value, json};
use std::sync::LazyLock;

/// A host name of one label or more, or an IPv4 address, then an optional port.
static GATEWAY: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"^([A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*)(:(\d{1,5}))?$",
    )
    .unwrap()
});

/// openfortivpn settings that change how it signs in or what it trusts, which unbraid can't do the same way.
const REFUSED: &[(&str, &str)] = &[
    ("user-cert", "Signing in with a certificate isn't supported"),
    ("user-key", "Signing in with a certificate isn't supported"),
    ("ca-file", "A CA file isn't supported. Use trusted-cert with the gateway certificate's SHA-256 instead"),
    ("insecure-ssl", "insecure-ssl (weak ciphers and old TLS) isn't supported: unbraid connects with current TLS only"),
    ("otp", "Two-factor codes aren't supported"),
    ("saml-login", "Single sign-on (SAML) isn't supported"),
];

/// `host` and port of `gateway` ("vpn.example.com", "vpn.example.com:10443"); a pasted `https://…/` is read too.
pub fn gateway(text: &str) -> Option<(String, u16)> {
    let t = text.trim();
    let t = t.strip_prefix("https://").unwrap_or(t);
    let t = t.strip_suffix('/').unwrap_or(t);
    let g = GATEWAY.captures(t)?;
    let port = match g.get(6) {
        Some(p) => p.as_str().parse::<u16>().ok().filter(|p| *p > 0)?,
        None => 443,
    };
    Some((g[1].to_lowercase(), port))
}

/// openfortivpn's `trusted-cert` values in `text` (commas, spaces or new lines between them; colons and upper case
/// allowed): each a certificate's SHA-256 in lower-case hex, or none while one isn't.
pub fn trusted_certs(text: &str) -> Option<Vec<String>> {
    let mut out: Vec<String> = vec![];
    for t in text.split([',', ' ', '\t', '\n', '\r']).filter(|t| !t.is_empty()) {
        let hex: String = t.chars().filter(|c| *c != ':').collect::<String>().to_lowercase();
        if hex.len() != 64 || !hex.chars().all(|c| c.is_ascii_hexdigit()) {
            return None;
        }
        if !out.contains(&hex) {
            out.push(hex);
        }
    }
    Some(out)
}

/// A server typed in its prompt, or why it can't be one.
pub fn typed(
    name: &str,
    gateway_text: &str,
    username: &str,
    password: &str,
    realm: &str,
    certs: &str,
) -> Result<FortiProfile> {
    let Some((host, port)) = gateway(gateway_text) else {
        return Err(Error::Invalid("Type the gateway's address, e.g. vpn.example.com or vpn.example.com:10443".into()));
    };
    let trusted_cert = trusted_certs(certs).ok_or_else(|| {
        Error::Invalid(
            "A trusted certificate is its SHA-256: 64 hexadecimal characters, as openfortivpn shows it".into(),
        )
    })?;
    let p = FortiProfile {
        name: name.trim().into(),
        gateway: if port == 443 { host } else { format!("{host}:{port}") },
        username: username.trim().into(),
        password: password.into(),
        realm: realm.trim().into(),
        trusted_cert,
    };
    check(&p)?;
    Ok(p)
}

/// An openfortivpn config file (`key = value` lines) as a server named `name`, checked as [`typed`] checks one.
pub fn parse(text: &str, name: &str) -> Result<FortiProfile> {
    let p = read(text, name)?;
    typed(&p.name, &p.gateway, &p.username, &p.password, &p.realm, &p.trusted_cert.join(","))
}

/// What an openfortivpn config file says, unchecked but for its host and what unbraid can't honour (which fail with
/// why): a login may be missing, as openfortivpn asks for it. Routing, DNS and pppd settings are left out: unbraid
/// decides what goes through the tunnel.
pub fn read(text: &str, name: &str) -> Result<FortiProfile> {
    let (mut host, mut port, mut user, mut pass, mut realm, mut certs) =
        (None, None, String::new(), String::new(), String::new(), vec![]);
    let lines = text.lines().map(str::trim).zip(1..).filter(|(l, _)| !l.is_empty() && !l.starts_with('#'));
    for (line, n) in lines {
        // The line is not quoted: it could be a password.
        let Some((k, v)) = line.split_once('=') else {
            return Err(Error::Invalid(format!("Not an openfortivpn config: line {n} has no =")));
        };
        let (k, v) = (k.trim(), v.trim());
        if let Some((_, why)) = REFUSED.iter().find(|(r, _)| *r == k)
            && !(k == "insecure-ssl" && v == "0")
        {
            return Err(Error::Invalid((*why).into()));
        }
        match k {
            "host" => host = Some(v.to_string()),
            "port" => port = Some(v.to_string()),
            "username" => user = v.into(),
            "password" => pass = v.into(),
            "realm" => realm = v.into(),
            "trusted-cert" => certs.push(v.to_string()),
            _ => {}
        }
    }
    let Some(host) = host.filter(|h| !h.is_empty()) else {
        return Err(Error::Invalid("Not an openfortivpn config: it names no host".into()));
    };
    let gateway = match port {
        Some(p) => format!("{host}:{p}"),
        None => host,
    };
    Ok(FortiProfile { name: name.into(), gateway, username: user, password: pass, realm, trusted_cert: certs })
}

/// Whether `text` reads as an openfortivpn config rather than an OpenVPN one: a `host = …` line, `key = value` only.
pub fn looks_like(text: &str) -> bool {
    let lines: Vec<&str> = text.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with('#')).collect();
    lines.iter().any(|l| l.split_once('=').is_some_and(|(k, _)| k.trim() == "host"))
        && lines.iter().all(|l| l.contains('='))
}

/// What a saved server must be before the engine gets it. A login with neither is refused: the engine has no way to
/// ask for one.
pub fn check(p: &FortiProfile) -> Result<()> {
    require!(!p.name.trim().is_empty(), "Give this server a name");
    require!(gateway(&p.gateway).is_some(), "The gateway's address isn't valid");
    require!(!p.username.is_empty() && !p.password.is_empty(), "A FortiGate server needs its username and password");
    require!(p.username.chars().count() <= 256 && p.password.chars().count() <= 256, "The login is too long");
    require!(
        p.realm.chars().count() <= 64 && !p.realm.chars().any(char::is_control),
        "The realm can't hold control characters or be over 64 characters"
    );
    // The address's path would drop them without a word, signing in to no realm.
    require!(p.realm != "." && p.realm != "..", "A realm can't be . or ..");
    require!(
        p.trusted_cert.iter().all(|c| c.len() == 64 && c.chars().all(|x| matches!(x, '0'..='9' | 'a'..='f'))),
        "A trusted certificate isn't a SHA-256 fingerprint"
    );
    Ok(())
}

/// The engine's endpoint for `p`, tag `tag`: the realm as the address's path, which a FortiGate sends on to its login
/// page as `?realm=` (where the engine's client reads it; the address itself may hold no query), and the trusted
/// certificates as `cert-sha256:` fingerprints (`engine/patches/sing-box-openconnect-trusted-cert.patch`).
pub fn endpoint(tag: &str, p: &FortiProfile) -> Result<Map<String, Value>> {
    check(p)?;
    let (host, port) = gateway(&p.gateway).expect("checked");
    let mut server = url::Url::parse(&format!("https://{host}:{port}/")).expect("a checked host");
    if !p.realm.is_empty() {
        server.path_segments_mut().expect("an https address").pop_if_empty().push(&p.realm);
    }
    let server = server.to_string();
    let mut e = Map::new();
    e.insert("type".into(), json!("openconnect"));
    e.insert("tag".into(), json!(tag));
    e.insert("server".into(), json!(server));
    e.insert("flavor".into(), json!("fortinet"));
    e.insert("username".into(), json!(p.username));
    e.insert("password".into(), json!(p.password));
    if !p.trusted_cert.is_empty() {
        let pins: Vec<String> = p.trusted_cert.iter().map(|c| format!("cert-sha256:{c}")).collect();
        e.insert("tls".into(), json!({"peer_fingerprint": pins}));
    }
    Ok(e)
}

#[cfg(test)]
mod tests {
    use super::*;

    const CERT: &str = "e46d4aff08ba6914e64daa85bc6112a422fa7ce16631bff0b592a28556f993db";

    fn profile() -> FortiProfile {
        FortiProfile {
            name: "Work".into(),
            gateway: "vpn.example.com:10443".into(),
            username: "ana".into(),
            password: "s3cret".into(),
            realm: String::new(),
            trusted_cert: vec![],
        }
    }

    /// A gateway is a host name or IPv4 address, with a port when it isn't 443; a pasted https address is read too.
    #[test]
    fn gateway_addresses() {
        assert_eq!(Some(("vpn.example.com".into(), 443)), gateway(" VPN.example.com "));
        assert_eq!(Some(("vpn.example.com".into(), 10443)), gateway("https://vpn.example.com:10443/"));
        assert_eq!(Some(("203.0.113.9".into(), 8443)), gateway("203.0.113.9:8443"));
        assert_eq!(Some(("fortigate".into(), 443)), gateway("fortigate"));
        for bad in ["", "vpn.example.com:0", "vpn.example.com:70000", "vpn example.com", "-vpn.example.com", "http://x"]
        {
            assert_eq!(None, gateway(bad), "{bad}");
        }
    }

    /// openfortivpn's trusted-cert: 64 hexadecimal characters each, colons and upper case read, once each.
    #[test]
    fn trusted_certificates() {
        let colons: String = CERT
            .to_uppercase()
            .as_bytes()
            .chunks(2)
            .map(|c| std::str::from_utf8(c).unwrap())
            .collect::<Vec<_>>()
            .join(":");
        assert_eq!(Some(vec![CERT.to_string()]), trusted_certs(&format!("{CERT}, {colons}")));
        assert_eq!(Some(vec![]), trusted_certs("  "));
        assert_eq!(None, trusted_certs(&CERT[1..]));
        assert_eq!(None, trusted_certs(&format!("{}g", &CERT[1..])));
    }

    /// An openfortivpn config: its login, realm and certificates are kept, a port joins the host; routing, DNS and
    /// pppd settings are left to unbraid, and what changes the sign-in or the trust is refused with why.
    #[test]
    fn openfortivpn_config() {
        let text = format!(
            "# work\nhost = vpn.example.com\nport = 10443\nusername = ana\npassword = s3=cret\nrealm = staff\n\
             trusted-cert = {CERT}\nset-routes = 0\nset-dns = 0\npppd-use-peerdns = 0\ninsecure-ssl = 0\n"
        );
        assert!(looks_like(&text));
        let p = parse(&text, "Work").unwrap();
        assert_eq!(
            FortiProfile {
                name: "Work".into(),
                gateway: "vpn.example.com:10443".into(),
                username: "ana".into(),
                password: "s3=cret".into(),
                realm: "staff".into(),
                trusted_cert: vec![CERT.into()],
            },
            p
        );
        for (line, why) in [
            ("user-cert = /etc/x.pem", "certificate"),
            ("ca-file = /etc/ca.pem", "CA file"),
            ("insecure-ssl = 1", "current TLS only"),
            ("otp = 123456", "Two-factor"),
        ] {
            let e = parse(&format!("{text}{line}\n"), "Work").unwrap_err().to_string();
            assert!(e.contains(why), "{line}: {e}");
        }
        assert!(parse("username = ana\npassword = x\n", "W").unwrap_err().to_string().contains("no host"));
        assert_eq!(
            "Not an openfortivpn config: line 3 has no =",
            read("host = vpn.example.com\n\nhunter2\n", "W").unwrap_err().to_string(),
            "never what the line says"
        );
        assert!(parse("host = vpn.example.com\nusername = ana\n", "W").unwrap_err().to_string().contains("password"));
        let ovpn = "client\nremote vpn.example.com 1194\n";
        assert!(!looks_like(ovpn));
        assert!(!looks_like("[Interface]\nPrivateKey = x\n"));
    }

    /// The engine gets the FortiGate client with the login, the realm in the address and the certificates pinned.
    #[test]
    fn endpoint_for_the_engine() {
        let e = Value::Object(endpoint("r-fg", &profile()).unwrap());
        assert_eq!(
            json!({"type": "openconnect", "tag": "r-fg", "server": "https://vpn.example.com:10443/", "flavor": "fortinet",
                   "username": "ana", "password": "s3cret"}),
            e
        );
        let p = FortiProfile {
            realm: "staff & guests".into(),
            trusted_cert: vec![CERT.into()],
            gateway: "vpn.example.com".into(),
            ..profile()
        };
        let e = endpoint("r-fg", &p).unwrap();
        assert_eq!("https://vpn.example.com/staff%20&%20guests", e["server"]);
        let slash = FortiProfile { realm: "a/b?c".into(), ..profile() };
        assert_eq!("https://vpn.example.com:10443/a%2Fb%3Fc", endpoint("r-fg", &slash).unwrap()["server"]);
        assert_eq!(json!({"peer_fingerprint": [format!("cert-sha256:{CERT}")]}), e["tls"]);
        for bad in [
            FortiProfile { password: String::new(), ..profile() },
            FortiProfile { gateway: "vpn example".into(), ..profile() },
            FortiProfile { trusted_cert: vec!["abc".into()], ..profile() },
            FortiProfile { realm: "a\nb".into(), ..profile() },
            FortiProfile { realm: ".".into(), ..profile() },
            FortiProfile { realm: "..".into(), ..profile() },
        ] {
            assert!(endpoint("r-fg", &bad).is_err(), "{bad:?}");
        }
    }

    /// A typed server: the gateway written as saved (no :443), the login trimmed but the password kept as typed.
    #[test]
    fn typed_server() {
        let p = typed(" Work ", "https://VPN.example.com:443/", " ana ", " pw ", "", "").unwrap();
        assert_eq!(
            ("Work", "vpn.example.com", "ana", " pw "),
            (p.name.as_str(), p.gateway.as_str(), p.username.as_str(), p.password.as_str())
        );
        assert!(typed("Work", "vpn.example.com", "ana", "pw", "", "nothex").is_err());
        assert!(typed("", "vpn.example.com", "ana", "pw", "", "").is_err());
    }
}
