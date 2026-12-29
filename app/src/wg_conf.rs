//! WireGuard configs: reading a .conf into a peer, with the rules an import must meet.

use crate::addr;
use crate::compiler::ipv4;
use crate::error::Result;
use crate::manual::{invalid, length, lines, require};
use crate::model::WgPeer;
use indexmap::IndexMap;
use regex::Regex;
use std::sync::LazyLock;

static KEY: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^[A-Za-z0-9+/]{43}=$").unwrap());
static LABEL: LazyLock<Regex> =
    LazyLock::new(|| Regex::new("^[A-Za-z0-9_](?:[A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?$").unwrap());
const AMNEZIA: &[&str] =
    &["jc", "jmin", "jmax", "s1", "s2", "s3", "s4", "h1", "h2", "h3", "h4", "i1", "i2", "i3", "i4", "i5"];
// A [Peer] header at the start of a line (after \n, \r or \r\n), letter case aside.
static PEER: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?imR)^[[:space:]]*\[peer\]").unwrap());

const NO_HOST_PORT: &str = "Endpoint needs host:port";
const BAD_HOST: &str = "Endpoint has an invalid host";
const BAD_RANGE: &str = "Invalid AllowedIPs range in the config";

/// Fails unless `endpoint` is `host:port` with a DNS name or an IPv4 address, or `[IPv6]:port`: what the engine reads as
/// an address or a name to look up. Neither part is quoted in the error. Nothing is looked up here.
fn check_endpoint(endpoint: &str) -> Result<()> {
    let (host, port) = match endpoint.strip_prefix('[') {
        Some(rest) => rest.split_once("]:"),
        None => endpoint.rsplit_once(':'),
    }
    .ok_or_else(|| invalid(NO_HOST_PORT))?;
    require!(if endpoint.starts_with('[') { ipv6(host) } else { hostname(host) }, "{BAD_HOST}");
    require!(
        port.bytes().all(|b| b.is_ascii_digit()) && port.parse().is_ok_and(|p| (1..=65535).contains(&p)),
        "{NO_HOST_PORT}"
    );
    Ok(())
}

/// A dotted IPv4 address, or a DNS name (an all-numeric one is no name, so it must be a valid address).
fn hostname(h: &str) -> bool {
    if h.bytes().all(|b| b.is_ascii_digit() || b == b'.') {
        return ipv4(h).is_some();
    }
    h.len() <= 253 && h.strip_suffix('.').unwrap_or(h).split('.').all(|l| LABEL.is_match(l))
}

/// An IPv6 address in text form; no zone.
pub(crate) fn ipv6(h: &str) -> bool {
    h.parse::<std::net::Ipv6Addr>().is_ok()
}

/// Parses a wg-quick style .conf (one peer). Fails with [`Error::Invalid`] and a readable reason.
pub fn parse(raw: &str, name: &str) -> Result<WgPeer> {
    let text = raw.strip_prefix('\u{FEFF}').unwrap_or(raw); // a byte-order mark some editors write first
    require!(length(text) <= 16_384, "That file is too large for a WireGuard config");
    require!(PEER.find_iter(text).count() == 1, "Config must have exactly one [Peer]");
    let mut kv: IndexMap<String, String> = IndexMap::new();
    let mut section = String::new();
    for l in lines(text) {
        let line = l.split_once('#').map_or(l, |(before, _)| before).trim();
        if line.starts_with('[') {
            section = line.to_lowercase();
            continue;
        }
        let k = line.split_once('=').map_or("", |(k, _)| k).trim().to_lowercase();
        if k.is_empty() {
            continue;
        }
        require!(!AMNEZIA.contains(&k.as_str()), "Obfuscated (AmneziaWG) configs aren't supported");
        let key = format!("{section}.{k}");
        let v = line.split_once('=').map_or(line, |(_, v)| v).trim();
        match kv.get_mut(&key) {
            Some(had) => {
                had.push(',');
                had.push_str(v);
            }
            None => {
                kv.insert(key, v.to_string());
            }
        }
    }
    let need = |k: &str| {
        kv.get(k)
            .cloned()
            .ok_or_else(|| invalid(format!("Missing {} in the config", k.split_once('.').map_or(k, |(_, n)| n))))
    };
    let list = |k: &str| -> Vec<String> {
        kv.get(k)
            .map_or("", String::as_str)
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(String::from)
            .collect()
    };
    // A bad key is named by its field and never quoted.
    let key = |k: &str, field: &str| -> Result<String> {
        let v = need(k)?;
        require!(valid_wg_key(&v), "Invalid {field} in the config");
        Ok(v)
    };
    let endpoint = need("[peer].endpoint")?;
    check_endpoint(&endpoint)?;
    let private_key = key("[interface].privatekey", "PrivateKey")?;
    // A bare "10.0.0.2" is a host address; the engine needs the prefix.
    let address: Vec<String> = list("[interface].address")
        .into_iter()
        .filter(|a| !a.contains(':'))
        .map(|a| if a.contains('/') { a } else { format!("{a}/32") })
        .collect();
    require!(!address.is_empty(), "Config has no IPv4 address");
    // The engine refuses a whole setup over one bad address, so each is checked here (IPv4 only: IPv6 is dropped).
    require!(address.iter().all(|a| ipv4(a).is_some()), "Invalid Address in the config");
    let public_key = key("[peer].publickey", "PublicKey")?;
    let preshared_key =
        kv.contains_key("[peer].presharedkey").then(|| key("[peer].presharedkey", "PresharedKey")).transpose()?;
    let allowed_ips: Vec<String> = list("[peer].allowedips").into_iter().filter(|a| !a.contains(':')).collect();
    require!(!allowed_ips.is_empty(), "Config has no IPv4 AllowedIPs");
    // The range is not quoted: what was pasted into the wrong line could be a key or a password.
    require!(allowed_ips.iter().all(|a| ipv4(a).is_some()), "{BAD_RANGE}");
    let dns = list("[interface].dns").into_iter().filter(|d| addr::bare(d)).collect();
    let mtu = kv.get("[interface].mtu").and_then(|m| m.parse::<i32>().ok()).map_or(1420, |m| m.clamp(1280, 1500));
    let keepalive = match kv.get("[peer].persistentkeepalive") {
        None => None,
        Some(v) if v.eq_ignore_ascii_case("off") => Some(0),
        Some(v) => Some(
            v.parse::<i32>()
                .ok()
                .filter(|n| (0..=65535).contains(n))
                .ok_or_else(|| invalid("Invalid PersistentKeepalive in the config"))?,
        ),
    };
    Ok(WgPeer {
        name: name.into(),
        private_key,
        address,
        public_key,
        preshared_key,
        endpoint,
        allowed_ips,
        dns,
        mtu,
        keepalive,
        vmess: None,
        ss: None,
        junk: 0,
    })
}

/// Whether `p`'s ranges together cover every IPv4 address; none = one of them is malformed.
pub fn full_tunnel(p: &WgPeer) -> Option<bool> {
    let mut ranges = p
        .allowed_ips
        .iter()
        .map(|it| {
            let (a, len) = ipv4(it)?;
            let start = a & ((0xFFFF_FFFFu64 << (32 - len)) & 0xFFFF_FFFF);
            Some((start, start + (1u64 << (32 - len))))
        })
        .collect::<Option<Vec<_>>>()?;
    ranges.sort_by_key(|(start, _)| *start);
    let mut covered = 0u64; // every address below this is in some range
    for (start, end) in ranges {
        if start <= covered {
            covered = covered.max(end);
        }
    }
    Some(covered >= 1 << 32)
}

/// Fails unless `p` sends all IPv4 traffic through its peer, as a route (an app's exit) must: 0.0.0.0/0, or ranges
/// that together cover every address (0.0.0.0/1 and 128.0.0.0/1). Subnet-only profiles belong under Home.
pub fn require_full_tunnel(p: &WgPeer) -> Result<()> {
    require!(
        full_tunnel(p).ok_or_else(|| invalid(BAD_RANGE))?,
        "{}",
        if p.allowed_ips.iter().any(|it| it.starts_with("0.0.0.0/") || it.starts_with("1.0.0.0/")) {
            "This config leaves out some addresses (private ranges, for example). Use a config whose AllowedIPs is 0.0.0.0/0 for an app's exit".to_string()
        } else {
            format!(
                "This config only reaches {}; import it under Settings → Local & home access → Home WireGuard tunnel instead",
                p.allowed_ips.join(", ")
            )
        }
    );
    Ok(())
}

/// A WireGuard key as the engine reads it: 32 bytes in padded standard Base64 (it refuses one without the final `=`).
pub fn valid_wg_key(k: &str) -> bool {
    KEY.is_match(k)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::Error;
    use crate::model::{Location, Route};

    fn rejects<T: std::fmt::Debug>(why: &str, r: Result<T>) {
        match r {
            Err(Error::Invalid(m)) => {
                assert!(m.to_lowercase().contains(&why.to_lowercase()), "'{m}' should mention '{why}'")
            }
            other => panic!("expected rejection mentioning '{why}', got {other:?}"),
        }
    }

    /// A config with `line` ("Key = value") in the place of the good line for that key, or added to [Interface].
    fn with(line: &str) -> String {
        let key = "A".repeat(43) + "=";
        let good = format!(
            "[Interface]\nPrivateKey = {key}\nAddress = 10.0.0.2/32\n[Peer]\nPublicKey = {key}\nEndpoint = 203.0.113.1:51820\nAllowedIPs = 0.0.0.0/0\n"
        );
        let name = line.split_once('=').unwrap().0;
        match good.lines().find(|l| l.starts_with(name)) {
            Some(old) => good.replace(old, line),
            None => good.replacen("[Interface]", &format!("[Interface]\n{line}"), 1),
        }
    }

    fn refused(text: &str) -> String {
        match parse(text, "x") {
            Err(Error::Invalid(m)) => m,
            other => panic!("accepted: {other:?}"),
        }
    }

    #[test]
    fn keys_must_be_in_the_engines_form() {
        let a = |n: usize| "A".repeat(n);
        assert!(valid_wg_key(&(a(43) + "=")));
        for bad in [a(43), a(42) + "==", format!("-_{}=", a(41)), a(44) + "=", format!(" {}=", a(43)), String::new()] {
            assert!(!valid_wg_key(&bad), "{bad}");
        }
    }

    #[test]
    fn wireguard_addresses_are_checked() {
        for bad in ["300.1.1.1/32", "10.0.0.2/99", "10.0.0.2/33", "10.0.0.x", "10.0.0.2/32, 1.2.3.999"] {
            assert_eq!("Invalid Address in the config", refused(&with(&format!("Address = {bad}"))), "{bad}");
        }
        let good = parse(&with("Address = 10.0.0.2, 10.1.0.5/24, fd00::2/64"), "x").unwrap();
        assert_eq!(vec!["10.0.0.2/32", "10.1.0.5/24"], good.address);
    }

    #[test]
    fn wireguard_other_fields_are_checked() {
        let endpoint = |e: &str| with(&format!("Endpoint = {e}"));
        for good in [
            "203.0.113.1:51820",
            "vpn.example.net:51820",
            "[2001:db8::1]:51820",
            "[::1]:1",
            "[::ffff:192.0.2.1]:443",
            "[2001:db8:0:0:0:0:0:1]:51820",
            "x:1",
            "a-1.b_c.example.:65535",
        ] {
            assert_eq!(good, parse(&endpoint(good), "x").unwrap().endpoint);
        }
        for bad in [
            "203.0.113.1:0",
            "51820",
            "[2001:db8::1]",
            "[2001:db8::1]51820",
            "203.0.113.1:+51",
            "203.0.113.1:",
            "x:65536",
        ] {
            assert_eq!(NO_HOST_PORT, refused(&endpoint(bad)), "{bad}");
        }
        for bad in [
            "bad host:51820",
            ":51820",
            "[2001:db8:::1]:51820",
            "[1:2:3:4:5:6:7:8:9]:1",
            "[fe80::1%wlan0]:1",
            "[::1.2.3.999]:1",
            "[]:1",
            "999.1.2.3:51820",
            "1.2.3:51820",
            "-a.example:1",
            "a..example:1",
            "a/b:1",
            "2001:db8::1:51820",
        ] {
            assert_eq!(BAD_HOST, refused(&endpoint(bad)), "{bad}");
        }
        // A word pasted into the wrong line is never shown back.
        for bad in ["0.0.0.0/0, 10.0.0.0/40", "0.0.0.0/0, rosebud"] {
            assert_eq!(BAD_RANGE, refused(&with(&format!("AllowedIPs = {bad}"))));
        }
        // Keys are named by their field and never quoted: this one has the right length, but holds 33 bytes.
        let secret = "Zm9vYmFyZm9vYmFyZm9vYmFyZm9vYmFyZm9vYmFyZm9v";
        assert_eq!("Invalid PrivateKey in the config", refused(&with(&format!("PrivateKey = {secret}"))));
        assert_eq!("Invalid PublicKey in the config", refused(&with("PublicKey = short")));
        let preshared = with("Address = 10.0.0.2/32").replace("[Peer]", "[Peer]\nPresharedKey = nope");
        assert_eq!("Invalid PresharedKey in the config", refused(&preshared));
        // A DNS entry the engine can't take is left out, not passed on.
        let dns = parse(&with("DNS = 1.1.1.1, 1.2.3.999, 9.9.9.9/8, corp.example"), "x").unwrap().dns;
        assert_eq!(vec!["1.1.1.1"], dns);
    }

    #[test]
    fn wire_guard_import_rules_for_routes_and_amnezia() {
        let key = "A".repeat(43) + "=";
        let conf = |allowed: &str, extra: &str| {
            format!(
                "[Interface]\nPrivateKey = {key}\nAddress = 10.0.0.2/32\n{extra}\n[Peer]\nPublicKey = {key}\nEndpoint = 203.0.113.1:51820\nAllowedIPs = {allowed}\n"
            )
        };
        let full = parse(&conf("0.0.0.0/0, ::/0", ""), "x").unwrap();
        require_full_tunnel(&full).unwrap();
        assert_eq!(vec!["0.0.0.0/0"], full.allowed_ips);
        let subnet = parse(&conf("10.0.0.0/24, 192.168.1.0/24", ""), "x").unwrap();
        assert_eq!(vec!["10.0.0.0/24", "192.168.1.0/24"], subnet.allowed_ips);
        rejects(
            "only reaches 10.0.0.0/24, 192.168.1.0/24; import it under Settings → Local & home access → Home WireGuard tunnel",
            require_full_tunnel(&subnet),
        );
        assert!(!Route { wg: Some(subnet), ..Route::new("r", Location::default()) }.checks_internet());
        // Ranges that together cover every IPv4 address are a full tunnel too, in any order, overlapping or not.
        for all in [
            "0.0.0.0/1, 128.0.0.0/1",
            "128.0.0.0/1, 0.0.0.0/1",
            "0.0.0.0/2, 64.0.0.0/2, 128.0.0.0/2, 192.0.0.0/2",
            "0.0.0.0/1, 0.0.0.0/0",
            "0.0.0.0/1, 64.0.0.0/2, 128.0.0.0/1",
        ] {
            let peer = parse(&conf(all, ""), "x").unwrap();
            require_full_tunnel(&peer).unwrap();
            // Its health is checked against the internet, unless the user said otherwise.
            let r = Route { wg: Some(peer), ..Route::new("r", Location::default()) };
            assert!(r.checks_internet());
            assert!(!Route { check_internet: Some(false), ..r }.checks_internet());
        }
        // A malformed range is refused, never silently dropped.
        for bad in ["0.0.0.0/1, 128.0.0.0/1, 999.1.1.1/32", "0.0.0.0/33"] {
            rejects(BAD_RANGE, parse(&conf(bad, ""), "x"));
            rejects(BAD_RANGE, require_full_tunnel(&WgPeer { allowed_ips: vec![bad.into()], ..full.clone() }));
        }
        // A gap of even one address, or the official app's "exclude private IPs" list, is not.
        rejects("leaves out some addresses", require_full_tunnel(&parse(&conf("0.0.0.0/1, 128.0.0.0/2, 192.0.0.0/3, 224.0.0.0/4, 240.0.0.0/5, 248.0.0.0/6, 252.0.0.0/7, 254.0.0.0/8, 255.0.0.0/9, 255.128.0.0/10, 255.192.0.0/11, 255.224.0.0/12, 255.240.0.0/13, 255.248.0.0/14, 255.252.0.0/15, 255.254.0.0/16, 255.255.0.0/17, 255.255.128.0/18, 255.255.192.0/19, 255.255.224.0/20, 255.255.240.0/21, 255.255.248.0/22, 255.255.252.0/23, 255.255.254.0/24, 255.255.255.0/25, 255.255.255.128/26, 255.255.255.192/27, 255.255.255.224/28, 255.255.255.240/29, 255.255.255.248/30, 255.255.255.252/31, 255.255.255.254/32", ""), "x").unwrap()));
        rejects("leaves out some addresses", require_full_tunnel(&parse(&conf("0.0.0.0/5, 8.0.0.0/7, 11.0.0.0/8, 12.0.0.0/6, 16.0.0.0/4, 32.0.0.0/3, 64.0.0.0/2, 128.0.0.0/3, 160.0.0.0/5, 168.0.0.0/6, 172.0.0.0/12, 172.32.0.0/11, 172.64.0.0/10, 172.128.0.0/9, 173.0.0.0/8, 174.0.0.0/7, 176.0.0.0/4, 192.0.0.0/9, 192.128.0.0/11, 192.160.0.0/13, 192.169.0.0/16, 192.170.0.0/15, 192.172.0.0/14, 192.176.0.0/12, 192.192.0.0/10, 193.0.0.0/8, 194.0.0.0/7, 196.0.0.0/6, 200.0.0.0/5, 208.0.0.0/4, 224.0.0.0/3", ""), "x").unwrap()));
        for k in ["Jc", "Jmin", "Jmax", "S1", "S2", "H1", "H2", "H3", "H4", "I1", "I5"] {
            rejects(
                "Obfuscated (AmneziaWG) configs aren't supported",
                parse(&conf("0.0.0.0/0", &format!("{k} = 5")), "x"),
            );
        }
        rejects("AmneziaWG", parse(&conf("0.0.0.0/0", "").replace("Endpoint", "jc = 4\nEndpoint"), "x"));
    }
}
