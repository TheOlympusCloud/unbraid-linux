//! Providers where the user downloads one WireGuard key (or .conf) from the website and that single key serves every
//! server: sign-in is local, with no API to check it against (AirVPN's can also fetch the .conf with an API key). The
//! tunnel settings come from the pasted .conf when there is one, else from the provider's documented defaults; the
//! server list comes from [`KeyProvider::entries`].
//!
//! Each key provider implements [`Provider`] with the functions here, and [`KeyProvider`] for what differs.

use super::proton_auth::Session;
use super::{Provider, encode, is_io, unless_io};
use crate::catalog::{self, Entry};
use crate::error::{Error, Result};
use crate::manual::{invalid, require};
use crate::model::{Country, Link, Location, Server, WgPeer};
use crate::{addr, http, wg_conf};
use indexmap::{IndexMap, IndexSet};
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::sync::LazyLock;

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct Account {
    pub private_key: String,
    pub address: Vec<String>,
    pub dns: Vec<String>,
    pub port: i32,
    pub mtu: i32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preshared_key: Option<String>,
    /// The [Peer] key of a pasted .conf; only meaningful for providers whose servers all share one key.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub public_key: Option<String>,
    /// Settings the provider wrote into a pasted .conf as comments ([`KeyProvider::config_facts`]); none when only a key
    /// was pasted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub facts: Option<IndexMap<String, String>>,
    /// For a key the provider's API made: the API key, and the name, public key and id of the device it belongs to;
    /// `own_device` when the app made that device itself, so signing out removes it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub api_key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_id: Option<String>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub own_device: bool,
    /// When the key was made (ms since 1970); 0 = not known.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub key_at: i64,
    /// When a new key was asked for (ms), until it is saved: the provider may already have dropped the old one. 0 = none.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub renewing: i64,
    /// The provider listed another key for that renewal, even if its config wasn't ready.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub renewal_key_seen: bool,
    /// Proton's: the address of the server in the pasted .conf, and the name the file gives it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub config_ip: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub config_name: Option<String>,
    /// Proton's: whether the third-party server list may be used; none in an account saved before that was asked, which
    /// goes on using it as it did.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proton_catalogue: Option<bool>,
    /// The sign-in to Proton itself, for its own server list.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proton_session: Option<Session>,
}

fn is_zero(n: &i64) -> bool {
    *n == 0
}

impl Account {
    pub fn new(private_key: &str, address: Vec<String>, dns: Vec<String>, port: i32, mtu: i32) -> Self {
        Account {
            private_key: private_key.into(),
            address,
            dns,
            port,
            mtu,
            preshared_key: None,
            public_key: None,
            facts: None,
            api_key: None,
            device: None,
            device_key: None,
            device_id: None,
            own_device: false,
            key_at: 0,
            renewing: 0,
            renewal_key_seen: false,
            config_ip: None,
            config_name: None,
            proton_catalogue: None,
            proton_session: None,
        }
    }
}

/// What a key provider decides for itself.
pub trait KeyProvider: Provider {
    /// Comment lines ("# NetShield = 0") a provider writes into its configs that say how the key was made, to show them.
    fn config_facts(&self) -> &'static [&'static str] {
        &[]
    }
    /// How one of `config_facts` reads on the page.
    fn fact(&self, key: &str, value: &str) -> String {
        format!("{key} {value}")
    }
    /// Tunnel address when only a bare key is pasted; none if the provider assigns it per device (the .conf is then required).
    fn default_address(&self) -> Option<Vec<String>>;
    fn default_dns(&self) -> Vec<String>;
    fn default_port(&self) -> i32;
    fn default_mtu(&self) -> i32 {
        1420
    }
    fn preshared_required(&self) -> bool {
        false
    }
    /// Every port its servers take, best first; the account's own port is always tried first.
    fn ports(&self) -> Vec<i32> {
        vec![]
    }
    /// Ports its servers take on one entry address only, with that entry's number ([`Link::Wg`]); where a server's entry
    /// isn't known, another port is used.
    fn port_entry(&self) -> BTreeMap<i32, i32> {
        BTreeMap::new()
    }
    /// One host name serves many servers (AirVPN's, one per country): a pinned server is found by host and name only,
    /// never by an address another may have now.
    fn shared_hosts(&self) -> bool {
        false
    }
    /// A server's entry addresses for a tunnel's `entries`; none unless the provider has an entry setting.
    fn addresses(&self, _e: &Entry) -> Vec<String> {
        vec![]
    }
    fn entries(&self, a: &Account) -> Result<Vec<Entry>>;
    /// Whether a server key from an earlier list (a pinned or saved server) may still be used.
    fn trusts_key(&self, _key: &str, _a: &Account) -> bool {
        true
    }
    /// The server key a tunnel uses: the list's, unless the provider takes it from the account.
    fn peer_key(&self, sv: &Server, _a: &Account) -> String {
        sv.public_key.clone()
    }
    /// The servers of `all` that suit `loc`, best first, each complete enough to connect to. Providers whose list lacks
    /// addresses (Surfshark's live one) override this to resolve them.
    fn usable(&self, all: &[Entry], loc: &Location) -> Result<Vec<Entry>> {
        Ok(catalog::pick(all, loc))
    }
}

static KEY: LazyLock<Regex> = LazyLock::new(|| Regex::new("^[A-Za-z0-9+/]{43}=$").unwrap());
static MTU: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?imR)^[[:space:]]*mtu[[:space:]]*=").unwrap());
static FACT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?mR)^[[:space:]]*#[[:space:]]*([A-Za-z][A-Za-z ()-]{0,40}?)[[:space:]]*=[[:space:]]*([A-Za-z0-9 .-]{1,40})[[:space:]]*$").unwrap()
});

pub fn facts<P: KeyProvider + ?Sized>(p: &P, blob: &str) -> Option<String> {
    let keys = p.config_facts();
    if keys.is_empty() {
        return None;
    }
    let Some(f) = account(blob).ok().and_then(|a| a.facts) else { return Some(String::new()) };
    let shown: Vec<String> = keys.iter().filter_map(|k| f.get(*k).map(|v| p.fact(k, v))).collect();
    Some(if shown.is_empty() { "None in your config".into() } else { shown.join(" · ") })
}

pub fn trusts<P: KeyProvider + ?Sized>(p: &P, link: &Link, blob: &str) -> bool {
    match link {
        Link::Wg { server, peer, .. } => account(blob).is_ok_and(|a| {
            peer.private_key == a.private_key
                && peer.public_key == p.peer_key(server, &a)
                && p.trusts_key(&peer.public_key, &a)
        }),
        _ => true,
    }
}

pub fn sign_in<P: KeyProvider + ?Sized>(p: &P, input: &IndexMap<String, String>) -> Result<String> {
    encode(&read(p, input.get("key").map_or("", |k| k.trim()))?)
}

/// The account in a pasted .conf, or of a pasted key.
pub(crate) fn read<P: KeyProvider + ?Sized>(p: &P, text: &str) -> Result<Account> {
    if text.contains('[') {
        from_conf(p, text)
    } else {
        from_key(p, &text.chars().filter(|c| !c.is_whitespace()).collect::<String>())
    }
}

fn from_key<P: KeyProvider + ?Sized>(p: &P, key: &str) -> Result<Account> {
    require!(KEY.is_match(key), "That doesn't look like a WireGuard private key");
    let address = p.default_address().ok_or_else(|| {
        invalid(format!(
            "{} needs the whole downloaded .conf file: it holds this device's address and preshared key",
            p.name()
        ))
    })?;
    Ok(Account::new(key, address, p.default_dns(), p.default_port(), p.default_mtu()))
}

fn from_conf<P: KeyProvider + ?Sized>(p: &P, text: &str) -> Result<Account> {
    let c = wg_conf::parse(text, p.name())?;
    require!(!p.preshared_required() || c.preshared_key.is_some(), "That {} config has no PresharedKey line", p.name());
    let keys = p.config_facts();
    let facts = (!keys.is_empty()).then(|| {
        FACT.captures_iter(text)
            .filter_map(|m| {
                let key = m[1].trim();
                keys.contains(&key).then(|| (key.to_string(), m[2].trim().chars().take(24).collect()))
            })
            .collect()
    });
    Ok(Account {
        address: c.address.iter().map(|a| if a.contains('/') { a.clone() } else { format!("{a}/32") }).collect(),
        dns: if c.dns.is_empty() { p.default_dns() } else { c.dns },
        port: c
            .endpoint
            .rsplit(':')
            .next()
            .and_then(|port| port.parse().ok())
            .ok_or_else(|| invalid("Endpoint needs host:port"))?,
        mtu: if MTU.is_match(text) { c.mtu } else { p.default_mtu() },
        preshared_key: c.preshared_key,
        public_key: Some(c.public_key),
        facts,
        ..Account::new(&c.private_key, vec![], vec![], 0, 0)
    })
}

pub fn account(blob: &str) -> Result<Account> {
    http::parsed("the account store", || serde_json::from_str(blob))
}

pub fn countries<P: KeyProvider + ?Sized>(p: &P, blob: &str) -> Result<Vec<Country>> {
    Ok(catalog::countries(&p.entries(&account(blob)?)?))
}

pub fn connect<P: KeyProvider + ?Sized>(p: &P, loc: &Location, blob: &str) -> Result<Link> {
    let a = account(blob)?;
    link(p, loc, &a, || p.entries(&a))
}

pub fn servers<P: KeyProvider + ?Sized>(p: &P, loc: &Location, blob: &str, limit: usize) -> Result<Vec<Server>> {
    p.usable(&p.entries(&account(blob)?)?, loc)?.iter().take(limit).map(|e| catalog::server(e, None)).collect()
}

/// The current address and key of a pinned server, found by host name and name, else by IP (never by IP where servers
/// share host names, [`KeyProvider::shared_hosts`]). The pinned values stand in only when the list can't be read; a server
/// the list no longer has is an error rather than a stale endpoint.
fn refreshed<P: KeyProvider + ?Sized>(
    p: &P,
    pinned: &Server,
    loc: &Location,
    a: &Account,
    entries: impl Fn() -> Result<Vec<Entry>>,
) -> Result<(Server, Option<Entry>)> {
    let all = match entries() {
        Ok(all) => all,
        Err(e) if is_io(&e) && p.trusts_key(&p.peer_key(pinned, a), a) => return Ok((pinned.clone(), None)),
        Err(e) => return Err(e),
    };
    let name = |e: &Entry| {
        e.server_name.clone().unwrap_or_else(|| e.hostname.split('.').next().unwrap_or_default().to_string())
    };
    let named: Vec<Entry> =
        all.iter().filter(|e| e.hostname == pinned.host && name(e) == pinned.name).cloned().collect();
    let found: Vec<Entry> = if named.is_empty() && !p.shared_hosts() {
        all.into_iter().filter(|e| e.ips.contains(&pinned.ip)).collect()
    } else {
        named
    };
    let Some(first) = found.first() else { return Err(Error::NoLongerOffered(pinned.name.clone())) };
    let live = unless_io(p.usable(&found, &Location::of(&loc.provider)))?
        .and_then(|u| u.into_iter().find(|e| e.hostname == first.hostname));
    match live {
        Some(live) => Ok((catalog::server(&live, Some(&pinned.name))?, Some(live))),
        // No address for it now: keep the pinned one, but with the list's current key.
        None => Ok((
            first
                .wgpubkey
                .as_ref()
                .map_or_else(|| pinned.clone(), |k| Server { public_key: k.clone(), ..pinned.clone() }),
            None,
        )),
    }
}

pub(crate) fn link<P: KeyProvider + ?Sized>(
    p: &P,
    loc: &Location,
    a: &Account,
    entries: impl Fn() -> Result<Vec<Entry>>,
) -> Result<Link> {
    let (sv, e) = match &loc.pinned {
        Some(pinned) => refreshed(p, pinned, loc, a, entries)?,
        None => match p.usable(&entries()?, loc)?.into_iter().next() {
            Some(e) => (catalog::server(&e, None)?, Some(e)),
            None => return Err(Error::Fail(format!("No {} server for {}", p.name(), loc.label()))),
        },
    };
    tunnel(p, sv, e.as_ref(), a)
}

/// The tunnel to server `sv`; `e`: its row in the list, when it was found there.
pub(crate) fn tunnel<P: KeyProvider + ?Sized>(p: &P, sv: Server, e: Option<&Entry>, a: &Account) -> Result<Link> {
    addr::usable(&sv)?;
    let ports = p.ports();
    let ports = if ports.is_empty() {
        vec![]
    } else {
        std::iter::once(a.port).chain(ports).collect::<IndexSet<_>>().into_iter().collect()
    };
    let peer = WgPeer {
        preshared_key: a.preshared_key.clone(),
        dns: a.dns.clone(),
        mtu: a.mtu,
        ..WgPeer::new(
            &sv.name,
            &a.private_key,
            a.address.clone(),
            &p.peer_key(&sv, a),
            &format!("{}:{}", sv.ip, a.port),
            vec!["0.0.0.0/0".into()],
        )
    };
    let entries = e.map(|e| p.addresses(e)).unwrap_or_default();
    Ok(Link::Wg { server: sv, peer, ports, entries, port_entry: p.port_entry(), ways: Default::default() })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::providers::airvpn::{self, AirVpn};
    use crate::providers::proton::{PROTON, PROTON_FREE};
    use crate::providers::surfshark::{self, Surfshark};
    use crate::providers::tests::{
        by_code, by_country, fixture, input, offline, peer, pinned_to, sing_box_check, sing_box_config, surfshark_at,
        wg,
    };
    use crate::snapshot::Snapshot;
    use std::collections::HashSet;
    use std::sync::{Arc, Mutex};

    fn entry(country: &str, host: &str, key: &str, ips: &[&str]) -> Entry {
        Entry {
            vpn: "wireguard".into(),
            country: Some(country.into()),
            hostname: host.into(),
            wgpubkey: Some(key.into()),
            ips: ips.iter().map(|ip| ip.to_string()).collect(),
            ..Entry::default()
        }
    }

    fn catalogue(name: &str) -> Vec<Entry> {
        catalog::parse(&fixture(&format!("catalog/catalog_{name}.json")), "wireguard").unwrap()
    }

    fn clusters() -> Vec<Entry> {
        surfshark::parse(&fixture("providers/surfshark_clusters.json")).unwrap()
    }

    /// Proton, Surfshark and AirVPN.
    mod key_providers {
        use super::*;

        const PRIV: &str = "dW5icmFpZC10ZXN0LXByaXZhdGUta2V5LTAwMDAwMDE=";
        const PSK: &str = "dW5icmFpZC10ZXN0LXByZXNoYXJlZC1rZXktMDAwMDE=";
        const SERVER_KEY: &str = "vOgsnvam/Xc6w8zfQeGcynOr8RMxYzpki3b0EaOkEoI=";

        /// Two capital letters, as a country code.
        fn iso(code: &str) -> bool {
            code.len() == 2 && code.bytes().all(|b| b.is_ascii_uppercase())
        }

        fn conf(address: &str, dns: &str, endpoint: &str, preshared: bool, extra: &str) -> String {
            let psk = if preshared { format!("PresharedKey = {PSK}") } else { String::new() };
            format!(
                "[Interface]\n# Key for Android\nPrivateKey = {PRIV}\nAddress = {address}\nDNS = {dns}\n{extra}\n\n[Peer]\nPublicKey = {SERVER_KEY}\n{psk}\nAllowedIPs = 0.0.0.0/0, ::/0\nEndpoint = {endpoint}"
            )
        }

        fn air_conf() -> String {
            conf("10.164.20.6/32, fd7d:76ee:e68f:a993:1:2:3:4/128", "10.128.0.1", "at.vpn.airdns.org:1637", true, "")
        }

        fn signed(p: &dyn KeyProvider, key: &str) -> Account {
            account(&p.sign_in(&input(&[("key", key)])).unwrap()).unwrap()
        }

        /// The account Proton's `p` saved for `key` before its lists were asked about ([`Account::proton_catalogue`]).
        fn saved(p: &dyn KeyProvider, key: &str) -> Account {
            read(p, key).unwrap()
        }

        fn assert_rejected(p: &dyn KeyProvider, key: &str) {
            match p.sign_in(&input(&[("key", key)])) {
                Err(Error::Invalid(m)) => assert!(!m.contains(PRIV), "{m}"),
                _ => panic!("accepted: {}", key.chars().take(8).collect::<String>()),
            }
        }

        fn city_loc(provider: &str, entries: &[Entry]) -> Location {
            let c = catalog::countries(entries).into_iter().find(|c| !c.cities.is_empty()).unwrap();
            let city = &c.cities[0];
            Location {
                country_code: Some(c.code.clone()),
                country: Some(c.name.clone()),
                city: Some(city.name.clone()),
                region: city.key.clone(),
                ..Location::of(provider)
            }
        }

        fn place_of<'a>(entries: &'a [Entry], ip: &str) -> &'a str {
            entries.iter().find(|e| e.ipv4() == Some(ip)).unwrap().place()
        }

        fn static_host() -> Entry {
            Entry {
                region: Some("Europe".into()),
                city: Some("Frankfurt".into()),
                ..entry("Germany", "de-fra-st001.prod.surfshark.com", SERVER_KEY, &["5.5.5.5"])
            }
        }

        // ---- Proton

        /// Proton's options are read from a pasted .conf's comments, allowlisted and short; a bare key says where to see them.
        #[test]
        fn proton_config_facts() {
            let conf = format!(
                "[Interface]\n# Key for test\n# Bouncing = 3\n# NetShield = 0\n# Moderate NAT = off\n# NAT-PMP (Port Forwarding) = off\n# VPN Accelerator = on\n# Secret = {PRIV}\nPrivateKey = {PRIV}\nAddress = 10.2.0.2/32\nDNS = 10.2.0.1\n[Peer]\nPublicKey = {SERVER_KEY}\nAllowedIPs = 0.0.0.0/0\nEndpoint = 1.2.3.4:51820"
            );
            let a = PROTON_FREE.sign_in(&input(&[("key", &conf)])).unwrap();
            assert_eq!(
                Some("VPN Accelerator on · NetShield off · Moderate NAT off · Port forwarding off".to_string()),
                PROTON_FREE.facts(&a)
            );
            assert!(!a.contains("Bouncing") && !a.contains("Secret"));
            assert_eq!(Some(String::new()), PROTON_FREE.facts(&encode(&saved(&PROTON_FREE, PRIV)).unwrap())); // a bare key: not known
            assert_eq!(None, Surfshark.facts(&a));
        }

        #[test]
        fn proton_drops_secure_core_and_tor() {
            let secure_core = Regex::new(r"^(CH|IS|SE)-[A-Z]{2}#[0-9]+$").unwrap();
            let raw = catalogue("protonvpn");
            let kept = PROTON.filtered(raw.clone());
            assert!(raw.iter().any(|e| secure_core.is_match(e.server_name.as_deref().unwrap())));
            assert!(!kept.is_empty() && kept.len() < raw.len());
            assert!(kept.iter().all(|e| {
                let n = e.server_name.as_deref().unwrap();
                !secure_core.is_match(n) && !n.ends_with("-TOR")
            }));
            let cs = catalog::countries(&kept);
            assert!(!cs.is_empty());
            assert!(cs.iter().all(|c| iso(&c.code) && c.server_count > 0));
        }

        #[test]
        fn proton_bare_key_connects_to_a_country_and_a_city() {
            let a = saved(&PROTON, PRIV);
            let entries = PROTON.filtered(catalogue("protonvpn"));
            let l = link(
                &PROTON,
                &Location { country_code: Some("DE".into()), ..by_country("proton", "Germany") },
                &a,
                || Ok(entries.clone()),
            )
            .unwrap();
            let ips: Vec<Option<&str>> = entries.iter().filter(|e| e.place() == "Germany").map(|e| e.ipv4()).collect();
            let p = peer(&l);
            assert!(ips.contains(&p.endpoint.split(':').next()));
            assert_eq!("Germany", place_of(&entries, &l.server().ip));
            assert_eq!(l.server().public_key, p.public_key);
            assert_eq!(vec!["10.2.0.2/32"], p.address);
            assert_eq!(vec!["10.2.0.1"], p.dns);
            assert!(p.endpoint.ends_with(":51820"));
            assert_eq!(vec!["0.0.0.0/0"], p.allowed_ips);
            assert_eq!(None, p.preshared_key);
            assert_eq!(PRIV, p.private_key);

            let coded = link(&PROTON, &by_code("proton", "DE"), &a, || Ok(entries.clone())).unwrap();
            assert_eq!("Germany", place_of(&entries, &coded.server().ip));
            assert_eq!("DE", coded.server().country);

            let city = city_loc("proton", &entries);
            let lc = link(&PROTON, &city, &a, || Ok(entries.clone())).unwrap();
            assert_eq!(city.region.as_deref(), Some(lc.server().city.as_str()));
            assert_eq!(city.country.as_deref(), Some(place_of(&entries, &lc.server().ip)));
        }

        #[test]
        fn proton_free_offers_only_free_servers() {
            let raw: Vec<Entry> = catalogue("protonvpn")
                .into_iter()
                .map(|e| if e.place() == "Austria" { Entry { free: true, ..e } } else { e })
                .collect();
            let free = PROTON_FREE.filtered(raw.clone());
            assert!(!free.is_empty() && free.iter().all(|e| e.free && e.place() == "Austria"));
            let all = PROTON.filtered(raw);
            assert!(free.iter().all(|e| all.contains(e)) && all.iter().any(|e| !e.free));
            assert_eq!(vec!["Austria"], catalog::countries(&free).iter().map(|c| c.name.as_str()).collect::<Vec<_>>());
            assert_eq!("proton-free", PROTON_FREE.id());
            assert_eq!("Proton VPN Free", PROTON_FREE.name());
            assert_eq!("proton", PROTON.id());
            assert!(PROTON_FREE.help().contains("free-vpn/server"));

            let a = saved(&PROTON_FREE, PRIV);
            let l = link(&PROTON_FREE, &by_code("proton-free", "AT"), &a, || Ok(free.clone())).unwrap();
            assert_eq!("Austria", place_of(&free, &l.server().ip));
            match link(&PROTON_FREE, &by_country("proton-free", "Germany"), &a, || Ok(free.clone())) {
                Err(e) if is_io(&e) => assert!(e.to_string().contains("Germany")),
                _ => panic!("Germany has no free server"),
            }
        }

        #[test]
        fn proton_conf_overrides_defaults() {
            let a = signed(
                &PROTON,
                &conf("10.2.0.2/32, 2a07:b944::2:2/128", "10.2.0.1", "79.135.105.1:51820", false, "MTU = 1400"),
            );
            assert_eq!(PRIV, a.private_key);
            assert_eq!(vec!["10.2.0.2/32"], a.address);
            assert_eq!(vec!["10.2.0.1"], a.dns);
            assert_eq!(1400, a.mtu);
            let b = signed(&PROTON, &conf("10.3.0.2/32", "10.3.0.1", "79.135.105.1:51820", false, ""));
            assert_eq!(vec!["10.3.0.2/32"], b.address);
            assert_eq!(vec!["10.3.0.1"], b.dns);
            assert_eq!(1420, b.mtu);
        }

        #[test]
        fn proton_pinned_server_needs_no_list() {
            let a = saved(&PROTON, PRIV);
            let sv =
                link(&PROTON, &by_country("proton", "Germany"), &a, || Ok(PROTON.filtered(catalogue("protonvpn"))))
                    .unwrap()
                    .server()
                    .clone();
            let l = link(&PROTON, &pinned_to("proton", sv.clone()), &a, || Err(Error::Io("offline".into()))).unwrap();
            assert_eq!(&sv, l.server());
            assert_eq!(format!("{}:51820", sv.ip), peer(&l).endpoint);
        }

        #[test]
        fn bad_keys_are_rejected() {
            for p in [&PROTON as &dyn KeyProvider, &PROTON_FREE, &Surfshark, &AirVpn] {
                assert_rejected(p, "");
                assert_rejected(p, "hello");
                // 64 hex digits are an AirVPN API key, sent to AirVPN rather than refused here.
                if p.id() != "airvpn" {
                    assert_rejected(p, &"a".repeat(64));
                }
                assert_rejected(p, &PRIV[..PRIV.len() - 1]);
                assert_rejected(p, &format!("!{}", &PRIV[1..]));
                assert_rejected(p, &conf("10.2.0.2/32", "10.2.0.1", "1.2.3.4:51820", false, "").replace(PRIV, "short"));
                assert_rejected(p, &conf("10.2.0.2/32", "10.2.0.1", "1.2.3.4:51820", false, "").replace("[Peer]", ""));
            }
        }

        // ---- Surfshark

        #[test]
        fn surfshark_live_list_has_countries_and_keys_but_no_ips() {
            let clusters = clusters();
            assert!(!clusters.is_empty());
            assert!(clusters.iter().all(|e| e.ips.is_empty()
                && e.hostname.ends_with(".prod.surfshark.com")
                && e.wgpubkey.as_ref().unwrap().len() == 44));
            let cs = catalog::countries(&clusters);
            assert!(cs.iter().any(|c| c.name == "Netherlands"
                && c.code == "NL"
                && c.cities.iter().any(|city| city.name == "Amsterdam")));
            assert!(cs.iter().all(|c| iso(&c.code)));
        }

        /// The chosen host's address comes from the catalogue, its key from Surfshark's own list; nothing is looked up.
        #[test]
        fn surfshark_takes_the_chosen_hosts_address_from_the_catalogue() {
            let _held = offline();
            let clusters = clusters();
            surfshark_at(&clusters, "203.0.113.7");
            let a = signed(&Surfshark, PRIV);
            let l = link(&Surfshark, &by_country("surfshark", "Netherlands"), &a, || Ok(clusters.clone())).unwrap();
            let p = peer(&l);
            assert!(l.server().host.starts_with("nl-"));
            assert_eq!("203.0.113.7:51820", p.endpoint);
            assert_eq!(vec!["10.14.0.2/16"], p.address);
            assert_eq!(vec!["162.252.172.57", "149.154.159.92"], p.dns);
            assert_eq!(1280, p.mtu);
            assert_eq!(
                clusters.iter().find(|e| e.hostname == l.server().host).unwrap().wgpubkey.as_deref(),
                Some(p.public_key.as_str())
            );
            assert_eq!("Amsterdam", l.server().city);

            let coded = link(&Surfshark, &by_code("surfshark", "DE"), &a, || Ok(clusters.clone())).unwrap();
            assert_eq!("DE", coded.server().country);
            assert!(coded.server().host.starts_with("de-"));

            let city = city_loc("surfshark", &clusters);
            let lc = link(&Surfshark, &city, &a, || Ok(clusters.clone())).unwrap();
            assert_eq!(city.region.as_deref(), Some(lc.server().city.as_str()));
        }

        #[test]
        fn surfshark_falls_back_to_catalogue_ips_of_the_same_location() {
            let _held = offline();
            let clusters = clusters();
            let mut cat = catalogue("surfshark");
            cat.push(static_host());
            let de: Vec<String> = surfshark::fallback(cat.clone())
                .into_iter()
                .filter(|e| e.place() == "Germany")
                .flat_map(|e| e.ips)
                .collect();
            assert!(!de.is_empty());
            let listed = cat.clone();
            surfshark::set_catalogue(move || Ok(listed.clone()));
            let a = signed(&Surfshark, PRIV);
            let l = link(&Surfshark, &by_country("surfshark", "Germany"), &a, || Ok(clusters.clone())).unwrap();
            assert!(de.iter().any(|ip| Some(ip.as_str()) == peer(&l).endpoint.split(':').next()));
            assert_eq!("DE", l.server().country);
            assert!(!peer(&l).endpoint.starts_with("5.5.5.5:"));

            let city = city_loc("surfshark", &surfshark::fallback(cat));
            let lc = link(&Surfshark, &city, &a, || Ok(clusters.clone())).unwrap();
            assert_eq!(city.region.as_deref(), Some(lc.server().city.as_str()));
            assert_eq!(city.country_code.as_deref(), Some(lc.server().country.as_str()));
        }

        /// Each host once, also when the list is asked for more than it has; the catalogue is read once a day, its last copy offline.
        #[test]
        fn surfshark_lists_each_host_once_and_reads_the_catalogue_once_a_day() {
            let _held = offline();
            let reads = Arc::new(Mutex::new(0));
            let nl: Vec<Entry> = clusters().into_iter().filter(|e| e.place() == "Netherlands").collect();
            let host = nl[0].hostname.clone();
            let (counted, at) = (
                reads.clone(),
                nl.iter().map(|e| entry("Netherlands", &e.hostname, "unused", &["203.0.113.7"])).collect::<Vec<_>>(),
            );
            surfshark::set_catalogue(move || {
                *counted.lock().unwrap() += 1;
                Ok(at.clone())
            });
            *surfshark::LIVE.write().unwrap() = Arc::new(|| Ok(fixture("providers/surfshark_clusters.json")));
            *surfshark::SNAPSHOT.write().unwrap() = Snapshot::memory(None);
            let acc = Surfshark.sign_in(&input(&[("key", PRIV)])).unwrap();
            let listed = Surfshark.servers(&by_country("surfshark", "Netherlands"), &acc, 200).unwrap();
            assert_eq!(nl.len(), listed.len());
            assert_eq!(listed.len(), listed.iter().map(|s| &s.host).collect::<HashSet<_>>().len());
            Surfshark.servers(&by_country("surfshark", "Netherlands"), &acc, 200).unwrap();
            assert_eq!(1, *reads.lock().unwrap());
            let now = chrono::Utc::now().timestamp_millis();
            assert_eq!(Some(&vec!["203.0.113.7".to_string()]), surfshark::addresses(now).unwrap().get(&host));
            // Two days later, the catalogue unreachable and nothing in memory (a new process): the copy kept on disk, and no
            // second try within 15 minutes.
            let counted = reads.clone();
            surfshark::set_catalogue(move || {
                *counted.lock().unwrap() += 1;
                Err(Error::Io("offline".into()))
            });
            let later = now + 2 * 86_400_000;
            assert_eq!(Some(&vec!["203.0.113.7".to_string()]), surfshark::addresses(later).unwrap().get(&host));
            surfshark::addresses(later + 60_000).unwrap();
            assert_eq!(2, *reads.lock().unwrap());
            // A host name in the catalogue's addresses is never used (it would be looked up on the computer's network).
            let named = host.clone();
            surfshark::set_catalogue(move || {
                Ok(vec![entry("Netherlands", &named, "unused", &["evil.example.com", "203.0.113.8"])])
            });
            assert_eq!(
                Some(&vec!["203.0.113.8".to_string()]),
                surfshark::addresses(chrono::Utc::now().timestamp_millis()).unwrap().get(&host)
            );
        }

        /// With nothing kept and the catalogue down, it is asked again only after 15 minutes.
        #[test]
        fn surfshark_waits_before_asking_a_failed_catalogue_again() {
            let _held = offline();
            let reads = Arc::new(Mutex::new(0));
            let counted = reads.clone();
            surfshark::set_catalogue(move || {
                *counted.lock().unwrap() += 1;
                Err(Error::Io("offline".into()))
            });
            let t = chrono::Utc::now().timestamp_millis();
            for i in 0..3 {
                assert!(surfshark::addresses(t + i * 60_000).is_err_and(|e| is_io(&e)));
            }
            assert_eq!(1, *reads.lock().unwrap());
            let _ = surfshark::addresses(t + 16 * 60_000);
            assert_eq!(2, *reads.lock().unwrap());
        }

        #[test]
        fn surfshark_skips_hosts_without_an_address() {
            let _held = offline();
            let clusters = clusters();
            let wanted = clusters.iter().rfind(|e| e.place() == "Germany").unwrap().hostname.clone();
            surfshark::set_catalogue(move || Ok(vec![entry("Germany", &wanted, "unused", &["198.51.100.9"])]));
            let a = signed(&Surfshark, PRIV);
            let l = link(&Surfshark, &by_country("surfshark", "Germany"), &a, || Ok(clusters.clone())).unwrap();
            assert_eq!("198.51.100.9:51820", peer(&l).endpoint);
            surfshark::set_catalogue(|| {
                Ok(vec![entry("Germany", "elsewhere.prod.surfshark.com", "unused", &["198.51.100.9"])])
            });
            match link(&Surfshark, &by_country("surfshark", "Germany"), &a, || Ok(clusters.clone())) {
                Err(e) if is_io(&e) => assert!(e.to_string().contains("Germany")),
                _ => panic!("no server has an address"),
            }
        }

        #[test]
        fn surfshark_catalogue_fallback_has_ips_and_no_static_servers() {
            let mut raw = catalogue("surfshark");
            raw.push(static_host());
            let kept = surfshark::fallback(raw.clone());
            let static_ip = Regex::new(r"-st[0-9]+\.").unwrap();
            assert!(raw.iter().filter(|e| static_ip.is_match(&e.hostname)).count() >= 1);
            assert_eq!(raw.iter().filter(|e| !static_ip.is_match(&e.hostname)).cloned().collect::<Vec<_>>(), kept);
            let l = link(&Surfshark, &by_country("surfshark", "Netherlands"), &signed(&Surfshark, PRIV), || {
                Ok(kept.clone())
            })
            .unwrap();
            let ip = peer(&l).endpoint.split(':').next().unwrap().to_string();
            assert!(kept.iter().filter(|e| e.place() == "Netherlands").any(|e| e.ips.contains(&ip)));
            assert!(peer(&l).endpoint.ends_with(":51820"));
        }

        #[test]
        fn surfshark_conf_is_used_as_pasted() {
            let a = signed(
                &Surfshark,
                &conf("10.14.0.2/16", "162.252.172.57, 149.154.159.92", "nl-ams.prod.surfshark.com:51820", false, ""),
            );
            assert_eq!(vec!["10.14.0.2/16"], a.address);
            assert_eq!(vec!["162.252.172.57", "149.154.159.92"], a.dns);
            assert_eq!(51820, a.port);
            assert_eq!(1280, a.mtu);
            assert_eq!(None, a.preshared_key);
            let b =
                signed(&Surfshark, &conf("10.64.222.21/16", "1.1.1.1", "nl-ams.prod.surfshark.com:51820", false, ""));
            assert_eq!(vec!["10.64.222.21/16"], b.address);
            assert_eq!(vec!["1.1.1.1"], b.dns);
        }

        // ---- AirVPN

        fn nodes() -> Vec<Entry> {
            airvpn::parse(&fixture("providers/airvpn_status.json"), SERVER_KEY).unwrap()
        }

        #[test]
        fn airvpn_live_list_uses_working_ipv4_entries() {
            let nodes = nodes();
            assert!(!nodes.is_empty());
            assert!(nodes.iter().all(|e| e.vpn == "wireguard"
                && e.ips.len() == 2
                && e.ips.iter().all(|ip| ip.contains('.'))
                && e.wgpubkey.as_deref() == Some(SERVER_KEY)
                && e.hostname.ends_with(".vpn.airdns.org")));
            let cs = catalog::countries(&nodes);
            assert!(cs.iter().any(|c| c.name == "Netherlands" && c.code == "NL"));
            assert!(cs.iter().all(|c| iso(&c.code)));
            assert!(nodes.iter().filter_map(|e| e.city.as_ref()).all(|c| !c.contains(',')));
            let body = r#"{"servers":[{"public_name":"A","country_name":"Austria","country_code":"at","location":"Vienna","continent":"Europe","ip_v4_in1":"1.2.3.4","health":"warning"},
                {"public_name":"B","country_name":"Austria","country_code":"at","location":"Vienna","continent":"Europe","ip_v4_in1":"1.2.3.5","health":"ok","warning":null},
                {"public_name":"C","country_name":"Austria","country_code":"at","location":"Vienna","continent":"Europe","ip_v4_in1":"1.2.3.6","health":"error"}]}"#;
            // A warning without a reason still counts as one; a server in error refuses connections and is left out.
            let working = airvpn::parse(body, SERVER_KEY).unwrap();
            assert_eq!(
                vec![("1.2.3.4", Some("Warning")), ("1.2.3.5", None)],
                working.iter().map(|e| (e.ips[0].as_str(), e.warning.as_deref())).collect::<Vec<_>>()
            );
            // The server list shows the reason and marks it.
            let notes: Vec<_> = working.iter().map(|e| catalog::server(e, None).unwrap().note).collect();
            assert_eq!(
                vec![("Warning", true), ("", false)],
                notes.iter().map(|n| (n.text.as_str(), n.problem)).collect::<Vec<_>>()
            );
        }

        /// AirVPN servers with a warning stay, picked after healthy ones; a pinned one still connects.
        #[test]
        fn airvpn_warning_servers_stay() {
            let a = signed(&AirVpn, &air_conf());
            let mut status: serde_json::Value = serde_json::from_str(&fixture("providers/airvpn_status.json")).unwrap();
            let mut dutch: Vec<&mut serde_json::Value> = status["servers"]
                .as_array_mut()
                .unwrap()
                .iter_mut()
                .filter(|s| s["country_name"] == "Netherlands")
                .collect();
            assert!(dutch.len() >= 3);
            dutch[0]["health"] = serde_json::json!("warning");
            dutch[0]["warning"] = serde_json::json!("Low packet loss");
            dutch[0]["currentload"] = serde_json::json!(0);
            dutch[1]["health"] = serde_json::json!("error");
            let (warned, failed) = (dutch[0]["public_name"].clone(), dutch[1]["public_name"].clone());
            let warned = warned.as_str().unwrap();
            let entries = airvpn::parse(&status.to_string(), a.public_key.as_deref().unwrap()).unwrap();
            assert!(entries.iter().all(|e| e.server_name.as_deref() != failed.as_str()));
            for e in &entries {
                let own = e.server_name.as_deref() == Some(warned);
                assert_eq!(own.then_some("Low packet loss"), e.warning.as_deref());
            }
            // Least loaded, but it has a warning: an automatic pick takes a healthy one first.
            let nl = by_country("airvpn", "Netherlands");
            for _ in 0..5 {
                assert_ne!(warned, link(&AirVpn, &nl, &a, || Ok(entries.clone())).unwrap().server().name);
            }
            let only: Vec<Entry> = entries.iter().filter(|e| e.warning.is_some()).cloned().collect();
            let pinned = link(&AirVpn, &nl, &a, || Ok(only.clone())).unwrap().server().clone();
            let l = link(&AirVpn, &pinned_to("airvpn", pinned), &a, || Ok(entries.clone())).unwrap();
            assert_eq!(warned, l.server().name);
        }

        #[test]
        fn airvpn_needs_the_whole_conf() {
            assert_rejected(&AirVpn, PRIV);
            assert_rejected(&AirVpn, &conf("10.164.20.6/32", "10.128.0.1", "at.vpn.airdns.org:1637", false, ""));
            let a = signed(&AirVpn, &air_conf());
            assert_eq!(vec!["10.164.20.6/32"], a.address);
            assert_eq!(Some(PSK), a.preshared_key.as_deref());
            assert_eq!(Some(SERVER_KEY), a.public_key.as_deref());
            assert_eq!(1637, a.port);
            assert_eq!(vec!["10.128.0.1"], a.dns);
        }

        #[test]
        fn airvpn_connects_with_preshared_key_on_port1637() {
            let a = signed(&AirVpn, &air_conf());
            let entries =
                airvpn::parse(&fixture("providers/airvpn_status.json"), a.public_key.as_deref().unwrap()).unwrap();
            let l = link(&AirVpn, &by_country("airvpn", "Netherlands"), &a, || Ok(entries.clone())).unwrap();
            let p = peer(&l);
            let nl: Vec<Option<&str>> =
                entries.iter().filter(|e| e.place() == "Netherlands").map(|e| e.ipv4()).collect();
            assert!(nl.contains(&p.endpoint.split(':').next()));
            assert!(p.endpoint.ends_with(":1637"));
            assert_eq!(Some(PSK), p.preshared_key.as_deref());
            assert_eq!(SERVER_KEY, p.public_key);
            assert_eq!(vec!["10.164.20.6/32"], p.address);
            assert_eq!(vec!["10.128.0.1"], p.dns);

            let coded = link(&AirVpn, &by_code("airvpn", "NL"), &a, || Ok(entries.clone())).unwrap();
            assert_eq!("NL", coded.server().country);
            assert_eq!("Netherlands", place_of(&entries, &coded.server().ip));

            let city = city_loc("airvpn", &entries);
            assert_eq!(
                city.region.as_deref(),
                Some(link(&AirVpn, &city, &a, || Ok(entries.clone())).unwrap().server().city.as_str())
            );
        }

        #[test]
        fn airvpn_catalogue_fallback_uses_the_account_key() {
            let entries = catalogue("airvpn");
            assert!(!entries.is_empty() && entries.iter().all(|e| e.ipv4().unwrap().contains('.')));
            let l =
                link(&AirVpn, &by_country("airvpn", "Germany"), &signed(&AirVpn, &air_conf()), || Ok(entries.clone()))
                    .unwrap();
            // The key is the account's own [Peer] key (every AirVPN server shares it), never the catalogue's.
            assert_eq!(SERVER_KEY, peer(&l).public_key);
            assert!(peer(&l).endpoint.ends_with(":1637"));
        }

        // ---- sing-box

        #[test]
        fn sing_box_accepts_every_link() {
            let _held = offline();
            let clusters = clusters();
            surfshark_at(&clusters, "203.0.113.7");
            let pe = PROTON.filtered(catalogue("protonvpn"));
            let (pa, sa, aa) = (saved(&PROTON, PRIV), signed(&Surfshark, PRIV), signed(&AirVpn, &air_conf()));
            let ae =
                airvpn::parse(&fixture("providers/airvpn_status.json"), aa.public_key.as_deref().unwrap()).unwrap();
            let links = [
                ("proton-country", link(&PROTON, &by_country("proton", "Germany"), &pa, || Ok(pe.clone()))),
                ("proton-city", link(&PROTON, &city_loc("proton", &pe), &pa, || Ok(pe.clone()))),
                (
                    "surfshark-country",
                    link(&Surfshark, &by_country("surfshark", "Netherlands"), &sa, || Ok(clusters.clone())),
                ),
                ("surfshark-city", link(&Surfshark, &city_loc("surfshark", &clusters), &sa, || Ok(clusters.clone()))),
                ("airvpn-country", link(&AirVpn, &by_country("airvpn", "Germany"), &aa, || Ok(ae.clone()))),
                ("airvpn-city", link(&AirVpn, &city_loc("airvpn", &ae), &aa, || Ok(ae.clone()))),
            ];
            for (name, l) in links {
                sing_box_check(&sing_box_config(name, name, wg(name, peer(&l.unwrap()))));
            }
        }
    }

    /// Server keys come only from the provider (or the user's .conf), never from gluetun's catalogue.
    mod key_sources {
        use super::*;
        use crate::providers::mullvad::wg_keys;
        use crate::providers::plans;

        const PRIV: &str = "dW5icmFpZC10ZXN0LXByaXZhdGUta2V5LTAwMDAwMDE=";
        const PSK: &str = "dW5icmFpZC10ZXN0LXByZXNoYXJlZC1rZXktMDAwMDE=";
        const ACCOUNT_KEY: &str = "vOgsnvam/Xc6w8zfQeGcynOr8RMxYzpki3b0EaOkEoI=";
        const EVIL_KEY: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
        const API_KEY: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

        fn live_body() -> String {
            fixture("providers/surfshark_clusters.json")
        }

        fn signed(p: &dyn KeyProvider, key: &str) -> String {
            p.sign_in(&input(&[("key", key)])).unwrap()
        }

        fn conf(address: &str, port: i32) -> String {
            format!(
                "[Interface]\nPrivateKey = {PRIV}\nAddress = {address}\n\n[Peer]\nPublicKey = {ACCOUNT_KEY}\nPresharedKey = {PSK}\nAllowedIPs = 0.0.0.0/0\nEndpoint = at.vpn.airdns.org:{port}"
            )
        }

        /// A place none of whose servers has an address can't be used, so it isn't listed.
        #[test]
        fn surfshark_lists_only_places_with_server_addresses() {
            let _held = offline();
            let row = |country: &str, city: &str, host: &str| {
                format!(
                    r#"{{"country":"{country}","location":"{city}","connectionName":"{host}.prod.surfshark.com","pubKey":"{ACCOUNT_KEY}"}}"#
                )
            };
            let body = format!(
                "[{},{},{}]",
                row("Germany", "East", "de-a"),
                row("Germany", "West", "de-b"),
                row("Cyprus", "South", "cy-a")
            );
            let rows = surfshark::parse(&body).unwrap();
            *surfshark::LIVE.write().unwrap() = Arc::new(move || Ok(body.clone()));
            surfshark_at(&rows[..1], "203.0.113.7");
            let account = signed(&Surfshark, PRIV);
            let listed = Surfshark.countries(&account).unwrap();
            assert_eq!(["Germany"], listed.iter().map(|c| c.name.as_str()).collect::<Vec<_>>()[..]);
            assert_eq!(["East"], listed[0].cities.iter().map(|c| c.name.as_str()).collect::<Vec<_>>()[..]);
            let why = Surfshark.connect(&by_country("surfshark", "Cyprus"), &account).unwrap_err();
            assert!(matches!(&why, Error::Fail(m) if m == "No Surfshark server for Cyprus"), "{why:?}");
        }

        #[test]
        fn surfshark_takes_only_addresses_from_the_catalogue() {
            let _held = offline();
            let live = clusters();
            let first = live[0].clone();
            // A swapped catalogue: same host name, an attacker's address and key.
            let (country, host) = (first.country.clone().unwrap(), first.hostname.clone());
            surfshark::set_catalogue(move || Ok(vec![entry(&country, &host, EVIL_KEY, &["198.51.100.66"])]));
            let l = link(
                &Surfshark,
                &by_country("surfshark", first.place()),
                &account(&signed(&Surfshark, PRIV)).unwrap(),
                || Ok(live.clone()),
            )
            .unwrap();
            assert_eq!("198.51.100.66:51820", peer(&l).endpoint);
            assert_eq!(first.wgpubkey.as_deref(), Some(peer(&l).public_key.as_str()));
        }

        /// A pinned server with no address to be had (catalogue down, nothing kept) keeps its saved address, with Surfshark's current key.
        #[test]
        fn surfshark_pinned_server_keeps_its_address_when_none_can_be_read() {
            let _held = offline();
            let live = clusters();
            let e = &live[0];
            let pin = Server {
                name: e.hostname.split('.').next().unwrap().into(),
                host: e.hostname.clone(),
                ip: "203.0.113.5".into(),
                public_key: "stale".into(),
                load: 0,
                ..Server::default()
            };
            let loc = Location { pinned: Some(pin), ..by_country("surfshark", e.place()) };
            let l = link(&Surfshark, &loc, &account(&signed(&Surfshark, PRIV)).unwrap(), || Ok(live.clone())).unwrap();
            assert_eq!("203.0.113.5:51820", peer(&l).endpoint);
            assert_eq!(e.wgpubkey.as_deref(), Some(peer(&l).public_key.as_str()));
        }

        #[test]
        fn surfshark_ignores_catalogue_hosts_it_does_not_list() {
            let _held = offline();
            let live = clusters();
            let country = live[0].country.clone().unwrap();
            surfshark::set_catalogue(move || {
                Ok(vec![entry(&country, "nl-evil.prod.surfshark.com", EVIL_KEY, &["198.51.100.66"])])
            });
            let used = link(
                &Surfshark,
                &by_country("surfshark", live[0].place()),
                &account(&signed(&Surfshark, PRIV)).unwrap(),
                || Ok(live.clone()),
            );
            assert!(used.is_err_and(|e| is_io(&e)), "a host only the catalogue lists must not be used");
        }

        #[test]
        fn surfshark_keeps_its_last_list_and_uses_it_when_the_api_is_down() {
            let _held = offline();
            let blob = signed(&Surfshark, PRIV);
            *surfshark::LIVE.write().unwrap() = Arc::new(|| Ok(fixture("providers/surfshark_clusters.json")));
            surfshark_at(&clusters(), "203.0.113.7");
            let fresh = Surfshark.countries(&blob).unwrap();
            assert_eq!(Some(live_body()), surfshark::SNAPSHOT.read().unwrap().read());
            *surfshark::LIVE.write().unwrap() = Arc::new(|| Err(Error::Io("down".into())));
            assert_eq!(fresh, Surfshark.countries(&blob).unwrap());
        }

        #[test]
        fn surfshark_without_any_own_list_fails_instead_of_trusting_the_catalogue() {
            let _held = offline();
            surfshark::set_catalogue(|| Err(Error::State("the catalogue must not be read for keys".into())));
            match Surfshark.countries(&signed(&Surfshark, PRIV)) {
                Err(e) if is_io(&e) => assert!(e.to_string().contains("Surfshark")),
                _ => panic!("no list should be available"),
            }
        }

        #[test]
        fn surfshark_keeps_the_old_copy_when_the_api_sends_nothing_usable() {
            let _held = offline();
            *surfshark::SNAPSHOT.write().unwrap() = Snapshot::memory(Some(&live_body()));
            *surfshark::LIVE.write().unwrap() = Arc::new(|| Ok("[]".into()));
            surfshark_at(&clusters(), "203.0.113.7");
            assert!(!Surfshark.countries(&signed(&Surfshark, PRIV)).unwrap().is_empty());
            assert_eq!(Some(live_body()), surfshark::SNAPSHOT.read().unwrap().read());
        }

        #[test]
        fn airvpn_fallback_uses_the_account_key_not_the_catalogues() {
            let _held = offline();
            let conf = format!(
                "[Interface]\nPrivateKey = {PRIV}\nAddress = 10.164.20.6/32\nDNS = 10.128.0.1\n\n[Peer]\nPublicKey = {ACCOUNT_KEY}\nPresharedKey = {PSK}\nAllowedIPs = 0.0.0.0/0\nEndpoint = at.vpn.airdns.org:1637"
            );
            let cat: Vec<Entry> =
                catalogue("airvpn").into_iter().map(|e| Entry { wgpubkey: Some(EVIL_KEY.into()), ..e }).collect();
            let listed = cat.clone();
            *airvpn::CATALOGUE.write().unwrap() = Arc::new(move || Ok(listed.clone()));
            let a = account(&signed(&AirVpn, &conf)).unwrap();
            let l = AirVpn.connect(&by_country("airvpn", cat[0].place()), &signed(&AirVpn, &conf)).unwrap();
            assert_eq!(ACCOUNT_KEY, peer(&l).public_key);
            assert_eq!(a.preshared_key, peer(&l).preshared_key);
            assert!(cat.iter().flat_map(|e| &e.ips).any(|ip| Some(ip.as_str()) == peer(&l).endpoint.split(':').next()));
        }

        // ---- AirVPN API sign-in

        #[derive(Default)]
        struct Dev {
            id: String,
            name: String,
            status: String,
            key: String,
            /// The private key the generator hands out; `key` is its public key, as AirVPN lists it.
            private: String,
            ip: String,
            ready_at: usize,
        }

        impl Dev {
            fn new_key(&mut self) {
                let made = wg_keys::generate();
                (self.private, self.key) = (made.private, made.public);
            }
        }

        /// An AirVPN account as its API behaves: devices by id; an added one starts as "New device" and turns ready after
        /// `ready_after` lists, also when it was deleted before (AirVPN undoes such a delete); the generator answers a
        /// device's own address, or the first (Default) device's for a name it doesn't know.
        #[derive(Default)]
        struct Air {
            devices: Vec<Dev>,
            calls: Vec<(String, IndexMap<String, String>)>,
            refuse_add: bool,
            lose_add: bool,
            ready_after: usize,
            generated: Option<String>,
            lists: usize,
            sessions: usize,
            renews: usize,
            refuse_renew: bool,
            /// A generator that still hands out a device's key from before its renewal.
            stale: Option<String>,
        }

        impl Air {
            fn last(&mut self) -> &mut Dev {
                self.devices.last_mut().unwrap()
            }

            /// The services asked, in order.
            fn asked(&self) -> Vec<&str> {
                self.calls.iter().map(|(s, _)| s.as_str()).collect()
            }

            fn names(&self) -> Vec<String> {
                self.devices.iter().map(|d| d.name.clone()).collect()
            }

            fn actions(&self, action: &str) -> usize {
                self.calls.iter().filter(|(_, q)| q.get("action").map(String::as_str) == Some(action)).count()
            }

            fn answer(&mut self, service: &str, q: IndexMap<String, String>) -> Result<String> {
                self.calls.push((service.into(), q.clone()));
                match service {
                    "devices" => match q.get("action").map(String::as_str) {
                        None => {
                            self.lists += 1;
                            let (lists, renews) = (self.lists, self.renews);
                            for (i, d) in self.devices.iter_mut().enumerate().filter(|(_, d)| d.status == "create" && lists >= d.ready_at) {
                                d.status = "ready".into();
                                d.new_key();
                                d.ip = format!("10.171.9.{}", i + 10 * renews);
                            }
                            let text = |s: &str| if s.is_empty() { "null".to_string() } else { format!("\"{s}\"") };
                            let list: Vec<String> = self
                                .devices
                                .iter()
                                .map(|d| format!(r#"{{"id":"{}","name":"{}","status":"{}","wireguard_public_key":{},"wireguard_ipv4":{}}}"#, d.id, d.name, d.status, text(&d.key), text(&d.ip)))
                                .collect();
                            Ok(format!(r#"{{"action":"list","devices":[{}],"result":"ok"}}"#, list.join(",")))
                        }
                        Some("add") => {
                            if self.refuse_add {
                                return Ok(r#"{"error":"Too many devices"}"#.into());
                            }
                            let id = format!("new{}", self.devices.len());
                            self.devices.push(Dev { id: id.clone(), name: "New device".into(), status: "create".into(), ready_at: self.lists + self.ready_after, ..Dev::default() });
                            if self.lose_add {
                                return Err(Error::Io("reply lost".into()));
                            }
                            Ok(format!(r#"{{"action":"add","id":"{id}","result":"ok"}}"#))
                        }
                        // As AirVPN: queued, the old key gone at once, a new key and address once ready.
                        Some("renew") => {
                            if self.refuse_renew {
                                return Ok(r#"{"error":"Not allowed"}"#.into());
                            }
                            self.renews += 1;
                            let ready_at = self.lists + 2;
                            let d = self.devices.iter_mut().find(|d| Some(&d.id) == q.get("id")).unwrap();
                            (d.status, d.key, d.ready_at) = ("create".into(), String::new(), ready_at);
                            Ok(r#"{"action":"renew","result":"ok"}"#.into())
                        }
                        Some("modify") => {
                            self.devices.iter_mut().find(|d| Some(&d.id) == q.get("id")).unwrap().name = q["name"].clone();
                            Ok(r#"{"action":"modify","result":"ok"}"#.into())
                        }
                        Some("delete") => match self.devices.iter().position(|d| Some(&d.id) == q.get("id")) {
                            None => Ok(r#"{"error":"Device unknown"}"#.into()),
                            Some(i) => {
                                // A delete sent while the device is still being made is undone.
                                if self.devices[i].status != "create" {
                                    self.devices.remove(i);
                                }
                                Ok(r#"{"action":"delete","result":"ok"}"#.into())
                            }
                        },
                        other => panic!("action {other:?}"),
                    },
                    "generator" => Ok(self.generated.clone().unwrap_or_else(|| {
                        let d = self.devices.iter().find(|d| Some(&d.name) == q.get("device")).unwrap_or(&self.devices[0]);
                        let (ip, private) = (&d.ip, self.stale.as_ref().unwrap_or(&d.private));
                        format!(
                            "[Interface]\nAddress = {ip}/32\nPrivateKey = {private}\nMTU = 1320\nDNS = 10.128.0.1\n\n[Peer]\nPublicKey = {ACCOUNT_KEY}\nPresharedKey = {PSK}\nEndpoint = 198.51.100.9:1637\nAllowedIPs = 0.0.0.0/0\nPersistentKeepalive = 15"
                        )
                    })),
                    "userinfo" => Ok(format!(
                        r#"{{"user":{{"login":"x","premium":true,"expiration_unix":1795348998}},"sessions":[{}],"result":"ok"}}"#,
                        vec!["{}"; self.sessions].join(",")
                    )),
                    other => panic!("service {other}"),
                }
            }
        }

        /// A fake AirVPN account with `names`' devices behind the API; the status list is the fixture and nothing waits.
        fn fake_air(names: &[&str]) -> Arc<Mutex<Air>> {
            let devices = names
                .iter()
                .enumerate()
                .map(|(i, n)| {
                    let mut d = Dev {
                        id: format!("id{i}"),
                        name: n.to_string(),
                        status: "ready".into(),
                        ip: format!("10.171.0.{}", i + 1),
                        ..Dev::default()
                    };
                    d.new_key();
                    d
                })
                .collect();
            let air = Arc::new(Mutex::new(Air { devices, ready_after: 2, ..Air::default() }));
            *airvpn::STATUS.write().unwrap() = Arc::new(|| Ok(fixture("providers/airvpn_status.json")));
            *airvpn::PAUSE.write().unwrap() = Arc::new(|_| {});
            let behind = air.clone();
            *airvpn::API_CALL.write().unwrap() = Arc::new(move |service, key, query| {
                assert_eq!(API_KEY, key);
                behind
                    .lock()
                    .unwrap()
                    .answer(service, query.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect())
            });
            air
        }

        fn air_sign_in(device: Option<&str>) -> Result<String> {
            let key = format!(" {API_KEY}\n");
            let mut form = vec![("key", key.as_str())];
            form.extend(device.map(|d| ("device", d)));
            AirVpn.sign_in(&input(&form))
        }

        /// Like other providers' device slots: added, named, used, removed again on sign-out; the user's devices untouched.
        #[test]
        fn airvpn_api_key_makes_its_own_device_and_removes_it_on_sign_out() {
            let _held = offline();
            let air = fake_air(&["Default"]);
            let blob = air_sign_in(None).unwrap();
            let a = account(&blob).unwrap();
            assert_eq!(vec!["Default", "unbraid"], air.lock().unwrap().names());
            let (made_ip, made_key, made_id) = {
                let air = air.lock().unwrap();
                let made = air.devices.last().unwrap();
                (made.ip.clone(), made.key.clone(), made.id.clone())
            };
            assert_eq!(vec![format!("{made_ip}/32")], a.address);
            assert_eq!(
                (Some(API_KEY), Some("unbraid"), Some(made_key.as_str()), Some(made_id.as_str()), true),
                (
                    a.api_key.as_deref(),
                    a.device.as_deref(),
                    a.device_key.as_deref(),
                    a.device_id.as_deref(),
                    a.own_device
                )
            );
            assert_eq!(
                (Some(ACCOUNT_KEY), Some(PSK), 1637),
                (a.public_key.as_deref(), a.preshared_key.as_deref(), a.port)
            );
            assert_eq!(1, air.lock().unwrap().actions("add"));
            let calls = air.lock().unwrap().calls.clone();
            let generated: Vec<&IndexMap<String, String>> =
                calls.iter().filter(|(s, _)| s == "generator").map(|(_, q)| q).collect();
            assert_eq!(1, generated.len());
            assert_eq!(
                (Some("unbraid"), Some("wireguard_1_udp_1637")),
                (generated[0].get("device").map(String::as_str), generated[0].get("protocols").map(String::as_str))
            );
            let servers: Vec<Option<String>> = airvpn::parse(&fixture("providers/airvpn_status.json"), "")
                .unwrap()
                .into_iter()
                .map(|e| e.server_name)
                .collect();
            assert!(servers.contains(&generated[0].get("servers").cloned()));
            assert_eq!(Some("Its own device, unbraid, removed when you sign out. See all your devices in the AirVPN Client Area".to_string()), AirVpn.device(&blob).map(|d| d.line));
            assert!(AirVpn.sign_out(&blob));
            assert_eq!(vec!["Default"], air.lock().unwrap().names());
            // Already gone (removed on the website): still released.
            assert!(AirVpn.sign_out(&blob));
        }

        #[test]
        fn airvpn_own_device_gets_a_free_name() {
            let _held = offline();
            let air = fake_air(&["Default", "unbraid"]);
            assert_eq!(Some("unbraid 2".to_string()), account(&air_sign_in(None).unwrap()).unwrap().device);
            assert_eq!(vec!["Default", "unbraid", "unbraid 2"], air.lock().unwrap().names());
        }

        /// After a lost reply the new device could be another app's: never renamed, used or removed. One that doesn't get
        /// ready is removed again, or the user is told it is left.
        #[test]
        fn airvpn_own_device_is_never_guessed_and_is_cleaned_up_when_not_ready() {
            let _held = offline();
            let air = fake_air(&["Default"]);
            air.lock().unwrap().lose_add = true;
            match air_sign_in(None) {
                Err(Error::DeviceLeft(m)) => assert!(m.contains("Client Area"), "{m}"),
                other => panic!("{other:?}"),
            }
            assert_eq!(vec!["Default", "New device"], air.lock().unwrap().names());
            let touched = air.lock().unwrap().actions("modify");
            assert_eq!(0, touched + air.lock().unwrap().actions("delete"));

            // Ready only after unbraid gave up: removed once it is, not before (a delete then would be undone).
            let slow = fake_air(&["Default"]);
            slow.lock().unwrap().ready_after = 35;
            assert!(matches!(air_sign_in(None), Err(Error::Fail(_))));
            assert_eq!(vec!["Default"], slow.lock().unwrap().names());
            assert_eq!(1, slow.lock().unwrap().actions("delete"));

            let broken = fake_air(&["Default"]);
            broken.lock().unwrap().generated =
                Some(r#"{"error": "Unexpected, zero files in package. Contact our staff, thanks."}"#.into());
            assert!(matches!(air_sign_in(None), Err(Error::Fail(_))));
            assert_eq!(vec!["Default"], broken.lock().unwrap().names());

            // Removing it fails too: the user is told which device is left.
            let stuck = fake_air(&["Default"]);
            stuck.lock().unwrap().generated = Some(r#"{"error": "Unexpected"}"#.into());
            let real = airvpn::API_CALL.read().unwrap().clone();
            *airvpn::API_CALL.write().unwrap() = Arc::new(move |s, k, q| {
                if q.contains(&("action", "delete")) { Ok(r#"{"error":"Try later"}"#.into()) } else { real(s, k, q) }
            });
            match air_sign_in(None) {
                Err(Error::DeviceLeft(m)) => assert!(m.contains("unbraid") && m.contains("Client Area"), "{m}"),
                other => panic!("{other:?}"),
            }
            assert_eq!(vec!["Default", "unbraid"], stuck.lock().unwrap().names());
        }

        /// Only when AirVPN refuses a new device: the user picks one of theirs, which sign-out leaves alone.
        #[test]
        fn airvpn_refused_device_asks_which_of_theirs_to_use() {
            let _held = offline();
            let air = fake_air(&["Default", "Phone"]);
            air.lock().unwrap().refuse_add = true;
            match air_sign_in(None) {
                Err(Error::Challenge(c)) => {
                    assert!(c.field.key == "device" && c.message.contains("Default, Phone"), "{}", c.message)
                }
                other => panic!("{other:?}"),
            }
            assert!(matches!(air_sign_in(Some("Tablet")), Err(Error::Challenge(_))));
            assert!(matches!(air_sign_in(Some("")), Err(Error::Challenge(_))));
            air.lock().unwrap().calls.clear();
            let blob = air_sign_in(Some("phone")).unwrap();
            let a = account(&blob).unwrap();
            assert_eq!(vec!["10.171.0.2/32"], a.address);
            assert_eq!(
                (Some("Phone"), Some(air.lock().unwrap().devices[1].key.as_str()), Some("id1"), false),
                (a.device.as_deref(), a.device_key.as_deref(), a.device_id.as_deref(), a.own_device)
            );
            // Answering the question never tries to add a device again.
            assert_eq!(0, air.lock().unwrap().actions("add"));
            assert_eq!(
                Some("Uses your device Phone. See all your devices in the AirVPN Client Area".to_string()),
                AirVpn.device(&blob).map(|d| d.line)
            );
            assert!(AirVpn.sign_out(&blob));
            assert_eq!(vec!["Default", "Phone"], air.lock().unwrap().names());

            fake_air(&["Default"]).lock().unwrap().refuse_add = true;
            assert_eq!(Some("Default".to_string()), account(&air_sign_in(None).unwrap()).unwrap().device);
        }

        /// The generator quietly answers with the Default device for a name it doesn't know: such a config is refused.
        #[test]
        fn airvpn_config_must_be_the_devices_own() {
            let _held = offline();
            let air = fake_air(&["Default", "Phone"]);
            air.lock().unwrap().refuse_add = true;
            air.lock().unwrap().devices[1].name = "Phone".into();
            let real = airvpn::API_CALL.read().unwrap().clone();
            *airvpn::API_CALL.write().unwrap() = Arc::new(move |s, k, q| {
                if s != "generator" {
                    return real(s, k, q);
                }
                let renamed: Vec<(&str, &str)> =
                    q.iter().map(|&(k, v)| if k == "device" { (k, "renamed") } else { (k, v) }).collect();
                real(s, k, &renamed)
            });
            assert!(matches!(air_sign_in(Some("Phone")), Err(Error::Fail(_))));
        }

        #[test]
        fn airvpn_api_errors_say_what_to_do() {
            let _held = offline();
            fake_air(&[]).lock().unwrap().refuse_add = true;
            assert!(matches!(air_sign_in(None), Err(Error::Auth { .. })));
            *airvpn::API_CALL.write().unwrap() = Arc::new(|_, _, _| Ok(r#"{"error": "Not authorized"}"#.into()));
            match air_sign_in(None) {
                Err(Error::Auth { message, .. }) => assert!(message.contains("API key"), "{message}"),
                other => panic!("{other:?}"),
            }
        }

        /// Revoked only when the list was read and the device is gone or has a new key; a pasted .conf is never checked.
        #[test]
        fn airvpn_device_deleted_or_renewed_is_revoked() {
            let _held = offline();
            let air = fake_air(&["Default"]);
            let blob = air_sign_in(None).unwrap();
            assert!(!AirVpn.revoked(&blob));
            air.lock().unwrap().devices.last_mut().unwrap().key = "renewed".into();
            assert!(AirVpn.revoked(&blob));
            air.lock().unwrap().devices.remove(1);
            assert!(AirVpn.revoked(&blob));
            *airvpn::API_CALL.write().unwrap() = Arc::new(|_, _, _| Err(Error::Io("offline".into())));
            assert!(!AirVpn.revoked(&blob));
            *airvpn::API_CALL.write().unwrap() = Arc::new(|_, _, _| Ok(r#"{"error": "Not authorized"}"#.into()));
            assert!(!AirVpn.revoked(&blob));
            *airvpn::API_CALL.write().unwrap() = Arc::new(|_, _, _| panic!("a pasted config has no API key"));
            let address = account(&blob).unwrap().address;
            assert_eq!(1, address.len());
            let pasted = signed(&AirVpn, &conf(&address[0], 1637));
            assert!(!AirVpn.revoked(&pasted));
            assert!(AirVpn.sign_out(&pasted));
            assert_eq!(None, AirVpn.plan(&pasted));
        }

        /// The page counts every app's open AirVPN connections, from the account's sessions; unknown when AirVPN can't be
        /// asked.
        #[test]
        fn airvpn_counts_every_apps_connections() {
            let _held = offline();
            let air = fake_air(&["Default"]);
            let blob = air_sign_in(None).unwrap();
            assert_eq!(Some(0), AirVpn.in_use(&blob));
            air.lock().unwrap().sessions = 3;
            assert_eq!(Some(3), AirVpn.in_use(&blob));
            let api = |answer: fn() -> Result<String>| {
                *airvpn::API_CALL.write().unwrap() = Arc::new(move |_, _, _| answer());
            };
            // AirVPN answers a refused key as HTTP 200 with an error: not known, never 0 in use; no plan line either.
            api(|| {
                Ok(r#"{"error":"Not authorized","user":{"login":"x","premium":true,"expiration_unix":1795348998},"sessions":[]}"#.into())
            });
            assert_eq!((None, None), (AirVpn.in_use(&blob), AirVpn.plan(&blob)));
            api(|| Ok(r#"{"user":{"login":"x"},"result":"ok"}"#.into()));
            assert_eq!(None, AirVpn.in_use(&blob));
            api(|| Err(Error::Io("offline".into())));
            assert_eq!(None, AirVpn.in_use(&blob));
            // The device's own line needs no request, nor does a pasted config (it has no API key).
            api(|| panic!("asked"));
            assert_eq!(
                "Its own device, unbraid, removed when you sign out. See all your devices in the AirVPN Client Area",
                AirVpn.device(&blob).unwrap().line
            );
            assert_eq!(None, AirVpn.in_use(&signed(&AirVpn, &conf("10.164.20.6/32", 1637))));
        }

        /// An AirVPN generator's OpenVPN profile, reaching `remote`.
        fn air_ovpn(remote: &str, tcp: bool) -> String {
            let (proto, exit, wrap) = if tcp {
                ("tcp", "", "<tls-crypt>")
            } else {
                ("udp", "explicit-exit-notify 5", "key-direction 1\n<tls-auth>")
            };
            let end = if tcp { "</tls-crypt>" } else { "</tls-auth>" };
            let cert = "-----BEGIN CERTIFICATE-----\nMIIBhTCCASugAwIBAgIUQ1Q7fFb2Y9bqMUZkO9X0m2lC1c0wCgYIKoZIzj0EAwIw\n-----END CERTIFICATE-----";
            format!(
                "client\ndev tun\nremote {remote}\nproto {proto}\nresolv-retry infinite\nnobind\npersist-key\npersist-tun\nauth-nocache\nverb 3\n{exit}\nkeepalive 10 60\nreneg-sec 3600\npush-peer-info\nsetenv UV_IPV6 yes\nremote-cert-tls server\ntls-version-min 1.2\ndata-ciphers AES-256-GCM:AES-256-CBC:AES-192-GCM:AES-192-CBC:AES-128-GCM:AES-128-CBC:CHACHA20-POLY1305\ndata-ciphers-fallback AES-256-CBC\nauth SHA512\n<ca>\n{cert}\n</ca>\n<cert>\n{cert}\n</cert>\n<key>\n-----BEGIN TEST KEY-----\nMIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgAAAAAAAAAAAAAAAA\n-----END TEST KEY-----\n</key>\n{wrap}\n-----BEGIN OpenVPN Static key V1-----\n00000000000000000000000000000000\n-----END OpenVPN Static key V1-----\n{end}"
            )
        }

        /// Where a server's profile says to connect: its entry, unless a test says otherwise.
        type Remote = Arc<dyn Fn(&Entry, bool) -> String + Send + Sync>;

        /// The fake AirVPN also makes OpenVPN profiles, for `remote`. The generator's last query for one is kept.
        fn makes_profiles(remote: Remote) -> Arc<Mutex<IndexMap<String, String>>> {
            let status = airvpn::parse(&fixture("providers/airvpn_status.json"), "").unwrap();
            let (asked, real) = (Arc::new(Mutex::new(IndexMap::new())), airvpn::API_CALL.read().unwrap().clone());
            let last = asked.clone();
            *airvpn::API_CALL.write().unwrap() = Arc::new(move |service, key, query| {
                let q: IndexMap<String, String> = query.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect();
                if service != "generator" || !q["protocols"].starts_with("openvpn") {
                    return real(service, key, query);
                }
                let tcp = q["protocols"].contains("tcp");
                let server = status.iter().find(|e| e.server_name.as_ref() == q.get("servers")).unwrap();
                *last.lock().unwrap() = q;
                Ok(air_ovpn(&remote(server, tcp), tcp))
            });
            asked
        }

        fn over(protocol: &str) -> Location {
            Location { protocol: Some(protocol.into()), ..by_country("airvpn", "Netherlands") }
        }

        #[track_caller]
        fn refused(text: &str, r: Result<Link>) -> Error {
            let e = r.err().unwrap_or_else(|| panic!("connected, expected: {text}"));
            assert!(e.to_string().contains(text), "{e}");
            e
        }

        /// An OpenVPN route takes the server WireGuard would, with a profile the generator makes for this device; checked
        /// to reach that server only.
        #[test]
        fn airvpn_open_vpn_routes_use_a_profile_made_for_the_device() {
            let _held = offline();
            let air = fake_air(&["Default"]);
            let blob = air_sign_in(None).unwrap();
            let real = airvpn::API_CALL.read().unwrap().clone();
            let own: Remote = Arc::new(|e, tcp| format!("{} 443", e.ips[usize::from(tcp)]));
            let asked = makes_profiles(own.clone());
            let get = |k: &str| asked.lock().unwrap()[k].clone();
            let profile = |l: Link| match l {
                Link::Ovpn { server, profile } => (server, profile.config),
                other => panic!("{other:?}"),
            };
            let (server, config) = profile(AirVpn.connect(&over("openvpn_tcp"), &blob).unwrap());
            assert_eq!(
                ["openvpn_3_tcp_443", &server.name, "unbraid"].map(String::from),
                [get("protocols"), get("servers"), get("device")]
            );
            assert!(config.contains("<tls-crypt>") && server.country == "NL", "{server:?}");
            let (_, config) = profile(AirVpn.connect(&over("openvpn_udp"), &blob).unwrap());
            assert!(config.contains("<tls-auth>") && get("protocols") == "openvpn_1_udp_443");
            // A device renamed on the website: the profile is asked for under its new name, found by its id.
            air.lock().unwrap().last().name = "Renamed".into();
            AirVpn.connect(&over("openvpn_udp"), &blob).unwrap();
            assert_eq!("Renamed", get("device"));
            // WireGuard stays as it was: no OpenVPN profile asked for.
            asked.lock().unwrap().clear();
            assert!(matches!(AirVpn.connect(&by_country("airvpn", "Netherlands"), &blob), Ok(Link::Wg { .. })));
            // Automatic, asked directly, is WireGuard too: what it goes over to is settled per route.
            assert!(matches!(AirVpn.connect(&over("auto"), &blob), Ok(Link::Wg { .. })));
            assert!(asked.lock().unwrap().is_empty());

            // A profile that would dial anything else is refused: another address, the other entry, another port or
            // transport, a second remote.
            type Says = fn(&Entry) -> String;
            let wrong: [(&str, Says); 9] = [
                ("openvpn_tcp", |_| "203.0.113.99 443".into()),
                ("openvpn_tcp", |e| format!("{} 443", e.ips[0])),
                ("openvpn_udp", |e| format!("{} 443", e.ips[1])),
                ("openvpn_tcp", |e| format!("{} 443\nremote 203.0.113.99 443", e.ips[1])),
                ("openvpn_tcp", |e| format!("{} 443\n--remote 203.0.113.99 443", e.ips[1])),
                ("openvpn_tcp", |e| format!("{} 1194", e.ips[1])),
                // No port given: OpenVPN would use 1194.
                ("openvpn_tcp", |e| e.ips[1].clone()),
                ("openvpn_tcp", |e| format!("{} 443 udp", e.ips[1])),
                ("openvpn_udp", |e| format!("{} 443 tcp", e.ips[0])),
            ];
            for (protocol, remote) in wrong {
                *airvpn::API_CALL.write().unwrap() = real.clone();
                makes_profiles(Arc::new(move |e, _| remote(e)));
                refused("doesn't match", AirVpn.connect(&over(protocol), &blob));
            }
            *airvpn::API_CALL.write().unwrap() = real.clone();
            makes_profiles(Arc::new(|e, _| {
                format!("{} 443\n<connection>\nremote 203.0.113.99 443\n</connection>", e.ips[1])
            }));
            refused("<connection> blocks aren't supported", AirVpn.connect(&over("openvpn_tcp"), &blob));

            *airvpn::API_CALL.write().unwrap() = real.clone();
            let devices = real.clone();
            *airvpn::API_CALL.write().unwrap() =
                Arc::new(
                    move |s, k, q| {
                        if s == "generator" { Ok(r#"{"error":"Server unknown"}"#.into()) } else { devices(s, k, q) }
                    },
                );
            refused("couldn't answer", AirVpn.connect(&over("openvpn_tcp"), &blob));
            assert!(matches!(
                refused("doesn't offer", AirVpn.connect(&over("openvpn_xyz"), &blob)),
                Error::Unsupported(_)
            ));
            // The device is gone: sign in again, no profile asked for. Its key only being renewed is no such thing.
            *airvpn::API_CALL.write().unwrap() = real;
            air.lock().unwrap().last().key = String::new();
            let renewing = Account { renewing: 1, ..account(&blob).unwrap() };
            assert!(matches!(
                refused("still making", AirVpn.connect(&over("openvpn_udp"), &encode(&renewing).unwrap())),
                Error::Fail(_)
            ));
            assert!(matches!(
                refused("Sign in to AirVPN again", AirVpn.connect(&over("openvpn_udp"), &blob)),
                Error::Auth { .. }
            ));
            // A pasted config has no API key: it says so, final (no cached tunnel stands in), and asks AirVPN nothing.
            *airvpn::API_CALL.write().unwrap() = Arc::new(|_, _, _| panic!("asked"));
            let pasted = signed(&AirVpn, &conf("10.164.20.6/32", 1637));
            assert!(matches!(refused("API key", AirVpn.connect(&over("openvpn_udp"), &pasted)), Error::Unsupported(_)));
        }

        /// Only the status list can say a pinned server is gone: an older catalogue without it can't.
        #[test]
        fn airvpn_only_the_live_list_can_confirm_a_pin_was_removed() {
            let _held = offline();
            let blob = signed(&AirVpn, &conf("10.164.20.6/32", 1637));
            let status = |name: &str| {
                format!(
                    r#"{{"servers":[{{"public_name":"{name}","country_name":"Finland","country_code":"fi","location":"Helsinki","ip_v4_in1":"203.0.113.2","health":"ok"}}]}}"#
                )
            };
            let live = |name: &'static str| *airvpn::STATUS.write().unwrap() = Arc::new(move || Ok(status(name)));
            let down = || *airvpn::STATUS.write().unwrap() = Arc::new(|| Err(Error::Io("offline".into())));
            let older = |rows: Vec<Entry>| *airvpn::CATALOGUE.write().unwrap() = Arc::new(move || Ok(rows.clone()));
            let row = airvpn::parse(&status("New"), EVIL_KEY).unwrap().remove(0);
            let pin = Server {
                name: "New".into(),
                host: row.hostname.clone(),
                ip: "203.0.113.1".into(),
                ..Server::default()
            };
            let loc = Location { country: Some("Finland".into()), pinned: Some(pin.clone()), ..Location::of("airvpn") };
            let bare = Location { pinned: Some(Server { ip: String::new(), ..pin }), ..loc.clone() };
            let ip = |l: &Location| AirVpn.connect(l, &blob).map(|l| l.server().ip.clone());
            down();
            older(vec![Entry { server_name: Some("Older".into()), ..row.clone() }]);
            assert_eq!("203.0.113.1", ip(&loc).unwrap());
            assert!(is_io(&ip(&bare).unwrap_err()));
            older(vec![row]);
            assert_eq!("203.0.113.2", ip(&bare).unwrap());
            assert_eq!("203.0.113.1", ip(&loc).unwrap());
            live("New");
            assert_eq!("203.0.113.2", ip(&loc).unwrap());
            live("Older");
            assert!(matches!(ip(&loc), Err(Error::NoLongerOffered(_))));
        }

        /// OpenVPN TCP checks the server's alternative entry: with only the catalogue (no entries), it says so instead of
        /// guessing.
        #[test]
        fn airvpn_open_vpn_tcp_needs_the_status_list() {
            let _held = offline();
            fake_air(&["Default"]);
            let blob = air_sign_in(None).unwrap();
            *airvpn::STATUS.write().unwrap() = Arc::new(|| Err(Error::Io("offline".into())));
            let listed = catalogue("airvpn");
            *airvpn::CATALOGUE.write().unwrap() = Arc::new(move || Ok(listed.clone()));
            refused("can't be read right now", AirVpn.connect(&over("openvpn_tcp"), &blob));
        }

        /// AirVPN's own week of delay and loss for a server, for Stats: gaps stay gaps; errors and odd names give nothing.
        #[test]
        fn airvpn_server_quality() {
            let _held = offline();
            let body = r#"{"name":"Chara","panels":{"ploss":{"unit":"percent","series":{"ploss":[[1,0],[2,0.4],[3,null]]}},
                "rtt":{"unit":"ms","series":{"rtt":[[1,2.131],[2,4.0],[3,null],[4,1.8],[5,-1],[6]]}}},"result":"ok"}"#;
            let q = airvpn::parse_quality(body).unwrap();
            assert_eq!(
                vec![false, false, true, false, true, true],
                q.delay.iter().map(|v| v.is_nan()).collect::<Vec<_>>()
            );
            assert_eq!("Delay 2.6 ms on average (1.8 to 4), packet loss 0.2% (at most 0.4%)", q.line());
            for none in [r#"{"error":"Unknown server"}"#, r#"{"panels":{}}"#, "<html>", "[]"] {
                assert!(airvpn::parse_quality(none).is_none(), "{none}");
            }

            let asked = Arc::new(Mutex::new(vec![]));
            let log = asked.clone();
            *airvpn::HISTORY.write().unwrap() = Arc::new(move |name| {
                log.lock().unwrap().push(name.to_string());
                if name == "Chara" { Ok(body.into()) } else { Err(Error::Io("offline".into())) }
            });
            for odd in ["../x", "Chara&x=1", "", "C", "9Chara", "Chará", &"a".repeat(32)] {
                assert!(AirVpn.quality(odd).is_none(), "{odd}");
            }
            assert!(AirVpn.quality("Chara").is_some() && AirVpn.quality("Chara").is_some());
            assert!(AirVpn.quality("Aladfar").is_none() && AirVpn.quality("Aladfar").is_none());
            // An answer is kept a while; no answer is asked for again.
            assert_eq!(vec!["Chara", "Aladfar", "Aladfar"], *asked.lock().unwrap());
        }

        /// New keys for unbraid's own AirVPN device.
        mod renewal {
            use super::*;
            use crate::model::{Route, Setup};
            use crate::store::{Store, same_account};
            use crate::wg_conf::valid_wg_key;

            const DAY: i64 = 86_400_000;
            const HOUR: i64 = 3_600_000;

            fn read(blob: &str) -> Account {
                account(blob).unwrap()
            }

            fn blob(a: &Account) -> String {
                encode(a).unwrap()
            }

            /// A new sign-in's account, and when its key is 8 days old.
            fn signed_in() -> (Account, i64) {
                let a = read(&air_sign_in(None).unwrap());
                let due = a.key_at + 8 * DAY;
                (a, due)
            }

            fn rotate(a: &Account, days: Option<i64>, now: i64, finish_only: bool) -> (Result<bool>, Vec<Account>) {
                let mut saved = vec![];
                let r = AirVpn.rotate(&blob(a), days, now, finish_only, &mut |b| {
                    saved.push(read(b));
                    true
                });
                (r, saved)
            }

            #[track_caller]
            fn fails(text: &str, r: Result<bool>) {
                match r {
                    Err(e) => assert!(e.to_string().contains(text), "{e}"),
                    Ok(done) => panic!("{done}, expected: {text}"),
                }
            }

            fn on_pause(f: impl Fn(u64) + Send + Sync + 'static) {
                *airvpn::PAUSE.write().unwrap() = Arc::new(f);
            }

            fn seen(a: &Account) -> Account {
                Account { renewal_key_seen: true, ..a.clone() }
            }

            /// A config with `address`, `private` and otherwise the account's own details.
            fn made(address: &str, private: &str) -> String {
                conf(address, 1637).replace(PRIV, private)
            }

            /// A replacement key and address, listed since `pending` was asked for.
            fn replaced(air: &Mutex<Air>) -> (String, String) {
                let mut air = air.lock().unwrap();
                let d = air.last();
                d.new_key();
                d.ip = "10.171.20.5".into();
                (d.key.clone(), d.private.clone())
            }

            /// Right after a renewal the generator may still serve the old key: not saved as new, the renewal stays open.
            #[test]
            fn airvpn_renewal_refuses_the_old_key() {
                let _held = offline();
                let air = fake_air(&["Default"]);
                let (a, due) = signed_in();
                air.lock().unwrap().stale = Some(a.private_key.clone());
                let (r, saved) = rotate(&a, Some(7), due, false);
                fails("older key", r);
                let staged = Account { renewing: due, ..a.clone() };
                assert_eq!(vec![staged.clone(), seen(&staged)], saved);
                air.lock().unwrap().stale = None;
                let (r, saved) = rotate(&seen(&staged), Some(7), due, true);
                assert!(r.unwrap());
                assert_eq!(1, saved.len());
                let mut air = air.lock().unwrap();
                assert_eq!((0, Some(air.last().key.clone())), (saved[0].renewing, saved[0].device_key.clone()));
                assert!(!saved[0].renewal_key_seen && saved[0].private_key != a.private_key);
                assert_eq!(1, air.renews);
            }

            /// Only unbraid's own device is renewed, when due; asked for once, finished where it stopped, dropped when
            /// refused or lost.
            #[test]
            fn airvpn_renews_its_own_device_key() {
                let _held = offline();
                let air = fake_air(&["Default"]);
                let (a, due) = signed_in();
                let renews = || air.lock().unwrap().renews;
                let offers =
                    |a: &Account| AirVpn.options(&blob(a)).iter().any(|o| o.key == crate::providers::ROTATE_OPT);
                assert!(a.key_at > 0 && offers(&a));
                // Not due, never, and health rounds only finish.
                for (days, now, finish) in
                    [(Some(7), a.key_at + DAY, false), (None, a.key_at + 400 * DAY, false), (Some(7), due, true)]
                {
                    let (r, saved) = rotate(&a, days, now, finish);
                    assert!(!r.unwrap() && saved.is_empty() && renews() == 0);
                }
                let (r, saved) = rotate(&a, Some(7), due, false);
                assert!(r.unwrap());
                assert_eq!((1, 3), (renews(), saved.len()));
                let staged = Account { renewing: due, ..a.clone() };
                assert_eq!([&staged, &seen(&staged)], [&saved[0], &saved[1]]);
                assert!(!AirVpn.revoked(&blob(&saved[0])), "mid-renewal: not taken for a device renewed elsewhere");
                let b = saved[2].clone();
                let (key, ip) = {
                    let mut air = air.lock().unwrap();
                    (air.last().key.clone(), air.last().ip.clone())
                };
                assert_eq!(
                    (Some(&key), &vec![format!("{ip}/32")], 0, due),
                    (b.device_key.as_ref(), &b.address, b.renewing, b.key_at)
                );
                assert!(b.device_key != a.device_key && !b.renewal_key_seen && !AirVpn.revoked(&blob(&b)));

                // Cut short after asking (AirVPN still lists the old key for a while): looked for, never asked again.
                let asked = Account { renewing: due, ..b.clone() };
                assert!(!AirVpn.revoked(&blob(&asked)));
                let (r, saved) = rotate(&asked, None, due + 60_000, true);
                fails("still making", r);
                assert!(saved.is_empty() && renews() == 1);
                // Still the old key an hour on: the request was lost, the old key stays.
                let (r, saved) = rotate(&asked, None, due + 2 * HOUR, true);
                assert!(!r.unwrap());
                assert_eq!(vec![b.clone()], saved);
                // The new key already there: fetched without asking again.
                let (r, saved) = rotate(&staged, None, due, true);
                assert!(r.unwrap() && renews() == 1);
                assert_eq!((2, &seen(&staged), Some(&key)), (saved.len(), &saved[0], saved[1].device_key.as_ref()));
                // Refused: kept until the list settles it; the old key still listed, the renewal is dropped an hour on.
                air.lock().unwrap().refuse_renew = true;
                let (r, saved) = rotate(&b, Some(7), b.key_at + 8 * DAY, false);
                fails("didn't renew", r);
                assert_eq!(vec![Account { renewing: b.key_at + 8 * DAY, ..b.clone() }], saved);
                let (r, saved) = rotate(&saved[0], Some(7), b.key_at + 9 * DAY, true);
                assert!(!r.unwrap());
                assert_eq!(vec![b.clone()], saved);
                // Renewed on the website: left alone, as the user is told to sign in again.
                let (r, saved) = rotate(&a, Some(7), due, false);
                assert!(!r.unwrap() && saved.is_empty() && AirVpn.revoked(&blob(&a)));
                // Deleted on the website meanwhile: signed out, renewal or not.
                air.lock().unwrap().last().status = "deleted".into();
                assert!(AirVpn.revoked(&blob(&asked)));
                air.lock().unwrap().devices.pop();
                assert!(AirVpn.revoked(&blob(&asked)));
                fails("device is gone", rotate(&asked, None, due, true).0);
                // One of the user's own devices is never renewed.
                let theirs = Account { own_device: false, ..a.clone() };
                assert!(!rotate(&theirs, Some(1), a.key_at + 400 * DAY, false).0.unwrap());
                assert!(!offers(&theirs));
            }

            #[test]
            fn airvpn_renewal_retries_its_own_stale_generator_reply_within_the_same_start() {
                let _held = offline();
                let air = fake_air(&["Default"]);
                let (outgoing, due) = signed_in();
                let fresh_psk = wg_keys::generate().private;
                {
                    let mut air = air.lock().unwrap();
                    air.calls.clear();
                    air.stale = Some(outgoing.private_key.clone());
                }
                let waited = Arc::new(Mutex::new(vec![]));
                let (behind, psk, waits) = (air.clone(), fresh_psk.clone(), waited.clone());
                on_pause(move |ms| {
                    let mut air = behind.lock().unwrap();
                    if air.asked().iter().filter(|s| **s == "generator").count() == 1 {
                        waits.lock().unwrap().push(ms);
                        if air.stale.take().is_some() {
                            let d = air.last();
                            let conf = made(&format!("{}/32", d.ip), &d.private).replace(PSK, &psk);
                            air.generated = Some(conf);
                        }
                    }
                });
                let (r, saved) = rotate(&outgoing, Some(7), due, false);
                assert!(r.unwrap());
                let mut air = air.lock().unwrap();
                assert_eq!((1, 2), (air.renews, air.asked().iter().filter(|s| **s == "generator").count()));
                assert_eq!(vec![2_000], *waited.lock().unwrap());
                let staged = Account { renewing: due, ..outgoing.clone() };
                assert_eq!((3, &staged, &seen(&staged)), (saved.len(), &saved[0], &saved[1]));
                let (d, new) = (air.last(), &saved[2]);
                assert!(outgoing.private_key != d.private && outgoing.address != new.address);
                assert_eq!(
                    (&d.private, Some(&fresh_psk), Some(&d.key)),
                    (&new.private_key, new.preshared_key.as_ref(), new.device_key.as_ref())
                );
                assert_eq!((vec![format!("{}/32", d.ip)], 0, due), (new.address.clone(), new.renewing, new.key_at));
            }

            #[test]
            fn airvpn_renewal_retries_a_complete_outgoing_config_without_saving_it() {
                let _held = offline();
                let air = fake_air(&["Default"]);
                let (outgoing, due) = signed_in();
                let pending = Account { renewing: due, ..outgoing.clone() };
                let (key, _) = replaced(&air);
                {
                    let mut air = air.lock().unwrap();
                    air.generated = Some(made(&outgoing.address[0], &outgoing.private_key));
                    air.calls.clear();
                }
                let behind = air.clone();
                on_pause(move |ms| {
                    assert_eq!(2_000, ms);
                    behind.lock().unwrap().generated = None;
                });
                let (r, saved) = rotate(&pending, Some(7), due, false);
                assert!(r.unwrap());
                let air = air.lock().unwrap();
                assert_eq!((vec!["devices", "generator", "devices", "generator"], 0), (air.asked(), air.renews));
                assert_eq!((2, &seen(&pending)), (saved.len(), &saved[0]));
                assert_eq!(
                    (Some(key), vec!["10.171.20.5/32".to_string()]),
                    (saved[1].device_key.clone(), saved[1].address.clone())
                );
                assert_eq!((0, false), (saved[1].renewing, saved[1].renewal_key_seen));
            }

            /// Once in a health round, twice at a start; at its last look not once more.
            #[test]
            fn airvpn_generator_lag_is_bounded_in_starts_and_health_checks() {
                let _held = offline();
                let air = fake_air(&["Default"]);
                let (outgoing, due) = signed_in();
                let pending = Account { renewing: due, ..outgoing.clone() };
                replaced(&air);
                air.lock().unwrap().stale = Some(outgoing.private_key.clone());
                let pauses = Arc::new(Mutex::new(0));
                let counted = pauses.clone();
                on_pause(move |_| *counted.lock().unwrap() += 1);
                for (finish_only, looks) in [(true, 1), (false, 2)] {
                    air.lock().unwrap().calls.clear();
                    *pauses.lock().unwrap() = 0;
                    let (r, saved) = rotate(&pending, Some(7), due, finish_only);
                    fails("older key", r);
                    assert_eq!(vec![seen(&pending)], saved);
                    assert_eq!(["devices", "generator"].repeat(looks), air.lock().unwrap().asked());
                    assert_eq!((looks - 1, 0), (*pauses.lock().unwrap(), air.lock().unwrap().renews));
                }
                {
                    let mut air = air.lock().unwrap();
                    let ready_at = air.lists + 11;
                    (air.last().status, air.last().ready_at) = ("create".into(), ready_at);
                    air.calls.clear();
                }
                *pauses.lock().unwrap() = 0;
                let (r, saved) = rotate(&pending, Some(7), due, false);
                fails("older key", r);
                assert_eq!(vec![seen(&pending)], saved);
                let mut asked = vec!["devices"; 11];
                asked.push("generator");
                assert_eq!((asked, 10), (air.lock().unwrap().asked(), *pauses.lock().unwrap()));
            }

            #[test]
            fn airvpn_generator_lag_prevents_expiring_pending_on_a_regressed_list() {
                let _held = offline();
                let air = fake_air(&["Default"]);
                let (outgoing, due) = signed_in();
                replaced(&air);
                {
                    let mut air = air.lock().unwrap();
                    air.stale = Some(outgoing.private_key.clone());
                    air.calls.clear();
                }
                let (behind, old) = (air.clone(), outgoing.clone());
                on_pause(move |_| {
                    let mut air = behind.lock().unwrap();
                    air.last().key = old.device_key.clone().unwrap();
                    air.last().ip = old.address[0].replace("/32", "");
                });
                let pending = Account { renewing: due, ..outgoing.clone() };
                let (r, saved) = rotate(&pending, Some(7), due + 2 * HOUR, false);
                fails("older key", r);
                assert_eq!(vec![seen(&pending)], saved);
                assert_eq!(vec!["devices", "generator", "devices"], air.lock().unwrap().asked());
                assert_eq!(0, air.lock().unwrap().renews);
            }

            #[test]
            fn airvpn_renewal_does_not_retry_unrelated_generator_failures() {
                let _held = offline();
                let air = fake_air(&["Default"]);
                let (outgoing, due) = signed_in();
                let shared = "2001:db8::1/128";
                let mut pending = Account { renewing: due, ..outgoing.clone() };
                pending.address.push(shared.into());
                let (key, private) = replaced(&air);
                let first = air.lock().unwrap().devices[0].private.clone();
                on_pause(|_| panic!("only the outgoing key's own config is waited out"));
                let (old, old_at) = (&outgoing.private_key, &outgoing.address[0]);
                for (reply, error) in [
                    (made("10.171.20.5/32", &first), "older key"),
                    (made(&format!("10.171.20.99/32, {shared}"), old), "another device"),
                    (made(old_at, old).replace(ACCOUNT_KEY, &key), "another device"),
                    (made(old_at, old).replace(PSK, &key), "another device"),
                    (made(old_at, &private), "another device"),
                    (made("10.171.20.5/32", old).replace(PSK, "bad"), "Invalid PresharedKey"),
                    (r#"{"error":"Not authorized"}"#.into(), "API key"),
                ] {
                    {
                        let mut air = air.lock().unwrap();
                        air.generated = Some(reply);
                        air.calls.clear();
                    }
                    let (r, saved) = rotate(&pending, Some(7), due, false);
                    fails(error, r);
                    assert_eq!(vec![seen(&pending)], saved);
                    assert_eq!(vec!["devices", "generator"], air.lock().unwrap().asked());
                }
                assert_eq!(0, air.lock().unwrap().renews);
            }

            /// A renewal waits for the new address; a new sign-in can do without one listed.
            #[test]
            fn airvpn_renewal_needs_a_usable_listed_ipv4_even_with_the_new_key() {
                let _held = offline();
                let air = fake_air(&["Default"]);
                let (outgoing, due) = signed_in();
                let pending = Account { renewing: due, ..outgoing.clone() };
                let (_, private) = replaced(&air);
                air.lock().unwrap().generated = Some(made(&outgoing.address[0], &private));
                for ip in ["", "10.171.999.1", "0.0.0.0"] {
                    air.lock().unwrap().last().ip = ip.into();
                    let (r, saved) = rotate(&pending, None, due, true);
                    fails("hasn't listed the new IPv4 address", r);
                    assert_eq!(vec![seen(&pending)], saved);
                }

                let air = fake_air(&["Default"]);
                {
                    let mut air = air.lock().unwrap();
                    air.refuse_add = true;
                    air.last().ip = String::new();
                    air.generated = Some(made("10.171.9.1/32", &air.devices[0].private));
                }
                let a = read(&air_sign_in(None).unwrap());
                assert_eq!(
                    (Some(air.lock().unwrap().last().key.clone()), vec!["10.171.9.1/32".to_string()]),
                    (a.device_key, a.address)
                );
            }

            /// Neither a device still being made, nor a key that isn't one (or the same one spelled otherwise), is a new
            /// key; nor is it the old one, which would drop the renewal.
            #[test]
            fn airvpn_ignores_keys_that_are_no_new_key() {
                let _held = offline();
                let air = fake_air(&["Default"]);
                let (outgoing, due) = signed_in();
                let pending = Account { renewing: due, ..outgoing.clone() };
                let old = outgoing.device_key.clone().unwrap();
                let letters = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
                // An unused bit of its last letter set.
                let last = letters.find(&old[42..43]).unwrap() | 1;
                let alias = format!("{}{}=", &old[..42], &letters[last..=last]);
                assert!(alias != old && valid_wg_key(&alias));
                let (new, _) = replaced(&air);
                for (status, key) in [
                    ("create", new.as_str()),
                    ("ready", "bad-key"),
                    ("ready", ""),
                    ("ready", &alias),
                    ("ready", EVIL_KEY),
                ] {
                    {
                        let mut air = air.lock().unwrap();
                        let d = air.last();
                        (d.status, d.key, d.ready_at) = (status.into(), key.into(), usize::MAX);
                        air.calls.clear();
                    }
                    let (r, saved) = rotate(&pending, None, due + 2 * HOUR, true);
                    fails("still making the new key", r);
                    assert!(saved.is_empty(), "{status} {key}");
                    assert_eq!(vec!["devices"], air.lock().unwrap().asked());
                }
                air.lock().unwrap().last().key = old;
                let (r, saved) = rotate(&pending, None, due + 2 * HOUR, true);
                assert!(!r.unwrap());
                assert_eq!(vec![outgoing], saved);
            }

            fn store(dir: &std::path::Path) -> Arc<Store> {
                Store::new(dir, Box::new(|_| Ok([7; 32])))
            }

            fn kept(s: &Store) -> Account {
                read(&s.current_accounts()["airvpn"])
            }

            /// A health round, on what is saved.
            fn round(s: &Store, now: i64) -> Result<bool> {
                let mut held = s.current_accounts()["airvpn"].clone();
                AirVpn.rotate(&held.clone(), None, now, true, &mut |b| {
                    let ok = s.replace_account("airvpn", &held, b);
                    held = b.into();
                    ok
                })
            }

            #[test]
            fn airvpn_observed_key_survives_reopened_health_rounds_past_lost_until_promotion() {
                let _held = offline();
                let air = fake_air(&["Default"]);
                let (outgoing, due) = signed_in();
                let pending = Account { renewing: due, ..outgoing.clone() };
                let dir = tempfile::tempdir().unwrap();
                assert!(store(dir.path()).account("airvpn", Some(&blob(&pending))));
                let (key, private) = replaced(&air);
                air.lock().unwrap().stale = Some(outgoing.private_key.clone());
                fails("older key", round(&store(dir.path()), due));
                assert_eq!(seen(&pending), kept(&store(dir.path())));

                // The list shows the old key again: past the hour, but a new one was seen.
                let list = |key: &str, ip: &str| {
                    let mut air = air.lock().unwrap();
                    (air.last().key, air.last().ip) = (key.into(), ip.into());
                };
                list(outgoing.device_key.as_ref().unwrap(), &outgoing.address[0].replace("/32", ""));
                fails("still making the new key", round(&store(dir.path()), due + 2 * HOUR));
                assert_eq!(seen(&pending), kept(&store(dir.path())));

                list(&key, "10.171.20.5");
                air.lock().unwrap().stale = None;
                assert!(round(&store(dir.path()), due + 2 * HOUR).unwrap());
                let new = kept(&store(dir.path()));
                assert_eq!(
                    (private, Some(key), vec!["10.171.20.5/32".to_string()]),
                    (new.private_key, new.device_key, new.address)
                );
                assert_eq!((due + 2 * HOUR, 0, false), (new.key_at, new.renewing, new.renewal_key_seen));
                assert_eq!(0, air.lock().unwrap().renews);
            }

            /// Signed out while a renewal runs: nothing more is asked, and the account isn't brought back.
            #[test]
            fn airvpn_renewal_stops_when_any_account_save_finds_another() {
                let _held = offline();
                for lose_at in 1..=3 {
                    let air = fake_air(&["Default"]);
                    let (outgoing, due) = signed_in();
                    let dir = tempfile::tempdir().unwrap();
                    let s = store(dir.path());
                    let mut expect = blob(&outgoing);
                    assert!(s.account("airvpn", Some(&expect)));
                    air.lock().unwrap().calls.clear();
                    let (mut saves, mut at_loss) = (0, 0);
                    let r = AirVpn.rotate(&blob(&outgoing), Some(7), due, false, &mut |b| {
                        saves += 1;
                        if saves == lose_at {
                            s.account("airvpn", None);
                            at_loss = air.lock().unwrap().calls.len();
                        }
                        let ok = s.replace_account("airvpn", &expect, b);
                        expect = b.into();
                        ok
                    });
                    assert!(!r.unwrap());
                    assert!(s.current_accounts().is_empty() && store(dir.path()).current_accounts().is_empty());
                    let air = air.lock().unwrap();
                    assert_eq!((lose_at, at_loss), (saves, air.calls.len()));
                    assert_eq!(
                        (usize::from(lose_at > 1), usize::from(lose_at == 3)),
                        (air.renews, air.asked().iter().filter(|s| **s == "generator").count())
                    );
                }
            }

            /// Only providers a route uses, as their page says; finished in a health round; never beside a sign-in.
            #[test]
            fn due_keys_are_replaced_for_the_providers_in_use() {
                let _held = offline();
                let air = fake_air(&["Default"]);
                let (a, due) = signed_in();
                let dir = tempfile::tempdir().unwrap();
                let s = store(dir.path());
                assert!(s.account("airvpn", Some(&blob(&a))));
                let renews = || air.lock().unwrap().renews;
                let setup = |provider: &str, rotate: &str| {
                    let r = Route::new("a", by_country(provider, "Netherlands"));
                    let opts = IndexMap::from([(
                        "airvpn".to_string(),
                        IndexMap::from([("rotate".to_string(), rotate.to_string())]),
                    )]);
                    Setup { default_route: r.id.clone(), routes: vec![r], opts, ..Setup::default() }
                };
                for idle in [
                    setup("mullvad", "7"),
                    setup("airvpn", "off"),
                    setup("airvpn", "0"),
                    Setup { opts: Default::default(), ..setup("airvpn", "7") },
                ] {
                    crate::rotation::run(&s, &idle, due, false);
                }
                {
                    let turn = crate::rotation::turn("airvpn");
                    let _signing_in = turn.lock().unwrap();
                    crate::rotation::run(&s, &setup("airvpn", "7"), due, false);
                }
                crate::rotation::run(&s, &setup("airvpn", "7"), due, true);
                assert_eq!((0, a.clone()), (renews(), kept(&s)));

                // A sign-in that panicked is no sign-in under way.
                let turn = crate::rotation::turn("airvpn");
                let crashed = std::thread::spawn({
                    let turn = turn.clone();
                    move || {
                        let _signing_in = turn.lock();
                        panic!("on purpose");
                    }
                });
                assert!(crashed.join().is_err() && turn.is_poisoned());
                // AirVPN takes longer than the start waits: a health round finishes it.
                air.lock().unwrap().stale = Some(a.private_key.clone());
                crate::rotation::run(&s, &setup("airvpn", "7"), due, false);
                turn.clear_poison();
                assert_eq!((1, due), (renews(), kept(&s).renewing));
                assert!(
                    same_account("airvpn", Some(&blob(&a)), s.current_accounts().get("airvpn")),
                    "still its tunnels"
                );
                air.lock().unwrap().stale = None;
                crate::rotation::run(&s, &setup("airvpn", "7"), due, true);
                let new = kept(&s);
                assert!(renews() == 1 && new.renewing == 0 && new.private_key != a.private_key);
                assert!(!same_account("airvpn", Some(&blob(&a)), s.current_accounts().get("airvpn")));
                let at = crate::providers::SIGNED_IN_AT.lock().unwrap().remove("airvpn");
                assert!(at.is_some_and(|t| crate::clock::elapsed_realtime() - t < 60_000));
            }
        }

        #[test]
        fn airvpn_plan_comes_from_the_account() {
            let _held = offline();
            fake_air(&["Default"]);
            let now = chrono::Utc::now().timestamp();
            assert_eq!(Some(plans::line(Some(1795348998), now)), AirVpn.plan(&air_sign_in(None).unwrap()));
            assert!(plans::line(Some(1795348998), 0).starts_with("Paid until "));
            assert!(plans::line(Some(1795348998), 1795348999).starts_with("Ended on "));
            assert_eq!("No active plan", plans::line(None, now));
        }

        /// Every port, the account's first; both entries from AirVPN's list, none from the catalogue's; 51820 on the
        /// second entry only.
        #[test]
        fn airvpn_tunnels_carry_ports_and_entries() {
            let _held = offline();
            let entries = airvpn::parse(&fixture("providers/airvpn_status.json"), ACCOUNT_KEY).unwrap();
            let l = link(
                &AirVpn,
                &by_country("airvpn", "Netherlands"),
                &account(&signed(&AirVpn, &conf("10.164.20.6/32", 1637))).unwrap(),
                || Ok(entries.clone()),
            )
            .unwrap();
            let Link::Wg { server, ports, entries: at, port_entry, .. } = &l else { panic!("not WireGuard") };
            assert_eq!((&vec![1637, 47107, 51820], &BTreeMap::from([(51820, 2)])), (ports, port_entry));
            let e = entries.iter().find(|e| e.ipv4() == Some(server.ip.as_str())).unwrap();
            assert_eq!(&e.ips, at);
            assert!(at.len() == 2 && at[0] == server.ip && at[1] != server.ip);
            let other = link(
                &AirVpn,
                &by_country("airvpn", "Netherlands"),
                &account(&signed(&AirVpn, &conf("10.164.20.6/32", 47107))).unwrap(),
                || Ok(entries.clone()),
            )
            .unwrap();
            let Link::Wg { ports, .. } = &other else { panic!("not WireGuard") };
            assert_eq!(&vec![47107, 1637, 51820], ports);
            *airvpn::CATALOGUE.write().unwrap() =
                Arc::new(|| catalog::parse(&fixture("catalog/catalog_airvpn.json"), "wireguard"));
            let unlisted =
                AirVpn.connect(&Location::of("airvpn"), &signed(&AirVpn, &conf("10.164.20.6/32", 1637))).unwrap();
            let Link::Wg { ports, entries: none, port_entry, .. } = &unlisted else { panic!("not WireGuard") };
            assert!(none.is_empty());
            assert_eq!((&vec![1637, 47107, 51820], &BTreeMap::from([(51820, 2)])), (ports, port_entry));
        }

        #[test]
        fn surfshark_drops_malformed_keys_before_keeping_a_list() {
            let live = clusters();
            let bad = live_body().replace(live[0].wgpubkey.as_deref().unwrap(), "not-a-key");
            assert!(surfshark::parse(&bad).unwrap().iter().all(|e| e.hostname != live[0].hostname));
        }

        #[test]
        fn saved_tunnels_need_a_trusted_key() {
            let _held = offline();
            let live = clusters();
            let blob = signed(&Surfshark, PRIV);
            surfshark_at(&live, "203.0.113.7");
            let good = link(&Surfshark, &by_country("surfshark", live[0].place()), &account(&blob).unwrap(), || {
                Ok(live.clone())
            })
            .unwrap();
            // No own list kept yet: a saved Surfshark tunnel can't be vouched for.
            assert!(!Surfshark.trusts(&good, &blob));
            *surfshark::SNAPSHOT.write().unwrap() = Snapshot::memory(Some(&live_body()));
            assert!(Surfshark.trusts(&good, &blob));
            let Link::Wg { server, peer: p, ports, entries, port_entry, ways } = good else { panic!("not WireGuard") };
            let swapped = Link::Wg {
                server: Server { public_key: EVIL_KEY.into(), ..server },
                peer: WgPeer { public_key: EVIL_KEY.into(), ..p },
                ports,
                entries,
                port_entry,
                ways,
            };
            assert!(!Surfshark.trusts(&swapped, &blob));
        }

        #[test]
        fn airvpn_saved_tunnels_must_use_the_account_key() {
            let blob = signed(&AirVpn, &conf("10.164.20.6/32", 1637));
            let entries = airvpn::parse(&fixture("providers/airvpn_status.json"), ACCOUNT_KEY).unwrap();
            let place = entries[0].place().to_string();
            let l =
                link(&AirVpn, &by_country("airvpn", &place), &account(&blob).unwrap(), || Ok(entries.clone())).unwrap();
            assert!(AirVpn.trusts(&l, &blob));
            let kept = l.clone();
            let Link::Wg { server, peer: p, ports, entries: at, port_entry, ways } = l else { panic!("not WireGuard") };
            let old = Link::Wg {
                server: Server { public_key: EVIL_KEY.into(), ..server.clone() },
                peer: WgPeer { public_key: EVIL_KEY.into(), ..p },
                ports,
                entries: at,
                port_entry,
                ways,
            };
            assert!(!AirVpn.trusts(&old, &blob));
            // Nor one with an earlier key of the account's own.
            let renewed = Account { private_key: PSK.into(), ..account(&blob).unwrap() };
            assert!(!AirVpn.trusts(&kept, &encode(&renewed).unwrap()));
            // A pinned server whose saved key is the catalogue's still connects with the account key.
            let pinned = Location {
                pinned: Some(Server { public_key: EVIL_KEY.into(), ..server }),
                ..by_country("airvpn", &place)
            };
            assert_eq!(
                ACCOUNT_KEY,
                peer(&link(&AirVpn, &pinned, &account(&blob).unwrap(), || Ok(entries.clone())).unwrap()).public_key
            );
        }

        #[test]
        fn surfshark_trusts_the_server_key_of_the_users_own_conf() {
            let _held = offline();
            let live = clusters();
            let conf = format!(
                "[Interface]\nPrivateKey = {PRIV}\nAddress = 10.14.0.2/16\n\n[Peer]\nPublicKey = {}\nAllowedIPs = 0.0.0.0/0\nEndpoint = {}:51820",
                live[0].wgpubkey.as_deref().unwrap(),
                live[0].hostname
            );
            let blob = signed(&Surfshark, &conf);
            surfshark_at(&live, "203.0.113.7");
            let l = link(&Surfshark, &by_country("surfshark", live[0].place()), &account(&blob).unwrap(), || {
                Ok(live.clone())
            })
            .unwrap();
            // Right after an upgrade, with no own list kept yet: the .conf's own server is still trusted.
            assert!(Surfshark.trusts(&l, &blob));
        }

        #[test]
        fn a_snapshot_that_cant_be_saved_is_still_held_in_memory() {
            let s = Snapshot::new(Box::new(|| None), Box::new(|_| Err(std::io::Error::other("disk full"))));
            s.write("list");
            assert_eq!(Some("list".to_string()), s.read());
        }
    }
}
