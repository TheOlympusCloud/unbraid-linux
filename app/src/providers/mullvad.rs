//! Mullvad over WireGuard. Account blob: account number, WireGuard private key, assigned tunnel address and device id.
//!
//! Sign-in follows mullvad-api (github.com/mullvad/mullvadvpn-app): `POST auth/v1/token {account_number}` gives an
//! `access_token`; `POST accounts/v1/devices {pubkey, hijack_dns}` with `Authorization: Bearer` returns 201 with the
//! device `id` and `ipv4_address`. One device (one of the account's 5) serves every relay.
//! Server list: `GET /public/relays/wireguard/v2`, or `GET /app/v1/relays` (the same shape, with where each relay takes
//! Shadowsocks) for its Disguise; port 51820 and DNS 10.64.0.1 as in Mullvad's own mullvad-wg.sh.
//! Every relay takes WireGuard on any port in the list's `port_ranges`; [`PORTS`] are the ones Automatic tries.
//! Blocking DNS is 100.64.0.N, N the sum of the categories (ads 1, trackers 2, malware 4, adult 8, gambling 16, social 32).
//! Sign-out frees the slot: `DELETE accounts/v1/devices/{id}` (204) with a fresh token. A device reply lost in transit
//! would orphan a slot, so a transport failure on the POST is reconciled by listing `GET accounts/v1/devices` and adopting
//! the entry with our public key.
//! INVALID_ACCOUNT / MAX_DEVICES_REACHED are matched on the response body, not the HTTP status.
//! Its page reads the paid-until date from `GET accounts/v1/accounts/me` and the device count from the device list.
//! Where a network blocks the API or its name, the same requests go to [`BOOTSTRAP`] ([`Api`]).

use super::{AUTO, DISGUISE_OPT, Device, Field, Limit, Opt, PORT_OPT, PROTECT, Provider, encode, is_io, opt, plans};
use crate::compiler::ipv4;
use crate::error::{Error, Result};
use crate::manual::require;
use crate::model::{City, Country, Link, Location, Server, SsHop, Ways, WgPeer, eq_ignore_case, stable_id};
use crate::wg_conf::valid_wg_key;
use crate::{APP, addr, http, limits};
use indexmap::{IndexMap, IndexSet};
use rand::Rng;
use rand::seq::IndexedRandom;
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::Value;
use std::collections::HashSet;
use std::net::Ipv4Addr;
use std::ops::RangeInclusive;
use std::sync::{Mutex, MutexGuard, PoisonError};
use tokio::sync::watch;

/// Curve25519 key pairs in WireGuard's base64 form, for providers that register our own public key.
pub(crate) mod wg_keys {
    use base64::Engine;
    use base64::engine::general_purpose::STANDARD;
    use x25519_dalek::{PublicKey, StaticSecret};

    pub(crate) struct Keys {
        pub private: String,
        pub public: String,
    }

    pub(crate) fn generate() -> Keys {
        keys(rand::random())
    }

    /// The pair for 32 random bytes, the private key clamped as WireGuard writes it.
    pub(crate) fn keys(mut raw: [u8; 32]) -> Keys {
        raw[0] &= 248;
        raw[31] = (raw[31] & 127) | 64;
        let public = PublicKey::from(&StaticSecret::from(raw));
        Keys { private: STANDARD.encode(raw), public: STANDARD.encode(public.as_bytes()) }
    }

    /// The public key of `private`; none when that isn't a key.
    pub(crate) fn public_of(private: &str) -> Option<String> {
        Some(keys(STANDARD.decode(private).ok()?.try_into().ok()?).public)
    }

    /// Whether `key` is a public key as a provider writes one: its one spelling in Base64, and not the zero key.
    pub(crate) fn whole(key: &str) -> bool {
        STANDARD.decode(key).is_ok_and(|k| k.len() == 32 && k.iter().any(|b| *b != 0))
    }
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct Account {
    pub account: String,
    pub private_key: String,
    pub ipv4_address: String,
    pub device_id: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub device: String,
}

#[derive(Deserialize)]
struct TokenReply {
    access_token: String,
}

#[derive(Deserialize, Clone, Debug, PartialEq, Eq)]
pub(crate) struct DeviceReply {
    pub(crate) id: String,
    #[serde(default)]
    pub(crate) pubkey: String,
    pub(crate) ipv4_address: String,
    #[serde(default)]
    pub(crate) name: String,
}

#[derive(Deserialize)]
struct AccountReply {
    #[serde(default)]
    expiry: Option<String>,
}

#[derive(Deserialize, Clone, Debug, PartialEq, Eq)]
pub(crate) struct Loc {
    pub(crate) country: String,
    pub(crate) city: String,
}

#[derive(Deserialize, Clone, Debug, PartialEq, Eq)]
pub(crate) struct Relay {
    pub(crate) hostname: String,
    pub(crate) location: String,
    #[serde(default = "yes")]
    pub(crate) active: bool,
    #[serde(rename = "ipv4_addr_in")]
    pub(crate) ip: String,
    pub(crate) public_key: String,
    #[serde(rename = "include_in_country", default = "yes")]
    pub(crate) in_country: bool,
    #[serde(default)]
    pub(crate) weight: i32,
    #[serde(default)]
    pub(crate) owned: bool,
    /// Addresses it takes only Shadowsocks on.
    #[serde(rename = "shadowsocks_extra_addr_in", default, deserialize_with = "addresses")]
    ss_extra: Vec<String>,
}

fn yes() -> bool {
    true
}

/// A list of addresses, read leniently: an entry that isn't one is dropped, never the whole server list.
fn addresses<'de, D: Deserializer<'de>>(d: D) -> std::result::Result<Vec<String>, D::Error> {
    let v = Value::deserialize(d)?;
    Ok(v.as_array().into_iter().flatten().filter_map(|a| a.as_str().map(String::from)).collect())
}

/// Port ranges, read as leniently: `[first, last]` pairs of ports, sorted, and joined where they meet.
fn port_ranges<'de, D: Deserializer<'de>>(d: D) -> std::result::Result<Vec<RangeInclusive<i32>>, D::Error> {
    let v = Value::deserialize(d)?;
    let port = |v: &Value| v.as_i64().filter(|p| (1..=65535).contains(p)).map(|p| p as i32);
    let pair = |v: &Value| match v.as_array()?.as_slice() {
        [first, last] => Some((port(first)?, port(last)?)).filter(|(first, last)| first <= last),
        _ => None,
    };
    let mut pairs: Vec<(i32, i32)> = v.as_array().into_iter().flatten().filter_map(pair).collect();
    pairs.sort_unstable();
    let mut all: Vec<RangeInclusive<i32>> = vec![];
    for (first, last) in pairs {
        match all.last_mut() {
            Some(r) if first <= r.end() + 1 => *r = *r.start()..=last.max(*r.end()),
            _ => all.push(first..=last),
        }
    }
    Ok(all)
}

#[derive(Deserialize, Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Wireguard {
    #[serde(default)]
    pub(crate) relays: Vec<Relay>,
    /// The ports every relay takes Shadowsocks on, at its own address too.
    #[serde(rename = "shadowsocks_port_ranges", default, deserialize_with = "port_ranges")]
    ss_ports: Vec<RangeInclusive<i32>>,
}

#[derive(Deserialize, Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct RelayList {
    #[serde(default)]
    pub(crate) locations: IndexMap<String, Loc>,
    #[serde(default)]
    pub(crate) wireguard: Wireguard,
}

impl RelayList {
    /// Active relays whose location is known, with an address and a key that can be used.
    pub(crate) fn usable(&self) -> impl Iterator<Item = &Relay> {
        self.wireguard.relays.iter().filter(|r| {
            r.active && self.locations.contains_key(&r.location) && addr::server(&r.ip) && valid_wg_key(&r.public_key)
        })
    }
}

/// The relay's addresses for Shadowsocks only, but for any no server is at.
fn dedicated_ingress(r: &Relay) -> Vec<&str> {
    let usable = r.ss_extra.iter().map(String::as_str).filter(|ip| *ip != r.ip && ss_address(ip));
    usable.collect::<IndexSet<_>>().into_iter().collect()
}

/// Where the relay takes Shadowsocks: at the addresses it has for that, else at its own. The port is the same each time
/// for a relay, so routes on it share a tunnel, and differs between relays. Those addresses take any port, also when the
/// list names none; its own needs one of the list's.
fn ss_ingress(r: &Relay, l: &RelayList) -> Vec<SsHop> {
    let hop =
        |ip: &str, port: i32| SsHop { server: ip.into(), port, method: SS_METHOD.into(), password: SS_PASSWORD.into() };
    let dedicated = dedicated_ingress(r);
    let ports = &l.wireguard.ss_ports;
    let total: usize = ports.iter().map(|p| p.clone().count()).sum();
    if total == 0 {
        return dedicated.into_iter().map(|ip| hop(ip, 443)).collect();
    }
    let port = ports.iter().cloned().flatten().nth(crc32(r.hostname.as_bytes()) as usize % total).unwrap_or(443);
    let own = Some(r.ip.as_str()).filter(|ip| dedicated.is_empty() && ss_address(ip));
    dedicated.into_iter().chain(own).map(|ip| hop(ip, port)).collect()
}

/// The hops to a relay to try in turn, from its `ingress`: its addresses in the list's order, each time around on
/// another port. Enough for each address and each of [`PORTS`] to come up, and few enough to end.
fn ss_retry_candidates(ingress: &[SsHop], l: &RelayList) -> Vec<SsHop> {
    const LIMIT: usize = 8;
    let Some(first) = ingress.first().map(|h| h.port) else { return vec![] };
    let listed = || l.wireguard.ss_ports.iter().cloned().flatten();
    let ports: IndexSet<i32> = if l.wireguard.ss_ports.is_empty() {
        std::iter::once(first).chain(PORTS).collect()
    } else {
        listed().filter(|p| *p >= first).chain(listed().filter(|p| *p < first)).take(LIMIT).collect()
    };
    (0..LIMIT.min(ingress.len() * ports.len()))
        .map(|n| {
            let (at, round) = (n % ingress.len(), n / ingress.len());
            SsHop { port: ports[(at + round) % ports.len()], ..ingress[at].clone() }
        })
        .collect()
}

/// Whether a relay can take Shadowsocks at `ip`: an address a server can have, and none kept for documentation or
/// measurements.
fn ss_address(ip: &str) -> bool {
    const NOWHERE: [&str; 4] = ["192.0.2.0/24", "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24"];
    let within = |a: u64, range: &str| ipv4(range).is_some_and(|(b, len)| (a ^ b) >> (32 - len) == 0);
    addr::server(ip) && ipv4(ip).is_some_and(|(a, _)| !NOWHERE.iter().any(|range| within(a, range)))
}

/// CRC-32 as zip files use it.
fn crc32(bytes: &[u8]) -> u32 {
    let bit = |c: u32, _| if c & 1 == 1 { c >> 1 ^ 0xEDB8_8320 } else { c >> 1 };
    !bytes.iter().fold(!0, |c, b| (0..8).fold(c ^ u32::from(*b), bit))
}

const API: &str = "https://api.mullvad.net";
/// Where Mullvad's own apps reach its API when its name can't be looked up (mullvad-api-constants in mullvadvpn-app).
const BOOTSTRAP: At = Some(Ipv4Addr::new(45, 83, 223, 196));
/// How long the API is asked at [`BOOTSTRAP`] first on a network where only that answered (ms).
const HINT_AGE: i64 = 5 * 60_000;
/// How long a hop that stopped answering is passed over ([`note_pinned_hop`]), and how many of them are remembered.
const FAILED_AGE: i64 = 10 * 60_000;
const FAILED_MAX: usize = 64;
const DNS: &str = "10.64.0.1";
const PORT: i32 = 51820;
/// Automatic's order: the standard port, then ones restrictive networks tend to leave open. All inside Mullvad's ranges.
const PORTS: [i32; 4] = [PORT, 53, 123, 4500];
pub(crate) const OWNED: &str = "owned";
/// Categories added to the base ads, trackers and malware (7), with their bit in the blocking address.
const EXTRA: [(&str, i32, &str); 3] =
    [("adult", 8, "Adult content"), ("gambling", 16, "Gambling"), ("social", 32, "Social media")];
const SLOTS: i32 = 5;
const DEVICES: &str = "https://mullvad.net/account/devices";
const UNKNOWN: &str = "Mullvad doesn't recognise that account number";
/// The Shadowsocks cipher and password of every relay (tunnel-obfuscation/src/shadowsocks.rs in mullvadvpn-app).
const SS_METHOD: &str = "aes-256-gcm";
const SS_PASSWORD: &str = "mullvad";

/// Where a request to the API connects: an address, or none for its name as the computer looks it up.
type At = Option<Ipv4Addr>;

/// The relays Mullvad owns as the last list read said (host name, address, key); none until one is read.
type Owned = Option<HashSet<(String, String, String)>>;

/// A pinned relay's hop on one network, for one device: network, device id, host name, key, hop.
type PinnedHop = (String, String, String, String, SsHop);

/// What it remembers between calls, while the app runs.
#[derive(Default)]
struct Memory {
    owned: watch::Sender<Owned>,
    /// Host names of the relays the last list read said are offline.
    inactive: Mutex<HashSet<String>>,
    /// The network where the API answered only at [`BOOTSTRAP`], and when that was seen.
    hint: Mutex<Option<(String, i64)>>,
    /// Hops that stopped answering, oldest first, and when.
    failed: Mutex<Vec<(PinnedHop, i64)>>,
}

#[cfg(not(test))]
fn memory() -> &'static Memory {
    static MEMORY: std::sync::LazyLock<Memory> = std::sync::LazyLock::new(Memory::default);
    &MEMORY
}

/// The network the computer is on, and the time (ms).
#[cfg(not(test))]
fn here() -> (Option<String>, i64) {
    (crate::net::current(), crate::clock::elapsed_realtime())
}

#[cfg(test)]
use tests::{here, memory};

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// One operation at the API: its requests stay on the way that answered the first of them.
#[derive(Default)]
struct Api {
    at: Option<At>,
}

impl Api {
    fn token_reply(&mut self, account: &str) -> Result<(u16, String)> {
        let body = format!(r#"{{"account_number":"{account}"}}"#);
        let ask = |at| http::post_json_at(at, &format!("{API}/auth/v1/token"), &body, &[]);
        self.read(ask, |(code, _)| (200..=299).contains(code))
    }

    fn access_token(&mut self, account: &str) -> Result<String> {
        token(self.token_reply(account)?)
    }

    fn get(&mut self, path: &str, token: Option<&str>) -> Result<String> {
        let auth = token.map(bearer);
        let headers: Vec<(&str, &str)> = auth.iter().map(|a| ("Authorization", a.as_str())).collect();
        self.read(|at| http::get_at(at, &format!("{API}/{path}"), &headers), |_| true)
    }

    /// Asked once: a registration whose reply is lost must not be made twice.
    fn register(&self, token: &str, public_key: &str) -> Result<(u16, String)> {
        let body = format!(r#"{{"pubkey":"{public_key}","hijack_dns":false}}"#);
        let headers = [("Authorization", &*bearer(token))];
        http::post_json_at(self.at.flatten(), &format!("{API}/accounts/v1/devices"), &body, &headers)
    }

    /// Asked once too: a second try would find the device gone whether or not the first one removed it.
    fn remove(&self, token: &str, id: &str) -> Result<String> {
        let url = format!("{API}/accounts/v1/devices/{}", http::enc(id));
        http::delete_at(self.at.flatten(), &url, &[("Authorization", &bearer(token))])
    }

    /// `ask`, a request that changes nothing at Mullvad, given where to connect. When that gets no answer at all it goes
    /// the other way once; an HTTP error is an answer. A network where only [`BOOTSTRAP`] `worked` is remembered for a
    /// while, so what follows there doesn't wait for the other way to fail each time.
    fn read<T>(&mut self, ask: impl Fn(At) -> Result<T>, worked: impl Fn(&T) -> bool) -> Result<T> {
        let (network, now) = here();
        let hinted = || {
            let hint = lock(&memory().hint);
            let fresh =
                |(on, since): &(String, i64)| Some(on) == network.as_ref() && (0..HINT_AGE).contains(&(now - since));
            hint.as_ref().is_some_and(fresh)
        };
        let at = self.at.unwrap_or_else(|| if hinted() { BOOTSTRAP } else { None });
        self.at = Some(at);
        let answer = ask(at);
        if !matches!(answer, Err(Error::Io(_))) {
            return answer;
        }
        if at.is_some() {
            lock(&memory().hint).take_if(|(on, _)| Some(&*on) == network.as_ref());
        }
        let other = if at.is_none() { BOOTSTRAP } else { None };
        let value = ask(other)?;
        self.at = Some(other);
        let (still, now) = here();
        if other.is_some() && worked(&value) && still == network {
            *lock(&memory().hint) = network.map(|n| (n, now));
        }
        Ok(value)
    }
}

/// Whether the API answers at [`BOOTSTRAP`]: then the computer's network works, whatever else it blocks.
pub(crate) fn reachable() -> bool {
    http::get_at(BOOTSTRAP, &format!("{API}/app/v1/api-addrs"), &[]).is_ok()
}

/// Follows the relays Mullvad owns: changed whenever a list read, for whatever reason, says others.
pub(crate) fn owned_changes() -> watch::Receiver<Owned> {
    memory().owned.subscribe()
}

/// Notes how a check of `l`, a pinned route's tunnel with the account `blob`, went on `network`: while its hop is one that
/// failed lately, a new connection there takes another ([`prefer_unfailed_hop`]).
pub(crate) fn note_pinned_hop(network: &str, blob: &str, l: &Link, failed: bool) {
    let Ok(a) = account(blob) else { return };
    let Link::Wg { ways: Ways { ss: Some(hop), ss_candidates, hop_entry: None, .. }, .. } = l else { return };
    if a.device_id.trim().is_empty() || ss_candidates.len() < 2 || !ss_candidates.contains(hop) {
        return;
    }
    let (hop, (_, now)) = (pinned_hop(network, &a, l.server(), hop), here());
    let mut all = failed_hops(now);
    all.retain(|(other, _)| *other != hop);
    if failed {
        all.push((hop, now));
        let over = all.len().saturating_sub(FAILED_MAX);
        all.drain(..over);
    }
}

fn pinned_hop(network: &str, a: &Account, s: &Server, hop: &SsHop) -> PinnedHop {
    (network.into(), a.device_id.clone(), s.host.clone(), s.public_key.clone(), hop.clone())
}

fn failed_hops(now: i64) -> MutexGuard<'static, Vec<(PinnedHop, i64)>> {
    let mut all = lock(&memory().failed);
    all.retain(|(_, at)| (0..FAILED_AGE).contains(&(now - at)));
    all
}

/// `l`, through the first of its hops that hasn't failed lately on `network`; as it is when all of them have.
fn prefer_unfailed_hop(mut l: Link, network: &str, a: &Account) -> Link {
    let s = l.server().clone();
    if let Link::Wg { ways, .. } = &mut l {
        let all = failed_hops(here().1);
        let failed = |hop: &SsHop| all.iter().any(|(other, _)| *other == pinned_hop(network, a, &s, hop));
        if ways.ss.as_ref().is_some_and(failed)
            && let Some(other) = ways.ss_candidates.iter().find(|h| !failed(h))
        {
            (ways.ss, ways.ss_unproven) = (Some(other.clone()), true);
        }
    }
    l
}

pub struct Mullvad;

impl Provider for Mullvad {
    fn id(&self) -> &'static str {
        "mullvad"
    }

    fn name(&self) -> &'static str {
        "Mullvad"
    }

    fn fields(&self) -> Vec<Field> {
        vec![Field { hint: "16 digits".into(), ..Field::new("account", "Account number") }]
    }

    fn help(&self) -> String {
        format!(
            "Your 16-digit account number: shown when you created the account, and at mullvad.net/account after logging in. Each account has 5 device slots; {APP} uses one."
        )
    }

    fn protection(&self) -> Option<Opt> {
        Some(Opt::new(PROTECT, "DNS content blocking", "Ads, trackers and malware"))
    }

    fn defaults(&self) -> IndexMap<String, String> {
        [(PROTECT, "off"), (PORT_OPT, AUTO), (OWNED, "off"), (DISGUISE_OPT, "off")]
            .into_iter()
            .chain(EXTRA.map(|(k, ..)| (k, "off")))
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect()
    }

    fn blocking_dns(&self, opts: &dyn Fn(&str) -> Option<String>) -> Option<String> {
        Some(format!(
            "100.64.0.{}",
            7 + EXTRA.iter().map(|(k, bit, _)| if opts(k).as_deref() == Some("on") { *bit } else { 0 }).sum::<i32>()
        ))
    }

    fn options(&self, _account: &str) -> Vec<Opt> {
        let ports = std::iter::once((AUTO.to_string(), "Automatic".to_string()))
            .chain(PORTS.map(|p| (p.to_string(), format!("UDP {p}"))))
            .collect();
        EXTRA
            .iter()
            .map(|(k, _, label)| Opt::new(k, label, "Also blocked while Mullvad blocking is on"))
            .chain([
                Opt::new(
                    OWNED,
                    "Mullvad-owned servers only",
                    "Leaves out servers Mullvad rents. Servers you pinned stay",
                ),
                Opt {
                    choices: ports,
                    advanced: true,
                    ..Opt::new(
                        PORT_OPT,
                        "Port",
                        "Automatic tries 51820 first, then other ports when a network blocks it",
                    )
                },
                Opt {
                    choices: [("off", "Off"), ("shadowsocks", "Shadowsocks")]
                        .map(|(k, label)| (k.into(), label.into()))
                        .into(),
                    advanced: true,
                    ..Opt::new(
                        DISGUISE_OPT,
                        "Disguise",
                        "Shadowsocks wraps the tunnel for networks that block VPNs. Needs UDP. A little slower",
                    )
                },
            ])
            .collect()
    }

    /// Five device slots per account; unbraid registers one.
    fn limit(&self, _account: &str) -> Limit {
        Limit { unit: "device".into(), per_tunnel: false, value: Some(SLOTS), no_fixed_cap: false }
    }

    fn sign_in(&self, input: &IndexMap<String, String>) -> Result<String> {
        let n: String = input
            .get("account")
            .map_or("", String::as_str)
            .chars()
            .filter(|c| !c.is_whitespace() && *c != '-')
            .collect();
        require!(n.len() == 16 && n.bytes().all(|b| b.is_ascii_digit()), "A Mullvad account number has 16 digits");
        let mut api = Api::default();
        let token = http::signing_in(UNKNOWN, None, || api.access_token(&n))?;
        let keys = wg_keys::generate();
        let reply = match api.register(&token, &keys.public) {
            Ok(reply) => reply,
            Err(e) if is_io(&e) => return adopted(&mut api, &token, &n, &keys).ok_or(e),
            Err(e) => return Err(e),
        };
        // The registration went through, so the slot is taken by this key: a reply that says nothing the app can use is
        // reconciled as a reply that never arrived. The id it did give frees the slot when the list can't hand the
        // device back, so only a device that stays is said to be left.
        match device(reply.clone(), &n, &keys.private) {
            Err(e @ Error::Fail(_)) => match adopted(&mut api, &token, &n, &keys) {
                Some(blob) => Ok(blob),
                None if made(&reply).is_some_and(|id| was_gone(api.remove(&token, &id)).is_ok()) => Err(e),
                None => Err(Error::DeviceLeft(format!(
                    "Mullvad took this device but its reply couldn't be used, so {APP} couldn't find the device this sign-in made. Remove it in the Mullvad account page, then try again later"
                ))),
            },
            signed => signed,
        }
    }

    fn sign_out(&self, blob: &str) -> bool {
        let mut api = Api::default();
        account(blob).is_ok_and(|a| gone(api.token_reply(&a.account), |token| api.remove(token, &a.device_id)).is_ok())
    }

    fn revoked(&self, blob: &str) -> bool {
        let mut api = Api::default();
        let mut lookup = |a: Account| {
            let device = format!("accounts/v1/devices/{}", http::enc(&a.device_id));
            gone(api.token_reply(&a.account), |token| api.get(&device, Some(token)))
        };
        account(blob).and_then(&mut lookup).unwrap_or(false)
    }

    fn device_name(&self, blob: &str) -> Option<String> {
        account(blob).ok().map(|a| title(&a.device)).filter(|n| !n.trim().is_empty())
    }

    fn other_device(&self, old: &str, current: &str) -> bool {
        matches!((account(old), account(current)), (Ok(o), Ok(c)) if !o.device_id.trim().is_empty() && o.device_id != c.device_id)
    }

    /// This computer's device and how many of the slots are taken (the page's device count); offline, the name saved at
    /// sign-in.
    fn device(&self, blob: &str) -> Option<Device> {
        let a = account(blob).ok()?;
        let mut api = Api::default();
        let list = api
            .access_token(&a.account)
            .and_then(|token| api.get("accounts/v1/devices", Some(&token)))
            .and_then(|body| devices(&body))
            .ok();
        Some(device_line(&a, list.as_deref()))
    }

    fn plan(&self, blob: &str) -> Option<String> {
        let mut api = Api::default();
        let token = api.access_token(&account(blob).ok()?.account).ok()?;
        let body = api.get("accounts/v1/accounts/me", Some(&token)).ok()?;
        expiry(&body).ok()?.map(|t| plans::line(Some(t), chrono::Utc::now().timestamp()))
    }

    fn countries(&self, _account: &str) -> Result<Vec<Country>> {
        Ok(countries(&fetch(disguised())?, owned_only()))
    }

    fn connect(&self, loc: &Location, blob: &str) -> Result<Link> {
        self.connect_avoiding(loc, blob, &|_| false)
    }

    /// A pinned server is looked up in the fresh list so a changed IP or key is picked up. If the list is unreachable the
    /// pinned values are used, but not in a Disguise, whose way in only the list knows.
    fn connect_avoiding(&self, loc: &Location, blob: &str, taken: &dyn Fn(&str) -> bool) -> Result<Link> {
        // The page as it is now decides which list is asked for and how it is read, also if it changes meanwhile.
        let (owned, disguise, (network, _)) = (owned_only(), disguised(), here());
        let mut list = match fetch(disguise) {
            Ok(l) => Some(l),
            // A list that can't be read now doesn't bring back a relay the last one said is offline.
            Err(_) if loc.pinned.as_ref().is_some_and(|p| lock(&memory().inactive).contains(&p.host)) => {
                return Err(offline(loc.pinned.as_ref().map_or("", |p| &p.name)));
            }
            Err(e) if loc.pinned.is_none() || disguise || !is_io(&e) => return Err(e),
            Err(_) => None,
        };
        // A list without the pinned server is read once more: one glitch there would block the route for as long as the
        // connection lasts. A second read that fails says nothing of the server.
        if let (Some(l), Some(p)) = (&list, &loc.pinned)
            && current(l, p)?.is_none()
        {
            list = Some(fetch(disguise)?);
        }
        let a = account(blob)?;
        let l = link(list.as_ref(), loc, &a, &mut rand::rng(), owned, disguise.then_some(taken))?;
        if disguise && !l.offers("shadowsocks") {
            return Err(Error::Unsupported(format!(
                "{} can't be reached through Shadowsocks right now. Pick another server, or turn Disguise off on the Mullvad page",
                l.server().name
            )));
        }
        // What failed on the network this started on says nothing of another one.
        Ok(match network.filter(|n| here().0.as_ref() == Some(n)) {
            Some(n) => prefer_unfailed_hop(l, &n, &a),
            None => l,
        })
    }

    fn suits(&self, s: &Server) -> bool {
        let relay = || (s.host.clone(), s.ip.clone(), s.public_key.clone());
        !owned_only() || memory().owned.borrow().as_ref().is_some_and(|owned| owned.contains(&relay()))
    }

    fn servers(&self, loc: &Location, _account: &str, limit: usize) -> Result<Vec<Server>> {
        let disguise = disguised();
        let l = fetch(disguise)?;
        let mut rs = matching(&l, loc, owned_only());
        rs.retain(|r| !disguise || !ss_ingress(r, &l).is_empty());
        rs.sort_by(|a, b| b.weight.cmp(&a.weight).then_with(|| a.hostname.cmp(&b.hostname)));
        Ok(rs.into_iter().take(limit).map(|r| server(r, &l)).collect())
    }
}

pub(crate) fn devices(body: &str) -> Result<Vec<DeviceReply>> {
    http::parsed("Mullvad", || serde_json::from_str(body))
}

pub(crate) fn device_line(a: &Account, list: Option<&[DeviceReply]>) -> Device {
    let name = list.and_then(|l| l.iter().find(|d| d.id == a.device_id)).map_or(a.device.as_str(), |d| d.name.as_str());
    let name = title(name);
    Device {
        line: format!(
            "Its own device{}, removed when you sign out",
            if name.trim().is_empty() { String::new() } else { format!(", {name}") }
        ),
        url: Some(DEVICES.into()),
        used: list.map(|l| l.len() as i32),
    }
}

/// A device's name with each word capitalised, as Mullvad's apps show it.
fn title(name: &str) -> String {
    let capitalized = |word: &str| {
        let mut chars = word.chars();
        chars.next().map(|c| c.to_uppercase().chain(chars).collect::<String>()).unwrap_or_default()
    };
    name.split(' ').map(capitalized).collect::<Vec<_>>().join(" ")
}

/// The paid-until time (epoch seconds) from an `accounts/me` reply, e.g. "2026-11-22T12:00:00+00:00".
pub(crate) fn expiry(body: &str) -> Result<Option<i64>> {
    let reply: AccountReply = http::parsed("Mullvad", || serde_json::from_str(body))?;
    Ok(reply.expiry.and_then(|e| chrono::DateTime::parse_from_rfc3339(&e).ok()).map(|t| t.timestamp()))
}

fn bearer(token: &str) -> String {
    format!("Bearer {token}")
}

/// Whether Mullvad says a device is gone when `ask` asks about it (or deletes it): it answers 404, or the account number
/// is no longer valid and its devices went with it. Any other refusal is no proof (a 401 means the request wasn't
/// authorised, not that the device was removed), and the token request's own 404 says nothing about the device.
pub(crate) fn gone(token_reply: Result<(u16, String)>, ask: impl FnOnce(&str) -> Result<String>) -> Result<bool> {
    let reply = token_reply?;
    if unknown_account(&reply) {
        return Ok(true);
    }
    was_gone(ask(&token(reply)?))
}

/// A device request's answer: Mullvad no longer had the device (404), or did what was asked.
fn was_gone(answer: Result<String>) -> Result<bool> {
    match answer {
        Ok(_) => Ok(false),
        Err(Error::Status { code: 404 }) => Ok(true),
        Err(e) => Err(e),
    }
}

fn unknown_account((code, body): &(u16, String)) -> bool {
    *code == 400 && body.contains("INVALID_ACCOUNT")
}

/// The device Mullvad registered for `keys` although its reply never arrived, if the account lists one.
fn adopted(api: &mut Api, token: &str, account: &str, keys: &wg_keys::Keys) -> Option<String> {
    api.get("accounts/v1/devices", Some(token)).and_then(|list| adopt(&list, account, keys)).ok().flatten()
}

pub(crate) fn adopt(list: &str, account: &str, keys: &wg_keys::Keys) -> Result<Option<String>> {
    devices(list)?.into_iter().find(|d| d.pubkey == keys.public).map(|d| blob(account, &keys.private, d)).transpose()
}

pub(crate) fn token(reply: (u16, String)) -> Result<String> {
    let unknown = unknown_account(&reply);
    let (code, body) = reply;
    if unknown || code == 401 || code == 403 {
        return Err(Error::Auth { message: UNKNOWN.into(), url: None });
    }
    if !(200..=299).contains(&code) {
        return Err(Error::Status { code });
    }
    Ok(http::parsed("Mullvad", || serde_json::from_str::<TokenReply>(&body))?.access_token)
}

/// The id of the device a registration's reply names, read without its address, which may be one the app can't use.
fn made((code, body): &(u16, String)) -> Option<String> {
    #[derive(Deserialize)]
    struct Made {
        id: String,
    }
    let made = serde_json::from_str::<Made>(body).ok().filter(|_| *code == 201)?;
    Some(made.id).filter(|id| !id.trim().is_empty())
}

pub(crate) fn device((code, body): (u16, String), account: &str, private_key: &str) -> Result<String> {
    if body.contains("MAX_DEVICES_REACHED") {
        return Err(Error::Auth { message: limits::full("Mullvad", Some(SLOTS), "device"), url: Some(DEVICES.into()) });
    }
    if code == 401 || code == 403 {
        return Err(Error::Auth { message: "Mullvad refused the device registration".into(), url: None });
    }
    if code != 201 {
        return Err(Error::Status { code });
    }
    blob(account, private_key, http::parsed("Mullvad", || serde_json::from_str(&body))?)
}

fn blob(account: &str, private_key: &str, d: DeviceReply) -> Result<String> {
    addr::assigned(&d.ipv4_address).ok_or_else(|| addr::unexpected("Mullvad"))?;
    encode(&Account {
        account: account.into(),
        private_key: private_key.into(),
        ipv4_address: d.ipv4_address,
        device_id: d.id,
        device: d.name,
    })
}

pub fn account(blob: &str) -> Result<Account> {
    http::parsed("Mullvad", || serde_json::from_str(blob))
}

fn owned_only() -> bool {
    opt("mullvad", OWNED).as_deref() == Some("on")
}

fn disguised() -> bool {
    opt("mullvad", DISGUISE_OPT).as_deref() == Some("shadowsocks")
}

fn fetch(disguise: bool) -> Result<RelayList> {
    let path = if disguise { "app/v1/relays" } else { "public/relays/wireguard/v2" };
    let l = parse(&Api::default().get(path, None)?)?;
    let relay = |r: &Relay| (r.hostname.clone(), r.ip.clone(), r.public_key.clone());
    *lock(&memory().inactive) = l.wireguard.relays.iter().filter(|r| !r.active).map(|r| r.hostname.clone()).collect();
    let owned = Some(l.usable().filter(|r| r.owned).map(relay).collect());
    memory().owned.send_if_modified(|was| {
        let changed = *was != owned;
        *was = owned;
        changed
    });
    Ok(l)
}

pub(crate) fn parse(body: &str) -> Result<RelayList> {
    http::parsed("Mullvad", || serde_json::from_str(body))
}

pub(crate) fn countries(l: &RelayList, owned_only: bool) -> Vec<Country> {
    let mut groups: IndexMap<&str, Vec<&Relay>> = IndexMap::new();
    for r in l.usable().filter(|r| r.owned || !owned_only) {
        groups.entry(r.location.split('-').next().unwrap_or_default()).or_default().push(r);
    }
    let country = |r: &Relay| l.locations[&r.location].country.clone();
    let mut groups: Vec<(&str, Vec<&Relay>)> = groups.into_iter().collect();
    groups.sort_by_key(|(_, rs)| country(rs[0]));
    groups
        .into_iter()
        .map(|(cc, rs)| {
            let mut cities: Vec<(&str, &str)> = rs
                .iter()
                .map(|r| r.location.as_str())
                .collect::<IndexSet<_>>()
                .into_iter()
                .map(|code| (code, l.locations[code].city.as_str()))
                .collect();
            cities.sort_by_key(|(_, city)| *city);
            Country {
                id: stable_id(cc),
                name: country(rs[0]),
                code: cc.to_uppercase(),
                server_count: rs.len() as i32,
                cities: cities
                    .into_iter()
                    .map(|(code, city)| City { id: stable_id(code), name: city.into(), key: Some(code.into()) })
                    .collect(),
            }
        })
        .collect()
}

/// Relays for `loc`: a city if [`Location::region`] is set, else its country; `include_in_country = false` relays only by city.
pub(crate) fn matching<'a>(l: &'a RelayList, loc: &Location, owned_only: bool) -> Vec<&'a Relay> {
    l.usable()
        .filter(|r| {
            (r.owned || !owned_only)
                && match (&loc.region, &loc.country_code, &loc.country) {
                    (Some(region), ..) => r.location == *region,
                    (None, Some(cc), _) => {
                        r.in_country && eq_ignore_case(r.location.split('-').next().unwrap_or_default(), cc)
                    }
                    (None, None, Some(country)) => {
                        r.in_country && l.locations.get(&r.location).is_some_and(|x| x.country == *country)
                    }
                    (None, None, None) => r.in_country,
                }
        })
        .collect()
}

/// The tunnel for `loc`. `disguise`: through Shadowsocks, where the relay takes it, and away from the servers at the
/// addresses it says are taken; none for plain WireGuard.
pub(crate) fn link(
    l: Option<&RelayList>,
    loc: &Location,
    a: &Account,
    rnd: &mut impl Rng,
    owned_only: bool,
    disguise: Option<&dyn Fn(&str) -> bool>,
) -> Result<Link> {
    let (sv, hops) = match (&loc.pinned, l) {
        (Some(p), None) => (p.clone(), vec![]),
        // A list is always read when nothing is pinned.
        (None, None) => return Err(Error::State(String::new())),
        (pinned, Some(l)) => {
            let r = match pinned {
                Some(p) => current(l, p)?.ok_or_else(|| Error::NoLongerOffered(p.name.clone()))?,
                None => {
                    let mut rs = matching(l, loc, owned_only);
                    if rs.is_empty() {
                        return Err(Error::Io(format!(
                            "No active {} server for {}",
                            if owned_only { "Mullvad-owned" } else { "Mullvad" },
                            loc.label()
                        )));
                    }
                    if let Some(taken) = disguise {
                        rs.retain(|r| !ss_ingress(r, l).is_empty());
                        if rs.is_empty() {
                            return Err(Error::Unsupported(format!(
                                "No Mullvad server for {} can be reached through Shadowsocks right now",
                                loc.label()
                            )));
                        }
                        // One of its own first, then one with addresses for Shadowsocks: those take any port.
                        prefer(&mut rs, |r| !taken(&r.ip));
                        prefer(&mut rs, |r| !dedicated_ingress(r).is_empty());
                    }
                    pick(&rs, rnd)
                }
            };
            let hops = if disguise.is_some() { ss_retry_candidates(&ss_ingress(r, l), l) } else { vec![] };
            (server(r, l), hops)
        }
    };
    addr::usable(&sv)?;
    let address = format!("{}/32", a.ipv4_address.split('/').next().unwrap_or_default());
    let peer = WgPeer {
        dns: vec![DNS.into()],
        ..WgPeer::new(
            &sv.name,
            &a.private_key,
            vec![address],
            &sv.public_key,
            &format!("{}:{PORT}", sv.ip),
            vec!["0.0.0.0/0".into()],
        )
    };
    Ok(Link::Wg {
        server: sv,
        peer,
        ports: PORTS.to_vec(),
        entries: vec![],
        port_entry: Default::default(),
        ways: Ways { ss: hops.first().cloned(), ss_candidates: hops, ..Ways::default() },
    })
}

/// Leaves only the relays that `are` so, unless none is.
fn prefer(rs: &mut Vec<&Relay>, are: impl Fn(&Relay) -> bool) {
    if rs.iter().any(|r| are(r)) {
        rs.retain(|r| are(r));
    }
}

/// `p` as the fresh list has it, found by host name; none when the list lacks it. One listed as offline can come back,
/// so that is an error the route tries again after.
fn current<'a>(l: &'a RelayList, p: &Server) -> Result<Option<&'a Relay>> {
    let found = l.usable().find(|r| r.hostname == p.host);
    if found.is_none() && l.wireguard.relays.iter().any(|r| r.hostname == p.host && !r.active) {
        return Err(offline(&p.name));
    }
    Ok(found)
}

fn offline(name: &str) -> Error {
    Error::Unsupported(format!("{name} is offline. Trying again soon"))
}

/// Mullvad's `weight` is a selection weight (higher = preferred), not a load; the app picks weighted at random.
fn pick<'a>(rs: &[&'a Relay], rnd: &mut impl Rng) -> &'a Relay {
    let total: i64 = rs.iter().map(|r| r.weight as i64).sum();
    if total <= 0 {
        return rs.choose(rnd).copied().unwrap_or(rs[0]);
    }
    let mut t = rnd.random_range(0..total);
    rs.iter()
        .find(|r| {
            t -= r.weight as i64;
            t < 0
        })
        .copied()
        .unwrap_or(rs[0])
}

fn server(r: &Relay, l: &RelayList) -> Server {
    let city = l.locations.get(&r.location).map(|x| x.city.clone()).unwrap_or_default();
    Server {
        name: r.hostname.clone(),
        host: r.hostname.clone(),
        ip: r.ip.clone(),
        public_key: r.public_key.clone(),
        city,
        ..Server::default()
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::http::fake::Asked;
    use crate::model::{Route, Setup};
    use crate::providers::tests::{by_code, fixture, give, input, peer, pinned_to, with_opts};
    use crate::{compiler, link_picker};
    use base64::Engine;
    use base64::engine::general_purpose::STANDARD;
    use rand::SeedableRng;
    use rand::rngs::StdRng;
    use std::cell::{Cell, RefCell};
    use std::collections::HashSet;
    use std::rc::Rc;
    use x25519_dalek::{X25519_BASEPOINT_BYTES, x25519};

    fn list() -> RelayList {
        parse(&fixture("providers/mullvad_relays.json")).unwrap()
    }

    fn acct() -> Account {
        Account {
            account: "1234567890123456".into(),
            private_key: "cHJpdmF0ZS1wcml2YXRlLXByaXZhdGUtcHJpdmF0ZTE=".into(),
            ipv4_address: "10.66.12.34/32".into(),
            device_id: "dev-1".into(),
            device: String::new(),
        }
    }

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
    }

    /// X25519 public key = scalar times the base point (u = 9).
    fn derive(private: &[u8]) -> [u8; 32] {
        x25519(private.try_into().unwrap(), X25519_BASEPOINT_BYTES)
    }

    fn seeded(seed: u64) -> StdRng {
        StdRng::seed_from_u64(seed)
    }

    #[test]
    fn derivation_matches_rfc7748() {
        let public = derive(&hex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a"));
        assert_eq!(hex("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a"), public);
    }

    #[test]
    fn generated_keys_are_wire_guard_format() {
        let k = wg_keys::generate();
        assert_eq!(44, k.private.len());
        assert_eq!(44, k.public.len());
        let private = STANDARD.decode(&k.private).unwrap();
        assert_eq!(0, private[0] & 7);
        assert_eq!(64, private[31] & 0xC0);
        assert_eq!(STANDARD.decode(&k.public).unwrap(), derive(&private));
        assert_ne!(k.private, wg_keys::generate().private);
    }

    /// Raw bytes that still need clamping, as another key generator can give them, come out in the same format.
    #[test]
    fn xdh_fallback_produces_the_same_format() {
        let k = wg_keys::keys([0xff; 32]);
        assert_eq!(44, k.private.len());
        let private = STANDARD.decode(&k.private).unwrap();
        assert_eq!(0, private[0] & 7);
        assert_eq!(64, private[31] & 0xC0);
        assert_eq!(STANDARD.decode(&k.public).unwrap(), derive(&private));
    }

    #[test]
    fn countries_are_grouped_and_keyed() {
        let cs = countries(&list(), false);
        assert_eq!(vec!["Netherlands", "Sweden", "USA"], cs.iter().map(|c| c.name.as_str()).collect::<Vec<_>>());
        assert_eq!(vec!["NL", "SE", "US"], cs.iter().map(|c| c.code.as_str()).collect::<Vec<_>>());
        assert_eq!(cs.len(), cs.iter().map(|c| c.id).collect::<HashSet<_>>().len());
        let se = cs.iter().find(|c| c.code == "SE").unwrap();
        let mut keys: Vec<&str> = se.cities.iter().map(|c| c.key.as_deref().unwrap()).collect();
        keys.sort();
        assert_eq!(vec!["se-got", "se-mma", "se-sto"], keys);
        let names: Vec<&str> = se.cities.iter().map(|c| c.name.as_str()).collect();
        let mut sorted = names.clone();
        sorted.sort();
        assert_eq!(sorted, names);
        assert!(cs.iter().all(|c| {
            c.server_count > 0
                && c.cities
                    .iter()
                    .all(|city| city.key.as_deref().unwrap().starts_with(&format!("{}-", c.code.to_lowercase())))
        }));
    }

    #[test]
    fn inactive_relays_are_dropped() {
        let list = list();
        assert!(list.wireguard.relays.iter().any(|r| !r.active));
        assert!(list.usable().all(|r| r.active));
        let nl = countries(&list, false).into_iter().find(|c| c.code == "NL").unwrap();
        assert_eq!(list.usable().filter(|r| r.location == "nl-ams").count() as i32, nl.server_count);
    }

    #[test]
    fn relay_keys_are_wire_guard_keys() {
        let list = list();
        assert!(!list.wireguard.relays.is_empty());
        assert!(
            list.wireguard
                .relays
                .iter()
                .all(|r| r.public_key.len() == 44 && STANDARD.decode(&r.public_key).unwrap().len() == 32)
        );
    }

    #[test]
    fn country_link_uses_an_active_relay_in_that_country() {
        let (list, acct) = (list(), acct());
        let eligible: HashSet<&str> = list
            .usable()
            .filter(|r| r.location.starts_with("se-") && r.in_country)
            .map(|r| r.hostname.as_str())
            .collect();
        let seen: Vec<Link> = (1..=60)
            .map(|i| link(Some(&list), &by_code("mullvad", "SE"), &acct, &mut seeded(i), false, None).unwrap())
            .collect();
        for l in &seen {
            assert!(eligible.contains(l.server().host.as_str()));
            let p = peer(l);
            assert_eq!(l.server().public_key, p.public_key);
            assert_eq!(format!("{}:51820", l.server().ip), p.endpoint);
            assert_eq!(vec!["10.66.12.34/32"], p.address);
            assert_eq!(vec!["0.0.0.0/0"], p.allowed_ips);
            assert_eq!(vec!["10.64.0.1"], p.dns);
            assert_eq!(acct.private_key, p.private_key);
        }
        assert!(!seen.iter().any(|l| l.server().host == "se-mma-wg-004"));
    }

    #[test]
    fn city_link_includes_relays_hidden_from_the_country() {
        let (list, acct) = (list(), acct());
        let malmo = Location { region: Some("se-mma".into()), ..by_code("mullvad", "SE") };
        let picks: Vec<Server> = (1..=60)
            .map(|i| link(Some(&list), &malmo, &acct, &mut seeded(i), false, None).unwrap().server().clone())
            .collect();
        assert!(picks.iter().all(|s| s.host.starts_with("se-mma-") && s.city == "Malmö"));
        assert!(picks.iter().any(|s| s.host == "se-mma-wg-004"));
    }

    #[test]
    fn weight_decides_the_pick() {
        let rs = parse(
            r#"{"locations":{"xx-aaa":{"country":"X","city":"A"}},"wireguard":{"relays":[
            {"hostname":"xx-aaa-wg-001","location":"xx-aaa","active":true,"ipv4_addr_in":"1.1.1.1","public_key":"vOgsnvam/Xc6w8zfQeGcynOr8RMxYzpki3b0EaOkEoI=","weight":0},
            {"hostname":"xx-aaa-wg-002","location":"xx-aaa","active":true,"ipv4_addr_in":"1.1.1.2","public_key":"vOgsnvam/Xc6w8zfQeGcynOr8RMxYzpki3b0EaOkEoI=","weight":100}]}}"#,
        )
        .unwrap();
        assert!((1..=30).all(|i| {
            link(Some(&rs), &by_code("mullvad", "XX"), &acct(), &mut seeded(i), false, None).unwrap().server().host
                == "xx-aaa-wg-002"
        }));
    }

    #[test]
    fn pinned_server_needs_no_relay_list() {
        let sv = link(Some(&list()), &by_code("mullvad", "NL"), &acct(), &mut rand::rng(), false, None)
            .unwrap()
            .server()
            .clone();
        let l = link(None, &pinned_to("mullvad", sv.clone()), &acct(), &mut rand::rng(), false, None).unwrap();
        assert_eq!(&sv, l.server());
        assert_eq!(format!("{}:51820", sv.ip), peer(&l).endpoint);
    }

    /// An offline pinned relay waits for its own return: nothing stands in, and an unreadable list doesn't bring it
    /// back.
    #[test]
    fn an_offline_pin_waits_for_its_own_relay_to_return() {
        let relays = |active: bool, name: &str, ip: &str| {
            format!(
                r#"{{"locations":{{"se-got":{{"country":"Sweden","city":"Gothenburg"}}}},"wireguard":{{"relays":[
                {{"hostname":"se-got-wg-001","location":"se-got","active":true,"ipv4_addr_in":"185.65.135.9","public_key":"{KEY}","weight":1}},
                {{"hostname":"{name}","location":"se-got","active":{active},"ipv4_addr_in":"{ip}","public_key":"{KEY}","weight":1}}]}}}}"#
            )
        };
        let name = "se-got-wg-002";
        // It has the address another relay has now: the name decides.
        let pin = Server {
            name: name.into(),
            host: name.into(),
            ip: "185.65.135.9".into(),
            public_key: KEY.into(),
            ..Server::default()
        };
        let loc = pinned_to("mullvad", pin);
        let blob = encode(&acct()).unwrap();
        let ask = |status: u16, body: String, opts: &[(&str, &str)]| {
            let answer = move |_: &str| (status, body.clone());
            with_opts("mullvad", opts, || http::fake::answering(answer, || Mullvad.connect(&loc, &blob)))
        };
        let waits = |r: Result<Link>| {
            let e = r.unwrap_err();
            assert!(matches!(&e, Error::Unsupported(m) if m == "se-got-wg-002 is offline. Trying again soon"), "{e:?}");
        };
        assert_eq!(
            &loc.pinned.clone().unwrap(),
            ask(503, String::new(), &[]).unwrap().server(),
            "nothing known of it yet"
        );
        waits(ask(200, relays(false, name, "185.65.135.8"), &[]));
        waits(ask(503, String::new(), &[]));
        waits(ask(503, String::new(), SHADOWSOCKS));
        let back = ask(200, relays(true, name, "185.65.135.10"), &[]).unwrap();
        assert_eq!((name, "185.65.135.10"), (back.server().host.as_str(), back.server().ip.as_str()));
        assert!(ask(503, String::new(), &[]).is_ok());
        let gone = ask(200, relays(false, "se-got-wg-003", "185.65.135.10"), &[]);
        assert!(matches!(gone, Err(Error::NoLongerOffered(n)) if n == name));
    }

    #[test]
    fn missing_pinned_relay_is_no_longer_offered() {
        let list = list();
        let sv = link(Some(&list), &by_code("mullvad", "NL"), &acct(), &mut rand::rng(), false, None)
            .unwrap()
            .server()
            .clone();
        let gone = Server { host: "gone".into(), ip: "203.0.113.99".into(), ..sv };
        assert!(matches!(
            link(Some(&list), &pinned_to("mullvad", gone), &acct(), &mut rand::rng(), false, None),
            Err(Error::NoLongerOffered(_))
        ));
    }

    #[test]
    fn owned_only_leaves_out_rented_servers() {
        let list = list();
        let us = |owned: bool| {
            countries(&list, owned)
                .into_iter()
                .find(|c| c.code == "US")
                .unwrap()
                .cities
                .into_iter()
                .map(|c| c.key.unwrap())
                .collect::<Vec<_>>()
        };
        assert_eq!(vec!["us-lax", "us-nyc"], us(false));
        assert_eq!(vec!["us-nyc"], us(true));
        assert!((1..=30).all(|i| {
            link(Some(&list), &by_code("mullvad", "US"), &acct(), &mut seeded(i), true, None)
                .unwrap()
                .server()
                .host
                .starts_with("us-nyc-")
        }));
        let lax = Location { region: Some("us-lax".into()), ..by_code("mullvad", "US") };
        match link(Some(&list), &lax, &acct(), &mut rand::rng(), true, None) {
            Err(e) if is_io(&e) => assert!(e.to_string().contains("Mullvad-owned")),
            other => panic!("{other:?}"),
        }
        let rented = link(Some(&list), &lax, &acct(), &mut rand::rng(), false, None).unwrap().server().clone();
        assert_eq!(
            &rented,
            link(Some(&list), &pinned_to("mullvad", rented.clone()), &acct(), &mut rand::rng(), true, None)
                .unwrap()
                .server()
        );
    }

    #[test]
    fn automatic_ports_and_blocking_categories() {
        let l = link(Some(&list()), &by_code("mullvad", "NL"), &acct(), &mut rand::rng(), false, None).unwrap();
        let Link::Wg { ports, .. } = &l else { panic!("not WireGuard") };
        assert_eq!(&vec![51820, 53, 123, 4500], ports);
        assert_eq!(Some("100.64.0.7".to_string()), Mullvad.blocking_dns(&|_| None));
        assert_eq!(
            Some("100.64.0.47".to_string()),
            Mullvad.blocking_dns(&|k| Some(if k == "adult" || k == "social" { "on" } else { "off" }.into()))
        );
        assert_eq!(Some("100.64.0.63".to_string()), Mullvad.blocking_dns(&|_| Some("on".into())));
        assert_eq!(
            vec!["adult", "gambling", "social", "owned", "port", "disguise"],
            Mullvad.options("").iter().map(|o| o.key.as_str()).collect::<Vec<_>>()
        );
    }

    #[test]
    fn unknown_country_fails() {
        assert!(
            link(Some(&list()), &by_code("mullvad", "ZZ"), &acct(), &mut rand::rng(), false, None)
                .is_err_and(|e| is_io(&e))
        );
    }

    #[test]
    fn account_blob_round_trips() {
        let reply = r#"{"id":"7e0cb5c6-0a0f-4f4a-9a61-0d2f0f0c0b8e","name":"x","pubkey":"k","ipv4_address":"10.68.1.2/32","ipv6_address":"fc00::2/128","hijack_dns":false,"created":"2026-10-18T00:00:00Z"}"#;
        let blob = device((201, reply.into()), "1234567890123456", "priv").unwrap();
        let expected = Account {
            account: "1234567890123456".into(),
            private_key: "priv".into(),
            ipv4_address: "10.68.1.2/32".into(),
            device_id: "7e0cb5c6-0a0f-4f4a-9a61-0d2f0f0c0b8e".into(),
            device: "x".into(),
        };
        assert_eq!(expected, account(&blob).unwrap());
    }

    /// A device address that isn't one is refused, not saved for every config to fail on.
    #[test]
    fn a_malformed_device_address_is_refused() {
        let reply = r#"{"id":"d","pubkey":"k","ipv4_address":"10.68.1.2.5/32"}"#;
        let e = device((201, reply.into()), "1234567890123456", "priv").unwrap_err();
        assert!(matches!(e, Error::Fail(_)) && e.to_string().starts_with("Unexpected reply"), "{e}");
    }

    /// Mullvad took the key but its reply can't be used: the device it lists is adopted; else its slot is freed; and
    /// only when neither works is it said to be left.
    #[test]
    fn an_unusable_registration_reply_never_loses_the_slot() {
        let sign_in = |listed: bool, freed: bool| {
            let sent = std::rc::Rc::new(std::cell::RefCell::new(String::new()));
            let removals = std::rc::Rc::new(std::cell::Cell::new(0));
            let (key, count) = (sent.clone(), removals.clone());
            let answer = move |method: &str, url: &str, body: &str| {
                if url.ends_with("/token") {
                    return (200, r#"{"access_token":"tok"}"#.to_string());
                }
                match method {
                    "POST" => {
                        *key.borrow_mut() = body.split('"').nth(3).unwrap().to_string();
                        (201, r#"{"id":"d-1","ipv4_address":"nope"}"#.into())
                    }
                    "DELETE" => {
                        count.set(count.get() + 1);
                        (if freed { 204 } else { 500 }, String::new())
                    }
                    _ if listed => {
                        let own = format!(
                            r#"{{"id":"d-1","name":"a","pubkey":"{}","ipv4_address":"10.68.0.1/32"}}"#,
                            key.borrow()
                        );
                        (200, format!("[{own}]"))
                    }
                    _ => (500, String::new()),
                }
            };
            let signed = http::fake::served(answer, || Mullvad.sign_in(&input(&[("account", "1234567890123456")])));
            (signed, removals.get())
        };
        let (adopted, removals) = sign_in(true, false);
        assert_eq!("d-1", account(&adopted.unwrap()).unwrap().device_id);
        assert_eq!(0, removals);
        let (freed, removals) = sign_in(false, true);
        assert!(freed.unwrap_err().to_string().starts_with("Unexpected reply"));
        assert_eq!(1, removals);
        let (left, _) = sign_in(false, false);
        assert!(matches!(left, Err(Error::DeviceLeft(m)) if m.contains("Remove it in the Mullvad account page")));
    }

    #[test]
    fn token_and_device_errors() {
        assert_eq!("tok", token((200, r#"{"access_token":"tok","expiry":"2026-10-19T00:00:00Z"}"#.into())).unwrap());
        for (code, body) in [(400, r#"{"code":"INVALID_ACCOUNT","error":"Bad account number"}"#), (401, "")] {
            assert!(matches!(token((code, body.into())), Err(Error::Auth { .. })));
        }
        match device((400, r#"{"code":"MAX_DEVICES_REACHED","error":"x"}"#.into()), "1", "p") {
            Err(Error::Auth { message, .. }) => {
                assert!(message.contains("All 5 Mullvad devices are in use"), "{message}")
            }
            other => panic!("{other:?}"),
        }
        assert!(device((500, String::new()), "1", "p").is_err_and(|e| is_io(&e) && !matches!(e, Error::Auth { .. })));
    }

    #[test]
    fn lost_registration_reply_is_reconciled_by_public_key() {
        let keys = wg_keys::Keys { private: "priv".into(), public: "ourpub".into() };
        let devices = r#"[{"id":"d-1","name":"a","pubkey":"other","ipv4_address":"10.68.0.1/32"},{"id":"d-2","name":"b","pubkey":"ourpub","ipv4_address":"10.68.0.2/32","hijack_dns":false}]"#;
        let expected = Account {
            account: "1234567890123456".into(),
            private_key: "priv".into(),
            ipv4_address: "10.68.0.2/32".into(),
            device_id: "d-2".into(),
            device: "b".into(),
        };
        assert_eq!(expected, account(&adopt(devices, "1234567890123456", &keys).unwrap().unwrap()).unwrap());
        assert_eq!(None, adopt("[]", "1234567890123456", &keys).unwrap());
        assert_eq!(
            None,
            adopt(devices, "1234567890123456", &wg_keys::Keys { private: "p".into(), public: "unknown".into() })
                .unwrap()
        );
    }

    #[test]
    fn old_blob_without_device_name_still_loads() {
        assert_eq!(
            "",
            account(r#"{"account":"1","privateKey":"p","ipv4Address":"10.0.0.1/32","deviceId":"d"}"#).unwrap().device
        );
    }

    #[test]
    fn device_line_counts_slots_and_names_ours() {
        let list = devices(r#"[{"id":"d-1","name":"tidy cat","pubkey":"a","ipv4_address":"10.68.0.1/32"},{"id":"dev-1","name":"rapid otter","pubkey":"b","ipv4_address":"10.68.0.2/32"}]"#).unwrap();
        let url = Some("https://mullvad.net/account/devices".to_string());
        assert_eq!(
            Device {
                line: "Its own device, Rapid Otter, removed when you sign out".into(),
                url: url.clone(),
                used: Some(2)
            },
            device_line(&acct(), Some(&list))
        );
        assert_eq!(
            Device { line: "Its own device, Old Name, removed when you sign out".into(), url, used: None },
            device_line(&Account { device: "old name".into(), ..acct() }, None)
        );
        assert_eq!("Its own device, removed when you sign out", device_line(&acct(), None).line);
    }

    #[test]
    fn expiry_is_read_from_account_reply() {
        assert_eq!(
            Some(1795334400),
            expiry(r#"{"id":"x","expiry":"2026-11-22T08:00:00+00:00","max_devices":5}"#).unwrap()
        );
        assert_eq!(Some(1795334400), expiry(r#"{"expiry":"2026-11-22T08:00:00Z"}"#).unwrap());
        assert_eq!(None, expiry(r#"{"id":"x"}"#).unwrap());
        assert_eq!(None, expiry(r#"{"expiry":"soon"}"#).unwrap());
    }

    #[test]
    fn parse_failures_do_not_quote_the_reply() {
        let bad = r#"{"access_token": SECRET-TOKEN"#;
        let failures = [
            token((200, bad.into())).err(),
            device((201, bad.into()), "1", "p").err(),
            account(r#"{"account":"SECRET-ACCT" "#).err(),
            parse("SECRET-LIST").err(),
        ];
        for e in failures {
            let e = e.expect("refused");
            assert!(is_io(&e) && !e.to_string().contains("SECRET"), "{e}");
        }
    }

    #[test]
    fn bad_account_number_is_rejected_before_any_request() {
        for bad in ["", "1234", "12345678901234567", "abcd1234abcd1234"] {
            assert!(matches!(Mullvad.sign_in(&input(&[("account", bad)])), Err(Error::Invalid(_))), "{bad}");
        }
    }

    // ---- its Shadowsocks disguise, and the other way to its API ----

    const KEY: &str = "vOgsnvam/Xc6w8zfQeGcynOr8RMxYzpki3b0EaOkEoI=";
    const SHADOWSOCKS: &[(&str, &str)] = &[(DISGUISE_OPT, "shadowsocks")];

    thread_local! {
        static MEMORY: &'static Memory = Box::leak(Box::default());
        static HERE: RefCell<(Option<String>, i64)> = const { RefCell::new((None, 0)) };
    }

    /// Each test thread's own.
    pub(super) fn memory() -> &'static Memory {
        MEMORY.with(|m| *m)
    }

    pub(super) fn here() -> (Option<String>, i64) {
        HERE.with_borrow(Clone::clone)
    }

    fn moved_to(network: Option<&str>) {
        HERE.with_borrow_mut(|h| h.0 = network.map(String::from));
    }

    fn minutes_pass(n: i64) {
        HERE.with_borrow_mut(|h| h.1 += n * 60_000);
    }

    /// A list was read that says `relays` are Mullvad's own; none: no list was read yet.
    pub(crate) fn owns(relays: Option<&[&Server]>) {
        let relay = |s: &&Server| (s.host.clone(), s.ip.clone(), s.public_key.clone());
        memory().owned.send_replace(relays.map(|all| all.iter().map(relay).collect()));
    }

    /// The hops noted as failed lately, oldest first.
    pub(crate) fn failed() -> Vec<SsHop> {
        lock(&memory().failed).iter().map(|((.., hop), _)| hop.clone()).collect()
    }

    type Reply = Box<dyn Fn(&Asked) -> Result<(u16, String)>>;

    /// Mullvad's API as a network lets it through: each way to it answers for itself. At first only [`BOOTSTRAP`] does.
    struct Network {
        system: RefCell<Reply>,
        bootstrap: RefCell<Reply>,
        asked: RefCell<Vec<String>>,
    }

    impl Network {
        /// What was asked since the last call, and which way.
        fn asked(&self) -> Vec<String> {
            self.asked.take()
        }
        fn system(&self, reply: impl Fn(&Asked) -> Result<(u16, String)> + 'static) {
            *self.system.borrow_mut() = Box::new(reply);
        }
        fn bootstrap(&self, reply: impl Fn(&Asked) -> Result<(u16, String)> + 'static) {
            *self.bootstrap.borrow_mut() = Box::new(reply);
        }
    }

    const TOKEN: &str = r#"{"access_token":"test-token"}"#;

    fn dead<T>(_: &Asked) -> Result<T> {
        Err(Error::Io("timed out".into()))
    }

    fn works(a: &Asked) -> Result<(u16, String)> {
        Ok((200, if a.url.ends_with("/token") { TOKEN } else { "{}" }.into()))
    }

    fn on_network<T>(f: impl FnOnce(&Network) -> T) -> T {
        let forget = |here| {
            HERE.set(here);
            owns(None);
            *lock(&memory().hint) = None;
            lock(&memory().failed).clear();
        };
        forget((Some("11".into()), 20 * 60_000));
        let n = Rc::new(Network {
            system: RefCell::new(Box::new(dead)),
            bootstrap: RefCell::new(Box::new(works)),
            asked: RefCell::default(),
        });
        let to = n.clone();
        let answer = move |a: &Asked| {
            let (way, reply) = if a.at.is_none() { ("system", &to.system) } else { ("bootstrap", &to.bootstrap) };
            assert!(a.at.is_none() || a.at == BOOTSTRAP);
            let what = match a.url.strip_prefix(API).unwrap() {
                "/auth/v1/token" => "token",
                "/accounts/v1/devices" => "devices",
                "/accounts/v1/devices/dev-1" => "device",
                "/public/relays/wireguard/v2" => "list",
                "/app/v1/relays" => "app list",
                other => other,
            };
            to.asked.borrow_mut().push(format!("{way} {} {what}", a.method));
            reply.borrow()(a)
        };
        let result = http::fake::reached(answer, || f(&n));
        forget((None, 0));
        result
    }

    fn blob_of(device: &str) -> String {
        encode(&Account { device_id: device.into(), ..acct() }).unwrap()
    }

    fn read() -> Result<Vec<Country>> {
        Mullvad.countries("")
    }

    #[test]
    fn relay_list_uses_bootstrap_after_socket_timeout() {
        on_network(|n| {
            n.bootstrap(|a| {
                assert_eq!(("GET", "", 0), (a.method, a.body, a.headers.len()));
                works(a)
            });
            assert!(read().unwrap().is_empty());
            assert_eq!(["system GET list", "bootstrap GET list"], *n.asked());
        });
    }

    #[test]
    fn a_real_api_error_does_not_switch_addresses() {
        on_network(|n| {
            n.system(|_| Ok((429, String::new())));
            assert!(matches!(read(), Err(Error::Status { code: 429 })));
            assert_eq!(["system GET list"], *n.asked());
        });
    }

    /// The public key in a registration, and the device list with a device `id` that has it.
    fn registered(body: &str) -> String {
        body.split('"').nth(3).unwrap().to_string()
    }

    fn listing(id: &str, key: &RefCell<String>) -> Result<(u16, String)> {
        let key = key.borrow();
        Ok((200, format!(r#"[{{"id":"{id}","pubkey":"{key}","ipv4_address":"10.66.0.2/32"}}]"#)))
    }

    #[test]
    fn a_lost_bootstrap_registration_reply_uses_device_list_instead_of_another_post() {
        on_network(|n| {
            let key = RefCell::new(String::new());
            n.bootstrap(move |a| match a.method {
                _ if a.url.ends_with("/token") => works(a),
                "POST" => {
                    key.replace(registered(a.body));
                    dead(a)
                }
                _ => {
                    assert_eq!([("Authorization", "Bearer test-token")], a.headers);
                    listing("device-id", &key)
                }
            });
            let signed = Mullvad.sign_in(&input(&[("account", "1234567890123456")])).unwrap();
            assert_eq!("device-id", account(&signed).unwrap().device_id);
            let asked =
                ["system POST token", "bootstrap POST token", "bootstrap POST devices", "bootstrap GET devices"];
            assert_eq!(asked, *n.asked());
        });
    }

    const NO_ACCOUNT: (u16, &str) = (400, r#"{"code":"INVALID_ACCOUNT"}"#);

    /// What the API answers to a sign-in and to what follows it (none: no answer).
    fn answers(n: &Network, token: Option<(u16, &'static str)>, device: Option<(u16, &'static str)>) {
        n.asked();
        n.system(move |a| {
            let reply = if a.url.ends_with("/token") { token } else { device };
            reply.map_or_else(|| dead(a), |(code, body)| Ok((code, body.into())))
        });
        n.bootstrap(dead);
    }

    /// A device counts as removed only when Mullvad says so itself: it, or its account, is unknown.
    #[test]
    fn revoked_only_on_mullvads_own_answer() {
        on_network(|n| {
            let ok = Some((200, TOKEN));
            for (token, device, revoked) in [
                (ok, Some((404, "")), true),
                (Some(NO_ACCOUNT), None, true),
                (ok, Some((200, "{}")), false),
                (ok, Some((401, "")), false),
                (ok, Some((403, "")), false),
                (ok, Some((503, "")), false),
                (ok, None, false),
                (Some((401, "")), None, false),
                // The token's own 404 says nothing of the device.
                (Some((404, "")), Some((404, "")), false),
                (None, None, false),
            ] {
                answers(n, token, device);
                assert_eq!(revoked, Mullvad.revoked(&blob_of("dev-1")), "{token:?} {device:?}");
            }
        });
    }

    /// A sign-out frees the slot when it removes the device, or when the device or its account was already gone.
    #[test]
    fn released_also_when_the_account_is_gone() {
        on_network(|n| {
            let ok = Some((200, TOKEN));
            for (token, device, released) in [
                (ok, Some((200, "")), true),
                (ok, Some((404, "")), true),
                (Some((401, "")), None, false),
                (Some((404, "")), None, false),
                (ok, Some((503, "")), false),
                (None, None, false),
            ] {
                answers(n, token, device);
                assert_eq!(released, Mullvad.sign_out(&blob_of("dev-1")), "{token:?} {device:?}");
            }
            answers(n, Some(NO_ACCOUNT), None);
            assert!(Mullvad.sign_out(&blob_of("dev-1")));
            assert_eq!(["system POST token"], *n.asked(), "nothing left to remove");
        });
    }

    #[test]
    fn direct_fallback_is_remembered_across_independent_device_checks() {
        on_network(|n| {
            assert!(!Mullvad.revoked(&blob_of("dev-1")));
            assert_eq!(["system POST token", "bootstrap POST token", "bootstrap GET device"], *n.asked());
            assert!(!Mullvad.revoked(&blob_of("dev-1")));
            assert_eq!(["bootstrap POST token", "bootstrap GET device"], *n.asked());
        });
    }

    #[test]
    fn warmed_catalogue_path_keeps_the_device_delete_single_shot() {
        on_network(|n| {
            read().unwrap();
            n.asked();
            n.system(works);
            n.bootstrap(|a| if a.method == "DELETE" { dead(a) } else { works(a) });
            assert!(!Mullvad.sign_out(&blob_of("dev-1")));
            assert_eq!(["bootstrap POST token", "bootstrap DELETE device"], *n.asked());
        });
    }

    #[test]
    fn cached_transport_failure_can_switch_the_token_before_deleting_once() {
        on_network(|n| {
            read().unwrap();
            n.asked();
            n.system(works);
            n.bootstrap(dead);
            assert!(Mullvad.sign_out(&blob_of("dev-1")));
            assert_eq!(["bootstrap POST token", "system POST token", "system DELETE device"], *n.asked());
        });
    }

    #[test]
    fn warmed_token_http_error_does_not_retry_or_mutate() {
        on_network(|n| {
            read().unwrap();
            n.asked();
            n.system(works);
            n.bootstrap(|_| Ok((429, "{}".into())));
            assert!(!Mullvad.sign_out(&blob_of("dev-1")));
            assert_eq!(["bootstrap POST token"], *n.asked());
        });
    }

    #[test]
    fn unsuccessful_token_does_not_warm_the_network_preference() {
        on_network(|n| {
            n.bootstrap(|_| Ok((503, "{}".into())));
            for _ in 0..2 {
                assert!(!Mullvad.revoked(&blob_of("dev-1")));
                assert_eq!(["system POST token", "bootstrap POST token"], *n.asked());
            }
        });
    }

    #[test]
    fn lost_device_creation_reply_can_be_reconciled_after_switching_networks() {
        on_network(|n| {
            read().unwrap();
            n.asked();
            let key = Rc::new(RefCell::new(String::new()));
            let made = key.clone();
            n.system(move |a| if a.url.ends_with("/devices") { listing("new-device", &key) } else { dead(a) });
            n.bootstrap(move |a| match a.method {
                _ if a.url.ends_with("/token") => works(a),
                "POST" => {
                    made.replace(registered(a.body));
                    moved_to(Some("42"));
                    dead(a)
                }
                _ => dead(a),
            });
            let signed = Mullvad.sign_in(&input(&[("account", "1234567890123456")])).unwrap();
            assert_eq!("new-device", account(&signed).unwrap().device_id);
            let asked =
                ["bootstrap POST token", "bootstrap POST devices", "bootstrap GET devices", "system GET devices"];
            assert_eq!(asked, *n.asked());
        });
    }

    #[test]
    fn bootstrap_preference_expires_and_stays_on_one_network() {
        on_network(|n| {
            let asks = |expected: &[&str]| {
                read().unwrap();
                assert_eq!(expected, n.asked());
            };
            let (both, warm) = (["system GET list", "bootstrap GET list"], ["bootstrap GET list"]);
            asks(&both);
            asks(&warm);
            minutes_pass(5);
            asks(&both);
            moved_to(Some("12"));
            asks(&both);
            asks(&warm);
            // Nor is anything remembered of a network that isn't known.
            moved_to(None);
            asks(&both);
            asks(&both);
            // One left before the answer came isn't the one that answered.
            moved_to(Some("13"));
            n.bootstrap(|a| {
                moved_to(Some("14"));
                works(a)
            });
            asks(&both);
            moved_to(Some("13"));
            asks(&both);
            asks(&both);
        });
    }

    #[test]
    fn hinted_http_errors_stay_on_their_path_and_transport_failure_discards_the_hint() {
        on_network(|n| {
            read().unwrap();
            n.asked();
            n.bootstrap(|_| Ok((429, "{}".into())));
            assert!(matches!(read(), Err(Error::Status { code: 429 })));
            assert_eq!(["bootstrap GET list"], *n.asked());
            n.bootstrap(dead);
            n.system(works);
            read().unwrap();
            assert_eq!(["bootstrap GET list", "system GET list"], *n.asked());
            read().unwrap();
            assert_eq!(["system GET list"], *n.asked());
        });
    }

    /// The API is asked at its fixed address only, whatever its name says: that tells whether the network works.
    #[test]
    fn the_api_answers_for_the_network() {
        on_network(|n| {
            assert!(reachable());
            assert_eq!(["bootstrap GET /app/v1/api-addrs"], *n.asked());
            n.system(works);
            n.bootstrap(dead);
            assert!(!reachable());
        });
    }

    fn app_v1() -> RelayList {
        parse(&fixture("providers/mullvad_app_v1.json")).unwrap()
    }

    fn plain(l: &RelayList, loc: &Location) -> Link {
        link(Some(l), loc, &acct(), &mut rand::rng(), false, None).unwrap()
    }

    fn wrapped(l: Option<&RelayList>, loc: &Location) -> Link {
        link(l, loc, &acct(), &mut rand::rng(), false, Some(&|_| false)).unwrap()
    }

    fn ways(l: &Link) -> &Ways {
        match l {
            Link::Wg { ways, .. } => ways,
            _ => panic!("not WireGuard"),
        }
    }

    fn hop(server: &str, port: i32) -> SsHop {
        SsHop { server: server.into(), port, method: "aes-256-gcm".into(), password: "mullvad".into() }
    }

    fn tia(l: &RelayList) -> &Relay {
        l.usable().find(|r| r.hostname == "al-tia-wg-001").unwrap()
    }

    /// One relay at 45.142.26.2, with `extras` for Shadowsocks and the list's port `ranges`.
    fn one_relay_json(ranges: &str, extras: &str) -> String {
        format!(
            r#"{{"locations":{{"xx-aaa":{{"country":"X","city":"A"}}}},"wireguard":{{"relays":[
            {{"hostname":"xx-aaa-wg-001","location":"xx-aaa","active":true,"ipv4_addr_in":"45.142.26.2","public_key":"{KEY}",
              "shadowsocks_extra_addr_in":{extras}}}],"shadowsocks_port_ranges":{ranges}}}}}"#
        )
    }

    fn one_relay(ranges: &str, extras: &str) -> RelayList {
        parse(&one_relay_json(ranges, extras)).unwrap()
    }

    fn ingress(l: &RelayList) -> Vec<SsHop> {
        ss_ingress(l.usable().next().unwrap(), l)
    }

    fn addresses_of(hops: &[SsHop]) -> Vec<&str> {
        hops.iter().map(|h| h.server.as_str()).collect()
    }

    #[test]
    fn page_offers_disguise_off_and_shadowsocks() {
        let d = Mullvad.options("").into_iter().find(|o| o.key == DISGUISE_OPT).unwrap();
        assert!(d.advanced);
        let choices = [("off", "Off"), ("shadowsocks", "Shadowsocks")].map(|(k, l)| (k.to_string(), l.to_string()));
        assert_eq!(choices, *d.choices);
        assert_eq!("off", Mullvad.defaults()[DISGUISE_OPT]);
    }

    #[test]
    fn disguised_link_carries_the_shadowsocks_hop() {
        let (l, albania) = (app_v1(), by_code("mullvad", "AL"));
        assert_eq!(51942, ss_ingress(tia(&l), &l)[0].port);
        let (plain, disguised) = (plain(&l, &albania), wrapped(Some(&l), &albania));
        assert_eq!((plain.server(), peer(&plain)), (disguised.server(), peer(&disguised)));
        assert_eq!(Some(&hop("45.142.26.12", 51942)), ways(&disguised).ss.as_ref());
        assert!(disguised.offers("shadowsocks"));
    }

    #[test]
    fn pinned_disguised_link_uses_its_dedicated_address() {
        let l = app_v1();
        let pin = plain(&l, &by_code("mullvad", "AL")).server().clone();
        let disguised = wrapped(Some(&l), &pinned_to("mullvad", pin.clone()));
        assert_eq!(&pin, disguised.server());
        assert_eq!(Some(&hop("45.142.26.12", 51942)), ways(&disguised).ss.as_ref());
    }

    #[test]
    fn pinned_disguise_offers_distinct_dedicated_retry_pairs() {
        let l = app_v1();
        let pin = plain(&l, &by_code("mullvad", "AL")).server().clone();
        let disguised = wrapped(Some(&l), &pinned_to("mullvad", pin));
        let Ways { ss, ss_candidates: all, .. } = ways(&disguised);
        assert_eq!(ss.as_ref(), all.first());
        assert_eq!((8, 8), (all.len(), all.iter().collect::<HashSet<_>>().len()));
        let advertised = ss_ingress(tia(&l), &l);
        let known = addresses_of(&advertised);
        assert!(all.iter().all(|h| known.contains(&h.server.as_str()) && (51900..=51949).contains(&h.port)));
        assert!(all[1..].iter().any(|h| h.server != all[0].server && h.port != all[0].port));
    }

    #[test]
    fn retry_can_reach_the_fifth_dedicated_address() {
        let extras: Vec<String> = (11..=15).map(|i| format!("45.142.26.{i}")).collect();
        let l = one_relay("[]", &format!("{extras:?}"));
        let pin = plain(&l, &by_code("mullvad", "XX")).server().clone();
        let disguised = wrapped(Some(&l), &pinned_to("mullvad", pin));
        let all = &ways(&disguised).ss_candidates;
        assert_eq!(extras, addresses_of(&all[..5]));
        assert_eq!((8, 8), (all.len(), all.iter().collect::<HashSet<_>>().len()));
    }

    #[test]
    fn retry_pairs_need_a_fresh_disguised_link() {
        let (l, albania) = (app_v1(), by_code("mullvad", "AL"));
        let pin = pinned_to("mullvad", plain(&l, &albania).server().clone());
        let all = |l: &Link| ways(l).ss_candidates.clone();
        assert!(!all(&wrapped(Some(&l), &pin)).is_empty());
        assert!(all(&plain(&l, &pin)).is_empty());
        assert!(all(&wrapped(None, &pin)).is_empty());
        assert_eq!(all(&wrapped(Some(&l), &pin)), all(&wrapped(Some(&l), &albania)));
    }

    #[test]
    fn retry_pairs_respect_the_address_tier_and_port_availability() {
        let pinned = |ranges: &str, extras: &str| {
            let l = one_relay(ranges, extras);
            ways(&wrapped(Some(&l), &pinned_to("mullvad", server(&l.wireguard.relays[0], &l)))).ss_candidates.clone()
        };
        let primary = pinned("[[65534,65535],[65535,65535]]", "[]");
        assert_eq!(vec!["45.142.26.2"; 2], addresses_of(&primary));
        assert_eq!(HashSet::from([65534, 65535]), primary.iter().map(|h| h.port).collect());
        let dedicated = pinned("[]", r#"["10.0.0.1","45.142.26.12"]"#);
        assert_eq!(hop("45.142.26.12", 443), dedicated[0]);
        assert_eq!([443, 51820, 53, 123, 4500], *dedicated.iter().map(|h| h.port).collect::<Vec<_>>());
        assert_eq!(vec!["45.142.26.12"; 5], addresses_of(&dedicated));
        assert!(pinned("[]", "[]").is_empty());
    }

    #[test]
    fn plain_mode_link_has_no_hop() {
        let l = plain(&app_v1(), &by_code("mullvad", "AL"));
        assert_eq!(&Ways::default(), ways(&l));
        assert!(!l.offers("shadowsocks"));
    }

    #[test]
    fn pinned_without_list_gets_no_hop() {
        let pin = plain(&app_v1(), &by_code("mullvad", "AL")).server().clone();
        let l = wrapped(None, &pinned_to("mullvad", pin.clone()));
        assert_eq!((&pin, format!("{}:51820", pin.ip)), (l.server(), peer(&l).endpoint.clone()));
        assert!(!l.offers("shadowsocks"));
    }

    #[test]
    fn disguised_fetch_reads_the_app_relay_list() {
        on_network(|n| {
            n.system(|_| Ok((200, fixture("providers/mullvad_app_v1.json"))));
            with_opts("mullvad", SHADOWSOCKS, read).unwrap();
            assert_eq!(["system GET app list"], *n.asked());
            read().unwrap();
            assert_eq!(["system GET list"], *n.asked());
        });
    }

    #[test]
    fn special_purpose_ingress_is_dropped() {
        for ip in ["198.18.0.1", "198.19.255.255", "192.0.2.7", "198.51.100.1", "203.0.113.255"] {
            assert!(!ss_address(ip), "{ip}");
        }
        assert!(ss_address("198.20.0.1") && ss_address("192.0.3.1"));
        let got = ingress(&one_relay("[[51900,51949]]", r#"["198.18.0.1","45.142.26.12"]"#));
        assert_eq!(vec!["45.142.26.12"], addresses_of(&got));
        assert!((51900..=51949).contains(&got[0].port));
    }

    #[test]
    fn app_v1_list_parses_ss_ranges_and_extras() {
        let l = app_v1();
        assert_eq!(vec![51900..=51949], l.wireguard.ss_ports);
        let extras = &tia(&l).ss_extra;
        assert!(extras[0] == "45.142.26.12" && extras.iter().any(|a| a.contains(':')));
        assert!(!l.usable().any(|r| r.hostname == "au-per-wg-002"));
    }

    #[test]
    fn v2_list_has_no_ss_ingress() {
        let l = list();
        assert!(l.wireguard.ss_ports.is_empty() && l.usable().all(|r| ss_ingress(r, &l).is_empty()));
    }

    #[test]
    fn ss_ingress_uses_dedicated_ipv4_when_available() {
        let l = app_v1();
        let got = ss_ingress(tia(&l), &l);
        assert_eq!((12..=16).map(|i| format!("45.142.26.{i}")).collect::<Vec<_>>(), addresses_of(&got));
        assert!(got.iter().all(|h| h.port == got[0].port && (51900..=51949).contains(&h.port)));
        // The same each time: routes on one server share a tunnel.
        assert_eq!(got, ss_ingress(tia(&app_v1()), &app_v1()));
    }

    #[test]
    fn ipv6_only_or_missing_extras_keep_the_primary() {
        let l = app_v1();
        for host in ["au-syd-wg-001", "au-syd-wg-101"] {
            let r = l.usable().find(|r| r.hostname == host).unwrap();
            assert_eq!(vec![r.ip.as_str()], addresses_of(&ss_ingress(r, &l)));
        }
    }

    #[test]
    fn dedicated_ipv4_does_not_require_port_ranges() {
        let extras = r#"["４５.１４２.２６.２","45.142.26.2","45.142.26.12","45.142.26.12","2001:db8::1","127.0.0.1"]"#;
        for ranges in ["[]", "[[0,10],[65536,70000]]"] {
            assert_eq!(vec![hop("45.142.26.12", 443)], ingress(&one_relay(ranges, extras)));
        }
        assert!(ingress(&one_relay("[]", r#"["45.142.26.2","2001:db8::1"]"#)).is_empty());
    }

    #[test]
    fn bad_ranges_and_addresses_are_ignored() {
        assert!(ingress(&one_relay("[[51949,51900],[0,10],[70000,70001],[51900]]", "[]")).is_empty());
        let some = one_relay("[[51900,51949]]", r#"["127.0.0.1","10.1.2.3","not-an-ip","45.142.26.12"]"#);
        assert_eq!(vec!["45.142.26.12"], addresses_of(&ingress(&some)));
    }

    #[test]
    fn malformed_ss_fields_leave_the_list_usable() {
        let l = one_relay(r#"[null,"x",[1],[51900,51949]]"#, r#"[{},5,"45.142.26.12"]"#);
        assert_eq!(vec![51900..=51949], l.wireguard.ss_ports);
        assert_eq!(vec!["45.142.26.12"], addresses_of(&ingress(&l)));
        assert_eq!("45.142.26.2", plain(&l, &by_code("mullvad", "XX")).server().ip);
        // A wholly wrong type for either field still leaves the list usable.
        assert!(one_relay("\"51900\"", "[]").wireguard.ss_ports.is_empty());
        assert!(one_relay("[[51900,51949]]", "5").wireguard.relays[0].ss_extra.is_empty());
    }

    #[test]
    fn full_width_and_overlapping_ranges_pick_one_port_cheaply() {
        let port = |ranges: &str| ingress(&one_relay(ranges, "[]"))[0].port;
        assert!((1..=65535).contains(&port("[[1,65535]]")));
        assert_eq!(port("[[51900,51960]]"), port("[[51900,51949],[51920,51960]]"));
        assert_eq!(port("[[51900,51949]]"), port("[[51920,51949],[51900,51919]]"));
    }

    // ---- as the connection picks its servers ----

    /// Two relays: the first is preferred, the second alone has addresses for Shadowsocks.
    fn mixed_relays(extras: &str, ranges: &str) -> String {
        format!(
            r#"{{"locations":{{"xx-aaa":{{"country":"X","city":"A"}}}},"wireguard":{{"relays":[
            {{"hostname":"xx-aaa-wg-001","location":"xx-aaa","active":true,"ipv4_addr_in":"45.142.26.2","public_key":"{KEY}","weight":10}},
            {{"hostname":"xx-aaa-wg-002","location":"xx-aaa","active":true,"ipv4_addr_in":"45.142.26.3","public_key":"{KEY}","weight":0,
              "shadowsocks_extra_addr_in":{extras}}}],"shadowsocks_port_ranges":{ranges}}}}}"#
        )
    }

    const EXTRAS: &str = r#"["45.142.26.12"]"#;

    /// `routes`, the first one the default and an app on each other, with the Mullvad page saying `set`.
    fn setup(routes: &[(&str, &Location)], set: &[(&str, &str)]) -> Setup {
        let mut s = Setup {
            routes: routes.iter().map(|(id, loc)| Route::new(id, (*loc).clone())).collect(),
            default_route: routes[0].0.into(),
            apps: routes[1..].iter().map(|(id, _)| (format!("app.{id}"), id.to_string())).collect(),
            ..Setup::default()
        };
        s.opts.insert("mullvad".into(), input(set));
        s
    }

    type Links = IndexMap<String, Link>;

    /// What `s` runs with, from the tunnels it `keep`s and the `last` ones saved.
    fn picked(s: &Setup, keep: &Links, last: &Links, avoid: &[&str], offline: bool) -> link_picker::Picked {
        let accounts = input(&[("mullvad", &blob_of("dev-1"))]);
        let avoid = avoid.iter().map(|ip| format!("mullvad|{ip}")).collect();
        let (none, steps) = (IndexMap::new(), IndexMap::new());
        link_picker::pick(s, keep, Some(s), &accounts, &accounts, last, &avoid, &none, offline, &steps, &|id| {
            Some(&Mullvad as &dyn Provider).filter(|p| p.id() == id)
        })
    }

    fn new_pick(s: &Setup, last: &Links) -> link_picker::Picked {
        picked(s, &Links::new(), last, &[], false)
    }

    /// Without the hops still to try, as a tunnel is saved.
    fn saved(l: &Link) -> Link {
        serde_json::from_str(&serde_json::to_string(l).unwrap()).unwrap()
    }

    /// Runs `f` with the disguise on and `list` as what the API answers.
    fn wrapped_with<T>(list: String, f: impl FnOnce(&Network) -> T) -> T {
        on_network(|n| {
            n.system(move |_| Ok((200, list.clone())));
            with_opts("mullvad", SHADOWSOCKS, || f(n))
        })
    }

    #[test]
    fn disguised_unpinned_pick_skips_relays_without_ingress() {
        let l = parse(&mixed_relays(EXTRAS, "[]")).unwrap();
        let xx = by_code("mullvad", "XX");
        assert_eq!("xx-aaa-wg-001", plain(&l, &xx).server().host);
        let disguised = wrapped(Some(&l), &xx);
        assert!(disguised.server().host == "xx-aaa-wg-002" && disguised.offers("shadowsocks"));
    }

    #[test]
    fn disguised_server_picker_filters_before_its_limit() {
        wrapped_with(mixed_relays(EXTRAS, "[]"), |_| {
            let first = || Mullvad.servers(&by_code("mullvad", "XX"), "", 1).unwrap().remove(0).host;
            assert_eq!("xx-aaa-wg-002", first());
            give("mullvad", DISGUISE_OPT, "off");
            assert_eq!("xx-aaa-wg-001", first());
        });
    }

    #[test]
    fn live_pinned_relay_without_ingress_does_not_use_its_saved_disguise() {
        let l = parse(&mixed_relays(EXTRAS, "[]")).unwrap();
        let pin = pinned_to("mullvad", server(&l.wireguard.relays[1], &l));
        let cached = saved(&wrapped(Some(&l), &pin));
        assert!(cached.offers("shadowsocks"));
        let s = setup(&[("pin", &pin)], SHADOWSOCKS);
        let last = Links::from([(link_picker::cache_key(&s.routes[0]), cached.clone())]);
        wrapped_with(mixed_relays("[]", "[]"), |n| {
            let out = new_pick(&s, &last);
            assert!(out.links.is_empty() && out.remember.is_empty());
            assert!(
                matches!(&out.blocked["pin"], Error::Unsupported(m) if m.contains("xx-aaa-wg-002 can't be reached"))
            );
            n.system(|_| Ok((503, String::new())));
            assert_eq!(cached, new_pick(&s, &last).links["pin"]);
        });
    }

    #[test]
    fn live_location_without_ingress_stays_blocked_even_with_a_cached_link() {
        let xx = by_code("mullvad", "XX");
        let cached = saved(&wrapped(Some(&parse(&mixed_relays(EXTRAS, "[[51900,51949]]")).unwrap()), &xx));
        let s = setup(&[("region", &xx)], SHADOWSOCKS);
        let last = Links::from([(link_picker::cache_key(&s.routes[0]), cached)]);
        wrapped_with(mixed_relays("[]", "[]"), |_| {
            let out = new_pick(&s, &last);
            assert!(out.links.is_empty());
            assert!(out.blocked["region"].to_string().starts_with("No Mullvad server for"));
        });
    }

    #[test]
    fn unavailable_alternate_keeps_the_working_disguised_relay() {
        wrapped_with(String::new(), |n| {
            let calls = Rc::new(Cell::new(0));
            let count = calls.clone();
            n.system(move |_| {
                count.set(count.get() + 1);
                Ok(match count.get() {
                    // Listing its servers finds another one, but the lookup to connect to that one fails.
                    3 => (200, mixed_relays(EXTRAS, "[[51900,51949]]")),
                    4 => (503, String::new()),
                    _ => (200, mixed_relays(EXTRAS, "[]")),
                })
            });
            let xx = by_code("mullvad", "XX");
            let out = new_pick(&setup(&[("first", &xx), ("second", &xx)], SHADOWSOCKS), &Links::new());
            assert_eq!(4, calls.get());
            assert!(out.blocked.is_empty() && out.links.len() == 2);
            assert!(out.links.values().all(|l| l.offers("shadowsocks") && l.server().host == "xx-aaa-wg-002"));
        });
    }

    #[test]
    fn automatic_disguise_prefers_dedicated_ingress() {
        let (l, xx) = (parse(&mixed_relays(EXTRAS, "[[51900,51949]]")).unwrap(), by_code("mullvad", "XX"));
        let primary = plain(&l, &xx).server().clone();
        assert_eq!("xx-aaa-wg-001", primary.host);
        assert_eq!("xx-aaa-wg-002", wrapped(Some(&l), &xx).server().host);
        let explicit = wrapped(Some(&l), &pinned_to("mullvad", primary.clone()));
        assert_eq!((&primary, &primary.ip), (explicit.server(), &ways(&explicit).ss.as_ref().unwrap().server));
    }

    #[test]
    fn automatic_avoidance_checks_the_full_catalog() {
        let avoided: Vec<String> = (1..=11).map(|i| format!("45.142.27.{i}")).collect();
        let relay = |ip: &str, weight: i32, extra: &str| {
            format!(
                r#"{{"hostname":"xx-{ip}","location":"xx-aaa","active":true,"ipv4_addr_in":"{ip}","public_key":"{KEY}",
                "weight":{weight},"shadowsocks_extra_addr_in":[{extra}]}}"#
            )
        };
        let mut relays: Vec<String> =
            avoided.iter().map(|ip| relay(ip, 100, &format!("\"{}\"", ip.replace(".27.", ".28.")))).collect();
        relays.push(relay("45.142.27.20", 0, ""));
        let list = format!(
            r#"{{"locations":{{"xx-aaa":{{"country":"X","city":"A"}}}},"wireguard":{{"relays":[{}],"shadowsocks_port_ranges":[[51900,51949]]}}}}"#,
            relays.join(",")
        );
        wrapped_with(list, |n| {
            let s = setup(&[("region", &by_code("mullvad", "XX"))], SHADOWSOCKS);
            let avoid: Vec<&str> = avoided.iter().map(String::as_str).collect();
            let out = picked(&s, &Links::new(), &Links::new(), &avoid, false);
            assert_eq!("45.142.27.20", out.links["region"].server().ip);
            assert!(out.links["region"].offers("shadowsocks"));
            assert_eq!(1, n.asked().len());
        });
    }

    #[test]
    fn connect_uses_the_disguise_setting_from_before_the_catalog_request() {
        wrapped_with(String::new(), |n| {
            n.system(|_| {
                give("mullvad", DISGUISE_OPT, "off");
                Ok((200, mixed_relays(EXTRAS, "[]")))
            });
            let l = Mullvad.connect(&by_code("mullvad", "XX"), &blob_of("dev-1")).unwrap();
            assert!(l.offers("shadowsocks"));
            assert_eq!(["system GET app list"], *n.asked());
        });
    }

    /// Reconnecting on one network to a relay pinned with two addresses for Shadowsocks.
    fn reconnecting(f: impl FnOnce(&Network, &dyn Fn(&str) -> Link, &dyn Fn(&Link, bool))) {
        let list = one_relay_json("[[51900,51949]]", r#"["45.142.26.12","45.142.26.13"]"#);
        let l = parse(&list).unwrap();
        let pin = pinned_to("mullvad", server(&l.wireguard.relays[0], &l));
        let connect = |device: &str| Mullvad.connect(&pin, &blob_of(device)).unwrap();
        let note = |l: &Link, failed: bool| note_pinned_hop(&here().0.unwrap(), &blob_of("dev-1"), l, failed);
        wrapped_with(list, |n| f(n, &connect, &note));
    }

    #[test]
    fn a_new_connection_avoids_the_confirmed_failure() {
        reconnecting(|_, connect, note| {
            let first = connect("dev-1");
            note(&first, true);
            let next = connect("dev-1");
            assert_eq!(Some(&ways(&first).ss_candidates[1]), ways(&next).ss.as_ref());
            assert!(ways(&next).ss_unproven);
            assert_eq!((first.server(), peer(&first)), (next.server(), peer(&next)));
            note(&first, false);
            assert_eq!(first, connect("dev-1"));
        });
    }

    #[test]
    fn network_account_and_expiry_scope_the_preference() {
        reconnecting(|_, connect, note| {
            let first = connect("dev-1");
            note(&first, true);
            assert_ne!(first, connect("dev-1"));
            assert_eq!(ways(&first), ways(&connect("other-device")));
            moved_to(Some("12"));
            assert_eq!(first, connect("dev-1"));
            moved_to(Some("11"));
            assert_ne!(first, connect("dev-1"));
            minutes_pass(10);
            assert_eq!(first, connect("dev-1"));
        });
    }

    #[test]
    fn a_network_change_during_fetch_keeps_the_ordinary_pair() {
        reconnecting(|n, connect, note| {
            let first = connect("dev-1");
            note(&first, true);
            n.system(|_| {
                moved_to(Some("12"));
                Ok((200, one_relay_json("[[51900,51949]]", r#"["45.142.26.12","45.142.26.13"]"#)))
            });
            assert_eq!(first, connect("dev-1"));
        });
    }

    #[test]
    fn exhausted_failures_keep_an_eligible_pair() {
        reconnecting(|_, connect, note| {
            let first = connect("dev-1");
            for hop in &ways(&first).ss_candidates {
                assert!(!ways(&connect("dev-1")).ss_unproven || *hop != ways(&first).ss_candidates[0]);
                let mut l = first.clone();
                if let Link::Wg { ways, .. } = &mut l {
                    ways.ss = Some(hop.clone());
                }
                note(&l, true);
            }
            assert_eq!(first, connect("dev-1"));
        });
    }

    /// Only the latest failures are kept, and only of hops there is another one for.
    #[test]
    fn few_failures_are_remembered() {
        reconnecting(|_, connect, note| {
            let mut l = connect("dev-1");
            for n in 0..100 {
                moved_to(Some(&format!("net {n}")));
                note(&l, true);
            }
            assert_eq!(FAILED_MAX, lock(&memory().failed).len());
            assert_eq!("net 36", lock(&memory().failed)[0].0.0);
            moved_to(Some("another"));
            if let Link::Wg { ways, .. } = &mut l {
                ways.ss_candidates.truncate(1);
            }
            note(&l, true);
            assert!(lock(&memory().failed).iter().all(|((network, ..), _)| network != "another"));
        });
    }

    #[test]
    fn fresh_pinned_and_automatic_routes_share_the_alternate_in_either_order() {
        reconnecting(|_, connect, note| {
            let first = connect("dev-1");
            note(&first, true);
            let (pin, automatic) = (pinned_to("mullvad", first.server().clone()), by_code("mullvad", "XX"));
            for routes in [[("pin", &pin), ("auto", &automatic)], [("auto", &automatic), ("pin", &pin)]] {
                let out = new_pick(&setup(&routes, SHADOWSOCKS), &Links::new());
                assert!(out.blocked.is_empty() && out.links.len() == 2);
                for l in out.links.values() {
                    assert_eq!(
                        (Some(&ways(&first).ss_candidates[1]), true),
                        (ways(l).ss.as_ref(), ways(l).ss_unproven)
                    );
                }
                assert!(out.remember.is_empty(), "no check answered through it yet");
            }
        });
    }

    /// Turned on, Mullvad-owned only moves a running or saved unpinned route off a rented server, or blocks it; a pin stays.
    #[test]
    fn owned_only_moves_a_running_route_off_a_rented_server() {
        on_network(|n| {
            n.system(|_| Ok((200, fixture("providers/mullvad_relays.json"))));
            let l = list();
            let owned: Vec<Server> = l.usable().filter(|r| r.owned).map(|r| server(r, &l)).collect();
            let lax = Location { region: Some("us-lax".into()), ..by_code("mullvad", "US") };
            let us = by_code("mullvad", "US");
            let rented = plain(&l, &lax);
            let pin = Location { pinned: Some(rented.server().clone()), ..us.clone() };
            let run = |loc: &Location, offline: bool| {
                let s = setup(&[("1", loc)], &[]);
                let last = Links::from([(link_picker::cache_key(&s.routes[0]), rented.clone())]);
                picked(&s, &Links::from([("1".into(), rented.clone())]), &last, &[], offline)
            };
            assert_eq!(rented, run(&lax, false).links["1"]);
            with_opts("mullvad", &[(OWNED, "on")], || {
                owns(Some(&owned.iter().collect::<Vec<_>>()));
                // Before the provider is asked, the running tunnel already stops: its apps wait blocked.
                assert!(run(&lax, true).links.is_empty());
                assert_eq!(rented, run(&pin, true).links["1"]);
                let blocked = run(&lax, false);
                assert!(blocked.links.is_empty());
                assert!(blocked.blocked["1"].to_string().contains("Mullvad-owned"));
                let found = run(&us, false).links["1"].server().clone();
                assert!(found.host.starts_with("us-nyc-"));
                assert_eq!(rented, run(&pin, false).links["1"]);
                // Owned is confirmed for the relay as listed: another address or key under its name isn't.
                assert!(Mullvad.suits(&found));
                assert!(!Mullvad.suits(&Server { ip: "203.0.113.99".into(), ..found.clone() }));
                assert!(!Mullvad.suits(&Server { public_key: "other".into(), ..found.clone() }));
                // Without a list read to confirm it, a saved server isn't taken for owned.
                owns(None);
                assert!(!Mullvad.suits(&found));
            });
        });
    }

    /// Whoever follows the relays Mullvad owns hears of a list that says others, and only then.
    #[test]
    fn a_list_with_other_owned_relays_is_heard() {
        on_network(|n| {
            let changes = owned_changes();
            n.system(|_| Ok((200, fixture("providers/mullvad_relays.json"))));
            read().unwrap();
            assert!(changes.has_changed().unwrap());
            let changes = owned_changes();
            read().unwrap();
            assert!(!changes.has_changed().unwrap());
            n.system(|_| Ok((200, fixture("providers/mullvad_app_v1.json"))));
            read().unwrap();
            assert!(changes.has_changed().unwrap());
        });
    }

    const NL: &str = r#"{"hostname":"nl-ams-wg-001","location":"nl-ams","active":true,"ipv4_addr_in":"185.65.135.7","public_key":"vOgsnvam/Xc6w8zfQeGcynOr8RMxYzpki3b0EaOkEoI="}"#;
    const SE: &str = r#"{"hostname":"se-sto-wg-001","location":"se-sto","active":true,"ipv4_addr_in":"185.65.135.8","public_key":"vOgsnvam/Xc6w8zfQeGcynOr8RMxYzpki3b0EaOkEoI="}"#;

    fn relays(rs: &[&str]) -> String {
        format!(
            r#"{{"locations":{{"nl-ams":{{"country":"Netherlands","city":"Amsterdam"}},"se-sto":{{"country":"Sweden","city":"Stockholm"}}}},"wireguard":{{"relays":[{}]}}}}"#,
            rs.join(",")
        )
    }

    /// A list that leaves the pinned relay out once is read again: a glitch must not block the pin for as long as the
    /// connection lasts. Only a second list without it confirms it is gone; a read that failed doesn't.
    #[test]
    fn a_mullvad_pin_left_out_of_one_list_is_found_again_in_the_next_read() {
        on_network(|n| {
            let l = parse(&relays(&[NL, SE])).unwrap();
            let pin = pinned_to("mullvad", server(&l.wireguard.relays[0], &l));
            let reads = |second: (u16, String)| {
                let first = Cell::new(true);
                n.system(move |_| Ok(if first.replace(false) { (200, relays(&[SE])) } else { second.clone() }));
                let connected = Mullvad.connect(&pin, &blob_of("dev-1"));
                assert_eq!(2, n.asked().len());
                connected
            };
            assert_eq!("nl-ams-wg-001", reads((200, relays(&[NL, SE]))).unwrap().server().host);
            assert!(matches!(reads((503, String::new())), Err(Error::Status { code: 503 })));
            assert!(matches!(reads((200, relays(&[SE]))), Err(Error::NoLongerOffered(_))));
        });
    }

    // ---- what the engine is given ----

    /// `s` on `links` as the engine gets it, and how many Mullvad tunnels in it go through a Shadowsocks hop of their own
    /// relay's and how many don't.
    fn compiled(s: &Setup, picked: &link_picker::Picked, l: &RelayList) -> (String, usize, usize) {
        let ported = link_picker::ported(s, &picked.links, &IndexMap::new());
        let mut i = compiler::Input::new(s.clone(), ported, "app.unbraid", true, "/tmp/ts", "/tmp/cache.db");
        i.blocked = picked.blocked.keys().cloned().collect();
        let config = compiler::compile(&i).unwrap();
        let v: Value = serde_json::from_str(&config).unwrap();
        let (mut through, mut straight) = (0, 0);
        for e in v["endpoints"].as_array().into_iter().flatten().filter(|e| e["type"] == "wireguard") {
            for p in e["peers"].as_array().unwrap() {
                let mut relays = l.wireguard.relays.iter();
                let Some(r) = relays.find(|r| p["public_key"] == *r.public_key || p["address"] == *r.ip) else {
                    continue;
                };
                let hop = v["outbounds"].as_array().unwrap().iter().find(|o| o["tag"] == e["detour"]);
                let at = hop.filter(|o| o["type"] == "shadowsocks" && o["network"] == "udp").map(|o| &o["server"]);
                let its = |ip: &Value| r.ss_extra.iter().chain([&r.ip]).any(|own| ip == own);
                if p["address"] == "127.0.0.1" && at.is_some_and(its) { through += 1 } else { straight += 1 }
            }
        }
        (config, through, straight)
    }

    /// With the disguise on, no config sends a tunnel to Mullvad plain: whatever ran or was saved before, whether servers
    /// are asked for or not, and whatever the API says to that.
    #[test]
    fn a_disguised_setup_never_has_a_plain_tunnel() {
        let l = app_v1();
        let (al, au) = (by_code("mullvad", "AL"), by_code("mullvad", "AU"));
        let pin = pinned_to("mullvad", server(tia(&l), &l));
        let setups: [&[(&str, &Location)]; 5] =
            [&[("a", &al)], &[("a", &pin)], &[("a", &pin), ("b", &al)], &[("a", &al), ("b", &au)], &[("a", &au)]];
        let strip = |list: &str| {
            let mut v: Value = serde_json::from_str(list).unwrap();
            v["wireguard"].as_object_mut().unwrap().remove("shadowsocks_port_ranges");
            for r in v["wireguard"]["relays"].as_array_mut().unwrap() {
                r.as_object_mut().unwrap().remove("shadowsocks_extra_addr_in");
            }
            v.to_string()
        };
        let app = fixture("providers/mullvad_app_v1.json");
        let answers = [Some((200, app.clone())), Some((200, strip(&app))), Some((503, String::new())), None];
        let (mut configs, mut through) = (0, 0);
        on_network(|n| {
            for routes in setups {
                let (off, on) = (setup(routes, &[]), setup(routes, SHADOWSOCKS));
                n.system({
                    let app = app.clone();
                    move |_| Ok((200, app.clone()))
                });
                let plain = new_pick(&off, &Links::new());
                assert_eq!((0, plain.links.values().map(|l| &l.server().ip).collect::<HashSet<_>>().len()), {
                    let (_, through, straight) = compiled(&off, &plain, &l);
                    (through, straight)
                });
                let disguised = with_opts("mullvad", SHADOWSOCKS, || new_pick(&on, &Links::new()));
                assert_eq!(routes.len(), disguised.links.len());
                let unproven = link_picker::retry_pinned(&on, &disguised.links, &["a".into()], &HashSet::new());
                assert_eq!(routes[0].1.pinned.is_some(), !unproven.is_empty());
                let none = Links::new();
                for (running, saved) in [
                    (&plain.links, &none),
                    (&disguised.links, &none),
                    (&unproven, &disguised.remember),
                    (&none, &none),
                    (&none, &plain.remember),
                    (&none, &disguised.remember),
                ] {
                    for answer in &answers {
                        let answer = answer.clone();
                        n.system(move |_| answer.clone().ok_or_else(|| Error::Io("down".into())));
                        n.bootstrap(dead);
                        for offline in [true, false] {
                            let out = with_opts("mullvad", SHADOWSOCKS, || picked(&on, running, saved, &[], offline));
                            let (config, wrapped, straight) = compiled(&on, &out, &l);
                            assert_eq!(0, straight, "{config}");
                            assert_eq!(routes.len(), out.links.len() + out.blocked.len());
                            assert!(out.links.is_empty() || wrapped > 0);
                            (configs, through) = (configs + 1, through + wrapped);
                        }
                    }
                }
            }
        });
        assert_eq!(5 * 6 * 4 * 2, configs);
        assert!(through > configs / 3, "{through} of {configs}");
    }

    /// The pinned tunnel, and an unpinned one on the same relay, go on through the relay's next hop as one tunnel.
    #[test]
    fn pinned_mullvad_retries_same_shadowsocks_tunnel() {
        let (l, al) = (app_v1(), by_code("mullvad", "AL"));
        let pin = pinned_to("mullvad", server(tia(&l), &l));
        let s = setup(&[("pin", &pin), ("other", &al)], SHADOWSOCKS);
        let ids = ["pin".to_string(), "other".to_string()];
        let links: Links = ids.iter().cloned().zip([wrapped(Some(&l), &pin), wrapped(Some(&l), &al)]).collect();
        let hop_of = |s: &Setup, links: &Links| {
            let none = IndexMap::new();
            let picked = link_picker::Picked { links: links.clone(), remember: none, blocked: IndexMap::new() };
            let (config, through, straight) = compiled(s, &picked, &l);
            assert_eq!(1, through + straight, "one tunnel");
            let v: Value = serde_json::from_str(&config).unwrap();
            let hop = v["outbounds"].as_array().unwrap().iter().find(|o| o["type"] == "shadowsocks");
            hop.map(|o| (o["server"].clone(), o["server_port"].clone()))
        };
        let (mut tried, mut now, mut seen) = (HashSet::new(), links.clone(), vec![hop_of(&s, &links).unwrap()]);
        loop {
            tried.insert(ways(&now["pin"]).ss.clone().unwrap());
            let next = link_picker::retry_pinned(&s, &now, &ids, &tried);
            if next.is_empty() {
                break;
            }
            for id in &ids {
                assert_eq!((links[id].server(), peer(&links[id])), (next[id].server(), peer(&next[id])));
                assert!(ways(&next[id]).ss_unproven);
            }
            let hop = hop_of(&s, &next).unwrap();
            assert!(!seen.contains(&hop));
            seen.push(hop);
            now = next;
        }
        assert_eq!(8, seen.len(), "the first and seven others");
        let off = Setup { opts: IndexMap::new(), ..s };
        assert_eq!(None, hop_of(&off, &now));
    }
}
