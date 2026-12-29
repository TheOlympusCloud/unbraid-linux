//! AirVPN over WireGuard, or OpenVPN with an API key. AirVPN issues the key per *device* (Client Area → Devices),
//! together with a device-specific tunnel address and a preshared key; one device's key, address and preshared key
//! serve every server, and every server shares one [Peer] key (kept in the account and used for every server).
//!
//! Sign-in takes either an API key or a whole generated .conf (bare keys are refused). With an API key (Client Area → API,
//! sent as the `API-KEY` header) unbraid makes a device of its own, like other providers' device slots:
//! `GET airvpn.org/api/devices/?action=add` (any name is ignored, it starts as "New device"), `action=modify` names it,
//! `list` shows it `ready` with its key and addresses after about 20 s; sign-out removes it (`action=delete`). Only when
//! AirVPN refuses a new device (all 10 in use, say) does the user pick one of theirs. Then
//! `GET /api/generator/?protocols=wireguard_1_udp_1637&servers=<name>&device=<name>` returns that device's .conf. The
//! generator falls back to the Default device for an unknown name, so the name is always one from the list and the
//! config's address must be the device's own. API errors come back as HTTP 200 with `{"error": …}`.
//! Servers: AirVPN's own status API `GET airvpn.org/api/status/` (no login; the gluetun updater reads it): the servers
//! that take connections (`ok`, or `warning` with a named problem; not `error`); `ip_v4_in1` is the WireGuard entry and
//! `ip_v4_in3` the alternative one, hostname `<cc>.vpn.airdns.org`.
//! Fallback: gluetun's catalogue, for addresses only: the key is always the account's own, never the catalogue's.
//! WireGuard answers at entries 1 and 3 on ports 1637 and 47107; entry 3 also takes 51820, which always goes there
//! ([`KeyProvider::port_entry`]); entries 2 and 4 have no WireGuard. DNS 10.128.0.1 (the in-tunnel DNS in AirVPN's
//! configs; a pasted .conf overrides it and the port). Every plan allows 5 connections at once, each to a different
//! server: two tunnels to the *same* server need two devices' keys.
//!
//! OpenVPN runs on a profile AirVPN's generator makes for this device when a route connects: UDP 443 on the standard
//! entry (tls-auth), TCP 443 on the alternative one (tls-crypt, which hides even the OpenVPN start).
//!
//! The device unbraid made can be given a new key now and then ([`Provider::rotate`]).
//!
//! How a server did in the last week is public (`GET /api/server/?name=…`, no login): delay and packet loss by the hour.

use super::key_provider::{self, Account, KeyProvider};
use super::mullvad::wg_keys;
use super::surfshark::Source;
use super::{
    AUTO, AUTO_PROTOCOL, Device, ENTRY_OPT, Field, Limit, Opt, PORT_OPT, Protocol, Provider, Quality, ROTATE_CHOICES,
    ROTATE_OPT, encode, is_io, plans,
};
use crate::catalog::{self, Entry};
use crate::clock::elapsed_realtime;
use crate::error::{Challenge, Error, Result};
use crate::manual::{parse_ovpn, reaches_only, require};
use crate::model::{Country, Link, Location, Server, eq_ignore_case};
use crate::wg_conf::valid_wg_key;
use crate::{APP, addr, http};
use indexmap::IndexMap;
use regex::Regex;
use serde::Deserialize;
use serde::de::IgnoredAny;
use serde_json::Value;
use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, LazyLock, Mutex, PoisonError, RwLock};

#[derive(Deserialize, Default)]
#[serde(default)]
struct Node {
    #[serde(rename = "public_name")]
    name: String,
    #[serde(rename = "country_name")]
    country: String,
    #[serde(rename = "country_code")]
    code: String,
    location: String,
    continent: String,
    #[serde(rename = "ip_v4_in1")]
    ip: String,
    #[serde(rename = "ip_v4_in3")]
    ip3: String,
    health: String,
    #[serde(rename = "currentload")]
    load: Option<i32>,
    warning: Option<String>,
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct Status {
    servers: Vec<Node>,
}

#[derive(Deserialize, Default, Clone)]
#[serde(default)]
pub(crate) struct DeviceInfo {
    pub(crate) id: String,
    pub(crate) name: String,
    pub(crate) status: String,
    /// None while AirVPN is still making the device.
    #[serde(rename = "wireguard_public_key")]
    pub(crate) key: Option<String>,
    #[serde(rename = "wireguard_ipv4")]
    pub(crate) ipv4: Option<String>,
}

/// The `devices` reply: the list, or the `id` of a device just added, or an `error`.
#[derive(Deserialize, Default)]
#[serde(default)]
struct Devices {
    devices: Option<Vec<DeviceInfo>>,
    id: Option<String>,
    error: Option<String>,
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct User {
    premium: bool,
    #[serde(rename = "expiration_unix")]
    expires: i64,
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct UserInfo {
    user: Option<User>,
    /// The account's open connections, every app's.
    sessions: Option<Vec<IgnoredAny>>,
    error: Option<String>,
}

const API: &str = "https://airvpn.org/api/";
const DEVICES: &str = "https://airvpn.org/devices/";
const KEYS: &str = "https://airvpn.org/apisettings/";
const KEY_REFUSED: &str = "AirVPN didn't accept that API key. Check it in the Client Area under API";
const DNS_LISTS: &str = "https://airvpn.org/dns/";
const DEVICE: &str = "device";
const PORTS: [i32; 3] = [1637, 47107, 51820];
/// How long (ms) a renewal may wait for its new key before the old one still listed means it was lost.
const LOST: i64 = 3_600_000;
/// How long (ms) a server's history is kept.
const KEPT: i64 = 600_000;
/// Taken at entry 3 only: the page's Alternative entry, its second.
const ALTERNATIVE_ONLY: i32 = 51820;
static API_KEY: LazyLock<Regex> = LazyLock::new(|| Regex::new("^[0-9a-fA-F]{64}$").unwrap());
/// AmneziaWG obfuscation keys: the engine would drop them silently, so such a config is refused.
static AMNEZIA: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?imR)^[[:space:]]*(jc|jmin|jmax|s[1-4]|h[1-4]|i[1-5])[[:space:]]*=").unwrap());

/// An OpenVPN protocol: the generator's name for it, the number of the entry it answers at (1 standard, 2 alternative, as
/// in a WireGuard tunnel's `entries`), and what its profile must say.
struct OpenVpn {
    protocol: &'static str,
    generator: &'static str,
    entry: usize,
    net: &'static str,
    wrap: &'static str,
}
const OPEN_VPN: [OpenVpn; 2] = [
    OpenVpn { protocol: "openvpn_udp", generator: "openvpn_1_udp_443", entry: 1, net: "udp", wrap: "tls-auth" },
    OpenVpn { protocol: "openvpn_tcp", generator: "openvpn_3_tcp_443", entry: 2, net: "tcp", wrap: "tls-crypt" },
];
const NO_KEY: &str =
    "AirVPN's OpenVPN needs a sign-in with an API key. Sign in again with one, or choose WireGuard for this route";
const STILL_MAKING: &str = "AirVPN is still making the new key. It is tried again";

fn device_field() -> Field {
    Field { secret: false, hint: "As listed in the Client Area".into(), ..Field::new(DEVICE, "Device name") }
}

/// The history's two series, oldest first; a sample that is missing or no number is a gap, not zero.
pub(crate) fn parse_quality(body: &str) -> Option<Quality> {
    let h: Value = serde_json::from_str(body).ok()?;
    let values = |panel: &str| -> Vec<f64> {
        let samples = h["panels"][panel]["series"][panel].as_array().into_iter().flatten();
        samples.map(|s| s[1].as_f64().filter(|v| *v >= 0.0).unwrap_or(f64::NAN)).collect()
    };
    let q = Quality { delay: values("rtt"), loss: values("ploss"), days: 7 };
    (h["error"].is_null() && !(q.delay.is_empty() && q.loss.is_empty())).then_some(q)
}

/// An AirVPN API call: the service, the API key and the query.
pub(crate) type Api = Arc<dyn Fn(&str, &str, &[(&str, &str)]) -> Result<String> + Send + Sync>;
/// AirVPN's history of a server, by its name.
pub(crate) type History = Arc<dyn Fn(&str) -> Result<String> + Send + Sync>;
/// A wait of so many milliseconds.
pub(crate) type Pause = Arc<dyn Fn(u64) + Send + Sync>;

pub(crate) static CATALOGUE: LazyLock<RwLock<Source<Vec<Entry>>>> =
    LazyLock::new(|| RwLock::new(Arc::new(|| catalog::fetch("airvpn", "wireguard"))));
pub(crate) static STATUS: LazyLock<RwLock<Source<String>>> =
    LazyLock::new(|| RwLock::new(Arc::new(|| http::get(&format!("{API}status/"), &[]))));
pub(crate) static PAUSE: LazyLock<RwLock<Pause>> =
    LazyLock::new(|| RwLock::new(Arc::new(|ms| std::thread::sleep(std::time::Duration::from_millis(ms)))));
pub(crate) static API_CALL: LazyLock<RwLock<Api>> = LazyLock::new(|| {
    RwLock::new(Arc::new(|service, key, query| {
        let query = if query.is_empty() {
            String::new()
        } else {
            format!("?{}", query.iter().map(|(k, v)| http::enc(k) + "=" + &http::enc(v)).collect::<Vec<_>>().join("&"))
        };
        http::get(&format!("{API}{service}/{query}"), &[("API-KEY", key)])
    }))
});

/// Public, without a login: hourly samples over a week.
pub(crate) static HISTORY: LazyLock<RwLock<History>> = LazyLock::new(|| {
    RwLock::new(Arc::new(|name| {
        http::get(&format!("{API}server/?name={name}&range=week&window=3600&panels=ploss,rtt&format=json"), &[])
    }))
});
/// What AirVPN said of each server asked about, and when; not asked again for [`KEPT`].
pub(crate) static QUALITIES: LazyLock<Mutex<HashMap<String, (i64, Quality)>>> = LazyLock::new(Mutex::default);

fn api(service: &str, key: &str, query: &[(&str, &str)]) -> Result<String> {
    let f = API_CALL.read().unwrap_or_else(PoisonError::into_inner).clone();
    f(service, key, query)
}

fn status() -> Result<String> {
    let f = STATUS.read().unwrap_or_else(PoisonError::into_inner).clone();
    f()
}

fn pause(ms: u64) {
    let f = PAUSE.read().unwrap_or_else(PoisonError::into_inner).clone();
    f(ms)
}

pub struct AirVpn;

impl Provider for AirVpn {
    fn id(&self) -> &'static str {
        "airvpn"
    }

    fn name(&self) -> &'static str {
        "AirVPN"
    }

    fn fields(&self) -> Vec<Field> {
        vec![Field {
            hint: "The API key, or the whole generated file".into(),
            file: true,
            ..Field::new("key", "API key or WireGuard .conf")
        }]
    }

    fn help(&self) -> String {
        format!(
            "Easiest: in the AirVPN Client Area open API (airvpn.org/apisettings), add an API key and paste it here. {APP} then adds a device of its own to your account, which takes about half a minute, and removes it when you sign out. Or open Config Generator, choose WireGuard, a device and any server, then generate the .conf and paste the whole file."
        )
    }

    fn protocols(&self) -> &'static [Protocol] {
        &[
            (None, "WireGuard", "Fastest"),
            (Some("openvpn_udp"), "OpenVPN UDP", "Wider compatibility. Needs the API key sign-in"),
            (
                Some("openvpn_tcp"),
                "OpenVPN TCP",
                "For networks that block VPNs. Much slower than the others. Needs the API key sign-in",
            ),
            (
                Some(AUTO_PROTOCOL),
                "Automatic",
                "WireGuard, then the slower OpenVPN TCP when a network blocks it. TCP needs the API key sign-in",
            ),
        ]
    }

    /// The profile is made for a device, which only the API can ask for.
    fn falls_back(&self, blob: &str) -> bool {
        key_provider::account(blob).is_ok_and(|a| api_device(&a).is_some())
    }

    /// `currentload` of the status API is the server's load in percent.
    fn has_load(&self) -> bool {
        true
    }

    fn defaults(&self) -> IndexMap<String, String> {
        IndexMap::from([(PORT_OPT, AUTO), (ENTRY_OPT, "1"), (ROTATE_OPT, "off")].map(|(k, v)| (k.into(), v.into())))
    }

    fn options(&self, account: &str) -> Vec<Opt> {
        let ports = std::iter::once((AUTO.to_string(), "Automatic".to_string()))
            .chain(PORTS.map(|p| {
                let only = if p == ALTERNATIVE_ONLY { " (Alternative entry)" } else { "" };
                (p.to_string(), format!("UDP {p}{only}"))
            }))
            .collect();
        let mut all = vec![
            Opt {
                choices: ports,
                advanced: true,
                ..Opt::new(PORT_OPT, "Port", "Automatic tries each in turn when a network blocks one")
            },
            Opt {
                choices: vec![("1".into(), "Standard".into()), ("2".into(), "Alternative".into())],
                advanced: true,
                ..Opt::new(
                    ENTRY_OPT,
                    "Entry address",
                    "Alternative reaches each server on another address, for networks that block the standard one",
                )
            },
        ];
        // Only the device unbraid made: renewing one of the user's own would cut off their other apps.
        if key_provider::account(account).is_ok_and(|a| own_device(&a).is_some()) {
            all.push(Opt {
                choices: ROTATE_CHOICES.map(|(k, v)| (k.into(), v.into())).to_vec(),
                advanced: true,
                ..Opt::new(
                    ROTATE_OPT,
                    "New key",
                    &format!("How often AirVPN gives {APP}'s device a new key and tunnel address, when {APP} connects"),
                )
            });
        }
        all
    }

    /// Shown in the Client Area for every plan.
    fn limit(&self, _account: &str) -> Limit {
        Limit { unit: "connection".into(), per_tunnel: true, value: Some(5), no_fixed_cap: false }
    }

    /// Block lists and anti-geolocation are set only in the Client Area and work through AirVPN's own DNS.
    fn blocking_note(&self) -> String {
        format!("Set in the AirVPN Client Area. It works through AirVPN's DNS, so not while {APP}'s filter is on")
    }

    fn blocking_url(&self) -> Option<String> {
        Some(DNS_LISTS.into())
    }

    fn config_help(&self) -> Option<(String, String)> {
        Some((
            "Forwarded ports and dynamic DNS are set in the AirVPN Client Area and apply on their own".into(),
            "https://airvpn.org/ports/".into(),
        ))
    }

    /// The device an API sign-in uses; a pasted .conf doesn't say which one it is.
    fn device(&self, blob: &str) -> Option<Device> {
        let a = key_provider::account(blob).ok()?;
        let name = a.device?;
        let line = if a.own_device {
            format!("Its own device, {name}, removed when you sign out")
        } else {
            format!("Uses your device {name}")
        };
        Some(Device {
            line: format!("{line}. See all your devices in the AirVPN Client Area"),
            url: Some(DEVICES.into()),
            used: None,
        })
    }

    fn plan(&self, blob: &str) -> Option<String> {
        let u = user_info(blob)?.user?;
        Some(plans::line(Some(u.expires).filter(|e| u.premium && *e > 0), chrono::Utc::now().timestamp()))
    }

    fn in_use(&self, blob: &str) -> Option<i32> {
        user_info(blob)?.sessions.map(|s| s.len() as i32)
    }

    fn counts_in_use(&self, blob: &str) -> bool {
        key_provider::account(blob).is_ok_and(|a| a.api_key.is_some())
    }

    fn reports_quality(&self) -> bool {
        true
    }

    fn quality(&self, name: &str) -> Option<Quality> {
        // The name goes into the address as it is.
        if !(2..=31).contains(&name.len())
            || !name.starts_with(|c: char| c.is_ascii_alphabetic())
            || !name.chars().all(|c| c.is_ascii_alphanumeric())
        {
            return None;
        }
        let kept = || QUALITIES.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some((_, q)) = kept().get(name).filter(|(at, _)| elapsed_realtime() - at < KEPT) {
            return Some(q.clone());
        }
        let ask = HISTORY.read().unwrap_or_else(PoisonError::into_inner).clone();
        let q = parse_quality(&ask(name).ok()?)?;
        kept().insert(name.into(), (elapsed_realtime(), q.clone()));
        Some(q)
    }

    /// With an API key: the device was deleted, or renewed (a new key), in the Client Area; not while unbraid renews it.
    fn revoked(&self, blob: &str) -> bool {
        let check = || -> Result<bool> {
            let a = key_provider::account(blob)?;
            let Some(key) = &a.api_key else { return Ok(false) };
            let mine = |d: &DeviceInfo| {
                if a.renewing > 0 {
                    return a.device_id.as_ref() == Some(&d.id) && d.status != "deleted";
                }
                same_device(&a, d)
            };
            Ok(!devices(key)?.iter().any(mine))
        };
        check().unwrap_or(false)
    }

    /// A new key for unbraid's own device (`devices?action=renew`, which AirVPN queues, dropping the old key at once).
    /// The time is saved just before asking, so a renewal cut short is finished, never asked for twice: a later check
    /// only looks for the new key and fetches its config. If the old key is still listed after [`LOST`] and no other has
    /// been seen, the request was lost or refused, and the old key stays.
    fn rotate(
        &self,
        account: &str,
        days: Option<i64>,
        now: i64,
        finish_only: bool,
        save: &mut dyn FnMut(&str) -> bool,
    ) -> Result<bool> {
        let mut a = key_provider::account(account)?;
        let Some((key, id)) = own_device(&a).map(|(k, i)| (k.to_string(), i.to_string())) else { return Ok(false) };
        if a.renewing == 0 && (finish_only || days.is_none_or(|d| now - a.key_at < d * 86_400_000)) {
            return Ok(false);
        }
        let mine = || {
            let found = devices(&key)?.into_iter().find(|d| d.id == id && d.status != "deleted");
            found.ok_or_else(|| Error::Auth {
                message: format!("{APP}'s AirVPN device is gone. Sign in again"),
                url: Some(DEVICES.into()),
            })
        };
        if a.renewing == 0 {
            // Renewed elsewhere: `revoked` tells the user.
            if mine()?.key != a.device_key {
                return Ok(false);
            }
            (a.renewing, a.renewal_key_seen) = (now, false);
            if !save(&encode(&a)?) {
                return Ok(false);
            }
            let r = reply(&api("devices", &key, &[("action", "renew"), ("id", &id)])?)?;
            // A refusal may answer a resent copy of a request that went through: kept, and settled by what the list shows.
            if r.error.is_some() {
                return Err(Error::Fail("AirVPN didn't renew the key. It is checked again".into()));
            }
        }
        // Health rounds look once; a start waits up to 20 s for AirVPN's queue.
        let tries = if finish_only { 1 } else { 11 };
        let outgoing = a.device_key.clone().unwrap_or_default().trim().to_string();
        let mut lagging = false;
        for i in 1..=tries {
            let d = mine()?;
            let listed = d.key.as_deref().unwrap_or_default().trim();
            let ready = d.status == "ready";
            if ready && listed != outgoing && wg_keys::whole(listed) {
                // Kept even if reading or checking its config fails.
                if !a.renewal_key_seen {
                    a.renewal_key_seen = true;
                    if !save(&encode(&a)?) {
                        return Ok(false);
                    }
                }
                match signed(&key, &d, true, Some(&a))? {
                    Some(new) => return Ok(save(&encode(&Account { key_at: now, ..new })?)),
                    None if lagging || i == tries => return Err(older_key(&d)),
                    None => lagging = true,
                }
            } else if lagging {
                // Once another key was listed, a list that shows the old one again can't prove the renewal was lost.
                return Err(older_key(&d));
            } else if ready
                && !a.renewal_key_seen
                && listed == outgoing
                && valid_wg_key(listed)
                && now - a.renewing > LOST
            {
                a.renewing = 0;
                save(&encode(&a)?);
                return Ok(false);
            }
            if i < tries {
                pause(2_000);
            }
        }
        Err(Error::Fail(STILL_MAKING.into()))
    }

    /// Removes the device unbraid made; one of the user's own stays. A device already gone counts as removed.
    fn sign_out(&self, blob: &str) -> bool {
        let release = || -> Result<bool> {
            let a = key_provider::account(blob)?;
            match (a.own_device, &a.api_key, &a.device_id) {
                (true, Some(key), Some(id)) => remove(key, id),
                _ => Ok(true),
            }
        };
        release().unwrap_or(false)
    }

    fn device_name(&self, blob: &str) -> Option<String> {
        key_provider::account(blob).ok()?.device.filter(|n| !n.trim().is_empty())
    }

    /// Only a device the app made is removed; a pasted config doesn't say which device it uses.
    fn other_device(&self, old: &str, current: &str) -> bool {
        let id = |blob: &str| key_provider::account(blob).ok()?.device_id;
        key_provider::account(old).is_ok_and(|o| o.own_device)
            && matches!((id(old), id(current)), (Some(o), Some(c)) if o != c)
    }

    fn sign_in(&self, input: &IndexMap<String, String>) -> Result<String> {
        let text = input.get("key").map_or("", |k| k.trim());
        if API_KEY.is_match(text) {
            return from_api(text, input.get(DEVICE).map(|d| d.trim()));
        }
        require!(
            !AMNEZIA.is_match(text),
            "This config uses Amnezia obfuscation (Jc, S1, H1 and similar lines), which {APP} can't apply. Generate a standard WireGuard config in the AirVPN Config Generator."
        );
        key_provider::sign_in(self, input)
    }

    fn facts(&self, account: &str) -> Option<String> {
        key_provider::facts(self, account)
    }

    fn trusts(&self, link: &Link, account: &str) -> bool {
        key_provider::trusts(self, link, account)
    }

    fn countries(&self, account: &str) -> Result<Vec<Country>> {
        key_provider::countries(self, account)
    }

    /// A WireGuard route as any key provider's; an OpenVPN one takes the same server. Automatic is one of the two by the
    /// time a route connects: anything else that asks gets WireGuard.
    fn connect(&self, loc: &Location, account: &str) -> Result<Link> {
        let Some(protocol) = loc.protocol.as_deref().filter(|p| *p != AUTO_PROTOCOL) else {
            return wire_guard(loc, &key_provider::account(account)?);
        };
        let Some(o) = OPEN_VPN.iter().find(|o| o.protocol == protocol) else {
            return Err(Error::Unsupported("AirVPN doesn't offer that protocol. Choose another in the route".into()));
        };
        open_vpn(o, loc, account)
    }

    fn servers(&self, loc: &Location, account: &str, limit: usize) -> Result<Vec<Server>> {
        key_provider::servers(self, loc, account, limit)
    }
}

impl KeyProvider for AirVpn {
    fn default_address(&self) -> Option<Vec<String>> {
        None
    }

    fn default_dns(&self) -> Vec<String> {
        vec!["10.128.0.1".into()]
    }

    fn default_port(&self) -> i32 {
        1637
    }

    fn preshared_required(&self) -> bool {
        true
    }

    fn ports(&self) -> Vec<i32> {
        PORTS.to_vec()
    }

    fn port_entry(&self) -> BTreeMap<i32, i32> {
        BTreeMap::from([(ALTERNATIVE_ONLY, 2)])
    }

    fn shared_hosts(&self) -> bool {
        true
    }

    /// Entry 1, then entry 3 ([`parse`] keeps both only when the status API lists both).
    fn addresses(&self, e: &Entry) -> Vec<String> {
        if e.ips.len() == 2 { e.ips.clone() } else { vec![] }
    }

    fn entries(&self, a: &Account) -> Result<Vec<Entry>> {
        entries_with(a, None)
    }

    /// Every AirVPN server shares the account's [Peer] key: no list, pinned server or saved tunnel can change it.
    fn peer_key(&self, sv: &Server, a: &Account) -> String {
        a.public_key.clone().unwrap_or_else(|| sv.public_key.clone())
    }
}

/// The servers the status API lists.
fn live(a: &Account) -> Result<Vec<Entry>> {
    let l = parse(&status()?, a.public_key.as_deref().unwrap_or_default())?;
    if l.is_empty() { Err(Error::Io("Empty AirVPN server list".into())) } else { Ok(l) }
}

/// The servers listed now, or the catalogue's while the status API can't be read. The catalogue can be older than
/// `pin`: without it, the failure stands, as only the live list can say a server is gone.
fn entries_with(a: &Account, pin: Option<&Server>) -> Result<Vec<Entry>> {
    match (live(a), &a.public_key) {
        (Err(e), Some(key)) if is_io(&e) => {
            let catalogue = CATALOGUE.read().unwrap_or_else(PoisonError::into_inner).clone();
            let rows = catalogue()?;
            let is = |p: &Server| rows.iter().any(|r| r.hostname == p.host && r.server_name.as_ref() == Some(&p.name));
            if pin.is_some_and(|p| !is(p)) {
                return Err(e);
            }
            // Addresses only, and just the first: the catalogue doesn't say which of a server's addresses is which
            // entry.
            let row = |e: Entry| Entry {
                wgpubkey: Some(key.clone()),
                ips: e.ipv4().map(String::from).into_iter().collect(),
                ..e
            };
            Ok(rows.into_iter().map(row).collect())
        }
        (listed, _) => listed,
    }
}

/// `loc`'s WireGuard tunnel. A pinned server keeps its saved address while the status API can't be read; one restored
/// without an address needs a list that has it.
fn wire_guard(loc: &Location, a: &Account) -> Result<Link> {
    match &loc.pinned {
        Some(p) if addr::server(&p.ip) => key_provider::link(&AirVpn, loc, a, || live(a)),
        pin => {
            let list = entries_with(a, pin.as_ref())?;
            key_provider::link(&AirVpn, loc, a, || Ok(list.clone()))
        }
    }
}

/// The API key of an account that has one and a device: what OpenVPN needs.
fn api_device(a: &Account) -> Option<&String> {
    a.api_key.as_ref().filter(|_| a.device.is_some())
}

/// `loc`'s server over `o`, with a profile made for this device and checked to reach only that server.
fn open_vpn(o: &OpenVpn, loc: &Location, blob: &str) -> Result<Link> {
    let a = key_provider::account(blob)?;
    let Some(key) = api_device(&a) else { return Err(Error::Unsupported(NO_KEY.into())) };
    // Its name as listed now: the generator falls back to the Default device for one it doesn't know.
    let device = devices(key)?.into_iter().find(|d| same_device(&a, d)).ok_or_else(|| {
        if a.renewing > 0 {
            return Error::Fail(STILL_MAKING.into());
        }
        Error::Auth {
            message: format!("{APP}'s AirVPN device is gone or was renewed. Sign in to AirVPN again"),
            url: Some(DEVICES.into()),
        }
    })?;
    let link = wire_guard(loc, &a)?;
    let server = link.server().clone();
    let entries = if let Link::Wg { entries, .. } = link { entries } else { vec![] };
    let at = match entries.into_iter().nth(o.entry - 1) {
        Some(ip) => ip,
        None if o.entry == 1 => server.ip.clone(),
        None => {
            return Err(Error::Fail(format!(
                "AirVPN's server list can't be read right now, and OpenVPN TCP needs it to check {}. Try again later",
                server.name
            )));
        }
    };
    let made = generate(key, o.generator, &server.name, &device.name)?.ok_or_else(|| {
        Error::Fail(format!("AirVPN didn't make an OpenVPN profile for {}. Try again later", server.name))
    })?;
    let profile = parse_ovpn(&made, &server.name, "", "")?;
    if !reaches_only(&profile, &at, 443, o.net, o.wrap) {
        return Err(Error::Fail(format!("AirVPN's OpenVPN profile doesn't match {}. Try again", server.name)));
    }
    Ok(Link::Ovpn { server, profile })
}

/// Whether `d` is the device of `a`, with the key `a` has.
fn same_device(a: &Account, d: &DeviceInfo) -> bool {
    a.device_id.as_ref().map_or(Some(&d.name) == a.device.as_ref(), |id| d.id == *id) && d.key == a.device_key
}

/// `device`'s config for `server` over the generator's `protocol`; none when AirVPN answers something else.
fn generate(key: &str, protocol: &str, server: &str, device: &str) -> Result<Option<String>> {
    let query: [(&str, &str); 7] = [
        ("protocols", protocol),
        ("servers", server),
        ("device", device),
        ("system", "linux"),
        ("resolve", "on"),
        ("iplayer_entry", "ipv4"),
        ("iplayer_exit", "ipv4"),
    ];
    let made = api("generator", key, &query)?;
    if made.trim_start().starts_with('{') {
        failed(&made)?;
        return Ok(None);
    }
    Ok(Some(made))
}

/// The API key and id of the device unbraid made; none for one of the user's own or a pasted config.
fn own_device(a: &Account) -> Option<(&str, &str)> {
    a.own_device.then_some(())?;
    a.api_key.as_deref().zip(a.device_id.as_deref())
}

/// What AirVPN says of the account; none without an API key, or when it refuses or fails.
fn user_info(blob: &str) -> Option<UserInfo> {
    let body = api("userinfo", &key_provider::account(blob).ok()?.api_key?, &[]).ok()?;
    http::parsed("AirVPN", || serde_json::from_str::<UserInfo>(&body)).ok().filter(|u| u.error.is_none())
}

/// A device of unbraid's own; when AirVPN won't add one, the device `wanted` (the user's answer, none before asking) or
/// the only one. The config comes from the generator, kept with the API key that made it.
fn from_api(key: &str, wanted: Option<&str>) -> Result<String> {
    let all = http::signing_in(KEY_REFUSED, Some(KEYS), || devices(key))?;
    if wanted.is_none()
        && let Some(made) = own(key, &all)?
    {
        return Ok(made);
    }
    let names = all.iter().map(|d| d.name.chars().take(40).collect::<String>()).collect::<Vec<_>>().join(", ");
    let ask = |message: String| {
        Error::Challenge(Box::new(Challenge { message, field: device_field(), image: None, keep: IndexMap::new() }))
    };
    let d = match wanted {
        Some(w) if !w.is_empty() => all.iter().find(|d| eq_ignore_case(&d.name, w)).ok_or_else(|| {
            ask(format!("You have no AirVPN device named {}. Yours: {names}.", w.chars().take(40).collect::<String>()))
        })?,
        _ if all.len() == 1 => &all[0],
        _ if all.is_empty() => {
            return Err(Error::Auth {
                message: format!(
                    "AirVPN didn't add a device for {APP} and your account has none. Add one in the Client Area, then try again"
                ),
                url: Some(DEVICES.into()),
            });
        }
        _ => {
            return Err(ask(format!(
                "AirVPN didn't add a device for {APP}, maybe because all yours are in use. Which one should it use? Yours: {names}. Or remove one in the Client Area and try again."
            )));
        }
    };
    signed_in(key, d, false)
}

/// Adds a device, names it and waits until it is ready; none when AirVPN refuses to add one. Only a device AirVPN's
/// reply names is unbraid's: after a lost reply the new one in the list could be another app's, so none is taken over.
/// One that doesn't become ready is removed again ([`remove`]), or the user is told it is left.
fn own(key: &str, before: &[DeviceInfo]) -> Result<Option<String>> {
    let added = api("devices", key, &[("action", "add")]).and_then(|body| reply(&body)).and_then(|r| {
        if r.error.is_some() {
            return Ok(None);
        }
        r.id.filter(|id| !id.trim().is_empty()).map(Some).ok_or_else(|| Error::Io("No device id from AirVPN".into()))
    });
    let id = match added {
        Ok(Some(id)) => id,
        Ok(None) => return Ok(None),
        Err(e @ Error::Auth { .. }) => return Err(e),
        Err(e) if is_io(&e) => {
            return Err(Error::DeviceLeft("AirVPN didn't answer while adding a device. If a new device appeared in the Client Area, remove it, then try again".into()));
        }
        Err(e) => return Err(e),
    };
    let mut name = "New device".to_string();
    let mut finish = || -> Result<String> {
        let free = (1..)
            .map(|i| if i == 1 { APP.to_string() } else { format!("{APP} {i}") })
            .find(|n| !before.iter().any(|d| eq_ignore_case(&d.name, n)))
            .unwrap_or_default();
        failed(&api(
            "devices",
            key,
            &[
                ("action", "modify"),
                ("id", &id),
                ("name", &free),
                ("description", &format!("Removed when you sign out of {APP}")),
            ],
        )?)?;
        name = free;
        for _ in 1..=30 {
            pause(2_000);
            if let Some(d) = devices(key)?.into_iter().find(|d| {
                d.id == id
                    && d.name == name
                    && d.status == "ready"
                    && d.key.as_deref().is_some_and(|k| !k.trim().is_empty())
            }) {
                return signed_in(key, &d, true);
            }
        }
        Err(Error::Fail("AirVPN is still setting up the new device. Try again in a minute".into()))
    };
    match finish() {
        Ok(made) => Ok(Some(made)),
        Err(e) if remove(key, &id).unwrap_or(false) => Err(e),
        Err(_) => Err(Error::DeviceLeft(format!(
            "Signing in didn't finish, and {APP} couldn't remove the device it added, {name}. Remove it in the AirVPN Client Area, then try again"
        ))),
    }
}

/// Removes device `id`, once it is no longer being made (AirVPN can undo a delete sent while it still is). True when
/// it is gone or going; false when it couldn't be removed.
fn remove(key: &str, id: &str) -> Result<bool> {
    for _ in 1..=30 {
        let Some(d) = devices(key)?.into_iter().find(|d| d.id == id) else { return Ok(true) };
        if d.status == "deleted" {
            return Ok(true);
        }
        if d.status != "create" {
            let r = reply(&api("devices", key, &[("action", "delete"), ("id", id)])?)?;
            return Ok(r.error.is_none_or(|e| e.to_lowercase().contains("unknown")));
        }
        pause(2_000);
    }
    Ok(false)
}

/// Device `d`'s config, as a new sign-in's account.
fn signed_in(key: &str, d: &DeviceInfo, own: bool) -> Result<String> {
    encode(&signed(key, d, own, None)?.ok_or_else(|| older_key(d))?)
}

fn older_key(d: &DeviceInfo) -> Error {
    Error::Fail(format!("AirVPN sent an older key for {}. Try again in a minute", d.name))
}

/// Device `d`'s config from the generator, as an account; none while that is still the one of `outgoing`, the account a
/// renewal replaces.
fn signed(key: &str, d: &DeviceInfo, own: bool, outgoing: Option<&Account>) -> Result<Option<Account>> {
    let listed = parse(&status()?, "")?;
    let server = listed
        .iter()
        .min_by_key(|e| e.load)
        .and_then(|e| e.server_name.clone())
        .ok_or_else(|| Error::Io("Empty AirVPN server list".into()))?;
    let protocol = format!("wireguard_1_udp_{}", AirVpn.default_port());
    let conf = generate(key, &protocol, &server, &d.name)?
        .ok_or_else(|| Error::Fail(format!("AirVPN didn't make a config for {}. Try again later", d.name)))?;
    let a = key_provider::account(&key_provider::sign_in(&AirVpn, &IndexMap::from([("key".to_string(), conf)]))?)?;
    let listed = d.key.as_deref().map(str::trim).filter(|k| !k.is_empty());
    let made = wg_keys::public_of(&a.private_key);
    let older = listed.is_some() && made.as_deref() != listed;
    let has = |ip: &str| a.address.iter().any(|a| a.split('/').next() == Some(ip));
    let ipv4 = d.ipv4.as_deref().filter(|ip| !ip.is_empty());
    let own_address = ipv4.is_some_and(has);
    if let Some(o) = outgoing {
        if !ipv4.is_some_and(|ip| ip != "0.0.0.0" && addr::assigned(ip) == Some(ip)) {
            return Err(Error::Fail(format!(
                "AirVPN hasn't listed the new IPv4 address for {}. Try again in a minute",
                d.name
            )));
        }
        // A whole config from before the renewal may still carry the old address.
        let before = a.public_key == o.public_key
            && a.preshared_key == o.preshared_key
            && o.address.iter().filter_map(|a| addr::assigned(a)).any(has);
        if older && made.as_deref() == o.device_key.as_deref().map(str::trim) && (own_address || before) {
            return Ok(None);
        }
    }
    // A device AirVPN doesn't know gets the Default device's config: the address must be this device's own.
    if ipv4.is_some() && !own_address {
        return Err(Error::Fail("AirVPN sent another device's config. Try again".into()));
    }
    if older {
        return Err(older_key(d));
    }
    let device_id = Some(d.id.clone()).filter(|id| !id.is_empty());
    Ok(Some(Account {
        api_key: Some(key.into()),
        device: Some(d.name.clone()),
        device_key: d.key.clone(),
        device_id,
        own_device: own,
        key_at: chrono::Utc::now().timestamp_millis(),
        ..a
    }))
}

pub(crate) fn devices(key: &str) -> Result<Vec<DeviceInfo>> {
    let body = api("devices", key, &[])?;
    failed(&body)?;
    Ok(reply(&body)?.devices.unwrap_or_default().into_iter().filter(|d| !d.name.trim().is_empty()).collect())
}

/// A `devices` reply; a refused key fails, any other error is left in [`Devices::error`].
fn reply(body: &str) -> Result<Devices> {
    let r: Devices = http::parsed("AirVPN", || serde_json::from_str(body))?;
    if r.error.as_ref().is_some_and(|e| e.to_lowercase().contains("authoriz")) {
        failed(body)?;
    }
    Ok(r)
}

/// An API reply that is an error: a refused key needs a new one; anything else is a passing failure.
fn failed(body: &str) -> Result<()> {
    let Some(error) = serde_json::from_str::<Devices>(body).ok().and_then(|d| d.error) else { return Ok(()) };
    if error.to_lowercase().contains("authoriz") {
        return Err(Error::Auth { message: KEY_REFUSED.into(), url: Some(KEYS.into()) });
    }
    Err(Error::Fail("AirVPN couldn't answer right now. Try again later".into()))
}

pub(crate) fn parse(body: &str, server_key: &str) -> Result<Vec<Entry>> {
    let s: Status = http::parsed("AirVPN", || serde_json::from_str(body))?;
    Ok(s.servers
        .into_iter()
        // `error` refuses connections; `warning` works, with a problem it names: kept, picked after the healthy ones.
        .filter(|n| {
            (n.health == "ok" || n.health == "warning")
                && addr::server(&n.ip)
                && !n.country.trim().is_empty()
                && !n.code.trim().is_empty()
        })
        .map(|n| Entry {
            vpn: "wireguard".into(),
            hostname: format!("{}.vpn.airdns.org", n.code),
            city: Some(n.location.replace(", ", " ").replace(',', "")).filter(|c| !c.trim().is_empty()),
            country: Some(n.country),
            region: Some(n.continent),
            server_name: Some(n.name),
            wgpubkey: Some(server_key.into()),
            ips: std::iter::once(n.ip).chain(Some(n.ip3).filter(|ip| addr::server(ip))).collect(),
            load: n.load.map_or(-1, |l| l.clamp(0, 100)),
            warning: (n.health == "warning")
                .then(|| n.warning.as_deref().map(str::trim).filter(|w| !w.is_empty()).unwrap_or("Warning").into()),
            ..Entry::default()
        })
        .collect())
}
