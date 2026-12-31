//! IVPN over WireGuard. Account blob: account ID, session token, WireGuard private key and the tunnel address IVPN assigned.
//!
//! Sign-in follows the official client (github.com/ivpn/desktop-app, daemon/api): `POST https://api.ivpn.net/v4/session/new`
//! with `{username, force, wg_public_key}`. The reply carries its own `status` (200, 401 bad ID, 602 session limit,
//! 702 inactive account, 70001 captcha, 70011 2FA), `token` and `wireguard.ip_address`. One session and one key serve every host.
//! Server list: `GET /v5/servers.json`. Port 2049 and DNS = the host's in-tunnel `local_ip` (172.16.0.1) as in IVPN's WireGuard FAQ
//! and the client's DefaultDNS. `ip_address` is taken as a bare IPv4 (a mask is stripped if present). Accounts with 2FA,
//! or ones IVPN answers with a captcha, get one more question ([`Error::Challenge`]) and the same sign-in again.
//!
//! Quantum-safe: every sign-in also sends a Round-3 Kyber-1024 public key (`kem_public_key1`, with IVPN's own
//! `kem_library_version`); the reply's `wireguard.kem_cipher1` opens to a secret whose SHA-256 is the WireGuard preshared
//! key, as in IVPN's own apps. A reply without it ends the sign-in, and the new session is signed out again: IVPN's
//! servers refuse the key without its preshared key anyway, and unbraid never falls back to a plain tunnel.
//!
//! Sign-out frees the session: `POST /v4/session/delete {"session_token"}`. Limitation: IVPN has no API to list sessions,
//! so a `session/new` whose reply is lost in transit leaves an orphaned session (one of the account's device slots) that
//! only the user can remove in the IVPN client area; it cannot be reconciled here.

use super::mullvad::wg_keys;
use super::{
    AUTO, DISGUISE_OPT, Device, Field, Limit, Opt, PORT_OPT, PROTECT, Provider, ROTATE_CHOICES, ROTATE_OPT, encode,
};
use crate::error::{Challenge, Error, Result, SlotsFull};
use crate::manual::require;
use crate::model::{
    City, Country, Disguise, Link, Location, Note, Server, Vmess, Ways, WgPeer, eq_ignore_case, stable_id,
};
use crate::wg_conf::valid_wg_key;
use crate::{APP, addr, http, limits};
use base64::Engine;
use base64::alphabet::STANDARD;
use base64::engine::{DecodePaddingMode, GeneralPurpose, GeneralPurposeConfig};
use indexmap::{IndexMap, IndexSet};
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::HashSet;
use std::ops::RangeInclusive;
use std::sync::LazyLock;

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct Account {
    pub account_id: String,
    pub session_token: String,
    pub private_key: String,
    pub ip_address: String,
    /// The name IVPN gave this session, as its client area lists it, and the plan's device limit (0 = unknown).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub device: String,
    #[serde(default, skip_serializing_if = "is_default")]
    pub limit: i32,
    /// The quantum-safe preshared key; none for an account signed in before unbraid had it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub psk: Option<String>,
    /// When the key was registered (ms since 1970); 0 = before this was kept.
    #[serde(default, skip_serializing_if = "is_default")]
    pub key_at: i64,
    /// A new key saved before IVPN is told about it, so a lost reply is asked for again with the same key.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pending: Option<Pending>,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct Pending {
    pub private_key: String,
    pub public_key: String,
    pub kem_public: String,
    pub kem_private: String,
    /// IVPN took the key, but nothing usable came of it: the old key is gone there.
    #[serde(default, skip_serializing_if = "is_default")]
    pub unconfirmed: bool,
    /// Asking again was refused, or confirmed nothing either: it waits for the next time the user connects.
    #[serde(default, skip_serializing_if = "is_default")]
    pub postponed: bool,
}

fn is_default<T: Default + PartialEq>(v: &T) -> bool {
    *v == T::default()
}

#[derive(Deserialize)]
struct WgReply {
    #[serde(default)]
    ip_address: Option<String>,
    #[serde(default, rename = "kem_cipher1")]
    kem_cipher: Option<String>,
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct Plan {
    name: String,
    device_limit: i32,
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct Status {
    current_plan: String,
    available_plans: Vec<Plan>,
    limit: i32,
}

impl Status {
    /// The device limit: the 602 reply's own, else the current plan's ("IVPN Standard" is plan "Standard").
    fn device_limit(&self) -> i32 {
        if self.limit > 0 {
            return self.limit;
        }
        let plan = self.current_plan.to_lowercase();
        // The longest matching name, the first of equals.
        let named =
            self.available_plans.iter().filter(|p| !p.name.trim().is_empty() && plan.contains(&p.name.to_lowercase()));
        named.rev().max_by_key(|p| p.name.chars().count()).map_or(0, |p| p.device_limit)
    }
}

#[derive(Deserialize)]
struct SessionReply {
    #[serde(default)]
    status: Option<i64>,
    #[serde(default)]
    token: Option<String>,
    #[serde(default)]
    wireguard: Option<WgReply>,
    #[serde(default, rename = "device_name")]
    device: Option<String>,
    #[serde(default, rename = "service_status")]
    service: Option<Status>,
    #[serde(default)]
    data: Option<Status>,
    #[serde(default)]
    captcha_id: Option<String>,
    #[serde(default)]
    captcha_image: Option<String>,
}

#[derive(Deserialize, Clone, Debug, PartialEq)]
pub(crate) struct Host {
    pub(crate) hostname: String,
    pub(crate) host: String,
    pub(crate) public_key: String,
    pub(crate) local_ip: String,
    /// Its V2Ray address, for the disguise; "" when it has none.
    #[serde(default)]
    pub(crate) v2ray: String,
    /// The port it takes multi-hop tunnels on, from IVPN's other hosts.
    #[serde(default)]
    pub(crate) multihop_port: i32,
    #[serde(default)]
    pub(crate) load: f64,
    /// The company hosting it.
    #[serde(default)]
    pub(crate) isp: String,
}

#[derive(Deserialize, Clone, Debug, PartialEq)]
pub(crate) struct Gateway {
    pub(crate) gateway: String,
    pub(crate) country_code: String,
    pub(crate) country: String,
    pub(crate) city: String,
    #[serde(default)]
    pub(crate) hosts: Vec<Host>,
}

#[derive(Deserialize, Clone, Debug, Default, PartialEq)]
#[serde(default)]
pub(crate) struct Port {
    pub(crate) r#type: String,
    pub(crate) port: Option<i32>,
}

#[derive(Deserialize, Clone, Debug, Default, PartialEq)]
#[serde(default)]
pub(crate) struct Ports {
    pub(crate) wireguard: Vec<Port>,
    pub(crate) v2ray: V2ray,
}

/// IVPN's V2Ray: the VMess user id every account shares, and the WireGuard port its servers pass a tunnel on to.
#[derive(Deserialize, Clone, Debug, Default, PartialEq)]
#[serde(default)]
pub(crate) struct V2ray {
    pub(crate) id: String,
    pub(crate) wireguard: Vec<Port>,
}

#[derive(Deserialize, Clone, Debug, Default, PartialEq)]
#[serde(default)]
pub(crate) struct Blocklist {
    #[serde(rename = "Description")]
    pub(crate) name: String,
    #[serde(rename = "Normal")]
    pub(crate) normal: String,
    #[serde(rename = "Hardcore")]
    pub(crate) hardcore: String,
}

#[derive(Deserialize, Clone, Debug, Default, PartialEq)]
#[serde(default)]
pub(crate) struct AntiTracker {
    #[serde(rename = "DnsServers")]
    pub(crate) lists: Vec<Blocklist>,
}

#[derive(Deserialize, Clone, Debug, Default, PartialEq)]
#[serde(default)]
pub(crate) struct Config {
    pub(crate) ports: Ports,
    #[serde(rename = "antitracker_plus")]
    pub(crate) antitracker: AntiTracker,
}

#[derive(Deserialize, Clone, Debug, Default, PartialEq)]
#[serde(default)]
pub(crate) struct ServerList {
    pub(crate) wireguard: Vec<Gateway>,
    pub(crate) config: Config,
    /// Host names IVPN's status list marks inactive or in maintenance ([`down`]): picked only when nothing else is left.
    #[serde(skip)]
    pub(crate) down: HashSet<String>,
}

/// IVPN's status list, `/v5/servers/stats`.
#[derive(Deserialize)]
struct Stats {
    #[serde(default)]
    servers: Vec<Stat>,
}

#[derive(Deserialize)]
#[serde(default)]
struct Stat {
    is_active: bool,
    in_maintenance: bool,
    hosts: StatHosts,
}

impl Default for Stat {
    fn default() -> Self {
        Stat { is_active: true, in_maintenance: false, hosts: StatHosts::default() }
    }
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct StatHosts {
    wireguard: Option<StatHost>,
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct StatHost {
    hostname: String,
}

impl ServerList {
    /// The single UDP ports IVPN's WireGuard servers take (its list also has ranges, left out here).
    pub(crate) fn ports(&self) -> Vec<i32> {
        let udp = self.config.ports.wireguard.iter().filter(|p| eq_ignore_case(&p.r#type, "UDP"));
        udp.filter_map(|p| p.port).collect::<IndexSet<_>>().into_iter().collect()
    }

    /// Hosts for `loc`, best first (up before down, then by load): a city (gateway) if [`Location::region`] is set, else
    /// its country, else everything.
    pub(crate) fn matching(&self, loc: &Location) -> Vec<(&Gateway, &Host)> {
        let gateways = self.wireguard.iter().filter(|g| match (&loc.region, &loc.country_code, &loc.country) {
            (Some(region), ..) => g.gateway == *region,
            (None, Some(cc), _) => eq_ignore_case(&g.country_code, cc),
            (None, None, Some(country)) => g.country == *country,
            (None, None, None) => true,
        });
        let mut hosts: Vec<(&Gateway, &Host)> = gateways.flat_map(|g| g.hosts.iter().map(move |h| (g, h))).collect();
        hosts.sort_by(|(_, a), (_, b)| {
            self.down.contains(&a.hostname).cmp(&self.down.contains(&b.hostname)).then(a.load.total_cmp(&b.load))
        });
        hosts
    }

    /// The host of that name, with its gateway.
    fn host(&self, name: &str) -> Option<(&Gateway, &Host)> {
        self.wireguard.iter().flat_map(|g| g.hosts.iter().map(move |h| (g, h))).find(|(_, h)| h.hostname == name)
    }
}

const API: &str = "https://api.ivpn.net";
const PORT: i32 = 2049;
/// Automatic port: the default first, then the ones restrictive networks most often let through, of those IVPN lists. Also
/// the ports to choose from while its server list has none.
const FALLBACK: [i32; 9] = [PORT, 443, 53, 80, 123, 2050, 1194, 500, 4500];
const DNS: &str = "172.16.0.1";
// AntiTracker's block list until one is picked: OISD Big, the one IVPN's plain AntiTracker uses.
const OISD: &str = "10.0.254.2|10.0.254.3";
const LIST: &str = "list";
const HARDCORE: &str = "hardcore";
const CLIENT_AREA: &str = "https://www.ivpn.net/account/";
/// The numbers a port can have.
const PORTS: RangeInclusive<i32> = 1..=65535;
/// What IVPN's Android app sends as `kem_library_version`.
const KEM_VERSION: &str = "0.10.0";
/// The user's agreement to sign out every other device: the ID of the account it was given for.
const FORCE: &str = "force";
const CODE: &str = "confirmation";
const CAPTCHA: &str = "captcha";
const CAPTCHA_ID: &str = "captcha_id";

static ACCOUNT_ID: LazyLock<Regex> =
    LazyLock::new(|| Regex::new("^(?:i-[A-Za-z0-9]{4}-[A-Za-z0-9]{4}-[A-Za-z0-9]{4}|ivpn[A-Za-z0-9]{7,8})$").unwrap());
static UUID: LazyLock<Regex> =
    LazyLock::new(|| Regex::new("^[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}$").unwrap());
static CAPTCHA_KEY: LazyLock<Regex> = LazyLock::new(|| Regex::new("^[A-Za-z0-9_-]{1,128}$").unwrap());
/// Base64 as a MIME decoder reads it: padding optional, bits left over at the end ignored.
const B64: GeneralPurpose = GeneralPurpose::new(
    &STANDARD,
    GeneralPurposeConfig::new()
        .with_decode_padding_mode(DecodePaddingMode::Indifferent)
        .with_decode_allow_trailing_bits(true),
);

fn code_field() -> Field {
    Field { secret: false, hint: "6 digits".into(), ..Field::new(CODE, "Two-factor code") }
}

fn captcha_field() -> Field {
    Field { secret: false, ..Field::new(CAPTCHA, "Characters in the picture") }
}

/// Round-3 Kyber-1024 (not ML-KEM, which IVPN's servers don't accept), from the engine.
#[cfg(not(test))]
pub mod kyber {
    use crate::engine;
    use crate::error::{Error, Result};
    use tokio::runtime::Handle;
    use tonic::Status;

    fn failed(s: Status) -> Error {
        Error::Fail(format!("Couldn't make a quantum-safe key ({})", s.message()))
    }

    /// A new key pair: the public and the private key, in Base64. Like [`psk`], for a thread that may block.
    pub fn key_pair() -> Result<(String, String)> {
        let pair = Handle::current().block_on(async { engine::get().kyber1024_key_pair().await }).map_err(failed)?;
        Ok((pair.public_key, pair.private_key))
    }

    /// The preshared key `cipher` holds for `private`; fails on a malformed one of either.
    pub fn psk(private: &str, cipher: &str) -> Result<String> {
        Handle::current().block_on(async { engine::get().kyber1024_psk(private, cipher).await }).map_err(failed)
    }
}

/// Stands in for the engine's: only the private key "kem" opens a ciphertext, "good".
#[cfg(test)]
pub(crate) mod kyber {
    use crate::error::{Error, Result};

    pub(crate) const PSK: &str = "BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc=";

    pub(crate) fn key_pair() -> Result<(String, String)> {
        Ok(("pub".into(), "kem".into()))
    }

    pub(crate) fn psk(private: &str, cipher: &str) -> Result<String> {
        match (private, cipher) {
            ("kem", "good") => Ok(PSK.into()),
            (_, "short") => Ok("c2hvcnQ=".into()),
            _ => Err(Error::Invalid("bad".into())),
        }
    }
}

/// The preshared key in a reply's `cipher`, if it holds a usable one.
fn preshared(kem_private: &str, cipher: Option<&str>) -> Option<String> {
    kyber::psk(kem_private, cipher?).ok().filter(|k| valid_wg_key(k))
}

pub struct Ivpn;

impl Provider for Ivpn {
    fn id(&self) -> &'static str {
        "ivpn"
    }

    /// Every host in IVPN's list carries its load, and the app picks the lowest.
    fn has_load(&self) -> bool {
        true
    }

    fn name(&self) -> &'static str {
        "IVPN"
    }

    fn protection(&self) -> Option<Opt> {
        Some(Opt::new(PROTECT, "AntiTracker", "Ads and trackers"))
    }

    fn defaults(&self) -> IndexMap<String, String> {
        [(PROTECT, "off"), (LIST, OISD), (HARDCORE, "off"), (PORT_OPT, AUTO), (ROTATE_OPT, "7"), (DISGUISE_OPT, "off")]
            .into_iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect()
    }

    /// One session serves every IVPN route, so this computer is always one device.
    fn device(&self, blob: &str) -> Option<Device> {
        let a = account(blob).ok()?;
        // The status check names the session and plan as they are now; offline, as at sign-in.
        let now = http::post_json(&format!("{API}/v4/session/status"), &session_body(&a.session_token), &[])
            .ok()
            .and_then(|(_, body)| serde_json::from_str::<SessionReply>(&body).ok())
            .filter(|r| r.status == Some(200));
        let name = now.and_then(|r| r.device).unwrap_or(a.device);
        Some(Device {
            line: format!(
                "{}See all your devices in the IVPN client area",
                if name.trim().is_empty() { String::new() } else { format!("Named {name}. ") }
            ),
            url: Some(CLIENT_AREA.into()),
            used: None,
        })
    }

    /// The plan's device limit as read at sign-in; unbraid always holds one session.
    fn limit(&self, blob: &str) -> Limit {
        Limit {
            unit: "device".into(),
            per_tunnel: false,
            value: Some(account(blob).map_or(0, |a| a.limit)).filter(|n| *n > 0),
            no_fixed_cap: false,
        }
    }

    /// A tunnel made earlier stands in only if it was made for this sign-in: its key and its quantum-safe key match.
    fn trusts(&self, link: &Link, blob: &str) -> bool {
        let Link::Wg { peer, .. } = link else { return true };
        account(blob).is_ok_and(|a| {
            renewal_block(&a).is_none() && peer.private_key == a.private_key && peer.preshared_key == a.psk
        })
    }

    fn blocked(&self, blob: &str) -> Option<Error> {
        renewal_block(&account(blob).ok()?)
    }

    fn quantum_safe(&self, blob: &str) -> Option<bool> {
        Some(account(blob).is_ok_and(|a| a.psk.is_some()))
    }

    // On multi-hop AntiTracker answers at each list's usual address; the list's "multihop-ip" doesn't answer there.
    fn native_hop(&self) -> bool {
        true
    }

    /// A new WireGuard and quantum-safe key on the same session (`POST /v4/session/wg/set`, as IVPN's apps do with no
    /// tunnel up). The new key is saved before IVPN hears of it, and asked for again as it is after a lost reply: a
    /// refusal then doesn't say what became of the first request.
    fn rotate(
        &self,
        blob: &str,
        days: Option<i64>,
        now: i64,
        finish_only: bool,
        save: &mut dyn FnMut(&str) -> bool,
    ) -> Result<bool> {
        let a = account(blob)?;
        let resumed = a.pending.is_some();
        if !due(&a, days, now) || (finish_only && a.pending.as_ref().is_none_or(|p| p.postponed)) {
            return Ok(false);
        }
        let with = |pending: Option<Pending>| Account { pending, ..a.clone() };
        let mut keep = |a: &Account| encode(a).map(|blob| save(&blob));
        let p = match a.pending.clone() {
            Some(p) => p,
            None => {
                let (keys, (kem_public, kem_private)) = (wg_keys::generate(), kyber::key_pair()?);
                let p = Pending {
                    private_key: keys.private,
                    public_key: keys.public,
                    kem_public,
                    kem_private,
                    unconfirmed: false,
                    postponed: false,
                };
                if !keep(&with(Some(p.clone())))? {
                    return Ok(false);
                }
                p
            }
        };
        let body = serde_json::json!({
            "session_token": a.session_token, "public_key": p.public_key, "connected_public_key": "",
            "kem_public_key1": p.kem_public, "kem_library_version": KEM_VERSION,
        });
        let reply = http::post_json(&format!("{API}/v4/session/wg/set"), &body.to_string(), &[])?;
        // Taken by IVPN but not usable here: the second time in a row it waits for the next connect.
        let unconfirmed = Pending { unconfirmed: true, postponed: p.postponed || p.unconfirmed, ..p.clone() };
        let (left, outcome) = match rekeyed(&reply, &a, &p, now) {
            Ok(next) if keep(&next)? => return Ok(true),
            Ok(_) => (Some(unconfirmed), Ok(false)),
            Err(Unchanged::Taken(e)) => (Some(unconfirmed), Err(e)),
            Err(Unchanged::Refused { invalid_key }) => {
                let left = match (resumed, invalid_key) {
                    (true, _) => Some(Pending { postponed: true, ..p.clone() }),
                    (false, true) => None,
                    (false, false) => Some(p.clone()),
                };
                (left, Err(Error::Fail("IVPN didn't confirm the key change".into())))
            }
            // Signed out: the key waits for a sign-in or an ordinary connect, out of the health rounds.
            Err(Unchanged::Open(e @ Error::Auth { .. })) => (Some(Pending { postponed: true, ..p.clone() }), Err(e)),
            Err(Unchanged::Open(e)) => (Some(p.clone()), Err(e)),
        };
        if left.as_ref() != Some(&p) {
            keep(&with(left))?;
        }
        outcome
    }

    /// Besides the ports it lists, IVPN's WireGuard servers answer on any UDP port in these ranges (IVPN's port guide).
    fn typed_ports(&self) -> &'static [RangeInclusive<i32>] {
        &[5500..=19999, 30000..=65000]
    }

    /// A block list is saved as its two resolvers, "normal|hardcore", so a route needs no server list to use it.
    fn blocking_dns(&self, opts: &dyn Fn(&str) -> Option<String>) -> Option<String> {
        let list = opts(LIST).unwrap_or_else(|| OISD.into());
        let pick = list
            .split('|')
            .nth(if opts(HARDCORE).as_deref() == Some("on") { 1 } else { 0 })
            .filter(|ip| addr::bare(ip));
        Some(pick.unwrap_or(OISD.split('|').next().unwrap_or_default()).to_string())
    }

    /// A new key reaches every IVPN server within about a minute of the sign-in.
    fn key_setup_ms(&self) -> u64 {
        90_000
    }

    fn options(&self, _account: &str) -> Vec<Opt> {
        options(&fetch().unwrap_or_default())
    }

    fn fields(&self) -> Vec<Field> {
        vec![Field { hint: "i-XXXX-XXXX-XXXX".into(), qr: true, ..Field::new("account", "Account ID") }]
    }

    fn help(&self) -> String {
        format!(
            "Your account ID (i-XXXX-XXXX-XXXX, or ivpn plus 8 characters on older accounts): in the IVPN client area, or on any device already logged in. Signed up with an email? Log in at ivpn.net with it: the account ID is at the top of the client area, with a QR code you can scan. {APP} uses one of your devices."
        )
    }

    fn sign_in(&self, input: &IndexMap<String, String>) -> Result<String> {
        let acct: String =
            input.get("account").map_or("", String::as_str).chars().filter(|c| !c.is_whitespace()).collect();
        require!(ACCOUNT_ID.is_match(&acct), "Account ID must look like i-XXXX-XXXX-XXXX or ivpnXXXXXXXX");
        let (keys, (kem_public, kem_private)) = (wg_keys::generate(), kyber::key_pair()?);
        let body = new_session(&acct, &keys.public, &kem_public, input);
        let reply = http::post_json(&format!("{API}/v4/session/new"), &encode(&body)?, &[])?;
        let signed = session(reply.clone(), &acct, (&keys.private, &kem_private), forced(&acct, input));
        match (signed, opened(&reply)) {
            // The session this sign-in just took is of no use without an address and a quantum-safe key: its slot is
            // given back.
            (Err(Error::Fail(why)), Some(token)) if !close(&token) => Err(Error::DeviceLeft(format!(
                "{why}. The device this sign-in took is still in use: remove it in the IVPN client area first"
            ))),
            (signed, _) => signed,
        }
    }

    fn sign_out(&self, blob: &str) -> bool {
        account(blob).is_ok_and(|a| close(&a.session_token))
    }

    fn device_name(&self, blob: &str) -> Option<String> {
        account(blob).ok().map(|a| a.device).filter(|n| !n.trim().is_empty())
    }

    fn other_device(&self, old: &str, current: &str) -> bool {
        matches!((account(old), account(current)), (Ok(o), Ok(c)) if !o.session_token.trim().is_empty() && o.session_token != c.session_token)
    }

    /// IVPN's session status answers 601 (session not found) once the session was logged out elsewhere.
    fn revoked(&self, blob: &str) -> bool {
        account(blob)
            .and_then(|a| http::post_json(&format!("{API}/v4/session/status"), &session_body(&a.session_token), &[]))
            .is_ok_and(|reply| session_gone(&reply))
    }

    fn countries(&self, _account: &str) -> Result<Vec<Country>> {
        Ok(countries(&fetch()?))
    }

    // A pinned server is looked up in the current list (its address and key may have changed); the saved one only offline.
    fn connect(&self, loc: &Location, blob: &str) -> Result<Link> {
        let a = account(blob)?;
        if let Some(e) = renewal_block(&a) {
            return Err(e);
        }
        let list = match &loc.pinned {
            None => Some(with_status()?),
            Some(pin) => match fetch().ok() {
                // Left out of one list, it is read once more: a glitch would block the pin for the rest of the
                // connection. Only a second list without it says it is gone, so a second read that fails is the error.
                Some(l) if l.host(&pin.host).is_none() => Some(fetch()?),
                l => l,
            },
        };
        link(list.as_ref(), loc, &a)
    }

    fn servers(&self, loc: &Location, _account: &str, limit: usize) -> Result<Vec<Server>> {
        Ok(listed(&with_status()?, loc, limit))
    }
}

/// `loc`'s servers best first, each with its note: out of service, and the hosting company.
pub(crate) fn listed(l: &ServerList, loc: &Location, limit: usize) -> Vec<Server> {
    let noted = |(g, h): (&Gateway, &Host)| {
        let problem = l.down.contains(&h.hostname);
        let isp: String = h.isp.trim().chars().take(40).collect();
        let text = problem.then_some("Out of service").into_iter().chain(Some(isp.as_str()).filter(|i| !i.is_empty()));
        Server { note: Note { text: text.collect::<Vec<_>>().join(" · "), problem }, ..server(g, h) }
    };
    l.matching(loc).into_iter().take(limit).map(noted).collect()
}

/// Gives a session back; false when IVPN couldn't be asked or didn't.
fn close(token: &str) -> bool {
    http::post_json(&format!("{API}/v4/session/delete"), &session_body(token), &[])
        .is_ok_and(|(code, _)| (200..=299).contains(&code))
}

/// The session a sign-in's reply opened, whatever else it says.
fn opened((code, body): &(u16, String)) -> Option<String> {
    let r = serde_json::from_str::<SessionReply>(body).ok()?;
    r.token.filter(|_| r.status.unwrap_or(*code as i64) == 200)
}

fn session_body(token: &str) -> String {
    serde_json::json!({ "session_token": token }).to_string()
}

pub(crate) fn options(l: &ServerList) -> Vec<Opt> {
    let lists: Vec<(String, String)> =
        l.config.antitracker.lists.iter().map(|b| (format!("{}|{}", b.normal, b.hardcore), b.name.clone())).collect();
    let mut ports = Some(l.ports()).filter(|p| !p.is_empty()).unwrap_or_else(|| FALLBACK.into());
    ports.sort();
    let ports = std::iter::once((AUTO.to_string(), "Automatic".to_string()))
        .chain(ports.into_iter().map(|p| (p.to_string(), format!("UDP {p}"))))
        .collect();
    let mut all = vec![
        Opt { choices: lists, ..Opt::new(LIST, "Block list", "What AntiTracker blocks, from IVPN's own lists") },
        Opt {
            advanced: true,
            ..Opt::new(HARDCORE, "Hardcore mode", "Also blocks Google and Facebook, and sites that need them")
        },
        Opt {
            choices: ROTATE_CHOICES.map(|(k, v)| (k.into(), v.into())).into(),
            advanced: true,
            ..Opt::new(
                ROTATE_OPT,
                "New key",
                &format!("How often {APP} gives this computer a new WireGuard and quantum-safe key, when it connects"),
            )
        },
        Opt {
            choices: [("off", "Off"), ("v2ray", "V2Ray")].map(|(k, v)| (k.into(), v.into())).into(),
            advanced: true,
            ..Opt::new(
                DISGUISE_OPT,
                "Disguise",
                "V2Ray wraps the tunnel so it looks like ordinary web traffic, for networks that block VPNs. A little slower",
            )
        },
        Opt {
            choices: ports,
            advanced: true,
            ..Opt::new(PORT_OPT, "Port", "Automatic tries 2049 first, then other ports when a network blocks it")
        },
    ];
    // Disguise stays even when the list names no V2Ray or can't be read: its blocked routes say to turn it off here.
    all.retain(|o| o.key != LIST || !o.choices.is_empty());
    all
}

/// Whether the account `blob` has a key change that isn't finished yet.
pub fn key_pending(blob: &str) -> bool {
    account(blob).is_ok_and(|a| a.pending.is_some())
}

/// Whether `a` needs a key change: an unfinished one, no quantum-safe key yet, or a key `days` old (none: never by age).
pub(crate) fn due(a: &Account, days: Option<i64>, now: i64) -> bool {
    a.pending.is_some() || a.psk.is_none() || days.is_some_and(|d| now - a.key_at >= d * 86_400_000)
}

/// Why no tunnel of `a` can work: IVPN took its new key, and nothing usable came of it.
fn renewal_block(a: &Account) -> Option<Error> {
    a.pending.as_ref().filter(|p| p.unconfirmed).map(|_| Error::Auth {
        message: "IVPN couldn't confirm this computer's WireGuard key. Sign in to IVPN again".into(),
        url: None,
    })
}

/// A key change that gave no key to use.
#[derive(Debug)]
pub(crate) enum Unchanged {
    /// IVPN refused it; `invalid_key`: for the key itself, so it surely wasn't taken.
    Refused { invalid_key: bool },
    /// IVPN took the key, but the rest of its reply can't be used.
    Taken(Error),
    /// Nothing says whether IVPN took it.
    Open(Error),
}

/// `a` with the new key `p`, from IVPN's reply to it.
pub(crate) fn rekeyed(
    (code, body): &(u16, String),
    a: &Account,
    p: &Pending,
    now: i64,
) -> std::result::Result<Account, Unchanged> {
    const BUSY: [i64; 2] = [408, 429];
    let refused = |c: i64| (400..500).contains(&c) && c != 401 && !BUSY.contains(&c);
    let signed_out = |c: i64| c == 401 || c == 601;
    let left =
        || Unchanged::Open(Error::Auth { message: "IVPN signed this computer out. Sign in again".into(), url: None });
    let again = || Unchanged::Open(Error::Fail("IVPN didn't answer the key change. It is tried again".into()));
    let http = i64::from(*code);
    if signed_out(http) {
        return Err(left());
    }
    // The status before the rest: a malformed address or key mustn't hide that IVPN took the change.
    let said = http::parsed("IVPN", || serde_json::from_str::<Value>(body)).map_err(Unchanged::Open).and_then(|v| {
        let status = match v.get("status") {
            None | Some(Value::Null) => None,
            Some(s) => Some(s.as_i64().ok_or_else(again)?),
        };
        if v.is_object() { Ok((v, status)) } else { Err(again()) }
    });
    let (v, status) = match said {
        // Refused, by the code alone: a reply that can't be read doesn't say it was for the key.
        Err(_) if refused(http) => return Err(Unchanged::Refused { invalid_key: false }),
        said => said?,
    };
    if status.is_some_and(signed_out) {
        return Err(left());
    }
    let server_failed = (400..500).contains(&http) && status.is_some_and(|s| (500..600).contains(&s));
    if BUSY.contains(&http) || status.is_some_and(|s| BUSY.contains(&s)) || server_failed {
        return Err(again());
    }
    if refused(http) || (http == 200 && status.is_some_and(refused)) {
        let invalid_key = match status {
            None => http == 422,
            Some(s) => s == 422 && [200, 400, 422].contains(&http),
        };
        return Err(Unchanged::Refused { invalid_key });
    }
    if http != 200 || status.is_some_and(|s| s != 200) {
        return Err(again());
    }
    let useless = |e: Error| if status == Some(200) { Unchanged::Taken(e) } else { Unchanged::Open(e) };
    let psk = preshared(&p.kem_private, v.get("kem_cipher1").and_then(Value::as_str)).ok_or_else(|| {
        useless(Error::Fail("IVPN didn't send a quantum-safe key for the new key. Sign in to IVPN again".into()))
    })?;
    let ip_address = match v.get("ip_address") {
        None | Some(Value::Null) => a.ip_address.clone(),
        Some(ip) => ip.as_str().and_then(addr::assigned).ok_or_else(|| useless(addr::unexpected("IVPN")))?.to_string(),
    };
    Ok(Account {
        private_key: p.private_key.clone(),
        psk: Some(psk),
        ip_address,
        key_at: now,
        pending: None,
        ..a.clone()
    })
}

/// Whether the user agreed to sign out every other device of `acct`: the agreement holds its ID, so another account
/// typed or scanned since never inherits it.
fn forced(acct: &str, input: &IndexMap<String, String>) -> bool {
    !acct.is_empty() && input.get(FORCE).is_some_and(|agreed| agreed == acct)
}

/// The sign-in request. With `force`, only after the user agreed, IVPN signs out every other device on the account
/// ([`SlotsFull`]).
pub(crate) fn new_session(
    acct: &str,
    public_key: &str,
    kem_public: &str,
    input: &IndexMap<String, String>,
) -> IndexMap<&'static str, Value> {
    let mut body: IndexMap<&str, Value> = IndexMap::from([
        ("username", acct.into()),
        ("force", forced(acct, input).into()),
        ("wg_public_key", public_key.into()),
        ("kem_public_key1", kem_public.into()),
        ("kem_library_version", KEM_VERSION.into()),
    ]);
    // The answers to an earlier reply's two-factor or captcha question.
    for k in [CODE, CAPTCHA, CAPTCHA_ID] {
        let answer: String = input.get(k).map_or("", String::as_str).chars().filter(|c| !c.is_whitespace()).collect();
        if !answer.is_empty() {
            body.insert(k, answer.into());
        }
    }
    body
}

pub(crate) fn session_gone((code, body): &(u16, String)) -> bool {
    let status = serde_json::from_str::<SessionReply>(body).ok().and_then(|r| r.status).unwrap_or(*code as i64);
    status == 601 || status == 401
}

/// The account `(code, body)` signed `account` in to, with the private keys (WireGuard's, Kyber's) whose public ones were
/// sent. `force`: every other device was to be signed out for it.
pub(crate) fn session(
    (code, body): (u16, String),
    account: &str,
    (private_key, kem_private): (&str, &str),
    force: bool,
) -> Result<String> {
    let o: SessionReply = http::parsed("IVPN", || serde_json::from_str(&body))?;
    let auth = |message: String, url: Option<&str>| Error::Auth { message, url: url.map(String::from) };
    let challenge = |message: &str, field: Field, image: Option<Vec<u8>>, keep: IndexMap<String, String>| {
        Error::Challenge(Box::new(Challenge { message: message.into(), field, image, keep }))
    };
    match o.status.unwrap_or(code as i64) {
        200 => {}
        401 => return Err(auth("IVPN doesn't recognise that account ID".into(), None)),
        602 => {
            let limit = o.data.as_ref().map(Status::device_limit).filter(|n| *n > 0);
            if force {
                return Err(auth(limits::full("IVPN", limit, "device"), Some(CLIENT_AREA)));
            }
            // IVPN's own apps offer the same: "force login to logout of all other devices".
            return Err(Error::SlotsFull(Box::new(SlotsFull {
                message: format!("All {}IVPN devices are in use.", limit.map(|n| format!("{n} ")).unwrap_or_default()),
                url: CLIENT_AREA.into(),
                confirm: "IVPN signs out every other device on this account, including the IVPN app on this computer, on your phones and on other computers. They stay off until someone signs in on them again. Then this computer signs in and takes a free slot.".into(),
                retry: IndexMap::from([(FORCE.to_string(), account.to_string())]),
            })));
        }
        702 => return Err(auth("This IVPN account isn't active. Renew it first.".into(), None)),
        status @ (70001 | 70002) => {
            let Some(id) = o.captcha_id.filter(|id| CAPTCHA_KEY.is_match(id)) else {
                return Err(auth(
                    "IVPN is asking for a captcha. Log in once on ivpn.net or in the IVPN app, then try again.".into(),
                    None,
                ));
            };
            let image = o.captcha_image.unwrap_or_default();
            let b64: String = image
                .split_once("base64,")
                .map_or(image.as_str(), |(_, b)| b)
                .chars()
                .take_while(|c| *c != '=')
                .filter(|c| c.is_ascii_alphanumeric() || *c == '+' || *c == '/')
                .collect();
            let message = if status == 70001 {
                "IVPN wants to check you're a person. Type the characters in the picture."
            } else {
                "That didn't match. Try this picture."
            };
            return Err(challenge(
                message,
                captcha_field(),
                B64.decode(b64).ok(),
                IndexMap::from([(CAPTCHA_ID.to_string(), id)]),
            ));
        }
        70011 => {
            return Err(challenge(
                "Two-factor authentication is on for this account. Enter the code from your authenticator app.",
                code_field(),
                None,
                IndexMap::new(),
            ));
        }
        70012 => {
            return Err(challenge(
                "That code didn't work. Enter the current one.",
                code_field(),
                None,
                IndexMap::new(),
            ));
        }
        status => return Err(Error::Status { code: u16::try_from(status).unwrap_or(u16::MAX) }),
    }
    let token = o.token.ok_or_else(|| Error::Fail("IVPN didn't return a session. Try again later".into()))?;
    let (ip, cipher) = o.wireguard.map(|w| (w.ip_address, w.kem_cipher)).unwrap_or_default();
    let ip = ip.ok_or_else(|| Error::Fail("IVPN didn't assign a WireGuard address. Try again later".into()))?;
    let ip = addr::assigned(&ip).ok_or_else(|| addr::unexpected("IVPN"))?;
    let psk = preshared(kem_private, cipher.as_deref()).ok_or_else(|| {
        Error::Fail(format!("IVPN didn't send a quantum-safe key, so {APP} didn't finish signing in. Try again later"))
    })?;
    encode(&Account {
        account_id: account.into(),
        session_token: token,
        private_key: private_key.into(),
        ip_address: ip.into(),
        device: o.device.unwrap_or_default().chars().take(64).collect(),
        limit: o.service.as_ref().map_or(0, Status::device_limit),
        psk: Some(psk),
        key_at: chrono::Utc::now().timestamp_millis(),
        pending: None,
    })
}

pub fn account(blob: &str) -> Result<Account> {
    http::parsed("IVPN", || serde_json::from_str(blob))
}

fn fetch() -> Result<ServerList> {
    parse(&http::get(&format!("{API}/v5/servers.json"), &[])?)
}

/// The list, with the hosts that are down; none is when IVPN's status list can't be read.
fn with_status() -> Result<ServerList> {
    let down = |body: String| down(&body).ok();
    let l = fetch()?;
    Ok(ServerList {
        down: http::get(&format!("{API}/v5/servers/stats"), &[]).ok().and_then(down).unwrap_or_default(),
        ..l
    })
}

/// The WireGuard hosts a status list marks inactive or in maintenance.
pub(crate) fn down(body: &str) -> Result<HashSet<String>> {
    let s: Stats = http::parsed("IVPN", || serde_json::from_str(body))?;
    let out = s.servers.into_iter().filter(|x| !x.is_active || x.in_maintenance).filter_map(|x| x.hosts.wireguard);
    Ok(out.map(|h| h.hostname).filter(|h| !h.trim().is_empty()).collect())
}

/// The list, without hosts at an address no server can have or with a key that can't be used.
pub(crate) fn parse(body: &str) -> Result<ServerList> {
    let mut l: ServerList = http::parsed("IVPN", || serde_json::from_str(body))?;
    for g in &mut l.wireguard {
        g.hosts.retain(|h| addr::server(&h.host) && valid_wg_key(&h.public_key));
    }
    Ok(l)
}

pub(crate) fn countries(l: &ServerList) -> Vec<Country> {
    let mut by_code: IndexMap<&str, Vec<&Gateway>> = IndexMap::new();
    for g in l.wireguard.iter().filter(|g| !g.hosts.is_empty()) {
        by_code.entry(g.country_code.as_str()).or_default().push(g);
    }
    let mut groups: Vec<Vec<&Gateway>> = by_code.into_values().collect();
    groups.sort_by(|a, b| a[0].country.cmp(&b[0].country));
    groups
        .into_iter()
        .map(|mut gs| {
            gs.sort_by(|a, b| a.city.cmp(&b.city));
            let first = gs[0];
            Country {
                id: stable_id(&first.country_code),
                name: first.country.clone(),
                code: first.country_code.to_uppercase(),
                server_count: gs.iter().map(|g| g.hosts.len() as i32).sum(),
                cities: gs
                    .iter()
                    .map(|g| City { id: stable_id(&g.gateway), name: g.city.clone(), key: Some(g.gateway.clone()) })
                    .collect(),
            }
        })
        .collect()
}

pub(crate) fn link(l: Option<&ServerList>, loc: &Location, a: &Account) -> Result<Link> {
    let (sv, dns, ways) = match (l, &loc.pinned) {
        (None, Some(p)) => (p.clone(), DNS.to_string(), Ways::default()),
        // A list is always read when nothing is pinned.
        (None, None) => return Err(Error::State(String::new())),
        (Some(l), pinned) => {
            let (g, h) = match pinned {
                Some(p) => l.host(&p.host).ok_or_else(|| Error::NoLongerOffered(p.name.clone()))?,
                None => l
                    .matching(loc)
                    .into_iter()
                    .next()
                    .ok_or_else(|| Error::Io(format!("No IVPN server for {}", loc.label())))?,
            };
            let ways = Ways {
                disguise: disguise(l, h),
                hop_port: Some(h.multihop_port).filter(|p| PORTS.contains(p)),
                ..Ways::default()
            };
            (server(g, h), h.local_ip.split('/').next().unwrap_or_default().to_string(), ways)
        }
    };
    let ports = l
        .map(|l| l.ports())
        .map(|listed| FALLBACK.into_iter().filter(|p| listed.contains(p)).collect())
        .unwrap_or_default();
    addr::usable(&sv)?;
    let address = format!("{}/32", a.ip_address.split('/').next().unwrap_or_default());
    let peer = WgPeer {
        dns: vec![dns],
        preshared_key: a.psk.clone(),
        ..WgPeer::new(
            &sv.name,
            &a.private_key,
            vec![address],
            &sv.public_key,
            &format!("{}:{PORT}", sv.ip),
            vec!["0.0.0.0/0".into()],
        )
    };
    Ok(Link::Wg { server: sv, peer, ports, entries: vec![], port_entry: Default::default(), ways })
}

/// How `h` takes a disguised tunnel: its V2Ray address on TCP 80 with the list's user id, to the list's WireGuard port.
/// None unless the list gives all of it.
pub(crate) fn disguise(l: &ServerList, h: &Host) -> Option<Disguise> {
    let v = &l.config.ports.v2ray;
    let (server, uuid) = (h.v2ray.trim(), v.id.trim());
    let wg_port = v.wireguard.iter().filter_map(|p| p.port).find(|p| PORTS.contains(p))?;
    let usable = addr::server(server) && UUID.is_match(uuid);
    usable.then(|| Disguise { vmess: Vmess { server: server.into(), port: 80, uuid: uuid.into() }, wg_port })
}

fn server(g: &Gateway, h: &Host) -> Server {
    Server {
        name: h.hostname.clone(),
        host: h.hostname.clone(),
        ip: h.host.clone(),
        public_key: h.public_key.clone(),
        load: h.load.round() as i32,
        city: g.city.clone(),
        country: g.country_code.clone(),
        ..Server::default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::compiler::tests::pairs;
    use crate::http::fake;
    use crate::link_picker::{Picked, cache_key, pick, ported};
    use crate::model::{Route, Setup};
    use crate::providers::tests::{by_code, fixture, input, peer, pinned_to};
    use crate::providers::{is_io, takes_port};
    use kyber::PSK;
    use std::cell::{Cell, RefCell};
    use std::collections::HashSet;
    use std::rc::Rc;

    fn list() -> ServerList {
        parse(&fixture("providers/ivpn_servers.json")).unwrap()
    }

    fn acct() -> Account {
        Account {
            account_id: "i-ABCD-EFGH-IJKL".into(),
            session_token: "session".into(),
            private_key: "cHJpdmF0ZS1wcml2YXRlLXByaXZhdGUtcHJpdmF0ZTE=".into(),
            ip_address: "172.16.34.56".into(),
            device: String::new(),
            limit: 0,
            psk: None,
            key_at: 0,
            pending: None,
        }
    }

    /// [`acct`] with its quantum-safe key, given at `key_at`.
    fn keyed(key_at: i64) -> Account {
        Account { psk: Some(PSK.into()), key_at, ..acct() }
    }

    fn pending() -> Pending {
        Pending {
            private_key: "bmV3LXByaXZhdGUtbmV3LXByaXZhdGUtbmV3LXByaXY=".into(),
            public_key: "newpub".into(),
            kem_public: "kpub".into(),
            kem_private: "kem".into(),
            unconfirmed: false,
            postponed: false,
        }
    }

    fn blob(a: &Account) -> String {
        encode(a).unwrap()
    }

    /// A sign-in's reply as [`session`] reads it, for account "a" with the private keys "p" and "kem".
    fn replied(code: u16, body: &str, force: bool) -> Result<String> {
        session((code, body.into()), "a", ("p", "kem"), force)
    }

    /// Runs `f` with IVPN answering every key change with `code` and `body`.
    fn rekeying<T>(code: u16, body: &str, f: impl FnOnce() -> T) -> T {
        let body = body.to_string();
        let answer = move |_: &str, url: &str, sent: &str| {
            assert_eq!("https://api.ivpn.net/v4/session/wg/set", url);
            let sent: Value = serde_json::from_str(sent).unwrap();
            assert_eq!(
                ("session", "pub", "0.10.0"),
                (text(&sent, "session_token"), text(&sent, "kem_public_key1"), text(&sent, "kem_library_version"))
            );
            assert!(!text(&sent, "public_key").is_empty() && text(&sent, "connected_public_key").is_empty());
            (code, body.clone())
        };
        fake::served(answer, f)
    }

    fn text<'a>(v: &'a Value, key: &str) -> &'a str {
        v[key].as_str().unwrap()
    }

    const DAY: i64 = 86_400_000;
    const NOW: i64 = 18 * DAY;
    /// IVPN takes the key and sends its quantum-safe key and a new address.
    const TAKEN: &str = r#"{"status":200,"ip_address":"172.16.9.9","kem_cipher1":"good"}"#;

    /// A key change of `store`'s account, saved back into it.
    fn rotate(store: &mut String, now: i64, finish_only: bool) -> Result<bool> {
        let before = store.clone();
        Ivpn.rotate(&before, Some(7), now, finish_only, &mut |b| {
            *store = b.into();
            true
        })
    }

    fn ports(l: &Link) -> &[i32] {
        match l {
            Link::Wg { ports, .. } => ports,
            _ => panic!("not WireGuard"),
        }
    }

    #[test]
    fn countries_are_grouped_and_keyed() {
        let list = list();
        let cs = countries(&list);
        assert_eq!(
            vec!["Argentina", "Netherlands", "Sweden", "United States"],
            cs.iter().map(|c| c.name.as_str()).collect::<Vec<_>>()
        );
        assert_eq!(vec!["AR", "NL", "SE", "US"], cs.iter().map(|c| c.code.as_str()).collect::<Vec<_>>());
        assert_eq!(cs.len(), cs.iter().map(|c| c.id).collect::<HashSet<_>>().len());
        let us = cs.iter().find(|c| c.code == "US").unwrap();
        assert!(us.cities.len() > 5);
        assert!(us.cities.iter().all(|c| c.key.as_deref().unwrap().ends_with(".wg.ivpn.net")));
        let names: Vec<&str> = us.cities.iter().map(|c| c.name.as_str()).collect();
        let mut sorted = names.clone();
        sorted.sort();
        assert_eq!(sorted, names);
        assert_eq!(us.cities.len(), us.cities.iter().map(|c| c.key.clone()).collect::<HashSet<_>>().len());
        assert_eq!(
            list.wireguard.iter().filter(|g| g.country_code == "US").map(|g| g.hosts.len() as i32).sum::<i32>(),
            us.server_count
        );
    }

    #[test]
    fn host_keys_are_wire_guard_keys() {
        let list = list();
        let hosts: Vec<&Host> = list.wireguard.iter().flat_map(|g| &g.hosts).collect();
        assert!(!hosts.is_empty());
        assert!(hosts.iter().all(|h| h.public_key.len() == 44 && crate::wg_conf::valid_wg_key(&h.public_key)));
    }

    /// Hosts IVPN's status list marks inactive or in maintenance are picked last, and only when nothing else is left.
    #[test]
    fn down_hosts_are_picked_last() {
        let status = r#"{"servers":[
            {"gateway":"a","is_active":false,"in_maintenance":false,"hosts":{"wireguard":{"hostname":"x1.wg.ivpn.net"}}},
            {"gateway":"b","is_active":true,"in_maintenance":true,"hosts":{"wireguard":{"hostname":"x2.wg.ivpn.net"}}},
            {"gateway":"c","is_active":true,"in_maintenance":false,"hosts":{"wireguard":{"hostname":"x3.wg.ivpn.net"}}},
            {"gateway":"d","is_active":false,"hosts":{}}],"config":{}}"#;
        let marked = HashSet::from(["x1.wg.ivpn.net".to_string(), "x2.wg.ivpn.net".to_string()]);
        assert_eq!(marked, down(status).unwrap().into_iter().collect::<HashSet<_>>());

        let list = list();
        let mut nl: Vec<&Host> =
            list.wireguard.iter().filter(|g| g.country_code == "NL").flat_map(|g| &g.hosts).collect();
        nl.sort_by(|a, b| a.load.total_cmp(&b.load));
        assert!(nl.len() > 1 && !nl[0].isp.is_empty());
        let loc = by_code("ivpn", "NL");
        let with =
            |hosts: &[&Host]| ServerList { down: hosts.iter().map(|h| h.hostname.clone()).collect(), ..list.clone() };
        let picked = |hosts: &[&Host]| link(Some(&with(hosts)), &loc, &acct()).unwrap().server().host.clone();
        assert_eq!(nl[1].hostname, picked(&nl[..1]));
        assert_eq!(nl[0].hostname, picked(&nl));
        // The server list says so, with the hosting company, and lists it last; a saved server never keeps the note.
        let listed = listed(&with(&nl[..1]), &loc, 20);
        let (first, last) = (&listed[0], &listed[listed.len() - 1]);
        assert_eq!(nl[0].hostname, last.host);
        assert_eq!(
            (format!("Out of service · {}", nl[0].isp).as_str(), true),
            (last.note.text.as_str(), last.note.problem)
        );
        assert_eq!((nl[1].isp.as_str(), false), (first.note.text.as_str(), first.note.problem));
        let saved: Server = serde_json::from_str(&serde_json::to_string(last).unwrap()).unwrap();
        assert_eq!(("", false), (saved.note.text.as_str(), saved.note.problem));
        assert_eq!(*last, saved);
    }

    /// A tunnel address that isn't one is refused, not saved for every config to fail on.
    #[test]
    fn a_malformed_tunnel_address_is_refused() {
        let reply = r#"{"status":200,"token":"tok","service_status":{"is_active":true},"wireguard":{"status":200,"ip_address":"172.16.1"}}"#;
        let e = replied(200, reply, false).unwrap_err();
        assert!(matches!(e, Error::Fail(_)) && e.to_string().starts_with("Unexpected reply"), "{e}");
    }

    #[test]
    fn country_link_picks_the_least_loaded_host() {
        let (list, acct) = (list(), acct());
        let l = link(Some(&list), &by_code("ivpn", "NL"), &acct).unwrap();
        let best = list
            .wireguard
            .iter()
            .filter(|g| g.country_code == "NL")
            .flat_map(|g| &g.hosts)
            .min_by(|a, b| a.load.total_cmp(&b.load))
            .unwrap();
        assert_eq!(best.hostname, l.server().host);
        let p = peer(&l);
        assert_eq!(best.public_key, p.public_key);
        assert_eq!(format!("{}:2049", best.host), p.endpoint);
        assert_eq!(vec!["172.16.34.56/32"], p.address);
        assert_eq!(vec!["172.16.0.1"], p.dns);
        assert_eq!(vec!["0.0.0.0/0"], p.allowed_ips);
        assert_eq!(acct.private_key, p.private_key);
        assert_eq!("Amsterdam", l.server().city);
    }

    /// Automatic tries 2049, then the ports restrictive networks let through, all from IVPN's own list; offline only the default.
    #[test]
    fn links_carry_the_fallback_ports_ivpn_lists() {
        let (list, acct) = (list(), acct());
        let l = link(Some(&list), &by_code("ivpn", "NL"), &acct).unwrap();
        assert_eq!(&[2049, 443, 53, 80, 123, 2050, 1194, 500, 4500], ports(&l));
        assert!(ports(&l).iter().all(|p| list.ports().contains(p)));
        assert!(ports(&link(None, &pinned_to("ivpn", l.server().clone()), &acct).unwrap()).is_empty());
        let port = |kind: &str, port: i32| Port { r#type: kind.into(), port: Some(port) };
        let few = ServerList {
            config: Config {
                ports: Ports {
                    wireguard: vec![port("UDP", 53), port("TCP", 443), port("UDP", 2049)],
                    ..Ports::default()
                },
                ..Config::default()
            },
            ..list
        };
        assert_eq!(&[2049, 53], ports(&link(Some(&few), &by_code("ivpn", "NL"), &acct).unwrap()));
    }

    /// Every host of a country can be picked by hand (the US has more than twenty).
    #[test]
    fn every_server_of_a_country_is_listed() {
        let list = list();
        let us: usize = list.wireguard.iter().filter(|g| g.country_code == "US").map(|g| g.hosts.len()).sum();
        assert_eq!(us, list.matching(&by_code("ivpn", "US")).len());
    }

    /// AntiTracker's lists come from IVPN's list, saved as both resolvers; Hardcore picks the second; nonsense falls back.
    #[test]
    fn anti_tracker_lists_and_hardcore() {
        fn dns(o: &[(&str, &str)]) -> String {
            Ivpn.blocking_dns(&|k: &str| {
                o.iter()
                    .find(|(key, _)| *key == k)
                    .map(|(_, v)| v.to_string())
                    .or_else(|| Ivpn.defaults().get(k).cloned())
            })
            .unwrap()
        }
        let opts = options(&list());
        let lists = opts.iter().find(|o| o.key == "list").unwrap();
        assert_eq!(10, lists.choices.len());
        let pro = lists.choices.iter().find(|(_, name)| name == "Hagezi Pro").unwrap().0.as_str();
        assert_eq!("10.0.254.10|10.0.254.11", pro);
        assert_eq!("10.0.254.2", dns(&[]));
        assert_eq!("10.0.254.3", dns(&[("hardcore", "on")]));
        assert_eq!("10.0.254.10", dns(&[("list", pro)]));
        assert_eq!("10.0.254.11", dns(&[("list", pro), ("hardcore", "on")]));
        assert_eq!("10.0.254.2", dns(&[("list", "1.2.3.4/0|x"), ("hardcore", "on")]));
    }

    #[test]
    fn city_link_stays_in_that_gateway() {
        let l = link(
            Some(&list()),
            &Location { region: Some("us-ny.wg.ivpn.net".into()), ..by_code("ivpn", "US") },
            &acct(),
        )
        .unwrap();
        assert_eq!("New York, NY", l.server().city);
        assert!(l.server().host.starts_with("us-ny"));
    }

    /// Only IVPN's own "session not found" (or a refused login) counts as removed; anything unclear doesn't.
    #[test]
    fn a_session_logged_out_elsewhere_is_seen() {
        assert!(session_gone(&(200, r#"{"status":601,"message":"Session not found"}"#.into())));
        assert!(session_gone(&(401, "not json".into())));
        assert!(!session_gone(&(200, r#"{"status":200}"#.into())));
        assert!(!session_gone(&(500, "<html>".into())));
        assert!(!session_gone(&(429, r#"{"status":429}"#.into())));
    }

    #[test]
    fn pinned_server_needs_no_list() {
        let sv = link(Some(&list()), &by_code("ivpn", "SE"), &acct()).unwrap().server().clone();
        assert_eq!(&sv, link(None, &pinned_to("ivpn", sv.clone()), &acct()).unwrap().server());
    }

    /// With the list readable, a pinned server takes its current address and key; gone from the list, it is final.
    #[test]
    fn pinned_server_is_refreshed_from_the_list() {
        let list = list();
        let sv = link(Some(&list), &by_code("ivpn", "SE"), &acct()).unwrap().server().clone();
        let stale = Server { ip: "203.0.113.9".into(), public_key: format!("{}=", "x".repeat(43)), ..sv.clone() };
        let l = link(Some(&list), &pinned_to("ivpn", stale), &acct()).unwrap();
        assert_eq!(sv.ip, l.server().ip);
        assert_eq!(sv.public_key, peer(&l).public_key);
        assert_eq!(sv.host, l.server().host);
        let gone = Server { host: "gone.wg.ivpn.net".into(), ..sv };
        assert!(matches!(link(Some(&list), &pinned_to("ivpn", gone), &acct()), Err(Error::NoLongerOffered(_))));
    }

    #[test]
    fn unknown_country_fails() {
        assert!(link(Some(&list()), &by_code("ivpn", "ZZ"), &acct()).is_err_and(|e| is_io(&e)));
    }

    #[test]
    fn session_replies() {
        let ok = r#"{"status":200,"token":"tok","vpn_username":"u","vpn_password":"p","service_status":{"is_active":true},"wireguard":{"status":200,"message":"Success","ip_address":"172.16.1.2","kem_cipher1":"good"}}"#;
        let a = account(&replied(200, ok, false).unwrap()).unwrap();
        let expected = Account {
            account_id: "a".into(),
            session_token: "tok".into(),
            private_key: "p".into(),
            ip_address: "172.16.1.2".into(),
            ..keyed(a.key_at)
        };
        assert_eq!(expected, a);
        assert!(a.key_at > 0);
        // The device name and the plan's limit, for the IVPN page.
        let named = r#"{"status":200,"token":"tok","device_name":"Brave Owl","service_status":{"current_plan":"IVPN Standard","available_plans":[{"name":"Pro","device_limit":10},{"name":"Standard","device_limit":5}]},"wireguard":{"ip_address":"172.16.1.2","kem_cipher1":"good"}}"#;
        let a = account(&replied(200, named, false).unwrap()).unwrap();
        assert_eq!(("Brave Owl", 5), (a.device.as_str(), a.limit));
        for body in [
            r#"{"status":401,"message":"The provided Account ID is not valid"}"#,
            r#"{"status":702,"message":"inactive"}"#,
            r#"{"status":70001}"#,
        ] {
            assert!(matches!(replied(400, body, false), Err(Error::Auth { .. })), "{body}");
        }
        // Two-factor and captcha are one more question, then the same sign-in again.
        for status in [70011, 70012] {
            match replied(400, &format!(r#"{{"status":{status}}}"#), false) {
                Err(Error::Challenge(c)) => {
                    assert!(c.field.key == "confirmation" && c.image.is_none() && c.keep.is_empty());
                }
                other => panic!("{other:?}"),
            }
        }
        let png = [0x89, 80, 78, 71];
        let captcha = format!(
            r#"{{"status":70002,"captcha_id":"c-1","captcha_image":"data:image/png;base64,{}"}}"#,
            B64.encode(png)
        );
        match replied(400, &captcha, false) {
            Err(Error::Challenge(c)) => {
                assert_eq!("captcha", c.field.key);
                assert_eq!(pairs(&[("captcha_id", "c-1")]), c.keep);
                assert_eq!(Some(png.to_vec()), c.image);
            }
            other => panic!("{other:?}"),
        }
        assert!(replied(502, "<html>", false).is_err_and(|e| is_io(&e) && !matches!(e, Error::Auth { .. })));
    }

    /// A full account says how many devices it has and where they are listed, and offers to sign out the others: all of
    /// them, for that account only, and only once agreed to.
    #[test]
    fn a_full_account_offers_to_sign_out_the_others() {
        let full =
            r#"{"status":602,"message":"You've reached the maximum number of connected devices","data":{"limit":5}}"#;
        let Err(Error::SlotsFull(offer)) = replied(400, full, false) else { panic!("no offer") };
        assert_eq!("All 5 IVPN devices are in use.", offer.message);
        assert!(offer.url.starts_with("https://www.ivpn.net/"));
        assert!(offer.confirm.contains("every other device"));
        assert_eq!(pairs(&[("force", "a")]), offer.retry);
        let force = |acct: &str, input: &IndexMap<String, String>| {
            new_session(acct, "pub", "kpub", input)["force"].as_bool().unwrap()
        };
        assert!(!force("a", &input(&[("account", "a")])));
        assert!(force("a", &offer.retry));
        // Another ID typed or scanned since, or any other value, is never forced.
        assert!(!force("b", &offer.retry));
        for v in ["true", "yes", ""] {
            assert!(!force("a", &input(&[("force", v)])) && !force("", &input(&[("force", v)])), "{v}");
        }
        // Still full after that: no second offer, the plain message.
        match replied(400, full, true) {
            Err(Error::Auth { message, url }) => {
                assert_eq!("All 5 IVPN devices are in use. Sign out another device, then try again.", message);
                assert!(url.is_some());
            }
            other => panic!("{other:?}"),
        }
        // A question asked under it never holds the agreement: the form does, and can take it back.
        for (body, kept) in [
            (r#"{"status":70011}"#, pairs(&[])),
            (r#"{"status":70012}"#, pairs(&[])),
            (r#"{"status":70001,"captcha_id":"c-2"}"#, pairs(&[("captcha_id", "c-2")])),
        ] {
            match replied(400, body, true) {
                Err(Error::Challenge(c)) => assert_eq!(kept, c.keep),
                other => panic!("{other:?}"),
            }
        }
    }

    /// Signing in sends the quantum-safe key's public half and, only once the user agreed, the wish to sign out the rest.
    #[test]
    fn a_sign_in_asks_for_what_the_user_agreed_to() {
        for (agreed, force) in [("", false), ("i-ABCD-EFGH-IJKL", true), ("i-OTHR-EFGH-IJKL", false)] {
            let answer = move |_: &str, url: &str, sent: &str| {
                assert_eq!("https://api.ivpn.net/v4/session/new", url);
                let sent: Value = serde_json::from_str(sent).unwrap();
                assert_eq!(("pub", "0.10.0"), (text(&sent, "kem_public_key1"), text(&sent, "kem_library_version")));
                assert_eq!(("i-ABCD-EFGH-IJKL", force), (text(&sent, "username"), sent["force"].as_bool().unwrap()));
                (
                    200,
                    r#"{"status":200,"token":"t","wireguard":{"ip_address":"172.16.1.2","kem_cipher1":"good"}}"#.into(),
                )
            };
            let typed = input(&[("account", " i-ABCD-EFGH-IJKL "), ("force", agreed)]);
            let a = account(&fake::served(answer, || Ivpn.sign_in(&typed)).unwrap()).unwrap();
            assert_eq!(("i-ABCD-EFGH-IJKL", Some(PSK)), (a.account_id.as_str(), a.psk.as_deref()));
        }
    }

    /// Every sign-in gets the quantum-safe key; a reply without a usable one ends it, and its session is given back.
    #[test]
    fn a_quantum_safe_key_is_required() {
        let good = r#"{"status":200,"token":"tok","wireguard":{"ip_address":"172.16.1.2","kem_cipher1":"good"}}"#;
        let signed = replied(200, good, false).unwrap();
        let ok = account(&signed).unwrap();
        let nl = by_code("ivpn", "NL");
        assert_eq!(Some(PSK), ok.psk.as_deref());
        assert_eq!(Some(PSK), peer(&link(Some(&list()), &nl, &ok).unwrap()).preshared_key.as_deref());
        // A session of no use, without the key or with an address that isn't one, is given back.
        let keyless = "IVPN didn't send a quantum-safe key, so unbraid didn't finish";
        for (tunnel, why) in [
            (r#""ip_address":"172.16.1.2""#, keyless),
            (r#""ip_address":"172.16.1.2","kem_cipher1":"bad""#, keyless),
            (r#""ip_address":"172.16.1.2","kem_cipher1":"short""#, keyless),
            (r#""ip_address":"172.16.1.2.3","kem_cipher1":"good""#, "Unexpected reply from IVPN"),
            (r#""kem_cipher1":"good""#, "IVPN didn't assign a WireGuard address"),
        ] {
            let reply = format!(r#"{{"status":200,"token":"tok2","wireguard":{{{tunnel}}}}}"#);
            for (freed, left) in [(200, false), (503, true)] {
                let (reply, closed) = (reply.clone(), Rc::new(Cell::new(0)));
                let seen = closed.clone();
                let answer = move |_: &str, url: &str, sent: &str| {
                    if !url.ends_with("/v4/session/delete") {
                        return (200, reply.clone());
                    }
                    assert!(sent.contains("tok2"));
                    seen.set(seen.get() + 1);
                    (freed, "{}".into())
                };
                let e = fake::served(answer, || Ivpn.sign_in(&input(&[("account", "i-ABCD-EFGH-IJKL")]))).unwrap_err();
                assert_eq!(1, closed.get());
                assert!(e.to_string().starts_with(why), "{e}");
                assert_eq!(left, matches!(e, Error::DeviceLeft(_)));
                assert_eq!(left, e.to_string().contains("IVPN client area"));
            }
        }
        // Signed in before unbraid had it: still connects, and the page says it isn't on yet.
        let old = r#"{"accountId":"a","sessionToken":"t","privateKey":"k","ipAddress":"10.0.0.2"}"#;
        assert_eq!((None, 0), (account(old).unwrap().psk, account(old).unwrap().key_at));
        assert_eq!((Some(false), Some(true)), (Ivpn.quantum_safe(old), Ivpn.quantum_safe(&signed)));
        assert_eq!(None, peer(&link(Some(&list()), &nl, &acct()).unwrap()).preshared_key);
        assert_eq!(old, blob(&account(old).unwrap()), "read and written again, it is the same");
        // A tunnel made for the sign-in before, without the quantum-safe key, never stands in for the new one.
        let now = Account { private_key: acct().private_key, ..ok };
        let (before, after) = (link(Some(&list()), &nl, &acct()).unwrap(), link(Some(&list()), &nl, &now).unwrap());
        assert!(!Ivpn.trusts(&before, &blob(&now)) && Ivpn.trusts(&after, &blob(&now)));
        assert!(Ivpn.trusts(&before, &blob(&acct())) && !Ivpn.trusts(&after, "not json"));
    }

    /// A new key is due by age, to finish a change, or to add the quantum-safe key; IVPN's answer decides what's kept.
    #[test]
    fn key_rotation() {
        let a = keyed(10 * DAY);
        assert!(!due(&a, Some(7), 17 * DAY - 1) && due(&a, Some(7), 17 * DAY));
        assert!(!due(&a, None, 400 * DAY), "never");
        assert!(due(&acct(), None, 0), "no quantum-safe key yet: whatever the setting");
        let p = pending();
        assert!(due(&Account { pending: Some(p.clone()), ..a.clone() }, None, 0));
        let to = |code: u16, body: &str| rekeyed(&(code, body.into()), &a, &p, 20 * DAY);
        // Taken: the new key, its quantum-safe key and address replace the old ones, and the change is finished.
        let next = to(200, TAKEN).unwrap();
        let new = Account { private_key: p.private_key.clone(), ip_address: "172.16.9.9".into(), ..keyed(20 * DAY) };
        assert_eq!(new, next);
        for same in [
            r#"{"status":200,"kem_cipher1":"good"}"#,
            r#"{"status":200,"ip_address":null,"kem_cipher1":"good"}"#,
            r#"{"kem_cipher1":"good"}"#,
        ] {
            assert_eq!(Account { ip_address: a.ip_address.clone(), ..next.clone() }, to(200, same).unwrap(), "{same}");
        }
        // Refused: the old key stays. Signed out elsewhere: a new sign-in.
        for (code, body, invalid) in [
            (200, r#"{"status":422,"message":"bad"}"#, true),
            (400, r#"{"status":422}"#, true),
            (422, "{}", true),
            (422, "<html>", false),
            (409, r#"{"status":422}"#, false),
            (200, r#"{"status":423}"#, false),
            (404, "", false),
        ] {
            assert!(
                matches!(to(code, body), Err(Unchanged::Refused { invalid_key }) if invalid_key == invalid),
                "{code} {body}"
            );
        }
        for (code, body) in [(200, r#"{"status":601}"#), (200, r#"{"status":401}"#), (401, ""), (601, "")] {
            assert!(matches!(to(code, body), Err(Unchanged::Open(Error::Auth { .. }))), "{code} {body}");
        }
        // Busy or failing: the first request may have gone through, so the new key is kept for another try.
        for (code, status) in
            [(429, 429), (408, 408), (500, 500), (503, 503), (503, 422), (200, 408), (409, 503), (202, 200)]
        {
            let e = to(code, &format!(r#"{{"status":{status},"kem_cipher1":"good"}}"#)).unwrap_err();
            assert!(matches!(e, Unchanged::Open(Error::Fail(_))), "{code} {status}: {e:?}");
        }
        // No usable quantum-safe key, or address: never a plain key.
        for body in [
            r#"{"status":200,"ip_address":"172.16.9.9"}"#,
            r#"{"status":200,"ip_address":"172.16.9.9","kem_cipher1":"bad"}"#,
            r#"{"status":200,"ip_address":"172.16.9.9","kem_cipher1":"short"}"#,
            r#"{"status":200,"ip_address":"10.0.0.1/8x","kem_cipher1":"good"}"#,
        ] {
            assert!(matches!(to(200, body), Err(Unchanged::Taken(Error::Fail(_)))), "{body}");
            let unsaid = body.replace(r#""status":200,"#, "");
            assert!(matches!(to(200, &unsaid), Err(Unchanged::Open(Error::Fail(_)))), "{unsaid}");
        }
    }

    /// IVPN takes the key but sends nothing usable with it; the finishing round is then refused. The staged key stays: IVPN
    /// may hold it already, and the old one may no longer work.
    #[test]
    fn a_malformed_key_reply_then_a_refusal_keeps_the_staged_key() {
        let old = keyed(10 * DAY);
        let mut store = blob(&old);
        let useless = r#"{"status":200,"ip_address":"172.16.9.9","kem_cipher1":"short"}"#;
        assert!(rekeying(200, useless, || rotate(&mut store, NOW, false)).is_err());
        let staged = account(&store).unwrap();
        let first = staged.pending.clone().expect("saved before the request");
        assert_eq!(old, Account { pending: None, ..staged });
        assert!(first.private_key != old.private_key && valid_wg_key(&first.private_key) && first.unconfirmed);
        let refusal = r#"{"status":422,"message":"the request was refused"}"#;
        assert!(rekeying(200, refusal, || rotate(&mut store, NOW + 60_000, true)).is_err());
        let after = account(&store).unwrap();
        assert_eq!(Some(Pending { postponed: true, ..first }), after.pending);
        assert_eq!(old, Account { pending: None, ..after });
    }

    /// IVPN takes the key, but the finished change can't be saved: only the staged key is there, and a refusal of the
    /// finishing round leaves it.
    #[test]
    fn a_completed_key_change_whose_save_failed_is_kept_through_a_refusal() {
        let old = keyed(10 * DAY);
        let (mut store, mut saves) = (blob(&old), 0);
        let before = store.clone();
        let saved = rekeying(200, TAKEN, || {
            Ivpn.rotate(&before, Some(7), NOW, false, &mut |b| {
                saves += 1;
                if saves == 2 {
                    return false;
                }
                store = b.into();
                true
            })
        });
        assert!(!saved.unwrap() && saves == 3);
        let first = account(&store).unwrap().pending.expect("saved before the request");
        assert!(first.unconfirmed && !first.postponed);
        assert!(rekeying(422, r#"{"status":422}"#, || rotate(&mut store, NOW + 60_000, true)).is_err());
        assert_eq!(Account { pending: Some(Pending { postponed: true, ..first }), ..old }, account(&store).unwrap());
    }

    /// A refusal of the first request for the key itself withdraws it; any other, or no answer, keeps it. The old key works
    /// on either way.
    #[test]
    fn a_first_refusal_or_a_lost_request_leaves_the_old_key_working() {
        let old = keyed(10 * DAY);
        let nl = by_code("ivpn", "NL");
        let works = |store: &str| {
            let (a, made) = (account(store).unwrap(), link(Some(&list()), &nl, &old).unwrap());
            assert_eq!(old, Account { pending: None, ..a.clone() });
            assert_eq!(made, link(Some(&list()), &nl, &a).unwrap());
            assert!(Ivpn.trusts(&made, store) && Ivpn.blocked(store).is_none());
            a.pending.is_some()
        };
        for (code, kept) in [(200, false), (400, false), (422, false), (409, true), (0, true)] {
            let mut store = blob(&old);
            assert!(
                rekeying(code, r#"{"status":422,"message":"the request was refused"}"#, || {
                    rotate(&mut store, NOW, false)
                })
                .is_err()
            );
            assert_eq!(kept, works(&store), "{code}");
        }
    }

    /// A finishing round that is refused isn't tried again until the user connects, and that uses the very same key.
    #[test]
    fn a_refused_replay_waits_for_connect_and_promotes_the_same_candidate() {
        let old = Account { psk: Some(B64.encode([3; 32])), ..keyed(1) };
        let prior = link(Some(&list()), &by_code("ivpn", "NL"), &old).unwrap();
        for (code, status) in [(200, 423), (409, 409), (400, 422)] {
            let mut store = blob(&old);
            let secret = r#"{"status":200,"kem_cipher1":{"echo":"SECRET"}}"#;
            let e = rekeying(200, secret, || rotate(&mut store, NOW, false)).unwrap_err();
            assert!(matches!(e, Error::Fail(_)) && !e.to_string().contains("SECRET"), "{e}");
            let staged = account(&store).unwrap().pending.unwrap();
            assert!(!Ivpn.trusts(&prior, &store));

            let refusal = format!(r#"{{"status":{status},"message":"echo SECRET"}}"#);
            let e = rekeying(code, &refusal, || rotate(&mut store, NOW + 1, true)).unwrap_err();
            assert!(matches!(e, Error::Fail(_)) && !e.to_string().contains("SECRET"), "{e}");
            let parked = store.clone();
            assert_eq!(Some(Pending { postponed: true, ..staged.clone() }), account(&parked).unwrap().pending);
            let quiet = |url: &str| -> (u16, String) { panic!("asked {url}") };
            assert!(!fake::answering(quiet, || rotate(&mut store, NOW + 2, true)).unwrap());

            assert!(rekeying(503, TAKEN, || rotate(&mut store, NOW + 3, false)).is_err());
            assert_eq!(parked, store);
            assert!(!Ivpn.trusts(&prior, &store));
            assert!(rekeying(200, TAKEN, || rotate(&mut store, NOW + 4, false)).unwrap());
            let new = Account { private_key: staged.private_key, ip_address: "172.16.9.9".into(), ..keyed(NOW + 4) };
            assert_eq!(new, account(&store).unwrap());
            assert!(!Ivpn.trusts(&prior, &store));
        }
    }

    #[test]
    fn repeated_malformed_acknowledgements_wait_for_connect() {
        let old = keyed(1);
        let mut store = blob(&old);
        let useless = r#"{"status":200,"kem_cipher1":{}}"#;
        assert!(rekeying(200, useless, || rotate(&mut store, NOW, false)).is_err());
        let staged = account(&store).unwrap().pending.unwrap();
        assert!(staged.unconfirmed && !staged.postponed);
        assert!(rekeying(200, useless, || rotate(&mut store, NOW + 1, true)).is_err());
        let parked = Account { pending: Some(Pending { postponed: true, ..staged.clone() }), ..old };
        assert_eq!(parked, account(&store).unwrap());
        assert!(!fake::answering(|url| panic!("asked {url}"), || rotate(&mut store, NOW + 2, true)).unwrap());
        assert!(rekeying(200, TAKEN, || rotate(&mut store, NOW + 3, false)).unwrap());
        let new = Account { private_key: staged.private_key, ip_address: "172.16.9.9".into(), ..keyed(NOW + 3) };
        assert_eq!(new, account(&store).unwrap());
    }

    /// IVPN's own server failing, whatever the HTTP code beside it, is no refusal: the health rounds go on trying.
    #[test]
    fn a_server_error_on_a_refusal_keeps_a_taken_key_eligible_for_finishing() {
        let old = keyed(1);
        let mut store = blob(&old);
        assert!(rekeying(200, r#"{"status":200,"kem_cipher1":"short"}"#, || rotate(&mut store, NOW, false)).is_err());
        let taken = store.clone();
        let staged = account(&taken).unwrap().pending.unwrap();
        assert!(rekeying(409, r#"{"status":503,"kem_cipher1":"good"}"#, || rotate(&mut store, NOW + 1, true)).is_err());
        assert_eq!(taken, store);
        assert!(rekeying(200, TAKEN, || rotate(&mut store, NOW + 2, true)).unwrap());
        assert_eq!(staged.private_key, account(&store).unwrap().private_key);
    }

    /// Replies that say nothing for sure change no key, and the tunnel made with the old key stays in use.
    #[test]
    fn uncertain_replies_keep_the_pending_key_and_the_old_tunnel() {
        let mut staged = blob(&keyed(1));
        assert!(rekeying(200, r#"{"status":423}"#, || rotate(&mut staged, NOW, false)).is_err());
        assert!(account(&staged).unwrap().pending.is_some());
        for (code, body, signed_out) in [
            (202, r#"{"status":200,"kem_cipher1":"short"}"#, false),
            (202, r#"{"status":200,"kem_cipher1":"good"}"#, false),
            (429, r#"{"status":200,"kem_cipher1":"good"}"#, false),
            (503, r#"{"status":200,"kem_cipher1":"good"}"#, false),
            (200, r#"{"status":200,"kem_cipher1":"SECRET" "#, false),
            (200, r#"{"status":{"echo":"SECRET"},"kem_cipher1":"good"}"#, false),
            (200, r#"["SECRET"]"#, false),
            (401, "", true),
            (200, r#"{"status":601,"kem_cipher1":{"echo":"SECRET"}}"#, true),
        ] {
            let mut store = staged.clone();
            let e = rekeying(code, body, || rotate(&mut store, NOW + 1, true)).unwrap_err();
            assert_eq!(signed_out, matches!(e, Error::Auth { .. }), "{code} {body}");
            assert!(!e.to_string().contains("SECRET"), "{e}");
            if !signed_out {
                assert_eq!(staged, store, "{code} {body}");
                continue;
            }
            // Signed out: the same key waits, and the health rounds ask IVPN nothing more.
            let left = |s: &str| account(s).unwrap().pending.unwrap();
            assert_eq!(Pending { postponed: true, ..left(&staged) }, left(&store));
            assert!(!rekeying(500, "", || rotate(&mut store, NOW + 2, true)).unwrap());
        }
        let nl = Route::new("nl", by_code("ivpn", "NL"));
        let prior = link(Some(&list()), &nl.loc, &keyed(1)).unwrap();
        let picked = picked(&[nl], &[], &[("nl", &prior)], &staged);
        assert!(picked.blocked.is_empty() && picked.links["nl"] == prior);
    }

    /// An account signed out, or signed in again, while IVPN answers is never written over.
    #[test]
    fn a_reply_cannot_overwrite_an_account_replaced_or_removed_during_the_request() {
        let old = blob(&keyed(1));
        let quiet = |url: &str| -> (u16, String) { panic!("asked {url}") };
        assert!(!fake::answering(quiet, || Ivpn.rotate(&old, Some(7), NOW, false, &mut |_| false)).unwrap());
        let other = blob(&Account { session_token: "new-session".into(), ..keyed(1) });
        for replacement in [None, Some(other)] {
            let saved = Rc::new(RefCell::new(Some(old.clone())));
            let (at_ivpn, after) = (saved.clone(), replacement.clone());
            let answer = move |_: &str| {
                let staged = at_ivpn.replace(after.clone()).unwrap();
                assert!(account(&staged).unwrap().pending.is_some());
                (200, TAKEN.to_string())
            };
            let mut expected = old.clone();
            let mut save = |b: &str| {
                let ours = saved.borrow().as_ref() == Some(&expected);
                if ours {
                    expected = b.into();
                    *saved.borrow_mut() = Some(b.into());
                }
                ours
            };
            assert!(!fake::answering(answer, || Ivpn.rotate(&old, Some(7), NOW, false, &mut save)).unwrap());
            assert_eq!(replacement, *saved.borrow());
        }
    }

    /// The links picked, without asking anyone, for `routes`, each used by an app, with the settings `opts` and the tunnels
    /// `keep` running.
    fn picked(routes: &[Route], opts: &[(&str, &str)], keep: &[(&str, &Link)], account: &str) -> Picked {
        let s = setup(routes, opts);
        let keep = keep.iter().map(|(id, l)| (id.to_string(), (*l).clone())).collect();
        let accounts = pairs(&[("ivpn", account)]);
        let none = IndexMap::new();
        pick(
            &s,
            &keep,
            Some(&s),
            &accounts,
            &accounts,
            &none,
            &Default::default(),
            &Default::default(),
            true,
            &Default::default(),
            &|_| Some(&Ivpn),
        )
    }

    fn setup(routes: &[Route], opts: &[(&str, &str)]) -> Setup {
        Setup {
            routes: routes.to_vec(),
            default_route: routes[0].id.clone(),
            apps: routes.iter().map(|r| (format!("app.{}", r.id), r.id.clone())).collect(),
            opts: IndexMap::from([("ivpn".to_string(), pairs(opts))]),
            ..Setup::default()
        }
    }

    /// Only the routes signed in with the account IVPN's key is unknown for are blocked, tunnels made earlier included.
    #[test]
    fn only_the_providers_own_routes_are_blocked_before_any_link_is_chosen() {
        let mut store = blob(&keyed(1));
        let bad = r#"{"status":200,"ip_address":"not-an-IP","kem_cipher1":"good"}"#;
        let route = Route::new("nl", by_code("ivpn", "NL"));
        let prior = link(Some(&list()), &route.loc, &keyed(1)).unwrap();
        assert!(rekeying(200, bad, || rotate(&mut store, NOW, false)).is_err());
        let pin = Route::new("pin", pinned_to("ivpn", prior.server().clone()));
        let own = Route { wg: Some(peer(&prior).clone()), ..Route::new("own", Location::default()) };
        let s = setup(&[route.clone(), pin.clone(), own], &[]);
        let accounts = pairs(&[("ivpn", &store)]);
        let keep = IndexMap::from([("nl".to_string(), prior.clone())]);
        let cached = IndexMap::from([(cache_key(&route), prior.clone()), (cache_key(&pin), prior.clone())]);
        for offline in [true, false] {
            let p = fake::answering(
                |url| panic!("asked {url}"),
                || {
                    pick(
                        &s,
                        &keep,
                        Some(&s),
                        &accounts,
                        &accounts,
                        &cached,
                        &Default::default(),
                        &Default::default(),
                        offline,
                        &Default::default(),
                        &|_| Some(&Ivpn),
                    )
                },
            );
            assert_eq!(vec!["own"], p.links.keys().collect::<Vec<_>>());
            assert_eq!(vec!["nl", "pin"], p.blocked.keys().collect::<Vec<_>>());
            assert!(
                p.blocked
                    .values()
                    .all(|e| matches!(e, Error::Auth { message, .. } if message.contains("Sign in to IVPN again")))
            );
        }
        assert!(matches!(Ivpn.connect(&pin.loc, &store), Err(Error::Auth { .. })));
        assert!(!Ivpn.trusts(&prior, &store));
    }

    /// The Port setting also takes a number typed in, only inside IVPN's ranges, and uses it as it is.
    #[test]
    fn a_typed_port_stays_in_ivpns_ranges() {
        for ok in ["5500", "12345", "19999", "30000", "65000"] {
            assert!(takes_port(&Ivpn, ok), "{ok}");
        }
        for no in ["", "53", "5499", "20000", "29999", "65001", "abc", "-1", "+12345", "012345"] {
            assert!(!takes_port(&Ivpn, no), "{no}");
        }
        // Without a list to say which, the ports it usually lists can be picked all the same.
        let offered = options(&ServerList::default()).into_iter().find(|o| o.key == PORT_OPT).unwrap().choices;
        let keys: Vec<&str> = offered.iter().map(|(k, _)| k.as_str()).collect();
        assert_eq!(vec![AUTO, "53", "80", "123", "443", "500", "1194", "2049", "2050", "4500"], keys);
        let nl = Route::new("nl", by_code("ivpn", "NL"));
        let made = IndexMap::from([("nl".to_string(), link(Some(&list()), &nl.loc, &acct()).unwrap())]);
        let l = &ported(&setup(&[nl], &[(PORT_OPT, "12345")]), &made, &IndexMap::new())["nl"];
        assert!(peer(l).endpoint.ends_with(":12345"));
    }

    const V2RAY_ID: &str = "27de860d-5601-412d-8b71-baa048a94b98";

    /// [`list`] with V2Ray's user id and the port behind it, which the saved list leaves out.
    fn with_v2ray(id: &str, port: i32) -> ServerList {
        let mut l = list();
        l.config.ports.v2ray =
            V2ray { id: id.into(), wireguard: vec![Port { r#type: "UDP".into(), port: Some(port) }] };
        l
    }

    /// With Disguise on, an IVPN tunnel goes inside V2Ray to the WireGuard port behind it; off, nothing changes. A server
    /// without one is blocked, never connected plain.
    #[test]
    fn a_disguise_uses_v2ray() {
        let v2 = with_v2ray(V2RAY_ID, 15351);
        // It can always be turned off: also when the list names no V2Ray, or can't be read.
        let offers = |o: Vec<Opt>| o.iter().any(|o| o.key == DISGUISE_OPT);
        assert!(offers(options(&v2)) && offers(options(&list())));
        assert!(offers(fake::answering(|_| (503, String::new()), || Ivpn.options(""))));
        let route = Route::new("nl", by_code("ivpn", "NL"));
        let l = link(Some(&v2), &route.loc, &acct()).unwrap();
        let (_, host) = v2.host(&l.server().host).unwrap();
        let hop = Vmess { server: host.v2ray.clone(), port: 80, uuid: V2RAY_ID.into() };
        assert_eq!(Some(Disguise { vmess: hop.clone(), wg_port: 15351 }), disguise(&v2, host));
        let plain = link(Some(&list()), &route.loc, &acct()).unwrap();
        for (on, port, vmess) in [("v2ray", 15351, Some(hop)), ("off", 443, None)] {
            let s = setup(std::slice::from_ref(&route), &[(DISGUISE_OPT, on), (PORT_OPT, "443")]);
            let made = &ported(&s, &IndexMap::from([("nl".to_string(), l.clone())]), &IndexMap::new())["nl"];
            assert_eq!((format!("{}:{port}", l.server().ip), &vmess), (peer(made).endpoint.clone(), &peer(made).vmess));
        }
        let on =
            |l: &Link| picked(std::slice::from_ref(&route), &[(DISGUISE_OPT, "v2ray")], &[("nl", l)], &blob(&acct()));
        assert!(on(&l).blocked.is_empty());
        let without = on(&plain);
        assert!(without.links.is_empty() && without.blocked.contains_key("nl"));
        // A host without a V2Ray address, a port no server has or a malformed id gives none.
        assert_eq!(None, disguise(&v2, &Host { v2ray: String::new(), ..host.clone() }));
        assert_eq!(None, disguise(&v2, &Host { v2ray: "10.0.0.1".into(), ..host.clone() }));
        for bad in [with_v2ray(V2RAY_ID, 65536), with_v2ray("not-an-id", 15351), with_v2ray("", 15351)] {
            assert_eq!(None, disguise(&bad, host));
        }
    }

    /// IVPN's own multi-hop: one tunnel to the exit's forwarding port at the entry's server, moved by no setting.
    #[test]
    fn a_native_multi_hop_is_one_tunnel() {
        let nl = Route::new("nl", by_code("ivpn", "NL"));
        let se = Route { via: Some("nl".into()), via_native: true, ..Route::new("se", by_code("ivpn", "SE")) };
        let (list, a) = (list(), blob(&acct()));
        let made = |r: &Route| link(Some(&list), &r.loc, &acct()).unwrap();
        let (entry, exit) = (made(&nl), made(&se));
        let keep = [("nl", &entry), ("se", &exit)];
        let port = list.host(&exit.server().host).unwrap().1.multihop_port;
        assert!(port > 0);
        let both = [nl.clone(), se.clone()];
        let p = picked(&both, &[], &keep, &a);
        let hop = &p.links["se"];
        assert_eq!(format!("{}:{port}", entry.server().ip), peer(hop).endpoint);
        assert_eq!(peer(&exit).public_key, peer(hop).public_key);
        assert_eq!(Some(entry.server().ip.as_str()), hop.hop_entry());
        let moved = ported(&setup(&both, &[(PORT_OPT, "443")]), &p.links, &IndexMap::new());
        assert_eq!((peer(hop).endpoint.as_str(), 1280), (peer(&moved["se"]).endpoint.as_str(), peer(&moved["se"]).mtu));
        // Two routes in one country: blocked, as IVPN's multi-hop needs two.
        let same = [nl.clone(), Route { loc: nl.loc.clone(), ..se.clone() }];
        assert!(setup(&same, &[]).via_problem(&same[1]).is_some());
        // Fastest anywhere names no country: its server does. Two servers in one country are still refused.
        let anywhere = Location::of("ivpn");
        let home = link(Some(&list), &anywhere, &acct()).unwrap().server().country.clone();
        let abroad = by_code("ivpn", if home == "SE" { "NL" } else { "SE" });
        let beside = Location { pinned: Some(listed(&list, &by_code("ivpn", &home), 2).remove(1)), ..anywhere.clone() };
        for (first, second, runs) in [
            (&anywhere, &abroad, true),
            (&abroad, &anywhere, true),
            (&beside, &anywhere, false),
            (&anywhere, &beside, false),
        ] {
            let both = [Route { loc: first.clone(), ..nl.clone() }, Route { loc: second.clone(), ..se.clone() }];
            assert_eq!(None, setup(&both, &[]).via_problem(&both[1]));
            let p = picked(&both, &[], &[("nl", &made(&both[0])), ("se", &made(&both[1]))], &a);
            assert_eq!(runs, p.links.get("se").is_some_and(|l| l.hop_entry().is_some()), "{first:?} {second:?}");
            assert_eq!(!runs, p.blocked.get("se").is_some_and(|e| e.to_string().contains("two countries")));
        }
        // IVPN's servers send a tunnel on only while its port is known.
        let deaf = Link::Wg {
            server: exit.server().clone(),
            peer: peer(&exit).clone(),
            ports: vec![],
            entries: vec![],
            port_entry: Default::default(),
            ways: Ways::default(),
        };
        assert!(picked(&both, &[], &[("nl", &entry), ("se", &deaf)], &a).blocked.contains_key("se"));
        // AntiTracker answers at the chosen list's usual address there too.
        let on = [(PROTECT, "on"), (LIST, "10.0.254.4|10.0.254.5"), (HARDCORE, "on")];
        assert!(picked(&both, &on, &keep, &a).links.contains_key("se"));
        let s = setup(&both, &on);
        assert_eq!(Some("10.0.254.5".into()), Ivpn.blocking_dns(&|k| s.opt("ivpn", k)));
    }

    /// A readable list that leaves the pinned host out once is read again; only a second one without it says it is gone,
    /// and a second read that fails says nothing.
    #[test]
    fn a_pin_left_out_of_one_list_is_looked_up_again() {
        let sv = link(Some(&list()), &by_code("ivpn", "NL"), &acct()).unwrap().server().clone();
        let run = |second: (u16, String)| {
            let reads = Rc::new(Cell::new(0));
            let seen = reads.clone();
            let answer = move |url: &str| {
                assert_eq!("https://api.ivpn.net/v5/servers.json", url);
                seen.set(seen.get() + 1);
                if seen.get() == 1 { (200, r#"{"wireguard":[]}"#.into()) } else { second.clone() }
            };
            let got = fake::answering(answer, || Ivpn.connect(&pinned_to("ivpn", sv.clone()), &blob(&acct())));
            assert_eq!(2, reads.get());
            got
        };
        assert_eq!(sv.host, run((200, fixture("providers/ivpn_servers.json"))).unwrap().server().host);
        assert!(matches!(run((503, String::new())), Err(Error::Status { code: 503 })));
        assert!(matches!(run((200, r#"{"wireguard":[]}"#.into())), Err(Error::NoLongerOffered(_))));
        // A list that can't be read at all leaves the saved server.
        let down = |_: &str| (503, String::new());
        let got = fake::answering(down, || Ivpn.connect(&pinned_to("ivpn", sv.clone()), &blob(&acct())));
        assert_eq!(sv, *got.unwrap().server());
    }

    #[test]
    fn parse_failures_do_not_quote_the_reply() {
        let failures = [
            replied(200, r#"{"status":200,"token":"SECRET-TOKEN" "#, false).err(),
            account(r#"{"sessionToken":"SECRET" "#).err(),
            parse("SECRET-LIST").err(),
        ];
        for e in failures {
            let e = e.expect("refused");
            assert!(is_io(&e) && !e.to_string().contains("SECRET"), "{e}");
        }
        let plain = |e: &Error| is_io(e) && !matches!(e, Error::Auth { .. });
        assert!(replied(200, r#"{"status":200,"token":"t"}"#, false).is_err_and(|e| plain(&e)));
        assert!(
            replied(400, r#"{"status":999,"message":"echoes SECRET"}"#, false)
                .is_err_and(|e| plain(&e) && !e.to_string().contains("SECRET"))
        );
    }

    #[test]
    fn bad_account_id_is_rejected_before_any_request() {
        for bad in ["", "i-ABCD", "x-ABCD-EFGH-IJKL", "1234567890"] {
            assert!(matches!(Ivpn.sign_in(&input(&[("account", bad)])), Err(Error::Invalid(_))), "{bad}");
        }
    }
}
