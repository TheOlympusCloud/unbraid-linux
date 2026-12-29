//! VPN providers unbraid signs in to, and what every provider page shares.

pub mod airvpn;
pub mod expressvpn;
pub mod ivpn;
pub mod key_provider;
pub mod mullvad;
pub mod nord;
pub mod nord_api;
pub mod pia;
pub mod proton;
pub mod proton_auth;
pub mod proton_directory;
pub mod surfshark;
pub mod windscribe;

use crate::error::{Error, Result};
use crate::model::{Country, Link, Location, Server};
use indexmap::IndexMap;
use serde::Serialize;
use std::collections::{HashMap, HashSet};
use std::ops::RangeInclusive;
use std::sync::{Arc, LazyLock, Mutex, PoisonError, RwLock};

/// Key of a provider's own blocking switch on its page ("on"/"off"); a route can override it ([`crate::model::Route::filter`]).
pub const PROTECT: &str = "protect";
/// Key of a WireGuard provider's port setting: [`AUTO`] or a port number.
pub const PORT_OPT: &str = "port";
pub const AUTO: &str = "auto";
/// Key of every WireGuard provider's MTU setting: [`AUTO`] is 1280, as in Mullvad's Android app; else up to 1420.
pub const MTU_OPT: &str = "mtu";
pub const MTU_MIN: i32 = 1280;
pub const MTU_MAX: i32 = 1420;
/// Key of a WireGuard provider's disguise setting, for networks that block VPNs: "off", "v2ray" ([`crate::model::Vmess`])
/// or "shadowsocks" ([`crate::model::SsHop`]).
pub const DISGUISE_OPT: &str = "disguise";
/// Key of every WireGuard provider's junk packets switch ([`JUNK`]).
pub const JUNK_OPT: &str = "junk";
/// Random packets before each handshake ([`crate::model::WgPeer::junk`]) while [`JUNK_OPT`] is on: AmneziaWG's compatible
/// mode, five of 30 to 100 bytes.
pub const JUNK_COUNT: i32 = 5;
/// Key of a provider's entry address setting: the number of one of a server's entries, from 1.
pub const ENTRY_OPT: &str = "entry";
/// A route's protocol ([`Provider::protocols`]) that is WireGuard until that fails on every port of this network, then
/// OpenVPN over TCP ([`crate::link_picker::tcp_key`]).
pub const AUTO_PROTOCOL: &str = "auto";
/// Key of a provider's new key setting ([`Provider::rotate`]): days between new keys, or "off".
pub const ROTATE_OPT: &str = "rotate";
pub const ROTATE_CHOICES: [(&str, &str); 6] = [
    ("1", "Every day"),
    ("3", "Every 3 days"),
    ("7", "Every week"),
    ("14", "Every 2 weeks"),
    ("30", "Every month"),
    ("off", "Never"),
];

/// Settings every provider page has, with their defaults.
pub fn common_default(key: &str) -> Option<String> {
    match key {
        MTU_OPT => Some(AUTO.into()),
        JUNK_OPT => Some("off".into()),
        _ => None,
    }
}

/// The MTU setting every WireGuard provider's page has.
pub static MTU: LazyLock<Opt> = LazyLock::new(|| Opt {
    choices: std::iter::once((AUTO.to_string(), format!("Default ({MTU_MIN})")))
        .chain([1320, 1360, 1380, 1400, MTU_MAX].map(|m| (m.to_string(), m.to_string())))
        .collect(),
    advanced: true,
    ..Opt::new(
        MTU_OPT,
        "MTU",
        "Default works on every network. Larger can be faster on Wi-Fi but can stall uploads on mobile data",
    )
});

/// The junk packets switch every WireGuard provider's page has.
pub static JUNK: LazyLock<Opt> = LazyLock::new(|| Opt {
    advanced: true,
    ..Opt::new(
        JUNK_OPT,
        "Junk packets",
        "Sends a few random packets before each connection starts, which gets past some VPN blocking. The servers ignore them",
    )
});

/// The MTU a provider's tunnels use, from its page's [`MTU_OPT`].
pub fn mtu(value: Option<&str>) -> i32 {
    value.and_then(|v| v.parse::<i32>().ok()).filter(|m| (MTU_MIN..=MTU_MAX).contains(m)).unwrap_or(MTU_MIN)
}

/// Whether `typed` is one of `p`'s [`Provider::typed_ports`], written plainly: it is saved and shown as typed.
pub fn takes_port(p: &dyn Provider, typed: &str) -> bool {
    typed.parse().is_ok_and(|n: i32| n.to_string() == typed && p.typed_ports().iter().any(|r| r.contains(&n)))
}

/// `p`'s [`Provider::typed_ports`] in words: "5500–19999 or 30000–65000"; "" for none.
pub fn port_ranges(p: &dyn Provider) -> String {
    let ranges = p.typed_ports().iter().map(|r| format!("{}–{}", r.start(), r.end()));
    ranges.collect::<Vec<_>>().join(" or ")
}

/// Whether the earlier app counted `e` as an I/O failure, one a provider may fall back from: every kind but bad input
/// and a bad state.
pub(crate) fn is_io(e: &Error) -> bool {
    !matches!(e, Error::Invalid(_) | Error::State(_))
}

/// `r`'s value, or none after an I/O failure ([`is_io`]); any other failure is passed on.
pub(crate) fn unless_io<T>(r: Result<T>) -> Result<Option<T>> {
    match r {
        Ok(v) => Ok(Some(v)),
        Err(e) if is_io(&e) => Ok(None),
        Err(e) => Err(e),
    }
}

/// An account as the blob the store keeps: JSON without defaults or empty values, as the earlier app wrote it.
pub(crate) fn encode(account: &impl Serialize) -> Result<String> {
    serde_json::to_string(account).map_err(|e| Error::State(e.to_string()))
}

/// One sign-in form field. `file` = can hold a whole config file; `qr` = can be filled by scanning a QR code;
/// `optional` = the form can be sent without it; `switch` = off, or "on", instead of text.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Field {
    pub key: String,
    pub label: String,
    pub secret: bool,
    pub hint: String,
    pub file: bool,
    pub qr: bool,
    pub optional: bool,
    pub switch: bool,
}

impl Field {
    pub fn new(key: &str, label: &str) -> Self {
        Field {
            key: key.into(),
            label: label.into(),
            secret: true,
            hint: String::new(),
            file: false,
            qr: false,
            optional: false,
            switch: false,
        }
    }
}

/// A setting on a provider's page, saved in the setup's opts. No `choices` = an on/off switch ("on"/"off").
/// `advanced`: one most people never need, listed under the page's Advanced settings.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Opt {
    pub key: String,
    pub label: String,
    pub sub: String,
    pub choices: Vec<(String, String)>,
    pub advanced: bool,
}

impl Opt {
    pub fn new(key: &str, label: &str, sub: &str) -> Self {
        Opt { key: key.into(), label: label.into(), sub: sub.into(), choices: vec![], advanced: false }
    }
}

/// What a provider says about the device slot this computer holds.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Device {
    pub line: String,
    pub url: Option<String>,
    pub used: Option<i32>,
}

/// How many `unit`s ("connection" or "device") an account may use at once, and how unbraid counts its own: one per
/// separate tunnel (`per_tunnel`), or one for the whole account. `value` none = unknown, unless `no_fixed_cap`: the
/// plan has no such limit.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Limit {
    pub unit: String,
    pub per_tunnel: bool,
    pub value: Option<i32>,
    pub no_fixed_cap: bool,
}

/// A VPN provider unbraid can sign in to. Every call may block on the network and runs off the window's thread.
/// `account` is the opaque, sealed blob [`Provider::sign_in`] returned.
pub trait Provider: Send + Sync {
    fn id(&self) -> &'static str;
    fn name(&self) -> &'static str;
    fn fields(&self) -> Vec<Field>;
    /// Where the user finds what `fields` ask for.
    fn help(&self) -> String;
    /// Validates credentials (talking to the provider) and returns what `connect` needs later.
    fn sign_in(&self, input: &IndexMap<String, String>) -> Result<String>;
    /// Where a new install's first route goes once signed in.
    fn first(&self, _account: &str) -> Location {
        Location::of(self.id())
    }
    /// Countries with cities, sorted by name.
    fn countries(&self, account: &str) -> Result<Vec<Country>>;
    /// Picks the best server for `loc` and returns a ready tunnel.
    fn connect(&self, loc: &Location, account: &str) -> Result<Link>;
    /// [`Provider::connect`] for a route without a pinned server, away from the servers at the addresses that are `taken`
    /// where the provider can tell from the list it picks from.
    fn connect_avoiding(&self, loc: &Location, account: &str, _taken: &dyn Fn(&str) -> bool) -> Result<Link> {
        self.connect(loc, account)
    }
    /// Whether `server`, of a route without a pinned one, still fits the settings on its page as its last list says.
    fn suits(&self, _server: &Server) -> bool {
        true
    }
    /// Up to `limit` servers for a manual pick, best first.
    fn servers(&self, _loc: &Location, _account: &str, _limit: usize) -> Result<Vec<Server>> {
        Ok(vec![])
    }
    fn has_load(&self) -> bool {
        false
    }
    fn one_key(&self) -> bool {
        false
    }
    fn protocol(&self) -> String {
        "WireGuard".into()
    }
    /// The protocols a route can choose; none when there is just [`Provider::protocol`].
    fn protocols(&self) -> &'static [Protocol] {
        &[]
    }
    /// Whether `account` can use OpenVPN TCP, which a route on [`AUTO_PROTOCOL`] goes over to.
    fn falls_back(&self, _account: &str) -> bool {
        false
    }
    /// Releases this computer's device or session; false when that couldn't be done and should be tried again.
    fn sign_out(&self, _account: &str) -> bool {
        true
    }
    /// The name the provider gave this computer's device, as saved with `account` (no request); none when it keeps none.
    fn device_name(&self, _account: &str) -> Option<String> {
        None
    }
    /// True only when signing out `old` provably can't touch what the signed-in `current` uses: they name different
    /// devices or sessions. False when that can't be told.
    fn other_device(&self, _old: &str, _current: &str) -> bool {
        false
    }
    fn revoked(&self, _account: &str) -> bool {
        false
    }
    fn trusts(&self, _link: &Link, _account: &str) -> bool {
        true
    }
    /// Whether `account` allows `link`, made earlier, as the tunnel of a route to `loc`: Proton's servers come from lists the
    /// user can take back.
    fn allows(&self, _link: &Link, _account: &str, _loc: &Location) -> bool {
        true
    }
    /// Why no tunnel of `account` can work, one made earlier included; none when nothing is known against it.
    fn blocked(&self, _account: &str) -> Option<Error> {
        None
    }
    /// Whether `account`'s tunnels have a quantum-safe key; none for a provider without them.
    fn quantum_safe(&self, _account: &str) -> Option<bool> {
        None
    }
    fn protection(&self) -> Option<Opt> {
        None
    }
    fn facts(&self, _account: &str) -> Option<String> {
        None
    }
    fn config_help(&self) -> Option<(String, String)> {
        None
    }
    fn list_source(&self, _account: &str) -> Option<String> {
        None
    }
    fn blocking_note(&self) -> String {
        format!("{} can't turn it on or off. Use {}'s Protection filter instead", crate::APP, crate::APP)
    }
    fn blocking_url(&self) -> Option<String> {
        None
    }
    fn options(&self, _account: &str) -> Vec<Opt> {
        vec![]
    }
    fn defaults(&self) -> IndexMap<String, String> {
        IndexMap::new()
    }
    /// Port numbers its servers take besides the ones it lists: typed in, its [`PORT_OPT`] setting takes them too.
    fn typed_ports(&self) -> &'static [RangeInclusive<i32>] {
        &[]
    }
    fn blocking_dns(&self, _opts: &dyn Fn(&str) -> Option<String>) -> Option<String> {
        None
    }
    fn device(&self, _account: &str) -> Option<Device> {
        None
    }
    fn plan(&self, _account: &str) -> Option<String> {
        None
    }
    /// Connections (or devices) the account has in use now, every app's; none when the provider doesn't say.
    fn in_use(&self, _account: &str) -> Option<i32> {
        None
    }
    /// Whether [`Provider::in_use`] can say for `account`: if it doesn't, asking again helps.
    fn counts_in_use(&self, _account: &str) -> bool {
        false
    }
    /// Gives `account` a new key when its last is `days` old at `now` (ms; none: never), and finishes one cut short;
    /// with `finish_only` nothing else. `save` keeps each step, and is false when the account changed meanwhile. True
    /// when a new key was saved.
    fn rotate(
        &self,
        _account: &str,
        _days: Option<i64>,
        _now: i64,
        _finish_only: bool,
        _save: &mut dyn FnMut(&str) -> bool,
    ) -> Result<bool> {
        Ok(false)
    }
    /// Whether it publishes how its servers did ([`Provider::quality`]).
    fn reports_quality(&self) -> bool {
        false
    }
    /// How the server called `name` did, as the provider measured it; none when it doesn't say. The provider learns that
    /// name, so it is asked only when the user wants to know.
    fn quality(&self, _name: &str) -> Option<Quality> {
        None
    }
    fn limit(&self, _account: &str) -> Limit {
        Limit { unit: "connection".into(), per_tunnel: true, value: None, no_fixed_cap: false }
    }
    fn key_setup_ms(&self) -> u64 {
        0
    }
    /// Whether one of its servers can forward a tunnel to another ([`crate::model::Route::via_native`]).
    fn native_hop(&self) -> bool {
        false
    }
    /// Whether [`Provider::connect`] contacts the server itself, so that one behind another route would still see this
    /// computer's address.
    fn via_unsafe(&self) -> bool {
        false
    }
}

/// A server's delay (ms) and packet loss (%) as its provider measured them over the last `days`, oldest first; NaN where
/// it has no sample.
#[derive(Clone, Debug, Default)]
pub struct Quality {
    pub delay: Vec<f64>,
    pub loss: Vec<f64>,
    pub days: i32,
}

impl Quality {
    /// One plain line: "Delay 2.1 ms on average (1.8 to 4), packet loss 0% (at most 0.2%)".
    pub fn line(&self) -> String {
        // The average, the least and the most of the samples there are.
        let of = |v: &[f64]| {
            let known: Vec<f64> = v.iter().copied().filter(|x| !x.is_nan()).collect();
            let (min, max) = (known.iter().copied().reduce(f64::min)?, known.iter().copied().reduce(f64::max)?);
            Some((known.iter().sum::<f64>() / known.len() as f64, min, max))
        };
        let fmt = |v: f64| {
            if v >= 10.0 { format!("{v:.0}") } else { format!("{v:.1}").trim_end_matches(".0").to_string() }
        };
        let delay = of(&self.delay)
            .map(|(avg, min, max)| format!("Delay {} ms on average ({} to {})", fmt(avg), fmt(min), fmt(max)));
        let loss = of(&self.loss).map(|(avg, _, max)| {
            let most = if max > 0.0 { format!(" (at most {}%)", fmt(max)) } else { String::new() };
            format!("{} loss {}%{most}", if delay.is_some() { "packet" } else { "Packet" }, fmt(avg))
        });
        let said: Vec<String> = delay.into_iter().chain(loss).collect();
        if said.is_empty() { "No measurements in this period".into() } else { said.join(", ") }
    }
}

/// The account's plan, as its provider page shows it.
pub mod plans {
    use chrono::{DateTime, Local};

    /// "Paid until 22 Nov 2026", "Ended on …" once past, or "No active plan" when `paid_until` (epoch seconds) is none.
    pub fn line(paid_until: Option<i64>, now: i64) -> String {
        let Some(t) = paid_until else { return "No active plan".into() };
        let date = DateTime::from_timestamp(t, 0)
            .map(|d| d.with_timezone(&Local).format("%-d %b %Y").to_string())
            .unwrap_or_default();
        if t < now { format!("Ended on {date}") } else { format!("Paid until {date}") }
    }
}

/// Providers that only offer downloadable configs: the user imports one file per location.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ImportGuide {
    pub id: &'static str,
    pub name: &'static str,
    pub open_vpn: bool,
    pub r#where: &'static str,
    pub url: &'static str,
    /// What to know before importing the file; "" nothing.
    pub note: &'static str,
}

pub const IMPORTS: &[ImportGuide] = &[
    ImportGuide {
        id: "purevpn",
        name: "PureVPN",
        open_vpn: false,
        r#where: "Member Area → Manual configuration → WireGuard",
        url: "https://my.purevpn.com/",
        note: "Import and connect within about 30 minutes of downloading: PureVPN files that aren't used soon stop working.",
    },
    ImportGuide {
        id: "cyberghost",
        name: "CyberGhost",
        open_vpn: true,
        r#where: "My Devices → Configure new device → OpenVPN",
        url: "https://my.cyberghostvpn.com/",
        note: "",
    },
];

/// One of [`Provider::protocols`]: its key ([`Location::protocol`]; none = the default), its label and what it is for.
pub type Protocol = (Option<&'static str>, &'static str, &'static str);

/// Provider id → when it was last signed in to or given a new key ([`elapsed_realtime`], which no change of the
/// computer's time moves), in this process: that key may still be spreading ([`Provider::key_setup_ms`]).
pub static SIGNED_IN_AT: LazyLock<Mutex<HashMap<String, i64>>> = LazyLock::new(Default::default);

/// Providers whose key is still being set up at `now` ([`elapsed_realtime`]).
pub fn setting_up(now: i64) -> HashSet<String> {
    let signed_in = SIGNED_IN_AT.lock().unwrap_or_else(PoisonError::into_inner);
    signed_in
        .iter()
        .filter(|(id, t)| now - **t < get(id).map_or(0, |p| p.key_setup_ms() as i64))
        .map(|(id, _)| id.clone())
        .collect()
}

type Lookup = Arc<dyn Fn(&str, &str) -> Option<String> + Send + Sync>;
static OPT: RwLock<Option<Lookup>> = RwLock::new(None);

/// A provider page setting's saved value, for choices made outside [`Provider::connect`]'s arguments: the provider's
/// default until the app points it at the saved settings ([`set_opt`]).
pub fn opt(provider: &str, key: &str) -> Option<String> {
    #[cfg(test)]
    if let Some(given) = tests::given(provider, key) {
        return Some(given);
    }
    let lookup = OPT.read().unwrap_or_else(PoisonError::into_inner).clone();
    match lookup {
        Some(f) => f(provider, key),
        None => get(provider).and_then(|p| p.defaults().get(key).cloned()),
    }
}

/// Where [`opt`] reads the saved settings from; set once by the app at start.
pub fn set_opt(f: impl Fn(&str, &str) -> Option<String> + Send + Sync + 'static) {
    *OPT.write().unwrap_or_else(PoisonError::into_inner) = Some(Arc::new(f));
}

/// Every provider, in the order the sign-in list shows them.
pub fn all() -> Vec<&'static dyn Provider> {
    vec![
        &nord::Nord,
        &mullvad::Mullvad,
        &pia::Pia,
        &ivpn::Ivpn,
        &proton::PROTON,
        &proton::PROTON_FREE,
        &surfshark::Surfshark,
        &expressvpn::ExpressVpn,
        &windscribe::Windscribe,
        &airvpn::AirVpn,
    ]
}

pub fn get(id: &str) -> Option<&'static dyn Provider> {
    all().into_iter().find(|p| p.id() == id)
}

/// Name short enough for a route label: "Nord", "PIA", "Proton".
pub fn short(id: &str) -> String {
    match id {
        "nord" => "Nord".into(),
        "pia" => "PIA".into(),
        "proton" => "Proton".into(),
        "proton-free" => "Proton Free".into(),
        _ => get(id).map(|p| p.name().to_string()).unwrap_or_else(|| id.to_string()),
    }
}

/// A provider page setting's default: the provider's own, else every page's.
pub fn default_opt(provider: &str, key: &str) -> Option<String> {
    get(provider).and_then(|p| p.defaults().get(key).cloned()).or_else(|| common_default(key))
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::catalog::Entry;
    use crate::http::fake;
    use crate::model::WgPeer;
    use crate::snapshot::Snapshot;
    use serde_json::{Map, Value, json};
    use std::cell::RefCell;
    use std::os::unix::fs::PermissionsExt;
    use std::path::{Path, PathBuf};
    use std::process::{Command, Stdio};
    use std::sync::MutexGuard;
    use std::time::{Duration, Instant};

    /// A fixture under tests/fixtures, e.g. "providers/mullvad_relays.json".
    pub(crate) fn fixture(path: &str) -> String {
        std::fs::read_to_string(format!("{}/tests/fixtures/{path}", env!("CARGO_MANIFEST_DIR"))).unwrap()
    }

    /// A sign-in form's answers.
    pub(crate) fn input(pairs: &[(&str, &str)]) -> IndexMap<String, String> {
        pairs.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect()
    }

    pub(crate) fn by_country(provider: &str, country: &str) -> Location {
        Location { country: Some(country.into()), ..Location::of(provider) }
    }

    pub(crate) fn by_code(provider: &str, code: &str) -> Location {
        Location { country_code: Some(code.into()), ..Location::of(provider) }
    }

    pub(crate) fn pinned_to(provider: &str, server: Server) -> Location {
        Location { pinned: Some(server), ..Location::of(provider) }
    }

    /// A WireGuard tunnel's peer.
    pub(crate) fn peer(l: &Link) -> &WgPeer {
        match l {
            Link::Wg { peer, .. } => peer,
            _ => panic!("not a WireGuard tunnel"),
        }
    }

    thread_local!(static GIVEN: RefCell<HashMap<(String, String), String>> = RefCell::default());

    /// What [`give`] set on this thread, for [`opt`].
    pub(super) fn given(provider: &str, key: &str) -> Option<String> {
        GIVEN.with_borrow(|g| g.get(&(provider.into(), key.into())).cloned())
    }

    /// Sets what [`opt`] says on this thread, until the [`with_opts`] it is in ends.
    pub(crate) fn give(provider: &str, key: &str, value: &str) {
        GIVEN.with_borrow_mut(|g| g.insert((provider.into(), key.into()), value.into()));
    }

    /// Runs `f` with `provider`'s page saying `set` on this thread.
    pub(crate) fn with_opts<T>(provider: &str, set: &[(&str, &str)], f: impl FnOnce() -> T) -> T {
        let before = GIVEN.with_borrow(Clone::clone);
        set.iter().for_each(|(key, value)| give(provider, key, value));
        let result = f();
        GIVEN.set(before);
        result
    }

    fn down<T>() -> Result<T> {
        Err(Error::Io("offline".into()))
    }

    /// Held by every test that changes a provider's sources, which start offline: no test reaches the internet.
    pub(crate) fn offline() -> MutexGuard<'static, ()> {
        static SOURCES: Mutex<()> = Mutex::new(());
        let held = SOURCES.lock().unwrap_or_else(PoisonError::into_inner);
        surfshark::set_catalogue(down);
        *surfshark::ADDRESS_BOOK.write().unwrap() = Snapshot::memory(None);
        *surfshark::LIVE.write().unwrap() = Arc::new(down::<String>);
        *surfshark::SNAPSHOT.write().unwrap() = Snapshot::memory(None);
        *airvpn::STATUS.write().unwrap() = Arc::new(down::<String>);
        *airvpn::CATALOGUE.write().unwrap() = Arc::new(down::<Vec<Entry>>);
        *airvpn::API_CALL.write().unwrap() = Arc::new(|_, _, _| down());
        *airvpn::HISTORY.write().unwrap() = Arc::new(|_| down());
        airvpn::QUALITIES.lock().unwrap().clear();
        *airvpn::PAUSE.write().unwrap() = Arc::new(|_| panic!("no waiting in tests"));
        *windscribe::NODE_HOSTS.write().unwrap() = Arc::new(|| None);
        held
    }

    /// Surfshark's addresses come from the catalogue: give every one of `entries`' hosts the address `ip`.
    pub(crate) fn surfshark_at(entries: &[Entry], ip: &str) {
        let at: Vec<Entry> = entries
            .iter()
            .map(|e| Entry {
                vpn: "wireguard".into(),
                country: Some(if e.place().is_empty() { "Netherlands".into() } else { e.place().into() }),
                hostname: e.hostname.clone(),
                wgpubkey: Some("unused".into()),
                ips: vec![ip.into()],
                ..Entry::default()
            })
            .collect();
        surfshark::set_catalogue(move || Ok(at.clone()));
    }

    /// A value as text: a string as it is, a number or a boolean as JSON writes it.
    fn text(o: &Map<String, Value>, k: &str) -> String {
        match &o[k] {
            Value::String(s) => s.clone(),
            other => other.to_string(),
        }
    }

    /// Same shape as the compiler's WireGuard endpoint.
    pub(crate) fn wg(tag: &str, p: &WgPeer) -> Value {
        let (address, port) = p.endpoint.rsplit_once(':').unwrap();
        let mut peer = json!({"address": address, "port": port.parse::<i32>().unwrap(), "public_key": p.public_key, "allowed_ips": ["0.0.0.0/0"], "persistent_keepalive_interval": 25});
        if let Some(k) = &p.preshared_key {
            peer["pre_shared_key"] = json!(k);
        }
        json!({"type": "wireguard", "tag": tag, "mtu": p.mtu, "address": p.address, "private_key": p.private_key, "peers": [peer]})
    }

    /// The smallest full sing-box config that routes everything through `tag`, for [`sing_box_check`].
    pub(crate) fn sing_box_config(file: &str, tag: &str, endpoint: Value) -> PathBuf {
        let cfg = json!({"log": {"level": "info"}, "endpoints": [endpoint], "outbounds": [{"type": "direct", "tag": "direct"}], "route": {"final": tag}});
        let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("target/providers");
        std::fs::create_dir_all(&dir).unwrap();
        let f = dir.join(format!("{file}.json"));
        std::fs::write(&f, serde_json::to_string_pretty(&cfg).unwrap()).unwrap();
        f
    }

    /// A sing-box binary, when one is at hand: $SING_BOX_CLI, else the one engine/build.sh built, else sing-box-cli in
    /// $WORK or ~/.cache/unbraid-libbox.
    pub(crate) fn sing_box_cli() -> Option<PathBuf> {
        let home = std::env::var("HOME").unwrap_or_default();
        let built = Path::new(env!("CARGO_MANIFEST_DIR")).join("../engine/out/sing-box-cli");
        let bin = std::env::var_os("SING_BOX_CLI")
            .map(PathBuf::from)
            .or_else(|| built.exists().then_some(built))
            .unwrap_or_else(|| {
                PathBuf::from(std::env::var("WORK").unwrap_or_else(|_| format!("{home}/.cache/unbraid-libbox")))
                    .join("sing-box-cli")
            });
        bin.metadata().is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0).then_some(bin)
    }

    /// `sing-box check` on `f`; without a binary ([`sing_box_cli`]) the check is skipped.
    pub(crate) fn sing_box_check(f: &Path) {
        let Some(bin) = sing_box_cli() else {
            eprintln!("sing-box-cli not found: {} not checked", f.display());
            return;
        };
        let mut child = Command::new(&bin)
            .args(["check", "-c"])
            .arg(f)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let start = Instant::now();
        while child.try_wait().unwrap().is_none() {
            if start.elapsed() > Duration::from_secs(60) {
                let _ = child.kill();
                panic!("sing-box check {} timed out", f.display());
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        let out = child.wait_with_output().unwrap();
        assert!(
            out.status.success(),
            "sing-box check {}: {}{}",
            f.display(),
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
    }

    /// A server's measurements in words: whole numbers from 10 up, and nothing said of what wasn't measured.
    #[test]
    fn measurements_in_one_line() {
        let line = |delay: &[f64], loss: &[f64]| Quality { delay: delay.into(), loss: loss.into(), days: 7 }.line();
        assert_eq!("Delay 32 ms on average (9.5 to 54), packet loss 0%", line(&[9.5, 54.2], &[0.0, 0.0]));
        assert_eq!("Packet loss 1.5% (at most 3%)", line(&[f64::NAN], &[0.0, 3.0]));
        assert_eq!("Delay 2.1 ms on average (2.1 to 2.1)", line(&[2.1], &[]));
        assert_eq!("No measurements in this period", line(&[f64::NAN], &[]));
    }

    /// Fixes across providers: load shown only where it is real, pinned servers refreshed, NordVPN's groups, imports refused.
    mod provider_fixes {
        use super::*;
        use crate::catalog::{self, Entry};
        use crate::model::City;
        use crate::providers::airvpn::AirVpn;
        use crate::providers::expressvpn::ExpressVpn;
        use crate::providers::ivpn::Ivpn;
        use crate::providers::key_provider;
        use crate::providers::mullvad::{self, Mullvad};
        use crate::providers::nord::Nord;
        use crate::providers::pia::Pia;
        use crate::providers::proton::{PROTON, PROTON_FREE};
        use crate::providers::surfshark::Surfshark;
        use crate::providers::windscribe::Windscribe;
        use chrono::NaiveDate;

        const PRIV: &str = "dW5icmFpZC10ZXN0LXByaXZhdGUta2V5LTAwMDAwMDE=";
        const PSK: &str = "dW5icmFpZC10ZXN0LXByZXNoYXJlZC1rZXktMDAwMDE=";
        const KEY1: &str = "vOgsnvam/Xc6w8zfQeGcynOr8RMxYzpki3b0EaOkEoI=";
        const KEY2: &str = "PyLCXAQT8KkM4T+dUsOQfn+Ub3pGxfGlxkIApuig+hk=";

        fn account() -> key_provider::Account {
            key_provider::Account::new(PRIV, vec!["10.2.0.2/32".into()], vec!["10.2.0.1".into()], 51820, 1420)
        }

        // ---- load is shown only where it is real

        #[test]
        fn only_providers_with_real_load_say_fastest() {
            let loaded: HashSet<&str> = [&Nord as &dyn Provider, &Ivpn, &Surfshark, &AirVpn]
                .into_iter()
                .filter(|p| p.has_load())
                .map(|p| p.id())
                .collect();
            assert_eq!(HashSet::from(["nord", "ivpn", "surfshark", "airvpn"]), loaded);
            assert!(
                [&Mullvad as &dyn Provider, &Pia, &PROTON, &PROTON_FREE, &ExpressVpn, &Windscribe]
                    .into_iter()
                    .all(|p| !p.has_load())
            );
        }

        #[test]
        fn live_load_is_ingested_and_ranks_the_catalogue() {
            let _held = offline();
            let clusters = surfshark::parse(&format!(
                r#"[{{"country":"Netherlands","location":"Amsterdam","connectionName":"nl-ams.prod.surfshark.com","pubKey":"{KEY1}","load":41}},
                {{"country":"Netherlands","location":"Amsterdam","connectionName":"nl-ams2.prod.surfshark.com","pubKey":"{KEY1}","load":6}},
                {{"country":"Netherlands","location":"Amsterdam","connectionName":"nl-ams3.prod.surfshark.com","pubKey":"{KEY1}"}}]"#
            ))
            .unwrap();
            assert_eq!(vec![41, 6, -1], clusters.iter().map(|e| e.load).collect::<Vec<_>>());
            surfshark_at(&clusters, "203.0.113.7");
            let l = key_provider::link(&Surfshark, &by_country("surfshark", "Netherlands"), &account(), || {
                Ok(clusters.clone())
            })
            .unwrap();
            assert_eq!("nl-ams2.prod.surfshark.com", l.server().host);
            assert_eq!(6, l.server().load);

            let air = airvpn::parse(
                r#"{"servers":[{"public_name":"A","country_name":"Austria","country_code":"at","location":"Vienna","continent":"Europe","ip_v4_in1":"1.2.3.4","health":"ok","currentload":70},
                {"public_name":"B","country_name":"Austria","country_code":"at","location":"Vienna","continent":"Europe","ip_v4_in1":"1.2.3.5","health":"ok","currentload":12}]}"#,
                KEY1,
            )
            .unwrap();
            assert_eq!(vec![70, 12], air.iter().map(|e| e.load).collect::<Vec<_>>());
            let sv = key_provider::link(&AirVpn, &by_country("airvpn", "Austria"), &account(), || Ok(air.clone()))
                .unwrap()
                .server()
                .clone();
            assert_eq!("B", sv.name);
            assert_eq!(12, sv.load);
            let bare = Entry {
                vpn: "wireguard".into(),
                country: Some("Austria".into()),
                ips: vec!["1.2.3.4".into()],
                ..Entry::default()
            };
            assert_eq!(-1, catalog::server(&bare, None).unwrap().load);
        }

        // ---- pinned servers are refreshed

        fn relays() -> String {
            format!(
                r#"{{"locations":{{"se-got":{{"country":"Sweden","city":"Gothenburg"}}}},"wireguard":{{"relays":[
                {{"hostname":"se-got-wg-001","location":"se-got","active":true,"ipv4_addr_in":"185.65.135.9","public_key":"{KEY2}","weight":1}},
                {{"hostname":"se-got-wg-002","location":"se-got","active":false,"ipv4_addr_in":"185.65.135.10","public_key":"{KEY2}","weight":1}}]}}}}"#
            )
        }

        #[test]
        fn mullvad_pinned_server_uses_the_fresh_address_and_key() {
            let a = mullvad::Account {
                account: "1234567890123456".into(),
                private_key: PRIV.into(),
                ipv4_address: "10.66.12.34/32".into(),
                device_id: "dev-1".into(),
                device: String::new(),
            };
            let list = mullvad::parse(&relays()).unwrap();
            let stale = Server {
                name: "se-got-wg-001".into(),
                host: "se-got-wg-001".into(),
                ip: "10.0.0.1".into(),
                public_key: KEY1.into(),
                city: "Gothenburg".into(),
                ..Server::default()
            };
            let l = mullvad::link(Some(&list), &pinned_to("mullvad", stale.clone()), &a, &mut rand::rng(), false, None)
                .unwrap();
            assert_eq!("185.65.135.9:51820", peer(&l).endpoint);
            assert_eq!(KEY2, peer(&l).public_key);
            assert_eq!(KEY2, l.server().public_key);
            // The list is down: the pinned values stand in, if the saved address is a public one.
            let saved = |ip: &str| {
                let pin = Server { ip: ip.into(), ..stale.clone() };
                mullvad::link(None, &pinned_to("mullvad", pin), &a, &mut rand::rng(), false, None)
            };
            assert_eq!("185.65.135.7:51820", peer(&saved("185.65.135.7").unwrap()).endpoint);
            // Saved before addresses were checked: refused with a clear reason, never dialled.
            for ip in ["10.0.0.1", "vpn.example"] {
                assert_eq!(
                    "se-got-wg-001 has a saved address that can't be used. Pick the server again",
                    saved(ip).unwrap_err().to_string()
                );
            }
            // A relay the list no longer offers is an error, not a stale endpoint.
            let inactive = Server {
                name: "se-got-wg-002".into(),
                host: "se-got-wg-002".into(),
                ip: "185.65.135.10".into(),
                ..stale.clone()
            };
            let unknown = Server { name: "se-got-wg-777".into(), host: "se-got-wg-777".into(), ..stale.clone() };
            for gone in [inactive, unknown] {
                assert!(
                    mullvad::link(Some(&list), &pinned_to("mullvad", gone), &a, &mut rand::rng(), false, None)
                        .is_err_and(|e| is_io(&e))
                );
            }
        }

        #[test]
        fn key_provider_pinned_server_uses_the_fresh_entry() {
            let old = Entry {
                vpn: "wireguard".into(),
                country: Some("Germany".into()),
                city: Some("Berlin".into()),
                server_name: Some("DE#1".into()),
                hostname: "node-de-01.protonvpn.net".into(),
                wgpubkey: Some(KEY1.into()),
                ips: vec!["1.1.1.1".into()],
                ..Entry::default()
            };
            let fresh = Entry { wgpubkey: Some(KEY2.into()), ips: vec!["2.2.2.2".into()], ..old.clone() };
            let pinned = catalog::server(&old, None).unwrap();
            let l = key_provider::link(&PROTON, &pinned_to("proton", pinned.clone()), &account(), || {
                Ok(vec![fresh.clone()])
            })
            .unwrap();
            assert_eq!("2.2.2.2:51820", peer(&l).endpoint);
            assert_eq!(KEY2, peer(&l).public_key);
            assert_eq!("DE#1", l.server().name);
            // Moved to a new host name but the same IP: still found.
            let renamed = pinned_to("proton", Server { host: "old-name".into(), ..pinned.clone() });
            let same_ip = Entry { ips: vec!["1.1.1.1".into()], ..fresh.clone() };
            assert_eq!(
                KEY2,
                peer(&key_provider::link(&PROTON, &renamed, &account(), || Ok(vec![same_ip.clone()])).unwrap())
                    .public_key
            );
            let offline_list = key_provider::link(&PROTON, &pinned_to("proton", pinned.clone()), &account(), || {
                Err(Error::Io("offline".into()))
            })
            .unwrap();
            assert_eq!("1.1.1.1:51820", peer(&offline_list).endpoint);
            let gone = pinned_to("proton", Server { name: "DE#9".into(), host: "x".into(), ..pinned.clone() });
            assert!(
                key_provider::link(&PROTON, &gone, &account(), || Ok(vec![fresh.clone()])).is_err_and(|e| is_io(&e))
            );
        }

        #[test]
        fn airvpn_pinned_server_is_found_by_name_because_host_names_are_shared() {
            let body = r#"{"servers":[{"public_name":"A","country_name":"Austria","country_code":"at","location":"Vienna","continent":"Europe","ip_v4_in1":"1.2.3.4","health":"ok"},
                {"public_name":"B","country_name":"Austria","country_code":"at","location":"Vienna","continent":"Europe","ip_v4_in1":"1.2.3.5","health":"ok"}]}"#;
            let list = airvpn::parse(body, KEY1).unwrap();
            let pinned = Server {
                name: "B".into(),
                host: "at.vpn.airdns.org".into(),
                ip: "9.9.9.9".into(),
                public_key: KEY1.into(),
                load: 0,
                ..Server::default()
            };
            let a = key_provider::Account { port: 1637, ..account() };
            assert_eq!(
                "1.2.3.5:1637",
                peer(
                    &key_provider::link(&AirVpn, &pinned_to("airvpn", pinned.clone()), &a, || Ok(list.clone()))
                        .unwrap()
                )
                .endpoint
            );
            // Another server on the address a pinned one had doesn't take its place.
            let gone = Server { name: "C".into(), ip: "1.2.3.4".into(), ..pinned };
            assert!(
                key_provider::link(&AirVpn, &pinned_to("airvpn", gone), &a, || Ok(list.clone()))
                    .is_err_and(|e| matches!(e, Error::NoLongerOffered(n) if n == "C"))
            );
        }

        // ---- NordVPN

        #[test]
        fn group_countries_are_read_from_the_full_server_list() {
            let body = r#"[{"hostname":"a","locations":[{"country":{"code":"US","city":{"name":"East"}}}]},
                {"hostname":"b","locations":[{"country":{"code":"NL"}}]},
                {"hostname":"c","locations":[{"country":{"code":"US","city":{"name":"West"}}}]}]"#;
            let group = nord_api::parse_group(body).unwrap();
            let city = |id: i32, name: &str| City { id, name: name.into(), key: None };
            let us = Country {
                id: 1,
                name: "USA".into(),
                code: "US".into(),
                server_count: 3,
                cities: vec![city(1, "East"), city(2, "West"), city(3, "North")],
            };
            let nl = Country { id: 2, name: "Netherlands".into(), code: "NL".into(), cities: vec![], server_count: 1 };
            let ca = Country { code: "CA".into(), ..us.clone() };
            let there = Country { cities: us.cities[..2].to_vec(), ..us.clone() };
            assert_eq!(vec![there, nl.clone()], group.countries(&[us, nl, ca]));
            assert_eq!(HashSet::from(["a".to_string(), "b".into(), "c".into()]), group.hosts);
        }

        #[test]
        fn dedicated_servers_come_from_the_accounts_own_service() {
            let services = r#"[{"ID":1,"expires_at":"2099-01-01 00:00:00","service":{"id":1,"name":"VPN"},"details":{}},
                {"ID":2,"expires_at":"2099-01-01 00:00:00","service":{"id":11,"name":"Dedicated IP"},"details":{"servers":[{"id":947235},{"id":947238}]}},
                {"ID":3,"expires_at":"2020-01-01 00:00:00","service":{"id":11,"name":"Dedicated IP"},"details":{"servers":[{"id":111}]}},
                {"ID":4,"expires_at":"2099-01-01 00:00:00","service":{"id":33,"name":"Dedicated server"},"details":{"servers":[{"id":222}]}}]"#;
            let ids = nord_api::dedicated_ids(
                services,
                NaiveDate::from_ymd_opt(2026, 10, 18).unwrap().and_hms_opt(12, 0, 0).unwrap(),
            )
            .unwrap();
            assert_eq!(HashSet::from([947235, 947238]), ids);
            assert!(nord_api::dedicated_ids("[]", chrono::Utc::now().naive_utc()).unwrap().is_empty());

            let sv = |id: i64, host: &str| {
                format!(
                    r#"{{"id":{id},"name":"United States #{id}","hostname":"{host}.nordvpn.com","station":"89.187.175.{}","load":3,
                    "locations":[{{"country":{{"code":"US","city":{{"name":"Dallas"}}}}}}],
                    "technologies":[{{"identifier":"wireguard_udp","metadata":[{{"name":"public_key","value":"{KEY1}"}}]}}]}}"#,
                    id % 250
                )
            };
            let all = format!("[{},{},{}]", sv(947235, "us2943"), sv(947238, "us2944"), sv(5, "us1"));
            let mine = nord_api::with_ids(&all, &ids, true).unwrap().servers;
            assert_eq!(
                vec!["us2943.nordvpn.com", "us2944.nordvpn.com"],
                mine.iter().map(|s| s.host.as_str()).collect::<Vec<_>>()
            );
            assert_eq!("Dallas", mine[0].city);
            assert_eq!(KEY1, mine[0].public_key);
        }

        fn nord_account() -> String {
            format!(r#"{{"token":"t","key":"{PRIV}"}}"#)
        }

        fn nord_server(id: i64, host: &str, key: &str) -> String {
            format!(
                r#"{{"id":{id},"name":"United States #{id}","hostname":"{host}.nordvpn.com","station":"89.187.175.235","load":3,
                "locations":[{{"country":{{"code":"US"}}}}],
                "technologies":[{{"identifier":"wireguard_udp","metadata":[{{"name":"public_key","value":"{key}"}}]}}]}}"#
            )
        }

        /// Nord's two Dedicated IP answers: the account's own services, then the servers of that group. The paths
        /// asked for are kept in the result.
        fn nord_dedicated(ids: &str, key: &str, loc: Location) -> (Result<Link>, Vec<String>) {
            let mut services =
                r#"[{"ID":1,"expires_at":"2099-01-01 00:00:00","service":{"id":1,"name":"VPN"},"details":{}}"#
                    .to_string();
            if !ids.is_empty() {
                services += &format!(
                    r#",{{"ID":2,"expires_at":"2099-01-01 00:00:00","service":{{"id":11,"name":"Dedicated IP"}},"details":{{"servers":[{ids}]}}}}"#
                );
            }
            services += "]";
            let servers = format!("[{}]", nord_server(947235, "us2943", key));
            let paths = Arc::new(Mutex::new(vec![]));
            let asked = paths.clone();
            let answer = move |url: &str| {
                let path = url.split_once("nordvpn.com").unwrap().1.split('?').next().unwrap().to_string();
                let body = if path == "/v1/users/services" { services.clone() } else { servers.clone() };
                asked.lock().unwrap().push(path);
                (200, body)
            };
            let link = fake::answering(answer, || Nord.connect(&loc, &nord_account()));
            let paths = paths.lock().unwrap().clone();
            (link, paths)
        }

        /// What the user reads of a failure, the same on a route and in the server list.
        fn shown(r: Result<Link>) -> String {
            let e = r.unwrap_err();
            let on_a_route = crate::redact::message(&e, "fallback");
            assert_eq!(on_a_route, crate::http::explain_list(&e, "NordVPN"));
            on_a_route
        }

        fn dedicated_ip() -> Location {
            Location { group: Some("legacy_dedicated_ip".into()), ..by_code("nord", "US") }
        }

        /// The account's Dedicated IP server is dropped for details this computer can't use, which empties the list:
        /// the user owns one, so it must not be told to add one, and must know NordVPN's answer was unusable.
        #[test]
        fn nord_dedicated_server_dropped_for_its_key_says_its_details_are_unusable() {
            let why = shown(nord_dedicated(r#"{"id":947235}"#, "", dedicated_ip()).0);
            assert!(why.contains("can't use") && why.contains("Try again later"), "{why}");
            assert!(!why.contains("no Dedicated IP") && !why.contains("Add one in your Nord Account"), "{why}");
        }

        /// An account that really has no Dedicated IP is still told to add one, and its servers are never asked for.
        #[test]
        fn nord_dedicated_account_without_one_is_still_told_to_add_one() {
            let (link, paths) = nord_dedicated("", KEY1, dedicated_ip());
            let why = shown(link);
            assert!(why.contains("no Dedicated IP") && why.contains("Add one in your Nord Account"), "{why}");
            assert_eq!(vec!["/v1/users/services"], paths);
        }

        /// One in another country than the route's says so.
        #[test]
        fn nord_dedicated_ip_elsewhere_says_where_it_isnt() {
            let germany = Location { group: Some("legacy_dedicated_ip".into()), ..by_code("nord", "DE") };
            let why = shown(nord_dedicated(r#"{"id":947235}"#, KEY1, germany).0);
            assert!(why.starts_with("No Dedicated IP for ") && why.contains("Choose another location"), "{why}");
        }

        /// The picker's places follow the protocol: a server type can be in other cities over OpenVPN.
        #[test]
        fn nord_group_places_follow_the_chosen_protocol() {
            let answer = |url: &str| {
                let city = if url.contains("openvpn_tcp") { "West" } else { "East" };
                (
                    200,
                    format!(
                        r#"[{{"hostname":"{city}","locations":[{{"country":{{"code":"US","city":{{"name":"{city}"}}}}}}]}}]"#
                    ),
                )
            };
            fake::answering(answer, || {
                for group in ["legacy_double_vpn", "legacy_onion_over_vpn", "legacy_p2p"] {
                    for (protocol, city) in [(None, "East"), (Some("openvpn_tcp"), "West")] {
                        let places = nord::group_places(group, protocol, "").unwrap();
                        assert_eq!(HashSet::from([city.to_string()]), places.cities["US"], "{group}");
                        assert!(places.hosts.contains(city));
                    }
                }
            });
        }

        /// No server of the chosen type in the chosen city: said, and nothing else stands in. A reply with servers this
        /// computer can't use is no such answer.
        #[test]
        fn nord_a_city_needs_a_server_of_the_chosen_type() {
            let loc = Location {
                city_id: Some(2),
                city: Some("West".into()),
                group: Some("legacy_double_vpn".into()),
                ..Location::country("nord", 1, "US", "USA")
            };
            let p2p = Location { group: Some("legacy_p2p".into()), ..loc.clone() };
            let connect = |loc: &Location, body: &'static str| {
                fake::answering(move |_| (200, body.into()), || Nord.connect(loc, &nord_account())).unwrap_err()
            };
            let none = connect(&loc, "[]");
            assert!(matches!(&none, Error::Unsupported(m) if m.contains("West")), "{none:?}");
            let odd = r#"[{"name":"Test","hostname":"test1.nordvpn.com","station":"203.0.113.1"}]"#;
            assert!(is_io(&connect(&p2p, odd)));
        }

        /// The account's Dedicated IP: its city is what the picker lists and what a route has to be at.
        #[test]
        fn nord_dedicated_ip_has_its_own_city() {
            let country =
                Location { group: Some("legacy_dedicated_ip".into()), ..Location::country("nord", 1, "US", "USA") };
            let at = |id: i32, city: &str| Location { city_id: Some(id), city: Some(city.into()), ..country.clone() };
            let services = r#"[{"ID":2,"expires_at":"2099-01-01 00:00:00","service":{"id":11,"name":"Dedicated IP"},"details":{"servers":[{"id":947235}]}}]"#;
            let server = nord_server(947235, "us2943", KEY1)
                .replace(r#"{"code":"US"}"#, r#"{"code":"US","city":{"name":"East"}}"#);
            let answer = move |url: &str| {
                (200, if url.contains("/users/services") { services.into() } else { format!("[{server}]") })
            };
            fake::answering(answer, || {
                let places = nord::group_places("legacy_dedicated_ip", None, &nord_account()).unwrap();
                assert_eq!(HashSet::from(["East".to_string()]), places.cities["US"]);
                let found = Nord.connect(&country, &nord_account()).unwrap().server().clone();
                assert_eq!("East", found.city);
                assert_eq!(&found, Nord.connect(&at(2, "East"), &nord_account()).unwrap().server());
                let west = at(3, "West");
                assert!(Nord.servers(&west, &nord_account(), 20).unwrap().is_empty());
                for loc in [west.clone(), Location { pinned: Some(found), ..west }] {
                    assert!(Nord.connect(&loc, &nord_account()).unwrap_err().to_string().contains("West"));
                }
            });
        }

        /// A pinned Double VPN or Onion server runs only once the list confirms it; a P2P one can use what was saved.
        #[test]
        fn nord_pins_of_a_server_type_while_the_list_is_down() {
            let pin = Server {
                name: "Test".into(),
                host: "test1.nordvpn.com".into(),
                ip: "203.0.113.1".into(),
                public_key: KEY1.into(),
                ..Server::default()
            };
            let at = |group: &str| Location {
                group: Some(group.into()),
                pinned: Some(pin.clone()),
                ..Location::country("nord", 153, "NL", "Netherlands")
            };
            let connect = |loc: &Location, status: u16| {
                fake::answering(move |_| (status, "[]".into()), || Nord.connect(loc, &nord_account()))
            };
            assert_eq!(&pin, connect(&at("legacy_p2p"), 503).unwrap().server());
            assert!(matches!(connect(&at("legacy_p2p"), 200), Err(Error::NoLongerOffered(_))));
            for group in ["legacy_double_vpn", "legacy_onion_over_vpn", "legacy_dedicated_ip"] {
                let why = connect(&at(group), 503).unwrap_err();
                assert!(why.to_string().contains("in this server group"), "{group}: {why}");
                assert!(!matches!(why, Error::Unsupported(_)), "asked again later");
            }
        }

        /// A server saved before its type was can be a Double VPN one, which Nord doesn't list as standard: it is looked
        /// up among all.
        #[test]
        fn nord_pin_without_a_type_is_found_in_any() {
            let pin = Server { name: "Test".into(), host: "us7.nordvpn.com".into(), ..Server::default() };
            let connect = |group: Option<&str>| {
                let loc = Location {
                    pinned: Some(pin.clone()),
                    group: group.map(String::from),
                    ..Location::country("nord", 228, "US", "United States")
                };
                let answer = |url: &str| {
                    let all = !url.contains("servers_groups");
                    (200, if all { format!("[{}]", nord_server(7, "us7", KEY1)) } else { "[]".into() })
                };
                fake::answering(answer, || Nord.connect(&loc, &nord_account()))
            };
            assert_eq!("us7.nordvpn.com", connect(None).unwrap().server().host);
            assert!(matches!(connect(Some("legacy_standard")), Err(Error::NoLongerOffered(_))));
        }

        /// A pinned Dedicated IP server the account's own list lacks is gone, as any other pin; one it names with a key
        /// that can't be used is not.
        #[test]
        fn nord_pinned_dedicated_server_left_out_of_the_accounts_list_is_no_longer_offered() {
            let pin = |host: &str| {
                let pinned = Server {
                    name: "United States #9".into(),
                    host: host.into(),
                    ip: "89.187.175.9".into(),
                    public_key: KEY2.into(),
                    country: "US".into(),
                    ..Server::default()
                };
                Location { pinned: Some(pinned), ..dedicated_ip() }
            };
            let gone = nord_dedicated(r#"{"id":947235}"#, KEY1, pin("us9.nordvpn.com")).0;
            assert!(matches!(gone, Err(Error::NoLongerOffered(_))), "{gone:?}");
            let unusable = nord_dedicated(r#"{"id":947235}"#, "", pin("us2943.nordvpn.com")).0;
            assert!(shown(unusable).contains("this computer can't use"));
        }

        /// A pin made from Fastest anywhere has no country; saved without its address, its server's country finds it in
        /// Nord's list, or without one the whole list by its exact host name.
        #[test]
        fn nord_pin_without_a_country_is_found_again() {
            let connect = |country: &str, countries_down: bool| {
                let pinned = Server {
                    name: "United States #1234".into(),
                    host: "us1234.nordvpn.com".into(),
                    country: country.into(),
                    ..Server::default()
                };
                let lists = Arc::new(Mutex::new(vec![]));
                let asked = lists.clone();
                let answer = move |url: &str| {
                    if url.contains("/servers/countries") {
                        let all =
                            r#"[{"id":81,"name":"Germany","code":"DE"},{"id":228,"name":"United States","code":"US"}]"#;
                        return (if countries_down { 500 } else { 200 }, all.into());
                    }
                    asked.lock().unwrap().push(url.to_string());
                    let found = url.contains("country_id%5D=228") || !url.contains("country_id");
                    (200, if found { format!("[{}]", nord_server(1234, "us1234", KEY1)) } else { "[]".into() })
                };
                let loc = pinned_to("nord", pinned);
                let link = fake::answering(answer, || Nord.connect(&loc, &nord_account())).unwrap();
                assert_eq!("89.187.175.235:51820", peer(&link).endpoint);
                assert_eq!(KEY1, peer(&link).public_key);
                let lists = lists.lock().unwrap();
                assert_eq!(1, lists.len());
                lists[0].contains("country_id%5D=228")
            };
            assert!(connect("US", false));
            // The server as Nord's list returned it, without a country: the whole list finds it.
            assert!(!connect("", false));
            // With its country code but Nord's countries unreadable, the whole list still finds it.
            assert!(!connect("US", true));
        }

        /// One server whose WireGuard key can't be used is left out of the list: kept, it would reach the compiler,
        /// which requires a valid key for the whole config, and every route would fail to start.
        #[test]
        fn nord_servers_without_a_usable_key_are_left_out() {
            let all = [("us1", KEY1), ("us2", ""), ("us3", "not-a-key"), ("us4", KEY2)];
            let body = format!("[{}]", all.map(|(host, key)| nord_server(1, host, key)).join(","));
            let hosts = |need_key| {
                let servers = nord_api::parse_servers(&body, need_key).unwrap().servers;
                servers.into_iter().map(|s| s.host).collect::<Vec<_>>()
            };
            assert_eq!(vec!["us1.nordvpn.com", "us4.nordvpn.com"], hosts(true));
            // OpenVPN's servers carry no key at all, so nothing is dropped for them.
            assert_eq!(4, hosts(false).len());
        }

        #[test]
        fn nord_refuses_a_malformed_wireguard_key_at_sign_in() {
            let key = format!("{}=", "A".repeat(43));
            let reply = |k: String| {
                let body = format!(r#"{{"nordlynx_private_key":"{k}","username":"u","password":"p"}}"#);
                fake::answering(move |_| (200, body.clone()), || nord_api::credentials("t"))
            };
            assert_eq!(key, reply(key.clone()).unwrap().0);
            // The last is 32 bytes without the final "=": some decoders take it, the engine refuses it.
            for bad in ["short".to_string(), "A".repeat(43)] {
                assert!(reply(bad).unwrap_err().to_string().starts_with("Unexpected reply"));
            }
        }

        // ---- what the sign-in form says when a provider answers its first request with an error status

        #[test]
        fn a_refused_sign_in_says_so_and_what_to_do() {
            let _held = offline();
            let shown = |code: u16, p: &dyn Provider, field: &str, value: &str| {
                let signed = fake::answering(move |_| (code, "{}".into()), || p.sign_in(&input(&[(field, value)])));
                crate::http::explain(&signed.unwrap_err(), p.name())
            };
            let token = "a".repeat(64);
            let nord = |code| shown(code, &Nord, "token", &token);
            let mullvad = |code| shown(code, &Mullvad, "account", "1234567890123456");
            let pia = |code| {
                let login = input(&[("username", "p1234567"), ("password", "x")]);
                let signed = fake::answering(move |_| (code, "{}".into()), || Pia.sign_in(&login));
                crate::http::explain(&signed.unwrap_err(), "PIA")
            };
            let airvpn = |code| {
                *airvpn::API_CALL.write().unwrap() = Arc::new(move |_, _, _| Err(Error::Status { code }));
                crate::http::explain(&AirVpn.sign_in(&input(&[("key", &token)])).unwrap_err(), "AirVPN")
            };
            for code in [400, 401, 403] {
                assert_eq!(
                    "NordVPN didn't accept this token. Create a new one in your Nord Account under NordVPN, manual setup, and paste it here.",
                    nord(code)
                );
                assert_eq!("PIA refused that username or password", pia(code));
                assert_eq!("Mullvad doesn't recognise that account number", mullvad(code));
                assert_eq!("AirVPN didn't accept that API key. Check it in the Client Area under API", airvpn(code));
            }
            // Trouble on the provider's side still says to try again later.
            assert_eq!("NordVPN couldn't sign you in right now (error 503). Try again later", nord(503));
            assert_eq!("NordVPN has had too many attempts. Wait a few minutes and try again", nord(429));
            assert_eq!("PIA couldn't sign you in right now (error 500). Try again later", pia(500));
        }

        // ---- addresses a provider's list hands over

        #[test]
        fn servers_at_local_or_malformed_addresses_are_dropped() {
            let l = mullvad::parse(&format!(
                r#"{{"locations":{{"se-got":{{"country":"Sweden","city":"Gothenburg"}}}},"wireguard":{{"relays":[
                {{"hostname":"a","location":"se-got","ipv4_addr_in":"192.168.1.1","public_key":"{KEY1}"}},
                {{"hostname":"b","location":"se-got","ipv4_addr_in":"185.65.135.9","public_key":"{KEY1}"}}]}}}}"#
            ))
            .unwrap();
            assert_eq!(vec!["b"], l.usable().map(|r| r.hostname.as_str()).collect::<Vec<_>>());

            let l = crate::providers::ivpn::parse(&format!(
                r#"{{"wireguard":[{{"gateway":"nl.gw","country_code":"NL","country":"Netherlands","city":"Amsterdam","hosts":[
                {{"hostname":"a","host":"10.1.2.3","public_key":"{KEY1}","local_ip":"172.16.0.1/12"}},
                {{"hostname":"b","host":"1.2.3.4","public_key":"{KEY1}","local_ip":"172.16.0.1/12"}}]}}]}}"#
            ))
            .unwrap();
            assert_eq!(vec!["b"], l.wireguard[0].hosts.iter().map(|h| h.hostname.as_str()).collect::<Vec<_>>());

            let air = airvpn::parse(
                r#"{"servers":[
                {"public_name":"A","country_name":"Austria","country_code":"at","location":"Vienna","ip_v4_in1":"127.0.0.1","health":"ok"},
                {"public_name":"B","country_name":"Austria","country_code":"at","location":"Vienna","ip_v4_in1":"1.2.3.5","ip_v4_in3":"10.0.0.1","health":"ok"}]}"#,
                KEY1,
            )
            .unwrap();
            assert_eq!(vec![vec!["1.2.3.5".to_string()]], air.into_iter().map(|e| e.ips).collect::<Vec<_>>());

            let ws = windscribe::parse(&format!(
                r#"{{"data":[{{"name":"X","country_code":"nl","status":1,"groups":[{{"city":"A","wg_pubkey":"{KEY1}","nodes":[
                {{"hostname":"x-1.w.com","ip3":"999.2.3.4","health":1}},{{"hostname":"x-2.w.com","ip3":"192.168.0.2","health":1}},
                {{"hostname":"x-3.w.com","ip3":"1.2.3.5","health":1}}]}}]}}]}}"#
            ))
            .unwrap();
            let kept: Vec<String> = windscribe::rows(&ws).into_iter().map(|r| r.node.hostname).collect();
            assert_eq!(vec!["x-3.w.com"], kept);

            let nord = |host: &str, station: &str| nord_server(1, host, KEY1).replace("89.187.175.235", station);
            let body = format!(
                "[{},{},{}]",
                nord("us1", "89.187.175.947235"),
                nord("us2", "10.5.0.1"),
                nord("us3", "89.187.175.235")
            );
            let place = nord_api::parse_servers(&body, true).unwrap();
            assert_eq!(vec!["us3.nordvpn.com"], place.servers.iter().map(|s| s.host.as_str()).collect::<Vec<_>>());
            // A pin must still tell a server left out from one the list no longer has.
            assert_eq!(3, place.named.len());

            let rs = crate::providers::pia::parse_regions(concat!(
                r#"{"regions":[{"id":"a","name":"A","country":"NL","servers":{"wg":[{"ip":"10.1.1.1","cn":"x"}]}},"#,
                r#"{"id":"b","name":"B","country":"NL","servers":{"wg":[{"ip":"192.168.0.1","cn":"y"},{"ip":"1.1.1.3","cn":"z"}]}}]}"#
            ))
            .unwrap();
            assert_eq!(vec!["b"], rs.iter().map(|r| r.id.as_str()).collect::<Vec<_>>());
            assert_eq!(vec!["z"], rs[0].servers.wg.iter().map(|w| w.cn.as_str()).collect::<Vec<_>>());
        }

        // ---- Windscribe, AirVPN

        fn ws_conf(endpoint: &str) -> String {
            format!(
                "[Interface]\nPrivateKey = {PRIV}\nAddress = 100.96.12.34/32\nDNS = 10.255.255.1\n\n[Peer]\nPublicKey = {KEY1}\nPresharedKey = {PSK}\nAllowedIPs = 0.0.0.0/0\nEndpoint = {endpoint}"
            )
        }

        #[test]
        fn windscribe_static_ip_configs_are_refused() {
            let _held = offline();
            *windscribe::NODE_HOSTS.write().unwrap() =
                Arc::new(|| Some(HashSet::from(["us-central-117.whiskergalaxy.com".to_string()])));
            Windscribe.sign_in(&input(&[("config", &ws_conf("us-central-117.whiskergalaxy.com:443"))])).unwrap();
            for endpoint in ["203.0.113.5:443", "static-1.whiskergalaxy.com:443", "unlisted-1.whiskergalaxy.com:443"] {
                match Windscribe.sign_in(&input(&[("config", &ws_conf(endpoint))])) {
                    Err(Error::Invalid(m)) => assert!(m.contains("Your own servers") && !m.contains(PRIV), "{m}"),
                    _ => panic!("not refused: {endpoint}"),
                }
            }
            // The list can't be read: only the endpoint's shape is checked.
            *windscribe::NODE_HOSTS.write().unwrap() = Arc::new(|| None);
            Windscribe.sign_in(&input(&[("config", &ws_conf("unlisted-1.whiskergalaxy.com:443"))])).unwrap();
        }

        /// Generated configs name the location's WireGuard host (wg_endpoint), not a node: those are ordinary configs.
        #[test]
        fn windscribe_accepts_the_locations_wire_guard_host() {
            let _held = offline();
            let hosts =
                windscribe::hosts(&windscribe::parse(&fixture("providers/windscribe_serverlist.json")).unwrap());
            assert!(
                hosts.contains("dfw-86-wg.whiskergalaxy.com") && hosts.contains("us-central-117.whiskergalaxy.com")
            );
            *windscribe::NODE_HOSTS.write().unwrap() = Arc::new(move || Some(hosts.clone()));
            let blob = Windscribe.sign_in(&input(&[("config", &ws_conf("DFW-86-WG.whiskergalaxy.com:443"))])).unwrap();
            assert!(blob.contains(PSK));
            // A byte-order mark in front (some editors write one) changes nothing.
            let marked = format!("\u{FEFF}{}", ws_conf("dfw-86-wg.whiskergalaxy.com:443").replace('\n', "\r\n"));
            assert_eq!(blob, Windscribe.sign_in(&input(&[("config", &marked)])).unwrap());
        }

        #[test]
        fn airvpn_refuses_amnezia_configs() {
            let conf = |extra: &str| {
                format!(
                    "[Interface]\nPrivateKey = {PRIV}\nAddress = 10.164.20.6/32\nDNS = 10.128.0.1\n{extra}\n\n[Peer]\nPublicKey = {KEY1}\nPresharedKey = {PSK}\nAllowedIPs = 0.0.0.0/0\nEndpoint = at.vpn.airdns.org:1637"
                )
            };
            AirVpn.sign_in(&input(&[("key", &conf(""))])).unwrap();
            for line in [
                "Jc = 4",
                "Jmin = 8",
                "Jmax=80",
                "S1 = 15",
                "S2 = 18",
                "H1 = 123456",
                "H4 = 5",
                "I1 = <b 0x00>",
                "i5 = x",
            ] {
                match AirVpn.sign_in(&input(&[("key", &conf(line))])) {
                    Err(Error::Invalid(m)) => assert!(m.contains("Amnezia") && !m.contains(PRIV), "{m}"),
                    _ => panic!("not refused: {line}"),
                }
            }
        }
    }

    /// Windscribe and ExpressVPN.
    mod key_providers_2 {
        use super::*;
        use crate::catalog::{self, Entry};
        use crate::manual;
        use crate::providers::expressvpn::{self, ExpressVpn};
        use crate::providers::windscribe::{self, Row, ServerList, Windscribe};
        use regex::Regex;

        const PRIV: &str = "cHJpdmF0ZS1wcml2YXRlLXByaXZhdGUtcHJpdmF0ZTE=";
        const PSK: &str = "cHJlc2hhcmVkLXByZXNoYXJlZC1wcmVzaGFyZWQtMTI=";
        const PEER_KEY: &str = "c2VydmVyLXNlcnZlci1zZXJ2ZXItc2VydmVyLTEyMzQ=";

        fn list() -> ServerList {
            windscribe::parse(&fixture("providers/windscribe_serverlist.json")).unwrap()
        }
        fn rows() -> Vec<Row> {
            windscribe::rows(&list())
        }
        fn express() -> Vec<Entry> {
            catalog::parse(&fixture("catalog/catalog_expressvpn.json"), "openvpn").unwrap()
        }
        fn login(user: &str, pass: &str) -> expressvpn::Account {
            expressvpn::Account { username: user.into(), password: pass.into() }
        }
        /// An ISO 3166 country code.
        fn iso(code: &str) -> bool {
            catalog::name(code).is_some()
        }

        fn ws_config(port: i32, extra: &str) -> String {
            format!(
                "[Interface]\nPrivateKey = {PRIV}\nAddress = 100.96.12.34/32\nDNS = 10.255.255.1\n\n[Peer]\nPublicKey = {PEER_KEY}\n{extra}\nAllowedIPs = 0.0.0.0/0, ::/0\nEndpoint = us-central-117.whiskergalaxy.com:{port}"
            )
        }

        /// Signed in with a config on `port`; the caller holds [`offline`], so only the endpoint's form is checked.
        fn ws(port: i32) -> windscribe::Account {
            let blob =
                Windscribe.sign_in(&input(&[("config", &ws_config(port, &format!("PresharedKey = {PSK}")))])).unwrap();
            windscribe::account(&blob).unwrap()
        }

        #[test]
        fn windscribe_countries_carry_iso_codes_and_cities() {
            let rows = rows();
            let cs = windscribe::countries(&rows);
            let names: Vec<&str> = cs.iter().map(|c| c.name.as_str()).collect();
            let mut sorted = names.clone();
            sorted.sort();
            assert_eq!(sorted, names);
            assert_eq!(
                vec!["Canada East", "Fake Antarctica", "Italy", "Japan", "Netherlands", "US Central", "US East"],
                names
            );
            assert!(cs.iter().all(|c| iso(&c.code)));
            assert_eq!(cs.len(), cs.iter().map(|c| c.id).collect::<HashSet<_>>().len());
            let italy = cs.iter().find(|c| c.name == "Italy").unwrap();
            assert_eq!(vec!["Milan", "Palermo"], italy.cities.iter().map(|c| c.name.as_str()).collect::<Vec<_>>());
            assert_eq!(
                vec![Some("Milan"), Some("Palermo")],
                italy.cities.iter().map(|c| c.key.as_deref()).collect::<Vec<_>>()
            );
            assert_eq!("US", cs.iter().find(|c| c.name == "US East").unwrap().code);
            assert_eq!(rows.len() as i32, cs.iter().map(|c| c.server_count).sum::<i32>());
        }

        #[test]
        fn windscribe_uses_ip3_and_group_key() {
            let list = list();
            let rows = windscribe::rows(&list);
            let g = &list.data.iter().find(|r| r.name == "Italy").unwrap().groups[0];
            let n = &g.nodes[0];
            let row = rows.iter().find(|r| r.node.hostname == n.hostname).unwrap();
            assert_eq!(n.ip3, row.node.ip3);
            assert_eq!(g.public_key, row.public_key);
            assert!(rows.iter().all(|r| r.node.ip3 != r.node.hostname && r.node.ip3.contains('.')));
        }

        #[test]
        fn windscribe_sign_in_keeps_the_configs_fields() {
            let _held = offline();
            let a = ws(443);
            assert_eq!(PRIV, a.private_key);
            assert_eq!(vec!["100.96.12.34/32"], a.address);
            assert_eq!(PSK, a.preshared_key);
            assert_eq!(vec!["10.255.255.1"], a.dns);
            assert_eq!(443, a.port);
            assert_eq!(65142, ws(65142).port);
            assert_eq!(1194, ws(51820).port);
        }

        #[test]
        fn windscribe_sign_in_rejects_configs_without_a_preshared_key_or_a_peer() {
            let _held = offline();
            for bad in [
                ws_config(443, ""),
                String::new(),
                format!("[Interface]\nPrivateKey = {PRIV}\nAddress = 10.0.0.2/32"),
                "PrivateKey = SECRET-KEY-TEXT".into(),
            ] {
                match Windscribe.sign_in(&input(&[("config", &bad)])) {
                    Err(Error::Invalid(m)) => assert!(!m.contains("SECRET") && !m.contains(PRIV), "{m}"),
                    _ => panic!("not refused"),
                }
            }
        }

        #[test]
        fn windscribe_country_link_picks_the_least_loaded_node() {
            let _held = offline();
            let rows = rows();
            let loc = Location { country_code: Some("NL".into()), ..by_country("windscribe", "Netherlands") };
            let l = windscribe::link(Some(&rows), &loc, &ws(443), &mut rand::rng()).unwrap();
            let best = rows.iter().filter(|r| r.region == "Netherlands").map(|r| r.node.health).min().unwrap();
            assert_eq!(best, l.server().load);
            let p = peer(&l);
            assert_eq!(format!("{}:443", l.server().ip), p.endpoint);
            assert_eq!(vec!["0.0.0.0/0"], p.allowed_ips);
            assert_eq!(vec!["100.96.12.34/32"], p.address);
            assert_eq!(vec!["10.255.255.1"], p.dns);
            assert_eq!(PRIV, p.private_key);
            assert_eq!(Some(PSK), p.preshared_key.as_deref());
            assert_eq!(l.server().public_key, p.public_key);
            assert_eq!("NL", l.server().country);
            assert_eq!(1420, p.mtu);
        }

        #[test]
        fn windscribe_city_and_region_filters() {
            let _held = offline();
            let (rows, a, rnd) = (rows(), ws(443), &mut rand::rng());
            let milan = windscribe::link(
                Some(&rows),
                &Location { region: Some("Milan".into()), ..by_country("windscribe", "Italy") },
                &a,
                rnd,
            )
            .unwrap();
            assert_eq!("Milan", milan.server().city);
            let east = windscribe::link(
                Some(&rows),
                &Location { country_code: Some("US".into()), ..by_country("windscribe", "US East") },
                &a,
                rnd,
            )
            .unwrap();
            assert!(east.server().host.starts_with("us-east"));
            assert_eq!(2, windscribe::countries(&rows).iter().filter(|c| c.code == "US").count());
            let by_code = windscribe::link(Some(&rows), &by_code("windscribe", "CA"), &a, rnd).unwrap();
            assert_eq!("CA", by_code.server().country);
            let rome = windscribe::link(
                Some(&rows),
                &Location { region: Some("Rome".into()), ..by_country("windscribe", "Italy") },
                &a,
                rnd,
            );
            assert!(rome.is_err_and(|e| is_io(&e)));
        }

        #[test]
        fn windscribe_and_express_pinned_servers_are_refreshed() {
            let _held = offline();
            let (rows, a, rnd) = (rows(), ws(443), &mut rand::rng());
            let sv = windscribe::link(Some(&rows), &by_code("windscribe", "JP"), &a, rnd).unwrap().server().clone();
            let moved = Server { ip: "203.0.113.9".into(), ..sv.clone() };
            assert_eq!(
                sv.ip,
                windscribe::link(Some(&rows), &pinned_to("windscribe", moved), &a, rnd).unwrap().server().ip
            );
            let gone = Server { host: "gone.whiskergalaxy.com".into(), ..sv.clone() };
            assert!(matches!(
                windscribe::link(Some(&rows), &pinned_to("windscribe", gone), &a, rnd),
                Err(Error::NoLongerOffered(_))
            ));
            let (express, login) = (express(), login("u", "p"));
            let ex =
                expressvpn::link(Some(&express), &by_code("expressvpn", "SE"), &login, rnd).unwrap().server().clone();
            // Its old address while the server still has it, else a current one.
            assert_eq!(
                ex.ip,
                expressvpn::link(Some(&express), &pinned_to("expressvpn", ex.clone()), &login, rnd)
                    .unwrap()
                    .server()
                    .ip
            );
            let moved = Server { ip: "203.0.113.9".into(), ..ex.clone() };
            assert_ne!(
                "203.0.113.9",
                expressvpn::link(Some(&express), &pinned_to("expressvpn", moved), &login, rnd).unwrap().server().ip
            );
            let gone = Server { host: "gone.expressnetw.com".into(), ..ex.clone() };
            assert!(matches!(
                expressvpn::link(Some(&express), &pinned_to("expressvpn", gone), &login, rnd),
                Err(Error::NoLongerOffered(_))
            ));
            // Nothing but a dotted IPv4 goes into the profile, a saved pinned address included.
            for bad in ["1.2.3.4\nscript-security 2", "1.2.3", "1.2.3.256", "a.b.c.d", " 1.2.3.4", "١.2.3.4"] {
                let pinned = pinned_to("expressvpn", Server { ip: bad.into(), ..ex.clone() });
                assert!(matches!(expressvpn::link(None, &pinned, &login, rnd), Err(Error::BadAddress(_))), "{bad}");
            }
        }

        #[test]
        fn windscribe_pinned_server_needs_no_list() {
            let _held = offline();
            let sv = windscribe::link(Some(&rows()), &by_code("windscribe", "JP"), &ws(443), &mut rand::rng())
                .unwrap()
                .server()
                .clone();
            let again =
                windscribe::link(None, &pinned_to("windscribe", sv.clone()), &ws(80), &mut rand::rng()).unwrap();
            assert_eq!(&sv, again.server());
            assert_eq!(format!("{}:80", sv.ip), peer(&again).endpoint);
        }

        #[test]
        fn windscribe_skips_nodes_without_wireguard() {
            let body = format!(
                r#"{{"data":[{{"name":"X","country_code":"nl","status":1,"groups":[
                {{"city":"A","wg_pubkey":"","nodes":[{{"hostname":"x-1.w.com","ip3":"1.2.3.4","health":1}}]}},
                {{"city":"B","wg_pubkey":"{PEER_KEY}","nodes":[{{"hostname":"x-2.w.com","ip3":"","health":1}},{{"hostname":"x-3.w.com","ip3":"1.2.3.5","health":2}}]}}]}},
                {{"name":"Down","country_code":"de","status":0,"groups":[{{"city":"C","wg_pubkey":"{PEER_KEY}","nodes":[{{"hostname":"d.w.com","ip3":"1.2.3.6"}}]}}]}}]}}"#
            );
            let r = windscribe::rows(&windscribe::parse(&body).unwrap());
            assert_eq!(vec!["x-3.w.com"], r.iter().map(|r| r.node.hostname.as_str()).collect::<Vec<_>>());
            assert_eq!("NL", r[0].code);
            let e = windscribe::parse("SECRET-LIST").unwrap_err();
            assert!(is_io(&e) && !e.to_string().contains("SECRET"));
        }

        #[test]
        fn express_skips_entries_without_strict_ipv4() {
            let dotted = Regex::new(r"^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$").unwrap();
            let valid = express().into_iter().find(|e| e.ips.iter().any(|ip| dotted.is_match(ip))).unwrap();
            let invalid =
                Entry { hostname: "bad.example".into(), ips: vec!["1.2.3.999".into()], load: 0, ..valid.clone() };
            let (loc, login) = (Location::of("expressvpn"), login("u", "p"));
            assert_eq!(
                valid.hostname,
                expressvpn::link(Some(&[invalid.clone(), valid.clone()]), &loc, &login, &mut rand::rng())
                    .unwrap()
                    .server()
                    .host
            );
            match expressvpn::link(Some(&[invalid]), &loc, &login, &mut rand::rng()) {
                Err(e @ Error::Io(_)) => assert!(e.to_string().starts_with("No ExpressVPN server")),
                other => panic!("{other:?}"),
            }
        }

        #[test]
        fn express_countries_carry_iso_codes() {
            let express = express();
            let cs = expressvpn::countries(&express);
            let names: Vec<&str> = cs.iter().map(|c| c.name.as_str()).collect();
            let mut sorted = names.clone();
            sorted.sort();
            assert_eq!(sorted, names);
            let bad: Vec<_> = cs.iter().filter(|c| !iso(&c.code)).collect();
            assert!(bad.is_empty(), "not ISO: {bad:?}");
            let code = |name: &str| cs.iter().find(|c| c.name == name).unwrap().code.clone();
            assert_eq!("US", code("USA"));
            assert_eq!("GB", code("UK"));
            assert_eq!("IN", code("India (via UK)"));
            assert_eq!("HK", code("Hong Kong"));
            assert_eq!("TR", code("Turkey"));
            assert!(cs.iter().find(|c| c.name == "USA").unwrap().cities.len() >= 3);
            assert_eq!(express.len() as i32, cs.iter().map(|c| c.server_count).sum::<i32>());
        }

        #[test]
        fn express_link_parses_into_an_openvpn_endpoint() {
            let (express, login, rnd) = (express(), login("user1", "pass1"), &mut rand::rng());
            let l = expressvpn::link(
                Some(&express),
                &Location { region: Some("Amsterdam".into()), ..by_country("expressvpn", "Netherlands") },
                &login,
                rnd,
            )
            .unwrap();
            assert_eq!("Amsterdam", l.server().city);
            assert_eq!("NL", l.server().country);
            assert_eq!(
                "NL",
                expressvpn::link(Some(&express), &by_code("expressvpn", "NL"), &login, rnd).unwrap().server().country
            );
            assert!(l.server().host.ends_with(".expressnetw.com"));
            assert!(express.iter().find(|e| e.hostname == l.server().host).unwrap().ips.contains(&l.server().ip));
            let Link::Ovpn { profile, .. } = &l else { panic!("not OpenVPN") };
            assert_eq!(("user1", "pass1"), (profile.username.as_str(), profile.password.as_str()));
            let e = manual::ovpn_endpoint("express", profile).unwrap();
            assert_eq!("openvpn-client", text(&e, "type"));
            assert_eq!(l.server().ip, text(&e, "server"));
            assert_eq!("1195", text(&e, "server_port"));
            assert_eq!("udp", text(&e, "network"));
            assert_eq!("user1", text(&e, "username"));
            assert_eq!("SHA512", text(&e, "auth"));
            assert_eq!(
                vec!["AES-256-GCM", "AES-256-CBC", "AES-128-GCM"],
                e["data_ciphers"].as_array().unwrap().iter().map(|c| c.as_str().unwrap()).collect::<Vec<_>>()
            );
            assert_eq!("AES-256-GCM", text(&e, "data_ciphers_fallback"));
            assert_eq!("1200", text(&e, "mss_fix"));
            assert_eq!("1300", text(&e, "fragment"));
            let tls = e["tls"].as_object().unwrap();
            assert_eq!("Server", text(tls, "server_name"));
            assert_eq!("name-prefix", text(tls, "server_name_type"));
            assert_eq!("server", text(tls, "remote_certificate_tls"));
            assert!(tls.contains_key("client_certificate"));
            assert!(text(tls, "client_key").starts_with("-----BEGIN RSA PRIVATE KEY-----"));
            assert_eq!(2, text(tls, "certificate").matches("BEGIN CERTIFICATE").count());
            let wrap = tls["control_wrap"].as_object().unwrap();
            assert_eq!("tls_auth", text(wrap, "type"));
            assert_eq!("client", text(wrap, "direction"));
            let hex = Regex::new("^[0-9a-f]{32}$").unwrap();
            assert_eq!(16, text(wrap, "key").lines().filter(|l| hex.is_match(l)).count());
        }

        #[test]
        fn express_sign_in_checks_the_format_only() {
            let a = expressvpn::account(
                &ExpressVpn.sign_in(&input(&[("username", " abc123 "), ("password", "pw")])).unwrap(),
            )
            .unwrap();
            assert_eq!("abc123", a.username);
            for bad in [
                [("username", ""), ("password", "x")],
                [("username", "a"), ("password", "b c")],
                [("username", "a\nb"), ("password", "SECRET")],
            ] {
                match ExpressVpn.sign_in(&input(&bad)) {
                    Err(Error::Invalid(m)) => assert!(!m.contains("SECRET")),
                    _ => panic!("not refused"),
                }
            }
        }

        #[test]
        fn express_pinned_server_keeps_its_address() {
            let (login, rnd) = (login("u", "p"), &mut rand::rng());
            let sv =
                expressvpn::link(Some(&express()), &by_code("expressvpn", "SE"), &login, rnd).unwrap().server().clone();
            let l = expressvpn::link(None, &pinned_to("expressvpn", sv.clone()), &login, rnd).unwrap();
            assert_eq!(&sv, l.server());
            let Link::Ovpn { profile, .. } = &l else { panic!("not OpenVPN") };
            assert!(profile.config.contains(&format!("remote {} 1195", sv.ip)));
        }

        #[test]
        fn sing_box_accepts_windscribe_endpoints() {
            let _held = offline();
            let rows = rows();
            for (name, loc) in [("us", by_country("windscribe", "US East")), ("nl", by_code("windscribe", "NL"))] {
                let l = windscribe::link(Some(&rows), &loc, &ws(443), &mut rand::rng()).unwrap();
                let tag = format!("ws-{name}");
                sing_box_check(&sing_box_config(&format!("windscribe-{name}"), &tag, wg(&tag, peer(&l))));
            }
        }

        #[test]
        fn sing_box_accepts_expressvpn_endpoints() {
            let express = express();
            for (name, loc) in [
                ("nl", by_country("expressvpn", "Netherlands")),
                ("us", Location { region: Some("Atlanta".into()), ..by_country("expressvpn", "USA") }),
            ] {
                let l = expressvpn::link(Some(&express), &loc, &login("user1", "pass1"), &mut rand::rng()).unwrap();
                let Link::Ovpn { profile, .. } = &l else { panic!("not OpenVPN") };
                let tag = format!("ev-{name}");
                sing_box_check(&sing_box_config(
                    &format!("expressvpn-{name}"),
                    &tag,
                    Value::Object(manual::ovpn_endpoint(&tag, profile).unwrap()),
                ));
            }
        }
    }
}
