//! What a setup is: routes, exits, apps, profiles and settings, as the saved files hold them. The JSON is the one the
//! earlier (JVM) app wrote, field for field, so an existing setup opens unchanged: defaults and empty values are left
//! out, unknown keys are ignored.

use crate::manual;
use crate::providers::{Provider, nord, proton};
use indexmap::{IndexMap, IndexSet};
use regex::Regex;
use serde::de::Error as _;
use serde::{Deserialize, Deserializer, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashSet};
use std::sync::LazyLock;
use unicode_segmentation::UnicodeSegmentation;

pub const DIRECT: &str = "direct";
/// An app or website that gets nothing at all, chosen as a route is: never a route's id, nor a default.
pub const BLOCK: &str = "block";
pub const MAX_PROFILES: usize = 20;
/// The profile the tray and the command line save a setup in no profile as before switching, as they can't ask (an older
/// one is replaced).
pub const PREVIOUS: &str = "Previous";
/// A profile name's length in characters people see: an emoji or an accented letter counts once.
pub const PROFILE_NAME: usize = 12;
/// The kinds of network a profile can follow ([`Setup::on_net`]).
pub const WIFI: &str = "wifi";
pub const CABLE: &str = "ethernet";
/// The most Wi-Fi names with a profile of their own ([`Setup::on_wifi`]), and the most trusted ones ([`Home::trusted_wifi`]).
pub const MAX_WIFI_RULES: usize = 64;
/// The current [`Setup::version`]: 1 up to 2.8.2, 2 since the port of 3.7.4. The store keeps a copy of an older setup.
pub const VERSION: i32 = 2;
/// The version of a setup that uses NetBird ([`Setup::stamped`]): an earlier build would take its exit routes for a
/// provider's.
pub const WITH_NETBIRD: i32 = 3;

fn is_default<T: Default + PartialEq>(v: &T) -> bool {
    *v == T::default()
}

/// Whether `name` can be a Wi-Fi network's in a rule. Names are kept as they are, case and spaces included, so a rule
/// matches that network and no other: none that is blank, holds a control character, or is longer than the 32 bytes a
/// Wi-Fi name can be.
pub fn wifi_name(name: &str) -> bool {
    !name.trim().is_empty() && name.len() <= 32 && !name.chars().any(char::is_control)
}

/// Where a route exits. Only `provider` set = that provider's fastest server anywhere.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq, Hash)]
#[serde(rename_all = "camelCase", default)]
pub struct Location {
    #[serde(skip_serializing_if = "is_nord")]
    pub provider: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub country_id: Option<i32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub country_code: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub country: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub city_id: Option<i32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub city: Option<String>,
    /// Provider-specific region/city id (e.g. Mullvad "se-got", PIA "de-frankfurt").
    #[serde(skip_serializing_if = "Option::is_none")]
    pub region: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub group: Option<String>,
    /// One of its provider's [`crate::providers::Provider::protocols`] (NordVPN, AirVPN): none = the default, else
    /// openvpn_udp / openvpn_tcp, or AirVPN's [`crate::providers::AUTO_PROTOCOL`].
    #[serde(skip_serializing_if = "Option::is_none")]
    pub protocol: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pinned: Option<Server>,
}

fn is_nord(p: &str) -> bool {
    p == "nord"
}

impl Default for Location {
    fn default() -> Self {
        Location {
            provider: "nord".into(),
            country_id: None,
            country_code: None,
            country: None,
            city_id: None,
            city: None,
            region: None,
            group: None,
            protocol: None,
            pinned: None,
        }
    }
}

impl Location {
    /// A provider's country, as the Kotlin `Location(provider, countryId, countryCode, country)` constructor made one.
    pub fn country(provider: &str, id: i32, code: &str, name: &str) -> Self {
        Location {
            provider: provider.into(),
            country_id: Some(id),
            country_code: Some(code.into()),
            country: Some(name.into()),
            ..Default::default()
        }
    }

    pub fn of(provider: &str) -> Self {
        Location { provider: provider.into(), ..Default::default() }
    }

    pub fn label(&self) -> String {
        if let Some(name) = self.pin_name() {
            return name;
        }
        match (&self.city, &self.country) {
            (Some(city), country) => format!("{} · {}", country.as_deref().unwrap_or("null"), city),
            (None, Some(country)) => country.clone(),
            (None, None) => self.anywhere().into(),
        }
    }

    /// The city of a pinned PIA server: servers in two of them can share a name.
    pub fn pin_city(&self) -> Option<&str> {
        let city = self.pinned.as_ref().filter(|_| self.provider == "pia").map(|p| p.city.as_str());
        city.filter(|c| !c.trim().is_empty())
    }

    /// The pinned server's name, a PIA one's after its city.
    pub fn pin_name(&self) -> Option<String> {
        let name = &self.pinned.as_ref()?.name;
        Some(self.pin_city().map_or_else(|| name.clone(), |c| format!("{c} · {name}")))
    }

    /// What a place without a country is called: one of Proton's says which of its servers it is.
    pub fn anywhere(&self) -> &'static str {
        match self.group.as_deref() {
            Some(proton::CONFIGURED) => proton::CONFIGURED_NAME,
            Some(proton::CATALOGUE | proton::DIRECT) => "Automatic",
            _ => "Fastest",
        }
    }

    pub fn code(&self) -> String {
        self.country_code.clone().unwrap_or_else(|| "··".into())
    }

    /// What makes two locations the same place: Nord ids are Nord's own; other providers' ids are derived and changed
    /// once (positions → [`stable_id`]), so those compare by code, city and region instead. Pins compare by server name.
    pub fn ident(&self) -> Location {
        let nord = self.provider == "nord";
        Location {
            country_id: self.country_id.filter(|_| nord),
            city_id: self.city_id.filter(|_| nord),
            pinned: self.pinned.as_ref().map(|p| Server {
                name: p.name.clone(),
                host: String::new(),
                ip: String::new(),
                public_key: String::new(),
                load: -1,
                city: self.pin_city().unwrap_or_default().into(),
                country: String::new(),
                note: Note::default(),
            }),
            ..self.clone()
        }
    }

    /// How a location is remembered as a favourite: its [`Location::ident`], as [`Location::favorite`] saves it.
    pub fn fav_key(&self) -> Location {
        self.ident().favorite()
    }

    /// This location as a favourite: whole (a pinned server keeps its address and key, to connect to it later), without
    /// server type or protocol. Proton's keeps the list it is on, and a NordVPN server its server type: a country or
    /// city is one of every type.
    pub fn favorite(&self) -> Location {
        let group = match &self.group {
            g if self.provider == "nord" && self.pinned.is_some() => {
                Some(g.clone().unwrap_or_else(|| nord::STANDARD.into()))
            }
            g => g.clone().filter(|_| proton::of(&self.provider).is_some()),
        };
        Location { group, protocol: None, ..self.clone() }
    }

    /// Whether this saved favourite is `l`. One saved before it kept its NordVPN server type, or Proton's third-party
    /// list, is of the one `l` has.
    pub fn is_favorite(&self, l: &Location) -> bool {
        let of = |g: &String| self.provider == "nord" || g == proton::CATALOGUE;
        let group = self.group.clone().or_else(|| l.group.clone().filter(of));
        Location { group, ..self.clone() }.fav_key() == l.fav_key()
    }
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq, Hash, Default)]
#[serde(rename_all = "camelCase")]
pub struct Server {
    pub name: String,
    pub host: String,
    pub ip: String,
    pub public_key: String,
    pub load: i32,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub city: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub country: String,
    #[serde(skip)]
    pub note: Note,
}

/// What a provider says about one of its servers ("Low packet loss", the hosting company), for the server list only:
/// never saved, and two servers are the same whatever their notes say.
#[derive(Clone, Debug, Default)]
pub struct Note {
    pub text: String,
    /// The text names a problem, so the server is listed after the others.
    pub problem: bool,
}

impl PartialEq for Note {
    fn eq(&self, _: &Note) -> bool {
        true
    }
}

impl Eq for Note {}

impl std::hash::Hash for Note {
    fn hash<H: std::hash::Hasher>(&self, _: &mut H) {}
}

/// A plain WireGuard peer, e.g. a FRITZ!Box export.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq, Hash)]
#[serde(rename_all = "camelCase")]
pub struct WgPeer {
    pub name: String,
    pub private_key: String,
    pub address: Vec<String>,
    pub public_key: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preshared_key: Option<String>,
    pub endpoint: String,
    pub allowed_ips: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dns: Vec<String>,
    #[serde(default = "default_mtu", skip_serializing_if = "is_default_mtu")]
    pub mtu: i32,
    /// Seconds between keepalives as an imported config asks (0 = none); none = unbraid's 25.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub keepalive: Option<i32>,
    /// Carried inside V2Ray (VMess over TCP, dressed as web traffic) to this server, for networks that block VPNs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vmess: Option<Vmess>,
    /// Carried inside a UDP Shadowsocks hop to this server, which takes it to WireGuard at the endpoint's port.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ss: Option<SsHop>,
    /// Random packets the engine sends before each handshake ([`crate::providers::JUNK`]); 0 = none.
    #[serde(default, skip_serializing_if = "is_default")]
    pub junk: i32,
}

/// A provider's V2Ray server for a disguised WireGuard tunnel: address, TCP port and the account-wide user id.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq, Hash)]
pub struct Vmess {
    pub server: String,
    pub port: i32,
    pub uuid: String,
}

/// A provider's Shadowsocks hop for a disguised WireGuard tunnel: address, UDP port, method and password.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq, Hash)]
pub struct SsHop {
    pub server: String,
    pub port: i32,
    pub method: String,
    pub password: String,
}

impl SsHop {
    /// Whether this hop can be used: a server on the internet, a port, a password, and a method that authenticates what
    /// it carries (the engine refuses the older ones).
    pub fn valid(&self) -> bool {
        crate::addr::server(&self.server)
            && (1..=65535).contains(&self.port)
            && ["aes-128-gcm", "aes-256-gcm", "chacha20-ietf-poly1305"].contains(&self.method.as_str())
            && !self.password.is_empty()
    }
}

/// How a server takes a disguised tunnel ([`crate::providers::DISGUISE_OPT`]): its V2Ray server, and the WireGuard port
/// behind it.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq, Hash)]
#[serde(rename_all = "camelCase")]
pub struct Disguise {
    pub vmess: Vmess,
    pub wg_port: i32,
}

fn default_mtu() -> i32 {
    1420
}
fn is_default_mtu(m: &i32) -> bool {
    *m == 1420
}

impl WgPeer {
    pub fn new(
        name: &str,
        private_key: &str,
        address: Vec<String>,
        public_key: &str,
        endpoint: &str,
        allowed_ips: Vec<String>,
    ) -> Self {
        WgPeer {
            name: name.into(),
            private_key: private_key.into(),
            address,
            public_key: public_key.into(),
            preshared_key: None,
            endpoint: endpoint.into(),
            allowed_ips,
            dns: vec![],
            mtu: 1420,
            keepalive: None,
            vmess: None,
            ss: None,
            junk: 0,
        }
    }
}

/// An imported OpenVPN profile (ExpressVPN, CyberGhost…): the raw .ovpn plus its login.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq, Hash)]
#[serde(rename_all = "camelCase")]
pub struct OvpnProfile {
    pub name: String,
    pub config: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub username: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub password: String,
}

/// A Shadowsocks server (e.g. an Outline access key).
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq, Hash)]
#[serde(rename_all = "camelCase")]
pub struct SsProfile {
    pub name: String,
    pub server: String,
    pub port: i32,
    pub method: String,
    pub password: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub plugin: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub plugin_opts: Option<String>,
}

impl SsProfile {
    /// Its name as shown and as a backup without keys has it: never one that holds a server's link, password and all.
    pub fn label(&self) -> String {
        if manual::has_link(&self.name) { "Shadowsocks".into() } else { self.name.clone() }
    }
}

/// A FortiGate SSL VPN gateway, the one FortiClient and openfortivpn connect to: `gateway` is "host" or "host:port"
/// (443 when left out). `trusted_cert` is openfortivpn's: the SHA-256 of the gateway's certificate, in lower-case hex;
/// none = the computer's trusted authorities decide ([`crate::fortinet`]).
#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq, Eq, Hash)]
#[serde(rename_all = "camelCase")]
pub struct FortiProfile {
    pub name: String,
    pub gateway: String,
    pub username: String,
    pub password: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub realm: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub trusted_cert: Vec<String>,
}

/// A SOCKS5 proxy a program of this user runs on this computer, at 127.0.0.1 only: `ssh -D`, a proxy client
/// ([`crate::socks5`]). `username` and `password` are both set or both empty.
#[derive(Serialize, Deserialize, Clone, Default, PartialEq, Eq, Hash)]
#[serde(rename_all = "camelCase")]
pub struct Socks5Profile {
    pub name: String,
    pub port: i32,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub username: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub password: String,
    /// UDP goes through it too. Off until the user allows it: nothing here can tell whose the port is that a proxy
    /// names for it.
    #[serde(default, skip_serializing_if = "is_default")]
    pub allow_udp: bool,
    /// The program that runs it, as the key [`Setup::apps`] has for an app: kept on Direct ([`Setup::proxies_direct`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub program: Option<String>,
}

impl Socks5Profile {
    /// Why it can only carry the apps on it while the program that runs it isn't known; none once it is.
    pub fn unnamed(&self) -> Option<String> {
        self.program.is_none().then(|| {
            format!(
                "Name the program that runs {} first. unbraid then keeps it on Direct, so its own traffic never goes \
                 back into the proxy.",
                self.name
            )
        })
    }
}

// Without its login, which no log may have.
impl std::fmt::Debug for Socks5Profile {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Socks5Profile(127.0.0.1:{}, udp={})", self.port, self.allow_udp)
    }
}

/// One exit. Exactly one source: a provider `loc`, an imported `wg`/`ovpn`/`ss`/`forti`/`socks5` server, `ts_exit`, a
/// Tailscale exit node (name or 100.x address) reached through the built-in Tailscale client, or `nb_exit`, a NetBird one.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq, Hash)]
#[serde(rename_all = "camelCase")]
pub struct Route {
    pub id: String,
    #[serde(default, skip_serializing_if = "is_default")]
    pub loc: Location,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wg: Option<WgPeer>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ovpn: Option<OvpnProfile>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ss: Option<SsProfile>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub forti: Option<FortiProfile>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub socks5: Option<Socks5Profile>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ts_exit: Option<String>,
    /// Display name of the `ts_exit` node; `ts_exit` itself holds its tailnet IP so similarly named nodes can't be confused.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ts_name: Option<String>,
    /// A NetBird exit node by its network ID, reached through the built-in NetBird client.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nb_exit: Option<String>,
    /// Display name of the `nb_exit` node (its routing peer).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nb_name: Option<String>,
    #[serde(default, skip_serializing_if = "is_default")]
    pub hue: i32,
    /// The provider's own blocking for this route only: none follows the provider's page ([`Setup::protects`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub filter: Option<bool>,
    /// The saved [`OwnServer`] whose config `wg`/`ovpn`/`ss` is a copy of, so renaming or removing it reaches this route.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub own: Option<String>,
    /// Domains (each with the names under it) and IPv4 networks this route carries for every app, before any app's own
    /// route, while the profile in use lists it ([`crate::compiler::destinations`] writes them).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub destinations: Vec<String>,
    /// The domains in `destinations` are looked up on this VPN's own DNS even while unbraid's filter answers for VPN
    /// routes.
    #[serde(default, skip_serializing_if = "is_default")]
    pub vpn_dns: bool,
    /// The user's choice of whether this own server is checked for internet access ([`Route::checks_internet`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub check_internet: Option<bool>,
    /// The route this one's WireGuard tunnel goes through first ("Via"): that one's server sees the computer's address,
    /// this one's only the other server's. Two hops at most; none = straight to its server.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub via: Option<String>,
    /// With `via`: one tunnel, which the provider forwards from the first server to this one (its own multi-hop), instead
    /// of two. The first route then needs no tunnel of its own.
    #[serde(default, skip_serializing_if = "is_default")]
    pub via_native: bool,
    /// Its own server came from a backup without keys: blocked until that server gets its config again
    /// ([`OwnServer::keyless`]).
    #[serde(default, skip_serializing_if = "is_default")]
    pub keyless: bool,
}

impl Route {
    /// The own server this route goes through, as it holds its config: the reverse of [`OwnServer::on`].
    pub fn server(&self) -> OwnServer {
        OwnServer {
            id: self.own.clone().unwrap_or_default(),
            wg: self.wg.clone(),
            ovpn: self.ovpn.clone(),
            ss: self.ss.clone(),
            forti: self.forti.clone(),
            socks5: self.socks5.clone(),
            keyless: self.keyless,
        }
    }

    pub fn new(id: &str, loc: Location) -> Self {
        Route {
            id: id.into(),
            loc,
            wg: None,
            ovpn: None,
            ss: None,
            forti: None,
            socks5: None,
            ts_exit: None,
            ts_name: None,
            nb_exit: None,
            nb_name: None,
            hue: 0,
            filter: None,
            own: None,
            destinations: vec![],
            vpn_dns: false,
            check_internet: None,
            via: None,
            via_native: false,
            keyless: false,
        }
    }

    /// Whether this route's server is one of the user's own, which may only reach a private network by design.
    pub fn own_server(&self) -> bool {
        self.imported() && !self.mesh_exit()
    }

    /// An exit node of the built-in Tailscale or NetBird client: no tunnel or keys of its own.
    pub fn mesh_exit(&self) -> bool {
        self.ts_exit.is_some() || self.nb_exit.is_some()
    }

    /// Whether the health checks look for the internet through this own server: as chosen, else as its config says. One
    /// that takes all traffic does; a FortiGate profile doesn't say, and many gateways only reach the work network.
    pub fn checks_internet(&self) -> bool {
        self.own_server()
            && self.check_internet.unwrap_or_else(|| match (&self.wg, &self.ovpn) {
                (Some(w), _) => crate::wg_conf::require_full_tunnel(w).is_ok(),
                (None, Some(o)) => {
                    let redirects = |l: &str| l.trim().to_lowercase().starts_with("redirect-gateway");
                    o.config.lines().any(redirects)
                }
                (None, None) => self.ss.is_some() || self.socks5.is_some(),
            })
    }

    pub fn name(&self) -> String {
        if let Some(w) = &self.wg {
            return w.name.clone();
        }
        if let Some(o) = &self.ovpn {
            return o.name.clone();
        }
        if let Some(s) = &self.ss {
            return s.label();
        }
        if let Some(f) = &self.forti {
            return f.name.clone();
        }
        if let Some(p) = &self.socks5 {
            return p.name.clone();
        }
        self.ts_name
            .clone()
            .or_else(|| self.ts_exit.clone())
            .or_else(|| self.nb_name.clone())
            .or_else(|| self.nb_exit.clone())
            .or_else(|| self.loc.country.clone())
            .unwrap_or_else(|| self.loc.anywhere().into())
    }

    /// [`Route::name`], or the server a provider's route is pinned to: two routes in one country read apart.
    pub fn choice_name(&self) -> String {
        let pin = self.loc.pin_name().filter(|n| !self.imported() && !n.is_empty());
        pin.unwrap_or_else(|| self.name())
    }

    pub fn code(&self) -> String {
        if self.wg.is_some() {
            "WG".into()
        } else if self.ovpn.is_some() {
            "OV".into()
        } else if self.ss.is_some() {
            "SS".into()
        } else if self.forti.is_some() {
            "FG".into()
        } else if self.socks5.is_some() {
            "S5".into()
        } else if self.ts_exit.is_some() {
            "TS".into()
        } else if self.nb_exit.is_some() {
            "NB".into()
        } else {
            self.loc.code()
        }
    }

    /// Not tied to a provider account.
    pub fn imported(&self) -> bool {
        self.wg.is_some()
            || self.ovpn.is_some()
            || self.ss.is_some()
            || self.forti.is_some()
            || self.socks5.is_some()
            || self.mesh_exit()
    }

    /// Who carries this route: the provider, or the kind of own server.
    pub fn source(&self) -> String {
        if self.wg.is_some() {
            "WireGuard".into()
        } else if self.ovpn.is_some() {
            "OpenVPN".into()
        } else if self.ss.is_some() {
            "Shadowsocks".into()
        } else if self.forti.is_some() {
            "FortiGate".into()
        } else if self.socks5.is_some() {
            "SOCKS5".into()
        } else if self.ts_exit.is_some() {
            "Tailscale".into()
        } else if self.nb_exit.is_some() {
            "NetBird".into()
        } else {
            crate::providers::short(&self.loc.provider)
        }
    }
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq, Default)]
#[serde(rename_all = "camelCase", default)]
pub struct Home {
    #[serde(skip_serializing_if = "is_default")]
    pub tailscale: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ts_auth_key: Option<String>,
    /// Self-hosted coordination server (Headscale); none = Tailscale's.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ts_control_url: Option<String>,
    /// LANs behind a Tailscale subnet router, e.g. 192.168.178.0/24. Reached through Tailscale even on other Wi-Fi.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub subnets: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub wg: Option<WgPeer>,
    /// A Headscale server's DNS suffix the user allowed to answer every app's lookups under it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ts_suffix_allowed: Option<String>,
    /// Domains reached through Tailscale, e.g. a company's behind a subnet router: their lookups (names under them too)
    /// go to the tailnet's DNS and their connections through Tailscale, whichever app makes them.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub domains: Vec<String>,
    /// The tailnet's own DNS rules as last read from a running Tailscale ([`crate::ts_dns`]); none = none read yet.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ts_dns: Option<TailnetDns>,
    /// Files other devices send here (Taildrop) are refused; they arrive unless the user switched that off.
    #[serde(skip_serializing_if = "is_default")]
    pub ts_receive_off: bool,
    /// Pause on trusted Wi-Fi: on the networks in `trusted_wifi`, the ranges of `wg` go straight onto the local network
    /// instead of through its tunnel. Off until the user turns it on.
    #[serde(skip_serializing_if = "is_default")]
    pub pause_on_wifi: bool,
    /// The Wi-Fi networks where the pause applies, by name ([`wifi_name`]).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub trusted_wifi: Vec<String>,
    /// NetBird's peers and routed networks for every app; its exit nodes need the sign-in only ([`Home::netbird_ready`]).
    #[serde(skip_serializing_if = "is_default")]
    pub netbird: bool,
    /// NetBird's management server (https://), self-hosted or NetBird's own.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub nb_management_url: Option<String>,
    /// NetBird setup key: registers this computer while its server doesn't know it. Erased once the server took it: from
    /// then on the device key alone signs in.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub nb_setup_key: Option<String>,
    /// Only a setup key is saved so far: no server has taken this computer yet, so the server, key and name can change.
    #[serde(skip_serializing_if = "is_default")]
    pub nb_new: bool,
    /// This computer's NetBird WireGuard key, made here. Sealed with the rest of the setup and never in a backup, so
    /// NetBird itself keeps nothing on disk.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub nb_private_key: Option<String>,
    /// When this computer last signed in to NetBird with a browser (epoch seconds); none = with a setup key.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub nb_browser_sign_in: Option<i64>,
    /// The host of the browser sign-in page the user has open now, which may be another than the server's own. Never
    /// saved: a sign-in ends with the program.
    #[serde(skip)]
    pub nb_sign_in_host: Option<String>,
    /// The browser that page is open in, when the user let it out directly until the sign-in ends: the page may send it on
    /// to any host.
    #[serde(skip)]
    pub nb_sign_in_app: Option<String>,
    /// The name this computer gives NetBird as it signs in; none = "unbraid". NetBird keeps the first one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub nb_host: Option<String>,
    /// The DNS domain of the user's own NetBird server that they allowed to answer every app's lookups under it. NetBird's
    /// own servers need none. Cleared with the server it belongs to.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub nb_suffix_allowed: Option<String>,
    /// NetBird's own DNS rules as last read from a running NetBird ([`crate::nb_status::NbStatus::dns_routes`]). A route's
    /// servers with `tailnet` are the ones NetBird reaches.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub nb_dns: Vec<TsDnsRoute>,
    /// Its server doesn't accept this computer any more: the names of `nb_dns` are refused until NetBird runs again.
    #[serde(skip_serializing_if = "is_default")]
    pub nb_refused: bool,
    /// The user's DNS servers reached through NetBird, which stay there even if its routing peer withdraws the network.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub nb_filter: Vec<String>,
}

impl Home {
    /// These settings after `old`: the pause and its networks stay only with the same home peer. Another one (its public
    /// key changed) can't be trusted where the old one was; an edited endpoint or name keeps them.
    pub fn trust_following(self, old: &Home) -> Home {
        let key = |h: &Home| h.wg.as_ref().map(|w| w.public_key.clone());
        if key(&self) == key(old) { self } else { Home { pause_on_wifi: false, trusted_wifi: vec![], ..self } }
    }

    /// NetBird can start: a management server and this computer's key are set.
    pub fn netbird_ready(&self) -> bool {
        self.nb_management_url.is_some() && self.nb_private_key.is_some()
    }

    /// Before this computer is signed in: another management server gets neither the setup key nor the device key meant for
    /// the last one, nor the domain the user let the last one answer under.
    pub fn nb_server(self, url: Option<String>) -> Home {
        if url == self.nb_management_url {
            return self;
        }
        Home {
            nb_management_url: url,
            nb_setup_key: None,
            nb_private_key: None,
            nb_new: false,
            nb_suffix_allowed: None,
            nb_refused: false,
            nb_filter: vec![],
            ..self
        }
    }

    /// What a browser sign-in under way lets out past the NetBird exit: its page's host, and its browser.
    pub fn nb_sign_in(&self) -> (Option<&str>, Option<&str>) {
        (self.nb_sign_in_host.as_deref(), self.nb_sign_in_app.as_deref())
    }

    /// Signed out of NetBird: its server, keys and rules go.
    pub fn without_netbird(self) -> Home {
        Home {
            netbird: false,
            nb_management_url: None,
            nb_setup_key: None,
            nb_new: false,
            nb_private_key: None,
            nb_browser_sign_in: None,
            nb_sign_in_host: None,
            nb_sign_in_app: None,
            nb_host: None,
            nb_suffix_allowed: None,
            nb_dns: vec![],
            nb_refused: false,
            nb_filter: vec![],
            ..self
        }
    }

    /// Which NetBird account (server and device) this is, without the key itself; none when signed out.
    pub fn nb_account(&self) -> Option<String> {
        let (url, key) = (self.nb_management_url.as_ref()?, self.nb_private_key.as_ref()?);
        Some(Sha256::digest(format!("{url}\n{key}")).iter().take(12).map(|b| format!("{b:02x}")).collect())
    }
}

/// A tailnet's split DNS settings and whose they are: the control server, tailnet and user the engine reported them for.
/// Forgotten when Tailscale is signed out or its server changes.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct TailnetDns {
    pub control_url: String,
    pub tailnet: String,
    pub user: String,
    pub routes: Vec<TsDnsRoute>,
    /// Whether a running Tailscale has reported these rules since the sign-in was last in doubt. A tailnet may report no
    /// name and no user at all (Headscale often does), so whose they are can't be checked by name: until confirmed, their
    /// names are refused rather than answered for a sign-in they may not belong to.
    #[serde(default = "yes", skip_serializing_if = "is_true")]
    pub confirmed: bool,
}

/// Names ending in `names` are answered by `servers`, in the admin's order; none = Tailscale answers them itself.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct TsDnsRoute {
    pub names: String,
    pub servers: Vec<TsDnsServer>,
    /// False: listed only, never applied (the root ".", a name no rule can have, the MagicDNS domain with resolvers).
    #[serde(default = "yes", skip_serializing_if = "is_true")]
    pub applies: bool,
}

/// One resolver as the tailnet gives it: `addr` as written ("" = a damaged entry, which no lookup may use), and whether the
/// engine reaches it through the tailnet.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct TsDnsServer {
    pub addr: String,
    pub tailnet: bool,
}

/// One of the user's *Local names*: names ending in `names` are answered by `server`, through `via` ("ts" = Tailscale,
/// "nb" = NetBird, "wg" = the home WireGuard tunnel). [`crate::dns_rules`] says what a rule may hold.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct DnsRule {
    pub names: String,
    pub server: String,
    pub via: String,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(rename_all = "camelCase", default)]
pub struct Prefs {
    /// Moved to NordVPN's page ([`Setup::opts`]); read only to carry an older choice over ([`Setup::migrated`]).
    #[serde(skip_serializing_if = "is_true")]
    pub threat_protection: bool,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub custom_dns: Vec<String>,
    #[serde(skip_serializing_if = "is_true")]
    pub lan: bool,
    /// Local statistics; off until the user agrees, and nothing is recorded while off.
    #[serde(skip_serializing_if = "is_default")]
    pub stats: bool,
    /// Whether they also hold the websites with a route of their own; none until the user is asked, as 2.8.2's consent
    /// left them out. Until a yes they aren't recorded.
    #[serde(skip_serializing_if = "is_default")]
    pub stats_sites: Option<bool>,
    /// unbraid's own DNS filter and where it applies.
    #[serde(skip_serializing_if = "is_default")]
    pub filter: Filter,
    /// The user's *Local names*: names ending in a rule's own are answered by its server, through its tunnel.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub dns_rules: Vec<DnsRule>,
    /// "Use your tailnet's rules": the tailnet's own DNS rules ([`Home::ts_dns`]) apply too, as Tailscale does by default.
    #[serde(skip_serializing_if = "is_true")]
    pub tailnet_dns: bool,
    /// "Use your NetBird network's rules": the same for NetBird's ([`Home::nb_dns`]).
    #[serde(skip_serializing_if = "is_true")]
    pub netbird_dns: bool,
    /// With Direct as the default, ping goes out on the normal connection even while an app is on a VPN.
    #[serde(skip_serializing_if = "is_default")]
    pub direct_ping: bool,
}

fn is_true(b: &bool) -> bool {
    *b
}

fn yes() -> bool {
    true
}

impl Default for Prefs {
    fn default() -> Self {
        Prefs {
            threat_protection: true,
            custom_dns: vec![],
            lan: true,
            stats: false,
            stats_sites: None,
            filter: Filter::default(),
            dns_rules: vec![],
            tailnet_dns: true,
            netbird_dns: true,
            direct_ping: false,
        }
    }
}

/// One of the user's own servers, added in Settings and picked for any route (which keeps a copy of the config).
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct OwnServer {
    pub id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wg: Option<WgPeer>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ovpn: Option<OvpnProfile>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ss: Option<SsProfile>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub forti: Option<FortiProfile>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub socks5: Option<Socks5Profile>,
    /// Restored from a backup without keys: what is here isn't enough to connect, and its config has to be given again
    /// ([`Setup::refilled`]).
    #[serde(default, skip_serializing_if = "is_default")]
    pub keyless: bool,
}

impl OwnServer {
    /// Route `r` through this server: a copy of its config, tied to it.
    pub fn on(&self, r: Route) -> Route {
        Route {
            wg: self.wg.clone(),
            ovpn: self.ovpn.clone(),
            ss: self.ss.clone(),
            forti: self.forti.clone(),
            socks5: self.socks5.clone(),
            own: Some(self.id.clone()),
            keyless: self.keyless,
            ..r
        }
    }

    /// This server without what is secret in it, as a backup without keys holds it: WireGuard keeps only its name,
    /// endpoint and public key, OpenVPN only its name. A proxy that had no login stays whole.
    pub fn without_secrets(&self) -> OwnServer {
        let login = self.socks5.as_ref().is_none_or(|p| !p.username.is_empty());
        OwnServer {
            id: self.id.clone(),
            wg: self.wg.as_ref().map(|w| WgPeer::new(&w.name, "", vec![], &w.public_key, &w.endpoint, vec![])),
            ovpn: self.ovpn.as_ref().map(|o| OvpnProfile {
                name: o.name.clone(),
                config: String::new(),
                username: String::new(),
                password: String::new(),
            }),
            ss: self.ss.as_ref().map(|s| SsProfile {
                name: s.label(),
                password: String::new(),
                plugin_opts: None,
                ..s.clone()
            }),
            forti: self.forti.as_ref().map(|f| FortiProfile {
                username: String::new(),
                password: String::new(),
                ..f.clone()
            }),
            socks5: self.socks5.as_ref().map(|p| Socks5Profile {
                username: String::new(),
                password: String::new(),
                allow_udp: p.allow_udp && !login && !self.keyless,
                ..p.clone()
            }),
            keyless: self.keyless || login,
        }
    }

    pub fn name(&self) -> String {
        self.wg
            .as_ref()
            .map(|w| w.name.clone())
            .or_else(|| self.ovpn.as_ref().map(|o| o.name.clone()))
            .or_else(|| self.ss.as_ref().map(SsProfile::label))
            .or_else(|| self.forti.as_ref().map(|f| f.name.clone()))
            .or_else(|| self.socks5.as_ref().map(|p| p.name.clone()))
            .unwrap_or_default()
    }
    pub fn kind(&self) -> &'static str {
        if self.wg.is_some() {
            "WireGuard"
        } else if self.ovpn.is_some() {
            "OpenVPN"
        } else if self.forti.is_some() {
            "FortiGate"
        } else if self.socks5.is_some() {
            "SOCKS5"
        } else {
            "Shadowsocks"
        }
    }
    pub fn code(&self) -> &'static str {
        if self.wg.is_some() {
            "WG"
        } else if self.ovpn.is_some() {
            "OVPN"
        } else if self.forti.is_some() {
            "FG"
        } else if self.socks5.is_some() {
            "S5"
        } else {
            "SS"
        }
    }
}

/// An id no server in `taken` has.
pub fn new_server_id(taken: &[OwnServer]) -> String {
    loop {
        let id = format!("s{:08x}", rand::random::<u32>());
        if taken.iter().all(|s| s.id != id) {
            return id;
        }
    }
}

/// A saved setup: a default exit and the apps' chosen routes. An app with an entry in `apps` chose that route, also when
/// it is the default, and keeps it when the default changes; an app without one follows the default. Routes are shared by
/// every profile. An empty profile has no `default_route` yet ("") and can't be used until it gets one.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct Profile {
    pub name: String,
    pub default_route: String,
    #[serde(default, skip_serializing_if = "IndexMap::is_empty")]
    pub apps: IndexMap<String, String>,
    /// Websites with a route of their own, whichever app opens them ([`crate::sites`]).
    #[serde(default, skip_serializing_if = "IndexMap::is_empty")]
    pub sites: IndexMap<String, String>,
    /// Routes added to this profile, which it lists even while no app uses them.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub added: Vec<String>,
}

impl Profile {
    pub fn new(name: &str, default_route: &str) -> Self {
        Profile {
            name: name.into(),
            default_route: default_route.into(),
            apps: IndexMap::new(),
            sites: IndexMap::new(),
            added: vec![],
        }
    }
    pub fn with_apps(name: &str, default_route: &str, apps: &[(&str, &str)]) -> Self {
        Profile {
            apps: apps.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect(),
            ..Profile::new(name, default_route)
        }
    }
    pub fn ready(&self) -> bool {
        !self.default_route.is_empty()
    }
    /// App `pkg` on route `route_id`, its default included: a choice that stays when the default changes. None = it
    /// follows the default.
    pub fn assigned(mut self, pkg: &str, route_id: Option<&str>) -> Self {
        match route_id {
            Some(r) => self.apps.insert(pkg.into(), r.into()),
            None => self.apps.shift_remove(pkg),
        };
        self
    }
    /// The routes this profile lists: its default, those its apps and websites use, and those added to it.
    pub fn own(&self) -> IndexSet<String> {
        let mut s = IndexSet::new();
        s.insert(self.default_route.clone());
        s.extend(self.apps.values().chain(self.sites.values()).cloned());
        s.extend(self.added.iter().cloned());
        s
    }
}

/// Bidirectional controls and line separators, refused in profile names.
const BIDI: &[char] = &[
    '\u{200E}', '\u{200F}', '\u{202A}', '\u{202B}', '\u{202C}', '\u{202D}', '\u{202E}', '\u{2066}', '\u{2067}',
    '\u{2068}', '\u{2069}', '\u{061C}', '\u{2028}', '\u{2029}',
];

/// Characters people see in `s` ([`PROFILE_NAME`] counts these, not bytes).
pub fn graphemes(s: &str) -> usize {
    s.graphemes(true).count()
}

/// The first `n` characters people see of `s`, never splitting one.
pub fn take_graphemes(s: &str, n: usize) -> String {
    s.graphemes(true).take(n).collect()
}

/// An id that stays the same when a provider adds or drops places, so saved routes and favourites keep matching. It is
/// Java's `String.hashCode` of the lower-cased key (UTF-16 units), as the earlier app saved them.
pub fn stable_id(key: &str) -> i32 {
    let mut h: i32 = 0;
    for u in key.to_lowercase().encode_utf16() {
        h = h.wrapping_mul(31).wrapping_add(u as i32);
    }
    h & 0x7fff_ffff
}

/// Case-insensitive equality as Kotlin's `equals(ignoreCase = true)` does it, character by character.
pub fn eq_ignore_case(a: &str, b: &str) -> bool {
    let (mut x, mut y) = (a.chars(), b.chars());
    loop {
        match (x.next(), y.next()) {
            (None, None) => return true,
            (Some(c), Some(d)) => {
                if c != d && !c.to_uppercase().eq(d.to_uppercase()) && !c.to_lowercase().eq(d.to_lowercase()) {
                    return false;
                }
            }
            _ => return false,
        }
    }
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(rename_all = "camelCase", default)]
pub struct Setup {
    pub routes: Vec<Route>,
    pub default_route: String,
    #[serde(skip_serializing_if = "IndexMap::is_empty")]
    pub apps: IndexMap<String, String>,
    /// The profile in use's websites, whether or not their rule applies now ([`crate::sites::applied`]).
    #[serde(skip_serializing_if = "IndexMap::is_empty")]
    pub sites: IndexMap<String, String>,
    /// Starred countries, cities or pinned servers, shown first in the picker.
    pub favorites: Vec<Location>,
    #[serde(skip_serializing_if = "is_default")]
    pub home: Home,
    #[serde(skip_serializing_if = "is_default_prefs")]
    pub prefs: Prefs,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub servers: Vec<OwnServer>,
    /// Saved format: 1 = provider pages and unbraid's filter. New setups start at the current one ([`crate::store`]).
    #[serde(skip_serializing_if = "is_default")]
    pub version: i32,
    /// Each provider's page settings: provider id → option key → value. Unset keys take the provider's defaults.
    #[serde(skip_serializing_if = "IndexMap::is_empty")]
    pub opts: IndexMap<String, IndexMap<String, String>>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub profiles: Vec<Profile>,
    /// The profile in use's `added`, kept live like `default_route` and `apps`.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub added: Vec<String>,
    /// The profile to switch to by itself on a kind of network ([`crate::auto_switch`]): [`WIFI`] or [`CABLE`] → its name.
    #[serde(skip_serializing_if = "IndexMap::is_empty")]
    pub on_net: IndexMap<String, String>,
    /// Each Wi-Fi network's own profile, before the one for any Wi-Fi: its exact name ([`wifi_name`]) → a profile's name.
    #[serde(skip_serializing_if = "IndexMap::is_empty")]
    pub on_wifi: IndexMap<String, String>,
    /// The profile in use; its saved copy follows every edit ([`Setup::saved`]). None = none.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub profile: Option<String>,
    /// A new install's setup that no sign-in, import or edit has changed yet ([`Setup::fresh`]): only then may a sign-in
    /// or an import replace its placeholder route. A file without it (older versions) reads as false: set up by its user.
    #[serde(skip_serializing_if = "is_default")]
    pub pristine: bool,
    /// Apps a restored backup chose a route for that weren't installed then → until when that choice is kept for them
    /// (ms since 1970, [`crate::backup::WAIT_MS`]).
    #[serde(skip_serializing_if = "IndexMap::is_empty")]
    pub waiting: IndexMap<String, i64>,
    /// Routes without apps connected only for a combined speed test; never saved.
    #[serde(skip)]
    pub testing: IndexSet<String>,
}

fn is_default_prefs(p: &Prefs) -> bool {
    *p == Prefs::default()
}

impl Default for Setup {
    fn default() -> Self {
        Setup {
            routes: vec![Route::new("nl", Location::country("nord", 153, "NL", "Netherlands"))],
            default_route: "nl".into(),
            apps: IndexMap::new(),
            sites: IndexMap::new(),
            favorites: vec![
                Location::country("nord", 228, "US", "United States"),
                Location::country("nord", 106, "IT", "Italy"),
                Location::country("nord", 153, "NL", "Netherlands"),
            ],
            home: Home::default(),
            prefs: Prefs::default(),
            servers: vec![],
            version: 0,
            opts: IndexMap::new(),
            profiles: vec![],
            added: vec![],
            on_net: IndexMap::new(),
            on_wifi: IndexMap::new(),
            profile: None,
            pristine: false,
            waiting: IndexMap::new(),
            testing: IndexSet::new(),
        }
    }
}

/// A removal refused: `name` carries the default route of the setup in use (`live`) or of the saved `profiles`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CarriesDefault {
    pub name: String,
    pub live: bool,
    pub profiles: Vec<String>,
}

impl CarriesDefault {
    /// One sentence for the screen.
    pub fn text(&self) -> String {
        if self.live {
            format!("{} carries your default route. Choose another default route first.", self.name)
        } else {
            format!(
                "{} carries the default route of {}. Choose another default route there first.",
                self.name,
                self.profiles.join(", ")
            )
        }
    }
}

/// A route's exit node of one network.
pub type Node = fn(&Route) -> Option<&String>;

impl Setup {
    /// The setup of a new install (or of a reset): the current format, and [`Setup::pristine`].
    pub fn fresh() -> Setup {
        Setup { version: VERSION, pristine: true, ..Setup::default() }
    }

    pub fn route(&self, id: Option<&str>) -> Option<&Route> {
        let id = id?;
        self.routes.iter().find(|r| r.id == id)
    }

    /// `profiles` as they stand: the one in use with the current default and exceptions.
    pub fn saved(&self) -> Vec<Profile> {
        self.profiles
            .iter()
            .map(|p| {
                if Some(&p.name) == self.profile.as_ref() {
                    Profile {
                        default_route: self.default_route.clone(),
                        apps: self.apps.clone(),
                        sites: self.sites.clone(),
                        added: self.added.clone(),
                        ..p.clone()
                    }
                } else {
                    p.clone()
                }
            })
            .collect()
    }

    /// The live setup as a profile: what is in use.
    pub(crate) fn live(&self) -> Profile {
        Profile {
            name: self.profile.clone().unwrap_or_default(),
            default_route: self.default_route.clone(),
            apps: self.apps.clone(),
            sites: self.sites.clone(),
            added: self.added.clone(),
        }
    }

    /// Switches to profile `name` (not an empty one); the one in use keeps what it has now.
    pub fn use_profile(&self, name: &str) -> Setup {
        if Some(name) == self.profile.as_deref() {
            return self.clone();
        }
        match self.profiles.iter().find(|p| p.name == name && p.ready()) {
            Some(p) => Setup {
                profiles: self.saved(),
                profile: Some(p.name.clone()),
                default_route: p.default_route.clone(),
                apps: p.apps.clone(),
                sites: p.sites.clone(),
                added: p.added.clone(),
                ..self.clone()
            },
            None => self.clone(),
        }
    }

    /// No profile is in use and none holds the setup in use: switching to another would lose it, unless
    /// [`Setup::use_keeping`] keeps it.
    pub fn loose(&self) -> bool {
        self.profile.is_none() && !self.profiles.iter().any(|p| self.runs(p))
    }

    /// Whether profile `p` holds what the setup in use does.
    fn runs(&self, p: &Profile) -> bool {
        Profile { name: p.name.clone(), ..self.live() } == *p
    }

    /// Switches to profile `name` as [`Setup::use_profile`], a [`Setup::loose`] setup in use saved as profile `keep_as`
    /// first (replacing an older one of that name). Unchanged if it can't be: no room, or `keep_as` is `name` itself.
    pub fn use_keeping(&self, name: &str, keep_as: &str) -> Setup {
        if !self.loose() || !self.profiles.iter().any(|p| p.name == name && p.ready()) {
            return self.use_profile(name);
        }
        self.kept(keep_as, name).map_or_else(|| self.clone(), |s| s.use_profile(name))
    }

    /// The setup in use saved as profile `name`, not in use, over an older one of that name (any case) but never over
    /// `target`; none without room.
    fn kept(&self, name: &str, target: &str) -> Option<Setup> {
        let mut profiles = self.profiles.clone();
        let mine = Profile { name: name.into(), ..self.live() };
        match profiles.iter().position(|p| eq_ignore_case(&p.name, name)) {
            Some(i) if profiles[i].name == target => return None,
            // Under the name the older one has: a network's rule ([`Setup::on_net`]) that names it still does.
            Some(i) => profiles[i] = Profile { name: profiles[i].name.clone(), ..mine },
            None if profiles.len() < MAX_PROFILES => profiles.push(mine),
            None => return None,
        }
        Some(Setup { profiles, ..self.clone() })
    }

    /// Saves the current setup as profile `name`, now in use (nothing changes on the connection).
    pub fn save_as(&self, name: &str) -> Setup {
        // The first profile keeps every route shown until now; a later one, what the setup in use lists.
        let keep: Vec<String> = if self.profiles.is_empty() {
            let own = self.live().own();
            let mut v: Vec<String> = self.added.clone();
            v.extend(self.routes.iter().map(|r| r.id.clone()).filter(|id| !own.contains(id)));
            let mut seen = IndexSet::new();
            v.into_iter().filter(|x| seen.insert(x.clone())).collect()
        } else {
            self.added.clone()
        };
        let mut profiles = self.saved();
        profiles.push(Profile { name: name.into(), added: keep.clone(), ..self.live() });
        Setup { profiles, profile: Some(name.into()), added: keep, ..self.clone() }
    }

    /// Adds profile `name`, not in use: a copy of the current setup, or `empty`.
    pub fn add(&self, name: &str, empty: bool) -> Setup {
        let mut profiles = self.saved();
        profiles.push(if empty { Profile::new(name, "") } else { Profile { name: name.into(), ..self.live() } });
        Setup { profiles, ..self.clone() }
    }

    /// The setup as profile `name` routes it (its default and exceptions), for showing it; itself for the one in use or none.
    pub fn view_as(&self, name: Option<&str>) -> Setup {
        match self
            .profiles
            .iter()
            .find(|p| name.is_some() && Some(p.name.as_str()) == name && name != self.profile.as_deref())
        {
            Some(p) => Setup {
                default_route: p.default_route.clone(),
                apps: p.apps.clone(),
                sites: p.sites.clone(),
                added: p.added.clone(),
                ..self.clone()
            },
            None => self.clone(),
        }
    }

    /// Routes a page leaves out when showing profile `name` (none = the setup in use): every route that profile doesn't
    /// use or keep ([`Profile::own`]). With no profiles yet, none: every route shows.
    pub fn hidden_routes(&self, name: Option<&str>) -> IndexSet<String> {
        if self.profiles.is_empty() {
            return IndexSet::new();
        }
        let own = self.view_as(name).live().own();
        self.routes.iter().map(|r| r.id.clone()).filter(|id| !own.contains(id)).collect()
    }

    /// The routes profile `name` (none = the setup in use) offers its apps: those it lists, never another profile's or
    /// one no profile uses.
    pub fn offered(&self, name: Option<&str>) -> Vec<&Route> {
        let hidden = self.hidden_routes(name);
        self.routes.iter().filter(|r| !hidden.contains(&r.id)).collect()
    }

    /// A route already exiting through saved server `s`, to reuse rather than add another; one profile `name` shows
    /// comes first.
    pub fn server_route(&self, s: &OwnServer, name: Option<&str>) -> Option<String> {
        let hidden = self.hidden_routes(name);
        let through = |r: &&Route| {
            r.own.as_ref() == Some(&s.id)
                && r.wg == s.wg
                && r.ovpn == s.ovpn
                && r.ss == s.ss
                && r.forti == s.forti
                && r.socks5 == s.socks5
        };
        let all: Vec<&Route> = self.routes.iter().filter(through).collect();
        all.iter().find(|r| !hidden.contains(&r.id)).or(all.first()).map(|r| r.id.clone())
    }

    /// Changes the default and exceptions of profile `name` with `f`: only its saved copy, unless it is the one in use (or none).
    pub fn editing(&self, name: Option<&str>, f: impl Fn(Profile) -> Profile) -> Setup {
        let in_use = name.is_none()
            || name == self.profile.as_deref()
            || !self.profiles.iter().any(|p| Some(p.name.as_str()) == name);
        if in_use {
            let p = f(self.live());
            return Setup {
                default_route: p.default_route,
                apps: p.apps,
                sites: p.sites,
                added: p.added,
                ..self.clone()
            };
        }
        Setup {
            profiles: self
                .profiles
                .iter()
                .map(|p| if Some(p.name.as_str()) == name { f(p.clone()) } else { p.clone() })
                .collect(),
            ..self.clone()
        }
    }

    pub fn rename(&self, old: &str, new: &str) -> Setup {
        let mut s = self.clone();
        s.on_net.values_mut().chain(s.on_wifi.values_mut()).filter(|p| *p == old).for_each(|p| *p = new.into());
        Setup {
            profiles: self
                .profiles
                .iter()
                .map(|p| if p.name == old { Profile { name: new.into(), ..p.clone() } } else { p.clone() })
                .collect(),
            profile: if self.profile.as_deref() == Some(old) { Some(new.into()) } else { self.profile.clone() },
            ..s
        }
    }

    /// Deletes profile `name`, with the routes only it listed. The current routes stay as they are, even when it was the
    /// one in use.
    pub fn forget(&self, name: &str) -> Setup {
        let own = self.profiles.iter().find(|p| p.name == name).map(Profile::own).unwrap_or_default();
        let mut s = self.clone();
        s.on_net.retain(|_, p| p != name);
        s.on_wifi.retain(|_, p| p != name);
        Setup {
            profiles: self.profiles.iter().filter(|p| p.name != name).cloned().collect(),
            profile: self.profile.clone().filter(|p| p != name),
            ..s
        }
        .without_unlisted(&own)
    }

    /// Of routes `ids`, those no profile lists any more (not the setup in use, nor a saved one): with profiles, a page
    /// shows only what a profile lists, so such a route is offered nowhere. The entry of a listed route counts as listed.
    /// Without profiles every route shows: none.
    pub fn unlisted(&self, ids: &IndexSet<String>) -> IndexSet<String> {
        if self.profiles.is_empty() {
            return IndexSet::new();
        }
        let mut listed = self.live().own();
        listed.extend(self.saved().iter().flat_map(Profile::own));
        let listed = self.with_entries(&listed);
        ids.iter().filter(|id| !listed.contains(*id)).cloned().collect()
    }

    /// Routes `ids` and the routes they go through first (*Via*).
    pub fn with_entries(&self, ids: &IndexSet<String>) -> IndexSet<String> {
        let entries = ids.iter().filter_map(|id| self.route(Some(id))?.via.clone());
        ids.iter().cloned().chain(entries).collect()
    }

    /// Routes `ids` that no profile lists any more go with their last listing, and so do their entries: none is a
    /// default, nor used by an app.
    pub fn without_unlisted(&self, ids: &IndexSet<String>) -> Setup {
        let gone = self.unlisted(&self.with_entries(ids));
        Setup { routes: self.routes.iter().filter(|r| !gone.contains(&r.id)).cloned().collect(), ..self.clone() }
    }

    /// Back to what `ran` (the setup the engine still runs after refusing a switch) uses: its profile when still saved,
    /// its default and exceptions as far as their routes still exist. The refused profile keeps what it had.
    pub fn back(&self, ran: &Setup) -> Setup {
        let ok = |id: &str| !self.missing(id);
        let kept = |on: &IndexMap<String, String>| {
            on.iter().filter(|(_, v)| *v == BLOCK || ok(v)).map(|(k, v)| (k.clone(), v.clone())).collect()
        };
        // Its profile again only if still as it ran: one edited meanwhile keeps those edits, the routes run unprofiled.
        let same = self.profiles.iter().find(|p| Some(&p.name) == ran.profile.as_ref()).filter(|p| ran.runs(p));
        Setup {
            profiles: self.saved(),
            profile: same.map(|p| p.name.clone()),
            default_route: if ok(&ran.default_route) { ran.default_route.clone() } else { self.default_route.clone() },
            apps: kept(&ran.apps),
            sites: kept(&ran.sites),
            added: ran.added.iter().filter(|a| ok(a)).cloned().collect(),
            ..self.clone()
        }
    }

    /// Moves profile `name` `by` places (negative = earlier).
    pub fn move_profile(&self, name: &str, by: i32) -> Setup {
        let Some(i) = self.profiles.iter().position(|p| p.name == name) else { return self.clone() };
        let mut profiles = self.profiles.clone();
        let p = profiles.remove(i);
        let to = (i as i64 + by as i64).clamp(0, profiles.len() as i64) as usize;
        profiles.insert(to, p);
        Setup { profiles, ..self.clone() }
    }

    /// `raw` trimmed, if it can name a profile: not blank, at most [`PROFILE_NAME`] characters, not taken (but by `except`).
    pub fn profile_name(&self, raw: &str, except: Option<&str>) -> Option<String> {
        let n = raw.trim();
        // No control or direction-override characters: a name shows in tiles and shortcuts, where they could disguise it.
        let ok = !n.is_empty()
            && graphemes(n) <= PROFILE_NAME
            && !n.chars().any(|c| c.is_control() || BIDI.contains(&c))
            && !self.profiles.iter().any(|p| Some(p.name.as_str()) != except && eq_ignore_case(&p.name, n));
        ok.then(|| n.to_string())
    }

    /// After routes `gone` were removed: apps on them follow their default and websites their app, here and in every
    /// saved profile, and the lists drop them. A default is never changed here: removing one is refused first
    /// ([`Setup::refuses_removing`]). Only `gone` is mended: a route missing since the settings were read stays named,
    /// for [`Setup::default_missing`] and [`Setup::apps_on_missing`] to report.
    pub fn tidy(mut self, gone: &IndexSet<String>) -> Setup {
        if gone.is_empty() {
            return self;
        }
        let mend = |on: [&mut IndexMap<String, String>; 2], added: &mut Vec<String>| {
            on.into_iter().for_each(|m| m.retain(|_, r| !gone.contains(r)));
            added.retain(|r| !gone.contains(r));
        };
        mend([&mut self.apps, &mut self.sites], &mut self.added);
        self.profiles.iter_mut().for_each(|p| mend([&mut p.apps, &mut p.sites], &mut p.added));
        self
    }

    /// Whether `id` names a route the setup doesn't have, [`BLOCK`] included: no default can be that.
    fn missing(&self, id: &str) -> bool {
        id != DIRECT && self.route(Some(id)).is_none()
    }

    /// The default of the setup in use names no route (damaged or older settings): the engine refuses to connect until
    /// another is chosen.
    pub fn default_missing(&self) -> bool {
        self.missing(&self.default_route)
    }

    /// Route `id` in words: its name ([`Route::choice_name`]), Direct, Block, or that it no longer exists.
    pub fn route_name(&self, id: &str) -> String {
        match self.route(Some(id)) {
            Some(r) => r.choice_name(),
            None if id == DIRECT => "Direct".into(),
            None if id == BLOCK => "Block".into(),
            None => "A route that no longer exists".into(),
        }
    }

    /// The default in the tray's and the sidebar's few words: as [`Setup::route_name`], shorter when it is missing.
    pub fn default_name(&self) -> String {
        if self.default_missing() { "No default route".into() } else { self.route_name(&self.default_route) }
    }

    /// Apps whose chosen route no longer exists: blocked until they get another route or follow the default.
    pub fn apps_on_missing(&self) -> Vec<&str> {
        self.on_missing(&self.apps)
    }

    /// Websites whose route no longer exists: blocked until they get another or are removed.
    pub fn sites_on_missing(&self) -> Vec<&str> {
        self.on_missing(&self.sites)
    }

    fn on_missing<'a>(&self, on: &'a IndexMap<String, String>) -> Vec<&'a str> {
        on.iter().filter(|(_, r)| *r != BLOCK && self.missing(r)).map(|(k, _)| k.as_str()).collect()
    }

    /// Saved profiles, not in use, whose default names no route: they need another default before they can be used.
    pub fn profiles_missing_default(&self) -> Vec<&str> {
        self.profiles
            .iter()
            .filter(|p| Some(&p.name) != self.profile.as_ref() && p.ready() && self.missing(&p.default_route))
            .map(|p| p.name.as_str())
            .collect()
    }

    /// Why routes `gone` (what the user removes, named `name`) can't go: one is the default of the setup in use or of a
    /// saved profile. None when they may go. Nothing picks another default by itself.
    pub fn refuses_removing(&self, gone: &IndexSet<String>, name: &str) -> Option<CarriesDefault> {
        let live = gone.contains(&self.default_route);
        let profiles: Vec<String> = self
            .profiles
            .iter()
            .filter(|p| Some(&p.name) != self.profile.as_ref() && gone.contains(&p.default_route))
            .map(|p| p.name.clone())
            .collect();
        (live || !profiles.is_empty()).then(|| CarriesDefault { name: name.into(), live, profiles })
    }

    /// After signing in to the provider of `first`, where its first route goes ([`Provider::first`]); `before`: the
    /// providers signed in until then. A new install's [`Setup::untouched`] placeholder is pointed there unless its own
    /// provider can carry it. Any other setup stays as it is: a sign-in never rewrites a route the user set up, nor the
    /// default.
    pub fn signed_in(&self, first: &Location, before: &[String]) -> Setup {
        if !self.untouched() {
            return self.clone();
        }
        // In use from now on: a later sign-in elsewhere leaves it where it is.
        let mut s = Setup { pristine: false, ..self.clone() };
        for r in &mut s.routes {
            if r.loc.provider != first.provider && !before.contains(&r.loc.provider) {
                r.loc = first.clone();
            }
        }
        s
    }

    /// A new install's setup as it started ([`Setup::pristine`]): only the placeholder route, as the default, nothing
    /// chosen or saved.
    pub fn untouched(&self) -> bool {
        let new = Setup::default();
        self.pristine
            && self.routes == new.routes
            && self.default_route == new.default_route
            && self.apps.is_empty()
            && self.sites.is_empty()
            && self.profiles.is_empty()
            && self.added.is_empty()
    }

    /// This setup after a change from `old`: one that changes what the user sets up is no longer [`Setup::pristine`]. A
    /// saved server alone routes nothing: an import saves it first, then gives it the route that replaces the placeholder.
    pub fn after(self, old: &Setup) -> Setup {
        let same = self.routes == old.routes
            && self.default_route == old.default_route
            && self.apps == old.apps
            && self.sites == old.sites
            && self.profiles == old.profiles
            && self.added == old.added
            && self.profile == old.profile
            && self.home == old.home;
        Setup { pristine: self.pristine && same, ..self }
    }

    /// Route `r` (new or replacing the one of its id) given an imported source. With no provider signed in (`alone`) a
    /// new install's placeholder goes and `r` is the default; anything set up before stays, its default too, and so does
    /// everything when `r` is a proxy on this computer: only the user makes one the default.
    pub fn imported(&self, r: Route, alone: bool) -> Setup {
        let mut s = self.clone();
        if alone && self.untouched() && r.socks5.is_none() {
            s.default_route = r.id.clone();
            s.routes = vec![r];
            s.pristine = false;
            return s;
        }
        match s.routes.iter_mut().find(|o| o.id == r.id) {
            Some(o) => *o = r,
            None => s.routes.push(r),
        }
        s
    }

    /// Whether app `pkg` has no route of its own: it goes where the default goes.
    pub fn follows(&self, pkg: &str) -> bool {
        !self.apps.contains_key(pkg)
    }

    pub fn route_of(&self, pkg: &str) -> String {
        self.apps.get(pkg).cloned().unwrap_or_else(|| self.default_route.clone())
    }

    /// Whether route `r` carries something of its own: it is the default, has apps or websites, is listed by the profile in
    /// use and carries domains or networks, or is up for a speed test. A website keeps its route connected also while
    /// something else answers its name ([`crate::sites::Answered`]), so that no setting drops a tunnel.
    pub fn carries(&self, r: &Route) -> bool {
        r.id == self.default_route
            || self.testing.contains(&r.id)
            || self.apps.values().chain(self.sites.values()).any(|v| *v == r.id)
            || (!r.destinations.is_empty() && self.added.contains(&r.id))
    }

    /// Routes with a tunnel right now: those that carry something of their own, and the ones they go through first.
    pub fn active_routes(&self) -> Vec<&Route> {
        let two = self.routes.iter().filter(|r| self.carries(r) && !r.via_native);
        let firsts: HashSet<&String> = two.filter_map(|r| r.via.as_ref()).collect();
        self.routes.iter().filter(|r| self.carries(r) || firsts.contains(&r.id)).collect()
    }

    /// The active routes with domains or networks to carry. One that is up only for another to go through carries none.
    pub fn with_destinations(&self) -> Vec<&Route> {
        self.routes.iter().filter(|r| !r.destinations.is_empty() && self.carries(r)).collect()
    }

    /// Why `r` can't go through its [`Route::via`]; none when it can, or has none.
    pub fn via_problem(&self, r: &Route) -> Option<String> {
        self.via_problem_with(r, &crate::providers::get)
    }

    /// [`Setup::via_problem`], with the providers as `providers` gives them.
    pub fn via_problem_with<'p>(
        &self,
        r: &Route,
        providers: &dyn Fn(&str) -> Option<&'p dyn Provider>,
    ) -> Option<String> {
        let first = r.via.as_deref()?;
        let name = r.name();
        let Some(e) = self.route(Some(first)) else {
            return Some(format!("{name} goes through a route that no longer exists. Choose another in its Via"));
        };
        let provider = providers(&r.loc.provider).filter(|_| !r.imported());
        let provider_name = provider.map_or("its provider", |p| p.name());
        let same_provider = !e.imported() && e.loc.provider == r.loc.provider;
        let host = r.wg.as_ref().map(|w| w.endpoint.rsplit_once(':').map_or(w.endpoint.as_str(), |(h, _)| h));
        match () {
            _ if e.id == r.id || e.via.is_some() => {
                Some(format!("{name} can go through a route that goes straight to its server only"))
            }
            _ if e.ts_exit.is_some() => Some(format!("{name} can't go through a Tailscale exit node")),
            _ if e.nb_exit.is_some() => Some(format!("{name} can't go through a NetBird exit node")),
            _ if r.via_native && !(same_provider && provider.is_some_and(|p| p.native_hop())) => {
                Some("One-tunnel multi-hop needs two routes of the same provider that offers it".into())
            }
            _ if r.via_native && e.loc.country_code.is_some() && e.loc.country_code == r.loc.country_code => {
                Some(format!("{name} and its entry must be in different countries for {provider_name}'s multi-hop"))
            }
            _ if e.socks5.is_some() => Some(format!("{name} can't go through a proxy server")),
            _ if e.ss.as_ref().is_some_and(|ss| ss.plugin.is_some()) => {
                Some(format!("{name} can't go through a Shadowsocks server with a plugin"))
            }
            _ if r.imported() && r.wg.is_none()
                || r.loc.protocol.as_ref().is_some_and(|p| p.starts_with("openvpn")) =>
            {
                Some("Via works for WireGuard routes only".into())
            }
            // The exit itself would see the computer's address.
            _ if provider.is_some_and(|p| p.via_unsafe()) => {
                Some(format!("{provider_name} routes can't use Via: setting one up contacts its server directly"))
            }
            // The tunnel through the first server carries IPv4 only.
            _ if host.is_some_and(|h| h.contains(':')) => {
                Some(format!("{name} needs an IPv4 server address to go through another route"))
            }
            // A name would be looked up outside the first tunnel, telling the local network where this one goes.
            _ if host.is_some_and(|h| crate::compiler::ipv4(h).is_none()) => {
                Some(format!("{name} needs a server address, not a name, to go through another route"))
            }
            _ => None,
        }
    }

    /// The programs that run the saved proxies are on Direct, in the setup in use and in every profile: on another route
    /// their own traffic could go back into the proxy. Applied to every change of the settings.
    pub fn proxies_direct(mut self) -> Setup {
        let programs: Vec<String> = self.servers.iter().filter_map(|v| v.socks5.as_ref()?.program.clone()).collect();
        for apps in self.profiles.iter_mut().map(|p| &mut p.apps).chain([&mut self.apps]) {
            apps.extend(programs.iter().map(|p| (p.clone(), DIRECT.to_string())));
        }
        self
    }

    /// The saved proxy that app `pkg` runs, by name: it stays on Direct.
    pub fn runs_proxy(&self, pkg: &str) -> Option<String> {
        let runs = |v: &&OwnServer| v.socks5.as_ref().is_some_and(|p| p.program.as_deref() == Some(pkg));
        self.servers.iter().find(runs).map(OwnServer::name)
    }

    /// The proxy `was` changed to `to`, on its routes too; none when it isn't as it was any more. Its UDP stays allowed
    /// only for the listener, program and login it was allowed for. One that waits for the login a backup left out
    /// ([`OwnServer::keyless`]) waits until one is typed.
    pub fn with_proxy(&self, was: &OwnServer, to: Socks5Profile) -> Option<Setup> {
        let old = was.socks5.as_ref()?;
        let same = Socks5Profile { name: old.name.clone(), allow_udp: old.allow_udp, ..to.clone() } == *old;
        let keyless = was.keyless && to.username.is_empty();
        let to = Some(Socks5Profile { allow_udp: to.allow_udp && same && !keyless, ..to });
        let mut s = self.clone();
        let v = s.servers.iter_mut().find(|v| *v == was)?;
        (v.socks5, v.keyless) = (to.clone(), keyless);
        for r in s.routes.iter_mut().filter(|r| r.own.as_ref() == Some(&was.id) && r.socks5.is_some()) {
            (r.socks5, r.keyless) = (to.clone(), keyless);
        }
        Some(s)
    }

    /// Saved server `id`, which waits for its config ([`OwnServer::keyless`]), given `server`'s with the name typed
    /// for it, on its routes too. Why it can't be.
    pub fn refilled(&self, id: &str, server: &OwnServer) -> Result<Setup, String> {
        let gone = || "This server has changed meanwhile. Try again.".to_string();
        let was = self.servers.iter().find(|v| v.id == id && v.keyless).ok_or_else(gone)?;
        if server.keyless || was.kind() != server.kind() {
            return Err(format!("{} needs its {} config, and this is another kind.", was.name(), was.kind()));
        }
        let new = OwnServer { id: id.into(), ..server.clone() };
        let mut s = self.clone();
        s.routes = s.routes.into_iter().map(|r| if r.own.as_deref() == Some(id) { new.on(r) } else { r }).collect();
        s.servers.iter_mut().filter(|v| v.id == id).for_each(|v| *v = new.clone());
        Ok(s)
    }

    /// Every imported route tied to a saved server: one from before saved servers existed, or whose server is gone, gets
    /// the server with its config, or a new one.
    pub fn with_saved_servers(&self) -> Setup {
        let mut s = self.clone();
        for r in s.routes.iter_mut().filter(|r| r.own_server()) {
            if r.own.as_ref().is_some_and(|own| s.servers.iter().any(|v| v.id == *own)) {
                continue;
            }
            let v = OwnServer { id: new_server_id(&s.servers), ..r.server() };
            let same = |o: &&OwnServer| OwnServer { id: v.id.clone(), ..(*o).clone() } == v;
            r.own = Some(match s.servers.iter().find(same) {
                Some(o) => o.id.clone(),
                None => {
                    s.servers.push(v.clone());
                    v.id
                }
            });
        }
        s
    }

    /// Why route `r` waits for its own server's config, left out of the backup it came from; none for any other.
    pub fn needs_config(&self, r: &Route) -> Option<String> {
        let waits = |own: &String| self.servers.iter().any(|v| v.id == *own && v.keyless);
        (r.keyless || r.own.as_ref().is_some_and(waits))
            .then(|| format!("Add the config for {} again in Settings, Providers & servers", r.name()))
    }

    /// Why app `pkg` stays on Direct: it runs a saved proxy.
    pub fn stays_direct(&self, pkg: &str) -> Option<String> {
        self.runs_proxy(pkg).map(|name| format!("It runs {name}, a proxy server, so it stays on Direct."))
    }

    /// Why route `id`, a proxy whose program isn't known, can only carry the apps on it; none for any other route.
    pub fn needs_program(&self, id: &str) -> Option<String> {
        self.route(Some(id))?.socks5.as_ref()?.unnamed()
    }

    /// Route `id` carries more than the apps on it: it is the default, or websites or destinations go through it.
    fn whole(&self, id: &str) -> bool {
        id == self.default_route
            || self.sites.values().any(|v| v == id)
            || self.with_destinations().iter().any(|d| d.id == id)
    }

    /// Why `r`, a proxy on this computer, can't run as it is set up.
    pub fn proxy_problem(&self, r: &Route) -> Option<String> {
        self.needs_program(&r.id).filter(|_| self.whole(&r.id))
    }

    /// Why saved server `v` can't be what `target` goes through: a route's id, "default", or "app:<key>" for an app.
    pub fn proxy_refused(&self, target: &str, v: &OwnServer) -> Option<String> {
        v.socks5.as_ref()?.unnamed().filter(|_| target == "default" || self.whole(target))
    }

    /// `id` through route `via` first (none: straight to its server; `native`: by the provider's own multi-hop), or why
    /// not: it can't, or a route that goes through `id` no longer could. A route may be another's first one in a profile
    /// that isn't in use too.
    pub fn with_via(&self, id: &str, via: Option<&str>, native: bool) -> Result<Setup, String> {
        let mut s = self.clone();
        for r in s.routes.iter_mut().filter(|r| r.id == id) {
            (r.via, r.via_native) = (via.map(String::from), native && via.is_some());
        }
        let theirs = |r: &&Route| r.id == id || r.via.as_deref() == Some(id) && self.via_problem(r).is_none();
        let broken = |r: &Route| s.via_problem(s.route(Some(&r.id))?);
        match self.routes.iter().filter(theirs).find_map(broken).filter(|_| via.is_some()) {
            Some(why) => Err(why),
            None => Ok(s),
        }
    }

    /// The active route whose exit node of one network is used (`node` gives a route's), as Tailscale and NetBird each have
    /// one at a time: the default route, else the first; one that can't run for its Via only when no other is there.
    pub fn exit_route(&self, node: Node) -> Option<&Route> {
        let exits: Vec<&Route> = self.active_routes().into_iter().filter(|r| node(r).is_some()).collect();
        let able: Vec<&Route> = exits.iter().copied().filter(|r| self.via_problem(r).is_none()).collect();
        let of = if able.is_empty() { exits } else { able };
        of.iter().find(|r| r.id == self.default_route).or(of.first()).copied()
    }

    /// The active routes on another exit node than the one used, with why each is blocked: never sent out through that one.
    /// From the setup alone, so the link picker and the compiler always agree.
    pub fn other_nodes(&self) -> IndexMap<String, String> {
        let networks: [(&str, Node); 2] = [("Tailscale", |r| r.ts_exit.as_ref()), ("NetBird", |r| r.nb_exit.as_ref())];
        let mut others = IndexMap::new();
        for (network, node) in networks {
            let Some(used) = self.exit_route(node) else { continue };
            for r in self.active_routes().into_iter().filter(|r| node(r).is_some() && node(r) != node(used)) {
                let (used, name) = (used.name(), r.name());
                others.insert(
                    r.id.clone(),
                    format!(
                        "{network} uses one exit node at a time, now the one of {used}. Choose the same node for {name}"
                    ),
                );
            }
        }
        others
    }

    /// The Tailscale exit node in use, if any active route goes out through one.
    pub fn ts_exit(&self) -> Option<String> {
        self.exit_route(|r| r.ts_exit.as_ref())?.ts_exit.clone()
    }

    /// The NetBird exit node in use, if any active route goes out through one.
    pub fn nb_exit(&self) -> Option<String> {
        self.exit_route(|r| r.nb_exit.as_ref())?.nb_exit.clone()
    }

    /// Tailscale runs for home access or for an exit-node route.
    pub fn tailscale(&self) -> bool {
        self.home.tailscale || self.ts_exit().is_some()
    }

    /// NetBird runs for its peers and networks or for an exit-node route, once it can sign in.
    pub fn netbird(&self) -> bool {
        self.home.netbird_ready() && (self.home.netbird || self.nb_exit().is_some())
    }

    /// Nothing goes through a VPN or is blocked (Direct default, no app or website on anything else, no home tunnel):
    /// running protects nothing. Tailscale counts for nothing while it is signed out or stopped (`ts_down`), and the home
    /// tunnel while a trusted Wi-Fi takes all of it (`home_paused`: it pauses now). NetBird counts once its server took
    /// this computer.
    pub fn direct_only(&self, ts_down: bool, home_paused: bool) -> bool {
        self.default_route == DIRECT
            && self.apps.values().all(|v| v == DIRECT)
            && crate::sites::applied(self, None).values().all(|v| *v == DIRECT)
            && self.home.wg.as_ref().is_none_or(|w| home_paused && crate::compiler::pauses_in_full(w))
            && (!self.home.tailscale || ts_down)
            && !(self.home.netbird && self.home.netbird_ready() && !self.home.nb_new && !self.home.nb_refused)
    }

    /// `provider`'s page setting `key`, or its default.
    pub fn opt(&self, provider: &str, key: &str) -> Option<String> {
        self.opts
            .get(provider)
            .and_then(|m| m.get(key))
            .cloned()
            .or_else(|| crate::providers::default_opt(provider, key))
    }

    /// The disguise `provider`'s page asks for ([`crate::providers::DISGUISE_OPT`]): "v2ray" or "shadowsocks"; none for off.
    pub fn disguise(&self, provider: &str) -> Option<String> {
        self.opt(provider, crate::providers::DISGUISE_OPT).filter(|v| v != "off")
    }

    /// The route whose provider's Disguise keeps `r` from going through another: `r` or the one it goes through. The two
    /// don't work together yet. None without a Via.
    pub fn disguised_via<'a>(&'a self, r: &'a Route) -> Option<&'a Route> {
        let first = self.route(Some(r.via.as_deref()?));
        [Some(r), first].into_iter().flatten().find(|r| !r.imported() && self.disguise(&r.loc.provider).is_some())
    }

    /// Whether route `r` uses its provider's own blocking: its own choice, else the provider page's.
    pub fn protects(&self, r: &Route) -> bool {
        !r.imported()
            && r.filter.unwrap_or_else(|| self.opt(&r.loc.provider, crate::providers::PROTECT).as_deref() == Some("on"))
    }

    /// This setup in the format it is saved in: [`WITH_NETBIRD`] while it holds something of NetBird an earlier build would
    /// misread or drop. A server address left after signing out isn't: that build reads it as nothing.
    pub fn stamped(self) -> Setup {
        let h = &self.home;
        let netbird = h.netbird
            || h.nb_setup_key.is_some()
            || h.nb_private_key.is_some()
            || self.routes.iter().any(|r| r.nb_exit.is_some())
            || self.prefs.dns_rules.iter().any(|r| r.via == crate::dns_rules::VIA_NB);
        let version = match self.version {
            VERSION | WITH_NETBIRD => {
                if netbird {
                    WITH_NETBIRD
                } else {
                    VERSION
                }
            }
            older => older,
        };
        Setup { version, ..self }
    }

    /// Brings an older save to [`VERSION`].
    pub fn migrated(&self) -> Setup {
        let mut s = if self.version < 1 { self.carry_previews() } else { self.clone() };
        // The tailnet's rules would change where some names of a setup from before them go: off until the user says so.
        s.prefs.tailnet_dns &= self.version >= 2;
        Setup { version: self.version.max(VERSION), ..s }
    }

    /// The previews kept Threat Protection Lite in [`Prefs`] (it now lives on NordVPN's page) and a custom DNS server for
    /// every route (now unbraid's filter set to that server, on VPN routes).
    fn carry_previews(&self) -> Setup {
        // NordVPN routes had no blocking switch of their own: a flag one kept from another provider meant nothing then.
        let mut s = Setup {
            routes: self
                .routes
                .iter()
                .map(|r| {
                    if !r.imported() && r.loc.provider == "nord" {
                        Route { filter: None, ..r.clone() }
                    } else {
                        r.clone()
                    }
                })
                .collect(),
            ..self.clone()
        };
        if !self.prefs.threat_protection {
            let mut nord = self.opts.get("nord").cloned().unwrap_or_default();
            nord.insert(crate::providers::PROTECT.into(), "off".into());
            s.opts.insert("nord".into(), nord);
            s.prefs.threat_protection = true;
        }
        if let Some(first) = self.prefs.custom_dns.first() {
            let filter = if s.prefs.filter.id.is_some() {
                s.prefs.filter.clone()
            } else {
                Filter { id: Some(OWN.into()), value: first.clone(), routes: true, ..Default::default() }
            };
            s.prefs.custom_dns = vec![];
            s.prefs.filter = filter;
        }
        s
    }
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq, Hash)]
#[serde(rename_all = "camelCase")]
pub struct City {
    pub id: i32,
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key: Option<String>,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq, Hash)]
#[serde(rename_all = "camelCase")]
pub struct Country {
    pub id: i32,
    pub name: String,
    pub code: String,
    #[serde(default, skip_serializing_if = "is_default")]
    pub server_count: i32,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub cities: Vec<City>,
}

/// A ready tunnel for one exit, produced at connect time. Tagged as the earlier app's polymorphic JSON was.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq, Hash)]
#[serde(tag = "type")]
// There is one per route, so its size doesn't matter.
#[allow(clippy::large_enum_variant)]
pub enum Link {
    /// `ports`: the server's other ports, best first, for a network that blocks the one in the peer's endpoint.
    /// `entries`: the server's entry addresses in the order its provider page numbers them; empty = only the endpoint's.
    /// `port_entry`: ports the server takes on one of its `entries` only, with that entry's number.
    #[serde(rename = "app.unbraid.data.WgLink", rename_all = "camelCase")]
    Wg {
        server: Server,
        peer: WgPeer,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        ports: Vec<i32>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        entries: Vec<String>,
        #[serde(default, skip_serializing_if = "BTreeMap::is_empty", deserialize_with = "number_keys")]
        port_entry: BTreeMap<i32, i32>,
        #[serde(default, skip_serializing_if = "is_default")]
        ways: Ways,
    },
    #[serde(rename = "app.unbraid.data.OvpnLink")]
    Ovpn { server: Server, profile: OvpnProfile },
    #[serde(rename = "app.unbraid.data.SsLink")]
    Ss { server: Server, profile: SsProfile },
    /// A FortiGate SSL VPN gateway, through the engine's own client.
    #[serde(rename = "app.unbraid.data.FortiLink")]
    Forti { server: Server, profile: FortiProfile },
    /// A SOCKS5 proxy on this computer.
    #[serde(rename = "app.unbraid.data.Socks5Link")]
    Socks5 { server: Server, profile: Socks5Profile },
    /// Goes out through the built-in Tailscale client's exit node.
    #[serde(rename = "app.unbraid.data.TsLink")]
    Ts { server: Server },
    /// Goes out through the built-in NetBird client's exit node: `server.host` is its network ID.
    #[serde(rename = "app.unbraid.data.NbLink")]
    Nb { server: Server },
}

/// The other ways to a WireGuard server that its provider gives: its disguises, and its own multi-hop.
#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq, Eq, Hash)]
#[serde(rename_all = "camelCase", default)]
pub struct Ways {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub disguise: Option<Disguise>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ss: Option<SsHop>,
    /// The port this server takes tunnels on that the provider's other servers forward to it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hop_port: Option<i32>,
    /// The address of the first server, once this tunnel goes to `hop_port` there.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hop_entry: Option<String>,
    /// The hops to this server to try in turn when `ss` stops answering, as its provider's list had them. Not saved: a
    /// tunnel used without that list keeps the hop it has.
    #[serde(skip)]
    pub ss_candidates: Vec<SsHop>,
    /// `ss` is one of the others, and no check has answered through it yet: the tunnel isn't saved until one does.
    #[serde(skip)]
    pub ss_unproven: bool,
}

/// A map with numbers as keys: JSON writes them as text, and serde hands a tagged enum's keys on as they are written.
fn number_keys<'de, D: Deserializer<'de>>(d: D) -> Result<BTreeMap<i32, i32>, D::Error> {
    let number = |(k, v): (String, i32)| Ok((k.parse().map_err(D::Error::custom)?, v));
    BTreeMap::<String, i32>::deserialize(d)?.into_iter().map(number).collect()
}

impl Link {
    pub fn server(&self) -> &Server {
        match self {
            Link::Wg { server, .. }
            | Link::Ovpn { server, .. }
            | Link::Ss { server, .. }
            | Link::Forti { server, .. }
            | Link::Socks5 { server, .. }
            | Link::Ts { server }
            | Link::Nb { server } => server,
        }
    }

    /// Whether this tunnel can go through disguise `mode` ("v2ray" or "shadowsocks"); a hop that can't be used can't.
    pub fn offers(&self, mode: &str) -> bool {
        let Link::Wg { peer, ways, .. } = self else { return false };
        match mode {
            "v2ray" => ways.disguise.is_some(),
            "shadowsocks" => {
                let port = peer.endpoint.rsplit_once(':').and_then(|(_, p)| p.parse::<i32>().ok());
                ways.ss.as_ref().is_some_and(SsHop::valid) && port.is_some_and(|p| (1..=65535).contains(&p))
            }
            _ => false,
        }
    }

    /// The first server's address, on a tunnel its provider forwards from there ([`Ways::hop_entry`]).
    pub fn hop_entry(&self) -> Option<&str> {
        if let Link::Wg { ways, .. } = self { ways.hop_entry.as_deref() } else { None }
    }
}

// ---- unbraid's own DNS filter ------------------------------------------------------------------------------------

/// The user's own filter server ([`Filter::id`]).
pub const OWN: &str = "own";

/// unbraid's own DNS filter, and where it applies. `id` is one of [`filters`] or [`OWN`]; none = no filter, so every
/// route keeps its provider's own blocking and Direct traffic the computer's DNS.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq, Default)]
#[serde(rename_all = "camelCase", default)]
pub struct Filter {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    /// NextDNS: the profile ID. Own servers, as [`own_dns`] reads them: https://host/path (DoH), tls://host (DoT) or a
    /// plain IPv4 address, up to [`OWN_MAX`], asked in this order.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub value: String,
    /// VPN routes ask the filter, through their own tunnel, instead of their provider's resolver or blocking.
    #[serde(skip_serializing_if = "is_default")]
    pub routes: bool,
    /// Apps that follow a Direct default route ask the filter instead of the computer's DNS.
    #[serde(skip_serializing_if = "is_default")]
    pub direct: bool,
    /// Apps set to Direct pass through unbraid (still straight out) so their lookups use the filter.
    #[serde(skip_serializing_if = "is_default")]
    pub direct_apps: bool,
    /// Apps set to Direct that differ from `direct_apps`: app → through unbraid.
    #[serde(skip_serializing_if = "IndexMap::is_empty")]
    pub apps: IndexMap<String, bool>,
}

impl Filter {
    /// Whether Direct app `pkg` passes through unbraid for the filter.
    pub fn through(&self, pkg: &str) -> bool {
        !self.servers().is_empty() && self.apps.get(pkg).copied().unwrap_or(self.direct_apps)
    }

    /// The resolvers to ask, in order (several only for the user's own), or none when none is set or it can't be used.
    pub fn servers(&self) -> Vec<Dns> {
        match self.id.as_deref() {
            None => vec![],
            Some(OWN) => own_dns(&self.value).unwrap_or_default(),
            Some("nextdns") => {
                let p = self.value.trim();
                if !NEXTDNS.is_match(p) {
                    return vec![];
                }
                filter_by_id("nextdns")
                    .map(|d| Dns { path: Some(format!("/{p}")), private_dns: Some(format!("{p}.dns.nextdns.io")), ..d })
                    .into_iter()
                    .collect()
            }
            Some(id) => filter_by_id(id).into_iter().collect(),
        }
    }
}

/// A filtering resolver: `ip` port `port`; `path` none = DNS over TLS, else over HTTPS; `tls` none with no path = plain
/// DNS. `private_dns`: Android's Private DNS name.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Dns {
    pub id: String,
    pub name: String,
    pub blocks: String,
    pub ip: String,
    pub tls: Option<String>,
    pub path: Option<String>,
    pub port: i32,
    pub private_dns: Option<String>,
}

impl Dns {
    /// As the Kotlin constructor's defaults made one: DNS over HTTPS at /dns-query, its port from the kind.
    fn public(id: &str, name: &str, blocks: &str, ip: &str, tls: &str) -> Dns {
        Dns {
            id: id.into(),
            name: name.into(),
            blocks: blocks.into(),
            ip: ip.into(),
            tls: Some(tls.into()),
            path: Some("/dns-query".into()),
            port: 443,
            private_dns: Some(tls.into()),
        }
    }
}

/// Public filtering resolvers, alphabetical, each reached by its address with its TLS name, so no lookup is needed to find it.
pub fn filters() -> Vec<Dns> {
    vec![
        Dns::public("adguard", "AdGuard DNS", "Ads and trackers", "94.140.14.14", "dns.adguard-dns.com"),
        Dns::public(
            "adguard-family",
            "AdGuard DNS Family",
            "Ads, trackers and adult sites",
            "94.140.14.15",
            "family.adguard-dns.com",
        ),
        Dns::public("cloudflare-security", "Cloudflare 1.1.1.2", "Malware", "1.1.1.2", "security.cloudflare-dns.com"),
        Dns::public(
            "cloudflare-family",
            "Cloudflare 1.1.1.3",
            "Malware and adult sites",
            "1.1.1.3",
            "family.cloudflare-dns.com",
        ),
        Dns {
            private_dns: None,
            ..Dns::public("nextdns", "NextDNS", "What your NextDNS profile blocks", "45.90.28.0", "dns.nextdns.io")
        },
        Dns::public("quad9", "Quad9", "Malware", "9.9.9.9", "dns.quad9.net"),
    ]
}

pub fn filter_by_id(id: &str) -> Option<Dns> {
    filters().into_iter().find(|d| d.id == id)
}

static IPV4: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}$").unwrap()
});
// The Kotlin pattern's "(?=.{1,253}$)" look-ahead is the length check in host_name().
static HOST: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$").unwrap()
});
static OWN_URL: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^(https|tls)://([A-Za-z0-9.-]+)(?::(\d{1,5}))?(/(?:[A-Za-z0-9._~!$&'()*+,;=:@/-]|%[0-9A-Fa-f]{2})*)?$")
        .unwrap()
});
static NEXTDNS: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^[A-Za-z0-9]{1,32}$").unwrap());

pub fn is_ipv4(s: &str) -> bool {
    IPV4.is_match(s)
}

fn host_name(s: &str) -> bool {
    (1..=253).contains(&s.chars().count()) && HOST.is_match(s)
}

/// Own servers at most: a lookup asks the next one after 1.5 s of silence and lasts 5 s in all.
pub const OWN_MAX: usize = 3;

/// The user's own servers (commas or spaces between them), in the order they're asked, each once. None while one isn't
/// a server, or there are none or more than [`OWN_MAX`].
pub fn own_dns(text: &str) -> Option<Vec<Dns>> {
    let all: Option<IndexSet<Dns>> =
        text.split([',', ' ', '\t', '\n', '\r']).filter(|t| !t.is_empty()).map(own_server).collect();
    all.filter(|l| (1..=OWN_MAX).contains(&l.len())).map(|l| l.into_iter().collect())
}

/// One of the user's own servers: "https://host[:port]/path", "tls://host[:port]" or a plain IPv4 address (not
/// encrypted). A host name is looked up through the same route (see the compiler); none when it isn't one of these.
fn own_server(t: &str) -> Option<Dns> {
    if is_ipv4(t) {
        return Some(Dns {
            id: OWN.into(),
            name: t.into(),
            blocks: String::new(),
            ip: t.into(),
            tls: None,
            path: None,
            port: 53,
            private_dns: None,
        });
    }
    let m = OWN_URL.captures(t)?;
    let group = |i: usize| m.get(i).map(|g| g.as_str()).unwrap_or("");
    let (scheme, raw_host, port, path) = (group(1), group(2), group(3), group(4));
    let host = raw_host.to_lowercase().trim_end_matches('.').to_string();
    if !is_ipv4(&host) && !host_name(&host) {
        return None;
    }
    let https = scheme == "https";
    let p = if port.is_empty() {
        if https { 443 } else { 853 }
    } else {
        match port.parse::<i32>() {
            Ok(n) if (1..=65535).contains(&n) => n,
            _ => return None,
        }
    };
    if !https && !path.is_empty() {
        return None;
    }
    Some(Dns {
        id: OWN.into(),
        name: t.into(),
        blocks: String::new(),
        ip: host.clone(),
        tls: if is_ipv4(&host) && https { None } else { Some(host.clone()) },
        path: if https { Some(if path.is_empty() { "/dns-query".into() } else { path.into() }) } else { None },
        port: p,
        private_dns: if !https && !is_ipv4(&host) { Some(host.clone()) } else { None },
    })
}

/// Whether `d` is reached by name, so it needs a lookup first.
pub fn by_name(d: &Dns) -> bool {
    !is_ipv4(&d.ip)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn nl() -> Route {
        Route::new("nl", Location::country("nord", 153, "NL", "Netherlands"))
    }
    fn us() -> Route {
        Route::new("us", Location::country("nord", 228, "US", "United States"))
    }
    fn it() -> Route {
        Route::new("it", Location::country("nord", 106, "IT", "Italy"))
    }
    fn apps(pairs: &[(&str, &str)]) -> IndexMap<String, String> {
        pairs.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect()
    }
    fn strs(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| s.to_string()).collect()
    }
    fn set(v: &[&str]) -> IndexSet<String> {
        v.iter().map(|s| s.to_string()).collect()
    }
    fn profile(name: &str, default_route: &str, a: &[(&str, &str)], added: &[&str]) -> Profile {
        Profile { apps: apps(a), added: strs(added), ..Profile::new(name, default_route) }
    }
    fn base() -> Setup {
        Setup {
            routes: vec![nl(), us(), it()],
            default_route: "nl".into(),
            apps: apps(&[("netflix", "us")]),
            ..Setup::default()
        }
    }
    fn names(s: &Setup) -> Vec<String> {
        s.profiles.iter().map(|p| p.name.clone()).collect()
    }

    /// Saving puts the new profile in use; switching keeps what the old one had, edits included, and loads the other.
    #[test]
    fn save_switch_and_follow_edits() {
        let home = base().save_as("Home");
        assert_eq!(Some("Home".into()), home.profile);
        let mut edited = home.clone(); // an edit while Home is in use
        edited.apps.insert("bank".into(), DIRECT.into());
        let travel = Setup { default_route: "us".into(), apps: IndexMap::new(), ..edited.save_as("Travel") };
        let back = travel.use_profile("Home");
        assert_eq!("nl", back.default_route);
        assert_eq!(apps(&[("netflix", "us"), ("bank", DIRECT)]), back.apps);
        assert_eq!(profile("Travel", "us", &[], &["it"]), back.profiles[1]);
        assert_eq!(back, back.use_profile("Nowhere")); // an unknown name changes nothing
    }

    /// Deleting the profile in use leaves the routes as they are; renaming it keeps it in use.
    #[test]
    fn forget_and_rename() {
        let s = base().save_as("Home").save_as("Travel");
        assert_eq!(Some("Trip".into()), s.rename("Travel", "Trip").profile);
        let gone = s.forget("Travel");
        assert_eq!(None, gone.profile);
        assert_eq!(base().apps, gone.apps);
        assert_eq!(strs(&["Home"]), names(&gone));
    }

    #[test]
    fn reorder() {
        let s = base().save_as("A").save_as("B").save_as("C");
        assert_eq!(strs(&["C", "A", "B"]), names(&s.move_profile("C", -5)));
        assert_eq!(strs(&["B", "C", "A"]), names(&s.move_profile("A", 2)));
    }

    /// Twelve characters people see, trimmed, unique regardless of case; renaming may keep its own name.
    #[test]
    fn names_() {
        let s = base().save_as("Home");
        assert_eq!(Some("Geschäftlich".into()), s.profile_name(" Geschäftlich ", None));
        assert_eq!(None, s.profile_name("Thirteen chrs", None));
        assert_eq!(None, s.profile_name("   ", None));
        assert_eq!(None, s.profile_name("home", None));
        assert_eq!(Some("HOME".into()), s.profile_name("HOME", Some("Home")));
        assert_eq!(12, graphemes("👨‍👩‍👧 Casa al ma"));
        assert_eq!("ét", take_graphemes("été", 2)); // never splits an accent from its letter
    }

    /// A route no profile lists any more, after deleting one or taking the route out of one, goes; one still listed stays.
    #[test]
    fn a_route_no_profile_lists_goes() {
        let ids = |s: &Setup| s.routes.iter().map(|r| r.id.clone()).collect::<Vec<_>>();
        // Home uses nl and us; Trip (not in use) only lists it.
        let s = base()
            .save_as("Home")
            .add("Trip", true)
            .editing(Some("Trip"), |p| Profile { default_route: "nl".into(), added: strs(&["it"]), ..p })
            .editing(None, |p| Profile { added: vec![], ..p });
        assert_eq!(set(&[]), s.unlisted(&set(&["it", "nl"]))); // Trip still lists it
        assert_eq!(strs(&["nl", "us"]), ids(&s.forget("Trip")));
        // Out of Trip, its last listing: it goes; out of a profile while another still lists it: it stays.
        let dropped = s.editing(Some("Trip"), |p| Profile { added: vec![], ..p });
        assert_eq!(set(&["it"]), dropped.unlisted(&set(&["it"])));
        assert_eq!(strs(&["nl", "us"]), ids(&dropped.without_unlisted(&set(&["it"]))));
        assert_eq!(set(&[]), dropped.unlisted(&set(&["nl"])));
        // Without profiles every route shows: nothing goes.
        assert_eq!(base().routes, base().save_as("Home").forget("Home").routes);
        assert_eq!(set(&[]), base().unlisted(&set(&["it"])));
    }

    /// The entry of a route that stays isn't offered by a profile's list, but it stays with that route.
    #[test]
    fn an_entry_goes_with_its_last_route() {
        let ids = |s: &Setup| s.routes.iter().map(|r| r.id.clone()).collect::<IndexSet<_>>();
        let nl = Route { via: Some("it".into()), ..nl() };
        let s = Setup { routes: vec![nl, us(), it()], default_route: "us".into(), apps: IndexMap::new(), ..base() }
            .save_as("Home")
            .editing(None, |p| Profile { added: vec![], ..p })
            .add("Trip", true)
            .editing(Some("Trip"), |p| Profile { default_route: "it".into(), ..p })
            .add("Work", true)
            .editing(Some("Work"), |p| Profile { default_route: "nl".into(), ..p });
        let work = s.forget("Trip");
        assert_eq!(set(&["nl", "us", "it"]), ids(&work));
        assert_eq!(set(&["us"]), ids(&work.forget("Work")));
    }

    /// A removed route: profiles' apps on it follow their default; a default is never moved to another route.
    #[test]
    fn tidy_after_route_removed() {
        let s = Setup {
            profiles: vec![
                profile("Home", "nl", &[("netflix", "us")], &[]),
                profile("Trip", "us", &[("rai", "it")], &[]),
            ],
            ..base().save_as("Home")
        };
        let t = Setup { routes: vec![nl(), it()], ..s.clone() }.tidy(&set(&["us"]));
        assert_eq!(profile("Home", "nl", &[], &[]), t.profiles[0]);
        assert_eq!(profile("Trip", "us", &[("rai", "it")], &[]), t.profiles[1]);
        assert_eq!(s, s.clone().tidy(&set(&[]))); // nothing to mend: the same setup
        assert_eq!(s, s.clone().tidy(&set(&["gone"]))); // nothing used it
    }

    /// Removing what carries a default, live or saved, is refused with its name; anything else may go. Whatever kind of
    /// route it is, a FortiGate included.
    #[test]
    fn removing_a_default_is_refused() {
        let s = base()
            .save_as("Home")
            .add("Trip", false)
            .editing(Some("Trip"), |p| Profile { default_route: "us".into(), ..p });
        let vps = s.refuses_removing(&set(&["nl", "x"]), "Home VPS").unwrap();
        assert_eq!(CarriesDefault { name: "Home VPS".into(), live: true, profiles: vec![] }, vps);
        assert_eq!("Home VPS carries your default route. Choose another default route first.", vps.text());
        let trip = s.refuses_removing(&set(&["us"]), "United States").unwrap();
        assert_eq!(CarriesDefault { name: "United States".into(), live: false, profiles: strs(&["Trip"]) }, trip);
        assert_eq!(
            "United States carries the default route of Trip. Choose another default route there first.",
            trip.text()
        );
        assert_eq!(None, s.refuses_removing(&set(&["it"]), "Italy"));
        // The profile in use counts by its live default, not a stale saved copy.
        assert_eq!(None, Setup { default_route: "it".into(), ..s }.refuses_removing(&set(&["nl"]), "Netherlands"));
    }

    /// Only a new install's setup is untouched (a sign-in or an import may replace its placeholder), never one read from
    /// a file.
    #[test]
    fn untouched_setup() {
        let n = Setup::fresh();
        assert!(n.untouched());
        assert!(!Setup::default().untouched()); // the same shape read from an older file: set up by its user
        assert!(!Setup { apps: apps(&[("a", "nl")]), ..n.clone() }.untouched());
        let elsewhere = Route { loc: Location { provider: "mullvad".into(), ..nl().loc }, ..nl() };
        assert!(!Setup { routes: vec![elsewhere], ..n.clone() }.untouched());
        assert!(!Setup { pristine: true, ..base() }.untouched());
        // Any change to what the user sets up ends it; a preference or a speed test's routes don't.
        let pristine = |s: Setup| s.after(&n).pristine;
        assert!(pristine(Setup { prefs: Prefs { stats: true, ..Prefs::default() }, ..n.clone() }));
        assert!(pristine(Setup { testing: set(&["nl"]), ..n.clone() }));
        assert!(!pristine(Setup { home: Home { tailscale: true, ..Home::default() }, ..n.clone() }));
        // A saved server alone routes nothing: an import saves it before its route replaces the placeholder.
        assert!(pristine(Setup { servers: vec![own_server("s1")], ..n.clone() }));
        assert!(!pristine(Setup { default_route: DIRECT.into(), ..n.clone() }));
    }

    fn own_server(id: &str) -> OwnServer {
        OwnServer { id: id.into(), wg: None, ovpn: None, ss: None, forti: None, socks5: None, keyless: false }
    }

    fn proxy() -> Socks5Profile {
        Socks5Profile {
            name: "Tunnel".into(),
            port: 1080,
            username: "user".into(),
            password: "pass".into(),
            allow_udp: true,
            program: Some("/usr/bin/ssh".into()),
        }
    }

    /// [`base`] with the saved proxy `p` and a route through it.
    fn with_proxy(p: Socks5Profile) -> Setup {
        let mut s = base();
        s.servers.push(OwnServer { socks5: Some(p.clone()), ..own_server("p") });
        s.routes.push(Route { socks5: Some(p), own: Some("p".into()), ..Route::new("s", Location::default()) });
        s
    }

    /// A proxy on this computer is one of the user's own servers, checked for internet access unless switched off. Its
    /// login never shows in a log, and a file without one reads as before.
    #[test]
    fn a_proxy_is_an_own_server() {
        let s = with_proxy(proxy());
        let r = s.route(Some("s")).unwrap();
        assert_eq!(("Tunnel".to_string(), "S5".to_string(), "SOCKS5".to_string()), (r.name(), r.code(), r.source()));
        assert!(r.imported() && r.own_server() && r.checks_internet());
        assert!(!Route { check_internet: Some(false), ..r.clone() }.checks_internet());
        let v = &s.servers[0];
        assert_eq!(("Tunnel", "SOCKS5", "S5"), (v.name().as_str(), v.kind(), v.code()));
        assert_eq!(Some("s".into()), s.server_route(v, None));
        let moved = OwnServer { socks5: Some(Socks5Profile { port: 1081, ..proxy() }), ..v.clone() };
        assert_eq!(None, s.server_route(&moved, None), "a copy no longer like it");
        let said = format!("{:?}", proxy());
        assert!(said.contains("1080") && !said.contains("user") && !said.contains("pass"), "{said}");

        let json = serde_json::to_string(&s).unwrap();
        assert_eq!(s, serde_json::from_str(&json).unwrap());
        let plain: Socks5Profile = serde_json::from_str(r#"{"name":"T","port":9050}"#).unwrap();
        assert_eq!(Socks5Profile { name: "T".into(), port: 9050, ..Socks5Profile::default() }, plain);
        assert!(!plain.allow_udp, "off until the user allows it");
        assert_eq!(r#"{"name":"T","port":9050}"#, serde_json::to_string(&plain).unwrap());
        assert!(!serde_json::to_string(&base()).unwrap().contains("socks5"), "older versions read it as before");
    }

    /// Adding a proxy on a new install leaves the default alone: only the user makes one the default.
    #[test]
    fn a_proxy_added_never_takes_the_default() {
        let new = Setup::fresh();
        let r = Route { socks5: Some(proxy()), ..Route::new("s", Location::default()) };
        let with = new.imported(r.clone(), true);
        assert_eq!(new.default_route, with.default_route);
        assert_eq!(Some(&r), with.route(Some("s")));
        assert_eq!(new.routes[0], with.routes[0], "the placeholder stays for a sign-in");
    }

    /// The program that runs a proxy is on Direct in the setup in use and in every profile, new ones included, whatever
    /// was chosen for it: on any other route its own traffic could go back into the proxy.
    #[test]
    fn a_proxys_program_stays_on_direct() {
        let s = Setup { apps: apps(&[("/usr/bin/ssh", "nl"), ("mail", "us")]), ..with_proxy(proxy()) }
            .save_as("Home")
            .add("Trip", true);
        let s = s.proxies_direct();
        let on = |a: &IndexMap<String, String>| a.get("/usr/bin/ssh").cloned();
        assert_eq!(Some(DIRECT.to_string()), on(&s.apps));
        assert_eq!(vec![Some(DIRECT.to_string()); 2], s.profiles.iter().map(|p| on(&p.apps)).collect::<Vec<_>>());
        assert_eq!("us", s.route_of("mail"));
        assert_eq!(s, s.clone().proxies_direct());
        assert_eq!(Some("Tunnel".into()), s.runs_proxy("/usr/bin/ssh"));
        assert_eq!(None, s.runs_proxy("mail"));
        let unnamed = with_proxy(Socks5Profile { program: None, ..proxy() });
        assert_eq!(unnamed, unnamed.clone().proxies_direct());
        assert_eq!(base(), base().proxies_direct());
    }

    /// A changed proxy reaches every route through it, only while it is still as it was read. Its UDP stays allowed for
    /// the same listener, program and login only.
    #[test]
    fn a_changed_proxy_reaches_its_routes() {
        let s = with_proxy(proxy());
        let was = s.servers[0].clone();
        let of =
            |s: &Setup| [s.servers[0].socks5.clone().unwrap(), s.route(Some("s")).unwrap().socks5.clone().unwrap()];
        let off = s.with_proxy(&was, Socks5Profile { allow_udp: false, ..proxy() }).unwrap();
        assert_eq!([false, false], of(&off).map(|p| p.allow_udp));
        assert_eq!(None, off.with_proxy(&was, proxy()), "changed since it was read");
        let on = off.with_proxy(&off.servers[0], proxy()).unwrap();
        assert_eq!([proxy(), proxy()], of(&on));
        let renamed = Socks5Profile { name: "Other".into(), ..proxy() };
        assert_eq!([renamed.clone(), renamed.clone()], of(&s.with_proxy(&was, renamed).unwrap()));
        for changed in [
            Socks5Profile { port: 1081, ..proxy() },
            Socks5Profile { program: None, ..proxy() },
            Socks5Profile { username: "other".into(), ..proxy() },
            Socks5Profile { password: "other".into(), ..proxy() },
        ] {
            let off = Socks5Profile { allow_udp: false, ..changed.clone() };
            assert_eq!([off.clone(), off], of(&s.with_proxy(&was, changed).unwrap()));
        }
        assert_eq!(None, base().with_proxy(&was, proxy()), "removed");
        assert_eq!(None, base().with_proxy(&own_server("x"), proxy()), "no proxy");
    }

    /// Without its program named, a proxy carries only the apps on it: as the default, or with websites, domains or
    /// networks, that program's own traffic would go back into the proxy.
    #[test]
    fn a_proxy_without_its_program_carries_apps_only() {
        let s = with_proxy(Socks5Profile { program: None, ..proxy() });
        let on = |s: &Setup| s.proxy_problem(s.route(Some("s")).unwrap());
        let why = "Name the program that runs Tunnel first. unbraid then keeps it on Direct, so its own traffic never \
                   goes back into the proxy.";
        assert_eq!(None, on(&Setup { apps: apps(&[("mail", "s")]), ..s.clone() }));
        assert_eq!(Some(why.into()), on(&Setup { default_route: "s".into(), ..s.clone() }));
        assert_eq!(Some(why.into()), on(&Setup { sites: apps(&[("example.com", "s")]), ..s.clone() }));
        let mut carries = s.clone();
        carries.routes[3].destinations = strs(&["corp.example"]);
        assert_eq!(None, on(&carries), "not listed by the profile in use");
        assert_eq!(Some(why.into()), on(&Setup { added: strs(&["s"]), ..carries }));
        let named = with_proxy(proxy());
        assert_eq!(None, on(&Setup { default_route: "s".into(), ..named.clone() }));
        assert_eq!(None, on(&Setup { sites: apps(&[("example.com", "s")]), ..named }));
        assert_eq!(None, base().proxy_problem(&base().routes[0]), "no proxy");
        // What choosing it would say, before it is chosen.
        assert_eq!(Some(why.into()), s.needs_program("s"));
        assert_eq!(None, with_proxy(proxy()).needs_program("s"));
        assert_eq!([None, None], [s.needs_program("nl"), s.needs_program(DIRECT)]);
        // What choosing the saved server for a route, or for an app, would say.
        let v = s.servers.last().unwrap();
        assert_eq!(Some(why.into()), s.proxy_refused("default", v));
        assert_eq!(Some(why.into()), s.proxy_refused("nl", v), "the default");
        assert_eq!([None, None, None], ["", "us", "app:mail"].map(|to| s.proxy_refused(to, v)));
        let named = with_proxy(proxy());
        let v = named.servers.last().unwrap();
        assert_eq!([None, None], ["default", "app:mail"].map(|to| named.proxy_refused(to, v)));
        let stays = "It runs Tunnel, a proxy server, so it stays on Direct.";
        assert_eq!([Some(stays.into()), None], ["/usr/bin/ssh", "mail"].map(|a| named.stays_direct(a)));
        assert_eq!(None, named.proxy_refused("default", &own_server("w")), "no proxy");
    }

    /// A refused switch goes back to what the engine still runs, even if that profile was renamed or a route removed meanwhile.
    #[test]
    fn back_to_what_runs() {
        let ran = base().save_as("Home"); // the engine runs Home: netflix on us
        let trip = Setup { default_route: "it".into(), apps: apps(&[("rai", DIRECT)]), ..ran.save_as("Trip") };
        let back = trip.back(&ran);
        assert_eq!(Some("Home".into()), back.profile);
        assert_eq!("nl", back.default_route);
        assert_eq!(apps(&[("netflix", "us")]), back.apps);
        assert_eq!(profile("Trip", "it", &[("rai", DIRECT)], &["it"]), back.profiles[1]); // the refused one keeps what it had
        let renamed = Setup { routes: vec![nl(), it()], ..trip.rename("Home", "House") };
        let b2 = renamed.back(&ran);
        assert_eq!(None, b2.profile); // its profile is gone by that name: none selected, the routes still as they ran
        assert_eq!(IndexMap::<String, String>::new(), b2.apps); // netflix's route was removed meanwhile
    }

    #[test]
    fn readiness_and_switching_empty_profiles() {
        assert!(!Profile::new("Empty", "").ready());
        assert!(Profile::new("Direct", DIRECT).ready());
        assert!(Profile::new("Home", "nl").ready());
        let s = Setup {
            default_route: "it".into(),
            apps: apps(&[("rai", DIRECT)]),
            ..base().save_as("Home").add("Empty", true).add("Trip", false)
        };
        assert_eq!(s, s.use_profile("Empty"));
        let trip = s.use_profile("Trip");
        assert_eq!(Some("Trip".into()), trip.profile);
        assert_eq!("nl", trip.default_route);
        assert_eq!(base().apps, trip.apps);
        assert_eq!(profile("Home", "it", &[("rai", DIRECT)], &["it"]), trip.profiles[0]);
    }

    #[test]
    fn add_copies_live_state_or_creates_empty_without_switching() {
        let live = Setup { default_route: "it".into(), apps: apps(&[("rai", DIRECT)]), ..base().save_as("Home") };
        let copied = live.add("Copy", false);
        assert_eq!(Some("Home".into()), copied.profile);
        assert_eq!("it", copied.default_route);
        assert_eq!(live.apps, copied.apps);
        assert_eq!(
            Profile { apps: live.apps.clone(), added: strs(&["it"]), ..Profile::new("Home", "it") },
            copied.profiles[0]
        );
        assert_eq!(
            Profile { apps: live.apps.clone(), added: strs(&["it"]), ..Profile::new("Copy", "it") },
            copied.profiles[1]
        );
        let empty = live.add("Empty", true);
        assert_eq!(Some("Home".into()), empty.profile);
        assert_eq!("it", empty.default_route);
        assert_eq!(live.apps, empty.apps);
        assert_eq!(
            Profile { apps: live.apps.clone(), added: strs(&["it"]), ..Profile::new("Home", "it") },
            empty.profiles[0]
        );
        assert_eq!(Profile::new("Empty", ""), empty.profiles[1]);
    }

    #[test]
    fn view_draft_and_fallback_to_live_setup() {
        let s = Setup {
            default_route: "us".into(),
            apps: apps(&[("bank", DIRECT)]),
            ..base().save_as("Home").add("Trip", true).editing(Some("Trip"), |p| Profile {
                default_route: "it".into(),
                apps: apps(&[("rai", DIRECT)]),
                ..p
            })
        };
        assert_eq!(
            Setup { default_route: "it".into(), apps: apps(&[("rai", DIRECT)]), added: vec![], ..s.clone() },
            s.view_as(Some("Trip"))
        );
        assert_eq!(s, s.view_as(None));
        assert_eq!(s, s.view_as(Some("Home")));
        assert_eq!(s, s.view_as(Some("Missing")));
        assert_eq!("", s.add("Empty", true).view_as(Some("Empty")).default_route);
    }

    #[test]
    fn edit_draft_then_use_it() {
        let s = Setup {
            default_route: "us".into(),
            apps: apps(&[("bank", DIRECT)]),
            ..base().save_as("Home").add("Trip", true)
        };
        let draft =
            s.editing(Some("Trip"), |p| Profile { default_route: "it".into(), apps: apps(&[("rai", "nl")]), ..p });
        assert_eq!(s.default_route, draft.default_route);
        assert_eq!(s.apps, draft.apps);
        assert_eq!(s.profiles[0], draft.profiles[0]);
        assert_eq!(profile("Trip", "it", &[("rai", "nl")], &[]), draft.profiles[1]);
        let switched = draft.use_profile("Trip");
        assert_eq!(Some("Trip".into()), switched.profile);
        assert_eq!("it", switched.default_route);
        assert_eq!(apps(&[("rai", "nl")]), switched.apps);
        assert_eq!(
            Profile { apps: s.apps.clone(), added: strs(&["it"]), ..Profile::new("Home", "us") },
            switched.profiles[0]
        );
    }

    #[test]
    fn edit_live_for_null_current_and_unknown_names() {
        let s = base().save_as("Home").add("Trip", true);
        for name in [None, Some("Home"), Some("Missing")] {
            let edited =
                s.editing(name, |p| Profile { default_route: "it".into(), apps: apps(&[("rai", DIRECT)]), ..p });
            assert_eq!(Some("Home".into()), edited.profile);
            assert_eq!("it", edited.default_route);
            assert_eq!(apps(&[("rai", DIRECT)]), edited.apps);
            assert_eq!(s.profiles, edited.profiles);
            assert_eq!(
                Profile { apps: edited.apps.clone(), added: strs(&["it"]), ..Profile::new("Home", "it") },
                edited.saved()[0]
            );
        }
    }

    #[test]
    fn tidy_preserves_empty_and_defaults_and_mends_removed_routes() {
        let s = Setup {
            routes: vec![nl(), it()],
            profiles: vec![
                Profile::new("Empty", ""),
                profile("Draft", "", &[("lost", "us"), ("kept", "it")], &[]),
                profile("Trip", "us", &[("lost", "us"), ("kept", "it")], &[]),
            ],
            ..base()
        };
        let tidy = s.clone().tidy(&set(&["us"]));
        assert_eq!(Profile::new("Empty", ""), tidy.profiles[0]);
        assert_eq!(profile("Draft", "", &[("kept", "it")], &[]), tidy.profiles[1]);
        // Its default stays: refused before removal, refused at connect if missing.
        assert_eq!(profile("Trip", "us", &[("kept", "it")], &[]), tidy.profiles[2]);
        assert_eq!(tidy, tidy.clone().tidy(&set(&["us"])));
        assert_eq!(s, s.clone().tidy(&set(&[]))); // a route missing since the settings were read is left named
    }

    #[test]
    fn back_restores_running_profile_with_empty_draft_present() {
        let ran = base().save_as("Home").add("Empty", true);
        let refused = Setup {
            default_route: "it".into(),
            apps: apps(&[("rai", DIRECT)]),
            ..ran.add("Trip", false).use_profile("Trip")
        };
        let back = refused.back(&ran);
        assert_eq!(Some("Home".into()), back.profile);
        assert_eq!("nl", back.default_route);
        assert_eq!(base().apps, back.apps);
        assert_eq!(Profile::new("Empty", ""), back.profiles[1]);
        assert_eq!(profile("Trip", "it", &[("rai", DIRECT)], &["it"]), back.profiles[2]);
    }

    /// A refused switch keeps edits made meanwhile to the profile it goes back to: the routes run as before, unprofiled.
    #[test]
    fn back_keeps_edits_made_meanwhile() {
        let ran = base().save_as("Home").save_as("Trip"); // the engine runs Trip
        let edited = ran.use_profile("Home").editing(Some("Trip"), |p| Profile { apps: apps(&[("rai", "it")]), ..p }); // Trip edited while switching to Home
        let back = edited.back(&ran);
        assert_eq!(None, back.profile);
        assert_eq!(ran.apps, back.apps);
        assert_eq!(apps(&[("rai", "it")]), back.profiles.iter().find(|p| p.name == "Trip").unwrap().apps);
    }

    /// Names can't hide control or direction-override characters (they show in tiles and shortcuts).
    #[test]
    fn names_refuse_controls() {
        let s = base();
        assert_eq!(None, s.profile_name("Ho\u{202E}me", None));
        assert_eq!(None, s.profile_name("Ho\nme", None));
        assert_eq!(None, s.profile_name("Ho\u{0000}me", None));
        assert_eq!(Some("👨‍👩‍👧 Casa".into()), s.profile_name("👨‍👩‍👧 Casa", None)); // a joined emoji (zero-width joiners) stays allowed
    }

    /// Each profile shows only its own routes; without profiles all routes show.
    #[test]
    fn hidden_routes() {
        let spare = Route::new("spare", Location::country("nord", 81, "DE", "Germany"));
        let s = Setup {
            added: strs(&["spare"]),
            ..Setup { routes: vec![nl(), us(), it(), spare], ..base() }.save_as("Home")
        }
        .add("Trip", true)
        .editing(Some("Trip"), |p| Profile { default_route: "it".into(), added: strs(&["us"]), ..p });
        assert_eq!(set(&["it"]), s.hidden_routes(None));
        assert_eq!(set(&["it"]), s.hidden_routes(Some("Home")));
        assert_eq!(set(&["nl", "spare"]), s.hidden_routes(Some("Trip")));
        assert_eq!(set(&[]), base().hidden_routes(None));
        assert_eq!(set(&["it"]), s.forget("Home").hidden_routes(None)); // live setup remains without a profile
    }

    #[test]
    fn added_on_save_copy_and_empty() {
        let first = base().save_as("Home");
        assert_eq!(strs(&["it"]), first.added);
        assert_eq!(strs(&["it"]), first.profiles[0].added);
        assert_eq!(set(&[]), first.hidden_routes(None));
        let live = Setup { added: strs(&["us"]), ..first };
        let later = live.save_as("Later");
        assert_eq!(strs(&["us"]), later.added);
        assert_eq!(strs(&["us"]), later.profiles.last().unwrap().added);
        assert_eq!(strs(&["us"]), live.add("Copy", false).profiles.last().unwrap().added);
        assert_eq!(Vec::<String>::new(), live.add("Empty", true).profiles.last().unwrap().added);
    }

    #[test]
    fn first_save_keeps_previously_added_orphan() {
        let first = Setup { added: strs(&["it"]), ..base() }.save_as("Home");
        assert_eq!(set(&[]), first.hidden_routes(None));
    }

    #[test]
    fn added_follows_switches_and_draft_edits() {
        let home = Setup { added: strs(&["it"]), ..base().save_as("Home") };
        let s = home.add("Trip", true).editing(Some("Trip"), |p| Profile {
            default_route: "us".into(),
            added: strs(&["nl"]),
            ..p
        });
        assert_eq!(strs(&["nl"]), s.view_as(Some("Trip")).added);
        assert_eq!(strs(&["it"]), s.added);
        let trip = s.use_profile("Trip");
        assert_eq!(strs(&["nl"]), trip.added);
        assert_eq!(strs(&["it"]), trip.profiles[0].added);
        let edited = trip.editing(None, |p| Profile { added: strs(&["us"]), ..p });
        let back = edited.use_profile("Home");
        assert_eq!(strs(&["it"]), back.added);
        assert_eq!(strs(&["us"]), back.profiles.last().unwrap().added);
    }

    #[test]
    fn use_current_profile_keeps_live_added() {
        let s = Setup { added: strs(&["us"]), ..base().save_as("Home") };
        assert_eq!(strs(&["us"]), s.use_profile("Home").added);
    }

    #[test]
    fn tidy_removes_added_from_live_and_saved_profiles() {
        let s = Setup { added: strs(&["us", "it"]), ..base().save_as("Home") }
            .add("Trip", true)
            .editing(Some("Trip"), |p| Profile { added: strs(&["us", "nl"]), ..p });
        let t = Setup { routes: vec![nl(), it()], ..s }.tidy(&set(&["us"]));
        assert_eq!(strs(&["it"]), t.added);
        assert_eq!(strs(&["it"]), t.profiles[0].added);
        assert_eq!(strs(&["nl"]), t.profiles.last().unwrap().added);
    }

    #[test]
    fn back_restores_added_and_saves_refused_added() {
        let ran = Setup { added: strs(&["it"]), ..base().save_as("Home") };
        let refused = Setup { added: strs(&["us"]), ..ran.add("Trip", false).use_profile("Trip") };
        let back = refused.back(&ran);
        assert_eq!(Some("Home".into()), back.profile);
        assert_eq!(strs(&["it"]), back.added);
        assert_eq!(strs(&["us"]), back.profiles.last().unwrap().added);
    }

    #[test]
    fn back_keeps_added_edits_made_meanwhile() {
        let ran = base().save_as("Home").save_as("Trip");
        let edited = ran.use_profile("Home").editing(Some("Trip"), |p| Profile { added: strs(&["us"]), ..p });
        let back = edited.back(&ran);
        assert_eq!(None, back.profile);
        assert_eq!(strs(&["us"]), back.saved().last().unwrap().added);
    }

    /// An app put on the default route keeps it: a later default change moves only the apps that follow.
    #[test]
    fn assign_to_default_sticks_across_default_change() {
        let chosen = base().editing(None, |p| p.assigned("signal", Some("nl")));
        assert_eq!(Some("nl"), chosen.apps.get("signal").map(String::as_str));
        let direct = chosen.editing(None, |p| Profile { default_route: DIRECT.into(), ..p });
        assert_eq!("nl", direct.route_of("signal")); // chosen: stays on the VPN route
        assert_eq!(DIRECT, direct.route_of("maps")); // follows: moves with the default
        assert_eq!(1, ["signal", "maps", "netflix"].iter().filter(|a| direct.follows(a)).count());
        let back = direct.editing(None, |p| p.assigned("signal", None));
        assert!(back.follows("signal"));
        assert_eq!(DIRECT, back.route_of("signal"));
    }

    /// Mending after a route removal keeps apps that chose their profile's default.
    #[test]
    fn tidy_keeps_entries_equal_to_default() {
        let s = Setup {
            profiles: vec![
                profile("Home", "nl", &[("bank", "nl"), ("netflix", "us")], &[]),
                profile("Trip", "it", &[("rai", "it"), ("news", "us")], &[]),
            ],
            ..base().save_as("Home")
        };
        let t = Setup { routes: vec![nl(), it()], ..s }.tidy(&set(&["us"]));
        assert_eq!(apps(&[("bank", "nl")]), t.profiles[0].apps);
        assert_eq!(apps(&[("rai", "it")]), t.profiles[1].apps);
    }

    /// A choice equal to the default survives switching profiles and saving.
    #[test]
    fn chosen_default_survives_switch_and_saving() {
        let home = base().save_as("Home").editing(None, |p| p.assigned("bank", Some("nl")));
        let trip =
            home.add("Trip", false).use_profile("Trip").editing(None, |p| Profile { default_route: "it".into(), ..p });
        assert_eq!("nl", trip.route_of("bank"));
        let again = Setup { version: VERSION, ..trip.use_profile("Home") };
        assert_eq!(apps(&[("netflix", "us"), ("bank", "nl")]), again.apps);
        let read: Setup = serde_json::from_str(&serde_json::to_string(&again).unwrap()).unwrap();
        assert_eq!(again, read.migrated());
    }

    /// An older file keeps every app entry as stored, those equal to their default too: only apps without one follow it.
    #[test]
    fn older_data_keeps_every_entry() {
        let old = Setup {
            version: 1,
            apps: apps(&[("netflix", "us"), ("odd", "nl"), ("bank", DIRECT)]),
            profiles: vec![profile("Trip", "us", &[("netflix", "us"), ("rai", "it")], &[])],
            ..base()
        };
        let now = old.migrated();
        assert_eq!(Setup { version: VERSION, prefs: Prefs { tailnet_dns: false, ..Prefs::default() }, ..old }, now);
        assert!(!now.follows("odd") && now.follows("other"));
        assert_eq!(now, now.migrated());
    }

    /// The tailnet's rules are on for a new setup and off for one from before they existed; the choice made since stays.
    #[test]
    fn the_tailnets_rules_start_off_for_an_older_setup() {
        assert!(Setup::fresh().prefs.tailnet_dns);
        for version in [0, 1] {
            let old: Setup = serde_json::from_str(&format!(r#"{{"version":{version}}}"#)).unwrap();
            assert!(!old.migrated().prefs.tailnet_dns, "version {version}");
        }
        for on in [true, false] {
            let s = Setup { prefs: Prefs { tailnet_dns: on, ..Prefs::default() }, ..Setup::fresh() };
            let read: Setup = serde_json::from_str(&serde_json::to_string(&s).unwrap()).unwrap();
            assert_eq!(on, read.migrated().prefs.tailnet_dns);
        }
        let first = r#"{"controlUrl":"u","tailnet":"","user":"","routes":[{"names":"a.test","servers":[]}]}"#;
        let first: TailnetDns = serde_json::from_str(first).unwrap();
        assert!(first.confirmed && first.routes[0].applies);
    }

    /// Signing in points only a new install's placeholder at the provider; a route the user set up, and the default, stay.
    #[test]
    fn sign_in_leaves_the_default_route() {
        let at = |provider: &str, country: &str| Location {
            provider: provider.into(),
            country_code: Some(country.into()).filter(|c: &String| !c.is_empty()),
            ..Location::default()
        };
        let mullvad = Setup { routes: vec![Route::new("nl", at("mullvad", "NL"))], ..Setup::default() };
        assert_eq!(mullvad, mullvad.signed_in(&Location::of("proton"), &[])); // signed out of Mullvad, then into Proton
        assert_eq!(base(), base().signed_in(&Location::of("proton"), &strs(&["nord"])));
        let fresh = Setup::fresh().signed_in(&Location::of("proton"), &[]);
        assert_eq!(vec![Route::new("nl", at("proton", ""))], fresh.routes);
        assert_eq!("nl", fresh.default_route);
        assert_eq!(fresh, fresh.signed_in(&Location::of("mullvad"), &[])); // signed out of Proton, then into Mullvad: it stays
        // The starting Netherlands route used with NordVPN, signed out of, then another provider: it stays where it was.
        let used = Setup::fresh().signed_in(&Location::of("nord"), &[]);
        assert_eq!(Setup { pristine: false, ..Setup::fresh() }, used);
        assert_eq!(used, used.signed_in(&Location::of("proton"), &[]));
        assert_eq!(used, Setup::fresh().signed_in(&Location::of("proton"), &strs(&["nord"])));
        assert_eq!(Setup::default(), Setup::default().signed_in(&Location::of("proton"), &[])); // the same shape from an older file
        // Tailscale only (no route, Direct the default), then a provider: Direct stays the default, no route appears.
        let none = Setup { routes: vec![], default_route: DIRECT.into(), ..Setup::default() };
        assert_eq!(none, none.signed_in(&Location::of("ivpn"), &[]));
    }

    fn peer() -> WgPeer {
        WgPeer::new("Home VPS", "k", strs(&["10.0.0.2/32"]), "p", "192.0.2.1:51820", strs(&["0.0.0.0/0"]))
    }
    fn on_server(id: &str, own: &str) -> Route {
        Route { wg: Some(peer()), own: Some(own.into()), ..Route::new(id, Location::default()) }
    }

    /// An import with no provider signed in replaces only a new install's placeholder, and never deletes the route it made.
    #[test]
    fn import_keeps_the_route_it_made() {
        let (nl_own, r1) = (on_server("nl", "s1"), on_server("r1", "s1"));
        let ids = |s: &Setup| s.routes.iter().map(|r| r.id.clone()).collect::<Vec<_>>();
        // Over the placeholder itself: it becomes the own server, and stays the default.
        let over = Setup::fresh().imported(nl_own.clone(), true);
        assert_eq!((vec![nl_own.clone()], "nl"), (over.routes.clone(), over.default_route.as_str()));
        assert!(!over.pristine);
        // A new route: the placeholder goes and the new one is the default.
        let added = Setup::fresh().imported(r1.clone(), true);
        assert_eq!((vec![r1.clone()], "r1"), (added.routes.clone(), added.default_route.as_str()));
        // Signed in to Nord once, an own server saved, signed out: replacing "nl" keeps it, and the default with it.
        let used = Setup { servers: vec![own_server("s1")], ..Setup::fresh().signed_in(&Location::of("nord"), &[]) };
        let replaced = used.imported(nl_own.clone(), true);
        assert_eq!((vec![nl_own], "nl"), (replaced.routes.clone(), replaced.default_route.as_str()));
        let beside = used.imported(r1.clone(), true);
        assert_eq!((strs(&["nl", "r1"]), "nl"), (ids(&beside), beside.default_route.as_str()));
        // A provider signed in: never.
        assert_eq!(strs(&["nl", "r1"]), ids(&Setup::fresh().imported(r1, false)));
    }

    /// With no profile in use, a switch can keep the setup in use as a profile first; "Previous" is replaced, never the target.
    #[test]
    fn use_from_no_profile_keeps_live_setup() {
        let default_of = |s: Setup, name: &str, to: &str| {
            s.add(name, true).editing(Some(name), |p| Profile { default_route: to.into(), ..p })
        };
        let live = default_of(base(), "Travel", "us");
        assert!(live.loose());
        assert_eq!(strs(&["Travel"]), names(&live.use_profile("Travel"))); // not asked to keep it: it is lost
        let kept = live.use_keeping("Travel", PREVIOUS);
        assert_eq!((Some("Travel".into()), "us"), (kept.profile.clone(), kept.default_route.as_str()));
        assert_eq!(profile(PREVIOUS, "nl", &[("netflix", "us")], &[]), kept.profiles[1]);
        assert_eq!(base().apps, kept.use_profile(PREVIOUS).apps); // and it can be used again
        // Later, from no profile again: the older "Previous" is replaced, not added twice.
        let later = default_of(Setup { apps: apps(&[("rai", "it")]), ..kept.forget("Travel") }, "Trip", "it");
        let again = later.use_keeping("Trip", PREVIOUS);
        assert_eq!(strs(&[PREVIOUS, "Trip"]), names(&again));
        assert_eq!(apps(&[("rai", "it")]), again.profiles[0].apps);
        assert_eq!(later, later.use_keeping(PREVIOUS, PREVIOUS)); // the profile to use is never written over
        // Nothing to keep: the setup is in a profile already, or one holds it.
        assert!(!base().save_as("Home").forget("Home").add("Home", false).loose());
        let full =
            Setup { profiles: (1..=MAX_PROFILES).map(|n| Profile::new(&format!("P{n}"), "nl")).collect(), ..base() };
        assert_eq!(full, full.use_keeping("P1", PREVIOUS)); // no room: nothing changes, the app asks instead
    }

    /// A setup naming routes that don't exist is reported, never repaired to Direct or to another route.
    #[test]
    fn missing_routes_are_reported() {
        let s = Setup {
            default_route: "gone".into(),
            apps: apps(&[("netflix", "us"), ("mail", "lost"), ("bank", DIRECT)]),
            profiles: vec![profile("Trip", "away", &[("rai", "x")], &[]), Profile::new("Empty", "")],
            ..base()
        };
        assert!(s.default_missing());
        assert_eq!(vec!["mail"], s.apps_on_missing());
        assert_eq!(vec!["Trip"], s.profiles_missing_default());
        assert!(!base().default_missing());
        assert!(!Setup { default_route: DIRECT.into(), ..base() }.default_missing());
        assert!(base().apps_on_missing().is_empty() && base().profiles_missing_default().is_empty());
    }

    /// A saved server already carried by a route is reused, the one the profile shows first, a FortiGate's too; apps are
    /// offered only the profile's routes.
    #[test]
    fn saved_server_route_is_reused_and_only_the_profiles_routes_are_offered() {
        let server = OwnServer { wg: Some(peer()), ..own_server("s1") };
        let work = OwnServer {
            forti: Some(FortiProfile { gateway: "vpn.example.com".into(), ..FortiProfile::default() }),
            ..own_server("f1")
        };
        let forti = Route { forti: work.forti.clone(), own: Some("f1".into()), ..Route::new("f", Location::default()) };
        let routes = vec![nl(), us(), it(), on_server("a", "s1"), on_server("b", "s1"), forti];
        let s = Setup { added: strs(&["b"]), ..Setup { routes, ..base() }.save_as("Home") }
            .add("Trip", true)
            .editing(Some("Trip"), |p| Profile { default_route: "it".into(), added: strs(&["a"]), ..p });
        assert_eq!(Some("b".into()), s.server_route(&server, None));
        assert_eq!(Some("a".into()), s.server_route(&server, Some("Trip")));
        assert_eq!(None, s.server_route(&OwnServer { id: "s2".into(), ..server.clone() }, None));
        // A copy no longer like it.
        let moved = OwnServer { wg: Some(WgPeer { endpoint: "192.0.2.9:51820".into(), ..peer() }), ..server };
        assert_eq!(None, s.server_route(&moved, None));
        assert_eq!(Some("f".into()), s.server_route(&work, None));
        let changed = FortiProfile { gateway: "other.example.com".into(), ..FortiProfile::default() };
        assert_eq!(None, s.server_route(&OwnServer { forti: Some(changed), ..work }, None));
        let offered = |s: &Setup, n: Option<&str>| s.offered(n).iter().map(|r| r.id.clone()).collect::<Vec<_>>();
        assert_eq!(strs(&["it", "a"]), offered(&s, Some("Trip")));
        assert_eq!(strs(&["nl", "us", "it"]), offered(&base(), None)); // no profiles: every route
    }

    /// The saved JSON is the earlier app's: defaults left out, unknown keys ignored, and an empty setup reads as the default.
    #[test]
    fn json_is_the_earlier_apps() {
        let s: Setup = serde_json::from_str("{}").unwrap();
        assert_eq!(Setup::default(), s);
        let r: Route = serde_json::from_str(
            r#"{"id":"x","loc":{"countryId":153,"countryCode":"NL","country":"Netherlands"},"future":1}"#,
        )
        .unwrap();
        assert_eq!(Route::new("x", Location::country("nord", 153, "NL", "Netherlands")), r);
        assert_eq!(
            r#"{"id":"x","loc":{"countryId":153,"countryCode":"NL","country":"Netherlands"}}"#,
            serde_json::to_string(&r).unwrap()
        );
        let link: Link = serde_json::from_str(r#"{"type":"app.unbraid.data.TsLink","server":{"name":"n","host":"h","ip":"1.2.3.4","publicKey":"","load":0}}"#).unwrap();
        assert_eq!("n", link.server().name);
        assert_eq!(1_239_587_473, stable_id("se-got")); // Java's "se-got".hashCode() is -907896175
    }

    /// A profile carries its websites through every switch, copy and removal, as it does its apps, and one saved before
    /// there were any opens without.
    #[test]
    fn profiles_carry_their_websites() {
        let route = |id: &str| Route::new(id, Location::of("nord"));
        let sites = |v: &[(&str, &str)]| -> IndexMap<String, String> {
            v.iter().map(|(k, r)| (k.to_string(), r.to_string())).collect()
        };
        let live = sites(&[("example.com", "it"), ("bank.example", DIRECT), ("ads.example", BLOCK)]);
        let set = |name: &'static str, id: Option<&'static str>| {
            move |mut p: Profile| {
                match id {
                    Some(id) => p.sites.insert(name.into(), id.into()),
                    None => p.sites.shift_remove(name),
                };
                p
            }
        };
        let first = Setup {
            routes: ["nl", "it", "us"].map(route).to_vec(),
            sites: live.clone(),
            version: VERSION,
            ..Setup::default()
        };
        let s = first.save_as("Home").add("Trip", false).editing(Some("Trip"), set("example.com", None));
        let s = s.editing(Some("Trip"), set("rai.it", Some("us")));
        assert_eq!(live, s.sites, "a profile not in use is edited alone");
        let trip = s.use_profile("Trip");
        let on_trip = sites(&[("bank.example", DIRECT), ("ads.example", BLOCK), ("rai.it", "us")]);
        assert_eq!((&on_trip, &live), (&trip.sites, &trip.view_as(Some("Home")).sites));
        assert_eq!(live, trip.use_profile("Home").sites);
        assert_eq!((live.clone(), Some("Home".to_string())), (trip.back(&s).sites, trip.back(&s).profile));
        assert!(Setup { profile: None, ..trip.editing(None, set("a.example", Some("us"))) }.loose());

        // Its route is listed and connected with no app on it; removed, its websites go with their app again.
        assert_eq!(vec!["nl", "us"], trip.active_routes().iter().map(|r| r.id.as_str()).collect::<Vec<_>>());
        assert!(!trip.hidden_routes(None).contains("us"));
        let gone = IndexSet::from(["us".to_string(), "it".to_string()]);
        let tidy = Setup { routes: vec![route("nl")], ..trip.clone() }.tidy(&gone);
        assert_eq!(vec![DIRECT, BLOCK], tidy.sites.values().collect::<Vec<_>>());
        assert!(tidy.profiles.iter().all(|p| p.sites.values().all(|id| !gone.contains(id))));

        let direct = |v: &[(&str, &str)]| Setup { default_route: DIRECT.into(), sites: sites(v), ..Setup::default() };
        let only = |s: &Setup| s.direct_only(false, false);
        assert!(only(&direct(&[("a.com", DIRECT), ("printer.lan", "nl")])), "neither leaves Direct");
        assert!(!only(&direct(&[("a.com", "nl")])) && !only(&direct(&[("a.com", BLOCK)])));
        // Tailscale protects nothing while it is down, nor the home tunnel while a trusted Wi-Fi takes all of it.
        let mut s = direct(&[]);
        s.home.tailscale = true;
        assert!(!only(&s) && s.direct_only(true, false) && !s.direct_only(false, true));
        s.home.tailscale = false;
        let home = |allowed: &[&str]| {
            let allowed = allowed.iter().map(|c| c.to_string()).collect();
            Some(WgPeer::new("Home", "k", vec!["10.8.0.2/32".into()], "k", "203.0.113.7:51820", allowed))
        };
        s.home.wg = home(&["192.168.1.0/24"]);
        assert!(!s.direct_only(true, false) && s.direct_only(false, true));
        s.home.wg = home(&["192.168.1.0/24", "100.64.0.0/10"]);
        assert!(!s.direct_only(true, true), "Tailscale's range stays in the tunnel");
        assert!(!Setup { pristine: true, sites: sites(&[("a.com", "nl")]), ..Setup::default() }.untouched());

        let saved = serde_json::to_string(&trip).unwrap();
        assert_eq!(trip, serde_json::from_str(&saved).unwrap());
        assert!(!serde_json::to_string(&Setup::fresh()).unwrap().contains("sites"));
    }

    fn ids(routes: Vec<&Route>) -> Vec<&str> {
        routes.into_iter().map(|r| r.id.as_str()).collect()
    }

    /// The route another goes through first is connected with it, and carries nothing of its own: its domains and
    /// networks apply only while the profile lists it. With the provider's own multi-hop it has no tunnel.
    #[test]
    fn a_route_is_connected_with_the_one_it_goes_through() {
        let via = |id: &str, via: &str| Route { via: Some(via.into()), ..Route::new(id, Location::of("nord")) };
        let first = Route { destinations: strs(&["corp.example.com"]), ..Route::new("nl", Location::of("nord")) };
        let s = Setup {
            routes: vec![first, via("se", "nl"), via("us", "se")],
            default_route: "se".into(),
            ..Setup::default()
        };
        assert_eq!(vec!["nl", "se"], ids(s.active_routes()));
        assert!(s.with_destinations().is_empty());
        let listed = Setup { added: strs(&["nl"]), ..s.clone() };
        assert_eq!(vec!["nl"], ids(listed.with_destinations()));
        assert!(Setup { default_route: DIRECT.into(), ..s.clone() }.active_routes().is_empty());
        let mut one = s.clone();
        one.routes[1].via_native = true;
        assert_eq!(vec!["se"], ids(one.active_routes()));
        let gone = Setup { routes: s.routes[1..].to_vec(), ..s };
        assert_eq!(vec!["se"], ids(gone.active_routes()));
    }

    /// A provider with its own multi-hop.
    struct Hops;

    impl Provider for Hops {
        fn id(&self) -> &'static str {
            "hops"
        }
        fn name(&self) -> &'static str {
            "Hops"
        }
        fn fields(&self) -> Vec<crate::providers::Field> {
            vec![]
        }
        fn help(&self) -> String {
            String::new()
        }
        fn sign_in(&self, _: &IndexMap<String, String>) -> crate::error::Result<String> {
            Ok(String::new())
        }
        fn countries(&self, _: &str) -> crate::error::Result<Vec<Country>> {
            Ok(vec![])
        }
        fn connect(&self, _: &Location, _: &str) -> crate::error::Result<Link> {
            Err(crate::error::Error::State("not asked here".into()))
        }
        fn native_hop(&self) -> bool {
            true
        }
    }

    /// Which routes can go through which, and what is said of the others. A FortiGate can be the first route, never the
    /// second.
    #[test]
    fn what_can_go_through_another_route() {
        let nord = |id: &str| Route::new(id, Location { country: Some(id.into()), ..Location::of("nord") });
        let at = |endpoint: &str| Route { wg: Some(WgPeer { endpoint: endpoint.into(), ..peer() }), ..nord("x") };
        let ss = |plugin: Option<&str>| SsProfile {
            name: "Outline".into(),
            server: "203.0.113.5".into(),
            port: 8388,
            method: "aes-128-gcm".into(),
            password: "p".into(),
            plugin: plugin.map(String::from),
            plugin_opts: None,
        };
        let forti = || Some(FortiProfile { gateway: "vpn.example.com".into(), ..FortiProfile::default() });
        let ovpn = || {
            Some(OvpnProfile {
                name: "o".into(),
                config: String::new(),
                username: String::new(),
                password: String::new(),
            })
        };
        let exit = || Some("100.64.0.9".to_string());
        // What is said of `r` on its way through `e`.
        let said = |r: Route, e: Route| {
            let r = Route { via: Some("e".into()), ..r };
            Setup { routes: vec![Route { id: "e".into(), ..e }, r.clone()], ..Setup::default() }.via_problem(&r)
        };
        let ok = || nord("e");
        assert_eq!(None, Setup::default().via_problem(&nord("x")), "straight to its server");
        assert_eq!(None, said(nord("x"), ok()));
        assert_eq!(None, said(at("192.0.2.1:51820"), ok()));
        assert_eq!(None, said(nord("x"), Route { forti: forti(), ..ok() }), "a FortiGate first");
        assert_eq!(None, said(nord("x"), Route { ss: Some(ss(None)), ..ok() }));
        assert_eq!(
            Some("x can't go through a proxy server".into()),
            said(nord("x"), Route { socks5: Some(proxy()), ..ok() })
        );
        let gone = Route { via: Some("no".into()), ..nord("x") };
        assert_eq!(
            Some("x goes through a route that no longer exists. Choose another in its Via".into()),
            Setup::default().via_problem(&gone)
        );
        let straight = Some("x can go through a route that goes straight to its server only".to_string());
        assert_eq!(straight, said(nord("x"), Route { via: Some("x".into()), ..ok() }));
        assert_eq!(straight, said(Route { id: "e".into(), ..nord("x") }, nord("x")), "through itself");
        assert_eq!(
            Some("x can't go through a Tailscale exit node".into()),
            said(nord("x"), Route { ts_exit: exit(), ..ok() })
        );
        assert_eq!(
            Some("x can't go through a Shadowsocks server with a plugin".into()),
            said(nord("x"), Route { ss: Some(ss(Some("v2ray-plugin"))), ..ok() })
        );
        let mut openvpn = nord("x");
        openvpn.loc.protocol = Some("openvpn-tcp".into());
        for second in [
            Route { forti: forti(), ..nord("x") },
            Route { ss: Some(ss(None)), ..nord("x") },
            Route { ts_exit: exit(), ..nord("x") },
            Route { ovpn: ovpn(), ..nord("x") },
            Route { socks5: Some(proxy()), ..nord("x") },
            openvpn,
        ] {
            assert_eq!(Some("Via works for WireGuard routes only".into()), said(second, ok()));
        }
        assert_eq!(
            Some("Private Internet Access routes can't use Via: setting one up contacts its server directly".into()),
            said(Route { loc: Location::of("pia"), ..nord("x") }, ok())
        );
        assert_eq!(None, said(nord("x"), Route { loc: Location::of("pia"), ..ok() }));
        let name = |r: Route| said(r, ok()).unwrap();
        assert!(
            name(at("vpn.example.com:51820"))
                .ends_with("needs a server address, not a name, to go through another route")
        );
        assert!(name(at("[2001:db8::1]:51820")).ends_with("needs an IPv4 server address to go through another route"));

        let one = Some("One-tunnel multi-hop needs two routes of the same provider that offers it".to_string());
        assert_eq!(one, said(Route { via_native: true, ..nord("x") }, ok()));
        let hop = |code: &str, provider: &str| Route {
            loc: Location { country_code: Some(code.into()), ..Location::of(provider) },
            via_native: true,
            ..nord("x")
        };
        let said = |r: Route, e: Route| {
            let r = Route { via: Some("e".into()), ..r };
            let s =
                Setup { routes: vec![Route { id: "e".into(), via_native: false, ..e }, r.clone()], ..Setup::default() };
            s.via_problem_with(&r, &|_| Some(&Hops))
        };
        assert_eq!(None, said(hop("SE", "hops"), hop("NL", "hops")));
        assert_eq!(one, said(hop("SE", "hops"), hop("NL", "nord")));
        assert_eq!(one, said(hop("SE", "hops"), Route { wg: Some(peer()), ..hop("NL", "hops") }));
        assert!(
            said(hop("NL", "hops"), hop("NL", "hops"))
                .unwrap()
                .ends_with("must be in different countries for Hops's multi-hop")
        );
    }

    /// A route, a peer and a tunnel without a Via, junk packets or a disguise are saved as before there were any.
    #[test]
    fn the_new_fields_are_saved_only_when_used() {
        let r = Route { wg: Some(peer()), ..Route::new("x", Location::default()) };
        let link = Link::Wg {
            server: Server::default(),
            peer: peer(),
            ports: vec![],
            entries: vec![],
            port_entry: Default::default(),
            ways: Default::default(),
        };
        let saved = serde_json::to_string(&(&r, &link)).unwrap();
        for new in ["via", "junk", "vmess", "\"ss\"", "ways"] {
            assert!(!saved.contains(new), "{new}: {saved}");
        }
        assert_eq!((r.clone(), link), serde_json::from_str(&saved).unwrap());
        let hop = Route { via: Some("nl".into()), via_native: true, ..r };
        let saved = serde_json::to_string(&hop).unwrap();
        assert!(saved.contains(r#""via":"nl","viaNative":true"#), "{saved}");
        assert_eq!(hop, serde_json::from_str(&saved).unwrap());
    }

    fn by_network() -> Setup {
        Setup {
            on_net: apps(&[(CABLE, "Home"), (WIFI, "Travel")]),
            on_wifi: apps(&[("Home-5G", "Home"), ("Cafe Bianco", "Travel"), (" home-5g ", "Home")]),
            ..base().save_as("Home").save_as("Travel")
        }
    }

    /// A renamed profile's networks follow its new name; a deleted one's go with it. The other profiles' stay.
    #[test]
    fn networks_follow_their_profile() {
        let s = by_network();
        let renamed = s.rename("Home", "Flat");
        assert_eq!(apps(&[(CABLE, "Flat"), (WIFI, "Travel")]), renamed.on_net);
        assert_eq!(apps(&[("Home-5G", "Flat"), ("Cafe Bianco", "Travel"), (" home-5g ", "Flat")]), renamed.on_wifi);
        let gone = s.forget("Home");
        assert_eq!((apps(&[(WIFI, "Travel")]), apps(&[("Cafe Bianco", "Travel")])), (gone.on_net, gone.on_wifi));
        let other = s.forget("Nobody");
        assert_eq!((s.on_net, s.on_wifi), (other.on_net, other.on_wifi));
    }

    /// A Wi-Fi's name is kept as it is, or refused when it can't be one: at most 32 bytes, however few characters.
    #[test]
    fn what_a_wifi_name_can_be() {
        let long = |c: &str, n| c.repeat(n);
        for name in ["Home 5G", " Home ", "Double  space", "Cafe\u{301} Bianco", "<unknown ssid>"] {
            assert!(wifi_name(name), "{name:?}");
        }
        for name in ["", "   ", "Cafe\0", "Home\t5G", "Home\n5G"] {
            assert!(!wifi_name(name), "{name:?}");
        }
        for (c, most) in [("a", 32), ("é", 16), ("🏠", 8)] {
            assert_eq!((true, false), (wifi_name(&long(c, most)), wifi_name(&long(c, most + 1))), "{c}");
        }
    }

    /// Settings that use neither feature are written as before it existed, and older ones read as without it.
    #[test]
    fn a_setup_without_networks_is_written_as_before() {
        let wg = Some(WgPeer::new("Home", "a", vec![], "b", "h:1", vec![]));
        let plain = Setup { home: Home { wg, ..Home::default() }, ..base().save_as("Home") };
        let text = serde_json::to_string(&plain).unwrap();
        for field in ["onNet", "onWifi", "pauseOnWifi", "trustedWifi"] {
            assert!(!text.contains(field), "{field}");
        }
        assert_eq!(plain, serde_json::from_str::<Setup>(&text).unwrap());
        let mut used = by_network();
        used.home = Home { pause_on_wifi: true, trusted_wifi: strs(&["Home-5G"]), ..plain.home };
        assert_eq!(used, serde_json::from_str::<Setup>(&serde_json::to_string(&used).unwrap()).unwrap());
    }
}
