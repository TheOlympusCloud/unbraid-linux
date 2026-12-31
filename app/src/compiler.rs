//! The engine's config for a setup: one tunnel per exit, apps routed by their program, DNS through each exit.
//!
//! Order of decisions for every connection: a blocked app → DNS → the routes' own networks → home networks → LAN → the
//! names a DNS rule answers ([`crate::dns_rules`]) → the routes' own domains and the websites, the most specific name
//! first → the app's route → default route. Written as for Android, where apps on Direct are left out of the VPN by the
//! system; under lockdown (no app left out, as on Linux) they are routed through `direct` instead. [`crate::linux_pass`]
//! then makes it the config the Linux engine runs.

use crate::addr;
use crate::dns_rules::{self, Rules, Running};
use crate::error::{Error, Result};
use crate::fortinet;
use crate::inbound::Node;
use crate::linux_pass::ACTION;
use crate::manual::{self, invalid, require};
use crate::model::{
    BLOCK, DIRECT, Dns, DnsRule, Home, Link, Location, Route, Setup, Socks5Profile, SsHop, TsDnsRoute, Vmess, WgPeer,
    by_name,
};
use crate::providers::{MTU_MAX, MTU_MIN};
use crate::ts_login;
use crate::wg_conf::valid_wg_key;
use indexmap::{IndexMap, IndexSet};
use regex::Regex;
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::sync::LazyLock;

pub const NORD_DNS: &str = "103.86.96.100";
pub const NORD_TP: &str = "103.86.96.108";
pub const TS_TAG: &str = "home-ts";
pub const NB_TAG: &str = "home-nb";
/// Inbound tag of the app's own way into a chosen exit, for speed and health tests: a proxy on 127.0.0.1 whose user
/// name is the exit's tunnel tag. The app itself leaves the VPN directly, so this is its only path into a tunnel; the
/// password is random per connection, so no other app on the computer can use it.
pub const PROBE: &str = "probe";
pub const CLASH: &str = "Another of your WireGuard connections uses this key on the same server with other settings. Use one config for both.";
/// Apps set to Direct that pass through unbraid for its filter, as one group of app rules.
pub(crate) const FILTERED: &str = "direct+filter";
const LAN: [&str; 6] =
    ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16", "224.0.0.0/4", "255.255.255.255/32"];
pub const TAILNET: &str = "100.64.0.0/10";
/// Names the local network answers while it bypasses the VPN, before any website's rule.
pub const LOCAL_NAMES: [&str; 4] = ["local", "lan", "home.arpa", "fritz.box"];
/// Private ranges only: a home tunnel must never capture public traffic meant for an exit.
const PRIVATE: [&str; 4] = ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10"];
const OPENVPN_ROUTING: [&str; 7] = [
    "route ",
    "route-ipv6 ",
    "route-metric",
    "redirect-gateway",
    "redirect-private",
    "block-ipv6",
    "block-outside-dns",
];

/// The UDP port Tailscale listens on: the same after every reload, so other devices' direct connections last, and another
/// one each time the app starts.
static TS_PORT: LazyLock<u16> = LazyLock::new(|| rand::random_range(49_152..=u16::MAX));
/// This computer's name on the tailnet. Read once, so that a network that renames the computer doesn't restart the tunnel.
static TS_HOST: LazyLock<String> =
    LazyLock::new(|| ts_host(&std::fs::read_to_string("/proc/sys/kernel/hostname").unwrap_or_default()));

/// `hostname` as a device name: its first label, in the lower case and characters that Tailscale and Headscale take. A
/// computer without a name of its own is "unbraid".
fn ts_host(hostname: &str) -> String {
    let label = hostname.trim().split('.').next().unwrap_or_default().to_ascii_lowercase();
    let name: String = label.chars().map(|c| if c.is_ascii_alphanumeric() { c } else { '-' }).take(63).collect();
    match name.trim_matches('-') {
        "" | "localhost" | "none" => "unbraid".into(), // "(none)" is the kernel's own, before a name is set
        name => name.into(),
    }
}

static IPV4: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})(?:/(\d{1,2}))?$").unwrap());
/// Two or more DNS labels: letters, digits and inner hyphens, 63 characters each at most (253 in all: [`is_domain`]).
static DOMAIN: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$").unwrap()
});

static VMESS_ID: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$").unwrap()
});
/// The most random packets the engine sends before a handshake.
const MAX_JUNK: i32 = 16;

/// What a config is compiled from.
#[derive(Clone, Debug)]
pub struct Input {
    pub setup: Setup,
    pub links: IndexMap<String, Link>,
    pub self_package: String,
    pub lockdown: bool,
    pub ts_dir: String,
    pub cache_file: String,
    /// The tailnet's MagicDNS domain, if known.
    pub ts_suffix: Option<String>,
    /// Loopback port and password of the app's own way into each exit ([`PROBE`]); none = none.
    pub probe: Option<(u16, String)>,
    /// Index into [`fake_ranges`] of the block this engine hands out; the others are refused.
    pub fake_block: i32,
    /// Routes with no tunnel right now (signed out, unreachable): their apps' traffic and lookups are refused.
    pub blocked: IndexSet<String>,
    /// Tailscale asks the user to sign in (it gave a login link): only then do its sign-in pages skip the exit.
    pub ts_login_pending: bool,
    /// The browser the user let connect directly until Tailscale is signed in ([`crate::let_out`]): only while that waits,
    /// and only one that goes through its exit node.
    pub ts_login_app: Option<String>,
    /// NetBird's networks as its server reports them.
    pub nb_nets: NbNets,
    /// The node the tailnet's devices may reach, while they may ([`crate::inbound`]).
    pub inbound: Option<Node>,
}

impl Input {
    /// An input without a tailnet suffix, probe, blocked routes or pending sign-in, on the first fake-IP block.
    pub fn new(
        setup: Setup,
        links: IndexMap<String, Link>,
        self_package: &str,
        lockdown: bool,
        ts_dir: &str,
        cache_file: &str,
    ) -> Input {
        Input {
            setup,
            links,
            self_package: self_package.into(),
            lockdown,
            ts_dir: ts_dir.into(),
            cache_file: cache_file.into(),
            ts_suffix: None,
            probe: None,
            fake_block: 0,
            blocked: IndexSet::new(),
            ts_login_pending: false,
            ts_login_app: None,
            nb_nets: NbNets::default(),
            inbound: None,
        }
    }
}

/// An IPv4 address or range as its address (in a u64, as the earlier app kept it) and prefix length; none if not IPv4.
pub fn ipv4(cidr: &str) -> Option<(u64, u32)> {
    let g = IPV4.captures(cidr.trim())?;
    let part = |i: usize| g.get(i).map(|m| m.as_str()).unwrap_or("");
    let octets: Vec<u64> = (1..5).map(|i| part(i).parse::<u64>().unwrap_or(999)).collect();
    let len_text = if part(5).is_empty() { "32" } else { part(5) };
    let len: u32 = len_text.parse().ok()?;
    // Leading zeros ("010") read as octal in some parsers and are refused by the engine's.
    if octets.iter().any(|o| *o > 255) || len > 32 || (1..6).any(|i| part(i).len() > 1 && part(i).starts_with('0')) {
        return None;
    }
    Some((octets.iter().fold(0u64, |a, v| (a << 8) | v), len))
}

/// The fake-IP pool (198.18.0.0/15) in eight blocks: each new domain table takes the next one and refuses the other
/// seven, so an address an app kept from an old table names nothing until eight tables later. Each holds 16,381 addresses.
pub fn fake_ranges() -> Vec<String> {
    (0..8).map(|i| format!("198.{}.{}.0/18", 18 + i / 4, i % 4 * 64)).collect()
}

/// The block a new table takes after `last`; a reload of the `open` table keeps its own.
pub fn next_block(last: i32, open: bool) -> i32 {
    (if open { last } else { last + 1 }).rem_euclid(8)
}

/// Older versions alternated two /16 halves: count the last one as its final block, so the next table starts in the
/// other half and nothing an app kept from it is handed out again.
pub fn block_after_half(half: Option<i32>) -> i32 {
    if half == Some(1) { 8 - 1 } else { 8 / 2 - 1 }
}

/// Route id → the tunnel tag it runs on: routes that resolve to one server with one login share a tunnel.
pub fn shared(
    s: &Setup,
    links: &IndexMap<String, Link>,
    blocked: &IndexSet<String>,
) -> Result<IndexMap<String, String>> {
    let mut owners: IndexMap<String, String> = IndexMap::new();
    require!(clashes(s, links).is_empty(), "{CLASH}"); // the link picker blocks them first
    let mut out = IndexMap::new();
    for r in s.active_routes().into_iter().filter(|r| !r.mesh_exit() && !blocked.contains(&r.id)) {
        let link = links.get(&r.id).ok_or_else(|| Error::State(format!("No server for {}", r.name())))?;
        // A tunnel through another route is one of its own, never shared with one that goes straight to that server.
        let tag = owners.entry(by_path(link_key(link), r)).or_insert_with(|| format!("r-{}", r.id)).clone();
        out.insert(r.id.clone(), tag);
    }
    Ok(out)
}

/// The setup's default route names a route it no longer has: nothing starts, so no app ends up on the normal connection.
pub const MISSING_DEFAULT: &str = "Your default route no longer exists. Choose one in unbraid.";

pub fn compile(i: &Input) -> Result<String> {
    let s = &i.setup;
    if s.default_missing() {
        return Err(Error::Fail(MISSING_DEFAULT.into()));
    }
    // Blocked routes get no tunnel, DNS server or probe; their apps still match, to be refused. So do apps on a route
    // that no longer exists, and what is set to Block.
    // Tailscale and NetBird have one exit node at a time each: the routes on another one are refused with them.
    let blocked: IndexSet<String> = i.blocked.iter().cloned().chain(s.other_nodes().into_keys()).collect();
    let refused = |id: &str| blocked.contains(id) || (id != DIRECT && id != FILTERED && s.route(Some(id)).is_none());
    let active: Vec<&Route> = s.active_routes().into_iter().filter(|r| !blocked.contains(&r.id)).collect();
    let default_blocked = blocked.contains(&s.default_route);
    // Tailscale-exit routes have no tunnel of their own: they ride the Tailscale endpoint, whose exit node is set below.
    // So do NetBird's.
    // Routes that resolve to the same server with the same credentials share one tunnel: two with one key would fight over it.
    let shared = shared(s, &i.links, &blocked)?;
    let on_ts = |id: &str| s.route(Some(id)).is_some_and(|r| r.ts_exit.is_some());
    let on_nb = |id: &str| s.route(Some(id)).is_some_and(|r| r.nb_exit.is_some());
    let tag = |id: &str| -> String {
        if id == DIRECT || id == FILTERED {
            "direct".into()
        } else if on_ts(id) {
            TS_TAG.into()
        } else if on_nb(id) {
            NB_TAG.into()
        } else {
            shared.get(id).cloned().unwrap_or_else(|| format!("r-{id}"))
        }
    };
    let ts_domains = ts_domains(&s.home, i.ts_suffix.as_deref());
    let nb_names = NbNames::new(s);
    let nb_nets = nb_home(s, &i.nb_nets);
    // unbraid's filter, when set: on VPN routes (through each route's tunnel) it replaces their own DNS and blocking.
    let filter = s.prefs.filter.servers();
    let filter_routes = !filter.is_empty() && s.prefs.filter.routes;
    // The user's own DNS rules, then the tailnet's and NetBird's: the DNS server and tunnel of each, never another
    // tunnel that happens to cover the same address.
    let names = Rules::new(s, i.ts_suffix.as_deref(), &blocked);
    let named = &names.list;
    let named_dns = |n: usize| match &named[n].rule {
        r if r.via == dns_rules::VIA_TAILNET && r.server == dns_rules::TAILNET_DNS => "dns-tailnet".to_string(),
        r if dns_rules::record(r) => "dns-netbird".to_string(),
        _ => format!("dns-rule-{n}"),
    };
    // How each of the filter's servers is reached.
    let asked: Vec<Asked> = filter
        .iter()
        .map(|d| match home_via(s, d, &ts_domains, &nb_nets) {
            // Tailscale's own range is no local network's: it stays in the tunnel on trusted Wi-Fi.
            Some(HOME_WG) if !within(&d.ip, TAILNET) => Asked { via: Some(home_out(&s.home)), boot: None },
            Some(HOME_WG) => Asked { via: Some(HOME_WG), boot: None },
            Some(NB_TAG) => Asked { via: Some(NB_TAG), boot: Some("dns-netbird".into()) },
            Some(t) => Asked { via: Some(t), boot: Some("dns-tailnet".into()) },
            // Looked up as any app would look its name up: by the rule that answers it, or not at all while that can't
            // run. On trusted Wi-Fi it stays in the rule's tunnel, as what address the name has isn't known here.
            None => match names.which(&d.ip).filter(|_| by_name(d)) {
                Some(n) if named[n].placed => Asked { via: rule_tunnel(&named[n]), boot: Some(named_dns(n)) },
                Some(_) => Asked { via: None, boot: Some(NO_DNS.into()) },
                None => Asked::default(),
            },
        })
        .collect();
    // Its other servers known by name are looked up through the tunnel that asks them.
    let filter_named = filter.iter().zip(&asked).any(|(d, a)| a.boot.is_none() && by_name(d));
    let mut direct: Vec<&String> = s.apps.iter().filter(|(_, v)| *v == DIRECT).map(|(k, _)| k).collect();
    direct.sort();
    // Direct apps that pass through unbraid for the filter: still straight out, but not left out of the VPN.
    let through: HashSet<&String> = direct.iter().copied().filter(|k| s.prefs.filter.through(k)).collect();
    let home_wg = s.home.wg.as_ref();
    // Only a route that runs chooses the exit: a blocked one never moves another's apps to its own node.
    let ts_exit = active.iter().find_map(|r| r.ts_exit.as_ref());
    let ts = s.home.tailscale || ts_exit.is_some();
    // Over plain HTTP a network attacker could hand Tailscale a fake control-server key.
    let ts_control = match s.home.ts_control_url.as_ref().filter(|_| ts) {
        Some(u) => Some(ts_login::control(u).ok_or_else(|| Error::Invalid(ts_login::CONTROL_ERROR.into()))?),
        None => None,
    };
    // An exit keeps the endpoint running, but only the home toggle grants every app tailnet access.
    let home_ts = s.home.tailscale;
    // The same for NetBird.
    let nb_exit = active.iter().find_map(|r| r.nb_exit.as_ref());
    let nb = s.home.netbird_ready() && (s.home.netbird || nb_exit.is_some());
    let is_ovpn = |id: &str| matches!(i.links.get(id), Some(Link::Ovpn { .. }));
    let is_forti = |id: &str| matches!(i.links.get(id), Some(Link::Forti { .. }));
    // A Shadowsocks plugin (obfs-local, v2ray-plugin) carries TCP only: the engine sends UDP straight to the server, past
    // the plugin, where a server behind one often doesn't answer. Such routes look names up over TCP and carry no UDP. A
    // proxy on this computer looks them up over TCP too, with or without UDP: many carry none.
    let socks5 = |id: &str| match i.links.get(id) {
        Some(Link::Socks5 { profile, .. }) => Some(profile),
        _ => None,
    };
    let plugin = |id: &str| matches!(i.links.get(id), Some(Link::Ss { profile, .. }) if profile.plugin.is_some());
    let tcp_only = |id: &str| plugin(id) || socks5(id).is_some();
    // Refused at once, an app's UDP goes over to TCP; the engine would only drop it.
    let udpless: IndexSet<String> = active
        .iter()
        .filter(|r| plugin(&r.id) || socks5(&r.id).is_some_and(|p| !p.allow_udp))
        .map(|r| tag(&r.id))
        .collect();
    let proxies: IndexSet<String> = active.iter().filter(|r| socks5(&r.id).is_some()).map(|r| tag(&r.id)).collect();
    // The programs that run the proxies: what they send would come back if it went into one.
    let programs: BTreeSet<&String> = active.iter().filter_map(|r| socks5(&r.id)?.program.as_ref()).collect();
    // `rule`, which goes into tunnel `out`, without those programs when that is a proxy.
    let spare = |rule: Value, out: &str| match rule {
        Value::Object(r) if proxies.contains(out) && !programs.is_empty() => {
            let (then, what): (Map<_, _>, Map<_, _>) = r.into_iter().partition(|(k, _)| ACTION.contains(&k.as_str()));
            when(vec![Value::Object(what), json!({"package_name": programs, "invert": true})], Value::Object(then))
        }
        rule => rule,
    };
    // OpenVPN routes use the DNS their server pushes, except NordVPN's own routes: those keep Nord's (Threat Protection)
    // resolvers through the tunnel.
    let pushed_dns = |r: &Route| is_ovpn(&r.id) && (r.imported() || r.loc.provider != "nord");
    // A route on its OpenVPN server's pushed DNS asks that tunnel's one DNS server (the engine allows one per tunnel).
    let ovpn_dns = |id: &str| !filter_routes && s.route(Some(id)).is_some_and(pushed_dns);
    // A FortiGate route asks the DNS its gateway pushes, which knows the work network's names, unless the filter takes over.
    let forti_dns = |id: &str| !filter_routes && is_forti(id);
    // A filter reached by name, on an imported OpenVPN route, is looked up with that tunnel's pushed DNS (it may only be known there).
    let ovpn_boot =
        |id: &str| filter_routes && filter_named && is_ovpn(id) && s.route(Some(id)).is_some_and(Route::imported);
    let dns_for = |id: &str| -> String {
        if id == FILTERED {
            "dns-filter".into()
        } else if id == DIRECT {
            "local".into()
        } else if ovpn_dns(id) {
            format!("dns-ovpn-{}", tag(id))
        } else if forti_dns(id) {
            format!("dns-oc-{}", tag(id))
        } else {
            format!("dns-r-{id}")
        }
    };
    // A server that pushes no DNS at all is answered by Quad9 through the same tunnel (an engine patch).
    // The profile's own server is asked before it.
    let ovpn_server = |tag: &str, t: &str, r: &Route| {
        let own = match i.links.get(&r.id) {
            Some(Link::Ovpn { profile, .. }) => manual::ovpn_dns(profile).fallback,
            _ => None,
        };
        json!({"type": "openvpn", "tag": tag, "endpoint": t, "accept_default_resolvers": true, "fallback_server": own.as_deref().unwrap_or("9.9.9.9")})
    };
    let forti_server = |tag: &str, t: &str| json!({"type": "openconnect", "tag": tag, "endpoint": t, "accept_default_resolvers": true});
    let tunnel_server = |r: &Route, tag: &str, t: &str| json!({"type": if tcp_only(&r.id) { "tcp" } else { "udp" }, "tag": tag, "server": dns_server(s, r, i.links.get(&r.id)), "detour": t});
    // The filter gives way for a route's domains when the user keeps them on that VPN's own DNS, the one the route would
    // ask without a filter.
    let keeps_dns = |r: &Route| filter_routes && r.vpn_dns && r.destinations.iter().any(|d| ipv4(d).is_none());
    let vpn_dns = |r: &Route| -> Value {
        let t = tag(&r.id);
        if is_forti(&r.id) {
            forti_server(&format!("dns-oc-{t}"), &t)
        } else if !pushed_dns(r) {
            tunnel_server(r, &format!("dns-vpn-{}", r.id), &t)
        } else if active.iter().find(|a| tag(&a.id) == t).is_some_and(|a| ovpn_boot(&a.id)) {
            ovpn_server(&format!("boot-{t}"), &t, r) // that tunnel's one DNS server already looks the filter's name up
        } else {
            ovpn_server(&format!("dns-ovpn-{t}"), &t, r)
        }
    };
    let direct_filtered = !filter.is_empty() && s.prefs.filter.direct && s.default_route == DIRECT;
    let direct_asks_filter = direct_filtered || !through.is_empty();
    let default_dns = if direct_filtered && !default_blocked {
        "dns-filter".to_string()
    } else if s.default_route == DIRECT || default_blocked || active.is_empty() {
        "local".to_string()
    } else {
        dns_for(&s.default_route)
    };
    // Every tunnel the app can test, with the DNS of a route on it; Tailscale even without an exit route (its nodes).
    let mut probe_tags: IndexMap<String, String> = IndexMap::new();
    for r in &active {
        probe_tags.entry(tag(&r.id)).or_insert_with(|| dns_for(&r.id));
    }
    if ts {
        probe_tags.entry(TS_TAG.into()).or_insert_with(|| default_dns.clone());
    }
    if nb {
        probe_tags.entry(NB_TAG.into()).or_insert_with(|| default_dns.clone());
    }
    // On a tunnel several routes share, each of them also has a user of its own ([`crate::speed_test::combined_user`]).
    let probe_users = |t: &str| -> Vec<String> {
        let on: Vec<&&Route> = active.iter().filter(|r| tag(&r.id) == t).collect();
        let own = on.iter().filter(|_| on.len() > 1).map(|r| crate::speed_test::route_user(t, &r.id));
        std::iter::once(t.to_string()).chain(own).collect()
    };
    // Apps with their own route, grouped. Direct only appears here under lockdown (otherwise left out by the system); also
    // on the Direct default while that asks the filter, as those apps' lookups go to the computer's DNS.
    let mut per_app: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut barred: Vec<&String> = s.apps.iter().filter(|(_, v)| *v == BLOCK).map(|(k, _)| k).collect();
    barred.sort();
    for (pkg, route) in s.apps.iter().filter(|(_, v)| *v != BLOCK) {
        per_app
            .entry(if through.contains(pkg) { FILTERED.into() } else { route.clone() })
            .or_default()
            .push(pkg.clone());
    }
    per_app
        .retain(|id, _| (*id != s.default_route || (id == DIRECT && direct_filtered)) && (id != DIRECT || i.lockdown));
    // A connection whose app isn't known may be one of an app kept on another VPN route, or on one that is refused.
    // With an app on Block they are refused sooner.
    // An app on Direct isn't put at risk by going out through the default, unless that is a proxy: the connection may be
    // the proxy's own.
    let default_proxy = proxies.contains(&tag(&s.default_route));
    let unnamed_refused =
        barred.is_empty() && (default_proxy || per_app.keys().any(|id| id != DIRECT && id != FILTERED));
    per_app.values_mut().for_each(|p| p.sort());
    // Domains and networks the user sends through a route, or the tailnet, whichever app reaches them. A route without
    // a tunnel now refuses them rather than let another route carry them; the tailnet's domains apply only while it can
    // be reached.
    let mut carried: Vec<Carried> = vec![];
    if home_ts && !s.home.domains.is_empty() {
        carried.push(Carried {
            domains: s.home.domains.clone(),
            cidrs: vec![],
            dns: "dns-tailnet".into(),
            out: Some(TS_TAG.into()),
            site: None,
        });
    }
    for r in s.with_destinations() {
        let (cidrs, domains) = r.destinations.iter().cloned().partition(|d| ipv4(d).is_some());
        let out = (!blocked.contains(&r.id)).then(|| tag(&r.id));
        let dns = if keeps_dns(r) { vpn_dns(r)["tag"].clone() } else { dns_for(&r.id).into() };
        carried.push(Carried { domains, cidrs, dns, out, site: None });
    }
    // The websites, by route: each is looked up at its own exit (on Direct, by the filter when any Direct app asks it).
    let mut sites: BTreeMap<&str, Vec<String>> = BTreeMap::new();
    let applied = crate::sites::applied(s, i.ts_suffix.as_deref());
    for (name, id) in &applied {
        sites.entry(id).or_default().push(name.to_string());
    }
    for (id, mut domains) in sites {
        domains.sort();
        let dns = if id == DIRECT && direct_asks_filter { "dns-filter".into() } else { dns_for(id) };
        let out = (!refused(id)).then(|| tag(id));
        carried.push(Carried { domains, cidrs: vec![], dns: dns.into(), out, site: Some(id.into()) });
    }
    // With NetBird on, one on a route that can't run stays under the block too, where a rule or a NetBird domain answers it
    // or a name under it: the block would be left for NetBird's answer.
    let past_block = |name: &str, id: &str| {
        let touches = |n: &str| crate::sites::under(name, n) || crate::sites::under(n, name);
        !nb_names.domains.is_empty()
            && refused(id)
            && (nb_names.domains.iter().any(|d| touches(d))
                || named.iter().any(|r| touches(dns_rules::ending(&r.rule.names))))
    };
    // One the network or the tailnet answers first must only stay out of a block above it. It has no exit here: nothing
    // gets past their answer to be refused. Listed with the others, it also keeps a block below it a rule of its own.
    let answered = s.sites.iter().filter(|(name, id)| {
        let blocked = |(dot, _)| s.sites.get(&name[dot + 1..]).is_some_and(|id| id == BLOCK);
        *id != BLOCK
            && !past_block(name, id)
            && !applied.contains_key(name.as_str())
            && name.match_indices('.').any(blocked)
            && !carried.iter().any(|c| c.domains.contains(name))
    });
    let domains: Vec<String> = answered.map(|(name, _)| name.clone()).collect();
    carried.push(Carried { domains, cidrs: vec![], dns: Value::Null, out: None, site: None });
    // Destination rules that beat any app rule. Repeated after every resolve, because fake-IP connections only get a
    // real address there.
    let mut network = vec![];
    // First: the user chose these networks, over the home tunnels' ranges and the local network's.
    let by_domain = most_specific(&carried, |c| &c.domains, |d| d.split('.').count());
    for (cidrs, Carried { out, .. }) in
        most_specific(&carried, |c| &c.cidrs, |c| ipv4(c).map_or(0, |(_, l)| l as usize))
    {
        if let Some(t) = out.as_ref().filter(|t| udpless.contains(*t)) {
            network.push(spare(json!({"ip_cidr": cidrs, "network": "udp", "action": "reject", "no_drop": true}), t));
        }
        network.push(match out {
            Some(t) => spare(json!({"ip_cidr": cidrs, "outbound": t}), t),
            None => json!({"ip_cidr": cidrs, "action": "reject", "no_drop": true}),
        });
    }
    if let Some(w) = home_wg {
        // Paused, only what a trusted Wi-Fi can be the home of goes there.
        let (away, lan) = if pauses(&s.home) {
            home_cidrs(w).into_iter().partition(|c| within(c, TAILNET))
        } else {
            (home_cidrs(w), vec![])
        };
        for (cidrs, out) in [(lan, HOME_SWITCH), (away, HOME_WG)].into_iter().filter(|(c, _)| !c.is_empty()) {
            network.push(json!({"ip_cidr": cidrs, "outbound": out}));
        }
    }
    // Before the tailnet: NetBird's own network is a part of the same 100.64.0.0/10.
    if let Some(own) = &nb_nets.own {
        network.push(json!({"ip_cidr": [own], "outbound": NB_TAG}));
    }
    if home_ts {
        let cidrs = [vec![TAILNET.to_string()], home_subnets(s)].concat();
        network.push(json!({"ip_cidr": cidrs, "outbound": TS_TAG}));
    }
    // After every network the user set up: a NetBird server may name any private range, and never takes one of those.
    if !nb_nets.routed.is_empty() {
        network.push(json!({"ip_cidr": nb_nets.routed, "outbound": NB_TAG}));
    }
    let beyond = network.clone(); // all but the local network's
    if s.prefs.lan {
        network.push(json!({"ip_cidr": LAN, "outbound": "direct"}));
    }
    let fake = fake_ranges();
    let block = &fake[i.fake_block as usize];
    let named_out = |r: &Running| rule_tunnel(r).map_or_else(|| tag(&s.default_route), String::from);
    // A rule through the home tunnel whose server is in its ranges goes where they do while it is paused, for the answers
    // that are in them too. Any other server, and any other answer, only the tunnel reaches.
    let rule_pauses = |r: &DnsRule| {
        s.home.pause_on_wifi
            && r.via == dns_rules::VIA_WG
            && home_wg.is_some_and(|w| lan_cidrs(w).iter().any(|c| within(&r.server, c)))
    };
    let unnamed = json!({"package_name_regex": ["."], "invert": true});

    let mut servers =
        vec![json!({"type": "fakeip", "tag": "fake", "inet4_range": block}), json!({"type": "local", "tag": "local"})];
    for (n, r) in named.iter().enumerate().filter(|(_, r)| r.placed) {
        if ["dns-tailnet", "dns-netbird"].contains(&named_dns(n).as_str()) {
            continue;
        }
        let tcp = r.rule.via == dns_rules::VIA_EXIT && tcp_only(&s.default_route); // as that route's own lookups go
        let out = if rule_pauses(&r.rule) { home_out(&s.home).to_string() } else { named_out(r) };
        servers.push(json!({"type": if tcp { "tcp" } else { "udp" }, "tag": named_dns(n), "server": r.rule.server, "detour": out}));
    }
    let mut boots = HashSet::new(); // one lookup server per tunnel: the engine allows one OpenVPN DNS server per endpoint
    for r in active.iter().filter(|r| !ovpn_dns(&r.id) && !forti_dns(&r.id)) {
        let (t, own_tag) = (tag(&r.id), format!("dns-r-{}", r.id));
        if !filter_routes {
            servers.push(tunnel_server(r, &own_tag, &t));
            continue;
        }
        // A filter reached by name is looked up first through the same tunnel, with the route's own resolver.
        let boot = format!("boot-{t}");
        if filter_named && boots.insert(boot.clone()) {
            servers.push(if ovpn_boot(&r.id) { ovpn_server(&boot, &t, r) } else { tunnel_server(r, &boot, &t) });
        }
        servers.extend(filter_dns(&filter, &asked, &own_tag, &t, &boot, tcp_only(&r.id)));
    }
    // Direct traffic the filter applies to goes to it straight, not through a route's tunnel.
    if direct_asks_filter {
        servers.extend(filter_dns(&filter, &asked, "dns-filter", "direct", "local", false));
    }
    let unknown = |a: &Asked| a.boot.as_deref() == Some(NO_DNS);
    let none: Map<String, Value> =
        filter.iter().zip(&asked).filter(|(_, a)| unknown(a)).map(|(d, _)| (d.ip.clone(), json!([]))).collect();
    if !none.is_empty() && (direct_asks_filter || filter_routes && !active.is_empty()) {
        servers.push(json!({"type": "hosts", "tag": NO_DNS, "predefined": none}));
    }
    let mut tunnels = HashSet::new();
    for r in active.iter().filter(|r| ovpn_dns(&r.id) && tunnels.insert(tag(&r.id))) {
        let t = tag(&r.id);
        servers.push(ovpn_server(&format!("dns-ovpn-{t}"), &t, r));
    }
    for t in active.iter().filter(|r| forti_dns(&r.id)).map(|r| tag(&r.id)).collect::<IndexSet<_>>() {
        servers.push(forti_server(&format!("dns-oc-{t}"), &t));
    }
    for r in active.iter().filter(|r| keeps_dns(r)) {
        let dns = vpn_dns(r);
        // Routes on one tunnel share the DNS it pushes.
        if servers.iter().all(|x| x["tag"] != dns["tag"]) {
            servers.push(dns);
        }
    }
    if home_ts {
        let mut tailnet =
            json!({"type": "tailscale", "tag": "dns-tailnet", "endpoint": TS_TAG, "accept_default_resolvers": false});
        // The user's own domains keep working where the tailnet's console gives them a resolver outside the tailnet; the
        // engine refuses such a resolver for every other name.
        if !s.home.domains.is_empty() {
            tailnet["outside_resolver_domains"] = json!(s.home.domains);
        }
        servers.push(tailnet);
    }
    if !nb_names.domains.is_empty() || named.iter().any(|r| r.placed && dns_rules::record(&r.rule)) {
        servers.push(json!({"type": "netbird", "tag": "dns-netbird", "endpoint": NB_TAG}));
    }

    // Blocked apps and websites come first: nobody answers them.
    let mut dns_rules = vec![];
    if !barred.is_empty() {
        dns_rules.push(json!({"package_name": barred, "action": "reject"}));
    }
    let banned = by_domain.iter().filter(|(_, c)| c.blocked()).map(|(domains, _)| {
        // A name under one keeps what was chosen for it.
        let own = |d: &&String| d.match_indices('.').any(|(i, _)| domains.iter().any(|b| *b == d[i + 1..]));
        let kept: Vec<&String> = by_domain
            .iter()
            .filter(|(_, c)| !c.blocked())
            .flat_map(|(list, c)| list.iter().filter(|d| !c.site.as_deref().is_some_and(|id| past_block(d, id))))
            .filter(own)
            .collect();
        if kept.is_empty() {
            json!({"domain_suffix": domains, "action": "reject"})
        } else {
            json!({"type": "logical", "mode": "and", "action": "reject", "rules": [
                {"domain_suffix": domains},
                {"domain_suffix": kept, "invert": true},
            ]})
        }
    });
    let banned: Vec<Value> = banned.collect();
    dns_rules.extend(banned.iter().cloned());
    // A lookup without a known app may be one of an app on Block: never asked of the tailnet or a rule's server.
    let held = |names: Vec<Value>| {
        (!barred.is_empty()).then(|| {
            when([vec![json!({"inbound": ["tun"]}), unnamed.clone()], names].concat(), json!({"action": "reject"}))
        })
    };
    // The names the tailnet and NetBird answer themselves, by the server that does: one's domain under the other's comes
    // first, and the tailnet's where both have the same.
    let mut mesh = vec![];
    if !nb_names.domains.is_empty() {
        mesh.push((nb_names.rule(), "dns-netbird"));
    }
    if home_ts && !ts_domains.is_empty() {
        mesh.push((vec![json!({"domain_suffix": ts_domains})], "dns-tailnet"));
        if ts_domains.iter().any(|t| nb_names.domains.iter().any(|d| crate::sites::under(t, d))) {
            mesh.reverse();
        }
    }
    // NetBird's own network, where a tailnet device can have the same address as one of NetBird's.
    let overlap = nb_nets.own.as_ref().filter(|_| home_ts && !ts_domains.is_empty());
    for (names, server) in &mesh {
        dns_rules.extend(held(names.clone()));
        let ask = |also: Vec<Value>, then: Value| {
            when([names.clone(), vec![json!({"inbound": ["tun"], "query_type": ["A"]})], also].concat(), then)
        };
        let evaluate = json!({"action": "evaluate", "server": server, "disable_optimistic_cache": true});
        let answer = |more: Value| {
            let mut all = json!({"match_response": true});
            all.as_object_mut().expect("an object").extend(more.as_object().expect("an object").clone());
            vec![all]
        };
        if *server == "dns-tailnet"
            && let Some(own) = overlap
        {
            // A tailnet address in NetBird's own range needs a stand-in to keep its name. An address the app gives itself
            // still goes to NetBird. The engine's own lookups need the real address.
            dns_rules.extend([
                ask(vec![], evaluate),
                ask(answer(json!({"ip_cidr": [own]})), json!({"server": "fake", "rewrite_ttl": 1})),
                ask(answer(json!({})), json!({"action": "respond"})),
                ask(vec![], json!({"action": "reject"})),
            ]);
        } else if *server == "dns-netbird" {
            // Another VPN beside unbraid that gives these names (NetBird's own app) keeps them.
            dns_rules.push(when(
                [names.clone(), vec![json!({"preferred_by": ["local"]})]].concat(),
                json!({"server": "local"}),
            ));
            // A record under the same domain may point anywhere. NetBird leaves devices out of its list of records.
            let below = |r: &&TsDnsRoute| {
                let name = dns_rules::ending(&r.names);
                r.servers.is_empty() && nb_names.domains.iter().any(|d| name != d && crate::sites::under(name, d))
            };
            for r in s.home.nb_dns.iter().filter(below) {
                dns_rules.push(ask(vec![record_match(&r.names)], json!({"server": server})));
            }
            // NetBird can answer for a new map before the engine has its networks. A program gets a device's address only
            // if the first rule for that address sends it to NetBird.
            dns_rules.push(ask(vec![], evaluate));
            for r in &network {
                let nets = r.get("ip_cidr").or_else(|| r["rules"].as_array()?.iter().find_map(|r| r.get("ip_cidr")));
                let then = if r["outbound"] == NB_TAG { "respond" } else { "reject" };
                dns_rules.push(ask(answer(json!({"ip_cidr": nets})), json!({"action": then})));
            }
            dns_rules.extend([
                ask(answer(json!({"ip_accept_any": true})), json!({"action": "reject"})),
                // An answer without an address is still NetBird's to give.
                ask(answer(json!({})), json!({"action": "respond"})),
                ask(vec![], json!({"action": "reject"})),
            ]);
        }
        dns_rules.push(when(names.clone(), json!({"server": server})));
    }
    let named_lookups =
        |n: usize| held(names_of(&named[n], json!({}))).into_iter().chain(lookups(&named[n], &named_dns(n)));
    // A rule's names are its own server's to answer: behind a proxy default, the proxy's program can't ask there.
    let behind_proxy = |r: &Running| default_proxy && !programs.is_empty() && r.rule.via == dns_rules::VIA_EXIT;
    let not_its_own = |r: &Running, then: Value| {
        behind_proxy(r).then(|| when([names_of(r, json!({})), vec![json!({"package_name": programs})]].concat(), then))
    };
    let named_lookups =
        |n: usize| not_its_own(&named[n], json!({"action": "reject"})).into_iter().chain(named_lookups(n));
    let (own, tailnets): (Vec<usize>, Vec<usize>) = (0..named.len()).partition(|n| !named[*n].tailnets);
    dns_rules.extend(own.into_iter().flat_map(named_lookups));
    if s.prefs.lan {
        dns_rules.push(json!({"domain_suffix": LOCAL_NAMES, "server": "local"}));
    }
    if !tailnets.is_empty() {
        // The networks this computer is on answer their own names before the tailnet's rules: where
        // [`crate::linux_pass`] puts them.
        dns_rules.push(network_names());
        dns_rules.extend(tailnets.into_iter().flat_map(named_lookups));
    }
    dns_rules.push(json!({"query_type": ["A", "AAAA"], "server": "fake", "rewrite_ttl": 1}));
    // Their addresses are fake ones too, so each connection still names its domain; its other lookups (SRV, TXT…) go to
    // the DNS of the route that carries it, whichever app asks. HTTPS and SVCB answers can hold real addresses, which
    // would name no domain: those are empty, and the app asks for the address.
    for (domains, Carried { dns, out, .. }) in by_domain.iter().filter(|(_, c)| !c.blocked()) {
        if let Some(t) = out {
            dns_rules.push(json!({"domain_suffix": domains, "query_type": ["HTTPS", "SVCB"], "action": "predefined", "rcode": "NOERROR"}));
            dns_rules.push(spare(json!({"domain_suffix": domains, "server": dns}), t));
        } else {
            dns_rules.push(json!({"domain_suffix": domains, "action": "reject"}));
        }
    }
    // Other query types (HTTPS, SVCB, TXT…) go to the asking app's own exit, never the ISP.
    for (id, pkgs) in &per_app {
        dns_rules.push(if refused(id) {
            json!({"package_name": pkgs, "action": "reject"})
        } else {
            json!({"package_name": pkgs, "server": dns_for(id)})
        });
    }
    // A blocked default never falls back to another resolver: the computer's network would see the names.
    if default_blocked {
        dns_rules.push(json!({"action": "reject"}));
    }

    let inbound = i.inbound.as_ref().and_then(Node::ipv4).filter(|_| home_ts);
    // Its own address stays first: the DNS server's follows from it. The other one is where the tailnet's devices connect
    // to, and their packets fit the tailnet's.
    let addresses: Vec<String> =
        ["172.19.0.1/30".to_string()].into_iter().chain(inbound.map(|ip| format!("{ip}/32"))).collect();
    let mtu = if inbound.is_some() { 1280 } else { 9000 };
    let mut tun = json!({
        "type": "tun", "tag": "tun", "address": addresses, "mtu": mtu, "auto_route": true, "strict_route": true,
        // gVisor: on Android 17 the kernel TCP path of "mixed" never answered (Direct and Shadowsocks timed out on the
        // emulator; cf. sing-tun#98). WireGuard, OpenVPN and Tailscale forward their flows past the stack either way, at
        // the same speed.
        "stack": "gvisor",
        // Forwarded flows and UDP are forgotten after udp_timeout idle (5 min by default), which silently kills idle
        // long-lived connections like push (heartbeats run up to ~28 min apart).
        "udp_timeout": "30m",
    });
    // Under lockdown the system drops anything that bypasses the TUN, so LAN goes through `direct` instead.
    if s.prefs.lan && !i.lockdown {
        // LAN never enters the tunnel: the system sends it straight to the network. Home subnets reached through a
        // tunnel stay routed, because the more specific route wins.
        let mine = carried.iter().flat_map(|t| t.cidrs.iter().filter(|c| is_private(c)).cloned()).collect();
        let home = [
            if home_ts { home_subnets(s) } else { vec![] },
            nb_nets.all(),
            home_wg.map(home_cidrs).unwrap_or_default(),
            mine,
        ]
        .concat();
        let routed = [vec!["0.0.0.0/0".to_string()], home.clone()].concat();
        tun["route_address"] = json!(routed);
        // Exclusions apply after inclusions, so an exclusion equal to a home prefix would win.
        tun["route_exclude_address"] = json!(LAN.iter().filter(|l| !home.iter().any(|h| h == *l)).collect::<Vec<_>>());
    }
    let mut excluded: Vec<&str> =
        if i.lockdown { vec![] } else { direct.iter().filter(|k| !through.contains(*k)).map(|k| k.as_str()).collect() };
    excluded.push(&i.self_package);
    tun["exclude_package"] = json!(excluded);
    let mut inbounds = vec![tun];
    // No tunnel to test, no inbound: the engine would run a proxy with an empty user list unauthenticated.
    if let Some((port, password)) = &i.probe
        && !probe_tags.is_empty()
    {
        let users: Vec<Value> = probe_tags
            .keys()
            .flat_map(|t| probe_users(t))
            .map(|u| json!({"username": u, "password": password}))
            .collect();
        inbounds
            .push(json!({"type": "mixed", "tag": PROBE, "listen": "127.0.0.1", "listen_port": port, "users": users}));
    }

    let owners: Vec<&Route> =
        active.iter().copied().filter(|r| shared.get(&r.id) == Some(&format!("r-{}", r.id))).collect();
    let mut endpoints = vec![];
    for r in &owners {
        let t = tag(&r.id);
        match &i.links[r.id.as_str()] {
            Link::Wg { peer, .. } => {
                // The provider's own multi-hop is one ordinary tunnel to the first server: no detour.
                let first = match r.via.as_ref().filter(|_| !r.via_native) {
                    Some(v) => {
                        let up = shared
                            .get(v)
                            .ok_or_else(|| Error::State(format!("{}: its Via isn't connected", r.name())))?;
                        Some(up.as_str())
                    }
                    None => None,
                };
                endpoints.push(wg(&t, peer, &r.name(), first)?);
            }
            Link::Ovpn { profile, .. } => {
                let e = manual::ovpn_endpoint(&t, profile)?;
                // Keeps the pushed DNS if any route on this tunnel uses it, not only the route that owns it.
                let pushed = active.iter().any(|a| {
                    tag(&a.id) == t && (ovpn_dns(&a.id) || ovpn_boot(&a.id) || (keeps_dns(a) && pushed_dns(a)))
                });
                // With route-nopull only the file's own DNS server takes its place: without one, Quad9 would see the
                // names of a work network and couldn't answer them.
                let own = manual::ovpn_dns(profile);
                let pushed = pushed && !(own.no_pull && own.fallback.is_some());
                endpoints.push(Value::Object(if pushed { open_vpn(e) } else { e }));
            }
            Link::Forti { profile, .. } => endpoints.push(Value::Object(fortinet::endpoint(&t, profile)?)),
            Link::Ss { .. } | Link::Socks5 { .. } | Link::Ts { .. } | Link::Nb { .. } => {}
        }
    }
    if let Some(w) = home_wg {
        endpoints.push(wg(HOME_WG, &WgPeer { mtu: w.mtu.min(MTU_MIN), ..w.clone() }, "the home network", None)?);
    }
    if ts {
        let mut e = Map::new();
        e.insert("type".into(), json!("tailscale"));
        e.insert("tag".into(), json!(TS_TAG));
        e.insert("state_directory".into(), json!(i.ts_dir));
        e.insert("hostname".into(), json!(*TS_HOST));
        e.insert("accept_routes".into(), json!(true));
        e.insert("listen_port".into(), json!(*TS_PORT));
        if let Some(k) = &s.home.ts_auth_key {
            e.insert("auth_key".into(), json!(k));
        }
        if let Some(c) = &ts_control {
            e.insert("control_url".into(), json!(c.url));
        }
        if let Some(x) = ts_exit {
            e.insert("exit_node".into(), json!(x));
            e.insert("exit_node_allow_lan_access".into(), json!(s.prefs.lan));
        }
        // The engine's own switch is on again whenever its service starts, until the app sets it; this holds from the start.
        if s.home.ts_receive_off {
            e.insert("taildrop_receive".into(), json!(false));
        }
        if inbound.is_some() {
            e.insert("inbound".into(), json!(true));
        }
        endpoints.push(Value::Object(e));
    }
    if nb && let (Some(url), Some(key)) = (&s.home.nb_management_url, &s.home.nb_private_key) {
        // Over plain HTTP a network attacker could act as the management server and hand out the network.
        require!(
            ts_login::control(url).is_some(),
            "NetBird needs an https:// management address. Change it in Settings."
        );
        // Checked here so the engine's error for a bad key can't quote it.
        require!(valid_wg_key(key), "Invalid NetBird key. Sign out of NetBird in Settings and sign in again.");
        let mut e = json!({"type": "netbird", "tag": NB_TAG, "management_url": url, "private_key": key, "hostname": s.home.nb_host.as_deref().unwrap_or("unbraid")});
        if let Some(k) = &s.home.nb_setup_key {
            e["setup_key"] = json!(k);
        }
        if let Some(x) = nb_exit {
            e["exit_node"] = json!(x);
        }
        endpoints.push(e);
    }

    let mut outbounds = vec![json!({"type": "direct", "tag": "direct"})];
    if !proxies.is_empty() {
        outbounds.push(json!({"type": "block", "tag": CLOSED}));
    }
    if pauses(&s.home) {
        // The engine starts a switch where its cache says it was left, if that is still one of its sides: by its name of
        // this start only, the local network never is. What is open moves with the switch.
        let lan = home_lan(i.probe.as_ref());
        outbounds.push(json!({"type": "selector", "tag": HOME_SWITCH, "outbounds": [HOME_WG, lan], "default": HOME_WG, "interrupt_exist_connections": true}));
        outbounds.push(json!({"type": "selector", "tag": lan, "outbounds": ["direct"]}));
    }
    for r in &owners {
        match i.links.get(&r.id) {
            Some(Link::Ss { profile, .. }) => {
                let mut o = manual::ss_outbound(&tag(&r.id), profile);
                if tcp_only(&r.id) {
                    o.insert("network".into(), json!("tcp"));
                }
                outbounds.push(Value::Object(o));
            }
            Some(Link::Socks5 { profile, .. }) => outbounds.extend(proxy(&tag(&r.id), profile, i.probe.as_ref())),
            Some(Link::Wg { peer, .. }) => {
                outbounds.extend(peer.vmess.as_ref().map(|v| vmess(&tag(&r.id), v)).transpose()?);
                outbounds.extend(peer.ss.as_ref().map(|hop| ss_hop(&tag(&r.id), hop)).transpose()?);
            }
            _ => {}
        }
    }

    let mut rules = vec![];
    // The tunnels carry the computer's own connections and their replies, never new ones a server or peer opens: those
    // would reach the computer, its network and the home network through another route.
    let mut tunnels: Vec<String> = owners
        .iter()
        .filter(|r| matches!(i.links.get(&r.id), Some(Link::Wg { .. } | Link::Ovpn { .. } | Link::Forti { .. })))
        .map(|r| tag(&r.id))
        .collect();
    tunnels.extend(home_wg.map(|_| HOME_WG.to_string()));
    tunnels.extend(ts.then(|| TS_TAG.to_string()));
    tunnels.extend(nb.then(|| NB_TAG.to_string()));
    if !tunnels.is_empty() {
        rules.push(json!({"inbound": tunnels, "action": "reject"}));
    }
    if !barred.is_empty() {
        rules.push(json!({"package_name": barred, "action": "reject", "no_drop": true}));
    }
    rules.push(json!({"inbound": ["tun"], "protocol": "dns", "action": "hijack-dns"}));
    // UDP only: the engine never completes a hijacked TCP connection, and apps test "am I online?" by opening TCP to
    // 8.8.8.8:53. That TCP goes out through the app's own exit like any other connection.
    rules.push(json!({"inbound": ["tun"], "port": 53, "network": "udp", "action": "hijack-dns"}));
    // What can't be told apart from a blocked app's traffic is refused too, before the networks around the computer: a
    // ping never has an app, and a connection may not have one the engine knows.
    if !barred.is_empty() {
        rules.push(json!({"inbound": ["tun"], "network": "icmp", "action": "reject"}));
        rules.push(
            json!({"type": "logical", "mode": "and", "rules": [{"inbound": ["tun"]}, unnamed], "action": "reject"}),
        );
    }
    // Fake IPs an app kept from the previous domain table name nothing now: refused at once, so the app looks the name
    // up again instead of waiting on a dead address.
    rules.push(json!({"ip_cidr": fake.iter().filter(|r| *r != block).collect::<Vec<_>>(), "action": "reject", "no_drop": true}));
    // The tunnel's own DNS address answers no TCP connection: with DNS rules, one there is refused rather than left waiting.
    if !named.is_empty() {
        rules.push(
            json!({"ip_cidr": ["172.19.0.2/32"], "port": 53, "network": "tcp", "action": "reject", "no_drop": true}),
        );
    }
    // The app's own tests: each proxy user goes out through its exit only, names resolved there too.
    if i.probe.is_some() {
        for (t, dns) in &probe_tags {
            let users = probe_users(t);
            rules.push(json!({"inbound": PROBE, "auth_user": users, "action": "resolve", "server": dns}));
            rules.push(json!({"inbound": PROBE, "auth_user": users, "outbound": t}));
        }
    }
    rules.extend(network.iter().cloned());
    if !named.is_empty() || !nb_names.domains.is_empty() {
        // Block, and the own names of the tailnet and NetBird (a stand-in address an app kept from before one of them
        // answered it: refused, so the app looks it up again), come before the rules here as they do at the lookup.
        for mut r in banned {
            r["no_drop"] = json!(true);
            rules.push(r);
        }
        for (names, server) in &mesh {
            // Only the tailnet gives stand-ins of its own, for addresses NetBird would take: it is asked again.
            if *server == "dns-tailnet"
                && let Some(own) = overlap
            {
                let resolve = json!({"action": "resolve", "server": server, "strategy": "ipv4_only", "disable_optimistic_cache": true});
                rules.push(when([names.clone(), vec![json!({"inbound": ["tun"]})]].concat(), resolve));
                rules
                    .push(when([names.clone(), vec![json!({"ip_cidr": [own]})]].concat(), json!({"outbound": TS_TAG})));
            }
            rules.push(when(names.clone(), json!({"action": "reject", "no_drop": true})));
        }
    }
    for (n, r) in named.iter().enumerate() {
        // The addresses the rule's tunnel carries; none = every one.
        let carries = match (r.rule.via.as_str(), home_wg) {
            (dns_rules::VIA_WG, Some(w)) => {
                Some(w.allowed_ips.iter().filter_map(|c| canonical(c)).chain(home_cidrs(w)).collect::<IndexSet<_>>())
            }
            (dns_rules::VIA_EXIT, _) => None,
            (dns_rules::VIA_NB, _) => nb_exit.is_none().then(|| PRIVATE.iter().map(|c| c.to_string()).collect()),
            _ => ts_exit.is_none().then(|| PRIVATE.iter().map(|c| c.to_string()).collect()),
        };
        let at_home = home_wg.filter(|_| rule_pauses(&r.rule)).map(|w| (lan_cidrs(w), home_out(&s.home)));
        let carries = carries.filter(|c| !c.contains("0.0.0.0/0"));
        rules.extend(not_its_own(r, json!({"action": "reject", "no_drop": true})));
        let mut all = connections(r, &named_dns(n), &named_out(r), carries, at_home);
        // What the user set up for an address holds whoever named it: right after the name is looked up.
        if r.netbird && r.placed {
            all.splice(1..1, beyond.iter().cloned());
        }
        rules.extend(all);
    }
    // A sign-in page's host as a rule names it. An address only when it truly is one (no lookup): "1hs.example.com" is a
    // name.
    let page = |h: &str| match h.strip_prefix('[') {
        _ if ipv4(h).is_some() => Some(("ip_cidr", json!([format!("{h}/32")]))),
        // A zone can't be routed on.
        Some(v6) => Some(v6.trim_end_matches(']'))
            .filter(|a| !a.contains('%'))
            .map(|a| ("ip_cidr", json!([format!("{a}/128")]))),
        None => Some(("domain", json!([h]))),
    };
    // While Tailscale waits for a sign-in, its login pages skip the tailnet for apps on a Tailscale exit: the exit node
    // can't carry them before the sign-in. Other apps keep their own exits, and once signed in these sites follow the
    // exit too (the engine's own control traffic never needs the rule).
    let mut login_sites: Vec<(&str, Value)> = vec![];
    if ts && i.ts_login_pending {
        if ts_exit.is_some() && official_ts(&s.home) {
            login_sites.push(("domain_suffix", json!(["tailscale.com", "tailscale.io"])));
        }
        login_sites.extend(ts_control.as_ref().and_then(|c| page(&c.host)));
    }
    // NetBird's the same for apps on its exit, only while the user has its sign-in page open: that page, which may be on
    // another host, and its server. The exit may be gone, or refused because this computer isn't signed in.
    let nb_login: Vec<(&str, Value)> = match s.home.nb_sign_in_host {
        Some(_) => nb_hosts(&s.home).iter().filter_map(|h| page(h)).collect(),
        None => vec![],
    };
    let login = |id: &str| match () {
        _ if on_ts(id) => login_sites.as_slice(),
        _ if on_nb(id) => nb_login.as_slice(),
        _ => &[],
    };
    let login_rules = |id: &str, base: Value| {
        login(id).iter().map(move |(k, v)| {
            let mut o = base.clone();
            o[*k] = v.clone();
            o
        })
    };
    // The browser let out for that sign-in, whose pages may be another company's (Google, GitHub).
    let waits = ts && i.ts_login_pending && ts_exit.is_some();
    let let_out = i.ts_login_app.as_ref().filter(|b| waits && on_ts(&s.route_of(b)));
    let way_out = |b: &String| json!({"package_name": [b], "outbound": "direct"});
    // The user's domains and websites beat any app's route: looked up on their route's DNS, then out through it.
    for (domains, Carried { dns, out, site, .. }) in &by_domain {
        // One on a Tailscale or NetBird exit that is itself its sign-in page skips the exit, as for an app; NetBird's also
        // while the exit can't run.
        if let Some(id) = site.as_ref().filter(|id| out.is_some() || on_nb(id)) {
            for (k, v) in login(id) {
                rules.push(json!({"type": "logical", "mode": "and", "outbound": "direct", "rules": [{"domain_suffix": domains}, {(*k): v}]}));
            }
        }
        let Some(t) = out else {
            rules.push(json!({"domain_suffix": domains, "action": "reject", "no_drop": true}));
            continue;
        };
        rules.push(spare(json!({"domain_suffix": domains, "action": "resolve", "server": dns}), t));
        // A website may turn out to be at home or on the local network; a route's own domain never leaves its route.
        if site.is_some() {
            rules.extend(network.iter().cloned());
        }
        if udpless.contains(t) {
            rules.push(spare(
                json!({"domain_suffix": domains, "network": "udp", "action": "reject", "no_drop": true}),
                t,
            ));
        }
        rules.push(spare(json!({"domain_suffix": domains, "outbound": t}), t));
    }
    // The browser let out while NetBird's sign-in page is open: that page may send it on to any host.
    if let Some(b) =
        s.home.nb_sign_in_app.as_ref().filter(|b| s.home.nb_sign_in_host.is_some() && on_nb(&s.route_of(b)))
    {
        rules.push(way_out(b));
    }
    for (id, p) in &per_app {
        if refused(id) {
            if on_nb(id) {
                rules.extend(login_rules(id, json!({"package_name": p, "outbound": "direct"})));
            }
            rules.push(json!({"package_name": p, "action": "reject", "no_drop": true}));
            continue;
        }
        // Before its exit's DNS, which an exit node not yet signed in can't answer; Direct resolves locally.
        rules.extend(login_rules(id, json!({"package_name": p, "outbound": "direct"})));
        rules.extend(let_out.filter(|b| s.apps.get(*b) == Some(id)).map(way_out));
        rules.push(json!({"package_name": p, "action": "resolve", "server": dns_for(id)}));
        rules.extend(network.iter().cloned());
        if udpless.contains(&tag(id)) {
            rules.push(json!({"package_name": p, "network": "udp", "action": "reject", "no_drop": true}));
        }
        rules.push(json!({"package_name": p, "outbound": tag(id)}));
    }
    // Everything left follows the default: refused while it has no tunnel, after the LAN and home rules above.
    let ownerless = {
        let not_ping = json!({"network": "icmp", "invert": true});
        json!({"type": "logical", "mode": "and", "rules": [unnamed, not_ping], "action": "reject"})
    };
    if default_blocked {
        if on_nb(&s.default_route) && !nb_login.is_empty() {
            if barred.is_empty() {
                rules.push(ownerless); // it may be an app of another route
            }
            rules.extend(login_rules(&s.default_route, json!({"outbound": "direct"})));
        }
        rules.push(json!({"action": "reject", "no_drop": true}));
    } else {
        // Refused before the default's sign-in exception and its lookup, so the name isn't asked there either; after the
        // LAN and home rules for addresses. A ping never has an app: it follows a VPN default, and with Direct as the
        // default it is refused too, unless the user lets it out.
        if unnamed_refused && (s.default_route != DIRECT || s.prefs.direct_ping) {
            rules.push(ownerless);
        } else if unnamed_refused {
            let mut all = unnamed;
            all["action"] = json!("reject");
            rules.push(all);
        }
        rules.extend(login_rules(&s.default_route, json!({"outbound": "direct"})));
        rules.extend(let_out.filter(|b| s.route_of(b) == s.default_route).map(way_out));
        rules.push(json!({"action": "resolve", "server": default_dns}));
        rules.extend(network.iter().cloned());
        // Ping has no owner the engine can look up, so it never matches an app's rule and lands here: with Direct as the
        // default, an app kept on a VPN could ping out from the computer's own address. Refused, unless the user lets ping
        // out on the normal connection, after the LAN and home rules (names resolved), so pinging the router or a home box
        // still works.
        // No proxy carries a ping, which could be its own program's.
        if default_proxy || s.default_route == DIRECT && per_app.keys().any(|k| k != DIRECT) && !s.prefs.direct_ping {
            rules.push(json!({"network": "icmp", "action": "reject"}));
        }
        if udpless.contains(&tag(&s.default_route)) {
            rules.push(json!({"network": "udp", "action": "reject", "no_drop": true}));
        }
    }

    let config = json!({
        "log": {"level": "warn", "timestamp": false},
        "dns": {
            "servers": servers,
            "rules": dns_rules,
            "final": default_dns,
            "strategy": "ipv4_only",
            // A slow or re-handshaking exit must not hold every app's new connections: answer from the cache (stale if
            // need be) and refresh in the background, and give up on a lookup sooner than the 10 s default.
            "optimistic": {"enabled": true, "timeout": "1h"}, // stale at most an hour, not the 3-day default
            "timeout": "5s",
            "cache_capacity": 4096,
        },
        "inbounds": inbounds,
        "endpoints": endpoints,
        "outbounds": outbounds,
        "route": {
            "rules": rules,
            "final": if active.is_empty() || default_blocked { "direct".to_string() } else { tag(&s.default_route) }, // blocked: never reached
            "auto_detect_interface": true,
            "default_domain_resolver": "local",
        },
        "experimental": {"cache_file": {"enabled": true, "path": i.cache_file, "store_fakeip": true}},
    });
    Ok(config.to_string())
}

/// `i` with every route refused and no home network: what runs while neither a new setup nor the one before it starts, so
/// no app on a route falls back to the normal connection. Apps on Direct, explicitly or by default, keep working.
pub fn offline(i: Input) -> Input {
    let mut setup = i.setup;
    setup.home = Home::default();
    setup.prefs.lan = false;
    if setup.default_missing() {
        // A route to refuse, so that this one starts.
        setup.routes.push(Route::new(&setup.default_route, Location::default()));
    }
    let blocked = setup.active_routes().into_iter().map(|r| r.id.clone()).collect();
    Input {
        setup,
        links: IndexMap::new(),
        probe: None,
        ts_suffix: None,
        ts_login_pending: false,
        ts_login_app: None,
        nb_nets: NbNets::default(),
        blocked,
        ..i
    }
}

/// [`offline`]'s Linux config `json` without stand-in addresses, for when their block couldn't be noted down. Only an app
/// that is on Direct while the default isn't still has names looked up, if it asks for itself. Every other lookup is
/// refused, as it may be one the system's resolver makes for an app on a route.
pub fn no_stand_ins(json: &str) -> String {
    let mut c: Value = serde_json::from_str(json).expect("the compiler's own config");
    for (list, key) in [("servers", "tag"), ("rules", "server")] {
        c["dns"][list].as_array_mut().expect("a list").retain(|x| x[key] != "fake");
    }
    c["dns"]["rules"].as_array_mut().expect("a list").push(json!({"action": "reject"}));
    c.to_string()
}

/// `cidr` with its host bits cleared ("192.168.1.0/16" → "192.168.0.0/16"), as the system reads it; none if not IPv4.
pub fn canonical(cidr: &str) -> Option<String> {
    let (a, len) = ipv4(cidr)?;
    let v = if len == 0 { 0 } else { a & ((0xFFFF_FFFFu64 << (32 - len)) & 0xFFFF_FFFF) };
    Some(format!("{}.{}.{}.{}/{len}", v >> 24 & 255, v >> 16 & 255, v >> 8 & 255, v & 255))
}

/// Domains and networks a route (or the tailnet) carries for every app, or the websites of one route: the DNS that
/// answers for them, and its tunnel's tag, none while it has no tunnel.
struct Carried {
    domains: Vec<String>,
    cidrs: Vec<String>,
    dns: Value, // its tag
    out: Option<String>,
    /// The websites' route, as chosen (Direct and Block too); none for domains and networks.
    site: Option<String>,
}

impl Carried {
    fn blocked(&self) -> bool {
        self.site.as_deref() == Some(BLOCK)
    }
}

/// The entries `pick` takes from each of `carried`, most specific first (`rank` larger: more labels, a longer prefix),
/// so one beats a wider one on another route whichever route is listed first; a run of entries on one route stays one
/// rule.
fn most_specific(
    carried: &[Carried],
    pick: fn(&Carried) -> &Vec<String>,
    rank: fn(&str) -> usize,
) -> Vec<(Vec<String>, &Carried)> {
    let mut all: Vec<(usize, &str)> =
        carried.iter().enumerate().flat_map(|(k, c)| pick(c).iter().map(move |d| (k, d.as_str()))).collect();
    all.sort_by_key(|(_, d)| std::cmp::Reverse(rank(d)));
    let mut out: Vec<(Vec<String>, usize)> = vec![];
    for (k, d) in all {
        match out.last_mut() {
            Some((list, last)) if *last == k => list.push(d.into()),
            _ => out.push((vec![d.into()], k)),
        }
    }
    out.into_iter().map(|(list, k)| (list, &carried[k])).collect()
}

/// A rule that does `then` for what meets every one of `all`.
fn when(mut all: Vec<Value>, then: Value) -> Value {
    let mut rule = if all.len() == 1 {
        all.remove(0)
    } else {
        // Apart: beside names the engine reads other conditions, such as addresses, as "or".
        json!({"type": "logical", "mode": "and", "rules": all})
    };
    let (Value::Object(r), Value::Object(then)) = (&mut rule, then) else { unreachable!("both are objects") };
    r.extend(then);
    rule
}

/// What matches the names of a NetBird record: that one alone, or with "*." those under it.
fn record_match(names: &str) -> Value {
    match names.strip_prefix('*') {
        Some(below) => json!({"domain_suffix": [below]}),
        None => json!({"domain": [names]}),
    }
}

/// The names DNS rule `r` answers, with `also` beside them.
fn names_of(r: &Running, also: Value) -> Vec<Value> {
    let own =
        if dns_rules::record(&r.rule) { record_match(&r.rule.names) } else { json!({"domain_suffix": [r.rule.names]}) };
    let mut all = vec![when(vec![own], also)];
    if !r.except.is_empty() {
        all.push(json!({"domain_suffix": r.except, "invert": true}));
    }
    all
}

/// Lookups of the names of DNS rule `r`, asked of its server `dns` and nowhere else.
fn lookups(r: &Running, dns: &str) -> Vec<Value> {
    if !r.placed {
        return vec![when(names_of(r, json!({})), json!({"action": "reject"}))];
    }
    let address = || names_of(r, json!({"query_type": ["A", "AAAA"]}));
    let answered = json!({"match_response": true, "ip_accept_any": true});
    vec![
        // These can hold addresses a program would connect to as they are: empty, so it goes by the name.
        when(
            names_of(r, json!({"query_type": ["HTTPS", "SVCB"]})),
            json!({"action": "predefined", "rcode": "NOERROR"}),
        ),
        when(address(), json!({"action": "evaluate", "server": dns, "disable_optimistic_cache": true})),
        // Answered with an address: a stand-in, which carries the name on to the rule's tunnel.
        when([address(), vec![answered]].concat(), json!({"server": "fake", "rewrite_ttl": 1})),
        // Answered without one (no such name, an error): the answer as it is.
        when(names_of(r, json!({"query_type": ["A", "AAAA"], "match_response": true})), json!({"action": "respond"})),
        // No answer at all (the tunnel is down, a timeout): the lookup fails.
        when(address(), json!({"action": "reject"})),
        when(names_of(r, json!({})), json!({"server": dns, "disable_cache": true})),
    ]
}

/// Connections to the names of DNS rule `r`: resolved at its server `dns`, then only into its tunnel `out`, or refused when
/// that doesn't carry the address (`carries`; none = it carries every one).
fn connections(
    r: &Running,
    dns: &str,
    out: &str,
    carries: Option<IndexSet<String>>,
    at_home: Option<(Vec<String>, &str)>,
) -> Vec<Value> {
    let refuse = when(names_of(r, json!({})), json!({"action": "reject", "no_drop": true}));
    if !r.placed {
        return vec![refuse];
    }
    let resolve =
        json!({"action": "resolve", "server": dns, "strategy": "ipv4_only", "disable_optimistic_cache": true});
    let mut rules = vec![when(names_of(r, json!({})), resolve)];
    let inside = |nets: Value, out: &str| {
        when([names_of(r, json!({})), vec![json!({"ip_cidr": nets})]].concat(), json!({"outbound": out}))
    };
    rules.extend(at_home.map(|(nets, out)| inside(json!(nets), out)));
    match carries {
        Some(nets) => rules.extend([inside(json!(nets), out), refuse]),
        None => rules.push(when(names_of(r, json!({})), json!({"outbound": out}))),
    }
    rules
}

/// The lookup rule for names a network of this computer gives (a work VPN's), answered by that network.
pub fn network_names() -> Value {
    json!({"preferred_by": ["local"], "server": "local"})
}

/// Networks no route may take: this computer, the engine's fake addresses, multicast and the reserved rest.
const NEVER: [&str; 4] = ["0.0.0.0/8", "127.0.0.0/8", "198.18.0.0/15", "224.0.0.0/3"];

/// Whether IPv4 ranges `a` and `b` share an address.
fn overlaps(a: &str, b: &str) -> bool {
    let (Some((x, l)), Some((y, m))) = (ipv4(a), ipv4(b)) else { return false };
    let n = l.min(m);
    n == 0 || (x ^ y) >> (32 - n) == 0
}

/// Whether `d` is a domain of two labels or more in ASCII, lower case.
pub fn is_domain(d: &str) -> bool {
    d.len() <= 253 && DOMAIN.is_match(d)
}

/// The domains and networks typed for a route (commas or spaces between them), as they're saved: a domain in lower
/// case without "*." or a final dot, covering the names under it; a network as its start ("10.1.2.3/16" is
/// "10.1.0.0/16", an address alone a /32); each once. None while one is neither a domain of two labels or more nor an
/// IPv4 network of /8 or narrower outside [`NEVER`]. Empty clears them.
pub fn destinations(text: &str) -> Option<Vec<String>> {
    let mut out = IndexSet::new();
    for t in text.split([',', ' ', '\t', '\n', '\r']).filter(|t| !t.is_empty()) {
        let t = t.to_lowercase();
        if t.chars().all(|c| c.is_ascii_digit() || c == '.' || c == '/') {
            let c = canonical(&if t.contains('/') { t } else { format!("{t}/32") })?;
            if ipv4(&c)?.1 < 8 || NEVER.iter().any(|n| overlaps(n, &c)) {
                return None;
            }
            out.insert(c);
        } else {
            let d = t.strip_prefix("*.").unwrap_or(&t).trim_end_matches('.');
            if !is_domain(d) {
                return None;
            }
            out.insert(d.to_string());
        }
    }
    Some(out.into_iter().collect())
}

/// Home subnets behind Tailscale, private only, as the system will route them.
pub fn home_subnets(s: &Setup) -> Vec<String> {
    s.home
        .subnets
        .iter()
        .filter_map(|c| canonical(c))
        .filter(|c| is_private(c))
        .collect::<IndexSet<_>>()
        .into_iter()
        .collect()
}

/// True when the whole of `cidr` lies inside a private IPv4 range.
pub fn is_private(cidr: &str) -> bool {
    PRIVATE.iter().any(|r| within(cidr, r))
}

/// True when the whole of IPv4 address or network `cidr` lies inside `range`.
pub fn within(cidr: &str, range: &str) -> bool {
    let (Some((a, l)), Some((b, m))) = (ipv4(cidr), ipv4(range)) else { return false };
    l >= m && (a ^ b) >> (32 - m) == 0
}

/// The home WireGuard tunnel, and what stands before it with Pause on trusted Wi-Fi: a switch between the tunnel and the
/// local network that the app turns while the engine runs ([`crate::vpn::home_pause`]), so no other tunnel restarts. Not
/// called "home-…": statistics count what leaves through it by where it went, the tunnel or Direct.
pub const HOME_WG: &str = "home-wg";
pub const HOME_SWITCH: &str = "wg-home";

/// The switch's side straight onto the local network, in the engine started with this [`Input::probe`]: its port is
/// another one at every start.
pub fn home_lan(probe: Option<&(u16, String)>) -> String {
    format!("lan-{}", probe.map_or(0, |(port, _)| *port))
}

/// Where the home network's own addresses go. The names of the trusted networks are not in the config, so adding one
/// leaves it as it is.
fn home_out(h: &Home) -> &'static str {
    if pauses(h) { HOME_SWITCH } else { HOME_WG }
}

/// Whether trusted Wi-Fi takes any network from the home tunnel ([`lan_cidrs`]), and so whether it has a switch.
pub fn pauses(h: &Home) -> bool {
    h.pause_on_wifi && h.wg.as_ref().is_some_and(|w| !lan_cidrs(w).is_empty())
}

/// The closed side of every proxy's switch: what goes there is refused.
pub const CLOSED: &str = "closed";

/// The open side of the switch `tag` of a proxy on this computer, in the engine started with this [`Input::probe`]: as
/// [`home_lan`], another name at every start, or the engine would open it by itself, as it remembers what was chosen.
pub fn proxy_open(tag: &str, probe: Option<&(u16, String)>) -> String {
    format!("s5-{}-{tag}", probe.map_or(0, |(port, _)| *port))
}

/// Proxy `p` on this computer behind the switch `tag`, which starts closed: only [`crate::socks5`] opens it, while the
/// port is this user's. What is open closes with it.
fn proxy(tag: &str, p: &Socks5Profile, probe: Option<&(u16, String)>) -> [Value; 2] {
    let open = proxy_open(tag, probe);
    let mut o = json!({"type": "socks", "tag": open, "server": "127.0.0.1", "server_port": p.port, "version": "5"});
    if !p.username.is_empty() {
        o["username"] = json!(p.username);
        o["password"] = json!(p.password);
    }
    if !p.allow_udp {
        o["network"] = json!("tcp");
    }
    let switch = json!({"type": "selector", "tag": tag, "outbounds": [CLOSED, open], "default": CLOSED, "interrupt_exist_connections": true});
    [switch, o]
}

/// Networks to send through the home tunnel: its private AllowedIPs; else the interface's own subnet.
pub fn home_cidrs(p: &WgPeer) -> Vec<String> {
    let private = |l: &[String]| -> Vec<String> {
        l.iter().filter_map(|c| canonical(c)).filter(|c| is_private(c)).collect::<IndexSet<_>>().into_iter().collect()
    };
    let allowed = private(&p.allowed_ips);
    if allowed.is_empty() { private(&p.address) } else { allowed }
}

/// [`home_cidrs`] that a trusted Wi-Fi may be the home of: never Tailscale's own range, whose addresses stay in the tunnel
/// on any network.
pub fn lan_cidrs(p: &WgPeer) -> Vec<String> {
    home_cidrs(p).into_iter().filter(|c| !within(c, TAILNET)).collect()
}

/// Whether trusted Wi-Fi takes every network from this tunnel, and not only those outside Tailscale's range.
pub fn pauses_in_full(p: &WgPeer) -> bool {
    lan_cidrs(p).len() == home_cidrs(p).len()
}

/// The home tunnel DNS rule `r` runs through; none for the default route's.
fn rule_tunnel(r: &Running) -> Option<&'static str> {
    match r.rule.via.as_str() {
        dns_rules::VIA_WG => Some(HOME_WG),
        dns_rules::VIA_EXIT => None,
        dns_rules::VIA_NB => Some(NB_TAG),
        _ => Some(TS_TAG),
    }
}

/// [`home_via`], or the tunnel of the DNS rule that answers `d`'s name. `reported`: the tailnet's domain as Tailscale gave
/// it. `nets`: NetBird's networks as it reported them.
pub fn filter_via(s: &Setup, d: &Dns, reported: Option<&str>, nets: &NbNets) -> Option<&'static str> {
    home_via(s, d, &ts_domains(&s.home, reported), &nb_home(s, nets)).or_else(|| {
        let rules = Rules::new(s, reported, &IndexSet::new());
        rules.answer(&d.ip).filter(|r| by_name(d) && r.placed).and_then(rule_tunnel)
    })
}

/// How one of the filter's servers is asked: through `via`, else through the tunnel of whoever asks. `boot`: what looks up
/// its name, else that tunnel's own resolver.
#[derive(Default)]
struct Asked {
    via: Option<&'static str>,
    boot: Option<String>,
}

/// Answers a filter's name with no address, while the DNS rule for it can't run: nothing else is asked for it.
const NO_DNS: &str = "dns-none";

/// The home tunnel that reaches DNS server `d`, none when it is elsewhere: the home WireGuard tunnel for an address
/// inside it; Tailscale for one in the tailnet or a home subnet, or for a name the tailnet's DNS answers (`ts_domains`,
/// and the home domains); NetBird for one in its networks (`nets`, as [`nb_home`] gives them) or under a name it
/// answers. An address on the local network only is left out: there it is whoever holds it. So is a server in a network
/// or domain the user sends through a route, as those come before the home tunnels: each route asks it itself.
fn home_via(s: &Setup, d: &Dns, ts_domains: &[String], nets: &NbNets) -> Option<&'static str> {
    let routed: Vec<&String> = s.with_destinations().into_iter().flat_map(|r| &r.destinations).collect();
    if routed.iter().any(|c| within(&d.ip, c)) {
        return None;
    }
    if s.home.wg.as_ref().is_some_and(|w| home_cidrs(w).iter().any(|c| within(&d.ip, c))) {
        return Some(HOME_WG);
    }
    if nets.own.as_ref().is_some_and(|n| within(&d.ip, n)) || by_name(d) && NbNames::new(s).first(&d.ip, ts_domains) {
        return Some(NB_TAG);
    }
    let reached = within(&d.ip, TAILNET) || home_subnets(s).iter().any(|c| within(&d.ip, c));
    let under = |n: &&String| crate::sites::under(&d.ip, n);
    // The longer of a route's domain and a home one has the name; the tailnet's own come before both.
    let routed = routed.into_iter().filter(under).map(|n| n.len()).max();
    let home = s.home.domains.iter().filter(under).map(|n| n.len()).max();
    let named = by_name(d) && (ts_domains.iter().any(|n| under(&n)) || home.is_some() && home >= routed);
    if s.home.tailscale && (reached || named) {
        return Some(TS_TAG);
    }
    // Remembered from before its network went: still NetBird's, unless a tunnel above holds it now.
    let kept = s.home.netbird && s.home.netbird_ready() && s.home.nb_filter.contains(&d.ip);
    (kept || nets.routed.iter().any(|n| within(&d.ip, n))).then_some(NB_TAG)
}

/// NetBird's networks: its own, where its devices are, and those behind its routing peers. The first comes before the
/// tailnet's range, which holds it; the others after every network the user set up.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct NbNets {
    pub own: Option<String>,
    pub routed: Vec<String>,
}

impl NbNets {
    pub fn all(&self) -> Vec<String> {
        self.own.iter().chain(&self.routed).cloned().collect()
    }
}

/// What the rules use of `nets`: private networks only, as the system routes them. One that a server gives as its own goes
/// before the tailnet only as what NetBird gives out, a /16 or less of 100.64.0.0/10: else it is a routed one.
pub fn nb_used(nets: &NbNets) -> NbNets {
    let small = |n: &String| within(n, TAILNET) && ipv4(n).is_some_and(|(_, len)| len >= 16);
    let own = nets.own.as_deref().and_then(canonical).filter(small);
    let all = nets.all().iter().filter_map(|n| canonical(n)).collect::<IndexSet<_>>();
    let routed = all.into_iter().filter(|n| is_private(n) && Some(n) != own.as_ref()).collect();
    NbNets { own, routed }
}

/// What the rules of `s` use of the networks NetBird reported ([`nb_used`]): nothing with its home toggle off.
pub fn nb_home(s: &Setup, nets: &NbNets) -> NbNets {
    if !(s.home.netbird && s.home.netbird_ready()) {
        return NbNets::default();
    }
    let used = nb_used(nets);
    // One outbound covers a network and the ones inside it; beside the local network each may be the more specific route.
    if s.prefs.lan {
        return used;
    }
    let inside = |n: &String| used.routed.iter().any(|o| o != n && within(n, o));
    NbNets { routed: used.routed.iter().filter(|n| !inside(n)).cloned().collect(), own: used.own.clone() }
}

/// The filter's servers to keep on NetBird when its networks change ([`Home::nb_filter`]): private addresses it reaches now
/// and something asks, never one on the local network alone.
pub fn nb_filter(i: &Input) -> Vec<String> {
    let (s, f) = (&i.setup, &i.setup.prefs.filter);
    let nets = nb_home(s, &i.nb_nets);
    let asked = f.routes && s.active_routes().iter().any(|r| !i.blocked.contains(&r.id))
        || f.direct && s.default_route == DIRECT
        || s.apps.iter().any(|(k, v)| v == DIRECT && f.through(k));
    let servers = f.servers();
    let on_nb = servers.iter().filter(|d| is_private(&d.ip) && home_via(s, d, &[], &nets) == Some(NB_TAG));
    on_nb.map(|d| d.ip.clone()).filter(|ip| asked || s.home.nb_filter.contains(ip)).collect()
}

/// The NetBird exit routes in the compiled setup: active and not blocked, as [`compile`] sends them to the endpoint.
pub fn netbird_routes(i: &Input) -> IndexSet<String> {
    let other = i.setup.other_nodes();
    let runs = |r: &&Route| r.nb_exit.is_some() && !i.blocked.contains(&r.id) && !other.contains_key(&r.id);
    i.setup.active_routes().into_iter().filter(runs).map(|r| r.id.clone()).collect()
}

/// The engine's DNS server `tag` for the filter: its one resolver, or several asked in their order (an engine patch).
/// Each goes as `asked` says, else through `detour`, looked up by `boot`. `tcp`: that one carries nothing else.
fn filter_dns(filter: &[Dns], asked: &[Asked], tag: &str, detour: &str, boot: &str, tcp: bool) -> Vec<Value> {
    let server = |(d, a): (&Dns, &Asked), tag: &str| {
        filter_server(d, tag, a.via.unwrap_or(detour), a.boot.as_deref().unwrap_or(boot), tcp && a.via.is_none())
    };
    if let ([d], [a]) = (filter, asked) {
        return vec![server((d, a), tag)];
    }
    let tags: Vec<String> = (1..=filter.len()).map(|n| format!("{n}-{tag}")).collect();
    let mut out: Vec<Value> = filter.iter().zip(asked).zip(&tags).map(|(d, t)| server(d, t)).collect();
    out.push(json!({"type": "failover", "tag": tag, "servers": tags}));
    out
}

/// A DNS server in the engine for resolver `d`: over HTTPS or TLS by its address and TLS name, or plain; `boot` looks up a name.
fn filter_server(d: &Dns, tag: &str, detour: &str, boot: &str, tcp: bool) -> Value {
    let kind = if d.path.is_some() {
        "https"
    } else if d.tls.is_some() {
        "tls"
    } else if tcp {
        "tcp"
    } else {
        "udp"
    };
    let mut o = json!({"type": kind, "tag": tag, "server": d.ip, "server_port": d.port});
    if let Some(p) = &d.path {
        o["path"] = json!(p);
    }
    if d.path.is_some() || d.tls.is_some() {
        o["tls"] = json!({"enabled": true});
        if let Some(n) = &d.tls {
            o["tls"]["server_name"] = json!(n);
        }
    }
    if by_name(d) {
        o["domain_resolver"] = json!(boot);
    }
    if detour != "direct" {
        o["detour"] = json!(detour);
    }
    o
}

/// Resolver inside a route's tunnel: the provider's blocking resolver if on, else the tunnel's own, else Nord's, else Quad9.
fn dns_server(s: &Setup, r: &Route, link: Option<&Link>) -> String {
    let provider = (!r.imported()).then_some(&r.loc.provider);
    provider
        .filter(|_| s.protects(r))
        .and_then(|p| crate::providers::get(p)?.blocking_dns(&|k: &str| s.opt(p, k)))
        .or_else(|| match link {
            Some(Link::Wg { peer, .. }) => peer.dns.first().cloned(),
            _ => None,
        })
        .unwrap_or_else(|| (if provider.is_some_and(|p| p == "nord") { NORD_DNS } else { "9.9.9.9" }).into())
}

/// The engine's error for a bad key quotes it, so every key is checked here and never named. `first`: the tunnel this one
/// goes through ([`Route::via`]).
fn wg(tag: &str, p: &WgPeer, name: &str, first: Option<&str>) -> Result<Value> {
    require!(
        valid_wg_key(&p.private_key)
            && valid_wg_key(&p.public_key)
            && p.preshared_key.as_deref().is_none_or(valid_wg_key),
        "Invalid WireGuard key for {name}"
    );
    let detour = match (&p.ss, &p.vmess, first) {
        (Some(_), Some(_), _) => return Err(invalid(format!("{name}: A tunnel can't use two disguises"))),
        (None, None, first) => first.map(String::from),
        (.., Some(_)) => return Err(invalid(format!("{name}: Disguise doesn't work with Via yet"))),
        (Some(_), ..) => Some(format!("ss-{tag}")),
        (_, Some(_), _) => Some(format!("v2-{tag}")),
    };
    let (host, port) = p.endpoint.rsplit_once(':').unwrap_or((p.endpoint.as_str(), p.endpoint.as_str()));
    let host = host.strip_prefix('[').unwrap_or(host);
    let port = port.parse::<i32>().ok();
    // A Shadowsocks hop hands the packets to WireGuard on the server it runs on, at this port: never at a guessed one.
    require!(
        p.ss.is_none() || port.is_some_and(|p| (1..=65535).contains(&p)),
        "{name}: Invalid WireGuard port for its Shadowsocks hop"
    );
    let mut peer = json!({
        "address": if p.ss.is_some() { "127.0.0.1" } else { host.strip_suffix(']').unwrap_or(host) },
        "port": port.unwrap_or(51820),
        "public_key": p.public_key,
        "allowed_ips": ["0.0.0.0/0"],
        // Keeps the path's NAT open when idle; 25 s is WireGuard's own advice. An imported config's value wins.
        "persistent_keepalive_interval": keepalive(p),
    });
    if let Some(k) = &p.preshared_key {
        peer["pre_shared_key"] = json!(k);
    }
    // 1280 fits every path (cellular, 464XLAT); 1420 makes 1480-byte packets that stall big uploads there.
    // [`crate::link_picker::ported`] sets it: a provider page's MTU, imports at most 1280.
    let mut e = json!({"type": "wireguard", "tag": tag, "mtu": p.mtu.min(MTU_MAX), "address": p.address, "private_key": p.private_key, "peers": [peer]});
    if p.junk > 0 {
        e["junk"] = json!(p.junk.min(MAX_JUNK));
    }
    if let Some(d) = detour {
        e["detour"] = json!(d);
    }
    Ok(e)
}

/// The V2Ray hop a disguised tunnel ([`WgPeer::vmess`]) goes through: VMess over plain TCP with an HTTP request header, as
/// IVPN's own apps send it.
fn vmess(tag: &str, v: &Vmess) -> Result<Value> {
    require!(
        addr::server(&v.server) && (1..=65535).contains(&v.port) && VMESS_ID.is_match(&v.uuid),
        "Invalid V2Ray server"
    );
    Ok(json!({
        "type": "vmess",
        "tag": format!("v2-{tag}"),
        "server": v.server,
        "server_port": v.port,
        "uuid": v.uuid,
        "security": "none",
        "alter_id": 0,
        "transport": {
            "type": "http",
            "method": "GET",
            "path": "/",
            "host": ["www.inet-telecom.com"],
            "headers": {
                "Accept-Encoding": "gzip, deflate",
                "Connection": "keep-alive",
                "Pragma": "no-cache",
                "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/53.0.2785.143 Safari/537.36",
            },
        },
    }))
}

/// The UDP Shadowsocks hop a disguised tunnel ([`WgPeer::ss`]) goes through.
fn ss_hop(tag: &str, s: &SsHop) -> Result<Value> {
    require!(s.valid(), "Invalid Shadowsocks hop");
    Ok(json!({
        "type": "shadowsocks",
        "tag": format!("ss-{tag}"),
        "server": s.server,
        "server_port": s.port,
        "method": s.method,
        "password": s.password,
        "network": "udp",
    }))
}

/// The OpenVPN endpoint is built with `route_no_pull`, which also drops the pushed DNS. Here the server's routes stay
/// ignored (the engine's own rules steer traffic) but its DNS is kept, for the `openvpn` DNS server.
fn open_vpn(mut e: Map<String, Value>) -> Map<String, Value> {
    e.remove("route_no_pull");
    // First match wins: the app's ignores go first, so a profile's own accept filter can't let pushed routes through.
    let mut filters: Vec<Value> = OPENVPN_ROUTING.iter().map(|t| json!({"action": "ignore", "text": t})).collect();
    if let Some(Value::Array(own)) = e.get("pull_filters") {
        filters.extend(own.iter().cloned());
    }
    e.insert("pull_filters".into(), Value::Array(filters));
    e
}

/// A MagicDNS suffix as Tailscale reports it ("tail1234.ts.net." or a Headscale base domain), or none if unusable.
pub fn ts_suffix(raw: Option<&str>) -> Option<String> {
    let t = raw?.trim().to_lowercase();
    let t = t.trim_matches('.');
    ((1..=253).contains(&t.chars().count()) && DOMAIN.is_match(t) && t != "ts.net").then(|| t.to_string())
}

/// Tailscale's own control server (none set, or one on tailscale.com) rather than a Headscale.
pub fn official_ts(h: &Home) -> bool {
    h.ts_control_url.as_ref().is_none_or(|u| ts_login::control(u).is_some_and(|c| ts_login::tailscale_host(&c.host)))
}

/// The domains whose names the tailnet's DNS answers for every app: all of ts.net on Tailscale's own server, and the
/// tailnet's own ([`trusted_suffix`]).
pub fn ts_domains(h: &Home, reported: Option<&str>) -> Vec<String> {
    let all = official_ts(h).then(|| "ts.net".to_string());
    all.into_iter().chain(trusted_suffix(reported, h)).collect::<IndexSet<_>>().into_iter().collect()
}

/// The suffix the tailnet's DNS may answer for every app: a tailnet's own under ts.net on Tailscale's server; on Headscale
/// (which can name any domain, even a whole top-level one) only the one the user allowed.
pub fn trusted_suffix(raw: Option<&str>, h: &Home) -> Option<String> {
    ts_suffix(raw)
        .filter(|t| if official_ts(h) { t.ends_with(".ts.net") } else { Some(t) == h.ts_suffix_allowed.as_ref() })
}

/// The domains NetBird names devices under: on its own servers, and by default on the user's. No website is in either.
const NB_DOMAINS: [&str; 2] = ["netbird.cloud", "netbird.selfhosted"];

/// NetBird's own server, and the sign-in page open now: a domain of the user's may hold them too, and NetBird's DNS doesn't
/// know them.
fn nb_hosts(h: &Home) -> Vec<String> {
    let server = h.nb_management_url.as_deref().and_then(ts_login::control).map(|c| c.host);
    server.into_iter().chain(h.nb_sign_in_host.clone()).collect::<IndexSet<_>>().into_iter().collect()
}

/// The names NetBird answers itself while Reach your NetBird network is on, a device's or not: those under its own two
/// domains, and under the one the user allowed ([`Home::nb_suffix_allowed`]), as a server of their own can name any, even a
/// public website's.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct NbNames {
    pub domains: Vec<String>,
    /// What the user sends through a route or Tailscale by name, and NetBird's own hosts: never its to answer.
    except: Vec<String>,
    hosts: Vec<String>,
}

impl NbNames {
    pub fn new(s: &Setup) -> NbNames {
        let h = &s.home;
        if !(h.netbird && h.netbird_ready()) {
            return NbNames::default();
        }
        let under = crate::sites::under;
        let carried: Vec<&str> = crate::sites::carried(s).into_keys().collect();
        let domains = NB_DOMAINS.iter().map(|d| d.to_string()).chain(nb_suffix(h.nb_suffix_allowed.as_deref()));
        let domains: IndexSet<String> = domains.filter(|d| !carried.iter().any(|c| under(d, c))).collect();
        let inside = |n: &str| domains.iter().any(|d| under(n, d));
        let mut except: Vec<String> = carried.iter().filter(|c| inside(c)).map(|c| c.to_string()).collect();
        except.sort();
        let hosts = nb_hosts(h).into_iter().filter(|n| inside(n)).collect();
        NbNames { domains: domains.into_iter().collect(), except, hosts }
    }

    /// Whether NetBird answers `name`.
    pub fn answers(&self, name: &str) -> bool {
        let any = |l: &[String]| l.iter().any(|d| crate::sites::under(name, d));
        any(&self.domains) && !any(&self.except) && !self.hosts.iter().any(|h| h == name)
    }

    /// Whether NetBird answers `name` rather than the tailnet, whose domains are `ts`: the one with the domain further
    /// inside does, the tailnet for the same one.
    fn first(&self, name: &str, ts: &[String]) -> bool {
        let longest = |l: &[String]| l.iter().filter(|d| crate::sites::under(name, d)).map(String::len).max();
        self.answers(name) && longest(&self.domains) > longest(ts)
    }

    /// What matches them.
    fn rule(&self) -> Vec<Value> {
        let mut all = vec![json!({"domain_suffix": self.domains})];
        if !self.except.is_empty() {
            all.push(json!({"domain_suffix": self.except, "invert": true}));
        }
        if !self.hosts.is_empty() {
            all.push(json!({"domain": self.hosts, "invert": true}));
        }
        all
    }
}

/// Whether NetBird answers `name` itself rather than the tailnet or a rule ([`NbNames`]).
pub fn nb_first(s: &Setup, name: &str, reported: Option<&str>) -> bool {
    let tailnet = if s.home.tailscale { ts_domains(&s.home, reported) } else { vec![] };
    NbNames::new(s).first(name, &tailnet)
}

/// Whether a network's rule for `names` does nothing, as NetBird answers all of them itself. One that answers NetBird's own
/// server or the sign-in page open now still does.
pub fn nb_covers_group(s: &Setup, names: &str, reported: Option<&str>) -> bool {
    let mut hosts = nb_hosts(&s.home).into_iter().filter(|h| crate::sites::under(h, names)).peekable();
    nb_first(s, names, reported) && {
        let rules = hosts.peek().is_some().then(|| dns_rules::Rules::new(s, reported, &IndexSet::new()));
        let theirs = |h: &str| rules.as_ref().and_then(|r| r.answer(h)).is_some_and(|r| r.rule.names == names);
        !hosts.any(|h| theirs(&h))
    }
}

/// A domain NetBird may answer whole once the user says so; none for ts.net and an ending many websites share.
fn nb_suffix(raw: Option<&str>) -> Option<String> {
    let t = raw?.trim().to_lowercase();
    let t = t.trim_matches('.');
    (is_domain(t) && !crate::sites::under(t, "ts.net") && !crate::sites::shares(t)).then(|| t.to_string())
}

/// The domain `reported` by NetBird that needs the user's yes, given or not ([`Home::nb_suffix_allowed`]); none for
/// NetBird's own, one a yes can't open and the tailnet's (`tailnet` as reported now, or allowed before).
pub fn nb_suffix_ask(reported: Option<&str>, h: &Home, tailnet: Option<&str>) -> Option<String> {
    nb_suffix(reported).filter(|d| {
        !NB_DOMAINS.iter().any(|n| crate::sites::under(d, n))
            && ts_suffix(tailnet).as_ref() != Some(d)
            && h.ts_suffix_allowed.as_ref() != Some(d)
    })
}

/// The domains to show a switch for: the one allowed stays until taken back, even when the server reports another.
pub fn nb_switches(reported: Option<&str>, h: &Home, tailnet: Option<&str>) -> Vec<String> {
    let all = nb_suffix(h.nb_suffix_allowed.as_deref()).into_iter().chain(nb_suffix_ask(reported, h, tailnet));
    all.collect::<IndexSet<_>>().into_iter().collect()
}

fn sha(s: &str) -> String {
    Sha256::digest(s.as_bytes()).iter().map(|b| format!("{b:02x}")).collect()
}

/// Tunnel tag → the DNS server its probe user resolves with, read back from a compiled `config`; none if it can't be read.
pub fn probe_dns(config: &str) -> Option<IndexMap<String, String>> {
    let c: Value = serde_json::from_str(config).ok()?;
    c["route"]["rules"]
        .as_array()?
        .iter()
        .filter(|r| r["inbound"] == PROBE && r["action"] == "resolve")
        .map(|r| Some((r["auth_user"][0].as_str()?.to_string(), r["server"].as_str()?.to_string())))
        .collect()
}

/// Tunnel tags that carry TCP only, read back from a compiled `config`: health checks send no UDP through them. The
/// switch of a proxy that does is one of them.
pub fn tcp_only(config: &str) -> IndexSet<String> {
    let c: Value = serde_json::from_str(config).unwrap_or_default();
    let outbounds = || c["outbounds"].as_array().into_iter().flatten();
    let tag = |o: &Value| o["tag"].as_str().map(String::from);
    let tcp: IndexSet<String> = outbounds().filter(|o| o["network"] == "tcp").filter_map(tag).collect();
    let leads = |o: &&Value| {
        o["outbounds"].as_array().is_some_and(|m| m.iter().any(|t| t.as_str().is_some_and(|t| tcp.contains(t))))
    };
    outbounds().filter(leads).filter_map(tag).chain(tcp.iter().cloned()).collect()
}

/// Same key = same physical exit with the same credentials, whichever route asked for it.
pub(crate) fn link_key(l: &Link) -> String {
    match l {
        // Everything the engine's WireGuard device is built from, whichever provider or import it came through.
        Link::Wg { peer, .. } => wg_key(peer),
        // Same remotes but another protocol, CA or login is another tunnel: compare the whole profile.
        Link::Ovpn { profile: p, .. } => {
            ["ovpn".into(), sha(&p.config), p.username.clone(), sha(&p.password)].join("|")
        }
        // The plugin and its options (TLS, certificate, host) are part of the tunnel too.
        Link::Ss { profile: p, .. } => [
            "ss".into(),
            p.server.clone(),
            p.port.to_string(),
            p.method.clone(),
            sha(&p.password),
            p.plugin.clone().unwrap_or_default(),
            sha(p.plugin_opts.as_deref().unwrap_or("")),
        ]
        .join("|"),
        // One gateway with one login is one tunnel; a realm or certificate apart is another.
        Link::Forti { profile: p, .. } => [
            "forti".into(),
            p.gateway.to_lowercase(),
            p.username.clone(),
            sha(&p.password),
            p.realm.clone(),
            p.trusted_cert.join(","),
        ]
        .join("|"),
        // Each of the routes on one proxy says whether it may be used ([`crate::socks5`]): with another program, another.
        Link::Socks5 { profile: p, .. } => [
            "socks5".into(),
            p.port.to_string(),
            p.username.clone(),
            sha(&p.password),
            p.allow_udp.to_string(),
            p.program.clone().unwrap_or_default(),
        ]
        .join("|"),
        Link::Ts { .. } => "ts".into(),
        Link::Nb { .. } => "nb".into(),
    }
}

fn wg_identity(p: &WgPeer) -> String {
    [p.endpoint.to_lowercase(), p.public_key.clone(), sha(&p.private_key)].join("|")
}

/// `key` ([`link_key`]) with the route `r`'s tunnel goes through first: the same tunnel another way is another tunnel.
fn by_path(key: String, r: &Route) -> String {
    format!("{key}|via={}", r.via.as_deref().unwrap_or(""))
}

// Address order too: the engine sends from the last IPv4 address. Its disguise too: a disguised tunnel and a plain one to
// the same server are never one tunnel.
fn wg_key(p: &WgPeer) -> String {
    [
        "wg".into(),
        wg_identity(p),
        sha(p.preshared_key.as_deref().unwrap_or("")),
        p.address.join(","),
        p.mtu.min(MTU_MAX).to_string(),
        keepalive(p).to_string(),
        p.junk.to_string(),
        p.vmess.as_ref().map(|v| sha(&format!("{v:?}"))).unwrap_or_default(),
        p.ss.as_ref().map(|s| sha(&format!("{s:?}"))).unwrap_or_default(),
    ]
    .join("|")
}

fn keepalive(p: &WgPeer) -> i32 {
    p.keepalive.unwrap_or(25)
}

/// Routes whose WireGuard identity (client key on one server) is already taken, with other settings, by an earlier
/// route or the home tunnel: one identity can be one tunnel only, two would knock each other off. So is one that gets to
/// its server another way: through another route, or by its provider's own multi-hop.
pub fn clashes(s: &Setup, links: &IndexMap<String, Link>) -> IndexSet<String> {
    let mut seen: IndexMap<String, String> = s.home.wg.iter().map(|w| (wg_identity(w), "home".to_string())).collect();
    let mut out = IndexSet::new();
    let active: Vec<&Route> = s.active_routes().into_iter().filter(|r| !r.mesh_exit()).collect();
    for (n, r) in active.iter().enumerate() {
        let Some(link @ Link::Wg { peer, .. }) = links.get(&r.id) else { continue };
        let key = by_path(wg_key(peer), r);
        // A multi-hop tunnel goes to another address, but its server still sees one key twice.
        let twin = link.hop_entry().is_some()
            && active.iter().enumerate().any(|(m, o)| match links.get(&o.id) {
                Some(other @ Link::Wg { peer: p, .. }) => {
                    let same = (&p.public_key, &p.private_key) == (&peer.public_key, &peer.private_key);
                    m != n && same && p.endpoint != peer.endpoint && (other.hop_entry().is_none() || m < n)
                }
                _ => false,
            });
        let first = seen.entry(wg_identity(peer)).or_insert_with(|| key.clone()).clone();
        if twin || first != key {
            out.insert(r.id.clone());
        }
    }
    out
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::manual::parse_ovpn;
    use crate::model::{
        Filter, FortiProfile, Location, OWN, OvpnProfile, Prefs, Server, SsProfile, TailnetDns, TsDnsRoute,
        TsDnsServer, VERSION, Ways, own_dns, stable_id,
    };
    use crate::providers::nord;
    use crate::providers::nord_api::parse_servers;
    use crate::providers::{JUNK_OPT, PROTECT};
    use crate::wg_conf;

    pub(crate) const KEY: &str = "aGVsbG8taGVsbG8taGVsbG8taGVsbG8taGVsbG8tMTI=";
    pub(crate) const PUB: &str = "5p4RkybdRU5uaDi90eu4KZPTFif0lKCg4Qp6t1c4F30=";
    const FRITZ: &str = "
[Interface]
PrivateKey = aGVsbG8taGVsbG8taGVsbG8taGVsbG8taGVsbG8tMTI=
Address = 192.168.178.201/24, fd00::201/64
DNS = 192.168.178.1, fd00::1, fritz.box

[Peer]
PublicKey = 5p4RkybdRU5uaDi90eu4KZPTFif0lKCg4Qp6t1c4F30=
PresharedKey = 5p4RkybdRU5uaDi90eu4KZPTFif0lKCg4Qp6t1c4F30=
AllowedIPs = 192.168.178.0/24, 0.0.0.0/0, ::/0
Endpoint = abc.myfritz.net:51820
PersistentKeepalive = 25
";

    /// A router's own WireGuard tunnel, as its config gives it.
    pub(crate) fn home_peer() -> WgPeer {
        wg_conf::parse(FRITZ, "Home").unwrap()
    }

    fn fixture(name: &str) -> String {
        std::fs::read_to_string(format!("{}/tests/fixtures/compiler/{name}", env!("CARGO_MANIFEST_DIR"))).unwrap()
    }

    /// Keeps a compiled config, named by its content, for the engine's check (tests/engine_check.rs).
    pub(crate) fn keep(dir: &str, config: &str) {
        let d = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("target").join(dir);
        std::fs::create_dir_all(&d).unwrap();
        std::fs::write(d.join(format!("{}.json", &sha(config)[..16])), config).unwrap();
    }

    /// A NordVPN server whose address follows its name's hash (Java's String.hashCode; the names here are lower case).
    pub(crate) fn sv(n: &str) -> Server {
        let h = stable_id(n);
        Server {
            name: format!("{n} #1"),
            host: format!("{n}.nordvpn.com"),
            ip: format!("10.9.{}.{}", h & 0xff, h >> 8 & 0xff),
            public_key: PUB.into(),
            load: 10,
            ..Server::default()
        }
    }

    pub(crate) fn wg_link(server: Server, peer: WgPeer) -> Link {
        Link::Wg {
            server,
            peer,
            ports: vec![],
            entries: vec![],
            port_entry: Default::default(),
            ways: Default::default(),
        }
    }

    pub(crate) fn strs(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| s.to_string()).collect()
    }

    pub(crate) fn pairs(v: &[(&str, &str)]) -> IndexMap<String, String> {
        v.iter().map(|(k, x)| (k.to_string(), x.to_string())).collect()
    }

    pub(crate) fn opts(provider: &str, key: &str, value: &str) -> IndexMap<String, IndexMap<String, String>> {
        IndexMap::from([(provider.to_string(), pairs(&[(key, value)]))])
    }

    fn route(id: &str, loc: Location, hue: i32) -> Route {
        Route { hue, ..Route::new(id, loc) }
    }

    fn ts_route(id: &str, exit: &str, hue: i32) -> Route {
        Route { ts_exit: Some(exit.into()), hue, ..Route::new(id, Location::default()) }
    }

    fn nl() -> Route {
        Route::new("nl", Location::country("nord", 153, "NL", "Netherlands"))
    }

    /// Example setup: NL default, US for A, IT for B, X+Y direct, home over Tailscale.
    fn example() -> Setup {
        Setup {
            routes: vec![
                nl(),
                route("us", Location::country("nord", 228, "US", "United States"), 1),
                route("it", Location::country("nord", 106, "IT", "Italy"), 2),
            ],
            default_route: "nl".into(),
            apps: pairs(&[("com.a", "us"), ("com.b", "it"), ("com.x", DIRECT), ("com.y", DIRECT)]),
            home: Home { tailscale: true, subnets: strs(&["192.168.178.0/24"]), ..Home::default() },
            ..Setup::default()
        }
    }

    /// The example with `extra` routes and apps.
    fn plus(s: Setup, extra: Vec<Route>, apps: &[(&str, &str)]) -> Setup {
        let mut out = Setup { routes: [s.routes.clone(), extra].concat(), ..s };
        out.apps.extend(pairs(apps));
        out
    }

    fn with_route(s: &Setup, id: &str, f: impl Fn(Route) -> Route) -> Setup {
        Setup {
            routes: s.routes.iter().map(|r| if r.id == id { f(r.clone()) } else { r.clone() }).collect(),
            ..s.clone()
        }
    }

    fn links(s: &Setup) -> IndexMap<String, Link> {
        s.active_routes()
            .iter()
            .map(|r| {
                let l = match (&r.wg, &r.ts_exit, &r.forti, &r.socks5) {
                    (Some(w), ..) => wg_link(sv(&r.id), w.clone()),
                    (_, Some(_), ..) => Link::Ts { server: sv(&r.id) },
                    _ if r.nb_exit.is_some() => Link::Nb { server: sv(&r.id) },
                    (_, _, Some(f), _) => Link::Forti { server: sv(&r.id), profile: f.clone() },
                    (.., Some(p)) => Link::Socks5 { server: sv(&r.id), profile: p.clone() },
                    _ => wg_link(sv(&r.id), nord::peer(&sv(&r.id), KEY)),
                };
                (r.id.clone(), l)
            })
            .collect()
    }

    pub(crate) fn input(s: &Setup) -> Input {
        Input::new(s.clone(), links(s), "app.unbraid", false, "/tmp/ts", "/tmp/cache.db")
    }

    /// Compiles `i` and keeps the config for the engine's check.
    pub(crate) fn raw(i: &Input) -> String {
        let out = compile(i).unwrap();
        keep("compiled", &out);
        out
    }

    fn json(i: &Input) -> Value {
        serde_json::from_str(&raw(i)).unwrap()
    }

    fn compiled(s: &Setup) -> Value {
        json(&input(s))
    }

    /// `s` compiled with `ids` blocked: no tunnel for them.
    fn with_blocked(s: &Setup, lockdown: bool, ids: &[&str]) -> Value {
        let blocked: IndexSet<String> = ids.iter().map(|i| i.to_string()).collect();
        let mut l = links(s);
        l.retain(|k, _| !blocked.contains(k));
        json(&Input { links: l, lockdown, blocked, ..input(s) })
    }

    fn rules(c: &Value) -> &Vec<Value> {
        c["route"]["rules"].as_array().unwrap()
    }
    fn dns_rules(c: &Value) -> &Vec<Value> {
        c["dns"]["rules"].as_array().unwrap()
    }
    fn servers(c: &Value) -> &Vec<Value> {
        c["dns"]["servers"].as_array().unwrap()
    }
    fn dns_server<'a>(c: &'a Value, tag: &str) -> &'a Value {
        servers(c).iter().find(|s| s["tag"] == tag).unwrap()
    }
    fn endpoint_tags(c: &Value) -> Vec<String> {
        strings(&Value::Array(c["endpoints"].as_array().unwrap().iter().map(|e| e["tag"].clone()).collect()))
    }
    fn excluded(c: &Value) -> Value {
        c["inbounds"][0]["exclude_package"].clone()
    }
    pub(crate) fn strings(v: &Value) -> Vec<String> {
        v.as_array().map(|a| a.iter().map(|x| x.as_str().unwrap().to_string()).collect()).unwrap_or_default()
    }
    pub(crate) fn has(v: &Value, s: &str) -> bool {
        v.as_array().is_some_and(|a| a.contains(&json!(s)))
    }
    /// The one item that matches `f`.
    fn single(items: &[Value], f: impl Fn(&Value) -> bool) -> &Value {
        let m: Vec<&Value> = items.iter().filter(|v| f(v)).collect();
        assert_eq!(1, m.len(), "{m:?}");
        m[0]
    }

    /// Each new domain table hands out fake IPs from its block of the pool and refuses the others, before any exit is chosen.
    #[test]
    fn a_fake_ip_from_another_block_is_refused() {
        let ranges = fake_ranges();
        for h in 0..8 {
            let c = json(&Input { fake_block: h, ..input(&example()) });
            let own = &ranges[h as usize];
            assert_eq!(*own, single(servers(&c), |s| s["tag"] == "fake")["inet4_range"]);
            let rules = rules(&c);
            let others: Vec<&String> = ranges.iter().filter(|r| *r != own).collect();
            let refuse = rules.iter().position(|r| r["ip_cidr"] == json!(others)).unwrap();
            assert_eq!("reject", rules[refuse]["action"]);
            assert_eq!(true, rules[refuse]["no_drop"]); // refused every time, never silently dropped
            assert!(
                rules[..refuse]
                    .iter()
                    .all(|r| r["action"] == "hijack-dns" || r.get("inbound").is_some() && r["action"] == "reject")
            );
        }
    }

    /// New tables walk through all eight blocks; a reload keeps its block; older versions' halves start in the other half.
    #[test]
    fn fake_blocks_rotate_and_migrate() {
        assert_eq!(vec![1, 2, 3, 4, 5, 6, 7, 0], (0..8).map(|b| next_block(b, false)).collect::<Vec<_>>());
        assert_eq!(5, next_block(5, true));
        // Half 0 was 198.18.0.0/16 (blocks 0 to 3), half 1 was 198.19.0.0/16 (blocks 4 to 7).
        assert_eq!(4, next_block(block_after_half(Some(0)), false));
        assert_eq!(0, next_block(block_after_half(Some(1)), false));
        assert_eq!(4, next_block(block_after_half(None), false));
    }

    /// Eight equal blocks that tile 198.18.0.0/15 exactly.
    #[test]
    fn fake_blocks_tile_the_benchmark_range() {
        let starts: Vec<u64> = fake_ranges()
            .iter()
            .map(|r| {
                assert!(r.ends_with("/18"));
                r.trim_end_matches("/18").split('.').fold(0, |a, o| a << 8 | o.parse::<u64>().unwrap())
            })
            .collect();
        let base = (198 << 24) | (18 << 16);
        assert_eq!((0..8).map(|i| base + i * 16384).collect::<Vec<u64>>(), starts);
    }

    /// Health checks look their STUN servers up through each tunnel's own DNS server, read back from the config.
    #[test]
    fn each_tunnels_dns_server_is_known() {
        let raw = raw(&Input { probe: Some((40000, "pw".into())), ..input(&example()) });
        let dns = probe_dns(&raw).unwrap();
        for t in ["r-nl", "r-us", "r-it"] {
            assert_eq!(Some(&format!("dns-r-{}", &t[2..])), dns.get(t), "{t}");
        }
        let c: Value = serde_json::from_str(&raw).unwrap();
        for (t, d) in dns.iter().filter(|(t, _)| t.starts_with("r-")) {
            assert_eq!(t.as_str(), single(servers(&c), |s| s["tag"] == d.as_str())["detour"], "{t}");
        }
    }

    /// A new probe pair always changes the config (so every engine start gets one), the same pair never.
    #[test]
    fn the_probe_pair_is_part_of_the_config() {
        let with =
            |p: Option<(u16, &str)>| raw(&Input { probe: p.map(|(n, w)| (n, w.to_string())), ..input(&example()) });
        let a = with(Some((41001, "pw-one")));
        assert_eq!(a, with(Some((41001, "pw-one"))));
        assert_ne!(a, with(Some((41001, "pw-two"))));
        assert_ne!(a, with(Some((41002, "pw-one"))));
        let c: Value = serde_json::from_str(&a).unwrap();
        let probe = single(c["inbounds"].as_array().unwrap(), |i| i["tag"] == PROBE);
        assert_eq!("127.0.0.1", probe["listen"]);
        assert!(probe["users"].as_array().unwrap().iter().all(|u| u["password"] == "pw-one"));
        let none: Value = serde_json::from_str(&with(None)).unwrap();
        assert!(none["inbounds"].as_array().unwrap().iter().all(|i| i["tag"] != PROBE));
    }

    #[test]
    fn example_routes_each_app_to_its_exit() {
        let c = compiled(&example());
        assert_eq!(strs(&["r-nl", "r-us", "r-it", "home-ts"]), endpoint_tags(&c));
        assert_eq!("r-nl", c["route"]["final"]);
        let routed: IndexMap<String, Value> = rules(&c)
            .iter()
            .filter(|r| r.get("outbound").is_some() && r.get("package_name").is_some())
            .map(|r| (r["outbound"].as_str().unwrap().to_string(), r["package_name"].clone()))
            .collect();
        assert_eq!(
            IndexMap::from([("r-it".to_string(), json!(["com.b"])), ("r-us".to_string(), json!(["com.a"]))]),
            routed
        );
        assert_eq!(json!(["com.x", "com.y", "app.unbraid"]), excluded(&c));
    }

    #[test]
    fn home_beats_lan_and_app_rules() {
        let c = compiled(&example());
        let rules = rules(&c);
        let home = rules.iter().position(|r| r["outbound"] == "home-ts").unwrap();
        let lan = rules.iter().position(|r| r["outbound"] == "direct" && r.get("ip_cidr").is_some()).unwrap();
        let app = rules.iter().position(|r| r.get("package_name").is_some()).unwrap();
        assert!(home < lan && lan < app);
        assert!(has(&rules[home]["ip_cidr"], "192.168.178.0/24"));
    }

    /// unbraid's filter: over HTTPS by address and TLS name, through each route's tunnel; Direct scopes go straight to it.
    #[test]
    fn filter_scopes() {
        let quad9 = Filter { id: Some("quad9".into()), ..Filter::default() };
        let with = |f: Filter| Setup { prefs: Prefs { filter: f, ..Prefs::default() }, ..example() };
        // Chosen but on nothing: everything as before.
        let none = compiled(&with(quad9.clone()));
        assert_eq!("udp", dns_server(&none, "dns-r-nl")["type"]);
        assert!(servers(&none).iter().all(|s| s["tag"] != "dns-filter"));
        assert_eq!(json!(["com.x", "com.y", "app.unbraid"]), excluded(&none));
        // VPN routes: each route's resolver is the filter, through its own tunnel, by address with its TLS name.
        let routes = compiled(&with(Filter { routes: true, ..quad9.clone() }));
        let us = dns_server(&routes, "dns-r-us");
        assert_eq!("https", us["type"]);
        assert_eq!("9.9.9.9", us["server"]);
        assert_eq!("r-us", us["detour"]);
        assert_eq!("/dns-query", us["path"]);
        assert_eq!("dns.quad9.net", us["tls"]["server_name"]);
        assert!(us.get("domain_resolver").is_none());
        // Apps set to Direct pass through unbraid, out directly, their lookups to the filter (one app kept outside).
        for lockdown in [false, true] {
            let s = with(Filter {
                direct_apps: true,
                apps: IndexMap::from([("com.y".to_string(), false)]),
                ..quad9.clone()
            });
            let c = json(&Input { lockdown, ..input(&s) });
            let ctx = format!("lockdown={lockdown}");
            assert_eq!(
                if lockdown { json!(["app.unbraid"]) } else { json!(["com.y", "app.unbraid"]) },
                excluded(&c),
                "{ctx}"
            );
            assert!(dns_server(&c, "dns-filter").get("detour").is_none(), "{ctx}");
            let dns_rule = dns_rules(&c).iter().find(|r| r["package_name"] == json!(["com.x"])).unwrap();
            assert_eq!("dns-filter", dns_rule["server"], "{ctx}");
            let out = rules(&c)
                .iter()
                .find(|r| r.get("outbound").is_some() && r["package_name"] == json!(["com.x"]))
                .unwrap();
            assert_eq!("direct", out["outbound"], "{ctx}");
            // Kept outside: only under lockdown does it pass through, with the computer's DNS.
            assert_eq!(
                lockdown,
                rules(&c).iter().any(|r| r["package_name"] == json!(["com.y"]) && r["server"] == "local"),
                "{ctx}"
            );
        }
        // Direct default: apps following it ask the filter, straight out.
        let d = Setup {
            default_route: DIRECT.into(),
            apps: pairs(&[("com.a", "us")]),
            prefs: Prefs { filter: Filter { direct: true, ..quad9.clone() }, ..Prefs::default() },
            ..example()
        };
        assert_eq!("dns-filter", compiled(&d)["dns"]["final"]);
        assert_eq!(
            "local",
            compiled(&Setup { prefs: Prefs { filter: quad9, ..Prefs::default() }, ..d })["dns"]["final"]
        );
        // NextDNS needs a profile; an own server by name is looked up first, through the same tunnel.
        assert!(Filter { id: Some("nextdns".into()), ..Filter::default() }.servers().is_empty());
        assert_eq!(
            Some("/abc123".to_string()),
            Filter { id: Some("nextdns".into()), value: "abc123".into(), ..Filter::default() }.servers()[0].path
        );
        let own = compiled(&with(Filter {
            id: Some(OWN.into()),
            value: "tls://dns.example.org".into(),
            routes: true,
            ..Filter::default()
        }));
        assert_eq!("tls", dns_server(&own, "dns-r-nl")["type"]);
        assert_eq!("boot-r-nl", dns_server(&own, "dns-r-nl")["domain_resolver"]);
        let boots = servers(&own).iter().filter(|s| s["tag"].as_str().unwrap().starts_with("boot-")).count();
        assert_eq!(
            boots,
            servers(&own).iter().filter_map(|s| s["domain_resolver"].as_str()).collect::<HashSet<_>>().len()
        );
        assert_eq!(853, dns_server(&own, "dns-r-nl")["server_port"]);
        assert_eq!(NORD_TP, dns_server(&own, "boot-r-nl")["server"]);
        assert_eq!("r-nl", dns_server(&own, "boot-r-nl")["detour"]);
        for bad in [
            "http://x.org",
            "https://x.org:99999/q",
            "tls://x.org/path",
            "dns.example.org",
            "1.2.3",
            "https://a b",
            "https://x.org/q%",
            "https://x.org/q%GG",
        ] {
            assert_eq!(None, own_dns(bad), "{bad}");
        }
        assert_eq!(Some("/a%2Fb".to_string()), own_dns("https://x.org/a%2Fb").unwrap()[0].path);
        // An older custom DNS server becomes this filter on VPN routes, the same resolver as before.
        assert_eq!(
            Filter { id: Some(OWN.into()), value: "1.1.1.1".into(), routes: true, ..Filter::default() },
            Setup { prefs: Prefs { custom_dns: strs(&["1.1.1.1"]), ..Prefs::default() }, ..example() }
                .migrated()
                .prefs
                .filter
        );
    }

    #[test]
    fn lockdown_routes_direct_apps_instead_of_excluding() {
        let c = json(&Input { lockdown: true, ..input(&example()) });
        assert_eq!(json!(["app.unbraid"]), excluded(&c));
        assert!(rules(&c).iter().any(|r| r["outbound"] == "direct" && r.get("package_name").is_some()));
    }

    /// Home subnets are used as the system reads them (host bits cleared), so the LAN exclusion never cancels one; bad ones go.
    #[test]
    fn home_subnets_are_canonical() {
        assert_eq!(Some("192.168.0.0/16".to_string()), canonical("192.168.1.0/16"));
        assert_eq!(Some("10.0.0.0/8".to_string()), canonical("10.42.1.9/8"));
        assert_eq!(Some("10.1.2.3/32".to_string()), canonical("10.1.2.3"));
        for bad in ["10.0.0.1/33", "1.2.3", "1.2.3.4.5", "256.1.1.1/8", "a.b.c.d", "10.0.0.0/8/8", " ", "１.2.3.4"] {
            assert_eq!(None, canonical(bad), "{bad}");
        }
        let s = Setup {
            home: Home {
                tailscale: true,
                subnets: strs(&["192.168.1.0/16", "192.168.0.0/16", "10.0.0.1/33", "8.8.8.0/24"]),
                ..Home::default()
            },
            ..example()
        };
        let c = compiled(&s);
        let tun = &c["inbounds"][0];
        assert_eq!(json!(["0.0.0.0/0", "192.168.0.0/16"]), tun["route_address"]);
        assert!(!has(&tun["route_exclude_address"], "192.168.0.0/16"));
        assert_eq!(
            json!(["100.64.0.0/10", "192.168.0.0/16"]),
            rules(&c).iter().find(|r| r["outbound"] == "home-ts").unwrap()["ip_cidr"]
        );
        // A home WireGuard tunnel's ranges too, and its interface's own subnet when it lists no private ranges.
        let fritz = wg_conf::parse(FRITZ, "Home").unwrap();
        let wg = compiled(&Setup {
            home: Home {
                wg: Some(WgPeer { allowed_ips: strs(&["192.168.1.0/16", "10.0.0.1/33"]), ..fritz.clone() }),
                ..Home::default()
            },
            ..example()
        });
        assert_eq!(
            json!(["192.168.0.0/16"]),
            rules(&wg).iter().find(|r| r["outbound"] == "home-wg").unwrap()["ip_cidr"]
        );
        let wg_tun = &wg["inbounds"][0];
        assert!(has(&wg_tun["route_address"], "192.168.0.0/16"));
        assert!(!has(&wg_tun["route_exclude_address"], "192.168.0.0/16"));
        assert_eq!(
            strs(&["10.7.0.0/24"]),
            home_cidrs(&WgPeer {
                allowed_ips: strs(&["0.0.0.0/0"]),
                address: strs(&["10.7.0.5/24", "bad", "1.2.3.4/33"]),
                ..fritz.clone()
            })
        );
        assert_eq!(
            strs(&["192.168.1.0/24"]),
            home_cidrs(&WgPeer { allowed_ips: strs(&["010.0.0.0/8", "192.168.1.9/24"]), ..fritz })
        );
    }

    /// A Headscale host is an address only when it truly is one: a name that starts with a digit stays a name.
    #[test]
    fn control_host_address_or_name() {
        let login = |url: &str| -> Value {
            let s = plus(
                Setup { home: Home { ts_control_url: Some(url.into()), ..Home::default() }, ..example() },
                vec![ts_route("ts", "100.101.102.103", 4)],
                &[("com.n", "ts")],
            );
            let c = json(&Input { ts_login_pending: true, ..input(&s) });
            rules(&c)
                .iter()
                .find(|r| {
                    r["package_name"] == json!(["com.n"])
                        && r["outbound"] == "direct"
                        && (r.get("domain").is_some() || r.get("ip_cidr").is_some())
                })
                .unwrap()
                .clone()
        };
        assert_eq!(json!(["1hs.example.com"]), login("https://1hs.example.com")["domain"]);
        assert_eq!(json!(["10.1.2.3/32"]), login("https://10.1.2.3:8443")["ip_cidr"]);
        assert_eq!(json!(["010.1.2.3"]), login("https://010.1.2.3")["domain"]);
        assert_eq!(json!(["fd7a:115c::1/128"]), login("https://[fd7a:115c::1]")["ip_cidr"]);
    }

    /// The example with a home tunnel, Tailscale beside it, a website on a route, and what asks for home addresses by name:
    /// DNS rules and a filter of the user's own, whose server is `filter`.
    fn at_home(filter: &str, pause: bool, trusted: &[&str]) -> Setup {
        let rule = |names: &str, server: &str| DnsRule { names: names.into(), server: server.into(), via: "wg".into() };
        let filter = Filter { id: Some(OWN.into()), value: filter.into(), routes: true, ..Filter::default() };
        Setup {
            home: Home { wg: Some(home_peer()), pause_on_wifi: pause, trusted_wifi: strs(trusted), ..example().home },
            sites: pairs(&[("shop.example", "us")]),
            prefs: Prefs {
                dns_rules: vec![rule("lan", "192.168.178.1"), rule("corp.example", "9.9.9.9")],
                filter,
                ..Prefs::default()
            },
            ..example()
        }
    }

    /// Pause on trusted Wi-Fi puts one switch before the home tunnel, for everything that went there, and changes nothing
    /// else. The names of the networks are never in the config, so that naming one restarts nothing.
    #[test]
    fn the_pause_puts_a_switch_before_the_home_tunnel() {
        for filter in ["192.168.178.53", "9.9.9.9"] {
            let raw = |pause, trusted: &[&str]| raw(&input(&at_home(filter, pause, trusted)));
            let (off, on) = (raw(false, &[]), raw(true, &[]));
            assert_eq!(off, raw(false, &["My house", "Office"]));
            assert_eq!(on, raw(true, &["My house"]));
            assert!(!off.contains(HOME_SWITCH));
            let (off, mut on): (Value, Value) =
                (serde_json::from_str(&off).unwrap(), serde_json::from_str(&on).unwrap());
            assert_eq!(
                json!({
                    "type": "selector", "tag": "wg-home", "outbounds": ["home-wg", "lan-0"], "default": "home-wg",
                    "interrupt_exist_connections": true
                }),
                on["outbounds"].as_array_mut().unwrap().remove(1)
            );
            assert_eq!(
                json!({"type": "selector", "tag": "lan-0", "outbounds": ["direct"]}),
                on["outbounds"].as_array_mut().unwrap().remove(1)
            );
            // The one rule more: a name's home addresses go through the switch, its other ones into the tunnel.
            let more = json!({
                "type": "logical", "mode": "and",
                "rules": [{"domain_suffix": ["lan"]}, {"ip_cidr": ["192.168.178.0/24"]}], "outbound": "wg-home"
            });
            let rules = on["route"]["rules"].as_array_mut().unwrap();
            let at = rules.iter().position(|r| *r == more).unwrap_or_else(|| panic!("{rules:#?}"));
            assert_eq!("resolve", rules[at - 1]["action"]);
            assert_eq!("home-wg", rules[at + 1]["outbound"]);
            rules.remove(at);
            // Everywhere else the switch stands where the tunnel stood.
            let straight = rules.iter().filter(|r| r["outbound"] == "home-wg").count();
            assert_eq!(2, straight, "only what isn't at home: {rules:#?}"); // the two rules' other answers
            assert!(rules.iter().filter(|r| r["outbound"] == "wg-home").count() >= 5, "{rules:#?}");
            let asks = servers(&on).iter().filter(|d| d["detour"] == "wg-home").count();
            assert_eq!(if filter == "9.9.9.9" { 1 } else { 4 }, asks, "{:#?}", servers(&on));
            let own = single(servers(&on), |d| d["server"] == "9.9.9.9" && d["tag"].to_string().contains("rule"));
            assert_eq!("home-wg", own["detour"], "a server only the tunnel reaches");
            assert_eq!(off.to_string(), on.to_string().replace("\"wg-home\"", "\"home-wg\""));
        }
    }

    /// Tailscale's range is no Wi-Fi's: a home tunnel's networks in it stay in the tunnel on trusted Wi-Fi, for whatever
    /// asks for them, and only the others go through the switch.
    #[test]
    fn trusted_wifi_never_takes_tailscales_range() {
        let with = |allowed: &[&str], pause| {
            let mut s = at_home("100.80.0.53, 192.168.178.53", pause, &[]);
            s.home.tailscale = false;
            s.home.wg = Some(WgPeer { allowed_ips: strs(allowed), ..home_peer() });
            s.prefs.dns_rules[1].server = "100.80.0.1".into();
            raw(&input(&s))
        };
        let both = ["192.168.178.0/24", "100.80.0.0/16"];
        let c: Value = serde_json::from_str(&with(&both, true)).unwrap();
        let to = |out: &str| -> Vec<&Value> { rules(&c).iter().filter(|r| r["outbound"] == out).collect() };
        assert!(to(HOME_SWITCH).contains(&&json!({"ip_cidr": ["192.168.178.0/24"], "outbound": HOME_SWITCH})));
        assert!(to(HOME_WG).contains(&&json!({"ip_cidr": ["100.80.0.0/16"], "outbound": HOME_WG})));
        assert!(to(HOME_SWITCH).iter().all(|r| !r.to_string().contains("100.80")), "{:#?}", to(HOME_SWITCH));
        let way = |tag: &str| dns_server(&c, tag)["detour"].clone();
        assert_eq!([HOME_WG, HOME_SWITCH], ["1-dns-r-nl", "2-dns-r-nl"].map(way), "the filter's servers");
        let rule = |ip: &str| {
            single(servers(&c), |d| d["server"] == ip && d["tag"].as_str().unwrap().starts_with("dns-rule"))["detour"]
                .clone()
        };
        assert_eq!([HOME_SWITCH, HOME_WG], ["192.168.178.1", "100.80.0.1"].map(rule), "the rules' servers");
        // With nothing else at home there is nothing to pause.
        assert_eq!(with(&both[1..], false), with(&both[1..], true));
    }

    /// No home peer, no switch: Tailscale isn't paused.
    #[test]
    fn nothing_pauses_without_a_home_tunnel() {
        let of = |pause| {
            let home = Home { pause_on_wifi: pause, trusted_wifi: strs(&["My house"]), ..example().home };
            raw(&input(&Setup { home, ..example() }))
        };
        assert_eq!(of(false), of(true));
    }

    /// Connections a VPN server or tailnet peer opens are refused first; only the computer's apps get DNS answered.
    #[test]
    fn tunnels_never_open_connections_into_the_phone() {
        let home =
            Setup { home: Home { wg: Some(wg_conf::parse(FRITZ, "Home").unwrap()), ..example().home }, ..example() };
        let c = compiled(&home);
        let first = &rules(&c)[0];
        assert_eq!("reject", first["action"]);
        assert_eq!(
            endpoint_tags(&c).into_iter().collect::<HashSet<_>>(),
            strings(&first["inbound"]).into_iter().collect::<HashSet<_>>()
        );
        assert_eq!(
            HashSet::from(["inbound", "action"]),
            first.as_object().unwrap().keys().map(String::as_str).collect::<HashSet<_>>()
        ); // every protocol, TCP and UDP alike
        let hijacks: Vec<&Value> = rules(&c).iter().filter(|r| r["action"] == "hijack-dns").collect();
        assert_eq!(2, hijacks.len());
        hijacks.iter().for_each(|r| assert_eq!(json!(["tun"]), r["inbound"]));
        let empty = Setup { routes: vec![], default_route: DIRECT.into(), ..Setup::default() };
        assert!(
            rules(&json(&Input { links: IndexMap::new(), ..input(&empty) }))
                .iter()
                .all(|r| !(r["action"] == "reject" && r.get("inbound").is_some()))
        );
        // WireGuard, two OpenVPN routes sharing one endpoint and Shadowsocks, with the probe: every endpoint once, no outbound or probe.
        let ss = SsProfile {
            name: "s".into(),
            server: "h.example".into(),
            port: 8388,
            method: "aes-256-gcm".into(),
            password: "pw".into(),
            plugin: None,
            plugin_opts: None,
        };
        let mixed = plus(
            example(),
            vec![
                ovpn_route("o1", "u"),
                ovpn_route("o2", "u"),
                Route { ss: Some(ss.clone()), ..Route::new("s", Location::default()) },
            ],
            &[("com.o1", "o1"), ("com.o2", "o2"), ("com.s", "s")],
        );
        let mut l = links(&mixed);
        for id in ["o1", "o2"] {
            l.insert(
                id.into(),
                Link::Ovpn { server: sv(id), profile: mixed.route(Some(id)).unwrap().ovpn.clone().unwrap() },
            );
        }
        l.insert("s".into(), Link::Ss { server: sv("s"), profile: ss });
        let c = json(&Input { links: l, probe: Some((40000, "pw".into())), ..input(&mixed) });
        let refused = strings(&rules(&c)[0]["inbound"]);
        assert_eq!(endpoint_tags(&c), refused);
        assert_eq!(strs(&["r-nl", "r-us", "r-it", "r-o1", "home-ts"]), refused);
        // Each of the two routes on one endpoint has a user of its own there, so a test of both tells them apart.
        let probe = single(c["inbounds"].as_array().unwrap(), |i| i["tag"] == PROBE);
        let users: Vec<&str> =
            probe["users"].as_array().unwrap().iter().map(|u| u["username"].as_str().unwrap()).collect();
        for user in ["o1", "o2"].map(|id| crate::speed_test::route_user("r-o1", id)) {
            assert!(users.contains(&user.as_str()), "{user}: {users:?}");
            let way = single(rules(&c), |r| r["action"] != "resolve" && has(&r["auth_user"], &user));
            assert_eq!("r-o1", way["outbound"]);
        }
        assert!(!users.contains(&crate::speed_test::route_user("r-nl", "nl").as_str()), "alone on its tunnel");
    }

    /// A route without a tunnel refuses its apps' connections and lookups; the other routes keep running.
    #[test]
    fn a_blocked_route_refuses_its_apps_only() {
        for lockdown in [false, true] {
            let c = with_blocked(&example(), lockdown, &["us"]);
            assert_eq!(strs(&["r-nl", "r-it", "home-ts"]), endpoint_tags(&c));
            assert!(!c.to_string().contains("r-us"));
            assert_eq!("reject", single(rules(&c), |r| r["package_name"] == json!(["com.a"]))["action"]);
            assert_eq!("reject", single(dns_rules(&c), |r| r["package_name"] == json!(["com.a"]))["action"]);
            assert!(rules(&c).iter().any(|r| r["outbound"] == "r-it"));
            assert_eq!("r-nl", c["route"]["final"]);
        }
    }

    /// Only a Tailscale route that runs chooses the exit: a blocked one listed first, on another node, changes nothing, and
    /// none that runs leaves Tailscale without an exit, or off.
    #[test]
    fn a_blocked_tailscale_route_leaves_the_others_exit() {
        let two = plus(
            Setup { home: Home::default(), ..example() },
            vec![Route { via: Some("us".into()), ..ts_route("t1", "100.64.0.1", 3) }, ts_route("t2", "100.64.0.2", 4)],
            &[("com.t1", "t1"), ("com.t2", "t2")],
        );
        let c = with_blocked(&two, true, &["t1"]);
        let endpoint = |c: &Value| c["endpoints"].as_array().unwrap().iter().find(|e| e["tag"] == TS_TAG).cloned();
        assert_eq!("100.64.0.2", endpoint(&c).unwrap()["exit_node"]);
        assert_eq!("reject", single(rules(&c), |r| r["package_name"] == json!(["com.t1"]))["action"]);
        assert_eq!(None, endpoint(&with_blocked(&two, true, &["t1", "t2"])));
        let home = Setup { home: Home { tailscale: true, ..Home::default() }, ..two };
        assert!(endpoint(&with_blocked(&home, true, &["t1", "t2"])).unwrap().get("exit_node").is_none());
    }

    /// Tailscale has one exit node at a time: the default route's, else the first route's. A route on another one is
    /// refused, with everything on it, and the rest runs.
    #[test]
    fn a_second_exit_node_is_refused_alone() {
        let node = |c: &Value| endpoint(c, TS_TAG)["exit_node"].as_str().unwrap().to_string();
        let mut s = plus(
            example(),
            vec![ts_route("t1", "100.64.0.1", 3), ts_route("t2", "100.64.0.2", 4), ts_route("t3", "100.64.0.1", 5)],
            &[("com.t1", "t1"), ("com.t2", "t2"), ("com.t3", "t3")],
        );
        s.sites = pairs(&[("shop.example", "t2")]);
        let of = |c: &Value, app: &str| {
            let r = rules(c).iter().filter(|r| has(&r["package_name"], app) && r["action"] != "resolve");
            r.map(|r| r["outbound"].as_str().unwrap_or("reject").to_string()).collect::<Vec<_>>()
        };
        let c = compiled(&s);
        assert_eq!("100.64.0.1", node(&c));
        assert_eq!(
            vec!["home-ts", "reject", "home-ts", "r-us"],
            ["com.t1", "com.t2", "com.t3", "com.a"].map(|a| of(&c, a)).concat()
        );
        let shop = single(rules(&c), |r| has(&r["domain_suffix"], "shop.example"));
        assert_eq!("reject", shop["action"]);

        s.default_route = "t2".into();
        let c = compiled(&s);
        assert_eq!(("100.64.0.2".to_string(), &json!("home-ts")), (node(&c), &c["route"]["final"]));
        assert_eq!(vec!["reject"], of(&c, "com.t1"));
        assert_eq!(vec!["t1", "t3"], s.other_nodes().keys().collect::<Vec<_>>());
    }

    /// What runs when neither a new setup nor the one before it starts: apps on Direct keep working, with their filter;
    /// everything else, the home and local networks included, is refused, whatever the setup.
    #[test]
    fn offline_refuses_all_but_direct() {
        let refuse = json!({"action": "reject", "no_drop": true});
        let off = |s: Setup| {
            let probe = Some((40000, "pw".into()));
            json(&offline(Input { lockdown: true, probe, ts_login_pending: true, ..input(&s) }))
        };
        let c = off(example());
        assert_eq!(
            (json!([]), 1, 1),
            (c["endpoints"].clone(), c["outbounds"].as_array().unwrap().len(), c["inbounds"].as_array().unwrap().len())
        );
        let r = rules(&c);
        assert_eq!(Some(&refuse), r.last());
        let to: Vec<&Value> = r.iter().filter(|r| r.get("outbound").is_some()).collect();
        assert_eq!(vec![&json!({"package_name": ["com.x", "com.y"], "outbound": "direct"})], to);
        for app in ["com.a", "com.b"] {
            assert_eq!("reject", single(r, |r| r["package_name"] == json!([app]))["action"]);
            assert_eq!("reject", single(dns_rules(&c), |r| r["package_name"] == json!([app]))["action"]);
        }
        assert_eq!("reject", dns_rules(&c).last().unwrap()["action"]);
        // With Direct as the default, only the apps on a route are refused; what no app is known for may be one of theirs.
        let c = off(Setup { default_route: DIRECT.into(), ..example() });
        assert_eq!("direct", c["route"]["final"]);
        assert_eq!("reject", single(rules(&c), |r| r["package_name"] == json!(["com.a"]))["action"]);
        assert_eq!("reject", single(rules(&c), |r| r["package_name_regex"] == json!(["."]))["action"]);
        // A default that no longer exists is refused like the rest, instead of nothing starting.
        assert_eq!(Some(&refuse), rules(&off(Setup { default_route: "gone".into(), ..example() })).last());
    }

    /// Offline without stand-in addresses, lookups are refused but for names only the computer's own network knows and
    /// those a Direct app asks for itself. The system's resolver asks for every app, so what it asks may be for one on a
    /// route: refused, also with Direct as the default.
    #[test]
    fn offline_without_stand_ins() {
        for (default, asks) in [("nl", 1), (DIRECT, 0)] {
            let s = g_setup(vec![g_nl(), g_se()], default, &[("firefox", "nl"), ("steam", "se"), ("spotify", DIRECT)]);
            let i = Input::new(s, IndexMap::new(), "app.unbraid", true, "tailscale", "cache.db");
            let own = Some("/usr/lib/unbraid/bin/unbraid");
            let config = no_stand_ins(&crate::linux_pass::config(&raw(&offline(i)), g_apps, own, 1000));
            keep("compiled-linux", &config);
            assert!(!config.contains("fake"));
            let c: Value = serde_json::from_str(&config).unwrap();
            let answered: Vec<&Value> = dns_rules(&c).iter().filter(|r| r.get("server").is_some()).collect();
            assert_eq!(&json!({"preferred_by": ["local"], "server": "local"}), answered[0]);
            assert_eq!(asks, answered.len() - 1, "{default}");
            assert!(answered[1..].iter().all(|r| r.to_string().contains("spotify") && r["server"] == "local"));
            assert_eq!(Some(&json!({"action": "reject"})), dns_rules(&c).last());
        }
    }

    fn ss_plain() -> SsProfile {
        SsProfile {
            name: "s".into(),
            server: "h.example".into(),
            port: 8388,
            method: "aes-256-gcm".into(),
            password: "pw".into(),
            plugin: None,
            plugin_opts: None,
        }
    }

    /// Two Shadowsocks routes: "s", the default, on `p`, and "t", an app's, without a plugin.
    fn ss_compiled(p: &SsProfile, filter: Filter) -> Value {
        let ss = |id: &str, p: &SsProfile| Route { ss: Some(p.clone()), ..Route::new(id, Location::default()) };
        let t = SsProfile { server: "t.example".into(), ..ss_plain() };
        let s = Setup {
            routes: vec![ss("s", p), ss("t", &t)],
            default_route: "s".into(),
            apps: pairs(&[("com.t", "t")]),
            prefs: Prefs { lan: false, filter, ..Prefs::default() },
            ..Setup::default()
        };
        let links =
            [("s", p.clone()), ("t", t)].map(|(id, profile)| (id.to_string(), Link::Ss { server: sv(id), profile }));
        json(&Input { links: links.into_iter().collect(), ..input(&s) })
    }

    /// UDP to a website on a route that carries TCP only is refused at once, so the browser goes on without waiting: after
    /// the networks at home, which carry it, and right before the route.
    #[test]
    fn a_website_on_a_tcp_only_route_refuses_udp() {
        let of = |plugin: Option<&str>| {
            let p = SsProfile { plugin: plugin.map(String::from), ..ss_plain() };
            let s = Setup {
                routes: vec![Route { ss: Some(p.clone()), ..Route::new("s", Location::default()) }],
                default_route: DIRECT.into(),
                sites: pairs(&[("example.com", "s"), ("api.example.com", DIRECT)]),
                ..Setup::default()
            };
            let links = [("s".to_string(), Link::Ss { server: sv("s"), profile: p })].into();
            rules(&json(&Input { links, ..input(&s) })).clone()
        };
        let site = |r: &Value| r["domain_suffix"] == json!(["example.com"]);
        let with = of(Some("obfs-local"));
        let refuse = json!({"domain_suffix": ["example.com"], "network": "udp", "action": "reject", "no_drop": true});
        let at = with.iter().position(|r| *r == refuse).unwrap();
        assert_eq!("r-s", with[at + 1]["outbound"]);
        assert_eq!("direct", with[at - 1]["outbound"], "the local network's rule");
        assert_eq!(1, with.iter().filter(|r| site(r) && r["network"] == "udp").count());
        assert!(of(None).iter().all(|r| r["network"] != "udp" || r["port"] == 53));
    }

    /// A plugin carries TCP only, so lookups go over TCP through the route and no UDP is handed to the server past it.
    #[test]
    fn a_shadowsocks_route_with_a_plugin_resolves_over_tcp() {
        for (plugin, options) in
            [("obfs-local", "obfs=http;obfs-host=a.example"), ("v2ray-plugin", "tls;host=a.example")]
        {
            let p = SsProfile { plugin: Some(plugin.into()), plugin_opts: Some(options.into()), ..ss_plain() };
            let c = ss_compiled(&p, Filter::default());
            assert_eq!(
                &json!({"type": "tcp", "tag": "dns-r-s", "server": "9.9.9.9", "detour": "r-s"}),
                dns_server(&c, "dns-r-s")
            );
            let out = |tag: &str| single(c["outbounds"].as_array().unwrap(), |o| o["tag"] == tag).clone();
            assert_eq!((json!("tcp"), json!(plugin)), (out("r-s")["network"].clone(), out("r-s")["plugin"].clone()));
            // The route beside it, without a plugin, is as it always was.
            assert_eq!((None, "udp"), (out("r-t").get("network"), dns_server(&c, "dns-r-t")["type"].as_str().unwrap()));
            assert_eq!(IndexSet::from(["r-s".to_string()]), tcp_only(&c.to_string()));
            // A filter by address is asked over TCP too; one by name is looked up over TCP first.
            let own = |v: &str| Filter { id: Some(OWN.into()), value: v.into(), routes: true, ..Filter::default() };
            let c = ss_compiled(&p, own("1.1.1.1"));
            assert_eq!(
                ("tcp", "udp"),
                (
                    dns_server(&c, "dns-r-s")["type"].as_str().unwrap(),
                    dns_server(&c, "dns-r-t")["type"].as_str().unwrap()
                )
            );
            let c = ss_compiled(&p, own("tls://dns.example.org"));
            assert_eq!(
                ("tls", "tcp"),
                (
                    dns_server(&c, "dns-r-s")["type"].as_str().unwrap(),
                    dns_server(&c, "boot-r-s")["type"].as_str().unwrap()
                )
            );
        }
        assert!(tcp_only(&ss_compiled(&ss_plain(), Filter::default()).to_string()).is_empty());
    }

    /// A server of the tailnet outside it goes through the default route, over TCP when that carries nothing else.
    #[test]
    fn an_outside_server_on_a_tcp_only_default_is_asked_over_tcp() {
        for (plugin, want) in [(None, "udp"), (Some("obfs-local".to_string()), "tcp")] {
            let p = SsProfile { plugin, ..ss_plain() };
            let server = TsDnsServer { addr: "8.8.8.8".into(), tailnet: false };
            let routes = vec![TsDnsRoute { names: "corp.example".into(), servers: vec![server], applies: true }];
            let whose = |x: &str| x.to_string();
            let ts_dns = TailnetDns {
                control_url: whose("https://controlplane.tailscale.com"),
                tailnet: whose("example.com"),
                user: whose("1"),
                routes,
                confirmed: true,
            };
            let s = Setup {
                routes: vec![Route { ss: Some(p.clone()), ..Route::new("s", Location::default()) }],
                default_route: "s".into(),
                home: Home { tailscale: true, ts_dns: Some(ts_dns), ..Home::default() },
                prefs: Prefs { lan: false, ..Prefs::default() },
                ..Setup::default()
            };
            let links = [("s".to_string(), Link::Ss { server: sv("s"), profile: p })];
            let c = json(&Input { links: links.into_iter().collect(), ..input(&s) });
            let asked = servers(&c).iter().find(|x| x["server"] == "8.8.8.8").unwrap();
            assert_eq!((want, "r-s"), (asked["type"].as_str().unwrap(), asked["detour"].as_str().unwrap()));
        }
    }

    /// A blocked default refuses everything not sent elsewhere, after the home and LAN rules, and never resolves it locally.
    #[test]
    fn a_blocked_default_refuses_the_rest() {
        for lockdown in [false, true] {
            let c = with_blocked(&example(), lockdown, &["nl"]);
            let rules = rules(&c);
            assert_eq!(&json!({"action": "reject", "no_drop": true}), rules.last().unwrap());
            assert!(rules.iter().position(|r| r["outbound"] == "home-ts").is_none_or(|i| i < rules.len() - 1));
            assert!(rules.iter().any(|r| r["outbound"] == "r-us") && rules.iter().any(|r| r["outbound"] == "r-it"));
            assert_eq!(lockdown, rules.iter().any(|r| r["outbound"] == "direct" && r.get("package_name").is_some()));
            assert_eq!("reject", dns_rules(&c).last().unwrap()["action"]);
            assert!(!c.to_string().contains("r-nl"));
            assert_eq!("direct", c["route"]["final"]);
        }
    }

    /// A default route the setup no longer has is refused with its own message, never run as Direct or as another route.
    #[test]
    fn missing_default_refuses() {
        let gone = Setup { default_route: "gone".into(), ..example() };
        let no_route_left = Setup { apps: pairs(&[("com.x", DIRECT)]), home: Home::default(), ..gone.clone() };
        for s in [no_route_left, gone] {
            let e = compile(&input(&s)).unwrap_err();
            assert_eq!(MISSING_DEFAULT, e.to_string());
        }
        // Direct chosen as the default is a real choice and still runs.
        let direct = Setup { default_route: DIRECT.into(), home: Home::default(), ..example() };
        assert_eq!("direct", compiled(&direct)["route"]["final"]);
    }

    /// An app set to a route the setup no longer has is refused, connections and lookups, instead of following the default.
    #[test]
    fn app_on_missing_route_is_blocked() {
        for lockdown in [false, true] {
            for default in ["nl", DIRECT] {
                let s = Setup { default_route: default.into(), ..plus(example(), vec![], &[("com.g", "gone")]) };
                assert_eq!(["com.g"], s.apps_on_missing()[..]);
                let c = with_blocked(&s, lockdown, &[]);
                let mine = |r: &Value| r["package_name"] == json!(["com.g"]);
                assert_eq!(
                    &json!({"package_name": ["com.g"], "action": "reject", "no_drop": true}),
                    single(rules(&c), mine)
                );
                assert_eq!("reject", single(dns_rules(&c), mine)["action"]);
                assert!(!c.to_string().contains("r-gone"));
                assert!(!has(&excluded(&c), "com.g"));
                // The other apps keep their routes.
                assert!(rules(&c).iter().any(|r| r["outbound"] == "r-us"));
            }
        }
    }

    /// What an older version wrote after its only route was removed: the default fell to Direct, and the app set to
    /// Direct kept its entry. It still goes out directly, with its lookups at the filter only if that is asked for it.
    #[test]
    fn an_app_set_to_direct_keeps_its_choice_under_a_direct_default() {
        let s: Setup = serde_json::from_str(
            r#"{"routes":[],"defaultRoute":"direct","apps":{"org.example.bank":"direct"},
            "home":{"tailscale":true,"subnets":["192.168.1.0/24"]},"prefs":{"filter":{"id":"quad9","direct":true}},"version":1}"#,
        )
        .unwrap();
        let c = json(&Input { lockdown: true, ..input(&s) });
        let bank = |r: &&Value| r["package_name"] == json!(["org.example.bank"]);
        let mine: Vec<&Value> = rules(&c).iter().filter(bank).collect();
        assert_eq!((&json!("local"), &json!("direct")), (&mine[0]["server"], &mine[1]["outbound"]));
        assert_eq!("local", dns_rules(&c).iter().find(bank).unwrap()["server"]);
        assert_eq!("dns-filter", c["dns"]["final"]);
        // One that follows the Direct default has its lookups at the filter, and no rule of its own.
        let c = json(&Input { lockdown: true, ..input(&Setup { apps: IndexMap::new(), ..s }) });
        assert!(!c.to_string().contains("package_name"));
    }

    #[test]
    fn unused_routes_do_not_connect() {
        let c = compiled(&Setup { apps: pairs(&[("com.a", "us")]), ..example() });
        assert_eq!(strs(&["r-nl", "r-us", "home-ts"]), endpoint_tags(&c));
    }

    #[test]
    fn direct_default_tunnels_only_assigned_apps() {
        let c = compiled(&Setup { default_route: DIRECT.into(), home: Home::default(), ..example() });
        assert_eq!("direct", c["route"]["final"]);
        assert_eq!(strs(&["r-us", "r-it"]), endpoint_tags(&c));
    }

    #[test]
    fn nothing_active_is_all_direct() {
        let s = Setup { routes: vec![], default_route: DIRECT.into(), ..Setup::default() };
        assert!(json(&Input { links: IndexMap::new(), ..input(&s) })["endpoints"].as_array().unwrap().is_empty());
    }

    #[test]
    fn threat_protection_and_custom_dns() {
        let dns_of = |s: &Setup| dns_server(&compiled(s), "dns-r-nl")["server"].as_str().unwrap().to_string();
        assert_eq!(NORD_TP, dns_of(&example()));
        assert_eq!(NORD_DNS, dns_of(&Setup { opts: opts("nord", PROTECT, "off"), ..example() }));
        // A save from before the move keeps the user's choice, now on NordVPN's page.
        let old = Setup { prefs: Prefs { threat_protection: false, ..Prefs::default() }, ..example() }.migrated();
        assert_eq!(Some("off".to_string()), old.opt("nord", PROTECT));
        assert_eq!(NORD_DNS, dns_of(&old));
        assert_eq!(old, old.migrated());
        // A NordVPN route that kept another provider's blocking flag follows the NordVPN page, as it did; new setups aren't migrated.
        let kept = with_route(
            &Setup { prefs: Prefs { threat_protection: false, ..Prefs::default() }, ..example() },
            "nl",
            |r| Route { filter: Some(true), ..r },
        )
        .migrated();
        assert_eq!(NORD_DNS, dns_of(&kept));
        let fresh = with_route(&Setup { version: VERSION, ..example() }, "nl", |r| Route { filter: Some(false), ..r });
        assert_eq!(fresh, fresh.migrated());
        // One route can turn it off for itself.
        assert_eq!(NORD_DNS, dns_of(&with_route(&example(), "nl", |r| Route { filter: Some(false), ..r })));
        assert_eq!(
            "9.9.9.9",
            dns_of(
                &Setup { prefs: Prefs { custom_dns: strs(&["9.9.9.9"]), ..Prefs::default() }, ..example() }.migrated()
            )
        );
    }

    #[test]
    fn lan_bypasses_the_tunnel_but_home_subnets_stay_routed() {
        let c = compiled(&example());
        let tun = &c["inbounds"][0];
        assert!(has(&tun["route_exclude_address"], "192.168.0.0/16"));
        assert!(has(&tun["route_address"], "192.168.178.0/24"));
        assert!(
            compiled(&Setup { prefs: Prefs { lan: false, ..Prefs::default() }, ..example() })["inbounds"][0]
                .get("route_exclude_address")
                .is_none()
        );
    }

    #[test]
    fn lockdown_keeps_lan_inside_the_tunnel() {
        assert!(
            json(&Input { lockdown: true, ..input(&example()) })["inbounds"][0].get("route_exclude_address").is_none()
        );
    }

    /// With a Tailscale exit carrying traffic, its login must not ride that exit; otherwise those sites follow each app.
    #[test]
    fn tailscale_login_goes_direct_only_with_an_exit_node() {
        let login_rule = |r: &Value| r.get("domain_suffix").is_some_and(|d| d.to_string().contains("tailscale.com"));
        let direct = |s: &Setup, login: bool| {
            rules(&json(&Input { ts_login_pending: login, ..input(s) })).iter().find(|r| login_rule(r)).cloned()
        };
        assert_eq!(None, direct(&example(), true));
        let with_exit = plus(example(), vec![ts_route("ts", "100.101.102.103", 4)], &[("com.n", "ts")]);
        // Only while a sign-in waits: once signed in, tailscale.com follows the app's exit like any site.
        assert_eq!(None, direct(&with_exit, false));
        // A Headscale tailnet signs in on its own server: Tailscale's sites never skip the exit.
        assert_eq!(
            None,
            direct(
                &Setup {
                    home: Home { ts_control_url: Some("https://hs.example.org".into()), ..with_exit.home.clone() },
                    ..with_exit.clone()
                },
                true
            )
        );
        let d = direct(&with_exit, true).unwrap();
        assert_eq!("direct", d["outbound"]);
        // Only for the apps on that exit: a browser on another VPN keeps its own exit for tailscale.com.
        assert_eq!(r#"["com.n"]"#, d["package_name"].to_string());
        let c = json(&Input { ts_login_pending: true, ..input(&with_exit) });
        let rs = rules(&c);
        assert_eq!(1, rs.iter().filter(|r| login_rule(r)).count());
        // Ahead of that app's resolve through the exit, which can't answer before the exit node is signed in.
        assert!(
            rs.iter().position(|r| *r == d).unwrap()
                < rs.iter().position(|r| r["package_name"] == json!(["com.n"]) && r["action"] == "resolve").unwrap()
        );
    }

    /// The browser let out for a sign-in connects directly while that waits, if it goes through the exit: before its own
    /// lookup there, and after the rules a website or a blocked one has.
    #[test]
    fn a_browser_let_out_for_a_sign_in_goes_direct() {
        let compiled = |s: &Setup, login: bool| {
            json(&Input { ts_login_pending: login, ts_login_app: Some("com.b".into()), ..input(s) })
        };
        let out = |r: &Value| *r == json!({"package_name": ["com.b"], "outbound": "direct"});
        let count = |s: &Setup, login: bool| rules(&compiled(s, login)).iter().filter(|r| out(r)).count();
        let exit = |apps: &[(&str, &str)]| plus(example(), vec![ts_route("ts", "100.101.102.103", 4)], apps);
        let own = exit(&[("com.b", "ts"), ("com.n", "ts")]);
        let mut default = Setup { default_route: "ts".into(), ..exit(&[]) };
        default.apps.shift_remove("com.b");
        for s in [&own, &default] {
            assert_eq!((1, 0), (count(s, true), count(s, false)));
            let mut s = s.clone();
            s.sites = pairs(&[("a.com", "nl"), ("b.com", BLOCK)]);
            let c = compiled(&s, true);
            let rs = rules(&c);
            let at = rs.iter().position(out).unwrap();
            let site = |d: &str| rs.iter().rposition(|r| has(&r["domain_suffix"], d)).unwrap();
            assert!(site("a.com") < at && site("b.com") < at);
            let lookup = |r: &Value| r["action"] == "resolve" && r["server"] == dns_for_exit(&rs[at + 1..]);
            assert!(at < rs.iter().rposition(lookup).unwrap());
        }
        // One on another route keeps it, and so does one on an exit that is blocked.
        assert_eq!(0, count(&exit(&[("com.b", "nl"), ("com.n", "ts")]), true));
        assert_eq!(0, count(&exit(&[("com.n", "ts")]), true));
        let blocked = Input {
            ts_login_pending: true,
            ts_login_app: Some("com.b".into()),
            blocked: ["ts".to_string()].into(),
            ..input(&own)
        };
        assert!(!rules(&json(&blocked)).iter().any(out));
        assert_eq!(None, offline(blocked).ts_login_app);
    }

    /// The server of the first lookup in `rules`.
    fn dns_for_exit(rules: &[Value]) -> Value {
        rules.iter().find(|r| r["action"] == "resolve").unwrap()["server"].clone()
    }

    /// Tailscale listens on the same port after a reload, one other programs on this computer are unlikely to use.
    #[test]
    fn tailscale_keeps_its_port() {
        let s = plus(example(), vec![ts_route("ts", "100.101.102.103", 4)], &[("com.n", "ts")]);
        let port = || {
            let c = compiled(&s);
            let e = c["endpoints"].as_array().unwrap().iter().find(|e| e["type"] == "tailscale").cloned();
            e.unwrap()["listen_port"].as_u64().unwrap()
        };
        assert_eq!(port(), port());
        assert!((49_152..=65_535).contains(&port()));
    }

    /// Ping has no owner to route by: with Direct as the default it would leave a VPN app from the computer's address.
    #[test]
    fn ping_is_refused_when_it_would_bypass_an_apps_vpn() {
        let icmp = |s: &Setup| -> Vec<Value> {
            rules(&compiled(s)).iter().filter(|r| r["network"] == "icmp").cloned().collect()
        };
        assert!(icmp(&example()).is_empty());
        let direct_default = Setup { default_route: DIRECT.into(), ..example() };
        assert_eq!("reject", single(&icmp(&direct_default), |_| true)["action"]);
        // LAN and home rules come first, so pinging the router or a home box still works.
        let c = compiled(&direct_default);
        let rs = rules(&c);
        assert!(
            rs.iter().position(|r| r["network"] == "icmp").unwrap()
                > rs.iter().position(|r| r.get("ip_cidr").is_some()).unwrap()
        );
        assert!(icmp(&Setup { apps: pairs(&[("com.x", DIRECT)]), ..direct_default.clone() }).is_empty());
        // Let out on the user's own connection: nothing refuses a ping any more.
        let out = Setup { prefs: Prefs { direct_ping: true, ..direct_default.prefs.clone() }, ..direct_default };
        assert!(icmp(&out).is_empty());
    }

    /// A connection with no known app could be a VPN app's: refused when the default would send it elsewhere.
    #[test]
    fn unknown_owner_is_refused_when_an_app_uses_a_vpn() {
        let unknown = json!({"package_name_regex": ["."], "invert": true, "action": "reject"});
        let not_ping = json!({"type": "logical", "mode": "and", "action": "reject", "rules": [
            {"package_name_regex": ["."], "invert": true}, {"network": "icmp", "invert": true}]});
        let count = |c: &Value, rule: &Value| rules(c).iter().filter(|r| *r == rule).count();
        let direct_default = Setup { default_route: DIRECT.into(), ..example() };
        let c = compiled(&direct_default);
        assert_eq!((1, 0), (count(&c, &unknown), count(&c, &not_ping)));
        // After every app rule and the LAN and home rules, before the default's own lookup.
        let r = rules(&c);
        let at = r.iter().position(|r| *r == unknown).unwrap();
        assert!(at > r.iter().rposition(|r| r.get("package_name").is_some()).unwrap());
        assert!(at > r.iter().position(|r| has(&r["ip_cidr"], "192.168.0.0/16")).unwrap_or(0));
        assert_eq!(json!({"action": "resolve", "server": "local"}), r[at + 1]);
        // Lookups and the app's own tests come first and are left alone.
        assert!(r.iter().position(|r| r["action"] == "hijack-dns").unwrap() < at);
        assert!(!c["dns"].to_string().contains("package_name_regex"));
        // With ping let out on the user's own connection, only a ping isn't refused here.
        let ping = Prefs { direct_ping: true, ..direct_default.prefs.clone() };
        let c = compiled(&Setup { prefs: ping, ..direct_default.clone() });
        assert_eq!((0, 1), (count(&c, &unknown), count(&c, &not_ping)));
        // A VPN as the default carries pings, but not what may belong to an app on another one.
        let c = compiled(&example());
        assert_eq!((0, 1), (count(&c, &unknown), count(&c, &not_ping)));
        // An app on a route that is blocked or missing still counts (its apps are refused).
        assert_eq!(1, count(&with_blocked(&direct_default, false, &["us"]), &unknown));
        let with = |s: &Setup, apps: &[(&str, &str)]| Setup { apps: pairs(apps), ..s.clone() };
        assert_eq!(1, count(&compiled(&with(&direct_default, &[("com.a", "gone"), ("com.x", DIRECT)])), &unknown));
        // No app on a VPN of its own: nothing to protect.
        for lockdown in [false, true] {
            for s in [&direct_default, &example()] {
                for apps in [&[("com.x", DIRECT)][..], &[]] {
                    let c = with_blocked(&with(s, apps), lockdown, &[]);
                    assert!(!c.to_string().contains("package_name_regex"));
                }
            }
        }
    }

    /// Over plain HTTP the Headscale key exchange could be faked, and Tailscale adds its own paths to the address, so
    /// one that can't take them is refused with what to change, not used.
    #[test]
    fn invalid_headscale_control_fails_with_an_editable_settings_error() {
        for url in [
            "http://hs.example.com",
            "https://hs.example.com/Team|East",
            "https://hs.example.com:",
            "https://hs.example.com:65536",
            "https://hs.example.com/team?region=east",
            "https://hs.example.com/team#id",
        ] {
            let s = headscale(url);
            let refused = compile(&Input { ts_login_pending: true, ..input(&s) });
            assert!(matches!(&refused, Err(Error::Invalid(e)) if e == ts_login::CONTROL_ERROR), "{url}");
            // Tailscale off: an address it can't use never stops the routes.
            compiled(&Setup { home: Home { tailscale: false, ..s.home }, ..example() });
        }
    }

    #[test]
    fn headscale_control_keeps_the_prefix_and_port() {
        let url = "https://hs.example.com:8443/Team%20East/";
        assert_eq!(url, ts_endpoint(&headscale(url))["control_url"]);
    }

    #[test]
    fn official_headscale_classification_ignores_the_root_dot() {
        let official = |url: &str| official_ts(&headscale(url).home);
        assert!(official("https://CONTROLPLANE.Tailscale.COM."));
        assert!(!official("https://tailscale.com.example.net."));
    }

    #[test]
    fn a_computer_joins_the_tailnet_under_its_own_name() {
        for (hostname, name) in [
            ("ares\n", "ares"),
            ("Anas-Laptop", "anas-laptop"),
            ("nas.home.example", "nas"),
            ("my_pc 2", "my-pc-2"),
            ("-caf\u{e9}-", "caf"),
            ("", "unbraid"),
            ("(none)", "unbraid"),
            ("localhost.localdomain", "unbraid"),
        ] {
            assert_eq!(name, ts_host(hostname), "{hostname:?}");
        }
        assert_eq!(63, ts_host(&"a".repeat(64)).len());
        let c = compiled(&plus(example(), vec![ts_route("ts", "100.101.102.103", 4)], &[("com.n", "ts")]));
        assert_eq!(*TS_HOST, single(c["endpoints"].as_array().unwrap(), |e| e["type"] == "tailscale")["hostname"]);
    }

    /// Receiving files switched off is in the endpoint itself. A setup without the switch, as 2.8.2 wrote it, receives,
    /// and its config is the one it always was.
    #[test]
    fn files_are_refused_by_the_config_once_switched_off() {
        let old = r#"{"defaultRoute":"nl","home":{"tailscale":true}}"#;
        let home = serde_json::from_str::<Setup>(old).unwrap().home;
        assert_eq!(Home { tailscale: true, ..Home::default() }, home);
        let ts = |home: Home| {
            let c = compiled(&Setup { home, ..example() });
            let all = c["endpoints"].as_array().unwrap();
            all.iter().find(|e| e["type"] == "tailscale").unwrap()["taildrop_receive"].clone()
        };
        assert_eq!(Value::Null, ts(home.clone()));
        let off = Home { ts_receive_off: true, ..home };
        assert_eq!(off, serde_json::from_value(serde_json::to_value(&off).unwrap()).unwrap());
        assert_eq!(json!(false), ts(off));
    }

    /// Letting the tailnet's devices in adds this computer's address there, packets that fit the tailnet and the endpoint's
    /// word for it, and nothing else; without it, an IPv4 address or Reach your tailnet, the config is the same as ever.
    #[test]
    fn devices_let_in_change_three_things() {
        let node = |ips: &[&str]| Some(Node { id: "n1".into(), user: 1, ips: strs(ips) });
        let s = Setup { home: Home { tailscale: true, ..example().home }, ..example() };
        let with = |s: &Setup, inbound: Option<Node>| raw(&Input { inbound, ..input(s) });
        let both = ["fd7a:115c:a1e0::5", "100.64.0.5"];
        let plain = with(&s, None);
        assert_eq!(plain, with(&s, node(&both[..1])));
        let exit_only = Setup { home: Home { tailscale: false, ..s.home.clone() }, ..s.clone() };
        assert_eq!(with(&exit_only, None), with(&exit_only, node(&both)));

        let mut open: Value = serde_json::from_str(&with(&s, node(&both))).unwrap();
        let tun = open["inbounds"].as_array_mut().unwrap().iter_mut().find(|i| i["type"] == "tun").unwrap();
        assert_eq!(
            (json!(["172.19.0.1/30", "100.64.0.5/32"]), json!(1280)),
            (tun["address"].take(), tun["mtu"].take())
        );
        (tun["address"], tun["mtu"]) = (json!(["172.19.0.1/30"]), json!(9000));
        let ts = open["endpoints"].as_array_mut().unwrap().iter_mut().find(|e| e["type"] == "tailscale").unwrap();
        assert_eq!(Some(json!(true)), ts.as_object_mut().unwrap().remove("inbound"));
        assert_eq!(serde_json::from_str::<Value>(&plain).unwrap(), open);
    }

    /// The engine signs in with the saved key; once unbraid erases it, the next config has none.
    #[test]
    fn tailscale_key_is_in_the_config_only_while_saved() {
        for key in [Some("tskey-test"), None] {
            let home = Home { tailscale: true, ts_auth_key: key.map(str::to_string), ..example().home };
            assert_eq!(key, ts_endpoint(&Setup { home, ..example() }).get("auth_key").and_then(Value::as_str));
        }
    }

    fn headscale(url: &str) -> Setup {
        let home = Home { tailscale: true, ts_control_url: Some(url.into()), ..example().home };
        Setup { home, ..example() }
    }

    fn ts_endpoint(s: &Setup) -> Value {
        single(compiled(s)["endpoints"].as_array().unwrap(), |e| e["type"] == "tailscale").clone()
    }

    /// Apps test "online?" with a TCP connect to 8.8.8.8:53; a hijacked TCP flow never completes, so only UDP is hijacked.
    #[test]
    fn only_udp_dns_is_hijacked_so_tcp_port_53_connects() {
        let c = compiled(&example());
        let by_port: Vec<&Value> = rules(&c).iter().filter(|r| r["port"] == 53).collect();
        assert_eq!(1, by_port.len());
        assert_eq!("udp", by_port[0]["network"]);
        assert_eq!("hijack-dns", by_port[0]["action"]);
    }

    /// A route asking for its provider's blocking resolver uses it; a custom DNS still wins.
    #[test]
    fn provider_blocking_dns_per_route() {
        let dns = |s: &Setup, id: &str| {
            dns_server(&compiled(s), &format!("dns-r-{id}"))["server"].as_str().unwrap().to_string()
        };
        let ex = example();
        let r = ex.routes.iter().find(|r| r.id != ex.default_route).unwrap().id.clone();
        // Each provider's blocking resolver while on for the route or its provider page; a custom DNS server replaces it (the choice is kept for later).
        for (provider, blocking) in [("mullvad", "100.64.0.7"), ("pia", "10.0.0.244"), ("ivpn", "10.0.254.2")] {
            let moved =
                with_route(&ex, &r, |x| Route { loc: Location { provider: provider.into(), ..x.loc.clone() }, ..x });
            let on = with_route(&moved, &r, |x| Route { filter: Some(true), ..x });
            assert_eq!(blocking, dns(&on, &r), "{provider}");
            assert_eq!(
                blocking,
                dns(&Setup { opts: opts(provider, PROTECT, "on"), ..moved.clone() }, &r),
                "{provider}"
            );
            assert_ne!(blocking, dns(&moved, &r), "{provider}");
            let own = Filter { id: Some(OWN.into()), value: "1.1.1.1".into(), routes: true, ..Filter::default() };
            assert_eq!(
                "1.1.1.1",
                dns(&Setup { prefs: Prefs { filter: own, ..on.prefs.clone() }, ..on.clone() }, &r),
                "{provider}"
            );
            assert_eq!(Some(true), on.route(Some(&r)).unwrap().filter, "{provider}");
        }
    }

    #[test]
    fn lan_off_removes_direct_lan_rule() {
        assert!(
            !rules(&compiled(&Setup { prefs: Prefs { lan: false, ..Prefs::default() }, ..example() }))
                .iter()
                .any(|r| r["outbound"] == "direct" && r.get("ip_cidr").is_some())
        );
    }

    #[test]
    fn custom_wire_guard_route() {
        let peer = wg_conf::parse(FRITZ, "Home box").unwrap();
        let s = plus(
            example(),
            vec![Route { wg: Some(peer), hue: 3, ..Route::new("w1", Location::default()) }],
            &[("com.c", "w1")],
        );
        let c = compiled(&s);
        let ep = c["endpoints"].as_array().unwrap().iter().find(|e| e["tag"] == "r-w1").unwrap();
        assert_eq!("abc.myfritz.net", ep["peers"][0]["address"]);
        assert_eq!(51820, ep["peers"][0]["port"]);
    }

    #[test]
    fn tailscale_exit_route_rides_the_tailscale_endpoint() {
        let s = plus(Setup { home: Home::default(), ..example() }, vec![ts_route("ts", "nas", 4)], &[("com.n", "ts")]);
        let c = compiled(&s);
        assert_eq!("nas", single(c["endpoints"].as_array().unwrap(), |e| e["type"] == "tailscale")["exit_node"]);
        assert!(rules(&c).iter().any(|r| r["outbound"] == "home-ts" && has(&r["package_name"], "com.n")));
        assert!(!endpoint_tags(&c).contains(&"r-ts".to_string()));
    }

    /// Keeping an exit alive must not grant every app the separately controlled home access.
    #[test]
    fn tailnet_access_toggle_is_independent_of_an_active_exit() {
        let subnets = strs(&["192.168.0.0/16", "10.42.0.0/16"]);
        for home_access in [false, true] {
            for default in [DIRECT, "nl", "ts"] {
                for lan in [false, true] {
                    for lockdown in [false, true] {
                        let base = Setup {
                            home: Home { tailscale: home_access, subnets: subnets.clone(), ..Home::default() },
                            default_route: default.into(),
                            prefs: Prefs { lan, ..example().prefs },
                            ..example()
                        };
                        let s = plus(base, vec![ts_route("ts", "100.101.102.103", 4)], &[("com.n", "ts")]);
                        let c = json(&Input { lockdown, ts_suffix: Some("tail1234.ts.net".into()), ..input(&s) });
                        let ctx = format!("home={home_access} default={default} lan={lan} lockdown={lockdown}");
                        let home_rules: Vec<&Value> = rules(&c)
                            .iter()
                            .filter(|r| r["outbound"] == "home-ts" && r.get("ip_cidr").is_some())
                            .collect();
                        assert_eq!(home_access, !home_rules.is_empty(), "{ctx}");
                        let all = [strs(&["100.64.0.0/10"]), subnets.clone()].concat();
                        home_rules.iter().for_each(|r| assert_eq!(json!(all), r["ip_cidr"], "{ctx}"));
                        let tailnet_dns: Vec<&Value> =
                            dns_rules(&c).iter().filter(|r| r["server"] == "dns-tailnet").collect();
                        assert_eq!(home_access, !tailnet_dns.is_empty(), "{ctx}");
                        if home_access {
                            assert_eq!(
                                json!(["ts.net", "tail1234.ts.net"]),
                                single(&tailnet_dns.into_iter().cloned().collect::<Vec<_>>(), |_| true)["domain_suffix"]
                            );
                        }
                        assert_eq!(home_access, servers(&c).iter().any(|s| s["tag"] == "dns-tailnet"), "{ctx}");
                        let tun = &c["inbounds"][0];
                        if lan && !lockdown {
                            let routed =
                                [strs(&["0.0.0.0/0"]), if home_access { subnets.clone() } else { vec![] }].concat();
                            assert_eq!(json!(routed), tun["route_address"], "{ctx}");
                            assert_eq!(!home_access, has(&tun["route_exclude_address"], "192.168.0.0/16"), "{ctx}");
                        }
                        assert_eq!(
                            "100.101.102.103",
                            single(c["endpoints"].as_array().unwrap(), |e| e["type"] == "tailscale")["exit_node"],
                            "{ctx}"
                        );
                        assert_eq!("home-ts", dns_server(&c, "dns-r-ts")["detour"], "{ctx}");
                        let want = match default {
                            DIRECT => "direct",
                            "ts" => "home-ts",
                            _ => "r-nl",
                        };
                        assert_eq!(want, c["route"]["final"], "{ctx}");
                        if default != "ts" {
                            assert!(
                                rules(&c)
                                    .iter()
                                    .any(|r| r["outbound"] == "home-ts" && has(&r["package_name"], "com.n")),
                                "{ctx}"
                            );
                        }
                        assert!(
                            rules(&c).iter().any(|r| r["outbound"] == "r-us" && has(&r["package_name"], "com.a")),
                            "{ctx}"
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn disabling_tailnet_access_preserves_the_separate_home_wire_guard_tunnel() {
        let base = Setup {
            home: Home {
                subnets: strs(&["10.42.0.0/16"]),
                wg: Some(wg_conf::parse(FRITZ, "Home").unwrap()),
                ..Home::default()
            },
            ..example()
        };
        let c = compiled(&plus(base, vec![ts_route("ts", "100.101.102.103", 4)], &[("com.n", "ts")]));
        assert!(rules(&c).iter().any(|r| r["outbound"] == "home-wg" && has(&r["ip_cidr"], "192.168.178.0/24")));
        assert_eq!(json!(["0.0.0.0/0", "192.168.178.0/24"]), c["inbounds"][0]["route_address"]);
    }

    #[test]
    fn nord_open_vpn_keeps_nord_dns_while_other_open_vpn_uses_pushed_dns() {
        let p = parse_ovpn(&fixture("nord-double.udp.ovpn"), "dv", "u", "p").unwrap();
        let japan = Location {
            provider: "expressvpn".into(),
            country_code: Some("JP".into()),
            country: Some("Japan".into()),
            ..Location::default()
        };
        let s = Setup {
            home: Home::default(),
            routes: vec![nl(), Route::new("ex", japan)],
            apps: pairs(&[("com.e", "ex")]),
            ..example()
        };
        let l = IndexMap::from([
            ("nl".to_string(), Link::Ovpn { server: sv("nl"), profile: p.clone() }),
            (
                "ex".to_string(),
                Link::Ovpn { server: sv("exx"), profile: OvpnProfile { username: "other".into(), ..p } },
            ),
        ]);
        let c = json(&Input { links: l, ..input(&s) });
        assert_eq!("udp", dns_server(&c, "dns-r-nl")["type"]);
        assert_eq!("openvpn", dns_server(&c, "dns-ovpn-r-ex")["type"]);
    }

    /// A NordVPN OpenVPN route (Nord's DNS) and an import of the same profile share a tunnel, in either order.
    #[test]
    fn nord_and_import_sharing_one_open_vpn_tunnel_keep_pushed_dns() {
        let p = parse_ovpn(&fixture("nord-double.udp.ovpn"), "dv", "u", "p").unwrap();
        let imp = Route { ovpn: Some(p.clone()), hue: 1, ..Route::new("im", Location::default()) };
        for order in [vec![nl(), imp.clone()], vec![imp.clone(), nl()]] {
            for custom in [None, Some("1.1.1.1")] {
                let filter = custom.map_or_else(Filter::default, |c| Filter {
                    id: Some(OWN.into()),
                    value: c.into(),
                    routes: true,
                    ..Filter::default()
                });
                let s = Setup {
                    default_route: order[0].id.clone(),
                    apps: pairs(&[("com.x", &order[1].id)]),
                    prefs: Prefs { filter, ..Prefs::default() },
                    routes: order.clone(),
                    ..Setup::default()
                };
                let l = IndexMap::from([
                    ("nl".to_string(), Link::Ovpn { server: sv("nl"), profile: p.clone() }),
                    ("im".to_string(), Link::Ovpn { server: sv("im"), profile: p.clone() }),
                ]);
                let c = json(&Input { links: l, probe: Some((40000, "pw".into())), ..input(&s) });
                let ctx = format!("order={:?} custom={custom:?}", order.iter().map(|r| &r.id).collect::<Vec<_>>());
                let ep = single(c["endpoints"].as_array().unwrap(), |_| true);
                let ovpn: Vec<&Value> = servers(&c).iter().filter(|s| s["type"] == "openvpn").collect();
                if custom.is_none() {
                    // The import uses the pushed DNS: one server for the tunnel, which keeps it whichever route owns the tunnel.
                    assert_eq!(vec![&ep["tag"]], ovpn.iter().map(|s| &s["endpoint"]).collect::<Vec<_>>(), "{ctx}");
                    assert!(ep.get("route_no_pull").is_none(), "{ctx}");
                } else {
                    assert!(ovpn.is_empty(), "{ctx}");
                    assert_eq!(true, ep["route_no_pull"], "{ctx}");
                }
                // Nord's route keeps Nord's resolver through the tunnel either way.
                assert_eq!(
                    if custom.is_none() { NORD_TP } else { "1.1.1.1" },
                    dns_server(&c, "dns-r-nl")["server"],
                    "{ctx}"
                );
                let tags: HashSet<&str> = servers(&c).iter().map(|s| s["tag"].as_str().unwrap()).collect();
                assert!(
                    dns_rules(&c)
                        .iter()
                        .chain(rules(&c))
                        .filter_map(|r| r["server"].as_str())
                        .all(|u| tags.contains(u)),
                    "{ctx}"
                );
            }
        }
    }

    #[test]
    fn home_tunnel_never_catches_all() {
        let full = wg_conf::parse(&FRITZ.replace("192.168.178.0/24, ", ""), "Home").unwrap(); // AllowedIPs = 0.0.0.0/0 only
        assert_eq!(strs(&["192.168.178.0/24"]), home_cidrs(&full));
        let c = compiled(&Setup { home: Home { wg: Some(full), ..Home::default() }, ..example() });
        for r in rules(&c).iter().filter(|r| r["outbound"] == "home-wg") {
            assert!(!strings(&r["ip_cidr"]).iter().any(|x| x.ends_with("/0")));
        }
    }

    #[test]
    fn home_tunnel_ignores_public_ranges() {
        let evil = wg_conf::parse(
            &FRITZ.replace("192.168.178.0/24, 0.0.0.0/0, ::/0", "0.0.0.0/1, 128.0.0.0/1, 10.9.0.0/16"),
            "Home",
        )
        .unwrap();
        assert_eq!(strs(&["10.9.0.0/16"]), home_cidrs(&evil));
        assert!(is_private("192.168.178.0/24") && is_private("100.100.1.0/24"));
        assert!(!(is_private("0.0.0.0/1") || is_private("8.8.8.0/24") || is_private("10.0.0.0/7")));
    }

    #[test]
    fn public_box_tld_is_not_local() {
        assert!(!dns_rules(&compiled(&example())).iter().any(|r| has(&r["domain_suffix"], "box")));
    }

    #[test]
    fn wg_conf_with_two_peers_is_rejected() {
        let two = format!("{FRITZ}\n[Peer]\nPublicKey = {PUB}\nEndpoint = x:1\nAllowedIPs = 10.0.0.0/8\n");
        assert!(matches!(wg_conf::parse(&two, "x"), Err(Error::Invalid(_))));
    }

    #[test]
    fn wg_conf_with_bad_key_is_rejected() {
        assert!(matches!(
            wg_conf::parse(&FRITZ.replace(&format!("PrivateKey = {KEY}"), "PrivateKey = nope"), "x"),
            Err(Error::Invalid(_))
        ));
    }

    #[test]
    fn wg_conf_without_ipv4_allowed_ips_is_rejected() {
        assert!(matches!(
            wg_conf::parse(&FRITZ.replace("AllowedIPs = 192.168.178.0/24, 0.0.0.0/0, ::/0", "AllowedIPs = ::/0"), "x"),
            Err(Error::Invalid(_))
        ));
    }

    #[test]
    fn non_address_dns_follows_the_apps_exit() {
        let c = compiled(&Setup { default_route: DIRECT.into(), ..example() });
        assert_eq!("dns-r-us", dns_rules(&c).iter().find(|r| r["package_name"] == json!(["com.a"])).unwrap()["server"]);
    }

    #[test]
    fn home_and_lan_rules_follow_every_resolve() {
        let c = compiled(&example());
        let rs = rules(&c);
        for (i, _) in rs.iter().enumerate().filter(|(_, r)| r["action"] == "resolve") {
            assert_eq!("home-ts", rs[i + 1]["outbound"]);
        }
    }

    #[test]
    fn wg_conf_parses_fritz_export() {
        let p = wg_conf::parse(FRITZ, "Home").unwrap();
        assert_eq!(strs(&["192.168.178.201/24"]), p.address);
        assert_eq!(strs(&["192.168.178.0/24", "0.0.0.0/0"]), p.allowed_ips);
        assert_eq!(strs(&["192.168.178.1"]), p.dns);
        assert_eq!("abc.myfritz.net:51820", p.endpoint);
    }

    #[test]
    fn parses_nord_recommendations() {
        let s = parse_servers(&fixture("recommendations.json"), true).unwrap().servers;
        assert_eq!(1, s.len());
        assert!(Regex::new(r"^nl\d+\.nordvpn\.com$").unwrap().is_match(&s[0].host), "{}", s[0].host);
        assert_eq!("Amsterdam", s[0].city);
        assert_eq!(44, s[0].public_key.len());
    }

    // ---- shared tunnels ----

    fn nl1() -> Location {
        Location::country("nord", 1, "NL", "Netherlands")
    }

    /// Two NordVPN routes, the second for com.b, on the given tunnels.
    fn two(second: Link) -> Value {
        let s = Setup {
            routes: vec![route("a", nl1(), 0), route("b", Location::country("nord", 2, "DE", "Germany"), 1)],
            default_route: "a".into(),
            apps: pairs(&[("com.b", "b")]),
            ..Setup::default()
        };
        json(&Input {
            links: IndexMap::from([
                ("a".to_string(), wg_link(sv("a"), nord::peer(&sv("a"), KEY))),
                ("b".to_string(), second),
            ]),
            ..input(&s)
        })
    }

    #[test]
    fn same_server_and_key_share_one_endpoint() {
        let c = two(wg_link(sv("a"), nord::peer(&sv("a"), KEY)));
        assert_eq!(strs(&["r-a"]), endpoint_tags(&c));
        assert!(rules(&c).iter().any(|r| r["outbound"] == "r-a" && has(&r["package_name"], "com.b")));
        assert!(!c.to_string().contains("\"r-b\""));
        assert_eq!("r-a", dns_server(&c, "dns-r-b")["detour"]);
    }

    #[test]
    fn different_key_or_server_is_not_shared() {
        assert_eq!(strs(&["r-a", "r-b"]), endpoint_tags(&two(wg_link(sv("a"), nord::peer(&sv("a"), PUB)))));
        assert_eq!(strs(&["r-a", "r-b"]), endpoint_tags(&two(wg_link(sv("b"), nord::peer(&sv("b"), KEY)))));
    }

    /// Sharing follows what the engine's WireGuard device is built from, never the provider label.
    #[test]
    fn wire_guard_sharing_follows_the_real_settings() {
        let peer = nord::peer(&sv("a"), KEY);
        let imported =
            Route { wg: Some(WgPeer { name: "mine".into(), ..peer.clone() }), ..Route::new("b", Location::default()) };
        let tags = |second: &WgPeer| -> Result<Vec<String>> {
            let s = Setup {
                routes: vec![route("a", nl1(), 0), imported.clone()],
                default_route: "a".into(),
                apps: pairs(&[("com.b", "b")]),
                ..Setup::default()
            };
            let i = Input {
                links: IndexMap::from([
                    ("a".to_string(), wg_link(sv("a"), peer.clone())),
                    ("b".to_string(), wg_link(sv("a"), second.clone())),
                ]),
                ..input(&s)
            };
            compile(&i).map(|out| {
                keep("compiled", &out);
                endpoint_tags(&serde_json::from_str(&out).unwrap())
            })
        };
        // A provider route and an import of the same config share one tunnel.
        assert_eq!(strs(&["r-a"]), tags(&peer).unwrap());
        // Another server or another client key is another tunnel.
        assert_eq!(strs(&["r-a", "r-b"]), tags(&WgPeer { endpoint: "10.9.9.9:51820".into(), ..peer.clone() }).unwrap());
        assert_eq!(strs(&["r-a", "r-b"]), tags(&WgPeer { private_key: PUB.into(), ..peer.clone() }).unwrap());
        // The same key on the same server with another preshared key, addresses (also their order) or MTU clashes;
        // the compiler refuses it outright, and the link picker blocks such a route before it gets there.
        let two = WgPeer { address: strs(&["10.5.0.2/32", "10.6.0.2/32"]), ..peer.clone() };
        for other in [
            WgPeer { preshared_key: Some(KEY.into()), ..peer.clone() },
            WgPeer { address: strs(&["10.5.0.9/32"]), ..peer.clone() },
            WgPeer { mtu: 1200, ..peer.clone() },
        ] {
            match tags(&other) {
                Err(Error::Invalid(m)) => assert!(!m.contains(KEY)),
                r => panic!("ran two tunnels for one identity: {other:?} gave {r:?}"),
            }
        }
        let reversed = WgPeer { address: two.address.iter().rev().cloned().collect(), ..two.clone() };
        let s2 = Setup {
            routes: vec![
                Route { wg: Some(two.clone()), ..Route::new("a", Location::default()) },
                Route { wg: Some(reversed.clone()), hue: 1, ..Route::new("b", Location::default()) },
            ],
            default_route: "a".into(),
            apps: pairs(&[("com.b", "b")]),
            ..Setup::default()
        };
        assert_eq!(
            IndexSet::from(["b".to_string()]),
            clashes(
                &s2,
                &IndexMap::from([
                    ("a".to_string(), wg_link(sv("a"), two)),
                    ("b".to_string(), wg_link(sv("a"), reversed))
                ])
            )
        );
        // Nor as both a route and the home tunnel.
        let s = Setup {
            routes: vec![route("a", nl1(), 0)],
            default_route: "a".into(),
            home: Home { wg: Some(peer.clone()), ..Home::default() },
            ..Setup::default()
        };
        assert_eq!(
            IndexSet::from(["a".to_string()]),
            clashes(&s, &IndexMap::from([("a".to_string(), wg_link(sv("a"), peer))]))
        );
    }

    #[test]
    fn tunnel_mtu_comes_from_the_ported_peer_at_most_1420() {
        let peer = nord::peer(&sv("a"), KEY);
        let one = Setup { routes: vec![route("a", nl1(), 0)], default_route: "a".into(), ..Setup::default() };
        let mtu = |m: i32| {
            json(&Input {
                links: IndexMap::from([("a".to_string(), wg_link(sv("a"), WgPeer { mtu: m, ..peer.clone() }))]),
                ..input(&one)
            })["endpoints"][0]["mtu"]
                .clone()
        };
        assert_eq!(1400, mtu(1400));
        assert_eq!(1420, mtu(1500));
        let home = Setup {
            home: Home {
                wg: Some(WgPeer { endpoint: "10.1.1.1:51820".into(), mtu: 1420, ..peer.clone() }),
                ..Home::default()
            },
            ..one.clone()
        };
        let c = json(&Input { links: IndexMap::from([("a".to_string(), wg_link(sv("a"), peer))]), ..input(&home) });
        assert_eq!(1280, c["endpoints"].as_array().unwrap().iter().find(|e| e["tag"] == "home-wg").unwrap()["mtu"]);
    }

    fn ovpn_route(id: &str, user: &str) -> Route {
        Route {
            ovpn: Some(parse_ovpn(&fixture("expressvpn.ovpn"), id, user, "pw").unwrap()),
            ..Route::new(id, Location::default())
        }
    }

    #[test]
    fn same_open_vpn_remote_and_user_share_one_endpoint() {
        let s = Setup {
            routes: vec![ovpn_route("a", "u"), ovpn_route("b", "u"), ovpn_route("c", "other")],
            default_route: "a".into(),
            apps: pairs(&[("com.b", "b"), ("com.c", "c")]),
            ..Setup::default()
        };
        let l = s
            .routes
            .iter()
            .map(|r| (r.id.clone(), Link::Ovpn { server: sv(&r.id), profile: r.ovpn.clone().unwrap() }))
            .collect();
        let out = json(&Input { links: l, ..input(&s) });
        assert_eq!(strs(&["r-a", "r-c"]), endpoint_tags(&out));
        // One DNS server per tunnel, which the engine requires; every reference names one that exists.
        assert_eq!(
            vec![&json!("r-a"), &json!("r-c")],
            servers(&out).iter().filter(|x| x["type"] == "openvpn").map(|x| &x["endpoint"]).collect::<Vec<_>>()
        );
        let tags: HashSet<&str> = servers(&out).iter().map(|s| s["tag"].as_str().unwrap()).collect();
        let mut used: Vec<&str> =
            dns_rules(&out).iter().chain(rules(&out)).filter_map(|r| r["server"].as_str()).collect();
        used.push(out["dns"]["final"].as_str().unwrap());
        assert!(used.iter().all(|u| tags.contains(u)), "{used:?}");
        assert!(used.contains(&"dns-ovpn-r-a"));
    }

    #[test]
    fn shadowsocks_routes_with_other_plugin_options_are_not_shared() {
        let p = SsProfile {
            name: "a".into(),
            server: "h.example".into(),
            port: 8388,
            method: "aes-256-gcm".into(),
            password: "pw".into(),
            plugin: Some("v2ray-plugin".into()),
            plugin_opts: Some("tls;host=a.example".into()),
        };
        let key = |q: &SsProfile| link_key(&Link::Ss { server: sv("a"), profile: q.clone() });
        assert_eq!(key(&p), key(&SsProfile { name: "b".into(), ..p.clone() }));
        assert_ne!(key(&p), key(&SsProfile { plugin_opts: Some("host=a.example".into()), ..p.clone() }));
        assert_ne!(key(&p), key(&SsProfile { plugin: None, plugin_opts: None, ..p.clone() }));
    }

    // ---- WireGuard keys ----

    #[test]
    fn malformed_wire_guard_keys_are_rejected_without_quoting_them() {
        let key_error = |f: &dyn Fn(WgPeer) -> WgPeer| -> String {
            let s = Setup { routes: vec![route("a", nl1(), 0)], default_route: "a".into(), ..Setup::default() };
            match compile(&Input {
                links: IndexMap::from([("a".to_string(), wg_link(sv("a"), f(nord::peer(&sv("a"), KEY))))]),
                ..input(&s)
            }) {
                Err(Error::Invalid(m)) => m,
                r => panic!("expected a rejection, got {r:?}"),
            }
        };
        let secret = "this-is-not-a-key-but-looks-like-one-0123456789";
        let msg = key_error(&|p| WgPeer { private_key: secret.into(), ..p });
        assert_eq!("Invalid WireGuard key for Netherlands", msg);
        assert!(!msg.contains(secret));
        key_error(&|p| WgPeer { public_key: "AAAA".into(), ..p });
        key_error(&|p| WgPeer { preshared_key: Some("c2hvcnQ=".into()), ..p });
        key_error(&|p| WgPeer { private_key: String::new(), ..p });
    }

    // ---- OpenVPN DNS ----

    fn ovpn_setup(prefs: Prefs) -> Setup {
        Setup { routes: vec![ovpn_route("x", "u")], default_route: "x".into(), prefs, ..Setup::default() }
    }

    fn ovpn_links(s: &Setup, ids: &[&str]) -> IndexMap<String, Link> {
        ids.iter()
            .map(|id| (id.to_string(), Link::Ovpn { server: sv("x"), profile: s.routes[0].ovpn.clone().unwrap() }))
            .collect()
    }

    /// The profile's own DNS server comes before Quad9; with route-nopull, what the server pushes is ignored for it. A
    /// file that names none keeps what the server pushes.
    #[test]
    fn open_vpn_routes_use_the_dns_their_file_names() {
        let mut s = ovpn_setup(Prefs::default());
        let o = s.routes[0].ovpn.as_mut().unwrap();
        o.config += "\nroute-nopull\ndhcp-option DNS 10.9.0.1\n";
        let c = json(&Input { links: ovpn_links(&s, &["x"]), ..input(&s) });
        assert_eq!("10.9.0.1", dns_server(&c, "dns-ovpn-r-x")["fallback_server"]);
        assert_eq!(json!(true), c["endpoints"][0]["route_no_pull"]);
        let mut s = ovpn_setup(Prefs::default());
        s.routes[0].ovpn.as_mut().unwrap().config += "\nroute-nopull\n";
        let c = json(&Input { links: ovpn_links(&s, &["x"]), ..input(&s) });
        assert!(c["endpoints"][0].get("route_no_pull").is_none());
    }

    #[test]
    fn open_vpn_routes_use_the_pushed_dns_but_ignore_pushed_routes() {
        let s = ovpn_setup(Prefs::default());
        let c = json(&Input { links: ovpn_links(&s, &["x"]), ..input(&s) });
        let dns = dns_server(&c, "dns-ovpn-r-x");
        assert_eq!("openvpn", dns["type"]);
        // A server that pushes no DNS is answered through the same tunnel, never not at all.
        assert_eq!("9.9.9.9", dns["fallback_server"]);
        assert_eq!("r-x", dns["endpoint"]);
        let ep = &c["endpoints"][0];
        assert!(ep.get("route_no_pull").is_none());
        let filters = ep["pull_filters"].as_array().unwrap();
        let ignored: Vec<&str> =
            filters.iter().filter(|f| f["action"] == "ignore").map(|f| f["text"].as_str().unwrap()).collect();
        assert!(["route ", "route-ipv6 ", "redirect-gateway"].iter().all(|t| ignored.contains(t)));
        // First match wins in the engine, so the app's ignores must come before any filter from the profile.
        assert_eq!(
            ("ignore", "route "),
            (filters[0]["action"].as_str().unwrap(), filters[0]["text"].as_str().unwrap())
        );
        assert!(!ignored.iter().any(|t| t.starts_with("dhcp-option") || t.starts_with("dns")));
    }

    /// An own filter server by name, on an imported OpenVPN route, is looked up with the DNS that tunnel pushes.
    #[test]
    fn own_filter_by_name_on_open_vpn_uses_pushed_dns() {
        let s = ovpn_setup(Prefs {
            filter: Filter {
                id: Some(OWN.into()),
                value: "tls://dns.internal.example".into(),
                routes: true,
                ..Filter::default()
            },
            ..Prefs::default()
        });
        let c = json(&Input { links: ovpn_links(&s, &["x"]), ..input(&s) });
        assert_eq!("openvpn", dns_server(&c, "boot-r-x")["type"]);
        // Two routes on that one tunnel share one lookup server: the engine allows one OpenVPN DNS server per endpoint.
        let two = Setup {
            routes: vec![s.routes[0].clone(), Route { id: "y".into(), ..s.routes[0].clone() }],
            apps: pairs(&[("com.y", "y")]),
            ..s.clone()
        };
        let c2 = json(&Input { links: ovpn_links(&s, &["x", "y"]), ..input(&two) });
        assert_eq!(1, servers(&c2).iter().filter(|x| x["type"] == "openvpn").count());
        assert_eq!("tls", dns_server(&c, "dns-r-x")["type"]);
        assert!(c["endpoints"][0].get("route_no_pull").is_none());
    }

    /// Several own servers: each route asks them in their order through its own tunnel, the ones given by name looked up
    /// once per tunnel; Direct traffic asks them straight. One server is asked as before, with nothing in between.
    #[test]
    fn own_servers_are_asked_in_order() {
        let ips = |t: &str| own_dns(t).map(|l| l.into_iter().map(|d| d.ip).collect::<Vec<_>>());
        assert_eq!(
            Some(strs(&["10.0.0.53", "dns.example.org", "9.9.9.9"])),
            ips(" 10.0.0.53, tls://dns.example.org 10.0.0.53,\n9.9.9.9 ")
        );
        for bad in ["", " , ", "10.0.0.53, dns.example.org", "1.1.1.1 1.1.1.2 1.1.1.3 1.1.1.4"] {
            assert_eq!(None, ips(bad), "{bad}");
        }
        let with = |value: &str| {
            let filter = Filter { id: Some(OWN.into()), value: value.into(), routes: true, ..Filter::default() };
            Setup { prefs: Prefs { filter: Filter { direct_apps: true, ..filter }, ..Prefs::default() }, ..example() }
        };
        let c = compiled(&with("10.0.0.53, tls://dns.example.org"));
        let us = dns_server(&c, "dns-r-us");
        assert_eq!(
            &json!({"type": "failover", "tag": "dns-r-us", "servers": ["1-dns-r-us", "2-dns-r-us"]}),
            us,
            "in the user's order"
        );
        let (first, second) = (dns_server(&c, "1-dns-r-us"), dns_server(&c, "2-dns-r-us"));
        assert_eq!(("udp", "10.0.0.53"), (first["type"].as_str().unwrap(), first["server"].as_str().unwrap()));
        assert_eq!(("tls", "r-us"), (second["type"].as_str().unwrap(), second["detour"].as_str().unwrap()));
        assert_eq!("r-us", first["detour"]);
        assert_eq!("boot-r-us", second["domain_resolver"]);
        assert_eq!(1, servers(&c).iter().filter(|s| s["tag"] == "boot-r-us").count());
        assert_eq!(json!(["1-dns-filter", "2-dns-filter"]), dns_server(&c, "dns-filter")["servers"]);
        assert!(dns_server(&c, "1-dns-filter").get("detour").is_none());
        let one = compiled(&with("10.0.0.53"));
        assert_eq!("udp", dns_server(&one, "dns-r-us")["type"]);
        assert!(servers(&one).iter().all(|s| s["type"] != "failover"));
    }

    /// An own DNS server at home is asked through the tunnel that reaches it, on VPN routes and on Direct alike, each of
    /// several on its own; any other as before.
    #[test]
    fn own_servers_at_home_go_through_the_home_tunnel() {
        let asked = |value: &str, home: &Home, suffix: Option<&str>| {
            let filter = Filter {
                id: Some(OWN.into()),
                value: value.into(),
                routes: true,
                direct_apps: true,
                ..Filter::default()
            };
            let s = Setup { home: home.clone(), prefs: Prefs { filter, ..Prefs::default() }, ..example() };
            json(&Input { ts_suffix: suffix.map(String::from), ..input(&s) })
        };
        let ways = |c: &Value, prefix: &str| {
            ["dns-r-nl", "dns-r-us", "dns-r-it", "dns-filter"]
                .map(|t| dns_server(c, &format!("{prefix}{t}"))["detour"].as_str().unwrap_or("straight").to_string())
        };
        let boots = |c: &Value| servers(c).iter().filter(|s| s["tag"].as_str().unwrap().starts_with("boot-")).count();
        let away = ["r-nl", "r-us", "r-it", "straight"];
        let ts = example().home;
        let off = Home::default();
        for (ip, home, want) in [
            ("100.101.1.2", &ts, ["home-ts"; 4]),
            ("192.168.178.5", &ts, ["home-ts"; 4]),
            ("192.168.1.5", &ts, away),
            ("1.1.1.1", &ts, away),
            ("100.101.1.2", &off, away),
        ] {
            let c = asked(ip, home, None);
            assert_eq!(want, ways(&c, ""), "{ip}");
            assert_eq!(
                ("udp", ip, 0),
                (
                    dns_server(&c, "dns-r-nl")["type"].as_str().unwrap(),
                    dns_server(&c, "dns-r-nl")["server"].as_str().unwrap(),
                    boots(&c)
                )
            );
        }
        // The home WireGuard tunnel for an address in its networks, before the tailnet and without it.
        let peer = WgPeer { allowed_ips: strs(&["192.168.1.0/24", "100.64.0.0/10"]), ..home_peer() };
        for tailscale in [true, false] {
            let wg = Home { tailscale, wg: Some(peer.clone()), ..Home::default() };
            for ip in ["192.168.1.5", "100.101.1.2"] {
                assert_eq!(["home-wg"; 4], ways(&asked(ip, &wg, None), ""), "{ip}");
            }
        }
        // A name the tailnet's DNS answers is looked up there; any other through the route.
        let c = asked("tls://box.tail1234.ts.net", &ts, Some("tail1234.ts.net"));
        assert_eq!(["home-ts"; 4], ways(&c, ""));
        assert_eq!(0, boots(&c));
        assert_eq!("dns-tailnet", dns_server(&c, "dns-r-nl")["domain_resolver"]);
        // So is one under a domain the user sends through Tailscale.
        let carried = Home { domains: strs(&["home.example"]), ..ts.clone() };
        let c = asked("https://dns.home.example/dns-query", &carried, None);
        assert_eq!(["home-ts"; 4], ways(&c, ""));
        let c = asked("tls://dns.example.org", &ts, None);
        assert_eq!(
            ("r-nl", "boot-r-nl"),
            (
                dns_server(&c, "dns-r-nl")["detour"].as_str().unwrap(),
                dns_server(&c, "dns-r-nl")["domain_resolver"].as_str().unwrap()
            )
        );
        // On another control server only the suffix the user allowed counts, and one made of digits is never an address.
        let hs = |allowed: &str| Home {
            ts_control_url: Some("https://hs.example.org".into()),
            ts_suffix_allowed: Some(allowed.into()),
            ..ts.clone()
        };
        assert_eq!(away, ways(&asked("tls://box.tail1234.ts.net", &hs("corp.example"), Some("corp.example")), ""));
        assert_eq!(
            ["home-ts"; 4],
            ways(&asked("tls://box.corp.example", &hs("corp.example"), Some("corp.example")), "")
        );
        assert_eq!(away, ways(&asked("1.1.1.1", &hs("1.1"), Some("1.1")), ""));

        // Several: the one at home first, a public one second, each through its own tunnel and still in that order.
        let c = asked("192.168.178.5, tls://dns.example.org", &ts, None);
        assert_eq!(json!(["1-dns-r-us", "2-dns-r-us"]), dns_server(&c, "dns-r-us")["servers"]);
        assert_eq!(["home-ts"; 4], ways(&c, "1-"));
        assert_eq!(away, ways(&c, "2-"));
        assert_eq!("boot-r-us", dns_server(&c, "2-dns-r-us")["domain_resolver"]);
        assert_eq!(3, boots(&c), "one per route's tunnel, for the public one");
        let c = asked("tls://box.tail1234.ts.net, 1.1.1.1", &ts, Some("tail1234.ts.net"));
        assert_eq!(0, boots(&c), "the one by name is the tailnet's");
    }

    /// The example with a home tunnel, DNS rules `rules` and a filter reached by name, on every route and for Direct apps.
    fn named_filter(rules: &[(&str, &str, &str)]) -> Setup {
        let mut s = at_home("tls://dns.corp.example", false, &[]);
        let rule = |r: &(&str, &str, &str)| DnsRule { names: r.0.into(), server: r.1.into(), via: r.2.into() };
        s.prefs.dns_rules = rules.iter().map(rule).collect();
        s.prefs.filter.direct_apps = true;
        s
    }

    const ASKERS: [&str; 4] = ["dns-r-nl", "dns-r-us", "dns-r-it", "dns-filter"];

    /// The tags of the DNS servers a config has.
    fn dns_tags(c: &Value) -> Vec<&str> {
        servers(c).iter().map(|s| s["tag"].as_str().unwrap()).collect()
    }

    /// A filter's own name is looked up by the most specific DNS rule that answers it, whatever their order, and reached
    /// as that rule goes: never by a route's resolver or the computer's.
    #[test]
    fn a_filter_a_rule_names_is_looked_up_by_that_rule() {
        for (via, other, tunnel) in [("ts", "wg", TS_TAG), ("wg", "ts", HOME_WG)] {
            let s = named_filter(&[("example", "192.168.178.9", other), ("corp.example", "192.168.178.1", via)]);
            let c = compiled(&s);
            for t in ASKERS {
                assert_eq!(tunnel, dns_server(&c, t)["detour"], "{via} {t}");
                let by = dns_server(&c, dns_server(&c, t)["domain_resolver"].as_str().unwrap());
                assert_eq!((&json!("192.168.178.1"), &json!(tunnel)), (&by["server"], &by["detour"]), "{via} {t}");
            }
            assert!(dns_tags(&c).iter().all(|t| !t.starts_with("boot-") && *t != NO_DNS));
        }
        // Several servers: each by its own name.
        let mut s = named_filter(&[("corp.example", "192.168.178.1", "wg")]);
        s.prefs.filter.value = "tls://dns.corp.example, tls://dns.example.org".into();
        let c = compiled(&s);
        assert_eq!("dns-rule-0", dns_server(&c, "1-dns-r-us")["domain_resolver"]);
        assert_eq!(("boot-r-us", "r-us"), {
            let d = dns_server(&c, "2-dns-r-us");
            (d["domain_resolver"].as_str().unwrap(), d["detour"].as_str().unwrap())
        });
    }

    /// A rule for other names, or one under the filter's own, leaves the filter looked up in each route's tunnel.
    #[test]
    fn a_rule_for_other_names_leaves_the_filter_as_it_was() {
        let without = compiled(&named_filter(&[]));
        let boots = ASKERS.map(|t| dns_server(&without, t)["domain_resolver"].as_str().unwrap());
        assert_eq!(["boot-r-nl", "boot-r-us", "boot-r-it", "local"], boots);
        for names in ["lan", "x.dns.corp.example", "orp.example"] {
            let c = compiled(&named_filter(&[(names, "192.168.178.1", "wg")]));
            for d in servers(&without) {
                assert_eq!(d, dns_server(&c, d["tag"].as_str().unwrap()), "{names}");
            }
        }
    }

    /// A rule that can't run refuses the filter's name as it does to every app: nothing else is asked for it, a broader
    /// rule neither.
    #[test]
    fn a_filter_whose_rule_cannot_run_is_not_looked_up_elsewhere() {
        let mut s = named_filter(&[("corp.example", "192.168.178.1", "ts"), ("example", "192.168.178.9", "wg")]);
        s.home.tailscale = false;
        let c = compiled(&s);
        for t in ASKERS {
            assert_eq!(NO_DNS, dns_server(&c, t)["domain_resolver"], "{t}");
        }
        let none = json!({"type": "hosts", "tag": NO_DNS, "predefined": {"dns.corp.example": []}});
        assert_eq!(&none, dns_server(&c, NO_DNS));
        assert!(dns_tags(&c).iter().all(|t| !t.starts_with("boot-")));
        (s.prefs.filter.routes, s.prefs.filter.direct_apps) = (false, false);
        assert!(!dns_tags(&compiled(&s)).contains(&NO_DNS), "a filter nothing asks");
    }

    /// The tailnet's own rules name it too: through the tailnet; or, for a public server, looked up through the default
    /// route and then reached as before; or not at all while whose rules they are is in doubt.
    #[test]
    fn a_filter_a_tailnet_rule_names_is_looked_up_by_it() {
        let with = |list: &[(&str, bool)], confirmed: bool| {
            let mut s = named_filter(&[]);
            let servers = list.iter().map(|(addr, tailnet)| TsDnsServer { addr: addr.to_string(), tailnet: *tailnet });
            s.home.ts_dns = Some(TailnetDns {
                control_url: "https://controlplane.tailscale.com".into(),
                tailnet: "example.com".into(),
                user: "u".into(),
                routes: vec![TsDnsRoute { names: "corp.example".into(), servers: servers.collect(), applies: true }],
                confirmed,
            });
            s.home.wg = None;
            let c = compiled(&s);
            ASKERS.map(|t| {
                let (d, text) = (dns_server(&c, t), |v: &Value| v.as_str().unwrap_or_default().to_string());
                let by = dns_server(&c, d["domain_resolver"].as_str().unwrap());
                [text(&d["detour"]), text(&by["tag"]), text(&by["server"]), text(&by["detour"])]
            })
        };
        assert_eq!([["home-ts", "dns-rule-0", "100.64.0.2", "home-ts"]; 4], with(&[("100.64.0.2", true)], true));
        assert_eq!([["home-ts", "dns-tailnet", "", ""]; 4], with(&[], true));
        assert!(with(&[("100.64.0.2", true)], false).iter().all(|d| d[1] == NO_DNS));
        let public = with(&[("8.8.4.4", false)], true);
        assert_eq!(["r-nl", "r-us", "r-it", ""], [0, 1, 2, 3].map(|n| public[n][0].as_str()));
        assert!(public.iter().all(|d| d[1..] == ["dns-rule-0", "8.8.4.4", "r-nl"]));
    }

    /// A filter a home rule names stays in the home tunnel on trusted Wi-Fi too: its address isn't known, and may be one
    /// only the tunnel reaches.
    #[test]
    fn a_filter_a_home_rule_names_stays_in_the_tunnel_on_trusted_wifi() {
        for server in ["192.168.178.1", "9.9.9.9"] {
            let mut s = named_filter(&[("corp.example", server, "wg")]);
            s.home.pause_on_wifi = true;
            let c = compiled(&s);
            for t in ASKERS {
                let d = dns_server(&c, t);
                assert_eq!(
                    (&json!(HOME_WG), &json!("dns-rule-0")),
                    (&d["detour"], &d["domain_resolver"]),
                    "{server} {t}"
                );
            }
        }
    }

    /// A server in a network or domain sent through a route isn't at home, though a home tunnel covers it too: its
    /// connections go to that route, and each route asks it through its own tunnel.
    #[test]
    fn an_own_server_a_route_carries_is_not_asked_at_home() {
        let wide = strs(&["10.0.0.0/8"]);
        let wg = Home { wg: Some(WgPeer { allowed_ips: wide.clone(), ..home_peer() }), ..Home::default() };
        let ts = Home { tailscale: true, subnets: wide, domains: strs(&["example.com"]), ..Home::default() };
        let detour = |home: &Home, value: &str, tag: &str| {
            let filter = Filter { id: Some(OWN.into()), value: value.into(), routes: true, ..Filter::default() };
            let mut s = Setup { home: home.clone(), prefs: Prefs { filter, ..Prefs::default() }, ..example() };
            s.routes[1].destinations = strs(&["10.20.0.0/16", "corp.example.com"]);
            dns_server(&json(&input(&s)), tag)["detour"].as_str().unwrap().to_string()
        };
        for (home, tunnel) in [(&wg, "home-wg"), (&ts, "home-ts")] {
            assert_eq!(["r-us", "r-nl"], ["dns-r-us", "dns-r-nl"].map(|t| detour(home, "10.20.0.53", t)));
            assert_eq!(tunnel, detour(home, "10.30.0.53", "dns-r-us"), "beside the route's network");
        }
        assert_eq!("r-us", detour(&ts, "tls://dns.corp.example.com", "dns-r-us"));
        assert_eq!("home-ts", detour(&ts, "tls://dns.example.com", "dns-r-us"));
    }

    /// A route keeps its domains on its VPN's own DNS while the filter answers for VPN routes: the DNS that route would
    /// ask without a filter, whatever its kind of tunnel. Everything else on the route still asks the filter, and
    /// without a filter there the switch changes nothing.
    #[test]
    fn a_routes_domains_can_keep_its_vpns_dns() {
        let names = json!(["corp.example.com"]);
        let looked_up = |c: &Value| {
            let at = |l: &Vec<Value>| {
                l.iter().find(|r| r["domain_suffix"] == names && r.get("server").is_some()).unwrap()["server"].clone()
            };
            assert_eq!(at(rules(c)), at(dns_rules(c)), "addresses and other lookups alike");
            at(rules(c)).as_str().unwrap().to_string()
        };
        let work =
            |r: Route, vpn_dns: bool| Route { destinations: strs(&["corp.example.com", "10.20.0.0/16"]), vpn_dns, ..r };
        let own = |value: &str| Prefs {
            filter: Filter { id: Some(OWN.into()), value: value.into(), routes: true, ..Filter::default() },
            ..Prefs::default()
        };
        let compiled_with = |r: &Route, link: Option<Link>, prefs: Prefs| {
            let s = Setup { prefs, ..plus(example(), vec![r.clone()], &[("com.work", r.id.as_str())]) };
            let mut links = links(&s);
            links.extend(link.map(|l| (r.id.clone(), l)));
            json(&Input { links, ..input(&s) })
        };

        // A WireGuard route: its provider's resolver, through its tunnel. Its app still asks the filter.
        let wg = |on| work(route("wk", Location::country("nord", 81, "DE", "Germany"), 3), on);
        let c = compiled_with(&wg(true), None, own("10.0.0.53"));
        assert_eq!("dns-vpn-wk", looked_up(&c));
        let dns = dns_server(&c, "dns-vpn-wk");
        assert_eq!((json!(NORD_TP), json!("r-wk")), (dns["server"].clone(), dns["detour"].clone()));
        let app = rules(&c).iter().find(|r| r["package_name"] == json!(["com.work"])).unwrap();
        assert_eq!("dns-r-wk", app["server"]);
        assert_eq!("10.0.0.53", dns_server(&c, "dns-r-wk")["server"]);
        // Off: the filter answers for them too, and the VPN's own DNS isn't there.
        let c = compiled_with(&wg(false), None, own("10.0.0.53"));
        assert_eq!("dns-r-wk", looked_up(&c));
        assert!(servers(&c).iter().all(|s| s["tag"] != "dns-vpn-wk"));
        // Nothing to look up, or no filter on VPN routes: as with the switch off.
        let nets = |on| Route { destinations: strs(&["10.20.0.0/16"]), ..wg(on) };
        assert_eq!(
            compiled_with(&nets(false), None, own("10.0.0.53")),
            compiled_with(&nets(true), None, own("10.0.0.53"))
        );
        let none = Prefs::default;
        assert_eq!(compiled_with(&wg(false), None, none()), compiled_with(&wg(true), None, none()));

        // A FortiGate's: the DNS its gateway pushes.
        let fg = work(Route { forti: Some(forti()), ..Route::new("fg", Location::default()) }, true);
        let link = Link::Forti { server: sv("fg"), profile: forti() };
        let c = compiled_with(&fg, Some(link), own("10.0.0.53"));
        assert_eq!("dns-oc-r-fg", looked_up(&c));
        assert_eq!("openconnect", dns_server(&c, "dns-oc-r-fg")["type"]);

        // An OpenVPN server's pushed DNS, kept on the tunnel for it; the engine allows one such server per tunnel, so a
        // filter looked up by name shares it.
        // With route-nopull too, unless the file names a DNS server of its own.
        let with = |lines: &str| {
            let mut r = work(ovpn_route("ov", "u"), true);
            r.ovpn.as_mut().unwrap().config += lines;
            r
        };
        let named = "\nroute-nopull\ndhcp-option DNS 10.9.0.1\n";
        for (lines, filter, tag) in ["", "\nroute-nopull\n", named]
            .into_iter()
            .flat_map(|l| [(l, "10.0.0.53", "dns-ovpn-r-ov"), (l, "tls://dns.example.org", "boot-r-ov")])
        {
            let ov = with(lines);
            let link = Link::Ovpn { server: sv("ov"), profile: ov.ovpn.clone().unwrap() };
            let c = compiled_with(&ov, Some(link), own(filter));
            assert_eq!(tag, looked_up(&c));
            assert_eq!("openvpn", dns_server(&c, tag)["type"]);
            let fallback = if lines == named { "10.9.0.1" } else { "9.9.9.9" };
            assert_eq!(fallback, dns_server(&c, tag)["fallback_server"]);
            assert_eq!(1, servers(&c).iter().filter(|s| s["type"] == "openvpn").count(), "{filter}");
            let tunnel = single(c["endpoints"].as_array().unwrap(), |e| e["tag"] == "r-ov");
            assert_eq!(lines == named, tunnel.get("route_no_pull").is_some(), "{lines} {filter}");
        }
    }

    #[test]
    fn custom_dns_keeps_open_vpn_on_its_own_resolver_and_no_pull() {
        let s = ovpn_setup(Prefs {
            filter: Filter { id: Some(OWN.into()), value: "1.1.1.1".into(), routes: true, ..Filter::default() },
            ..Prefs::default()
        });
        let c = json(&Input { links: ovpn_links(&s, &["x"]), ..input(&s) });
        assert_eq!("udp", dns_server(&c, "dns-r-x")["type"]);
        assert_eq!(true, c["endpoints"][0]["route_no_pull"]);
    }

    // ---- tailnet DNS ----

    #[test]
    fn tailnet_suffix_is_routed_to_tailscale_dns() {
        let suffixes = |suffix: Option<&str>, home: &Home| -> Vec<String> {
            let c = json(&Input {
                ts_suffix: suffix.map(String::from),
                ..input(&Setup { home: home.clone(), ..example() })
            });
            dns_rules(&c)
                .iter()
                .find(|r| r["server"] == "dns-tailnet")
                .map(|r| strings(&r["domain_suffix"]))
                .unwrap_or_default()
        };
        let h = example().home;
        // Tailscale's own server: its ts.net names, never another domain it reports.
        assert_eq!(strs(&["ts.net"]), suffixes(None, &h));
        assert_eq!(strs(&["ts.net", "tail1234.ts.net"]), suffixes(Some("Tail1234.ts.net."), &h));
        let long = format!("{}.ts.net", "x".repeat(64));
        for bad in ["corp.example", "com", "co.uk", "ts.net", "bad\" domain", "-x.ts.net", "a..ts.net", &long] {
            assert_eq!(strs(&["ts.net"]), suffixes(Some(bad), &h), "{bad}");
        }
        // Headscale: no ts.net, and its suffix only once allowed (a switch in Settings), exactly that one.
        let hs = Home { ts_control_url: Some("https://hs.example.org".into()), ..h.clone() };
        let allowed = Home { ts_suffix_allowed: Some("corp.example".into()), ..hs.clone() };
        assert_eq!(Vec::<String>::new(), suffixes(Some("corp.example"), &hs));
        assert_eq!(strs(&["corp.example"]), suffixes(Some("corp.example"), &allowed));
        assert_eq!(Vec::<String>::new(), suffixes(Some("com"), &allowed));
        assert_eq!(
            strs(&["ts.net", "tail9.ts.net"]),
            suffixes(
                Some("tail9.ts.net"),
                &Home { ts_control_url: Some("https://controlplane.tailscale.com".into()), ..h }
            )
        );
    }

    #[test]
    fn tailscale_exit_node_takes_an_ip_and_keeps_its_name() {
        let nas = Route { ts_name: Some("nas".into()), ..ts_route("ts", "100.101.102.103", 4) };
        let s = plus(Setup { home: Home::default(), ..example() }, vec![nas], &[("com.n", "ts")]);
        let c = compiled(&s);
        assert_eq!(
            "100.101.102.103",
            single(c["endpoints"].as_array().unwrap(), |e| e["type"] == "tailscale")["exit_node"]
        );
        assert_eq!("nas", s.route(Some("ts")).unwrap().name());
    }

    /// A config's own PersistentKeepalive is kept (0 = none); without one, and for provider servers, 25 s.
    #[test]
    fn keepalive_follows_the_config() {
        let keepalive = |text: &str| {
            let c = compiled(&Setup {
                home: Home { wg: Some(wg_conf::parse(text, "Home").unwrap()), ..Home::default() },
                ..example()
            });
            c["endpoints"].as_array().unwrap().iter().find(|e| e["tag"] == "home-wg").unwrap()["peers"][0]["persistent_keepalive_interval"].clone()
        };
        assert_eq!(25, keepalive(FRITZ));
        assert_eq!(15, keepalive(&FRITZ.replace("PersistentKeepalive = 25", "PersistentKeepalive = 15")));
        assert_eq!(0, keepalive(&FRITZ.replace("PersistentKeepalive = 25", "PersistentKeepalive = off")));
        assert_eq!(25, keepalive(&FRITZ.replace("PersistentKeepalive = 25", "")));
        assert_eq!(None, wg_conf::parse(&FRITZ.replace("PersistentKeepalive = 25", ""), "x").unwrap().keepalive);
        assert!(matches!(
            wg_conf::parse(&FRITZ.replace("PersistentKeepalive = 25", "PersistentKeepalive = soon"), "x"),
            Err(Error::Invalid(_))
        ));
        let c = compiled(&example());
        let provider = c["endpoints"].as_array().unwrap().iter().find(|e| e["type"] == "wireguard").unwrap();
        assert_eq!(25, provider["peers"][0]["persistent_keepalive_interval"]);
    }

    // ---- golden files: the earlier app's output for the same setups (tests/fixtures/compiler/golden-*.json) ----

    fn g_server(name: &str, ip: &str) -> Server {
        Server {
            name: name.into(),
            host: format!("{}.example.net", name.to_lowercase()),
            ip: ip.into(),
            public_key: PUB.into(),
            load: 10,
            ..Server::default()
        }
    }

    fn g_wg(name: &str, ip: &str, ports: Vec<i32>, entries: &[&str], dns: &[&str]) -> Link {
        let peer = WgPeer {
            dns: strs(dns),
            ..WgPeer::new(name, KEY, strs(&["10.5.0.2/32"]), PUB, &format!("{ip}:51820"), strs(&["0.0.0.0/0"]))
        };
        Link::Wg {
            server: g_server(name, ip),
            peer,
            ports,
            entries: strs(entries),
            port_entry: Default::default(),
            ways: Default::default(),
        }
    }

    const PSK: &str = "BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc=";

    /// An IVPN tunnel with its quantum-safe key, its V2Ray disguise and the port its server is reached at through another.
    fn g_ivpn(name: &str, ip: &str, public_key: &str, hop_port: i32) -> Link {
        let mut l = g_wg(name, ip, vec![2049, 53], &[], &["172.16.0.1"]);
        if let Link::Wg { server, peer, ways, .. } = &mut l {
            server.public_key = public_key.into();
            peer.public_key = public_key.into();
            peer.preshared_key = Some(PSK.into());
            ways.hop_port = Some(hop_port);
            ways.disguise = Some(crate::model::Disguise {
                vmess: crate::model::Vmess { server: ip.replacen("185", "186", 1), port: 80, uuid: v2ray().uuid },
                wg_port: 15351,
            });
        }
        l
    }

    fn g_loc(provider: &str, code: &str, country: &str) -> Location {
        Location {
            provider: provider.into(),
            country_code: Some(code.into()),
            country: Some(country.into()),
            ..Location::default()
        }
    }

    fn g_nl() -> Route {
        nl()
    }
    fn g_se() -> Route {
        route("se", Location { region: Some("se-got".into()), ..g_loc("mullvad", "SE", "Sweden") }, 1)
    }
    fn g_ch() -> Route {
        route("ch", g_loc("airvpn", "CH", "Switzerland"), 2)
    }
    fn g_nlo() -> Route {
        route(
            "nlo",
            Location { protocol: Some("openvpn_udp".into()), ..Location::country("nord", 153, "NL", "Netherlands") },
            3,
        )
    }
    fn g_im() -> Route {
        Route {
            ovpn: Some(parse_ovpn(&fixture("expressvpn.ovpn"), "Express", "user", "pass").unwrap()),
            hue: 5,
            ..Route::new("im", Location::default())
        }
    }
    fn g_ts() -> Route {
        Route { ts_name: Some("nas".into()), ..ts_route("ts", "100.101.102.103", 4) }
    }
    fn g_off() -> IndexMap<String, IndexMap<String, String>> {
        use crate::providers::{AUTO, ENTRY_OPT, MTU_OPT, PORT_OPT};
        IndexMap::from([
            ("nord".to_string(), pairs(&[(PROTECT, "off")])),
            ("mullvad".to_string(), pairs(&[(PROTECT, "off"), (PORT_OPT, AUTO), (MTU_OPT, "1400")])),
            ("airvpn".to_string(), pairs(&[(PORT_OPT, AUTO), (ENTRY_OPT, "2")])),
        ])
    }
    fn g_setup(routes: Vec<Route>, default_route: &str, apps: &[(&str, &str)]) -> Setup {
        Setup { routes, default_route: default_route.into(), apps: pairs(apps), opts: g_off(), ..Setup::default() }
    }

    fn g_apps(k: &str) -> crate::apps::Matchers {
        if k.starts_with('/') {
            crate::apps::Matchers { paths: strs(&[k]), ..Default::default() }
        } else {
            crate::apps::Matchers {
                dirs: vec![format!("/opt/{k}/")],
                names: strs(&[k.rsplit('.').next().unwrap()]),
                ..Default::default()
            }
        }
    }

    struct Golden {
        setup: Setup,
        step: &'static [(&'static str, usize)],
        ts_suffix: Option<&'static str>,
        fake_block: i32,
        login: bool,
        refused: &'static [(&'static str, &'static str)],
        linux: bool,
        offline: bool,
        nb_nets: NbNets,
    }

    fn g(setup: Setup) -> Golden {
        Golden {
            setup,
            step: &[],
            ts_suffix: None,
            fake_block: 0,
            login: false,
            refused: &[],
            linux: true,
            offline: false,
            nb_nets: NbNets::default(),
        }
    }

    /// As the app runs it: picked (kept tunnels, imports built), ported, compiled under lockdown, then made a Linux
    /// config; equal to the earlier app's output for the same setup. The probe pair is fixed on both sides.
    fn golden(name: &str, g: Golden) {
        let mut kept: IndexMap<String, Link> = IndexMap::from([
            ("nl".to_string(), g_wg("NL #1", "185.1.1.1", vec![], &[], &[])),
            ("se".to_string(), g_wg("SE-GOT-1", "185.2.2.2", vec![51820, 53, 443], &[], &["10.64.0.1"])),
            ("ch".to_string(), g_wg("Alchiba", "185.3.3.3", vec![1637, 47107], &["185.3.3.3", "185.3.3.4"], &[])),
        ]);
        if let Some(Link::Wg { ways, .. }) = kept.get_mut("se") {
            ways.ss = Some(SsHop { server: "185.2.2.3".into(), port: 51942, ..hop() });
        }
        kept.insert("iv".into(), g_ivpn("Amsterdam-1", "185.5.5.5", PUB, 20017));
        kept.insert(
            "is".into(),
            g_ivpn("Gothenburg-1", "185.6.6.6", "CAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAg=", 20020),
        );
        kept.insert(
            "nlo".into(),
            Link::Ovpn {
                server: g_server("NL-OVPN", "185.4.4.4"),
                profile: parse_ovpn(&fixture("nord-double.udp.ovpn"), "NL-OVPN", "svc", "svcpw").unwrap(),
            },
        );
        // IVPN's provider refuses a tunnel with other keys than its account's.
        let ivpn =
            json!({"accountId": "i", "sessionToken": "t", "privateKey": KEY, "ipAddress": "10.5.0.2", "psk": PSK});
        let accounts =
            pairs(&[("nord", "acc"), ("mullvad", "acc"), ("airvpn", "acc"), ("ivpn", ivpn.to_string().as_str())]);
        let refused = g
            .refused
            .iter()
            .map(|(id, m)| (id.to_string(), Error::Auth { message: m.to_string(), url: None }))
            .collect();
        let step = g.step.iter().map(|(k, v)| (k.to_string(), *v)).collect();
        let picked = crate::link_picker::pick(
            &g.setup,
            &kept,
            Some(&g.setup),
            &accounts,
            &accounts,
            &IndexMap::new(),
            &IndexSet::new(),
            &refused,
            false,
            &step,
            &|id| crate::providers::get(id).filter(|_| id == "ivpn"),
        );
        let links = crate::link_picker::ported(&g.setup, &picked.links, &step);
        let i = Input {
            ts_suffix: g.ts_suffix.map(String::from),
            probe: Some((40000, "golden-pw".into())),
            fake_block: g.fake_block,
            blocked: picked.blocked.keys().cloned().collect(),
            ts_login_pending: g.login,
            nb_nets: g.nb_nets,
            ..Input::new(g.setup.clone(), links, "app.unbraid", g.linux, "tailscale", "cache.db")
        };
        let mut config = raw(&if g.offline { offline(i) } else { i });
        if g.linux {
            config = crate::linux_pass::config(&config, g_apps, Some("/usr/lib/unbraid/bin/unbraid"), 1000);
            keep("compiled-linux", &config);
        }
        // Another port in every run of the app, and none in the files.
        config = config.replace(&format!(r#""listen_port":{},"#, *TS_PORT), "");
        config = config.replace(&format!(r#""hostname":"{}""#, *TS_HOST), r#""hostname":"unbraid""#);
        let want: Value = serde_json::from_str(&fixture(&format!("golden-{name}.json"))).unwrap();
        if want != serde_json::from_str::<Value>(&config).unwrap() {
            let mine = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(format!("target/golden-{name}.json"));
            std::fs::write(
                &mine,
                serde_json::to_string_pretty(&serde_json::from_str::<Value>(&config).unwrap()).unwrap(),
            )
            .unwrap();
            panic!("golden-{name}.json differs; this compiler's output is in {}", mine.display());
        }
    }

    #[test]
    fn golden_wireguard_providers() {
        let s = g_setup(
            vec![g_nl(), g_se(), g_ch()],
            "nl",
            &[("firefox", "se"), ("org.mozilla.Thunderbird", "ch"), ("/usr/bin/curl", "se")],
        );
        golden("wireguard-providers", Golden { step: &[("mullvad|185.2.2.2", 1)], fake_block: 2, ..g(s) });
    }

    #[test]
    fn golden_openvpn() {
        golden("openvpn", g(g_setup(vec![g_im(), g_nlo()], "im", &[("firefox", "nlo")])));
    }

    #[test]
    fn golden_shadowsocks() {
        let ss = SsProfile {
            name: "Outline".into(),
            server: "203.0.113.5".into(),
            port: 8388,
            method: "chacha20-ietf-poly1305".into(),
            password: "sspw".into(),
            plugin: Some("v2ray-plugin".into()),
            plugin_opts: Some("tls;host=cdn.example.com".into()),
        };
        let routes = vec![Route { ss: Some(ss), ..Route::new("ss", Location::default()) }, g_nl()];
        golden("shadowsocks", g(g_setup(routes, "ss", &[("firefox", "nl"), ("spotify", DIRECT), ("steam", DIRECT)])));
    }

    pub(crate) fn forti() -> FortiProfile {
        FortiProfile {
            name: "Work".into(),
            gateway: "vpn.example.com:10443".into(),
            username: "ana".into(),
            password: "fgpw".into(),
            realm: "staff".into(),
            trusted_cert: strs(&["e46d4aff08ba6914e64daa85bc6112a422fa7ce16631bff0b592a28556f993db"]),
        }
    }

    fn g_fg() -> Route {
        Route { forti: Some(forti()), hue: 6, ..Route::new("fg", Location::default()) }
    }

    pub(crate) fn socks5() -> Socks5Profile {
        Socks5Profile {
            name: "Tunnel".into(),
            port: 1080,
            username: "ana".into(),
            password: "s5pw".into(),
            program: Some("/usr/bin/ssh".into()),
            ..Socks5Profile::default()
        }
    }

    fn proxy(id: &str, p: Socks5Profile) -> Route {
        Route { socks5: Some(p), ..Route::new(id, Location::default()) }
    }

    /// A proxy on this computer as the default, its program on Direct, beside a provider's route.
    #[test]
    fn golden_socks5() {
        let mut s = g_setup(vec![proxy("s5", socks5()), g_nl()], "s5", &[("/usr/bin/ssh", DIRECT), ("firefox", "nl")]);
        s.routes[0].destinations = strs(&["corp.example", "10.20.0.0/16"]);
        s.added = strs(&["s5"]);
        golden("socks5", g(s));
    }

    /// A proxy stands behind a switch that starts closed: its other side is the proxy at 127.0.0.1, under a name of this
    /// engine start only, so the engine never opens it by itself from what it remembers. Two routes on one proxy share it.
    #[test]
    fn a_proxy_starts_behind_a_closed_switch() {
        let s = plus(
            example(),
            vec![proxy("s", socks5()), proxy("t", socks5()), proxy("u", Socks5Profile { port: 1081, ..socks5() })],
            &[("com.work", "s"), ("com.mail", "t"), ("com.chat", "u")],
        );
        let i = Input { probe: Some((40000, "pw".into())), ..input(&s) };
        let c = json(&i);
        let of = |tag: &str| single(c["outbounds"].as_array().unwrap(), |o| o["tag"] == tag).clone();
        let open = proxy_open("r-s", i.probe.as_ref());
        assert_eq!(
            json!({"type": "selector", "tag": "r-s", "outbounds": [CLOSED, open], "default": CLOSED, "interrupt_exist_connections": true}),
            of("r-s")
        );
        assert_eq!(
            json!({"type": "socks", "tag": open, "server": "127.0.0.1", "server_port": 1080, "version": "5",
                "username": "ana", "password": "s5pw", "network": "tcp"}),
            of(&open)
        );
        assert_eq!(json!({"type": "block", "tag": CLOSED}), of(CLOSED));
        assert_eq!(json!([CLOSED, proxy_open("r-u", i.probe.as_ref())]), of("r-u")["outbounds"]);
        assert!(c["outbounds"].as_array().unwrap().iter().all(|o| o["tag"] != "r-t"));
        assert_ne!(open, proxy_open("r-s", Some(&(40001, "pw".into()))));
        for app in ["com.work", "com.mail"] {
            assert!(rules(&c).iter().any(|r| has(&r["package_name"], app) && r["outbound"] == "r-s"));
        }
        // Without a login, none is offered; the other tunnels are as without a proxy.
        let anonymous = Socks5Profile { username: String::new(), password: String::new(), ..socks5() };
        let c = compiled(&plus(example(), vec![proxy("s", anonymous)], &[("com.work", "s")]));
        let socks = single(c["outbounds"].as_array().unwrap(), |o| o["type"] == "socks");
        assert!(socks.get("username").is_none() && socks.get("password").is_none());
        assert_eq!(compiled(&example())["endpoints"], c["endpoints"]);
    }

    /// What tells two proxies apart, and never in the clear: the port, the login, whether UDP goes through, the program.
    #[test]
    fn a_proxys_key() {
        let key = |p: Socks5Profile| link_key(&Link::Socks5 { server: sv("s"), profile: p });
        assert_eq!(key(socks5()), key(Socks5Profile { name: "Other".into(), ..socks5() }));
        assert!(!key(socks5()).contains("s5pw"));
        for other in [
            Socks5Profile { port: 1081, ..socks5() },
            Socks5Profile { username: "eva".into(), ..socks5() },
            Socks5Profile { password: "other".into(), ..socks5() },
            Socks5Profile { allow_udp: true, ..socks5() },
            Socks5Profile { program: None, ..socks5() },
        ] {
            assert_ne!(key(socks5()), key(other));
        }
    }

    /// Names are looked up over TCP through the proxy, whether or not it takes UDP. Without UDP, an app's is refused at
    /// once, so it goes over to TCP, but not on the local network.
    #[test]
    fn a_proxy_carries_udp_only_when_allowed() {
        for allow_udp in [false, true] {
            let p = proxy("s", Socks5Profile { allow_udp, ..socks5() });
            let mut s = plus(example(), vec![p], &[("com.work", "s"), ("/usr/bin/ssh", DIRECT)]);
            s.sites = pairs(&[("site.example", "s")]);
            let raw = raw(&input(&s));
            let c: Value = serde_json::from_str(&raw).unwrap();
            assert_eq!(
                &json!({"type": "tcp", "tag": "dns-r-s", "server": "9.9.9.9", "detour": "r-s"}),
                dns_server(&c, "dns-r-s")
            );
            let socks = single(c["outbounds"].as_array().unwrap(), |o| o["type"] == "socks");
            assert_eq!(!allow_udp, socks["network"] == "tcp");
            assert_eq!(!allow_udp, tcp_only(&raw).contains("r-s"), "the health checks send none");
            let rules = rules(&c);
            // The website's is two conditions in one: the proxy's program is spared.
            let udp = |r: &Value| r["network"] == "udp" || r["rules"][0]["network"] == "udp";
            let refused = |r: &&Value| udp(r) && r["action"] == "reject" && r["no_drop"] == true;
            assert_eq!(if allow_udp { 0 } else { 2 }, rules.iter().filter(refused).count(), "the app and the website");
            if !allow_udp {
                let at = |f: &dyn Fn(&Value) -> bool| rules.iter().position(f).unwrap();
                let no = at(&|r| has(&r["package_name"], "com.work") && r["network"] == "udp");
                let out = at(&|r| has(&r["package_name"], "com.work") && r["outbound"] == "r-s");
                let lan = rules[..no].iter().rposition(|r| r["outbound"] == TS_TAG && r.get("ip_cidr").is_some());
                assert!(no + 1 == out && lan.is_some(), "the home network answers first");
            }
        }
    }

    /// UDP to a network behind a proxy that carries none is refused, so that it goes over to TCP; the proxy's program and
    /// other addresses are left alone.
    #[test]
    fn udp_to_a_network_behind_a_proxy() {
        use crate::sites::tests::{Asked, Compiled};
        for allow_udp in [false, true] {
            let mut p = proxy("s", Socks5Profile { allow_udp, ..socks5() });
            p.destinations = strs(&["10.20.0.0/16"]);
            let mut s = plus(example(), vec![p], &[("com.x", "us"), ("com.y", DIRECT), ("/usr/bin/ssh", DIRECT)]);
            s.added = strs(&["s"]);
            let c = Compiled::new(&s);
            let to = |app: &str, kind: &str, ip: &'static str| c.dial(Asked { app, name: None, kind, ip }, "");
            for app in ["com.x", "com.y", "com.other"] {
                let udp = if allow_udp { "r-s" } else { "reject" };
                assert_eq!([udp, "r-s"], ["udp", "tcp"].map(|kind| to(app, kind, "10.20.1.1")), "{app}");
            }
            assert_eq!("direct", to("/usr/bin/ssh", "udp", "10.20.1.1"));
            assert_eq!("direct", to("com.y", "udp", "93.184.215.14"));
        }
    }

    /// Nothing that would go into a proxy takes the proxies' own programs, whatever the user sends through it: their
    /// traffic goes where any other app's on Direct does, so it never comes back.
    #[test]
    fn a_proxys_program_never_goes_into_a_proxy() {
        use crate::sites::tests::{Asked, Compiled};
        let mut p = proxy("s", socks5());
        p.destinations = strs(&["corp.example", "10.20.0.0/16"]);
        let mut s = plus(example(), vec![p], &[("com.work", "s"), ("com.x", DIRECT), ("/usr/bin/ssh", DIRECT)]);
        s.sites = pairs(&[("site.example", "s"), ("other.example", "us")]);
        s.added = strs(&["s"]);
        let rule =
            |names: &str| DnsRule { names: names.into(), server: "10.0.0.53".into(), via: dns_rules::VIA_EXIT.into() };
        s.prefs.dns_rules = vec![rule("intra.example")];
        let (ssh, other) = ("/usr/bin/ssh", "com.x");
        for default in ["nl", "s"] {
            let c = Compiled::new(&Setup { default_route: default.into(), ..s.clone() });
            let to = |app: &str, ip: &'static str| c.dial(Asked { app, name: None, kind: "tcp", ip }, "");
            for name in ["corp.example", "gw.corp.example", "site.example"] {
                assert_eq!(["direct", "r-s"], [ssh, other].map(|app| c.go(app, name)), "{name}");
                assert_eq!(["local", "dns-r-s"], [ssh, other].map(|app| c.lookup(app, name, "TXT")), "{name}");
            }
            assert_eq!(["direct", "r-s"], [ssh, other].map(|app| to(app, "10.20.1.1")));
            // A name that turns out to be in one of the proxy's networks.
            assert_eq!("direct", c.go_to(ssh, "example.org", "10.20.1.1"));
            // What goes elsewhere takes it as any app on Direct.
            for name in ["other.example", "example.org"] {
                assert_eq!(c.go(other, name), c.go(ssh, name));
            }
            assert_eq!([TS_TAG, TS_TAG], [ssh, other].map(|app| to(app, "192.168.178.9")), "the home network");
            // Names asked of a server behind a proxy default are that server's alone: the program can't have them.
            let refused = [c.lookup(ssh, "intra.example", "A"), c.go(ssh, "intra.example")];
            assert_eq!(default == "s", refused == ["reject", "none"], "{refused:?}");
            assert!(c.go(other, "intra.example").starts_with("r-"));
            let kept = Asked { app: ssh, name: Some("intra.example"), kind: "tcp", ip: "198.18.0.5" };
            assert_eq!(if default == "s" { "reject" } else { "r-nl" }, c.dial(kept, "10.0.0.9"), "a stand-in it kept");
        }
        // As the default's only exception it goes straight out, too.
        let alone = Setup { default_route: DIRECT.into(), ..s };
        assert_eq!(
            ["direct", "r-s"],
            ["/usr/bin/ssh", "com.x"].map(|app| Compiled::new(&alone).go(app, "site.example"))
        );
    }

    /// Over a mix of settings: what an app on a proxy default sends to the internet or looks up goes through the proxy or
    /// nowhere, and so does what no program is known for. The proxy's own program never goes into it.
    #[test]
    fn nothing_on_a_proxy_default_leaves_another_way() {
        use crate::sites::tests::{Asked, Compiled};
        let filters = [
            Filter::default(),
            Filter { id: Some("quad9".into()), routes: true, ..Filter::default() },
            Filter {
                id: Some("own".into()),
                value: "tls://dns.example.org".into(),
                routes: true,
                direct: true,
                ..Filter::default()
            },
        ];
        let (mut through, mut refused) = (0, 0);
        for bits in 0..1i32 << 8 {
            let on = |i: i32| bits >> i & 1 == 1;
            let add = |all: &mut IndexMap<String, String>, on: bool, list: &[(&str, &str)]| {
                if on {
                    all.extend(pairs(list));
                }
            };
            let mut s = Setup {
                routes: vec![
                    proxy("s", Socks5Profile { allow_udp: on(0), ..socks5() }),
                    nl(),
                    ts_route("ts", "100.101.102.103", 4),
                ],
                default_route: "s".into(),
                apps: pairs(&[("/usr/bin/ssh", DIRECT)]),
                ..Setup::default()
            };
            add(&mut s.apps, on(1), &[("com.blocked", BLOCK)]);
            add(&mut s.apps, on(2), &[("com.vpn", "nl")]);
            add(&mut s.apps, on(3), &[("com.exit", "ts")]);
            add(&mut s.sites, on(4), &[("direct.example", DIRECT), ("vpn.example", "nl")]);
            s.home.tailscale = on(5);
            s.home.wg = on(6).then(home_peer).map(|w| WgPeer { allowed_ips: strs(&["192.168.178.0/24"]), ..w });
            s.prefs.lan = on(7);
            for f in &filters {
                s.prefs.filter = f.clone();
                let c = Compiled::new(&s);
                let what = format!("{bits:b} {f:?}");
                for app in ["com.follower", "", "/usr/bin/ssh"] {
                    for kind in ["tcp", "udp", "icmp"] {
                        for name in [None, Some("example.org")] {
                            let to = c.dial(Asked { app, name, kind, ip: "93.184.215.14" }, "93.184.215.14");
                            let ok = match (app, to.as_str()) {
                                ("/usr/bin/ssh", to) => to == "direct" || to == "reject" && kind == "icmp",
                                ("", to) => to == "reject",
                                (_, "r-s") => kind == "tcp" || kind == "udp" && on(0),
                                (_, to) => to == "reject",
                            };
                            assert!(ok, "{what} {app} {kind} {name:?} -> {to}");
                            (through, refused) =
                                (through + i32::from(to == "r-s"), refused + i32::from(to == "reject"));
                        }
                    }
                    for kind in ["A", "AAAA", "HTTPS", "TXT"] {
                        let by = c.lookup(app, "example.org", kind);
                        let fake = kind.starts_with('A');
                        let own = app == "/usr/bin/ssh" && ["local", "dns-filter"].contains(&by.as_str());
                        assert!(
                            if fake { by == "fake" } else { by.ends_with("dns-r-s") || own },
                            "{what} {app} {kind} -> {by}"
                        );
                    }
                }
                // Its resolver, and the one that looks a filter's own name up, are asked through the proxy, over TCP.
                for d in servers(&c.0).iter().filter(|d| d["tag"].as_str().unwrap().ends_with("r-s")) {
                    assert!(d["detour"] == "r-s" && d["type"] != "udp", "{what} {d}");
                }
            }
        }
        assert!(through > 1000 && refused > 1000, "{through} {refused}");
    }

    /// With a proxy as the default, what it can't carry or can't be told apart from its own program's traffic is refused:
    /// UDP, a ping, a connection without an app. The local network stays in reach.
    #[test]
    fn a_proxy_default_refuses_what_it_cannot_carry() {
        for allow_udp in [false, true] {
            let p = proxy("s", Socks5Profile { allow_udp, ..socks5() });
            let s = Setup { default_route: "s".into(), ..plus(Setup::default(), vec![p], &[("/usr/bin/ssh", DIRECT)]) };
            let c = json(&Input { lockdown: true, ..input(&s) });
            assert_eq!(
                ("r-s", "dns-r-s"),
                (c["route"]["final"].as_str().unwrap(), c["dns"]["final"].as_str().unwrap())
            );
            let rules = rules(&c);
            let every = json!({"action": "resolve", "server": "dns-r-s"});
            let last = rules.iter().position(|r| *r == every).unwrap();
            let unnamed = |r: &Value| r["action"] == "reject" && r.to_string().contains("package_name_regex");
            assert!(rules[..last].iter().any(unnamed));
            let after = &rules[last..];
            assert!(after.contains(&json!({"network": "icmp", "action": "reject"})));
            assert_eq!(!allow_udp, after.contains(&json!({"network": "udp", "action": "reject", "no_drop": true})));
            assert!(rules.iter().any(|r| has(&r["ip_cidr"], "192.168.0.0/16") && r["outbound"] == "direct"));
        }
    }

    /// A proxy that can't be used is refused as any blocked route, with nothing of it in the config.
    #[test]
    fn a_blocked_proxy_leaves_nothing_behind() {
        let s = plus(example(), vec![proxy("s", socks5())], &[("com.work", "s"), ("/usr/bin/ssh", DIRECT)]);
        let c = with_blocked(&s, true, &["s"]);
        assert!(!c.to_string().contains("s5pw") && !c.to_string().contains(CLOSED));
        assert!(rules(&c).iter().any(|r| has(&r["package_name"], "com.work") && r["action"] == "reject"));
        let c = with_blocked(&Setup { default_route: "s".into(), ..s }, true, &["s"]);
        assert_eq!(Some(&json!({"action": "reject", "no_drop": true})), rules(&c).last());
    }

    #[test]
    fn golden_fortinet() {
        golden("fortinet", g(g_setup(vec![g_nl(), g_fg()], "nl", &[("org.mozilla.Thunderbird", "fg")])));
    }

    /// Routes through another one first: a provider's inside another provider's, and one inside a FortiGate, with junk
    /// packets from its provider's page.
    #[test]
    fn golden_via() {
        let through = |r: Route, entry: &str| Route { via: Some(entry.into()), ..r };
        let mut s = g_setup(
            vec![g_nl(), through(g_se(), "nl"), g_fg(), through(g_ch(), "fg")],
            "nl",
            &[("firefox", "se"), ("org.mozilla.Thunderbird", "ch")],
        );
        s.opts.entry("airvpn".into()).or_default().insert(crate::providers::JUNK_OPT.into(), "on".into());
        golden("via", g(s));
    }

    fn g_ivpn_routes() -> Vec<Route> {
        vec![route("iv", g_loc("ivpn", "NL", "Netherlands"), 0), route("is", g_loc("ivpn", "SE", "Sweden"), 1)]
    }

    /// IVPN's own multi-hop, one tunnel to the first server at the second one's port, with the quantum-safe key.
    #[test]
    fn golden_ivpn_multi_hop() {
        let mut routes = g_ivpn_routes();
        routes[1] = Route { via: Some("iv".into()), via_native: true, ..routes[1].clone() };
        golden("ivpn-multi-hop", g(g_setup(routes, "iv", &[("firefox", "is")])));
    }

    /// IVPN's Disguise: each tunnel inside V2Ray, to the port behind it; the Port and Junk packets settings don't apply.
    #[test]
    fn golden_ivpn_disguise() {
        use crate::providers::{DISGUISE_OPT, JUNK_OPT, PORT_OPT};
        let mut s = g_setup(g_ivpn_routes(), "iv", &[("firefox", "is")]);
        s.opts.insert("ivpn".into(), pairs(&[(DISGUISE_OPT, "v2ray"), (PORT_OPT, "53"), (JUNK_OPT, "on")]));
        golden("ivpn-disguise", g(s));
    }

    /// Mullvad's Disguise: the tunnel inside Shadowsocks, to WireGuard on the server it runs on; the Port, Automatic's steps
    /// and Junk packets don't apply. The provider beside it goes on plain.
    #[test]
    fn golden_mullvad_disguise() {
        use crate::providers::{DISGUISE_OPT, JUNK_OPT, PORT_OPT};
        let mut s = g_setup(vec![g_nl(), g_se()], "se", &[("firefox", "nl")]);
        s.opts.insert("mullvad".into(), pairs(&[(DISGUISE_OPT, "shadowsocks"), (PORT_OPT, "53"), (JUNK_OPT, "on")]));
        golden("mullvad-disguise", Golden { step: &[("mullvad|185.2.2.2", 1)], ..g(s) });
    }

    /// A FortiGate route runs the engine's FortiGate client and asks the DNS its gateway pushes, unless unbraid's filter
    /// takes over the routes' DNS; it takes no connection a peer opens, and two routes on one login share a tunnel.
    #[test]
    fn a_fortigate_route_runs_its_gateway_client() {
        let fg = |id: &str| Route { forti: Some(forti()), ..Route::new(id, Location::default()) };
        let s = plus(example(), vec![fg("fg"), fg("fg2")], &[("com.work", "fg"), ("com.mail", "fg2")]);
        let link = || Link::Forti { server: sv("fg"), profile: forti() };
        let mut l = links(&s);
        l.insert("fg".into(), link());
        l.insert("fg2".into(), link());
        let c = json(&Input { links: l.clone(), ..input(&s) });
        let e = single(c["endpoints"].as_array().unwrap(), |e| e["type"] == "openconnect");
        assert_eq!(
            ("r-fg", "fortinet", "https://vpn.example.com:10443/staff"),
            (e["tag"].as_str().unwrap(), e["flavor"].as_str().unwrap(), e["server"].as_str().unwrap())
        );
        assert_eq!(
            &json!({"type": "openconnect", "tag": "dns-oc-r-fg", "endpoint": "r-fg", "accept_default_resolvers": true}),
            dns_server(&c, "dns-oc-r-fg")
        );
        let work = single(dns_rules(&c), |r| has(&r["package_name"], "com.work"));
        assert_eq!("dns-oc-r-fg", work["server"]);
        let mail = single(dns_rules(&c), |r| has(&r["package_name"], "com.mail"));
        assert_eq!("dns-oc-r-fg", mail["server"], "the second route rides the first one's tunnel");
        assert!(has(&rules(&c)[0]["inbound"], "r-fg"), "{}", rules(&c)[0]);
        assert!(servers(&c).iter().all(|x| x["tag"] != "dns-r-fg"));
        let filtered = Setup {
            prefs: Prefs {
                filter: Filter { id: Some("quad9".into()), routes: true, ..Filter::default() },
                ..s.prefs.clone()
            },
            ..s.clone()
        };
        let c = json(&Input { links: l, ..input(&filtered) });
        assert!(servers(&c).iter().all(|x| x["type"] != "openconnect"), "the filter answers instead");
        assert_ne!(
            link_key(&link()),
            link_key(&Link::Forti { server: sv("fg"), profile: FortiProfile { realm: String::new(), ..forti() } })
        );
    }

    /// Domains and networks typed for a route: saved in one form each, and refused whole while one is neither a domain
    /// of two labels or more nor an IPv4 network of /8 or narrower that isn't this computer's, fake or multicast.
    #[test]
    fn destinations_typed() {
        assert_eq!(
            Some(strs(&["corp.example.com", "10.20.0.0/16", "203.0.113.7/32", "git.example.org"])),
            destinations("Corp.Example.com., 10.20.3.4/16 203.0.113.7\n*.git.example.org corp.example.com")
        );
        assert_eq!(Some(vec![]), destinations("  "));
        for bad in [
            "internal",
            "com",
            "10.0.0.0/7",
            "0.0.0.0/0",
            "127.0.0.1",
            "198.18.5.0/24",
            "239.1.1.1",
            "1.2.3",
            "a_b.example",
        ] {
            assert_eq!(None, destinations(&format!("corp.example.com {bad}")), "{bad}");
        }
    }

    /// A route's domains and networks go through it whichever app reaches them: its networks before the home tunnels
    /// and the local network, its domains looked up on its DNS and sent out through it before any app's rule, their
    /// other lookups to its DNS. Only while the profile in use lists the route; refused while it has no tunnel.
    #[test]
    fn destinations_go_through_their_route() {
        let work = Route {
            destinations: strs(&["corp.example.com", "10.20.0.0/16"]),
            ..route("wk", Location::country("nord", 81, "DE", "Germany"), 3)
        };
        let listed = Setup { added: strs(&["wk"]), ..plus(example(), vec![work.clone()], &[]) };
        let c = compiled(&listed);
        let (route, dns) = (rules(&c), dns_rules(&c));
        let net = route.iter().position(|r| r["ip_cidr"] == json!(["10.20.0.0/16"])).unwrap();
        assert_eq!("r-wk", route[net]["outbound"]);
        let home = route.iter().position(|r| r["outbound"] == "home-ts" && r.get("ip_cidr").is_some()).unwrap();
        let lan = route.iter().position(|r| r["outbound"] == "direct" && r.get("ip_cidr").is_some()).unwrap();
        let resolve = route
            .iter()
            .position(|r| r["domain_suffix"] == json!(["corp.example.com"]) && r["action"] == "resolve")
            .unwrap();
        let app = route.iter().position(|r| r.get("package_name").is_some()).unwrap();
        assert!(net < home && home < lan && lan < resolve && resolve < app, "{net} {home} {lan} {resolve} {app}");
        assert_eq!("dns-r-wk", route[resolve]["server"]);
        assert_eq!(json!({"domain_suffix": ["corp.example.com"], "outbound": "r-wk"}), route[resolve + 1]);
        let fake = dns.iter().position(|r| r["server"] == "fake").unwrap();
        // Answers that can carry a real address are empty: the connection would name no domain.
        let hints = json!({"domain_suffix": ["corp.example.com"], "query_type": ["HTTPS", "SVCB"], "action": "predefined", "rcode": "NOERROR"});
        assert_eq!(hints, dns[fake + 1]);
        assert_eq!(json!({"domain_suffix": ["corp.example.com"], "server": "dns-r-wk"}), dns[fake + 2]);
        // Repeated after each app's lookup, as the home networks are.
        let after = route.iter().rposition(|r| r["ip_cidr"] == json!(["10.20.0.0/16"])).unwrap();
        assert!(after > app);

        let blocked = with_blocked(&listed, true, &["wk"]);
        assert!(rules(&blocked).contains(&json!({"ip_cidr": ["10.20.0.0/16"], "action": "reject", "no_drop": true})));
        assert!(
            rules(&blocked)
                .contains(&json!({"domain_suffix": ["corp.example.com"], "action": "reject", "no_drop": true}))
        );
        assert!(dns_rules(&blocked).contains(&json!({"domain_suffix": ["corp.example.com"], "action": "reject"})));
        assert!(endpoint_tags(&blocked).iter().all(|t| t != "r-wk"));

        // Not listed by the profile in use, used by no app: not connected, and nothing of it applies.
        let unlisted = plus(example(), vec![work], &[]);
        assert!(unlisted.active_routes().iter().all(|r| r.id != "wk"));
        let c = compiled(&unlisted);
        assert!(
            rules(&c).iter().chain(dns_rules(&c)).all(|r| r.get("domain_suffix") != Some(&json!(["corp.example.com"])))
        );
    }

    /// Two routes with overlapping domains or networks: the more specific one wins, whichever route comes first.
    #[test]
    fn the_most_specific_destination_wins() {
        let wide =
            Route { destinations: strs(&["example.com", "10.0.0.0/8"]), ..route("wide", Location::default(), 3) };
        let narrow = Route {
            destinations: strs(&["corp.example.com", "10.20.0.0/16"]),
            ..route("narrow", Location::default(), 4)
        };
        let s = Setup { added: strs(&["wide", "narrow"]), ..plus(example(), vec![wide, narrow], &[]) };
        let c = compiled(&s);
        let at = |k: &str, v: &str, out: &str| {
            rules(&c).iter().position(|r| r[k] == json!([v]) && r["outbound"] == json!(out)).unwrap()
        };
        assert!(at("domain_suffix", "corp.example.com", "r-narrow") < at("domain_suffix", "example.com", "r-wide"));
        assert!(at("ip_cidr", "10.20.0.0/16", "r-narrow") < at("ip_cidr", "10.0.0.0/8", "r-wide"));
        let dns = dns_rules(&c);
        let first = dns.iter().position(|r| r["domain_suffix"] == json!(["corp.example.com"])).unwrap();
        assert!(first < dns.iter().position(|r| r["domain_suffix"] == json!(["example.com"])).unwrap());
    }

    /// The tailnet's domains: looked up on its DNS and sent through Tailscale before any app's route, while it can be
    /// reached; nothing of them while it's off.
    #[test]
    fn domains_go_through_tailscale() {
        let domains = strs(&["corp.example.com", "nas.home.example"]);
        let with = |tailscale: bool| Setup {
            home: Home { tailscale, domains: domains.clone(), ..example().home },
            ..example()
        };
        let c = compiled(&with(true));
        let route = rules(&c);
        let resolve =
            route.iter().position(|r| r["domain_suffix"] == json!(domains) && r["action"] == "resolve").unwrap();
        assert_eq!("dns-tailnet", route[resolve]["server"]);
        assert_eq!(json!({"domain_suffix": domains, "outbound": "home-ts"}), route[resolve + 1]);
        assert_eq!(json!(domains), dns_server(&c, "dns-tailnet")["outside_resolver_domains"]);
        let c = compiled(&Setup { home: Home { domains: vec![], ..with(true).home }, ..example() });
        assert!(dns_server(&c, "dns-tailnet").get("outside_resolver_domains").is_none());
        assert!(resolve < route.iter().position(|r| r.get("package_name").is_some()).unwrap());
        let c = compiled(&with(false));
        assert!(rules(&c).iter().chain(dns_rules(&c)).all(|r| r.get("domain_suffix") != Some(&json!(domains))));
    }

    /// Off lockdown (Android's way), a private network a route carries is routed into the TUN instead of bypassing it
    /// with the local network.
    #[test]
    fn a_private_destination_enters_the_tunnel() {
        let work =
            Route { destinations: strs(&["10.20.0.0/16", "203.0.113.0/24"]), ..route("wk", Location::default(), 3) };
        let c = compiled(&plus(example(), vec![work], &[("com.c", "wk")]));
        let tun = &c["inbounds"][0];
        assert!(has(&tun["route_address"], "10.20.0.0/16") && !has(&tun["route_address"], "203.0.113.0/24"));
    }

    #[test]
    fn golden_destinations() {
        let fg = Route { destinations: strs(&["corp.example.com", "10.20.0.0/16"]), ..g_fg() };
        let se = Route { destinations: strs(&["git.example.org"]), ..g_se() };
        let home = Home { tailscale: true, domains: strs(&["nas.home.example"]), ..Home::default() };
        let s = Setup { home, added: strs(&["fg"]), ..g_setup(vec![g_nl(), fg, se], "nl", &[("firefox", "se")]) };
        golden("destinations", Golden { ts_suffix: Some("tail1234.ts.net"), ..g(s) });
    }

    /// Websites and blocked apps beside domains and networks, the names of the two in one order.
    #[test]
    fn golden_websites() {
        let fg = Route { destinations: strs(&["corp.example.com", "10.20.0.0/16"]), ..g_fg() };
        let sites = pairs(&[
            ("example.com", BLOCK),
            ("example.org", "se"),
            ("bank.example", DIRECT),
            ("wiki.corp.example.com", "se"),
            ("corp.example.com", "se"), // the FortiGate's
            ("printer.lan", "se"),      // the local network's
            ("gone.example", "gone"),
        ]);
        let home = Home { tailscale: true, domains: strs(&["nas.home.example"]), ..Home::default() };
        let apps = [("firefox", "se"), ("steam", BLOCK), ("spotify", DIRECT)];
        let s = Setup { home, sites, added: strs(&["fg"]), ..g_setup(vec![g_nl(), fg, g_se()], "nl", &apps) };
        golden("websites", Golden { ts_suffix: Some("tail1234.ts.net"), ..g(s) });
    }

    /// The user's DNS rules through both home tunnels, the tailnet's in every shape, and own servers at home and not.
    #[test]
    fn golden_local_names() {
        let fg = Route { destinations: strs(&["corp.example.com", "10.20.0.0/16"]), ..g_fg() };
        let at = |addr: &str, tailnet: bool| TsDnsServer { addr: addr.into(), tailnet };
        let theirs = |names: &str, servers: &[TsDnsServer]| TsDnsRoute {
            names: names.into(),
            servers: servers.to_vec(),
            applies: true,
        };
        let routes = vec![
            theirs("office.example", &[at("100.64.0.53", true)]),
            theirs("self.example", &[]),
            theirs("public.example", &[at("8.8.8.8", false)]),
            theirs("odd.example", &[at("https://dns.example/dns-query", false)]),
            theirs("printer.lan", &[at("100.64.0.53", true)]),
        ];
        let home = Home {
            tailscale: true,
            subnets: strs(&["192.168.1.0/24"]),
            wg: Some(home_peer()),
            ts_dns: Some(TailnetDns {
                control_url: "https://controlplane.tailscale.com".into(),
                tailnet: "example.com".into(),
                user: "1".into(),
                routes,
                confirmed: true,
            }),
            ..Home::default()
        };
        let rule = |names: &str, server: &str, via: &str| DnsRule {
            names: names.into(),
            server: server.into(),
            via: via.into(),
        };
        let filter = Filter {
            id: Some(OWN.into()),
            value: "192.168.1.53, tls://dns.example.org".into(),
            routes: true,
            ..Filter::default()
        };
        let prefs = Prefs {
            dns_rules: vec![
                rule("lan", "192.168.1.1", "ts"),
                rule("example.com", "192.168.178.1", "wg"),
                rule("gone.example", "172.31.0.1", "ts"),
            ],
            filter,
            ..Prefs::default()
        };
        let sites = pairs(&[("ads.example.com", BLOCK), ("example.org", "se")]);
        let apps = [("firefox", "se"), ("steam", BLOCK), ("spotify", DIRECT)];
        let s = Setup { home, prefs, sites, added: strs(&["fg"]), ..g_setup(vec![g_nl(), fg, g_se()], "nl", &apps) };
        golden("local-names", Golden { ts_suffix: Some("tail1234.ts.net"), ..g(s) });
    }

    #[test]
    fn golden_tailscale_exit() {
        golden(
            "tailscale-exit",
            Golden { login: true, ..g(g_setup(vec![g_nl(), g_ts()], "nl", &[("firefox", "ts")])) },
        );
    }

    #[test]
    fn golden_home_tailnet() {
        let home = Home {
            tailscale: true,
            subnets: strs(&["192.168.178.0/24", "10.42.0.0/16", "8.8.8.0/24"]),
            ..Home::default()
        };
        let s = Setup { home, ..g_setup(vec![g_nl()], "nl", &[("firefox", DIRECT)]) };
        golden("home-tailnet", Golden { ts_suffix: Some("tail1234.ts.net"), fake_block: 5, ..g(s) });
    }

    #[test]
    fn golden_headscale() {
        let home = Home {
            tailscale: true,
            ts_auth_key: Some("tskey-auth-golden".into()),
            ts_control_url: Some("https://hs.example.org".into()),
            subnets: strs(&["192.168.1.0/24"]),
            ts_suffix_allowed: Some("corp.example".into()),
            ..Home::default()
        };
        let s = Setup { home, ..g_setup(vec![g_nl(), g_ts()], "nl", &[("firefox", "ts")]) };
        golden("headscale", Golden { ts_suffix: Some("corp.example"), login: true, ..g(s) });
    }

    /// NetBird beside Tailscale, a FortiGate with networks and domains of its own, one exit device, a filter server and a
    /// name behind it, and its server's DNS rules.
    #[test]
    fn golden_netbird() {
        let rule = |names: &str, servers: &[&str]| TsDnsRoute {
            names: names.into(),
            servers: servers.iter().map(|a| TsDnsServer { addr: a.to_string(), tailnet: true }).collect(),
            applies: true,
        };
        let home = Home {
            tailscale: true,
            netbird: true,
            nb_management_url: Some("https://nb.example.org".into()),
            nb_private_key: Some(KEY.into()),
            nb_host: Some("laptop".into()),
            nb_suffix_allowed: Some("nb.example.org".into()),
            nb_dns: vec![rule("corp.example", &["192.168.50.53:53"]), rule("work.example", &["192.168.50.53:53"])],
            ..Home::default()
        };
        let forti = Route { destinations: strs(&["10.20.0.0/16", "work.example"]), ..g_fg() };
        let exit = Route { nb_exit: Some("exit-home".into()), hue: 7, ..Route::new("nb", Location::default()) };
        let filter = Filter { id: Some(OWN.into()), value: "192.168.50.54".into(), routes: true, ..Filter::default() };
        let lab = DnsRule { names: "lab".into(), server: "192.168.50.55".into(), via: dns_rules::VIA_NB.into() };
        let s = Setup {
            home,
            prefs: Prefs { filter, dns_rules: vec![lab], ..Prefs::default() },
            ..g_setup(vec![g_nl(), forti, exit], "nl", &[("firefox", "nb"), ("steam", "fg"), ("spotify", DIRECT)])
        };
        let nb_nets = NbNets { own: Some("100.101.0.0/16".into()), routed: strs(&["10.0.0.0/8", "192.168.50.0/24"]) };
        golden("netbird", Golden { ts_suffix: Some("tail1234.ts.net"), nb_nets, ..g(s) });
    }

    #[test]
    fn golden_home_pause() {
        let s = at_home("192.168.178.53", true, &["My house"]);
        let s = Setup { home: s.home, prefs: s.prefs, ..g_setup(vec![g_nl(), g_se()], "nl", &[("firefox", "se")]) };
        golden("home-pause", Golden { ts_suffix: Some("tail1234.ts.net"), ..g(s) });
    }

    #[test]
    fn golden_home_wireguard() {
        let wg = WgPeer {
            preshared_key: Some(PUB.into()),
            dns: strs(&["192.168.178.1"]),
            keepalive: Some(15),
            ..WgPeer::new(
                "Home",
                KEY,
                strs(&["192.168.178.201/24"]),
                PUB,
                "abc.myfritz.net:51820",
                strs(&["192.168.178.0/24", "0.0.0.0/0"]),
            )
        };
        golden(
            "home-wireguard",
            g(Setup { home: Home { wg: Some(wg), ..Home::default() }, ..g_setup(vec![g_nl()], "nl", &[]) }),
        );
    }

    #[test]
    fn golden_direct_default() {
        golden(
            "direct-default",
            g(g_setup(
                vec![g_nl(), g_se()],
                DIRECT,
                &[("firefox", "nl"), ("/usr/bin/curl", "se"), ("spotify", DIRECT)],
            )),
        );
    }

    /// An app on a route that no longer exists, with ping let out on the normal connection.
    #[test]
    fn golden_own_choices() {
        let s = Setup {
            prefs: Prefs { direct_ping: true, ..Prefs::default() },
            ..g_setup(
                vec![g_nl(), g_fg()],
                DIRECT,
                &[("firefox", "nl"), ("steam", "fg"), ("/usr/bin/curl", "gone"), ("spotify", DIRECT)],
            )
        };
        golden("own-choices", g(s));
    }

    #[test]
    fn golden_blocking_dns() {
        use crate::providers::{AUTO, MTU_OPT, PORT_OPT};
        let s = Setup {
            opts: IndexMap::from([(
                "mullvad".to_string(),
                pairs(&[(PORT_OPT, AUTO), (MTU_OPT, AUTO), ("adult", "on")]),
            )]),
            ..g_setup(vec![g_nl(), Route { filter: Some(true), ..g_se() }], "nl", &[("firefox", "se")])
        };
        golden("blocking-dns", g(s));
    }

    #[test]
    fn golden_custom_dns() {
        let filter = Filter {
            id: Some(OWN.into()),
            value: "tls://dns.example.org".into(),
            routes: true,
            direct: true,
            direct_apps: true,
            apps: IndexMap::from([("steam".to_string(), false)]),
        };
        let s = Setup {
            prefs: Prefs { filter, ..Prefs::default() },
            ..g_setup(
                vec![g_nl(), g_im()],
                DIRECT,
                &[("firefox", "nl"), ("thunderbird", "im"), ("spotify", DIRECT), ("steam", DIRECT)],
            )
        };
        golden("custom-dns", g(s));
    }

    #[test]
    fn golden_lan_off_quad9() {
        let prefs = Prefs {
            lan: false,
            filter: Filter { id: Some("quad9".into()), routes: true, ..Filter::default() },
            ..Prefs::default()
        };
        golden("lan-off-quad9", g(Setup { prefs, ..g_setup(vec![g_nl(), g_se()], "nl", &[("firefox", "se")]) }));
    }

    #[test]
    fn golden_testing_route() {
        let s =
            Setup { testing: IndexSet::from(["ch".to_string()]), ..g_setup(vec![g_nl(), g_se(), g_ch()], "nl", &[]) };
        golden("testing-route", Golden { step: &[("airvpn|185.3.3.3", 1)], ..g(s) });
    }

    #[test]
    fn golden_blocked() {
        let s = g_setup(vec![g_nl(), g_se(), g_ch()], "nl", &[("firefox", "ch"), ("steam", "se")]);
        golden("blocked", Golden { refused: &[("nl", "Sign in to NordVPN"), ("se", "Sign in to Mullvad")], ..g(s) });
    }

    /// The same setup with neither it nor the one before it starting: only Direct apps get out.
    #[test]
    fn golden_offline() {
        let s = g_setup(vec![g_nl(), g_se(), g_fg()], "nl", &[("firefox", "fg"), ("steam", "se"), ("spotify", DIRECT)]);
        golden("offline", Golden { offline: true, ..g(s) });
    }

    /// A setup 2.8.2 saved, sealed with the key 0, 1, …, 31: every kind of route, domains and networks through two of
    /// them, a VPN's own DNS, three DNS servers and two profiles. Each profile compiles to that version's own config, plus
    /// the newer `outside_resolver_domains`.
    #[test]
    fn golden_saved_by_2_8_2() {
        let dir = tempfile::tempdir().unwrap();
        for f in ["setup.bin", "accounts.bin"] {
            let saved = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/store/2.8.2/");
            std::fs::copy(format!("{saved}{f}"), dir.path().join(f)).unwrap();
        }
        let key: [u8; 32] = std::array::from_fn(|i| i as u8);
        let store = crate::store::Store::new(dir.path(), Box::new(move |_| Ok(key)));
        assert_eq!(None, *store.unreadable.borrow());
        assert_eq!(["nord", "mullvad"], store.current_accounts().keys().collect::<Vec<_>>()[..]);
        let s = store.current();
        assert_eq!((8, 4, 2), (s.routes.len(), s.servers.len(), s.profiles.len()));
        assert_eq!(None, s.prefs.stats_sites, "that version's statistics left websites out: it is still to be asked");
        for (name, s) in [("saved-work", s.clone()), ("saved-home", s.view_as(Some("Home")))] {
            golden(name, Golden { ts_suffix: Some("tail1234.ts.net"), login: true, ..g(s) });
        }
    }

    #[test]
    fn golden_raw_lan() {
        let home = Home { tailscale: true, subnets: strs(&["192.168.178.0/24"]), ..Home::default() };
        let s = Setup { home, ..g_setup(vec![g_nl(), g_se()], "nl", &[("firefox", "se"), ("spotify", DIRECT)]) };
        golden("raw-lan", Golden { linux: false, ..g(s) });
    }

    /// The fallback cache's keys are the earlier app's, so the tunnels it saved are found again.
    #[test]
    fn golden_cache_keys() {
        let want: IndexMap<String, String> = serde_json::from_str(&fixture("golden-cache-keys.json")).unwrap();
        let pin = Route::new(
            "pin",
            Location {
                provider: "mullvad".into(),
                country_code: Some("SE".into()),
                pinned: Some(g_server("SE-GOT-1", "185.2.2.2")),
                ..Location::default()
            },
        );
        for r in [g_nl(), g_se(), g_ch(), g_nlo(), pin] {
            assert_eq!(want[&r.id], crate::link_picker::cache_key(&r), "{}", r.id);
        }
    }

    fn endpoint<'c>(c: &'c Value, tag: &str) -> &'c Value {
        single(c["endpoints"].as_array().unwrap(), |e| e["tag"] == tag)
    }

    fn outbound<'c>(c: &'c Value, tag: &str) -> &'c Value {
        single(c["outbounds"].as_array().unwrap(), |o| o["tag"] == tag)
    }

    /// `l` with its peer changed by `f`.
    fn peer_with(l: &Link, f: impl FnOnce(&mut WgPeer)) -> Link {
        let mut l = l.clone();
        if let Link::Wg { peer, .. } = &mut l {
            f(peer);
        }
        l
    }

    fn v2ray() -> Vmess {
        Vmess { server: "149.22.83.102".into(), port: 80, uuid: "27de860d-5601-412d-8b71-baa048a94b98".into() }
    }

    fn hop() -> SsHop {
        SsHop {
            server: "198.51.100.7".into(),
            port: 8388,
            method: "aes-256-gcm".into(),
            password: "a-strong-password".into(),
        }
    }

    /// Two routes: "b", the default, through "a".
    fn through() -> Setup {
        let a = Route::new("a", Location::country("nord", 1, "NL", "Netherlands"));
        let b = route("b", Location::country("nord", 2, "DE", "Germany"), 1);
        Setup { routes: vec![a, Route { via: Some("a".into()), ..b }], default_route: "b".into(), ..Setup::default() }
    }

    /// The links of [`through`], each with a key of its own.
    fn through_links() -> IndexMap<String, Link> {
        [("a", KEY), ("b", PUB)].map(|(id, key)| (id.to_string(), wg_link(sv(id), nord::peer(&sv(id), key)))).into()
    }

    fn ported(s: &Setup, links: &IndexMap<String, Link>) -> IndexMap<String, Link> {
        crate::link_picker::ported(s, links, &Default::default())
    }

    fn with_links(s: &Setup, links: IndexMap<String, Link>) -> Input {
        Input { links, ..input(s) }
    }

    /// A Via that can't work isn't saved, with the reason, nor one that takes the way from a route going through this one;
    /// it can always be cleared.
    #[test]
    fn a_via_that_breaks_a_route_is_refused() {
        let on = |id: &str| Route::new(id, Location::country("nord", 1, "NL", id));
        let peer = WgPeer { endpoint: "vpn.example.com:51820".into(), ..home_peer() };
        let named = Route { wg: Some(peer), ..Route::new("n", Location::default()) };
        let s = Setup { routes: vec![on("a"), on("b"), on("c"), named], default_route: "b".into(), ..Setup::default() };
        assert!(s.with_via("n", Some("a"), false).unwrap_err().contains("needs a server address, not a name"));
        let two = s.with_via("b", Some("a"), false).unwrap();
        assert_eq!(Some("a"), two.route(Some("b")).unwrap().via.as_deref());
        let why = two.with_via("a", Some("c"), false).unwrap_err();
        assert_eq!("b can go through a route that goes straight to its server only", why);
        assert_eq!(s, two.with_via("b", None, true).unwrap());
        // One that didn't work before isn't what the change breaks.
        let mut bad = two.clone();
        bad.routes[1].ts_exit = Some("100.64.0.1".into());
        assert!(bad.with_via("a", Some("c"), false).is_ok());
        bad.routes[3].via = Some("a".into());
        assert!(bad.with_via("n", None, false).is_ok());
    }

    /// The exit's packets fit what its entry carries, by both routes' settings; in one that isn't WireGuard, the least.
    #[test]
    fn a_vias_size_follows_its_entry() {
        let mut s = through();
        s.routes[1].loc.provider = "mullvad".into();
        let sizes = |entry: &str, exit: &str| {
            let of = |v: &str| pairs(&[("mtu", v)]);
            let s = Setup { opts: [("nord".into(), of(entry)), ("mullvad".into(), of(exit))].into(), ..s.clone() };
            let c = json(&with_links(&s, ported(&s, &through_links())));
            ["r-a", "r-b"].map(|t| endpoint(&c, t)["mtu"].as_i64().unwrap())
        };
        assert_eq!([1280, 1200], sizes("auto", "1400"));
        assert_eq!([1400, 1320], sizes("1400", "1400"));
        assert_eq!([1400, 1280], sizes("1400", "1280"));
    }

    /// The second tunnel goes through the first, which runs with no app of its own and carries only that; its packets
    /// are smaller, to fit. A FortiGate can be the first.
    #[test]
    fn a_via_goes_through_the_first_tunnel() {
        let s = through();
        let links = ported(&s, &through_links());
        let c = json(&with_links(&s, links));
        assert_eq!((&json!("r-a"), &json!(1200)), (&endpoint(&c, "r-b")["detour"], &endpoint(&c, "r-b")["mtu"]));
        assert_eq!((&Value::Null, &json!(1280)), (&endpoint(&c, "r-a")["detour"], &endpoint(&c, "r-a")["mtu"]));
        assert!(rules(&c).iter().all(|r| r["outbound"] != "r-a"), "nothing goes out at the first one");
        assert_eq!("r-b", c["route"]["final"]);
        assert_eq!("r-b", dns_server(&c, "dns-r-b")["detour"]);

        let first = Route { forti: Some(forti()), ..Route::new("a", Location::default()) };
        let s = Setup { routes: vec![first, s.routes[1].clone()], ..s };
        let mut links = through_links();
        links.insert("a".into(), Link::Forti { server: sv("a"), profile: forti() });
        let c = json(&with_links(&s, ported(&s, &links)));
        assert_eq!("r-a", endpoint(&c, "r-b")["detour"]);
        assert_eq!("openconnect", endpoint(&c, "r-a")["type"]);
    }

    /// Never sent straight to its server: with the first tunnel blocked, the second can't be compiled at all.
    #[test]
    fn a_via_without_its_first_tunnel_is_refused() {
        let s = through();
        let links = ported(&s, &through_links());
        let i = Input { blocked: IndexSet::from(["a".to_string()]), ..with_links(&s, links) };
        assert!(compile(&i).unwrap_err().to_string().contains("its Via isn't connected"));
    }

    /// The first route's own domains and networks are not carried by a tunnel that is up only for another to go through.
    #[test]
    fn a_first_tunnel_brings_no_networks_of_its_own() {
        let nets = |r: Route| Route { destinations: strs(&["10.77.0.0/16", "corp.example.com"]), ..r };
        let s = with_route(&through(), "a", nets);
        assert!(!raw(&with_links(&s, ported(&s, &through_links()))).contains("10.77.0.0/16"));
        let listed = Setup { added: strs(&["a"]), ..s };
        let c = json(&with_links(&listed, ported(&listed, &through_links())));
        assert!(rules(&c).iter().any(|r| r["ip_cidr"] == json!(["10.77.0.0/16"]) && r["outbound"] == "r-a"));
        assert!(rules(&c).iter().any(|r| r["domain_suffix"] == json!(["corp.example.com"]) && r["outbound"] == "r-a"));
    }

    /// One key on one server by two paths (straight and through another route, plain and in a disguise, straight and by the
    /// provider's multi-hop) is never one shared tunnel: the later one gives way.
    #[test]
    fn one_server_by_two_paths_is_a_clash() {
        let set = |v: &[&str]| -> IndexSet<String> { v.iter().map(|s| s.to_string()).collect() };
        let s = through();
        let links = through_links();
        let c = route("c", Location::country("nord", 2, "DE", "Germany"), 2);
        let both = plus(s.clone(), vec![c], &[("x", "c")]);
        let with = |id: &str, l: Link| {
            let mut out = links.clone();
            out.insert(id.into(), l);
            out
        };
        assert_eq!(set(&["c"]), clashes(&both, &with("c", links["b"].clone())));
        assert!(shared(&both, &with("c", links["b"].clone()), &IndexSet::new()).is_err());

        let straight = with_route(&both, "b", |r| Route { via: None, ..r });
        let same = shared(&straight, &with("c", links["b"].clone()), &IndexSet::new()).unwrap();
        assert_eq!((&"r-b".to_string(), &"r-b".to_string()), (&same["b"], &same["c"]), "one tunnel without the Via");
        for other in [
            peer_with(&links["b"], |p| p.vmess = Some(v2ray())),
            peer_with(&links["b"], |p| p.ss = Some(hop())),
            peer_with(&links["b"], |p| p.junk = 5),
            // The engine would get two tunnels of two sizes.
            peer_with(&links["b"], |p| p.mtu = MTU_MIN),
        ] {
            assert_eq!(set(&["c"]), clashes(&straight, &with("c", other)));
        }
        // Forwarded from another server: another address, the same server and key.
        let mut by_hop = peer_with(&links["b"], |p| p.endpoint = "198.51.100.1:4000".into());
        if let Link::Wg { ways, .. } = &mut by_hop {
            *ways = Ways { hop_entry: Some("198.51.100.1".into()), ..Ways::default() };
        }
        assert_eq!(set(&["c"]), clashes(&straight, &with("c", by_hop.clone())));
        let mut turned = links.clone();
        turned.insert("c".into(), links["b"].clone());
        turned.insert("b".into(), by_hop.clone());
        assert_eq!(set(&["b"]), clashes(&straight, &turned), "the straight one stays, whichever comes first");
        let other = peer_with(&by_hop, |p| p.endpoint = "198.51.100.2:4000".into());
        turned.insert("c".into(), other);
        assert_eq!(set(&["c"]), clashes(&straight, &turned), "of two by multi-hop the later gives way");
    }

    /// A tunnel in a disguise goes through its own V2Ray or Shadowsocks hop, which the engine accepts; one that can't be
    /// used never reaches it, and no message names the password.
    #[test]
    fn a_disguised_tunnel_goes_through_its_hop() {
        let s = with_route(&through(), "b", |r| Route { via: None, ..r });
        let s = Setup { apps: pairs(&[("com.a", "a")]), ..s };
        let links = through_links();
        let b = |f: &dyn Fn(&mut WgPeer)| {
            let mut out = links.clone();
            out.insert("b".into(), peer_with(&links["b"], f));
            with_links(&s, out)
        };
        let refused = |f: &dyn Fn(&mut WgPeer)| compile(&b(f)).unwrap_err().to_string();

        let c = json(&b(&|p| p.vmess = Some(v2ray())));
        assert_eq!((&json!("v2-r-b"), &Value::Null), (&endpoint(&c, "r-b")["detour"], &endpoint(&c, "r-a")["detour"]));
        let o = outbound(&c, "v2-r-b");
        assert_eq!(
            json!(["vmess", "149.22.83.102", 80, v2ray().uuid, "http"]),
            json!([o["type"], o["server"], o["server_port"], o["uuid"], o["transport"]["type"]])
        );
        for bad in [
            Vmess { uuid: "x".into(), ..v2ray() },
            Vmess { server: "10.0.0.1".into(), ..v2ray() },
            Vmess { port: 0, ..v2ray() },
        ] {
            assert_eq!("Invalid V2Ray server", refused(&|p| p.vmess = Some(bad.clone())));
        }

        let c = json(&b(&|p| p.ss = Some(hop())));
        let e = endpoint(&c, "r-b");
        assert_eq!(
            json!(["ss-r-b", "127.0.0.1", 51820]),
            json!([e["detour"], e["peers"][0]["address"], e["peers"][0]["port"]]),
            "WireGuard runs on the server the hop goes to"
        );
        let o = outbound(&c, "ss-r-b");
        assert_eq!(
            json!(["shadowsocks", "198.51.100.7", 8388, "aes-256-gcm", "udp"]),
            json!([o["type"], o["server"], o["server_port"], o["method"], o["network"]])
        );
        for bad in [
            SsHop { server: "10.0.0.1".into(), ..hop() },
            SsHop { port: 0, ..hop() },
            SsHop { method: "rc4-md5".into(), ..hop() },
            SsHop { password: String::new(), ..hop() },
        ] {
            assert_eq!("Invalid Shadowsocks hop", refused(&|p| p.ss = Some(bad.clone())));
        }
        let no_port = refused(&|p| (p.ss, p.endpoint) = (Some(hop()), "1.2.3.4:x".into()));
        assert!(no_port.contains("Invalid WireGuard port for its Shadowsocks hop"), "never 51820 instead: {no_port}");
        let two = refused(&|p| (p.ss, p.vmess) = (Some(hop()), Some(v2ray())));
        assert!(two.contains("can't use two disguises"), "{two}");
    }

    /// Together, as the engine checks them: a Via with a quantum-safe key and junk packets, beside a disguised tunnel. A
    /// disguise with a Via is refused instead.
    #[test]
    fn via_junk_and_a_disguise_together() {
        let c = route("c", Location::country("nord", 3, "FR", "France"), 2);
        let s = Setup { opts: opts("nord", JUNK_OPT, "on"), ..plus(through(), vec![c], &[("x", "c")]) };
        let mut links = through_links();
        links.insert("b".into(), peer_with(&links["b"], |p| p.preshared_key = Some(PUB.into())));
        let mut links = ported(&s, &links);
        let third = wg_link(sv("c"), nord::peer(&sv("c"), KEY));
        links.insert("c".into(), peer_with(&third, |p| p.vmess = Some(v2ray())));
        let c = json(&with_links(&s, links.clone()));
        let b = endpoint(&c, "r-b");
        assert_eq!(json!(["r-a", 5, PUB]), json!([b["detour"], b["junk"], b["peers"][0]["pre_shared_key"]]));
        assert_eq!((&json!(5), &json!("v2-r-c")), (&endpoint(&c, "r-a")["junk"], &endpoint(&c, "r-c")["detour"]));
        assert_eq!(Value::Null, endpoint(&c, "r-c")["junk"]);
        for disguise in [|p: &mut WgPeer| p.vmess = Some(v2ray()), |p: &mut WgPeer| p.ss = Some(hop())] {
            let mut links = links.clone();
            links.insert("b".into(), peer_with(&links["b"], disguise));
            let e = compile(&with_links(&s, links)).unwrap_err().to_string();
            assert!(e.contains("Disguise doesn't work with Via yet"), "{e}");
        }
    }

    /// Junk packets follow the provider page's switch, for its own tunnels only.
    #[test]
    fn junk_packets_follow_the_provider_page() {
        let own = Route { wg: Some(home_peer()), ..Route::new("own", Location::default()) };
        let s = Setup {
            routes: vec![nl(), own],
            default_route: "nl".into(),
            apps: pairs(&[("com.a", "own")]),
            ..Setup::default()
        };
        let junk = |s: &Setup| {
            let c = json(&with_links(s, ported(s, &links(s))));
            [endpoint(&c, "r-nl")["junk"].clone(), endpoint(&c, "r-own")["junk"].clone()]
        };
        assert_eq!([Value::Null, Value::Null], junk(&s));
        assert_eq!([json!(5), Value::Null], junk(&Setup { opts: opts("nord", JUNK_OPT, "on"), ..s.clone() }));
        assert_eq!([Value::Null, Value::Null], junk(&Setup { opts: opts("mullvad", JUNK_OPT, "on"), ..s.clone() }));
        // However many a tunnel asks for, a burst stays small.
        let many = links(&s).iter().map(|(id, l)| (id.clone(), peer_with(l, |p| p.junk = 400))).collect();
        assert_eq!(16, endpoint(&json(&with_links(&s, many)), "r-nl")["junk"]);
    }
}
