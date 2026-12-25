//! Chooses the tunnel each active route runs. Kept free of the engine and the window so it can be tested.

use crate::addr;
use crate::compiler::{CLASH, clashes};
use crate::dns_rules::Rules;
use crate::error::{Error, Result};
use crate::model::{BLOCK, DIRECT, Link, Location, Route, Server, Setup, WgPeer};
use crate::providers::{AUTO_PROTOCOL, ENTRY_OPT, MTU_MIN, MTU_OPT, PORT_OPT, Provider, mtu, nord};
use crate::sites::applied;
use crate::store::same_account;
use indexmap::{IndexMap, IndexSet};
use std::collections::BTreeMap;

/// What an offline pick's route that needs its provider for a tunnel fails with; see [`waiting`].
pub const WAITING: &str = "waiting for a server";

/// Whether `e` is an offline pick's route that needs its provider for a tunnel.
pub fn waiting(e: &Error) -> bool {
    matches!(e, Error::Fail(m) if m == WAITING)
}

/// Automatic's port steps on this network: how many ports a server ([`server_key`]), or a route that left a dead one
/// ([`route_step_key`]), has moved past; and the routes on OpenVPN TCP since every port failed ([`tcp_key`]).
pub type Steps = IndexMap<String, usize>;

/// `blocked`: routes that got no tunnel, with why; their apps are blocked until one is found
/// ([`crate::compiler::Input::blocked`]).
#[derive(Clone, Debug)]
pub struct Picked {
    pub links: IndexMap<String, Link>,
    pub remember: IndexMap<String, Link>,
    pub blocked: IndexMap<String, Error>,
}

/// The server `l` of route `r` runs on, by its provider and address.
pub fn server_key(r: &Route, l: &Link) -> String {
    format!("{}|{}", r.loc.provider, server_id(l.server()))
}

/// Route `r`'s own count of Automatic's port steps, carried when a dead route moves to another server ([`step_of`]).
/// Tied to where it goes: a route the user moves to another provider or place starts over.
pub fn route_step_key(r: &Route) -> String {
    let l = &r.loc;
    let place = (&l.country_code, l.country_id, l.city_id, &l.region, &l.group);
    format!("route|{}|{}|{place:?}", r.id, l.provider)
}

/// The port step tunnel `l` of route `r` takes: its server's, or the step the route brought from a dead server when it
/// is `alone` on this one. Routes sharing a server always take the server's step, so they never get two ports.
pub fn step_of(step: &Steps, r: &Route, l: &Link, alone: bool) -> usize {
    let of = |key: &str| step.get(key).copied().unwrap_or(0);
    let server = of(&server_key(r, l));
    if alone { server.max(of(&route_step_key(r))) } else { server }
}

/// Where route `r`, on the Automatic protocol ([`AUTO_PROTOCOL`]), is noted as moved on to OpenVPN TCP. Tied to where
/// it goes, as [`route_step_key`] is, and to its pinned server: one that was down says nothing of the next.
pub fn tcp_key(r: &Route) -> String {
    let pin = r.loc.pinned.as_ref().map(|s| pin_key(&r.loc.provider, s)).unwrap_or_default();
    format!("tcp|{}|{pin}", route_step_key(r))
}

/// Whether `r` is on the Automatic protocol.
pub fn automatic(r: &Route) -> bool {
    !r.imported() && r.loc.protocol.as_deref() == Some(AUTO_PROTOCOL)
}

/// Whether `r` goes over to OpenVPN TCP when WireGuard fails: on Automatic, with an account that can use it.
pub fn falls_back<'p>(
    r: &Route,
    accounts: &IndexMap<String, String>,
    providers: &dyn Fn(&str) -> Option<&'p dyn Provider>,
) -> bool {
    let p = providers(&r.loc.provider).zip(accounts.get(&r.loc.provider));
    automatic(r) && p.is_some_and(|(p, acc)| p.falls_back(acc))
}

/// Where `r` goes, with Automatic as the protocol it uses now: OpenVPN TCP (`tcp`) or WireGuard (none).
fn resolved(r: &Route, tcp: bool) -> Location {
    let now = tcp.then(|| "openvpn_tcp".to_string());
    Location { protocol: if automatic(r) { now } else { r.loc.protocol.clone() }, ..r.loc.clone() }
}

/// Whether `l`, kept or saved, is of the protocol `r` uses now.
fn of_protocol(r: &Route, l: &Link, tcp: bool) -> bool {
    !automatic(r) || matches!(l, Link::Ovpn { .. }) == tcp
}

/// Whether route `id`'s tunnel is the only one of `links` on its server ([`server_key`]).
pub fn alone(setup: &Setup, links: &IndexMap<String, Link>, id: &str) -> bool {
    let key = |id: &str| Some(server_key(setup.route(Some(id))?, links.get(id)?));
    let mine = key(id);
    mine.is_none() || links.keys().filter(|o| key(o) == mine).count() <= 1
}

/// A pinned server as its provider finds it again: by host name, and where many servers share one (AirVPN has one per
/// country), by name too. Proton VPN also names several servers per host, but finds one again by its address too, so it
/// isn't among the providers with `shared_hosts`.
fn pin_key(provider: &str, s: &Server) -> String {
    let name = if ["airvpn", "proton", "proton-free"].contains(&provider) { s.name.as_str() } else { "" };
    format!("{provider}|{}|{name}", s.host)
}

/// What a pinned server no longer offered is remembered by: that server on that protocol. NordVPN's lists differ by
/// protocol, so one without it rules out only the routes on it. None for a route without a pinned server.
pub fn gone_key(l: &Location) -> Option<String> {
    let mode = if l.provider == "nord" { nord::tech(l) } else { l.protocol.clone().unwrap_or_default() };
    Some(format!("{}|{mode}", pin_key(&l.provider, l.pinned.as_ref()?)))
}

/// The fallback cache's key for `r`: its provider, its place and its pinned server (a pinned route is its own entry, so
/// it can never inherit another server's tunnel). The place is written as the earlier
/// app wrote it, so the tunnels it saved are found again.
pub fn cache_key(r: &Route) -> String {
    let l = &r.loc;
    let text = |v: &Option<String>| v.clone().unwrap_or_else(|| "null".into());
    let number = |v: Option<i32>| v.map_or_else(|| "null".into(), |n| n.to_string());
    format!(
        "{}|Location(provider={}, countryId={}, countryCode={}, country={}, cityId={}, city={}, region={}, group={}, protocol={}, pinned=null)|{}",
        l.provider,
        l.provider,
        number(l.country_id),
        text(&l.country_code),
        text(&l.country),
        number(l.city_id),
        text(&l.city),
        text(&l.region),
        text(&l.group),
        text(&l.protocol),
        l.pinned.as_ref().map(pin_id).unwrap_or_default()
    )
}

fn server_id(s: &Server) -> String {
    if s.ip.is_empty() { s.host.clone() } else { s.ip.clone() }
}

/// A pin without its address is its name too: AirVPN gives every server of a country one host name.
fn pin_id(s: &Server) -> String {
    if s.ip.is_empty() { format!("{}|{}", s.host, s.name) } else { s.ip.clone() }
}

/// `r`'s saved tunnel; a pinned route's only while it is that very server's.
fn saved<'l>(r: &Route, last: &'l IndexMap<String, Link>) -> Option<&'l Link> {
    let same = |l: &&Link| {
        let key = |s| pin_key(&r.loc.provider, s);
        r.loc.pinned.as_ref().is_none_or(|pin| key(pin) == key(l.server()))
    };
    last.get(&cache_key(r)).filter(same)
}

/// The part of `s` before its last `c`, or all of it.
fn before_last(s: &str, c: char) -> &str {
    s.rsplit_once(c).map_or(s, |(b, _)| b)
}

/// Imported configs as they are; provider routes keep the current server if the route's location didn't change, else
/// get their last one while it is still among the best (one-key providers, see `again`), else the best now, falling
/// back to the last good one if the API is down. An unpinned route that lands on a server another route already uses is
/// moved to a different server of its location. A pinned route is never moved: it shares that server's tunnel (see
/// [`crate::compiler`]) or fails. A route that fails (signed out, refused, unreachable) is [`Picked::blocked`]: the
/// others still run.
///
/// `avoid`: servers ("provider|ip") to stay away from, ones that just stopped answering. `refused`: routes whose provider
/// refused the account it still has, blocked as they are and never given a cached tunnel. `offline`: no provider calls;
/// a route without a tunnel it can keep is blocked, for a policy to install before them. `step`: the port steps the
/// tunnels are installed with ([`ported`]), and what the Automatic protocol is now ([`tcp_key`]).
#[allow(clippy::too_many_arguments)]
pub fn pick<'p>(
    setup: &Setup,
    keep: &IndexMap<String, Link>,
    applied: Option<&Setup>,
    applied_accounts: &IndexMap<String, String>,
    accounts: &IndexMap<String, String>,
    last: &IndexMap<String, Link>,
    avoid: &IndexSet<String>,
    refused: &IndexMap<String, Error>,
    offline: bool,
    step: &Steps,
    providers: &dyn Fn(&str) -> Option<&'p dyn Provider>,
) -> Picked {
    let mut used = avoid.clone();
    let mut out: IndexMap<String, Link> = IndexMap::new();
    let mut blocked: IndexMap<String, Error> = IndexMap::new();
    for r in setup.active_routes() {
        if let Some(e) = refused.get(&r.id) {
            blocked.insert(r.id.clone(), e.clone());
            continue;
        }
        let link = if let Some(w) = &r.wg {
            Ok(Link::Wg {
                server: Server {
                    name: w.name.clone(),
                    host: before_last(&w.endpoint, ':').into(),
                    public_key: w.public_key.clone(),
                    ..Server::default()
                },
                peer: w.clone(),
                ports: vec![],
                entries: vec![],
                port_entry: Default::default(),
                ways: Default::default(),
            })
        } else if let Some(o) = &r.ovpn {
            Ok(Link::Ovpn {
                server: Server { name: o.name.clone(), host: o.name.clone(), ..Server::default() },
                profile: o.clone(),
            })
        } else if let Some(ss) = &r.ss {
            Ok(Link::Ss {
                server: Server {
                    name: ss.name.clone(),
                    host: ss.server.clone(),
                    ip: ss.server.clone(),
                    ..Server::default()
                },
                profile: ss.clone(),
            })
        } else if let Some(f) = &r.forti {
            Ok(Link::Forti {
                server: Server { name: f.name.clone(), host: f.gateway.clone(), ..Server::default() },
                profile: f.clone(),
            })
        } else if let Some(node) = &r.ts_exit {
            Ok(Link::Ts { server: Server { name: r.name(), host: node.clone(), ..Server::default() } })
        } else {
            let unchanged = applied.and_then(|a| a.route(Some(&r.id))).is_some_and(|a| !a.imported() && a.loc == r.loc)
                && same_account(&r.loc.provider, applied_accounts.get(&r.loc.provider), accounts.get(&r.loc.provider));
            // An account that can't use OpenVPN TCP is on WireGuard, whatever was noted with the one before.
            let tcp = step.contains_key(&tcp_key(r)) && falls_back(r, accounts, providers);
            let same = |l: &&Link| {
                unchanged && trusted(l, r, accounts, providers) && addr::usable_link(l) && of_protocol(r, l, tcp)
            };
            match keep.get(&r.id).filter(same) {
                Some(l) => Ok(l.clone()),
                None if offline && !accounts.contains_key(&r.loc.provider) => {
                    let name = providers(&r.loc.provider).map_or(r.loc.provider.as_str(), |p| p.name());
                    Err(Error::Auth { message: format!("Sign in to {name} for {}", r.name()), url: None })
                }
                None if offline => Err(Error::Fail(WAITING.into())),
                None => fresh(r, accounts, last, &used, tcp, providers).and_then(usable),
            }
        };
        match link {
            Ok(l) => {
                if !r.imported() {
                    used.insert(format!("{}|{}", r.loc.provider, server_id(l.server())));
                }
                out.insert(r.id.clone(), l);
            }
            Err(e) => {
                blocked.insert(r.id.clone(), e);
            }
        }
    }
    // A server no longer offered is gone for every route pinned to it, not only the one that asked.
    let gone: IndexMap<String, Error> = blocked
        .iter()
        .filter(|(_, e)| matches!(e, Error::NoLongerOffered(_)))
        .filter_map(|(id, e)| Some((gone_key(&setup.route(Some(id))?.loc)?, e.clone())))
        .collect();
    for r in setup.active_routes().into_iter().filter(|r| !r.imported()) {
        if out.contains_key(&r.id)
            && let Some(e) = gone_key(&r.loc).and_then(|k| gone.get(&k))
        {
            blocked.insert(r.id.clone(), e.clone());
            out.shift_remove(&r.id);
        }
    }
    // A provider that refused its account refuses it for every route: none of them keeps a tunnel on it.
    let refused_by: IndexMap<String, Error> = blocked
        .iter()
        .filter(|(_, e)| matches!(e, Error::Auth { .. }))
        .filter_map(|(id, e)| {
            setup.route(Some(id)).filter(|r| !r.imported()).map(|r| (r.loc.provider.clone(), e.clone()))
        })
        .collect();
    for r in setup.active_routes().into_iter().filter(|r| !r.imported()) {
        if out.contains_key(&r.id)
            && let Some(e) = refused_by.get(&r.loc.provider)
        {
            blocked.insert(r.id.clone(), e.clone());
            out.shift_remove(&r.id);
        }
    }
    // A tunnel that would clash with another one's identity is blocked, never started beside it. Checked on the ports and
    // entries it will be installed with, as [`crate::compiler::shared`] checks them: two tunnels can meet only there. Each
    // one blocked can change the provider's port list, so until none is left.
    loop {
        let clashing = clashes(setup, &ported(setup, &out, step));
        if clashing.is_empty() {
            break;
        }
        for id in clashing {
            out.shift_remove(&id);
            blocked.insert(id, Error::Fail(CLASH.into()));
        }
    }
    let remember = setup
        .active_routes()
        .into_iter()
        .filter(|r| !r.imported())
        .filter_map(|r| Some((cache_key(r), out.get(&r.id)?.clone())))
        .collect();
    Picked { links: out, remember, blocked }
}

/// `links` with each provider WireGuard tunnel on the entry address, port and MTU its provider page asks for: a fixed
/// port, or with Automatic the `step`-th of the server's ports: a step per server ([`step_of`]), so routes on one server
/// move on together when they stop answering, and the provider's other servers keep their ports. A port the server takes
/// on one entry only goes to that entry; a tunnel that doesn't know the entry skips the port. Imported configs keep
/// their own MTU, at most [`MTU_MIN`].
pub fn ported(setup: &Setup, links: &IndexMap<String, Link>, step: &Steps) -> IndexMap<String, Link> {
    let provider = |id: &str| setup.route(Some(id)).filter(|r| !r.imported()).map(|r| r.loc.provider.clone());
    // One list per provider, every tunnel's ports in route order, so a tunnel saved without one (offline) still takes the
    // same port as its provider's others, and no route's order hides a port another tunnel knows.
    let mut lists: IndexMap<Option<String>, Ports> = IndexMap::new();
    for (id, l) in links {
        if let Link::Wg { ports, port_entry, .. } = l {
            let list = lists.entry(provider(id)).or_default();
            list.all.extend(ports);
            list.entry.extend(port_entry);
        }
    }
    links
        .iter()
        .map(|(id, l)| {
            let n = setup.route(Some(id)).map_or(0, |r| step_of(step, r, l, alone(setup, links, id)));
            (id.clone(), ported_one(setup, provider(id).as_deref(), l, &lists, n))
        })
        .collect()
}

/// A provider's ports: all its servers take, and those they take on one entry only ([`Link::Wg`]).
#[derive(Default)]
struct Ports {
    all: IndexSet<i32>,
    entry: BTreeMap<i32, i32>,
}

fn ported_one(setup: &Setup, p: Option<&str>, l: &Link, lists: &IndexMap<Option<String>, Ports>, step: usize) -> Link {
    let Link::Wg { server, peer, ports, entries, port_entry, ways } = l else { return l.clone() };
    let with = |peer: WgPeer| Link::Wg {
        server: server.clone(),
        peer,
        ports: ports.clone(),
        entries: entries.clone(),
        port_entry: port_entry.clone(),
        ways: ways.clone(),
    };
    let Some(p) = p else { return with(WgPeer { mtu: peer.mtu.min(MTU_MIN), ..peer.clone() }) };
    let (own_host, own_port) =
        peer.endpoint.rsplit_once(':').unwrap_or((peer.endpoint.as_str(), peer.endpoint.as_str()));
    let at = |n: i32| entries.get(usize::try_from(n).ok()?.checked_sub(1)?);
    let list = lists.get(&Some(p.to_string()));
    let picked = setup
        .opt(p, PORT_OPT)
        .and_then(|v| v.parse::<i32>().ok())
        .filter(|n| (1..=65535).contains(n))
        .or_else(|| list.filter(|l| !l.all.is_empty()).map(|l| l.all[step % l.all.len()]));
    // The one entry `n` works at, if any; else none for a port that works at every entry.
    let only = |n: i32| list.and_then(|l| l.entry.get(&n)).map(|e| at(*e));
    let (port, host) = match picked.map(|n| (n, only(n))) {
        Some((n, Some(Some(entry)))) => (Some(n), Some(entry)),
        // It would go nowhere on a tunnel that doesn't know its entry: the first port that works at every entry.
        Some((_, Some(None))) => (list.and_then(|l| l.all.iter().copied().find(|n| !l.entry.contains_key(n))), None),
        other => (other.map(|(n, _)| n), None),
    };
    let host = host.or_else(|| at(setup.opt(p, ENTRY_OPT)?.parse().ok()?));
    let endpoint = format!(
        "{}:{}",
        host.map_or(own_host, String::as_str),
        port.map_or_else(|| own_port.to_string(), |n| n.to_string())
    );
    with(WgPeer { endpoint, mtu: mtu(setup.opt(p, MTU_OPT).as_deref()), ..peer.clone() })
}

/// True if an app that went Direct under `old` goes to one of `routes` under `new` (explicitly or by default), if a
/// website that did, or may have with its app, no longer does, or if an app or website is newly blocked. So does any
/// change to the DNS rules, the user's or the tailnet's: their names may have gone Direct.
pub fn leaves_direct(old: Option<&Setup>, new: &Setup, routes: &IndexSet<String>) -> bool {
    let Some(old) = old else { return false };
    let blocked = |k: &String| new.apps[k] == BLOCK && old.apps.get(k) != new.apps.get(k);
    let (was, now) = (applied(old, None), applied(new, None));
    let site = |k: &&str| match (was.get(k).copied(), now.get(k).copied()) {
        (a, b) if a == b => false,
        (_, Some(BLOCK)) => true,
        (a, b) => a.is_none_or(|a| a == DIRECT) && b != Some(DIRECT),
    };
    let rules = |s: &Setup| Rules::new(s, None, &IndexSet::new()).list;
    if new.apps.keys().any(blocked) || was.keys().chain(now.keys()).any(site) || rules(old) != rules(new) {
        return true;
    }
    routes.iter().any(|id| {
        old.apps.keys().chain(new.apps.keys()).any(|k| new.route_of(k) == *id && old.route_of(k) == DIRECT)
            || (new.default_route == *id && old.default_route == DIRECT)
    })
}

/// A kept or cached tunnel is reused only if its provider still vouches for its server key ([`Provider::trusts`]).
fn trusted<'p>(
    l: &Link,
    r: &Route,
    accounts: &IndexMap<String, String>,
    providers: &dyn Fn(&str) -> Option<&'p dyn Provider>,
) -> bool {
    let Some(p) = providers(&r.loc.provider) else { return true };
    let Some(acc) = accounts.get(p.id()) else { return true };
    p.trusts(l, acc)
}

/// `l`, or why not: an address in it is one no server can have, which would stop every route's config.
fn usable(l: Link) -> Result<Link> {
    if addr::usable_link(&l) { Ok(l) } else { Err(Error::BadAddress(l.server().name.clone())) }
}

fn fresh<'p>(
    r: &Route,
    accounts: &IndexMap<String, String>,
    last: &IndexMap<String, Link>,
    used: &IndexSet<String>,
    tcp: bool,
    providers: &dyn Fn(&str) -> Option<&'p dyn Provider>,
) -> Result<Link> {
    let p = providers(&r.loc.provider).ok_or_else(|| Error::State(format!("Unknown provider {}", r.loc.provider)))?;
    let acc = accounts
        .get(p.id())
        .ok_or_else(|| Error::Auth { message: format!("Sign in to {} for {}", p.name(), r.name()), url: None })?;
    let pinned = r.loc.pinned.as_ref();
    let cached = saved(r, last);
    // A pinned server starts from its last refreshed copy, so going offline never brings back older details.
    let loc = resolved(r, tcp);
    let loc = match (pinned, cached.map(Link::server)) {
        (Some(_), Some(s)) => Location { pinned: Some(s.clone()), ..loc },
        _ => loc,
    };
    let tried = match again(p, r, acc, last, used) {
        Ok(Some(l)) => Ok(l),
        Ok(None) => p.connect(&loc, acc),
        Err(e) => Err(e),
    };
    let l = match tried {
        Ok(l) => l,
        Err(e @ (Error::Auth { .. } | Error::NoLongerOffered(_) | Error::BadAddress(_) | Error::Unsupported(_))) => {
            return Err(e);
        }
        Err(e) => match cached.filter(|c| trusted(c, r, accounts, providers) && of_protocol(r, c, tcp)) {
            Some(c) => c.clone(),
            None => {
                return Err(match pinned {
                    // A `Fail` is the provider's own answer, which says more.
                    Some(pin) if !matches!(e, Error::Fail(_)) => {
                        Error::Fail(format!("{}: {} is unreachable", r.name(), pin.name))
                    }
                    _ => e,
                });
            }
        },
    };
    let taken = |s: &Server| used.contains(&format!("{}|{}", p.id(), server_id(s)));
    if pinned.is_some() || !taken(l.server()) {
        return Ok(l);
    }
    let other = p.servers(&loc, acc, 10).and_then(|list| match list.into_iter().find(|s| !taken(s)) {
        Some(s) => p.connect(&Location { pinned: Some(s), ..loc.clone() }, acc).map(Some),
        None => Ok(None),
    });
    match other {
        Ok(Some(o)) => Ok(o),
        Err(e @ Error::Auth { .. }) => Err(e),
        _ => Ok(l),
    }
}

/// An unpinned route's last WireGuard server once more, while the provider still lists it among its ten best and it
/// isn't avoided: NordVPN gives an account one key ([`Provider::one_key`]), and moving it can leave the tunnel dead for
/// minutes. None, also when that fails for any reason but the account, picks as usual.
fn again(
    p: &dyn Provider,
    r: &Route,
    acc: &str,
    last: &IndexMap<String, Link>,
    used: &IndexSet<String>,
) -> Result<Option<Link>> {
    if !p.one_key() || r.loc.pinned.is_some() {
        return Ok(None);
    }
    let Some(Link::Wg { server, .. }) = last.get(&cache_key(r)) else { return Ok(None) };
    let id = server_id(server);
    if used.contains(&format!("{}|{id}", p.id())) {
        return Ok(None);
    }
    let found = p.servers(&r.loc, acc, 10).and_then(|list| match list.into_iter().find(|s| server_id(s) == id) {
        Some(s) => p.connect(&Location { pinned: Some(s), ..r.loc.clone() }, acc).map(Some),
        None => Ok(None),
    });
    match found {
        Err(e @ Error::Auth { .. }) => Err(e),
        other => Ok(other.unwrap_or(None)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::compiler::tests::{opts, pairs, strs};
    use crate::model::{Country, DnsRule, Prefs};
    use crate::providers::{Field, encode, key_provider};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};

    fn link(sv: &Server) -> Link {
        let peer = WgPeer::new(
            &sv.name,
            "priv",
            strs(&["10.5.0.2/32"]),
            &sv.public_key,
            &format!("{}:51820", sv.ip),
            strs(&["0.0.0.0/0"]),
        );
        Link::Wg {
            server: sv.clone(),
            peer,
            ports: vec![],
            entries: vec![],
            port_entry: Default::default(),
            ways: Default::default(),
        }
    }

    fn server(n: &str, ip: Option<&str>) -> Server {
        Server {
            name: n.into(),
            host: "shared.example".into(),
            ip: ip.map_or_else(|| format!("203.0.113.{}", n.len()), String::from),
            public_key: "pub".into(),
            load: 0,
            ..Server::default()
        }
    }

    fn a() -> Server {
        server("a", None)
    }

    fn b() -> Server {
        server("bb", Some("203.0.113.9"))
    }

    /// Server [`a`] in the port steps.
    const KA: &str = "fake|203.0.113.1";

    fn steps(step: &[(&str, usize)]) -> Steps {
        step.iter().map(|(k, v)| (k.to_string(), *v)).collect()
    }

    type Connect = Box<dyn Fn(&Location) -> Result<Link> + Send + Sync>;

    /// `best` is what connect() returns for an unpinned location; a pinned one returns its own server. `connect` replaces
    /// that, for a provider that answers otherwise.
    struct Fake {
        best: Vec<Server>,
        online: bool,
        trusted: bool,
        listed: bool,
        id: &'static str,
        connect: Option<Connect>,
    }

    impl Fake {
        fn new(best: Vec<Server>) -> Fake {
            Fake { best, online: true, trusted: true, listed: true, id: "fake", connect: None }
        }
    }

    impl Provider for Fake {
        fn id(&self) -> &'static str {
            self.id
        }
        fn name(&self) -> &'static str {
            "Fake"
        }
        fn fields(&self) -> Vec<Field> {
            vec![]
        }
        fn help(&self) -> String {
            String::new()
        }
        fn sign_in(&self, _: &IndexMap<String, String>) -> Result<String> {
            Ok("acc".into())
        }
        fn countries(&self, _: &str) -> Result<Vec<Country>> {
            Ok(vec![])
        }
        fn connect(&self, loc: &Location, _: &str) -> Result<Link> {
            if let Some(f) = &self.connect {
                return f(loc);
            }
            if !self.online {
                return Err(Error::Io("down".into()));
            }
            Ok(link(loc.pinned.as_ref().unwrap_or(&self.best[0])))
        }
        fn servers(&self, _: &Location, _: &str, limit: usize) -> Result<Vec<Server>> {
            if self.online && self.listed {
                Ok(self.best.iter().take(limit).cloned().collect())
            } else {
                Err(Error::Io("down".into()))
            }
        }
        fn one_key(&self) -> bool {
            true
        }
        fn trusts(&self, _: &Link, _: &str) -> bool {
            self.trusted
        }
        fn falls_back(&self, account: &str) -> bool {
            account != "pasted"
        }
    }

    fn setup(routes: Vec<Route>) -> Setup {
        Setup {
            default_route: routes[0].id.clone(),
            apps: routes[1..].iter().map(|r| (format!("app.{}", r.id), r.id.clone())).collect(),
            routes,
            ..Setup::default()
        }
    }

    fn loc(code: &str) -> Location {
        Location { provider: "fake".into(), country_code: Some(code.into()), ..Location::default() }
    }

    fn pinned(code: &str, s: &Server) -> Location {
        Location { pinned: Some(s.clone()), ..loc(code) }
    }

    fn acc() -> IndexMap<String, String> {
        pairs(&[("fake", "acc")])
    }

    fn none<V>() -> IndexMap<String, V> {
        IndexMap::new()
    }

    fn cached(r: &Route, s: &Server) -> IndexMap<String, Link> {
        IndexMap::from([(cache_key(r), link(s))])
    }

    /// Nothing kept or applied, signed in to the fake provider, avoiding `avoid`.
    fn pick_from(s: &Setup, p: &dyn Provider, last: &IndexMap<String, Link>, avoid: &[String]) -> Picked {
        pick(
            s,
            &none(),
            None,
            &none(),
            &acc(),
            last,
            &avoid.iter().cloned().collect(),
            &none(),
            false,
            &none(),
            &|id| (id == p.id()).then_some(p),
        )
    }

    fn name(p: &Picked, id: &str) -> String {
        p.links[id].server().name.clone()
    }

    fn endpoint(l: &Link) -> String {
        match l {
            Link::Wg { peer, .. } => peer.endpoint.clone(),
            _ => String::new(),
        }
    }

    #[test]
    fn unpinned_collision_moves_to_another_server_by_ip_not_hostname() {
        let p = Fake::new(vec![a(), b()]);
        let r = pick_from(&setup(vec![Route::new("1", loc("NL")), Route::new("2", loc("DE"))]), &p, &none(), &[]);
        assert_eq!("a", name(&r, "1"));
        assert_eq!("bb", name(&r, "2"));
    }

    #[test]
    fn pinned_collision_shares_the_server() {
        let p = Fake::new(vec![a(), b()]);
        let r = pick_from(
            &setup(vec![Route::new("1", pinned("NL", &a())), Route::new("2", pinned("DE", &a()))]),
            &p,
            &none(),
            &[],
        );
        assert_eq!(a(), *r.links["1"].server());
        assert_eq!(a(), *r.links["2"].server());
    }

    #[test]
    fn pinned_route_never_falls_back_to_another_server() {
        let p = Fake { online: false, ..Fake::new(vec![a(), b()]) };
        let l = pinned("NL", &a());
        let failed = pick_from(
            &setup(vec![Route::new("1", l.clone())]),
            &p,
            &cached(&Route::new("x", pinned("NL", &b())), &b()),
            &[],
        );
        assert!(!failed.links.contains_key("1"));
        assert!(
            matches!(&failed.blocked["1"], Error::Fail(m) if m == "Fastest: a is unreachable"),
            "{:?}",
            failed.blocked["1"]
        );
        assert_eq!(a(), *pick_from(&setup(vec![Route::new("1", l.clone())]), &p, &cached(&Route::new("1", l), &a()), &[]).links["1"].server());
    }

    /// What the provider says of a pinned server is kept; with a last good tunnel to it, that is used all the same.
    #[test]
    fn a_pinned_route_says_what_its_provider_said() {
        let says = || Error::Fail("NordVPN sent details for a this computer can't use. Try again later.".into());
        let p = Fake { connect: Some(Box::new(move |_| Err(says()))), ..Fake::new(vec![a()]) };
        let r = Route::new("1", pinned("NL", &a()));
        let s = setup(vec![r.clone()]);
        let failed = pick_from(&s, &p, &none(), &[]);
        assert_eq!(says().to_string(), crate::redact::message(&failed.blocked["1"], "fallback"));
        assert_eq!(a(), *pick_from(&s, &p, &cached(&r, &a()), &[]).links["1"].server());
    }

    #[test]
    fn unpinned_route_may_use_the_last_good_tunnel() {
        let p = Fake { online: false, ..Fake::new(vec![a()]) };
        let r = Route::new("1", loc("NL"));
        assert_eq!(a(), *pick_from(&setup(vec![r.clone()]), &p, &cached(&r, &a()), &[]).links["1"].server());
    }

    #[test]
    fn an_untrusted_cached_tunnel_is_not_reused() {
        let p = Fake { online: false, trusted: false, ..Fake::new(vec![a()]) };
        let r = Route::new("1", loc("NL"));
        let out = pick_from(&setup(vec![r.clone()]), &p, &cached(&r, &a()), &[]);
        assert!(out.links.is_empty(), "an untrusted cached tunnel was reused");
        assert_eq!("down", out.blocked["1"].to_string());
    }

    #[test]
    fn an_untrusted_kept_tunnel_is_replaced() {
        let s = setup(vec![Route::new("1", loc("NL"))]);
        let keep = IndexMap::from([("1".to_string(), link(&b()))]);
        let run = |p: &Fake| {
            pick(&s, &keep, Some(&s), &acc(), &acc(), &none(), &IndexSet::new(), &none(), false, &none(), &|_| {
                Some(p as &dyn Provider)
            })
            .links["1"]
                .server()
                .clone()
        };
        assert_eq!(b(), run(&Fake::new(vec![a()])));
        assert_eq!(a(), run(&Fake { trusted: false, ..Fake::new(vec![a()]) }));
    }

    /// Asking for a new key moves no tunnel; the new key does.
    #[test]
    fn a_tunnel_is_kept_until_its_new_key_is_there() {
        let blob = |key: &str, renewing: i64| {
            let a = key_provider::Account::new(key, vec!["10.0.0.2/32".into()], vec![], 1637, 1320);
            pairs(&[("airvpn", &encode(&key_provider::Account { renewing, ..a }).unwrap())])
        };
        let s = setup(vec![Route::new("1", Location::of("airvpn"))]);
        let keep = IndexMap::from([("1".to_string(), link(&b()))]);
        let kept = |accounts: &IndexMap<String, String>| {
            let was = blob("old", 0);
            let r =
                pick(&s, &keep, Some(&s), &was, accounts, &none(), &IndexSet::new(), &none(), true, &none(), &|_| None);
            r.links.contains_key("1")
        };
        assert!(kept(&blob("old", 0)) && kept(&blob("old", 5)));
        assert!(!kept(&blob("new", 0)) && !kept(&none()));
    }

    /// Automatic is WireGuard until every port failed on this network, then OpenVPN TCP; neither one's kept or saved
    /// tunnel stands in for the other.
    #[test]
    fn automatic_goes_over_to_open_vpn_tcp() {
        let ovpn = |sv: &Server| Link::Ovpn {
            server: sv.clone(),
            profile: crate::model::OvpnProfile {
                name: sv.name.clone(),
                config: format!("client\nremote {} 443", sv.ip),
                username: "u".into(),
                password: "p".into(),
            },
        };
        let online = Fake {
            connect: Some(Box::new(move |loc| {
                let sv = loc.pinned.clone().unwrap_or_else(a);
                match loc.protocol.as_deref() {
                    None => Ok(link(&sv)),
                    Some("openvpn_tcp") => Ok(ovpn(&sv)),
                    other => Err(Error::Fail(format!("asked for {other:?}"))),
                }
            })),
            ..Fake::new(vec![a(), b()])
        };
        let offline = Fake { online: false, ..Fake::new(vec![a()]) };
        let auto = |l: Location| Route::new("1", Location { protocol: Some(AUTO_PROTOCOL.into()), ..l });
        let kind = |p: &Picked| p.links.get("1").map(|l| matches!(l, Link::Ovpn { .. }));
        for r in [auto(loc("NL")), auto(pinned("NL", &a()))] {
            let tcp = steps(&[(&tcp_key(&r), 1)]);
            let s = setup(vec![r.clone()]);
            let run = |p: &Fake, keep: &IndexMap<String, Link>, last: &IndexMap<String, Link>, step: &Steps| {
                let (a, avoid) = (acc(), IndexSet::new());
                kind(&pick(&s, keep, Some(&s), &a, &a, last, &avoid, &none(), false, step, &|_| {
                    Some(p as &dyn Provider)
                }))
            };
            let kept = |l: Link| IndexMap::from([("1".to_string(), l)]);
            let saved = |l: Link| IndexMap::from([(cache_key(&r), l)]);
            assert_eq!([Some(false), Some(true)], [none(), tcp.clone()].map(|t| run(&online, &none(), &none(), &t)));
            for (l, over) in [(link(&a()), false), (ovpn(&a()), true)] {
                // Kept, and saved with the provider unreachable, only on its own protocol.
                for (step, now) in [(none(), false), (tcp.clone(), true)] {
                    let own = (now == over).then_some(over);
                    assert_eq!(Some(now), run(&online, &kept(l.clone()), &none(), &step));
                    assert_eq!(own, run(&offline, &kept(l.clone()), &none(), &step));
                    assert_eq!(own, run(&offline, &none(), &saved(l.clone()), &step));
                }
            }
        }
        // Another server for a route whose first choice is taken is asked for the same way.
        let r = auto(loc("NL"));
        let tcp = steps(&[(&tcp_key(&r), 1)]);
        let s = setup(vec![Route::new("0", pinned("DE", &a())), r.clone()]);
        let two = pick(&s, &none(), None, &none(), &acc(), &none(), &IndexSet::new(), &none(), false, &tcp, &|_| {
            Some(&online as &dyn Provider)
        });
        assert_eq!((Some(true), "bb".to_string()), (kind(&two), name(&two, "1")));
        // The same mark, but the route now goes elsewhere, its account can't have OpenVPN, or it has a protocol of its
        // own: WireGuard.
        let now = |r: &Route, account: &str, step: &Steps| {
            let accounts = pairs(&[("fake", account)]);
            let s = setup(vec![r.clone()]);
            kind(&pick(&s, &none(), None, &none(), &accounts, &none(), &IndexSet::new(), &none(), false, step, &|_| {
                Some(&online as &dyn Provider)
            }))
        };
        let pin = auto(pinned("NL", &a()));
        let on_pin = steps(&[(&tcp_key(&pin), 1)]);
        assert_eq!([Some(true); 2], [now(&r, "acc", &tcp), now(&pin, "acc", &on_pin)]);
        for moved in [&auto(loc("DE")), &pin, &Route::new("1", loc("NL"))] {
            assert_eq!(Some(false), now(moved, "acc", &tcp));
        }
        let other = auto(pinned("NL", &Server { host: "other.example".into(), ..b() }));
        assert_eq!([Some(false); 2], [&other, &r].map(|r| now(r, "acc", &on_pin)));
        assert_eq!([Some(false); 2], [now(&r, "pasted", &tcp), now(&pin, "pasted", &on_pin)]);
        // AirVPN's servers of one country share a host name, and are still two servers.
        let air = |s: Server| tcp_key(&auto(Location { provider: "airvpn".into(), ..pinned("NL", &s) }));
        assert_ne!(air(a()), air(b()));
    }

    #[test]
    fn pinned_and_unpinned_have_different_cache_keys() {
        assert_ne!(cache_key(&Route::new("1", loc("NL"))), cache_key(&Route::new("1", pinned("NL", &a()))));
        assert_ne!(cache_key(&Route::new("1", pinned("NL", &a()))), cache_key(&Route::new("1", pinned("NL", &b()))));
    }

    #[test]
    fn dead_server_is_avoided() {
        let p = Fake::new(vec![a(), b()]);
        let r = Route::new("1", loc("NL"));
        let dead = server_key(&r, &link(&a()));
        assert_eq!("bb", name(&pick_from(&setup(vec![r]), &p, &none(), &[dead]), "1"));
    }

    #[test]
    fn a_fresh_connect_keeps_the_last_server_while_it_is_still_offered() {
        let r = Route::new("1", loc("NL"));
        let last = cached(&r, &b());
        assert_eq!("bb", name(&pick_from(&setup(vec![r.clone()]), &Fake::new(vec![a(), b()]), &last, &[]), "1"));
        assert_eq!("a", name(&pick_from(&setup(vec![r]), &Fake::new(vec![a()]), &last, &[]), "1"));
    }

    #[test]
    fn a_failed_retry_of_the_last_server_picks_as_usual() {
        let r = Route::new("1", loc("NL"));
        assert_eq!(
            "a",
            name(
                &pick_from(
                    &setup(vec![r.clone()]),
                    &Fake { listed: false, ..Fake::new(vec![a(), b()]) },
                    &cached(&r, &b()),
                    &[]
                ),
                "1"
            )
        );
    }

    #[test]
    fn the_last_server_is_left_when_avoided_or_taken_by_another_route() {
        let r = Route::new("1", loc("NL"));
        let p = Fake::new(vec![a(), b()]);
        let last = cached(&r, &b());
        assert_eq!("a", name(&pick_from(&setup(vec![r.clone()]), &p, &last, &[server_key(&r, &link(&b()))]), "1"));
        let first = Route::new("0", pinned("DE", &b()));
        assert_eq!("a", name(&pick_from(&setup(vec![first, r]), &p, &last, &[]), "1"));
    }

    /// A refusal holds: the route stays blocked, and neither the provider nor its cached tunnel is tried again.
    #[test]
    fn a_refused_route_stays_blocked_without_a_cached_tunnel() {
        let p = Fake { online: false, ..Fake::new(vec![a()]) };
        let r = Route::new("1", loc("NL"));
        let refusal = Error::Auth { message: "Sign-in was refused".into(), url: None };
        let out = pick(
            &setup(vec![r.clone()]),
            &none(),
            None,
            &none(),
            &acc(),
            &cached(&r, &a()),
            &IndexSet::new(),
            &IndexMap::from([("1".to_string(), refusal)]),
            false,
            &none(),
            &|_| Some(&p as &dyn Provider),
        );
        assert!(out.links.is_empty());
        assert!(matches!(&out.blocked["1"], Error::Auth { message, .. } if message == "Sign-in was refused"));
    }

    /// Offline, only tunnels kept as they are and imports come out; everything needing the provider waits blocked.
    #[test]
    fn offline_picking_never_calls_the_provider() {
        let p = Fake { online: false, ..Fake::new(vec![a()]) };
        let s = setup(vec![Route::new("1", loc("NL")), Route::new("2", loc("DE"))]);
        let out = pick(
            &s,
            &IndexMap::from([("1".to_string(), link(&a()))]),
            Some(&s),
            &acc(),
            &acc(),
            &none(),
            &IndexSet::new(),
            &none(),
            true,
            &none(),
            &|_| Some(&p as &dyn Provider),
        );
        assert_eq!(a(), *out.links["1"].server());
        assert!(waiting(&out.blocked["2"]));
        // A signed-out provider's route is refused at once, offline too: it never waits for a server.
        let signed_out =
            pick(&s, &none(), None, &none(), &none(), &none(), &IndexSet::new(), &none(), true, &none(), &|_| {
                Some(&p as &dyn Provider)
            });
        assert!(signed_out.blocked.values().all(|e| matches!(e, Error::Auth { .. })));
    }

    /// One refusal blocks every route of that provider, also one that could keep its running tunnel.
    #[test]
    fn a_refusal_blocks_the_providers_other_routes_too() {
        let refusing = Fake {
            connect: Some(Box::new(|_| Err(Error::Auth { message: "Sign-in was refused".into(), url: None }))),
            ..Fake::new(vec![a()])
        };
        let s = setup(vec![Route::new("1", loc("NL")), Route::new("2", loc("DE"))]);
        let out = pick(
            &s,
            &IndexMap::from([("1".to_string(), link(&a()))]),
            Some(&s),
            &acc(),
            &acc(),
            &none(),
            &IndexSet::new(),
            &none(),
            false,
            &none(),
            &|_| Some(&refusing as &dyn Provider),
        );
        assert!(out.links.is_empty() && out.remember.is_empty());
        assert_eq!(IndexSet::from(["1", "2"]), out.blocked.keys().map(String::as_str).collect::<IndexSet<_>>());
    }

    #[test]
    fn leaving_direct_is_seen_explicitly_and_by_default() {
        let vpn = Route::new("v", Location::of("fake"));
        let v = IndexSet::from(["v".to_string()]);
        let direct_default = Setup {
            routes: vec![vpn.clone()],
            default_route: DIRECT.into(),
            apps: pairs(&[("a", "v")]),
            ..Setup::default()
        };
        // Following a Direct default, now sent to the route.
        assert!(leaves_direct(
            Some(&direct_default),
            &Setup { apps: pairs(&[("a", "v"), ("b", "v")]), ..direct_default.clone() },
            &v
        ));
        // Explicitly Direct, now following a default that is the route (its entry is gone from apps).
        let vpn_default =
            Setup { routes: vec![vpn], default_route: "v".into(), apps: pairs(&[("b", DIRECT)]), ..Setup::default() };
        assert!(leaves_direct(Some(&vpn_default), &Setup { apps: IndexMap::new(), ..vpn_default.clone() }, &v));
        // The default itself turns from Direct to the route.
        assert!(leaves_direct(
            Some(&direct_default),
            &Setup { default_route: "v".into(), ..direct_default.clone() },
            &v
        ));
        // Already on the route, or another route waits: nothing leaves Direct for it.
        assert!(!leaves_direct(Some(&direct_default), &direct_default, &v));
        assert!(!leaves_direct(None, &direct_default, &v));
    }

    /// A block holds at once, and so does a website's route when the website may have gone Direct with its app.
    #[test]
    fn a_block_and_a_website_leaving_direct_are_seen() {
        let vpn = Route::new("v", Location::of("fake"));
        let old = Setup {
            routes: vec![vpn],
            default_route: "v".into(),
            sites: pairs(&[("a.com", "v"), ("b.com", DIRECT)]),
            ..Setup::default()
        };
        let urgent = |change: fn(&mut Setup)| {
            let mut new = old.clone();
            change(&mut new);
            leaves_direct(Some(&old), &new, &IndexSet::new())
        };
        assert!(!urgent(|_| {}));
        assert!(urgent(|s| drop(s.apps.insert("mail".into(), BLOCK.into()))));
        assert!(urgent(|s| drop(s.sites.insert("a.com".into(), BLOCK.into()))));
        assert!(urgent(|s| drop(s.sites.insert("c.com".into(), "v".into()))));
        assert!(urgent(|s| drop(s.sites.shift_remove("b.com"))), "it goes with its app again");
        assert!(!urgent(|s| drop(s.sites.shift_remove("a.com"))));
        assert!(!urgent(|s| drop(s.sites.insert("c.com".into(), DIRECT.into()))));
        // So does one the local network answered until now.
        let on = Setup { sites: pairs(&[("x.fritz.box", "v")]), ..old };
        let off = Setup { prefs: Prefs { lan: false, ..on.prefs.clone() }, ..on.clone() };
        assert!(on.prefs.lan && leaves_direct(Some(&on), &off, &IndexSet::new()));
        // Any change to a DNS rule: its names may have gone out another way.
        let rule = |server: &str| DnsRule { names: "lan".into(), server: server.into(), via: "ts".into() };
        let ruled =
            |rules: Vec<DnsRule>| Setup { prefs: Prefs { dns_rules: rules, ..off.prefs.clone() }, ..off.clone() };
        let (one, other) = (ruled(vec![rule("100.64.0.1")]), ruled(vec![rule("100.64.0.2")]));
        assert!(
            leaves_direct(Some(&off), &one, &IndexSet::new()) && leaves_direct(Some(&one), &other, &IndexSet::new())
        );
        assert!(
            leaves_direct(Some(&one), &off, &IndexSet::new()) && !leaves_direct(Some(&one), &one, &IndexSet::new())
        );
    }

    /// Two imports of one key on one server with other settings: the second is blocked, the first runs.
    #[test]
    fn a_clashing_wire_guard_route_is_blocked() {
        let Link::Wg { peer, .. } = link(&a()) else { unreachable!() };
        let s = setup(vec![
            Route { wg: Some(peer.clone()), ..Route::new("1", Location::default()) },
            Route { wg: Some(WgPeer { mtu: 1200, ..peer }), ..Route::new("2", Location::default()) },
        ]);
        let out =
            pick(&s, &none(), None, &none(), &none(), &none(), &IndexSet::new(), &none(), false, &none(), &|_| None);
        assert_eq!(vec!["1"], out.links.keys().collect::<Vec<_>>());
        assert!(matches!(out.blocked["2"], Error::Fail(_)));
    }

    /// Offline, a pinned server starts from its last refreshed copy (same host), not the older one saved with the route.
    #[test]
    fn an_offline_pinned_server_uses_its_last_refreshed_copy() {
        let asked: Arc<Mutex<Option<Server>>> = Arc::default();
        let seen = asked.clone();
        let p = Fake {
            connect: Some(Box::new(move |l| {
                *seen.lock().unwrap() = l.pinned.clone();
                Ok(link(l.pinned.as_ref().unwrap()))
            })),
            ..Fake::new(vec![a()])
        };
        let r = Route::new("1", pinned("NL", &a()));
        let newer = Server { ip: "203.0.113.77".into(), public_key: "newer".into(), ..a() };
        pick_from(&setup(vec![r.clone()]), &p, &cached(&r, &newer), &[]);
        assert_eq!(Some(newer), *asked.lock().unwrap());
    }

    /// A tunnel to an address no server can have is never used, kept, cached or new: its route says so, the others run.
    #[test]
    fn an_unusable_address_blocks_its_route_only() {
        let bad = server("bad", Some("127.0.0.1"));
        let p = Fake::new(vec![a()]);
        let (one, two) = (Route::new("1", pinned("NL", &bad)), Route::new("2", loc("DE")));
        let s = setup(vec![one.clone(), two.clone()]);
        let told = |r: &Picked| matches!(&r.blocked["1"], Error::BadAddress(n) if n == "bad") && name(r, "2") == "a";
        assert!(told(&pick_from(&s, &p, &none(), &[])));
        let down = Fake { online: false, ..Fake::new(vec![]) };
        let last = IndexMap::from([(cache_key(&one), link(&bad)), (cache_key(&two), link(&a()))]);
        assert!(told(&pick_from(&s, &down, &last, &[])), "the last one is no fallback");
        // Kept from before addresses were checked: picked again.
        let keep = IndexMap::from([("2".to_string(), link(&bad))]);
        let r = pick(&s, &keep, Some(&s), &acc(), &acc(), &none(), &IndexSet::new(), &none(), false, &none(), &|_| {
            Some(&p as &dyn Provider)
        });
        assert_eq!("a", name(&r, "2"));
    }

    /// Two pins without addresses that share AirVPN's host name stay on their own servers, also from the cache.
    #[test]
    fn restored_pins_sharing_a_host_name_keep_their_own_servers() {
        let ip = |name: &str| if name == "Aladfar" { "203.0.113.10" } else { "203.0.113.20" };
        let gone = Arc::new(Mutex::new(""));
        let g = gone.clone();
        let p = Fake {
            id: "airvpn",
            connect: Some(Box::new(move |l| {
                let pin = l.pinned.as_ref().unwrap();
                if pin.name == *g.lock().unwrap() {
                    return Err(Error::NoLongerOffered(pin.name.clone()));
                }
                Ok(link(&Server { ip: ip(&pin.name).into(), ..pin.clone() }))
            })),
            ..Fake::new(vec![])
        };
        let pin = |name: &str| {
            let sv = Server { name: name.into(), host: "us.vpn.airdns.org".into(), ..Server::default() };
            Location { provider: "airvpn".into(), pinned: Some(sv), ..loc("US") }
        };
        let s = setup(vec![Route::new("1", pin("Aladfar")), Route::new("2", pin("Aquila"))]);
        let picked = |p: &Fake, last: &IndexMap<String, Link>| {
            let accounts = pairs(&[("airvpn", "acc")]);
            pick(&s, &none(), None, &none(), &accounts, last, &IndexSet::new(), &none(), false, &none(), &|_| {
                Some(p as &dyn Provider)
            })
        };
        let first = picked(&p, &none());
        assert_eq!(2, first.remember.len());
        let ips = |r: &Picked| -> IndexMap<String, String> {
            r.links.iter().map(|(id, l)| (id.clone(), l.server().ip.clone())).collect()
        };
        let own = pairs(&[("1", "203.0.113.10"), ("2", "203.0.113.20")]);
        assert_eq!(own, ips(&picked(&p, &first.remember)));
        let down = Fake { id: "airvpn", online: false, ..Fake::new(vec![]) };
        assert_eq!(own, ips(&picked(&down, &first.remember)));
        // The one an earlier version saved under the host name alone may be another server's: not taken.
        let older = |r: &Route| cache_key(r).rsplit_once('|').unwrap().0.to_string();
        let last = IndexMap::from([(older(&s.routes[0]), first.links["1"].clone())]);
        assert!(picked(&down, &last).links.is_empty());
        // One of them no longer offered leaves its namesake running.
        *gone.lock().unwrap() = "Aquila";
        let r = picked(&p, &first.remember);
        assert_eq!(vec!["1"], r.links.keys().collect::<Vec<_>>());
        assert!(matches!(&r.blocked["2"], Error::NoLongerOffered(n) if n == "Aquila"));
        assert_ne!(gone_key(&pin("Aladfar")), gone_key(&pin("Aquila")));
    }

    /// Gone for its protocol only: a NordVPN server missing from one protocol's list leaves routes on another running.
    #[test]
    fn a_server_is_gone_for_its_protocol() {
        let nord = |protocol: Option<&str>, name: &str| {
            let sv = Server { name: name.into(), ..a() };
            gone_key(&Location { protocol: protocol.map(String::from), pinned: Some(sv), ..Location::of("nord") })
        };
        assert_ne!(nord(Some("wireguard_udp"), "a"), nord(Some("openvpn_udp"), "a"));
        assert_eq!(nord(None, "a"), nord(Some("wireguard_udp"), "renamed"));
        assert_eq!(None, gone_key(&Location::of("nord")));
    }

    /// A server no longer offered blocks every route pinned to it in the same pass, whichever asked first.
    #[test]
    fn a_server_no_longer_offered_blocks_every_route_pinned_to_it() {
        let calls = AtomicUsize::new(0);
        let p = Fake {
            connect: Some(Box::new(move |l| {
                if calls.fetch_add(1, Ordering::SeqCst) == 0 {
                    Ok(link(l.pinned.as_ref().unwrap()))
                } else {
                    Err(Error::NoLongerOffered(a().name))
                }
            })),
            ..Fake::new(vec![a()])
        };
        let s = setup(vec![Route::new("1", pinned("NL", &a())), Route::new("2", pinned("DE", &a()))]);
        assert_eq!(
            IndexSet::from(["1", "2"]),
            pick_from(&s, &p, &none(), &[]).blocked.keys().map(String::as_str).collect::<IndexSet<_>>()
        );
        // Another host that once had this address is never taken from the cache for it.
        let r = Route::new("3", pinned("NL", &a()));
        let down = Fake { online: false, ..Fake::new(vec![a()]) };
        assert!(
            pick_from(
                &setup(vec![r.clone()]),
                &down,
                &cached(&r, &Server { host: "other.example".into(), ..a() }),
                &[]
            )
            .links
            .is_empty()
        );
    }

    /// A pinned server the provider no longer lists is blocked, never brought back from the cache.
    #[test]
    fn a_server_no_longer_offered_is_not_taken_from_the_cache() {
        let gone = Fake { connect: Some(Box::new(|_| Err(Error::NoLongerOffered(a().name)))), ..Fake::new(vec![a()]) };
        let r = Route::new("1", pinned("NL", &a()));
        let out = pick_from(&setup(vec![r.clone()]), &gone, &cached(&r, &a()), &[]);
        assert!(out.links.is_empty());
        assert!(matches!(out.blocked["1"], Error::NoLongerOffered(_)));
        // Nor one of the protocol the account can't use now.
        let cant =
            Fake { connect: Some(Box::new(|_| Err(Error::Unsupported("no key".into())))), ..Fake::new(vec![a()]) };
        let out = pick_from(&setup(vec![r.clone()]), &cant, &cached(&r, &a()), &[]);
        assert!(out.links.is_empty() && matches!(out.blocked["1"], Error::Unsupported(_)));
    }

    #[test]
    fn a_signed_out_providers_route_is_blocked_and_the_others_still_run() {
        let (fake, other) = (Fake::new(vec![a()]), Fake { id: "other", ..Fake::new(vec![b()]) });
        let s = setup(vec![
            Route::new("1", loc("NL")),
            Route::new(
                "2",
                Location { provider: "other".into(), country_code: Some("DE".into()), ..Location::default() },
            ),
        ]);
        let r = pick(&s, &none(), None, &none(), &acc(), &none(), &IndexSet::new(), &none(), false, &none(), &|id| {
            Some(if id == "fake" { &fake as &dyn Provider } else { &other })
        });
        assert_eq!(a(), *r.links["1"].server());
        assert!(matches!(r.blocked["2"], Error::Auth { .. }));
        assert!(!r.links.contains_key("2") && r.remember.values().all(|l| l.server().name != "2"));
    }

    /// The entry address the provider page picks, by number; a tunnel without that many entries keeps its own.
    #[test]
    fn entry_follows_the_provider_page() {
        let peer = WgPeer::new("x", "k", strs(&["10.0.0.2/32"]), "p", "198.51.100.1:1637", strs(&["0.0.0.0/0"]));
        let s = setup(vec![Route::new("1", loc("NL")), Route::new("2", loc("DE"))]);
        let links = IndexMap::from([
            (
                "1".to_string(),
                Link::Wg {
                    server: a(),
                    peer: peer.clone(),
                    ports: vec![1637, 47107],
                    entries: strs(&["198.51.100.1", "198.51.100.3"]),
                    port_entry: Default::default(),
                    ways: Default::default(),
                },
            ),
            (
                "2".to_string(),
                Link::Wg {
                    server: a(),
                    peer,
                    ports: vec![],
                    entries: vec![],
                    port_entry: Default::default(),
                    ways: Default::default(),
                },
            ),
        ]);
        let at = |s: &Setup, step: &[(&str, usize)]| -> IndexMap<String, String> {
            ported(s, &links, &steps(step)).iter().map(|(id, l)| (id.clone(), endpoint(l))).collect()
        };
        assert_eq!(pairs(&[("1", "198.51.100.1:1637"), ("2", "198.51.100.1:1637")]), at(&s, &[]));
        let alt = Setup { opts: opts("fake", "entry", "2"), ..s.clone() };
        assert_eq!(pairs(&[("1", "198.51.100.3:1637"), ("2", "198.51.100.1:1637")]), at(&alt, &[]));
        assert_eq!("198.51.100.3:47107", at(&alt, &[(KA, 1)])["1"]);
        assert_eq!("198.51.100.1:1637", at(&Setup { opts: opts("fake", "entry", "9"), ..s }, &[])["1"]);
    }

    /// WireGuard links to server [`a`]: each one's endpoint, ports and entries, and 51820 on the second entry only.
    fn one_entry(tunnels: &[(&str, &str, &[i32], &[&str])]) -> IndexMap<String, Link> {
        let wg = |(id, endpoint, ports, entries): &(&str, &str, &[i32], &[&str])| {
            let peer = WgPeer::new("x", "k", strs(&["10.0.0.2/32"]), "p", endpoint, strs(&["0.0.0.0/0"]));
            let port_entry = ports.iter().filter(|p| **p == 51820).map(|p| (*p, 2)).collect();
            (
                id.to_string(),
                Link::Wg {
                    server: a(),
                    peer,
                    ports: ports.to_vec(),
                    entries: strs(entries),
                    port_entry,
                    ways: Default::default(),
                },
            )
        };
        tunnels.iter().map(wg).collect()
    }

    /// A port the server takes on one entry only goes to that entry, fixed or Automatic; a tunnel without it keeps its
    /// own port.
    #[test]
    fn one_entry_port_takes_its_entry() {
        let s = setup(vec![Route::new("1", loc("NL")), Route::new("2", loc("DE"))]);
        let links = one_entry(&[
            ("1", "198.51.100.1:1637", &[1637, 47107, 51820], &["198.51.100.1", "198.51.100.3"]),
            ("2", "198.51.100.1:1637", &[], &[]),
        ]);
        let at = |s: &Setup, step: &[(&str, usize)]| -> IndexMap<String, String> {
            ported(s, &links, &steps(step)).iter().map(|(id, l)| (id.clone(), endpoint(l))).collect()
        };
        let moved = pairs(&[("1", "198.51.100.3:51820"), ("2", "198.51.100.1:1637")]);
        assert_eq!(moved, at(&s, &[(KA, 2)]));
        assert_eq!("198.51.100.1:47107", at(&s, &[(KA, 1)])["1"]);
        assert_eq!(moved, at(&Setup { opts: opts("fake", "port", "51820"), ..s.clone() }, &[]));
        // The page's entry setting doesn't move it off the only entry that takes it, nor the other ports onto it.
        let alt = Setup { opts: opts("fake", "entry", "2"), ..s };
        assert_eq!("198.51.100.3:51820", at(&alt, &[(KA, 2)])["1"]);
        assert_eq!("198.51.100.3:1637", at(&alt, &[])["1"]);
    }

    /// Without the entry it needs, a one-entry port gives way to the first port any entry takes: fixed, stepped or the
    /// tunnel's own.
    #[test]
    fn one_entry_port_without_its_entry() {
        let s = setup(vec![Route::new("1", loc("NL"))]);
        let links = one_entry(&[("1", "198.51.100.1:51820", &[51820, 1637, 47107], &[])]);
        let at = |s: &Setup, step: &[(&str, usize)]| endpoint(&ported(s, &links, &steps(step))["1"]);
        assert_eq!("198.51.100.1:1637", at(&s, &[]));
        assert_eq!("198.51.100.1:1637", at(&Setup { opts: opts("fake", "port", "51820"), ..s.clone() }, &[]));
        assert_eq!("198.51.100.1:47107", at(&s, &[(KA, 2)]));
    }

    /// A provider's Automatic ports are every tunnel's, in route order: a first route without a port never hides it from
    /// the next.
    #[test]
    fn provider_ports_are_every_tunnels() {
        let s = setup(vec![Route::new("1", loc("NL")), Route::new("2", loc("DE"))]);
        let links = one_entry(&[
            ("1", "198.51.100.1:1637", &[1637, 47107], &[]),
            ("2", "198.51.100.9:1637", &[1637, 47107, 51820], &["198.51.100.9", "198.51.100.10"]),
        ]);
        let at: Vec<String> = ported(&s, &links, &steps(&[(KA, 2)])).values().map(endpoint).collect();
        assert_eq!(vec!["198.51.100.1:1637", "198.51.100.10:51820"], at);
    }

    /// A tunnel saved with its one-entry ports reads back the same, and one saved before there were any has none.
    #[test]
    fn one_entry_ports_are_saved() {
        let l = &one_entry(&[("1", "198.51.100.1:1637", &[1637, 51820], &["198.51.100.1", "198.51.100.3"])])["1"];
        let json = serde_json::to_string(l).unwrap();
        assert!(json.contains(r#""portEntry":{"51820":2}"#), "{json}");
        assert_eq!(*l, serde_json::from_str(&json).unwrap());
        let plain = serde_json::to_string(&link(&a())).unwrap();
        assert!(!plain.contains("portEntry"));
        assert_eq!(link(&a()), serde_json::from_str(&plain).unwrap());
    }

    /// A fixed port wins; Automatic walks the server's ports one step at a time, per tunnel; imports keep theirs.
    #[test]
    fn ports_follow_the_provider_page() {
        let peer = WgPeer::new("x", "k", strs(&["10.0.0.2/32"]), "p", "198.51.100.1:2049", strs(&["0.0.0.0/0"]));
        let l = Link::Wg {
            server: a(),
            peer: peer.clone(),
            ports: vec![2049, 443, 53],
            entries: vec![],
            port_entry: Default::default(),
            ways: Default::default(),
        };
        let s = setup(vec![
            Route::new("1", loc("NL")),
            Route { wg: Some(peer.clone()), ..Route::new("2", Location::default()) },
        ]);
        let links = IndexMap::from([
            ("1".to_string(), l.clone()),
            (
                "2".to_string(),
                Link::Wg {
                    server: a(),
                    peer: peer.clone(),
                    ports: vec![1, 2],
                    entries: vec![],
                    port_entry: Default::default(),
                    ways: Default::default(),
                },
            ),
        ]);
        let port = |s: &Setup, step: &[(&str, usize)], id: &str| endpoint(&ported(s, &links, &steps(step))[id]);
        assert_eq!("198.51.100.1:2049", port(&s, &[], "1"));
        assert_eq!("198.51.100.1:443", port(&s, &[(KA, 1)], "1"));
        assert_eq!("198.51.100.1:2049", port(&s, &[(KA, 3)], "1"));
        assert_eq!("198.51.100.1:53", port(&s, &[("other", 1), (KA, 2)], "1"));
        assert_eq!("198.51.100.1:2049", port(&s, &[(KA, 1)], "2"));
        assert_eq!("198.51.100.1:80", port(&Setup { opts: opts("fake", "port", "80"), ..s.clone() }, &[(KA, 1)], "1"));
        assert_eq!("198.51.100.1:2049", port(&Setup { opts: opts("fake", "port", "99999"), ..s.clone() }, &[], "1"));
        // A tunnel saved without a list (offline) still takes its provider's step, so two on one server never differ.
        let offline = IndexMap::from([
            ("1".to_string(), l),
            (
                "3".to_string(),
                Link::Wg {
                    server: a(),
                    peer,
                    ports: vec![],
                    entries: vec![],
                    port_entry: Default::default(),
                    ways: Default::default(),
                },
            ),
        ]);
        let s3 = setup(vec![Route::new("1", loc("NL")), Route::new("3", loc("DE"))]);
        assert_eq!(
            IndexSet::from(["198.51.100.1:443".to_string()]),
            ported(&s3, &offline, &steps(&[(KA, 1)])).values().map(endpoint).collect::<IndexSet<_>>()
        );
    }

    /// A tunnel to the server at `ip`, on the first of `ports`.
    fn listed(ip: &str, ports: Vec<i32>) -> Link {
        let peer = WgPeer::new(
            "x",
            "k",
            strs(&["10.0.0.2/32"]),
            "p",
            &format!("{ip}:{}", ports.first().unwrap_or(&51820)),
            strs(&["0.0.0.0/0"]),
        );
        Link::Wg {
            server: server("s", Some(ip)),
            peer,
            ports,
            entries: vec![],
            port_entry: Default::default(),
            ways: Default::default(),
        }
    }

    /// Automatic steps per tunnel: routes on one server move on together, the provider's other servers keep their port.
    #[test]
    fn port_steps_are_per_tunnel() {
        let s = setup(vec![Route::new("1", loc("NL")), Route::new("2", loc("DE")), Route::new("3", loc("FR"))]);
        let links = IndexMap::from([
            ("1".to_string(), listed("203.0.113.1", vec![2049, 443])),
            ("2".to_string(), listed("203.0.113.1", vec![2049, 443])),
            ("3".to_string(), listed("203.0.113.9", vec![2049, 443])),
        ]);
        let at = |step: &Steps| ported(&s, &links, step).values().map(endpoint).collect::<Vec<_>>();
        let of = |key: String| Steps::from([(key, 1)]);
        assert_eq!(
            ["203.0.113.1:443", "203.0.113.1:443", "203.0.113.9:2049"],
            at(&of(server_key(&s.routes[0], &links["1"])))[..]
        );
        // A dead route moved to another server carries its step there, and a lower count of that server never undoes it.
        let mut carried = of(route_step_key(&s.routes[2]));
        assert_eq!(["203.0.113.1:2049", "203.0.113.1:2049", "203.0.113.9:443"], at(&carried)[..]);
        carried.insert("fake|203.0.113.9".into(), 0);
        assert_eq!(1, step_of(&carried, &s.routes[2], &links["3"], alone(&s, &links, "3")));
        // On a server another route uses, the server's step wins: two routes on one server never get two ports.
        let shared = at(&of(route_step_key(&s.routes[0])));
        assert_eq!(["203.0.113.1:2049", "203.0.113.1:2049"], shared[..2]);
        // A route moved elsewhere by the user starts over.
        assert_ne!(route_step_key(&s.routes[2]), route_step_key(&Route::new("3", loc("DE"))));
    }

    /// Two tunnels that meet only on a stepped port clash there: the later one is blocked, the VPN still starts.
    #[test]
    fn a_clash_after_a_port_step_blocks_only_that_route() {
        let Link::Wg { server: sv, peer, .. } = link(&a()) else { unreachable!() };
        let imported = WgPeer {
            name: "imp".into(),
            address: strs(&["10.9.0.2/32"]),
            endpoint: format!("{}:443", a().ip),
            ..peer.clone()
        };
        let answer = Link::Wg {
            server: sv,
            peer,
            ports: vec![51820, 443],
            entries: vec![],
            port_entry: Default::default(),
            ways: Default::default(),
        };
        let p = Fake { connect: Some(Box::new(move |_| Ok(answer.clone()))), ..Fake::new(vec![a()]) };
        let s = setup(vec![
            Route::new("1", loc("NL")),
            Route { wg: Some(imported), ..Route::new("2", Location::default()) },
        ]);
        let run = |step: &Steps| {
            pick(&s, &none(), None, &none(), &acc(), &none(), &IndexSet::new(), &none(), false, step, &|id| {
                (id == "fake").then_some(&p as &dyn Provider)
            })
        };
        assert!(run(&none()).blocked.is_empty());
        let step = steps(&[(KA, 1)]);
        let r = run(&step);
        assert_eq!(vec!["1"], r.links.keys().collect::<Vec<_>>());
        assert_eq!(CLASH, r.blocked["2"].to_string());
        let blocked = r.blocked.keys().cloned().collect();
        assert!(crate::compiler::shared(&s, &ported(&s, &r.links, &step), &blocked).is_ok());
    }

    /// A route blocked for a clash takes its ports off its provider's list, which can put another tunnel on a port where
    /// it clashes too.
    #[test]
    fn a_blocked_clash_can_cause_the_next() {
        fn peer(sv: &Server) -> WgPeer {
            let Link::Wg { peer, .. } = link(sv) else { unreachable!() };
            peer
        }
        let own = |id: &str, sv: &Server| {
            let w = WgPeer { address: strs(&["10.9.0.2/32"]), ..peer(sv) };
            Route { wg: Some(w), ..Route::new(id, Location::default()) }
        };
        let connect = |l: &Location| {
            let server = l.pinned.clone().unwrap();
            let ports = if server == a() { vec![51820] } else { vec![443] };
            Ok(Link::Wg {
                peer: peer(&server),
                server,
                ports,
                entries: vec![],
                port_entry: Default::default(),
                ways: Default::default(),
            })
        };
        let p = Fake { connect: Some(Box::new(connect)), ..Fake::new(vec![a(), b()]) };
        // Of the ports [51820, 443], "a" is on the second; without b's it is back on 51820, where "own a" already is.
        let s = setup(vec![
            own("own a", &a()),
            own("own b", &b()),
            Route::new("a", pinned("NL", &a())),
            Route::new("b", pinned("DE", &b())),
        ]);
        let r = pick(
            &s,
            &none(),
            None,
            &none(),
            &acc(),
            &none(),
            &IndexSet::new(),
            &none(),
            false,
            &steps(&[(KA, 1)]),
            &|id| (id == "fake").then_some(&p as &dyn Provider),
        );
        assert_eq!(["own a", "own b"], r.links.keys().collect::<Vec<_>>()[..]);
        assert!(["a", "b"].iter().all(|id| r.blocked[*id].to_string() == CLASH));
    }

    /// Provider tunnels take their page's MTU (1280 by default, 1280 to 1420); imports keep theirs, at most 1280.
    #[test]
    fn mtu_follows_the_provider_page() {
        let peer = WgPeer::new("x", "k", strs(&["10.0.0.2/32"]), "p", "198.51.100.1:51820", strs(&["0.0.0.0/0"]));
        let small = WgPeer { mtu: 1200, ..peer.clone() };
        let s = setup(vec![
            Route::new("1", loc("NL")),
            Route { wg: Some(peer.clone()), ..Route::new("2", Location::default()) },
            Route { wg: Some(small.clone()), ..Route::new("3", Location::default()) },
        ]);
        let wg = |p: &WgPeer| Link::Wg {
            server: a(),
            peer: p.clone(),
            ports: vec![],
            entries: vec![],
            port_entry: Default::default(),
            ways: Default::default(),
        };
        let links =
            IndexMap::from([("1".to_string(), wg(&peer)), ("2".to_string(), wg(&peer)), ("3".to_string(), wg(&small))]);
        let mtu = |s: &Setup| -> IndexMap<String, i32> {
            ported(s, &links, &IndexMap::new())
                .into_iter()
                .map(|(id, l)| match l {
                    Link::Wg { peer, .. } => (id, peer.mtu),
                    _ => (id, 0),
                })
                .collect()
        };
        let want =
            |v: [i32; 3]| IndexMap::from([("1".to_string(), v[0]), ("2".to_string(), v[1]), ("3".to_string(), v[2])]);
        assert_eq!(want([1280, 1280, 1200]), mtu(&s));
        assert_eq!(want([1400, 1280, 1200]), mtu(&Setup { opts: opts("fake", "mtu", "1400"), ..s.clone() }));
        for bad in ["9000", "1000", "x"] {
            assert_eq!(1280, mtu(&Setup { opts: opts("fake", "mtu", bad), ..s.clone() })["1"]);
        }
        assert_eq!(Some("auto".to_string()), s.opt("anything", "mtu"));
    }
}
