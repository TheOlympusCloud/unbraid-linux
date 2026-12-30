//! Chooses the tunnel each active route runs. Kept free of the engine and the window so it can be tested.

use crate::addr;
use crate::compiler::{CLASH, NbNames, clashes, home_subnets};
use crate::dns_rules::Rules;
use crate::error::{Error, Result};
use crate::manual;
use crate::model::{BLOCK, DIRECT, Link, Location, Route, Server, Setup, SsHop, Ways, WgPeer};
use crate::providers::{
    AUTO_PROTOCOL, ENTRY_OPT, JUNK_COUNT, JUNK_OPT, MTU_MAX, MTU_MIN, MTU_OPT, PORT_OPT, Provider, mtu, nord, proton,
};
use crate::sites::applied;
use crate::store::same_account;
use indexmap::{IndexMap, IndexSet};
use std::collections::{BTreeMap, BTreeSet, HashSet};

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

/// Whether `r` goes over to OpenVPN TCP when WireGuard fails: on Automatic, with an account that can use it, and not
/// through another route, which only WireGuard can.
pub fn falls_back<'p>(
    r: &Route,
    accounts: &IndexMap<String, String>,
    providers: &dyn Fn(&str) -> Option<&'p dyn Provider>,
) -> bool {
    let p = providers(&r.loc.provider).zip(accounts.get(&r.loc.provider));
    automatic(r) && r.via.is_none() && p.is_some_and(|(p, acc)| p.falls_back(acc))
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

/// Whether several of a provider's servers can answer at one host name.
pub(crate) fn shared_host(provider: &str) -> bool {
    ["airvpn", "proton", "proton-free"].contains(&provider)
}

/// A pinned server as its provider finds it again: by host name, and where many servers share one (AirVPN has one per
/// country), by name too. Proton VPN also names several servers per host, but finds one again by its address too, so it
/// isn't among the providers with `shared_hosts`.
pub(crate) fn pin_key(provider: &str, s: &Server) -> String {
    let name = if shared_host(provider) { s.name.as_str() } else { "" };
    format!("{provider}|{}|{name}", s.host)
}

/// What a pinned server no longer offered is remembered by: that server on that protocol. NordVPN's lists differ by
/// protocol and server type, so one without it rules out only the routes on both, and Proton's by where they come from.
/// None for a route without a pinned server.
pub fn gone_key(l: &Location) -> Option<String> {
    let mode = match l.provider.as_str() {
        "nord" => format!("{}|{}", nord::tech(l), l.group.as_deref().unwrap_or(nord::STANDARD)),
        // Proton's own list and the third-party one say nothing of each other.
        "proton" | "proton-free" => l.group.clone().unwrap_or_default(),
        _ => l.protocol.clone().unwrap_or_default(),
    };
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
    ) + &match l.pin_city() {
        Some(city) => format!("|{city}"),
        // Only a tunnel made since server types are checked stands in while the list can't be read.
        None if nord::needs_group_check(l) => "|group".into(),
        None => String::new(),
    }
}

/// The fallback cache's key for `r`'s tunnel by one transport. On the Automatic protocol WireGuard is tried again on each
/// network: the last OpenVPN TCP tunnel is kept through that attempt.
fn transport_key(r: &Route, tcp: bool) -> String {
    let key = cache_key(r);
    if automatic(r) { key + if tcp { "|tcp" } else { "|wg" } } else { key }
}

fn server_id(s: &Server) -> String {
    if s.ip.is_empty() { s.host.clone() } else { s.ip.clone() }
}

/// A pin without its address is its name too: AirVPN gives every server of a country one host name.
fn pin_id(s: &Server) -> String {
    if s.ip.is_empty() { format!("{}|{}", s.host, s.name) } else { s.ip.clone() }
}

/// `r`'s saved tunnel of the protocol it uses now. The record without a transport is the newest.
fn saved<'l>(r: &Route, last: &'l IndexMap<String, Link>, tcp: bool) -> Option<&'l Link> {
    let fits = |l: &&Link| of_pin(r, l) && of_protocol(r, l, tcp) && l.hop_entry().is_none();
    let of = |key: String| last.get(&key).filter(fits);
    of(cache_key(r)).or_else(|| of(transport_key(r, tcp)))
}

/// The tunnel with the latest details of `r`'s server, by whichever transport they were read.
fn latest<'l>(r: &Route, last: &'l IndexMap<String, Link>) -> Option<&'l Link> {
    last.get(&cache_key(r)).filter(|l| of_pin(r, l))
}

/// Whether `l` is the very server `r` is pinned to, if it is.
fn of_pin(r: &Route, l: &Link) -> bool {
    let key = |s| pin_key(&r.loc.provider, s);
    r.loc.pinned.as_ref().is_none_or(|pin| key(pin) == key(l.server()))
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
    let other_nodes = setup.other_nodes();
    // Whether route `r` is on Automatic's OpenVPN TCP. An account that can't use that is on WireGuard, whatever was noted
    // with the one before.
    let on_tcp = |r: &Route| step.contains_key(&tcp_key(r)) && falls_back(r, accounts, providers);
    for r in setup.active_routes() {
        if let Some(e) = refused.get(&r.id) {
            blocked.insert(r.id.clone(), e.clone());
            continue;
        }
        // Its server came from a backup without keys: nothing to connect with, so never a try.
        if let Some(why) = setup.needs_config(r) {
            blocked.insert(r.id.clone(), Error::Unsupported(why));
            continue;
        }
        let account = accounts.get(&r.loc.provider).filter(|_| !r.imported());
        if let Some(e) = account.zip(providers(&r.loc.provider)).and_then(|(a, p)| p.blocked(a)) {
            blocked.insert(r.id.clone(), e);
            continue;
        }
        // Before its provider is asked anything: PIA's set-up would contact the server directly.
        if let Some(why) = setup.via_problem_with(r, providers) {
            blocked.insert(r.id.clone(), Error::Via(why));
            continue;
        }
        // As a refused sign-in: only an edit changes it, so it is never tried again, and one that ran stops at once.
        if let Some(why) = other_nodes.get(&r.id) {
            blocked.insert(r.id.clone(), Error::Auth { message: why.clone(), url: None });
            continue;
        }
        if let Some(why) = setup.proxy_problem(r) {
            blocked.insert(r.id.clone(), Error::Unsupported(why));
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
            match manual::ss_mode_problem(ss) {
                Some(why) => Err(Error::Unsupported(why.into())),
                None => Ok(Link::Ss {
                    server: Server {
                        name: ss.label(),
                        host: ss.server.clone(),
                        ip: ss.server.clone(),
                        ..Server::default()
                    },
                    profile: ss.clone(),
                }),
            }
        } else if let Some(f) = &r.forti {
            Ok(Link::Forti {
                server: Server { name: f.name.clone(), host: f.gateway.clone(), ..Server::default() },
                profile: f.clone(),
            })
        } else if let Some(p) = &r.socks5 {
            Ok(Link::Socks5 {
                server: Server { name: p.name.clone(), host: format!("127.0.0.1:{}", p.port), ..Server::default() },
                profile: p.clone(),
            })
        } else if let Some(node) = &r.ts_exit {
            Ok(Link::Ts { server: Server { name: r.name(), host: node.clone(), ..Server::default() } })
        } else if let Some(node) = &r.nb_exit {
            // Signed out of NetBird: the route waits for it, as one of a provider signed out of.
            if setup.home.netbird_ready() {
                Ok(Link::Nb { server: Server { name: r.name(), host: node.clone(), ..Server::default() } })
            } else {
                Err(Error::Auth { message: format!("Sign in to NetBird in Settings for {}", r.name()), url: None })
            }
        } else {
            let unchanged = applied.and_then(|a| a.route(Some(&r.id))).is_some_and(|a| !a.imported() && a.loc == r.loc)
                && same_account(&r.loc.provider, applied_accounts.get(&r.loc.provider), accounts.get(&r.loc.provider));
            let tcp = on_tcp(r);
            let same = |l: &&Link| {
                unchanged
                    && trusted(l, r, accounts, providers)
                    && addr::usable_link(l)
                    && fits(setup, r, l, tcp)
                    && same_hop(setup, applied, r, l)
            };
            match keep.get(&r.id).filter(same) {
                Some(l) => Ok(l.clone()),
                None if offline && !accounts.contains_key(&r.loc.provider) => {
                    let name = providers(&r.loc.provider).map_or(r.loc.provider.as_str(), |p| p.name());
                    Err(Error::Auth { message: format!("Sign in to {name} for {}", r.name()), url: None })
                }
                None if offline => Err(Error::Fail(WAITING.into())),
                None => fresh(setup, r, accounts, last, &used, tcp, providers)
                    .and_then(usable)
                    .and_then(|l| disguised(setup, r, l, tcp, last, accounts, providers)),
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
    let mut gone: IndexMap<String, Error> = blocked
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
    // A list read for a later route can rule out an earlier one's server.
    for r in setup.active_routes().into_iter().filter(|r| !r.imported()) {
        if let Some(p) = providers(&r.loc.provider)
            && out.get(&r.id).is_some_and(|l| !suits(l, r, p))
        {
            blocked.insert(r.id.clone(), unsuited(p, r));
            out.shift_remove(&r.id);
        }
    }
    // The provider's own multi-hop: the tunnel goes to its server's forwarding port at the first server. That one needs no
    // tunnel of its own: its server is asked for when nothing uses it. Anything missing blocks the route.
    // As picked, for the fallback cache: a multi-hop is never kept there.
    let mut straight: IndexMap<String, Link> = IndexMap::new();
    for r in setup.active_routes().into_iter().filter(|r| r.via_native) {
        let Some(l) = out.get(&r.id).cloned() else { continue };
        match multi_hop(setup, r, &l, &out, accounts, refused, &mut gone, offline, providers) {
            Ok(hop) => {
                out.insert(r.id.clone(), hop);
                straight.insert(r.id.clone(), l);
            }
            Err(e) => {
                out.shift_remove(&r.id);
                blocked.insert(r.id.clone(), e);
            }
        }
    }
    // A first server found gone just now is gone for every route on it, also those settled before it was asked for.
    for r in setup.active_routes().into_iter().filter(|r| !r.imported()) {
        let of = |r: &Route| gone.get(&gone_key(&r.loc)?).cloned();
        let first = setup.route(r.via.as_deref()).filter(|_| r.via_native);
        let why = of(r).or_else(|| first.and_then(|e| Some(entry_gone(r, e, &of(e)?))));
        if let Some(e) = why.filter(|_| out.contains_key(&r.id)) {
            out.shift_remove(&r.id);
            blocked.insert(r.id.clone(), e);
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
    share_hops(setup, keep, &mut out);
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
    // Once every first route is settled: one whose first route isn't connected is blocked, never sent straight to its
    // server instead.
    for r in setup.active_routes().into_iter().filter(|r| r.via.is_some()) {
        let Some(l) = out.get(&r.id) else { continue };
        let first = setup.route(r.via.as_deref());
        let why = if !matches!(l, Link::Wg { .. }) {
            "Via works for WireGuard routes only".to_string()
        } else if let Some(d) = setup.disguised_via(r) {
            // Not tried together yet: blocked rather than sent without the disguise or the Via.
            let page = providers(&d.loc.provider).map_or(d.loc.provider.as_str(), |p| p.name());
            format!(
                "{}: Disguise doesn't work with Via yet. Turn Disguise off on the {page} page, or remove the Via",
                r.name()
            )
        } else if let Some(e) = first.filter(|e| !r.via_native && !out.contains_key(&e.id)) {
            format!("{} waits for {}, the route it goes through", r.name(), e.name())
        } else {
            continue;
        };
        out.shift_remove(&r.id);
        blocked.insert(r.id.clone(), Error::Via(why));
    }
    let mut remember = IndexMap::new();
    for r in setup.active_routes().into_iter().filter(|r| !r.imported()) {
        let Some(l) = out.get(&r.id).map(|l| straight.get(&r.id).unwrap_or(l)) else { continue };
        if l.hop_entry().is_some() || matches!(l, Link::Wg { ways, .. } if ways.ss_unproven) {
            continue;
        }
        let own = |l: &Link| (transport_key(r, matches!(l, Link::Ovpn { .. })), l.clone());
        // Each transport's last tunnel, and without a transport the one with the server's latest details. One kept, or
        // used again from these records, brings no news of the server.
        let newest = last.get(&cache_key(r));
        remember.extend(newest.map(own));
        remember.extend([own(l)]);
        if newest.is_none() || ![keep.get(&r.id), saved(r, last, on_tcp(r))].contains(&Some(l)) {
            remember.insert(cache_key(r), l.clone());
        }
    }
    Picked { links: out, remember, blocked }
}

/// Whether `r`'s tunnel goes through a Shadowsocks hop of its provider's.
fn through_shadowsocks(setup: &Setup, r: &Route) -> bool {
    !r.imported() && setup.disguise(&r.loc.provider).as_deref() == Some("shadowsocks")
}

/// Of the `dead` routes, those pinned to a standard NordVPN server over WireGuard: its public list may have a new address
/// or key for that server.
pub fn nord_pins_to_refresh(
    setup: &Setup,
    links: &IndexMap<String, Link>,
    dead: &IndexSet<String>,
) -> IndexSet<String> {
    let standard = |l: &Location| {
        l.provider == "nord" && l.pinned.is_some() && [None, Some(nord::STANDARD)].contains(&l.group.as_deref())
    };
    let pin = |id: &&String| {
        let route = setup.route(Some(id)).filter(|r| !r.imported() && standard(&r.loc));
        route.is_some() && matches!(links.get(*id), Some(Link::Wg { .. }))
    };
    dead.iter().filter(pin).cloned().collect()
}

/// Routes on one server share its tunnel, so they go through one hop: the running tunnel's, else the one a new tunnel
/// took because its first had failed.
fn share_hops(setup: &Setup, keep: &IndexMap<String, Link>, out: &mut IndexMap<String, Link>) {
    let mut routes = setup.active_routes();
    routes.retain(|r| through_shadowsocks(setup, r) && r.via.is_none() && out.contains_key(&r.id));
    let (running, new): (Vec<&Route>, Vec<&Route>) =
        routes.into_iter().partition(|r| keep.get(&r.id) == out.get(&r.id));
    let unproven = |r: &&&Route| matches!(&out[&r.id], Link::Wg { ways, .. } if ways.ss_unproven);
    let shared: Vec<Link> = running.iter().chain(new.iter().filter(unproven)).map(|r| out[&r.id].clone()).collect();
    for r in new {
        let Some(Link::Wg { server, peer, ways, .. }) = out.get_mut(&r.id) else { continue };
        let same = |l: &Link| match l {
            Link::Wg { server: s, peer: p, ways: w, .. } if s == server && p == peer => {
                w.ss.clone().filter(|hop| ways.ss_candidates.contains(hop)).map(|hop| (hop, w.ss_unproven))
            }
            _ => None,
        };
        if let Some((hop, unproven)) = shared.iter().find_map(same) {
            (ways.ss, ways.ss_unproven) = (Some(hop), unproven);
        }
    }
}

/// The tunnel of `ids`, which stopped answering, through its server's next Shadowsocks hop that isn't among those
/// `tried`, for each of them. Only while one of them is pinned to that server, as the others can move to another; empty
/// also when no hop is left.
pub fn retry_pinned(
    setup: &Setup,
    links: &IndexMap<String, Link>,
    ids: &[String],
    tried: &HashSet<SsHop>,
) -> IndexMap<String, Link> {
    let through = |id: &String| {
        let l = links.get(id).filter(|l| l.offers("shadowsocks") && l.hop_entry().is_none());
        setup.route(Some(id)).filter(|r| through_shadowsocks(setup, r)).zip(l)
    };
    let Some(all) = ids.iter().map(through).collect::<Option<Vec<_>>>() else { return IndexMap::new() };
    let candidates = |(r, l): &(&Route, &Link)| match l {
        Link::Wg { ways, .. } if r.loc.pinned.is_some() => {
            let new = |hop: &&SsHop| Some(*hop) != ways.ss.as_ref() && !tried.contains(hop) && hop.valid();
            ways.ss_candidates.iter().find(new).cloned()
        }
        _ => None,
    };
    let Some(next) = all.iter().find_map(candidates) else { return IndexMap::new() };
    let mut out: IndexMap<String, Link> = ids.iter().cloned().zip(all.into_iter().map(|(_, l)| l.clone())).collect();
    for l in out.values_mut() {
        if let Link::Wg { ways, .. } = l {
            (ways.ss, ways.ss_unproven) = (Some(next.clone()), true);
        }
    }
    out
}

/// `links` with each provider WireGuard tunnel on the entry address, port and MTU its provider page asks for: a fixed
/// port, or with Automatic the `step`-th of the server's ports: a step per server ([`step_of`]), so routes on one server
/// move on together when they stop answering, and the provider's other servers keep their ports. A port the server takes
/// on one entry only goes to that entry; a tunnel that doesn't know the entry skips the port. Imported configs keep
/// their own MTU, at most [`MTU_MIN`]. A tunnel through another route's has room for less ([`VIA_OVERHEAD`]); one in a disguise
/// goes where that takes it, and one forwarded by its provider to the port it is forwarded from, whatever the page says.
pub fn ported(setup: &Setup, links: &IndexMap<String, Link>, step: &Steps) -> IndexMap<String, Link> {
    let provider = |id: &str| setup.route(Some(id)).filter(|r| !r.imported()).map(|r| r.loc.provider.clone());
    // One list per provider, every tunnel's ports in route order, so a tunnel saved without one (offline) still takes the
    // same port as its provider's others, and no route's order hides a port another tunnel knows.
    let mut lists: IndexMap<Option<String>, Ports> = IndexMap::new();
    for (id, l) in links {
        if let Link::Wg { ports, port_entry, .. } = l
            && l.hop_entry().is_none()
        {
            let list = lists.entry(provider(id)).or_default();
            list.all.extend(ports);
            list.entry.extend(port_entry);
        }
    }
    let straight = |(id, l): (&String, &Link)| {
        let n = setup.route(Some(id)).map_or(0, |r| step_of(step, r, l, alone(setup, links, id)));
        (id.clone(), ported_one(setup, provider(id).as_deref(), l, &lists, n))
    };
    let mut out: IndexMap<String, Link> = links.iter().map(straight).collect();
    // Its packets, wrapped, have to fit in the first route's tunnel. One that isn't WireGuard is taken at the size every
    // path carries.
    let size = |(id, l): (&String, &Link)| match l {
        Link::Wg { peer, .. } => Some((id.clone(), peer.mtu.min(MTU_MAX))),
        _ => None,
    };
    let sizes: IndexMap<String, i32> = out.iter().filter_map(size).collect();
    for (id, l) in &mut out {
        if let Link::Wg { peer, .. } = l
            && let Some(first) = setup.route(Some(id)).filter(|r| !r.via_native).and_then(|r| r.via.as_ref())
        {
            peer.mtu = peer.mtu.min(sizes.get(first).copied().unwrap_or(MTU_MIN) - VIA_OVERHEAD);
        }
    }
    out
}

/// What WireGuard adds to each packet of a tunnel that goes through another one.
const VIA_OVERHEAD: i32 = 80;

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
    let junk = if setup.opt(p, JUNK_OPT).as_deref() == Some("on") { JUNK_COUNT } else { 0 };
    let plain = WgPeer { mtu: mtu(setup.opt(p, MTU_OPT).as_deref()), junk, ..peer.clone() };
    // A Proton config's server answers on the port in that file.
    if l.hop_entry().is_some() || proton::of(p).is_some() {
        return with(plain);
    }
    // Inside a disguise the port setting and junk packets have no meaning.
    match setup.disguise(p).as_deref() {
        Some(mode @ "shadowsocks") if l.offers(mode) => {
            return with(WgPeer { ss: ways.ss.clone(), mtu: MTU_MIN, ..peer.clone() });
        }
        Some("v2ray") => {
            if let Some(d) = &ways.disguise {
                let endpoint = format!("{own_host}:{}", d.wg_port);
                return with(WgPeer { endpoint, vmess: Some(d.vmess.clone()), mtu: MTU_MIN, ..peer.clone() });
            }
        }
        _ => {}
    }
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
    with(WgPeer { endpoint, ..plain })
}

/// `l`, route `r`'s straight tunnel, by its provider's own multi-hop: to its server's forwarding port at the server of
/// the route it goes through first. One that runs that way already ([`same_hop`]) goes on, unless the first route's own
/// tunnel is on another server now. A first server found no longer offered is added to `gone` ([`gone_key`]).
#[allow(clippy::too_many_arguments)]
fn multi_hop<'p>(
    setup: &Setup,
    r: &Route,
    l: &Link,
    links: &IndexMap<String, Link>,
    accounts: &IndexMap<String, String>,
    refused: &IndexMap<String, Error>,
    gone: &mut IndexMap<String, Error>,
    offline: bool,
    providers: &dyn Fn(&str) -> Option<&'p dyn Provider>,
) -> Result<Link> {
    let name = r.name();
    let e = setup.route(r.via.as_deref()).ok_or_else(|| Error::State(format!("{name}: no route to go through")))?;
    let Link::Wg { server, peer, ports, entries, port_entry, ways } = l else {
        return Err(Error::Via(format!("{name}: multi-hop works for WireGuard routes only")));
    };
    let Some(port) = ways.hop_port else {
        return Err(Error::Via(format!(
            "{name}: {} doesn't say how to reach it by multi-hop right now. Try again later, or use two tunnels",
            server.name
        )));
    };
    // Found gone once, it stays gone: also while the list can't be read and the saved pin would stand in, or when another
    // route's own use of it found that just now.
    let key = gone_key(&e.loc);
    let found = refused.get(&e.id).filter(|x| matches!(x, Error::NoLongerOffered(_)));
    if let Some(x) = found.or_else(|| gone.get(key.as_ref()?)) {
        return Err(entry_gone(r, e, x));
    }
    if let Some(at) = l.hop_entry()
        && links.get(&e.id).is_none_or(|first| first.server().ip == at)
    {
        return Ok(l.clone());
    }
    let first = match links.get(&e.id) {
        Some(Link::Wg { server, .. }) => server.clone(),
        _ if offline => return Err(Error::Fail(WAITING.into())),
        _ => {
            let p = providers(&e.loc.provider).zip(accounts.get(&e.loc.provider));
            let (p, acc) = p.ok_or_else(|| Error::State(format!("Unknown provider {}", e.loc.provider)))?;
            match p.connect(&e.loc, acc).and_then(usable) {
                Err(x @ Error::NoLongerOffered(_)) => {
                    let why = entry_gone(r, e, &x);
                    gone.extend(key.map(|k| (k, x)));
                    return Err(why);
                }
                l => l?.server().clone(),
            }
        }
    };
    if first.ip == server.ip {
        return Err(Error::Via(format!("{name} and its entry are on the same server")));
    }
    let country = |s: &Server, r: &Route| match s.country.is_empty() {
        true => r.loc.country_code.clone().unwrap_or_default(),
        false => s.country.clone(),
    };
    let (a, b) = (country(&first, e), country(server, r));
    if a.is_empty() || b.is_empty() || a.eq_ignore_ascii_case(&b) {
        return Err(Error::Via(format!(
            "{name} and its entry must be in two different countries. Pick servers in two countries"
        )));
    }
    Ok(Link::Wg {
        server: server.clone(),
        peer: WgPeer { endpoint: format!("{}:{port}", first.ip), ..peer.clone() },
        ports: ports.clone(),
        entries: entries.clone(),
        port_entry: port_entry.clone(),
        ways: Ways { hop_entry: Some(first.ip), ..ways.clone() },
    })
}

/// Why `r` can't go through `e` by their provider's own multi-hop: `e`'s server is gone, as `found` says.
fn entry_gone(r: &Route, e: &Route, found: &Error) -> Error {
    let message = format!(
        "{}: its entry {1} is on a server that's no longer offered. Choose another for {1}",
        r.name(),
        e.name()
    );
    let server = if let Error::NoLongerOffered(s) = found { s.clone() } else { String::new() };
    Error::EntryGone { message, server }
}

/// Whether `l`, which runs for route `r`, still goes the way `r` asks for: a multi-hop one only while `r` goes by it
/// through the same route, to the same place, as in `applied`.
fn same_hop(setup: &Setup, applied: Option<&Setup>, r: &Route, l: &Link) -> bool {
    let place = |s: &Setup| s.route(r.via.as_deref()).map(|e| e.loc.clone());
    let ran = |a: &Setup| {
        let was = a.route(Some(&r.id)).map(|was| (was.via_native, &was.via));
        was == Some((true, &r.via)) && place(a) == place(setup)
    };
    l.hop_entry().is_none() || r.via_native && applied.is_some_and(ran)
}

/// Whether `new` sends the default, an app or a website to route `id` that `old` sent elsewhere.
pub fn moved_onto(old: &Setup, new: &Setup, id: &str) -> bool {
    (new.default_route == id && old.default_route != id)
        || new.sites.iter().any(|(k, v)| v == id && old.sites.get(k) != Some(v))
        || old.apps.keys().chain(new.apps.keys()).any(|k| new.route_of(k) == id && old.route_of(k) != id)
}

/// Whether `new` moves the default or an app onto route `id`, whose provider's page asks for a disguise: it is blocked
/// before the provider is asked, never left on its old route meanwhile.
pub fn moved_onto_disguised(old: &Setup, new: &Setup, id: &str) -> bool {
    new.route(Some(id)).is_some_and(|r| !r.imported() && new.disguise(&r.loc.provider).is_some())
        && moved_onto(old, new, id)
}

/// Whether `new` asks for a disguise on a route in use that `old` didn't: no plain tunnel keeps running for the wait a
/// change otherwise gets.
pub fn tightens_disguise(old: Option<&Setup>, new: &Setup) -> bool {
    let Some(old) = old else { return false };
    new.active_routes().into_iter().any(|r| {
        let p = &r.loc.provider;
        !r.imported() && new.disguise(p).is_some() && old.disguise(p).is_none()
    })
}

/// The routes whose tunnel in `links` shows more than `saved` allows, and those that go through one of them: it runs as
/// plain WireGuard though a disguise is asked for, or doesn't go through the route chosen as its Via. `links` is what is
/// about to be kept or started again, `ran` the setup it was compiled with: a link that offers the disguise still ran
/// plain if `ran` had it off.
pub fn exposed_routes(saved: &Setup, ran: Option<&Setup>, links: &IndexMap<String, Link>) -> IndexSet<String> {
    let route = |id: &String| ran.and_then(|s| s.route(Some(id))).or_else(|| saved.route(Some(id)));
    let past_via = |id: &String| {
        let ran = ran.and_then(|s| s.route(Some(id)));
        let wanted = saved.route(Some(id)).filter(|r| r.via.is_some());
        wanted.is_some_and(|r| ran.is_none_or(|was| (&was.via, was.via_native) != (&r.via, r.via_native)))
    };
    let plain = |id: &String, l: &Link| {
        let Some(p) = route(id).filter(|r| !r.imported()).map(|r| &r.loc.provider) else { return false };
        let Some(mode) = saved.disguise(p).filter(|_| matches!(l, Link::Wg { .. })) else { return false };
        !l.offers(&mode) || ran.and_then(|s| s.disguise(p)) != Some(mode)
    };
    let broken = links.iter().filter(|(id, l)| plain(id, l) || past_via(id)).map(|(id, _)| id.clone());
    let broken: IndexSet<String> = broken.collect();
    let first = |id: &String| route(id).and_then(|r| r.via.clone());
    let through = links.keys().filter(|id| first(id).is_some_and(|v| broken.contains(&v)));
    broken.iter().chain(through).cloned().collect()
}

/// Whether `l`, kept or saved, can stand in for route `r` as it is now: on the protocol it uses, and in the disguise its
/// provider's page asks for.
fn fits(setup: &Setup, r: &Route, l: &Link, tcp: bool) -> bool {
    of_protocol(r, l, tcp) && in_disguise(setup, r, l)
}

/// With a disguise on its provider's page, a WireGuard tunnel must come with it: never a plain one instead.
fn in_disguise(setup: &Setup, r: &Route, l: &Link) -> bool {
    !matches!(l, Link::Wg { .. }) || setup.disguise(&r.loc.provider).is_none_or(|mode| l.offers(&mode))
}

/// `l`, just made for route `r`, if it comes in the disguise its provider's page asks for. A pinned server comes without
/// while the provider's list can't be read: its last tunnel in one stands in.
fn disguised<'p>(
    setup: &Setup,
    r: &Route,
    l: Link,
    tcp: bool,
    last: &IndexMap<String, Link>,
    accounts: &IndexMap<String, String>,
    providers: &dyn Fn(&str) -> Option<&'p dyn Provider>,
) -> Result<Link> {
    if in_disguise(setup, r, &l) {
        return Ok(l);
    }
    let stands_in = |c: &&Link| fits(setup, r, c, tcp) && trusted(c, r, accounts, providers) && addr::usable_link(c);
    if r.loc.pinned.is_some()
        && let Some(c) = saved(r, last, tcp).filter(stands_in)
    {
        return Ok(c.clone());
    }
    let p = &r.loc.provider;
    let mode = if setup.disguise(p).as_deref() == Some("shadowsocks") { "Shadowsocks" } else { "V2Ray" };
    Err(Error::Fail(format!(
        "{}: {} can't be reached through {mode} right now. Pick another server, or turn Disguise off on the {} page",
        r.name(),
        l.server().name,
        providers(p).map_or(p.as_str(), |p| p.name())
    )))
}

/// True if an app that went Direct under `old` goes to one of `routes` under `new` (explicitly or by default), if a
/// website that did, or may have with its app, no longer does, or if an app or website is newly blocked. So does any
/// change to the DNS rules, the user's or the tailnet's: their names may have gone Direct. And so does what stops letting
/// traffic past the VPN, or sends it elsewhere, with no route in use: a website's own rule gone from under a blocked one,
/// the local network or pings no longer let through, and the networks and names that are home's.
pub fn leaves_direct(old: Option<&Setup>, new: &Setup, routes: &IndexSet<String>) -> bool {
    let Some(old) = old else { return false };
    let blocked = |k: &String| new.apps[k] == BLOCK && old.apps.get(k) != new.apps.get(k);
    let (was, now) = (applied(old, None), applied(new, None));
    let site = |k: &&str| match (was.get(k).copied(), now.get(k).copied()) {
        (a, b) if a == b => false,
        (_, Some(BLOCK)) => true,
        (a, b) => a.is_none_or(|a| a == DIRECT) && b != Some(DIRECT),
    };
    // The nearest rule above a removed one decides.
    let above = |k: &str| k.match_indices('.').find_map(|(dot, _)| new.sites.get(&k[dot + 1..]));
    let uncovered = |(k, to): (&String, &String)| {
        to != BLOCK && !new.sites.contains_key(k) && above(k).is_some_and(|to| to == BLOCK)
    };
    let rules = |s: &Setup| Rules::new(s, None, &IndexSet::new()).list;
    if new.apps.keys().any(blocked)
        || was.keys().chain(now.keys()).any(site)
        || old.sites.iter().any(uncovered)
        || rules(old) != rules(new)
        || home_names(old) != home_names(new)
        || NbNames::new(old) != NbNames::new(new)
        || old.home.nb_sign_in() != new.home.nb_sign_in()
        || old.prefs.lan && !new.prefs.lan
        || old.prefs.direct_ping && !new.prefs.direct_ping
    {
        return true;
    }
    routes.iter().any(|id| {
        old.apps.keys().chain(new.apps.keys()).any(|k| new.route_of(k) == *id && old.route_of(k) == DIRECT)
            || (new.default_route == *id && old.default_route == DIRECT)
    })
}

/// The networks and domains Tailscale reaches for home in `s`, and the device names it may answer; whatever their order.
fn home_names(s: &Setup) -> (BTreeSet<String>, BTreeSet<&String>, Option<&String>) {
    let h = &s.home;
    let subnets = if h.tailscale { home_subnets(s) } else { vec![] };
    let domains = h.domains.iter().filter(|_| h.tailscale).collect();
    (subnets.into_iter().collect(), domains, h.ts_suffix_allowed.as_ref())
}

/// Whether route `r` may go on through `l`: a pinned server always, another while it suits the settings on its provider's
/// page ([`Provider::suits`]).
fn suits(l: &Link, r: &Route, p: &dyn Provider) -> bool {
    r.loc.pinned.is_some() || p.suits(l.server())
}

/// Whether route `r` may go on through `l` with the account it has now ([`Provider::allows`]). Without one, its sign-out
/// says so.
fn allowed(l: &Link, r: &Route, p: &dyn Provider, accounts: &IndexMap<String, String>) -> bool {
    accounts.get(p.id()).is_none_or(|acc| p.allows(l, acc, &r.loc))
}

/// Whether every provider route's tunnel in `links` may go on, as the providers' settings and latest lists, and what
/// their `accounts` allow, are now.
pub fn still_suits<'p>(
    setup: &Setup,
    links: &IndexMap<String, Link>,
    accounts: &IndexMap<String, String>,
    providers: &dyn Fn(&str) -> Option<&'p dyn Provider>,
) -> bool {
    let fine = |r: &Route| {
        let link = links.get(&r.id).zip(providers(&r.loc.provider));
        link.is_none_or(|(l, p)| suits(l, r, p) && allowed(l, r, p, accounts))
    };
    setup.active_routes().into_iter().all(|r| r.imported() || fine(r))
}

/// The routes of `ran` whose tunnel in `links`, as it was picked, `accounts` no longer allow, and those that go through one
/// of them.
pub fn withdrawn<'p>(
    ran: &Setup,
    links: &IndexMap<String, Link>,
    accounts: &IndexMap<String, String>,
    providers: &dyn Fn(&str) -> Option<&'p dyn Provider>,
) -> IndexSet<String> {
    let mine = |r: &&Route| {
        let link = links.get(&r.id).zip(providers(&r.loc.provider)).filter(|_| !r.imported());
        link.is_some_and(|(l, p)| !allowed(l, r, p, accounts))
    };
    let gone: IndexSet<String> = ran.routes.iter().filter(mine).map(|r| r.id.clone()).collect();
    let through = ran.routes.iter().filter(|r| r.via.as_ref().is_some_and(|v| gone.contains(v)));
    gone.iter().cloned().chain(through.map(|r| r.id.clone())).collect()
}

fn unsuited(p: &dyn Provider, r: &Route) -> Error {
    Error::Fail(format!("No {} server for {} suits your settings right now", p.name(), r.name()))
}

/// A kept or cached tunnel is reused only if its server suits the settings on its provider's page and the provider still
/// vouches for its key ([`Provider::trusts`]).
fn trusted<'p>(
    l: &Link,
    r: &Route,
    accounts: &IndexMap<String, String>,
    providers: &dyn Fn(&str) -> Option<&'p dyn Provider>,
) -> bool {
    let Some(p) = providers(&r.loc.provider) else { return true };
    let elsewhere = r.loc.provider == "nord"
        && r.loc.group.as_deref() == Some(nord::DEDICATED_IP)
        && !nord::matches_dedicated(&r.loc, l.server());
    !elsewhere
        && suits(l, r, p)
        && allowed(l, r, p, accounts)
        && accounts.get(p.id()).is_none_or(|acc| p.trusts(l, acc))
}

/// `l`, or why not: an address in it is one no server can have, which would stop every route's config.
fn usable(l: Link) -> Result<Link> {
    if addr::usable_link(&l) { Ok(l) } else { Err(Error::BadAddress(l.server().name.clone())) }
}

fn fresh<'p>(
    setup: &Setup,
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
    let cached = saved(r, last, tcp).filter(|c| allowed(c, r, p, accounts));
    // A pinned server starts from its last refreshed copy, so going offline never brings back older details.
    let loc = resolved(r, tcp);
    let loc = match (pinned, latest(r, last).filter(|c| allowed(c, r, p, accounts)).map(Link::server)) {
        (Some(_), Some(s)) => Location { pinned: Some(s.clone()), ..loc },
        _ => loc,
    };
    let at = |ip: &str| used.contains(&format!("{}|{ip}", p.id()));
    let tried = match again(p, r, acc, last, used) {
        Ok(Some(l)) => Ok(l),
        Ok(None) if pinned.is_none() => p.connect_avoiding(&loc, acc, &at),
        Ok(None) => p.connect(&loc, acc),
        Err(e) => Err(e),
    };
    let l = match tried {
        Ok(l) => l,
        Err(e @ (Error::Auth { .. } | Error::NoLongerOffered(_) | Error::BadAddress(_) | Error::Unsupported(_))) => {
            return Err(e);
        }
        Err(e) => match cached.filter(|c| trusted(c, r, accounts, providers) && fits(setup, r, c, tcp)) {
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
    let taken = |s: &Server| at(&server_id(s));
    let suited = |l: Link| if suits(&l, r, p) { Ok(l) } else { Err(unsuited(p, r)) };
    if pinned.is_some() || !taken(l.server()) {
        return suited(l);
    }
    let other = p.servers(&loc, acc, 10).and_then(|list| match list.into_iter().find(|s| !taken(s)) {
        Some(s) => p.connect(&Location { pinned: Some(s), ..loc.clone() }, acc).map(Some),
        None => Ok(None),
    });
    match other {
        Ok(Some(o)) if suits(&o, r, p) => Ok(o),
        Err(e @ Error::Auth { .. }) => Err(e),
        _ => suited(l),
    }
}

/// An unpinned route's last WireGuard server once more, while the provider still lists it among its ten best and it
/// isn't avoided: NordVPN gives an account one key ([`Provider::one_key`]), and moving it can leave the tunnel dead for
/// minutes. None picks as usual, also when that fails for any reason but the account; but when Nord's list can't be
/// reached, that would only wait for it a second time before the saved tunnel is used.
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
    let Some(cached @ Link::Wg { server, .. }) = last.get(&cache_key(r)) else { return Ok(None) };
    let id = server_id(server);
    if used.contains(&format!("{}|{id}", p.id())) {
        return Ok(None);
    }
    let usable = || {
        let standard = p.id() == "nord" && [None, Some(nord::STANDARD)].contains(&r.loc.group.as_deref());
        standard && nord::tech(&r.loc) == "wireguard_udp" && addr::usable_link(cached) && p.trusts(cached, acc)
    };
    let listed = match p.servers(&r.loc, acc, 10) {
        Err(e @ Error::Io(_)) if usable() => return Err(e),
        list => list.map(|l| l.into_iter().find(|s| server_id(s) == id)),
    };
    let found =
        listed.and_then(|s| s.map(|s| p.connect(&Location { pinned: Some(s), ..r.loc.clone() }, acc)).transpose());
    match found {
        Err(e @ Error::Auth { .. }) => Err(e),
        other => Ok(other.unwrap_or(None)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::compiler::tests::{opts, pairs, strs};
    use crate::model::{Country, Disguise, DnsRule, Home, OvpnProfile, Prefs, Socks5Profile, SsHop, Vmess};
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
        /// Its servers forward tunnels to each other.
        hops: bool,
        /// [`Provider::connect`] contacts the server itself.
        contacts: bool,
        connect: Option<Connect>,
        /// Servers its page's settings rule out, by name.
        ruled_out: Arc<Mutex<Vec<&'static str>>>,
    }

    impl Fake {
        fn new(best: Vec<Server>) -> Fake {
            Fake {
                best,
                online: true,
                trusted: true,
                listed: true,
                id: "fake",
                hops: false,
                contacts: false,
                connect: None,
                ruled_out: Arc::default(),
            }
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
        fn suits(&self, s: &Server) -> bool {
            !self.ruled_out.lock().unwrap().contains(&s.name.as_str())
        }
        fn native_hop(&self) -> bool {
            self.hops
        }
        fn via_unsafe(&self) -> bool {
            self.contacts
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

    /// Two unpinned routes on one server: the other one taken for the second must suit the page's settings too, else it
    /// shares the first's. A pinned server needn't.
    #[test]
    fn another_server_suits_the_page_too() {
        let p = Fake { ruled_out: Arc::new(Mutex::new(vec!["bb"])), ..Fake::new(vec![a(), b()]) };
        let two = setup(vec![Route::new("1", loc("NL")), Route::new("2", loc("DE"))]);
        let out = pick_from(&two, &p, &none(), &[]);
        assert_eq!(("a", "a"), (name(&out, "1").as_str(), name(&out, "2").as_str()));
        let s = setup(vec![Route::new("1", loc("NL")), Route::new("2", pinned("DE", &b()))]);
        let out = pick_from(&s, &p, &none(), &[]);
        assert_eq!(("a", "bb"), (name(&out, "1").as_str(), name(&out, "2").as_str()));
        assert!(still_suits(&s, &out.links, &none(), &|_| Some(&p)));
        // The only one found, saved or running: no tunnel at all.
        p.ruled_out.lock().unwrap().push("a");
        assert!(!still_suits(&s, &out.links, &none(), &|_| Some(&p)));
        let last = cached(&two.routes[0], &a());
        let out = pick_from(&two, &p, &last, &[]);
        assert!(out.links.is_empty() && out.blocked["1"].to_string().contains("suits your settings"));
        assert!(pick_from(&two, &Fake { online: false, ..p }, &last, &[]).links.is_empty());
    }

    /// A list read for the second route that rules out the first one's server blocks the first.
    #[test]
    fn a_later_list_can_rule_out_an_earlier_server() {
        let ruled_out = Arc::new(Mutex::new(vec![]));
        let read = ruled_out.clone();
        let p = Fake {
            ruled_out,
            connect: Some(Box::new(move |l| {
                if l.country_code.as_deref() == Some("NL") {
                    return Ok(link(&a()));
                }
                read.lock().unwrap().push("a");
                Ok(link(&b()))
            })),
            ..Fake::new(vec![])
        };
        let out = pick_from(&setup(vec![Route::new("1", loc("NL")), Route::new("2", loc("DE"))]), &p, &none(), &[]);
        assert_eq!(vec!["2"], out.links.keys().collect::<Vec<_>>());
        assert!(out.blocked["1"].to_string().contains("suits your settings"));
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

    /// A network change starts with WireGuard again: the last OpenVPN TCP tunnel stays saved through that attempt, beside
    /// WireGuard's, and what either learned of a pinned server counts for both.
    #[test]
    fn automatic_keeps_tcp_through_the_next_wireguard_attempt() {
        let here = Server { host: "here.example".into(), ..a() };
        let there = Server { host: "there.example".into(), ..b() };
        let moved = Server { ip: b().ip, ..here.clone() };
        let ovpn = |sv: &Server| {
            let (name, config) = (sv.name.clone(), format!("client\nremote {} 443", sv.ip));
            let profile = OvpnProfile { name, config, username: "u".into(), password: "p".into() };
            Link::Ovpn { server: sv.clone(), profile }
        };
        let r = Route::new("1", Location { protocol: Some(AUTO_PROTOCOL.into()), ..pinned("NL", &here) });
        let s = setup(vec![r.clone()]);
        type Last = IndexMap<String, Link>;
        // `listed`: the server as its list has it, else the pin the picker gives; or why it can't be read.
        let run = |keep: &Last, last: &Last, tcp: bool, listed: Result<Option<Server>>| {
            let p = Fake {
                connect: Some(Box::new(move |l| {
                    let sv = listed.clone()?.or(l.pinned.clone()).unwrap();
                    Ok(if l.protocol.is_some() { ovpn(&sv) } else { link(&sv) })
                })),
                ..Fake::new(vec![])
            };
            let (a, step) = (acc(), if tcp { steps(&[(&tcp_key(&r), 1)]) } else { none() });
            pick(&s, keep, Some(&s), &a, &a, last, &IndexSet::new(), &none(), false, &step, &|_| Some(&p))
        };
        let up = |last: &Last, tcp| run(&none(), last, tcp, Ok(None));
        let down = |last: &Last, tcp| run(&none(), last, tcp, Err(Error::Io("timeout".into())));
        let and = |a: &Last, b: Last| -> Last { a.clone().into_iter().chain(b).collect() };
        let (plain, wg) = (cache_key(&r), cache_key(&r) + "|wg");
        let only = |l: Link| Last::from([(plain.clone(), l)]);

        let first = up(&none(), true).remember;
        let old = only(ovpn(&here)); // as written before the two were kept apart
        assert_eq!(link(&here), up(&old, false).links["1"]);
        let wireguard = up(&first, false).remember;
        assert_eq!(link(&here), wireguard[&plain]);
        assert!(down(&first, false).links.is_empty() && down(&old, false).links.is_empty());
        assert_eq!(link(&here), down(&only(link(&here)), false).links["1"]);
        let both = and(&first, wireguard);
        assert_eq!(link(&here), down(&both, false).links["1"]);
        assert_eq!(ovpn(&here), down(&both, true).links["1"]);
        assert_eq!(ovpn(&here), down(&and(&old, up(&old, false).remember), true).links["1"]);
        // Only that server's, at an address that can be used, and never against its provider's own word.
        let other: Last = first.keys().map(|k| (k.clone(), ovpn(&there))).collect();
        assert!(down(&other, true).links.is_empty());
        let home = Server { ip: "127.0.0.1".into(), ..here.clone() };
        let bad: Last = first.keys().map(|k| (k.clone(), ovpn(&home))).collect();
        assert!(down(&bad, true).links.is_empty());
        for e in [Error::Auth { message: "Device removed".into(), url: None }, Error::NoLongerOffered("a".into())] {
            assert_eq!(e.to_string(), run(&none(), &both, true, Err(e)).blocked["1"].to_string());
        }
        // The server moved, and only one transport's round learned it.
        let by_tcp: Last = first.keys().map(|k| (k.clone(), ovpn(&moved))).collect();
        assert_eq!(link(&moved), up(&and(&both, by_tcp), false).links["1"]);
        let known = and(&both, Last::from([(plain.clone(), link(&moved)), (wg, link(&moved))]));
        let reused = down(&known, true);
        assert_eq!(ovpn(&here), reused.links["1"]);
        assert_eq!(link(&moved), and(&known, reused.remember)[&plain]);
        let kept = run(&Last::from([("1".to_string(), ovpn(&here))]), &known, true, Ok(None));
        assert_eq!(link(&moved), and(&known, kept.remember)[&plain]);
        // A version from before wrote only the plain record since.
        assert_eq!(link(&moved), up(&and(&both, only(link(&moved))), false).links["1"]);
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

    /// When Nord can't be reached, a standard WireGuard route goes to its saved tunnel at once, if it may be used.
    #[test]
    fn nord_uses_an_eligible_cached_tunnel_after_one_recommendation_timeout() {
        struct Nord {
            fails: Option<Error>,
            offered: Vec<Server>,
            trusted: bool,
            calls: Mutex<Vec<&'static str>>,
        }
        impl Provider for Nord {
            fn id(&self) -> &'static str {
                "nord"
            }
            fn name(&self) -> &'static str {
                "NordVPN"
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
                let pin = loc.pinned.is_some();
                self.calls.lock().unwrap().push(if pin { "pin" } else { "fresh" });
                if pin { Err(Error::Io("timeout".into())) } else { Ok(link(&a())) }
            }
            fn servers(&self, _: &Location, _: &str, _: usize) -> Result<Vec<Server>> {
                self.calls.lock().unwrap().push("list");
                self.fails.clone().map_or_else(|| Ok(self.offered.clone()), Err)
            }
            fn one_key(&self) -> bool {
                true
            }
            fn trusts(&self, _: &Link, _: &str) -> bool {
                self.trusted
            }
        }
        let timeout = || Some(Error::Io("timeout".into()));
        let nord = |fails: Option<Error>| Nord { fails, offered: vec![a()], trusted: true, calls: Mutex::default() };
        let standard = Location { country_code: Some("NL".into()), ..Location::of("nord") };
        let run = |p: Nord, loc: &Location, saved: Option<Server>| {
            let r = Route::new("1", loc.clone());
            let last = saved.map(|s| cached(&r, &s)).unwrap_or_default();
            let (s, accounts) = (setup(vec![r]), pairs(&[("nord", "acc")]));
            let got =
                pick(&s, &none(), None, &none(), &accounts, &last, &IndexSet::new(), &none(), false, &none(), &|_| {
                    Some(&p as &dyn Provider)
                });
            let calls = p.calls.lock().unwrap().join(" ");
            (got.links.get("1").map(|l| l.server().name.clone()), calls)
        };
        let got = |name: &str, calls: &str| (Some(name.to_string()), calls.to_string());
        assert_eq!(got("bb", "list"), run(nord(timeout()), &standard, Some(b())));
        let said =
            Location { group: Some(nord::STANDARD.into()), protocol: Some("wireguard_udp".into()), ..standard.clone() };
        assert_eq!(got("bb", "list"), run(nord(timeout()), &said, Some(b())));
        assert_eq!(got("a", "fresh"), run(nord(timeout()), &standard, None));
        let home = Server { ip: "127.0.0.1".into(), ..b() };
        assert_eq!(got("a", "list fresh"), run(nord(timeout()), &standard, Some(home)));
        let untrusted = Nord { trusted: false, ..nord(timeout()) };
        assert_eq!(got("a", "list fresh"), run(untrusted, &standard, Some(b())));
        let p2p = Location { group: Some("legacy_p2p".into()), ..standard.clone() };
        assert_eq!(got("a", "list fresh"), run(nord(timeout()), &p2p, Some(b())));
        // Reached, whatever it answers: picked as usual.
        assert_eq!(got("a", "list fresh"), run(nord(Some(Error::Status { code: 503 })), &standard, Some(b())));
        assert_eq!(got("a", "list fresh"), run(nord(None), &standard, Some(b())));
        let still = Nord { offered: vec![b()], ..nord(None) };
        assert_eq!(got("a", "list pin fresh"), run(still, &standard, Some(b())));
        let refused = Error::Auth { message: "Refused".into(), url: None };
        assert_eq!(None, run(nord(Some(refused)), &standard, Some(b())).0);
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

    /// What stops letting traffic past the VPN, or changes what home is, holds at once with no route in use; the other way
    /// may wait.
    #[test]
    fn what_closes_the_way_out_holds_at_once() {
        let base = Setup { default_route: DIRECT.into(), ..Setup::default() };
        let urgent = |old: &Setup, new: &Setup| leaves_direct(Some(old), new, &IndexSet::new());
        let prefs = |lan, direct_ping| Setup { prefs: Prefs { lan, direct_ping, ..Prefs::default() }, ..base.clone() };
        let open = prefs(true, true);
        for closed in [prefs(false, true), prefs(true, false)] {
            assert!(urgent(&open, &closed) && !urgent(&closed, &open));
        }
        let home = |tailscale, subnets: &[&str], domains: &[&str], allowed: Option<&str>| {
            let ts_suffix_allowed = allowed.map(String::from);
            let home = Home {
                tailscale,
                subnets: strs(subnets),
                domains: strs(domains),
                ts_suffix_allowed,
                ..Home::default()
            };
            Setup { home, ..base.clone() }
        };
        let before = home(true, &["10.0.0.0/8"], &["a.example"], None);
        for after in [
            home(true, &["10.0.0.0/8", "192.168.1.0/24"], &["a.example"], None),
            home(true, &["10.0.0.0/8"], &[], None),
            home(true, &["10.0.0.0/8"], &["a.example"], Some("home.example")),
            home(false, &["10.0.0.0/8"], &["a.example"], None),
        ] {
            assert!(urgent(&before, &after) && urgent(&after, &before), "{:?}", after.home);
        }
        let two = home(true, &["10.0.0.0/8", "192.168.1.0/24"], &["a.example", "b.example"], None);
        let same = home(true, &["192.168.1.7/24", "10.0.0.0/8"], &["b.example", "a.example"], None);
        assert!(!urgent(&two, &same), "in another order");
        assert!(
            !urgent(&home(false, &[], &[], None), &home(false, &["10.0.0.0/8"], &["a.example"], None)),
            "not in use"
        );
    }

    /// A website let through under a blocked one is blocked again the moment its own rule goes: the nearest rule above it
    /// decides.
    #[test]
    fn a_removed_exception_under_a_blocked_website_holds_at_once() {
        let of = |sites: &[(&str, &str)]| Setup {
            routes: vec![Route::new("v", Location::of("fake"))],
            default_route: "v".into(),
            sites: pairs(sites),
            ..Setup::default()
        };
        let removed = |sites: &[(&str, &str)], name: &str| {
            let old = of(sites);
            let mut new = old.clone();
            new.sites.shift_remove(name).unwrap();
            leaves_direct(Some(&old), &new, &IndexSet::new())
        };
        assert!(removed(&[("example.com", BLOCK), ("ok.a.example.com", "v")], "ok.a.example.com"));
        assert!(!removed(&[("example.com", BLOCK), ("other.net", "v")], "other.net"));
        let nearer = [("example.com", BLOCK), ("a.example.com", "v"), ("ok.a.example.com", "v")];
        assert!(!removed(&nearer, "ok.a.example.com"), "the one above it lets it through");
        assert!(!removed(&[("example.com", BLOCK)], "example.com"), "unblocking may wait");
    }

    /// A route on another Tailscale exit node than the one in use is blocked with the reason, not tried again; the others
    /// run.
    #[test]
    fn a_second_exit_node_is_blocked_with_the_reason() {
        let ts = |id: &str, node: &str| Route { ts_exit: Some(node.into()), ..Route::new(id, Location::default()) };
        let mut s = setup(vec![ts("pi", "100.64.0.1"), ts("nas", "100.64.0.2"), ts("pi2", "100.64.0.1")]);
        s.default_route = "nas".into();
        s.apps.insert("app.pi".into(), "pi".into());
        let p = Fake::new(vec![]);
        let out = pick_from(&s, &p, &none(), &[]);
        assert_eq!(vec!["nas"], out.links.keys().collect::<Vec<_>>());
        assert_eq!(vec!["pi", "pi2"], out.blocked.keys().collect::<Vec<_>>());
        let Error::Auth { message, .. } = &out.blocked["pi"] else { panic!("{:?}", out.blocked["pi"]) };
        let nas = s.route(Some("nas")).unwrap().name();
        assert!(
            message.contains(&format!("one exit node at a time, now the one of {nas}. Choose the same")),
            "{message}"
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

    #[test]
    fn only_dead_standard_nordlynx_pins_check_the_public_list() {
        let pin = Location { pinned: Some(a()), ..Location::of("nord") };
        let of = |group: &str| Location { group: Some(group.into()), ..pin.clone() };
        let routes = [
            ("pin", pin.clone()),
            ("standard", of(nord::STANDARD)),
            ("dedicated", of(nord::DEDICATED_IP)),
            ("p2p", of("legacy_p2p")),
            ("tcp", Location { protocol: Some("openvpn_tcp".into()), ..pin.clone() }),
            ("healthy", pin.clone()),
            ("auto", Location::of("nord")),
            ("other", Location { provider: "mullvad".into(), ..pin.clone() }),
        ];
        let s = setup(routes.map(|(id, l)| Route::new(id, l)).to_vec());
        let mut links: IndexMap<String, Link> = s.routes.iter().map(|r| (r.id.clone(), link(&a()))).collect();
        let profile = OvpnProfile { name: "a".into(), config: "".into(), username: "".into(), password: "".into() };
        links.insert("tcp".into(), Link::Ovpn { server: a(), profile });
        let dead = links.keys().filter(|id| *id != "healthy").cloned().collect();
        assert_eq!(vec!["pin", "standard"], nord_pins_to_refresh(&s, &links, &dead).into_iter().collect::<Vec<_>>());
    }

    /// Nord routes of a server type that few servers have, picked with the tunnels kept by an earlier pick.
    fn nord_pick(
        loc: &Location,
        last: &IndexMap<String, Link>,
        answer: impl FnMut(&str) -> (u16, String) + 'static,
    ) -> Picked {
        const PRIV: &str = "dW5icmFpZC10ZXN0LXByaXZhdGUta2V5LTAwMDAwMDE=";
        let account = pairs(&[("nord", &format!(r#"{{"token":"t","key":"{PRIV}","user":"u","pass":"p"}}"#))]);
        let s = setup(vec![Route::new("r", loc.clone())]);
        crate::http::fake::answering(answer, || {
            pick(&s, &none(), None, &none(), &account, last, &IndexSet::new(), &none(), false, &none(), &|_| {
                Some(&nord::Nord as &dyn Provider)
            })
        })
    }

    fn nord_server(host: &str, ip: &str) -> String {
        format!(r#"[{{"name":"Test","hostname":"{host}","station":"{ip}"}}]"#)
    }

    /// A pinned Double VPN or Onion server confirmed once keeps its tunnel while the list can't be read; one never
    /// confirmed, or kept by a version that didn't check, waits.
    #[test]
    fn a_confirmed_nord_group_pin_keeps_its_tunnel_during_an_outage() {
        let pin = Server { host: "test1.nordvpn.com".into(), ip: "203.0.113.1".into(), ..server("Test", None) };
        for group in nord::OPEN_VPN_ONLY {
            let loc = Location {
                group: Some(group.into()),
                protocol: Some("openvpn_udp".into()),
                pinned: Some(pin.clone()),
                ..Location::country("nord", 153, "NL", "Netherlands")
            };
            let up = move |url: &str| {
                let profile =
                    format!("client\ndev tun\nremote 203.0.113.2 1194\npeer-fingerprint {}\n", "a".repeat(64));
                let list = url.contains("/v1/servers");
                assert!(
                    !list || url.contains(&format!("filters%5Bservers_groups%5D%5Bidentifier%5D={group}")),
                    "{url}"
                );
                (200, if list { nord_server("test1.nordvpn.com", "203.0.113.2") } else { profile })
            };
            let first = nord_pick(&loc, &none(), up);
            assert_eq!("203.0.113.2", first.links["r"].server().ip, "{:?}", first.blocked);
            let down = |_: &str| (503, String::new());
            assert_eq!(first.links, nord_pick(&loc, &first.remember, down).links);
            assert!(nord_pick(&loc, &none(), down).blocked["r"].to_string().contains("server group"));
            let old = IndexMap::from([(
                cache_key(&Route::new("r", Location { group: None, ..loc.clone() })),
                first.links["r"].clone(),
            )]);
            assert!(nord_pick(&loc, &old, down).links.is_empty());
            let gone = nord_pick(&loc, &first.remember, |_| (200, "[]".into()));
            assert!(matches!(gone.blocked["r"], Error::NoLongerOffered(_)));
        }
    }

    /// A reply this computer can't use keeps the last tunnel; one that says there is no server doesn't.
    #[test]
    fn a_nord_group_keeps_its_tunnel_when_no_recommendation_is_usable() {
        let loc = Location {
            city_id: Some(2),
            city: Some("West".into()),
            group: Some("legacy_p2p".into()),
            ..Location::country("nord", 1, "US", "USA")
        };
        let kept = cached(&Route::new("r", loc.clone()), &server("Test", None));
        let odd = nord_pick(&loc, &kept, |_| (200, nord_server("test1.nordvpn.com", "203.0.113.1")));
        assert_eq!(kept.values().next(), odd.links.get("r"));
        let empty = nord_pick(&loc, &kept, |_| (200, "[]".into()));
        assert!(empty.links.is_empty() && matches!(empty.blocked["r"], Error::Unsupported(_)));
    }

    /// A Dedicated IP elsewhere than the route says never stands in for it, however it was kept.
    #[test]
    fn a_dedicated_ip_elsewhere_is_not_taken_from_the_cache() {
        let at = |city: &str| Location {
            city: Some(city.into()),
            group: Some(nord::DEDICATED_IP.into()),
            ..Location::country("nord", 1, "US", "USA")
        };
        let mine = Server { city: "East".into(), country: "US".into(), ..server("Test", None) };
        let during = |city: &str| {
            let kept = cached(&Route::new("r", at(city)), &mine);
            nord_pick(&at(city), &kept, |_| (503, String::new())).links.len()
        };
        assert_eq!((1, 0), (during("East"), during("West")));
    }

    /// A saved Shadowsocks server whose plugin the engine can't run is blocked with the reason; the others still run.
    #[test]
    fn a_saved_plugin_mode_the_engine_lacks_blocks_its_route_only() {
        let ss = |opts: &str| crate::model::SsProfile {
            name: "Box".into(),
            server: "h.example".into(),
            port: 443,
            method: "aes-256-gcm".into(),
            password: "pw".into(),
            plugin: Some("v2ray-plugin".into()),
            plugin_opts: Some(opts.into()),
        };
        let route = |id: &str, opts: &str| Route { ss: Some(ss(opts)), ..Route::new(id, Location::default()) };
        let s = setup(vec![route("ok", "tls;host=h.example"), route("quic", "mode=quic")]);
        let out = pick_from(&s, &Fake::new(vec![]), &none(), &[]);
        assert_eq!(vec!["ok"], out.links.keys().collect::<Vec<_>>());
        assert!(matches!(&out.blocked["quic"], Error::Unsupported(m) if m.contains("WebSocket")));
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
        let of = |group: Option<&str>| {
            let l =
                Location { group: group.map(String::from), pinned: Some(server("a", None)), ..Location::of("nord") };
            gone_key(&l)
        };
        assert_ne!(of(None), of(Some("legacy_double_vpn")), "one server type's list says nothing of another's");
        assert_eq!(of(None), of(Some("legacy_standard")));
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

    /// A proxy on this computer carries more than the apps on it only once its program is named: until then a default is
    /// blocked, and says why.
    #[test]
    fn a_proxy_as_the_default_needs_its_program() {
        let p = Fake::new(vec![a()]);
        let mut s = setup(vec![Route::new("1", loc("NL")), Route::new("s", Location::default())]);
        let proxy = Socks5Profile { name: "Tunnel".into(), port: 1080, ..Default::default() };
        s.routes[1].socks5 = Some(proxy.clone());
        s.apps = pairs(&[("mail", "s")]);
        let carried = |out: &Picked| matches!(&out.links["s"], Link::Socks5 { profile, .. } if profile.port == 1080);
        assert!(carried(&pick_from(&s, &p, &none(), &[])));
        s.default_route = "s".into();
        let out = pick_from(&s, &p, &none(), &[]);
        assert!(!out.links.contains_key("s"));
        assert!(matches!(&out.blocked["s"], Error::Unsupported(why) if why.starts_with("Name the program that runs")));
        s.routes[1].socks5 = Some(Socks5Profile { program: Some("/usr/bin/ssh".into()), ..proxy });
        assert!(carried(&pick_from(&s, &p, &none(), &[])));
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

    fn v2ray() -> Disguise {
        let vmess =
            Vmess { server: "203.0.113.1".into(), port: 443, uuid: "00000000-0000-0000-0000-000000000000".into() };
        Disguise { vmess, wg_port: 2049 }
    }

    fn hop() -> SsHop {
        SsHop { server: "198.51.100.7".into(), port: 8388, method: "aes-256-gcm".into(), password: "a-password".into() }
    }

    /// A tunnel to `s` that can also be reached by `ways`.
    fn by(s: &Server, ways: Ways) -> Link {
        let mut l = link(s);
        if let Link::Wg { ways: w, .. } = &mut l {
            *w = ways;
        }
        l
    }

    fn by_ss(s: &Server) -> Link {
        by(s, Ways { ss: Some(hop()), ..Ways::default() })
    }

    fn by_v2ray(s: &Server) -> Link {
        by(s, Ways { disguise: Some(v2ray()), ..Ways::default() })
    }

    /// `s` with the disguise `mode` on the fake provider's page.
    fn on(s: &Setup, mode: &str) -> Setup {
        Setup { opts: opts("fake", "disguise", mode), ..s.clone() }
    }

    fn peer(l: &Link) -> &WgPeer {
        let Link::Wg { peer, .. } = l else { panic!("not WireGuard") };
        peer
    }

    fn via(r: Route, first: &str) -> Route {
        Route { via: Some(first.into()), ..r }
    }

    /// Why route `id` is blocked.
    fn why(p: &Picked, id: &str) -> String {
        assert!(!p.links.contains_key(id), "{id} has a tunnel");
        p.blocked[id].to_string()
    }

    /// The same, for its Via: its provider isn't at fault.
    fn why_via(p: &Picked, id: &str) -> String {
        assert!(matches!(p.blocked[id], Error::Via(_)), "{:?}", p.blocked[id]);
        why(p, id)
    }

    /// Moving an app, a website or the default onto a route is seen, by name and by the default; a disguise makes it count
    /// for a provider that asks for one.
    #[test]
    fn moving_onto_a_route_is_seen() {
        let routes = vec![Route::new("a", loc("NL")), via(Route::new("v", loc("DE")), "a")];
        let s = Setup { apps: pairs(&[("x", "a")]), default_route: "a".into(), routes, ..Setup::default() };
        let to_v = Setup { apps: pairs(&[("x", "v")]), ..s.clone() };
        assert!(moved_onto(&s, &to_v, "v"));
        assert!(moved_onto(&s, &Setup { default_route: "v".into(), ..s.clone() }, "v"));
        assert!(moved_onto(&s, &Setup { apps: pairs(&[("x", "a"), ("y", "v")]), ..s.clone() }, "v"), "off the default");
        assert!(moved_onto(&s, &Setup { sites: pairs(&[("example.com", "v")]), ..s.clone() }, "v"));
        assert!(!moved_onto(&s, &s, "v"));
        assert!(!moved_onto(&to_v, &Setup { apps: pairs(&[("x", "v"), ("y", "a")]), ..s.clone() }, "v"));
        assert!(!moved_onto_disguised(&s, &to_v, "v"), "no disguise asked for");
        assert!(moved_onto_disguised(&s, &on(&to_v, "v2ray"), "v"));
        assert!(!moved_onto_disguised(&s, &on(&s, "v2ray"), "v"));
    }

    /// With a disguise on the page a tunnel goes through it, on the port behind it and without junk packets; the page's port
    /// and MTU don't apply.
    #[test]
    fn a_disguise_decides_the_port_and_leaves_out_junk() {
        let s = setup(vec![Route::new("1", loc("NL"))]);
        let page = |mode: &str| Setup {
            opts: IndexMap::from([(
                "fake".to_string(),
                pairs(&[("disguise", mode), ("junk", "on"), ("port", "443"), ("mtu", "1400")]),
            )]),
            ..s.clone()
        };
        let both = by(&a(), Ways { ss: Some(hop()), disguise: Some(v2ray()), ..Ways::default() });
        let at = |mode: &str| {
            peer(&ported(&page(mode), &IndexMap::from([("1".to_string(), both.clone())]), &none())["1"]).clone()
        };
        let p = at("shadowsocks");
        assert_eq!(("203.0.113.1:51820", 1280, 0), (p.endpoint.as_str(), p.mtu, p.junk));
        assert_eq!((Some(hop()), None), (p.ss, p.vmess));
        let p = at("v2ray");
        assert_eq!(("203.0.113.1:2049", 1280, 0), (p.endpoint.as_str(), p.mtu, p.junk));
        assert_eq!((None, Some(v2ray().vmess)), (p.ss, p.vmess));
        let p = at("off");
        assert_eq!(("203.0.113.1:443", 1400, 5), (p.endpoint.as_str(), p.mtu, p.junk));
        assert_eq!((None, None), (p.ss, p.vmess));
    }

    /// With a disguise on, no plain tunnel stands in, nor one in another disguise, new, kept or saved; a hop that can't be
    /// used refuses only its own route.
    #[test]
    fn a_disguised_route_never_runs_plain() {
        let r = Route::new("1", loc("NL"));
        let s = setup(vec![r.clone(), Route::new("2", loc("DE"))]);
        let answering = |f: fn(&Server) -> Link| Fake {
            connect: Some(Box::new(move |l| {
                Ok(match l.country_code.as_deref() {
                    Some("NL") => f(l.pinned.as_ref().unwrap_or(&a())),
                    _ => by(&b(), Ways { ss: Some(hop()), disguise: Some(v2ray()), ..Ways::default() }),
                })
            })),
            ..Fake::new(vec![a(), b()])
        };
        let bad_hop =
            |s: &Server| by(s, Ways { ss: Some(SsHop { method: "rc4-md5".into(), ..hop() }), ..Ways::default() });
        let bad_port = |s: &Server| {
            let mut l = by_ss(s);
            if let Link::Wg { peer, .. } = &mut l {
                peer.endpoint = format!("{}:x", s.ip);
            }
            l
        };
        let cases = [
            ("shadowsocks", link as fn(&Server) -> Link, "Shadowsocks"),
            ("shadowsocks", by_v2ray, "Shadowsocks"),
            ("shadowsocks", bad_hop, "Shadowsocks"),
            ("shadowsocks", bad_port, "Shadowsocks"),
            ("v2ray", link, "V2Ray"),
            ("v2ray", by_ss, "V2Ray"),
        ];
        for (mode, tunnel, said) in cases {
            let s = on(&s, mode);
            let out = pick_from(&s, &answering(tunnel), &none(), &[]);
            assert!(why(&out, "1").contains(&format!("a can't be reached through {said} right now")), "{mode}");
            assert!(out.links.contains_key("2"), "{mode}: the other route still runs");
            // Nor is it kept from before, or taken from the cache.
            let keep = IndexMap::from([("1".to_string(), tunnel(&a()))]);
            let offline =
                pick(&s, &keep, Some(&s), &acc(), &acc(), &none(), &IndexSet::new(), &none(), true, &none(), &|_| None);
            assert!(!offline.links.contains_key("1"), "{mode}");
            let down = Fake { online: false, ..Fake::new(vec![a()]) };
            let last = IndexMap::from([(cache_key(&r), tunnel(&a()))]);
            assert!(!pick_from(&s, &down, &last, &[]).links.contains_key("1"), "{mode}");
        }
        for (mode, tunnel) in [("shadowsocks", by_ss as fn(&Server) -> Link), ("v2ray", by_v2ray)] {
            assert_eq!("a", name(&pick_from(&on(&s, mode), &answering(tunnel), &none(), &[]), "1"));
        }
    }

    /// A pinned server comes without its hop while the provider's list can't be read: its last tunnel in the disguise
    /// stands in.
    #[test]
    fn a_pinned_disguised_route_takes_its_last_disguised_tunnel() {
        let r = Route::new("1", pinned("NL", &a()));
        for (mode, tunnel) in [("shadowsocks", by_ss as fn(&Server) -> Link), ("v2ray", by_v2ray)] {
            let s = on(&setup(vec![r.clone()]), mode);
            let last = IndexMap::from([(cache_key(&r), tunnel(&a()))]);
            let p = Fake::new(vec![a()]);
            assert_eq!(tunnel(&a()), pick_from(&s, &p, &last, &[]).links["1"], "{mode}");
            assert!(why(&pick_from(&s, &p, &none(), &[]), "1").contains("can't be reached through"), "{mode}");
            assert!(pick_from(&s, &Fake { trusted: false, ..Fake::new(vec![a()]) }, &last, &[]).links.is_empty());
        }
    }

    /// Which tunnels ran plain or straight though the saved setup asks for a disguise or a Via now, and what goes through
    /// them: a link that offers the disguise ran plain too when it was off.
    #[test]
    fn exposed_tunnels_are_told_from_the_others() {
        let set = |v: &[&str]| -> IndexSet<String> { v.iter().map(|s| s.to_string()).collect() };
        let own = Route { wg: Some(peer(&link(&b())).clone()), ..via(Route::new("own", Location::default()), "1") };
        let off = setup(vec![Route::new("1", loc("NL")), own]);
        let now = on(&off, "v2ray");
        let links = |l: Link| IndexMap::from([("1".to_string(), l), ("own".to_string(), link(&b()))]);
        assert_eq!(set(&["1", "own"]), exposed_routes(&now, Some(&off), &links(by_v2ray(&a()))));
        assert_eq!(set(&["1", "own"]), exposed_routes(&now, Some(&now), &links(link(&a()))));
        assert_eq!(set(&["1", "own"]), exposed_routes(&now, None, &links(by_v2ray(&a()))));
        assert_eq!(set(&["1", "own"]), exposed_routes(&now, Some(&on(&off, "shadowsocks")), &links(by_v2ray(&a()))));
        assert_eq!(set(&[]), exposed_routes(&now, Some(&now), &links(by_v2ray(&a()))));
        assert_eq!(set(&[]), exposed_routes(&off, Some(&now), &links(link(&a()))), "no longer asked for");
        assert_eq!(set(&[]), exposed_routes(&now, Some(&off), &none()), "no tunnel, none of them plain");
        // Nor straight to its server, or through another route, once a Via is chosen; without one again, any way will do.
        let to = |first: Option<&str>, native: bool| {
            let mut s = off.clone();
            (s.routes[1].via, s.routes[1].via_native) = (first.map(String::from), native);
            s
        };
        let through = to(Some("1"), false);
        let tunnels = links(link(&a()));
        for was in [to(None, false), to(Some("2"), false), to(Some("1"), true)] {
            assert_eq!(set(&["own"]), exposed_routes(&through, Some(&was), &tunnels));
        }
        assert_eq!(set(&[]), exposed_routes(&through, Some(&through), &tunnels));
        assert_eq!(set(&[]), exposed_routes(&to(None, false), Some(&through), &tunnels));
        assert!(tightens_disguise(Some(&off), &now));
        assert!(!tightens_disguise(None, &now) && !tightens_disguise(Some(&now), &now));
        assert!(!tightens_disguise(Some(&now), &off));
        let elsewhere = Setup { opts: opts("other", "disguise", "v2ray"), ..off.clone() };
        assert!(!tightens_disguise(Some(&off), &elsewhere), "no route of that provider in use");
    }

    /// A route waits for the one it goes through, and is never sent straight to its server without it; a Via that can't be
    /// used stops it before its provider is asked.
    #[test]
    fn a_via_waits_for_its_first_route() {
        let own = Route { wg: Some(peer(&link(&b())).clone()), ..Route::new("own", Location::default()) };
        let s = Setup {
            routes: vec![Route::new("1", loc("NL")), via(own, "1")],
            default_route: "own".into(),
            ..Setup::default()
        };
        let up = pick_from(&s, &Fake::new(vec![a()]), &none(), &[]);
        assert_eq!(vec!["1", "own"], up.links.keys().collect::<Vec<_>>());
        let down = pick_from(&s, &Fake { online: false, ..Fake::new(vec![a()]) }, &none(), &[]);
        assert!(why_via(&down, "own").contains("waits for"), "{down:?}");
        let gone = Setup { routes: s.routes[1..].to_vec(), ..s };
        assert!(why_via(&pick_from(&gone, &Fake::new(vec![a()]), &none(), &[]), "own").contains("no longer exists"));

        let p = Fake { contacts: true, connect: Some(Box::new(|_| panic!("asked"))), ..Fake::new(vec![]) };
        let s = Setup {
            routes: vec![
                Route { wg: Some(peer(&link(&b())).clone()), ..Route::new("1", loc("NL")) },
                via(Route::new("2", loc("DE")), "1"),
            ],
            default_route: "2".into(),
            ..Setup::default()
        };
        assert!(why_via(&pick_from(&s, &p, &none(), &[]), "2").contains("contacts its server directly"));
    }

    /// A tunnel through another route is smaller, an imported one too; and on the Automatic protocol it stays WireGuard.
    #[test]
    fn a_via_makes_room_and_stays_on_wire_guard() {
        let own = Route { wg: Some(peer(&link(&b())).clone()), ..Route::new("own", Location::default()) };
        let s = setup(vec![Route::new("1", loc("NL")), via(own, "1"), via(Route::new("2", loc("DE")), "1")]);
        let s = Setup { opts: opts("fake", "mtu", "1400"), ..s };
        let links = ["1", "own", "2"].map(|id| (id.to_string(), link(&a()))).into();
        let mtu: Vec<i32> = ported(&s, &links, &none()).values().map(|l| peer(l).mtu).collect();
        assert_eq!(vec![1400, 1280, 1320], mtu);
        let auto = Route::new("2", Location { protocol: Some(AUTO_PROTOCOL.into()), ..loc("DE") });
        let p = Fake::new(vec![a()]);
        let falls = |r: &Route| falls_back(r, &acc(), &|_| Some(&p as &dyn Provider));
        assert!(falls(&auto) && !falls(&via(auto, "1")));
    }

    /// A disguise on the provider's page of either route refuses the Via: never sent without the one or the other.
    #[test]
    fn a_disguise_on_either_side_refuses_the_via() {
        let answering = |id: &'static str, s: fn() -> Server| Fake {
            id,
            connect: Some(Box::new(move |_| Ok(by_ss(&s())))),
            ..Fake::new(vec![s()])
        };
        let (one, two) = (answering("one", a), answering("two", b));
        let at = |p: &str, code: &str| Location { provider: p.into(), ..loc(code) };
        let routes = vec![via(Route::new("exit", at("one", "NL")), "entry"), Route::new("entry", at("two", "DE"))];
        let s = Setup { routes, default_route: "exit".into(), ..Setup::default() };
        let run = |s: &Setup| {
            let accounts = pairs(&[("one", "acc"), ("two", "acc")]);
            pick(s, &none(), None, &none(), &accounts, &none(), &IndexSet::new(), &none(), false, &none(), &|id| {
                Some(if id == "one" { &one as &dyn Provider } else { &two })
            })
        };
        assert!(run(&s).blocked.is_empty());
        for p in ["one", "two"] {
            let r = run(&Setup { opts: opts(p, "disguise", "shadowsocks"), ..s.clone() });
            assert!(why_via(&r, "exit").contains("Disguise doesn't work with Via yet"), "{p}");
            assert!(r.links.contains_key("entry"), "{p}");
        }
    }

    /// The provider's own multi-hop: one tunnel to the exit's forwarding port at the first server, moved by no setting,
    /// kept only while nothing about it changes and never remembered. What it needs and doesn't have blocks it, never
    /// sends it straight.
    #[test]
    fn a_multi_hop_goes_to_the_first_server() {
        let se = || Server { country: "SE".into(), public_key: "its own".into(), ..b() };
        let forwards = |s: &Server| by(s, Ways { hop_port: Some(4000), ..Ways::default() });
        let p = Fake {
            hops: true,
            connect: Some(Box::new(move |l| {
                Ok(if l.country_code.as_deref() == Some("SE") { forwards(&se()) } else { link(&a()) })
            })),
            ..Fake::new(vec![a(), b()])
        };
        let hop = Route { via_native: true, ..via(Route::new("se", loc("SE")), "nl") };
        let s = Setup {
            routes: vec![Route::new("nl", loc("NL")), hop.clone()],
            default_route: "se".into(),
            ..Setup::default()
        };
        let r = pick_from(&s, &p, &none(), &[]);
        assert_eq!(vec!["se"], r.links.keys().collect::<Vec<_>>(), "the first one has no tunnel of its own");
        let l = &r.links["se"];
        assert_eq!(("203.0.113.1:4000", Some("203.0.113.1")), (peer(l).endpoint.as_str(), l.hop_entry()));
        assert_eq!((se().public_key, se().name), (peer(l).public_key.clone(), l.server().name.clone()));
        assert_eq!(None, r.remember[&cache_key(&hop)].hop_entry(), "saved as the straight one");
        let set = Setup {
            opts: IndexMap::from([("fake".to_string(), pairs(&[("port", "443"), ("mtu", "1400"), ("junk", "on")]))]),
            ..s.clone()
        };
        let installed = peer(&ported(&set, &r.links, &none())["se"]).clone();
        assert_eq!(("203.0.113.1:4000", 1400, 5), (installed.endpoint.as_str(), installed.mtu, installed.junk));

        // Kept as it runs while nothing about it changed, also when its first route has no tunnel of its own.
        let next = |now: &Setup, keep: &IndexMap<String, Link>, refused: &IndexMap<String, Error>| {
            pick(now, keep, Some(&s), &acc(), &acc(), &none(), &IndexSet::new(), refused, true, &none(), &|_| {
                Some(&p as &dyn Provider)
            })
        };
        let elsewhere = Setup { favorites: vec![loc("SE")], ..s.clone() };
        let runs = next(&elsewhere, &r.links, &none());
        assert_eq!((&r.links, true), (&runs.links, runs.remember.is_empty()));
        // Another first server, two tunnels instead, or no Via: never the old path. Offline, it waits.
        let with = |nl: Location, se: Route| Setup { routes: vec![Route::new("nl", nl), se], ..s.clone() };
        for (changed, first) in [
            (with(loc("US"), hop.clone()), false),
            (with(loc("NL"), Route { via_native: false, ..hop.clone() }), false),
            (with(loc("NL"), Route { via_native: false, via: None, ..hop.clone() }), true),
        ] {
            let got = next(&changed, &r.links, &none()).blocked;
            assert!(waiting(&got["se"]) || !first && got.contains_key("nl"), "{got:?}");
        }
        // Its first route's own tunnel is on another server: through that one.
        let used = Setup { apps: pairs(&[("x", "nl")]), ..s.clone() };
        let other = Server { ip: "203.0.113.77".into(), ..a() };
        let both = IndexMap::from([("nl".to_string(), link(&other)), ("se".to_string(), r.links["se"].clone())]);
        let moved = next(&used, &both, &none());
        let l = &moved.links["se"];
        assert_eq!(("203.0.113.77:4000", Some("203.0.113.77")), (peer(l).endpoint.as_str(), l.hop_entry()));
        assert!(!moved.remember.contains_key(&cache_key(&hop)));

        // Offline, a new one waits rather than go straight.
        let offline = |s: &Setup, keep: &IndexMap<String, Link>, refused: &IndexMap<String, Error>| {
            pick(s, keep, Some(s), &acc(), &acc(), &none(), &IndexSet::new(), refused, true, &none(), &|_| {
                Some(&p as &dyn Provider)
            })
        };
        let straight = IndexMap::from([("se".to_string(), forwards(&se())), ("nl".to_string(), link(&a()))]);
        assert!(waiting(&offline(&s, &straight, &none()).blocked["se"]), "its first server isn't known");
        assert_eq!(Some("203.0.113.1"), offline(&used, &straight, &none()).links["se"].hop_entry());

        // The first server no longer offered: also when the saved pin would stand in.
        let gone = IndexMap::from([("nl".to_string(), Error::NoLongerOffered("nl #1".into()))]);
        let r = offline(&s, &straight, &gone);
        assert!(matches!(&r.blocked["se"], Error::EntryGone { server, .. } if server == "nl #1"));
        assert!(why(&r, "se").contains("on a server that's no longer offered"));

        let refused = |f: Connect| {
            why_via(
                &pick_from(&s, &Fake { hops: true, connect: Some(f), ..Fake::new(vec![a(), b()]) }, &none(), &[]),
                "se",
            )
        };
        assert!(refused(Box::new(|_| Ok(link(&a())))).contains("doesn't say how to reach it by multi-hop"));
        assert!(refused(Box::new(move |_| Ok(forwards(&a())))).contains("are on the same server"));
        let same_country = refused(Box::new(move |l| {
            let nl = |s: Server| Server { country: "NL".into(), ..s };
            Ok(if l.country_code.as_deref() == Some("SE") { forwards(&nl(b())) } else { link(&nl(a())) })
        }));
        assert!(same_country.contains("must be in two different countries"), "{same_country}");
        assert!(
            why_via(&pick_from(&s, &Fake::new(vec![a()]), &none(), &[]), "se")
                .contains("two routes of the same provider"),
            "a provider without multi-hop"
        );
    }

    /// A multi-hop that runs stops too once another route's own use of its first server finds that gone; also when
    /// another multi-hop does, whichever comes first.
    #[test]
    fn a_shared_first_server_has_one_status_per_pass() {
        let exit = |code: &str, ip: &str| Server {
            country: code.into(),
            host: format!("{code}.example"),
            ip: ip.into(),
            public_key: code.into(),
            ..a()
        };
        let (one, two) = (exit("SE", "203.0.113.9"), exit("DE", "203.0.113.10"));
        let p = Fake {
            hops: true,
            connect: Some(Box::new(|l| match l.pinned.as_ref().unwrap() {
                s if *s == a() => Err(Error::NoLongerOffered("nl #1".into())),
                s => Ok(by(s, Ways { hop_port: Some(2050), ..Ways::default() })),
            })),
            ..Fake::new(vec![])
        };
        let hop = |id: &str, s: &Server| Route { via_native: true, ..via(Route::new(id, pinned(&s.country, s)), "in") };
        let (entry, x, y) = (Route::new("in", pinned("NL", &a())), hop("x", &one), hop("y", &two));
        let mut running = by(&one, Ways { hop_port: Some(2049), hop_entry: Some(a().ip), ..Ways::default() });
        if let Link::Wg { peer, .. } = &mut running {
            peer.endpoint = format!("{}:2049", a().ip);
        }
        let keep = IndexMap::from([("x".to_string(), running.clone())]);
        let next = |ran: &Setup, used: Option<&str>| {
            let now =
                Setup { apps: used.map(|id| ("app".to_string(), id.to_string())).into_iter().collect(), ..ran.clone() };
            pick(&now, &keep, Some(ran), &acc(), &acc(), &none(), &IndexSet::new(), &none(), false, &none(), &|_| {
                Some(&p as &dyn Provider)
            })
        };
        for routes in [[&entry, &x, &y], [&entry, &y, &x], [&y, &x, &entry]] {
            let routes = routes.map(Route::clone).to_vec();
            let ran = Setup { routes, default_route: "x".into(), ..Setup::default() };
            assert_eq!(keep, next(&ran, None).links, "nothing asks for its first server: it runs on");
            for (used, first) in [("in", 1), ("y", 0)] {
                let r = next(&ran, Some(used));
                assert!(r.links.is_empty(), "{used}: {:?}", r.links);
                let of = |f: fn(&Error) -> bool| r.blocked.values().filter(|e| f(e)).count();
                assert_eq!(first, of(|e| matches!(e, Error::NoLongerOffered(_))));
                assert_eq!(2 - first, of(|e| matches!(e, Error::EntryGone { server, .. } if server == "nl #1")));
            }
        }
    }

    /// A tunnel through `ss`, with `candidates` to try after it.
    fn trying(s: &Server, ss: &SsHop, candidates: &[&SsHop]) -> Link {
        let ss_candidates = candidates.iter().map(|h| (*h).clone()).collect();
        by(s, Ways { ss: Some(ss.clone()), ss_candidates, ..Ways::default() })
    }

    fn ways(l: &Link) -> &Ways {
        match l {
            Link::Wg { ways, .. } => ways,
            _ => panic!("not WireGuard"),
        }
    }

    #[test]
    fn pinned_mullvad_retry_rejects_exhausted_or_changed_groups() {
        let (first, next) = (hop(), SsHop { port: 51910, ..hop() });
        let invalid = SsHop { server: "127.0.0.1".into(), ..hop() };
        let s = on(&setup(vec![Route::new("pin", pinned("AL", &a())), Route::new("other", loc("AL"))]), "shadowsocks");
        let ids = strs(&["pin", "other"]);
        let old = by_ss(&a());
        let links = |pin: &Link, other: &Link| -> IndexMap<String, Link> {
            [("pin", pin), ("other", other)].map(|(id, l)| (id.to_string(), l.clone())).into()
        };
        let running = links(&trying(&a(), &first, &[&first, &invalid, &next]), &old);
        let retry = |s: &Setup, links: &IndexMap<String, Link>, tried: &[&SsHop]| {
            retry_pinned(s, links, &ids, &tried.iter().map(|h| (*h).clone()).collect())
        };
        let new = retry(&s, &running, &[]);
        assert_eq!([Some(&next); 2], ["pin", "other"].map(|id| ways(&new[id]).ss.as_ref()));
        assert!(ways(&new["other"]).ss_candidates.is_empty() && new.values().all(|l| ways(l).ss_unproven));
        assert!(retry(&s, &new, &[&first, &next]).is_empty());
        // A saved tunnel has its working hop, but none to try after it.
        assert!(retry(&s, &links(&old, &old), &[]).is_empty());
        assert!(retry(&Setup { opts: none(), ..s.clone() }, &running, &[]).is_empty());
        let mut unpinned = s.clone();
        unpinned.routes[0].loc.pinned = None;
        assert!(retry(&unpinned, &running, &[]).is_empty(), "it can move to another server");
        let mut own = s.clone();
        own.routes[1].wg = Some(peer(&old).clone());
        assert!(retry(&own, &running, &[]).is_empty(), "not all of them the provider's");
        assert!(retry(&s, &links(&running["pin"], &link(&a())), &[]).is_empty(), "nor all in the disguise");
        assert!(retry_pinned(&s, &running, &strs(&["pin", "gone"]), &HashSet::new()).is_empty());
    }

    /// A route pinned to a server another one runs on joins the hop that works there. It is saved with it once a check has
    /// answered through it.
    #[test]
    fn a_new_mullvad_pin_joins_the_working_retry_without_caching_an_unproven_hop() {
        let (first, alternate) = (hop(), SsHop { port: 51910, ..hop() });
        let routes = vec![Route::new("original", pinned("AL", &a())), Route::new("added", pinned("AL", &a()))];
        let (before, after) = (on(&setup(routes[..1].to_vec()), "shadowsocks"), on(&setup(routes), "shadowsocks"));
        let fresh = trying(&a(), &first, &[&first, &alternate]);
        let answer = fresh.clone();
        let p = Fake { connect: Some(Box::new(move |_| Ok(answer.clone()))), ..Fake::new(vec![]) };
        let join = |unproven: bool, hop: &SsHop| {
            let mut running = trying(&a(), hop, &[&first, &alternate]);
            if let Link::Wg { ways, .. } = &mut running {
                ways.ss_unproven = unproven;
            }
            let keep = IndexMap::from([("original".to_string(), running)]);
            let (avoid, steps) = (IndexSet::new(), Steps::new());
            let out =
                pick(&after, &keep, Some(&before), &acc(), &acc(), &none(), &avoid, &none(), false, &steps, &|_| {
                    Some(&p as &dyn Provider)
                });
            let hops = out.links.values().map(|l| ways(l).ss.clone().unwrap()).collect::<Vec<_>>();
            assert_eq!(2, hops.len() + out.blocked.len());
            (hops, out.remember)
        };
        let (hops, saved) = join(true, &alternate);
        assert!(hops == [alternate.clone(), alternate.clone()] && saved.is_empty());
        let (hops, saved) = join(false, &alternate);
        assert_eq!(vec![alternate.clone(); 2], hops);
        assert_eq!(Some(&alternate), ways(&saved[&cache_key(&after.routes[1])]).ss.as_ref());
        // One the server's newest list no longer has isn't taken over: the new route waits rather than run a second tunnel
        // as the same device.
        let gone = SsHop { port: 1, ..hop() };
        assert_eq!(vec![gone.clone()], join(false, &gone).0);
    }

    /// The other ways to a server are saved with its tunnel, and a tunnel without any is saved as before.
    #[test]
    fn the_ways_to_a_server_are_saved() {
        let all = Ways {
            disguise: Some(v2ray()),
            ss: Some(hop()),
            hop_port: Some(4000),
            hop_entry: Some("203.0.113.9".into()),
            ..Ways::default()
        };
        let l = by(&a(), all.clone());
        assert_eq!(l, serde_json::from_str(&serde_json::to_string(&l).unwrap()).unwrap());
        // But not the hops still to try, which only a fresh list gives, nor whether this one is proven.
        let trying =
            serde_json::to_string(&by(&a(), Ways { ss_candidates: vec![hop()], ss_unproven: true, ..all })).unwrap();
        assert_eq!(serde_json::to_string(&l).unwrap(), trying);
        let one = serde_json::to_string(&by_ss(&a())).unwrap();
        assert!(one.contains(r#""ways":{"ss":{"#) && !one.contains("disguise") && !one.contains("hop"), "{one}");
    }
}
