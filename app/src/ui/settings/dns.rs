//! Protection: unbraid's filter, where it applies, and the user's own servers.

use super::local_names::local_names_row;
use super::*;
use crate::compiler::{NB_TAG, NbNets, TS_TAG, filter_via, nb_home, within};
use crate::dns_rules::Rules;
use crate::model::{DIRECT, Dns, by_name, filters};
use crate::providers::PROTECT;
use indexmap::IndexSet;

pub(super) fn dns_page(i: &Inputs) -> (Vec<Group>, Vec<Dialog>) {
    let s = i.setup;
    let f = &s.prefs.filter;
    let dns = f.servers();
    // Each filter once, alphabetical, with what it blocks in its own words; none is suggested.
    let mut rows = vec![
        row("None", "Each provider's own blocking, set on its page. Direct apps use the computer's DNS")
            .act(Act::Filter, "")
            .choice(f.id.is_none()),
    ];
    rows.extend(filters().into_iter().map(|d| {
        let on = f.id.as_deref() == Some(&d.id);
        if d.id == "nextdns" {
            let profile = if on { if f.value.trim().is_empty() { "not set" } else { &f.value } } else { "needed" };
            row(&d.name, format!("{} · profile {profile}", d.blocks)).act(Act::Dialog, "filter:nextdns").choice(on)
        } else {
            row(&d.name, &d.blocks).act(Act::Filter, &d.id).choice(on)
        }
    }));
    let own = f.id.as_deref() == Some(OWN);
    let own_sub = if own {
        own_servers_sub(s, i.vpn.ts_suffix.as_deref(), &i.vpn.nb.as_ref().map(|n| n.networks()).unwrap_or_default())
    } else {
        "https://… (DNS over HTTPS) or tls://… (DNS over TLS)".into()
    };
    rows.push(row("Your own servers", own_sub).act(Act::Dialog, "filter:own").choice(own));
    let mut groups = vec![group("unbraid's filter", rows)];
    if !dns.is_empty() {
        let blocking: Vec<String> = signed_in(i)
            .into_iter()
            .filter_map(|pr| {
                pr.protection().filter(|_| s.opt(pr.id(), PROTECT).as_deref() == Some("on")).map(|p| p.label)
            })
            .collect();
        let routes_sub = if f.routes {
            format!(
                "Replaces each provider's own blocking{}",
                if blocking.is_empty() { String::new() } else { format!(" ({})", blocking.join(", ")) }
            )
        } else {
            "Off · each route uses its provider's own DNS and blocking".into()
        };
        groups.push(Group {
            caption: filter_summary(s).unwrap_or_default(),
            ..group(
                "Where it applies",
                vec![
                    row("VPN routes", routes_sub).act(Act::FilterRoutes, "").switch(f.routes),
                    row(format!("Direct traffic through {APP}"), "Apps that follow a Direct default route")
                        .act(Act::FilterDirect, "")
                        .switch(f.direct),
                ],
            )
        });
        let notes = [
            f.routes.then_some("On VPN routes the filter is asked inside each route's own tunnel."),
            f.direct_apps
                .then_some("Apps that pass through can see a VPN is on, which some banking and streaming apps refuse."),
            Some("Each Direct app can be set on its own in Apps."),
        ];
        groups.push(Group {
            caption: notes.into_iter().flatten().collect::<Vec<_>>().join(" "),
            ..group(
                "Apps set to Direct",
                vec![
                    row(format!("Outside {APP}"), "They never touch the VPN and use the computer's DNS")
                        .act(Act::Outside, "")
                        .choice(!f.direct_apps),
                    row(format!("Through {APP}"), "Traffic still goes straight out; lookups use this filter")
                        .act(Act::Through, "")
                        .choice(f.direct_apps),
                ],
            )
        });
    }
    groups.push(Group {
        caption: "Names that only your home network can answer, like printer.lan.".into(),
        ..group("", vec![local_names_row(i)])
    });
    let filter_prompt = |id: &str, title: &str, text: &str, label: &str, placeholder: &str| Dialog {
        inputs: vec![input(
            label,
            placeholder,
            if f.id.as_deref() == Some(id) { f.value.clone() } else { String::new() },
        )],
        ..prompt(format!("filter:{id}"), title, text, row("Save", "").act(Act::SaveFilter, id))
    };
    let dialogs = vec![
        filter_prompt(
            "nextdns",
            "NextDNS profile",
            "The ID of your profile, as on my.nextdns.io (6 characters).",
            "Profile ID",
            "abc123",
        ),
        filter_prompt(
            OWN,
            "Your own servers",
            "Up to three, separated by commas and asked in that order: when one doesn't answer, the next one does. Each is a DNS over HTTPS address (https://dns.example.com/dns-query), DNS over TLS (tls://dns.example.com), or a plain IPv4 address, which isn't encrypted. A server on your tailnet, NetBird network or home tunnel is asked through it.",
            "Servers",
            "https://dns.example.com/dns-query, 192.0.2.53",
        ),
    ];
    (groups, dialogs)
}

/// Each of the user's own servers with how it is asked: through the tunnel to where it lives (or what that still needs),
/// that a DNS rule for its name can't run, so nothing looks it up, else that it isn't encrypted; "" for one that is.
fn own_server_notes(s: &Setup, reported: Option<&str>, nets: &NbNets) -> Vec<(String, &'static str)> {
    let with = |on: fn(&mut Home)| {
        let mut s = s.clone();
        on(&mut s.home);
        s
    };
    let (tailnet, netbird) = (with(|h| h.tailscale = true), with(|h| h.netbird = true));
    let home = nb_home(s, nets);
    // Kept on NetBird though it no longer reaches it: never asked in the clear instead.
    let gone = |d: &Dns| s.home.nb_filter.contains(&d.ip) && !home.all().iter().any(|n| within(&d.ip, n));
    let rules = Rules::new(s, reported, &IndexSet::new());
    let refused = |d: &Dns| by_name(d) && rules.answer(&d.ip).is_some_and(|r| !r.placed);
    let note = |d: &Dns| match filter_via(s, d, reported, nets) {
        Some(TS_TAG) => "through Tailscale",
        Some(NB_TAG) if gone(d) => {
            "through NetBird only · the route is gone, so choose another server or turn off Reach your NetBird network"
        }
        Some(NB_TAG) => "through NetBird",
        Some(_) => "through your home tunnel",
        None if filter_via(&netbird, d, reported, nets) == Some(NB_TAG) => {
            "needs Reach your NetBird network on, under NetBird"
        }
        None if filter_via(&tailnet, d, reported, nets).is_some() => "needs Reach your tailnet on, under Tailscale",
        None if refused(d) => "never asked: the rule for its name under Local names can't run",
        None if d.tls.is_none() && d.path.is_none() => "not encrypted",
        None => "",
    };
    s.prefs.filter.servers().iter().map(|d| (d.name.clone(), note(d))).collect()
}

/// The own servers' line: as typed, with one note for all of them, or each with its own.
fn own_servers_sub(s: &Setup, reported: Option<&str>, nets: &NbNets) -> String {
    let typed = &s.prefs.filter.value;
    let notes = own_server_notes(s, reported, nets);
    let Some((_, first)) = notes.first() else { return format!("{typed} · not encrypted") };
    if notes.iter().all(|(_, n)| n == first) {
        return if first.is_empty() { typed.clone() } else { format!("{typed} · {first}") };
    }
    if notes.iter().all(|(_, n)| n.is_empty() || *n == "not encrypted") {
        return format!("{typed} · not all encrypted");
    }
    let each = notes.iter().map(|(d, n)| if n.is_empty() { d.clone() } else { format!("{d} ({n})") });
    each.collect::<Vec<_>>().join(", ")
}

/// Where the filter applies: its name, then each place that really uses it, or "not applied"; none without a filter.
pub fn filter_summary(s: &Setup) -> Option<String> {
    let f = &s.prefs.filter;
    let servers = f.servers();
    let name = if f.id.as_deref() == Some(OWN) { "Your own servers" } else { &servers.first()?.name };
    let direct = f.direct && s.default_route == DIRECT || s.apps.iter().any(|(app, r)| r == DIRECT && f.through(app));
    let places: Vec<&str> =
        [(f.routes, "VPN routes"), (direct, "Direct")].iter().filter(|p| p.0).map(|p| p.1).collect();
    (!servers.is_empty())
        .then(|| format!("{name} · {}", if places.is_empty() { "not applied".into() } else { places.join(" · ") }))
}

/// Changes unbraid's filter with `f`: which one, where it applies.
fn with_filter(s: &Setup, f: impl FnOnce(&mut Filter)) -> Setup {
    let mut s = s.clone();
    f(&mut s.prefs.filter);
    s
}

/// The filter is `id` (none: each provider's own blocking). The first one chosen is also switched on for VPN routes, so it
/// works at once.
pub fn set_filter(s: &Setup, id: Option<&str>) -> Setup {
    with_filter(s, |f| {
        f.routes |= f.id.is_none() && id.is_some();
        f.id = id.map(str::to_string);
    })
}

/// NextDNS with its profile, or the user's own servers (`id` [`OWN`]), as typed.
pub fn save_filter(s: &Setup, id: &str, value: &str) -> Setup {
    with_filter(&set_filter(s, Some(id)), |f| f.value = value.trim().into())
}

pub fn set_filter_routes(s: &Setup, on: bool) -> Setup {
    with_filter(s, |f| f.routes = on)
}

pub fn set_filter_direct(s: &Setup, on: bool) -> Setup {
    with_filter(s, |f| f.direct = on)
}

/// Apps set to Direct pass through unbraid for the filter (`on`), or stay outside it.
pub fn set_filter_direct_apps(s: &Setup, on: bool) -> Setup {
    with_filter(s, |f| f.direct_apps = on)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{DnsRule, Location, WgPeer};
    use crate::ui::settings::tests::World;

    /// unbraid's filter on VPN routes turns each provider's blocking switch off, greyed, keeping its choice.
    #[test]
    fn filter_replaces_provider_blocking() {
        let mut w = World::new().at(&["providers", "provider:nord"]);
        w.setup = save_filter(&set_filter_routes(&w.setup, true), "quad9", "");
        w.setup = set_filter(&w.setup, Some("quad9"));
        let row = &w.view().groups[1].rows[0];
        assert_eq!(
            (Act::None, false, "Off while unbraid's filter is on for VPN routes"),
            (row.act, row.checked, row.sub.as_str())
        );
        let dns = w.at(&["dns"]).view();
        assert_eq!(
            ["unbraid's filter", "Where it applies", "Apps set to Direct", ""],
            dns.groups.iter().map(|g| g.label.as_str()).collect::<Vec<_>>()[..]
        );
        assert!(dns.groups[0].rows.iter().any(|r| r.title == "Quad9" && r.checked));
        assert_eq!(
            "On VPN routes the filter is asked inside each route's own tunnel. Each Direct app can be set on its own in Apps.",
            dns.groups[2].caption
        );
    }

    /// The user's own servers as typed, with how each is reached at home, or what that still needs, or a word when their
    /// lookups can be read on the way.
    #[test]
    fn own_servers_row() {
        let line = |home: Home, value: &str| {
            let mut w = World::new().at(&["dns"]);
            w.setup.home = home;
            w.setup = save_filter(&w.setup, OWN, value);
            let rows = w.view().groups.remove(0).rows;
            rows.into_iter().find(|r| r.title == "Your own servers" && r.checked).unwrap().sub
        };
        let sub = |value: &str| line(Home::default(), value);
        assert_eq!("nonsense · not encrypted", sub("nonsense"));
        let ts = Home { tailscale: true, ..Home::default() };
        assert_eq!("100.101.1.2 · through Tailscale", line(ts.clone(), "100.101.1.2"));
        assert_eq!("tls://box.tail1234.ts.net · through Tailscale", line(ts.clone(), "tls://box.tail1234.ts.net"));
        assert_eq!("100.101.1.2 · needs Reach your tailnet on, under Tailscale", sub("100.101.1.2"));
        assert_eq!("1.1.1.1 · not encrypted", line(ts.clone(), "1.1.1.1"));
        let nets = || vec!["192.168.1.0/24".to_string()];
        let both = Home { wg: Some(WgPeer::new("Home", "k", nets(), "k", "203.0.113.7:51820", nets())), ..ts };
        assert_eq!("192.168.1.53 · through your home tunnel", line(both.clone(), "192.168.1.53"));
        // In a network that a route carries, it isn't asked at home.
        let mut w = World::new().at(&["dns"]);
        w.setup.home = both.clone();
        w.setup = save_filter(&w.setup, OWN, "192.168.1.53");
        let id = w.setup.default_route.clone();
        w.setup.routes.iter_mut().find(|r| r.id == id).unwrap().destinations = nets();
        assert_eq!("192.168.1.53 · not encrypted", own_servers_sub(&w.setup, None, &NbNets::default()));
        // By a name that a DNS rule answers, it goes where the rule does.
        for (via, server, on, note) in [
            ("wg", "192.168.1.1", true, "through your home tunnel"),
            ("ts", "100.64.0.1", true, "through Tailscale"),
            ("ts", "100.64.0.1", false, "needs Reach your tailnet on, under Tailscale"),
        ] {
            let mut w = World::new().at(&["dns"]);
            w.setup.home = Home { tailscale: on, ..both.clone() };
            w.setup.prefs.dns_rules =
                vec![DnsRule { names: "corp.example".into(), server: server.into(), via: via.into() }];
            w.setup = save_filter(&w.setup, OWN, "tls://dns.corp.example");
            assert_eq!(format!("tls://dns.corp.example · {note}"), own_servers_sub(&w.setup, None, &NbNets::default()));
        }
        // The rule for its name has no tunnel, and no switch gives it one.
        let mut w = World::new().at(&["dns"]);
        w.setup.home = Home { wg: None, ..both.clone() };
        let rule = DnsRule { names: "corp.example".into(), server: "192.168.1.1".into(), via: "wg".into() };
        w.setup.prefs.dns_rules = vec![rule];
        w.setup = save_filter(&w.setup, OWN, "tls://dns.corp.example, tls://dns.example.com");
        assert_eq!(
            "tls://dns.corp.example (never asked: the rule for its name under Local names can't run), \
             tls://dns.example.com",
            own_servers_sub(&w.setup, None, &NbNets::default())
        );
        // In NetBird's network: its switch is what it needs, with or without an exit route.
        let nb = |on: bool, exit: bool, value: &str, keeps: &[&str], routed: &[&str]| {
            let mut w = World::new().at(&["dns"]);
            w.setup.home = Home {
                netbird: on,
                nb_management_url: Some("https://nb.example.org".into()),
                nb_private_key: Some("k".into()),
                nb_filter: keeps.iter().map(|k| k.to_string()).collect(),
                ..Home::default()
            };
            if exit {
                w.setup.routes = vec![Route { nb_exit: Some("exit".into()), ..Route::new("nbx", Location::default()) }];
                w.setup.default_route = "nbx".into();
            }
            let nets =
                NbNets { own: Some("100.101.0.0/16".into()), routed: routed.iter().map(|n| n.to_string()).collect() };
            own_servers_sub(&save_filter(&w.setup, OWN, value), None, &nets)
        };
        let ip = "100.101.0.53";
        assert_eq!(format!("{ip} · through NetBird"), nb(true, true, ip, &[], &[]));
        for exit in [true, false] {
            let needs = format!("{ip} · needs Reach your NetBird network on, under NetBird");
            assert_eq!(needs, nb(false, exit, ip, &[], &[]));
        }
        let ip = "192.168.1.53";
        assert_eq!(format!("{ip} · through NetBird"), nb(true, false, ip, &[ip], &["192.168.1.0/24"]));
        let gone =
            "through NetBird only · the route is gone, so choose another server or turn off Reach your NetBird network";
        assert_eq!(format!("{ip} · {gone}"), nb(true, false, ip, &[ip], &[]));
        assert_eq!(format!("{ip} · not encrypted"), nb(true, false, ip, &[], &[]));
        // Several, each on its own.
        assert_eq!(
            "192.168.1.53 (through your home tunnel), 100.101.1.2 (through Tailscale), tls://dns.example.com",
            line(both.clone(), "192.168.1.53, 100.101.1.2 tls://dns.example.com")
        );
        assert_eq!(
            "192.168.1.53 (through your home tunnel), 1.1.1.1 (not encrypted)",
            line(both, "192.168.1.53, 1.1.1.1")
        );
        assert_eq!("9.9.9.9, 1.1.1.1 · not encrypted", sub("9.9.9.9, 1.1.1.1"));
        assert_eq!("tls://dns.example.com, 1.1.1.1 · not all encrypted", sub("tls://dns.example.com, 1.1.1.1"));
        assert_eq!("tls://dns.example.com", sub("tls://dns.example.com"));
    }

    /// The first filter works at once on VPN routes; a later choice keeps the switch, and so does none.
    #[test]
    fn the_first_filter_is_switched_on_for_vpn_routes() {
        let s = Setup::default();
        for first in [set_filter(&s, Some("quad9")), save_filter(&s, OWN, "9.9.9.9")] {
            assert!(first.prefs.filter.routes);
            let off = set_filter_routes(&first, false);
            assert!(!set_filter(&off, Some("adguard")).prefs.filter.routes);
        }
        assert!(!set_filter(&s, None).prefs.filter.routes);
    }

    /// Where the filter really applies, not only what is switched on; nowhere says so.
    #[test]
    fn the_filter_says_where_it_applies() {
        let said = |id: &str, default: &str, app: &str, change: fn(&mut Filter)| {
            let mut s = Setup { default_route: default.into(), ..Setup::default() };
            s.apps.insert("mail".into(), app.into());
            s.prefs.filter = Filter { id: Some(id.into()), value: "9.9.9.9".into(), ..Filter::default() };
            change(&mut s.prefs.filter);
            filter_summary(&s).unwrap()
        };
        assert_eq!("Quad9 · not applied", said("quad9", "nl", "nl", |_| {}));
        assert_eq!("Quad9 · not applied", said("quad9", "nl", "nl", |f| (f.direct, f.direct_apps) = (true, true)));
        assert_eq!("Quad9 · Direct", said("quad9", DIRECT, "nl", |f| f.direct = true));
        assert_eq!("Quad9 · Direct", said("quad9", "nl", DIRECT, |f| f.direct_apps = true));
        assert_eq!("Quad9 · VPN routes · Direct", said("quad9", DIRECT, "nl", |f| (f.routes, f.direct) = (true, true)));
        assert_eq!("Your own servers · VPN routes", said(OWN, "nl", "nl", |f| f.routes = true));
        assert_eq!(None, filter_summary(&Setup::default()));
    }
}
