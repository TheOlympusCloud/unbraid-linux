//! Protection: unbraid's filter, where it applies, and the user's own servers.

use super::*;
use crate::model::filters;
use crate::providers::PROTECT;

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
        let plain = dns.iter().filter(|d| d.tls.is_none() && d.path.is_none()).count();
        let note = match plain {
            n if n == dns.len() => " · not encrypted",
            0 => "",
            _ => " · not all encrypted",
        };
        format!("{}{note}", f.value)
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
        groups.push(group(
            "Where it applies",
            vec![
                row("VPN routes", routes_sub).act(Act::FilterRoutes, "").switch(f.routes),
                row(format!("Direct traffic through {APP}"), "Apps that follow a Direct default route")
                    .act(Act::FilterDirect, "")
                    .switch(f.direct),
            ],
        ));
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
            "Up to three, separated by commas and asked in that order: when one doesn't answer, the next one does. Each is a DNS over HTTPS address (https://dns.example.com/dns-query), DNS over TLS (tls://dns.example.com), or a plain IPv4 address, which isn't encrypted.",
            "Servers",
            "https://dns.example.com/dns-query, 192.0.2.53",
        ),
    ];
    (groups, dialogs)
}

/// Changes unbraid's filter with `f`: which one, where it applies.
fn with_filter(s: &Setup, f: impl FnOnce(&mut Filter)) -> Setup {
    let mut s = s.clone();
    f(&mut s.prefs.filter);
    s
}

/// The filter is `id` (none: each provider's own blocking).
pub fn set_filter(s: &Setup, id: Option<&str>) -> Setup {
    with_filter(s, |f| f.id = id.map(str::to_string))
}

/// NextDNS with its profile, or the user's own servers (`id` [`OWN`]), as typed.
pub fn save_filter(s: &Setup, id: &str, value: &str) -> Setup {
    with_filter(s, |f| {
        f.id = Some(id.into());
        f.value = value.trim().into();
    })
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
            ["unbraid's filter", "Where it applies", "Apps set to Direct"],
            dns.groups.iter().map(|g| g.label.as_str()).collect::<Vec<_>>()[..]
        );
        assert!(dns.groups[0].rows.iter().any(|r| r.title == "Quad9" && r.checked));
        assert_eq!(
            "On VPN routes the filter is asked inside each route's own tunnel. Each Direct app can be set on its own in Apps.",
            dns.groups[2].caption
        );
    }

    /// The user's own servers as typed, with a word when their lookups can be read on the way.
    #[test]
    fn own_servers_row() {
        let sub = |value: &str| {
            let mut w = World::new().at(&["dns"]);
            w.setup = save_filter(&w.setup, OWN, value);
            let rows = w.view().groups.remove(0).rows;
            rows.into_iter().find(|r| r.title == "Your own servers" && r.checked).unwrap().sub
        };
        assert_eq!("9.9.9.9, 1.1.1.1 · not encrypted", sub("9.9.9.9, 1.1.1.1"));
        assert_eq!("tls://dns.example.com, 1.1.1.1 · not all encrypted", sub("tls://dns.example.com, 1.1.1.1"));
        assert_eq!("tls://dns.example.com", sub("tls://dns.example.com"));
    }
}
