//! Providers & servers, the hub: each provider with its status, the user's own servers, and Add connection.

use super::*;
use crate::limits;
use crate::providers::{self, IMPORTS, proton};
use crate::ui::status::{OLD_LIST_MS, provider_status, published_on};

pub(super) fn providers_page(i: &Inputs) -> (Vec<Group>, Vec<Dialog>) {
    let s = i.setup;
    let on_phase = i.vpn.phase == Phase::On;
    let mut rows: Vec<Row> = signed_in(i)
        .into_iter()
        .map(|pr| {
            let id = pr.id();
            let n = s.routes.iter().filter(|r| !r.imported() && r.loc.provider == id).count();
            let active: Vec<&Route> =
                s.active_routes().into_iter().filter(|r| !r.imported() && r.loc.provider == id).collect();
            let on = on_phase && !active.is_empty();
            let stuck = i.vpn.stuck.get(id).copied();
            // Only the setup the engine runs counts: a route just moved to this provider isn't connected yet.
            let connected = on
                && active.iter().all(|r| {
                    i.vpn.servers.contains_key(&r.id)
                        && i.running.and_then(|run| run.route(Some(&r.id))).is_some_and(|x| x.loc == r.loc)
                });
            let unit = i.accounts.get(id).map_or_else(|| "connection".into(), |a| pr.limit(a).unit);
            let failing = |r: &&Route| match &r.id {
                id if i.vpn.stalled.contains(id) => Some(format!("{} doesn't work on this network", r.name())),
                id if i.vpn.dropping.contains(id) => Some(limits::dropping(&r.name(), pr.name(), &unit)),
                _ => None,
            };
            let dropping = active.iter().filter(|_| on).find_map(failing);
            let account = i.accounts.get(id).map_or("", String::as_str);
            let old = pr
                .list_source(account)
                .and_then(|c| i.list_dates.get(&c).copied())
                .filter(|t| i.now - t * 1000 > OLD_LIST_MS)
                .map(published_on);
            let (tone, words) = provider_status(
                pr.name(),
                n > 0,
                stuck == Some(true),
                on && i.setting_up.contains(id),
                on && stuck == Some(false),
                i.fresh.contains(id) || proton::of(id).is_some() && !proton::third_party(account),
                connected,
                dropping.as_deref(),
                old.as_deref(),
            );
            let used = if n > 0 { format!(" · used by {}", routes_word(n)) } else { String::new() };
            Row { tone, ..row(pr.name(), words + &used).act(Act::Open, format!("provider:{id}")).end(End::Dot) }
        })
        .collect();
    if rows.is_empty() {
        rows.push(row("No provider yet", "Sign in to one with Add connection"));
    }
    let servers: Vec<Row> = s
        .servers
        .iter()
        .map(|sv| {
            let n = s.routes.iter().filter(|r| r.own.as_deref() == Some(&sv.id)).count();
            row(
                sv.name(),
                format!(
                    "{} · {}",
                    sv.kind(),
                    if n == 0 { "not used".into() } else { format!("used by {}", routes_word(n)) }
                ),
            )
            .act(Act::Dialog, format!("server:{}", sv.id))
            .end(End::Chevron)
        })
        .collect();
    let mine = Group {
        button: "Add connection".into(),
        caption: "A provider sign-in, a WireGuard or OpenVPN file, a Shadowsocks link, or a FortiGate gateway. Tailscale exit nodes are under Tailscale.".into(),
        ..group(if servers.is_empty() { "" } else { "My servers" }, servers)
    };
    (vec![group("VPN providers", rows), mine], providers_dialogs(i))
}

fn providers_dialogs(i: &Inputs) -> Vec<Dialog> {
    let s = i.setup;
    let others: Vec<&str> =
        providers::all().into_iter().filter(|p| !i.accounts.contains_key(p.id())).take(4).map(|p| p.name()).collect();
    let guides: Vec<&str> = IMPORTS.iter().map(|g| g.name).collect();
    let mut d = vec![
        sheet(
            "add",
            "Add connection",
            "",
            vec![
                row("Sign in to a provider", format!("{} and more", others.join(", ")))
                    .act(Act::AddProvider, "")
                    .end(End::Chevron),
                row("WireGuard or OpenVPN file", ".conf or .ovpn, from any provider or your own server")
                    .act(Act::ImportFile, "any")
                    .end(End::Chevron),
                row("Shadowsocks link", "Paste an ss:// access key").act(Act::Shadowsocks, "").end(End::Chevron),
                row("FortiGate SSL VPN", "A work gateway, as in FortiClient or an openfortivpn config")
                    .act(Act::Fortinet, "")
                    .end(End::Chevron),
                row("Provider without an app here?", format!("{}: download, then import", guides.join(", ")))
                    .act(Act::Dialog, "guides")
                    .end(End::Chevron),
            ],
        ),
        sheet(
            "guides",
            "From another provider",
            "",
            IMPORTS
                .iter()
                .map(|g| row(g.name, g.r#where).act(Act::Dialog, format!("guide:{}", g.id)).end(End::Chevron))
                .collect(),
        ),
    ];
    d.extend(IMPORTS.iter().map(|g| Dialog {
        confirm: row(format!("Download the config from {}", g.name), "").act(Act::Url, g.url),
        other: row("Import file", "").act(Act::ImportFile, if g.open_vpn { "ovpn" } else { "wg" }).value(g.name),
        stays: true,
        ..sheet(format!("guide:{}", g.id), g.name, format!("{}\n\n{}", g.r#where, g.note).trim_end(), vec![])
    }));
    for sv in &s.servers {
        let used = s.routes.iter().filter(|r| r.own.as_deref() == Some(&sv.id)).count();
        let line = if used > 0 { format!(" · used by {}", routes_word(used)) } else { String::new() };
        d.push(Dialog {
            inputs: vec![input("Name", "e.g. Home VPS", sv.name())],
            other: row("Remove server", "").act(Act::Dialog, format!("remove:{}", sv.id)).danger(),
            ..prompt(
                format!("server:{}", sv.id),
                sv.name(),
                format!("{}{line}", sv.kind()),
                row("Save", "").act(Act::RenameServer, &sv.id),
            )
        });
        let key = format!("remove:{}", sv.id);
        if let Some(r) = crate::ui::server_refused(s, &sv.id) {
            d.push(choose_first(key, &r));
            continue;
        }
        d.push(prompt(
            key,
            format!("Remove {}?", sv.name()),
            crate::ui::server_text(s, &sv.id).unwrap_or_else(|| "It isn't used by any route.".into()),
            row("Remove", "").act(Act::RemoveServer, &sv.id).danger(),
        ));
    }
    d
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ui::settings::tests::World;

    /// The hub is Providers & servers: the providers with their status and use, the user's own servers, then Add connection.
    #[test]
    fn hub_lists_providers_and_servers() {
        let v = World::new().view();
        assert_eq!(
            ("providers", "providers", "Settings", "Providers & servers", false),
            (v.page.as_str(), v.subject.as_str(), v.over.as_str(), v.title.as_str(), v.back)
        );
        assert_eq!("Version 2.8.2", v.version);
        assert_eq!(["VPN providers", "My servers"], [v.groups[0].label.as_str(), v.groups[1].label.as_str()]);
        let nord = &v.groups[0].rows[0];
        assert_eq!(
            ("NordVPN", "Server list up to date · used by 3 routes", Tone::Good, Act::Open, "provider:nord"),
            (nord.title.as_str(), nord.sub.as_str(), nord.tone, nord.act, nord.arg.as_str())
        );
        assert_eq!("WireGuard · used by 1 route", v.groups[1].rows[0].sub);
        assert_eq!("Add connection", v.groups[1].button);
        assert_eq!("Couldn't reach the control server", v.notice);
        assert!(v.dialogs.iter().any(|d| d.key == "server:s1" && d.text == "WireGuard · used by 1 route"));
        let add = v.dialogs.iter().find(|d| d.key == "add").unwrap();
        assert_eq!("Mullvad, Private Internet Access, IVPN, Proton VPN and more", add.rows[0].sub);
        assert_eq!((Act::Fortinet, "FortiGate SSL VPN"), (add.rows[3].act, add.rows[3].title.as_str()));
        assert_eq!("PureVPN, CyberGhost: download, then import", add.rows[4].sub);
    }

    /// A server that carries a default isn't removed: its dialog leads to choosing another default, in use or in the
    /// profile that has it.
    #[test]
    fn a_server_with_a_default_is_not_removed() {
        let mut w = World::new();
        let ask = |w: &World| w.view().dialogs.into_iter().find(|d| d.key == "remove:s1").unwrap();
        assert_eq!(("Remove Home lab?", Act::RemoveServer), (ask(&w).title.as_str(), ask(&w).confirm.act));
        assert_eq!("The route through it is removed. No app chose it.", ask(&w).text);
        // Its routes, the apps on them and the other profiles that list them.
        let lab = w.setup.route(Some("lab")).unwrap().clone();
        w.setup.routes.push(Route { id: "lab2".into(), ..lab });
        w.setup.apps.extend([("steam".into(), "lab".into()), ("mail".into(), "lab2".into())]);
        w.setup.profiles = vec![crate::model::Profile::with_apps("Desk", "nl", &[("mail", "lab2")])];
        assert_eq!(
            "The routes through it are removed. 2 apps chose one of them and follow the default route from now on. \
             They also go from Desk.",
            ask(&w).text
        );
        w.setup.default_route = "lab".into();
        let d = ask(&w);
        assert_eq!(
            (
                "Choose another default first",
                "Home lab carries your default route. Choose another default route first."
            ),
            (d.title.as_str(), d.text.as_str())
        );
        assert_eq!((Act::ChooseDefault, "", false), (d.confirm.act, d.confirm.arg.as_str(), d.confirm.danger));
        w.setup.default_route = "nl".into();
        w.setup.profiles = vec![crate::model::Profile::new("Trip", "lab")];
        assert_eq!((Act::ChooseDefault, "Trip"), (ask(&w).confirm.act, ask(&w).confirm.arg.as_str()));
    }

    /// Signed in to nothing, the list says how to start; with no server of its own, Add connection stands alone.
    #[test]
    fn hub_without_providers() {
        let mut w = World::new();
        w.accounts.clear();
        w.setup.servers.clear();
        let v = w.view();
        assert_eq!("No provider yet", v.groups[0].rows[0].title);
        assert_eq!(Act::None, v.groups[0].rows[0].act);
        assert_eq!(
            ("", 0, "Add connection"),
            (v.groups[1].label.as_str(), v.groups[1].rows.len(), v.groups[1].button.as_str())
        );
    }
}
