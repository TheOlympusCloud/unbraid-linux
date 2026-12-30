//! Providers & servers, the hub: each provider with its status, the user's own servers, and Add connection.

use super::*;
use crate::model::OwnServer;
use crate::providers::{self, IMPORTS, proton};
use crate::ui::status::{OLD_LIST_MS, provider_status, published_on};
use crate::{limits, manual};

fn used_by(n: usize) -> String {
    if n == 0 { "not used".into() } else { format!("used by {}", routes_word(n)) }
}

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
            let plan = pr.limit(i.accounts.get(id).map_or("", String::as_str));
            let failing = |r: &&Route| match &r.id {
                id if i.vpn.stalled.contains(id) => Some(format!("{} doesn't work on this network", r.name())),
                id if i.vpn.dropping.contains(id) => Some(limits::dropping(&r.name(), pr.name(), &plan)),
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
            let kind = match &sv.socks5 {
                Some(p) => format!("{} · port {}", sv.kind(), p.port),
                None => sv.kind().into(),
            };
            let used = if sv.keyless { format!("needs its config again, {}", used_by(n)) } else { used_by(n) };
            let row = row(sv.name(), format!("{kind} · {used}")).end(End::Chevron);
            match sv.socks5 {
                Some(_) => row.act(Act::Open, format!("proxy:{}", sv.id)),
                None if sv.keyless => row.act(Act::Dialog, format!("config:{}", sv.id)),
                None => row.act(Act::Dialog, format!("server:{}", sv.id)),
            }
        })
        .collect();
    let mine = Group {
        button: "Add connection".into(),
        caption: "A provider sign-in, a WireGuard or OpenVPN file, a Shadowsocks link, a FortiGate gateway, or a SOCKS5 proxy on this computer. Tailscale exit nodes are under Tailscale.".into(),
        ..group(if servers.is_empty() { "" } else { "Own servers" }, servers)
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
                row("SOCKS5 proxy", "From a program on this computer, such as ssh -D")
                    .act(Act::Socks5, "")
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
    d.extend(s.servers.iter().flat_map(|sv| server_dialogs(s, sv)));
    d.extend(s.servers.iter().filter(|sv| sv.keyless && sv.socks5.is_none()).map(config_sheet));
    d
}

/// Saved server `sv`, restored from a backup without its keys: its config again, and what any server's prompt does.
fn config_sheet(sv: &OwnServer) -> Dialog {
    let add = match () {
        _ if sv.ss.is_some() => row("Paste its link", "The same ss:// access key as before, or a new one"),
        _ if sv.forti.is_some() => row("Type its login", "The gateway is filled in"),
        _ => row("Import its config file", format!("A {} config, from your provider or your own server", sv.kind())),
    };
    Dialog {
        stays: true,
        ..sheet(
            format!("config:{}", sv.id),
            sv.name(),
            "The backup it came from was saved without server keys. Its apps stay offline until it has its config again.",
            vec![
                add.act(Act::Refill, &sv.id).end(End::Chevron),
                row("Rename", "").act(Act::Dialog, format!("server:{}", sv.id)).end(End::Chevron),
                row("Remove server", "Its routes go too").act(Act::Dialog, format!("remove:{}", sv.id)).danger(),
            ],
        )
    }
}

/// Saved server `sv`'s: its name with Remove server, and what removing it takes along.
fn server_dialogs(s: &Setup, sv: &OwnServer) -> [Dialog; 2] {
    let used = s.routes.iter().filter(|r| r.own.as_deref() == Some(&sv.id)).count();
    let line = if used > 0 { format!(" · used by {}", routes_word(used)) } else { String::new() };
    let named = Dialog {
        inputs: vec![input("Name", "e.g. Home VPS", sv.name())],
        other: row("Remove server", "").act(Act::Dialog, format!("remove:{}", sv.id)).danger(),
        ..prompt(
            format!("server:{}", sv.id),
            sv.name(),
            match sv.ovpn.as_ref().and_then(manual::ovpn_note) {
                Some(note) => format!("{}{line}. {note}", sv.kind()),
                None => format!("{}{line}", sv.kind()),
            },
            row("Save", "").act(Act::RenameServer, &sv.id),
        )
    };
    let key = format!("remove:{}", sv.id);
    let removed = match crate::ui::server_refused(s, &sv.id) {
        Some(r) => choose_first(key, &r),
        None => {
            let gone = crate::ui::server_text(s, &sv.id).unwrap_or_else(|| "It isn't used by any route.".into());
            let left = crate::ui::left_direct(s, &sv.id).map(|l| format!(" {l}")).unwrap_or_default();
            prompt(
                key,
                format!("Remove {}?", sv.name()),
                gone + &left,
                row("Remove", "").act(Act::RemoveServer, &sv.id).danger(),
            )
        }
    };
    [named, removed]
}

/// Saved server `id`, a proxy on this computer: the program that runs it, where it listens, and whether UDP goes there.
pub(super) fn proxy_page(i: &Inputs, id: &str) -> (Vec<Group>, Vec<Dialog>) {
    let s = i.setup;
    let Some((sv, p)) = s.servers.iter().find(|v| v.id == id).and_then(|v| Some((v, v.socks5.as_ref()?))) else {
        return (vec![], vec![]);
    };
    let app = p.program.as_deref().map(crate::socks5::app_name);
    let program = match &app {
        Some(app) => row("Program", format!("{app} · stays on Direct")).act(Act::Dialog, format!("program:{id}")),
        None => row("Program", "Not named: only the apps you choose can use this proxy").act(Act::Socks5, id),
    };
    let login = match () {
        _ if sv.keyless => "type its login again",
        _ if p.username.is_empty() => "no login",
        _ => "with a login",
    };
    let udp =
        if p.allow_udp { "On · another program could interfere" } else { "Off · websites and messages still work" };
    let udp = row("Calls and video (UDP)", udp).icon(Glyph::Phone).switch(p.allow_udp);
    // Why nothing goes through it now, as its first route that runs says.
    let why = s.routes.iter().filter(|r| r.own.as_deref() == Some(id)).find_map(|r| i.vpn.proxies.get(&r.id));
    let groups = vec![
        Group {
            error: why.cloned().unwrap_or_default(),
            caption:
                "unbraid sends nothing to this port unless a program of yours listens there, the one named if one is. \
                      It looks every few seconds."
                    .into(),
            ..group(
                "",
                vec![
                    program.icon(Glyph::Layers).end(End::Chevron),
                    row("Port and login", format!("127.0.0.1:{} · {login}", p.port))
                        .act(Act::Socks5, id)
                        .icon(Glyph::Lan)
                        .end(End::Chevron),
                    if p.allow_udp { udp.act(Act::ProxyUdp, id) } else { udp.act(Act::Dialog, format!("udp:{id}")) },
                ],
            )
        },
        group(
            "",
            vec![
                row("Name", sv.name()).act(Act::Dialog, format!("server:{id}")).end(End::Chevron),
                row("Remove server", "Its routes go too").act(Act::Dialog, format!("remove:{id}")).danger(),
            ],
        ),
    ];
    let mut dialogs = server_dialogs(s, sv).to_vec();
    dialogs.push(prompt(
        format!("udp:{id}"),
        "Allow calls and video?",
        "Another program on this computer could take over the proxy's UDP port, read that traffic or fake replies. \
         unbraid can't check who holds it.\n\nThe proxy must support SOCKS5 UDP; ssh -D doesn't. Changing its program, \
         port or login turns this off again.",
        row("Allow", "").act(Act::ProxyUdp, id),
    ));
    if let Some(app) = app {
        dialogs.push(prompt(
            format!("program:{id}"),
            format!("{app} stays on Direct"),
            format!(
                "It runs this proxy, so it is on Direct in every profile: on another route its own traffic could go back \
                 into the proxy. Without that, only the apps you choose can use this proxy, and {app} can be given a route."
            ),
            row("Don't keep it on Direct", "").act(Act::ProxyForget, id),
        ));
    }
    (groups, dialogs)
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
        assert_eq!(format!("Version {}", crate::VERSION_NAME), v.version);
        assert_eq!(["VPN providers", "Own servers"], [v.groups[0].label.as_str(), v.groups[1].label.as_str()]);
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
        assert_eq!(
            (Act::Socks5, "SOCKS5 proxy", ""),
            (add.rows[4].act, add.rows[4].title.as_str(), add.rows[4].arg.as_str())
        );
        assert_eq!("PureVPN, CyberGhost: download, then import", add.rows[5].sub);
    }

    /// An OpenVPN server saved before its file would be refused says so in its dialog.
    #[test]
    fn a_saved_server_says_what_its_file_has() {
        let mut w = World::new();
        let config = "client\ndev tun\nremote vpn.example 1194\nfragment 1300 mtu\n";
        let o = crate::model::OvpnProfile {
            name: "Office".into(),
            config: config.into(),
            username: String::new(),
            password: String::new(),
        };
        w.setup.servers[0] = OwnServer { wg: None, ovpn: Some(o), ..w.setup.servers[0].clone() };
        let text = w.view().dialogs.into_iter().find(|d| d.key == "server:s1").unwrap().text;
        assert_eq!(
            "OpenVPN · used by 1 route. The mtu option on its fragment line isn't supported and does nothing.",
            text
        );
    }

    /// A proxy on this computer has a page: its program and what naming it does, its port, UDP that is asked about before
    /// it is on, why nothing goes through it now, and Remove. Once it is gone the hub shows again.
    #[test]
    fn a_proxys_page() {
        use crate::model::Socks5Profile;
        let mut w = World::new();
        let p = Socks5Profile { name: "Tunnel".into(), port: 1080, ..Default::default() };
        let v = OwnServer { id: "p".into(), wg: None, socks5: Some(p.clone()), ..w.setup.servers[0].clone() };
        w.setup.servers.push(v);
        let lab = w.setup.route(Some("lab")).unwrap().clone();
        w.setup.routes.push(Route { id: "t".into(), wg: None, socks5: Some(p), own: Some("p".into()), ..lab });
        let hub = w.view().groups[1].rows[1].clone();
        assert_eq!(
            ("Tunnel", "SOCKS5 · port 1080 · used by 1 route", Act::Open, "proxy:p"),
            (hub.title.as_str(), hub.sub.as_str(), hub.act, hub.arg.as_str())
        );
        w.stack = vec!["providers".into(), "proxy:p".into()];
        let v = w.view();
        assert_eq!(("Tunnel", "Providers & servers", true), (v.title.as_str(), v.over.as_str(), v.back));
        let rows = &v.groups[0].rows;
        let acts: Vec<_> = rows.iter().map(|r| (r.act, r.arg.as_str())).collect();
        assert_eq!(vec![(Act::Socks5, "p"), (Act::Socks5, "p"), (Act::Dialog, "udp:p")], acts);
        assert_eq!("Not named: only the apps you choose can use this proxy", rows[0].sub);
        assert_eq!(("127.0.0.1:1080 · no login", false), (rows[1].sub.as_str(), rows[2].checked));
        let of = |v: &SettingsView, key: &str| v.dialogs.iter().find(|d| d.key == key).cloned();
        let ask = of(&v, "udp:p").unwrap();
        assert_eq!((Act::ProxyUdp, "p", false), (ask.confirm.act, ask.confirm.arg.as_str(), ask.confirm.checked));
        assert!(of(&v, "server:p").is_some() && of(&v, "remove:p").is_some() && of(&v, "program:p").is_none());
        assert_eq!("", v.groups[0].error);
        assert_eq!("The route through it is removed. No app chose it.", of(&v, "remove:p").unwrap().text);

        let set = |w: &mut World, f: fn(&mut Socks5Profile)| f(w.setup.servers[1].socks5.as_mut().unwrap());
        set(&mut w, |p| (p.program, p.allow_udp, p.username) = (Some("/usr/bin/ssh".into()), true, "u".into()));
        w.vpn.proxies.insert("t".into(), "Its proxy isn't running".into());
        let v = w.view();
        let rows = &v.groups[0].rows;
        assert_eq!(
            ("ssh · stays on Direct", "127.0.0.1:1080 · with a login"),
            (rows[0].sub.as_str(), rows[1].sub.as_str())
        );
        assert_eq!((Act::Dialog, Act::ProxyUdp, true), (rows[0].act, rows[2].act, rows[2].checked));
        assert_eq!("Its proxy isn't running", v.groups[0].error);
        assert_eq!(Act::ProxyForget, of(&v, "program:p").unwrap().confirm.act);
        // Removing it says that its program stays on Direct, unless another proxy keeps it there anyway.
        let left = "ssh stays on Direct until you give it another route in Apps.";
        let gone = "The route through it is removed. No app chose it.";
        assert_eq!(format!("{gone} {left}"), of(&v, "remove:p").unwrap().text);
        let route = w.setup.routes.pop().unwrap();
        assert_eq!(format!("It isn't used by any route. {left}"), of(&w.view(), "remove:p").unwrap().text);
        w.setup.routes.push(route);
        let other = OwnServer { id: "q".into(), ..w.setup.servers[1].clone() };
        w.setup.servers.push(other);
        assert_eq!(gone, of(&w.view(), "remove:p").unwrap().text);
        w.setup.servers.pop();
        w.setup.servers.pop();
        assert_eq!("providers", w.view().page);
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
