//! A provider's page: its account, limit, blocking and settings, the routes on it, and signing out.

use super::*;
use crate::limits::{self, LIMIT_OPT};
use crate::providers::{
    self, JUNK, JUNK_OPT, MTU, PORT_OPT, PROTECT, port_ranges, proton, proton_directory, takes_port,
};
use crate::ui::routes::used_by;
use crate::ui::status::published_on;

/// A provider page's settings, in order: its own blocking, its options and, unless it's OpenVPN, the MTU and
/// junk packets. Blocks on the provider's server list: call it off the window's thread.
pub fn provider_opts(p: &dyn Provider, account: &str) -> Vec<Opt> {
    p.protection()
        .into_iter()
        .chain(p.options(account))
        .chain([&MTU, &JUNK].into_iter().filter(|_| p.protocol() != "OpenVPN").map(|o| (*o).clone()))
        .collect()
}

/// How the tunnel of a route in disguise `mode` goes, said after its server's name.
fn disguise_label(mode: &str) -> Option<&'static str> {
    match mode {
        "shadowsocks" => Some("through Shadowsocks"),
        "v2ray" => Some("through V2Ray"),
        _ => None,
    }
}

/// Where Proton's places come from besides the config: its own list, after a sign-in to Proton, and the third-party one.
/// And the questions before what can block routes, or trust someone else.
fn proton_lists(id: &str, account: &str) -> (Group, Vec<Dialog>) {
    let own = match proton::session(account) {
        Some(session) => {
            let here = proton_directory::countries(&session.uid).is_some();
            let sub = match here {
                true => "Refreshes automatically, including after a restart",
                false if proton_directory::failed(&session.uid) => "Proton's server list is unavailable. Trying again",
                false => "Waiting for Proton's server list",
            };
            row("Disconnect Proton server list", sub).act(Act::Dialog, format!("unlist:{id}"))
        }
        None => row("Sign in for Proton's server list", "Pick servers from Proton with your imported key")
            .act(Act::ProtonSignIn, id),
    };
    let on = proton::third_party(account);
    let sub = if on {
        "From Gluetun · turning this off may block routes that use it"
    } else {
        "Pick Proton servers with one WireGuard key"
    };
    let third = row(proton::SWITCH_NAME, sub).icon(Glyph::Dns).switch(on);
    let third = if on { third.act(Act::Opt, proton::SWITCH) } else { third.act(Act::Dialog, format!("trust:{id}")) };
    let rows = vec![own.icon(Glyph::Dns).end(End::Chevron), third];
    let dialogs = vec![
        prompt(
            format!("unlist:{id}"),
            "Disconnect Proton's server list?",
            "Apps on routes that use it are blocked until you sign in to Proton again or choose another location for them. Your WireGuard config stays.",
            row("Disconnect", "").act(Act::ProtonSignOut, id).danger(),
        ),
        prompt(
            format!("trust:{id}"),
            "Use Gluetun's server list?",
            proton::TRUST,
            row("Turn on", "").act(Act::Opt, proton::SWITCH).value("on"),
        ),
    ];
    (group("Server lists", rows), dialogs)
}

pub(super) fn provider_page(i: &Inputs, id: &str) -> (Vec<Group>, Vec<Dialog>) {
    let (Some(pr), Some(acc)) = (providers::get(id), i.accounts.get(id)) else { return (vec![], vec![]) };
    let s = i.setup;
    let name = pr.name();
    let routes: Vec<&Route> = s.routes.iter().filter(|r| !r.imported() && r.loc.provider == id).collect();
    let running = matches!(i.vpn.phase, Phase::On | Phase::Paused);
    // Providers that count connections, not devices: each separate tunnel to one of its servers is one.
    let tunnels = if running {
        let mine = |route: &str| {
            i.running.and_then(|run| run.route(Some(route))).is_some_and(|r| !r.imported() && r.loc.provider == id)
        };
        i.tags.iter().filter(|(route, _)| mine(route)).map(|(_, tag)| tag).collect::<HashSet<_>>().len() as i32
    } else {
        0
    };
    // The same line for every provider: its limit (the user's own first), and what unbraid uses of it.
    let lim = pr.limit(acc);
    let counted = row(
        if lim.unit == "device" { "Devices" } else { "Connections at once" },
        limits::line(
            name,
            limits::effective(&lim, s.opt(id, LIMIT_OPT).as_deref()),
            &lim.unit,
            if lim.per_tunnel { tunnels } else { 1 },
            i.in_use.or(i.device.and_then(|d| d.used)),
            lim.no_fixed_cap,
        ),
    )
    .act(Act::Dialog, format!("limit:{id}"))
    .icon(Glyph::Phone)
    .end(End::Chevron);
    // A provider whose only server list is gluetun's public one: how old it is.
    let list = pr.list_source(acc).map(|c| {
        let date = i.list_dates.get(&c).map(|t| format!(", published {}", published_on(*t))).unwrap_or_default();
        row("Server list", format!("From Gluetun's public list{date}")).icon(Glyph::Dns)
    });
    let plan = std::iter::once("Signed in").chain(i.plan).collect::<Vec<_>>().join(" · ");
    let device = i.device.map(|d| match &d.url {
        Some(u) => row("This computer", &d.line).act(Act::Url, u).icon(Glyph::Info).end(End::External),
        None => row("This computer", &d.line).icon(Glyph::Info),
    });
    let quantum_safe = pr.quantum_safe(acc).map(|on| {
        let sub = if on {
            "On · recorded traffic stays safe from future quantum computers".to_string()
        } else {
            format!("Not yet · it comes with the next new key, when {APP} connects")
        };
        row("Quantum-safe connection", sub).icon(Glyph::Lock)
    });
    let account = row("Account", plan).icon(Glyph::VpnKey);
    let mut groups =
        vec![group("", [Some(account), quantum_safe, Some(counted), list, device].into_iter().flatten().collect())];
    let lists = proton::of(id).map(|_| proton_lists(id, acc));
    groups.extend(lists.iter().map(|(rows, _)| rows.clone()));

    // The Port setting's own number, when it is none of the listed ones.
    let port = s.opt(id, PORT_OPT).filter(|v| takes_port(pr, v));
    let typed = |o: &Opt| {
        port.as_ref().filter(|v| o.key == PORT_OPT && o.choices.iter().all(|c| c.0 != **v)).map(|v| format!("UDP {v}"))
    };
    let disguise = s.disguise(id);
    let opt_row = |o: &Opt| {
        let v = s.opt(id, &o.key);
        // A disguise carries the tunnel on its own port: the choice is kept, and the row says why it doesn't apply.
        let idle = (disguise.is_some() && [PORT_OPT, JUNK_OPT].contains(&o.key.as_str()))
            .then_some("Not used while Disguise is on");
        if o.choices.is_empty() {
            let r = row(&o.label, idle.unwrap_or(&o.sub)).act(Act::Opt, &o.key).switch(v.as_deref() == Some("on"));
            if idle.is_some() { r.fixed() } else { r }
        } else if let Some(why) = idle {
            row(&o.label, why)
        } else {
            let picked = o.choices.iter().find(|c| Some(&c.0) == v.as_ref()).map(|c| c.1.clone());
            row(&o.label, picked.or_else(|| typed(o)).unwrap_or_else(|| o.sub.clone()))
                .act(Act::Dialog, format!("opt:{id}:{}", o.key))
                .end(End::Chevron)
        }
    };
    // Every provider's own blocking under one name and in one place; unbraid's filter on VPN routes replaces it (shown
    // off, the choice kept). Without a switch the row leads to the filter.
    let custom = custom_dns(s);
    let protect = pr.protection();
    let blocking = match &protect {
        Some(p) => {
            let on = s.opt(id, PROTECT).as_deref() == Some("on") && !custom;
            let mut first = p.sub.chars();
            let sub = first.next().map_or_else(String::new, |c| c.to_lowercase().chain(first).collect());
            let r = row(
                format!("{name} blocking"),
                if custom {
                    format!("Off while {APP}'s filter is on for VPN routes")
                } else {
                    format!("{}: {sub}", p.label)
                },
            )
            .act(Act::Opt, PROTECT)
            .icon(Glyph::Shield)
            .switch(on);
            if custom { r.fixed() } else { r }
        }
        None => {
            let sub = if custom { format!("{APP}'s filter is on for VPN routes") } else { pr.blocking_note() };
            match pr.blocking_url().filter(|_| !custom) {
                Some(u) => row(format!("{name} blocking"), sub).act(Act::Url, u).icon(Glyph::Shield).end(End::External),
                None => {
                    row(format!("{name} blocking"), sub).act(Act::Open, "dns").icon(Glyph::Shield).end(End::Chevron)
                }
            }
        }
    };
    let shown_opts: Vec<&Opt> = i.opts.iter().filter(|o| o.key != PROTECT).collect();
    groups.push(group(
        &format!("{name} settings"),
        std::iter::once(blocking).chain(shown_opts.iter().filter(|o| !o.advanced).map(|o| opt_row(o))).collect(),
    ));
    if !routes.is_empty() {
        groups.push(group(
            "Used by",
            routes
                .iter()
                .map(|r| {
                    let on = |m: &IndexMap<String, String>| m.values().filter(|v| **v == r.id).count();
                    // A route that turned the provider's blocking on or off for itself says so.
                    let own = r
                        .filter
                        .zip(protect.as_ref())
                        .map(|(on, p)| format!("{} {} here", p.label, if on { "on" } else { "off" }));
                    let uses = if r.id == s.default_route {
                        "Default route".to_string()
                    } else {
                        used_by(on(&s.apps), on(&s.sites))
                    };
                    let server = i.vpn.servers.get(&r.id).map(|sv| sv.name.clone());
                    let through = disguise.as_deref().and_then(disguise_label).map(String::from);
                    let line = [Some(uses), server, through, own].into_iter().flatten().collect::<Vec<_>>().join(" · ");
                    Row { via: r.via.is_some(), hue: r.hue, ..row(r.name(), line).end(End::Mark).value(r.code()) }
                })
                .collect(),
        ));
    }
    // How the key was made, read from its config, and where configs are managed: shown, never changed here.
    let adv: Vec<&Opt> = shown_opts.iter().copied().filter(|o| o.advanced).collect();
    let facts = pr.facts(acc);
    let summary = adv
        .iter()
        .map(|o| {
            let v = s.opt(id, &o.key).unwrap_or_default();
            let picked = o.choices.iter().find(|c| c.0 == v).map(|c| c.1.clone());
            format!("{}: {}", o.label, picked.or_else(|| typed(o)).unwrap_or(v))
        })
        .chain(facts.as_ref().map(|f| format!("Set in your config: {}", if f.is_empty() { "not known" } else { f })))
        .collect::<Vec<_>>()
        .join(" · ");
    let extra = [
        facts.as_ref().map(|f| {
            row(
                "Set in your config",
                if f.is_empty() { "Not known: sign in with the whole .conf to see them" } else { f },
            )
        }),
        pr.config_help()
            .map(|(text, url)| row(format!("In your {name} account"), text).act(Act::Url, url).end(End::External)),
    ];
    groups.extend(advanced(summary, adv.iter().map(|o| opt_row(o)).chain(extra.into_iter().flatten()).collect()));
    let only = i.accounts.len() == 1
        && s.servers.is_empty()
        && !s.routes.iter().any(Route::imported)
        && !(s.home.tailscale || s.home.netbird || s.home.netbird_ready());
    let out_sub = match () {
        _ if only => "It's your only connection: you'll be back at sign-in",
        _ if routes.is_empty() => "No route uses it",
        _ => "Apps on its routes are blocked until you sign in again or move them; other routes keep running",
    };
    groups.push(group(
        "",
        vec![row(format!("Sign out of {name}"), out_sub).act(Act::Dialog, format!("signout:{id}")).danger()],
    ));

    let mut dialogs: Vec<Dialog> = i
        .opts
        .iter()
        .filter(|o| !o.choices.is_empty())
        .map(|o| {
            let v = s.opt(id, &o.key);
            let other = (o.key == PORT_OPT && !pr.typed_ports().is_empty()).then(|| {
                let own = typed(o);
                row("Another port", own.clone().unwrap_or_else(|| port_ranges(pr)))
                    .act(Act::Dialog, format!("port:{id}"))
                    .choice(own.is_some())
            });
            let listed = o.choices.iter().map(|(value, label)| {
                row(label, "").act(Act::Opt, &o.key).value(value).choice(Some(value) == v.as_ref())
            });
            sheet(format!("opt:{id}:{}", o.key), &o.label, &o.sub, listed.chain(other).collect())
        })
        .collect();
    dialogs.extend(lists.into_iter().flat_map(|(_, asked)| asked));
    if !pr.typed_ports().is_empty() {
        dialogs.push(Dialog {
            inputs: vec![input("Port", "e.g. 12345", port.unwrap_or_default())],
            ..prompt(
                format!("port:{id}"),
                "Another port",
                format!(
                    "{name} also answers on any UDP port from {}. Try one when a network blocks the listed ports.",
                    port_ranges(pr)
                ),
                row("Save", "").act(Act::Port, id),
            )
        });
    }
    let unit = &lim.unit;
    let plural = format!(
        "{}{}s",
        unit.chars().next().map(|c| c.to_uppercase().to_string()).unwrap_or_default(),
        unit.chars().skip(1).collect::<String>()
    );
    let leave = lim.value.map_or_else(
        || format!("{name} doesn't tell {APP}, so leave empty if you don't know."),
        |v| format!("Leave empty for {name}'s own figure, {v}."),
    );
    let (title, about) = match lim.no_fixed_cap {
        true => (
            "Connection warning",
            format!(
                "Choose how many {unit}s to use at once. {APP} warns before a change would go over that number. Leave empty for no warning."
            ),
        ),
        false => (
            "Your plan's limit",
            format!(
                "How many {unit}s your {name} plan allows at once. {APP} warns before a change would go over it. {leave}"
            ),
        ),
    };
    dialogs.push(Dialog {
        inputs: vec![input(
            &plural,
            &lim.value.map_or_else(|| "e.g. 5".into(), |v| v.to_string()),
            s.opt(id, LIMIT_OPT).unwrap_or_default(),
        )],
        ..prompt(format!("limit:{id}"), title, about, row("Save", "").act(Act::Limit, id))
    });
    dialogs.push(prompt(
        format!("signout:{id}"),
        format!("Sign out of {name}?"),
        "Routes and app choices stay on this computer. While connected, apps on its routes are blocked until you sign in again or move them to another route.",
        row("Sign out", "").act(Act::SignOut, id).danger(),
    ));
    (groups, dialogs)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::Server;
    use crate::ui::settings::tests::{World, titles};

    /// A provider without a fixed cap has a warning of the user's own instead of a plan's limit.
    #[test]
    fn no_fixed_cap_asks_for_a_warning() {
        let mut w = World::new().at(&["providers", "provider:surfshark"]);
        w.accounts.insert("surfshark".into(), "{}".into());
        w.opts = provider_opts(providers::get("surfshark").unwrap(), "{}");
        let v = w.view();
        let counted = v.groups[0].rows.iter().find(|r| r.arg == "limit:surfshark").unwrap();
        assert_eq!("unbraid is using 0 Surfshark connections.", counted.sub);
        let ask = v.dialogs.iter().find(|d| d.key == "limit:surfshark").unwrap();
        assert_eq!("Connection warning", ask.title);
        assert!(ask.text.ends_with("Leave empty for no warning."), "{}", ask.text);
    }

    /// A provider's page: its account, limit and blocking; the routes on it with their marks; Advanced settings; and
    /// the sign-out, which says what it leaves.
    #[test]
    fn provider_page() {
        let mut w = World::new().at(&["providers", "provider:nord"]);
        w.opts = provider_opts(providers::get("nord").unwrap(), "{}");
        let v = w.view();
        assert_eq!(
            ("Providers & servers", "NordVPN", true, "nord"),
            (v.over.as_str(), v.title.as_str(), v.back, v.provider.as_str())
        );
        assert_eq!(["Account", "Connections at once"], titles(&v.groups[0])[..]);
        assert_eq!("Signed in", v.groups[0].rows[0].sub);
        assert!(v.groups[0].rows[1].sub.starts_with("NordVPN allows 10 connections."), "{}", v.groups[0].rows[1].sub);
        assert_eq!("NordVPN settings", v.groups[1].label);
        assert_eq!(
            ("NordVPN blocking", Act::Opt, "protect"),
            (v.groups[1].rows[0].title.as_str(), v.groups[1].rows[0].act, v.groups[1].rows[0].arg.as_str())
        );
        let used = &v.groups[2];
        assert_eq!(
            ("Used by", ["Netherlands", "United States", "Italy"].as_slice()),
            (used.label.as_str(), &titles(used)[..])
        );
        assert_eq!(
            ("Default route", "1 app", "US", 1),
            (used.rows[0].sub.as_str(), used.rows[1].sub.as_str(), used.rows[1].value.as_str(), used.rows[1].hue)
        );
        // Websites count too; a route only they use doesn't read as unused.
        w.setup.sites = [("a.example", "us"), ("b.example", "it"), ("c.example", "it")]
            .map(|(n, r)| (n.to_string(), r.to_string()))
            .into_iter()
            .collect();
        w.setup.apps.retain(|_, r| r != "it");
        let used: Vec<String> = w.view().groups[2].rows.iter().map(|r| r.sub.clone()).collect();
        assert_eq!(["Default route", "1 app · 1 website", "2 websites"], used[..]);
        let adv = v.groups.iter().find(|g| g.advanced).expect("Advanced settings");
        assert_eq!("Advanced settings", adv.rows[0].title);
        assert!(adv.rows[0].sub.contains("MTU: Default (1280)"), "{}", adv.rows[0].sub);
        assert!(adv.rows[0].sub.contains("Junk packets: off"), "{}", adv.rows[0].sub);
        let out = v.groups.last().unwrap();
        assert_eq!(
            (
                "Sign out of NordVPN",
                "Apps on its routes are blocked until you sign in again or move them; other routes keep running",
                true
            ),
            (out.rows[0].title.as_str(), out.rows[0].sub.as_str(), out.rows[0].danger)
        );
        assert!(v.dialogs.iter().any(|d| d.key == "limit:nord" && d.inputs[0].label == "Connections"));
        assert!(v.dialogs.iter().any(|d| d.key == "opt:nord:mtu" && d.rows.len() == 6));
        // Signed out meanwhile: the page under it shows.
        w.accounts.clear();
        assert_eq!("providers", w.view().page);
    }

    /// IVPN's page: whether its key is quantum-safe, a port of the user's own, and what a Disguise puts out of use.
    #[test]
    fn ivpns_page() {
        use crate::providers::{AUTO, DISGUISE_OPT};
        let choice = |k: &str, label: &str| (k.to_string(), label.to_string());
        let mut w = World::new().at(&["providers", "provider:ivpn"]);
        let account = |more: &str| {
            format!(r#"{{"accountId":"i","sessionToken":"t","privateKey":"k","ipAddress":"172.16.0.2"{more}}}"#)
        };
        w.accounts.insert("ivpn".into(), account(""));
        w.setup.routes[1].loc.provider = "ivpn".into();
        w.vpn.servers.insert("us".into(), Server { name: "New York-1".into(), ..Server::default() });
        w.opts = vec![
            Opt {
                choices: vec![choice("off", "Off"), choice("v2ray", "V2Ray")],
                ..Opt::new(DISGUISE_OPT, "Disguise", "")
            },
            Opt {
                choices: vec![choice(AUTO, "Automatic"), choice("2049", "UDP 2049")],
                ..Opt::new(PORT_OPT, "Port", "")
            },
            JUNK.clone(),
        ];
        let set = |w: &mut World, k: &str, v: &str| {
            w.setup.opts.entry("ivpn".into()).or_default().insert(k.into(), v.into());
        };
        let find = |v: &SettingsView, title: &str| -> Row {
            v.groups.iter().flat_map(|g| &g.rows).find(|r| r.title == title).cloned().expect(title)
        };
        let v = w.view();
        assert_eq!(["Account", "Quantum-safe connection", "Devices"], titles(&v.groups[0])[..3]);
        assert_eq!("Not yet · it comes with the next new key, when unbraid connects", v.groups[0].rows[1].sub);
        w.accounts.insert("ivpn".into(), account(r#","psk":"p""#));
        let v = w.view();
        assert_eq!("On · recorded traffic stays safe from future quantum computers", v.groups[0].rows[1].sub);
        let nord = World::new().at(&["providers", "provider:nord"]).view();
        assert!(nord.groups.iter().all(|g| !titles(g).contains(&"Quantum-safe connection")));

        // A port of the user's own is the sheet's last choice, and opens a prompt.
        let other = |v: &SettingsView| -> Row {
            v.dialogs.iter().find(|d| d.key == "opt:ivpn:port").unwrap().rows.last().unwrap().clone()
        };
        assert_eq!(("Automatic", Act::Dialog), (find(&v, "Port").sub.as_str(), find(&v, "Port").act));
        let r = other(&v);
        assert_eq!(("Another port", "5500–19999 or 30000–65000"), (r.title.as_str(), r.sub.as_str()));
        assert_eq!((Act::Dialog, "port:ivpn", false), (r.act, r.arg.as_str(), r.checked));
        set(&mut w, PORT_OPT, "12345");
        let v = w.view();
        assert_eq!("UDP 12345", find(&v, "Port").sub);
        assert_eq!(("UDP 12345", true), (other(&v).sub.as_str(), other(&v).checked));
        let ask = v.dialogs.iter().find(|d| d.key == "port:ivpn").unwrap();
        assert!(ask.text.contains("any UDP port from 5500–19999 or 30000–65000."), "{}", ask.text);
        assert_eq!(
            ("12345", Act::Port, "ivpn"),
            (ask.inputs[0].value.as_str(), ask.confirm.act, ask.confirm.arg.as_str())
        );
        assert!(nord.dialogs.iter().all(|d| !d.key.starts_with("port:")));
        // One of the listed ones, or a number no server takes, is no port of the user's own.
        for (port, says) in [("2049", "UDP 2049"), ("20000", "")] {
            set(&mut w, PORT_OPT, port);
            assert_eq!((says, false), (find(&w.view(), "Port").sub.as_str(), other(&w.view()).checked));
        }

        // A Disguise carries the tunnel on its own port: both rows keep their choice, and say why it doesn't apply.
        set(&mut w, JUNK_OPT, "on");
        let used = |v: &SettingsView| find(v, "United States").sub;
        assert_eq!("1 app · New York-1", used(&w.view()));
        assert_eq!((Act::Opt, true), (find(&w.view(), "Junk packets").act, find(&w.view(), "Junk packets").checked));
        for (mode, through) in [("v2ray", "through V2Ray"), ("shadowsocks", "through Shadowsocks")] {
            set(&mut w, DISGUISE_OPT, mode);
            let v = w.view();
            for title in ["Port", "Junk packets"] {
                let r = find(&v, title);
                assert_eq!(("Not used while Disguise is on", Act::None), (r.sub.as_str(), r.act), "{title}");
            }
            assert!(find(&v, "Junk packets").checked && find(&v, "Disguise").act == Act::Dialog);
            assert_eq!(format!("1 app · New York-1 · {through}"), used(&v));
        }
        set(&mut w, DISGUISE_OPT, "off");
        assert_eq!("1 app · New York-1", used(&w.view()));
    }

    /// Proton's page: its own list, to sign in for or to disconnect, and the third-party one, which says what it trusts
    /// before it is turned on. An account saved before the switch existed has it on.
    #[test]
    fn protons_page() {
        use crate::providers::proton::{tests as config, with_catalogue};
        for id in ["proton", "proton-free"] {
            let mut w = World::new().at(&["providers", &format!("provider:{id}")]);
            w.setup.routes[1].loc.provider = id.into();
            let page = |w: &mut World, account: String| {
                w.accounts.insert(id.into(), account);
                w.view()
            };
            let find = |v: &SettingsView, title: &str| -> Option<Row> {
                v.groups.iter().flat_map(|g| &g.rows).find(|r| r.title == title).cloned()
            };
            let v = page(&mut w, config::legacy());
            assert_eq!(["Sign in for Proton's server list", "Use third-party server list"], titles(&v.groups[1])[..]);
            let sign_in = find(&v, "Sign in for Proton's server list").unwrap();
            assert_eq!((Act::ProtonSignIn, id), (sign_in.act, sign_in.arg.as_str()));
            let on = find(&v, "Use third-party server list").unwrap();
            assert_eq!((Act::Opt, proton::SWITCH, true, End::Toggle), (on.act, on.arg.as_str(), on.checked, on.end));
            assert!(find(&v, "Server list").is_some());

            let v = page(&mut w, with_catalogue(&config::legacy(), false).unwrap());
            let off = find(&v, "Use third-party server list").unwrap();
            assert_eq!((Act::Dialog, format!("trust:{id}"), false), (off.act, off.arg, off.checked));
            let ask = v.dialogs.iter().find(|d| d.key == format!("trust:{id}")).unwrap();
            assert!(ask.text.contains("trust Gluetun"), "{}", ask.text);
            assert_eq!(
                (Act::Opt, proton::SWITCH, "on"),
                (ask.confirm.act, ask.confirm.arg.as_str(), ask.confirm.value.as_str())
            );
            assert!(find(&v, "Server list").is_none(), "gluetun's list isn't used, so its age says nothing");

            let v = page(&mut w, config::with_uid(&config::legacy(), "page"));
            let row = find(&v, "Disconnect Proton server list").unwrap();
            assert_eq!(("Waiting for Proton's server list", Act::Dialog), (row.sub.as_str(), row.act));
            let ask = v.dialogs.iter().find(|d| d.key == row.arg).unwrap();
            assert_eq!((Act::ProtonSignOut, id, true), (ask.confirm.act, ask.confirm.arg.as_str(), ask.confirm.danger));
        }
        let nord = World::new().at(&["providers", "provider:nord"]).view();
        assert!(nord.groups.iter().all(|g| g.label != "Server lists"));
    }

    /// Mullvad's page has its Disguise under Advanced, puts the port out of use with it, and says which routes use it.
    #[test]
    fn mullvads_page() {
        let mut w = World::new().at(&["providers", "provider:mullvad"]);
        w.accounts.insert("mullvad".into(), "test".into());
        w.setup.routes[1].loc.provider = "mullvad".into();
        w.vpn.servers.insert("us".into(), Server { name: "us-nyc-wg-301".into(), ..Server::default() });
        w.opts = provider_opts(crate::providers::get("mullvad").unwrap(), "test");
        let rows = |w: &World| -> IndexMap<String, (String, Act)> {
            let v = w.view();
            assert!(v.dialogs.iter().any(|d| d.key == "opt:mullvad:disguise" && d.rows.len() == 2));
            v.groups.into_iter().flat_map(|g| g.rows).map(|r| (r.title, (r.sub, r.act))).collect()
        };
        let off = rows(&w);
        assert_eq!(("Off", "Automatic"), (off["Disguise"].0.as_str(), off["Port"].0.as_str()));
        assert_eq!("1 app · us-nyc-wg-301", off["United States"].0);
        assert!(off.contains_key("Mullvad-owned servers only"));
        w.setup.opts.insert("mullvad".into(), [("disguise".to_string(), "shadowsocks".to_string())].into());
        let on = rows(&w);
        assert_eq!("Shadowsocks", on["Disguise"].0);
        assert_eq!(("Not used while Disguise is on".to_string(), Act::None), on["Port"]);
        assert_eq!("1 app · us-nyc-wg-301 · through Shadowsocks", on["United States"].0);
    }

    /// The device slot a provider reports is this computer's, and opens the provider's device list when it has one.
    #[test]
    fn device_row() {
        let w = World::new().at(&["providers", "provider:nord"]);
        let (fresh, dates, setting_up, tags) = (HashSet::new(), IndexMap::new(), HashSet::new(), IndexMap::new());
        let device = Device {
            line: "Named unbraid-7f3a in your account".into(),
            url: Some("https://my.example/devices".into()),
            used: Some(3),
        };
        let v = view(&Inputs {
            setup: &w.setup,
            vpn: &w.vpn,
            accounts: &w.accounts,
            stack: &w.stack,
            notice: None,
            fresh: &fresh,
            list_dates: &dates,
            setting_up: &setting_up,
            running: None,
            tags: &tags,
            opts: &[],
            device: Some(&device),
            in_use: None,
            plan: Some("Paid until 22 Nov 2026"),
            ts_node: None,
            incoming: false,
            ts_waiting: false,
            ts_let_out: false,
            ts_key_slow: false,
            sending: None,
            query: "",
            device_open: None,
            ping: None,
            login: w.login,
            theme: Theme::System,
            close_to_tray: true,
            remember_window: true,
            stats_size: 0,
            key_file: None,
            wg_error: None,
            network: &w.network,
            paused_on: None,
            updates: &UpdateState::default(),
            copied: None,
            nb_sign_in: None,
            nb_saved: None,
            now: 0,
        });
        let rows = &v.groups[0].rows;
        assert_eq!("Signed in · Paid until 22 Nov 2026", rows[0].sub);
        assert!(rows[1].sub.contains("3 are in use"), "{}", rows[1].sub);
        let this = rows.iter().find(|r| r.icon == Glyph::Info).unwrap();
        assert_eq!(("This computer", Act::Url, End::External), (this.title.as_str(), this.act, this.end));
    }
}
