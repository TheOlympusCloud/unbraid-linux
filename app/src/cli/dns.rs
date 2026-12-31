//! `unbraid dns`: unbraid's filter and where it applies, and which server answers local names.

use super::serve::{on_off, table};
use super::*;
use crate::dns_rules::{VIA_NB, VIA_TS, VIA_WG, canonical};
use crate::model::{OWN, Setup, filters};
use crate::ui::{Ui, settings as logic};
use serde_json::json;
use std::sync::Arc;

#[derive(Subcommand, Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(rename_all = "kebab-case")]
pub enum DnsCmd {
    /// The filters, the one in use marked, and where it applies
    List,
    /// Use a filter, or "none" for each provider's own blocking. NextDNS takes your profile ID, "own" your
    /// servers: up to three, commas between them, each asked when the one before it doesn't answer
    Set {
        filter: String,
        #[arg(long)]
        value: Option<String>,
    },
    /// The filter on VPN routes
    Routes { switch: Switch },
    /// The filter on Direct traffic
    Direct { switch: Switch },
    /// Apps set to Direct pass through unbraid for the filter (on), or stay outside it (off)
    DirectApps { switch: Switch },
    /// Local names: which server on your home network answers names under an ending, such as printer.lan
    #[command(subcommand)]
    Names(NamesCmd),
    /// Your tailnet's own DNS rules, set by its admin, answer their names (on), or are left alone (off)
    TailnetRules { switch: Switch },
    /// Your NetBird network's own DNS rules answer their names (on), or are left alone (off)
    NetbirdRules { switch: Switch },
}

#[derive(Subcommand, Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(rename_all = "kebab-case")]
pub enum NamesCmd {
    /// Your rules and your tailnet's, and whether each applies now
    List,
    /// Names ending in NAMES are answered by SERVER; a rule for those names is changed
    Set {
        /// The ending: lan covers printer.lan, nas.lan and every other name under it
        names: String,
        /// The IPv4 address of a DNS server at home, or on your tailnet or NetBird network
        server: String,
        /// The tunnel it is asked through; without it, the one the rule has, or the first that reaches the server
        #[arg(long)]
        through: Option<Tunnel>,
    },
    /// Delete the rule for these names
    Remove { names: String },
}

#[derive(ValueEnum, Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum Tunnel {
    Tailscale,
    Netbird,
    /// The home WireGuard tunnel
    Home,
}

pub(super) fn dns(ui: &Arc<Ui>, c: &DnsCmd) -> Reply {
    let s = ui.store().current();
    let f = &s.prefs.filter;
    let edit = |g: fn(&Setup, bool) -> Setup, on: bool| {
        ui.store().edit(|x| g(x, on));
        Reply::ok("")
    };
    match c {
        DnsCmd::List => {
            let mut rows: Vec<Vec<String>> = filters()
                .iter()
                .map(|d| {
                    vec![
                        if f.id.as_deref() == Some(d.id.as_str()) { "*".into() } else { String::new() },
                        d.id.clone(),
                        d.name.clone(),
                        d.blocks.clone(),
                    ]
                })
                .collect();
            rows.push(vec![
                if f.id.as_deref() == Some(OWN) { "*".into() } else { String::new() },
                OWN.into(),
                "Your own servers".into(),
                "As it's set up".into(),
            ]);
            let text = format!(
                "{}\nOn VPN routes: {}  On Direct: {}  Direct apps through it: {}{}",
                table(&["", "ID", "FILTER", "BLOCKS"], &rows),
                on_off(f.routes),
                on_off(f.direct),
                on_off(f.direct_apps),
                logic::filter_summary(&s).map(|x| format!("\n{x}")).unwrap_or_default()
            );
            Reply::ok(text).with(json!({ "filter": f.id, "value": f.value, "routes": f.routes, "direct": f.direct, "direct_apps": f.direct_apps,
                "filters": filters().iter().map(|d| json!({ "id": d.id, "name": d.name, "blocks": d.blocks })).collect::<Vec<_>>() }))
        }
        DnsCmd::Set { filter, value } => {
            let id = filter.trim().to_lowercase();
            match (id.as_str(), value) {
                ("none", _) => ui.store().edit(|x| logic::set_filter(x, None)),
                (i @ (OWN | "nextdns"), Some(v)) => {
                    let key = format!("filter:{i}");
                    let v = logic::clean(&key, v);
                    if !logic::valid(&key, &v) {
                        return Reply::fail(
                            USAGE,
                            if i == OWN {
                                "Your servers, up to three with commas between them: https://host/path, tls://host or an IPv4 address each"
                            } else {
                                "Your NextDNS profile ID, as its setup page shows it"
                            },
                        );
                    }
                    ui.store().edit(|x| logic::save_filter(x, i, &v));
                }
                (OWN | "nextdns", None) => {
                    return Reply::fail(
                        USAGE,
                        "It needs --value: your NextDNS profile ID, or your own servers' addresses",
                    );
                }
                (i, _) if filters().iter().any(|d| d.id == i) => ui.store().edit(|x| logic::set_filter(x, Some(i))),
                (i, _) => return Reply::fail(NOT_FOUND, format!("No filter {i} (unbraid dns list)")),
            }
            Reply::ok("")
        }
        DnsCmd::Routes { switch } => edit(logic::set_filter_routes, switch.on()),
        DnsCmd::Direct { switch } => edit(logic::set_filter_direct, switch.on()),
        DnsCmd::DirectApps { switch } => edit(logic::set_filter_direct_apps, switch.on()),
        DnsCmd::Names(c) => names(ui, c),
        DnsCmd::TailnetRules { switch } => edit(logic::set_tailnet_rules, switch.on()),
        DnsCmd::NetbirdRules { switch } => edit(logic::set_netbird_rules, switch.on()),
    }
}

fn names(ui: &Arc<Ui>, c: &NamesCmd) -> Reply {
    let s = ui.store().current();
    let rules = &s.prefs.dns_rules;
    match c {
        NamesCmd::List => {
            let v = ui.vpn().borrow().clone();
            let own = rules.iter().map(|r| (r, logic::rule_state(r, &s, &v)));
            let (rows, data): (Vec<Vec<String>>, Vec<Value>) = own
                .map(|(r, state)| {
                    let through = logic::via_name(&r.via);
                    let tunnel = match r.via.as_str() {
                        VIA_WG => Tunnel::Home,
                        VIA_NB => Tunnel::Netbird,
                        _ => Tunnel::Tailscale,
                    };
                    (
                        vec![r.names.clone(), r.server.clone(), through.into(), state.clone()],
                        json!({ "names": r.names, "server": r.server, "through": tunnel, "state": state }),
                    )
                })
                .unzip();
            let (theirs, netbird) = (logic::tailnet_lines(&s, &v), logic::netbird_lines(&s, &v));
            let mut text = if rows.is_empty() {
                "No local names yet".into()
            } else {
                table(&["NAMES", "ANSWERED BY", "THROUGH", ""], &rows)
            };
            for (from, lines) in [("FROM YOUR TAILNET", &theirs), ("FROM YOUR NETBIRD NETWORK", &netbird)] {
                if !lines.is_empty() {
                    let rows: Vec<Vec<String>> = lines.iter().map(|(n, line)| vec![n.clone(), line.clone()]).collect();
                    text = format!("{text}\n\n{}", table(&[from, ""], &rows));
                }
            }
            let rules = |lines: &[(String, String)]| -> Vec<Value> {
                lines.iter().map(|(n, line)| json!({ "names": n, "state": line })).collect()
            };
            Reply::ok(text).with(json!({
                "names": data, "tailnet_rules": s.prefs.tailnet_dns, "tailnet": rules(&theirs),
                "netbird_rules": s.prefs.netbird_dns, "netbird": rules(&netbird),
            }))
        }
        NamesCmd::Set { names, server, through } => {
            // The names as a rule keeps them find the one to change, however they were typed.
            let kept = canonical(names).unwrap_or_default();
            let old = rules.iter().find(|r| r.names == kept);
            let editing = old.map_or("", |r| &r.names);
            let vias: Vec<&str> = match through {
                Some(Tunnel::Tailscale) => vec![VIA_TS],
                Some(Tunnel::Netbird) => vec![VIA_NB],
                Some(Tunnel::Home) => vec![VIA_WG],
                None => old.map(|r| r.via.as_str()).into_iter().chain(logic::home_tunnels(&s)).collect(),
            };
            let Some(first) = vias.first() else {
                return Reply::fail(FAILED, "Set up Tailscale, NetBird or a home WireGuard tunnel first");
            };
            let saves = |via: &&&str| logic::save_names(&s, editing, names, server, via).is_ok();
            let via = vias.iter().find(saves).unwrap_or(first);
            let mut failed = None;
            ui.store().edit(|x| {
                logic::save_names(x, editing, names, server, via).unwrap_or_else(|why| {
                    failed = Some(why);
                    x.clone()
                })
            });
            if let Some(why) = failed {
                return Reply::fail(FAILED, why);
            }
            let (s, v) = (ui.store().current(), ui.vpn().borrow().clone());
            let rule = s.prefs.dns_rules.iter().find(|r| r.names == kept);
            Reply::ok(rule.map(|r| logic::rule_state(r, &s, &v)).unwrap_or_default())
        }
        NamesCmd::Remove { names } => {
            let kept = canonical(names).unwrap_or_default();
            if !rules.iter().any(|r| r.names == kept) {
                return Reply::fail(NOT_FOUND, format!("No local names {names} (unbraid dns names list)"));
            }
            ui.store().edit(|x| logic::remove_names(x, &kept));
            Reply::ok("")
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cli::serve::tests::{ask, nord};
    use crate::model::{DnsRule, WgPeer};
    use crate::ui::tests::{World, base};

    #[test]
    fn dns_filters() {
        let w = nord(base());
        let set = |f: &str, v: Option<&str>| {
            ask(&w, Cmd::Dns(DnsCmd::Set { filter: f.into(), value: v.map(str::to_string) }))
        };
        assert_eq!(USAGE, set("nextdns", None).code);
        assert_eq!(USAGE, set("own", Some("ftp://x")).code);
        assert_eq!(OK, set("own", Some("10.0.0.53, tls://dns.example.org")).code);
        assert_eq!(2, w.setup().prefs.filter.servers().len());
        assert_eq!(NOT_FOUND, set("nope", None).code);
        assert_eq!(OK, set("adguard", None).code);
        assert_eq!(Some("adguard"), w.setup().prefs.filter.id.as_deref());
        assert_eq!(OK, ask(&w, Cmd::Dns(DnsCmd::Routes { switch: Switch::On })).code);
        assert!(w.setup().prefs.filter.routes);
        assert_eq!(OK, set("none", None).code);
        assert_eq!(None, w.setup().prefs.filter.id);
    }

    /// The first filter also applies to VPN routes; one that applies nowhere says so.
    #[test]
    fn the_first_filter_applies_at_once() {
        let w = nord(base());
        let list = || ask(&w, Cmd::Dns(DnsCmd::List)).text;
        assert!(!list().contains("not applied"));
        assert_eq!(OK, ask(&w, Cmd::Dns(DnsCmd::Set { filter: "quad9".into(), value: None })).code);
        assert!(w.setup().prefs.filter.routes);
        assert!(list().ends_with("Quad9 · VPN routes"), "{}", list());
        assert_eq!(OK, ask(&w, Cmd::Dns(DnsCmd::Routes { switch: Switch::Off })).code);
        assert_eq!(OK, ask(&w, Cmd::Dns(DnsCmd::Set { filter: "adguard".into(), value: None })).code);
        assert!(!w.setup().prefs.filter.routes, "a later choice keeps the switch");
        assert!(list().ends_with("AdGuard DNS · not applied"), "{}", list());
    }

    /// Local names: set through the tunnel that reaches the server, changed by any spelling, listed with their state,
    /// refused with the window's words, and deleted.
    #[test]
    fn local_names() {
        let mut s = base();
        let w = nord(s.clone());
        let names = |w: &World, c: NamesCmd| ask(w, Cmd::Dns(DnsCmd::Names(c)));
        let set = |w: &World, n: &str, server: &str, through: Option<Tunnel>| {
            names(w, NamesCmd::Set { names: n.into(), server: server.into(), through })
        };
        let r = set(&w, "lan", "192.168.1.1", None);
        assert_eq!((FAILED, "Set up Tailscale, NetBird or a home WireGuard tunnel first"), (r.code, r.text.as_str()));

        s.home.tailscale = true;
        let home = || vec!["192.168.1.0/24".to_string()];
        s.home.wg = Some(WgPeer::new("Home", "k", home(), "k", "203.0.113.7:51820", home()));
        let w = nord(s);
        let r = set(&w, "LAN.", "192.168.1.1", None);
        assert_eq!((OK, "Applied when unbraid is on"), (r.code, r.text.as_str()));
        let rule =
            |n: &str, server: &str, via: &str| DnsRule { names: n.into(), server: server.into(), via: via.into() };
        assert_eq!([rule("lan", "192.168.1.1", VIA_WG)], w.setup().prefs.dns_rules[..], "Tailscale doesn't reach it");
        assert_eq!(OK, set(&w, "lan", "100.64.0.5", Some(Tunnel::Tailscale)).code);
        assert_eq!([rule("lan", "100.64.0.5", VIA_TS)], w.setup().prefs.dns_rules[..], "changed, not added");
        let r = set(&w, "nas", "8.8.8.8", Some(Tunnel::Home));
        assert_eq!(
            (FAILED, "Can't be reached through Home WireGuard. Use a server on your home network."),
            (r.code, r.text.as_str())
        );
        assert_eq!(FAILED, set(&w, "box.ts.net", "192.168.1.1", None).code);
        assert_eq!(1, w.setup().prefs.dns_rules.len());

        let r = names(&w, NamesCmd::List);
        assert_eq!(json!("lan"), r.data["names"][0]["names"]);
        assert_eq!(json!("tailscale"), r.data["names"][0]["through"], "as --through takes it");
        assert_eq!(json!("Applied when unbraid is on"), r.data["names"][0]["state"]);
        assert_eq!(json!(true), r.data["tailnet_rules"]);
        assert_eq!(OK, ask(&w, Cmd::Dns(DnsCmd::TailnetRules { switch: Switch::Off })).code);
        assert!(!w.setup().prefs.tailnet_dns);

        assert_eq!(NOT_FOUND, names(&w, NamesCmd::Remove { names: "nas".into() }).code);
        assert_eq!(OK, names(&w, NamesCmd::Remove { names: "Lan".into() }).code);
        assert!(w.setup().prefs.dns_rules.is_empty());
        assert_eq!("No local names yet", names(&w, NamesCmd::List).text);

        let mut s = w.setup();
        assert_eq!(FAILED, set(&w, "corp.example", "192.168.50.53", Some(Tunnel::Netbird)).code, "not signed in");
        s.home.netbird = true;
        s.home.nb_management_url = Some("https://nb.example.org".into());
        s.home.nb_private_key = Some("k".into());
        let w = nord(s);
        assert_eq!(OK, set(&w, "corp.example", "192.168.50.53", Some(Tunnel::Netbird)).code);
        assert_eq!([rule("corp.example", "192.168.50.53", VIA_NB)], w.setup().prefs.dns_rules[..]);
        assert_eq!(json!("netbird"), names(&w, NamesCmd::List).data["names"][0]["through"]);
    }
}
