//! `unbraid route`: where apps exit, and the domains and networks each route carries.

use super::place::{Target, place, same};
use super::serve::{as_shown, change, table};
use super::*;
use crate::model::{BLOCK, CarriesDefault, DIRECT, Route, Setup};
use crate::ui::routes::{UNLISTED, missing_apps_text, remove_text};
use crate::ui::{Ui, settings as logic, straight_exit};
use crate::vpn::MISSING_SITES;
use indexmap::IndexMap;
use serde_json::json;
use std::sync::Arc;

#[derive(Subcommand, Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(rename_all = "kebab-case")]
pub enum RouteCmd {
    /// The routes, the default marked, with their apps, websites, and domains and networks
    List,
    /// Add a route (or reuse the one already exiting there)
    Add {
        #[command(flatten)]
        place: Place,
        /// Make it the default route
        #[arg(long)]
        default: bool,
    },
    /// Point a route at another place
    Set {
        /// The route: its id, its name, or "default"
        route: String,
        #[command(flatten)]
        place: Place,
    },
    /// Make a route the default, the one every app without an exception takes; "direct" for none
    Default { route: String },
    /// Rename a route on one of your own servers
    Rename { route: String, name: String },
    /// Show or set the domains and networks a route carries for every app
    Destinations {
        route: String,
        /// Domains (with the names under them) and IPv4 networks of /8 or narrower, commas or spaces between them
        #[arg(long, conflicts_with = "clear")]
        set: Option<String>,
        /// Carry none
        #[arg(long)]
        clear: bool,
        /// Look the domains up with this VPN's own DNS, even while unbraid's filter is on VPN routes
        #[arg(long)]
        vpn_dns: Option<Switch>,
    },
    /// Show or set the route a route goes through first: a WireGuard route inside another route's tunnel
    Via {
        /// The route: its id, its name, or "default"
        route: String,
        /// The route to go through first, one that goes straight to its server; "off" for none
        entry: Option<String>,
        /// In one tunnel, the provider's own multi-hop, between two routes of that provider: faster, but your network can
        /// see the exit server
        #[arg(long, requires = "entry")]
        one_tunnel: bool,
    },
    /// Check that a route on one of your own servers still reaches the internet, and say so when it doesn't: on or off
    /// (for a server that only reaches a private network)
    CheckInternet { route: String, on: Switch },
    /// unbraid's DNS filter on this route: on, off, or as its provider's page says
    Protection { route: String, setting: Protection },
    /// Remove a route: its apps follow the default
    Remove { route: String },
    /// Take a route out of the profile given with --profile (it stays while another one lists it)
    Drop { route: String },
}

#[derive(ValueEnum, Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum Protection {
    On,
    Off,
    Provider,
}

const MISSING_DEFAULT: &str = "The default route no longer exists. Choose another: unbraid route default ROUTE";

/// Route `key` in `s`: its id, "default", or its name or pinned server ([`Route::choice_name`], as the lists show it)
/// when no other route has it.
pub(super) fn find_route<'a>(s: &'a Setup, key: &str) -> Result<&'a Route, Reply> {
    if key == "default" && s.default_missing() {
        return Err(Reply::fail(NOT_FOUND, MISSING_DEFAULT));
    }
    let key = if key == "default" { s.default_route.as_str() } else { key };
    if let Some(r) = s.route(Some(key)) {
        return Ok(r);
    }
    let hits: Vec<&Route> = s.routes.iter().filter(|r| same(&r.name(), key) || same(&r.choice_name(), key)).collect();
    match hits.as_slice() {
        [one] => Ok(one),
        [] => Err(Reply::fail(NOT_FOUND, format!("No route {key} (unbraid route list)"))),
        many => Err(Reply::fail(
            FAILED,
            format!(
                "{} routes are called {key}: give one's id ({})",
                many.len(),
                many.iter().map(|r| r.id.as_str()).collect::<Vec<_>>().join(", ")
            ),
        )),
    }
}

/// What an app or a website can be set to: "direct", "block", or a route by its id or name.
pub(super) fn exit_id(s: &Setup, key: &str) -> Result<String, Reply> {
    match [DIRECT, BLOCK].into_iter().find(|word| key.eq_ignore_ascii_case(word)) {
        Some(word) => Ok(word.into()),
        None => find_route(s, key).map(|r| r.id.clone()),
    }
}

/// Why `target` ([`Setup::proxy_refused`]) can't go through `t`.
pub(super) fn refused(s: &Setup, target: &str, t: &Target) -> Option<String> {
    match t {
        Target::Own(v) => s.proxy_refused(target, v),
        _ => None,
    }
}

/// Sends `target` ([`Ui::add_nb_exit`]) out through NetBird exit node `node`: the route's id, or why not.
pub(super) fn nb_exit(ui: &Ui, target: &str, node: &str, name: &str) -> Result<String, Reply> {
    if let Some(why) = ui.nb_refused(target, node) {
        return Err(Reply::fail(FAILED, why));
    }
    ui.add_nb_exit(target, node, name).ok_or_else(|| Reply::fail(FAILED, "Couldn't use that exit node"))
}

/// How many of `list` (the apps or the websites) are on route `r`.
fn on(list: &IndexMap<String, String>, r: &Route) -> usize {
    list.values().filter(|v| **v == r.id).count()
}

/// The route `r` goes through first, in words: "Netherlands, one tunnel"; none when it goes straight to its server.
fn entry_text(s: &Setup, r: &Route) -> Option<String> {
    let via = r.via.as_deref()?;
    let one = if r.via_native { ", one tunnel" } else { "" };
    Some(s.route(Some(via)).map_or_else(|| "a route that no longer exists".into(), |e| format!("{}{one}", e.name())))
}

/// What the command line shows of a route: never its keys or passwords.
fn route_json(s: &Setup, r: &Route) -> Value {
    let l = &r.loc;
    json!({
        "id": r.id, "name": r.name(), "via": r.source(), "code": r.code(), "default": s.default_route == r.id,
        "provider": (!r.imported()).then_some(&l.provider), "country": l.country, "country_code": l.country_code,
        "city": l.city.as_deref().or(l.pin_city()), "server": l.pinned.as_ref().map(|p| &p.name), "group": l.group,
        "protocol": l.protocol,
        "own_server": r.own, "tailscale_exit": r.ts_exit, "netbird_exit": r.nb_exit,
        "destinations": r.destinations,
        "vpn_dns": r.vpn_dns, "protection": r.filter, "protected": s.protects(r), "apps": on(&s.apps, r),
        "websites": on(&s.sites, r),
        "check_internet": r.own_server().then(|| r.checks_internet()),
        // "via" is who carries it: the route it goes through first is its entry, as the window calls it.
        "entry": r.via, "one_tunnel": r.via_native,
    })
}

pub(super) fn route(ui: &Arc<Ui>, c: &RouteCmd, req: &Request) -> Reply {
    let s = match as_shown(ui, req.profile.as_deref()) {
        Ok(s) => s,
        Err(e) => return e,
    };
    match c {
        RouteCmd::List => {
            let hidden = ui.store().current().hidden_routes(req.profile.as_deref());
            let shown: Vec<&Route> = s.routes.iter().filter(|r| !hidden.contains(&r.id)).collect();
            let rows: Vec<Vec<String>> = shown
                .iter()
                .map(|r| {
                    let mut place =
                        if r.imported() { r.source() } else { format!("{} · {}", r.source(), r.loc.label()) };
                    if let Some(entry) = entry_text(&s, r) {
                        place += &format!(", through {entry}");
                    }
                    vec![
                        if s.default_route == r.id { "*".into() } else { String::new() },
                        r.id.clone(),
                        r.name(),
                        place,
                        on(&s.apps, r).to_string(),
                        on(&s.sites, r).to_string(),
                        r.destinations.join(", "),
                    ]
                })
                .collect();
            let mut text = table(&["", "ID", "NAME", "VIA", "APPS", "WEBSITES", "DOMAINS AND NETWORKS"], &rows);
            if s.default_route == DIRECT {
                text.push_str("\nDefault: Direct");
            } else if s.default_missing() {
                text.push_str(&format!("\n{MISSING_DEFAULT}"));
            }
            let lost = s.apps_on_missing();
            if !lost.is_empty() {
                text.push_str(&format!("\n{} ({})", missing_apps_text(lost.len()), lost.join(", ")));
            }
            let sites = s.sites_on_missing();
            if !sites.is_empty() {
                text.push_str(&format!("\n{MISSING_SITES} ({})", sites.join(", ")));
            }
            let data: Vec<Value> = shown.iter().map(|r| route_json(&s, r)).collect();
            Reply::ok(text).with(json!({
                "default": s.default_route, "default_missing": s.default_missing(), "apps_on_missing": lost,
                "websites_on_missing": sites, "routes": data,
            }))
        }
        RouteCmd::Add { place: p, default } => {
            let t = match place(ui, p) {
                Ok(t) => t,
                Err(r) => return r,
            };
            if let Some(why) = refused(&s, if *default { "default" } else { "" }, &t) {
                return Reply::fail(FAILED, why);
            }
            change(ui, req, || {
                // A new route, then the default if asked: the window's New route and Make default.
                let id = match t {
                    Target::Loc(l) => ui.add_route(&l),
                    Target::Own(v) => ui.use_server("", &v),
                    Target::Node { ip, name } => {
                        if let Some(why) = ui.ts_refused("", &ip) {
                            return Reply::fail(FAILED, why);
                        }
                        ui.add_ts_exit("", &ip, name.as_deref());
                        let s = ui.shown();
                        s.routes
                            .iter()
                            .find(|r| straight_exit(r) && r.ts_exit.as_deref() == Some(ip.as_str()))
                            .map(|r| r.id.clone())
                            .unwrap_or_default()
                    }
                    Target::NbNode { id, name } => match nb_exit(ui, "", &id, &name) {
                        Ok(route) => route,
                        Err(why) => return why,
                    },
                };
                if *default {
                    ui.set_default(&id);
                }
                Reply::ok(id.clone()).with(json!({ "id": id }))
            })
        }
        RouteCmd::Set { route: key, place: p } => {
            let r = match find_route(&s, key) {
                Ok(r) => r.id.clone(),
                Err(e) => return e,
            };
            let t = match place(ui, p) {
                Ok(t) => t,
                Err(e) => return e,
            };
            if let Some(why) = refused(&s, &r, &t) {
                return Reply::fail(FAILED, why);
            }
            change(ui, req, || {
                let own = ui.own_route(&r);
                match t {
                    Target::Loc(l) => ui.set_location(&own, &l, None),
                    Target::Own(v) => {
                        ui.use_server(&own, &v);
                    }
                    Target::Node { ip, name } => {
                        if let Some(why) = ui.ts_refused(&own, &ip) {
                            return Reply::fail(FAILED, why);
                        }
                        ui.add_ts_exit(&own, &ip, name.as_deref());
                    }
                    Target::NbNode { id, name } => {
                        if let Err(why) = nb_exit(ui, &own, &id, &name) {
                            return why;
                        }
                    }
                }
                Reply::ok(own.clone()).with(json!({ "id": own }))
            })
        }
        RouteCmd::Default { route: key } => {
            let id = if key.eq_ignore_ascii_case(DIRECT) {
                DIRECT.to_string()
            } else {
                match find_route(&s, key) {
                    Ok(r) => r.id.clone(),
                    Err(e) => return e,
                }
            };
            if let Some(why) = s.needs_program(&id) {
                return Reply::fail(FAILED, why);
            }
            change(ui, req, || {
                ui.set_default(&id);
                Reply::ok("")
            })
        }
        RouteCmd::Rename { route: key, name } => match find_route(&s, key) {
            Err(e) => e,
            Ok(r) if !r.imported() => {
                Reply::fail(FAILED, "Only a route on one of your own servers or an exit node can be renamed")
            }
            Ok(_) if !logic::valid("server:", name) => Reply::fail(USAGE, "The name is empty"),
            Ok(r) => {
                ui.rename_route(&r.id, name);
                Reply::ok("")
            }
        },
        RouteCmd::Destinations { route: key, set, clear, vpn_dns } => {
            let r = match find_route(&s, key) {
                Ok(r) => r,
                Err(e) => return e,
            };
            let text = match (set, clear) {
                (_, true) => String::new(),
                (Some(t), _) => t.clone(),
                (None, false) if vpn_dns.is_some() => r.destinations.join(" "),
                (None, false) => {
                    let mut shown = r.destinations.join("\n");
                    if r.vpn_dns && !shown.is_empty() {
                        shown += "\nLooked up with this VPN's own DNS";
                    }
                    return Reply::ok(shown)
                        .with(json!({ "id": r.id, "destinations": r.destinations, "vpn_dns": r.vpn_dns }));
                }
            };
            let vpn_dns = vpn_dns.map_or(r.vpn_dns, |s| s.on());
            let Some(d) = crate::compiler::destinations(&text) else {
                return Reply::fail(
                    USAGE,
                    "Domains like corp.example.com, or IPv4 networks like 10.20.0.0/16 (/8 or narrower, not this computer's own or multicast)",
                );
            };
            if let Some(why) = s.needs_program(&r.id).filter(|_| !d.is_empty()) {
                return Reply::fail(FAILED, why);
            }
            change(ui, req, || {
                ui.set_destinations(&r.id, &text, vpn_dns);
                Reply::ok("").with(json!({ "destinations": d, "vpn_dns": vpn_dns }))
            })
        }
        RouteCmd::Via { route: key, entry, one_tunnel } => {
            let r = match find_route(&s, key) {
                Ok(r) => r,
                Err(e) => return e,
            };
            let via = match entry.as_deref() {
                None => {
                    let text = entry_text(&s, r).unwrap_or_else(|| "Straight to the server".into());
                    return Reply::ok(text).with(json!({ "id": r.id, "entry": r.via, "one_tunnel": r.via_native }));
                }
                Some(off) if off.eq_ignore_ascii_case("off") => None,
                Some(e) => match find_route(&s, e) {
                    Ok(e) => Some(e.id.clone()),
                    Err(e) => return e,
                },
            };
            if let Err(why) = s.with_via(&r.id, via.as_deref(), *one_tunnel) {
                return Reply::fail(FAILED, why);
            }
            change(ui, req, || {
                let own = ui.own_route(&r.id);
                if let Err(why) = ui.set_via(&own, via.as_deref(), *one_tunnel) {
                    return Reply::fail(FAILED, why);
                }
                Reply::ok("").with(json!({ "id": own, "entry": via, "one_tunnel": *one_tunnel && via.is_some() }))
            })
        }
        RouteCmd::CheckInternet { route: key, on } => match find_route(&s, key) {
            Err(e) => e,
            Ok(r) if !r.own_server() => {
                Reply::fail(FAILED, "Only a route on one of your own servers has this check; a provider's always has")
            }
            Ok(r) => {
                ui.set_check_internet(&r.id, on.on());
                Reply::ok("")
            }
        },
        RouteCmd::Protection { route: key, setting } => match find_route(&s, key) {
            Err(e) => e,
            Ok(r) if r.imported() => Reply::fail(
                FAILED,
                "Protection is set on a provider's routes; your own servers use the DNS filter (unbraid dns)",
            ),
            Ok(r) => {
                let page = s.opt(&r.loc.provider, providers::PROTECT).as_deref() == Some("on");
                ui.set_filter(
                    &r.id,
                    match setting {
                        Protection::On => true,
                        Protection::Off => false,
                        Protection::Provider => page,
                    },
                );
                Reply::ok("")
            }
        },
        RouteCmd::Remove { route: key } => match find_route(&s, key) {
            Err(e) => e,
            Ok(r) => {
                // Said once it is done: the command was the answer the window asks for.
                let text = remove_text(&ui.store().current(), &r.id);
                match ui.remove_route(&r.id) {
                    Some(refused) => Reply::fail(FAILED, refused.text()),
                    None => Reply::ok(text),
                }
            }
        },
        RouteCmd::Drop { .. } if req.profile.is_none() => {
            Reply::fail(USAGE, "drop takes a route out of a profile: add --profile NAME")
        }
        RouteCmd::Drop { route: key } => match find_route(&s, key) {
            Err(e) => e,
            Ok(r) if r.id == s.default_route => {
                let profiles = req.profile.iter().cloned().collect();
                Reply::fail(FAILED, CarriesDefault { name: r.name(), live: false, profiles }.text())
            }
            Ok(r) => change(ui, req, || {
                ui.drop_route(&r.id);
                let gone = ui.store().current().route(Some(&r.id)).is_none();
                Reply::ok(if gone { UNLISTED } else { "" })
            }),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cli::serve::answer;
    use crate::cli::serve::tests::{ask, at, nord};
    use crate::limits::LIMIT_OPT;
    use crate::model::{Location, Profile, Server};
    use crate::ui::tests::base;
    use indexmap::IndexMap;

    /// The internet check of a route on an own server, as its sheet's switch: shown in the list, and refused for a
    /// provider's route.
    #[test]
    fn the_internet_check_is_an_own_servers() {
        let mut s = base();
        s.routes.push(Route {
            wg: Some(crate::model::WgPeer::new("Lab", "k", vec![], "p", "h.example:51820", vec!["10.0.0.0/8".into()])),
            ..Route::new("lab", Location::default())
        });
        let w = nord(s);
        let check = |route: &str, on| ask(&w, Cmd::Route(RouteCmd::CheckInternet { route: route.into(), on }));
        let listed = || {
            let l = ask(&w, Cmd::Route(RouteCmd::List));
            let of = |id: &str| l.data["routes"].as_array().unwrap().iter().find(|r| r["id"] == id).unwrap().clone();
            (of("lab")["check_internet"].clone(), of("nl")["check_internet"].clone())
        };
        assert_eq!((json!(false), Value::Null), listed()); // it only reaches a private network
        assert_eq!(OK, check("Lab", Switch::On).code);
        assert_eq!((json!(true), Value::Null), listed());
        assert_eq!(FAILED, check("nl", Switch::On).code);
        assert_eq!(None, w.setup().route(Some("nl")).unwrap().check_internet);
        assert_eq!(NOT_FOUND, check("gone", Switch::Off).code);
    }

    /// A route goes through another one first, or straight to its server again: shown by the command and in the list, asked
    /// about over the provider's limit, and refused with the reason when it can't.
    #[test]
    fn a_route_goes_through_another_first() {
        let mut s = base();
        s.routes.push(Route::new("it", Location::country("nord", 106, "IT", "Italy")));
        s.routes.push(Route { ts_exit: Some("100.64.0.9".into()), ..Route::new("ts", Location::default()) });
        let w = nord(s);
        let via = |route: &str, entry: Option<&str>, one_tunnel: bool| {
            ask(&w, Cmd::Route(RouteCmd::Via { route: route.into(), entry: entry.map(str::to_string), one_tunnel }))
        };
        let entry = |id: &str| w.setup().route(Some(id)).unwrap().via.clone();
        assert_eq!("Straight to the server", via("us", None, false).text);
        let r = via("United States", Some("Italy"), false);
        assert_eq!((OK, json!("it")), (r.code, r.data["entry"].clone()), "{}", r.text);
        let r = via("us", None, false);
        assert_eq!(
            ("Italy", json!("it"), json!(false)),
            (r.text.as_str(), r.data["entry"].clone(), r.data["one_tunnel"].clone())
        );
        let list = ask(&w, Cmd::Route(RouteCmd::List));
        assert!(list.text.contains("Nord · United States, through Italy"), "{}", list.text);
        assert_eq!(
            (json!("it"), json!(false)),
            (list.data["routes"][1]["entry"].clone(), list.data["routes"][1]["one_tunnel"].clone())
        );

        for (route, to, one, code, why) in [
            ("nl", "gone", false, NOT_FOUND, "No route gone"),
            ("nl", "nl", false, FAILED, "straight to its server only"),
            ("nl", "us", false, FAILED, "straight to its server only"),
            ("nl", "ts", false, FAILED, "Tailscale exit"),
            ("nl", "it", true, FAILED, "One-tunnel multi-hop needs"),
            ("ts", "nl", false, FAILED, "WireGuard routes only"),
            ("it", "nl", false, FAILED, "United States can go through a route that goes straight to its server only"),
        ] {
            let r = via(route, Some(to), one);
            assert_eq!(code, r.code, "{route} through {to}: {}", r.text);
            assert!(r.text.contains(why), "{route} through {to}: {}", r.text);
            assert_ne!(Some(to.to_string()), entry(route));
        }
        assert_eq!(OK, via("us", Some("off"), false).code);
        assert_eq!(None, entry("us"));

        let mut s = base();
        s.opts.insert("nord".into(), IndexMap::from([(LIMIT_OPT.to_string(), "1".to_string())]));
        let w = nord(s);
        let cmd = || Cmd::Route(RouteCmd::Via { route: "default".into(), entry: Some("us".into()), one_tunnel: false });
        assert_eq!(ASK, ask(&w, cmd()).code, "a second NordVPN tunnel");
        assert_eq!(None, w.setup().routes[0].via);
        let r = answer(&w.ui, Request { cmd: cmd(), profile: None, over_limit: Some(OverLimit::Apply) });
        assert_eq!((OK, Some("us")), (r.code, w.setup().routes[0].via.as_deref()), "{}", r.text);
    }

    /// For a profile not in use, a route shared with others is copied first: theirs goes where it went.
    #[test]
    fn a_via_of_a_saved_profile_is_its_own() {
        let mut s = base();
        s.profiles = vec![Profile::new("Home", "us"), Profile::new("Trip", "nl")];
        let w = nord(Setup { profile: Some("Home".into()), default_route: "us".into(), added: vec!["nl".into()], ..s });
        let cmd = Cmd::Route(RouteCmd::Via { route: "default".into(), entry: Some("us".into()), one_tunnel: false });
        let r = answer(&w.ui, Request { cmd, profile: Some("Trip".into()), over_limit: None });
        assert_eq!(OK, r.code, "{}", r.text);
        let s = w.setup();
        let trip = &s.profiles.iter().find(|p| p.name == "Trip").unwrap().default_route;
        assert_ne!("nl", trip);
        assert_eq!(
            (Some("us"), None),
            (s.route(Some(trip)).unwrap().via.as_deref(), s.route(Some("nl")).unwrap().via.as_deref())
        );
    }

    /// The command line adds, points, names and removes routes on the window's own model: the window sees each
    /// change, made as its picker and menus make it.
    #[test]
    fn routes_change_as_the_window_changes_them() {
        let w = nord(base());
        let r = ask(
            &w,
            Cmd::Route(RouteCmd::Add { place: Place { city: Some("berlin".into()), ..at("de") }, default: false }),
        );
        assert_eq!(OK, r.code, "{}", r.text);
        let id = r.data["id"].as_str().unwrap().to_string();
        let added = w.setup().route(Some(&id)).cloned().unwrap();
        assert_eq!((Some("DE"), Some("Berlin")), (added.loc.country_code.as_deref(), added.loc.city.as_deref()));

        assert_eq!(OK, ask(&w, Cmd::Route(RouteCmd::Default { route: "Germany".into() })).code, "by its name");
        assert_eq!(id, w.setup().default_route);
        let list = ask(&w, Cmd::Route(RouteCmd::List));
        assert_eq!(json!(id), list.data["default"]);
        assert!(list.text.contains("Germany"), "{}", list.text);

        let edit = |set: Option<&str>, vpn_dns: Option<Switch>| {
            Cmd::Route(RouteCmd::Destinations {
                route: id.clone(),
                set: set.map(str::to_string),
                clear: false,
                vpn_dns,
            })
        };
        let set = |t: &str| edit(Some(t), None);
        assert_eq!(USAGE, ask(&w, set("10.0.0.0/4")).code, "wider than /8");
        assert_eq!(OK, ask(&w, set("*.Example.com, 10.1.2.3/16")).code);
        assert_eq!(vec!["example.com", "10.1.0.0/16"], w.setup().route(Some(&id)).unwrap().destinations);
        assert_eq!("example.com\n10.1.0.0/16", ask(&w, edit(None, None)).text);
        // Its VPN's own DNS for them: switched without retyping the list, kept when the list changes.
        assert_eq!(OK, ask(&w, edit(None, Some(Switch::On))).code);
        assert_eq!(OK, ask(&w, set("example.com")).code);
        let shown = ask(&w, edit(None, None));
        assert_eq!(
            (json!(["example.com"]), json!(true)),
            (shown.data["destinations"].clone(), shown.data["vpn_dns"].clone())
        );
        assert_eq!("example.com\nLooked up with this VPN's own DNS", shown.text);

        assert_eq!(NOT_FOUND, ask(&w, Cmd::Route(RouteCmd::Remove { route: "nowhere".into() })).code);
        assert_eq!(NOT_FOUND, ask(&w, Cmd::Route(RouteCmd::Add { place: at("Atlantis"), default: false })).code);
        assert_eq!(OK, ask(&w, Cmd::Route(RouteCmd::Default { route: "direct".into() })).code);
        assert_eq!(OK, ask(&w, Cmd::Route(RouteCmd::Remove { route: id.clone() })).code);
        assert!(w.setup().route(Some(&id)).is_none());
    }

    /// A route that carries a default, in use or in a saved profile, isn't removed, nor dropped from that profile; one
    /// that goes says whose choices went with it.
    #[test]
    fn a_default_is_not_removed() {
        let mut s = base();
        s.routes.push(Route::new("it", Location::country("nord", 106, "IT", "Italy")));
        s.default_route = "us".into();
        s.apps = IndexMap::from([("firefox".to_string(), "it".to_string())]);
        s.profiles = vec![Profile::new("Trip", "nl"), Profile::with_apps("Home", "us", &[("spotify", "it")])];
        let w = nord(s);
        let remove = |id: &str| ask(&w, Cmd::Route(RouteCmd::Remove { route: id.into() }));
        let r = remove("us");
        assert_eq!(FAILED, r.code);
        assert!(r.text.contains("carries your default route"), "{}", r.text);
        let r = remove("nl");
        assert_eq!(FAILED, r.code);
        assert!(r.text.contains("carries the default route of Trip"), "{}", r.text);
        let drop = Request {
            cmd: Cmd::Route(RouteCmd::Drop { route: "nl".into() }),
            profile: Some("Trip".into()),
            over_limit: None,
        };
        assert_eq!(FAILED, answer(&w.ui, drop).code);
        assert_eq!(3, w.setup().routes.len());
        let r = remove("it");
        assert_eq!(OK, r.code);
        assert!(r.text.starts_with("1 app chose it") && r.text.contains("It also goes from Home."), "{}", r.text);
        assert!(w.setup().apps.is_empty() && w.setup().profiles[1].apps.is_empty());
        assert_eq!("us", w.setup().default_route);
    }

    /// While a removal under way holds a route (Tailscale's sign-out), a command that would make it a default, one way
    /// or another, says that it didn't.
    #[test]
    fn a_held_route_is_not_made_the_default() {
        let mut s = base();
        s.routes.push(Route { ts_exit: Some("100.64.0.9".into()), ..Route::new("ts", Location::default()) });
        let w = nord(s);
        let exits = |s: &Setup| s.routes.iter().filter(|r| r.ts_exit.is_some()).map(|r| r.id.clone()).collect();
        let hold = w.ui.store().reserve(exits, "Tailscale").expect("no default");
        let node = || Place { tailscale_exit: Some("100.64.0.9".into()), ..Place::default() };
        let default = || RouteCmd::Default { route: "ts".into() };
        for cmd in [
            default(),
            RouteCmd::Set { route: "default".into(), place: node() },
            RouteCmd::Add { place: node(), default: true },
        ] {
            let r = ask(&w, Cmd::Route(cmd.clone()));
            assert_eq!(FAILED, r.code, "{cmd:?}: {}", r.text);
            assert!(r.text.contains("a route that is being removed"), "{}", r.text);
            assert_eq!("nl", w.setup().default_route);
        }
        assert_eq!(OK, ask(&w, Cmd::Route(RouteCmd::Default { route: "us".into() })).code, "any other still can be");
        drop(hold);
        assert_eq!(OK, ask(&w, Cmd::Route(default())).code);
        assert_eq!("ts", w.setup().default_route);
    }

    /// A new exit route is the one named and made the default, not one on the same node left with a Via, which can't run.
    #[test]
    fn a_new_exit_is_never_one_left_with_a_via() {
        let mut s = base();
        let stuck = Route {
            ts_exit: Some("100.64.0.9".into()),
            via: Some("nl".into()),
            ..Route::new("ts", Location::default())
        };
        s.routes.push(stuck.clone());
        let w = nord(s);
        let place = Place { tailscale_exit: Some("100.64.0.9".into()), ..Place::default() };
        let r = ask(&w, Cmd::Route(RouteCmd::Add { place, default: true }));
        assert_eq!(OK, r.code, "{}", r.text);
        let s = w.setup();
        let new = s.route(r.data["id"].as_str()).unwrap();
        assert_eq!((Some("100.64.0.9"), None), (new.ts_exit.as_deref(), new.via.as_deref()));
        assert_eq!((&new.id, Some(&stuck)), (&s.default_route, s.route(Some("ts"))));
    }

    /// Taken out of the last profile that lists it, a route goes, and the answer says so. The entry of a listed one stays.
    #[test]
    fn a_route_leaving_its_last_profile_goes() {
        let mut s = base()
            .save_as("Home")
            .add("Trip", true)
            .editing(Some("Trip"), |p| Profile { default_route: "nl".into(), added: vec!["us".into()], ..p })
            .editing(None, |p| Profile { added: vec![], ..p });
        for (via, said, left) in [(None, UNLISTED, 1), (Some("us"), "", 2)] {
            s.routes[0].via = via.map(Into::into);
            let w = nord(s.clone());
            let drop = Request {
                cmd: Cmd::Route(RouteCmd::Drop { route: "us".into() }),
                profile: Some("Trip".into()),
                over_limit: None,
            };
            let r = answer(&w.ui, drop);
            assert_eq!((OK, said), (r.code, r.text.as_str()));
            assert_eq!(left, w.setup().routes.len());
        }
    }

    /// A route pinned to a server is found by the server, as the lists name it, and by its country while that is enough.
    #[test]
    fn a_pinned_route_is_found_by_its_server() {
        let mut s = base();
        let pin = |name: &str| Some(Server { name: name.into(), ..Default::default() });
        s.routes[1].loc.pinned = pin("us-123");
        assert_eq!("us-123", s.route_name("us"));
        for key in ["us-123", "US-123", "United States", "us"] {
            assert_eq!(Ok("us"), find_route(&s, key).map(|r| r.id.as_str()).map_err(|e| e.text), "{key}");
        }
        s.routes[0].loc = Location { pinned: pin("us-456"), ..s.routes[1].loc.clone() };
        assert_eq!(Ok("nl"), find_route(&s, "us-456").map(|r| r.id.as_str()).map_err(|e| e.text));
        assert!(find_route(&s, "United States").is_err_and(|e| e.text.contains("(nl, us)")));
    }

    /// A default or an app's route that no longer exists is said, and another default can be chosen.
    #[test]
    fn missing_routes_are_said() {
        let mut s = base();
        s.default_route = "gone".into();
        s.apps = IndexMap::from([("firefox".to_string(), "lost".to_string())]);
        let w = nord(s);
        let r = ask(&w, Cmd::Route(RouteCmd::List));
        assert_eq!(
            (json!(true), json!(["firefox"])),
            (r.data["default_missing"].clone(), r.data["apps_on_missing"].clone())
        );
        assert!(r.text.contains("The default route no longer exists") && r.text.contains("(firefox)"), "{}", r.text);
        let r = ask(&w, Cmd::Route(RouteCmd::Set { route: "default".into(), place: at("de") }));
        assert_eq!(NOT_FOUND, r.code);
        assert_eq!(OK, ask(&w, Cmd::Route(RouteCmd::Default { route: "nl".into() })).code);
        assert_eq!(json!(false), ask(&w, Cmd::Route(RouteCmd::List)).data["default_missing"]);
    }

    /// On the profile in use, a route added with --default is the default, for a provider's place and a Tailscale
    /// exit alike; over the provider's limit it waits for --over-limit like any change.
    #[test]
    fn a_route_added_as_default_is_the_default() {
        let w = nord(base());
        let r = ask(&w, Cmd::Route(RouteCmd::Add { place: at("de"), default: true }));
        assert_eq!(OK, r.code, "{}", r.text);
        let de = r.data["id"].as_str().unwrap().to_string();
        assert_eq!(
            (de.as_str(), Some("DE")),
            (w.setup().default_route.as_str(), w.setup().route(Some(&de)).and_then(|r| r.loc.country_code.as_deref()))
        );
        let node = Place { tailscale_exit: Some("100.64.0.9".into()), ..Place::default() };
        let r = ask(&w, Cmd::Route(RouteCmd::Add { place: node, default: true }));
        assert_eq!(OK, r.code, "{}", r.text);
        let ts = w.setup().default_route;
        assert_eq!(Some("100.64.0.9"), w.setup().route(Some(&ts)).and_then(|r| r.ts_exit.as_deref()));

        let mut s = base();
        s.opts.insert("nord".into(), IndexMap::from([(LIMIT_OPT.to_string(), "1".to_string())]));
        s.default_route = DIRECT.into();
        s.apps = IndexMap::from([("firefox".to_string(), "us".to_string())]);
        let w = nord(s);
        let add = || Cmd::Route(RouteCmd::Add { place: at("de"), default: true });
        assert_eq!(ASK, ask(&w, add()).code, "a second NordVPN route in use");
        assert_eq!(DIRECT, w.setup().default_route);
        let r = answer(&w.ui, Request { cmd: add(), profile: None, over_limit: Some(OverLimit::Apply) });
        assert_eq!(OK, r.code, "{}", r.text);
        assert_eq!(r.data["id"].as_str(), Some(w.setup().default_route.as_str()));
    }
}
