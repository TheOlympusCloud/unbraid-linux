//! `unbraid app`: the installed apps and the route each takes.

use super::place::{Target, place, same};
use super::route::{exit_id, nb_exit};
use super::serve::{as_shown, change, table, until};
use super::*;
use crate::model::DIRECT;
use crate::ui::{Ui, apps as apps_logic};
use serde_json::json;
use std::sync::Arc;

// Parsed once per run: a variant's size doesn't matter.
#[allow(clippy::large_enum_variant)]
#[derive(Subcommand, Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(rename_all = "kebab-case")]
pub enum AppCmd {
    /// The installed apps and the route each takes (after unbraid consent apps)
    List {
        /// System apps too
        #[arg(long)]
        all: bool,
    },
    /// Give an app a route ("default" to follow the default, "direct" to skip the VPN, "block" to refuse all it
    /// sends), or a new route at a place
    ///
    /// A blocked app still reaches devices on your local network and the networks of another VPN beside unbraid, and
    /// names it looks up through the system may still be looked up: those lookups can't be tied to the app.
    Set {
        /// The app: its key (unbraid app list) or name
        app: String,
        /// The route: its id or name, "default", "direct" or "block"
        #[arg(required_unless_present_any = ["provider", "own", "tailscale_exit", "netbird_exit"])]
        route: Option<String>,
        #[command(flatten)]
        place: Place,
    },
    /// Add a program without a desktop entry (a command-line tool, a game) by its file
    AddProgram { file: PathBuf },
    /// For an app set to Direct: whether its lookups go through unbraid's DNS filter
    Filter { app: String, switch: Switch },
}

/// The installed apps, read once the user agreed to it.
fn installed(ui: &Arc<Ui>) -> Result<Vec<apps_logic::AppInfo>, Reply> {
    if !*ui.disclosed.borrow() {
        return Err(Reply::fail(ASK, "unbraid reads your installed apps only once you agree: unbraid consent apps"));
    }
    if ui.apps.borrow().is_empty() {
        ui.refresh_apps();
        until(Duration::from_secs(20), || !ui.apps.borrow().is_empty());
    }
    Ok(ui.apps.borrow().clone())
}

fn find_app<'a>(apps: &'a [apps_logic::AppInfo], key: &str) -> Result<&'a apps_logic::AppInfo, Reply> {
    if let Some(a) = apps.iter().find(|a| a.pkg == key) {
        return Ok(a);
    }
    let hits: Vec<&apps_logic::AppInfo> = apps.iter().filter(|a| same(&a.label, key)).collect();
    match hits.as_slice() {
        [one] => Ok(one),
        [] => Err(Reply::fail(NOT_FOUND, format!("No app {key} (unbraid app list)"))),
        many => Err(Reply::fail(
            FAILED,
            format!(
                "{} apps are called {key}: give one's key ({})",
                many.len(),
                many.iter().map(|a| a.pkg.as_str()).collect::<Vec<_>>().join(", ")
            ),
        )),
    }
}

pub(super) fn app(ui: &Arc<Ui>, c: &AppCmd, req: &Request) -> Reply {
    if let AppCmd::AddProgram { file } = c {
        let before = ui.notice.borrow().clone();
        return match ui.rt().block_on(ui.add_program(file.clone())) {
            Some(key) => Reply::ok(key.clone()).with(json!({ "app": key })),
            None => {
                let why = ui.notice.borrow().clone().filter(|n| Some(n) != before.as_ref());
                ui.notice.send_replace(before);
                Reply::fail(FAILED, why.unwrap_or_else(|| "Couldn't add that program".into()))
            }
        };
    }
    let s = match as_shown(ui, req.profile.as_deref()) {
        Ok(s) => s,
        Err(e) => return e,
    };
    let apps = match installed(ui) {
        Ok(a) => a,
        Err(e) => return e,
    };
    match c {
        AppCmd::List { all } => {
            // An app that runs as another's program takes that one's route, as the window shows it.
            let route_of = |a: &apps_logic::AppInfo| s.route_of(a.follows(&s).unwrap_or(&a.pkg));
            let own = |a: &apps_logic::AppInfo| s.apps.contains_key(&a.pkg) || a.follows(&s).is_some();
            let shown: Vec<&apps_logic::AppInfo> = apps.iter().filter(|a| *all || !a.system).collect();
            let rows: Vec<Vec<String>> = shown
                .iter()
                .map(|a| {
                    let r = route_of(a);
                    let via = if !a.routable {
                        "default (can't be told apart)".into()
                    } else if r.is_empty() {
                        "Not set".into()
                    } else {
                        s.route_name(&r)
                    };
                    let via = match a.follows(&s) {
                        Some(k) => format!("{via} (with {k})"),
                        None if !own(a) && a.routable => format!("{via} (default)"),
                        None => via,
                    };
                    vec![a.pkg.clone(), a.label.clone(), a.kind.into(), via]
                })
                .collect();
            let data: Vec<Value> = shown
                .iter()
                .map(|a| {
                    json!({ "app": a.pkg, "name": a.label, "kind": a.kind, "system": a.system, "routable": a.routable,
                    "route": route_of(a), "exception": own(a), "with": a.follows(&s),
                    "filter_lookups": s.prefs.filter.through(&a.pkg) })
                })
                .collect();
            Reply::ok(table(&["APP", "NAME", "KIND", "ROUTE"], &rows)).with(json!(data))
        }
        AppCmd::Set { app: key, route: r, place: p } => {
            let a = match find_app(&apps, key) {
                Ok(a) => a,
                Err(e) => return e,
            };
            if !a.routable {
                return Reply::fail(
                    FAILED,
                    format!("{} can't be told apart from other programs, so it follows the default route", a.label),
                );
            }
            if let Some(why) = s.stays_direct(&a.pkg).filter(|_| r.as_deref().is_none_or(|r| !same(r, DIRECT))) {
                return Reply::fail(FAILED, why);
            }
            if p.given() {
                let (target, t) = match place(ui, p) {
                    Err(e) => return e,
                    Ok(t) => (format!("app:{}", a.pkg), t),
                };
                return change(ui, req, || {
                    match t {
                        Target::Loc(l) => ui.add_route_for(&a.pkg, &l),
                        Target::Own(v) => {
                            ui.use_server(&target, &v);
                        }
                        Target::Node { ip, name } => {
                            if let Some(why) = ui.ts_refused(&target, &ip) {
                                return Reply::fail(FAILED, why);
                            }
                            ui.add_ts_exit(&target, &ip, name.as_deref());
                        }
                        Target::NbNode { id, name } => {
                            if let Err(why) = nb_exit(ui, &target, &id, &name) {
                                return why;
                            }
                        }
                    }
                    Reply::ok("")
                });
            }
            let r = r.as_deref().unwrap_or("default");
            let to = match r {
                "default" => None,
                k => match exit_id(&s, k) {
                    Ok(id) => Some(id),
                    Err(e) => return e,
                },
            };
            change(ui, req, || {
                ui.assign(&a.pkg, to.as_deref());
                Reply::ok("")
            })
        }
        AppCmd::Filter { app: key, switch } => {
            let a = match find_app(&apps, key) {
                Ok(a) => a,
                Err(e) => return e,
            };
            if s.prefs.filter.servers().is_empty() {
                return Reply::fail(FAILED, "Choose a DNS filter first: unbraid dns set");
            }
            if s.prefs.filter.through(&a.pkg) != switch.on() {
                ui.set_prefs(|p| apps_logic::filter_lookups(p, &a.pkg));
            }
            Reply::ok("")
        }
        AppCmd::AddProgram { .. } => unreachable!(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cli::serve::answer;
    use crate::cli::serve::tests::{ask, nord};
    use crate::limits::LIMIT_OPT;
    use crate::model::{OwnServer, Socks5Profile};
    use crate::ui::tests::base;
    use indexmap::IndexMap;

    /// Over a provider's connection limit nothing changes without an answer; --over-limit apply gives it.
    #[test]
    fn the_limit_asks_first() {
        let mut s = base();
        s.opts.insert("nord".into(), IndexMap::from([(LIMIT_OPT.to_string(), "1".to_string())]));
        s.default_route = "us".into();
        let w = nord(s);
        w.ui.disclosed.send_replace(true);
        w.ui.apps.send_replace(vec![apps_logic::AppInfo::new("firefox", "Firefox")]);
        let set = || Cmd::App(AppCmd::Set { app: "Firefox".into(), route: Some("nl".into()), place: Place::default() });
        let r = ask(&w, set());
        assert_eq!(ASK, r.code, "{}", r.text);
        assert!(r.text.contains("--over-limit apply"), "{}", r.text);
        assert!(w.setup().apps.is_empty() && w.ui.limit_ask.borrow().is_none(), "nothing changed, nothing left asking");
        let r = answer(&w.ui, Request { cmd: set(), profile: None, over_limit: Some(OverLimit::Apply) });
        assert_eq!(OK, r.code, "{}", r.text);
        assert_eq!(Some("nl"), w.setup().apps.get("firefox").map(String::as_str));
    }

    /// "block", however it is written, is a choice of its own: the list says so, and "default" ends it.
    #[test]
    fn an_app_can_be_blocked() {
        let w = nord(base().save_as("Home"));
        w.ui.disclosed.send_replace(true);
        w.ui.apps.send_replace(vec![apps_logic::AppInfo::new("firefox", "Firefox")]);
        let set =
            |to: &str| Cmd::App(AppCmd::Set { app: "Firefox".into(), route: Some(to.into()), place: Place::default() });
        let r = ask(&w, set("Block"));
        assert_eq!(OK, r.code, "{}", r.text);
        assert_eq!(Some("block"), w.setup().apps.get("firefox").map(String::as_str));
        let list = ask(&w, Cmd::App(AppCmd::List { all: false }));
        assert!(list.text.lines().any(|l| l.contains("Firefox") && l.contains("Block")), "{}", list.text);
        assert_eq!(OK, ask(&w, set("default")).code);
        assert!(w.setup().apps.is_empty());
    }

    /// The program that runs a proxy stays on Direct.
    #[test]
    fn a_proxys_program_keeps_its_route() {
        let mut s = base();
        let p = Socks5Profile { name: "Tunnel".into(), port: 1080, program: Some("ssh".into()), ..Default::default() };
        s.servers = vec![OwnServer {
            id: "p".into(),
            wg: None,
            ovpn: None,
            ss: None,
            forti: None,
            socks5: Some(p),
            keyless: false,
        }];
        let w = nord(s);
        w.ui.disclosed.send_replace(true);
        w.ui.apps.send_replace(vec![apps_logic::AppInfo::new("ssh", "SSH")]);
        let set =
            |to: &str| Cmd::App(AppCmd::Set { app: "ssh".into(), route: Some(to.into()), place: Place::default() });
        for to in ["nl", "default", "block"] {
            let r = ask(&w, set(to));
            assert_eq!((FAILED, "It runs Tunnel, a proxy server, so it stays on Direct."), (r.code, r.text.as_str()));
        }
        assert_eq!(OK, ask(&w, set("Direct")).code);
    }

    /// The installed apps are read only once the user agreed to it.
    #[test]
    fn apps_wait_for_the_consent() {
        let w = nord(base());
        assert_eq!(ASK, ask(&w, Cmd::App(AppCmd::List { all: false })).code);
    }
}
