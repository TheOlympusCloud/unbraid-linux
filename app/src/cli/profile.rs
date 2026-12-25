//! `unbraid profile`: the saved profiles.

use super::serve::{keep_view, no_profile, settle, table};
use super::*;
use crate::model::{CABLE, PREVIOUS, Setup, WIFI};
use crate::ui::Ui;
use crate::ui::profiles::{self, goes_with};
use crate::{auto_switch, networks};
use serde_json::json;
use std::sync::Arc;

#[derive(Args, Serialize, Deserialize, Clone, Debug, PartialEq)]
#[command(args_conflicts_with_subcommands = true)]
pub struct ProfileArgs {
    /// Open Routes on this saved profile in the window; Use there switches to it
    pub name: Option<String>,
    #[command(subcommand)]
    pub cmd: Option<ProfileCmd>,
}

#[derive(Subcommand, Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(rename_all = "kebab-case")]
pub enum ProfileCmd {
    /// The saved profiles, the one in use marked
    List,
    /// Switch to a profile: its routes connect. A setup in use that no profile holds is saved as Previous first
    Use {
        name: String,
        /// Switch without saving that setup: it is lost
        #[arg(long)]
        discard: bool,
    },
    /// Save a new profile: a copy of the setup in use, or empty
    New {
        name: String,
        /// Start with no routes or exceptions (give it a default route before using it)
        #[arg(long)]
        empty: bool,
    },
    /// Rename a profile
    Rename { name: String, new_name: String },
    /// Forget a profile, with the routes no other profile lists
    Remove { name: String },
    /// Move a profile up (negative) or down the list
    Move {
        name: String,
        #[arg(allow_negative_numbers = true)]
        by: i32,
    },
    /// The profile unbraid switches to by itself on a network; without arguments, every such rule and the network now
    Network {
        #[arg(requires = "then")]
        network: Option<NetKind>,
        /// The profile to switch to
        #[arg(group = "then", value_name = "PROFILE")]
        to: Option<String>,
        /// Don't switch on that network
        #[arg(long, group = "then")]
        off: bool,
        /// Only on the Wi-Fi called this, exactly, which WPA2 or newer must protect
        #[arg(long, requires = "network")]
        name: Option<String>,
    },
}

#[derive(ValueEnum, Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum NetKind {
    Wifi,
    Cable,
}

pub(super) fn profile(ui: &Arc<Ui>, c: &ProfileCmd, req: &Request) -> Reply {
    let s = ui.store().current();
    let exists = |n: &str| s.profiles.iter().any(|p| p.name == n);
    match c {
        ProfileCmd::List => {
            let rows: Vec<Vec<String>> = s
                .saved()
                .iter()
                .map(|p| {
                    let mark = if s.profile.as_deref() == Some(p.name.as_str()) { "*" } else { "" };
                    let default = if p.ready() { s.route_name(&p.default_route) } else { "Not set".into() };
                    vec![mark.into(), p.name.clone(), default, p.apps.len().to_string()]
                })
                .collect();
            let data: Vec<Value> = s
                .saved()
                .iter()
                .map(|p| {
                    json!({ "name": p.name, "in_use": s.profile.as_deref() == Some(p.name.as_str()), "ready": p.ready(),
                        "default_route": p.default_route, "apps": p.apps, "websites": p.sites })
                })
                .collect();
            let text = if rows.is_empty() {
                "No saved profiles".into()
            } else {
                table(&["", "PROFILE", "DEFAULT", "APPS"], &rows)
            };
            Reply::ok(text).with(json!(data))
        }
        ProfileCmd::Use { name, .. } if !exists(name) => no_profile(name),
        ProfileCmd::Use { name, discard } => keep_view(ui, || {
            let asked = ui.limit_ask.borrow().clone();
            let kept = s.loose() && !discard;
            if !ui.use_profile(name, (!discard).then_some(PREVIOUS)) {
                return Ok(Reply::fail(
                    FAILED,
                    format!(
                        "No profile holds the setup in use, and it can't be saved as {PREVIOUS}: save it under a name \
                         (unbraid profile new NAME), or add --discard to lose it"
                    ),
                ));
            }
            settle(ui, req.over_limit, &asked)?;
            let s = ui.store().current();
            Ok(if s.profile.as_deref() == Some(name.as_str()) {
                Reply::ok(if kept { format!("Saved the setup in use as {PREVIOUS}") } else { String::new() })
            } else if s.profiles.iter().any(|p| p.name == *name && !p.ready()) {
                Reply::fail(
                    ASK,
                    format!("{name} has no default route yet: unbraid route default ROUTE --profile {name}"),
                )
            } else {
                Reply::fail(FAILED, format!("Couldn't switch to {name}"))
            })
        })
        .unwrap_or_else(|e| e),
        ProfileCmd::New { name, empty } => match s.profile_name(name, None) {
            None => Reply::fail(
                FAILED,
                format!("A profile name is 1 to {} characters, not one already used", crate::model::PROFILE_NAME),
            ),
            Some(_) if s.profiles.len() >= crate::model::MAX_PROFILES => {
                Reply::fail(FAILED, format!("{} profiles at most", crate::model::MAX_PROFILES))
            }
            Some(n) => {
                keep_view(ui, || ui.new_profile(name, *empty));
                Reply::ok(format!("Saved {n}")).with(json!({ "name": n }))
            }
        },
        ProfileCmd::Rename { name, .. } if !exists(name) => no_profile(name),
        ProfileCmd::Rename { name, new_name } => match s.profile_name(new_name, Some(name)) {
            None => Reply::fail(
                FAILED,
                format!("A profile name is 1 to {} characters, not one already used", crate::model::PROFILE_NAME),
            ),
            Some(n) => {
                ui.rename_profile(name, new_name);
                Reply::ok("").with(json!({ "name": n }))
            }
        },
        ProfileCmd::Remove { name } if !exists(name) => no_profile(name),
        ProfileCmd::Remove { name } => {
            let gone = goes_with(&s, name, "were");
            ui.forget_profile(name);
            Reply::ok(gone.unwrap_or_default())
        }
        ProfileCmd::Network { network: None, .. } => rules(&s, &ui.live().network.borrow()),
        ProfileCmd::Network { network: Some(kind), to, name, .. } => {
            let key = match (kind, name) {
                (NetKind::Wifi, Some(n)) => auto_switch::named(n),
                (NetKind::Wifi, None) => WIFI.into(),
                (NetKind::Cable, None) => CABLE.into(),
                (NetKind::Cable, Some(_)) => return Reply::fail(USAGE, "--name is for a Wi-Fi: a cable has no name"),
            };
            match to {
                Some(p) if !exists(p) => no_profile(p),
                p => ui.set_rule(&key, p.as_deref()).map_or_else(|why| Reply::fail(FAILED, why), |()| Reply::ok("")),
            }
        }
        ProfileCmd::Move { name, .. } if !exists(name) => no_profile(name),
        ProfileCmd::Move { name, by } => {
            ui.move_profile(name, *by);
            Reply::ok("")
        }
    }
}

/// Which profile each network takes, and the network now.
fn rules(s: &Setup, now: &networks::Status) -> Reply {
    let nets = profiles::view(s, now).nets;
    let rows: Vec<Vec<String>> = nets
        .rows
        .iter()
        .map(|r| {
            let profile = if r.profile.is_empty() { "Don't switch" } else { &r.profile };
            vec![r.title.clone(), profile.into(), if r.profile.is_empty() { String::new() } else { r.sub.clone() }]
        })
        .collect();
    let here = match &now.net {
        _ if now.missing => nets.missing.clone(),
        None => "Now: no network".into(),
        Some(n) => match (n.kind, &n.name) {
            (Some(WIFI), Some(name)) if n.secure => format!("Now: {name}"),
            (Some(WIFI), Some(name)) => format!("Now: {name}, not protected by WPA2 or newer"),
            (Some(WIFI), None) => "Now: a Wi-Fi whose name can't be read".into(),
            (Some(_), _) => "Now: a cable".into(),
            (None, _) => "Now: another kind of network".into(),
        },
    };
    let text = if rows.is_empty() {
        "No saved profiles".into()
    } else {
        format!("{}\n{here}", table(&["NETWORK", "PROFILE", ""], &rows))
    };
    let kind = |k: &str| if k == CABLE { "cable" } else { "wifi" };
    let rule = |k: &str, name: Option<&str>, p: &str| json!({ "network": kind(k), "name": name, "profile": p });
    let named = s.on_wifi.iter().map(|(n, p)| rule(WIFI, Some(n), p));
    let all: Vec<Value> = named.chain(s.on_net.iter().map(|(k, p)| rule(k, None, p))).collect();
    let net = now.net.as_ref().map(|n| json!({ "network": n.kind.map(kind), "name": n.name, "secure": n.secure }));
    Reply::ok(text).with(json!({ "rules": all, "now": net, "network_manager": !now.missing }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cli::serve::tests::{ask, nord};
    use crate::model::{DIRECT, Profile};
    use crate::networks::{Net, Status};
    use crate::ui::tests::base;
    use indexmap::IndexMap;

    /// A setup no profile holds is saved as Previous before a switch, unless --discard says to lose it.
    #[test]
    fn a_switch_keeps_the_setup_in_use() {
        let mut s = base();
        s.profiles = vec![Profile::new("Trip", "us")];
        let to = |name: &str, discard| {
            Cmd::Profile(ProfileArgs { name: None, cmd: Some(ProfileCmd::Use { name: name.into(), discard }) })
        };
        let w = nord(s.clone());
        let r = ask(&w, to("Trip", false));
        assert_eq!((OK, "Saved the setup in use as Previous"), (r.code, r.text.as_str()));
        assert_eq!(
            (Some("Trip"), vec!["Trip", PREVIOUS]),
            (w.setup().profile.as_deref(), w.setup().profiles.iter().map(|p| p.name.as_str()).collect::<Vec<_>>())
        );
        assert_eq!(
            (OK, ""),
            (ask(&w, to(PREVIOUS, false)).code, ask(&w, to("Trip", false)).text.as_str()),
            "both saved"
        );
        let w = nord(s.clone());
        assert_eq!(OK, ask(&w, to("Trip", true)).code);
        assert_eq!(1, w.setup().profiles.len());
        // It can't be saved over the profile switched to.
        s.profiles = vec![Profile::new(PREVIOUS, "us")];
        let w = nord(s);
        let r = ask(&w, to(PREVIOUS, false));
        assert_eq!(FAILED, r.code);
        assert!(r.text.contains("--discard"), "{}", r.text);
        assert_eq!(None, w.setup().profile);
    }

    /// The list names each profile's default as the window does: a route, Direct, one that is gone, or none yet.
    #[test]
    fn the_list_names_each_default() {
        let mut s = base();
        s.profiles =
            [("Trip", "us"), ("Desk", DIRECT), ("Old", "gone"), ("New", "")].map(|(n, r)| Profile::new(n, r)).to_vec();
        let r = ask(&nord(s), Cmd::Profile(ProfileArgs { name: None, cmd: Some(ProfileCmd::List) }));
        let of = |name: &str| r.text.lines().find(|l| l.contains(name)).unwrap_or_default().to_string();
        for (name, default) in [
            ("Trip", "United States"),
            ("Desk", "Direct"),
            ("Old", "A route that no longer exists"),
            ("New", "Not set"),
        ] {
            assert!(of(name).contains(default), "{name}: {}", r.text);
        }
    }

    #[test]
    fn profiles() {
        let w = nord(base());
        let r = ask(
            &w,
            Cmd::Profile(ProfileArgs { name: None, cmd: Some(ProfileCmd::New { name: "Home".into(), empty: false }) }),
        );
        assert_eq!((OK, Some("Home")), (r.code, w.setup().profile.as_deref()), "{}", r.text);
        let r = ask(
            &w,
            Cmd::Profile(ProfileArgs { name: None, cmd: Some(ProfileCmd::New { name: "Away".into(), empty: true }) }),
        );
        assert_eq!(OK, r.code);
        assert_eq!(None, *w.ui.viewing.borrow(), "the window doesn't jump to the new profile");
        let r = ask(
            &w,
            Cmd::Profile(ProfileArgs {
                name: None,
                cmd: Some(ProfileCmd::Use { name: "Away".into(), discard: false }),
            }),
        );
        assert_eq!(ASK, r.code, "an empty profile needs a default route first: {}", r.text);
        assert_eq!(Some("Home"), w.setup().profile.as_deref());
        let p = |cmd| ask(&w, Cmd::Profile(ProfileArgs { name: None, cmd: Some(cmd) }));
        assert_eq!(OK, p(ProfileCmd::Rename { name: "Away".into(), new_name: "Trip".into() }).code);
        assert_eq!(FAILED, p(ProfileCmd::Rename { name: "Trip".into(), new_name: "Home".into() }).code, "taken");
        w.ui.store().edit(|s| s.editing(Some("Trip"), |p| Profile { default_route: "us".into(), ..p }));
        w.ui.store().edit(|s| s.editing(None, |p| Profile { added: vec![], ..p }));
        w.ui.store().edit(|s| {
            let mut s = s.clone();
            s.routes[0].via = Some("us".into());
            s
        });
        let r = p(ProfileCmd::Remove { name: "Trip".into() });
        let said = "Routes no other profile lists were removed with it: United States. Netherlands goes through it first: \
                    its apps have no internet until you choose another way in Via.";
        assert_eq!((OK, said), (r.code, r.text.as_str()));
        assert_eq!(NOT_FOUND, p(ProfileCmd::Remove { name: "Trip".into() }).code);
        let list = p(ProfileCmd::List);
        assert_eq!(1, list.data.as_array().unwrap().len());
    }

    /// The rules the window's Profiles page shows, set and read by name; a rule for a profile that can't be used, or for a
    /// cable's name, is refused.
    #[test]
    fn profiles_by_network() {
        let mut s = base();
        s.profiles = [("Home", "nl"), ("Trip", "us"), ("Bare", "")].map(|(n, r)| Profile::new(n, r)).to_vec();
        let w = nord(s);
        let run = |args: &str| {
            let words = ["unbraid", "profile", "network"].into_iter().chain(args.split_terminator('|'));
            let cli = Cli::try_parse_from(words).unwrap();
            assert_eq!(None, cli.profile, "not the profile to change");
            ask(&w, cli.cmd.unwrap())
        };
        let r = run("");
        assert_eq!(OK, r.code);
        assert_eq!((json!([]), json!(null)), (r.data["rules"].clone(), r.data["now"].clone()));
        assert_eq!(OK, run("cable|Trip").code);
        assert_eq!(OK, run("wifi|Home").code);
        assert_eq!(OK, run("wifi|Trip|--name|My house").code);
        let on = |k: &str, p: &str| IndexMap::from([(k.to_string(), p.to_string())]);
        assert_eq!(on("My house", "Trip"), w.setup().on_wifi);
        assert_eq!(Some("Trip"), w.setup().on_net.get(CABLE).map(String::as_str));
        assert_eq!(NOT_FOUND, run("wifi|Nobody").code);
        assert_eq!(
            (FAILED, "Bare needs a default route first.".into()),
            (run("wifi|Bare").code, run("wifi|Bare").text)
        );
        assert_eq!(USAGE, run("cable|Trip|--name|x").code);
        assert_eq!((FAILED, crate::auto_switch::WIFI_NAME.into()), {
            let r = run("wifi|Trip|--name| ");
            (r.code, r.text)
        });
        let joins = |secure| {
            let net = Net { kind: Some(WIFI), name: Some("My house".into()), secure, ..Net::default() };
            w.ui.live().network.send_replace(Status { missing: false, net: Some(net) });
        };
        joins(false);
        assert!(run("").text.ends_with("Now: My house, not protected by WPA2 or newer"));
        joins(true);
        let r = run("");
        for line in ["My house         Trip", "Any other Wi-Fi  Home", "Cable            Trip", "Now: My house"] {
            assert!(r.text.contains(line), "{line}: {}", r.text);
        }
        assert_eq!(3, r.data["rules"].as_array().unwrap().len());
        assert_eq!(json!({ "network": "wifi", "name": "My house", "secure": true }), r.data["now"]);
        assert_eq!(OK, run("wifi|--off|--name|My house").code);
        assert_eq!(OK, run("cable|--off").code);
        assert_eq!((on(WIFI, "Home"), IndexMap::new()), (w.setup().on_net, w.setup().on_wifi));
        w.ui.live().network.send_replace(Status { missing: true, net: None });
        let r = run("");
        assert!(r.text.contains("NetworkManager isn't running"), "{}", r.text);
        assert_eq!(json!(false), r.data["network_manager"]);
        for bad in ["wifi", "wifi|Home|--off", "phone|Home"] {
            let words = ["unbraid", "profile", "network"].into_iter().chain(bad.split('|'));
            assert!(Cli::try_parse_from(words).is_err(), "{bad}");
        }
    }
}
