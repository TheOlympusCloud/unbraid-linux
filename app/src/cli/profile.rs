//! `unbraid profile`: the saved profiles.

use super::serve::{keep_view, no_profile, settle, table};
use super::*;
use crate::model::PREVIOUS;
use crate::ui::Ui;
use crate::ui::profiles::goes_with;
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
        ProfileCmd::Move { name, .. } if !exists(name) => no_profile(name),
        ProfileCmd::Move { name, by } => {
            ui.move_profile(name, *by);
            Reply::ok("")
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cli::serve::tests::{ask, nord};
    use crate::model::{DIRECT, Profile};
    use crate::ui::tests::base;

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
}
