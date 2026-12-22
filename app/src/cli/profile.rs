//! `unbraid profile`: the saved profiles.

use super::serve::{keep_view, no_profile, settle, table};
use super::*;
use crate::model::Route;
use crate::ui::Ui;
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
    /// Switch to a profile: its routes connect
    Use { name: String },
    /// Save a new profile: a copy of the setup in use, or empty
    New {
        name: String,
        /// Start with no routes or exceptions (give it a default route before using it)
        #[arg(long)]
        empty: bool,
    },
    /// Rename a profile
    Rename { name: String, new_name: String },
    /// Forget a profile (its routes stay for the others)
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
                    let default = s.route(Some(&p.default_route)).map_or_else(|| p.default_route.clone(), Route::name);
                    vec![mark.into(), p.name.clone(), default, p.apps.len().to_string()]
                })
                .collect();
            let data: Vec<Value> = s
                .saved()
                .iter()
                .map(|p| {
                    json!({ "name": p.name, "in_use": s.profile.as_deref() == Some(p.name.as_str()), "ready": p.ready(),
                        "default_route": p.default_route, "apps": p.apps })
                })
                .collect();
            let text = if rows.is_empty() {
                "No saved profiles".into()
            } else {
                table(&["", "PROFILE", "DEFAULT", "APPS"], &rows)
            };
            Reply::ok(text).with(json!(data))
        }
        ProfileCmd::Use { name } if !exists(name) => no_profile(name),
        ProfileCmd::Use { name } => keep_view(ui, || {
            let asked = ui.limit_ask.borrow().clone();
            ui.use_profile(name);
            settle(ui, req.over_limit, &asked)?;
            let s = ui.store().current();
            Ok(if s.profile.as_deref() == Some(name.as_str()) {
                Reply::ok("")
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
            ui.forget_profile(name);
            Reply::ok("")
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
    use crate::ui::tests::base;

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
        let r = ask(&w, Cmd::Profile(ProfileArgs { name: None, cmd: Some(ProfileCmd::Use { name: "Away".into() }) }));
        assert_eq!(ASK, r.code, "an empty profile needs a default route first: {}", r.text);
        assert_eq!(Some("Home"), w.setup().profile.as_deref());
        let p = |cmd| ask(&w, Cmd::Profile(ProfileArgs { name: None, cmd: Some(cmd) }));
        assert_eq!(OK, p(ProfileCmd::Rename { name: "Away".into(), new_name: "Trip".into() }).code);
        assert_eq!(FAILED, p(ProfileCmd::Rename { name: "Trip".into(), new_name: "Home".into() }).code, "taken");
        assert_eq!(OK, p(ProfileCmd::Remove { name: "Trip".into() }).code);
        assert_eq!(NOT_FOUND, p(ProfileCmd::Remove { name: "Trip".into() }).code);
        let list = p(ProfileCmd::List);
        assert_eq!(1, list.data.as_array().unwrap().len());
    }
}
