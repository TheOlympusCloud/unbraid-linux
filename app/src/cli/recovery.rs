//! `unbraid recovery`: when the saved settings can't be opened.

use super::*;
use crate::store::{Store, Trouble};
use crate::ui::{Ui, recovery as logic};
use serde_json::json;
use std::sync::Arc;

#[derive(Subcommand, Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(rename_all = "kebab-case")]
pub enum RecoveryCmd {
    /// Whether your saved settings are open, else why not
    Show,
    /// Read them again: after you unlocked the keyring, or put a backup in their place
    TryAgain,
    /// Remove them, only while they can't be opened: you sign in and set up unbraid again
    StartFresh {
        /// Yes, remove them
        #[arg(long)]
        yes: bool,
    },
}

/// Why the saved settings can't be opened, and the commands that go on from there; none while they are open.
pub(super) fn shut(store: &Store) -> Option<String> {
    let trouble = (*store.unreadable.borrow())?;
    let again = if trouble == Trouble::Newer { "" } else { "Try again: unbraid recovery try-again\n" };
    Some(format!("{}\n{}\n{again}Start fresh: unbraid recovery start-fresh", logic::TITLE, logic::why(store)?))
}

/// The same for `--json`.
pub(super) fn reason(store: &Store) -> Value {
    json!(store.unreadable.borrow().map(|t| match t {
        Trouble::Newer => "newer",
        Trouble::Key => "key",
        Trouble::File(_) => "file",
    }))
}

pub(super) fn recovery(ui: &Arc<Ui>, c: &RecoveryCmd) -> Reply {
    let store = ui.store();
    let open = "Your saved settings are open";
    match c {
        RecoveryCmd::Show => {
            Reply::ok(shut(store).unwrap_or_else(|| open.into())).with(json!({ "unreadable": reason(store) }))
        }
        RecoveryCmd::TryAgain => match ui.rt().block_on(ui.try_again()) {
            true => Reply::ok(open),
            false => Reply::fail(FAILED, format!("{}\n{}", logic::STILL, logic::why(store).unwrap_or_default())),
        },
        RecoveryCmd::StartFresh { .. } if store.unreadable.borrow().is_none() => {
            Reply::fail(FAILED, format!("{open}: nothing was removed"))
        }
        RecoveryCmd::StartFresh { yes: false } => Reply::fail(ASK, format!("{} Again with --yes", logic::REMOVED)),
        RecoveryCmd::StartFresh { yes: true } => match ui.rt().block_on(ui.start_fresh()) {
            Ok(()) => Reply::ok(ui.notice.borrow().clone().unwrap_or_default()),
            Err(why) => Reply::fail(FAILED, why),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cli::serve::tests::ask;
    use crate::ui::tests::{base, signing_out, world};

    /// Settings that can't be opened: every command that would show or change them is refused with the way on, status
    /// says so, and the two ways on work as the window's do.
    #[test]
    fn commands_wait_for_the_settings() {
        let _turn = signing_out();
        let mut w = world(base(), &[("nord", "blob")]);
        let good = w.broken();
        let setup = w.ui.store().dir().join("setup.bin");
        let broken = std::fs::read(&setup).unwrap();
        for cmd in [
            Cmd::Connect { wait: false },
            Cmd::Settings(SettingsCmd::Show),
            Cmd::Provider(ProviderCmd::SignOut { provider: "nord".into() }),
            Cmd::SignOutAll { yes: true },
        ] {
            let r = ask(&w, cmd.clone());
            assert!(r.code == ASK && r.text.contains("unbraid recovery start-fresh"), "{cmd:?}: {r:?}");
        }
        let r = ask(&w, Cmd::Status);
        assert!(r.code == OK && r.text.contains(logic::TITLE) && r.data["unreadable"] == "file", "{r:?}");
        assert_eq!("file", ask(&w, Cmd::Recovery(RecoveryCmd::Show)).data["unreadable"]);
        assert_eq!(FAILED, ask(&w, Cmd::Recovery(RecoveryCmd::TryAgain)).code);
        assert_eq!(ASK, ask(&w, Cmd::Recovery(RecoveryCmd::StartFresh { yes: false })).code);
        assert_eq!(broken, std::fs::read(&setup).unwrap());

        std::fs::write(&setup, good).unwrap();
        assert_eq!(OK, ask(&w, Cmd::Recovery(RecoveryCmd::TryAgain)).code);
        assert_eq!(OK, ask(&w, Cmd::Settings(SettingsCmd::Show)).code);
        // Open, they aren't a recovery's to remove.
        assert_eq!(FAILED, ask(&w, Cmd::Recovery(RecoveryCmd::StartFresh { yes: true })).code);
        assert!(w.ui.store().current_accounts().contains_key("nord"));

        w.broken();
        assert_eq!(OK, ask(&w, Cmd::Recovery(RecoveryCmd::StartFresh { yes: true })).code);
        assert!(w.ui.store().current_accounts().is_empty() && !setup.exists());
        assert_eq!(OK, ask(&w, Cmd::Settings(SettingsCmd::Show)).code);
    }
}
