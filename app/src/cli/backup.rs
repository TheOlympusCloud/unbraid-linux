//! `unbraid backup` and `unbraid restore`: a setup in a file locked with a passphrase, as the window's dialog does it.

use super::*;
use crate::backup::{self, Unwritten};
use crate::ui::Ui;
use crate::ui::settings::backup as logic;
use crate::vpn::Phase;
use serde_json::json;
use std::sync::Arc;

#[derive(Args, Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct BackupArgs {
    /// The new file to write: one that is there already is left as it is
    pub file: PathBuf,
    /// Your own servers' keys and passwords and home WireGuard too: it needs a strong passphrase
    #[arg(long)]
    pub include_keys: bool,
    #[arg(skip)]
    pub passphrase: String,
}

#[derive(Args, Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct RestoreArgs {
    /// The backup file to restore
    pub file: PathBuf,
    /// Yes, replace the setup here
    #[arg(long)]
    pub yes: bool,
    /// Restore it although a server in it has weak security
    #[arg(long)]
    pub accept_weak: bool,
    /// Don't keep the setup here as a profile
    #[arg(long)]
    pub no_keep: bool,
    #[arg(skip)]
    pub passphrase: String,
}

pub(super) fn save(ui: &Arc<Ui>, a: &BackupArgs) -> Reply {
    let s = ui.store().current();
    let secrets = backup::has_secrets(&s);
    let keys = a.include_keys && secrets;
    if let Some(why) = backup::pass_problem(&a.passphrase, &a.passphrase, keys) {
        return Reply::fail(FAILED, why);
    }
    let sealed = match backup::make(&s, keys, &a.passphrase) {
        Ok(b) => b,
        Err(e) => return Reply::fail(FAILED, e.to_string()),
    };
    match backup::write(&a.file, &sealed) {
        Ok(()) => Reply::ok(logic::saved(secrets && !keys)).with(json!({ "file": a.file, "keys": keys })),
        Err(Unwritten::Taken) => {
            Reply::fail(FAILED, format!("{} is there already. {}", a.file.display(), logic::TAKEN))
        }
        Err(Unwritten::Failed) => Reply::fail(FAILED, logic::UNWRITTEN),
    }
}

pub(super) fn restore(ui: &Arc<Ui>, a: &RestoreArgs) -> Reply {
    let Some(file) = importer::read_bytes(&a.file, backup::MAX) else {
        return Reply::fail(FAILED, format!("couldn't read {}", a.file.display()));
    };
    let c = match backup::open(&file, &a.passphrase) {
        Ok(c) => c,
        Err(e) => return Reply::fail(FAILED, e.to_string()),
    };
    let here = ui.store().current();
    let r = backup::review(&here, &c, !a.no_keep, chrono::Utc::now().timestamp_millis(), &ui.store().nb_nets(&here));
    if !a.no_keep && r.keep_as.is_none() && !here.untouched() {
        return Reply::fail(FAILED, format!("{}\nReplace it with --no-keep", logic::KEEP_TOO_MUCH));
    }
    let lines = logic::summary(&c, &here, &r, !a.no_keep, &ui.sign_ins());
    let mut said: Vec<String> = lines.into_iter().map(|l| l.text).collect();
    said.extend(
        r.keep_as.iter().filter(|_| !a.no_keep).map(|n| format!("Your current setup is kept as the profile {n}.")),
    );
    if ui.live().state().phase == Phase::On {
        said.push(logic::RECONNECTS.into());
    }
    let mut again = vec![];
    if !a.yes {
        again.push("--yes");
    }
    if !r.weak.is_empty() && !a.accept_weak {
        said.push(logic::weak_caption(&r.weak));
        again.push("--accept-weak");
    }
    if !again.is_empty() {
        said.push(format!("Not restored yet. Again with {}", again.join(" ")));
        return Reply::fail(ASK, said.join("\n"));
    }
    match ui.restore(&r) {
        Ok(text) => Reply::ok(text),
        Err(why) => Reply::fail(FAILED, why),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backup::tests::full;
    use crate::cli::serve::tests::{ask, nord};
    use crate::ui::tests::{base, world};

    /// Saved on one computer, restored on another: asked first, what is here kept as a profile, and never over a file
    /// that is there.
    #[test]
    fn a_setup_moves_to_another_computer() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("a.unbraid");
        let pass = "correct horse battery staple";
        let save = |w, include_keys, p: &str| {
            ask(w, Cmd::Backup(BackupArgs { file: file.clone(), include_keys, passphrase: p.into() }))
        };
        let from = nord(full());
        assert!(save(&from, false, "short").text.contains("at least 8 characters"));
        assert!(save(&from, true, "12345678").text.contains("harder to guess"));
        assert!(!file.exists());
        let r = save(&from, true, pass);
        assert_eq!((OK, true), (r.code, r.data["keys"] == true), "{}", r.text);
        let sealed = std::fs::read(&file).unwrap();
        assert!(save(&from, true, pass).text.contains("is there already"));
        assert_eq!(sealed, std::fs::read(&file).unwrap());

        let to = world(base(), &[]);
        let put = |yes, accept_weak, no_keep, p: &str| {
            let a = RestoreArgs { file: file.clone(), yes, accept_weak, no_keep, passphrase: p.into() };
            ask(&to, Cmd::Restore(a))
        };
        assert_eq!(FAILED, put(true, false, false, "wrong").code);
        let r = put(false, false, false, pass);
        assert!(r.code == ASK && r.text.contains("Again with --yes") && r.text.contains("Old setup"), "{}", r.text);
        // What would be less protected is said before it is asked.
        let notes = backup::review(&base(), &backup::open(&sealed, pass).unwrap(), true, 0, &Default::default()).notes;
        assert!(!notes.is_empty() && notes.iter().all(|n| r.text.contains(n)), "{notes:?} in {}", r.text);
        assert_eq!(base(), to.setup());
        let r = put(true, false, false, pass);
        assert_eq!(OK, r.code, "{}", r.text);
        assert!(
            r.text.contains("Sign in to NordVPN, Mullvad: what goes through there is blocked until then."),
            "{}",
            r.text
        );
        let s = to.setup();
        assert_eq!((full().servers.len(), Some("Old setup")), (s.servers.len(), s.profiles.last().map(|p| &*p.name)));
    }

    #[test]
    fn the_passphrase_is_never_an_argument() {
        let parsed = |args: &[&str]| Cli::try_parse_from([&["unbraid"], args].concat());
        assert!(parsed(&["backup", "a.unbraid", "--include-keys"]).is_ok());
        assert!(parsed(&["restore", "a.unbraid", "--yes", "--accept-weak", "--no-keep"]).is_ok());
        assert!(parsed(&["backup", "a.unbraid", "secret"]).is_err());
        assert!(parsed(&["restore", "a.unbraid", "--passphrase", "secret"]).is_err());
    }
}
