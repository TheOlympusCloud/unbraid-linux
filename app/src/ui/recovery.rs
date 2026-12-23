//! The saved settings can't be opened ([`Trouble`]): what the window and `unbraid recovery` say, and the two ways on.
//! Nothing changes on disk until one of them works.

use super::*;
use crate::store::{SETUP, Trouble};
use crate::{engine, keyring, paths};
use std::sync::LazyLock;

pub const TITLE: &str = "unbraid couldn't open your saved settings.";
/// Under "Start fresh?".
pub const REMOVED: &str = "Your routes, sign-ins and settings on this computer are removed. You sign in and set up unbraid again. Statistics stay.";
pub const STILL: &str = "Still couldn't open them.";
/// Start fresh with the engine gone, which keeps the Tailscale sign-in.
static NO_ENGINE: LazyLock<String> = LazyLock::new(|| {
    format!(
        "{}. Then try again: nothing was removed, because this computer's Tailscale sign-in couldn't be deleted.",
        engine::MISSING
    )
});

/// Why `store`'s saved settings can't be opened, for the user; none while they are open.
pub fn why(store: &Store) -> Option<String> {
    let trouble = (*store.unreadable.borrow())?;
    let (dir, folder) = (store.dir(), paths::shown(store.dir()));
    let kept = "Until then nothing is changed or removed.";
    Some(match trouble {
        Trouble::Newer => "These settings were saved by a newer unbraid. Update unbraid, or start fresh.".into(),
        Trouble::Key if keyring::in_file(dir) => format!(
            "The key to them, a file in {folder}, is missing or damaged. If you have a backup, put it back and try again. {kept}"
        ),
        Trouble::Key if keyring::noted(dir).unwrap_or(false) => format!(
            "The desktop keyring didn't give unbraid the key to them. It may be locked: unlock it, then try again. {kept}"
        ),
        Trouble::Key => format!(
            "unbraid can't find the key to them. key.where in {folder}, which says where it is, is gone, and the desktop keyring didn't give it. Unlock the keyring, or put back the folder from a backup, then try again. {kept}"
        ),
        Trouble::File(name) => {
            let older = store.older_setup().filter(|_| name == SETUP).map_or(String::new(), |copy| {
                format!("{copy} beside it is your setup from before the update: you can copy it over {name}. Start fresh deletes it too. ")
            });
            format!(
                "{name} in {folder} is damaged, or another key sealed it. If you have a backup, put it back and try again. {older}{kept}"
            )
        }
    })
}

impl Ui {
    /// Reads the saved settings again. True when they are open.
    pub async fn try_again(self: &Arc<Self>) -> bool {
        let store = self.store.clone();
        let open = blocking(move || store.reopen()).await;
        if open {
            self.opened();
        }
        open
    }

    /// The reset the user confirmed: a new install, but for the statistics and what the window remembers. What stopped
    /// it, else nothing. Settings that opened meanwhile stay.
    pub async fn start_fresh(self: &Arc<Self>) -> Result<(), &'static str> {
        let (store, slots) = (self.store.clone(), self.slots.list.clone());
        let done = ctl::while_stopped(async move {
            if store.unreadable.borrow().is_none() {
                return Ok(None);
            }
            // The Tailscale sign-in first: if it stays, so does everything else.
            let node = *store.ts_node.borrow();
            if node.is_some()
                && let Err(e) = ctl::forget_tailscale(&store).await
            {
                return Err(if engine::missing(&e) {
                    NO_ENGINE.as_str()
                } else {
                    "Couldn't delete this computer's Tailscale sign-in, so nothing was removed. Try again."
                });
            }
            if !blocking(move || store.start_fresh()).await {
                return Err(
                    "Couldn't replace the saved settings. Check that you can write to their folder, then try again.",
                );
            }
            blocking(move || slots.clear()).await;
            Ok(node)
        });
        let node = done.await.unwrap_or(Err("Couldn't stop the VPN to start fresh. Try again."))?;
        // The engine wasn't running, so the tailnet still lists this computer.
        self.tailscale_left(node, false);
        self.opened();
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::super::tests::{base, signing_out, until, world};
    use super::*;
    use std::sync::atomic::Ordering;

    /// Try again changes nothing while the settings stay shut; once they open, the window works on them.
    #[test]
    fn trying_again_opens_the_window_on_the_settings() {
        let _turn = signing_out();
        let mut w = world(base(), &[("nord", "blob")]);
        let good = w.broken();
        let ui = w.ui.clone();
        assert!(!*ui.signed_in.borrow());
        assert!(why(&ui.store).unwrap().contains("setup.bin in"));
        assert!(!ui.rt.block_on(ui.try_again()));
        assert!(!*ui.signed_in.borrow());
        std::fs::write(ui.store.dir().join("setup.bin"), good).unwrap();
        assert!(ui.rt.block_on(ui.try_again()));
        assert!(*ui.signed_in.borrow() && why(&ui.store).is_none());
        assert_eq!(base().default_route, ui.store.current().default_route);
        // Asked again once they are open, a reset removes nothing.
        ui.rt.block_on(ui.start_fresh()).unwrap();
        assert!(*ui.signed_in.borrow() && ui.store.current_accounts().contains_key("nord"));
    }

    /// Each case has its own way on: the keyring to unlock only where it may have the key, the copy from before the
    /// update only for the file it can stand in for.
    #[test]
    fn why_names_what_helps() {
        let w = world(base(), &[]);
        let store = &w.ui.store;
        let file = |f: &str| store.dir().join(f);
        let says = |t: Trouble| {
            store.unreadable.send_replace(Some(t));
            why(store).unwrap()
        };
        std::fs::write(file("key.where"), "keyring").unwrap();
        assert!(says(Trouble::Key).contains("may be locked"));
        std::fs::remove_file(file("key.where")).unwrap();
        assert!(says(Trouble::Key).contains("key.where in") && !says(Trouble::Key).contains("may be locked"));
        std::fs::write(file("key"), "").unwrap();
        assert!(says(Trouble::Key).contains("missing or damaged"));
        std::fs::write(file("setup.bin.v1"), "sealed").unwrap();
        assert!(says(Trouble::File(SETUP)).contains("setup.bin.v1"));
        assert!(!says(Trouble::File("accounts.bin")).contains("setup.bin"));
    }

    /// Start fresh is refused, with everything kept, while the Tailscale sign-in or the connection stands in its way.
    #[test]
    fn starting_fresh_takes_the_tailscale_sign_in_first() {
        let _turn = signing_out();
        let mut w = world(base(), &[("nord", "blob")]);
        w.ui.store.set_ts_node(Some(SignIn::Key));
        w.broken();
        let ui = w.ui.clone();
        let accounts = ui.store.dir().join("accounts.bin");
        for (stands, says) in [
            (&ctl::REFUSES, "stop the VPN"),
            (&ctl::KEEPS_NODE, "Couldn't delete"),
            (&ctl::NO_ENGINE, "--now unbraid-engine"),
        ] {
            stands.store(true, Ordering::SeqCst);
            let refused = ui.rt.block_on(ui.start_fresh());
            stands.store(false, Ordering::SeqCst);
            assert!(refused.unwrap_err().contains(says) && accounts.exists() && why(&ui.store).is_some());
        }
        ui.rt.block_on(ui.start_fresh()).unwrap();
        assert!(!accounts.exists() && why(&ui.store).is_none() && !*ui.signed_in.borrow());
        until("the leftover device is named", || {
            ui.notice.borrow().as_ref().is_some_and(|n| n.contains("admin console"))
        });
        assert!(ui.store.update(Setup::clone));

        // One that never signed in is on no list.
        let mut w = world(base(), &[]);
        w.ui.store.set_ts_node(Some(SignIn::Asks));
        w.broken();
        let ui = w.ui.clone();
        ui.rt.block_on(ui.start_fresh()).unwrap();
        assert_eq!((None, None), (*w.ui.store.ts_node.borrow(), w.ui.notice.borrow().clone()));
    }
}
