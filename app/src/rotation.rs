//! New keys for the providers that can give this computer's device one: when due (its page's [`ROTATE_OPT`]), before any
//! tunnel is built with the old one.

use crate::clock::elapsed_realtime;
use crate::model::Setup;
use crate::providers::{self, ROTATE_OPT, SIGNED_IN_AT};
use crate::store::Store;
use crate::{log, redact};
use indexmap::IndexSet;
use std::collections::HashMap;
use std::sync::{Arc, LazyLock, Mutex, PoisonError, TryLockError};

/// By provider: a new key, a sign-in and a device's release never run side by side. One could renew or remove the very
/// device another is taking.
pub fn turn(provider: &str) -> Arc<Mutex<()>> {
    static TURNS: LazyLock<Mutex<HashMap<String, Arc<Mutex<()>>>>> = LazyLock::new(Default::default);
    TURNS.lock().unwrap_or_else(PoisonError::into_inner).entry(provider.into()).or_default().clone()
}

/// Gives each provider a route of `setup` uses a new key when one is due, or finishes one cut short; with `finish_only`
/// (the health rounds) nothing else. A failure only means the old key stays: it never stops the connection. A provider
/// someone is signing in to or out of is left for the next time.
pub fn run(store: &Store, setup: &Setup, now: i64, finish_only: bool) {
    let used: IndexSet<&str> =
        setup.active_routes().into_iter().filter(|r| !r.imported()).map(|r| r.loc.provider.as_str()).collect();
    for p in used.into_iter().filter_map(providers::get) {
        let turn = turn(p.id());
        let _turn = match turn.try_lock() {
            Ok(t) => t,
            Err(TryLockError::WouldBlock) => continue,
            // A sign-in that panicked holds it no more.
            Err(TryLockError::Poisoned(e)) => e.into_inner(),
        };
        let Some(account) = store.current_accounts().get(p.id()).cloned() else { continue };
        let days = setup.opt(p.id(), ROTATE_OPT).and_then(|d| d.parse::<u16>().ok()).filter(|d| *d > 0);
        let mut saved = account.clone();
        // A sign-out or a new sign-in meanwhile wins.
        let mut save = |blob: &str| {
            let ok = store.replace_account(p.id(), &saved, blob);
            if ok {
                saved = blob.into();
            }
            ok
        };
        match p.rotate(&account, days.map(i64::from), now, finish_only, &mut save) {
            Ok(true) => {
                SIGNED_IN_AT.lock().unwrap_or_else(PoisonError::into_inner).insert(p.id().into(), elapsed_realtime());
            }
            Ok(false) => {}
            Err(e) => log::w("Unbraid", &format!("new key for {}: {}", p.id(), redact::log(&e))),
        }
    }
}
