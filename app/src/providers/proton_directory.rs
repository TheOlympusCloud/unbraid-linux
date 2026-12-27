//! Proton's own server lists, for the accounts signed in to Proton: in memory only, asked for again while unbraid runs. A
//! list too old to go by is none, so no tunnel is made or kept from it.

use super::Provider;
use super::proton::{self, PROTON, PROTON_FREE, ProtonVpn};
use super::proton_auth::{self, Session};
use crate::catalog::{self, Entry};
use crate::error::{Error, Result};
use crate::model::Country;
use crate::store::Store;
use crate::{clock, log, redact};
use std::collections::HashMap;
use std::sync::{Arc, LazyLock, Mutex, MutexGuard, PoisonError};
use std::time::Duration;
use tokio::sync::{Notify, watch};

const MINUTE: i64 = 60_000;
/// How old a list may be, and at what age it is asked for again.
const MAX_AGE: i64 = 120 * MINUTE;
const REFRESH: i64 = 30 * MINUTE;
/// The wait after a list that couldn't be had, and the least of it, however often it is asked for.
const RETRY: Duration = Duration::from_secs(60);
const PAUSE: Duration = Duration::from_secs(5);

struct List {
    rows: Arc<Vec<Entry>>,
    /// The countries of `rows`, for the picker.
    countries: Arc<Vec<Country>>,
    /// When it came ([`clock::uptime_millis`]).
    at: i64,
}

/// By the session that asked for it ([`Session::uid`]); none for one whose list couldn't be had.
static LISTS: LazyLock<Mutex<HashMap<String, Option<List>>>> = LazyLock::new(Mutex::default);
/// One refresh at a time: a session can be renewed only once.
static TURN: Mutex<()> = Mutex::new(());
static CHANGES: LazyLock<watch::Sender<()>> = LazyLock::new(|| watch::Sender::new(()));
static ASKED: Notify = Notify::const_new();

fn lists() -> MutexGuard<'static, HashMap<String, Option<List>>> {
    LISTS.lock().unwrap_or_else(PoisonError::into_inner)
}

/// `f` of the list of the session `uid`; none while there is none young enough, which asks for it.
fn listed<T>(uid: &str, f: impl FnOnce(&List) -> T) -> Option<T> {
    let now = clock::uptime_millis();
    let got = lists().get(uid).and_then(Option::as_ref).filter(|l| now - l.at < MAX_AGE).map(f);
    if got.is_none() {
        ask();
    }
    got
}

/// The servers on the list of the session `uid`; none while there is no list young enough, which asks for it.
pub fn entries(uid: &str) -> Option<Arc<Vec<Entry>>> {
    listed(uid, |l| l.rows.clone())
}

/// The countries of [`entries`].
pub fn countries(uid: &str) -> Option<Arc<Vec<Country>>> {
    listed(uid, |l| l.countries.clone())
}

/// Whether there is no list of the session `uid` because the last try to get one failed.
pub fn failed(uid: &str) -> bool {
    lists().get(uid).is_some_and(Option::is_none)
}

/// Ticks when a list arrives with other servers than before, when one goes, and when a first one can't be had.
pub fn changes() -> watch::Receiver<()> {
    CHANGES.subscribe()
}

/// Has a list that is missing or late asked for now.
pub fn ask() {
    ASKED.notify_one();
}

/// Asks for `session`'s list and keeps it; how many servers `p`'s plan can use.
pub fn load(p: &ProtonVpn, session: &Session) -> Result<usize> {
    let rows = p.listed(proton_auth::catalogue(session, p.free)?);
    let n = rows.len();
    keep(&session.uid, rows, clock::uptime_millis());
    Ok(n)
}

/// Forgets the list of the session `uid`: it ended.
pub fn forget(uid: &str) {
    if lists().remove(uid).is_some() {
        CHANGES.send_replace(());
    }
}

/// Whether two lists, in the order [`proton_auth::catalogue`] gives them, have the same servers, whatever their load.
fn same_peers(a: &[Entry], b: &[Entry]) -> bool {
    a.len() == b.len() && a.iter().zip(b).all(|(a, b)| Entry { load: b.load, ..a.clone() } == *b)
}

fn keep(uid: &str, rows: Vec<Entry>, at: i64) {
    let mut all = lists();
    let old = all.get(uid).and_then(Option::as_ref);
    let same = old.is_some_and(|l| at - l.at < MAX_AGE && same_peers(&l.rows, &rows));
    let countries = Arc::new(catalog::countries(&rows));
    all.insert(uid.into(), Some(List { rows: Arc::new(rows), countries, at }));
    drop(all);
    if !same {
        CHANGES.send_replace(());
    }
}

/// Asks for each account's list that is missing or late; false when one couldn't be had, to try again soon.
fn refresh(store: &Store, now: i64) -> bool {
    let _turn = TURN.lock().unwrap_or_else(PoisonError::into_inner);
    // Both, also when the first one fails.
    let read = [&PROTON, &PROTON_FREE].map(|p| refreshed(store, p, now, REFRESH));
    !read.contains(&false)
}

/// Asks for the list of `p`'s account now, however young the one here is; false when it couldn't be had.
pub fn read_again(store: &Store, p: &'static ProtonVpn) -> bool {
    let _turn = TURN.lock().unwrap_or_else(PoisonError::into_inner);
    refreshed(store, p, clock::uptime_millis(), 0)
}

fn refreshed(store: &Store, p: &'static ProtonVpn, now: i64, every: i64) -> bool {
    let saved = || store.current_accounts().get(p.id()).and_then(|blob| proton::session(blob));
    let Some(session) = saved() else { return true };
    let uid = session.uid.clone();
    let older = |age: i64| lists().get(&uid).and_then(Option::as_ref).is_none_or(|l| now - l.at >= age);
    if !older(every) {
        return true;
    }
    // Only while the account is still signed in to Proton with this session.
    let save = |new: Option<Session>| {
        store.edit_account(p.id(), |blob| {
            proton::session(blob).filter(|s| s.uid == uid)?;
            proton::with_session(blob, new)
        })
    };
    let loaded = match load(p, &session) {
        // Proton may retire the old tokens at once, so the new ones are saved before they are used.
        Err(Error::Auth { .. }) => proton_auth::renew(&session).and_then(|new| {
            if save(Some(new.clone())) {
                return load(p, &new);
            }
            proton_auth::revoke(&new);
            Ok(0)
        }),
        other => other,
    };
    match loaded {
        // Signed out while it was asked for.
        Ok(_) if saved().is_none_or(|s| s.uid != uid) => forget(&uid),
        Ok(_) => {}
        Err(Error::Auth { .. }) => {
            log::w("Unbraid", "proton: the session ended");
            save(None);
            forget(&uid);
        }
        Err(e) => {
            log::w("Unbraid", &format!("proton: no server list: {}", redact::log(&e)));
            if older(MAX_AGE) && !failed(&uid) {
                lists().insert(uid, None);
                CHANGES.send_replace(());
            }
            return false;
        }
    }
    true
}

/// Keeps the lists of the accounts signed in to Proton for as long as the app runs. On the app's runtime.
pub fn watch(store: Arc<Store>) {
    tokio::spawn(async move {
        let mut accounts = store.accounts();
        loop {
            accounts.borrow_and_update();
            let s = store.clone();
            let all = tokio::task::spawn_blocking(move || refresh(&s, clock::uptime_millis())).await.unwrap_or(false);
            if !all {
                tokio::time::sleep(PAUSE).await;
            }
            let wait = if all { Duration::from_millis(REFRESH as u64) } else { RETRY };
            tokio::select! {
                _ = accounts.changed() => {}
                _ = ASKED.notified() => {}
                _ = tokio::time::sleep(wait) => {}
            }
        }
    });
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::providers::key_provider;
    use crate::providers::proton_auth::tests::{self as fake, KEY_A, KEY_B, Proton};
    use std::path::Path;

    /// A list changed.
    pub(crate) fn tick() {
        CHANGES.send_replace(());
    }

    fn open(dir: &Path) -> Arc<Store> {
        Store::new(dir, Box::new(|_| Ok([7; 32])))
    }

    /// An account signed in to Proton with the session `uid`.
    fn signed_in(dir: &Path, uid: &str) -> Arc<Store> {
        let store = open(dir);
        let blob = r#"{"privateKey":"test-wireguard","address":[],"dns":[],"port":51820,"mtu":1280}"#;
        assert!(store.account("proton", proton::with_session(blob, Some(fake::session(uid))).as_deref()));
        store
    }

    fn saved(store: &Store) -> Option<Session> {
        proton::session(&store.current_accounts()["proton"])
    }

    fn list(key: &str, load: i64) -> String {
        let mut row = fake::logical("NL#1", 0, &[fake::peer("one", "8.8.8.8", key, "nl-1.proton.invalid")]);
        row["Load"] = load.into();
        fake::listed(&[row])
    }

    fn hosts(uid: &str) -> Option<Vec<String>> {
        entries(uid).map(|rows| rows.iter().map(|e| e.hostname.clone()).collect())
    }

    fn now() -> i64 {
        clock::uptime_millis()
    }

    /// After a restart the list is asked for with the saved session, again until it is there, and then only when it is due.
    #[test]
    fn startup_restores_the_direct_list() {
        let dir = tempfile::tempdir().unwrap();
        signed_in(dir.path(), "start");
        let p = Proton::default();
        p.answer("/vpn/v2", 503, r#"{"Code":503}"#);
        p.answer("/vpn/v2", 200, fake::PLAN);
        p.answer(fake::LOGICALS, 200, &list(KEY_A, 1));
        let store = open(dir.path());
        assert!(!failed("uid-start"), "not asked for yet");
        let mut ticks = changes();
        ticks.borrow_and_update();
        p.serve(|| {
            assert!(!refresh(&store, now()));
            assert_eq!((vec!["/vpn/v2".to_string()], None), (p.seen(), hosts("uid-start")));
            assert!(failed("uid-start") && ticks.has_changed().unwrap());
            assert!(refresh(&store, now()));
            assert_eq!(Some(vec!["nl-1.proton.invalid".to_string()]), hosts("uid-start"));
            assert_eq!("Netherlands", countries("uid-start").unwrap()[0].name);
            assert_eq!(vec!["/vpn/v2", fake::LOGICALS], p.seen());
            assert!(refresh(&store, now() + REFRESH - MINUTE) && p.seen().is_empty());
            assert!(refresh(&store, now() + REFRESH) && !p.seen().is_empty());
            // Signed out, or never signed in to Proton: nothing is asked.
            assert!(store.edit_account("proton", |blob| proton::with_session(blob, None)));
            assert!(refresh(&store, now() + MAX_AGE) && p.seen().is_empty());
        });
        assert!(refresh(&open(tempfile::tempdir().unwrap().path()), now()));
    }

    /// An access token that ran out is renewed once. The new tokens are on disk before the list is asked for, so they
    /// outlive a request that fails right after, and the WireGuard account stays when the sign-in to Proton ends.
    #[test]
    fn a_cold_start_renews_the_saved_session_and_a_rejected_one_is_erased() {
        let dir = tempfile::tempdir().unwrap();
        let store = signed_in(dir.path(), "cold");
        let p = Proton::default();
        p.answer("/vpn/v2", 401, r#"{"Code":401}"#);
        p.answer(
            "/auth/v4/refresh",
            200,
            r#"{"Code":1000,"UID":"uid-cold","AccessToken":"access-new","RefreshToken":"refresh-new","Scopes":["vpn"]}"#,
        );
        p.answer("/vpn/v2", 200, fake::PLAN);
        p.answer(fake::LOGICALS, 502, r#"{"Code":502}"#);
        p.answer(fake::LOGICALS, 200, &list(KEY_A, 1));
        let renewed = |store: &Store| serde_json::to_string(&saved(store)).unwrap().contains("refresh-new");
        p.serve(|| {
            assert!(!refresh(&store, now()));
            assert!(renewed(&store) && renewed(&open(dir.path())));
            assert!(refresh(&store, now()) && hosts("uid-cold").is_some());
        });
        let list = [fake::LOGICALS, "/vpn/v2", fake::LOGICALS];
        assert_eq!([&["/vpn/v2", "/auth/v4/refresh", "/vpn/v2"][..], &list].concat(), p.seen());

        let p = Proton::default();
        p.answer("/vpn/v2", 401, r#"{"Code":401}"#);
        p.answer("/auth/v4/refresh", 422, r#"{"Code":10013}"#);
        let mut ticks = changes();
        ticks.borrow_and_update();
        p.serve(|| assert!(refresh(&store, now() + REFRESH), "there is nothing left to try"));
        assert!(saved(&store).is_none() && saved(&open(dir.path())).is_none() && hosts("uid-cold").is_none());
        assert!(ticks.has_changed().unwrap());
        let blob = &store.current_accounts()["proton"];
        assert_eq!("test-wireguard", key_provider::account(blob).unwrap().private_key);
    }

    /// A list that can't be asked for again is used for two hours, not longer.
    #[test]
    fn a_list_is_used_until_it_is_too_old() {
        let dir = tempfile::tempdir().unwrap();
        let store = signed_in(dir.path(), "old");
        let rows = || PROTON.listed(vec![crate::providers::proton::tests::row("Norway", "NO#1", "1.1.1.2")]);
        let p = Proton::default();
        let (young, old) = (now() - MAX_AGE + MINUTE, now() - MAX_AGE);
        keep("uid-old", rows(), young);
        p.serve(|| assert!(!refresh(&store, now())));
        assert!(hosts("uid-old").is_some());
        keep("uid-old", rows(), old);
        assert!(hosts("uid-old").is_none());
        p.serve(|| assert!(!refresh(&store, now())));
        assert!(failed("uid-old") && saved(&store).is_some());
    }

    /// What Proton changes about a server's load is no news to a tunnel; another key is.
    #[test]
    fn only_other_servers_are_a_change() {
        let rows = |key: &str, load: i64| {
            let p = Proton::new(&[("/vpn/v2", fake::PLAN), (fake::LOGICALS, &list(key, load))]);
            p.serve(|| proton_auth::catalogue(&fake::session("same"), false)).unwrap()
        };
        let first = rows(KEY_A, 1);
        assert!(same_peers(&first, &rows(KEY_A, 90)) && !same_peers(&first, &rows(KEY_B, 1)));
    }

    /// An account signed out while its list was on the way keeps neither the list nor the session.
    #[test]
    fn a_sign_out_meanwhile_wins() {
        let dir = tempfile::tempdir().unwrap();
        let store = signed_in(dir.path(), "out");
        let signed_out = store.clone();
        let p = Proton::new(&[("/vpn/v2", fake::PLAN), (fake::LOGICALS, &list(KEY_A, 1))]);
        p.on(fake::LOGICALS, move || assert!(signed_out.account("proton", None)));
        p.serve(|| assert!(refresh(&store, now())));
        assert!(hosts("uid-out").is_none() && store.current_accounts().is_empty());
    }
}
