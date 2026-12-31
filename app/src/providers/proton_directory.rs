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
use indexmap::IndexMap;
use std::collections::HashMap;
use std::sync::{Arc, LazyLock, Mutex, MutexGuard, PoisonError};
use std::time::Duration;
use tokio::sync::{Notify, watch};
use tokio::time::Instant;

const MINUTE: i64 = 60_000;
/// How old a list may be, and at what age it is asked for again.
const MAX_AGE: i64 = 120 * MINUTE;
const REFRESH: i64 = 30 * MINUTE;
/// The wait after a list that couldn't be had, in minutes: longer with each failure in a row.
const RETRY: [u64; 5] = [1, 2, 5, 15, 30];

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

/// `f` of the list of the session `uid`; none while there is none young enough. It never asks for one: a page is drawn
/// often.
fn listed<T>(uid: &str, f: impl FnOnce(&List) -> T) -> Option<T> {
    let now = clock::uptime_millis();
    lists().get(uid).and_then(Option::as_ref).filter(|l| now - l.at < MAX_AGE).map(f)
}

/// The servers on the list of the session `uid`; none while there is no list young enough.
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

/// Has a list that is missing or late asked for sooner, for a route that waits for it ([`keep_asking`]).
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

/// Asks for each account's list that is missing or late; why one couldn't be had, to try again.
fn refresh(store: &Store, now: i64) -> Result<()> {
    let _turn = TURN.lock().unwrap_or_else(PoisonError::into_inner);
    // Both, also when the first one fails.
    match [&PROTON, &PROTON_FREE].map(|p| refreshed(store, p, now, REFRESH)) {
        // What Proton answered counts for more than a lost network.
        [Err(Error::Io(_)), Err(e)] => Err(e),
        [a, b] => a.and(b),
    }
}

/// Asks for the list of `p`'s account now, however young the one here is.
pub fn read_again(store: &Store, p: &'static ProtonVpn) -> Result<()> {
    let _turn = TURN.lock().unwrap_or_else(PoisonError::into_inner);
    refreshed(store, p, clock::uptime_millis(), 0)
}

fn refreshed(store: &Store, p: &'static ProtonVpn, now: i64, every: i64) -> Result<()> {
    let saved = || store.current_accounts().get(p.id()).and_then(|blob| proton::session(blob));
    let Some(session) = saved() else { return Ok(()) };
    let uid = session.uid.clone();
    let older = |age: i64| lists().get(&uid).and_then(Option::as_ref).is_none_or(|l| now - l.at >= age);
    if !older(every) {
        return Ok(());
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
            return Err(e);
        }
    }
    Ok(())
}

/// Keeps the lists of the accounts signed in to Proton for as long as the app runs. On the app's runtime.
pub fn watch(store: Arc<Store>) {
    tokio::spawn(keep_asking(store, &ASKED, |s| refresh(s, clock::uptime_millis())));
}

/// The sessions that `accounts` keeps with Proton.
fn sessions(accounts: &IndexMap<String, String>) -> [Option<String>; 2] {
    [&PROTON, &PROTON_FREE].map(|p| Some(proton::session(accounts.get(p.id())?)?.uid))
}

/// How long until the first of the lists of the sessions `uids` is too old; none when none is in use.
fn lasts(uids: &[Option<String>], now: i64) -> Option<Duration> {
    let all = lists();
    let left = uids.iter().flatten().filter_map(|uid| Some(all.get(uid)?.as_ref()?.at + MAX_AGE - now));
    left.filter(|ms| *ms > 0).min().map(|ms| Duration::from_millis(ms as u64))
}

/// Has `refresh` ask when a list is due, at once after another sign-in to Proton, and after failures ever later. A route
/// that waits for a list (`asked`) shortens that to a minute while Proton can't be reached, not once it has refused.
/// The try when a list gets too old comes on time: it is what stops the list's tunnels.
async fn keep_asking(
    store: Arc<Store>,
    asked: &Notify,
    refresh: impl Fn(&Store) -> Result<()> + Clone + Send + 'static,
) {
    let minutes = |n: u64| Duration::from_secs(60 * n);
    let mut accounts = store.accounts();
    let (mut known, mut failures) = (Default::default(), 0);
    loop {
        let now = sessions(&accounts.borrow_and_update());
        if now != known {
            (known, failures) = (now, 0);
        }
        let (s, ask) = (store.clone(), refresh.clone());
        let got = tokio::task::spawn_blocking(move || ask(&s)).await;
        let got = got.unwrap_or_else(|e| Err(Error::State(e.to_string())));
        let tried = Instant::now();
        let (least, wait) = match got {
            Ok(()) => {
                failures = 0;
                (Duration::ZERO, Duration::from_millis(REFRESH as u64))
            }
            Err(e) => {
                let wait = minutes(RETRY[failures.min(RETRY.len() - 1)]);
                let wait = lasts(&known, clock::uptime_millis()).map_or(wait, |left| left.min(wait));
                failures += 1;
                (if matches!(e, Error::Io(_)) { minutes(1) } else { wait }, wait)
            }
        };
        tokio::select! {
            _ = accounts.wait_for(|all| sessions(all) != known) => {}
            _ = async {
                asked.notified().await;
                tokio::time::sleep_until(tried + least).await;
            } => {}
            _ = tokio::time::sleep_until(tried + wait) => {}
        }
    }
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
            assert!(refresh(&store, now()).is_err());
            assert_eq!((vec!["/vpn/v2".to_string()], None), (p.seen(), hosts("uid-start")));
            assert!(failed("uid-start") && ticks.has_changed().unwrap());
            refresh(&store, now()).unwrap();
            assert_eq!(Some(vec!["nl-1.proton.invalid".to_string()]), hosts("uid-start"));
            assert_eq!("Netherlands", countries("uid-start").unwrap()[0].name);
            assert_eq!(vec!["/vpn/v2", fake::LOGICALS], p.seen());
            assert!(refresh(&store, now() + REFRESH - MINUTE).is_ok() && p.seen().is_empty());
            assert!(refresh(&store, now() + REFRESH).is_ok() && !p.seen().is_empty());
            // Signed out, or never signed in to Proton: nothing is asked.
            assert!(store.edit_account("proton", |blob| proton::with_session(blob, None)));
            assert!(refresh(&store, now() + MAX_AGE).is_ok() && p.seen().is_empty());
        });
        refresh(&open(tempfile::tempdir().unwrap().path()), now()).unwrap();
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
            assert!(refresh(&store, now()).is_err());
            assert!(renewed(&store) && renewed(&open(dir.path())));
            assert!(refresh(&store, now()).is_ok() && hosts("uid-cold").is_some());
        });
        let list = [fake::LOGICALS, "/vpn/v2", fake::LOGICALS];
        assert_eq!([&["/vpn/v2", "/auth/v4/refresh", "/vpn/v2"][..], &list].concat(), p.seen());

        let p = Proton::default();
        p.answer("/vpn/v2", 401, r#"{"Code":401}"#);
        p.answer("/auth/v4/refresh", 422, r#"{"Code":10013}"#);
        let mut ticks = changes();
        ticks.borrow_and_update();
        p.serve(|| refresh(&store, now() + REFRESH).expect("there is nothing left to try"));
        assert!(saved(&store).is_none() && saved(&open(dir.path())).is_none() && hosts("uid-cold").is_none());
        assert!(ticks.has_changed().unwrap());
        let blob = &store.current_accounts()["proton"];
        assert_eq!("test-wireguard", key_provider::account(blob).unwrap().private_key);
    }

    /// All of Proton's servers fit: over 20,000, each row as long as Proton's own apps show it.
    #[test]
    fn a_list_as_long_as_protons_is_read() {
        let row = |i: usize| {
            let ip = format!("8.{}.{}.{}", i >> 16, i >> 8 & 255, i & 255);
            let mut row = fake::logical(&format!("NL#{i}"), 0, &[fake::peer("one", &ip, KEY_A, "nl-1.proton.invalid")]);
            row["Padding"] = "x".repeat(724 - row.to_string().len().min(700)).into();
            row
        };
        let all = fake::listed(&(1..=25_000).map(row).collect::<Vec<_>>());
        assert!(all.len() > 17 << 20, "{}", all.len());
        let p = Proton::new(&[("/vpn/v2", fake::PLAN), (fake::LOGICALS, &all)]);
        assert_eq!(25_000, p.serve(|| load(&PROTON, &fake::session("long"))).unwrap());
        forget("uid-long");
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
        assert!(p.serve(|| refresh(&store, now())).is_err());
        assert!(hosts("uid-old").is_some());
        keep("uid-old", rows(), old);
        assert!(hosts("uid-old").is_none());
        assert!(p.serve(|| refresh(&store, now())).is_err());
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
        p.serve(|| refresh(&store, now())).unwrap();
        assert!(hosts("uid-out").is_none() && store.current_accounts().is_empty());
    }

    /// Each failure in a row makes the wait longer, and a list that came starts over. A route that waits for one is worth
    /// a try each minute while the network is gone; a Proton that refuses is left alone, however often it is wanted.
    /// Another sign-in to Proton is asked for at once, a change of the account that isn't one is nothing new.
    #[tokio::test(start_paused = true)]
    async fn failures_in_a_row_are_asked_again_ever_later() {
        let dir = tempfile::tempdir().unwrap();
        let store = signed_in(dir.path(), "wait");
        let answer = Arc::new(Mutex::new(Err(Error::Status { code: 429 })));
        let (tries, mut tried) = tokio::sync::mpsc::unbounded_channel();
        let (wanted, reply) = (Arc::new(Notify::new()), answer.clone());
        let (s, w) = (store.clone(), wanted.clone());
        let refresh = move |_: &Store| {
            // Read first: once told of the try, the test may already set the next answer.
            let said = reply.lock().unwrap().clone();
            tries.send(()).unwrap();
            said
        };
        tokio::spawn(async move { keep_asking(s, &w, refresh).await });
        let mut last = Instant::now();
        let mut next = async || {
            tried.recv().await.unwrap();
            let minutes = last.elapsed().as_secs_f64() / 60.0;
            last = Instant::now();
            minutes.round() as i64
        };
        for minutes in [0, 1, 2, 5, 15, 30, 30] {
            assert_eq!(minutes, next().await);
            wanted.notify_one();
        }
        *answer.lock().unwrap() = Ok(());
        assert_eq!(30, next().await);
        *answer.lock().unwrap() = Err(Error::Io("no network".into()));
        assert_eq!([30, 1, 2], [next().await, next().await, next().await]);
        wanted.notify_one();
        assert_eq!([1, 15], [next().await, next().await], "a route waits, then none does");

        let edit = |uid: &str, key: &str| {
            let blob = format!(r#"{{"privateKey":"{key}","address":[],"dns":[],"port":51820,"mtu":1280}}"#);
            assert!(store.account("proton", proton::with_session(&blob, Some(fake::session(uid))).as_deref()));
        };
        edit("wait", "another");
        assert_eq!(30, next().await);
        edit("next", "another");
        assert_eq!([0, 1], [next().await, next().await]);
        keep("uid-next", vec![], clock::uptime_millis() - MAX_AGE + 10 * MINUTE);
        assert_eq!([2, 5, 10], [next().await, next().await, next().await], "its list is too old then");
    }

    /// The picker and Proton's page read the list each time they are drawn: only a route that connects asks for one.
    #[test]
    fn drawing_a_page_asks_for_nothing() {
        let blob = proton::tests::with_uid(&proton::tests::legacy(), "drawn");
        let a = key_provider::account(&blob).unwrap();
        let loc = crate::model::Location { group: Some(proton::DIRECT.into()), ..crate::model::Location::of("proton") };
        // Other tests' routes ask too, so an answer that must be "no" is taken as soon as one is.
        let asks = |f: &dyn Fn()| {
            (0..50).all(|_| {
                ASKED.notify_one();
                was_asked();
                f();
                was_asked()
            })
        };
        assert!(!asks(&|| {
            assert!(countries("uid-drawn").is_none() && PROTON.current_direct(&loc, &a).is_none());
        }));
        assert!(asks(&|| assert!(PROTON.connect(&loc, &blob).is_err())));
    }

    /// Whether a list was asked for since the last call.
    fn was_asked() -> bool {
        use std::future::Future;
        let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
        std::pin::pin!(ASKED.notified()).poll(&mut cx).is_ready()
    }
}
