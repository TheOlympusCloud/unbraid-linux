//! Whether a newer release is out: asked of this port's own releases on GitHub, and only once the user said yes.
//!
//! The request names unbraid and its version, nothing else, and goes out about once a day while checks are on. What it
//! answers is a version number: the user downloads and installs a release by hand.

use crate::error::Result;
use crate::prefs::SharedPreferences;
use crate::store::Store;
use crate::{APP, desktop, http};
use std::fmt;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;
use tokio::sync::watch;

const URL: &str = "https://api.github.com/repos/TheOlympusCloud/unbraid-linux/releases/latest";
/// Where the user downloads it.
pub const DOWNLOAD: &str = "https://github.com/TheOlympusCloud/unbraid-linux/releases/latest";
/// This version as its release is tagged, without the `v`: the app's own, then this port's revision of it.
pub const INSTALLED: &str = concat!(env!("CARGO_PKG_VERSION"), "-", env!("UNBRAID_PKGREL"));
const AGENT: &str = concat!("unbraid/", env!("CARGO_PKG_VERSION"), "-", env!("UNBRAID_PKGREL"));

const HOUR_MS: i64 = 3_600_000;
const DAY_MS: i64 = 24 * HOUR_MS;

/// A release by its number, `major.minor.patch-revision`, a later one being greater; the default is none.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
pub struct Release(i64);

impl Release {
    /// The release a tag names (`v2.8.2-6`, or without the `v`); none for a tag of any other shape.
    pub fn of(tag: &str) -> Option<Release> {
        let (version, revision) = tag.strip_prefix('v').unwrap_or(tag).split_once('-')?;
        let parts: Vec<&str> = version.split('.').chain([revision]).collect();
        let number = |p: &&str| (1..=3).contains(&p.len()) && p.bytes().all(|b| b.is_ascii_digit());
        if parts.len() != 4 || !parts.iter().all(number) {
            return None;
        }
        Some(Release(parts.iter().fold(0, |n, p| n * 1000 + p.parse::<i64>().unwrap_or(0))))
    }

    fn installed() -> Release {
        Release::of(INSTALLED).unwrap_or_default()
    }
}

impl fmt::Display for Release {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        let part = |unit: i64| self.0 / unit % 1000;
        write!(f, "{}.{}.{}-{}", part(1_000_000_000), part(1_000_000), part(1000), part(1))
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct UpdateState {
    pub enabled: bool,
    /// Whether the user has been asked to turn checks on, in the welcome or later.
    pub asked: bool,
    last_attempt_ms: i64,
    /// Whether the last attempt got no valid answer: one is saved as such until its answer is written ([`due`]).
    pub(crate) failed: bool,
    /// The newest release GitHub has told of.
    pub latest: Release,
    /// The release whose card was dismissed, and the newest one a notification was shown for.
    dismissed: Release,
    notified: Release,
}

impl UpdateState {
    /// The newest known release, while checks are on and it is newer than this one.
    pub fn newer(&self) -> Option<Release> {
        self.newer_than(Release::installed())
    }

    fn newer_than(&self, installed: Release) -> Option<Release> {
        (self.enabled && self.latest > installed).then_some(self.latest)
    }

    /// The release the Routes card tells of: a newer one that wasn't dismissed.
    pub fn card(&self) -> Option<Release> {
        self.newer().filter(|&r| r > self.dismissed)
    }

    /// Whether GitHub named the newest release when last asked: what it said before a check that failed may be old.
    pub fn answered(&self) -> bool {
        self.latest != Release::default() && !self.failed
    }

    /// Checks on or off, as the user said when asked or in Settings.
    pub fn answer(&mut self, on: bool) {
        (self.enabled, self.asked) = (on, true);
    }

    pub fn dismiss(&mut self) {
        self.dismissed = self.latest;
    }

    /// Checks on, with `latest` the newest release known.
    #[cfg(test)]
    pub(crate) fn known(latest: Option<&str>) -> UpdateState {
        let latest = latest.map_or(Release::default(), |tag| Release::of(tag).unwrap());
        UpdateState { enabled: true, asked: true, latest, ..UpdateState::default() }
    }
}

/// Whether to ask now: a day after the last answer, an hour after an attempt without one. A clock set back asks too.
fn due(s: &UpdateState, now: i64) -> bool {
    let since = now - s.last_attempt_ms;
    s.enabled && (since < 0 || since >= if s.failed { HOUR_MS } else { DAY_MS })
}

/// The release GitHub's answer names; none if it isn't one of ours.
fn parse(text: &str) -> Option<Release> {
    let answer: serde_json::Value = serde_json::from_str(text).ok()?;
    Release::of(answer.get("tag_name")?.as_str()?)
}

fn fetch() -> Result<String> {
    http::get(URL, &[("User-Agent", AGENT)])
}

/// What is known about releases, kept in `updates.properties` in the data folder.
pub struct Updates {
    prefs: SharedPreferences,
    state: watch::Sender<UpdateState>,
    /// One check at a time.
    turn: Mutex<()>,
}

impl Updates {
    pub fn open(file: PathBuf) -> Updates {
        let p = SharedPreferences::new(file);
        let release = |key| Release(p.get_long(key, 0));
        let state = UpdateState {
            enabled: p.get_boolean("enabled", false),
            asked: p.get_boolean("asked", false),
            last_attempt_ms: p.get_long("last_attempt", 0),
            failed: p.get_boolean("failed", false),
            latest: release("latest"),
            dismissed: release("dismissed"),
            notified: release("notified"),
        };
        Updates { prefs: p, state: watch::Sender::new(state), turn: Mutex::new(()) }
    }

    pub fn state(&self) -> UpdateState {
        *self.state.borrow()
    }

    pub fn subscribe(&self) -> watch::Receiver<UpdateState> {
        self.state.subscribe()
    }

    /// Applies `f` and saves what it changed.
    pub fn edit(&self, f: impl FnOnce(&mut UpdateState)) {
        self.state.send_if_modified(|s| {
            let before = *s;
            f(s);
            if *s == before {
                return false;
            }
            self.prefs.edit(|e| {
                e.put_boolean("enabled", s.enabled);
                e.put_boolean("asked", s.asked);
                e.put_long("last_attempt", s.last_attempt_ms);
                e.put_boolean("failed", s.failed);
                e.put_long("latest", s.latest.0);
                e.put_long("dismissed", s.dismissed.0);
                e.put_long("notified", s.notified.0);
            });
            true
        });
    }

    /// Asks with `fetch` when it is time to ([`due`]).
    fn check(&self, now: i64, fetch: impl FnOnce() -> Result<String>) {
        let _turn = self.turn.lock().unwrap_or_else(PoisonError::into_inner);
        let before = self.state();
        // Saved as an attempt without an answer until there is one: a check that ends here (the app stopped) is then due
        // again in an hour, not in a day.
        let mut asking = false;
        self.edit(|s| {
            asking = due(s, now);
            if asking {
                (s.last_attempt_ms, s.failed) = (now, true);
            }
        });
        if !asking {
            return;
        }
        let release = fetch().ok().and_then(|text| parse(&text));
        self.edit(|s| {
            if s.enabled {
                (s.latest, s.failed) = (release.unwrap_or(s.latest), release.is_none());
            } else {
                // Turned off meanwhile: the answer goes, and the attempt with it, so that checks turned on again ask at once.
                (s.last_attempt_ms, s.failed) = (before.last_attempt_ms, before.failed);
            }
        });
    }

    /// Asks when it is time to, and gives the newer release to notify of: each one once, none dismissed already.
    fn look(&self, now: i64, fetch: impl FnOnce() -> Result<String>) -> Option<Release> {
        self.check(now, fetch);
        let mut news = None;
        self.edit(|s| {
            news = s.card().filter(|&r| r > s.notified);
            s.notified = news.unwrap_or(s.notified);
        });
        news
    }
}

/// Looks for a newer release for as long as the app runs, while the user wants it to. On the app's runtime.
pub fn watch(store: Arc<Store>) {
    tokio::spawn(async move {
        let mut state = store.updates.subscribe();
        loop {
            state.borrow_and_update();
            let s = store.clone();
            let now = chrono::Utc::now().timestamp_millis();
            if let Ok(Some(r)) = tokio::task::spawn_blocking(move || s.updates.look(now, fetch)).await {
                desktop::notify(&format!("{APP} {r} is out"), NEWS);
            }
            tokio::select! {
                _ = state.changed() => {}
                _ = tokio::time::sleep(Duration::from_millis(HOUR_MS as u64)) => {}
            }
        }
    });
}

/// What a newer release's card and notification say under its number.
pub const NEWS: &str = "Download it from GitHub and install it over this one. Your settings stay.";

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::Error;
    use crate::http::fake;

    const NOW: i64 = 100_000_000;

    fn updates(dir: &tempfile::TempDir) -> Updates {
        Updates::open(dir.path().join("updates.properties"))
    }

    fn on(dir: &tempfile::TempDir, latest: &str) -> Updates {
        let u = updates(dir);
        u.edit(|s| {
            s.answer(true);
            s.latest = Release::of(latest).unwrap();
        });
        u
    }

    fn release(tag: &str) -> Release {
        Release::of(tag).unwrap()
    }

    fn answer(tag: &str) -> Result<String> {
        Ok(format!("{{\"url\":\"https://api.github.com/x\",\"tag_name\":\"{tag}\",\"draft\":false}}"))
    }

    fn never() -> Result<String> {
        panic!("a request went out")
    }

    #[test]
    fn only_our_own_tags_are_releases() {
        assert_eq!(Some(release("2.8.4-1")), parse(&answer("v2.8.4-1").unwrap()));
        assert_eq!("2.8.4-1", release("v2.8.4-1").to_string());
        assert_eq!("3.10.0-12", release("v3.10.0-12").to_string());
        for tag in [
            "",
            "v",
            "2.8.4",
            "v2.8-1",
            "v2.8.4.5-1",
            "v2.8.4-",
            "v2.8.4-1-2",
            "v2.8.4-rc1",
            "v2.8.1234-1",
            "v2.8.-4-1",
            "v2.+8.4-1",
            "vv2.8.4-1",
            " v2.8.4-1",
            "v2.8.４-1",
            "engine-1",
        ] {
            assert_eq!(None, Release::of(tag), "{tag}");
        }
        for text in [
            "",
            "[]",
            "{}",
            "null",
            "{\"tag_name\":2}",
            "{\"tag_name\":null}",
            "{\"name\":\"v2.8.4-1\"}",
            "{\"tag_name\":\"v2.8.4-1\"",
        ] {
            assert_eq!(None, parse(text), "{text}");
        }
    }

    #[test]
    fn releases_compare_by_number() {
        let sorted = ["2.8.2-6", "2.8.2-7", "2.8.2-10", "2.8.10-1", "2.10.0-1", "3.7.4-1"].map(release);
        assert!(sorted.is_sorted_by(|a, b| a < b));
        let mut s = UpdateState { enabled: true, latest: release("3.7.4-2"), ..UpdateState::default() };
        assert_eq!(Some(s.latest), s.newer_than(release("3.7.4-1")));
        assert_eq!(None, s.newer_than(release("3.7.4-2")));
        assert_eq!(None, s.newer_than(release("3.7.5-1")));
        s.enabled = false;
        assert_eq!(None, s.newer_than(release("3.7.4-1")));
    }

    /// The version the packages are made with: a release with an installed version it can't read would never be news.
    #[test]
    fn this_version_is_one_of_ours() {
        assert_eq!(INSTALLED, Release::of(INSTALLED).unwrap().to_string());
        let build = include_str!("../../packaging/build.sh");
        assert!(build.contains(&format!("\nPKGREL={}\n", INSTALLED.split_once('-').unwrap().1)));
    }

    #[test]
    fn a_dismissed_release_shows_no_card() {
        let mut s = UpdateState { enabled: true, latest: release("999.0.0-1"), ..UpdateState::default() };
        assert_eq!(Some(s.latest), s.card());
        s.dismiss();
        assert_eq!((None, Some(s.latest)), (s.card(), s.newer()));
        s.latest = release("999.0.0-2");
        assert_eq!(Some(s.latest), s.card());
    }

    /// Checks turned off and on again tell nothing of a release whose card was dismissed before its notification.
    #[test]
    fn a_dismissed_release_is_no_news() {
        let dir = tempfile::tempdir().unwrap();
        let u = on(&dir, "999.0.0-1");
        u.edit(UpdateState::dismiss);
        assert_eq!(None, u.look(NOW, || answer("v999.0.0-1")));
        assert_eq!(Some(release("999.0.0-2")), u.look(NOW + DAY_MS, || answer("v999.0.0-2")));
    }

    #[test]
    fn asks_a_day_after_an_answer_and_an_hour_after_none() {
        assert!(!due(&UpdateState::default(), NOW));
        let s = UpdateState { enabled: true, last_attempt_ms: 100, ..UpdateState::default() };
        assert!(!due(&s, 100 + DAY_MS - 1));
        assert!(due(&s, 100 + DAY_MS));
        assert!(due(&s, 99), "the clock was set back");
        let failed = UpdateState { failed: true, ..s };
        assert!(!due(&failed, 100 + HOUR_MS - 1));
        assert!(due(&failed, 100 + HOUR_MS));
        assert!(!due(&UpdateState { enabled: false, ..s }, 100 + DAY_MS));
    }

    /// Nothing is asked before the user says yes, however long that takes, nor once they said no.
    #[test]
    fn no_request_before_the_yes() {
        let dir = tempfile::tempdir().unwrap();
        let u = updates(&dir);
        assert_eq!((false, false), (u.state().enabled, u.state().asked));
        assert_eq!(None, u.look(NOW, never));
        assert_eq!(None, u.look(NOW + 30 * DAY_MS, never));
        u.edit(|s| s.answer(false));
        assert_eq!(None, u.look(NOW + 60 * DAY_MS, never));
        assert_eq!((false, true), (u.state().enabled, u.state().asked));
        u.edit(|s| s.answer(true));
        assert_eq!(Some(release("999.0.0-1")), u.look(NOW + 60 * DAY_MS, || answer("v999.0.0-1")));
    }

    #[test]
    fn a_failure_keeps_the_last_release() {
        let dir = tempfile::tempdir().unwrap();
        let u = on(&dir, "1.0.0-3");
        for (now, reply) in [(NOW, Err(Error::Status { code: 403 })), (NOW + HOUR_MS, Ok("garbage".into()))] {
            u.check(now, || reply);
            let s = u.state();
            assert_eq!((now, true, release("1.0.0-3")), (s.last_attempt_ms, s.failed, s.latest));
            u.check(now + 1, never);
        }
        u.check(NOW + 2 * HOUR_MS, || answer("v1.0.0-4"));
        assert_eq!((false, release("1.0.0-4")), (u.state().failed, u.state().latest));
        u.check(NOW + 3 * HOUR_MS, never);
    }

    #[test]
    fn turning_checks_off_meanwhile_discards_the_answer() {
        let dir = tempfile::tempdir().unwrap();
        let u = on(&dir, "1.0.0-3");
        u.check(NOW, || {
            u.edit(|s| s.answer(false));
            answer("v1.0.0-4")
        });
        let s = u.state();
        assert_eq!((false, release("1.0.0-3"), false), (s.enabled, s.latest, s.failed));
        // On again, it asks at once, not in a day.
        u.edit(|s| s.answer(true));
        assert!(due(&u.state(), NOW));
    }

    /// The app stopped while it was asking: the attempt was already saved as one without an answer.
    #[test]
    fn an_interrupted_check_is_tried_again_in_an_hour() {
        let dir = tempfile::tempdir().unwrap();
        let u = on(&dir, "1.0.0-3");
        u.check(NOW, || {
            let after_a_restart = updates(&dir).state();
            assert_eq!((NOW, true), (after_a_restart.last_attempt_ms, after_a_restart.failed));
            assert!(due(&after_a_restart, NOW + HOUR_MS));
            answer("v1.0.0-4")
        });
        assert_eq!(u.state(), updates(&dir).state(), "everything is saved");
        assert!(!due(&u.state(), NOW + HOUR_MS));
    }

    /// The request names the app and its version: no computer, no system, no account.
    #[test]
    fn the_request_names_only_the_app_and_its_version() {
        let (text, sent) = fake::sent(|url| (200, format!("asked {url}")), fetch);
        assert_eq!(format!("asked {URL}"), text.unwrap());
        assert_eq!(vec![("User-Agent".to_string(), format!("unbraid/{INSTALLED}"))], sent);
        assert!(URL.ends_with("/repos/TheOlympusCloud/unbraid-linux/releases/latest"));
    }

    #[test]
    fn a_release_is_announced_once() {
        let dir = tempfile::tempdir().unwrap();
        let u = on(&dir, INSTALLED);
        assert_eq!(None, u.look(NOW, || answer(INSTALLED)));
        assert_eq!(Some(release("999.0.0-1")), u.look(NOW + DAY_MS, || answer("v999.0.0-1")));
        assert_eq!(None, u.look(NOW + DAY_MS, never));
        assert_eq!(None, updates(&dir).look(NOW + 2 * DAY_MS, || answer("v999.0.0-1")));
        assert_eq!(Some(release("999.0.0-2")), u.look(NOW + 2 * DAY_MS, || answer("v999.0.0-2")));
    }
}
