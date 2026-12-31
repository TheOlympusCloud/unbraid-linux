//! The browser's way out for a Tailscale sign-in. A browser that goes through a Tailscale exit node can't load a sign-in
//! page of another company (Google, GitHub) before this computer is signed in. After the user's yes it connects directly,
//! and always goes back: signed in, taken back, ten minutes after the yes, or with the connection's end.

use crate::model::Setup;
use crate::vpn::{Phase, VpnState};
use crate::{apps, clock, desktop};

/// How long a browser stays out at most, from the yes (ms, on the clock that counts suspend).
pub const LIMIT: i64 = 10 * 60_000;
/// How long the sign-in link may take before the way out ends without one.
const LINK: i64 = 40_000;

/// The browser let out, by its key in the setup's apps, and until when. Never saved.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LetOut {
    pub app: String,
    pub until: i64,
}

impl LetOut {
    pub fn new(app: String) -> LetOut {
        LetOut { app, until: clock::elapsed_realtime() + LIMIT }
    }

    pub fn over(&self) -> bool {
        clock::elapsed_realtime() >= self.until
    }
}

/// The desktop's default browser, by the key it goes by in `s`, when it can't load every sign-in page: its route goes
/// through a Tailscale exit node in the engine now, and Tailscale isn't signed in. None also when the engine can't tell
/// that browser from other programs, or it is `out` already. Asks the desktop: call it off the window's thread.
pub fn cut_off(s: &Setup, vpn: &VpnState, out: Option<&LetOut>) -> Option<String> {
    if vpn.phase != Phase::On || vpn.ts_state.as_deref() == Some("Running") || s.ts_exit().is_none() {
        return None;
    }
    let browser = browser(s)?;
    (through_exit(s, vpn, &browser) && out.is_none_or(|o| o.app != browser)).then_some(browser)
}

/// [`cut_off`] for a NetBird sign-in: the browser's route goes through a NetBird exit node, and NetBird isn't running.
pub fn nb_cut_off(s: &Setup, vpn: &VpnState) -> Option<String> {
    if !nb_waits(s, vpn) {
        return None;
    }
    browser(s).filter(|b| through_nb_exit(s, b))
}

/// How the page of a NetBird sign-in opens.
#[derive(Debug, PartialEq, Eq)]
pub enum NbPage {
    /// In any browser.
    Open,
    /// In the browser let out for it already: letting it out anew would start its ten minutes again.
    Again,
    /// Once the user lets this browser connect directly.
    Ask(String),
}

/// [`NbPage`] for what [`nb_cut_off`] says of `s`.
pub fn nb_page(s: &Setup, cut_off: Option<String>) -> NbPage {
    match cut_off {
        None => NbPage::Open,
        Some(b) if s.home.nb_sign_in_app.as_ref() == Some(&b) => NbPage::Again,
        Some(b) => NbPage::Ask(b),
    }
}

fn nb_waits(s: &Setup, vpn: &VpnState) -> bool {
    vpn.phase == Phase::On && !vpn.nb.as_ref().is_some_and(|n| n.running()) && s.nb_exit().is_some()
}

fn through_nb_exit(s: &Setup, app: &str) -> bool {
    s.route(Some(&s.route_of(app))).is_some_and(|r| r.nb_exit.is_some())
}

/// The desktop's default browser, by the key it goes by in `s`.
fn browser(s: &Setup) -> Option<String> {
    let routed: Vec<&str> = s.apps.keys().map(String::as_str).collect();
    apps::leader(&desktop::browser()?, &routed)
}

fn through_exit(s: &Setup, vpn: &VpnState, app: &str) -> bool {
    let exit = s.route(Some(&s.route_of(app))).and_then(|r| Some((&r.id, r.ts_exit.as_ref()?)));
    exit.is_some_and(|(id, ip)| vpn.servers.get(id).is_some_and(|v| v.host == *ip))
}

/// What a yes came to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Link {
    /// The browser is out: the link to open in it.
    Came(String),
    /// Tailscale gave none in time.
    Late,
    /// Nobody waits for one any more: taken back, signed in another way, or the connection ended.
    Ended,
}

/// The connection as [`run`] uses it; the tests have one of their own.
pub(crate) trait Connection {
    fn now(&self) -> i64;
    async fn pause(&self, ms: i64);
    /// Asks for a reload, which brings the engine what holds now; not waited for.
    fn reload(&self);
    /// The sign-in link of an engine that has the browser out. One from before is no use.
    async fn link(&self) -> Option<String>;
    /// This way out still stands: neither ended nor replaced by a newer one.
    fn wanted(&self) -> bool;
    /// No browser is to be out, and the engine still has one, once every reload asked for is done.
    async fn applied(&self) -> bool;
    fn end(&self);
}

/// One way out, from the yes to an engine without it. `on_link` gets the link to open, or why there is none.
/// The clock is looked at in steps, as one long wait stands still while the computer sleeps.
pub(crate) async fn run(c: &impl Connection, until: i64, on_link: impl FnOnce(Link)) {
    c.reload();
    let give_up = c.now() + LINK;
    let mut link = c.link().await;
    while link.is_none() && c.wanted() && c.now() < give_up {
        c.pause(250).await;
        link = c.link().await;
    }
    let opened = link.is_some();
    on_link(match link {
        Some(url) => Link::Came(url),
        None if c.wanted() => Link::Late,
        None => Link::Ended,
    });
    while opened && c.wanted() && c.now() < until {
        c.pause((until - c.now()).clamp(1, 1_000)).await;
    }
    c.end();
    while c.applied().await {
        c.reload();
        c.pause(1_000).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Location, Route, Server};
    use crate::nb_status::NbStatus;
    use std::cell::{Cell, RefCell};

    /// Only a browser on a NetBird exit is asked about, and only while NetBird doesn't run.
    #[test]
    fn a_browser_on_a_netbird_exit_waits_for_the_sign_in() {
        let exit = Route { nb_exit: Some("home".into()), ..Route::new("nb", Location::default()) };
        let s = Setup {
            routes: vec![exit, Route::new("nl", Location::country("nord", 153, "NL", "Netherlands"))],
            default_route: "nl".into(),
            apps: [("firefox".to_string(), "nb".to_string())].into_iter().collect(),
            ..Setup::default()
        };
        assert!(through_nb_exit(&s, "firefox") && !through_nb_exit(&s, "chromium"));
        let mut v = VpnState { phase: Phase::On, ..VpnState::default() };
        assert!(nb_waits(&s, &v));
        v.nb = Some(NbStatus { state: "running".into(), ..NbStatus::default() });
        assert!(!nb_waits(&s, &v));
        v = VpnState::default();
        assert!(!nb_waits(&s, &v), "nothing goes through the exit while unbraid is off");
    }

    /// The question comes once: the browser that got its yes opens the page again without another.
    #[test]
    fn a_browser_let_out_is_not_asked_about_again() {
        let mut s = Setup::default();
        let page = |s: &Setup, browser: Option<&str>| nb_page(s, browser.map(String::from));
        assert_eq!((NbPage::Open, NbPage::Ask("firefox".into())), (page(&s, None), page(&s, Some("firefox"))));
        s.home.nb_sign_in_app = Some("firefox".into());
        assert_eq!(NbPage::Again, page(&s, Some("firefox")));
        assert_eq!(NbPage::Ask("chromium".into()), page(&s, Some("chromium")));
    }

    /// An engine that takes `installs` ms to start again, and gives a link `link_after` ms after its first start.
    struct Computer {
        now: Cell<i64>,
        installs: i64,
        link_after: i64,
        /// The user takes it back, or signs in, at this time.
        back: i64,
        wanted: Cell<bool>,
        /// What runs has the browser out, and what each reload under way brings, and when.
        out: Cell<bool>,
        coming: RefCell<Vec<(i64, bool)>>,
        reloads: Cell<i32>,
        /// When the browser was back on its route.
        home: Cell<i64>,
    }

    impl Computer {
        fn new() -> Computer {
            Computer {
                now: Cell::new(0),
                installs: 0,
                link_after: 3_000,
                back: i64::MAX,
                wanted: Cell::new(true),
                out: Cell::new(false),
                coming: RefCell::default(),
                reloads: Cell::new(0),
                home: Cell::new(-1),
            }
        }

        fn at(&self, now: i64) {
            self.now.set(now);
            if now >= self.back {
                self.wanted.set(false);
            }
            self.coming.borrow_mut().retain(|(at, out)| {
                let done = *at <= now;
                if done && self.out.replace(*out) && !out {
                    self.home.set(now);
                }
                !done
            });
        }

        /// What [`run`] said of the link.
        fn run(&self) -> Link {
            let said = Cell::new(None);
            let rt = tokio::runtime::Builder::new_current_thread().build().unwrap();
            rt.block_on(run(self, LIMIT, |l| said.set(Some(l))));
            assert!(!self.wanted.get() && !self.out.get() && self.coming.borrow().is_empty(), "the browser stays out");
            said.take().unwrap()
        }
    }

    impl Connection for Computer {
        fn now(&self) -> i64 {
            self.now.get()
        }
        async fn pause(&self, ms: i64) {
            self.at(self.now.get() + ms);
        }
        fn reload(&self) {
            self.reloads.set(self.reloads.get() + 1);
            self.coming.borrow_mut().push((self.now.get() + self.installs, self.wanted.get()));
            self.at(self.now.get());
        }
        async fn link(&self) -> Option<String> {
            (self.out.get() && self.now.get() >= self.link_after).then(|| "link".into())
        }
        fn wanted(&self) -> bool {
            self.wanted.get()
        }
        async fn applied(&self) -> bool {
            // The connection answers after what it is doing now.
            if let Some(last) = self.coming.borrow().iter().map(|c| c.0).max() {
                self.now.set(last.max(self.now.get()));
            }
            self.at(self.now.get());
            !self.wanted.get() && self.out.get()
        }
        fn end(&self) {
            self.wanted.set(false);
        }
    }

    #[test]
    fn ten_minutes_are_the_most() {
        let c = Computer::new();
        assert_eq!(Link::Came("link".into()), c.run());
        assert_eq!((LIMIT, 2), (c.home.get(), c.reloads.get()));
    }

    #[test]
    fn signed_in_or_taken_back_ends_it_at_once() {
        let c = Computer { back: 60_000, ..Computer::new() };
        assert_eq!(Link::Came("link".into()), c.run());
        assert!((60_000..=61_000).contains(&c.home.get()), "back at {}", c.home.get());
    }

    #[test]
    fn it_ends_without_a_link_too() {
        let c = Computer { link_after: i64::MAX, ..Computer::new() };
        assert_eq!(Link::Late, c.run());
        assert_eq!(LINK, c.home.get());
    }

    /// Built with the browser out before the user took that back, an engine that only runs after is replaced too. The link
    /// is then missing by the user's own choice, not late.
    #[test]
    fn taken_back_while_the_engine_starts() {
        for back in [250, 1_000, 2_750] {
            let c = Computer { back, installs: 3_000, ..Computer::new() };
            assert_eq!(Link::Ended, c.run());
            assert_eq!(6_000, c.home.get(), "taken back at {back}");
        }
    }

    /// Only a browser whose route runs through a Tailscale exit now needs a way out.
    #[test]
    fn only_a_browser_on_the_exit_needs_it() {
        let route = Route { ts_exit: Some("100.64.0.9".into()), ..Route::new("ts", Location::default()) };
        let mut s = Setup { routes: vec![route, Route::new("nl", Location::default())], ..Setup::default() };
        s.default_route = "nl".into();
        s.apps.insert("firefox".into(), "ts".into());
        let exit = |host: &str| Server { host: host.into(), ..Server::default() };
        let mut v = VpnState { phase: Phase::On, ..VpnState::default() };
        assert!(!through_exit(&s, &v, "firefox"), "not in the engine yet, or blocked");
        v.servers.insert("ts".into(), exit("100.64.0.9"));
        v.servers.insert("nl".into(), exit("nl.example"));
        assert!(through_exit(&s, &v, "firefox") && !through_exit(&s, &v, "chromium"));
        s.default_route = "ts".into();
        s.apps.insert("firefox".into(), "nl".into());
        assert!(!through_exit(&s, &v, "firefox") && through_exit(&s, &v, "chromium"));
        // Nothing is asked of the desktop while Tailscale runs, or nothing does.
        v.ts_state = Some("Running".into());
        assert_eq!(None, cut_off(&s, &v, None));
        assert_eq!(None, cut_off(&s, &VpnState::default(), None));
    }
}
