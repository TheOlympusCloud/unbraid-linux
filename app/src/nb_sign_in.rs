//! Signing in to NetBird in the browser. The app's own rather than a page's: the user is in the browser meanwhile, and
//! the server registers this computer the moment they confirm there. It needs no connection.

use crate::clock::elapsed_realtime;
use crate::engine_api::unbraid::{NetbirdAccount, NetbirdSignInRequest};
use crate::let_out::LIMIT;
use crate::model::Home;
use crate::providers::mullvad::wg_keys;
use crate::store::Store;
use crate::{redact, ts_login};
use regex::Regex;
use std::sync::{Arc, LazyLock, Mutex, MutexGuard, PoisonError};
use std::time::Duration;
use tokio::runtime::Handle;
use tokio::sync::{oneshot, watch};
use tokio::task::AbortHandle;

#[cfg(test)]
use crate::ui::tests::ctl;
#[cfg(not(test))]
use crate::vpn as ctl;

/// NetBird's own management server, used while the user set none.
pub const CLOUD: &str = "https://api.netbird.io";

/// How a sign-in stands: its `page` once the server gave it, `code` what to enter or check there ("" none), `opened` once
/// the page was shown, `error` why it ended.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct State {
    pub page: Option<String>,
    pub code: String,
    pub opened: bool,
    pub error: Option<String>,
}

impl State {
    pub fn waiting(&self) -> bool {
        self.error.is_none()
    }
}

/// `url` as a NetBird server's address, none if it can't be one: a client reaches it by host and port only, so one with a
/// path isn't its address.
pub fn server(url: &str) -> Option<String> {
    let url = ts_login::control(url)?.url;
    let path = url["https://".len()..].split_once('/').map_or("", |(_, path)| path);
    path.trim_matches('/').is_empty().then_some(url)
}

/// Why no sign-in goes to `url`: a restored backup may bring a server never checked here, and over plain HTTP anyone on
/// the way could take the sign-in.
pub fn refused(url: &str) -> Option<&'static str> {
    ts_login::control(url).is_none().then_some("This server's address doesn't start with https://. Change it first.")
}

/// The server `h` signs in at.
fn url(h: &Home) -> &str {
    h.nb_management_url.as_deref().unwrap_or(CLOUD)
}

/// Whether `now` still has the server and key a sign-in `began` with: a backup restored meanwhile brings its own.
fn same(began: &Home, now: &Home) -> bool {
    url(now) == url(began) && now.nb_private_key == began.nb_private_key
}

/// `now` once the server took `key`, at `at` (epoch seconds): signed in only if it is still what the sign-in `began` with,
/// and no browser let out either way.
fn signed_in(began: &Home, now: &Home, key: &str, at: i64) -> Home {
    let h = way_out(Some(began), now, None, None);
    if !same(began, now) {
        return h;
    }
    Home {
        netbird: h.netbird || !h.netbird_ready(),
        nb_management_url: Some(url(began).into()),
        nb_private_key: Some(key.into()),
        nb_setup_key: None,
        nb_new: false,
        nb_refused: false,
        nb_browser_sign_in: Some(at),
        ..h
    }
}

/// `now` with the page's `host` and browser `app` let out: nothing is once its server or key isn't the one the sign-in
/// `began` with.
fn way_out(began: Option<&Home>, now: &Home, host: Option<String>, app: Option<String>) -> Home {
    let (host, app) = if began.is_some_and(|b| same(b, now)) { (host, app) } else { (None, None) };
    Home { nb_sign_in_host: host, nb_sign_in_app: app, ..now.clone() }
}

/// The engine's `error` without its technical head: what the server or the network said is at the end.
fn said(error: &str) -> String {
    let has = |t: &str| error.contains(t);
    let text = match () {
        _ if error.trim().is_empty() => "Couldn't sign in",
        _ if has("doesn't offer browser sign-in") => "This server doesn't offer browser sign-in. Use a setup key.",
        _ if has("already registered by a different") => {
            "This computer belongs to another NetBird user. Sign out of NetBird first."
        }
        _ if has("page expired") || has("expired_token") => "The sign-in page expired. Start again.",
        _ if has("needs HTTPS") => {
            "This server's sign-in provider doesn't use HTTPS. Ask whoever runs the server to turn it on."
        }
        _ if has("certificate not trusted") => UNTRUSTED,
        _ if has("reach the management server") || has("ask the management server") => {
            "Couldn't reach the server. Check its address and your connection."
        }
        _ => {
            let why = reason(error);
            return if why.is_empty() { "Couldn't sign in".into() } else { format!("Couldn't sign in: {why}") };
        }
    };
    text.into()
}

pub const UNTRUSTED: &str =
    "This server's certificate isn't trusted. unbraid needs one from a public certificate authority.";

/// What the server or the network said, at the end of the engine's `error`.
pub fn reason(error: &str) -> String {
    static KEY: LazyLock<Regex> = LazyLock::new(|| Regex::new("setup key (is|was|has) ").unwrap());
    let end = error.rsplit("desc = ").next().unwrap_or(error);
    let text = redact::clean(end.strip_prefix("sign in: ").unwrap_or(end).trim().trim_end_matches(':'));
    if KEY.is_match(&text) { "the server refused this setup key".into() } else { text }
}

/// A sign-in under way.
struct Run {
    number: u64,
    /// The home settings it began with.
    began: Home,
    /// Dropped with the run: the engine stops asking, and the server forgets a key made for it.
    _cancel: oneshot::Sender<()>,
    /// Ends the way out of the page open now.
    out: Option<AbortHandle>,
}

impl Drop for Run {
    fn drop(&mut self) {
        self.out.iter().for_each(AbortHandle::abort);
    }
}

/// The app's NetBird sign-in: one at a time.
pub struct NbSignIn {
    store: Arc<Store>,
    rt: Handle,
    pub state: watch::Sender<Option<State>>,
    /// The number of sign-ins begun, and the one under way.
    run: Mutex<(u64, Option<Run>)>,
}

impl NbSignIn {
    pub fn new(store: Arc<Store>, rt: Handle) -> NbSignIn {
        NbSignIn { store, rt, state: watch::Sender::default(), run: Mutex::default() }
    }

    fn run(&self) -> MutexGuard<'_, (u64, Option<Run>)> {
        self.run.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Asks the chosen server for its sign-in page and waits for the user there; signs in again with the same key when
    /// there is one. Nothing while one waits. The window opens the page by itself unless it is `opened` elsewhere.
    pub fn start(self: &Arc<Self>, opened: bool) {
        let mut run = self.run();
        if self.state.borrow().as_ref().is_some_and(State::waiting) {
            return;
        }
        let began = self.store.current().home;
        if let Some(why) = refused(url(&began)) {
            self.state.send_replace(Some(State { error: Some(why.into()), ..State::default() }));
            return;
        }
        let (cancel, cancelled) = oneshot::channel();
        run.0 += 1;
        let number = run.0;
        run.1 = Some(Run { number, began: began.clone(), _cancel: cancel, out: None });
        self.state.send_replace(Some(State { opened, ..State::default() }));
        drop(run);
        let me = self.clone();
        self.rt.spawn(async move { me.follow(number, began, opened, cancelled).await });
    }

    async fn follow(&self, number: u64, began: Home, opened: bool, cancelled: oneshot::Receiver<()>) {
        let new = began.nb_private_key.is_none();
        let key = began.nb_private_key.clone().unwrap_or_else(|| wg_keys::generate().private);
        let account = NetbirdAccount { management_url: url(&began).into(), private_key: key.clone() };
        let request = NetbirdSignInRequest {
            account: Some(account.clone()),
            hostname: began.nb_host.clone().unwrap_or_else(|| "unbraid".into()),
            new_key: new,
        };
        let result = tokio::select! {
            biased; // accepted just as it was cancelled: looked at below, or the server would keep the key
            r = ctl::netbird_sign_in(request, |p| {
                self.set(number, State { page: Some(p.url), code: p.code, opened, error: None });
            }) => r,
            _ = cancelled => return,
        };
        if let Err(e) = result {
            return self.set(number, State { error: Some(said(&e)), ..State::default() });
        }
        let mut kept = false;
        {
            // Cancelled, or signed out, while the server was registering this computer: it stays signed out.
            let mut run = self.run();
            if run.1.as_ref().is_some_and(|r| r.number == number) {
                self.store.edit(|s| {
                    kept = same(&began, &s.home);
                    let mut s = s.clone();
                    s.home = signed_in(&began, &s.home, &key, chrono::Utc::now().timestamp());
                    s
                });
                run.1 = None;
                self.state.send_replace(None);
            }
        }
        if !kept && new {
            let _ = ctl::netbird_sign_out(account).await;
        }
    }

    /// The page was opened: it isn't opened by itself again.
    pub fn opened(&self) {
        self.state.send_if_modified(|s| s.as_mut().is_some_and(|s| !std::mem::replace(&mut s.opened, true)));
    }

    /// The user opens page `link`: until this sign-in ends, ten minutes at most, a browser on a NetBird exit that is gone
    /// reaches it outside that exit, and everything else too when the user agreed to that for browser `app`: the page may
    /// send it on to Google or a company's own sign-in. False when there is no sign-in to open it for any more.
    pub fn opening(self: &Arc<Self>, link: &str, app: Option<String>) -> bool {
        self.opening_for(link, app, LIMIT)
    }

    fn opening_for(self: &Arc<Self>, link: &str, app: Option<String>, limit: i64) -> bool {
        let mut run = self.run();
        let Some(r) = run.1.as_mut() else { return false };
        if !same(&r.began, &self.store.current().home) {
            self.end(&mut run);
            return false;
        }
        let link = link.split(['?', '#']).next().unwrap_or_default();
        self.page(Some(&r.began), ts_login::control(link).map(|c| c.host), app);
        let (me, number, until) = (self.clone(), r.number, elapsed_realtime() + limit);
        let out = self.rt.spawn(async move {
            // In steps, as one long wait stands still while the computer sleeps.
            while elapsed_realtime() < until {
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
            if me.run().1.as_ref().is_some_and(|r| r.number == number) {
                me.page(None, None, None);
            }
        });
        if let Some(old) = r.out.replace(out.abort_handle()) {
            old.abort();
        }
        true
    }

    fn page(&self, began: Option<&Home>, host: Option<String>, app: Option<String>) {
        if self.store.current().home.nb_sign_in() == (host.as_deref(), app.as_deref()) {
            return;
        }
        self.store.edit(|s| {
            let mut s = s.clone();
            s.home = way_out(began, &s.home, host, app);
            s
        });
    }

    pub fn cancel(&self) {
        self.end(&mut self.run());
    }

    fn end(&self, run: &mut (u64, Option<Run>)) {
        run.1 = None;
        self.state.send_replace(None);
        self.page(None, None, None);
    }

    /// Sign-in `number` is at `next`: nothing once it was cancelled, or another began.
    fn set(&self, number: u64, next: State) {
        let mut run = self.run();
        if run.1.as_ref().is_none_or(|r| r.number != number) {
            return;
        }
        let ended = !next.waiting();
        if ended {
            run.1 = None;
        }
        self.state.send_replace(Some(next));
        if ended {
            self.page(None, None, None);
        }
    }
}

#[cfg(test)]
mod tests;
