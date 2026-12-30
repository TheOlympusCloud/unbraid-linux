//! The running unbraid's side of the command line: each command done as the window does it, on the window's own model
//! ([`Ui`]) and with the functions its pages call, then answered. Nothing here decides what a change means: that
//! stays in the model, so the window and the command line can't drift apart.

use super::*;
use crate::model::Setup;
use crate::ui::{LimitAsk, Ui};
use indexmap::IndexSet;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex, PoisonError};

/// One change at a time. The launcher's words (connect, disconnect, pause, status) never take it: they don't wait
/// behind a slow command.
static TURN: Mutex<()> = Mutex::new(());

/// How long a request waits for what runs off its thread: a sign-in, a catalogue, a sign-out.
pub(super) const WAIT: Duration = Duration::from_secs(60);

/// Does `req` on `ui`, the window's model, and answers it. Only route, app and website changes see the profile
/// `--profile` names, as the window does while it shows one, and only for the length of the change itself.
pub fn answer(ui: &Arc<Ui>, req: Request) -> Reply {
    // As the window's thread does for the speed test: what the model starts with tokio::spawn runs on the app's runtime.
    let _inside = ui.rt().enter();
    match &req.cmd {
        Cmd::Connect { wait } => return connection::connect(ui, *wait),
        Cmd::Disconnect => {
            ui.disconnect();
            return Reply::ok("");
        }
        Cmd::Pause { minutes } => {
            return match instance::pause_minutes(minutes.as_deref().unwrap_or("")) {
                Some(m) => {
                    ui.pause(m);
                    Reply::ok("")
                }
                None => Reply::fail(USAGE, instance::PAUSE_REFUSED.trim_start_matches("error: ")),
            };
        }
        Cmd::Status => return connection::status(ui),
        _ => {}
    }
    let _turn = TURN.lock().unwrap_or_else(PoisonError::into_inner);
    // Nothing can change while the saved settings can't be opened, and what is in memory isn't what they say.
    if let Some(why) = recovery::shut(ui.store()).filter(|_| !matches!(req.cmd, Cmd::Recovery(_))) {
        return Reply::fail(ASK, why);
    }
    let asked = ui.limit_ask.borrow().clone();
    ui.store().held_back.store(false, Ordering::SeqCst);
    let mut r = run(ui, &req);
    if let Err(e) = settle(ui, req.over_limit, &asked) {
        r = e;
    }
    ui.store().flush();
    if r.code == OK && ui.store().held_back.load(Ordering::SeqCst) {
        r.text = "The default route didn't change: it would use a route that is being removed".into();
        r.code = FAILED;
    }
    if r.code == OK && *ui.store().unsaved.borrow() {
        r.text = format!("{}\nCouldn't save this: it is lost when unbraid quits.", r.text).trim().into();
        r.code = FAILED;
    }
    r
}

/// `f`, after which the window shows again the profile it showed (if it still can): the model shows a profile it
/// makes or can't use yet. Nothing is sent to the window when nothing moved.
pub(super) fn keep_view<T>(ui: &Arc<Ui>, f: impl FnOnce() -> T) -> T {
    let before = ui.viewing.borrow().clone();
    let r = f();
    let s = ui.store().current();
    let back = before.filter(|b| Some(b) != s.profile.as_ref() && s.profiles.iter().any(|p| p.name == *b));
    ui.viewing.send_if_modified(|v| std::mem::replace(v, back.clone()) != back);
    r
}

/// A route or app change `f` on profile `p` (none: the one in use), as the window makes it while showing that
/// profile, with the answer to a provider's limit it may raise. Its lookups and waits come before: the window shows
/// another profile only for the change itself.
pub(super) fn change(ui: &Arc<Ui>, req: &Request, f: impl FnOnce() -> Reply) -> Reply {
    keep_view(ui, || {
        let s = ui.store().current();
        let want = req.profile.clone().filter(|p| Some(p) != s.profile.as_ref());
        ui.viewing.send_if_modified(|v| std::mem::replace(v, want.clone()) != want);
        let asked = ui.limit_ask.borrow().clone();
        let r = f();
        settle(ui, req.over_limit, &asked).map_or_else(|e| e, |()| r)
    })
}

/// The setup as profile `p` routes it (none: the one in use), and whether `p` exists.
pub(super) fn as_shown(ui: &Arc<Ui>, p: Option<&str>) -> Result<Setup, Reply> {
    let s = ui.store().current();
    match p {
        Some(p) if !s.profiles.iter().any(|x| x.name == p) => Err(no_profile(p)),
        p => Ok(s.view_as(p)),
    }
}

/// A change that would take a provider over its limit waits on an answer, which the window asks for: here it's the
/// one given with --over-limit, else none, and the change is dropped. `asked` is a question that waited before.
pub(super) fn settle(ui: &Arc<Ui>, over_limit: Option<OverLimit>, asked: &Option<Arc<LimitAsk>>) -> Result<(), Reply> {
    let ask = ui.limit_ask.borrow().clone();
    let Some(ask) = ask.filter(|a| asked.as_ref().is_none_or(|b| !Arc::ptr_eq(a, b))) else { return Ok(()) };
    ui.limit_ask.send_replace(None);
    match (over_limit, &ask.share) {
        (Some(OverLimit::Apply), _) => {
            (ask.apply)();
            Ok(())
        }
        (Some(OverLimit::Share), Some((_, share))) => {
            share();
            Ok(())
        }
        (Some(OverLimit::Share), None) => {
            Err(Reply::fail(ASK, format!("{}\nNo server to share: use --over-limit apply", ask.text)))
        }
        (None, share) => Err(Reply::fail(
            ASK,
            format!(
                "{}\nNot done. Again with --over-limit apply{}",
                ask.text,
                share
                    .as_ref()
                    .map_or(String::new(), |(name, _)| format!(", or --over-limit share to put both on {name}"))
            ),
        )),
    }
}

fn run(ui: &Arc<Ui>, req: &Request) -> Reply {
    match &req.cmd {
        Cmd::Show | Cmd::Quit | Cmd::Completions { .. } | Cmd::Man { .. } => Reply::fail(USAGE, "not a request"),
        Cmd::Connect { .. } | Cmd::Disconnect | Cmd::Pause { .. } | Cmd::Status => unreachable!("answered first"),
        Cmd::Profile(ProfileArgs { cmd: None, .. }) => Reply::fail(USAGE, "unbraid profile NAME opens the window"),
        Cmd::Profile(ProfileArgs { cmd: Some(c), .. }) => profile::profile(ui, c, req),
        Cmd::Route(c) => route::route(ui, c, req),
        Cmd::App(c) => app::app(ui, c, req),
        Cmd::Website(c) => website::website(ui, c, req),
        Cmd::Locations(a) => locations::locations(ui, a),
        Cmd::Favorite(c) => favorite::favorite(ui, c),
        Cmd::Provider(c) => provider::provider(ui, c),
        Cmd::Server(c) => server::server(ui, c),
        Cmd::Tailscale(c) => tailscale::tailscale(ui, c),
        Cmd::Netbird(c) => netbird::netbird(ui, c),
        Cmd::Home(c) => home::home(ui, c),
        Cmd::Dns(c) => dns::dns(ui, c),
        Cmd::Settings(c) => settings::settings(ui, c),
        Cmd::Stats(c) => stats::statistics(ui, c),
        Cmd::SpeedTest(a) => speed_test::speed(ui, a),
        Cmd::Consent(c) => consent::consent(ui, c),
        Cmd::Report => report::report(ui),
        Cmd::SignOutAll { yes } => sign_out_all::sign_out_all(ui, *yes),
        Cmd::Recovery(c) => recovery::recovery(ui, c),
        Cmd::Backup(a) => backup::save(ui, a),
        Cmd::Restore(a) => backup::restore(ui, a),
    }
}

// ---- answers ---------------------------------------------------------------------------------------------------------

pub(super) fn no_profile(p: &str) -> Reply {
    Reply::fail(NOT_FOUND, format!("No profile {p} (unbraid profile list)"))
}

/// Rows under a head, in columns.
pub(super) fn table(head: &[&str], rows: &[Vec<String>]) -> String {
    let mut width: Vec<usize> = head.iter().map(|h| h.chars().count()).collect();
    for r in rows {
        for (i, c) in r.iter().enumerate() {
            width[i] = width[i].max(c.chars().count());
        }
    }
    let line = |cells: Vec<&str>| {
        let n = cells.len();
        cells
            .into_iter()
            .enumerate()
            .map(|(i, c)| if i + 1 == n { c.to_string() } else { format!("{c:<w$}", w = width[i]) })
            .collect::<Vec<_>>()
            .join("  ")
            .trim_end()
            .to_string()
    };
    std::iter::once(line(head.to_vec()))
        .chain(rows.iter().map(|r| line(r.iter().map(String::as_str).collect())))
        .collect::<Vec<_>>()
        .join("\n")
}

pub(super) fn on_off(on: bool) -> &'static str {
    if on { "on" } else { "off" }
}

/// Polls `f` until it holds, or `limit` passes.
pub(super) fn until(limit: Duration, f: impl Fn() -> bool) -> bool {
    let end = Instant::now() + limit;
    loop {
        if f() {
            return true;
        }
        if Instant::now() >= end {
            return false;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// Waits for `done` after work the model runs off its thread; a notice it leaves meanwhile (something it couldn't do,
/// or asks to be tried again) is the answer instead.
fn wait_for(ui: &Arc<Ui>, what: &str, done: impl Fn() -> bool) -> Reply {
    let before = notice(ui);
    let said = || new_lines(ui, &before);
    if !until(WAIT, || done() || !said().is_empty()) {
        return Reply::fail(FAILED, format!("{what} is taking long; the window shows how it ends"));
    }
    match said().join("\n") {
        n if !n.is_empty() && !done() => Reply::fail(FAILED, n),
        n => Reply::ok(n),
    }
}

fn notice(ui: &Ui) -> Vec<String> {
    ui.notice.borrow().iter().flat_map(|n| n.lines()).map(String::from).collect()
}

fn new_lines(ui: &Ui, before: &[String]) -> Vec<String> {
    notice(ui).into_iter().filter(|l| !before.contains(l)).collect()
}

/// Waits for a sign-out of `providers` that `out` tells of, then for their device slots' first try: what couldn't be
/// released is said here too, also when the notice says it already.
pub(super) fn signed_out(ui: &Arc<Ui>, providers: &[String], out: impl Fn() -> bool) -> Reply {
    let before = notice(ui);
    let r = wait_for(ui, "Signing out", &out);
    // Tailscale's line comes just before the end.
    if !until(Duration::from_secs(1), &out) {
        return r;
    }
    if !until(WAIT, || ui.slots_tried()) {
        return Reply::ok("Signed out. The device slot is still being released; the window says if that fails");
    }
    let said: IndexSet<String> = new_lines(ui, &before).into_iter().chain(ui.unreleased(providers)).collect();
    Reply::ok(said.into_iter().collect::<Vec<_>>().join("\n"))
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;
    use crate::limits::LIMIT_OPT;
    use crate::model::{City, Country, Profile};
    use crate::ui::tests::{World, base, world};
    use serde_json::json;

    pub(crate) fn ask(w: &World, cmd: Cmd) -> Reply {
        answer(&w.ui, Request { cmd, profile: None, over_limit: None })
    }

    pub(crate) fn ask_as(w: &World, profile: &str, cmd: Cmd) -> Reply {
        answer(&w.ui, Request { cmd, profile: Some(profile.into()), over_limit: None })
    }

    /// Signed in to NordVPN, its catalogue already read: Germany with Berlin.
    pub(crate) fn nord(s: Setup) -> World {
        let w = world(s, &[("nord", "{}")]);
        let de = Country {
            id: 81,
            name: "Germany".into(),
            code: "DE".into(),
            server_count: 3,
            cities: vec![City { id: 7, name: "Berlin".into(), key: None }],
        };
        until(Duration::from_secs(5), || *w.ui.catalogs_read.borrow());
        w.ui.countries.send_modify(|c| {
            c.insert("nord".into(), vec![de.clone()]);
        });
        w
    }

    pub(crate) fn at(country: &str) -> Place {
        Place { provider: Some("nord".into()), country: Some(country.into()), ..Place::default() }
    }

    /// Only a line the notice didn't have is an answer: one dismissed, or gone, while waiting is not.
    #[test]
    fn a_line_leaving_the_notice_ends_no_wait() {
        let w = world(base(), &[]);
        w.ui.notice.send_replace(Some("one\nanother".into()));
        let polls = std::cell::Cell::new(0);
        let r = wait_for(&w.ui, "Waiting", || {
            polls.set(polls.get() + 1);
            w.ui.notice.send_replace((polls.get() < 3).then(|| "another".into()));
            polls.get() > 5
        });
        assert_eq!((OK, "", true), (r.code, r.text.as_str(), polls.get() > 5));
        let r = wait_for(&w.ui, "Waiting", || {
            w.ui.notice.send_replace(Some("it went wrong".into()));
            false
        });
        assert_eq!((FAILED, "it went wrong"), (r.code, r.text.as_str()));
    }

    /// --profile edits that saved profile alone, as the window does while it shows it; the window keeps showing
    /// what it showed.
    #[test]
    fn a_profile_not_in_use_changes_alone() {
        let mut s = base();
        s.profiles = vec![Profile::new("Home", "nl"), Profile::new("Work", "nl")];
        s.profile = Some("Home".into());
        let w = nord(s);
        w.ui.view(Some("Home"));
        let r = ask_as(&w, "Work", Cmd::Route(RouteCmd::Default { route: "us".into() }));
        assert_eq!(OK, r.code, "{}", r.text);
        let s = w.setup();
        assert_eq!("nl", s.default_route, "the setup in use stays");
        assert_eq!("us", s.profiles.iter().find(|p| p.name == "Work").unwrap().default_route);
        assert_eq!(None, *w.ui.viewing.borrow(), "Home is the one in use: the window shows the live setup");
        assert_eq!(NOT_FOUND, ask_as(&w, "Play", Cmd::Route(RouteCmd::List)).code);
        assert_eq!(USAGE, ask(&w, Cmd::Route(RouteCmd::Drop { route: "us".into() })).code, "drop needs --profile");
    }

    /// Only route and app changes touch the profile the window shows, and only that one moment: reads, other
    /// commands and a route list for a profile leave it alone, without a single notification.
    #[test]
    fn the_window_keeps_its_profile() {
        let mut s = base();
        s.profiles = vec![Profile::new("Home", "nl"), Profile::new("Work", "us")];
        s.profile = Some("Home".into());
        let w = nord(s);
        w.ui.view(Some("Work"));
        let mut seen = w.ui.viewing.subscribe();
        seen.borrow_and_update();
        for cmd in [
            Cmd::Dns(DnsCmd::List),
            Cmd::Status,
            Cmd::Route(RouteCmd::List),
            Cmd::Profile(ProfileArgs { name: None, cmd: Some(ProfileCmd::List) }),
            Cmd::Settings(SettingsCmd::Lan { switch: Switch::On }),
        ] {
            assert_eq!(OK, ask(&w, cmd).code);
        }
        let r = ask_as(&w, "Work", Cmd::Route(RouteCmd::List));
        assert_eq!(json!("us"), r.data["default"], "Work's routes, read without showing it");
        assert!(!seen.has_changed().unwrap(), "the window was never told to show another profile");
        assert_eq!(OK, ask_as(&w, "Work", Cmd::Route(RouteCmd::Default { route: "nl".into() })).code);
        assert!(!seen.has_changed().unwrap(), "Work changed as shown");
        assert_eq!(OK, ask(&w, Cmd::Route(RouteCmd::Default { route: "us".into() })).code);
        assert_eq!(Some("Work"), w.ui.viewing.borrow().as_deref(), "back on Work after a change to the one in use");
        let s = w.setup();
        assert_eq!(
            ("us", "nl"),
            (s.default_route.as_str(), s.profiles.iter().find(|p| p.name == "Work").unwrap().default_route.as_str())
        );
    }

    /// The launcher's words don't wait for the turn a slow command holds.
    #[test]
    fn the_launchers_words_never_wait() {
        let w = nord(base());
        let _slow = TURN.lock().unwrap();
        for cmd in
            [Cmd::Disconnect, Cmd::Pause { minutes: Some("15".into()) }, Cmd::Status, Cmd::Connect { wait: false }]
        {
            let (ui, (tx, rx)) = (w.ui.clone(), std::sync::mpsc::channel());
            std::thread::spawn(move || tx.send(answer(&ui, Request { cmd, profile: None, over_limit: None }).code));
            assert!(rx.recv_timeout(Duration::from_secs(5)).is_ok(), "answered while a slow command runs");
        }
    }

    /// Surfshark's plans have no connection limit: the number set there is only a warning.
    #[test]
    fn a_provider_without_a_fixed_cap_says_so() {
        let w = world(base(), &[("surfshark", "{}")]);
        let show = || ask(&w, Cmd::Provider(ProviderCmd::Show { provider: "surfshark".into() }));
        let said = |text: &str| {
            let r = show();
            assert!(r.text.contains(&format!("\nConnection limit: {text}, one per tunnel")), "{}", r.text);
            r.data["limit"]["no_fixed_cap"].clone()
        };
        assert_eq!(json!(true), said("no fixed one"));
        w.ui.set_opt("surfshark", LIMIT_OPT, "3");
        assert_eq!(json!(true), said("no fixed one, warning at 3 connections"));
    }

    /// What is final asks for --yes; a provider's settings take only what its page offers.
    #[test]
    fn confirmations_and_settings() {
        let w = nord(base());
        assert_eq!(ASK, ask(&w, Cmd::Stats(StatsCmd::Delete { yes: false })).code);
        assert_eq!(ASK, ask(&w, Cmd::SignOutAll { yes: false }).code);
        assert_eq!(1, w.ui.store().current_accounts().len(), "still signed in");
        let set = |k: &str, v: &str| {
            ask(&w, Cmd::Provider(ProviderCmd::Set { provider: "nord".into(), key: k.into(), value: v.into() }))
        };
        assert_eq!(USAGE, set("limit", "1000").code);
        assert_eq!(OK, set("limit", "3").code);
        assert_eq!(Some("3"), w.setup().opt("nord", LIMIT_OPT).as_deref());
        assert_eq!(NOT_FOUND, ask(&w, Cmd::Provider(ProviderCmd::Show { provider: "acme".into() })).code);
        let r = ask(
            &w,
            Cmd::Provider(ProviderCmd::SignIn {
                provider: "mullvad".into(),
                fields: vec![],
                files: vec![],
                stdin: None,
                qr: vec![],
                sign_out_others: false,
                input: vec![("pin".into(), "1".into())],
            }),
        );
        assert_eq!(USAGE, r.code, "{}", r.text);
    }
}
