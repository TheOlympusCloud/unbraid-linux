//! `unbraid speed-test`: a route's speed with M-Lab's servers.

use super::route::find_route;
use super::serve::until;
use super::*;
use crate::model::DIRECT;
use crate::speed_test;
use crate::ui::Ui;
use crate::vpn::Phase;
use serde_json::json;
use std::sync::Arc;

#[derive(Args, Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct SpeedTestArgs {
    /// The route to test (its id or name), or "direct"; the default route when left out
    pub route: Option<String>,
    /// With M-Lab's nearest server when it has none in the route's country
    #[arg(long)]
    pub anywhere: bool,
    /// Agree to M-Lab's privacy policy, which publishes each test's results and the route's public address
    #[arg(long)]
    pub agree_mlab: bool,
}

pub(super) fn speed(ui: &Arc<Ui>, a: &SpeedTestArgs) -> Reply {
    if !ui.store().mlab_consent() && !a.agree_mlab {
        return Reply::fail(
            ASK,
            "The speed test uses M-Lab's servers, which publish each test's results and the route's public address (https://www.measurementlab.net/privacy/). Agree with --agree-mlab",
        );
    }
    if ui.vpn().borrow().phase != Phase::On {
        return Reply::fail(FAILED, "Connect first: a route is tested through the running connection");
    }
    // Agreed to only for a test that runs.
    if !ui.store().mlab_consent() {
        ui.store().set_mlab_consent(true);
    }
    let s = ui.live().running().unwrap_or_else(|| ui.store().current());
    let exit = match a.route.as_deref() {
        Some(d) if d.eq_ignore_ascii_case(DIRECT) => DIRECT.to_string(),
        Some(k) => match find_route(&s, k) {
            Ok(r) => r.id.clone(),
            Err(e) => return e,
        },
        None => s.default_route.clone(),
    };
    let mut rx = speed_test::run();
    rx.borrow_and_update();
    if !speed_test::start(&exit, a.anywhere) {
        return match speed_test::run().borrow().clone().and_then(|r| r.error) {
            Some(e) => Reply::fail(FAILED, e),
            None => Reply::fail(FAILED, "That route isn't running now"),
        };
    }
    let finished = || {
        speed_test::run().borrow().as_ref().is_some_and(|r| {
            r.exit == exit
                && (matches!(r.phase, speed_test::Phase::Done | speed_test::Phase::Failed) || r.missing.is_some())
        })
    };
    if !until(Duration::from_secs(120), finished) {
        speed_test::cancel();
        return Reply::fail(FAILED, "The test didn't finish in two minutes");
    }
    let Some(r) = speed_test::run().borrow().clone() else { return Reply::fail(FAILED, "The test ended") };
    if let Some(country) = r.missing.filter(|_| r.phase != speed_test::Phase::Done) {
        speed_test::cancel();
        return Reply::fail(
            ASK,
            format!("M-Lab has no server in {country}: again with --anywhere to use the nearest one"),
        );
    }
    if r.phase == speed_test::Phase::Failed {
        return Reply::fail(FAILED, r.error.unwrap_or_else(|| "The test failed".into()));
    }
    let mbit = |b: Option<i64>| b.map_or_else(|| "-".into(), |b| format!("{:.1} Mbit/s", b as f64 / 1e6));
    let ping = r.ping.as_ref().map(|p| p.median);
    Reply::ok(format!("Download {}  Upload {}  Ping {}", mbit(r.down), mbit(r.up), ping.map_or_else(|| "-".into(), |p| format!("{p} ms"))))
        .with(json!({ "route": exit, "download_bps": r.down, "upload_bps": r.up, "ping_ms": ping, "server": r.server.map(|v| v.city) }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cli::serve::answer;
    use crate::cli::serve::tests::{ask, nord};
    use crate::ui::tests::base;

    /// The speed test is started as the window starts it, on the app's runtime, also from a request's own thread.
    #[test]
    fn a_speed_test_starts_from_a_request() {
        let w = nord(base());
        crate::app::set_store(w.ui.store().clone());
        w.ui.store().set_mlab_consent(true);
        w.live.state.send_modify(|v| v.phase = Phase::On);
        crate::vpn::live().tags.write().unwrap().insert("nl".into(), "test-nl".into());
        // Without the engine's way into the exit the test fails at once: no network is asked.
        let test = || {
            let ui = w.ui.clone();
            let args = SpeedTestArgs { route: Some("nl".into()), anywhere: false, agree_mlab: false };
            let request = Request { cmd: Cmd::SpeedTest(args), profile: None, over_limit: None };
            std::thread::spawn(move || answer(&ui, request)).join().expect("no panic on the request's thread")
        };
        let r = test();
        // The day's tests are used up: said before anything is asked, and nothing more is counted.
        w.ui.store().set_tests_today(crate::speed_test::PER_DAY);
        let over = test();
        crate::vpn::live().tags.write().unwrap().shift_remove("nl");
        assert_eq!(FAILED, r.code, "{}", r.text);
        assert!(r.text.contains("No test server can be reached through this route."), "{}", r.text);
        assert_eq!(FAILED, over.code, "{}", over.text);
        assert!(over.text.contains("M-Lab allows 40 tests a day. Try again tomorrow."), "{}", over.text);
        assert_eq!(crate::speed_test::PER_DAY, w.ui.store().tests_today());
    }

    /// The M-Lab consent is kept only for a test that runs.
    #[test]
    fn the_mlab_consent_waits_for_a_test() {
        let w = nord(base());
        let r = ask(&w, Cmd::SpeedTest(SpeedTestArgs { route: None, anywhere: false, agree_mlab: true }));
        assert_eq!(FAILED, r.code, "not connected: {}", r.text);
        assert!(!w.ui.store().mlab_consent());
    }
}
