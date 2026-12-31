use super::*;
use crate::model::Setup;
use crate::ui::tests::{World, base, until, world};

const OWN: &str = "https://nb.example.org";

fn home(url: &str, key: Option<&str>) -> Home {
    Home { nb_management_url: Some(url.into()), nb_private_key: key.map(str::to_string), ..Home::default() }
}

fn out(h: Home) -> Home {
    Home { nb_sign_in_host: Some("login.example.org".into()), nb_sign_in_app: Some("/usr/bin/browser".into()), ..h }
}

/// A backup restored during a sign-in brings its own server or key: nobody is signed in there, and no browser stays out.
#[test]
fn a_sign_in_that_ends_never_leaves_the_browser_out() {
    let began = home(OWN, Some("old"));
    let others = [home(OWN, Some("restored")), home("https://other.example.org", Some("old")), {
        Home { nb_management_url: None, ..began.clone() }
    }];
    for other in others {
        assert_eq!(other.clone(), signed_in(&began, &out(other), "new", 7));
    }
}

#[test]
fn a_page_of_another_servers_sign_in_lets_no_browser_out() {
    let began = home(OWN, Some("old"));
    let let_out = |now: &Home| {
        let h = way_out(Some(&began), now, Some("login.example.org".into()), Some("browser".into()));
        (h.nb_sign_in_host.is_some(), h.nb_sign_in_app.is_some())
    };
    assert_eq!((true, true), let_out(&began));
    assert_eq!((false, false), let_out(&home(OWN, Some("restored"))));
    assert_eq!((false, false), let_out(&home("https://other.example.org", Some("old"))));
}

/// The setup key goes with the browser's sign-in, and NetBird turns on with the first one only.
#[test]
fn a_sign_in_on_the_same_server_is_kept() {
    let began = Home { nb_setup_key: Some("setup".into()), nb_refused: true, ..Home::default() };
    let want = Home { netbird: true, nb_browser_sign_in: Some(7), ..home(CLOUD, Some("new")) };
    assert_eq!(want, signed_in(&began, &out(began.clone()), "new", 7));
    let again = home(OWN, Some("old"));
    assert!(!signed_in(&again, &again, "old", 7).netbird, "off by the user's own choice");
}

/// A restored backup may hold a server that was never typed in here: nothing is sent to it over plain HTTP.
#[test]
fn a_sign_in_never_goes_over_plain_http() {
    for bad in ["http://nb.example.org", "nb.example.org", ""] {
        assert!(refused(bad).is_some(), "{bad}");
        let w = at(home(bad, None));
        w.ui.nb_sign_in.start(false);
        // At once, with nothing begun.
        let state = w.ui.nb_sign_in.state.borrow().clone().unwrap();
        assert_eq!((refused(bad), None), (state.error.as_deref(), state.page));
        assert_eq!(0, w.ui.nb_sign_in.run().0);
    }
    for good in [CLOUD, "https://nb.example.org:8443", "HTTPS://nb.example.org/"] {
        assert_eq!(None, refused(good), "{good}");
    }
}

#[test]
fn its_servers_address_has_no_path() {
    assert_eq!(Some("https://nb.example.org:8443"), server("https://nb.example.org:8443").as_deref());
    assert_eq!(Some("https://nb.example.org/"), server(" https://nb.example.org/ ").as_deref());
    for bad in ["https://nb.example.org/netbird", "http://nb.example.org", "nb.example.org", ""] {
        assert_eq!(None, server(bad), "{bad}");
    }
}

/// What the server said, not the engine's own words around it.
#[test]
fn a_failed_browser_sign_in_says_why() {
    for (error, want) in [
        (
            "register: rpc error: code = PermissionDenied desc = peer limit reached",
            "Couldn't sign in: peer limit reached",
        ),
        ("", "Couldn't sign in"),
        (" ", "Couldn't sign in"),
        // Refused in the browser: some sign-in services give no reason.
        ("sign in: ", "Couldn't sign in"),
        ("sign in: access denied", "Couldn't sign in: access denied"),
        ("the sign-in page expired: start again", "The sign-in page expired. Start again."),
        (
            "reach the management server: dial context: certificate not trusted: x509: signed by unknown authority",
            UNTRUSTED,
        ),
        (
            "reach the management server: dial context: context deadline exceeded",
            "Couldn't reach the server. Check its address and your connection.",
        ),
        (
            "ask the management server: NetBird needs HTTPS for the device code and token",
            "This server's sign-in provider doesn't use HTTPS. Ask whoever runs the server to turn it on.",
        ),
        (
            "register: rpc error: code = PermissionDenied desc = peer is already registered by a different User or a Setup Key",
            "This computer belongs to another NetBird user. Sign out of NetBird first.",
        ),
    ] {
        assert_eq!(want, said(error), "{error}");
    }
    assert_eq!(
        "the server refused this setup key",
        reason("rpc error: desc = couldn't add peer: setup key is invalid")
    );
    assert_eq!("connection refused", reason("sign in: connection refused"));
    // A server that echoes the key it was given.
    let key = "A2C8E62B-38F5-4553-B31E-DD66C696CEBB";
    assert!(!reason(&format!("rpc error: desc = no such key {key}")).contains(key));
}

fn at(home: Home) -> World {
    world(Setup { home, ..base() }, &[])
}

fn state(w: &World) -> Option<State> {
    w.ui.nb_sign_in.state.borrow().clone()
}

/// The page comes with its code; opened, its host and the browser agreed to are let out until the sign-in ends.
#[test]
fn a_page_is_let_out_until_the_sign_in_ends() {
    let w = at(home("https://waits.example", None));
    let nb = &w.ui.nb_sign_in;
    nb.start(false);
    until("the page", || state(&w).is_some_and(|s| s.page.is_some()));
    let s = state(&w).unwrap();
    assert_eq!(("AB-CD", false, true), (s.code.as_str(), s.opened, s.waiting()));
    let page = s.page.unwrap();
    assert!(nb.opening(&page, Some("browser".into())));
    nb.opened();
    assert!(state(&w).unwrap().opened);
    assert_eq!((Some("waits.example"), Some("browser")), w.setup().home.nb_sign_in());
    nb.start(false);
    assert!(state(&w).unwrap().opened, "one at a time");
    nb.cancel();
    assert_eq!(((None, None), None), (w.setup().home.nb_sign_in(), state(&w)));
    assert!(!w.setup().home.netbird_ready() && !nb.opening(&page, None));
    // Another server chosen by a restored backup: the page of the old one lets nobody out.
    nb.start(false);
    until("the page again", || state(&w).is_some_and(|s| s.page.is_some()));
    w.ui.store().edit(|s| Setup { home: home("https://waits.example.net", None), ..s.clone() });
    assert!(!nb.opening(&page, Some("browser".into())));
    assert_eq!(((None, None), None), (w.setup().home.nb_sign_in(), state(&w)));
}

/// The browser is let out for a while only, though the sign-in still waits; one that fails ends it too.
#[test]
fn the_way_out_ends_by_itself() {
    let out = (Some("waits.limit.example"), Some("browser"));
    let w = at(home("https://waits.limit.example", None));
    let nb = &w.ui.nb_sign_in;
    nb.start(false);
    until("the page", || state(&w).is_some_and(|s| s.page.is_some()));
    assert!(nb.opening_for("https://waits.limit.example/device", Some("browser".into()), 1));
    assert_eq!(out, w.setup().home.nb_sign_in());
    until("the limit", || w.setup().home.nb_sign_in() == (None, None));
    assert!(state(&w).is_some_and(|s| s.waiting()));

    let w = at(home("https://slow.refuses.example", None));
    let nb = &w.ui.nb_sign_in;
    nb.start(false);
    until("the page", || state(&w).is_some_and(|s| s.page.is_some()));
    assert!(nb.opening("https://slow.refuses.example/device", Some("browser".into())));
    until("refused", || state(&w).is_some_and(|s| !s.waiting()));
    until("no way out", || w.setup().home.nb_sign_in() == (None, None));
}

#[test]
fn an_accepted_sign_in_is_saved_and_a_refused_one_says_why() {
    let w = at(Home { nb_setup_key: Some("setup".into()), ..home("https://takes.example", None) });
    w.ui.nb_sign_in.start(false);
    until("signed in", || w.setup().home.netbird_ready());
    let h = w.setup().home;
    assert!(h.netbird && h.nb_browser_sign_in.is_some() && h.nb_setup_key.is_none() && !h.nb_new);
    until("ended", || state(&w).is_none());

    let w = at(home("https://refuses.example", None));
    w.ui.nb_sign_in.start(false);
    until("refused", || state(&w).is_some_and(|s| !s.waiting()));
    assert_eq!(Some("Couldn't sign in: peer limit reached"), state(&w).unwrap().error.as_deref());
    assert!(!w.setup().home.netbird_ready());
}

/// Taken while the setup moved to another server: the server that took this computer lets it go again.
#[test]
fn a_computer_taken_too_late_is_signed_out_again() {
    let w = at(home("https://slow.example", None));
    w.ui.nb_sign_in.start(false);
    until("the page", || state(&w).is_some_and(|s| s.page.is_some()));
    w.ui.store().edit(|s| Setup { home: home("https://other.example", None), ..s.clone() });
    until("signed out there", || {
        ctl::NB_LEFT.lock().unwrap().iter().any(|a| a.management_url == "https://slow.example")
    });
    assert!(!w.setup().home.netbird_ready());
}
