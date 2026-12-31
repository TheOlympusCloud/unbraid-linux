//! Renders Routes headless beside the sidebar, as the window shows it, with the data of the approved screenshots: the
//! set-up app in both themes, before its apps are listed, at the smallest window, with a route's menu and sheet open;
//! then a profile not in use, the Profiles page and its sheet, and the connection-limit sheet. Shots go to
//! `target/screenshots/routes-*.png`, `profiles-*.png` and `limit-sheet.png`.

mod common;

use std::collections::HashSet;
use std::time::Duration;

use common::{headless, render, shoot, shots_dir};
use indexmap::IndexMap;
use slint::platform::{PointerEventButton, WindowEvent};
use slint::{ComponentHandle, Global, LogicalPosition, ModelRc, Rgb8Pixel, SharedString, VecModel};
use unbraid::model::{CABLE, DIRECT, Location, Profile, Route, Setup, WIFI, WgPeer};
use unbraid::networks::{Net, Status};
use unbraid::ui::{limit_sheet, profiles as plogic, routes as logic};
use unbraid::updates::{Release, UpdateState};
use unbraid::vpn::{self, VpnState};

slint::slint! {
    import { Sidebar, ProfileChip } from "../ui/shell.slint";
    import { RoutesScreen, RoutesPage } from "../ui/routes.slint";
    import { ProfilesPage } from "../ui/profiles.slint";
    import { LimitSheet, LimitSheetPage } from "../ui/limit_sheet.slint";
    import { Ink } from "../ui/theme.slint";
    import { Motion } from "../ui/motion.slint";
    export { RoutesPage, ProfilesPage, LimitSheetPage, Ink, Motion }
    export { Act, Question, RouteAction, Sheet, ExitLine, AppMark, RouteCard, ExitRow, HomeRow, Phase } from "../ui/routes.slint";
    export { ProfileRow, ProfileSheetView, UseBarView, NetRow, TypedWifi, Moves, NetStep } from "../ui/profiles.slint";

    // The window as it will be: the sidebar, then the page; the limit sheet over both.
    export component Shot inherits Window {
        in property <string> version;
        in property <bool> wide: true;
        in property <[ProfileChip]> chips;
        in property <string> lost;
        in property <string> exit: "Direct";
        in property <string> summary;
        background: Ink.ground;
        HorizontalLayout {
            Sidebar {
                wide: root.wide;
                current: 0;
                phase: RoutesPage.phase;
                lost: root.lost;
                exit: root.exit;
                summary: root.summary;
                version: root.version;
                profiles: root.chips;
            }
            RoutesScreen { }
        }
        LimitSheet { }
    }
}

const KEY: &str = "5p4RkybdRU5uaDi90eu4KZPTFif0lKCg4Qp6t1c4F30=";

fn text(s: &str) -> SharedString {
    s.into()
}

fn list<T: Clone + 'static>(v: Vec<T>) -> ModelRc<T> {
    ModelRc::new(VecModel::from(v))
}

fn act(a: logic::Act) -> Act {
    match a {
        logic::Act::ChangeLocation => Act::ChangeLocation,
        logic::Act::Rename => Act::Rename,
        logic::Act::Destinations => Act::Destinations,
        logic::Act::MakeDefault => Act::MakeDefault,
        logic::Act::MakeDirectDefault => Act::MakeDirectDefault,
        logic::Act::ChooseDefault => Act::ChooseDefault,
        logic::Act::AssignInApps => Act::AssignInApps,
        logic::Act::ProxySettings => Act::ProxySettings,
        logic::Act::Remove => Act::Remove,
        logic::Act::Drop => Act::Drop,
        logic::Act::Pause => Act::Pause,
        logic::Act::Disconnect => Act::Disconnect,
    }
}

fn action(a: &logic::RouteAction) -> RouteAction {
    let ask = a.ask.as_ref().map(|q| Question {
        title: text(&q.title),
        text: text(&q.text),
        confirm: text(&q.confirm),
        danger: q.danger,
        act: act(q.act),
        profile: text(&q.profile),
    });
    RouteAction {
        act: act(a.act),
        text: text(&a.text),
        danger: a.danger,
        minutes: a.minutes,
        ask: ask.unwrap_or_default(),
    }
}

fn sheet(s: &logic::Sheet) -> Sheet {
    Sheet {
        title: text(&s.title),
        lead: text(&s.lead),
        actions: list(s.actions.iter().map(action).collect()),
        note: text(&s.note),
        check: s.check.is_some(),
        checked: s.check == Some(true),
    }
}

fn exit(e: &logic::ExitLine) -> ExitLine {
    ExitLine { text: text(&e.text), ip: e.ip, failed: e.failed }
}

fn card(c: &logic::RouteCard) -> RouteCard {
    RouteCard {
        id: text(&c.id),
        direct: c.direct,
        block: c.block,
        code: text(&c.code),
        hue: c.hue,
        name: text(&c.name),
        place: text(&c.place),
        entry: text(&c.entry),
        entry_bad: c.entry_bad,
        entry_said: text(&c.entry_said),
        server: text(&c.server),
        apps_label: text(&c.apps_label),
        no_apps: c.no_apps,
        sites_only: c.sites_only,
        apps: list(c.apps.iter().map(|a| AppMark { pkg: text(&a.pkg), letter: text(&a.letter) }).collect()),
        more: c.more,
        exit: exit(&c.exit),
        warning: text(&c.warning),
        note: text(&c.note),
        wide: c.wide,
        menu: list(c.menu.iter().map(action).collect()),
        sheet: sheet(&c.sheet),
    }
}

fn use_bar(b: &plogic::UseBarView) -> UseBarView {
    UseBarView { name: text(&b.name), title: text(&b.title), sub: text(&b.sub), back: text(&b.back), ready: b.ready }
}

/// Routes' view on its Page global, as the window will set it.
fn show_routes(shot: &Shot, v: &logic::RoutesView) {
    let page = RoutesPage::get(shot);
    page.set_overline(text(&v.overline));
    page.set_phase(match v.phase {
        vpn::Phase::Off => Phase::Off,
        vpn::Phase::Connecting => Phase::Connecting,
        vpn::Phase::On => Phase::On,
        vpn::Phase::Paused => Phase::Paused,
    });
    page.set_switching(v.switching);
    page.set_status(text(&v.status));
    page.set_title(text(&v.title));
    page.set_sub(text(&v.sub));
    page.set_sub_bad(v.sub_bad);
    page.set_lost(v.lost);
    page.set_label(text(&v.label));
    page.set_power_menu(v.power_menu);
    page.set_paused_ring(v.paused_ring);
    page.set_paused_left(v.paused_left);
    page.set_speeds(v.speeds);
    page.set_down(text(&v.down));
    page.set_down_unit(text(&v.down_unit));
    page.set_up(text(&v.up));
    page.set_up_unit(text(&v.up_unit));
    page.set_refused(text(&v.refused));
    page.set_retry(text(&v.retry));
    page.set_use_bar(v.use_bar.as_ref().map(use_bar).unwrap_or_default());
    page.set_not_set(v.not_set);
    page.set_default_missing(v.default_missing);
    page.set_missing_apps(text(&v.missing_apps));
    page.set_missing_sites(text(&v.missing_sites));
    page.set_update(text(&v.update));
    page.set_update_action(text(&v.update_action));
    page.set_default_route(card(&v.default_route));
    page.set_exceptions(list(v.exceptions.iter().map(card).collect()));
    page.set_all_default(v.all_default);
    page.set_nord_note(v.nord_note);
    page.set_lit(v.lit);
    page.set_exits(list(
        v.exits
            .iter()
            .map(|e| ExitRow {
                code: text(&e.code),
                via: e.via,
                hue: e.hue,
                name: text(&e.name),
                place: text(&e.place),
                speed: text(&e.speed),
                exit: exit(&e.exit),
            })
            .collect(),
    ));
    let home = |h: &logic::HomeRow| HomeRow {
        title: text(&h.title),
        sub: text(&h.sub),
        login_url: text(&h.login_url),
        lit: h.lit,
        opens: text(&h.opens),
    };
    page.set_home(v.home.as_ref().map(home).unwrap_or_default());
    page.set_netbird(v.netbird.as_ref().map(home).unwrap_or_default());
    page.set_power(sheet(&v.power));
}

/// The profile sheet for profile `editing` ("" new), a new one `empty`, with `name` typed.
fn show_sheet(shot: &Shot, s: &Setup, editing: &str, empty: bool, name: &str) {
    let p = plogic::sheet(s, Some(editing).filter(|e| !e.is_empty()), empty, name);
    ProfilesPage::get(shot).set_sheet(ProfileSheetView {
        title: text(&p.title),
        sub: text(&p.sub),
        copy: text(&p.copy),
        name: text(&p.name),
        valid: text(&p.valid),
        taken: p.taken,
        hint: text(&p.hint),
        count: text(&p.count),
        keeps_default: text(&p.keeps_default),
        keeps_exceptions: list(p.keeps_exceptions.iter().map(|e| text(e)).collect()),
        save: text(&p.save),
        delete_text: text(&p.delete_text),
    });
}

/// The Profiles page's view, and the sidebar's chips; `viewing` is the one Routes shows.
fn show_profiles(shot: &Shot, s: &Setup, viewing: Option<&str>, network: &Status) {
    let v = plogic::view(s, network);
    let page = ProfilesPage::get(shot);
    page.set_sub(text(&v.sub));
    page.set_at_limit(v.at_limit);
    page.set_full_note(text(&v.full_note));
    page.set_profiles(list(
        v.rows
            .iter()
            .map(|r| ProfileRow {
                name: text(&r.name),
                in_use: r.in_use,
                summary: text(&r.summary),
                code: text(&r.code),
                via: r.via,
                hue: r.hue,
                direct: r.direct,
            })
            .collect(),
    ));
    shot.set_chips(list(
        v.rows
            .iter()
            .map(|r| ProfileChip { name: text(&r.name), in_use: r.in_use, shown: Some(r.name.as_str()) == viewing })
            .collect(),
    ));
    let nets = |r: &plogic::NetRow| NetRow {
        key: text(&r.key),
        title: text(&r.title),
        sub: text(&r.sub),
        profile: text(&r.profile),
        named: r.named,
        ask: text(&r.ask),
    };
    page.set_nets_missing(text(&v.nets.missing));
    page.set_nets(list(v.nets.rows.iter().map(nets).collect()));
    page.set_add_wifi(text(&v.nets.add));
    page.set_add_wifi_sub(text(&v.nets.add_sub));
    page.set_choices(list(v.nets.choices.iter().map(|c| text(c)).collect()));
}

/// The set-up app of the approved screenshots: three Nord countries and a WireGuard server no profile uses, apps on
/// routes and Direct, and two saved profiles, neither in use.
fn set_up() -> Setup {
    let lab =
        WgPeer::new("Home lab", KEY, vec!["10.8.0.2/32".into()], KEY, "203.0.113.7:51820", vec!["0.0.0.0/0".into()]);
    Setup {
        routes: vec![
            Route::new("nl", Location::country("nord", 153, "NL", "Netherlands")),
            Route { hue: 1, ..Route::new("us", Location::country("nord", 228, "US", "United States")) },
            Route { hue: 2, ..Route::new("it", Location::country("nord", 106, "IT", "Italy")) },
            Route { wg: Some(lab), hue: 3, ..Route::new("lab", Location::default()) },
        ],
        default_route: "nl".into(),
        apps: [
            ("firefox", "us"),
            ("spotify", "it"),
            ("org.gnome.Terminal", DIRECT),
            ("thunderbird", "us"),
            ("discord", "it"),
            ("code", DIRECT),
        ]
        .iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect(),
        profiles: vec![
            Profile::with_apps("Work", "nl", &[("firefox-private", "it")]),
            Profile::with_apps("Home", "nl", &[("firefox", "us")]),
        ],
        ..Setup::default()
    }
}

/// The apps the set-up app lists once their scan is allowed.
fn listed() -> Vec<logic::App> {
    let app = |pkg: &str, label: &str, group: &[&str]| logic::App {
        pkg: pkg.into(),
        label: label.into(),
        group: group.iter().map(|g| g.to_string()).collect(),
        system: false,
    };
    let fx = ["firefox", "firefox-private", "alacarte-made-1"];
    let lo = ["libreoffice-startcenter", "libreoffice-writer"];
    vec![
        app("firefox", "Firefox", &fx),
        app("spotify", "Spotify", &[]),
        app("org.gnome.Terminal", "Terminal", &[]),
        app("chromium", "Chromium", &[]),
        app("thunderbird", "Thunderbird", &[]),
        app("signal-desktop", "Signal", &[]),
        app("discord", "Discord", &[]),
        app("code", "Visual Studio Code", &[]),
        app("libreoffice-startcenter", "LibreOffice", &lo),
        app("org.gimp.GIMP", "GIMP", &[]),
        app("libreoffice-writer", "LibreOffice Writer", &lo),
        app("steam", "Steam", &[]),
        app("firefox-private", "Private Browsing", &fx),
        app("org.example.Tool", "Tool", &[]),
        app("alacarte-made-1", "Browser", &fx),
        app("/usr/bin/true", "true", &[]),
    ]
}

fn routes_view(s: &Setup, viewing: Option<&str>, apps: &[logic::App], vpn: &VpnState) -> logic::RoutesView {
    routes_told(s, viewing, apps, vpn, &unasked())
}

/// Whether to check for new versions, answered: Routes has no card about it.
fn unasked() -> UpdateState {
    let mut u = UpdateState::default();
    u.answer(false);
    u
}

fn routes_told(
    s: &Setup,
    viewing: Option<&str>,
    apps: &[logic::App],
    vpn: &VpnState,
    updates: &UpdateState,
) -> logic::RoutesView {
    let exits = IndexMap::new();
    let setting_up = HashSet::new();
    logic::view(&logic::Inputs {
        setup: s,
        running: None,
        viewing,
        vpn,
        asked: None,
        switching: None,
        refused: None,
        not_switched: None,
        paused_on: None,
        apps,
        exits: &exits,
        asking: false,
        setting_up: &setting_up,
        key_pending: false,
        tailnet: None,
        live: None,
        updates,
        now: 0,
    })
}

/// A new shot of `s` (as `viewing` shows it), with or without its apps listed, the sidebar wide or folded.
fn routes_shot(s: &Setup, viewing: Option<&str>, apps: &[logic::App], light: bool, wide: bool) -> Shot {
    let shot = Shot::new().expect("create the window");
    shot.set_version(env!("CARGO_PKG_VERSION").into());
    Ink::get(&shot).set_light(light);
    shot.set_wide(wide);
    show_routes(&shot, &routes_view(s, viewing, apps, &VpnState::default()));
    show_profiles(&shot, s, viewing, &Status::default());
    shot
}

fn at(pixels: &[Rgb8Pixel], width: u32, x: u32, y: u32) -> [u8; 3] {
    let p = pixels[(y * width + x) as usize];
    [p.r, p.g, p.b]
}

/// Close to `want` within a few levels: antialiasing and rounding differ by a step or two.
fn near(got: [u8; 3], want: [u8; 3]) -> bool {
    got.iter().zip(want).all(|(g, w)| g.abs_diff(w) <= 3)
}

fn click(shot: &Shot, x: f32, y: f32, button: PointerEventButton) {
    let position = LogicalPosition::new(x, y);
    shot.window().dispatch_event(WindowEvent::PointerMoved { position });
    shot.window().dispatch_event(WindowEvent::PointerPressed { position, button });
    shot.window().dispatch_event(WindowEvent::PointerReleased { position, button });
}

const GROUND: [u8; 3] = [0x0f, 0x12, 0x14];
const SURFACE: [u8; 3] = [0x17, 0x1b, 0x1e];
const SURFACE_TOP: [u8; 3] = [0x23, 0x2a, 0x2e];
const BAD: [u8; 3] = [0xff, 0x8a, 0x80];

/// The set-up app, as approved: dark and light at the default size; the band, the default route's card and its
/// cookie sit where the approved look has them.
#[test]
fn routes_as_approved() {
    headless();
    let dir = shots_dir();
    let s = set_up();
    for (light, file) in [(false, "routes-dark.png"), (true, "routes-light.png")] {
        let shot = routes_shot(&s, None, &listed(), light, true);
        let px = render(&shot, 1280, 800, &dir.join(file));
        if light {
            assert_eq!([0xf5, 0xf2, 0xee], at(&px, 1280, 700, 290), "{file}: the light ground");
            continue;
        }
        assert_eq!(GROUND, at(&px, 1280, 700, 290), "{file}: the ground between band and cards");
        assert_eq!(SURFACE, at(&px, 1280, 700, 120), "{file}: the band's surface");
        assert_eq!(BAD, at(&px, 1280, 1178, 160), "{file}: the power cookie, red while unprotected");
        assert_eq!(SURFACE, at(&px, 1280, 600, 345), "{file}: the default route's card, a row like the others");
        assert_eq!(SURFACE, at(&px, 1280, 600, 535), "{file}: the first exception's row");
        assert_eq!(GROUND, at(&px, 1280, 600, 700), "{file}: Direct's row has no fill");
        assert_eq!(SURFACE, at(&px, 1280, 1000, 300), "{file}: the Exits card");
    }
}

/// Before the apps are listed, as first approved (5-routes); and the smallest window, the sidebar a rail.
#[test]
fn routes_before_apps_and_smallest() {
    headless();
    let dir = shots_dir();
    // As saved before the scan: Tool (a script) and Private Browsing (Firefox's program) still had routes of their own.
    let mut s = set_up();
    s.apps = [
        ("firefox", "us"),
        ("spotify", "it"),
        ("org.gnome.Terminal", DIRECT),
        ("org.example.Tool", "us"),
        ("firefox-private", "it"),
        ("thunderbird", "us"),
        ("discord", "it"),
        ("code", DIRECT),
    ]
    .iter()
    .map(|(k, v)| (k.to_string(), v.to_string()))
    .collect();
    let shot = routes_shot(&s, None, &[], false, true);
    render(&shot, 1280, 800, &dir.join("routes-before-apps.png"));
    drop(shot);
    let shot = routes_shot(&set_up(), None, &[], false, false);
    let px = render(&shot, 880, 600, &dir.join("routes-small.png"));
    assert_eq!([0x13, 0x17, 0x1a], at(&px, 880, 30, 400), "the rail's bar");
    assert_eq!(BAD, at(&px, 880, 777, 160), "the power cookie keeps its place at the band's end");
}

/// A right click on the default route offers what its sheet does; a click opens the sheet over the whole window;
/// Esc closes it; its Make Direct the default calls the page.
#[test]
fn route_menu_and_sheet() {
    headless();
    let dir = shots_dir();
    let shot = routes_shot(&set_up(), None, &listed(), false, true);
    let made = std::rc::Rc::new(std::cell::RefCell::new(String::new()));
    let m = made.clone();
    RoutesPage::get(&shot).on_make_default(move |id| *m.borrow_mut() = id.to_string());
    shoot(&shot, 1280, 800, Duration::from_secs(20));
    click(&shot, 568.0, 398.0, PointerEventButton::Right);
    let px = render(&shot, 1280, 800, &dir.join("routes-menu.png"));
    assert_eq!(SURFACE_TOP, at(&px, 1280, 700, 480), "the menu's panel below the card");
    click(&shot, 680.0, 463.0, PointerEventButton::Left);
    render(&shot, 1280, 800, &dir.join("routes-direct-question.png"));
    assert_eq!("", made.borrow().as_str(), "it asks first");
    click(&shot, 830.0, 447.0, PointerEventButton::Left);
    assert_eq!("direct", made.borrow().as_str(), "Make Direct the default");
    click(&shot, 400.0, 398.0, PointerEventButton::Left);
    let px = render(&shot, 1280, 800, &dir.join("routes-sheet.png"));
    assert!(
        near(at(&px, 1280, 100, 400), [0x0d, 0x10, 0x12]) || near(at(&px, 1280, 100, 400), [0x0d, 0x0f, 0x11]),
        "the sidebar dims behind the sheet: {:?}",
        at(&px, 1280, 100, 400)
    );
    assert_eq!(SURFACE, at(&px, 1280, 640, 700), "the sheet's surface at the bottom");
    assert_eq!([0x9a, 0xa5, 0xad], at(&px, 1280, 640, 555), "the drag handle");
    shot.window().dispatch_event(WindowEvent::KeyPressed { text: slint::platform::Key::Escape.into() });
    shot.window().dispatch_event(WindowEvent::KeyReleased { text: slint::platform::Key::Escape.into() });
    let px = shoot(&shot, 1280, 800, Duration::from_secs(1));
    assert_eq!(GROUND, at(&px, 1280, 600, 700), "Esc closed the sheet");
}

/// A route that goes through another one first has two slashes in its mark, and that route's code in a small tag after
/// its place; in the bad ink once that route is gone.
#[test]
fn a_via_routes_entry() {
    headless();
    let mut s = set_up();
    s.routes.iter_mut().find(|r| r.id == "us").unwrap().via = Some("nl".into());
    s.routes.iter_mut().find(|r| r.id == "it").unwrap().via = Some("gone".into());
    let shot = routes_shot(&s, None, &listed(), false, true);
    let px = render(&shot, 1280, 800, &shots_dir().join("routes-via.png"));
    let red = |y: std::ops::Range<u32>| {
        y.flat_map(|y| (600..800).map(move |x| (x, y))).filter(|(x, y)| at(&px, 1280, *x, *y) == BAD).count()
    };
    assert_eq!(0, red(480..550), "United States, through the Netherlands");
    assert!(red(550..630) > 20, "Italy, whose first route is gone");
}

/// A note on a route's card stands where a warning would, but dim: nothing is asked of the user. A warning takes its place.
#[test]
fn a_note_is_quieter_than_a_warning() {
    headless();
    let s = set_up();
    let mut v = routes_view(&s, None, &listed(), &VpnState::default());
    let shot = routes_shot(&s, None, &listed(), false, true);
    let bad = |px: &[Rgb8Pixel]| px.iter().filter(|p| [p.r, p.g, p.b] == BAD).count();
    let plain = shoot(&shot, 1280, 800, Duration::from_secs(20));
    v.default_route.note = "IVPN key change pending. unbraid will retry if needed.".into();
    show_routes(&shot, &v);
    let noted = render(&shot, 1280, 800, &shots_dir().join("routes-note.png"));
    assert!(noted != plain && bad(&noted) == bad(&plain));
    v.default_route.warning = "Doesn't work on this network".into();
    show_routes(&shot, &v);
    let warned = shoot(&shot, 1280, 800, Duration::from_secs(20));
    assert!(bad(&warned) > bad(&plain));
    v.default_route.note.clear();
    show_routes(&shot, &v);
    assert!(shoot(&shot, 1280, 800, Duration::from_secs(20)) == warned, "only the warning shows");
}

/// An own server's sheet has its internet check, whose switch calls the page. A lost connection shows in red while it is
/// tried again, in the sidebar too.
#[test]
fn own_server_check_and_a_lost_connection() {
    headless();
    let dir = shots_dir();
    let s = Setup { default_route: "lab".into(), ..set_up() };
    let shot = routes_shot(&s, None, &listed(), false, true);
    let asked = std::rc::Rc::new(std::cell::RefCell::new(vec![]));
    let a = asked.clone();
    RoutesPage::get(&shot).on_set_check_internet(move |id, on| a.borrow_mut().push((id.to_string(), on)));
    shoot(&shot, 1280, 800, Duration::from_secs(20));
    click(&shot, 400.0, 398.0, PointerEventButton::Left);
    render(&shot, 1280, 800, &dir.join("routes-own-server-sheet.png"));
    click(&shot, 910.0, 752.0, PointerEventButton::Left);
    render(&shot, 1280, 800, &dir.join("routes-own-server-unchecked.png"));
    click(&shot, 910.0, 752.0, PointerEventButton::Left);
    assert_eq!([("lab".to_string(), false), ("lab".to_string(), true)], asked.borrow()[..]);

    let lost = VpnState {
        phase: vpn::Phase::Connecting,
        error: Some("Apps on a route are offline while unbraid tries to connect again.".into()),
        offline: true,
        ..VpnState::default()
    };
    let shot = routes_shot(&s, None, &listed(), false, true);
    show_routes(&shot, &routes_view(&s, None, &listed(), &lost));
    shot.set_exit("Netherlands".into());
    shot.set_summary("Apps are offline".into());
    let red = |name: &str, width: u32, x: std::ops::Range<usize>| {
        let px = render(&shot, width, 800, &dir.join(name));
        let row = |r: &[_]| r[x.clone()].iter().filter(|p: &&Rgb8Pixel| near([p.r, p.g, p.b], BAD)).count();
        px.chunks(width as usize).map(row).sum::<usize>()
    };
    assert_eq!(0, red("routes-lost.png", 1280, 0..248));
    shot.set_lost(logic::lost(&lost).unwrap().into());
    assert!(red("routes-lost.png", 1280, 248..1130) > 500, "the title, its line and why, in red");
    assert!(red("routes-lost.png", 1280, 1130..1230) > 500, "the button, in red");
    assert!(red("routes-lost.png", 1280, 0..248) > 500, "the sidebar's button and label, in red");
    shot.set_wide(false);
    assert!(red("routes-lost-rail.png", 900, 0..72) > 500, "the rail's button, in red");
}

/// A route that became a default while its removal was being asked about: the page says why it stays, and leads to
/// choosing another default where it is one.
#[test]
fn a_refused_removal_says_why() {
    headless();
    let dir = shots_dir();
    let shot = routes_shot(&set_up(), None, &listed(), false, true);
    let page = RoutesPage::get(&shot);
    let done = std::rc::Rc::new(std::cell::RefCell::new(vec![]));
    let d = done.clone();
    page.on_remove_route(move |id| {
        d.borrow_mut().push(format!("remove {id}"));
        Question {
            title: "Choose another default first".into(),
            text: "United States carries the default route of Home. Choose another default route there first.".into(),
            confirm: "Choose default".into(),
            danger: false,
            act: Act::ChooseDefault,
            profile: "Home".into(),
        }
    });
    let d = done.clone();
    page.on_choose_default_of(move |profile| d.borrow_mut().push(format!("choose for {profile}")));
    shoot(&shot, 1280, 800, Duration::from_secs(20));
    click(&shot, 568.0, 518.0, PointerEventButton::Right);
    click(&shot, 640.0, 659.0, PointerEventButton::Left);
    render(&shot, 1280, 800, &dir.join("routes-remove-question.png"));
    click(&shot, 852.0, 452.0, PointerEventButton::Left);
    assert_eq!(["remove us"], done.borrow().as_slice());
    let px = render(&shot, 1280, 800, &dir.join("routes-remove-refused.png"));
    assert_eq!(SURFACE, at(&px, 1280, 640, 470), "the reason, in a prompt");
    click(&shot, 830.0, 447.0, PointerEventButton::Left);
    assert_eq!(["remove us", "choose for Home"], done.borrow().as_slice());
    let px = shoot(&shot, 1280, 800, Duration::from_secs(1));
    assert_eq!(GROUND, at(&px, 1280, 860, 320), "nothing more is asked");
}

/// The route menu's Domains and networks opens its prompt filled with what the route carries, checked as typed
/// and saved with its DNS switch.
#[test]
fn route_destinations_prompt() {
    headless();
    let dir = shots_dir();
    let shot = routes_shot(&set_up(), None, &listed(), false, true);
    let asked = std::rc::Rc::new(std::cell::RefCell::new(String::new()));
    let a = asked.clone();
    let page = RoutesPage::get(&shot);
    page.on_destinations_of(move |id| {
        *a.borrow_mut() = id.to_string();
        "corp.example.com, 10.20.0.0/16".into()
    });
    page.on_vpn_dns_of(|_| false);
    page.on_valid_destinations(|t| unbraid::compiler::destinations(&t).is_some());
    let saved = std::rc::Rc::new(std::cell::RefCell::new(None));
    let s = saved.clone();
    page.on_set_destinations(move |id, t, vpn_dns| {
        *s.borrow_mut() = Some((id.to_string(), t.to_string(), vpn_dns));
    });
    shoot(&shot, 1280, 800, Duration::from_secs(20));
    click(&shot, 568.0, 398.0, PointerEventButton::Right);
    click(&shot, 680.0, 505.0, PointerEventButton::Left);
    assert_eq!("nl", asked.borrow().as_str(), "the default route's own list");
    let px = render(&shot, 1280, 800, &dir.join("routes-destinations.png"));
    assert_eq!(SURFACE, at(&px, 1280, 640, 400), "the prompt");
    click(&shot, 870.0, 448.0, PointerEventButton::Left);
    click(&shot, 860.0, 527.0, PointerEventButton::Left);
    let want = ("nl".to_string(), "corp.example.com, 10.20.0.0/16".to_string(), true);
    assert_eq!(Some(want), *saved.borrow(), "saved with the VPN's own DNS switched on");
}

/// A profile shown but not in use, empty: the use bar and Not set; the Profiles page; a new profile's sheet.
#[test]
fn profiles() {
    headless();
    let dir = shots_dir();
    let s = set_up().save_as("Desk").add("Trip", true);
    let shot = routes_shot(&s, Some("Trip"), &listed(), false, true);
    render(&shot, 1280, 800, &dir.join("routes-draft.png"));
    ProfilesPage::get(&shot).set_managing(true);
    render(&shot, 1280, 800, &dir.join("profiles-page.png"));
    drop(shot);
    // A new profile's sheet, its name typed: each change goes to the page, which answers with what the sheet shows.
    let s = set_up().save_as("Desk");
    let shot = routes_shot(&s, None, &listed(), false, true);
    let weak = shot.as_weak();
    let at_change = s.clone();
    ProfilesPage::get(&shot)
        .on_sheet_changed(move |editing, empty, name| show_sheet(&weak.unwrap(), &at_change, &editing, empty, &name));
    ProfilesPage::get(&shot).invoke_add_profile(false);
    shoot(&shot, 1280, 800, Duration::from_secs(1));
    click(&shot, 640.0, 480.0, PointerEventButton::Left);
    for c in "Weekend at home".chars() {
        shot.window().dispatch_event(WindowEvent::KeyPressed { text: c.to_string().into() });
        shot.window().dispatch_event(WindowEvent::KeyReleased { text: c.to_string().into() });
    }
    let sheet = ProfilesPage::get(&shot).get_sheet();
    assert_eq!(
        ("Weekend at h", "12/12", "Weekend at h"),
        (sheet.name.as_str(), sheet.count.as_str(), sheet.valid.as_str()),
        "typing stops at twelve characters"
    );
    let px = render(&shot, 1280, 800, &dir.join("profiles-sheet.png"));
    assert_eq!(SURFACE, at(&px, 1280, 330, 790), "the sheet");
}

/// Two profiles by network, on a Wi-Fi that can be added.
fn by_network() -> (Setup, Status) {
    let mut s = set_up().save_as("Desk").add("Trip", true);
    s = s.editing(Some("Trip"), |p| Profile { default_route: "us".into(), ..p });
    s.on_net.insert(CABLE.into(), "Desk".into());
    s.on_wifi.insert("My house".into(), "Desk".into());
    let net = Net { kind: Some(WIFI), name: Some("Office 5G".into()), secure: true, ..Net::default() };
    (s, Status { missing: false, net: Some(net) })
}

fn networks_shot(s: &Setup, network: &Status, light: bool, wide: bool) -> Shot {
    let shot = routes_shot(s, None, &listed(), light, wide);
    show_profiles(&shot, s, None, network);
    let page = ProfilesPage::get(&shot);
    page.on_typed_wifi(|name| {
        let (key, error) = plogic::typed_wifi(&name);
        TypedWifi { key: text(&key), error: text(&error) }
    });
    let at = s.clone();
    page.on_moves(move |key, to| {
        let (title, words) = plogic::moves(&at, &key, &to).unwrap_or_default();
        Moves { title: text(&title), text: text(&words) }
    });
    page.set_managing(true);
    shot
}

/// Routes with a switch by network that didn't happen, and the home tunnel paused on a trusted Wi-Fi.
#[test]
fn a_switch_held_back() {
    headless();
    let mut s = set_up().save_as("Desk");
    let wg = WgPeer::new("Home", KEY, vec![], KEY, "home.example:51820", vec!["192.168.178.0/24".into()]);
    s.home.wg = Some(wg);
    let why = "Not switched to Trip: there is no room to keep your current setup as a profile. Delete a profile, or \
               choose a profile yourself.";
    for (light, wide, w, h, file) in [
        (false, true, 1280, 800, "routes-not-switched.png"),
        (true, true, 1280, 800, "routes-not-switched-light.png"),
        (false, false, 880, 600, "routes-not-switched-smallest.png"),
    ] {
        let shot = routes_shot(&s, None, &listed(), light, wide);
        let page = RoutesPage::get(&shot);
        page.set_not_switched(text(why));
        page.set_home(HomeRow { sub: text("Home tunnel paused · Direct on My house"), ..page.get_home() });
        let px = render(&shot, w, h, &shots_dir().join(file));
        let surface = if light { [0xff; 3] } else { SURFACE };
        assert_eq!(surface, at(&px, w, 400, 284), "{file}: the notice, on the ground under the band");
    }
}

/// Whether to check for new versions, asked on Routes of an install that has no answer yet; then a version that is out.
#[test]
fn a_new_version() {
    headless();
    let s = set_up();
    let mut out = unasked();
    out.answer(true);
    out.latest = Release::of("999.0.0-1").expect("a release");
    for (u, light, wide, w, h, file) in [
        (&UpdateState::default(), false, true, 1280, 800, "routes-updates.png"),
        (&UpdateState::default(), true, false, 880, 600, "routes-updates-light-smallest.png"),
        (&out, false, false, 880, 600, "routes-new-version-smallest.png"),
        (&out, true, true, 1280, 800, "routes-new-version-light.png"),
    ] {
        let shot = routes_shot(&s, None, &listed(), light, wide);
        show_routes(&shot, &routes_told(&s, None, &listed(), &VpnState::default(), u));
        let px = render(&shot, w, h, &shots_dir().join(file));
        let surface = if light { [0xff; 3] } else { SURFACE };
        assert_eq!(surface, at(&px, w, 400, 284), "{file}: the card, on the ground under the band");
        // Between its text and its button nothing is drawn but the card's edge.
        let (left, gap) = if wide { (343, 680) } else { (167, 372) };
        let edge = (284..h).find(|&y| at(&px, w, gap, y) != surface).expect("the card's lower edge");
        let clear = (edge - 8..edge).all(|y| (left..gap).all(|x| at(&px, w, x, y) == surface));
        assert!(clear, "{file}: the text ends above the card's lower edge ({edge})");
    }
}

/// "Switch by itself" on the Profiles page: its networks in both themes and the smallest window, and without
/// NetworkManager; then each of its dialogs.
#[test]
fn profiles_by_network() {
    headless();
    let dir = shots_dir();
    let (s, network) = by_network();
    for (name, light, wide, w, h) in [
        ("profiles-networks", false, true, 1280, 1000),
        ("profiles-networks-light", true, true, 1280, 1000),
        ("profiles-networks-smallest", false, false, 880, 600),
    ] {
        render(&networks_shot(&s, &network, light, wide), w, h, &dir.join(format!("{name}.png")));
    }
    let missing = Status { missing: true, net: None };
    let px = render(&networks_shot(&s, &missing, false, true), 1280, 1000, &dir.join("profiles-networks-missing.png"));
    let red = |y| (273..996).any(|x| near(at(&px, 1280, x, y), BAD));
    assert!((534..543).any(red), "the line saying that NetworkManager is missing");
    for light in [false, true] {
        let shot = networks_shot(&s, &network, light, true);
        let page = ProfilesPage::get(&shot);
        let to = |name: &str| dir.join(format!("profiles-networks-{name}{}.png", if light { "-light" } else { "" }));
        page.set_step(NetStep::About);
        render(&shot, 1280, 800, &to("about"));
        page.set_step(NetStep::Type);
        render(&shot, 1280, 800, &to("type"));
        page.invoke_pick(text("wifi"), text("On any other Wi-Fi, switch to"), text(""), false);
        render(&shot, 1280, 800, &to("pick"));
    }
    let shot = networks_shot(&s, &network, false, false);
    ProfilesPage::get(&shot).invoke_pick(text("wifi"), text("On any other Wi-Fi, switch to"), text(""), false);
    render(&shot, 880, 600, &dir.join("profiles-networks-pick-smallest.png"));
}

/// "Switch by itself" with the pointer and the keyboard: what each click saves, and what is asked before a Wi-Fi another
/// profile has moves.
#[test]
fn a_network_takes_a_profile() {
    headless();
    let (s, network) = by_network();
    let shot = networks_shot(&s, &network, false, true);
    let page = ProfilesPage::get(&shot);
    let saved = std::rc::Rc::new(std::cell::RefCell::new(vec![]));
    let to = saved.clone();
    page.on_set_rule(move |key, profile| {
        to.borrow_mut().push(format!("{key} > {profile}"));
        text(if key == "wifi:My house" && !profile.is_empty() { "No room" } else { "" })
    });
    let click = |x, y| {
        shoot(&shot, 1280, 1000, Duration::from_secs(1));
        click(&shot, x, y, PointerEventButton::Left);
        std::mem::take(&mut *saved.borrow_mut())
    };
    const TRIP: (f32, f32) = (640.0, 942.0);
    let none: Vec<String> = vec![];
    assert_eq!(none, click(600.0, 695.0), "Cable");
    assert_eq!((NetStep::Pick, "On a cable, switch to"), (page.get_step(), page.get_net_ask().as_str()));
    assert_eq!(vec!["ethernet > Trip"], click(TRIP.0, TRIP.1));
    assert_eq!(NetStep::None, page.get_step());
    click(600.0, 629.0);
    assert_eq!(vec!["wifi > "], click(640.0, 678.0), "Don't switch");
    assert_eq!(vec!["wifi:My house > "], click(1224.0, 559.0), "the cross on My house");
    click(600.0, 773.0);
    assert_eq!(vec!["wifi:Office 5G > Trip"], click(TRIP.0, TRIP.1), "the Wi-Fi in use, which had none");

    click(600.0, 839.0);
    assert_eq!(NetStep::Type, page.get_step());
    click(861.0, 585.0);
    assert_eq!(NetStep::Type, page.get_step(), "no name yet");
    click(640.0, 455.0);
    for c in "My house".chars() {
        shot.window().dispatch_event(WindowEvent::KeyPressed { text: c.to_string().into() });
        shot.window().dispatch_event(WindowEvent::KeyReleased { text: c.to_string().into() });
    }
    click(861.0, 585.0);
    assert_eq!((NetStep::Pick, "wifi:My house"), (page.get_step(), page.get_net().as_str()));
    assert_eq!(none, click(TRIP.0, TRIP.1), "it is Desk's: asked first");
    assert_eq!(NetStep::Move, page.get_step());
    render(&shot, 1280, 1000, &shots_dir().join("profiles-networks-move.png"));
    assert_eq!(vec!["wifi:My house > Trip"], click(840.0, 548.0));
    assert_eq!((NetStep::None, "No room"), (page.get_step(), page.get_net_error().as_str()), "why it wasn't saved");
}

/// Connected and recording statistics: the clock, the speeds, the routes in their colours, the default route's server
/// and load, and each exit's address, being checked, or an IPv6 one on a line of its own.
#[test]
fn routes_connected() {
    headless();
    let mut s = set_up();
    s.prefs.stats = true;
    let server = |host: &str, load: i32, city: &str| unbraid::model::Server {
        name: host.into(),
        host: format!("{host}.nordvpn.com"),
        load,
        city: city.into(),
        ..Default::default()
    };
    let vpn = VpnState {
        phase: vpn::Phase::On,
        since: 1_000,
        engine: 1,
        servers: [
            ("nl", server("nl1256", 9, "Amsterdam")),
            ("us", server("us8812", 31, "New York")),
            ("it", server("it201", 12, "Milan")),
        ]
        .into_iter()
        .map(|(k, v)| (k.to_string(), v))
        .collect(),
        ..Default::default()
    };
    let report = |id: &str, ip: Option<&str>| unbraid::exit_check::ExitReport {
        ip: ip.map(str::to_string),
        at: 0,
        engine: 1,
        server: vpn.servers.get(id).cloned(),
    };
    let exits: IndexMap<String, _> = [
        ("nl".to_string(), report("nl", Some("185.212.170.53"))),
        ("it".to_string(), report("it", Some("2a0d:5600:24:a10::f"))),
    ]
    .into_iter()
    .collect();
    let mut live = unbraid::stats::Live { down_now: 48_300_000, up_now: 3_100_000, ..Default::default() };
    for (id, bps) in [("nl", 31_200_000.0), ("us", 12_800_000.0), ("it", 4_300_000.0)] {
        live.down.insert(unbraid::stats::id_in(id, &s), vec![bps]);
    }
    let setting_up = HashSet::new();
    let apps = listed();
    let v = logic::view(&logic::Inputs {
        setup: &s,
        running: None,
        viewing: None,
        vpn: &vpn,
        asked: None,
        switching: None,
        refused: None,
        not_switched: None,
        paused_on: None,
        apps: &apps,
        exits: &exits,
        asking: true,
        setting_up: &setting_up,
        key_pending: false,
        tailnet: None,
        live: Some(&live),
        updates: &unasked(),
        now: 3_724_000,
    });
    let shot = routes_shot(&s, None, &apps, false, true);
    show_routes(&shot, &v);
    let px = render(&shot, 1280, 800, &shots_dir().join("routes-connected.png"));
    assert_eq!([0x8e, 0xe0, 0xa8], at(&px, 1280, 1178, 160), "the cookie, green while protected");
    assert_eq!("Connected · 01:02:03", v.status);
}

/// A route through a NetBird exit node on a computer signed out of NetBird, and NetBird's home card, in both themes; a
/// click on the card leads to its page.
#[test]
fn netbird_signed_out() {
    headless();
    let mut s = set_up();
    s.home.netbird = true;
    s.routes[1].nb_exit = Some("home".into());
    s.routes[1].nb_name = Some("nas".into());
    for (light, file) in [(false, "routes-netbird-dark.png"), (true, "routes-netbird-light.png")] {
        let shot = routes_shot(&s, None, &listed(), light, true);
        let opened = std::rc::Rc::new(std::cell::RefCell::new(String::new()));
        let o = opened.clone();
        RoutesPage::get(&shot).on_open_home(move |page| *o.borrow_mut() = page.into());
        render(&shot, 1280, 1400, &shots_dir().join(file));
        let warned = routes_view(&s, None, &listed(), &VpnState::default());
        assert!(warned.exceptions.iter().any(|c| c.warning.starts_with("This computer isn't signed in to NetBird")));
        click(&shot, 700.0, 840.0, PointerEventButton::Left);
        assert_eq!("netbird", *opened.borrow(), "{file}");
    }
}

/// Over the limit: the question, the offer to share a server, Cancel and Change anyway.
#[test]
fn limit_sheet() {
    headless();
    let dir = shots_dir();
    let shot = routes_shot(&set_up(), None, &listed(), false, true);
    use unbraid::limits::{Over, warning};
    let over =
        Over { provider: "nord".into(), limit: 10, n: 11, unit: "connection".into(), others: 0, no_fixed_cap: false };
    let v = limit_sheet::view(&warning("NordVPN", &over), Some("nl1256"));
    let page = LimitSheetPage::get(&shot);
    page.set_text(text(&v.text));
    page.set_share(text(&v.share));
    page.set_shown(true);
    let px = render(&shot, 1280, 800, &dir.join("limit-sheet.png"));
    assert_eq!([0xff, 0xa6, 0x6b], at(&px, 1280, 640, 760 - 112), "the share button, in the accent");
}
