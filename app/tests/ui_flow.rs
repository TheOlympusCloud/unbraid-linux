//! The screens as a person first meets them, in the app's own window, headless and clicked through: the welcome,
//! sign-in, then Routes, Apps, Stats, Settings and the location picker of a set-up app; the smallest window; the
//! tray's profile switch; settings that can't be opened. Each step leaves a shot in `target/screenshots/flow-*.png`, to
//! set beside the approved ones (the earlier app's `UiFlowTest` took them). The data folder is a temporary one, and
//! there is no engine.

mod common;

use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::sync::{Condvar, Mutex, Once, OnceLock};
use std::time::{Duration, Instant};

use common::{headless, render, shoot, shots_dir};
use indexmap::IndexMap;
use slint::platform::{Key, PointerEventButton, WindowEvent};
use slint::{ComponentHandle, Global, LogicalPosition, Model, SharedString};
use unbraid::desktop_settings::{self as ds, Theme};
use unbraid::limits::LIMIT_OPT;
use unbraid::model::{BLOCK, City, Country, DIRECT, Location, Profile, Route, Setup, VERSION, WgPeer};
use unbraid::store::Trouble;
use unbraid::window::{
    self, AppWindow, AppsPage, BackupPage, ImporterPage, Ink, PickerPage, RecoveryPage, SettingsPage, SignInPage,
    StatsPage, WebsitesPage, Win,
};
use unbraid::{app, backup, paths, stats, tray, ui};

const KEY: &str = "5p4RkybdRU5uaDi90eu4KZPTFif0lKCg4Qp6t1c4F30=";
/// The welcome's Get started, on its last page at 1280 × 800.
const START: (f32, f32) = (848.0, 736.0);

/// The apps' stand-in programs: an /opt of their own, which the shots show (never this computer's paths), where the
/// approved ones had it.
fn programs() -> PathBuf {
    PathBuf::from("/tmp/unbraid-ui-test/opt")
}

/// The test's own folders: data, config, the desktop's apps and the runtime folder.
fn folders() -> &'static Path {
    static DIR: OnceLock<PathBuf> = OnceLock::new();
    DIR.get_or_init(|| std::env::temp_dir().join("unbraid-ui-flow"))
}

fn runtime() -> &'static tokio::runtime::Runtime {
    static RT: OnceLock<tokio::runtime::Runtime> = OnceLock::new();
    RT.get_or_init(|| tokio::runtime::Builder::new_multi_thread().enable_all().build().expect("a runtime"))
}

/// One app per test process, as on the desktop: the store and onboarding are the process's. Fake desktop apps to route.
fn app_once() {
    static ONCE: Once = Once::new();
    ONCE.call_once(|| {
        let dir = folders();
        let _ = std::fs::remove_dir_all(dir);
        for (var, sub) in [
            ("XDG_DATA_HOME", "home"),
            ("XDG_CONFIG_HOME", "config"),
            ("XDG_DATA_DIRS", "share"),
            ("XDG_RUNTIME_DIR", "run"),
        ] {
            std::fs::create_dir_all(dir.join(sub)).unwrap();
            // SAFETY: set before anything reads them, while the other flows wait for this one.
            unsafe { std::env::set_var(var, dir.join(sub)) };
        }
        let apps = dir.join("home/applications");
        std::fs::create_dir_all(&apps).unwrap();
        // Each app its own program in its own folder (stand-ins, never run): apps on one program share its route.
        let _ = std::fs::remove_dir_all(programs());
        let program = |id: &str| {
            let p = programs().join(id).join(id);
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(&p, [0x7f, 69, 76, 70, 2, 1]).unwrap();
            executable(&p);
            p
        };
        for (id, name) in [
            ("firefox", "Firefox"),
            ("spotify", "Spotify"),
            ("org.gnome.Terminal", "Terminal"),
            ("chromium", "Chromium"),
            ("thunderbird", "Thunderbird"),
            ("signal-desktop", "Signal"),
            ("discord", "Discord"),
            ("code", "Visual Studio Code"),
            ("libreoffice-startcenter", "LibreOffice"),
            ("org.gimp.GIMP", "GIMP"),
        ] {
            std::fs::write(
                apps.join(format!("{id}.desktop")),
                format!("[Desktop Entry]\nType=Application\nName={name}\nExec={} %u\n", program(id).display()),
            )
            .unwrap();
        }
        // Runs as LibreOffice: Writer is the same program.
        let office = programs().join("libreoffice-startcenter/libreoffice-startcenter");
        std::fs::write(
            apps.join("libreoffice-writer.desktop"),
            format!(
                "[Desktop Entry]\nType=Application\nName=LibreOffice Writer\nExec={} --writer %U\n",
                office.display()
            ),
        )
        .unwrap();
        // A launcher script that starts its program through a variable it can't see into: the default route only.
        let steam = programs().join("steam/steam");
        std::fs::create_dir_all(steam.parent().unwrap()).unwrap();
        std::fs::write(&steam, "#!/bin/sh\nexec \"$HOME/.steam/steam.sh\" \"$@\"\n").unwrap();
        executable(&steam);
        std::fs::write(
            apps.join("steam.desktop"),
            format!("[Desktop Entry]\nType=Application\nName=Steam\nExec={} %U\n", steam.display()),
        )
        .unwrap();
        // Runs as Firefox: it takes Firefox's route.
        let firefox = programs().join("firefox/firefox");
        std::fs::write(
            apps.join("firefox-private.desktop"),
            format!(
                "[Desktop Entry]\nType=Application\nName=Private Browsing\nExec={} --private-window %u\n",
                firefox.display()
            ),
        )
        .unwrap();
        // Runs as python3, like every other Python program: the engine can't tell it apart.
        std::fs::write(
            apps.join("org.example.Tool.desktop"),
            "[Desktop Entry]\nType=Application\nName=Tool\nExec=python3 /opt/tool/tool.py\n",
        )
        .unwrap();
        ui::tour::init();
        app::init(runtime().handle(), paths::data().unwrap());
    });
}

fn executable(p: &Path) {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o755)).unwrap();
}

/// The flows share one app, as the approved ones did, in their order: each waits for the ones before it that this run
/// started (one left out by a filter never starts, and isn't waited for).
static TURNS: Mutex<([bool; 9], [bool; 9])> = Mutex::new(([false; 9], [false; 9]));
static TURNED: Condvar = Condvar::new();

struct Turn(usize);

impl Drop for Turn {
    fn drop(&mut self) {
        window::close();
        TURNS.lock().unwrap_or_else(|e| e.into_inner()).1[self.0] = true;
        TURNED.notify_all();
    }
}

fn turn(n: usize) -> Turn {
    let mut t = TURNS.lock().unwrap_or_else(|e| e.into_inner());
    t.0[n] = true;
    let since = Instant::now();
    while (0..n).any(|i| !t.1[i] && (t.0[i] || since.elapsed() < Duration::from_secs(3))) {
        t = TURNED.wait_timeout(t, Duration::from_millis(100)).unwrap_or_else(|e| e.into_inner()).0;
    }
    drop(t);
    app_once();
    Turn(n)
}

/// The app's window on this thread, shown.
fn open() -> Rc<Win> {
    headless();
    let win = window::open();
    win.show();
    win
}

fn shot(win: &Win, name: &str, width: u32, height: u32) -> Vec<slint::Rgb8Pixel> {
    render(&win.w, width, height, &shots_dir().join(format!("flow-{name}.png")))
}

/// Lets the window and the app's own threads work until `done`, as a person waits for the screen to change.
fn wait_until(win: &Win, what: &str, done: impl Fn(&Win) -> bool) {
    let since = Instant::now();
    while !done(win) {
        assert!(since.elapsed() < Duration::from_secs(20), "waited too long for {what}");
        std::thread::sleep(Duration::from_millis(40));
        shoot(&win.w, 1280, 800, Duration::from_millis(100));
    }
}

fn click(w: &AppWindow, x: f32, y: f32) {
    click_with(w, x, y, PointerEventButton::Left);
}

fn click_with(w: &AppWindow, x: f32, y: f32, button: PointerEventButton) {
    let position = LogicalPosition::new(x, y);
    w.window().dispatch_event(WindowEvent::PointerMoved { position });
    w.window().dispatch_event(WindowEvent::PointerPressed { position, button });
    w.window().dispatch_event(WindowEvent::PointerReleased { position, button });
}

fn press(w: &AppWindow, key: impl Into<SharedString>) {
    let text = key.into();
    w.window().dispatch_event(WindowEvent::KeyPressed { text: text.clone() });
    w.window().dispatch_event(WindowEvent::KeyReleased { text });
}

/// A shortcut, Ctrl held.
fn ctrl(w: &AppWindow, key: &str) {
    w.window().dispatch_event(WindowEvent::KeyPressed { text: Key::Control.into() });
    press(w, key);
    w.window().dispatch_event(WindowEvent::KeyReleased { text: Key::Control.into() });
}

fn edit(f: impl FnOnce(&mut Setup)) {
    app::store().update(|s| {
        let mut s = s.clone();
        f(&mut s);
        s
    });
}

fn at(px: &[slint::Rgb8Pixel], width: u32, x: u32, y: u32) -> [u8; 3] {
    let p = px[(y * width + x) as usize];
    [p.r, p.g, p.b]
}

#[test]
fn a_welcome_and_sign_in() {
    let _turn = turn(0);
    let win = open();
    assert_eq!(0, win.w.get_stage(), "the welcome before anything else");
    shot(&win, "1-welcome", 1280, 800);
    // A new install's introduction (the film itself plays through GStreamer): Esc skips it, and so does a click, which
    // goes no further than the film. The welcome's Next under it stays unpressed, or the clicks below would miss; and
    // once the film is over, clicks reach the welcome again.
    win.w.set_intro_on(true);
    press(&win.w, Key::Escape);
    assert!(!win.w.get_intro_on(), "Esc skips the introduction");
    win.w.set_intro_on(true);
    click(&win.w, 873.0, 738.0); // where the welcome's Next is
    assert!(!win.w.get_intro_on(), "a click skips it");
    // Closing the window to the tray hides it, and ends the film with it: none plays on with no window.
    win.w.set_intro_on(true);
    win.hide();
    assert!(!win.w.get_intro_on(), "hiding the window ends the introduction");
    assert!(!*win.ui.shown.borrow());
    win.show();
    assert!(*win.ui.shown.borrow(), "the model knows the window is open");
    click(&win.w, 873.0, 738.0); // Next
    shot(&win, "2-welcome-routes", 1280, 800);
    click(&win.w, 873.0, 736.0); // Next
    shot(&win, "2-welcome-updates", 1280, 800);
    click(&win.w, 600.0, 462.0); // Don't check: the app is a real one here, and would ask GitHub
    shoot(&win.w, 1280, 800, Duration::from_millis(500));
    click(&win.w, 873.0, 736.0); // Next
    shot(&win, "3-welcome-start", 1280, 800);
    assert!(!app::store().updates.state().asked, "an answer counts only once the welcome is done");
    click(&win.w, START.0, START.1); // Get started, with nothing to tick
    wait_until(&win, "sign-in", |w| w.w.get_stage() == 1);
    let updates = app::store().updates.state();
    assert_eq!((true, false), (updates.asked, updates.enabled), "no checking for updates, as chosen");
    let page = SignInPage::get(&win.w);
    assert!(
        [page.get_overline(), page.get_title(), page.get_sub()].iter().any(|t| t.contains("Choose your VPN")),
        "the first run's sign-in"
    );
    assert!(page.get_providers().iter().any(|p| p.name == "NordVPN"));
    shot(&win, "4-sign-in", 1280, 800);
    // Esc in a provider's form, typed in its field: the form's Back takes it and forgets what was typed.
    page.invoke_pick("nord".into());
    shoot(&win.w, 1280, 800, Duration::from_millis(500));
    let field = page.get_form().fields.row_data(0).expect("the form's first field").key;
    page.invoke_field_changed("nord".into(), field, "half a token".into());
    assert!(win.ui.forms.borrow().form.keys().any(|k| k.starts_with("nord:")));
    press(&win.w, Key::Escape);
    wait_until(&win, "the providers again", |w| SignInPage::get(&w.w).get_form().id.is_empty());
    assert!(win.ui.forms.borrow().form.keys().all(|k| !k.starts_with("nord:")));
}

/// Recorded traffic, as the statistics worker writes it: a week of it, each hour, for six apps on three exits.
fn week_of_traffic(s: &Setup) {
    // The stats file, made as the worker makes it: it makes its tables in a file that is there.
    let file = paths::data().unwrap().join("stats.db");
    std::fs::write(&file, "").unwrap();
    stats::read(|w| w.exits());
    let db = rusqlite::Connection::open(&file).expect("the stats file");
    let route = |id: &str| s.routes.iter().find(|r| r.id == id).unwrap();
    for id in ["nl", "us", "it"] {
        let r = route(id);
        db.execute(
            "INSERT OR REPLACE INTO exit VALUES(?,?,?,?,?)",
            rusqlite::params![stats::id_in(&r.id, s), r.code(), r.name(), r.hue, r.source()],
        )
        .unwrap();
    }
    let hour = 3_600_000i64;
    let now = chrono::Utc::now().timestamp_millis();
    let mut hourly: IndexMap<(i64, String), (i64, i64)> = IndexMap::new();
    let mut daily: IndexMap<(i64, String, String), (i64, i64)> = IndexMap::new();
    for h in 0..24 * 7 {
        let at = now - h * hour;
        let quiet = if (1..=6).contains(&((at / hour) % 24)) { 0.1 } else { 1.0 };
        let w = 0.4 + 0.6 * (h as f64 / 4.0).sin().powi(2) * quiet;
        for (app, exit, up, down) in [
            ("firefox", "us", 3e6, 60e6),
            ("spotify", "it", 1e6, 24e6),
            ("chromium", "nl", 2e6, 38e6),
            ("thunderbird", "us", 1e6, 6e6),
            ("discord", "it", 2e6, 9e6),
            ("signal-desktop", "nl", 1e6, 3e6),
        ] {
            let exit = stats::id_in(exit, s);
            let (up, down) = ((up * w) as i64, (down * w) as i64);
            let e = hourly.entry((stats::hour_of(at), exit.clone())).or_default();
            (e.0, e.1) = (e.0 + up, e.1 + down);
            let d = daily.entry((stats::day_of(at), app.to_string(), exit)).or_default();
            (d.0, d.1) = (d.0 + up, d.1 + down);
        }
    }
    for ((h, exit), (up, down)) in hourly {
        db.execute("INSERT INTO hourly VALUES(?,?,?,?)", rusqlite::params![h, exit, up, down]).unwrap();
    }
    for ((d, app, exit), (up, down)) in daily {
        db.execute("INSERT INTO daily VALUES(?,?,?,?,?)", rusqlite::params![d, app, exit, up, down]).unwrap();
    }
}

fn nord_countries() -> Vec<Country> {
    let country = |id: i32, name: &str, code: &str, server_count: i32, cities: &[(i32, &str)]| Country {
        id,
        name: name.into(),
        code: code.into(),
        server_count,
        cities: cities.iter().map(|(id, name)| City { id: *id, name: name.to_string(), key: None }).collect(),
    };
    vec![
        country(81, "Germany", "DE", 322, &[(2, "Frankfurt"), (3, "Berlin"), (4, "Hamburg")]),
        country(74, "France", "FR", 176, &[(5, "Paris"), (6, "Marseille")]),
        country(106, "Italy", "IT", 120, &[(15, "Milan"), (16, "Rome")]),
        country(108, "Japan", "JP", 113, &[(14, "Tokyo")]),
        country(153, "Netherlands", "NL", 214, &[(1, "Amsterdam")]),
        country(208, "Sweden", "SE", 98, &[(8, "Stockholm")]),
        country(209, "Switzerland", "CH", 131, &[(7, "Zurich")]),
        country(227, "United Kingdom", "GB", 440, &[(9, "London"), (10, "Manchester")]),
        country(228, "United States", "US", 1960, &[(11, "New York"), (12, "Los Angeles"), (13, "Chicago")]),
    ]
}

/// A set-up app: provider routes, an imported WireGuard server, and desktop apps on routes and Direct.
#[test]
fn b_screens_of_a_set_up_app() {
    let _turn = turn(1);
    // As the first flow leaves it, also when it ran in an earlier process.
    ui::tour::welcome_seen(true);
    let lab =
        WgPeer::new("Home lab", KEY, vec!["10.8.0.2/32".into()], KEY, "203.0.113.7:51820", vec!["0.0.0.0/0".into()]);
    edit(|s| {
        s.routes = vec![
            Route::new("nl", Location::country("nord", 153, "NL", "Netherlands")),
            Route { hue: 1, ..Route::new("us", Location::country("nord", 228, "US", "United States")) },
            Route { hue: 2, ..Route::new("it", Location::country("nord", 106, "IT", "Italy")) },
            Route { wg: Some(lab), hue: 3, ..Route::new("lab", Location::default()) },
        ];
        s.default_route = "nl".into();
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
        s.version = VERSION;
        // Here Private Browsing is the one of its group with a route: it leads, and keeps it. In Home both have one: the
        // first keeps it, and the notice names the profile.
        s.profiles = vec![
            Profile::with_apps("Work", "nl", &[("firefox-private", "it")]),
            Profile::with_apps("Home", "nl", &[("firefox", "us"), ("firefox-private", "it")]),
        ];
    });
    ui::tour::tour_seen();
    // A week of recorded traffic, so Stats and the Apps table's Today column have something to show.
    edit(|s| s.prefs.stats = true);
    week_of_traffic(&app::store().current());
    // Signed in to NordVPN, with its countries, so the location picker lists them (nothing is fetched: the list is new).
    app::store().account("nord", Some("test"));
    app::store().set_countries("nord", &nord_countries());

    let win = open();
    let w = &win.w;
    assert_eq!(2, w.get_stage());
    wait_until(&win, "the default route", |w| {
        unbraid::window::RoutesPage::get(&w.w).get_default_route().name == "Netherlands"
    });
    shot(&win, "5-routes", 1280, 800);

    w.invoke_page_clicked(1); // Apps
    AppsPage::get(w).invoke_show_apps();
    assert_eq!(2, w.get_sheet(), "the installed apps' disclosure first");
    w.invoke_sheet_agreed();
    wait_until(&win, "the apps", |w| w.ui.apps.borrow().iter().any(|a| a.pkg == "spotify"));
    // Two of a group with routes (Firefox's own and its private window's): the first keeps its route, and the other's
    // is said.
    wait_until(&win, "Private Browsing's route to go", |_| {
        !app::store().current().apps.contains_key("firefox-private")
    });
    let notice = win.ui.notice.borrow().clone().unwrap_or_default();
    assert!(notice.contains("Private Browsing runs as Firefox, so it takes Firefox's route now."), "{notice}");
    assert!(notice.contains("Private Browsing runs as Firefox, so it takes Firefox's route now in Home."), "{notice}");
    win.ui.notice.send_replace(None);
    let profile = |name: &str| app::store().current().profiles.into_iter().find(|p| p.name == name).unwrap().apps;
    assert_eq!(IndexMap::from([("firefox-private".to_string(), "it".to_string())]), profile("Work"));
    assert_eq!(IndexMap::from([("firefox".to_string(), "us".to_string())]), profile("Home"));
    shot(&win, "6-apps", 1280, 800);

    // An app that runs as a script loses the route it could never take, and its panel says it follows the default.
    wait_until(&win, "Tool's route to go", |_| !app::store().current().apps.contains_key("org.example.Tool"));
    AppsPage::get(w).invoke_select("org.example.Tool".into());
    assert!(
        AppsPage::get(w).get_detail().leader_note.contains("Follows the default route")
            || AppsPage::get(w).get_detail().default_only
    );
    // A new entry for Firefox's program, whose label sorts first, doesn't take Firefox's route: it takes the route too.
    let entries = folders().join("home/applications");
    std::fs::write(
        entries.join("alacarte-made-1.desktop"),
        format!(
            "[Desktop Entry]\nType=Application\nName=Browser\nExec={}\n",
            programs().join("firefox/firefox").display()
        ),
    )
    .unwrap();
    win.ui.refresh_apps();
    wait_until(&win, "Browser", |w| w.ui.apps.borrow().iter().any(|a| a.pkg == "alacarte-made-1"));
    assert_eq!(Some("us"), app::store().current().apps.get("firefox").map(String::as_str));
    assert_eq!(IndexMap::from([("firefox-private".to_string(), "it".to_string())]), profile("Work"));
    AppsPage::get(w).invoke_select("alacarte-made-1".into());
    assert!(
        AppsPage::get(w).get_detail().leader_note.contains("Takes Firefox's route"),
        "{:?}",
        AppsPage::get(w).get_detail().leader_note
    );
    // So does one that runs as another app and has no route of its own here.
    AppsPage::get(w).invoke_select("firefox-private".into());
    assert!(AppsPage::get(w).get_detail().leader_note.contains("Takes Firefox's route"));
    shot(&win, "6-apps-runs-as-another", 1280, 800);
    // A right click offers the routes at once.
    AppsPage::get(w).invoke_select("spotify".into());
    shoot(w, 1280, 800, Duration::from_millis(200));
    click_with(w, 598.0, 747.0, PointerEventButton::Right);
    shot(&win, "6-apps-menu", 1280, 800);
    press(w, Key::Escape);
    AppsPage::get(w).invoke_assign("spotify".into(), "us".into());
    assert_eq!(Some("us"), app::store().current().apps.get("spotify").map(String::as_str));
    AppsPage::get(w).invoke_assign("spotify".into(), "it".into());
    assert_eq!(Some("it"), app::store().current().apps.get("spotify").map(String::as_str));
    // A program the launcher doesn't list is added by its file (the chooser is the desktop's own), keyed by its real
    // path.
    let rt = runtime();
    let canonical = std::fs::canonicalize("/bin/true").unwrap().to_string_lossy().into_owned();
    assert_eq!(Some(canonical), rt.block_on(win.ui.add_program("/bin/true".into())));
    assert_eq!(None, rt.block_on(win.ui.add_program(paths::data().unwrap().join("unbraid_ui.properties"))));
    // A script runs as its interpreter, an AppImage from a mount of its own: neither can have a route of its own.
    let script = paths::data().unwrap().join("tool.sh");
    std::fs::write(&script, "#!/bin/sh\necho hi\n").unwrap();
    executable(&script);
    assert_eq!(None, rt.block_on(win.ui.add_program(script)));
    let app_image = paths::data().unwrap().join("App.AppImage");
    std::fs::write(&app_image, [0x7f, 69, 76, 70, 2, 1, 1, 0, 65, 73, 2, 0]).unwrap();
    executable(&app_image);
    assert_eq!(None, rt.block_on(win.ui.add_program(app_image)));
    assert!(win.ui.notice.borrow().as_deref().is_some_and(|n| n.contains("AppImage")));
    // A program an app runs takes that app's route: it can't have one of its own.
    assert_eq!(None, rt.block_on(win.ui.add_program(programs().join("spotify/spotify"))));
    assert!(win.ui.notice.borrow().as_deref().is_some_and(|n| n.contains("part of Spotify")));
    win.ui.notice.send_replace(None); // the refusal's notice, which would show on the next screens

    w.invoke_page_clicked(2); // Stats
    wait_until(&win, "the hub", |w| {
        StatsPage::get(&w.w).get_loaded() && StatsPage::get(&w.w).get_hub().apps.row_count() > 0
    });
    // Its statistics are from before they held websites: it asks, and the answer is kept.
    assert!(!StatsPage::get(w).get_ask_sites().is_empty());
    StatsPage::get(w).invoke_sites_answered(false);
    wait_until(&win, "the question gone", |w| StatsPage::get(&w.w).get_ask_sites().is_empty());
    assert_eq!((true, Some(false)), (app::store().current().prefs.stats, app::store().current().prefs.stats_sites));
    shot(&win, "7-stats", 1280, 800);
    // A tile opens its section, at a reading width; Back returns to the overview.
    StatsPage::get(w).invoke_go("usage".into());
    wait_until(&win, "usage", |w| StatsPage::get(&w.w).get_section() == "usage");
    shot(&win, "7-stats-usage", 1280, 800);
    StatsPage::get(w).invoke_go("".into());
    w.invoke_page_clicked(3); // Settings
    shot(&win, "8-settings", 1280, 800);
    // Settings › Desktop: login, the tray, the window and the theme. Light turns the whole window at once.
    SettingsPage::get(w).invoke_pick("desktop".into());
    shot(&win, "8-settings-desktop", 1280, 800);
    SettingsPage::get(w).invoke_set_theme("Light".into());
    assert_eq!(Theme::Light, *ds::theme().borrow());
    wait_until(&win, "light", |w| Ink::get(&w.w).get_light());
    shot(&win, "8-settings-desktop-light", 1280, 800);
    w.invoke_page_clicked(1);
    shot(&win, "6-apps-light", 1280, 800);
    w.invoke_page_clicked(0);
    shot(&win, "5-routes-light", 1280, 800);
    w.invoke_page_clicked(3);
    SettingsPage::get(w).invoke_set_theme("Dark".into());
    wait_until(&win, "dark", |w| !Ink::get(&w.w).get_light());

    // The window's keys: the pages, search, and the list of every shortcut (Esc closes it).
    ctrl(w, "2");
    assert_eq!(1, w.get_tab());
    ctrl(w, ",");
    assert_eq!(3, w.get_tab());
    ctrl(w, "f");
    assert_eq!(1, w.get_tab());
    wait_until(&win, "the search to take it", |w| !w.w.get_search_wanted());
    ctrl(w, "/");
    assert!(w.get_shortcuts());
    shot(&win, "shortcuts", 1280, 800);
    // Esc: the window's keys leave it, so it goes to the list on top.
    press(w, Key::Escape);
    wait_until(&win, "the shortcuts to close", |w| !w.w.get_shortcuts());
    ctrl(w, "z");
    assert_eq!(1, w.get_tab(), "a key that isn't a shortcut");
    w.invoke_page_clicked(3);
    // A new route (Ctrl+N): the location picker, a dialog over the page; a country's cities open beside the list.
    ctrl(w, "n");
    assert!(w.get_picker(), "the location picker");
    shot(&win, "10-picker", 1280, 800);
    PickerPage::get(w).invoke_toggle_all();
    let germany = PickerPage::get(w).get_rows().iter().find(|r| r.title == "Germany").expect("Germany listed").key;
    PickerPage::get(w).invoke_open_country(germany);
    wait_until(&win, "Germany's cities", |w| PickerPage::get(&w.w).get_country().contains("Germany"));
    shot(&win, "10-picker-country", 1280, 800);
    // Esc in the picker, where its focus stays: it closes the dialog, never the Settings page behind it.
    press(w, Key::Escape);
    wait_until(&win, "the picker to close", |w| !w.w.get_picker());
    assert_eq!(3, w.get_tab());
    // Add provider, from the picker: Esc in a provider's form steps back to the list and forgets what was typed; on
    // the list, Esc closes Add provider.
    ctrl(w, "n");
    assert!(w.get_picker());
    PickerPage::get(w).invoke_add_provider();
    assert_eq!(3, w.get_stage(), "Add provider beside the sidebar");
    let page = SignInPage::get(w);
    shot(&win, "add-provider", 1280, 800);
    assert!(page.get_providers().iter().any(|p| p.id == "mullvad"));
    page.invoke_pick("mullvad".into());
    shoot(w, 1280, 800, Duration::from_millis(500));
    let field = page.get_form().fields.row_data(0).expect("Mullvad's field").key;
    page.invoke_field_changed("mullvad".into(), field, "1234".into());
    assert!(win.ui.forms.borrow().form.keys().any(|k| k.starts_with("mullvad:")));
    press(w, Key::Escape);
    wait_until(&win, "the providers again", |w| SignInPage::get(&w.w).get_form().id.is_empty());
    assert!(win.ui.forms.borrow().form.keys().all(|k| !k.starts_with("mullvad:")));
    press(w, Key::Escape);
    wait_until(&win, "Add provider to close", |w| w.w.get_stage() == 2);
    assert_eq!(3, w.get_tab());

    w.invoke_page_clicked(0);
    // Routes with the apps known: their names, and the default's share.
    wait_until(&win, "the apps' names", |w| {
        unbraid::window::RoutesPage::get(&w.w).get_exceptions().iter().any(|c| c.apps_label.contains("Thunderbird"))
    });
    shot(&win, "5-routes-set-up", 1280, 800);
    // A right click on a route offers what its sheet does.
    click_with(w, 568.0, 399.0, PointerEventButton::Right);
    shot(&win, "9-route-menu", 1280, 800);
    press(w, Key::Escape); // Esc closes the menu
    shoot(w, 1280, 800, Duration::from_millis(500));
    click(w, 568.0, 399.0);
    shot(&win, "9-route-sheet", 1280, 800);
    press(w, Key::Escape);
    shoot(w, 1280, 800, Duration::from_millis(500));
    // Removing a route takes it from the saved profiles that list it too: the menu says which, as the sheet does.
    let us = unbraid::window::RoutesPage::get(w).get_exceptions().iter().find(|c| c.id == "us").expect("the US route");
    assert!(
        us.menu.iter().any(|a| a.text == "Remove route, also from Home"),
        "{:?}",
        us.menu.iter().map(|a| a.text).collect::<Vec<_>>()
    );
}

/// The smallest window: the sidebar folds to a rail of icons whose names show on hover; the pages keep their layout.
#[test]
fn c_smallest_window() {
    let _turn = turn(2);
    let win = open();
    win.set_tab(window::ROUTES);
    win.refresh();
    // Once the apps are read (the window reads them when it shows), so the shot doesn't depend on when they come.
    wait_until(&win, "the apps' names", |w| {
        unbraid::window::RoutesPage::get(&w.w).get_exceptions().iter().any(|c| c.apps_label.contains("Thunderbird"))
    });
    let px = shot(&win, "11-smallest-window", 880, 600);
    // The rail: 72 px of the sidebar's ground, then its edge.
    let bar = if Ink::get(&win.w).get_light() { [0xed, 0xe8, 0xe2] } else { [0x13, 0x17, 0x1a] };
    assert_eq!(bar, at(&px, 880, 60, 590), "the folded sidebar");
    assert_ne!(bar, at(&px, 880, 200, 590), "no wide sidebar");
}

/// The tray's profile switch (the set-up app's profiles): one that waits on the window opens it, an empty profile to be
/// given a default route and a provider's limit, whose question only the window shows. One that completes doesn't.
#[test]
fn d_tray_profile_switch() {
    let _turn = turn(3);
    let win = open();
    let ui = &win.ui;
    edit(|s| {
        s.profiles.extend([Profile::new("Travel", ""), Profile::new("Solo", "nl")]);
        s.opts.insert("nord".into(), IndexMap::from([(LIMIT_OPT.to_string(), "1".to_string())]));
    });
    assert!(ui.use_profile_outside("Travel"));
    assert_eq!(Some("Travel"), ui.viewing.borrow().as_deref());
    ui.view(None);
    ui.use_profile("Solo", None); // NordVPN: the Netherlands only, within 1
    assert_eq!(Some("Solo"), app::store().current().profile.as_deref());
    assert!(ui.use_profile_outside("Home"));
    assert!(ui.limit_ask.borrow().is_some()); // and the United States: over 1
    ui.limit_ask.send_replace(None);
    edit(|s| {
        s.opts.insert("nord".into(), IndexMap::from([(LIMIT_OPT.to_string(), "10".to_string())]));
    });
    assert!(!ui.use_profile_outside("Home"));
    assert!(ui.limit_ask.borrow().is_none());
    assert_eq!(Some("Home"), app::store().current().profile.as_deref());
    // From the tray's menu: a switch that waits on the window shows it, on Routes.
    win.set_tab(window::SETTINGS);
    window::tray_action(tray::Action::Profile("Travel".into()));
    wait_until(&win, "Routes, for Travel", |w| {
        w.w.get_tab() == 0 && w.ui.viewing.borrow().as_deref() == Some("Travel")
    });
    win.ui.view(None);
    // The tour from Settings › About: each stop on its page, its spot on what it is about.
    SettingsPage::get(&win.w).invoke_tour();
    assert!(win.w.get_touring());
    let px = shot(&win, "tour-power", 1280, 800);
    let scrim = at(&px, 1280, 600, 700);
    assert_ne!(scrim, at(&px, 1280, 1177, 187), "the power button, not dimmed");
    unbraid::window::TourPage::get(&win.w).invoke_next();
    unbraid::window::TourPage::get(&win.w).invoke_next();
    unbraid::window::TourPage::get(&win.w).invoke_next();
    unbraid::window::TourPage::get(&win.w).invoke_next();
    assert_eq!(1, win.w.get_tab(), "Websites is on Apps");
    shot(&win, "tour-websites", 1280, 800);
    unbraid::window::TourPage::get(&win.w).invoke_next();
    unbraid::window::TourPage::get(&win.w).invoke_next();
    assert_eq!(3, win.w.get_tab(), "Connections is in Settings");
    shot(&win, "tour-connections", 1280, 800);
    unbraid::window::TourPage::get(&win.w).invoke_close();
    assert!(!win.w.get_touring());
    assert_eq!(0, win.w.get_tab(), "the tour ends on Routes");
    // Routes clicked again goes back to its top.
    let top = win.w.get_routes_top();
    win.w.invoke_page_clicked(0);
    assert_eq!(top + 1, win.w.get_routes_top());
    // Settings' Turn on for statistics asks first, in the Stats page's sheet; Not now changes nothing.
    edit(|s| s.prefs.stats = false);
    win.w.invoke_page_clicked(3);
    SettingsPage::get(&win.w).invoke_stats_consent();
    assert!(win.w.get_stats_consent());
    shot(&win, "stats-consent", 1280, 800);
    win.w.invoke_stats_consent_answered(false);
    assert!(!win.w.get_stats_consent());
    assert!(!app::store().current().prefs.stats);
    SettingsPage::get(&win.w).invoke_stats_consent();
    win.w.invoke_stats_consent_answered(true);
    assert!(app::store().current().prefs.stats);
}

/// The websites, beside the apps: one added by its address, a list read, blocked and undone, one on a route that is gone.
#[test]
fn e_websites_beside_the_apps() {
    let _turn = turn(4);
    let win = open();
    let w = &win.w;
    let page = WebsitesPage::get(w);
    let on = |name: &str| app::store().current().sites.get(name).cloned();
    edit(|s| {
        s.sites = [
            ("bank.example", DIRECT),
            ("ads.example", BLOCK),
            ("xn--bcher-kva.example", "us"),
            ("nas.local", "it"),
            ("video.example", "it"),
        ]
        .map(|(n, r)| (n.to_string(), r.to_string()))
        .into_iter()
        .collect();
    });
    w.invoke_page_clicked(1);
    AppsPage::get(w).invoke_show_list(true);
    page.invoke_select("nas.local".into());
    assert_eq!(5, page.get_rows().row_count());
    assert_eq!("5 websites · 1 not applied", page.get_counts().as_str());
    assert!(page.get_detail().why.starts_with("Not applied now: your network answers this name"));
    shot(&win, "12-websites", 1280, 800);
    // Ctrl+F: the websites' own search, which finds a name as people read it; Down goes on into the list.
    ctrl(w, "f");
    shoot(w, 1280, 800, Duration::from_millis(500));
    for c in "büch".chars() {
        press(w, c);
    }
    assert_eq!(1, page.get_rows().row_count());
    press(w, Key::DownArrow);
    assert_eq!("xn--bcher-kva.example", page.get_selected().as_str());
    page.invoke_search("".into());

    // Add: a pasted link is read as its website; what can't be one says why, and Enter does nothing then.
    page.invoke_open("add".into());
    shoot(w, 1280, 800, Duration::from_millis(500));
    for c in "co.uk".chars() {
        press(w, c);
    }
    assert!(page.get_add().bad && !page.get_add().ready, "{}", page.get_add().hint);
    press(w, Key::Return);
    assert_eq!("add", page.get_dialog().as_str());
    for _ in 0..5 {
        press(w, Key::Backspace);
    }
    for c in "https://www.shop.example/sale".chars() {
        press(w, c);
    }
    assert_eq!("Covers shop.example and every name under it", page.get_add().hint.as_str());
    page.invoke_pick("direct".into());
    shot(&win, "12-websites-add", 1280, 800);
    shot(&win, "12-websites-add-smallest", 880, 600);
    press(w, Key::Return);
    assert_eq!("", page.get_dialog().as_str());
    assert_eq!(Some(DIRECT.to_string()), on("shop.example"));
    assert_eq!("shop.example", page.get_selected().as_str(), "it shows what was added");
    page.invoke_open("add".into());
    shoot(w, 1280, 800, Duration::from_millis(500));
    press(w, Key::Escape);
    assert_eq!("", page.get_dialog().as_str(), "Esc closes it");
    // The window's keys have the focus back.
    ctrl(w, "1");
    assert_eq!(0, w.get_tab());
    ctrl(w, "2");
    page.invoke_assign("shop.example".into(), "us".into());
    assert_eq!(Some("us".to_string()), on("shop.example"));
    page.invoke_remove("shop.example".into());
    assert_eq!(None, on("shop.example"));

    // Import: what the list adds, and what it skips and why; blocked at once, undone at once.
    page.invoke_open("import".into());
    shoot(w, 1280, 800, Duration::from_millis(500));
    let list = "# ads\n0.0.0.0 track.example www.track.example\npixel.example\nbank.example\n||x.example^\n1.2.3.4\nco.uk\nlocalhost";
    page.invoke_listed(list.into());
    assert!(!page.get_import().ready, "not before it is read");
    wait_until(&win, "the list", |w| WebsitesPage::get(&w.w).get_import().ready);
    assert_eq!("2 websites will be blocked · 1 already listed · 4 skipped", page.get_import().counts.as_str());
    assert_eq!(("Block 2 websites", 3), (page.get_import().confirm.as_str(), page.get_import().skipped.row_count()));
    shot(&win, "12-websites-import", 1280, 800);
    shot(&win, "12-websites-import-smallest", 880, 600);
    page.invoke_block_listed();
    assert_eq!(("", "2 websites blocked"), (page.get_dialog().as_str(), page.get_undo().as_str()));
    assert_eq!(Some(BLOCK.to_string()), on("track.example"));
    shot(&win, "12-websites-undo", 1280, 800);
    page.invoke_undo_import();
    assert_eq!((None, None), (on("track.example"), on("pixel.example")));
    assert_eq!(Some(DIRECT.to_string()), on("bank.example"));
    wait_until(&win, "Undo to go", |w| WebsitesPage::get(&w.w).get_undo().is_empty());

    // A website whose route is gone is blocked: its row, the panel and Routes say so, and Routes removes it.
    edit(|s| {
        s.sites.insert("video.example".into(), "gone".into());
    });
    page.invoke_select("video.example".into());
    assert!(page.get_rows().iter().any(|r| r.name == "video.example" && r.bad));
    shot(&win, "12-websites-missing", 1280, 800);
    SettingsPage::get(w).invoke_set_theme("Light".into());
    wait_until(&win, "light", |w| Ink::get(&w.w).get_light());
    shot(&win, "12-websites-light", 1280, 800);
    shot(&win, "12-websites-smallest-light", 880, 600);
    w.invoke_page_clicked(0);
    shot(&win, "12-routes-websites-light", 1280, 800);
    SettingsPage::get(w).invoke_set_theme("Dark".into());
    wait_until(&win, "dark", |w| !Ink::get(&w.w).get_light());
    let routes = unbraid::window::RoutesPage::get(w);
    shot(&win, "12-routes-websites", 1280, 800);
    assert!(routes.get_missing_sites().starts_with("1 website is on a route that no longer exists"));
    routes.invoke_remove_missing_sites();
    assert_eq!(None, on("video.example"));
    wait_until(&win, "the notice to go", |w| unbraid::window::RoutesPage::get(&w.w).get_missing_sites().is_empty());
    // Routes' way to the apps shows the apps, not the websites left there.
    routes.invoke_assign_in_apps();
    assert!(w.get_tab() == 1 && !AppsPage::get(w).get_websites());
}

/// As many websites as a profile holds can be pasted, blocked, searched and scrolled. How long each took is printed
/// (`--nocapture`).
#[test]
fn f_five_thousand_websites() {
    let _turn = turn(5);
    let win = open();
    let w = &win.w;
    let page = WebsitesPage::get(w);
    edit(|s| s.sites.clear());
    w.invoke_page_clicked(1);
    AppsPage::get(w).invoke_show_list(true);
    let timed = |what: &str, f: &mut dyn FnMut()| {
        let since = Instant::now();
        f();
        println!("5,000 websites, {what}: {:?}", since.elapsed());
    };
    // As long as such a list gets: hosts lines with comments, just under the cap.
    let mut list: String =
        (0..5000).map(|n| format!("0.0.0.0 site-{n:04}.tracker.example # {}\n", "x".repeat(58))).collect();
    list.truncate(unbraid::site_import::CAP);
    page.invoke_open("import".into());
    shoot(w, 1280, 800, Duration::from_millis(500));
    timed("pasted", &mut || {
        page.invoke_listed(list.as_str().into());
        shoot(w, 1280, 800, Duration::from_millis(50));
    });
    wait_until(&win, "the list", |w| WebsitesPage::get(&w.w).get_import().ready);
    // Too long to edit there: counted instead, and Clear starts over.
    assert_eq!(("", "5,000 lines, too many to edit here"), (page.get_text().as_str(), page.get_import().long.as_str()));
    shot(&win, "13-websites-import-many", 1280, 800);
    timed("blocked", &mut || page.invoke_block_listed());
    assert_eq!(5000, app::store().current().sites.len());
    timed("first drawn", &mut || drop(shoot(w, 1280, 800, Duration::from_millis(50))));
    shot(&win, "13-websites-many", 1280, 800);
    timed("shown again", &mut || win.refresh());
    timed("searched", &mut || {
        page.invoke_search("site-49".into());
        shoot(w, 1280, 800, Duration::from_millis(50));
    });
    assert_eq!(100, page.get_rows().row_count());
    page.invoke_search("".into());
    timed("walked", &mut || {
        page.invoke_step(1);
        shoot(w, 1280, 800, Duration::from_millis(50));
    });
    for _ in 0..10 {
        timed("scrolled", &mut || {
            let position = LogicalPosition::new(600.0, 500.0);
            w.window().dispatch_event(WindowEvent::PointerScrolled { position, delta_x: 0.0, delta_y: -2000.0 });
            shoot(w, 1280, 800, Duration::from_millis(20));
        });
    }
    shot(&win, "13-websites-many-scrolled", 1280, 800);
    edit(|s| s.sites.clear());
}

/// A proxy on this computer, here this test's own: Settings says which program runs it before it is saved, and has a page
/// for it. While its program isn't named the picker won't have it as the default, and says why; its route leads back to
/// its page.
#[test]
fn g_a_proxy_on_this_computer() {
    let _turn = turn(6);
    let win = open();
    let w = &win.w;
    let (page, prompt, picker) = (SettingsPage::get(w), ImporterPage::get(w), PickerPage::get(w));
    let routes = unbraid::window::RoutesPage::get(w);
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port().to_string();
    let typed = |port: &str| {
        let none = SharedString::default;
        prompt.invoke_edited("Tunnel".into(), none(), none(), port.into(), none(), none());
    };
    let saved = || app::store().current().servers.into_iter().find(|v| v.socks5.is_some());
    let proxy = || saved().unwrap().socks5.unwrap();

    w.invoke_page_clicked(3);
    page.invoke_import_socks5("".into());
    wait_until(&win, "the prompt", |_| prompt.get_prompt().kind == "socks5");
    shot(&win, "15-proxy-prompt", 1280, 800);
    typed(&port);
    prompt.invoke_import();
    wait_until(&win, "what runs it", |_| prompt.get_prompt().warning.contains("unbraid will keep it on Direct"));
    assert!(saved().is_none(), "said before it is saved");
    prompt.invoke_import();
    wait_until(&win, "the proxy", |_| saved().is_some() && prompt.get_prompt().kind.is_empty());
    let (id, program): (SharedString, _) = (saved().unwrap().id.into(), proxy().program.expect("its program"));
    assert_eq!(Some(DIRECT), app::store().current().apps.get(&program).map(String::as_str));
    let its_page = |w: &Win| SettingsPage::get(&w.w).get_title() == "Tunnel";
    // Its program goes nowhere else, whatever is chosen for it.
    let before = app::store().current().routes;
    win.open_picker(&format!("app:{program}"));
    let refused = |win: &Win| {
        wait_until(win, "why not", |_| picker.get_rows().iter().any(|r| r.title.contains("so it stays on Direct")));
        assert!(w.get_picker() && app::store().current().routes == before);
    };
    picker.invoke_toggle_all();
    let germany = picker.get_rows().iter().find(|r| r.title == "Germany").expect("Germany listed").key;
    picker.invoke_choose(germany);
    refused(&win);
    shot(&win, "15-proxy-program", 1280, 800);
    let lab = app::store().current().servers.iter().find(|v| v.wg.is_some()).unwrap().id.clone();
    picker.invoke_tab(true);
    picker.invoke_use_server(lab.into());
    refused(&win);
    win.close_picker();
    w.invoke_page_clicked(3);
    page.invoke_open(format!("proxy:{id}").into());
    wait_until(&win, "its page", its_page);
    shot(&win, "15-proxy", 1280, 800);
    page.invoke_set_proxy_udp(id.clone(), true);
    assert!(proxy().allow_udp);
    page.invoke_forget_proxy_program(id.clone());
    assert_eq!((None, false), (proxy().program, proxy().allow_udp));

    let default = app::store().current().default_route;
    win.open_picker("default");
    picker.invoke_tab(true);
    picker.invoke_use_server(id.clone());
    assert!(w.get_picker() && app::store().current().default_route == default);
    wait_until(&win, "why not", |_| picker.get_rows().iter().any(|r| r.title.contains("Name the program")));
    shot(&win, "15-proxy-refused", 1280, 800);
    win.open_picker("");
    picker.invoke_use_server(id.clone());
    let route = app::store().current().routes.last().unwrap().id.clone();
    w.invoke_page_clicked(0);
    wait_until(&win, "its route", |_| routes.get_exceptions().iter().any(|c| c.id == route.as_str()));
    shot(&win, "15-proxy-route", 1280, 800);
    routes.invoke_proxy_settings(route.clone().into());
    assert_eq!(3, w.get_tab());
    wait_until(&win, "its page", its_page);

    // Changed in the same prompt, filled in: its program is seen again, and then it can be the default.
    page.invoke_import_socks5(id.clone());
    wait_until(&win, "the prompt again", |_| prompt.get_prompt().link == port.as_str());
    typed(&port);
    prompt.invoke_import();
    prompt.invoke_import();
    assert_eq!(Some(program), proxy().program);
    win.open_picker("default");
    picker.invoke_use_server(id.clone());
    assert_eq!(route, app::store().current().default_route);
    win.ui.notice.send_replace(None);
    page.invoke_forget_proxy_program(id);
    assert!(proxy().program.is_some());
    assert!(win.ui.notice.borrow().as_ref().is_some_and(|n| n.contains("has to stay on Direct")));
    win.ui.notice.send_replace(None);
    win.ui.set_default(&default);
}

/// A backup from Settings and back: the dialog asks a passphrase twice, a file its own, and Restore waits for the review.
/// In the smallest window its button is still in reach.
#[test]
fn h_backup_and_restore() {
    let _turn = turn(7);
    let win = open();
    let w = &win.w;
    let (page, dialog) = (SettingsPage::get(w), BackupPage::get(w));
    w.invoke_page_clicked(3);
    page.invoke_pick("backup".into());
    wait_until(&win, "the page", |_| page.get_title() == "Backup and restore");
    shot(&win, "16-backup-page", 1280, 800);
    click(w, 900.0, 140.0);
    wait_until(&win, "the dialog", |_| dialog.get_open() && dialog.get_fields() == 2);
    // The focus is in the dialog: typed, it lands in the first field.
    dialog.invoke_typed("12345678".into(), "1234567".into());
    wait_until(&win, "what is wrong", |_| dialog.get_under().iter().any(|l| l.text.contains("different") && l.bad));
    assert!(!dialog.get_ready());
    shot(&win, "16-backup", 1280, 800);
    shot(&win, "16-backup-smallest", 880, 600);
    SettingsPage::get(w).invoke_set_theme("Light".into());
    shot(&win, "16-backup-light", 1280, 800);
    SettingsPage::get(w).invoke_set_theme("Dark".into());
    // Typed for real: the fields take text only while it counts, so none shows a passphrase the backup isn't locked with.
    let pass = "correct horse battery staple";
    let field = |y| {
        click(w, 640.0, y);
        pass.chars().for_each(|c| press(w, c));
    };
    dialog.invoke_typed("".into(), "".into());
    shoot(w, 1280, 800, Duration::from_millis(300));
    field(464.0);
    shoot(w, 1280, 800, Duration::from_millis(300));
    field(520.0);
    assert!(dialog.get_ready() && dialog.get_editable());
    dialog.set_editable(false);
    press(w, 'x');
    dialog.set_editable(true);
    press(w, Key::End);
    press(w, 'x');
    press(w, Key::Backspace);
    assert!(dialog.get_ready(), "the field took text while it was off");
    press(w, Key::Escape);
    wait_until(&win, "it closed", |_| !dialog.get_open());

    let before = app::store().current();
    let file = folders().join("a.unbraid");
    backup::write(&file, &backup::make(&before, false, pass).unwrap()).unwrap();
    edit(|s| {
        s.sites.insert("later.example".into(), BLOCK.into());
    });
    runtime().block_on(win.ui.open_backup(file));
    wait_until(&win, "its passphrase", |_| dialog.get_open() && dialog.get_fields() == 1);
    shot(&win, "17-restore-open", 1280, 800);
    dialog.invoke_typed(pass.into(), "".into());
    dialog.invoke_confirmed();
    assert!(!dialog.get_editable(), "from the click on");
    wait_until(&win, "the review", |_| dialog.get_confirm() == "Restore" && dialog.get_ready());
    assert!(app::store().current().sites.contains_key("later.example"), "nothing changed yet");
    // The dialog is as tall as what it holds: its padding shows under the button, whose fill is the accent.
    let pixels = shot(&win, "17-restore", 1280, 800);
    let column: Vec<_> = pixels.iter().skip(840).step_by(1280).collect();
    let button = column.iter().rposition(|p| p.r > 200 && p.b < 150).expect("the button");
    let under = column[button + 3..].iter().take_while(|p| **p == column[button + 3]).count();
    assert!((15..30).contains(&under), "{under} px under the button");
    shot(&win, "17-restore-smallest", 880, 600);
    dialog.invoke_set("keep".into(), false);
    wait_until(&win, "another review", |_| dialog.get_ready() && !dialog.get_choices().iter().any(|c| c.on));
    dialog.invoke_confirmed();
    wait_until(&win, "it is done", |_| dialog.get_title() == "Done");
    shot(&win, "17-restore-done", 1280, 800);
    let now = app::store().current();
    assert!(!now.sites.contains_key("later.example"));
    assert_eq!(before.profiles.len(), now.profiles.len());
    // The server saved without its key: its row says so, and its sheet leads to its config.
    let lab = now.servers.iter().find(|v| v.wg.is_some()).unwrap();
    assert!(lab.keyless);
    dialog.invoke_close();
    page.invoke_pick("providers".into());
    page.set_dialog(format!("config:{}", lab.id).into());
    wait_until(&win, "its sheet", |_| {
        page.get_dialogs().iter().any(|d| d.key == format!("config:{}", lab.id).as_str())
    });
    shot(&win, "18-server-config", 1280, 800);
    page.set_dialog("".into());
    app::store().update(|_| before.clone());
}

/// Settings that can't be opened: their page stands in front of everything until they open, or are reset.
#[test]
fn i_settings_that_cant_be_opened() {
    let _turn = turn(8);
    let win = open();
    let page = RecoveryPage::get(&win.w);
    let store = app::store();
    let shown = |t: Trouble| {
        store.unreadable.send_replace(Some(t));
        win.refresh();
        assert_eq!(-1, win.w.get_stage());
    };
    shown(Trouble::Newer);
    assert!(page.get_newer() && page.get_why().contains("newer unbraid"));
    shot(&win, "recovery-newer", 1280, 800);
    shown(Trouble::Key);
    SettingsPage::get(&win.w).invoke_set_theme("Light".into());
    shot(&win, "recovery-key-light", 1280, 800);
    SettingsPage::get(&win.w).invoke_set_theme("Dark".into());
    // The files are fine: trying again opens the app on them.
    page.invoke_try_again();
    assert!(page.get_busy());
    wait_until(&win, "the pages", |w| w.w.get_stage() == 2);

    let setup = paths::data().unwrap().join("setup.bin");
    let copy = setup.with_extension("bin.v1");
    std::fs::write(&setup, "garbage, and long enough").unwrap();
    std::fs::write(&copy, "from before the update").unwrap();
    shown(Trouble::File("setup.bin"));
    assert!(page.get_why().contains("setup.bin.v1"));
    page.invoke_try_again();
    wait_until(&win, "what failed", |_| page.get_failed() == ui::recovery::STILL);
    assert!(!page.get_busy() && win.w.get_stage() == -1);
    shot(&win, "recovery-damaged", 1280, 800);
    shot(&win, "recovery-smallest", 880, 600);
    // Start fresh asks first; Esc is no.
    page.set_asking(true);
    shot(&win, "recovery-start-fresh", 1280, 800);
    press(&win.w, Key::Escape);
    assert!(!page.get_asking() && setup.exists());
    page.invoke_start_fresh();
    wait_until(&win, "sign-in", |w| w.w.get_stage() == 1);
    assert!(!setup.exists() && !copy.exists() && store.current_accounts().is_empty());
}
