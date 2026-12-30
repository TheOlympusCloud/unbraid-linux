//! Renders Settings headless beside the sidebar, as the window shows it, with the data of the approved screenshots:
//! Providers & servers and Desktop in both themes and at the smallest window; then a provider's page, Local & home
//! access with its Advanced settings open, Tailscale's devices, one's sheet and sending files, About, Legal, the licences, a sheet, a
//! prompt and an import prompt. Shots go to `target/screenshots/settings-*.png`.

mod common;

use std::cell::{Cell, RefCell};
use std::collections::HashSet;
use std::rc::Rc;
use std::time::Duration;

use common::{headless, render, shoot, shots_dir};
use indexmap::IndexMap;
use slint::platform::{PointerEventButton, WindowEvent};
use slint::{ComponentHandle, Global, LogicalPosition, ModelRc, Rgb8Pixel, SharedString, VecModel};
use unbraid::desktop_settings::Theme;
use unbraid::model::{
    DnsRule, Location, OwnServer, Route, Setup, Socks5Profile, TailnetDns, TsDnsRoute, TsDnsServer, WIFI, WgPeer,
};
use unbraid::nb_sign_in::State as NbState;
use unbraid::nb_status::{NbExitNode, NbStatus};
use unbraid::networks::{Net, Status};
use unbraid::providers::{self, Opt};
use unbraid::taildrop::Sending;
use unbraid::ts_devices::{TsDevice, TsDirectory, TsOwner};
use unbraid::ts_login::SignIn;
use unbraid::ts_ping::{Ping, Reply};
use unbraid::ui::importer::{self as ilogic, Draft, Notice};
use unbraid::ui::settings::{self as logic, Act, End, Glyph};
use unbraid::ui::status::Tone;
use unbraid::updates::UpdateState;
use unbraid::vpn::{TsNode, VpnState};

slint::slint! {
    import { Sidebar, ProfileChip } from "../ui/shell.slint";
    import { SettingsScreen, SettingsPage, SettingsDialogs } from "../ui/settings.slint";
    import { ImportDialogs, ImporterPage } from "../ui/importer.slint";
    import { Ink } from "../ui/theme.slint";
    export { SettingsPage, ImporterPage, Ink }
    export { SettingsAct, SettingsEnd, SettingsGlyph, SettingsTone, SettingsRow, SettingsGroup, SettingsSubject, SettingsLicence, SettingsInput, SettingsTyped, SettingsDialog, SettingsAddress, SettingsDevice } from "../ui/settings.slint";
    export { ImportPrompt } from "../ui/importer.slint";

    // The window as it will be: the sidebar, then Settings; its dialogs and the import prompts over both.
    export component Shot inherits Window {
        in property <string> version;
        in property <bool> wide: true;
        background: Ink.ground;
        HorizontalLayout {
            Sidebar {
                wide: root.wide;
                current: 3;
                version: root.version;
                profiles: [{ name: "Work" }, { name: "Home" }];
            }
            SettingsScreen { }
        }
        SettingsDialogs { }
        ImportDialogs { }
    }
}

const KEY: &str = "5p4RkybdRU5uaDi90eu4KZPTFif0lKCg4Qp6t1c4F30=";

fn text(s: &str) -> SharedString {
    s.into()
}

fn list<T: Clone + 'static>(v: Vec<T>) -> ModelRc<T> {
    ModelRc::new(VecModel::from(v))
}

/// The page's enums as the window's: the same variants by name.
macro_rules! same {
    ($f:ident: $from:ident => $to:ident [$($v:ident),* $(,)?]) => {
        fn $f(x: $from) -> $to {
            match x {
                $($from::$v => $to::$v),*
            }
        }
    };
}
same!(act: Act => SettingsAct [None, Open, Pick, Url, Dialog, Advanced, Tailscale, TsLogin, Suffix, Lan, DirectPing, HomeConfig, RemoveHome, ChooseDefault, Opt, Filter, FilterRoutes, FilterDirect, Outside, Through, Stats, StatsSites, Login, Connect, Minimised, CloseToTray, RememberWindow, Theme, Tour, AddProvider, ImportFile, Shadowsocks, Fortinet, Socks5, ProxyUdp, ProxyForget, SaveFilter, SignOutTailscale, TsServer, TsKey, SendFiles, CancelSend, EndLetOut, Receive, Incoming, Copy, Device, Subnets, PauseWifi, TrustWifi, DistrustWifi, DeleteStats, Limit, Port, SignOut, ProtonSignIn, ProtonSignOut, RenameServer, RemoveServer, SaveNames, RemoveNames, TailnetRules, Updates, Report, Refill, BackUp, Restore, Netbird, NbLogin, NbOpen, NbCancel, NbSuffix, NbServer, NbKey, NbHost, SignOutNetbird, NetbirdRules]);
same!(end: End => SettingsEnd [None, Chevron, Dot, Toggle, Radio, External, Delete, Mark, Keys, Remove, Expand]);
same!(glyph: Glyph => SettingsGlyph [None, VpnKey, Hub, Home, Tunnel, Shield, Layers, Stats, Bolt, Info, File, Phone, Dns, Lan, Router, Power, Routes, Sliders, Wifi, Lock]);
same!(tone: Tone => SettingsTone [Good, Warn, Bad, Idle]);

fn row(r: &logic::Row) -> SettingsRow {
    SettingsRow {
        act: act(r.act),
        arg: text(&r.arg),
        title: text(&r.title),
        sub: text(&r.sub),
        icon: glyph(r.icon),
        end: end(r.end),
        checked: r.checked,
        cta: r.cta,
        danger: r.danger,
        tone: tone(r.tone),
        value: text(&r.value),
        via: r.via,
        hue: r.hue,
        wordmark: r.wordmark,
    }
}

fn group(g: &logic::Group) -> SettingsGroup {
    SettingsGroup {
        label: text(&g.label),
        rows: list(g.rows.iter().map(row).collect()),
        advanced: g.advanced,
        open_sub: text(&g.open_sub),
        button: text(&g.button),
        error: text(&g.error),
        caption: text(&g.caption),
        code: text(&g.code),
    }
}

fn dialog(d: &logic::Dialog) -> SettingsDialog {
    SettingsDialog {
        key: text(&d.key),
        sheet: d.sheet,
        title: text(&d.title),
        text: text(&d.text),
        inputs: list(
            d.inputs
                .iter()
                .map(|i| SettingsInput {
                    label: text(&i.label),
                    placeholder: text(&i.placeholder),
                    value: text(&i.value),
                    secret: i.secret,
                    hint: text(&i.hint),
                })
                .collect(),
        ),
        hint: text(&d.hint),
        error: text(&d.error),
        rows: list(d.rows.iter().map(row).collect()),
        confirm: row(&d.confirm),
        other: row(&d.other),
        stays: d.stays,
    }
}

fn device(d: &logic::DeviceSheet) -> SettingsDevice {
    SettingsDevice {
        id: text(&d.id),
        name: text(&d.name),
        about: text(&d.about),
        addresses: list(d.addresses.iter().map(|(l, v)| SettingsAddress { label: text(l), value: text(v) }).collect()),
        send: text(&d.send),
        sends: d.sends,
        cancels: d.cancels,
        sending: text(&d.sending),
        ping: text(&d.ping),
        pings: d.pings,
        stops: d.stops,
        replies: list(d.replies.iter().map(|r| text(r)).collect()),
        note: text(&d.note),
    }
}

/// Settings' view on its Page global, as the window will set it; its checks are the page's own.
fn show(shot: &Shot, v: &logic::SettingsView) {
    let p = SettingsPage::get(shot);
    p.set_version(text(&v.version));
    p.set_subjects(list(
        v.subjects
            .iter()
            .map(|s| SettingsSubject {
                key: text(&s.key),
                title: text(&s.title),
                icon: glyph(s.icon),
                group: text(&s.group),
            })
            .collect(),
    ));
    p.set_subject(text(&v.subject));
    p.set_page(text(&v.page));
    p.set_over(text(&v.over));
    p.set_title(text(&v.title));
    p.set_back(v.back);
    p.set_provider(text(&v.provider));
    p.set_notice(text(&v.notice));
    p.set_groups(list(v.groups.iter().map(group).collect()));
    p.set_licences(list(
        v.licences.iter().map(|l| SettingsLicence { title: text(&l.title), text: text(&l.text) }).collect(),
    ));
    p.set_dialogs(list(v.dialogs.iter().map(dialog).collect()));
    p.set_device(v.device.as_ref().map(device).unwrap_or_default());
    p.on_valid(|key, typed| logic::valid(&key, &typed));
    p.on_clean(|key, typed| logic::clean(&key, &typed).into());
}

/// What Settings is shown with: the approved screenshots' set-up app, and how the computer is set.
struct World {
    setup: Setup,
    accounts: IndexMap<String, String>,
    stack: Vec<String>,
    vpn: VpnState,
    opts: Vec<Opt>,
    login: (bool, bool, bool),
    theme: Theme,
    sending: Option<Sending>,
    query: String,
    device_open: Option<TsDevice>,
    ping: Option<Ping>,
    ts_node: Option<SignIn>,
    incoming: bool,
    network: Status,
    paused_on: Option<String>,
    copied: Option<bool>,
    nb_sign_in: Option<NbState>,
}

impl World {
    /// NordVPN with three routes, and a WireGuard server of the user's own on one more.
    fn new() -> World {
        let lab = WgPeer::new(
            "Home lab",
            KEY,
            vec!["10.8.0.2/32".into()],
            KEY,
            "203.0.113.7:51820",
            vec!["0.0.0.0/0".into()],
        );
        let setup = Setup {
            routes: vec![
                Route::new("nl", Location::country("nord", 153, "NL", "Netherlands")),
                Route { hue: 1, ..Route::new("us", Location::country("nord", 228, "US", "United States")) },
                Route { hue: 2, ..Route::new("it", Location::country("nord", 106, "IT", "Italy")) },
                Route {
                    wg: Some(lab.clone()),
                    own: Some("s1".into()),
                    hue: 3,
                    ..Route::new("lab", Location::default())
                },
            ],
            default_route: "nl".into(),
            apps: [("firefox", "us"), ("spotify", "it"), ("thunderbird", "us"), ("discord", "it")]
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect(),
            servers: vec![OwnServer {
                id: "s1".into(),
                wg: Some(lab),
                ovpn: None,
                ss: None,
                forti: None,
                socks5: None,
                keyless: false,
            }],
            ..Setup::default()
        };
        // As a computer without an autostart entry has it: off, its two choices showing what turning it on keeps.
        World {
            setup,
            accounts: [("nord".to_string(), "{}".to_string())].into_iter().collect(),
            stack: vec![],
            vpn: VpnState::default(),
            opts: vec![],
            login: (false, true, true),
            theme: Theme::System,
            sending: None,
            query: String::new(),
            device_open: None,
            ping: None,
            ts_node: None,
            incoming: false,
            network: Status::default(),
            paused_on: None,
            copied: None,
            nb_sign_in: None,
        }
    }

    fn at(mut self, stack: &[&str]) -> World {
        self.stack = stack.iter().map(|s| s.to_string()).collect();
        if let Some(id) = stack.last().and_then(|p| p.strip_prefix("provider:")) {
            self.opts = logic::provider_opts(providers::get(id).unwrap(), "{}");
        }
        self
    }

    fn view(&self) -> logic::SettingsView {
        let fresh: HashSet<String> = self.accounts.keys().cloned().collect();
        let (dates, setting_up, tags) = (IndexMap::new(), HashSet::new(), IndexMap::new());
        logic::view(&logic::Inputs {
            setup: &self.setup,
            vpn: &self.vpn,
            accounts: &self.accounts,
            stack: &self.stack,
            notice: None,
            fresh: &fresh,
            list_dates: &dates,
            setting_up: &setting_up,
            running: None,
            tags: &tags,
            opts: &self.opts,
            device: None,
            plan: None,
            in_use: None,
            ts_node: self.ts_node,
            incoming: self.incoming,
            ts_waiting: false,
            ts_key_slow: false,
            ts_let_out: false,
            sending: self.sending.as_ref(),
            query: &self.query,
            device_open: self.device_open.as_ref(),
            ping: self.ping.as_ref(),
            login: self.login,
            theme: self.theme,
            close_to_tray: true,
            remember_window: true,
            updates: &UpdateState::default(),
            copied: self.copied,
            nb_sign_in: self.nb_sign_in.as_ref(),
            nb_saved: None,
            stats_size: 0,
            key_file: None,
            wg_error: None,
            network: &self.network,
            paused_on: self.paused_on.as_deref(),
            now: 0,
        })
    }

    /// A new window showing this, light or dark, the sidebar wide or a rail.
    fn shot(&self, light: bool, wide: bool) -> Shot {
        let shot = Shot::new().expect("create the window");
        shot.set_version(env!("CARGO_PKG_VERSION").into());
        Ink::get(&shot).set_light(light);
        shot.set_wide(wide);
        show(&shot, &self.view());
        shot
    }
}

fn at(pixels: &[Rgb8Pixel], width: u32, x: u32, y: u32) -> [u8; 3] {
    let p = pixels[(y * width + x) as usize];
    [p.r, p.g, p.b]
}

fn point(shot: &Shot, x: f32, y: f32) {
    shot.window().dispatch_event(WindowEvent::PointerMoved { position: LogicalPosition::new(x, y) });
}

fn click(shot: &Shot, x: f32, y: f32) {
    let position = LogicalPosition::new(x, y);
    let button = PointerEventButton::Left;
    point(shot, x, y);
    shot.window().dispatch_event(WindowEvent::PointerPressed { position, button });
    shot.window().dispatch_event(WindowEvent::PointerReleased { position, button });
}

fn key(shot: &Shot, k: slint::platform::Key) {
    shot.window().dispatch_event(WindowEvent::KeyPressed { text: k.into() });
    shot.window().dispatch_event(WindowEvent::KeyReleased { text: k.into() });
}

const GROUND: [u8; 3] = [0x0f, 0x12, 0x14];
const SURFACE: [u8; 3] = [0x17, 0x1b, 0x1e];
const ACCENT: [u8; 3] = [0xff, 0xa6, 0x6b];
const ACCENT_CONTAINER: [u8; 3] = [0x3a, 0x2a, 0x1f];
const GOOD: [u8; 3] = [0x8e, 0xe0, 0xa8];

/// Providers & servers, as approved: the subject picked, NordVPN with its green dot, the server, Add connection.
#[test]
fn hub_as_approved() {
    headless();
    let dir = shots_dir();
    for (light, file) in [(false, "settings-dark.png"), (true, "settings-light.png")] {
        let shot = World::new().shot(light, true);
        let px = render(&shot, 1280, 800, &dir.join(file));
        if light {
            assert_eq!([0xf5, 0xf2, 0xee], at(&px, 1280, 900, 600), "{file}: the light ground");
            assert_eq!([0xfb, 0xe2, 0xd0], at(&px, 1280, 500, 166), "{file}: the subject picked");
            continue;
        }
        assert_eq!(GROUND, at(&px, 1280, 900, 600), "{file}: the ground under the page");
        assert_eq!(ACCENT_CONTAINER, at(&px, 1280, 500, 166), "{file}: Providers & servers, picked");
        assert_eq!(GROUND, at(&px, 1280, 500, 208), "{file}: Tailscale, not picked");
        assert_eq!(SURFACE, at(&px, 1280, 900, 140), "{file}: NordVPN's row");
        assert_eq!(GOOD, at(&px, 1280, 1219, 163), "{file}: its status dot");
        assert_eq!(SURFACE, at(&px, 1280, 900, 260), "{file}: Home lab's row");
        assert_eq!(ACCENT_CONTAINER, at(&px, 1280, 700, 358), "{file}: Add connection");
        assert_eq!([0x1e, 0x24, 0x28], at(&px, 1280, 539, 600), "{file}: the line between subjects and page");
    }
}

/// Desktop, as approved, dark and light (the pointer on Light, just clicked); a subject's click picks it and the
/// theme's row sets the theme.
#[test]
fn desktop_as_approved() {
    headless();
    let dir = shots_dir();
    let world = World::new().at(&["desktop"]);
    let shot = world.shot(false, true);
    let picked = Rc::new(RefCell::new(Vec::<String>::new()));
    let (p, t) = (picked.clone(), picked.clone());
    SettingsPage::get(&shot).on_pick(move |s| p.borrow_mut().push(format!("pick {s}")));
    SettingsPage::get(&shot).on_set_theme(move |s| t.borrow_mut().push(format!("theme {s}")));
    let px = render(&shot, 1280, 800, &dir.join("settings-desktop-dark.png"));
    assert_eq!(ACCENT_CONTAINER, at(&px, 1280, 500, 482), "Desktop, picked");
    assert_eq!(ACCENT, at(&px, 1280, 1206, 414), "close to tray: on, in the accent");
    assert_eq!(ACCENT, at(&px, 1280, 1228, 597), "System: picked");
    click(&shot, 400.0, 524.0);
    click(&shot, 900.0, 729.0);
    assert_eq!(vec!["pick stats".to_string(), "theme Light".to_string()], *picked.borrow());
    drop(shot);
    let world = World { theme: Theme::Light, ..world };
    let shot = world.shot(true, true);
    point(&shot, 900.0, 729.0);
    let px = render(&shot, 1280, 800, &dir.join("settings-desktop-light.png"));
    assert_eq!([0xb8, 0x5a, 0x1a], at(&px, 1280, 1228, 729), "Light: picked, in the light accent");
    assert_ne!([0xff, 0xff, 0xff], at(&px, 1280, 900, 745), "Light's row, under the pointer");
    assert_eq!([0xff, 0xff, 0xff], at(&px, 1280, 900, 680), "Dark's row");
}

/// The smallest window: the sidebar a rail, the subjects and the page keep their layout.
#[test]
fn smallest_window() {
    headless();
    let shot = World::new().shot(false, false);
    let px = render(&shot, 880, 600, &shots_dir().join("settings-small.png"));
    assert_eq!([0x13, 0x17, 0x1a], at(&px, 880, 30, 400), "the rail's bar");
    assert_eq!(ACCENT_CONTAINER, at(&px, 880, 300, 166), "Providers & servers, picked");
    assert_eq!(SURFACE, at(&px, 880, 700, 140), "NordVPN's row");
}

/// VPN behaviour in the smallest window: the ping switch says all of what it does, and a click asks for the change.
#[test]
fn ping_switch() {
    headless();
    let mut world = World::new().at(&["behaviour"]);
    world.setup.prefs.direct_ping = true;
    let shot = world.shot(false, false);
    let asked = Rc::new(RefCell::new(None));
    let a = asked.clone();
    SettingsPage::get(&shot).on_set_direct_ping(move |on| *a.borrow_mut() = Some(on));
    render(&shot, 880, 600, &shots_dir().join("settings-ping.png"));
    click(&shot, 600.0, 380.0);
    assert_eq!(Some(false), *asked.borrow());
}

/// NordVPN's page: its account, limit and settings, the routes on it and the sign-out; Esc goes back.
#[test]
fn provider_page() {
    headless();
    let shot = World::new().at(&["providers", "provider:nord"]).shot(false, true);
    let backs = Rc::new(RefCell::new(0));
    let b = backs.clone();
    SettingsPage::get(&shot).on_go_back(move || *b.borrow_mut() += 1);
    let px = render(&shot, 1280, 800, &shots_dir().join("settings-provider.png"));
    assert_eq!(ACCENT_CONTAINER, at(&px, 1280, 500, 166), "its subject stays picked");
    assert_eq!(SURFACE, at(&px, 1280, 900, 140), "the Account row");
    click(&shot, 900.0, 140.0);
    key(&shot, slint::platform::Key::Escape);
    assert_eq!(1, *backs.borrow(), "Esc on a page with Back goes back");
}

/// IVPN's page while a Disguise is on: its quantum-safe key, Port and Junk packets out of use, and the Port sheet with a
/// port of the user's own, typed in a prompt that takes digits only and saves one of its ranges.
#[test]
fn ivpns_page() {
    headless();
    let mut world = World::new();
    let account = r#"{"accountId":"i","sessionToken":"t","privateKey":"k","ipAddress":"172.16.0.2","psk":"p"}"#;
    world.accounts.insert("ivpn".into(), account.into());
    world.stack = vec!["providers".into(), "provider:ivpn".into()];
    world.setup.routes[1].loc.provider = "ivpn".into();
    let choices = |all: &[&str]| all.iter().map(|c| (c.to_lowercase(), c.to_string())).collect();
    let opt = |key: &str, label: &str, all: &[&str]| providers::Opt {
        choices: choices(all),
        advanced: true,
        ..providers::Opt::new(key, label, "")
    };
    world.opts = vec![
        opt("disguise", "Disguise", &["Off", "V2Ray"]),
        opt("port", "Port", &["Auto", "UDP 2049"]),
        providers::JUNK.clone(),
    ];
    let set = |w: &mut World, k: &str, v: &str| {
        w.setup.opts.entry("ivpn".into()).or_default().insert(k.into(), v.into());
    };
    set(&mut world, "disguise", "v2ray");
    set(&mut world, "port", "12345");
    let shot = world.shot(false, true);
    let page = SettingsPage::get(&shot);
    let head = world.view().groups.iter().find(|g| g.advanced).unwrap().rows[0].clone();
    assert!(head.sub.contains("Port: UDP 12345"), "{}", head.sub);
    render(&shot, 1280, 800, &shots_dir().join("settings-ivpn.png"));
    let saved = Rc::new(RefCell::new(Vec::<String>::new()));
    let s = saved.clone();
    page.on_set_opt(move |p, k, v| s.borrow_mut().push(format!("{p} {k} {v}")));
    page.set_dialog("opt:ivpn:port".into());
    render(&shot, 1280, 800, &shots_dir().join("settings-ivpn-port.png"));
    let sheet = world.view().dialogs.into_iter().find(|d| d.key == "opt:ivpn:port").unwrap();
    page.invoke_run(row(sheet.rows.last().unwrap()), "".into());
    assert_eq!("port:ivpn", page.get_dialog().as_str());
    render(&shot, 1280, 800, &shots_dir().join("settings-ivpn-own-port.png"));
    let ask = world.view().dialogs.into_iter().find(|d| d.key == "port:ivpn").unwrap();
    page.invoke_run(row(&ask.confirm), "30000".into());
    assert_eq!(["ivpn port 30000"], saved.borrow()[..]);
}

/// The page of a proxy on this computer, while it doesn't run: its port opens the prompt, UDP asks before it is on and not
/// before it is off, and its program is let go only from a question. Then the prompt, with what it says before it saves.
#[test]
fn a_proxys_page() {
    headless();
    let mut world = World::new().at(&["providers", "proxy:p"]);
    let proxy =
        Socks5Profile { name: "Tunnel".into(), port: 1080, program: Some("/usr/bin/ssh".into()), ..Default::default() };
    let own = OwnServer { id: "p".into(), wg: None, socks5: Some(proxy.clone()), ..world.setup.servers[0].clone() };
    world.setup.servers.push(own.clone());
    let route = Route::new("t", Location::default());
    world.setup.routes.push(Route { socks5: Some(proxy), own: Some("p".into()), ..route });
    let why = "Its proxy isn't running: no program listens on port 1080.";
    world.vpn.proxies.insert("t".into(), why.into());
    let shot = world.shot(false, true);
    let page = SettingsPage::get(&shot);
    let calls = Rc::new(RefCell::new(Vec::<String>::new()));
    let (a, b, c) = (calls.clone(), calls.clone(), calls.clone());
    page.on_import_socks5(move |id| a.borrow_mut().push(format!("prompt {id}")));
    page.on_set_proxy_udp(move |id, on| b.borrow_mut().push(format!("udp {id} {on}")));
    page.on_forget_proxy_program(move |id| c.borrow_mut().push(format!("forget {id}")));
    render(&shot, 1280, 800, &shots_dir().join("settings-proxy.png"));
    let press = |world: &World, i: usize| page.invoke_run(row(&world.view().groups[0].rows[i]), "".into());
    let confirm = |world: &World| {
        let open = page.get_dialog();
        let ask = world.view().dialogs.into_iter().find(|d| d.key == open.as_str()).expect("a question");
        page.invoke_run(row(&ask.confirm), "".into());
    };
    press(&world, 0);
    assert_eq!("program:p", page.get_dialog().as_str());
    render(&shot, 1280, 800, &shots_dir().join("settings-proxy-program.png"));
    confirm(&world);
    press(&world, 1);
    press(&world, 2);
    assert_eq!("udp:p", page.get_dialog().as_str());
    render(&shot, 1280, 800, &shots_dir().join("settings-proxy-udp.png"));
    assert_eq!(["forget p", "prompt p"], calls.borrow()[..], "asked first");
    confirm(&world);
    world.setup.servers[1].socks5.as_mut().unwrap().allow_udp = true;
    press(&world, 2);
    assert_eq!(["udp p true", "udp p false"], calls.borrow()[2..]);
    let hub = world.at(&[]).view();
    show(&shot, &hub);
    page.set_dialog("add".into());
    render(&shot, 1280, 800, &shots_dir().join("settings-add-proxy.png"));
    let add = hub.dialogs.into_iter().find(|d| d.key == "add").unwrap();
    page.invoke_run(row(add.rows.iter().find(|r| r.act == Act::Socks5).unwrap()), "".into());
    assert_eq!("prompt ", calls.borrow().last().unwrap());
    drop(shot);

    let shot = World::new().shot(false, true);
    let mut d = Draft::default();
    d.socks5(Some(&own));
    let runs = "ssh runs this proxy. unbraid will keep it on Direct, in every profile.";
    d.warning = Some(Notice { changed: None, other: Some(runs.into()) });
    ImporterPage::get(&shot).set_prompt(prompt(&ilogic::prompt(&d)));
    let px = render(&shot, 1280, 800, &shots_dir().join("settings-import-proxy.png"));
    assert_eq!(SURFACE, at(&px, 1280, 640, 400), "the proxy's prompt");

    // The longest notice: a restored server's config for another address, with another key.
    let mut d = Draft::default();
    d.file("wg", None);
    let conf = |key: &str, host: &str| {
        format!(
            "[Interface]\nPrivateKey = {KEY}\nAddress = 10.8.0.2/32\n\n[Peer]\nPublicKey = {key}\nAllowedIPs = 0.0.0.0/0\nEndpoint = {host}:51820"
        )
    };
    let was = unbraid::wg_conf::parse(&conf(KEY, "a-long-name-for-a-server.office.example"), "Office").unwrap();
    let own =
        OwnServer { id: "w".into(), wg: Some(was), ovpn: None, ss: None, forti: None, socks5: None, keyless: false };
    let new = conf("xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg=", "another-long-name-for-it.office.example");
    assert_eq!(None, d.picked(Some(&new), "office"));
    d.renews(&own);
    assert!(d.import().is_none() && d.warning.is_some());
    ImporterPage::get(&shot).set_prompt(prompt(&ilogic::prompt(&d)));
    let px = render(&shot, 1280, 800, &shots_dir().join("settings-import-changed.png"));
    assert_eq!(SURFACE, at(&px, 1280, 640, 400), "the changed server's prompt");
}

/// Proton's page: its own list to sign in for, and the third-party one, which is turned on only after its question.
#[test]
fn protons_page() {
    headless();
    let conf = format!(
        "[Interface]\nPrivateKey = {KEY}\nAddress = 10.2.0.2/32\n\n[Peer]\n# DE#1\nPublicKey = {KEY}\nAllowedIPs = 0.0.0.0/0\nEndpoint = 203.0.113.9:51820"
    );
    let account = providers::get("proton").unwrap().sign_in(&[("key".to_string(), conf)].into()).unwrap();
    let mut world = World::new().at(&["providers", "provider:proton"]);
    world.setup.routes[1].loc = Location::of("proton");
    world.accounts.insert("proton".into(), account);
    let shot = world.shot(false, true);
    let calls = Rc::new(RefCell::new(Vec::<String>::new()));
    let page = SettingsPage::get(&shot);
    let (a, b, c) = (calls.clone(), calls.clone(), calls.clone());
    page.on_proton_sign_in(move |p| a.borrow_mut().push(format!("sign-in {p}")));
    page.on_proton_sign_out(move |p| b.borrow_mut().push(format!("sign-out {p}")));
    page.on_set_opt(move |p, k, v| c.borrow_mut().push(format!("{p} {k} {v}")));
    render(&shot, 1280, 800, &shots_dir().join("settings-proton.png"));
    let v = world.view();
    let lists = v.groups.iter().find(|g| g.label == "Server lists").unwrap();
    page.invoke_run(row(&lists.rows[0]), "".into());
    page.invoke_run(row(&lists.rows[1]), "".into());
    assert_eq!(["sign-in proton"], calls.borrow()[..], "the list isn't on before its question is answered");
    assert_eq!("trust:proton", page.get_dialog().as_str());
    render(&shot, 1280, 800, &shots_dir().join("settings-proton-trust.png"));
    let ask = v.dialogs.into_iter().find(|d| d.key == "trust:proton").unwrap();
    page.invoke_run(row(&ask.confirm), "".into());
    page.invoke_run(
        SettingsRow { act: SettingsAct::ProtonSignOut, arg: "proton".into(), ..Default::default() },
        "".into(),
    );
    assert_eq!(["sign-in proton", "proton third-party-list on", "sign-out proton"], calls.borrow()[..]);
}

/// Local & home access: Advanced settings opens in place, and closes again.
#[test]
fn advanced_settings_open() {
    headless();
    let mut world = World::new().at(&["local"]);
    world.setup.home.subnets = vec!["192.168.178.0/24".into()];
    let shot = world.shot(false, true);
    let closed = shoot(&shot, 1280, 800, Duration::from_secs(20));
    let v = world.view();
    let y = 524;
    click(&shot, 900.0, y as f32);
    let px = render(&shot, 1280, 800, &shots_dir().join("settings-advanced.png"));
    assert!(v.groups.last().unwrap().advanced);
    assert_eq!(SURFACE, at(&px, 1280, 900, y + 66), "the subnets row, shown under the head");
    assert_eq!(GROUND, at(&closed, 1280, 900, y + 66), "closed, nothing under the head");
    click(&shot, 900.0, y as f32);
    point(&shot, 1270.0, 790.0);
    assert!(shoot(&shot, 1280, 800, Duration::from_secs(20)) == closed, "a second click closes it");
}

/// Tailscale's page before signing in: its server, and both ways to sign in side by side. A key is hidden as it is typed,
/// goes to the sign-in once, and the next time the dialog opens it is empty. Signed in, one line says how.
#[test]
fn tailscale_sign_in() {
    headless();
    let mut world = World::new().at(&["tailscale"]);
    world.setup.home.tailscale = true;
    let shot = world.shot(false, true);
    let calls = Rc::new(RefCell::new(Vec::<String>::new()));
    let p = SettingsPage::get(&shot);
    let (a, b, c) = (calls.clone(), calls.clone(), calls.clone());
    p.on_ts_login(move || a.borrow_mut().push("browser".into()));
    p.on_set_tailscale_key(move |k| b.borrow_mut().push(format!("key {k}")));
    p.on_set_tailscale_server(move |u| c.borrow_mut().push(format!("server {u}")));
    render(&shot, 1280, 800, &shots_dir().join("settings-tailscale.png"));
    let groups = world.view().groups;
    let press = |i: usize| p.invoke_run(row(&groups[0].rows[i]), "".into());
    press(2);
    for typed in ["tskey-1", "tskey-2"] {
        press(3);
        shoot(&shot, 1280, 800, Duration::from_secs(1));
        assert_eq!("tskey", p.get_dialog().as_str());
        click(&shot, 600.0, 414.0);
        for c in typed.chars() {
            shot.window().dispatch_event(WindowEvent::KeyPressed { text: c.into() });
            shot.window().dispatch_event(WindowEvent::KeyReleased { text: c.into() });
        }
        render(&shot, 1280, 800, &shots_dir().join("settings-tailscale-key.png"));
        click(&shot, 845.0, 525.0);
        assert_eq!("", p.get_dialog().as_str(), "Save key");
    }
    press(1);
    render(&shot, 1280, 800, &shots_dir().join("settings-tailscale-server.png"));
    click(&shot, 860.0, 485.0);
    assert_eq!(vec!["browser", "key tskey-1", "key tskey-2", "server "], *calls.borrow());
    drop(shot);
    world.ts_node = Some(SignIn::Key);
    render(&world.shot(true, true), 1280, 800, &shots_dir().join("settings-tailscale-signed-in.png"));
}

/// Letting devices reach this computer is asked first and turned off at once, and its address is copied on a click.
#[test]
fn incoming_connections() {
    headless();
    let mut world = World::new().at(&["tailscale"]);
    world.setup.home.tailscale = true;
    world.ts_node = Some(SignIn::Browser);
    world.vpn = VpnState { phase: unbraid::vpn::Phase::On, ts_state: Some("Running".into()), ..VpnState::default() };
    let shot = world.shot(false, true);
    let p = SettingsPage::get(&shot);
    let calls = Rc::new(RefCell::new(Vec::<String>::new()));
    let (a, b) = (calls.clone(), calls.clone());
    p.on_set_incoming(move |on| a.borrow_mut().push(format!("{on}")));
    p.on_copy(move |t| {
        b.borrow_mut().push(format!("copy {t}"));
        true
    });
    let rows = |w: &World| w.view().groups.into_iter().find(|g| g.label == "Incoming connections").unwrap().rows;
    let take = |name: &str| render(&shot, 1280, 800, &shots_dir().join(name));
    take("settings-incoming-off.png");
    p.invoke_run(row(&rows(&world)[0]), "".into());
    assert_eq!(("incoming", 0), (p.get_dialog().as_str(), calls.borrow().len()));
    take("settings-incoming-ask.png");
    let ask = world.view().dialogs.into_iter().find(|d| d.key == "incoming").unwrap();
    p.invoke_run(row(&ask.confirm), "".into());
    p.set_dialog("".into());

    world.incoming = true;
    world.vpn.incoming = unbraid::inbound::Incoming::Open("100.64.0.12".into());
    show(&shot, &world.view());
    let open = rows(&world);
    p.invoke_run(row(&open[1]), "".into());
    p.invoke_run(row(&open[0]), "".into());
    assert_eq!(["true", "copy 100.64.0.12", "false"], calls.borrow()[..]);
    take("settings-incoming-open.png");
    show(&shot, &world.at(&["tailscale", "incoming"]).view());
    take("settings-incoming-help.png");
}

/// Local names: the user's rules and the tailnet's, and the dialog that adds one: what's wrong shows under each field as
/// it's typed, the tunnel is picked there, and a rule that can't be saved keeps it open and says why.
#[test]
fn local_names() {
    headless();
    let mut world = World::new().at(&["dns", "names"]);
    world.vpn = VpnState { phase: unbraid::vpn::Phase::On, ts_state: Some("Running".into()), ..VpnState::default() };
    let home = &mut world.setup.home;
    home.tailscale = true;
    home.subnets = vec!["192.168.1.0/24".into()];
    let nets = || vec!["192.168.1.0/24".to_string()];
    home.wg = Some(WgPeer::new("Home", KEY, nets(), KEY, "203.0.113.7:51820", nets()));
    let theirs = |names: &str, server: &str, tailnet: bool| TsDnsRoute {
        names: names.into(),
        servers: vec![TsDnsServer { addr: server.into(), tailnet }],
        applies: true,
    };
    home.ts_dns = Some(TailnetDns {
        control_url: "https://controlplane.tailscale.com".into(),
        tailnet: "example.com".into(),
        user: "1".into(),
        routes: vec![theirs("corp.example", "100.64.0.53", true), theirs("lan", "100.64.0.53", true)],
        confirmed: true,
    });
    world.setup.prefs.dns_rules = vec![DnsRule { names: "lan".into(), server: "192.168.1.1".into(), via: "ts".into() }];
    render(&world.shot(true, true), 1280, 800, &shots_dir().join("settings-names-light.png"));
    let shot = world.shot(false, true);
    let p = SettingsPage::get(&shot);
    let calls = Rc::new(RefCell::new(Vec::<String>::new()));
    let said = || std::mem::take(&mut *calls.borrow_mut());
    let (s, v) = (world.setup.clone(), world.vpn.clone());
    p.on_check_names(move |editing, names, server, via| {
        let t = logic::check_names(&s, &v, &editing, &names, &server, &via);
        SettingsTyped { names: text(&t.names), server: text(&t.server), note: text(&t.note), ready: t.ready }
    });
    let c = calls.clone();
    p.on_save_names(move |editing, names, server, via| {
        c.borrow_mut().push(format!("{editing}|{names}|{server}|{via}"));
        if names == "lander" { "You can keep up to 32 rules.".into() } else { "".into() }
    });
    let c = calls.clone();
    p.on_remove_names(move |names| c.borrow_mut().push(format!("remove {names}")));
    let c = calls.clone();
    p.on_set_tailnet_rules(move |on| c.borrow_mut().push(format!("tailnet {on}")));
    let take = |name: &str| render(&shot, 1280, 800, &shots_dir().join(name));
    let dialog = || p.get_dialog().to_string();
    let type_in = |x: f32, y: f32, typed: &str| {
        click(&shot, x, y);
        for c in typed.chars() {
            shot.window().dispatch_event(WindowEvent::KeyPressed { text: c.into() });
            shot.window().dispatch_event(WindowEvent::KeyReleased { text: c.into() });
        }
    };
    take("settings-names.png");
    click(&shot, 1222.0, 349.0);
    assert_eq!(["tailnet false"], said()[..]);

    // Names that have a rule, and a server Tailscale doesn't reach: said under each, and Add does nothing.
    click(&shot, 614.0, 231.0);
    assert_eq!("names:", dialog());
    take("settings-names-add.png");
    type_in(700.0, 280.0, "lan");
    type_in(700.0, 370.0, "8.8.8.8");
    take("settings-names-wrong.png");
    click(&shot, 864.0, 602.0);
    assert_eq!(("names:".to_string(), vec![]), (dialog(), said()));
    // Put right, through the other tunnel: what is refused at the save stays open and says why.
    for _ in 0..7 {
        key(&shot, slint::platform::Key::Backspace);
    }
    type_in(700.0, 360.0, "192.168.1.1");
    type_in(700.0, 270.0, "der");
    click(&shot, 500.0, 525.0);
    click(&shot, 864.0, 594.0);
    take("settings-names-refused.png");
    assert_eq!(("names:".to_string(), vec!["|lander|192.168.1.1|wg".to_string()]), (dialog(), said()));
    type_in(700.0, 265.0, "s");
    take("settings-names-ready.png");
    click(&shot, 864.0, 594.0);
    assert_eq!((String::new(), vec!["|landers|192.168.1.1|wg".to_string()]), (dialog(), said()));

    // A rule opens as it is, and is deleted once that is confirmed.
    click(&shot, 614.0, 165.0);
    assert_eq!("names:lan", dialog());
    take("settings-names-edit.png");
    click(&shot, 410.0, 545.0);
    assert_eq!("unname:lan", dialog());
    take("settings-names-delete.png");
    click(&shot, 714.0, 430.0);
    assert_eq!((String::new(), vec!["remove lan".to_string()]), (dialog(), said()));
}

/// Tailscale's page on a tailnet that allows sending files: the devices that take them, the send under way and its
/// Cancel. A device's row asks for its files, by its Tailscale ID.
#[test]
fn send_files() {
    headless();
    let mut world = World::new().at(&["tailscale"]);
    world.setup.home.tailscale = true;
    world.vpn.phase = unbraid::vpn::Phase::On;
    world.vpn.ts_state = Some("Running".into());
    world.vpn.ts_files = true;
    let node =
        |name: &str, online: bool, id: &str| TsNode { name: name.into(), online, id: id.into(), ..TsNode::default() };
    world.vpn.ts_targets =
        vec![node("pixel-8", true, "nPixel"), node("nas", false, "nNas"), node("laptop", true, "nLaptop")];
    world.sending =
        Some(Sending { to: "laptop".into(), files: 3, sent: 42_000_000, total: 118_000_000, ..Sending::default() });
    let shot = world.shot(false, true);
    let px = render(&shot, 1280, 800, &shots_dir().join("settings-send-files.png"));
    assert_eq!(SURFACE, at(&px, 1280, 900, 140), "the first group");
    world.sending = None;
    let v = world.view();
    let files = v.groups.iter().find(|g| g.label == "Send files").unwrap();
    let asked = Rc::new(RefCell::new(Vec::<String>::new()));
    let a = asked.clone();
    let p = SettingsPage::get(&shot);
    p.on_send_files(move |id| a.borrow_mut().push(id.into()));
    p.invoke_run(row(&files.rows[1]), "".into());
    p.invoke_run(row(&files.rows[2]), "".into());
    assert_eq!(vec!["nLaptop"], *asked.borrow(), "the offline nas takes no files");
}

/// The Devices page as it is used: a search typed, which keeps the focus as the list under it changes, a device's sheet
/// opened, an address copied, files sent, a ping stopped and started, and the sheet closed.
#[test]
fn devices_and_their_sheet() {
    headless();
    let dir = shots_dir();
    let mut world = World::new().at(&["tailscale", "devices"]);
    world.setup.home.tailscale = true;
    world.vpn.phase = unbraid::vpn::Phase::On;
    world.vpn.ts_state = Some("Running".into());
    world.vpn.ts_files = true;
    let device = |name: &str, n: u8, online: bool| TsDevice {
        id: format!("n{name}"),
        name: name.into(),
        dns: format!("{name}.tail1234.ts.net"),
        ipv4: format!("100.101.1.{n}"),
        ipv6: format!("fd7a:115c:a1e0::{n}"),
        os: "linux".into(),
        online,
        takes_files: true,
        ..TsDevice::default()
    };
    let shared = TsDevice { shared_from: Some("ana@example.com".into()), ..device("printer", 9, true) };
    let mine = vec![device("pixel-8", 2, true), TsDevice { exit_option: true, ..device("nas", 3, false) }];
    world.vpn.ts_devices = Some(std::sync::Arc::new(TsDirectory {
        me: Some(TsDevice { me: true, ..device("laptop", 1, true) }),
        owners: vec![
            TsOwner { label: "me@example.com".into(), devices: mine },
            TsOwner { label: "ana@example.com".into(), devices: vec![shared] },
        ],
    }));
    let shot = world.shot(false, true);
    let world = Rc::new(RefCell::new(world));
    let calls = Rc::new(RefCell::new(Vec::<String>::new()));
    let p = SettingsPage::get(&shot);
    let heard = |what: &'static str| {
        let calls = calls.clone();
        move || calls.borrow_mut().push(what.into())
    };
    let (s, w) = (shot.as_weak(), world.clone());
    p.on_search_devices(move |t| {
        w.borrow_mut().query = t.into();
        show(&s.unwrap(), &w.borrow().view());
    });
    let (s, w) = (shot.as_weak(), world.clone());
    p.on_open_device(move |id| {
        let listed = w.borrow().vpn.ts_devices.as_ref().unwrap().device(&id).cloned();
        w.borrow_mut().device_open = listed;
        show(&s.unwrap(), &w.borrow().view());
    });
    let c = calls.clone();
    let copied = Rc::new(Cell::new(true));
    let answer = copied.clone();
    p.on_copy(move |t| {
        c.borrow_mut().push(format!("copy {t}"));
        answer.get()
    });
    p.on_ping_device(heard("ping"));
    p.on_stop_ping(heard("stop"));
    p.on_close_device(heard("close"));
    let c = calls.clone();
    p.on_send_files(move |id| c.borrow_mut().push(format!("send {id}")));
    let said = || std::mem::take(&mut *calls.borrow_mut());

    render(&shot, 1280, 800, &dir.join("settings-devices.png"));
    click(&shot, 900.0, 116.0);
    for c in ["p", "r", "i"] {
        shot.window().dispatch_event(WindowEvent::KeyPressed { text: c.into() });
        shot.window().dispatch_event(WindowEvent::KeyReleased { text: c.into() });
        shoot(&shot, 1280, 800, Duration::from_millis(100));
    }
    assert_eq!("pri", world.borrow().query, "the field keeps the focus");
    let px = render(&shot, 1280, 800, &dir.join("settings-devices-search.png"));
    assert_eq!(SURFACE, at(&px, 1280, 900, 230), "the one found");
    click(&shot, 900.0, 230.0);
    assert_eq!("device", p.get_dialog().as_str());
    let px = render(&shot, 1280, 800, &dir.join("settings-device.png"));
    assert_eq!(SURFACE, at(&px, 1280, 640, 790), "its sheet");

    let ping = |p: Ping| {
        world.borrow_mut().ping = Some(Ping { peer: "nprinter".into(), ..p });
        show(&shot, &world.borrow().view());
    };
    p.invoke_run(SettingsRow { act: SettingsAct::Device, arg: "nprinter".into(), ..Default::default() }, "".into());
    let of = |ms, path: &str| Ok(Reply { ms, path: Some(path.into()) });
    ping(Ping {
        replies: vec![of(48.2, "relay AMS"), of(11.7, "direct"), Err("i/o timeout".into())],
        ..Ping::default()
    });
    render(&shot, 1280, 800, &dir.join("settings-device-ping.png"));
    // The tick says copied: not when it wasn't.
    let after = |ok: bool| {
        copied.set(ok);
        click(&shot, 911.0, 472.0);
        let px = shoot(&shot, 1280, 800, Duration::from_secs(1));
        (460..484).flat_map(|y| (899..923).map(move |x| (x, y))).map(|(x, y)| at(&px, 1280, x, y)).collect::<Vec<_>>()
    };
    let (failed, ticked) = (after(false), after(true));
    assert_ne!(failed, ticked);
    assert_eq!(vec!["copy 100.101.1.9"; 2], said());
    for (x, y) in [(911.0, 472.0), (889.0, 686.0), (580.0, 686.0)] {
        click(&shot, x, y);
    }
    assert_eq!(vec!["copy 100.101.1.9", "send nprinter", "stop"], said());
    ping(Ping { done: true, timed_out: true, ..Ping::default() });
    // The smallest window has room for all of it, light too.
    Ink::get(&shot).set_light(true);
    render(&shot, 900, 600, &dir.join("settings-device-small-light.png"));
    click(&shot, 390.0, 519.0);
    assert_eq!(vec!["ping"], said());
    key(&shot, slint::platform::Key::Escape);
    assert_eq!((vec!["close".to_string()], ""), (said(), p.get_dialog().as_str()));
}

/// Settings > NetBird in both themes: signed out, waiting with a code, and connected with the server's domain and an exit
/// node; then its server's prompt, which takes no plain HTTP.
#[test]
fn netbird_page() {
    headless();
    let dir = shots_dir();
    let signed_out = || World::new().at(&["netbird"]);
    let waiting = || {
        let mut w = signed_out();
        w.nb_sign_in = Some(NbState {
            page: Some("https://login.netbird.io/device".into()),
            code: "WDJB-MJHT".into(),
            opened: true,
            error: None,
        });
        w
    };
    let connected = || {
        let mut w = signed_out();
        w.setup.home.netbird = true;
        w.setup.home.nb_management_url = Some("https://netbird.example.com".into());
        w.setup.home.nb_private_key = Some("k".into());
        w.vpn.phase = unbraid::vpn::Phase::On;
        w.vpn.nb = Some(NbStatus {
            state: "running".into(),
            management: true,
            fqdn: Some("laptop.corp.example.com".into()),
            exit_nodes: vec![NbExitNode { id: "home".into(), name: "nas".into(), online: true, ..Default::default() }],
            ..Default::default()
        });
        w
    };
    for (light, theme) in [(false, "dark"), (true, "light")] {
        for (name, w) in [("out", signed_out()), ("code", waiting()), ("on", connected())] {
            let shot = w.shot(light, true);
            let file = format!("settings-netbird-{name}-{theme}.png");
            let px = render(&shot, 1280, 800, &dir.join(&file));
            let surface = if light { [0xff; 3] } else { SURFACE };
            assert_eq!(surface, at(&px, 1280, 1000, 120), "{file}: the first row");
        }
    }
    let shot = signed_out().shot(false, true);
    let p = SettingsPage::get(&shot);
    p.set_dialog("nbserver".into());
    render(&shot, 1280, 800, &dir.join("settings-netbird-server.png"));
    for (typed, ok) in [("http://nb.example.org", false), ("https://nb.example.org/x", false), ("", true)] {
        assert_eq!(ok, p.invoke_valid("nbserver".into(), typed.into()), "{typed}");
    }
    p.set_dialog("nbkey".into());
    render(&shot, 1280, 800, &dir.join("settings-netbird-key.png"));
    assert!(!p.invoke_valid("nbkey".into(), " ".into()));
}

/// About, Legal and Licences.
#[test]
fn about_legal_and_licences() {
    headless();
    let dir = shots_dir();
    for (stack, file) in [(&["about"][..], "settings-about.png"), (&["legal"][..], "settings-legal.png")] {
        let shot = World::new().at(stack).shot(false, true);
        let px = render(&shot, 1280, 800, &dir.join(file));
        assert_eq!(SURFACE, at(&px, 1280, 1000, 140), "{file}: the first group");
    }
    // Its switch and Copy a report, clicked; then the end of the page in the smallest window, the report copied.
    let shot = World::new().at(&["about"]).shot(false, true);
    let asked = Rc::new(RefCell::new(Vec::<String>::new()));
    let (u, c) = (asked.clone(), asked.clone());
    SettingsPage::get(&shot).on_set_updates(move |on| u.borrow_mut().push(format!("updates {on}")));
    SettingsPage::get(&shot).on_copy_report(move || c.borrow_mut().push("report".into()));
    shoot(&shot, 1280, 800, Duration::from_secs(1));
    click(&shot, 900.0, 342.0);
    click(&shot, 900.0, 757.0);
    assert_eq!(["updates true", "report"], asked.borrow()[..]);
    drop(shot);
    let shot = World { copied: Some(true), ..World::new() }.at(&["about"]).shot(true, false);
    shoot(&shot, 880, 600, Duration::from_secs(1));
    let position = LogicalPosition::new(600.0, 400.0);
    shot.window().dispatch_event(WindowEvent::PointerScrolled { position, delta_x: 0.0, delta_y: -5000.0 });
    render(&shot, 880, 600, &dir.join("settings-about-end-small.png"));
    drop(shot);
    let shot = World::new().at(&["legal", "notices"]).shot(false, true);
    let started = std::time::Instant::now();
    let px = render(&shot, 1280, 800, &dir.join("settings-licences.png"));
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "only the licences in view are laid out ({:?})",
        started.elapsed()
    );
    assert!((564..1260).any(|x| at(&px, 1280, x, 145) != GROUND), "the GPL's first lines");
    assert_eq!(GROUND, at(&px, 1280, 1275, 300), "nothing runs past the page's edge");
}

fn prompt(p: &ilogic::PromptView) -> ImportPrompt {
    ImportPrompt {
        kind: text(&p.kind),
        title: text(&p.title),
        text: text(&p.text),
        confirm: text(&p.confirm),
        danger: p.danger,
        ready: p.ready,
        name: text(&p.name),
        user: text(&p.user),
        pass: text(&p.pass),
        link: text(&p.link),
        realm: text(&p.realm),
        certs: text(&p.certs),
        warning: text(&p.warning),
        error: text(&p.error),
    }
}

/// Add connection's sheet over the whole window, the server's rename prompt with what it keeps of a long name, and
/// the Shadowsocks prompt warning of a weak cipher.
#[test]
fn dialogs_and_import() {
    headless();
    let dir = shots_dir();
    let shot = World::new().shot(false, true);
    let calls = Rc::new(RefCell::new(Vec::<String>::new()));
    let c = calls.clone();
    SettingsPage::get(&shot).on_rename_server(move |id, name| c.borrow_mut().push(format!("{id} {name}")));
    shoot(&shot, 1280, 800, Duration::from_secs(1));
    click(&shot, 900.0, 358.0);
    let px = render(&shot, 1280, 800, &dir.join("settings-add.png"));
    assert_eq!("add", SettingsPage::get(&shot).get_dialog().as_str(), "Add connection opens its sheet");
    assert_eq!(SURFACE, at(&px, 1280, 640, 760), "the sheet");
    key(&shot, slint::platform::Key::Escape);
    shoot(&shot, 1280, 800, Duration::from_secs(1));
    assert_eq!("", SettingsPage::get(&shot).get_dialog().as_str(), "Esc closes it");
    click(&shot, 900.0, 281.0);
    let px = render(&shot, 1280, 800, &dir.join("settings-server.png"));
    assert_eq!("server:s1", SettingsPage::get(&shot).get_dialog().as_str());
    assert_eq!(SURFACE, at(&px, 1280, 640, 400), "the prompt");
    drop(shot);

    let shot = World::new().shot(false, true);
    let mut d = Draft::default();
    d.shadowsocks();
    d.edited("", "", "", "ss://YWVzLTI1Ni1jZmI6cHc@198.51.100.4:8388#Outline", "", "");
    assert_eq!(None, d.import());
    ImporterPage::get(&shot).set_prompt(prompt(&ilogic::prompt(&d)));
    let px = render(&shot, 1280, 800, &dir.join("settings-import.png"));
    assert_eq!(SURFACE, at(&px, 1280, 640, 400), "the Shadowsocks prompt");
    assert!(calls.borrow().is_empty());
    drop(shot);

    // An openfortivpn config opens the FortiGate prompt filled in.
    let shot = World::new().shot(false, true);
    let mut d = Draft::default();
    d.file("any", None);
    let config = "host = vpn.example.com\nport = 10443\nusername = ana\nrealm = staff\n";
    assert_eq!(None, d.picked(Some(config), "work"));
    ImporterPage::get(&shot).set_prompt(prompt(&ilogic::prompt(&d)));
    let px = render(&shot, 1280, 800, &dir.join("settings-import-fortigate.png"));
    assert_eq!(SURFACE, at(&px, 1280, 640, 400), "the FortiGate prompt");
}

/// Trusted Wi-Fi: where the pause stands, its list and the Wi-Fi in use; before it is turned on, and in the smallest
/// window. The question before a Wi-Fi goes.
#[test]
fn trusted_wifi() {
    headless();
    let mut world = World::new().at(&["local", "trusted"]);
    world.vpn.phase = unbraid::vpn::Phase::On;
    world.setup.home.wg = world.setup.routes[3].wg.clone();
    let to = |name: &str| shots_dir().join(format!("settings-trusted-{name}.png"));
    render(&world.shot(false, true), 1280, 800, &to("off"));
    world.setup.home.pause_on_wifi = true;
    world.setup.home.trusted_wifi = vec!["My house".into(), "Parents 5G".into()];
    let net = Net { kind: Some(WIFI), name: Some("My house".into()), secure: true, ..Net::default() };
    world.network = Status { missing: false, net: Some(net) };
    world.paused_on = Some("My house".into());
    render(&world.shot(true, true), 1280, 800, &to("light"));
    render(&world.shot(false, false), 880, 600, &to("smallest"));
    let shot = world.shot(false, true);
    render(&shot, 1280, 800, &to("dark"));
    let page = SettingsPage::get(&shot);
    for (dialog, name) in [("distrust:My house", "remove"), ("wifi", "type")] {
        page.set_dialog(dialog.into());
        let px = render(&shot, 1280, 800, &to(name));
        assert_eq!(SURFACE, at(&px, 1280, 640, 320), "{name}: the dialog, on the ground between two groups");
    }
    drop(shot);
    let local = World { stack: vec!["local".into()], ..world };
    render(&local.shot(false, true), 1280, 800, &shots_dir().join("settings-local-paused.png"));
}
