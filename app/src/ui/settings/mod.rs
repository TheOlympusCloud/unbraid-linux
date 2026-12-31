//! Settings: its subjects on the left, the page of the one picked, every row's words and what its click does, and the
//! dialogs and sheets those rows open.

mod about;
pub mod backup;
mod behaviour;
mod desktop;
mod devices;
mod dns;
mod local;
mod local_names;
mod netbird;
mod provider;
mod providers;
mod stats;
mod tailscale;

pub use about::{PRIVACY, reflow};
pub use behaviour::set_direct_ping;
pub use devices::DeviceSheet;
pub use dns::{filter_summary, save_filter, set_filter, set_filter_direct, set_filter_direct_apps, set_filter_routes};
pub use local::{
    PICK_HOME_CONFIG, distrust_wifi, home_subnets, remove_home_wg, set_lan, set_pause_on_wifi, set_subnets, trust_wifi,
    trusted_wifi,
};
pub use local_names::{
    Typed, check_names, home_tunnels, netbird_lines, remove_names, rule_state, save_names, set_netbird_rules,
    set_tailnet_rules, tailnet_lines, via_name,
};
pub use netbird::{
    allow_nb_suffix, nb_key_wait, nb_own_server, nb_server_name, nb_server_typed, nb_signed_in, netbird_state,
    set_netbird_reach,
};
pub use provider::provider_opts;
pub use tailscale::{
    AwaitedLink, INCOMING_ON, INCOMING_UNSAVED, KEY_SLOW, allow_suffix, incoming_sub, set_receiving, set_tailscale,
    tailscale_sub, ts_key_waits, ts_server_name, ts_signed_in,
};

use about::{about_page, legal_page, notices};
use backup::backup_page;
use behaviour::behaviour_page;
use desktop::desktop_page;
use devices::{device_sheet, devices_page, nb_devices_page};
use dns::dns_page;
use local::{local_page, trusted_page};
use local_names::local_names_page;
use netbird::netbird_page;
use provider::provider_page;
use providers::{providers_page, proxy_page};
use stats::stats_page;
use tailscale::{incoming_page, tailscale_page};

use crate::desktop_settings::Theme;
use crate::manual::clean_name;
use crate::model::{CarriesDefault, Filter, Home, OWN, Route, Setup, own_dns, take_graphemes, wifi_name};
use crate::nb_sign_in;
use crate::nb_status::NbStatus;
use crate::networks::Status;
use crate::providers::{Device, Opt, Provider, takes_port};
use crate::taildrop::Sending;
use crate::ts_devices::TsDevice;
use crate::ts_login::{self, SignIn};
use crate::ts_ping::Ping;
use crate::ui::importer::NAME;
use crate::ui::status::Tone;
use crate::updates::{self, UpdateState};
use crate::vpn::{Phase, VpnState};
use crate::{APP, VERSION_NAME};
use indexmap::IndexMap;
use std::collections::HashSet;
use std::time::Duration;

/// What a row, or a dialog's button, does when clicked; `arg` on the row says what it acts on.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Act {
    /// Nothing: a row that only says something.
    #[default]
    None,
    /// Goes to page `arg`, on top of this one.
    Open,
    /// Shows subject `arg` on its own, as a click on the left does.
    Pick,
    /// Opens `arg` in the browser.
    Url,
    /// Opens dialog `arg`.
    Dialog,
    /// Opens or closes the page's Advanced settings.
    Advanced,
    Tailscale,
    /// Signs in to Tailscale with the browser.
    TsLogin,
    /// Lets the tailnet's DNS answer for names under `arg`, or stops.
    Suffix,
    Lan,
    /// Ping goes out on the normal connection while Direct is the default.
    DirectPing,
    /// Picks the home tunnel's config file.
    HomeConfig,
    /// Removes the home tunnel.
    RemoveHome,
    /// Picks another default route: of saved profile `arg`, or of the setup in use with "".
    ChooseDefault,
    /// A provider setting, `arg` its key: a switch flips, a choice sets `value`.
    Opt,
    /// unbraid's filter is `arg` ("" none).
    Filter,
    FilterRoutes,
    FilterDirect,
    /// Apps set to Direct stay outside unbraid.
    Outside,
    /// Apps set to Direct pass through unbraid for the filter.
    Through,
    Stats,
    /// Statistics record websites too.
    StatsSites,
    Login,
    Connect,
    Minimised,
    CloseToTray,
    RememberWindow,
    /// The theme named `arg`.
    Theme,
    Tour,
    AddProvider,
    /// Imports a config file: `arg` "wg", "ovpn" or "any", `value` the name it's prefixed with.
    ImportFile,
    Shadowsocks,
    /// Gives saved server `arg`, restored without its keys, its config again.
    Refill,
    /// Opens the FortiGate SSL VPN prompt.
    Fortinet,
    /// Opens the prompt for a proxy on this computer: a new one, or saved server `arg`.
    Socks5,
    /// UDP goes through proxy `arg` too, or no longer.
    ProxyUdp,
    /// The program that runs proxy `arg` is no longer kept on Direct.
    ProxyForget,
    /// Saves filter `arg` ("nextdns" or "own") with the typed value.
    SaveFilter,
    SignOutTailscale,
    TsServer,
    /// Signs in to Tailscale with the auth key typed.
    TsKey,
    /// Sends files to tailnet device `arg` (its Tailscale ID): the file chooser opens.
    SendFiles,
    CancelSend,
    EndLetOut,
    /// Files from the tailnet's devices are taken.
    Receive,
    /// The tailnet's devices reach programs on this computer.
    Incoming,
    /// Copies `arg`.
    Copy,
    /// Opens the sheet of tailnet device `arg` (its Tailscale ID).
    Device,
    Subnets,
    /// The home tunnel pauses on trusted Wi-Fi.
    PauseWifi,
    /// Trusts the Wi-Fi called `arg`, or what's typed with "".
    TrustWifi,
    /// Stops trusting the Wi-Fi called `arg`.
    DistrustWifi,
    DeleteStats,
    /// Provider `arg`'s own limit, as typed.
    Limit,
    /// The port provider `arg`'s tunnels use, as typed.
    Port,
    /// Signs out of provider `arg`.
    SignOut,
    /// Signs provider `arg`'s account in to Proton for its own server list, or ends that sign-in.
    ProtonSignIn,
    ProtonSignOut,
    RenameServer,
    RemoveServer,
    /// Saves the local names typed, in place of those of `arg` ("" for new ones).
    SaveNames,
    /// Deletes the rule for the names `arg`.
    RemoveNames,
    /// The tailnet's own DNS rules answer their names.
    TailnetRules,
    /// Reaching the NetBird network.
    Netbird,
    /// Signs in to NetBird with the browser; opens the page of that sign-in again; gives it up.
    NbLogin,
    NbOpen,
    NbCancel,
    /// Lets NetBird's server answer for names under `arg`, or stops.
    NbSuffix,
    /// The NetBird server, the setup key and this computer's name there, as typed.
    NbServer,
    NbKey,
    NbHost,
    SignOutNetbird,
    /// NetBird's own DNS rules answer their names.
    NetbirdRules,
    /// Checks for a newer version, about once a day.
    Updates,
    /// Copies the report for a bug report.
    Report,
    /// Opens the dialog that saves a backup; picks a backup to restore.
    BackUp,
    Restore,
}

/// What ends a row.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum End {
    #[default]
    None,
    Chevron,
    /// The provider's status dot, in its tone, then a chevron.
    Dot,
    Toggle,
    Radio,
    /// Opens in the browser.
    External,
    Delete,
    /// The route's mark: `value` its code, `hue` its colour.
    Mark,
    /// Key caps: `value`.
    Keys,
    /// A Remove button beside the row's own click: it opens dialog `value`.
    Remove,
    /// The Advanced settings' arrow, turned while open.
    Expand,
}

/// A row's leading icon, in its squircle.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Glyph {
    #[default]
    None,
    VpnKey,
    Hub,
    Home,
    Tunnel,
    Shield,
    Layers,
    Stats,
    Bolt,
    Info,
    File,
    Phone,
    Dns,
    Lan,
    Router,
    Power,
    Routes,
    Sliders,
    Wifi,
    Lock,
}

/// One row of a group.
#[derive(Clone, Debug, PartialEq)]
pub struct Row {
    pub act: Act,
    pub arg: String,
    pub title: String,
    pub sub: String,
    pub icon: Glyph,
    pub end: End,
    /// A switch's state, or whether this choice is the one picked.
    pub checked: bool,
    /// The title in the accent: a call to act.
    pub cta: bool,
    /// The title in the bad ink: it removes something.
    pub danger: bool,
    pub tone: Tone,
    pub value: String,
    /// Two slashes in its mark: it goes through another route first.
    pub via: bool,
    pub hue: i32,
    /// The title starts with the logo, its slash in the accent: "un/braid by Quiet Crafts" is " by Quiet Crafts".
    pub wordmark: bool,
}

impl Default for Row {
    fn default() -> Self {
        row("", "")
    }
}

fn row(title: impl Into<String>, sub: impl Into<String>) -> Row {
    Row {
        act: Act::None,
        arg: String::new(),
        title: title.into(),
        sub: sub.into(),
        icon: Glyph::None,
        end: End::None,
        checked: false,
        cta: false,
        danger: false,
        tone: Tone::Idle,
        value: String::new(),
        via: false,
        hue: 0,
        wordmark: false,
    }
}

impl Row {
    fn act(self, act: Act, arg: impl Into<String>) -> Row {
        Row { act, arg: arg.into(), ..self }
    }
    fn icon(self, icon: Glyph) -> Row {
        Row { icon, ..self }
    }
    fn end(self, end: End) -> Row {
        Row { end, ..self }
    }
    fn switch(self, on: bool) -> Row {
        Row { end: End::Toggle, checked: on, ..self }
    }
    fn choice(self, on: bool) -> Row {
        Row { end: End::Radio, checked: on, ..self }
    }
    fn value(self, value: impl Into<String>) -> Row {
        Row { value: value.into(), ..self }
    }
    fn danger(self) -> Row {
        Row { danger: true, ..self }
    }
    /// A switch that can't be changed here: it shows the state, greyed.
    fn fixed(self) -> Row {
        Row { act: Act::None, ..self }
    }
}

/// Rows under a section's name ("" for a 16 px gap instead), then an error in the bad ink and a caption.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Group {
    pub label: String,
    pub rows: Vec<Row>,
    /// The collapsible Advanced settings: its first row is the head, the others show while it's open, the head then
    /// saying `open_sub`.
    pub advanced: bool,
    pub open_sub: String,
    /// The page's main action under the rows (Add connection), as a tonal button; "" none.
    pub button: String,
    pub error: String,
    pub caption: String,
    /// A sign-in code, on a card over the rows; "" none.
    pub code: String,
}

fn group(label: &str, rows: Vec<Row>) -> Group {
    Group { label: label.into(), rows, ..Group::default() }
}

fn caption(text: impl Into<String>) -> Group {
    Group { caption: text.into(), ..Group::default() }
}

/// The same collapsible group on every page that has settings most people never need, just above its sign-out:
/// closed it sums up what's set, open it lists `rows` under a warning. None without rows.
fn advanced(summary: String, rows: Vec<Row>) -> Option<Group> {
    if rows.is_empty() {
        return None;
    }
    let head = row("Advanced settings", summary).act(Act::Advanced, "").icon(Glyph::Sliders).end(End::Expand);
    Some(Group {
        rows: std::iter::once(head).chain(rows).collect(),
        advanced: true,
        open_sub: "For when something doesn't work. A wrong choice can stop connections".into(),
        ..Group::default()
    })
}

/// A subject on the left: its page's key, its name and icon, and the name of the group it starts ("" if none).
#[derive(Clone, Debug, PartialEq)]
pub struct Subject {
    pub key: String,
    pub title: String,
    pub icon: Glyph,
    pub group: String,
}

const SUBJECTS: [(&str, &str, &str, Glyph); 12] = [
    ("Connections", "providers", "Providers & servers", Glyph::VpnKey),
    ("", "tailscale", "Tailscale", Glyph::Hub),
    ("", "netbird", "NetBird", Glyph::Hub),
    ("", "local", "Local & home access", Glyph::Home),
    ("Safety", "behaviour", "VPN behaviour", Glyph::Tunnel),
    ("", "dns", "Protection", Glyph::Shield),
    ("This app", "desktop", "Desktop", Glyph::Layers),
    ("", "stats", "Statistics", Glyph::Stats),
    ("", "shortcuts", "Keyboard shortcuts", Glyph::Bolt),
    ("", "about", "About & support", Glyph::Info),
    ("", "backup", "Backup and restore", Glyph::Lock),
    ("", "legal", "Legal", Glyph::File),
];

/// A line of the licences page: a licence's title, or a paragraph of its text (the other one empty). Paragraphs are
/// apart, so the page lays out only those in view.
#[derive(Clone, Debug, PartialEq)]
pub struct Licence {
    pub title: String,
    pub text: String,
}

/// A dialog's text field: its name, the hint inside it, what it starts with, whether it hides what's typed, and in a
/// dialog of several fields the line under it while nothing is wrong.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Input {
    pub label: String,
    pub placeholder: String,
    pub value: String,
    pub secret: bool,
    pub hint: String,
}

fn input(label: &str, placeholder: &str, value: impl Into<String>) -> Input {
    Input { label: label.into(), placeholder: placeholder.into(), value: value.into(), ..Input::default() }
}

/// A dialog a page opens, by `key`: a prompt (its message, fields and confirm button), or a bottom sheet (`sheet`) of
/// rows. `confirm` is the confirm button (a sheet's primary button), `other` a second one (title "" none): their title is
/// the text. Under the fields, `hint` while what's typed is [`valid`], `error` while it isn't. `stays`: the sheet stays
/// open after its buttons. The dialog of several fields is the one for local names: its rows are the tunnels to choose
/// from, and [`check_names`] says what's wrong as they're typed.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Dialog {
    pub key: String,
    pub sheet: bool,
    pub title: String,
    pub text: String,
    pub inputs: Vec<Input>,
    pub hint: String,
    pub error: String,
    pub rows: Vec<Row>,
    pub confirm: Row,
    pub other: Row,
    pub stays: bool,
}

fn prompt(key: impl Into<String>, title: impl Into<String>, text: impl Into<String>, confirm: Row) -> Dialog {
    Dialog { key: key.into(), title: title.into(), text: text.into(), confirm, ..Dialog::default() }
}

/// In place of dialog `key`, which would remove what carries a default: why it can't, and Choose default.
fn choose_first(key: impl Into<String>, r: &CarriesDefault) -> Dialog {
    let q = crate::ui::routes::choose_first(r);
    prompt(key, q.title, q.text, row(q.confirm, "").act(Act::ChooseDefault, q.profile))
}

fn sheet(key: impl Into<String>, title: impl Into<String>, text: impl Into<String>, rows: Vec<Row>) -> Dialog {
    Dialog { key: key.into(), sheet: true, title: title.into(), text: text.into(), rows, ..Dialog::default() }
}

/// What Settings reads: the store's setup and accounts, the connection, and what the window keeps about them.
pub struct Inputs<'a> {
    pub setup: &'a Setup,
    pub vpn: &'a VpnState,
    /// Signed-in providers: id → account.
    pub accounts: &'a IndexMap<String, String>,
    /// The pages open, from the subject on the left to the one shown; empty = Providers & servers. It outlives the
    /// screen, so coming back from Add provider lands where the user left.
    pub stack: &'a [String],
    /// A failed action's message (a provider that couldn't release its device, a control server…).
    pub notice: Option<&'a str>,
    /// Providers whose saved server list is under a day old ([`crate::store::Store::countries_fresh`]).
    pub fresh: &'a HashSet<String>,
    /// When each gluetun list was published, epoch seconds ([`crate::store::Store::catalog_dates`]).
    pub list_dates: &'a IndexMap<String, i64>,
    /// Providers whose new key may not reach all their servers yet ([`providers::setting_up`]).
    pub setting_up: &'a HashSet<String>,
    /// The setup the engine runs, and its tunnel tags by route ([`crate::vpn::Live`]).
    pub running: Option<&'a Setup>,
    pub tags: &'a IndexMap<String, String>,
    /// The open provider page's settings ([`provider_opts`]), device slot and plan, read off the window's thread;
    /// empty until read.
    pub opts: &'a [Opt],
    pub device: Option<&'a Device>,
    /// What the open provider page's provider counts in use now, every app's.
    pub in_use: Option<i32>,
    pub plan: Option<&'a str>,
    /// The Tailscale node kept on this computer, even with Tailscale off ([`crate::store::Store::ts_node`]).
    pub ts_node: Option<SignIn>,
    /// The tailnet's devices may reach this computer ([`crate::store::Store::incoming`]).
    pub incoming: bool,
    /// A browser sign-in waits for its page ([`AwaitedLink`]).
    pub ts_waiting: bool,
    /// A browser connects directly for that sign-in ([`crate::let_out`]).
    pub ts_let_out: bool,
    /// A key hasn't signed in after [`KEY_SLOW`] ([`ts_key_waits`]).
    pub ts_key_slow: bool,
    /// The NetBird sign-in under way, or why the last one ended ([`crate::nb_sign_in`]).
    pub nb_sign_in: Option<&'a nb_sign_in::State>,
    /// What NetBird last said, for while it isn't running ([`crate::store::Store::nb_map`]).
    pub nb_saved: Option<&'a NbStatus>,
    /// The last send of files to a tailnet device ([`crate::taildrop::sending`]).
    pub sending: Option<&'a Sending>,
    /// What's typed in the Devices page's search, the device whose sheet is open, as it was last listed, and the last ping
    /// ([`crate::ts_ping::pinging`]).
    pub query: &'a str,
    pub device_open: Option<&'a TsDevice>,
    pub ping: Option<&'a Ping>,
    /// Starting at login ([`crate::autostart::Autostart`]): whether, connecting too, and minimised to the tray.
    pub login: (bool, bool, bool),
    pub theme: Theme,
    pub close_to_tray: bool,
    pub remember_window: bool,
    pub updates: &'a UpdateState,
    /// Whether what was last copied on this page reached the clipboard: the report, or an address.
    pub copied: Option<bool>,
    /// The statistics file's size in bytes ([`crate::stats::size`]).
    pub stats_size: u64,
    /// Where the key that seals the setup sits in a file, home as "~" ([`crate::keyring::in_file`]); none in a keyring.
    pub key_file: Option<&'a str>,
    /// Why the home tunnel's config couldn't be imported.
    pub wg_error: Option<&'a str>,
    /// The network now, and the trusted Wi-Fi the home tunnel is paused on ([`crate::vpn::home_pause`]).
    pub network: &'a Status,
    pub paused_on: Option<&'a str>,
    /// Now, epoch ms.
    pub now: i64,
}

/// The screen: the subjects, the page shown and the dialogs it can open.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct SettingsView {
    /// "Version 3.9.3", over the subjects.
    pub version: String,
    pub subjects: Vec<Subject>,
    /// The subject picked on the left.
    pub subject: String,
    /// The page shown, the line above its title, its title, and whether it has Back.
    pub page: String,
    pub over: String,
    pub title: String,
    pub back: bool,
    /// The provider whose page this is, for its settings; "" elsewhere.
    pub provider: String,
    pub notice: String,
    pub groups: Vec<Group>,
    /// Licences, on their page.
    pub licences: Vec<Licence>,
    pub dialogs: Vec<Dialog>,
    /// The Devices page's sheet, while one is open.
    pub device: Option<DeviceSheet>,
}

/// `stack` as it can show: the page of a provider whose account is gone, or of a proxy that is, falls back to the page
/// under it.
pub fn shown(stack: &[String], accounts: &IndexMap<String, String>, setup: &Setup) -> Vec<String> {
    let mut s = stack.to_vec();
    if s.last().is_some_and(|p| match (p.strip_prefix("provider:"), p.strip_prefix("proxy:")) {
        (Some(id), _) => crate::providers::get(id).is_none() || !accounts.contains_key(id),
        (_, Some(id)) => !setup.servers.iter().any(|v| v.id == id && v.socks5.is_some()),
        _ => false,
    }) {
        s.pop();
    }
    s
}

pub(super) fn routes_word(n: usize) -> String {
    format!("{n} {}", if n == 1 { "route" } else { "routes" })
}

fn signed_in(i: &Inputs) -> Vec<&'static dyn Provider> {
    crate::providers::all().into_iter().filter(|p| i.accounts.contains_key(p.id())).collect()
}

/// unbraid's filter on VPN routes replaces each provider's own blocking: those switches show off, their choice kept.
fn custom_dns(s: &Setup) -> bool {
    !s.prefs.filter.servers().is_empty() && s.prefs.filter.routes
}

pub fn view(i: &Inputs) -> SettingsView {
    let stack = shown(i.stack, i.accounts, i.setup);
    let page = stack.last().cloned().unwrap_or_else(|| "providers".into());
    let subject = stack.first().cloned().unwrap_or_else(|| "providers".into());
    let named = |key: &str| SUBJECTS.iter().find(|s| s.1 == key).map_or("", |s| s.2).to_string();
    let (over, title) = match page.as_str() {
        "notices" => ("Legal".to_string(), "Licences".to_string()),
        p if p.starts_with("provider:") => (
            "Providers & servers".into(),
            crate::providers::get(&p[9..]).map_or_else(String::new, |pr| pr.name().into()),
        ),
        p if p.starts_with("proxy:") => {
            let v = i.setup.servers.iter().find(|v| v.id == p["proxy:".len()..]);
            ("Providers & servers".into(), v.map(|v| v.name()).unwrap_or_default())
        }
        // Over it, the page it was opened from: Protection, Tailscale or NetBird.
        "names" => (named(stack.iter().rev().nth(1).map_or("dns", String::as_str)), "Local names".into()),
        "devices" => (named("tailscale"), "Devices".into()),
        "incoming" => (named("tailscale"), "Incoming connections".into()),
        "nbdevices" => (named("netbird"), "Devices".into()),
        "trusted" => (named("local"), "Trusted Wi-Fi".into()),
        p => ("Settings".into(), named(p)),
    };
    let (groups, dialogs) = match page.as_str() {
        "providers" => providers_page(i),
        p if p.starts_with("provider:") => provider_page(i, &p[9..]),
        p if p.starts_with("proxy:") => proxy_page(i, &p["proxy:".len()..]),
        "tailscale" => tailscale_page(i),
        "devices" => devices_page(i),
        "incoming" => (incoming_page(), vec![]),
        "netbird" => netbird_page(i),
        "nbdevices" => nb_devices_page(i),
        "local" => local_page(i),
        "trusted" => trusted_page(i),
        "behaviour" => behaviour_page(i),
        "dns" => dns_page(i),
        "names" => local_names_page(i),
        "backup" => (backup_page(), vec![]),
        "stats" => stats_page(i),
        "legal" => (legal_page(), vec![]),
        "desktop" => (desktop_page(i), vec![]),
        "about" => (about_page(i), vec![]),
        // Shortcuts are the window's own list; licences are below.
        _ => (vec![], vec![]),
    };
    let quiet = ["legal", "notices", "desktop", "shortcuts"].contains(&page.as_str());
    SettingsView {
        version: format!("Version {VERSION_NAME}"),
        subjects: SUBJECTS
            .iter()
            .map(|(g, key, title, icon)| Subject {
                key: key.to_string(),
                title: title.to_string(),
                icon: *icon,
                group: g.to_string(),
            })
            .collect(),
        subject,
        back: stack.len() > 1,
        provider: page.strip_prefix("provider:").unwrap_or_default().into(),
        notice: if quiet { String::new() } else { i.notice.unwrap_or_default().into() },
        licences: if page == "notices" { notices() } else { vec![] },
        page,
        over,
        title,
        groups,
        dialogs,
        device: device_sheet(i),
    }
}

/// Whether dialog `key` can save `a`, what's typed in its first field.
pub fn valid(key: &str, a: &str) -> bool {
    match key {
        "filter:own" => own_dns(a).is_some(),
        "filter:nextdns" => {
            !Filter { id: Some("nextdns".into()), value: a.into(), ..Filter::default() }.servers().is_empty()
        }
        "tsserver" => a.trim().is_empty() || ts_login::control(a).is_some(),
        "tskey" | "nbkey" => !a.trim().is_empty(),
        "nbserver" => nb_server_typed(a).is_some(),
        "nbname" => a.trim().is_empty() || ts_login::computer_name(a).is_some(),
        "subnets" => home_subnets(a).is_some(),
        "wifi" => wifi_name(a),
        k if k.starts_with("limit:") => a.is_empty() || a.parse::<i32>().is_ok_and(|n| (1..=999).contains(&n)),
        k if k.starts_with("port:") => crate::providers::get(&k["port:".len()..]).is_some_and(|p| takes_port(p, a)),
        k if k.starts_with("server:") => !clean_name(a, NAME).is_empty(),
        _ => true,
    }
}

/// What a dialog's field keeps of what's typed: a limit's digits (three at most) or a port's (five), a server's name
/// (40 characters), a filter's profile or addresses (600). A local name (255: 253, a final dot and one more) and its
/// server's address (40) keep more than either can have, so what's pasted is refused rather than cut to something that
/// happens to be valid.
pub fn clean(key: &str, text: &str) -> String {
    match key {
        k if k.starts_with("limit:") => text.chars().filter(char::is_ascii_digit).take(3).collect(),
        k if k.starts_with("port:") => text.chars().filter(char::is_ascii_digit).take(5).collect(),
        k if k.starts_with("server:") => take_graphemes(text, NAME), // cleaned once saved: a space may be typed
        k if k.starts_with("filter:") => text.chars().take(600).collect(),
        "names" => text.chars().take(255).collect(),
        "wifi" => text.chars().take(64).collect(),
        "address" => text.chars().take(40).collect(),
        _ => text.into(),
    }
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;
    use crate::dns_rules::canonical;
    use crate::model::{Location, OwnServer, WgPeer};

    pub(super) struct World {
        pub(super) setup: Setup,
        pub(super) accounts: IndexMap<String, String>,
        pub(super) stack: Vec<String>,
        pub(super) vpn: VpnState,
        pub(super) opts: Vec<Opt>,
        pub(super) login: (bool, bool, bool),
        pub(super) size: u64,
        pub(super) sending: Option<Sending>,
        pub(super) query: String,
        pub(super) device_open: Option<TsDevice>,
        pub(super) ping: Option<Ping>,
        pub(super) ts_node: Option<SignIn>,
        pub(super) incoming: bool,
        pub(super) ts_waiting: bool,
        pub(super) ts_let_out: bool,
        pub(super) ts_key_slow: bool,
        pub(super) nb_sign_in: Option<nb_sign_in::State>,
        pub(super) nb_saved: Option<NbStatus>,
        pub(super) network: Status,
        pub(super) paused_on: Option<String>,
        pub(super) updates: UpdateState,
        pub(super) copied: Option<bool>,
    }

    impl World {
        pub(super) fn new() -> World {
            let lab = WgPeer::new(
                "Home lab",
                "k",
                vec!["10.8.0.2/32".into()],
                "k",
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
                apps: [("firefox", "us"), ("spotify", "it")]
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
            World {
                setup,
                accounts: [("nord".to_string(), "{}".to_string())].into_iter().collect(),
                stack: vec![],
                vpn: VpnState::default(),
                opts: vec![],
                login: (false, true, true),
                size: 0,
                sending: None,
                query: String::new(),
                device_open: None,
                ping: None,
                ts_node: None,
                incoming: false,
                ts_waiting: false,
                ts_let_out: false,
                ts_key_slow: false,
                nb_sign_in: None,
                nb_saved: None,
                network: Status::default(),
                paused_on: None,
                updates: UpdateState::default(),
                copied: None,
            }
        }

        pub(super) fn at(mut self, stack: &[&str]) -> World {
            self.stack = stack.iter().map(|s| s.to_string()).collect();
            self
        }

        pub(super) fn view(&self) -> SettingsView {
            let (fresh, dates, setting_up, tags) =
                (["nord".to_string()].into_iter().collect(), IndexMap::new(), HashSet::new(), IndexMap::new());
            view(&Inputs {
                setup: &self.setup,
                vpn: &self.vpn,
                accounts: &self.accounts,
                stack: &self.stack,
                notice: Some("Couldn't reach the control server"),
                fresh: &fresh,
                list_dates: &dates,
                setting_up: &setting_up,
                running: None,
                tags: &tags,
                opts: &self.opts,
                device: None,
                in_use: None,
                plan: None,
                ts_node: self.ts_node,
                incoming: self.incoming,
                ts_waiting: self.ts_waiting,
                ts_let_out: self.ts_let_out,
                ts_key_slow: self.ts_key_slow,
                nb_sign_in: self.nb_sign_in.as_ref(),
                nb_saved: self.nb_saved.as_ref(),
                sending: self.sending.as_ref(),
                query: &self.query,
                device_open: self.device_open.as_ref(),
                ping: self.ping.as_ref(),
                login: self.login,
                theme: Theme::System,
                close_to_tray: true,
                remember_window: true,
                updates: &self.updates,
                copied: self.copied,
                stats_size: self.size,
                key_file: None,
                wg_error: None,
                network: &self.network,
                paused_on: self.paused_on.as_deref(),
                now: 0,
            })
        }
    }

    pub(super) fn titles(g: &Group) -> Vec<&str> {
        g.rows.iter().map(|r| r.title.as_str()).collect()
    }

    /// What each dialog accepts, and keeps of what's typed.
    #[test]
    fn dialog_fields() {
        assert!(valid("limit:nord", "") && valid("limit:nord", "12") && !valid("limit:nord", "0"));
        assert_eq!("123", clean("limit:nord", "1a2b34"));
        assert!(valid("port:ivpn", "12345") && !valid("port:ivpn", "20000") && !valid("port:ivpn", ""));
        assert!(!valid("port:nord", "12345"), "its servers take the listed ports only");
        assert_eq!("12345", clean("port:ivpn", " 12 3456"));
        assert!(
            valid("tsserver", "")
                && valid("tsserver", " https://hs.example.com:8080/x ")
                && !valid("tsserver", "http://hs.example.com")
                && !valid("tsserver", "https://hs.example.com:65536")
        );
        assert!(!valid("tskey", " ") && valid("tskey", "tskey-auth-1"));
        assert!(valid("filter:own", "tls://dns.example.com") && !valid("filter:own", "dns.example.com"));
        assert!(valid("filter:own", "9.9.9.9, tls://dns.example.com") && !valid("filter:own", "9.9.9.9, nope"));
        let three = ["a", "b", "c"].map(|c| format!("https://{}.example.com/dns-query", c.repeat(60))).join(", ");
        assert!(three.len() > 200 && valid("filter:own", &three));
        assert_eq!(three, clean("filter:own", &three));
        assert!(valid("filter:nextdns", "abc123") && !valid("filter:nextdns", "abc 123"));
        assert!(!valid("server:s1", "  ") && valid("server:s1", "VPS"));
        assert_eq!(40, clean("server:s1", &"x".repeat(50)).len());
        assert!(!valid("server:s1", "\u{202E} \u{200F}"), "nothing left to show");
        assert_eq!("My ", clean("server:s1", "My "), "a name still being typed");
        // A local name is kept whole, or stays too long to be one, also when it would be cut at a dot.
        let long = "printers.third-floor.north-building.barcelona-campus.corp.example-company.com";
        assert_eq!(long, clean("names", long));
        let labels = [63, 63, 63, 61].map(|n| "a".repeat(n)).join(".");
        assert_eq!(Some(labels.clone()), canonical(&clean("names", &format!("{labels}."))));
        assert_eq!(None, canonical(&clean("names", &format!("{labels}.b.example"))));
    }

    /// The page's own changes: Tailscale, LAN, the home tunnel, the device-name suffix and the filter's choices.
    #[test]
    fn changes() {
        let s = Setup::default();
        assert!(set_tailscale(&s, true).home.tailscale);
        assert!(!set_lan(&s, false).prefs.lan);
        assert!(!s.prefs.direct_ping && set_direct_ping(&s, true).prefs.direct_ping);
        assert_eq!(Some("hs.example".to_string()), allow_suffix(&s, "hs.example", true).home.ts_suffix_allowed);
        assert_eq!(
            None,
            allow_suffix(&allow_suffix(&s, "hs.example", true), "hs.example", false).home.ts_suffix_allowed
        );
        let f = save_filter(&s, "nextdns", " abc123 ").prefs.filter;
        assert_eq!((Some("nextdns"), "abc123"), (f.id.as_deref(), f.value.as_str()));
        assert!(set_filter_direct_apps(&set_filter_direct(&s, true), true).prefs.filter.direct_apps);
        assert_eq!(None, set_filter(&save_filter(&s, OWN, "9.9.9.9"), None).prefs.filter.id);
    }
}
