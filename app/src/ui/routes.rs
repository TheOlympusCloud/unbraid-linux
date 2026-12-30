//! The Routes page: where each route goes out, the default route and the connection.

use crate::APP;
use crate::compiler::MISSING_DEFAULT;
use crate::exit_check::ExitReport;
use crate::model::{BLOCK, CarriesDefault, DIRECT, Home, Route, Server, Setup};
use crate::nb_status::NbStatus;
use crate::providers;
use crate::sites;
use crate::stats;
use crate::ui::picker::NORD_GROUPS;
use crate::ui::profiles::{UseBarView, use_bar};
use crate::ui::stats::rate;
use crate::ui::websites::count as sites_count;
use crate::ui::{drop_removes, route_refused};
use crate::updates::{self, UpdateState};
use crate::vpn::{self, Ask, MISSING_APPS, Phase, TsNode, VpnState, vpn_on};
use indexmap::{IndexMap, IndexSet};
use std::collections::HashSet;

/// An installed app as Routes needs it: its key, its name, and the apps that run as one program with it (`group`,
/// empty when none).
#[derive(Clone, Debug, Default, PartialEq)]
pub struct App {
    pub pkg: String,
    pub label: String,
    pub system: bool,
    pub group: Vec<String>,
}

impl App {
    /// The app whose route this one takes in `s`: its group's first with an exception, when that isn't itself.
    pub fn follows(&self, s: &Setup) -> Option<&str> {
        self.group.iter().find(|g| s.apps.contains_key(*g)).filter(|g| **g != self.pkg).map(String::as_str)
    }
}

/// What Routes reads: the store's setup, the connection, and what the window keeps about them.
pub struct Inputs<'a> {
    pub setup: &'a Setup,
    /// The profile shown on Routes and Apps when it isn't the one in use; none = the one in use.
    pub viewing: Option<&'a str>,
    pub vpn: &'a VpnState,
    /// The setup the engine runs, which `setup`'s newest changes may not have reached yet; none while it runs none.
    pub running: Option<&'a Setup>,
    /// The newest start or stop the connection hasn't taken up yet ([`crate::vpn::Live::asked`]).
    pub asked: Option<Ask>,
    /// The profile being switched to, until the engine runs it.
    pub switching: Option<&'a str>,
    /// A switch the engine refused: the profile asked for, and the one still in use.
    pub refused: Option<(&'a str, Option<&'a str>)>,
    /// A switch by network that didn't happen, while it still holds: why ([`crate::auto_switch::NotSwitched`]).
    pub not_switched: Option<&'a str>,
    /// The trusted Wi-Fi the home tunnel is paused on ([`crate::vpn::home_pause`]).
    pub paused_on: Option<&'a str>,
    /// The installed apps, once listed (empty before).
    pub apps: &'a [App],
    /// What each route's exit reported, by route id.
    pub exits: &'a IndexMap<String, ExitReport>,
    /// Exits are still being asked: a route with no answer yet says it is being checked.
    pub asking: bool,
    /// Providers whose new key may not reach all their servers yet ([`providers::setting_up`]).
    pub setting_up: &'a HashSet<String>,
    /// IVPN's key change is saved but unfinished ([`providers::ivpn::key_pending`]).
    pub key_pending: bool,
    /// The tailnet's domain as Tailscale reported it: a website it answers isn't on its route.
    pub tailnet: Option<&'a str>,
    /// Live speeds; read while statistics are recorded.
    pub live: Option<&'a stats::Live>,
    pub updates: &'a UpdateState,
    /// Now, in epoch ms: the connection's clock and a pause's ring.
    pub now: i64,
}

/// The address a route's exit reported, a check under way, or one that failed; empty `text` shows nothing.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct ExitLine {
    pub text: String,
    /// `text` is an address.
    pub ip: bool,
    /// The check failed: said quietly, with an info mark.
    pub failed: bool,
}

/// What an item of a route's menu or sheet, or of the power sheet, does.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Act {
    #[default]
    ChangeLocation,
    Rename,
    /// Opens the route's domains and networks, which it carries for every app.
    Destinations,
    MakeDefault,
    MakeDirectDefault,
    /// Opens the picker for the default route of a profile ([`Question::profile`]).
    ChooseDefault,
    AssignInApps,
    /// Opens the settings of the proxy the route goes through.
    ProxySettings,
    Remove,
    Drop,
    Pause,
    Disconnect,
}

/// One item of a menu or a sheet. `danger` ones are in the bad ink (and a menu sets them apart); `minutes` for a pause.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct RouteAction {
    pub act: Act,
    pub text: String,
    pub danger: bool,
    pub minutes: i32,
    /// Asked first, when it moves or removes something.
    pub ask: Option<Question>,
}

/// What a prompt asks before an action: its words, and what its yes does.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Question {
    pub title: String,
    pub text: String,
    pub confirm: String,
    pub danger: bool,
    pub act: Act,
    /// For [`Act::ChooseDefault`]: the saved profile whose default it is, "" for the setup in use.
    pub profile: String,
}

/// Said instead of removing what carries a default: nothing picks another one by itself, the user chooses it.
pub fn choose_first(r: &CarriesDefault) -> Question {
    Question {
        title: "Choose another default first".into(),
        text: r.text(),
        confirm: "Choose default".into(),
        danger: false,
        act: Act::ChooseDefault,
        profile: if r.live { String::new() } else { r.profiles.first().cloned().unwrap_or_default() },
    }
}

/// A sheet: its title, a line above its actions (`lead`), the actions, a note under them, and an own server's *Check
/// internet access* (`check`: whether it is on).
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Sheet {
    pub title: String,
    pub lead: String,
    pub actions: Vec<RouteAction>,
    pub note: String,
    pub check: Option<bool>,
}

/// An app in a route's stack of icons: its key, for its icon, and the initial shown without one.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct AppMark {
    pub pkg: String,
    pub letter: String,
}

/// A route as Routes shows it: the default route's card, or an exception's row. Direct and Block are no routes: no code,
/// no colour.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct RouteCard {
    /// The route's id, [`DIRECT`] or [`BLOCK`].
    pub id: String,
    pub direct: bool,
    pub block: bool,
    pub code: String,
    pub hue: i32,
    pub name: String,
    pub place: String,
    /// The code of the route it goes through first, "?" once that is gone; "" with none. Its mark has two slashes then.
    pub entry: String,
    /// It can't go through that route: the code is in the bad ink.
    pub entry_bad: bool,
    /// What a screen reader says of it: ", via Netherlands, one tunnel".
    pub entry_said: String,
    /// The default route's server and its load while connected: "nl1256 · 9% load".
    pub server: String,
    /// Who it carries: "All other apps · 8" or "8 apps · 2 chosen" on the default route, the apps and websites on an
    /// exception.
    pub apps_label: String,
    /// No app or website uses it: its label is dim.
    pub no_apps: bool,
    /// Only websites use it: their mark stands where the apps' icons would.
    pub sites_only: bool,
    /// The first five apps' icons.
    pub apps: Vec<AppMark>,
    /// Apps past those five: "+N".
    pub more: i32,
    pub exit: ExitLine,
    /// Why it carries nothing now, in the bad ink; "" when it does.
    pub warning: String,
    /// Something about it that needs nothing from the user, dim; "" for none, and under a warning.
    pub note: String,
    /// An IPv6 exit address, which takes a line of its own under the row.
    pub wide: bool,
    /// What its right click offers.
    pub menu: Vec<RouteAction>,
    /// What a click on it opens.
    pub sheet: Sheet,
}

/// One exit in the Exits card: the route, its place, its download now (while recorded) and the address it reported.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct ExitRow {
    pub code: String,
    /// Two slashes in its mark: it goes through another route first.
    pub via: bool,
    pub hue: i32,
    pub name: String,
    pub place: String,
    pub speed: String,
    pub exit: ExitLine,
}

/// The home network's row: what it reaches and how, and Tailscale's sign-in link while it asks for one.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct HomeRow {
    /// The page of Settings a click opens; "" none.
    pub opens: String,
    /// Its subnets and domains, else "Your tailnet" or "Home tunnel".
    pub title: String,
    pub sub: String,
    pub login_url: String,
    /// Connected: its mark in its colour.
    pub lit: bool,
}

/// Everything Routes shows.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct RoutesView {
    pub overline: String,
    pub phase: Phase,
    /// A profile switch is under way: the band and the button show it as a connect.
    pub switching: bool,
    /// The band's first line (the connection's clock while on), in the case written: the screen sets it in capitals.
    pub status: String,
    pub title: String,
    pub sub: String,
    /// `sub` is the connection's error.
    pub sub_bad: bool,
    /// The connection was lost and is tried again: shown as no protection, not as a connect.
    pub lost: bool,
    /// What a click on the band or the power button does, for screen readers.
    pub label: String,
    /// The power button opens Pause and Disconnect; otherwise it connects.
    pub power_menu: bool,
    /// A timed pause: the ring and how much of it is left (1 to 0).
    pub paused_ring: bool,
    pub paused_left: f32,
    /// Live speeds while statistics are recorded: value and unit, down then up.
    pub speeds: bool,
    pub down: String,
    pub down_unit: String,
    pub up: String,
    pub up_unit: String,
    /// A switch the engine refused, said once with Try again; empty when none.
    pub refused: String,
    /// The profile Try again switches to.
    pub retry: String,
    /// Why a switch by network didn't happen, with Switch; empty when none.
    pub not_switched: String,
    /// A profile shown but not in use: what Use would switch to.
    pub use_bar: Option<UseBarView>,
    /// An empty profile's default route, not chosen yet.
    pub not_set: bool,
    /// The default names a route that no longer exists: another one to choose, in place of its row.
    pub default_missing: bool,
    /// Apps on a route that no longer exists, said once with Follow default; "" when none.
    pub missing_apps: String,
    /// Websites on a route that no longer exists, said once with Remove; "" when none.
    pub missing_sites: String,
    /// A newer unbraid is out, or whether to check for one, asked once; "" when neither. Its button is `update_action`.
    pub update: String,
    pub update_action: String,
    pub default_route: RouteCard,
    pub exceptions: Vec<RouteCard>,
    /// No exception yet, for an app or a website: the note that every app takes the default route.
    pub all_default: bool,
    /// Many Nord locations at once: the note on Nord's limit.
    pub nord_note: bool,
    /// Connected and showing the profile in use: routes in their colours, the exits' addresses.
    pub lit: bool,
    pub exits: Vec<ExitRow>,
    pub home: Option<HomeRow>,
    /// NetBird is a home of its own, under the other.
    pub netbird: Option<HomeRow>,
    /// Pause or disconnect, from the power button.
    pub power: Sheet,
}

fn count(n: usize) -> String {
    if n == 1 { "1 app".into() } else { format!("{n} apps") }
}

/// The default route's line: how many apps use it (`total`, none before the apps are listed) and how many of them chose
/// it (`chosen`); the rest follow the default and move with it.
pub fn default_label(total: Option<usize>, chosen: usize) -> String {
    match total {
        None => "All other apps".into(),
        Some(n) if chosen == 0 => format!("All other apps · {n}"),
        Some(n) => format!("{} · {chosen} chosen", count(n)),
    }
}

/// What becomes of `n` website rules on a route that is removed.
fn sites_text(n: usize) -> String {
    let gone = match n {
        0 => return String::new(),
        1 => "1 website rule is".into(),
        n => format!("{n} website rules are"),
    };
    format!(" {gone} removed. A broader rule like Direct or Block takes over. Otherwise the app's route applies.")
}

/// The website rules on routes `gone`, in every profile; the one in use counts once.
fn site_count(s: &Setup, gone: &IndexSet<String>) -> usize {
    let on = |sites: &IndexMap<String, String>| sites.values().filter(|r| gone.contains(*r)).count();
    on(&s.sites)
        + s.profiles.iter().filter(|p| Some(&p.name) != s.profile.as_ref()).map(|p| on(&p.sites)).sum::<usize>()
}

/// The routes left with no way out when routes `gone`, which they go through first, are removed.
pub(super) fn cut_off(s: &Setup, gone: &IndexSet<String>) -> String {
    let through = |r: &&Route| !gone.contains(&r.id) && r.via.as_ref().is_some_and(|v| gone.contains(v));
    let left: Vec<String> = s.routes.iter().filter(through).map(Route::name).collect();
    let it = if gone.len() == 1 { "it" } else { "one of them" };
    let (go, whose) = match left.len() {
        0 => return String::new(),
        1 => ("goes", "its"),
        _ => ("go", "their"),
    };
    let left = left.join(", ");
    format!(" {left} {go} through {it} first: {whose} apps have no internet until you choose another way in Via.")
}

/// Who loses a choice when routes `gone` are removed: how many apps are on one in the setup in use, how many website rules
/// in any profile, the saved profiles that list one, and the routes that go through one first.
pub(super) fn affected(s: &Setup, gone: &IndexSet<String>) -> String {
    let (it, goes) = if gone.len() == 1 { ("it", "It also goes") } else { ("one of them", "They also go") };
    let mut t = match s.apps.values().filter(|r| gone.contains(*r)).count() {
        0 => format!("No app chose {it}."),
        1 => format!("1 app chose {it} and follows the default route from now on."),
        n => format!("{n} apps chose {it} and follow the default route from now on."),
    };
    t += &sites_text(site_count(s, gone));
    let others = also_in(s, gone);
    if !others.is_empty() {
        t += &format!(" {goes} from {}.", others.join(", "));
    }
    t + &cut_off(s, gone)
}

/// What is said of routes `gone` when the server or the Tailscale they go through is removed; none when there are none.
pub fn gone_text(s: &Setup, gone: &IndexSet<String>) -> Option<String> {
    let what = match gone.len() {
        0 => return None,
        1 => "The route through it is removed.",
        _ => "The routes through it are removed.",
    };
    Some(format!("{what} {}", affected(s, gone)))
}

/// Asked before removing route `id`, said once a command did it.
pub fn remove_text(s: &Setup, id: &str) -> String {
    let gone = IndexSet::from([id.to_string()]);
    let lost = s.apps.values().chain(s.sites.values()).any(|r| r == id) || !also_in(s, &gone).is_empty();
    let again = if lost { " You can add the route again, but not those choices." } else { "" };
    affected(s, &gone) + again
}

/// Asked before taking a route out of profile `draft`, not in use, where `chose` apps and `sites` websites are on it;
/// `removes`: [`unlisted_text`], when no other profile and not the setup in use lists it.
fn drop_text(draft: &str, chose: usize, sites: usize, removes: Option<String>) -> String {
    let apps = match chose {
        0 => format!("No app in {draft} chose it."),
        1 => format!("In {draft}, 1 app that chose it follows {draft}'s default route from now on."),
        n => format!("In {draft}, {n} apps that chose it follow {draft}'s default route from now on."),
    };
    let route = removes.unwrap_or_else(|| "The route stays for other profiles.".into());
    format!("{apps}{} {route}", sites_text(sites))
}

/// Said of route `id` when it leaves the last profile that lists it, with `s` as it is before.
pub fn unlisted_text(s: &Setup, id: &str) -> String {
    format!("No other profile lists this route, so it is removed.{}", cut_off(s, &IndexSet::from([id.to_string()])))
}

/// The action that takes a route out of profile `draft`: the route itself goes when no other profile lists it.
pub fn drop_label(draft: &str, removes: bool) -> String {
    if removes { "Remove route".into() } else { format!("Remove from {draft}") }
}

/// Asked before a new default (`to`, none = Direct) moves `n` apps that follow the default.
pub fn move_text(n: usize, to: Option<&str>) -> String {
    let who = if n == 1 { "1 app that follows".to_string() } else { format!("{n} apps that follow") };
    let to = to.map_or_else(|| "use Direct (no VPN).".into(), |t| format!("move to {t}."));
    format!("{who} the default will {to} Apps that chose a route keep it.")
}

/// `n` apps whose chosen route no longer exists: offline until they get another.
pub fn missing_apps_text(n: usize) -> String {
    let (who, them) = if n == 1 {
        ("1 app uses a route that no longer exists, so it's".to_string(), "it")
    } else {
        (format!("{n} apps use a route that no longer exists, so they're"), "them")
    };
    format!("{who} offline. Choose a route for {them}.")
}

/// The card about newer versions and its button: one that is out, until it is dismissed, or the question whether to check.
fn update_card(u: &UpdateState) -> (String, String) {
    match u.card() {
        Some(r) => (format!("Version {r} is out. {}", updates::NEWS), "Download".into()),
        None if !u.asked => (
            format!(
                "{APP} can check for new versions. About once a day it asks GitHub for the newest version number, over your normal connection, so GitHub sees your own IP address."
            ),
            "Turn on".into(),
        ),
        None => Default::default(),
    }
}

/// `n` websites whose route no longer exists: blocked until they get another.
pub fn missing_sites_text(n: usize) -> String {
    let (who, them) = if n == 1 {
        ("1 website is on a route that no longer exists, so it's".to_string(), "it")
    } else {
        (format!("{n} websites are on a route that no longer exists, so they're"), "them")
    };
    format!("{who} blocked. Remove {them}, or choose a route on Apps.")
}

/// The Tailscale exit device route `r` goes through, while Tailscale runs and says it is offline: the route's apps have
/// no internet until it is back.
pub fn offline_exit<'a>(vpn: &'a VpnState, r: Option<&Route>) -> Option<&'a TsNode> {
    let r = r?;
    let ip = r.ts_exit.as_ref()?;
    let used = vpn.ts_state.as_deref() == Some("Running") && vpn.servers.get(&r.id).is_some_and(|s| s.host == *ip);
    vpn.ts_exit_nodes.iter().find(|n| used && n.ip == *ip && !n.online)
}

/// Whether NetBird's server takes this computer no longer. A replacement key may already be accepted while the first map
/// (and its DNS rules) still waits.
pub fn nb_login_refused(h: &Home, nb: Option<&NbStatus>) -> bool {
    nb.is_some_and(|n| n.needs_login) || h.nb_refused && !nb.is_some_and(|n| n.state == "starting" && n.registered)
}

/// Why route `r`, through a NetBird exit node, is offline until this computer signs in: signed out, or its server takes it
/// no longer. Known without connecting (`nb`: the running client).
fn nb_sign_in_warning(h: &Home, r: &Route, nb: Option<&NbStatus>) -> Option<String> {
    r.nb_exit.as_ref()?;
    let why = if !h.netbird_ready() {
        "This computer isn't signed in to NetBird: its apps have no internet. Sign in under Settings › NetBird."
    } else if nb_login_refused(h, nb) {
        "NetBird's server refused this computer: its apps have no internet. Sign in again under Settings › NetBird."
    } else {
        return None;
    };
    Some(why.into())
}

/// Whether route `r` is through a NetBird exit node in the engine now that NetBird, running, no longer offers: it was
/// removed, or this computer may not use it.
pub fn nb_exit_gone(vpn: &VpnState, r: &Route) -> bool {
    let Some(id) = nb_used(vpn, r) else { return false };
    vpn.nb.as_ref().is_some_and(|n| n.running() && n.exit_nodes.iter().all(|e| e.id != *id))
}

/// The NetBird exit node route `r` goes through in the engine now.
fn nb_used<'a>(vpn: &VpnState, r: &'a Route) -> Option<&'a String> {
    r.nb_exit.as_ref().filter(|id| vpn.servers.get(&r.id).is_some_and(|s| s.host == **id))
}

/// Why a Tailscale exit device carries nothing: Tailscale is signed out or stopped, or the device is offline or no longer
/// offered.
enum Down<'a> {
    Tailscale,
    Offline(&'a TsNode),
    Gone,
}

/// Why route `r`, through a Tailscale exit device in the engine now, has no internet. A device typed by its name isn't
/// looked for in the list.
fn ts_exit_down<'a>(vpn: &'a VpnState, r: &Route) -> Option<Down<'a>> {
    let ip = r.ts_exit.as_ref().filter(|ip| vpn.servers.get(&r.id).is_some_and(|s| s.host == **ip))?;
    if vpn.ts_down() {
        return Some(Down::Tailscale);
    }
    if let Some(n) = offline_exit(vpn, Some(r)) {
        return Some(Down::Offline(n));
    }
    let gone = vpn.ts_state.as_deref() == Some("Running")
        && ip.parse::<std::net::Ipv4Addr>().is_ok()
        && vpn.ts_exit_nodes.iter().all(|n| n.ip != *ip);
    gone.then_some(Down::Gone)
}

/// Why route `r`, through an exit device in the engine now, has no internet: Tailscale is signed out or stopped, NetBird
/// couldn't connect, or that device is offline or no longer offered. A Tailscale device typed by its name isn't looked for
/// in the list, nor is a NetBird one's state: a working peer may connect only on its first packet.
fn exit_down(vpn: &VpnState, r: &Route) -> Option<String> {
    if nb_used(vpn, r).is_some() {
        let failed = vpn.nb.as_ref().is_some_and(|n| n.state == "failed" || n.retrying());
        return if failed {
            Some("NetBird couldn't connect: its apps have no internet. Check NetBird in Settings.".into())
        } else {
            nb_exit_gone(vpn, r).then(|| {
                "NetBird doesn't offer this exit node: its apps have no internet. Click to choose another exit.".into()
            })
        };
    }
    Some(match ts_exit_down(vpn, r)? {
        Down::Tailscale => "Tailscale isn't connected: its apps have no internet. Check Tailscale in Settings.".into(),
        Down::Offline(n) => {
            format!("{} is offline: its apps have no internet. Click to choose another exit.", n.name)
        }
        Down::Gone => {
            "Tailscale doesn't offer this exit node: its apps have no internet. Click to choose another exit.".into()
        }
    })
}

/// Whether route `r` has no exit to ask now: its tunnel is silent ([`VpnState::silent`]), or its exit device is down
/// and may come back on another connection.
pub fn silent(vpn: &VpnState, r: &Route) -> bool {
    vpn.silent(r) || exit_down(vpn, r).is_some()
}

/// Whether an exit's answer taken on server `was` still holds for `live`. An own WireGuard server has a key but no
/// provider's address: renaming it leaves its tunnel in place.
fn same_exit(was: Option<&Server>, live: Option<&Server>) -> bool {
    let renamed = |(was, live): (&Server, &Server)| {
        live.ip.is_empty() && !live.public_key.is_empty() && Server { name: live.name.clone(), ..was.clone() } == *live
    };
    was == live || was.zip(live).is_some_and(renamed)
}

/// Route `id`'s answer in `exits`, if it was taken on the engine and server it has now.
fn current_exit<'a>(vpn: &VpnState, exits: &'a IndexMap<String, ExitReport>, id: &str) -> Option<&'a ExitReport> {
    exits.get(id).filter(|r| r.engine == vpn.engine && same_exit(r.server.as_ref(), vpn.servers.get(id)))
}

/// What the last look at each running route's exit found, in the report's fixed words: never an address or a name.
pub fn exit_checks(
    vpn: &VpnState,
    running: Option<&Setup>,
    exits: &IndexMap<String, ExitReport>,
) -> IndexMap<String, &'static str> {
    let label = |r: &Route| {
        match nb_used(vpn, r).zip(vpn.nb.as_ref()) {
            Some((id, nb)) if nb.running() && nb.exit_nodes.iter().all(|n| n.id != *id) => return "withdrawn",
            Some((_, nb)) if nb.state == "failed" => return "offline",
            _ => {}
        }
        match (ts_exit_down(vpn, r), current_exit(vpn, exits, &r.id)) {
            (Some(Down::Gone), _) => "withdrawn",
            (Some(_), _) => "offline",
            _ if vpn.stalled.contains(&r.id) => "stalled",
            (_, None) => "unchecked",
            (_, Some(ExitReport { ip: None, .. })) => "last check failed",
            _ => "address seen",
        }
    };
    let running = running.filter(|_| vpn.phase == Phase::On);
    running.iter().flat_map(|s| s.active_routes()).map(|r| (r.id.clone(), label(r))).collect()
}

/// Why route `r` carries nothing now, on its card: nothing may go to its proxy, its Tailscale exit is down, no
/// server of its provider works on this network, or an own server's or a disguised Mullvad tunnel's check fails. Empty
/// when none.
fn warning(vpn: &VpnState, r: &Route) -> String {
    if let Some(why) = vpn.proxies.get(&r.id) {
        return why.clone();
    }
    match exit_down(vpn, r) {
        Some(why) => why,
        None if vpn.stalled.contains(&r.id) => "Doesn't work on this network".into(),
        None if !vpn.not_answering.contains(&r.id) => String::new(),
        None if r.forti.is_some() => {
            "Not answering. Check the gateway, or turn off Check internet access if it only reaches a private network."
                .into()
        }
        None if r.ss.is_some() => "Not answering. Check the server and its access key.".into(),
        None if r.socks5.is_some() => "Not answering. Check that its proxy has a connection, and its login.".into(),
        None if !r.imported() => format!("{} tunnel isn't answering", r.source()),
        // A provider's downloaded file may simply have expired.
        None => "Not answering. If this file came from a provider, it may have expired: download a new one.".into(),
    }
}

/// Whether it is connected, the engine start, and the active routes with a tunnel that answers.
pub type AskedFor = (bool, i32, Vec<String>);

/// What the exits are asked anew for: a connect, an engine start, or other active routes with a tunnel that answers.
pub fn asked_for(s: &Setup, vpn: &VpnState) -> AskedFor {
    let answering = s.active_routes().into_iter().filter(|r| !silent(vpn, r)).map(|r| r.id.clone()).collect();
    (vpn.phase == Phase::On, vpn.engine, answering)
}

/// Mullvad route `r` as the engine still runs it, while its new location isn't taken up yet: what is known of its exit
/// belongs to the old one.
fn moving<'a>(running: Option<&'a Setup>, r: &Route) -> Option<&'a Route> {
    let ours = |r: &Route| !r.imported() && r.loc.provider == "mullvad";
    running?.route(Some(&r.id)).filter(|was| ours(r) && ours(was) && was.loc != r.loc)
}

/// The note on IVPN route `r` while its key change is `pending`: the tunnel may still work with the old key. Nothing once
/// IVPN refused the account, or while the route has no tunnel: the errors say more then.
fn key_note(vpn: &VpnState, r: &Route, pending: bool) -> String {
    let refused = vpn.stuck.get("ivpn").is_some_and(|account| *account || !vpn.servers.contains_key(&r.id));
    if !pending || r.imported() || r.loc.provider != "ivpn" || refused {
        return String::new();
    }
    format!("IVPN key change pending. {APP} will retry if needed.")
}

/// Server name and, where the provider publishes it, its load: "nl1256 · 9% load". Nothing for an own server: its name
/// is the route's, and nobody says its load.
pub fn server_id(r: &Route, s: &Server) -> String {
    if r.imported() {
        return String::new();
    }
    let name = if r.loc.provider == "nord" {
        s.host.split('.').next().unwrap_or_default().to_string()
    } else {
        s.name.clone()
    };
    let load = s.load >= 0 && providers::get(&r.loc.provider).is_some_and(|p| p.has_load());
    if load { format!("{name} · {}% load", s.load) } else { name }
}

/// Where a route goes out, in words: its kind of own server, or "Nord · P2P · Amsterdam · OpenVPN TCP". `live`, the
/// connection that runs it, tells in which city "Fastest" landed, and what Automatic uses once that isn't WireGuard.
pub fn place(r: &Route, live: Option<&VpnState>) -> String {
    if r.wg.is_some() {
        return "WireGuard".into();
    }
    if r.ovpn.is_some() {
        return "OpenVPN".into();
    }
    if r.ss.is_some() {
        return "Shadowsocks".into();
    }
    if r.forti.is_some() {
        return "FortiGate".into();
    }
    if let Some(p) = &r.socks5 {
        return if p.allow_udp { "SOCKS5 proxy" } else { "SOCKS5 proxy · no UDP" }.into();
    }
    if r.ts_exit.is_some() {
        return "Tailscale exit".into();
    }
    if r.nb_exit.is_some() {
        return "NetBird exit".into();
    }
    let nord = r.loc.provider == "nord";
    // Standard servers say nothing.
    let group = NORD_GROUPS
        .iter()
        .find(|(id, _)| nord && id.is_some() && r.loc.group.as_deref() == *id)
        .map(|(_, label)| label.to_string());
    let city =
        r.loc.pin_name().or_else(|| r.loc.city.clone()).or_else(|| {
            live.and_then(|v| v.servers.get(&r.id)).map(|s| s.city.clone()).filter(|c| !c.trim().is_empty())
        });
    let protocol = if nord { Some(providers::nord::tech(&r.loc)) } else { r.loc.protocol.clone() };
    let tech = match protocol.as_deref() {
        Some("openvpn_udp") => Some("OpenVPN".to_string()),
        Some("openvpn_tcp") => Some("OpenVPN TCP".to_string()),
        _ if live.is_some_and(|v| v.on_tcp.contains(&r.id)) => Some("Using OpenVPN TCP".to_string()),
        _ => None,
    };
    [Some(r.source()), group, Some(city.unwrap_or_else(|| r.loc.anywhere().into())), tech]
        .into_iter()
        .flatten()
        .collect::<Vec<_>>()
        .join(" · ")
}

/// [`place`], unless the route it goes through first is gone.
fn place_in(s: &Setup, r: &Route, live: Option<&VpnState>) -> String {
    if r.via.is_some() && s.route(r.via.as_deref()).is_none() {
        return "Entry route removed".into();
    }
    place(r, live)
}

/// The code of the route `r` goes through first, "?" once that is gone; none when it goes straight to its server.
fn via_code(s: &Setup, r: &Route) -> Option<String> {
    let via = r.via.as_deref()?;
    Some(s.route(Some(via)).map_or_else(|| "?".into(), Route::code))
}

/// What a screen reader says after `r`'s place, as the code alone says little: ", via Netherlands, one tunnel".
fn via_said(s: &Setup, r: &Route) -> String {
    let one = if r.via_native { ", one tunnel" } else { "" };
    r.via.as_deref().and_then(|v| s.route(Some(v))).map(|e| format!(", via {}{one}", e.name())).unwrap_or_default()
}

/// The routes `r` can go through first: straight to their server themselves, and listed by some profile, as apps are
/// offered them. The one it goes through now stays, so the menu can show it.
pub fn via_entries<'a>(s: &'a Setup, r: &Route) -> Vec<&'a Route> {
    let unlisted = s.unlisted(&s.routes.iter().map(|e| e.id.clone()).collect());
    s.routes
        .iter()
        .filter(|e| e.id != r.id && e.via.is_none() && !e.mesh_exit())
        .filter(|e| !unlisted.contains(&e.id) || r.via.as_ref() == Some(&e.id))
        .collect()
}

/// The names of `entries` in the Via menu, by route id: the route and who carries it. Two that read the same also say
/// where they exit ("Netherlands · Nord · Amsterdam") and, when that is the same too, which profiles list them
/// ("Netherlands · Nord · Mobile").
pub fn via_labels(s: &Setup, entries: &[&Route]) -> IndexMap<String, String> {
    let short = |r: &Route| if r.imported() { r.name() } else { format!("{} · {}", r.name(), r.source()) };
    let profiles = s.saved();
    let listed = |r: &Route| {
        let on: Vec<&str> = profiles.iter().filter(|p| p.own().contains(&r.id)).map(|p| p.name.as_str()).collect();
        if on.is_empty() { short(r) } else { format!("{} · {}", short(r), on.join(", ")) }
    };
    let mut names: IndexMap<String, String> = entries.iter().map(|r| (r.id.clone(), short(r))).collect();
    let tiers: [&dyn Fn(&Route) -> String; 2] = [&|r| format!("{} · {}", r.name(), place(r, None)), &listed];
    for tier in tiers {
        let twice: Vec<String> =
            names.values().filter(|n| names.values().filter(|o| o == n).count() > 1).cloned().collect();
        for r in entries {
            if twice.contains(&names[&r.id]) {
                names.insert(r.id.clone(), tier(r));
            }
        }
    }
    names
}

/// App and website names for a small group ("Signal", "Bank A, bank.example"), their counts for a larger one ("7 apps",
/// "7 apps · 2 websites").
pub fn apps_label(pkgs: &[&str], labels: &IndexMap<&str, &str>, sites: &[&str]) -> String {
    match pkgs.len() + sites.len() {
        0 => "No apps assigned".into(),
        1..=3 => pkgs
            .iter()
            .map(|p| {
                labels.get(p).map_or_else(|| p.rsplit('.').next().unwrap_or_default().to_string(), |l| l.to_string())
            })
            .chain(sites.iter().map(|n| sites::shown(n)))
            .collect::<Vec<_>>()
            .join(", "),
        _ => used_by(pkgs.len(), sites.len()),
    }
}

/// How many apps and websites use a route: "2 apps · 1 website", either alone, or "0 apps".
pub fn used_by(apps: usize, sites: usize) -> String {
    match (apps, sites) {
        (_, 0) => count(apps),
        (0, _) => sites_count(sites),
        _ => format!("{} · {}", count(apps), sites_count(sites)),
    }
}

/// What apps have while a lost connection is tried again: none ([`VpnState::offline`]), or the normal one. None while it
/// isn't lost.
pub fn lost(vpn: &VpnState) -> Option<&'static str> {
    let lost = vpn.phase == Phase::Connecting && vpn.error.is_some();
    lost.then_some(if vpn.offline { "Offline" } else { "Unprotected" })
}

/// The band's first line: the connection's state, while on its clock ("Connected · 01:02:03") or how many routes wait for
/// their exit device (`waiting`), when a pause ends.
pub fn status_line(vpn: &VpnState, switching: bool, waiting: usize, now: i64) -> String {
    if switching {
        return "Switching profile".into();
    }
    match vpn.phase {
        Phase::On if waiting > 0 => format!("Connected · {} waiting", super::settings::routes_word(waiting)),
        Phase::On => {
            let s = ((now - vpn.since) / 1000).max(0);
            format!("Connected · {:02}:{:02}:{:02}", s / 3600, s / 60 % 60, s % 60)
        }
        Phase::Connecting if lost(vpn).is_some() => "Connection lost · trying again".into(),
        Phase::Connecting => "Connecting".into(),
        Phase::Off => "Not connected".into(),
        Phase::Paused if vpn.paused_until > 0 => {
            format!("Paused · resumes {}{}", if vpn.paused_about { "about " } else { "" }, clock(vpn.paused_until))
        }
        Phase::Paused => "Paused".into(),
    }
}

/// A time of day, as the desktop's clock shows it: "14:30".
fn clock(ms: i64) -> String {
    chrono::DateTime::from_timestamp_millis(ms)
        .map(|t| t.with_timezone(&chrono::Local).format("%H:%M").to_string())
        .unwrap_or_default()
}

/// How much of a timed pause is left, 1 to 0, for its ring.
pub fn paused_left(vpn: &VpnState, now: i64) -> f32 {
    if vpn.phase != Phase::Paused || vpn.paused_until <= vpn.paused_at {
        return 1.0;
    }
    ((vpn.paused_until - now) as f32 / (vpn.paused_until - vpn.paused_at) as f32).clamp(0.0, 1.0)
}

fn action(act: Act, text: impl Into<String>) -> RouteAction {
    RouteAction {
        act,
        text: text.into(),
        danger: matches!(act, Act::Remove | Act::Drop | Act::Disconnect),
        minutes: 0,
        ask: None,
    }
}

/// Making route `id` the default of `shown`: asked first when that moves apps, those that follow the default.
fn new_default(shown: &Setup, apps: &[App], act: Act, text: &str, id: &str) -> RouteAction {
    let n = apps.iter().filter(|a| shown.follows(&a.pkg) && a.follows(shown).is_none()).count();
    let name = shown.route(Some(id)).map(Route::name);
    let ask = (n > 0).then(|| Question {
        title: format!("Make {} the default?", name.as_deref().unwrap_or("Direct")),
        text: move_text(n, name.as_deref()),
        confirm: "Make default".into(),
        act,
        ..Question::default()
    });
    RouteAction { ask, ..action(act, text) }
}

/// The saved profiles, other than the one in use, that list one of routes `gone`: they go from there too.
fn also_in(s: &Setup, gone: &IndexSet<String>) -> Vec<String> {
    s.saved()
        .into_iter()
        .filter(|p| Some(&p.name) != s.profile.as_ref() && !p.own().is_disjoint(gone))
        .map(|p| p.name)
        .collect()
}

/// What route `id`'s right click offers (`menu`) and what its sheet does, in `shown` (the setup as the profile shown
/// routes it). In a profile not in use (`draft`), nothing shared changes: no rename, and Remove only takes the route
/// out of that profile.
fn route_actions(s: &Setup, shown: &Setup, draft: Option<&str>, apps: &[App], id: &str) -> (Vec<RouteAction>, Sheet) {
    let mut menu = vec![];
    let mut sheet = Sheet::default();
    // A proxy whose program isn't named carries only the apps on it: what would send it more says so instead.
    let unnamed = shown.needs_program(id).map(|text| Question {
        title: "Name its program first".into(),
        text,
        confirm: "Open settings".into(),
        act: Act::ProxySettings,
        ..Question::default()
    });
    let more = |a: RouteAction| RouteAction { ask: unnamed.clone().or(a.ask), ..a };
    let make_default = more(new_default(shown, apps, Act::MakeDefault, "Make default", id));
    if id == DIRECT {
        sheet.title = "Direct".into();
        sheet.lead = "Apps and websites here skip the VPN. Assign them in Apps.".into();
        if shown.default_route != DIRECT {
            menu.push(make_default.clone());
            sheet.actions.push(make_default);
        } else {
            menu.push(action(Act::AssignInApps, "Assign apps to Direct in Apps"));
        }
        return (menu, sheet);
    }
    if id == BLOCK {
        sheet.title = "Block".into();
        sheet.lead =
            "Apps here can't connect to anything through unbraid while unbraid is connected, though names they \
                      ask the system for may still be looked up. No app can look up a website here through unbraid, or \
                      reach it by name. Paused or disconnected, unbraid blocks nothing. Assign them in Apps."
                .into();
        menu.push(action(Act::AssignInApps, "Assign apps to Block in Apps"));
        return (menu, sheet);
    }
    let name = shown.route(Some(id)).map(Route::name).unwrap_or_default();
    sheet.title = name.clone();
    // A Shadowsocks plugin carries TCP only: the engine sends nothing else through it.
    if shown.route(Some(id)).and_then(|r| r.ss.as_ref()).is_some_and(|p| p.plugin.is_some()) {
        sheet.lead = "Calls and other UDP traffic don't go through this server.".into();
    }
    if let Some(p) = shown.route(Some(id)).and_then(|r| r.socks5.as_ref()) {
        sheet.lead = if p.allow_udp {
            "What goes through it is offline while the proxy isn't running."
        } else {
            "What goes through it is offline while the proxy isn't running. Calls, video and other UDP don't work until you \
             allow them in its settings."
        }
        .into();
    }
    menu.push(action(Act::ChangeLocation, "Change location…"));
    sheet.actions.push(action(Act::ChangeLocation, "Change location"));
    if id == shown.default_route {
        let direct = new_default(shown, apps, Act::MakeDirectDefault, "Make Direct the default", DIRECT);
        menu.push(direct.clone());
        sheet.actions.push(direct);
    }
    // A profile not in use edits its own copy of a shared route ([`crate::ui::Ui::set_destinations`]).
    menu.push(more(action(Act::Destinations, "Domains and networks…")));
    sheet.actions.push(more(action(Act::Destinations, "Domains and networks")));
    let on = |m: &IndexMap<String, String>| m.values().filter(|r| *r == id).count();
    let (chose, sites) = (on(&shown.apps), on(&shown.sites));
    // Under Remove: where what is on it goes then.
    let then = |apps: String| if chose > 0 { apps + &sites_text(sites) } else { sites_text(sites) };
    let removal = |title: String, text: String, act: Act| Question {
        title,
        text,
        confirm: "Remove".into(),
        danger: true,
        act,
        ..Question::default()
    };
    if let Some(d) = draft {
        if id != shown.default_route {
            let removes = drop_removes(s, d, id);
            let title = if removes { format!("Remove {name}?") } else { format!("Remove {name} from {d}?") };
            let unlisted = removes.then(|| unlisted_text(s, id));
            let drop = RouteAction {
                ask: Some(removal(title, drop_text(d, chose, sites, unlisted), Act::Drop)),
                ..action(Act::Drop, drop_label(d, removes))
            };
            menu.extend([make_default.clone(), drop.clone()]);
            sheet.actions.extend([make_default, drop]);
            sheet.note = then(format!("Its apps in {d} will use its default route.")).trim_start().into();
        }
        return (menu, sheet);
    }
    // An own server may not reach the internet by design (a home network only): its check is the user's call.
    sheet.check = s.route(Some(id)).filter(|r| r.own_server()).map(Route::checks_internet);
    if s.route(Some(id)).is_some_and(Route::imported) {
        menu.push(action(Act::Rename, "Rename…"));
        sheet.actions.push(action(Act::Rename, "Rename"));
    }
    if s.route(Some(id)).is_some_and(|r| r.socks5.is_some() && r.own.is_some()) {
        menu.push(action(Act::ProxySettings, "Proxy settings…"));
        sheet.actions.push(action(Act::ProxySettings, "Proxy settings"));
    }
    if id != s.default_route {
        let also = also_in(s, &IndexSet::from([id.to_string()])).join(", ");
        let ask = route_refused(s, id)
            .map_or_else(|| removal(format!("Remove {name}?"), remove_text(s, id), Act::Remove), |r| choose_first(&r));
        let remove = |text: String| RouteAction { ask: Some(ask.clone()), ..action(Act::Remove, text) };
        menu.push(make_default.clone());
        menu.push(remove(if also.is_empty() {
            "Remove route".into()
        } else {
            format!("Remove route, also from {also}")
        }));
        sheet.actions.push(make_default);
        sheet.actions.push(remove("Remove route".into()));
        let from = if also.is_empty() { String::new() } else { format!(" It also goes from {also}.") };
        sheet.note = (then("Its apps will use the default route.".into()) + &from).trim_start().into();
    }
    (menu, sheet)
}

/// Pause or disconnect: offered by the power button while connected. With blocking on, a pause takes every app offline.
fn power_sheet(lockdown: bool) -> Sheet {
    let what = if lockdown { "Pause internet for" } else { "Pause" };
    let mut actions: Vec<RouteAction> = [(5, "5 minutes"), (15, "15 minutes"), (60, "1 hour")]
        .iter()
        .map(|(m, label)| RouteAction { minutes: *m, ..action(Act::Pause, format!("{what} {label}")) })
        .collect();
    actions.push(action(Act::Disconnect, "Disconnect"));
    Sheet {
        title: "Pause or disconnect".into(),
        lead: if lockdown {
            "Blocking is on: every app, Direct apps included, is offline while paused."
        } else {
            "While paused, apps use your normal connection."
        }
        .into(),
        actions,
        ..Sheet::default()
    }
}

/// Up to five app icons for `pkgs`, and how many more there are.
fn marks(pkgs: &[&str], labels: &IndexMap<&str, &str>) -> (Vec<AppMark>, i32) {
    let apps = pkgs
        .iter()
        .take(5)
        .map(|p| AppMark {
            pkg: p.to_string(),
            letter: labels
                .get(p)
                .copied()
                .unwrap_or(*p)
                .chars()
                .next()
                .map(|c| c.to_uppercase().collect())
                .unwrap_or_default(),
        })
        .collect();
    (apps, pkgs.len().saturating_sub(5) as i32)
}

/// NetBird's row: what is reached through it, and the page of Settings that has the sign-in or says what failed, else its
/// devices.
fn nb_home_row(h: &Home, nb: Option<&NbStatus>) -> HomeRow {
    let sign_in = !h.netbird_ready() || nb_login_refused(h, nb);
    let sub = match nb {
        _ if sign_in => "Sign-in needed".into(),
        Some(n) if n.state == "failed" || n.retrying() => "Couldn't connect".into(),
        Some(n) if n.running() && n.peers.len() == 1 => "1 device".into(),
        Some(n) if n.running() => format!("{} devices", n.peers.len()),
        Some(n) if n.state == "starting" => "Connecting".into(),
        _ => String::new(),
    };
    let routes = nb.map(|n| n.routes.join(", ")).filter(|r| !r.is_empty());
    let settings = sign_in || nb.is_some_and(|n| n.state == "failed");
    HomeRow {
        opens: if settings { "netbird" } else { "nbdevices" }.into(),
        title: routes.unwrap_or_else(|| "Your NetBird network".into()),
        sub: if sub.is_empty() { "NetBird".into() } else { format!("NetBird · {sub}") },
        login_url: String::new(),
        lit: nb.is_some_and(NbStatus::running),
    }
}

/// Routes as `i` has it: the connection, the default route, the exceptions and the exits.
pub fn view(i: &Inputs) -> RoutesView {
    let (s, vpn) = (i.setup, i.vpn);
    let on = vpn.phase == Phase::On;
    // A profile shown but not in use (a draft): the page shows its routes, the connection stays the live one's.
    let draft = i.viewing.filter(|n| Some(*n) != s.profile.as_deref() && s.profiles.iter().any(|p| p.name == *n));
    let shown = s.view_as(i.viewing);
    let lit = on && draft.is_none();
    let live = lit.then_some(vpn);
    let mut by_route: IndexMap<&str, Vec<&str>> = IndexMap::new();
    for (pkg, route) in &shown.apps {
        by_route.entry(route.as_str()).or_default().push(pkg.as_str());
    }
    // A profile lists its own routes, and routes nothing uses yet (one just added), never another profile's.
    let hidden = s.hidden_routes(draft);
    let mut sites_by: IndexMap<&str, Vec<&str>> = IndexMap::new();
    for (name, route) in sites::applied(&shown, i.tailnet) {
        sites_by.entry(route).or_default().push(name);
    }
    // Direct and Block are built in, not routes: listed once an app or a website in this profile is on them (Direct as
    // the default shows as the card above).
    let used = |id: &str| by_route.contains_key(id) || sites_by.contains_key(id);
    let ids: Vec<&str> = shown
        .routes
        .iter()
        .map(|r| r.id.as_str())
        .chain([DIRECT, BLOCK].into_iter().filter(|id| used(id)))
        .filter(|id| *id != shown.default_route && !hidden.contains(*id))
        .collect();
    let labels: IndexMap<&str, &str> = i.apps.iter().map(|a| (a.pkg.as_str(), a.label.as_str())).collect();
    // The default carries every app not sent elsewhere; its icons show the user's apps before the system's.
    let mut default_apps: Vec<&App> =
        i.apps.iter().filter(|a| shown.route_of(a.follows(&shown).unwrap_or(&a.pkg)) == shown.default_route).collect();
    default_apps.sort_by_key(|a| a.system);
    let default_apps: Vec<&str> = default_apps.iter().map(|a| a.pkg.as_str()).collect();
    let moving = |r: &Route| moving(i.running.filter(|_| lit), r);
    // Refused, the location isn't being changed any more; the error says why.
    let changing = |r: &Route| moving(r).is_some() && vpn.refused != vpn::setup_hash(s);
    let place_now = |r: &Route| place_in(s, moving(r).unwrap_or(r), live);
    // A route's report holds only for the engine and server it was taken on. A route with a tunnel is being checked until
    // its first attempt ends, so its card keeps its size meanwhile. A failed one is said at once, but not as final while
    // more follow: a server that refuses and a tunnel still connecting look the same.
    let exit_of = |id: &str| -> ExitLine {
        if !lit || shown.route(Some(id)).is_some_and(|r| silent(vpn, r) || moving(r).is_some()) {
            return ExitLine::default();
        }
        let report = current_exit(vpn, i.exits, id);
        let tunnel = vpn.servers.contains_key(id) || s.route(Some(id)).is_some_and(Route::mesh_exit);
        match report.and_then(|r| r.ip.clone()) {
            Some(ip) => ExitLine { text: ip, ip: true, failed: false },
            None if report.is_none() && !tunnel => ExitLine::default(),
            None if i.asking && report.is_none() => {
                ExitLine { text: "Checking the exit…".into(), ..Default::default() }
            }
            None if i.asking => ExitLine { text: "No answer through this exit yet".into(), failed: true, ip: false },
            None => ExitLine { text: "Couldn't check this exit's address".into(), failed: true, ip: false },
        }
    };
    let card = |id: &str| -> RouteCard {
        let route = shown.route(Some(id));
        let pkgs = by_route.get(id).cloned().unwrap_or_default();
        let sites = sites_by.get(id).cloned().unwrap_or_default();
        let unused = pkgs.is_empty() && sites.is_empty();
        let (apps, more) = marks(&pkgs, &labels);
        let (menu, sheet) = route_actions(s, &shown, draft, i.apps, id);
        let exit = if route.is_some() { exit_of(id) } else { ExitLine::default() };
        let warned = |r: &Route| match warning(vpn, r) {
            w if w.is_empty() && changing(r) => "Changing location…".into(),
            w => w,
        };
        let nb = vpn.nb.as_ref().filter(|_| lit);
        let warning = route
            .and_then(|r| {
                let signed_out = || nb_sign_in_warning(&s.home, r, nb);
                s.via_problem(r).or_else(signed_out).or_else(|| lit.then(|| warned(r)))
            })
            .unwrap_or_default();
        let note = route
            .filter(|r| lit && warning.is_empty() && s.active_routes().iter().any(|a| a.id == r.id))
            .map(|r| key_note(vpn, r, i.key_pending))
            .unwrap_or_default();
        RouteCard {
            id: id.into(),
            direct: route.is_none() && id != BLOCK,
            block: id == BLOCK,
            code: route.map(Route::code).unwrap_or_default(),
            hue: route.map_or(0, |r| r.hue),
            name: route.map_or_else(|| if id == BLOCK { "Block" } else { "Direct" }.into(), Route::name),
            place: route.map_or_else(|| if id == BLOCK { "No traffic" } else { "Skips the VPN" }.into(), place_now),
            entry: route.and_then(|r| via_code(s, r)).unwrap_or_default(),
            entry_bad: route.is_some_and(|r| s.via_problem(r).is_some()),
            entry_said: route.map(|r| via_said(s, r)).unwrap_or_default(),
            server: String::new(),
            // A route only domains or networks use says which.
            apps_label: match route.map(|r| r.destinations.join(", ")).filter(|d| unused && !d.is_empty()) {
                Some(d) => format!("For every app: {d}"),
                None => apps_label(&pkgs, &labels, &sites),
            },
            no_apps: unused && route.is_none_or(|r| r.destinations.is_empty()),
            sites_only: pkgs.is_empty() && !sites.is_empty(),
            apps,
            more,
            wide: exit.ip && exit.text.contains(':'),
            exit,
            warning,
            note,
            menu,
            sheet,
        }
    };
    let default_route = {
        let route = shown.route(Some(&shown.default_route));
        let server =
            route.and_then(|r| vpn.servers.get(&r.id).filter(|_| lit).map(|sv| server_id(r, sv))).unwrap_or_default();
        RouteCard {
            // Those that chose it stay when the default changes.
            apps_label: default_label(
                (!i.apps.is_empty()).then_some(default_apps.len()),
                default_apps.iter().filter(|a| shown.apps.contains_key(**a)).count(),
            ),
            place: route.map_or_else(|| "No VPN for these apps".into(), place_now),
            server,
            // Its line counts its apps already: no "+N" beside the icons to read against it.
            apps: marks(&default_apps, &labels).0,
            more: 0,
            no_apps: false,
            sites_only: false,
            ..card(&shown.default_route)
        }
    };
    let exceptions: Vec<RouteCard> = ids.iter().map(|id| card(id)).collect();
    let speeds = s.prefs.stats && on;
    let exits = [shown.default_route.as_str()]
        .into_iter()
        .chain(ids.iter().copied())
        .collect::<IndexSet<_>>()
        .into_iter()
        .filter_map(|id| shown.route(Some(id)))
        .map(|r| ExitRow {
            code: r.code(),
            via: r.via.is_some(),
            hue: r.hue,
            name: r.name(),
            place: place_now(r),
            speed: i
                .live
                .filter(|_| speeds)
                .and_then(|l| l.down.get(&stats::id_in(&r.id, &shown)))
                .and_then(|d| d.last())
                .map(|b| rate(*b as i64))
                .map(|(v, u)| format!("{v} {u}"))
                .unwrap_or_default(),
            exit: exit_of(&r.id),
        });
    let home = (s.home.tailscale || s.home.wg.is_some()).then(|| {
        // Paused, the home tunnel isn't used: the row says where its traffic goes instead.
        let paused = i.paused_on.map(|wifi| format!("Home tunnel paused · Direct on {wifi}"));
        let via = match (s.home.tailscale, paused) {
            (true, None) => "Tailscale".into(),
            (true, Some(p)) => format!("Tailscale · {p}"),
            (false, Some(p)) => p,
            (false, None) => format!(
                "WireGuard · {}",
                s.home
                    .wg
                    .as_ref()
                    .map(|w| w.endpoint.rsplit_once(':').map_or(w.endpoint.as_str(), |(host, _)| host))
                    .unwrap_or_default()
            ),
        };
        let reaches = [s.home.subnets.as_slice(), s.home.domains.as_slice()].concat().join(", ");
        HomeRow {
            title: match reaches {
                _ if reaches.is_empty() && s.home.tailscale => "Your tailnet".into(),
                _ if reaches.is_empty() => "Home tunnel".into(),
                r => r,
            },
            sub: via,
            opens: String::new(),
            login_url: vpn.ts_login_url.clone().filter(|_| s.home.tailscale).unwrap_or_default(),
            lit: on,
        }
    });
    let netbird = s.home.netbird.then(|| nb_home_row(&s.home, vpn.nb.as_ref().filter(|_| on)));
    // Right after a sign-in, a provider's new key may not reach all its servers for a minute: say so instead of nothing.
    let setting_up: Vec<String> = if on {
        s.active_routes()
            .into_iter()
            .filter(|r| !r.imported() && i.setting_up.contains(&r.loc.provider))
            .map(|r| r.loc.provider.clone())
            .collect::<IndexSet<_>>()
            .into_iter()
            .map(|p| providers::get(&p).map_or(p, |x| x.name().to_string()))
            .collect()
    } else {
        vec![]
    };
    // What the page says itself, with a way to fix it, isn't said again as the connection's error.
    let missing_apps = shown.apps_on_missing().len();
    let missing_sites = shown.sites_on_missing().len();
    let (update, update_action) = update_card(i.updates);
    let error = vpn.error.as_ref().map(|e| {
        let e = if missing_apps > 0 { e.replace(MISSING_APPS, "") } else { e.clone() };
        if shown.default_missing() { e.replace(MISSING_DEFAULT, "") } else { e }.trim().to_string()
    });
    let error = error.filter(|e| !e.is_empty());
    let running_routes = || s.active_routes().into_iter().filter(|_| lit);
    let mullvad = match running_routes().filter(|r| !r.imported() && vpn.silent(r)).count() {
        0 if running_routes().any(changing) => "Changing Mullvad location…",
        0 => "",
        1 => "A Mullvad route isn't answering",
        _ => "Mullvad routes aren't answering",
    };
    let sub = match () {
        _ if i.switching.is_some() => format!("To {} · apps reconnect for a moment", i.switching.unwrap_or_default()),
        _ if error.is_some() => error.clone().unwrap_or_default(),
        _ if !setting_up.is_empty() => {
            format!("{} is setting up your key. Its routes can take a minute to work", setting_up.join(" and "))
        }
        _ => match vpn.phase {
            Phase::On if !mullvad.is_empty() => mullvad.into(),
            Phase::On => "Every app leaves through its own route. Click to pause or disconnect.".into(),
            Phase::Paused if vpn.lockdown => {
                "Apps are offline (Block connections without VPN) · click to resume".into()
            }
            Phase::Paused => "Apps skip the VPN · click to resume".into(),
            Phase::Connecting => "Setting up your routes".into(),
            Phase::Off => "Click to connect".into(),
        },
    };
    let (down, down_unit) = rate(i.live.map_or(0, |l| l.down_now));
    let (up, up_unit) = rate(i.live.map_or(0, |l| l.up_now));
    RoutesView {
        overline: match (draft, &s.profile) {
            (Some(d), _) => format!("Profile {d} · not in use"),
            (None, Some(p)) => format!("Profile {p} · in use"),
            (None, None) => "Every app, its own route".into(),
        },
        phase: vpn.phase,
        switching: i.switching.is_some(),
        status: status_line(
            vpn,
            i.switching.is_some(),
            s.active_routes().into_iter().filter(|r| exit_down(vpn, r).is_some()).count(),
            i.now,
        ),
        title: match vpn.phase {
            _ if i.switching.is_some() => "Switching",
            Phase::On if s.direct_only(vpn.ts_down(), i.paused_on.is_some()) => "Connected",
            Phase::On => "Protected",
            Phase::Paused => "Paused",
            Phase::Connecting => lost(vpn).unwrap_or("Connecting"),
            Phase::Off => "Unprotected",
        }
        .into(),
        sub,
        sub_bad: error.is_some(),
        lost: lost(vpn).is_some(),
        label: match vpn.phase {
            Phase::On | Phase::Connecting => "Pause or disconnect",
            Phase::Paused => "Resume",
            Phase::Off => "Connect",
        }
        .into(),
        // A connect the connection hasn't taken up yet counts as on, so a second click offers to stop.
        power_menu: vpn_on(vpn.phase, i.asked),
        paused_ring: vpn.phase == Phase::Paused && vpn.paused_until > 0,
        paused_left: paused_left(vpn, i.now),
        speeds,
        down,
        down_unit,
        up,
        up_unit,
        refused: i
            .refused
            .map(|(to, kept)| {
                format!(
                    "Couldn't switch to {to}.{}",
                    kept.map(|k| format!(" {k} is still in use.")).unwrap_or_default()
                )
            })
            .unwrap_or_default(),
        retry: i.refused.map(|(to, _)| to.to_string()).unwrap_or_default(),
        not_switched: i.not_switched.unwrap_or_default().into(),
        use_bar: draft.map(|d| use_bar(d, s.profile.as_deref(), s.profiles.iter().any(|p| p.name == d && p.ready()))),
        not_set: shown.default_route.is_empty(),
        default_missing: !shown.default_route.is_empty() && shown.default_missing(),
        missing_apps: if missing_apps > 0 { missing_apps_text(missing_apps) } else { String::new() },
        missing_sites: if missing_sites > 0 { missing_sites_text(missing_sites) } else { String::new() },
        update,
        update_action,
        default_route,
        exceptions,
        all_default: shown.apps.values().all(|r| *r == shown.default_route)
            && sites_by.is_empty()
            && !shown.default_route.is_empty(),
        nord_note: s.active_routes().iter().filter(|r| !r.imported() && r.loc.provider == "nord").count() > 6,
        lit,
        exits: exits.collect(),
        home,
        netbird,
        power: power_sheet(vpn.lockdown),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{FortiProfile, Home, Location, Profile, Socks5Profile, SsProfile, WgPeer};
    use crate::nb_status::{NbExitNode, NbPeer};

    const RULE_GONE: &str = "1 website rule is removed. A broader rule like Direct or Block takes over. \
                             Otherwise the app's route applies.";

    const KEY: &str = "5p4RkybdRU5uaDi90eu4KZPTFif0lKCg4Qp6t1c4F30=";

    /// The set-up app of the approved screenshots: three Nord countries and a WireGuard server, apps on routes and Direct.
    fn set_up() -> Setup {
        let lab = WgPeer::new(
            "Home lab",
            KEY,
            vec!["10.8.0.2/32".into()],
            KEY,
            "203.0.113.7:51820",
            vec!["0.0.0.0/0".into()],
        );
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
                Profile::with_apps("Home", "nl", &[("firefox", "us"), ("firefox-private", "it")]),
            ],
            ..Setup::default()
        }
    }

    fn app(pkg: &str, label: &str, group: &[&str]) -> App {
        App {
            pkg: pkg.into(),
            label: label.into(),
            system: false,
            group: group.iter().map(|g| g.to_string()).collect(),
        }
    }

    /// The apps the screenshots list, Firefox's private window and a launcher entry running as Firefox.
    fn listed() -> Vec<App> {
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

    struct Fixture {
        setup: Setup,
        vpn: VpnState,
        apps: Vec<App>,
        exits: IndexMap<String, ExitReport>,
        setting_up: HashSet<String>,
        not_switched: Option<&'static str>,
        paused_on: Option<&'static str>,
        key_pending: bool,
        running: Option<Setup>,
        updates: UpdateState,
        asking: bool,
    }

    impl Fixture {
        fn new(setup: Setup) -> Self {
            Fixture {
                setup,
                vpn: VpnState::default(),
                apps: listed(),
                exits: IndexMap::new(),
                setting_up: HashSet::new(),
                not_switched: None,
                paused_on: None,
                key_pending: false,
                running: None,
                updates: UpdateState::default(),
                asking: false,
            }
        }
        fn view(&self, viewing: Option<&str>) -> RoutesView {
            view(&Inputs {
                setup: &self.setup,
                viewing,
                vpn: &self.vpn,
                running: self.running.as_ref(),
                asked: None,
                switching: None,
                refused: None,
                not_switched: self.not_switched,
                paused_on: self.paused_on,
                apps: &self.apps,
                exits: &self.exits,
                asking: self.asking,
                setting_up: &self.setting_up,
                key_pending: self.key_pending,
                tailnet: None,
                live: None,
                updates: &self.updates,
                now: 0,
            })
        }
    }

    /// Whether to check for new versions is asked until it is answered; then only a newer version shows, until dismissed.
    #[test]
    fn a_card_for_new_versions() {
        let mut f = Fixture::new(set_up());
        let card = |f: &Fixture| {
            let v = f.view(None);
            (v.update, v.update_action)
        };
        let (text, action) = card(&f);
        assert!(text.contains("About once a day") && text.contains("normal connection"), "{text}");
        assert!(text.contains("GitHub sees your own IP address"), "{text}");
        assert_eq!("Turn on", action);
        for on in [true, false] {
            f.updates.answer(on);
            assert_eq!((String::new(), String::new()), card(&f));
        }
        f.updates = UpdateState::known(Some("999.0.0-1"));
        assert_eq!(
            "Version 999.0.0-1 is out. Download it from GitHub and install it over this one. Your settings stay.",
            card(&f).0
        );
        assert_eq!("Download", card(&f).1);
        f.updates.dismiss();
        assert_eq!((String::new(), String::new()), card(&f));
    }

    /// The approved screenshot: Netherlands for every other app, the United States and Italy for two apps each, Direct for
    /// two more; the WireGuard route no profile uses stays hidden, and the exits list the three countries.
    #[test]
    fn set_up_app_as_approved() {
        let v = Fixture::new(set_up()).view(None);
        assert_eq!("Every app, its own route", v.overline);
        assert_eq!(
            ("NOT CONNECTED".to_string(), "Unprotected", "Click to connect", "Connect"),
            (v.status.to_uppercase(), v.title.as_str(), v.sub.as_str(), v.label.as_str())
        );
        assert!(!v.power_menu && !v.lit && !v.not_set && !v.all_default);
        assert_eq!(
            ("All other apps · 8", "Netherlands", "Nord · Fastest", "NL"),
            (
                v.default_route.apps_label.as_str(),
                v.default_route.name.as_str(),
                v.default_route.place.as_str(),
                v.default_route.code.as_str()
            )
        );
        let rows: Vec<_> = v
            .exceptions
            .iter()
            .map(|r| {
                (
                    r.name.as_str(),
                    r.place.as_str(),
                    r.apps_label.as_str(),
                    r.apps.iter().map(|a| a.letter.as_str()).collect::<String>(),
                )
            })
            .collect();
        assert_eq!(
            vec![
                ("United States", "Nord · Fastest", "Firefox, Thunderbird", "FT".into()),
                ("Italy", "Nord · Fastest", "Spotify, Discord", "SD".into()),
                ("Direct", "Skips the VPN", "Terminal, Visual Studio Code", "TV".into())
            ],
            rows
        );
        assert!(v.exceptions[2].direct && !v.exceptions[0].direct);
        assert_eq!(
            vec!["Netherlands", "United States", "Italy"],
            v.exits.iter().map(|e| e.name.as_str()).collect::<Vec<_>>()
        );
        assert!(v.home.is_none());
    }

    /// Websites count for the route they go through: one only websites use isn't unused, and Direct and Block are listed
    /// for a website alone. One something else answers counts nowhere.
    #[test]
    fn websites_on_their_routes() {
        let mut s = set_up();
        s.apps.retain(|_, r| r == "us");
        let on = |pairs: &[(&str, &str)]| pairs.iter().map(|(n, r)| (n.to_string(), r.to_string())).collect();
        s.sites = on(&[("a.example", "us"), ("b.example", "it"), ("c.example", DIRECT), ("d.example", BLOCK)]);
        let v = Fixture::new(s.clone()).view(None);
        let rows: Vec<_> = v
            .exceptions
            .iter()
            .map(|r| (r.name.as_str(), r.place.as_str(), r.apps_label.as_str(), r.no_apps, r.sites_only))
            .collect();
        assert_eq!(
            vec![
                ("United States", "Nord · Fastest", "Firefox, Thunderbird, a.example", false, false),
                ("Italy", "Nord · Fastest", "b.example", false, true),
                ("Direct", "Skips the VPN", "c.example", false, true),
                ("Block", "No traffic", "d.example", false, true),
            ],
            rows
        );
        let block = &v.exceptions[3];
        assert!(block.block && !block.direct && v.exceptions[2].direct);
        assert_eq!("Assign apps to Block in Apps", block.menu[0].text);
        assert!(block.sheet.lead.contains("names they ask the system for may still be looked up"));
        assert_eq!(
            [
                format!("Its apps will use the default route. {RULE_GONE} It also goes from Home."),
                format!("{RULE_GONE} It also goes from Work, Home.")
            ],
            [0, 1].map(|n| v.exceptions[n].sheet.note.as_str())
        );
        let trip = Fixture::new(s.save_as("Desk").add("Trip", false)).view(Some("Trip"));
        assert_eq!(
            [format!("Its apps in Trip will use its default route. {RULE_GONE}"), RULE_GONE.to_string()],
            [0, 1].map(|n| trip.exceptions[n].sheet.note.as_str())
        );

        s.apps.clear();
        s.sites = on(&[("a.example", BLOCK)]);
        assert!(!Fixture::new(s.clone()).view(None).all_default, "a website has a route of its own");
        s.routes[1].destinations = vec!["a.example".into()];
        s.added = vec!["us".into()];
        let v = Fixture::new(s.clone()).view(None);
        assert!(v.all_default && v.exceptions.iter().all(|r| !r.block), "the route's own domain wins");

        s.sites = on(&[("a.example", "gone"), ("b.example", "us")]);
        assert_eq!(
            "1 website is on a route that no longer exists, so it's blocked. Remove it, or choose a route on Apps.",
            Fixture::new(s.clone()).view(None).missing_sites
        );
        s.sites["b.example"] = "gone".into();
        assert_eq!(
            "2 websites are on a route that no longer exists, so they're blocked. Remove them, or choose a route on Apps.",
            Fixture::new(s).view(None).missing_sites
        );
    }

    /// Before the apps are listed, apps go by their keys and the default counts none.
    #[test]
    fn apps_unknown_yet() {
        let mut f = Fixture::new(set_up());
        f.apps.clear();
        f.setup.apps.insert("org.example.Tool".into(), "us".into());
        f.setup.apps.move_index(6, 1);
        let v = f.view(None);
        assert_eq!("All other apps", v.default_route.apps_label);
        assert_eq!("firefox, Tool, thunderbird", v.exceptions[0].apps_label);
        assert_eq!("FOT", v.exceptions[0].apps.iter().map(|a| a.letter.as_str()).collect::<String>());
        assert_eq!("Terminal, code", v.exceptions[2].apps_label);
    }

    /// The route menu offers what the sheet does: on the default route, Change location, Direct as the default and its
    /// domains and networks; on another, its removal names the saved profiles it goes from too. A route only domains
    /// or networks use says which.
    #[test]
    fn menus_and_sheets() {
        let v = Fixture::new(set_up()).view(None);
        let texts = |a: &[RouteAction]| a.iter().map(|x| x.text.clone()).collect::<Vec<_>>();
        assert_eq!(
            vec!["Change location…", "Make Direct the default", "Domains and networks…"],
            texts(&v.default_route.menu)
        );
        assert_eq!(
            (
                "Netherlands",
                vec!["Change location".to_string(), "Make Direct the default".into(), "Domains and networks".into()]
            ),
            (v.default_route.sheet.title.as_str(), texts(&v.default_route.sheet.actions))
        );
        assert_eq!(
            vec!["Change location…", "Domains and networks…", "Make default", "Remove route, also from Home"],
            texts(&v.exceptions[0].menu)
        );
        assert_eq!(Act::Destinations, v.exceptions[0].menu[1].act);
        assert_eq!("Its apps will use the default route. It also goes from Home.", v.exceptions[0].sheet.note);
        assert!(v.exceptions[0].menu[3].danger);
        assert_eq!(vec!["Make default"], texts(&v.exceptions[2].menu));
        assert_eq!("Apps and websites here skip the VPN. Assign them in Apps.", v.exceptions[2].sheet.lead);
        // An imported route can be renamed; Direct as the default sends its apps' choice to Apps.
        let mut s = set_up();
        s.apps.insert("steam".into(), "lab".into());
        s.default_route = DIRECT.into();
        let v = Fixture::new(s).view(None);
        assert_eq!("No VPN for these apps", v.default_route.place);
        assert_eq!(vec!["Assign apps to Direct in Apps"], texts(&v.default_route.menu));
        let lab = v.exceptions.iter().find(|r| r.id == "lab").unwrap();
        assert_eq!(("WireGuard", "WG"), (lab.place.as_str(), lab.code.as_str()));
        assert_eq!(
            vec!["Change location…", "Domains and networks…", "Rename…", "Make default", "Remove route"],
            texts(&lab.menu)
        );
        assert_eq!(vec!["Pause 5 minutes", "Pause 15 minutes", "Pause 1 hour", "Disconnect"], texts(&v.power.actions));
        let mut s = set_up();
        s.apps.retain(|_, r| r != "lab");
        s.added.push("lab".into());
        s.routes.iter_mut().filter(|r| r.id == "lab").for_each(|r| r.destinations = vec!["corp.example.com".into()]);
        let lab = Fixture::new(s).view(None).exceptions.into_iter().find(|r| r.id == "lab").unwrap();
        assert_eq!(("For every app: corp.example.com", false), (lab.apps_label.as_str(), lab.no_apps));
        assert_eq!("", lab.sheet.note, "nothing is on it");
    }

    /// A profile not in use is shown as a draft: its overline says so, the use bar offers Use, its routes are its own,
    /// and its menus never reach what is shared.
    #[test]
    fn draft_profile() {
        let f = Fixture::new(set_up().save_as("Desk").add("Trip", true));
        let v = f.view(Some("Trip"));
        assert_eq!("Profile Trip · not in use", v.overline);
        assert!(v.not_set && v.exceptions.is_empty() && !v.all_default);
        let bar = v.use_bar.unwrap();
        assert_eq!(
            ("Trip · not in use", "Choose a default route to use it", "Back", false),
            (bar.title.as_str(), bar.sub.as_str(), bar.back.as_str(), bar.ready)
        );
        assert_eq!("Profile Desk · in use", f.view(None).overline);
        assert_eq!(None, f.view(Some("Desk")).use_bar, "the profile in use is no draft");
        let mut s = f.setup.clone();
        s = s.editing(Some("Trip"), |p| Profile {
            default_route: "nl".into(),
            apps: [("spotify".to_string(), "it".to_string())].into_iter().collect(),
            ..p
        });
        let v = Fixture::new(s).view(Some("Trip"));
        let it = &v.exceptions[0];
        assert_eq!(
            vec!["Change location…", "Domains and networks…", "Make default", "Remove from Trip"],
            it.menu.iter().map(|a| a.text.as_str()).collect::<Vec<_>>()
        );
        assert_eq!(Act::Drop, it.menu[3].act);
        assert_eq!("Its apps in Trip will use its default route.", it.sheet.note);
        let ask = it.menu[3].ask.as_ref().unwrap();
        assert_eq!(("Remove Italy from Trip?", Act::Drop, true), (ask.title.as_str(), ask.act, ask.danger));
        assert_eq!(
            "In Trip, 1 app that chose it follows Trip's default route from now on. The route stays for other profiles.",
            ask.text
        );
        assert!(v.use_bar.unwrap().ready);
    }

    /// Connected: the clock, the routes in colour, the default route's server and load, and each exit's address, being
    /// checked, or not checked; an address from another engine start no longer counts.
    #[test]
    fn connected() {
        let mut f = Fixture::new(set_up());
        let sv = Server {
            name: "Amsterdam #1256".into(),
            host: "nl1256.nordvpn.com".into(),
            load: 9,
            city: "Amsterdam".into(),
            ..Default::default()
        };
        f.vpn = VpnState {
            phase: Phase::On,
            since: 1_000,
            engine: 2,
            servers: [
                ("nl".to_string(), sv.clone()),
                ("us".to_string(), Server { host: "us1.nordvpn.com".into(), load: -1, ..Default::default() }),
            ]
            .into_iter()
            .collect(),
            ..Default::default()
        };
        f.exits.insert("nl".into(), ExitReport { ip: Some("185.1.2.3".into()), at: 0, engine: 2, server: Some(sv) });
        f.exits.insert("it".into(), ExitReport { ip: Some("2a00::1".into()), at: 0, engine: 1, server: None });
        let v = view(&Inputs {
            setup: &f.setup,
            viewing: None,
            vpn: &f.vpn,
            running: None,
            asked: None,
            switching: None,
            refused: None,
            not_switched: None,
            paused_on: None,
            apps: &f.apps,
            exits: &f.exits,
            asking: true,
            setting_up: &f.setting_up,
            key_pending: false,
            tailnet: None,
            live: None,
            updates: &UpdateState::default(),
            now: 3_723_000 + 1_000,
        });
        assert_eq!(
            ("Connected · 01:02:03", "Protected", true, true),
            (v.status.as_str(), v.title.as_str(), v.lit, v.power_menu)
        );
        assert_eq!(
            ("Nord · Amsterdam", "nl1256 · 9% load"),
            (v.default_route.place.as_str(), v.default_route.server.as_str())
        );
        assert_eq!(ExitLine { text: "185.1.2.3".into(), ip: true, failed: false }, v.default_route.exit);
        assert_eq!("Checking the exit…", v.exceptions[0].exit.text);
        assert_eq!(ExitLine::default(), v.exceptions[1].exit, "no tunnel and an old report: nothing to say");
        assert_eq!(ExitLine::default(), v.exceptions[2].exit, "Direct has no exit to check");
        f.exits.insert("it".into(), ExitReport { ip: Some("2a00::1".into()), at: 0, engine: 2, server: None });
        let v = f.view(None);
        assert!(v.exceptions[1].wide);
        assert_eq!("Couldn't check this exit's address", v.exceptions[0].exit.text);
        assert!(v.exceptions[0].exit.failed);
    }

    /// Before a route goes, the prompt says who is affected; one that carries a default isn't removed, and the prompt
    /// leads to choosing another. A new default asks when apps follow the default, and leaves those that chose alone.
    #[test]
    fn removals_and_defaults_ask_first() {
        let ask = |r: &RouteCard, act: Act| r.sheet.actions.iter().find(|a| a.act == act).unwrap().ask.clone();
        let v = Fixture::new(set_up()).view(None);
        let us = ask(&v.exceptions[0], Act::Remove).unwrap();
        assert_eq!(("Remove United States?", "Remove", Act::Remove), (us.title.as_str(), us.confirm.as_str(), us.act));
        assert_eq!(
            "2 apps chose it and follow the default route from now on. It also goes from Home. You can add the route \
             again, but not those choices.",
            us.text
        );
        assert_eq!("No app chose it.", remove_text(&set_up(), "nowhere"));
        let mut s = Setup { apps: IndexMap::new(), profiles: vec![], ..set_up() };
        for (name, said) in
            [("a.com", RULE_GONE.to_string()), ("b.com", RULE_GONE.replace("1 website rule is", "2 website rules are"))]
        {
            s.sites.insert(name.into(), "us".into());
            assert_eq!(
                format!("No app chose it. {said} You can add the route again, but not those choices."),
                remove_text(&s, "us")
            );
        }
        assert_eq!(
            format!("No app in Trip chose it. {RULE_GONE} The route stays for other profiles."),
            drop_text("Trip", 0, 1, None)
        );
        // A saved profile's rules go too; the one in use counts once.
        let mut both = Setup { profiles: vec![], ..s }.save_as("Home").add("Trip", false);
        assert!(remove_text(&both, "us").contains(" 4 website rules are removed. "), "{}", remove_text(&both, "us"));
        both.profiles[1].sites.clear();
        assert!(remove_text(&both, "us").contains(" 2 website rules are removed. "), "{}", remove_text(&both, "us"));
        // The default route goes through one that no app chose: every app on it loses the internet.
        let mut s = Setup { apps: IndexMap::new(), profiles: vec![], ..set_up() };
        s.routes.iter_mut().find(|r| r.id == "nl").unwrap().via = Some("us".into());
        let cut = " Netherlands goes through it first: its apps have no internet until you choose another way in Via.";
        assert_eq!(format!("No app chose it.{cut}"), remove_text(&s, "us"));
        s.routes.iter_mut().find(|r| r.id == "it").unwrap().via = Some("us".into());
        let cut = cut_off(&s, &IndexSet::from(["us".to_string()]));
        assert!(cut.starts_with(" Netherlands, Italy go through it first: their apps have no internet"), "{cut}");
        assert!(drop_text("Trip", 0, 0, Some(unlisted_text(&s, "us"))).ends_with(&format!("so it is removed.{cut}")));
        let all = s.routes.iter().map(|r| r.id.clone()).collect();
        assert_eq!("", cut_off(&s, &all), "they go too");
        let new = ask(&v.exceptions[0], Act::MakeDefault).unwrap();
        assert_eq!("Make United States the default?", new.title);
        assert_eq!(
            "8 apps that follow the default will move to United States. Apps that chose a route keep it.",
            new.text
        );
        let direct = ask(&v.default_route, Act::MakeDirectDefault).unwrap();
        assert_eq!("Make Direct the default?", direct.title);
        assert!(move_text(1, None).starts_with("1 app that follows the default will use Direct (no VPN)."));
        // Before the apps are listed nobody can say who moves: no question.
        let mut f = Fixture::new(set_up());
        f.apps.clear();
        assert_eq!(None, ask(&f.view(None).exceptions[0], Act::MakeDefault));
        // A saved profile's default: refused, with that profile to choose another in.
        let mut s = set_up();
        s.profiles[1].default_route = "us".into();
        let refused = ask(&Fixture::new(s).view(None).exceptions[0], Act::Remove).unwrap();
        assert_eq!(("Choose another default first", Act::ChooseDefault), (refused.title.as_str(), refused.act));
        assert_eq!(("Home", false), (refused.profile.as_str(), refused.danger));
    }

    /// Taking a route out of its last profile removes it, and the action says so.
    #[test]
    fn a_route_leaving_its_last_profile_is_removed() {
        let s = set_up().save_as("Desk").add("Trip", true).editing(Some("Trip"), |p| Profile {
            default_route: "nl".into(),
            added: vec!["lab".into()],
            ..p
        });
        let v = Fixture::new(s).view(Some("Trip"));
        let drop = v.exceptions[0].menu.last().unwrap();
        assert_eq!("Remove route", drop.text);
        let ask = drop.ask.as_ref().unwrap();
        assert_eq!("Remove Home lab?", ask.title);
        assert_eq!("No app in Trip chose it. No other profile lists this route, so it is removed.", ask.text);
    }

    /// A default or an app's route that no longer exists is said on the page, with what fixes it, and not again as the
    /// connection's error.
    #[test]
    fn missing_routes_are_said_once() {
        let mut s = set_up();
        s.apps.insert("steam".into(), "gone".into());
        let mut f = Fixture::new(s);
        f.vpn.error = Some(MISSING_APPS.into());
        let v = f.view(None);
        assert_eq!("1 app uses a route that no longer exists, so it's offline. Choose a route for it.", v.missing_apps);
        assert_eq!(("Click to connect", false, false), (v.sub.as_str(), v.sub_bad, v.default_missing));
        f.setup.apps.insert("code".into(), "gone".into());
        f.setup.default_route = "gone".into();
        f.vpn.error = Some(format!("{MISSING_DEFAULT} Sign in to NordVPN"));
        let v = f.view(None);
        assert!(v.missing_apps.starts_with("2 apps use a route that no longer exists, so they're offline."));
        assert_eq!(("Sign in to NordVPN", true, true), (v.sub.as_str(), v.sub_bad, v.default_missing));
        assert!(!v.not_set);
    }

    /// The default route's row counts its apps and those that chose it, and shows the user's apps before the system's.
    #[test]
    fn the_default_routes_row() {
        let mut s = set_up();
        s.apps.insert("steam".into(), "nl".into());
        let mut f = Fixture::new(s);
        f.apps[3].system = true; // Chromium, the first of them
        let d = f.view(None).default_route;
        assert_eq!("8 apps · 1 chosen", d.apps_label);
        assert_eq!(("SLGLS", 0), (d.apps.iter().map(|a| a.letter.as_str()).collect::<String>().as_str(), d.more));
        // Apps that all chose the default leave nothing set apart.
        f.setup.apps.retain(|_, r| r == "nl");
        assert!(f.view(None).all_default);
    }

    /// PIA's servers in two cities can share a name: the card has the city.
    #[test]
    fn a_pia_pins_card_names_its_city() {
        let pin = Server { name: "shared".into(), city: "East".into(), ..Server::default() };
        let r = Route::new("pia", Location { pinned: Some(pin), ..Location::of("pia") });
        assert!(place(&r, None).ends_with(" · East · shared"), "{}", place(&r, None));
        assert_eq!("East · shared", r.choice_name());
    }

    /// An own server's card says nothing its route's name doesn't: no made-up server name or load, a FortiGate's too.
    #[test]
    fn an_own_server_has_no_server_line() {
        let sv = Server { name: "Home lab".into(), host: "203.0.113.7".into(), load: 0, ..Default::default() };
        let lab = set_up().routes[3].clone();
        assert_eq!("", server_id(&lab, &sv));
        let fg = Route { wg: None, forti: Some(Default::default()), ..lab };
        assert_eq!("", server_id(&fg, &sv));
    }

    /// The home network's row names what it reaches, then how.
    #[test]
    fn home_network() {
        let mut s = set_up();
        s.home.tailscale = true;
        let row = |s: &Setup| Fixture::new(s.clone()).view(None).home.map(|h| (h.title, h.sub)).unwrap();
        assert_eq!(("Your tailnet".into(), "Tailscale".into()), row(&s));
        s.home.subnets = vec!["192.168.178.0/24".into()];
        s.home.domains = vec!["corp.example.com".into()];
        assert_eq!(("192.168.178.0/24, corp.example.com".into(), "Tailscale".into()), row(&s));
        s.home = crate::model::Home { wg: s.routes[3].wg.clone(), ..Default::default() };
        assert_eq!(("Home tunnel".into(), "WireGuard · 203.0.113.7".into()), row(&s));
    }

    /// A route through a Tailscale exit device says so when that device is offline, and only then.
    #[test]
    fn an_offline_exit_device_is_named() {
        let ip = "100.64.0.9";
        let route = Route { ts_exit: Some(ip.into()), ..Route::new("ts", Location::default()) };
        let vpn = |online: bool, state: &str, host: &str| VpnState {
            phase: Phase::On,
            ts_state: Some(state.into()),
            servers: [("ts".to_string(), Server { name: "home-mac".into(), host: host.into(), ..Default::default() })]
                .into_iter()
                .collect(),
            ts_exit_nodes: vec![TsNode { name: "home-mac".into(), ip: ip.into(), online, ..Default::default() }],
            ..Default::default()
        };
        let named = |v: &VpnState, r: Option<&Route>| offline_exit(v, r).map(|n| n.name.clone());
        assert_eq!(Some("home-mac".into()), named(&vpn(false, "Running", ip), Some(&route)));
        assert_eq!(None, named(&vpn(true, "Running", ip), Some(&route)));
        // Tailscale not running yet (signing in, starting): it knows nothing about the device, so nothing is claimed.
        assert_eq!(None, named(&vpn(false, "Starting", ip), Some(&route)));
        // The route doesn't use that device now (it was just changed and not applied yet).
        assert_eq!(None, named(&vpn(false, "Running", "100.64.0.10"), Some(&route)));
        // A route of a VPN provider, or none.
        assert_eq!(None, named(&vpn(false, "Running", ip), Some(&set_up().routes[2])));
        assert_eq!(None, named(&vpn(false, "Running", ip), None));
        let mut f = Fixture::new(Setup { routes: vec![route], default_route: "ts".into(), ..Setup::default() });
        f.vpn = vpn(false, "Running", ip);
        let v = f.view(None);
        let d = v.default_route;
        assert_eq!("home-mac is offline: its apps have no internet. Click to choose another exit.", d.warning);
        assert_eq!((ExitLine::default(), "Connected · 1 route waiting"), (d.exit, v.status.as_str()));
        assert_eq!("Connected · 2 routes waiting", status_line(&f.vpn, false, 2, 0));
        f.vpn = vpn(true, "Running", ip);
        assert!(f.view(None).status.starts_with("Connected · ") && !f.view(None).status.contains("waiting"));
    }

    /// With Tailscale signed out, or its exit device gone from the list, the route's card says so, it counts as waiting and
    /// its exit isn't asked.
    #[test]
    fn an_exit_that_is_signed_out_or_gone_says_so() {
        let route = |ip: &str| Route { ts_exit: Some(ip.into()), ..Route::new("ts", Location::default()) };
        let look = |ip: &str, state: &str, host: &str| {
            let mut f = Fixture::new(Setup { routes: vec![route(ip)], default_route: "ts".into(), ..Setup::default() });
            f.vpn.phase = Phase::On;
            f.vpn.ts_state = Some(state.into());
            f.vpn.servers.insert("ts".into(), Server { host: host.into(), ..Default::default() });
            let v = f.view(None);
            let warned = v.default_route.warning;
            assert_eq!(!warned.is_empty(), v.status.ends_with("1 route waiting"), "{state}");
            assert_eq!(!warned.is_empty(), silent(&f.vpn, &route(ip)), "{state}");
            warned
        };
        let ip = "100.64.0.9";
        for down in ["NeedsLogin", "NeedsMachineAuth", "InUseOtherUser", "Stopped"] {
            assert!(look(ip, down, ip).starts_with("Tailscale isn't connected: its apps have no internet."), "{down}");
        }
        assert!(look(ip, "Running", ip).starts_with("Tailscale doesn't offer this exit node: "));
        // Starting again, not in the engine yet, or typed by its name: nothing is known.
        for (ip, state, host) in [(ip, "Starting", ip), (ip, "Running", "100.64.0.10"), ("nas", "Running", "nas")] {
            assert_eq!("", look(ip, state, host), "{ip} {state} {host}");
        }
    }

    /// A route through a NetBird exit node says why it is offline: signed out or refused, known without connecting, or
    /// NetBird that couldn't connect or no longer offers that node.
    #[test]
    fn a_netbird_exit_says_why_it_is_offline() {
        let signed = Home {
            nb_management_url: Some("https://nb.example.org".into()),
            nb_private_key: Some("k".into()),
            ..Home::default()
        };
        let route = Route { nb_exit: Some("exit".into()), ..Route::new("nbx", Location::default()) };
        let warned = |home: &Home, nb: Option<NbStatus>, host: &str, on: bool| {
            let s = Setup {
                routes: vec![route.clone()],
                default_route: "nbx".into(),
                home: home.clone(),
                ..Setup::default()
            };
            let mut f = Fixture::new(s);
            if on {
                f.vpn.phase = Phase::On;
                f.vpn.servers.insert("nbx".into(), Server { host: host.into(), ..Default::default() });
            }
            f.vpn.nb = nb;
            f.view(None).default_route.warning
        };
        let nb = |state: &str, nodes: &[&str]| NbStatus {
            state: state.into(),
            exit_nodes: nodes.iter().map(|id| NbExitNode { id: id.to_string(), ..NbExitNode::default() }).collect(),
            ..NbStatus::default()
        };
        assert_eq!("", warned(&signed, None, "", false));
        assert!(warned(&Home::default(), None, "", false).starts_with("This computer isn't signed in to NetBird"));
        let refused = Home { nb_refused: true, ..signed.clone() };
        assert!(warned(&refused, None, "", false).starts_with("NetBird's server refused this computer"));
        let asks = NbStatus { needs_login: true, ..nb("failed", &[]) };
        assert!(warned(&signed, Some(asks), "exit", true).starts_with("NetBird's server refused this computer"));
        // A new key the server just took, before the first map.
        let accepted = NbStatus { registered: true, ..nb("starting", &[]) };
        assert_eq!("", warned(&refused, Some(accepted), "exit", true));
        assert!(warned(&signed, Some(nb("failed", &[])), "exit", true).starts_with("NetBird couldn't connect"));
        let retries = NbStatus { error: Some("dial tcp: timeout".into()), ..nb("starting", &[]) };
        assert!(warned(&signed, Some(retries), "exit", true).starts_with("NetBird couldn't connect"));
        assert!(warned(&signed, Some(nb("running", &["other"])), "exit", true).starts_with("NetBird doesn't offer"));
        // Offered, still starting, or not in the engine yet.
        for (now, host) in
            [(nb("running", &["exit"]), "exit"), (nb("starting", &[]), "exit"), (nb("failed", &[]), "old")]
        {
            assert_eq!("", warned(&signed, Some(now), host, true));
        }
    }

    /// Home says how NetBird stands and leads to its page while something is to do there, else to its devices.
    #[test]
    fn home_shows_netbird() {
        let mut f = Fixture::new(set_up());
        assert_eq!(None, f.view(None).netbird);
        f.setup.home.netbird = true;
        let row = |f: &Fixture| {
            let r = f.view(None).netbird.unwrap();
            (r.title, r.sub, r.opens, r.lit)
        };
        let is =
            |title: &str, sub: &str, opens: &str, lit| (title.to_string(), sub.to_string(), opens.to_string(), lit);
        assert_eq!(is("Your NetBird network", "NetBird · Sign-in needed", "netbird", false), row(&f));
        f.setup.home.nb_management_url = Some("https://nb.example.org".into());
        f.setup.home.nb_private_key = Some("k".into());
        assert_eq!(is("Your NetBird network", "NetBird", "nbdevices", false), row(&f));
        f.vpn.phase = Phase::On;
        let peer = |ip: &str| NbPeer { ip: ip.into(), ..NbPeer::default() };
        let runs = NbStatus {
            state: "running".into(),
            peers: vec![peer("100.101.0.6"), peer("100.101.0.7")],
            routes: vec!["192.168.77.0/24".into()],
            ..NbStatus::default()
        };
        f.vpn.nb = Some(runs);
        assert_eq!(is("192.168.77.0/24", "NetBird · 2 devices", "nbdevices", true), row(&f));
        f.vpn.nb = Some(NbStatus { state: "failed".into(), ..NbStatus::default() });
        assert_eq!(is("Your NetBird network", "NetBird · Couldn't connect", "netbird", false), row(&f));
    }

    /// A card says why its route carries nothing: no server works here, or an own server's internet check fails. Only
    /// while connected, and only for the profile in use.
    #[test]
    fn a_route_that_carries_nothing_says_why() {
        let mut s = set_up().save_as("Home").save_as("Work");
        let own = s.routes[3].id.clone();
        s.routes.push(Route { forti: Some(FortiProfile::default()), ..Route::new("fg", Location::default()) });
        s.apps.insert("outlook".into(), "fg".into());
        s.apps.insert("backup".into(), own.clone());
        let proxy = Socks5Profile { name: "Tunnel".into(), port: 1080, ..Default::default() };
        for id in ["s5", "s6"] {
            s.routes.push(Route { socks5: Some(proxy.clone()), ..Route::new(id, Location::default()) });
            s.apps.insert(format!("on-{id}"), id.into());
        }
        let mut f = Fixture::new(s.clone());
        let ids = |ids: &[&str]| ids.iter().map(|i| i.to_string()).collect::<IndexSet<_>>();
        f.vpn = VpnState {
            phase: Phase::On,
            stalled: ids(&[&s.default_route]),
            not_answering: ids(&[&own, "fg", "s6"]),
            proxies: [("s5".to_string(), "Its proxy isn't running".to_string())].into(),
            ..Default::default()
        };
        let warnings = |v: RoutesView| -> IndexMap<String, String> {
            let cards = [v.default_route].into_iter().chain(v.exceptions);
            cards.filter(|c| !c.warning.is_empty()).map(|c| (c.id, c.warning)).collect()
        };
        let w = warnings(f.view(None));
        assert!(f.view(None).sub.starts_with("Every app leaves"), "its card says it");
        assert_eq!("Doesn't work on this network", w[&s.default_route]);
        assert!(w[&own].contains("download a new one") && w["fg"].contains("Check the gateway"));
        assert_eq!("Its proxy isn't running", w["s5"]);
        assert!(w["s6"].contains("Check that its proxy has a connection"));
        assert_eq!(5, w.len());
        let asked = asked_for(&s, &f.vpn).2;
        assert!([own.as_str(), "fg"].iter().all(|id| asked.iter().any(|a| a == id)), "own servers' exits still are");
        assert!(!asked.iter().any(|a| a == "s5"), "nothing goes there");
        assert!(warnings(f.view(Some("Home"))).is_empty());
        f.vpn.phase = Phase::Connecting;
        assert!(warnings(f.view(None)).is_empty());
    }

    /// A proxy's route: what it is, its settings, and in place of what would send it more than the apps on it while its
    /// program isn't named, why not and the way there.
    #[test]
    fn a_proxys_route() {
        let mut s = set_up();
        let mut p = Socks5Profile { name: "Tunnel".into(), port: 1080, ..Default::default() };
        let of = |p: &Socks5Profile| Route {
            socks5: Some(p.clone()),
            own: Some("p".into()),
            ..Route::new("s5", Location::default())
        };
        s.routes.push(of(&p));
        s.apps.insert("mail".into(), "s5".into());
        let card =
            |s: &Setup| Fixture::new(s.clone()).view(None).exceptions.into_iter().find(|c| c.id == "s5").unwrap();
        let asks = |c: &RouteCard, act: Act| c.menu.iter().find(|a| a.act == act).unwrap().ask.clone();
        let c = card(&s);
        assert_eq!("SOCKS5 proxy · no UDP", c.place);
        assert!(c.sheet.lead.contains("Calls, video and other UDP don't work"), "{}", c.sheet.lead);
        assert!(c.menu.iter().any(|a| a.act == Act::ProxySettings && a.ask.is_none()));
        for act in [Act::MakeDefault, Act::Destinations] {
            let q = asks(&c, act).unwrap();
            assert_eq!(("Name its program first", Act::ProxySettings), (q.title.as_str(), q.act));
        }
        (p.program, p.allow_udp) = (Some("/usr/bin/ssh".into()), true);
        *s.routes.last_mut().unwrap() = of(&p);
        let c = card(&s);
        assert_eq!("SOCKS5 proxy", c.place);
        assert!(!c.sheet.lead.contains("Calls") && asks(&c, Act::Destinations).is_none());
        assert!(asks(&c, Act::MakeDefault).is_none_or(|q| q.act == Act::MakeDefault));
    }

    /// A Mullvad tunnel in its disguise that stops answering hides its exit until it answers again, on its own card and in
    /// the band.
    #[test]
    fn failure_hides_this_exit_until_a_healthy_round() {
        let mut f = mullvad();
        let shown = |f: &Fixture| {
            let v = f.view(None);
            let d = v.default_route;
            assert_eq!(d.exit, v.exits[0].exit);
            (d.exit.text, d.warning, v.sub)
        };
        let healthy = shown(&f);
        assert_eq!(("192.0.2.20", ""), (healthy.0.as_str(), healthy.1.as_str()));
        assert!(healthy.2.starts_with("Every app leaves"));
        f.vpn.not_answering.insert("mv".into());
        let silent = ("".into(), "Mullvad tunnel isn't answering".into(), "A Mullvad route isn't answering".into());
        assert_eq!(silent, shown(&f));
        f.setup.routes.push(Route::new("mv2", Location::of("mullvad")));
        f.setup.apps.insert("steam".into(), "mv2".into());
        f.vpn.not_answering.insert("mv2".into());
        assert_eq!("Mullvad routes aren't answering", f.view(None).sub);
        assert_eq!((true, 2, vec![]), asked_for(&f.setup, &f.vpn));
        f.vpn.not_answering.clear();
        assert_eq!(healthy, shown(&f));
        assert_eq!((true, 2, vec!["mv".to_string(), "mv2".to_string()]), asked_for(&f.setup, &f.vpn), "asked anew");
    }

    /// From a new location chosen until the engine runs it, a Mullvad route says so, still names where it goes out now, and
    /// shows no address of the old one. A refused change says nothing of it, and another provider's route neither.
    #[test]
    fn location_and_liveness_retire_an_old_exit() {
        let mut f = mullvad();
        let at = |f: &Fixture| {
            let v = f.view(None);
            (v.default_route.exit.text, v.default_route.warning, v.default_route.place, v.sub)
        };
        let before = at(&f);
        f.setup.routes[0].hue = 2;
        assert_eq!(before, at(&f), "not its location");
        f.setup.routes[0].loc.city = Some("Zurich".into());
        let changing = |place: &str| {
            let words = ["", "Changing location…", place, "Changing Mullvad location…"];
            <(String, String, String, String)>::from(words.map(String::from))
        };
        assert_eq!(changing(&before.2), at(&f));
        f.vpn.refused = vpn::setup_hash(&f.setup);
        let refused = at(&f);
        assert_eq!(("", "", before.2.as_str()), (refused.0.as_str(), refused.1.as_str(), refused.2.as_str()));
        assert_eq!(before.3, refused.3);
        f.vpn.refused = 0;
        f.running = Some(f.setup.clone());
        let taken = at(&f);
        assert_eq!(("192.0.2.20", "", "Mullvad · Zurich"), (taken.0.as_str(), taken.1.as_str(), taken.2.as_str()));
        f.setup.routes[0].loc.provider = "nord".into();
        f.running.as_mut().unwrap().routes[0].loc = Location { city: Some("Oslo".into()), ..Location::of("nord") };
        assert_eq!("", at(&f).1);
    }

    /// Connected with one Mullvad route, its exit known.
    fn mullvad() -> Fixture {
        let server = Server { name: "relay".into(), city: "Stockholm".into(), ..Server::default() };
        let setup = Setup {
            routes: vec![Route::new("mv", Location::of("mullvad"))],
            default_route: "mv".into(),
            ..Setup::default()
        };
        let mut f = Fixture::new(setup.clone());
        f.running = Some(setup);
        f.vpn = VpnState { phase: Phase::On, engine: 2, ..VpnState::default() };
        f.vpn.servers.insert("mv".into(), server.clone());
        let report = ExitReport { ip: Some("192.0.2.20".into()), at: 100, engine: 2, server: Some(server) };
        f.exits.insert("mv".into(), report);
        f
    }

    /// A failed attempt is said at once, but not as final while more follow.
    #[test]
    fn an_exit_says_it_gave_no_answer_while_more_attempts_follow() {
        let mut f = mullvad();
        let mut line = |ip: Option<&str>, asking: bool| {
            f.exits["mv"].ip = ip.map(Into::into);
            f.asking = asking;
            f.view(None).default_route.exit
        };
        let failed = |text: &str| ExitLine { text: text.into(), ip: false, failed: true };
        assert_eq!(failed("No answer through this exit yet"), line(None, true));
        assert_eq!(failed("Couldn't check this exit's address"), line(None, false));
        assert_eq!("192.0.2.20", line(Some("192.0.2.20"), true).text);
        f.exits.clear();
        f.asking = true;
        assert_eq!("Checking the exit…", f.view(None).default_route.exit.text);
    }

    #[test]
    fn a_wireguard_rename_keeps_the_exit_address_only_for_the_same_tunnel() {
        let own =
            Server { name: "Old".into(), host: "192.0.2.1".into(), public_key: "peer".into(), ..Server::default() };
        let named = Server { name: "New".into(), ..own.clone() };
        assert!(same_exit(Some(&own), Some(&named)) && same_exit(None, None));
        for other in
            [Server { host: "192.0.2.2".into(), ..named.clone() }, Server { public_key: "x".into(), ..named.clone() }]
        {
            assert!(!same_exit(Some(&own), Some(&other)));
        }
        assert!(!same_exit(Some(&own), None) && !same_exit(None, Some(&own)));
        let relay = Server { ip: "192.0.2.3".into(), ..own.clone() };
        assert!(!same_exit(Some(&relay), Some(&Server { name: "other relay".into(), ..relay.clone() })));
        let mut f = mullvad();
        f.exits["mv"].server = Some(own);
        f.vpn.servers["mv"] = named;
        assert_eq!("192.0.2.20", f.view(None).default_route.exit.text);
        f.vpn.engine = 3;
        assert_eq!(
            ExitLine { text: "Couldn't check this exit's address".into(), ip: false, failed: true },
            f.view(None).default_route.exit
        );
    }

    /// An unfinished IVPN key change is said, quietly, on the active IVPN routes that still have a tunnel.
    #[test]
    fn a_pending_ivpn_key_is_noted_on_its_routes() {
        let ivpn = |id: &str| Route::new(id, Location { provider: "ivpn".into(), ..Location::default() });
        let mut s = set_up();
        s.routes.extend([ivpn("iv"), ivpn("spare")]);
        s.apps.insert("backup".into(), "iv".into());
        let s = s.save_as("Home").save_as("Work");
        let mut f = Fixture::new(s);
        f.vpn.phase = Phase::On;
        let noted = |f: &Fixture, viewing| -> Vec<(String, String)> {
            let v = f.view(viewing);
            let cards = [v.default_route].into_iter().chain(v.exceptions);
            cards.filter(|c| !c.note.is_empty()).map(|c| (c.id, c.note)).collect()
        };
        assert!(noted(&f, None).is_empty());
        f.key_pending = true;
        let note = "IVPN key change pending. unbraid will retry if needed.";
        assert_eq!(vec![("iv".to_string(), note.to_string())], noted(&f, None));
        assert!(noted(&f, Some("Home")).is_empty());
        // Refused, or failing for now without a tunnel: the errors say it. Another route's tunnel says nothing of this one.
        f.vpn.stuck = [("ivpn".to_string(), true)].into_iter().collect();
        f.vpn.servers = [("iv".to_string(), Server::default())].into_iter().collect();
        assert!(noted(&f, None).is_empty());
        f.vpn.stuck = [("ivpn".to_string(), false)].into_iter().collect();
        assert_eq!(1, noted(&f, None).len());
        f.vpn.servers.clear();
        assert!(noted(&f, None).is_empty());
        f.vpn.stuck.clear();
        f.vpn.not_answering.insert("iv".into());
        assert!(noted(&f, None).is_empty(), "the warning takes its place");
        f.vpn.not_answering.clear();
        f.vpn.phase = Phase::Connecting;
        assert!(noted(&f, None).is_empty());
    }

    /// An own server's sheet has its internet check, as chosen or as its config says; a provider's route and a profile not
    /// in use have none. One behind a Shadowsocks plugin says it carries no UDP.
    #[test]
    fn an_own_servers_sheet_has_its_check() {
        let mut s = set_up().save_as("Home").save_as("Work");
        let own = s.routes[3].id.clone();
        s.routes.push(Route { forti: Some(FortiProfile::default()), ..Route::new("fg", Location::default()) });
        let ss = SsProfile {
            name: "ss".into(),
            server: "h.example".into(),
            port: 8388,
            method: "aes-256-gcm".into(),
            password: "pw".into(),
            plugin: Some("obfs-local".into()),
            plugin_opts: None,
        };
        s.routes.push(Route { ss: Some(ss), ..Route::new("ss", Location::default()) });
        let sheet = |s: &Setup, draft, id: &str| route_actions(s, s, draft, &[], id).1;
        assert_eq!(
            [None, Some(true), Some(false), Some(true)],
            [&s.routes[0].id, &own, "fg", "ss"].map(|id| sheet(&s, None, id).check)
        );
        assert_eq!(None, sheet(&s, Some("Home"), &own).check);
        assert_eq!(("", true), (sheet(&s, None, &own).lead.as_str(), sheet(&s, None, "ss").lead.contains("UDP")));
        s.routes[3].check_internet = Some(false);
        assert_eq!(Some(false), sheet(&s, None, &own).check);
    }

    /// The band says what is happening, most pressing first: a switch, an error, a key being set up, then the state.
    #[test]
    fn band_words() {
        let f = Fixture::new(set_up());
        let setting_up: HashSet<String> = ["nord".to_string()].into_iter().collect();
        let mut vpn = VpnState { phase: Phase::On, error: Some("NordVPN refused".into()), ..Default::default() };
        let refused = Some(("Home", Some("Work")));
        let at = |vpn: &VpnState, switching: Option<&str>| {
            view(&Inputs {
                setup: &f.setup,
                viewing: None,
                vpn,
                running: None,
                asked: None,
                switching,
                refused,
                not_switched: None,
                paused_on: None,
                apps: &[],
                exits: &f.exits,
                asking: false,
                setting_up: &setting_up,
                key_pending: false,
                tailnet: None,
                live: None,
                updates: &UpdateState::default(),
                now: 0,
            })
        };
        let v = at(&vpn, Some("Home"));
        assert_eq!(
            ("Switching profile", "Switching", "To Home · apps reconnect for a moment", true),
            (v.status.as_str(), v.title.as_str(), v.sub.as_str(), v.sub_bad)
        );
        assert_eq!(("Couldn't switch to Home. Work is still in use.", "Home"), (v.refused.as_str(), v.retry.as_str()));
        assert_eq!("NordVPN refused", at(&vpn, None).sub);
        vpn.error = None;
        assert_eq!("NordVPN is setting up your key. Its routes can take a minute to work", at(&vpn, None).sub);
        // A lost connection that is tried again isn't shown as a first connect: apps are offline, or not protected.
        vpn = VpnState { phase: Phase::Connecting, ..Default::default() };
        assert_eq!(("Connecting", false), (at(&vpn, None).title.as_str(), at(&vpn, None).lost));
        vpn.error = Some("Apps use the normal connection".into());
        for (offline, title) in [(false, "Unprotected"), (true, "Offline")] {
            vpn.offline = offline;
            let v = at(&vpn, None);
            assert_eq!((title, "Connection lost · trying again", true), (v.title.as_str(), v.status.as_str(), v.lost));
            assert_eq!(("Apps use the normal connection", true), (v.sub.as_str(), v.sub_bad));
        }
        vpn = VpnState { phase: Phase::Paused, lockdown: true, paused_until: 0, ..Default::default() };
        let v = at(&vpn, None);
        assert_eq!(
            ("Paused", "Apps are offline (Block connections without VPN) · click to resume", "Resume"),
            (v.status.as_str(), v.sub.as_str(), v.label.as_str())
        );
        assert_eq!("Pause internet for 5 minutes", v.power.actions[0].text);
        assert_eq!("Blocking is on: every app, Direct apps included, is offline while paused.", v.power.lead);
    }

    /// A timed pause names when it ends and drains its ring.
    #[test]
    fn pause_ring() {
        let vpn = VpnState {
            phase: Phase::Paused,
            paused_at: 1_000,
            paused_until: 61_000,
            paused_about: true,
            ..Default::default()
        };
        assert_eq!(0.5, paused_left(&vpn, 31_000));
        assert_eq!(0.0, paused_left(&vpn, 90_000));
        assert_eq!(format!("Paused · resumes about {}", clock(61_000)), status_line(&vpn, false, 0, 31_000));
        assert_eq!(1.0, paused_left(&VpnState { phase: Phase::Paused, ..Default::default() }, 31_000));
    }

    /// A route's place: its own server's kind, or the provider, Nord's group, the city or Fastest, and Nord's OpenVPN.
    #[test]
    fn places() {
        let mut r = Route::new(
            "x",
            Location {
                group: Some("legacy_double_vpn".into()),
                city: Some("Paris".into()),
                ..Location::country("nord", 74, "FR", "France")
            },
        );
        assert_eq!("Nord · Double VPN · Paris · OpenVPN", place(&r, None));
        r.loc = Location { protocol: Some("openvpn_tcp".into()), ..Location::country("nord", 74, "FR", "France") };
        assert_eq!("Nord · Fastest · OpenVPN TCP", place(&r, None));
        let lyon = Server { city: "Lyon".into(), ..Default::default() };
        let mut live = VpnState { servers: IndexMap::from([("x".to_string(), lyon)]), ..Default::default() };
        r.loc = Location::country("mullvad", 1, "FR", "France");
        assert_eq!("Mullvad · Lyon", place(&r, Some(&live)));
        r.loc = Location { protocol: Some("openvpn_udp".into()), ..Location::country("airvpn", 1, "FR", "France") };
        assert_eq!("AirVPN · Lyon · OpenVPN", place(&r, Some(&live)));
        r.loc.protocol = Some("auto".into());
        assert_eq!("AirVPN · Lyon", place(&r, Some(&live)));
        live.on_tcp.insert("x".into());
        assert_eq!("AirVPN · Lyon · Using OpenVPN TCP", place(&r, Some(&live)));
        assert_eq!("AirVPN · Fastest", place(&r, None), "not connected");
        r.ts_exit = Some("100.64.0.1".into());
        assert_eq!("Tailscale exit", place(&r, Some(&live)));
    }

    /// A route that goes through another one first has that one's code beside its place, and says when it is gone or why it
    /// can't be used, connected or not.
    #[test]
    fn a_via_route_shows_its_entry() {
        let mut w = Fixture::new(set_up());
        let shown = |w: &Fixture| {
            let v = w.view(None);
            let c = v.exceptions.iter().find(|c| c.id == "us").unwrap().clone();
            assert_eq!(c.entry_bad, !c.warning.is_empty(), "{}", c.warning);
            (c.place, c.entry, c.warning, c.entry_said)
        };
        let place = "Nord · Fastest".to_string();
        assert_eq!((place.clone(), String::new(), String::new(), String::new()), shown(&w));
        let set =
            |w: &mut Fixture, f: &dyn Fn(&mut Route)| f(w.setup.routes.iter_mut().find(|r| r.id == "us").unwrap());
        set(&mut w, &|r| r.via = Some("nl".into()));
        assert_eq!((place.clone(), "NL".into(), String::new(), ", via Netherlands".into()), shown(&w));
        let exits = w.view(None).exits;
        assert_eq!(["US"], exits.iter().filter(|e| e.via).map(|e| e.code.as_str()).collect::<Vec<_>>()[..]);
        // Nord has no multi-hop of its own.
        set(&mut w, &|r| r.via_native = true);
        let why = "One-tunnel multi-hop needs two routes of the same provider that offers it".to_string();
        assert_eq!((place, "NL".into(), why, ", via Netherlands, one tunnel".into()), shown(&w));
        set(&mut w, &|r| r.via = Some("gone".into()));
        let why = "United States goes through a route that no longer exists. Choose another in its Via".to_string();
        assert_eq!(("Entry route removed".into(), "?".into(), why, String::new()), shown(&w));
        assert_eq!("Entry route removed", w.view(None).exits.iter().find(|e| e.via).unwrap().place);
    }

    /// Two routes of one name in the Via menu also say where they exit, or else which profiles list them.
    #[test]
    fn entries_of_one_name_are_told_apart() {
        let to = |id: &str, name: &str, city: Option<&str>| {
            Route::new(id, Location { city: city.map(str::to_string), ..Location::country("nord", 1, "XX", name) })
        };
        let labels = |s: &Setup| {
            let entries: Vec<&Route> = s.routes.iter().collect();
            via_labels(s, &entries).into_values().collect::<Vec<_>>()
        };
        let nl = "Netherlands";
        let ita = to("i", "Italy", Some("Milan"));
        let mut s = Setup { routes: vec![to("a", nl, Some("Amsterdam")), ita.clone()], ..Setup::default() };
        assert_eq!(["Netherlands · Nord", "Italy · Nord"], labels(&s)[..]);
        s.routes.push(to("f", nl, None));
        assert_eq!(["Netherlands · Nord · Amsterdam", "Italy · Nord", "Netherlands · Nord · Fastest"], labels(&s)[..]);
        s.routes = vec![to("f", nl, None), to("g", nl, None), ita];
        let mobile = Profile { added: vec!["g".into()], ..Profile::new("Mobile", "x") };
        s.profiles = vec![Profile::new("Home", "f"), mobile];
        assert_eq!(["Netherlands · Nord · Home", "Netherlands · Nord · Mobile", "Italy · Nord"], labels(&s)[..]);
        let lab = WgPeer::new("Lab", KEY, vec![], KEY, "203.0.113.7:51820", vec![]);
        s.routes[1].wg = Some(lab);
        assert_eq!(["Netherlands · Nord", "Lab", "Italy · Nord"], labels(&s)[..], "an own server has no provider");
    }

    /// The Via menu offers routes some profile lists, as the pages do, and the one it goes through now.
    #[test]
    fn a_via_offers_only_routes_a_profile_lists() {
        let nl = |id: &str| Route::new(id, Location::country("nord", 153, "NL", "Netherlands"));
        let af =
            Route { via: Some("n1".into()), ..Route::new("af", Location::country("nord", 3, "AF", "Afghanistan")) };
        let home = Profile { added: vec!["af".into()], ..Profile::with_apps("Home", DIRECT, &[("sym", "n1")]) };
        let s = Setup {
            routes: vec![nl("n1"), nl("n2"), af.clone()],
            default_route: DIRECT.into(),
            apps: home.apps.clone(),
            added: home.added.clone(),
            profile: Some("Home".into()),
            profiles: vec![home, Profile::new("Mobile", "n1")],
            ..Setup::default()
        };
        let offered = |s: &Setup, r: &Route| via_entries(s, r).iter().map(|e| e.id.clone()).collect::<Vec<_>>();
        assert_eq!(["n1"], offered(&s, &af)[..]);
        assert_eq!(["n1", "n2"], offered(&s, &Route { via: Some("n2".into()), ..af.clone() })[..]);
        // Its profile deleted, what the setup in use lists stays on offer.
        let loose = Setup { profile: None, profiles: vec![Profile::new("Mobile", "x")], ..s.clone() };
        let straight = Route { via: None, ..af };
        assert_eq!(["n1"], offered(&loose, &straight)[..]);
        let mut all = Setup { profiles: vec![], profile: None, ..s };
        assert_eq!(["n1", "n2"], offered(&all, &straight)[..], "without profiles every route");
        all.routes[1].ts_exit = Some("100.64.0.9".into());
        assert_eq!(["n1"], offered(&all, &straight)[..], "never a Tailscale exit");
    }

    /// Up to three apps by name, more as a count; the first five as icons, then +N.
    #[test]
    fn app_names_and_icons() {
        let labels: IndexMap<&str, &str> = [("a.b.Signal", "Signal")].into_iter().collect();
        assert_eq!("No apps assigned", apps_label(&[], &labels, &[]));
        assert_eq!("Signal, Bank", apps_label(&["a.b.Signal", "org.Bank"], &labels, &[]));
        assert_eq!("4 apps", apps_label(&["a", "b", "c", "d"], &labels, &[]));
        // Websites count with them, by the names people read.
        assert_eq!(
            "Signal, bücher.example (xn--bcher-kva.example)",
            apps_label(&["a.b.Signal"], &labels, &["xn--bcher-kva.example"])
        );
        assert_eq!("3 apps · 1 website", apps_label(&["a", "b", "c"], &labels, &["a.example"]));
        assert_eq!("4 websites", apps_label(&[], &labels, &["a.com", "b.com", "c.com", "d.com"]));
        assert_eq!("1 app", count(1));
        let (icons, more) = marks(&["a", "b", "c", "d", "e", "f", "g"], &labels);
        assert_eq!((5, 2), (icons.len(), more));
    }

    /// Speeds read as the Stats page has them: kbps under 1 Mbps, one decimal under 100 Mbps.
    #[test]
    fn speeds() {
        assert_eq!(("0".to_string(), "kbps".to_string()), rate(99));
        assert_eq!(("0.1".to_string(), "kbps".to_string()), rate(100));
        assert_eq!(("1".to_string(), "kbps".to_string()), rate(500));
        assert_eq!(("12.3".to_string(), "Mbps".to_string()), rate(12_345_678));
        assert_eq!(("250".to_string(), "Mbps".to_string()), rate(250_600_000));
    }

    /// Many Nord locations at once: the note on Nord's limit. The home network shows its subnets and way in.
    #[test]
    fn notes_and_home() {
        let mut s = set_up();
        for (n, code) in ["DE", "FR", "SE", "CH", "JP"].iter().enumerate() {
            s.routes.push(Route::new(code, Location::country("nord", n as i32, code, code)));
            s.apps.insert(format!("app{n}"), code.to_string());
        }
        s.home.wg = Some(WgPeer::new("Home", KEY, vec![], KEY, "home.example.net:51820", vec![]));
        s.home.subnets = vec!["192.168.1.0/24".into()];
        let v = Fixture::new(s).view(None);
        assert!(v.nord_note);
        assert_eq!(
            Some(HomeRow {
                title: "192.168.1.0/24".into(),
                sub: "WireGuard · home.example.net".into(),
                login_url: String::new(),
                lit: false,
                opens: String::new(),
            }),
            v.home
        );
        let mut s = set_up();
        s.apps.clear();
        let v = Fixture::new(s).view(None);
        assert!(v.all_default && !v.nord_note);
    }

    /// A paused home tunnel says where home goes instead; Tailscale beside it isn't paused. A switch by network that
    /// didn't happen says why.
    #[test]
    fn what_the_network_changes() {
        let wg = WgPeer::new("Home", "k", vec![], "k", "home.example:51820", vec![]);
        let mut f = Fixture::new(Setup { home: Home { wg: Some(wg), ..Home::default() }, ..set_up() });
        let home = |f: &Fixture| f.view(None).home.unwrap().sub;
        assert_eq!("WireGuard · home.example", home(&f));
        f.paused_on = Some("My house");
        assert_eq!("Home tunnel paused · Direct on My house", home(&f));
        f.setup.home.tailscale = true;
        assert_eq!("Tailscale · Home tunnel paused · Direct on My house", home(&f));
        f.paused_on = None;
        assert_eq!("Tailscale", home(&f));
        assert_eq!("", f.view(None).not_switched);
        f.not_switched = Some("Not switched to Trip");
        assert_eq!("Not switched to Trip", f.view(None).not_switched);
    }
}
