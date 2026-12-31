//! What the window shows and does, apart from how it looks: each screen's words, figures and actions. The window's
//! toolkit code only shows them.
//!
//! [`Ui`] is the window's one model: sign-in, routes, profiles, apps and settings. Thin: the state lives in the store
//! and the connection; what is the window's own is in watches the window redraws on. Its methods return at once, never
//! waiting on the disk, the keyring or the network: that work runs on the app's runtime.

pub mod apps;
pub mod importer;
pub mod limit_sheet;
pub mod picker;
pub mod profiles;
pub mod qr;
pub mod recovery;
mod releases;
pub mod routes;
pub mod settings;
pub mod sign_in;
pub mod stats;
pub mod status;
pub mod tour;
pub mod websites;
pub mod welcome;

use crate::APP;
use crate::apps::DesktopApp;
use crate::clock::elapsed_realtime;
use crate::engine_api::unbraid::NetbirdAccount;
use crate::error::{Challenge, Error, SlotsFull};
use crate::exit_check::{self, ExitReport};
use crate::manual::clean_name;
use crate::model::{
    CarriesDefault, Country, DIRECT, FortiProfile, Home, Location, MAX_PROFILES, OvpnProfile, OwnServer, PREVIOUS,
    Prefs, Profile, Route, Setup, Socks5Profile, SsProfile, WgPeer, new_server_id,
};
use crate::nb_sign_in::{self, NbSignIn};
use crate::prefs::SharedPreferences;
use crate::providers::mullvad::wg_keys;
use crate::providers::nord_api::GroupPlaces;
use crate::providers::proton::{self, ProtonVpn};
use crate::providers::{self, DISGUISE_OPT, Field, PROTECT, Provider, mullvad, nord, proton_auth, proton_directory};
use crate::store::Store;
use crate::ts_login::{self, SignIn};
use crate::ui::apps::AppInfo;
use crate::ui::importer::Draft;
use crate::ui::sign_in::form_key;
use crate::vpn::{Live, Phase, VpnState, vpn_on};
use crate::{app, auto_switch, desktop, http, limits, wg_conf};
use image::RgbaImage;
use indexmap::{IndexMap, IndexSet};
use resvg::{tiny_skia, usvg};
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;
use tokio::runtime::Handle;
use tokio::sync::watch;
use tokio::task::{JoinHandle, JoinSet};

// What the connection is asked. Tests answer it themselves, so they never start the app's own connection.
#[cfg(not(test))]
use crate::vpn as ctl;
#[cfg(test)]
use tests::ctl;

pub(crate) const TAILSCALE_LEFT: &str =
    "Couldn't log this computer out of Tailscale. Remove it in your tailnet's admin console.";

/// Said while a computer signed out of here is still listed there.
pub(crate) const NB_LEFT: &str =
    "Couldn't remove this computer from your NetBird network. Remove it in the NetBird dashboard.";

/// The engine still had Tailscale [`LEAVES`] after a sign-out that leaves the VPN on.
const TAILSCALE_STAYS: &str = "Signing out of Tailscale isn't finished: its sign-in is still on this computer. Sign out \
                               of Tailscale again in a minute.";
/// How long the engine may take to start without Tailscale.
const LEAVES: Duration = Duration::from_secs(if cfg!(test) { 1 } else { 20 });

pub(crate) fn not_stopped(what: &str) -> String {
    format!("Couldn't stop the VPN to {what}. Try again.")
}

/// Whether taking route `id` out of profile `d` removes it altogether: no other profile lists it.
fn drop_removes(s: &Setup, d: &str, id: &str) -> bool {
    !dropped(s, d, id).unlisted(&IndexSet::from([id.to_string()])).is_empty()
}

/// The routes through a Tailscale exit node: they go when Tailscale is signed out of.
fn ts_routes(s: &Setup) -> IndexSet<String> {
    s.routes.iter().filter(|r| r.ts_exit.is_some()).map(|r| r.id.clone()).collect()
}

/// The routes through a NetBird exit node: they go when NetBird is signed out of.
fn nb_routes(s: &Setup) -> IndexSet<String> {
    s.routes.iter().filter(|r| r.nb_exit.is_some()).map(|r| r.id.clone()).collect()
}

/// Whether `url` is another NetBird server than `current`; none is NetBird's own, however it was saved.
pub fn nb_server_changes(url: Option<&str>, current: Option<&str>) -> bool {
    let at = |u: Option<&str>| u.unwrap_or(nb_sign_in::CLOUD).trim_end_matches('/').to_ascii_lowercase();
    at(url) != at(current)
}

/// The routes that go when `s` signs in at NetBird server `url`: a real change drops the old one's exit routes. A server
/// remembered after a sign-out doesn't own the ones a backup brought.
fn nb_server_drops(s: &Setup, url: Option<&str>) -> IndexSet<String> {
    let drops = s.home.netbird_ready() && nb_server_changes(url, s.home.nb_management_url.as_deref());
    if drops { nb_routes(s) } else { IndexSet::new() }
}

/// Why signing out of NetBird, or another server of it, is refused in `s`: one of its routes is a default.
pub fn netbird_refused(s: &Setup) -> Option<CarriesDefault> {
    s.refuses_removing(&nb_routes(s), "NetBird")
}

/// Who signing out of NetBird affects, none when no route uses an exit node of it.
pub fn netbird_text(s: &Setup) -> Option<String> {
    routes::gone_text(s, &nb_routes(s))
}

/// `s` signed out of NetBird: off, without its exit routes, keys and rules. The server stays chosen, as Tailscale's does:
/// signing in again goes to the same one.
fn without_netbird(s: &Setup) -> Setup {
    let gone = nb_routes(s);
    let mut s = without(s, &gone).tidy(&gone);
    let server = s.home.nb_management_url.clone();
    s.home = Home { nb_management_url: server, ..s.home.without_netbird() };
    s
}

/// The NetBird routes the picker says will change. A route only another profile lists stays there. One that kept a Via
/// stays blocked as an exit: it is never reused, unless it is the route being changed.
pub(crate) fn nb_replacements<'a>(s: &'a Setup, target: &str, draft: Option<&str>) -> Vec<&'a Route> {
    let listed: Vec<&Route> =
        s.offered(draft).into_iter().filter(|r| r.nb_exit.is_some() && (r.id == target || r.via.is_none())).collect();
    if draft.is_some() {
        return listed; // the profile gets its own copies of shared routes
    }
    let active: Vec<&Route> = s.active_routes().into_iter().filter(|r| listed.iter().any(|l| l.id == r.id)).collect();
    // Editing an idle route changes it alone. Adding a route reuses an idle one when none is in use.
    if let Some(t) = listed.iter().find(|r| r.id == target && !active.iter().any(|a| a.id == r.id)) {
        return vec![t];
    }
    if active.is_empty() { listed.into_iter().take(1).collect() } else { active }
}

/// Whether anything but profile `d` (none = the setup in use) uses route `id`: the setup in use or another profile, also as
/// the entry of one of its routes.
fn shared(s: &Setup, d: Option<&str>, id: &str) -> bool {
    let others = s.saved().into_iter().filter(|p| Some(p.name.as_str()) != d.or(s.profile.as_deref()));
    let mut used: IndexSet<String> = others.flat_map(|p| p.own()).collect();
    if d.is_some() {
        used.extend(s.live().own());
        used.extend(s.active_routes().iter().map(|r| r.id.clone())); // a route under test too
    }
    s.with_entries(&used).contains(id)
}

/// Of the apps `s` has a route for, in use or in a saved profile, those `missing` from a list just read and still not there
/// when asked again: `entries` reads the desktop entries afresh, only when one is missing.
fn gone_apps(
    s: &Setup,
    missing: impl Fn(&String) -> bool,
    entries: impl FnOnce() -> HashSet<String>,
) -> HashSet<String> {
    let routed = s.apps.keys().chain(s.profiles.iter().flat_map(|p| p.apps.keys()));
    let mut gone: HashSet<String> = routed.filter(|k| missing(k)).cloned().collect();
    if !gone.is_empty() {
        let there = entries();
        gone.retain(|k| !there.contains(k) && !(k.starts_with('/') && Path::new(k).exists()));
    }
    gone
}

/// `s` with a copy of route `id` in its place in profile `d`, and the copy's id.
fn copied(s: &Setup, d: Option<&str>, id: &str) -> (Setup, String) {
    let copy = new_id(s);
    let mut s = s.clone();
    if let Some(r) = s.route(Some(id)).cloned() {
        let hue = next_hue(&s);
        s.routes.push(Route { id: copy.clone(), hue, ..r });
    }
    let s = s.editing(d, |mut p| {
        if p.default_route == id {
            p.default_route = copy.clone();
        }
        p.apps.values_mut().chain(p.sites.values_mut()).filter(|v| *v == id).for_each(|v| *v = copy.clone());
        p.added.iter_mut().filter(|a| *a == id).for_each(|a| *a = copy.clone());
        p
    });
    (s, copy)
}

/// `s` with `target` ([`Ui::add_nb_exit`]) of profile `d` out through NetBird exit node `node`, and that route's id: all of
/// it in one change, so the engine starts once.
fn pick_nb_exit(s: &Setup, target: &str, node: &str, name: &str, d: Option<&str>, alone: bool) -> (Setup, String) {
    let at = |r: &Route| r.nb_exit.as_deref() == Some(node);
    let mut next = s.clone();
    // Copied first when another profile shares it, so nothing changes there.
    let mut own = |id: &str| {
        if !shared(s, d, id) {
            return id.to_string();
        }
        let (with, copy) = copied(&next, d, id);
        next = with;
        copy
    };
    let moves = nb_replacements(s, target, d);
    let moved: IndexMap<&str, String> =
        moves.iter().map(|r| (r.id.as_str(), if at(r) { r.id.clone() } else { own(&r.id) })).collect();
    let mesh = |r: &Route| r.nb_exit.is_some() || r.ts_exit.is_some();
    let of_target = s.route(Some(target)).map(|r| if d.is_some() || mesh(r) { own(target) } else { target.into() });
    let route = (moved.get(target).cloned())
        .or(of_target)
        .or_else(|| moves.iter().find(|r| at(r)).map(|r| r.id.clone()))
        .or_else(|| moved.values().next().cloned())
        .or_else(|| s.routes.iter().find(|r| d.is_some() && at(r) && r.via.is_none()).map(|r| r.id.clone()))
        .unwrap_or_else(|| new_id(&next));
    for r in next.routes.iter_mut().filter(|r| r.id == route || moved.values().any(|id| *id == r.id)) {
        *r = nb_node(r, node, name);
    }
    if next.route(Some(&route)).is_none() {
        let hue = next_hue(&next);
        next = next.imported(nb_node(&Route { hue, ..Route::new(&route, Location::default()) }, node, name), alone);
    }
    let next = next.editing(d, |mut p| {
        if let Some(pkg) = target.strip_prefix("app:") {
            return p.assigned(pkg, Some(&route));
        }
        if target == "default" {
            p.default_route = route.clone();
        } else if target.is_empty() && !p.added.contains(&route) {
            p.added.push(route.clone());
        }
        p
    });
    (next, route)
}

/// `r` through NetBird exit node `node`. Picking the same node again keeps the name the user gave this route.
fn nb_node(r: &Route, node: &str, name: &str) -> Route {
    if r.nb_exit.as_deref() == Some(node) {
        return r.clone();
    }
    Route { nb_exit: Some(node.into()), nb_name: Some(name.into()), ..blank(r) }
}

/// `r` without its source: where it goes out and what it was called there.
fn blank(r: &Route) -> Route {
    Route {
        loc: Location::default(),
        wg: None,
        ovpn: None,
        ss: None,
        forti: None,
        socks5: None,
        keyless: false,
        ts_exit: None,
        ts_name: None,
        nb_exit: None,
        nb_name: None,
        own: None,
        ..r.clone()
    }
}

/// The routes through saved server `id`: they go with it.
fn server_routes(s: &Setup, id: &str) -> IndexSet<String> {
    s.routes.iter().filter(|r| r.own.as_deref() == Some(id)).map(|r| r.id.clone()).collect()
}

/// Why signing out of Tailscale is refused in `s`: one of its routes is a default.
pub fn tailscale_refused(s: &Setup) -> Option<CarriesDefault> {
    s.refuses_removing(&ts_routes(s), "Tailscale")
}

/// Why saved server `id` can't be removed from `s`: a route through it is a default.
pub fn server_refused(s: &Setup, id: &str) -> Option<CarriesDefault> {
    let name = s.servers.iter().find(|v| v.id == id).map(OwnServer::name).filter(|n| !n.is_empty());
    s.refuses_removing(&server_routes(s, id), name.as_deref().unwrap_or("This server"))
}

/// Who signing out of Tailscale affects, none when no route uses an exit node: asked before, said once a command did.
pub fn tailscale_text(s: &Setup) -> Option<String> {
    routes::gone_text(s, &ts_routes(s))
}

/// `s` signed out of Tailscale: off, without its exit routes and its key.
fn without_tailscale(s: &Setup) -> Setup {
    let gone = ts_routes(s);
    let mut s = without(s, &gone).tidy(&gone);
    s.home.tailscale = false;
    s.home.ts_auth_key = None;
    s.home.ts_dns = None;
    s
}

/// Whether a connected VPN stays on through a sign-out of Tailscale: something else of `s` still needs it, also a home
/// tunnel that only pauses now.
fn sign_out_keeps_vpn(s: &Setup, vpn: &VpnState) -> bool {
    vpn.phase == Phase::On && !without_tailscale(s).direct_only(false, false)
}

/// What signing out of Tailscale does to the connection; none while there is none.
pub fn sign_out_text(s: &Setup, vpn: &VpnState) -> Option<String> {
    match vpn.phase {
        Phase::Off => None,
        _ if !sign_out_keeps_vpn(s, vpn) => {
            Some(format!("{APP} also turns off: until you connect again, apps use your normal connection."))
        }
        _ if s.tailscale() => Some("Your other routes stay on; connections start again once.".into()),
        _ => Some("Your other routes stay on.".into()),
    }
}

/// What another control server takes, said before the change, none when nothing: this computer's place in the old one's
/// tailnet (`node`), which only a running connection can end, a saved key and the routes through its exit nodes.
pub fn server_change_text(s: &Setup, node: Option<SignIn>, vpn: &VpnState) -> Option<String> {
    let old = settings::ts_server_name(s.home.ts_control_url.as_deref());
    let gone = ts_routes(s);
    let joined = ts_login::joined(node);
    let connected = vpn.phase == Phase::On && s.tailscale();
    let goes = [
        (joined && connected).then(|| format!("this computer is signed out of {old} first")),
        s.home.ts_auth_key.as_ref().map(|_| "the key you saved is forgotten".into()),
        match gone.len() {
            0 => None,
            1 => Some("the route through the old server's exit node is removed".into()),
            _ => Some("the routes through the old server's exit nodes are removed".into()),
        },
    ];
    let goes: Vec<String> = goes.into_iter().flatten().collect();
    let text = [
        (!goes.is_empty()).then(|| format!("If you change the server, {}.", crate::backup::list(&goes))),
        (!gone.is_empty()).then(|| routes::affected(s, &gone)),
        (joined && !connected).then(|| {
            let connect = if s.tailscale() { "Connect" } else { "Turn Tailscale on and connect" };
            format!(
                "{connect} before you change the server: {APP} can only sign this computer out of {old} while \
                 connected. Otherwise it stays listed there."
            )
        }),
    ];
    Some(text.into_iter().flatten().collect::<Vec<_>>().join(" ")).filter(|t| !t.is_empty())
}

/// Who removing saved server `id` affects, none when no route uses it: asked before, said once a command did.
pub fn server_text(s: &Setup, id: &str) -> Option<String> {
    routes::gone_text(s, &server_routes(s, id))
}

/// What removing saved server `id`, a proxy, leaves as it is: its program stays on Direct. None for any other server, or
/// while another proxy names that program too.
pub fn left_direct(s: &Setup, id: &str) -> Option<String> {
    let app = s.servers.iter().find(|v| v.id == id)?.socks5.as_ref()?.program.as_deref()?;
    let left = Setup { servers: s.servers.iter().filter(|v| v.id != id).cloned().collect(), ..Setup::default() };
    let says = format!("{} stays on Direct until you give it another route in Apps.", crate::socks5::app_name(app));
    left.runs_proxy(app).is_none().then_some(says)
}

/// Why route `id` can't be removed from `s`: it is a default, there or in a saved profile.
pub fn route_refused(s: &Setup, id: &str) -> Option<CarriesDefault> {
    let name = s.route(Some(id)).map(Route::name);
    s.refuses_removing(&IndexSet::from([id.to_string()]), name.as_deref().unwrap_or("This route"))
}

/// `s` without routes `gone`; the store then puts their apps back on the default and drops their websites
/// ([`Setup::tidy`]). Check [`Setup::refuses_removing`] first: the default itself never moves.
fn without(s: &Setup, gone: &IndexSet<String>) -> Setup {
    Setup { routes: s.routes.iter().filter(|r| !gone.contains(&r.id)).cloned().collect(), ..s.clone() }
}

/// `s` with route `id` taken out of profile `d`.
fn dropped(s: &Setup, d: &str, id: &str) -> Setup {
    s.editing(Some(d), |mut p| {
        p.apps.retain(|_, v| v != id);
        p.sites.retain(|_, v| v != id);
        p.added.retain(|a| a != id);
        p
    })
}

/// A route change that would take a provider over its connection limit, waiting for the user's answer: `apply` saves
/// it all the same; `share`, when one of that provider's routes is already on a server, names that server and puts
/// both routes on it.
pub struct LimitAsk {
    pub text: String,
    pub apply: Box<dyn Fn() + Send + Sync>,
    pub share: Option<(String, Box<dyn Fn() + Send + Sync>)>,
}

/// The sign-in forms, by provider. In memory only (they hold secrets): they last as long as the app, never longer.
#[derive(Clone, Debug, Default)]
pub struct Forms {
    /// What is typed, by [`form_key`] ("provider:field").
    pub form: IndexMap<String, String>,
    /// The last sign-in error per provider id.
    pub errors: IndexMap<String, String>,
    /// Where the user can fix that error (a device list), per provider id.
    pub links: IndexMap<String, String>,
    /// A question the provider asked before it signs in (a two-factor code, a captcha), per provider id.
    pub challenges: IndexMap<String, Challenge>,
    /// Providers whose every device slot is taken and that can sign the other devices out, once the user agrees.
    pub full: IndexMap<String, SlotsFull>,
    /// Those of `full` the user agreed to, while the sign-in each was for is under way or waits for an answer. Kept here
    /// only, never with the question: whoever answers one later hasn't agreed to anything.
    agreed: IndexMap<String, SlotsFull>,
}

impl Forms {
    /// Forgets what provider `id` last answered: its error, link, question and offer, agreed to or not.
    pub fn forget_answer(&mut self, id: &str) {
        self.errors.shift_remove(id);
        self.links.shift_remove(id);
        if let Some(c) = self.challenges.shift_remove(id) {
            proton::abandon(&c.keep);
        }
        self.full.shift_remove(id);
        self.agreed.shift_remove(id);
    }

    /// A sign-in to `id` starts: its last error and offer go. The hidden values to send along: the answered question's
    /// and those of an offer the user `agreed` to, now or before that question.
    fn begin(&mut self, id: &str, agreed: bool) -> IndexMap<String, String> {
        self.errors.shift_remove(id);
        self.links.shift_remove(id);
        if let Some(offer) = self.full.shift_remove(id).filter(|_| agreed) {
            self.agreed.insert(id.into(), offer);
        }
        // They go with this sign-in from now on: its next question brings new ones.
        let mut hidden = self.challenges.get_mut(id).map(|c| std::mem::take(&mut c.keep)).unwrap_or_default();
        hidden.extend(self.agreed.get(id).map(|o| o.retry.clone()).unwrap_or_default());
        hidden
    }

    /// Takes back what the user agreed to for `id`: it is on offer again. A question asked meanwhile stays, to be answered
    /// without it.
    fn withdraw(&mut self, id: &str) {
        if let Some(offer) = self.agreed.shift_remove(id) {
            self.full.insert(id.into(), offer);
        }
    }

    /// How a sign-in to `id` ended, in words: `failure`'s link, question or offer goes with it.
    fn end(&mut self, id: &str, failure: Option<&Error>, error: Option<&String>) {
        if let Some(e) = error {
            self.errors.insert(id.into(), e.clone());
        }
        // A new question replaces the last one (its answer is spent); any other outcome ends the questions, and what was
        // agreed to with them.
        if let Some(Error::Challenge(c)) = failure {
            self.form.shift_remove(&form_key(id, &c.field.key));
            self.challenges.insert(id.into(), (**c).clone());
        } else {
            self.challenges.shift_remove(id);
            self.full.shift_remove(id);
            self.agreed.shift_remove(id);
        }
        match failure {
            Some(Error::Auth { url: Some(u), .. }) => {
                self.links.insert(id.into(), u.clone());
            }
            Some(Error::SlotsFull(o)) => {
                self.links.insert(id.into(), o.url.clone());
                self.full.insert(id.into(), (**o).clone());
            }
            _ => {}
        }
    }
}

/// What the forms' background work checks before it lands, taken together with the forms' own changes.
#[derive(Default)]
struct Pending {
    /// Files being read into a form, per provider: closing the form or picking another file makes an older read moot.
    reads: HashMap<String, i32>,
    /// Sign-ins whose form was closed while they ran: a failure leaves no error and brings nothing back.
    dismissed: HashSet<String>,
}

impl Pending {
    fn bump(&mut self, provider: &str) -> i32 {
        let n = self.reads.entry(provider.into()).or_insert(0);
        *n += 1;
        *n
    }
}

/// A provider's server-list fetch under way, or why the last one failed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Fetch {
    Loading,
    Failed(String),
}

/// The rounds of asking the exits, four at most, also when Routes is opened again: counted for one engine start, and
/// anew when other routes are silent ([`routes::silent`]). A route that recovers gets one more.
#[derive(Default)]
struct Tried {
    engine: i32,
    silent: HashSet<String>,
    rounds: i32,
    /// Routes whose latest check had failed ([`VpnState::failed`]).
    failed: IndexSet<String>,
    /// How many times a route's recovery gave one more round.
    recoveries: i32,
}

/// Whether a route still without its exit's address `passed` its latest check after it had `failed` the one before.
fn recovered_exit(failed: &IndexSet<String>, passed: &IndexSet<String>, exits: &IndexMap<String, ExitReport>) -> bool {
    passed.intersection(failed).any(|id| exits.get(id).is_none_or(|r| r.ip.is_none()))
}

/// The window's model, one for as long as the window lives.
pub struct Ui {
    store: Arc<Store>,
    rt: Handle,
    live: &'static Live,
    ui_prefs: Option<&'static SharedPreferences>,
    /// Signed in to at least one provider, or holding an imported config.
    pub signed_in: watch::Sender<bool>,
    /// Server catalog per provider id.
    pub countries: watch::Sender<IndexMap<String, Vec<Country>>>,
    /// True once the saved catalogs are read: until then an empty one means not read yet, not missing.
    pub catalogs_read: watch::Sender<bool>,
    /// Each provider's server-list fetch under way or failed; none once it worked.
    pub fetches: watch::Sender<IndexMap<String, Fetch>>,
    /// Counts catalog refreshes, also ones that brought the same list (its saved copy is fresh again).
    pub refreshed: watch::Sender<i32>,
    pub apps: watch::Sender<Vec<AppInfo>>,
    /// The installed-apps notice: the app list is read only once the user accepted it.
    pub disclosed: watch::Sender<bool>,
    /// The list of websites just imported, while the page offers to undo it.
    pub site_undo: watch::Sender<Option<Arc<crate::site_import::Batch>>>,
    /// Exit checks by route id ([`exit_check`]): kept in memory only, and dropped when the VPN stops.
    pub exits: watch::Sender<IndexMap<String, ExitReport>>,
    tried: Mutex<Tried>,
    /// The device slots of the providers signed out of.
    slots: releases::Slots,
    /// Signing in to NetBird in the browser.
    pub nb_sign_in: Arc<NbSignIn>,
    /// Something sign-out couldn't finish and the user must do by hand; shown in Settings until it is dismissed.
    pub notice: watch::Sender<Option<String>>,
    pub forms: watch::Sender<Forms>,
    pending: Mutex<Pending>,
    /// Provider ids with a sign-in in flight. It runs here, not in the screen, so leaving the screen can't drop or repeat it.
    pub signing: watch::Sender<IndexSet<String>>,
    /// Import prompts waiting for input; same lifetime as [`Ui::forms`].
    pub import_draft: watch::Sender<Draft>,
    /// The backup dialog; same lifetime, and as secret.
    pub backup: watch::Sender<settings::backup::Flow>,
    /// By Nord server type and protocol, where it has servers.
    group_places: Mutex<HashMap<(String, Option<String>), GroupPlaces>>,
    /// Whether the window is on screen; it says so itself.
    pub shown: watch::Sender<bool>,
    /// App list reads asked for: only the newest one's answer is used.
    apps_asked: Mutex<i32>,
    /// Icons drawn, the most recently used last.
    icons: Mutex<IndexMap<String, Arc<RgbaImage>>>,
    pub limit_ask: watch::Sender<Option<Arc<LimitAsk>>>,
    /// The profile a switch waits for: no profile holds the setup in use, so the user is asked whether to save it first.
    pub switch_ask: watch::Sender<Option<String>>,
    /// The profile shown on Routes and Apps when it isn't the one in use; none = the one in use (the live setup).
    pub viewing: watch::Sender<Option<String>>,
    /// Set by a profile asked for from the command line: the window shows Routes, where the profile is shown to be used.
    pub routes_wanted: watch::Sender<bool>,
}

/// Waits until the counts are to be asked for again: at `due` while the window stays open, or when it opens. An error
/// once the app is gone. This process stays in the tray for days, and asks nothing there.
async fn count_due(shown: &mut watch::Receiver<bool>, due: i64) -> Result<(), watch::error::RecvError> {
    while *shown.borrow() {
        let left = due - elapsed_realtime();
        if left <= 0 {
            return Ok(());
        }
        // A minute at a time: a count also ages while the computer sleeps, which this wait doesn't see.
        let wait = Duration::from_millis(left.min(60_000) as u64);
        if let Ok(hidden) = tokio::time::timeout(wait, shown.wait_for(|on| !*on)).await {
            hidden?;
        }
    }
    shown.wait_for(|on| *on).await.map(|_| ())
}

fn held<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The settings that decide which places `provider` lists: only Mullvad has any. It filters them by who owns the
/// server, and has another list with Disguise on.
fn country_opts(s: &Setup, provider: &str) -> [Option<String>; 2] {
    [mullvad::OWNED, DISGUISE_OPT].map(|k| s.opt(provider, k).filter(|_| provider == "mullvad"))
}

fn now_ms() -> i64 {
    chrono::Utc::now().timestamp_millis()
}

/// Deletes the stopped VPN's Tailscale node. One the engine can't delete, `logged_out` already, is on no tailnet's list
/// any more: noted, or the next sign-out would say that it still is.
async fn forget_node(store: &Store, logged_out: bool) {
    if ctl::forget_tailscale(store).await.is_err() && logged_out && store.ts_node.borrow().is_some() {
        store.set_ts_node(Some(SignIn::Asks));
    }
}

/// `f` on the runtime's blocking threads: the store, files, the clipboard and the network.
async fn blocking<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> T {
    match tokio::task::spawn_blocking(f).await {
        Ok(v) => v,
        Err(e) => std::panic::resume_unwind(e.into_panic()),
    }
}

/// Don't leave a secret on the clipboard for the next app to read: cleared only if the clip is `secret` (surrounding
/// space ignored, as pasted configs carry it). Blocks on the clipboard.
fn clear_clip_if(secret: &str) {
    if !secret.trim().is_empty() && desktop::clip_text().is_some_and(|c| c.trim() == secret.trim()) {
        desktop::clear_clip();
    }
}

/// A route's own blocking choice at `provider`: one equal to its page's is dropped, so the route follows the page again.
fn own_blocking(s: &Setup, provider: &str, on: bool) -> Option<bool> {
    Some(on).filter(|on| *on != (s.opt(provider, PROTECT).as_deref() == Some("on")))
}

fn provider_name(id: &str) -> String {
    providers::get(id).map_or_else(|| id.to_string(), |p| p.name().to_string())
}

/// Unique even for two routes added in the same millisecond (ids key the route lists).
fn new_id(s: &Setup) -> String {
    loop {
        let id = format!("r{:08x}", rand::random::<u32>());
        if s.routes.iter().all(|r| r.id != id) {
            return id;
        }
    }
}

fn next_hue(s: &Setup) -> i32 {
    (0..=6).find(|h| s.routes.iter().all(|r| r.hue != *h)).unwrap_or(s.routes.len() as i32)
}

/// Why a route that goes through another one can't become a Tailscale exit.
const EXIT_VIA: &str =
    "A Tailscale exit node can't use Via. To use this node, choose “Straight to the server” under Via first.";

/// Whether `r` is a Tailscale exit that can run: one with a Via stays blocked until that is cleared.
pub(crate) fn straight_exit(r: &Route) -> bool {
    r.ts_exit.is_some() && r.via.is_none()
}

/// The viewed profile, if it exists in `s` and isn't the one in use: edits go to it alone.
fn draft_of(viewing: Option<&str>, s: &Setup) -> Option<String> {
    viewing.filter(|n| Some(*n) != s.profile.as_deref() && s.profiles.iter().any(|p| p.name == *n)).map(str::to_string)
}

/// Gives a server's config, whichever kind it is, the name `n`.
fn name_all(
    n: &str,
    wg: &mut Option<WgPeer>,
    ovpn: &mut Option<OvpnProfile>,
    ss: &mut Option<SsProfile>,
    forti: &mut Option<FortiProfile>,
    socks5: &mut Option<Socks5Profile>,
) {
    if let Some(w) = wg {
        w.name = n.into();
    }
    if let Some(o) = ovpn {
        o.name = n.into();
    }
    if let Some(x) = ss {
        x.name = n.into();
    }
    if let Some(f) = forti {
        f.name = n.into();
    }
    if let Some(p) = socks5 {
        p.name = n.into();
    }
}

/// `f` as straight RGBA: a PNG at its own size, an SVG drawn to fill 96 px.
fn raster(f: &Path) -> Option<RgbaImage> {
    let bytes = std::fs::read(f).ok()?;
    if !f.extension().is_some_and(|e| e.eq_ignore_ascii_case("svg")) {
        return image::load_from_memory(&bytes).ok().map(|i| i.to_rgba8());
    }
    let tree = usvg::Tree::from_data(&bytes, &usvg::Options::default()).ok()?;
    let mut p = tiny_skia::Pixmap::new(96, 96)?;
    let k = 96.0 / tree.size().width().max(tree.size().height());
    resvg::render(&tree, tiny_skia::Transform::from_scale(k, k), &mut p.as_mut());
    let rgba = p.pixels().iter().flat_map(|c| {
        let c = c.demultiply();
        [c.red(), c.green(), c.blue(), c.alpha()]
    });
    RgbaImage::from_raw(96, 96, rgba.collect())
}

impl Ui {
    /// The window's model on the app's store, runtime and connection: after [`app::init`].
    pub fn new() -> Arc<Ui> {
        Ui::with(
            app::store().clone(),
            app::runtime().clone(),
            crate::vpn::live(),
            SharedPreferences::named("unbraid_ui").ok(),
        )
    }

    pub(crate) fn with(
        store: Arc<Store>,
        rt: Handle,
        live: &'static Live,
        ui_prefs: Option<&'static SharedPreferences>,
    ) -> Arc<Ui> {
        let disclosed = ui_prefs.is_some_and(|p| p.get_boolean("disclosure_accepted", false));
        let ui = Arc::new(Ui {
            slots: releases::Slots::new(store.clone()),
            nb_sign_in: Arc::new(NbSignIn::new(store.clone(), rt.clone())),
            store,
            rt,
            live,
            ui_prefs,
            signed_in: watch::Sender::new(false),
            countries: watch::Sender::new(IndexMap::new()),
            catalogs_read: watch::Sender::new(false),
            fetches: watch::Sender::default(),
            refreshed: watch::Sender::new(0),
            apps: watch::Sender::new(vec![]),
            disclosed: watch::Sender::new(disclosed),
            site_undo: watch::Sender::new(None),
            exits: watch::Sender::new(IndexMap::new()),
            tried: Mutex::default(),
            notice: watch::Sender::new(None),
            forms: watch::Sender::new(Forms::default()),
            pending: Mutex::default(),
            signing: watch::Sender::new(IndexSet::new()),
            import_draft: watch::Sender::new(Draft::default()),
            backup: watch::Sender::default(),
            group_places: Mutex::default(),
            shown: watch::Sender::new(false),
            apps_asked: Mutex::new(0),
            icons: Mutex::default(),
            limit_ask: watch::Sender::new(None),
            switch_ask: watch::Sender::new(None),
            viewing: watch::Sender::new(None),
            routes_wanted: watch::Sender::new(false),
        });
        ui.opened();
        ui.follow_exits();
        ui.follow_releases();
        ui.follow_counts();
        ui
    }

    /// What each provider counts in use, for the warning before a change: asked when the app starts, when a login changes
    /// and when [`count_due`] says so.
    fn follow_counts(&self) {
        let (mut accounts, mut shown, live) = (self.store.accounts(), self.shown.subscribe(), self.live);
        self.rt.spawn(async move {
            loop {
                let all = accounts.borrow_and_update().clone();
                live.counts.forget_except(&all);
                let ask = move || live.counts.ask_all(&all, |id| live.tunnels(id));
                let wait = tokio::task::spawn_blocking(ask).await.unwrap_or(limits::AGAIN);
                let next = tokio::select! {
                    r = accounts.changed() => r,
                    r = count_due(&mut shown, elapsed_realtime() + wait) => r,
                };
                if next.is_err() {
                    return;
                }
            }
        });
    }

    /// Takes up the saved settings, once they are open: at start, or after [`Ui::try_again`] and [`Ui::start_fresh`].
    fn opened(self: &Arc<Self>) {
        if self.store.unreadable.borrow().is_some() {
            return;
        }
        let s = self.store.current();
        // A running VPN keeps its controls, also after its last provider signed out (its routes' apps wait blocked).
        let signed_in = !self.store.accounts().borrow().is_empty()
            || s.routes.iter().any(Route::imported)
            || !s.servers.is_empty()
            || s.home.tailscale
            || s.home.wg.is_some()
            || s.home.netbird
            || s.home.netbird_ready()
            || self.live.state.borrow().phase != Phase::Off;
        self.signed_in.send_replace(signed_in);
        let u = self.clone();
        self.rt.spawn_blocking(move || {
            // Catalogs are multi-MB: refreshed once a day, not on every launch (the picker refreshes an empty one itself).
            for id in u.store.current_accounts().keys().filter(|id| !u.store.countries_fresh(id)) {
                u.refresh_countries(id);
            }
            // Read off the window's thread, for the same reason. A list fetched meanwhile is newer and stays.
            let saved: IndexMap<String, Vec<Country>> =
                providers::all().into_iter().map(|p| (p.id().to_string(), u.store.countries(p.id()))).collect();
            u.countries.send_modify(|c| {
                let fetched = std::mem::replace(c, saved);
                c.extend(fetched);
            });
            u.catalogs_read.send_replace(true);
        });
        self.save_imported_servers();
        self.slots.ask();
    }

    /// The setup as it stands, and its changes to come.
    pub fn setup(&self) -> watch::Receiver<Setup> {
        self.store.setup()
    }

    /// The accounts signed in, by provider id.
    pub fn accounts(&self) -> watch::Receiver<IndexMap<String, String>> {
        self.store.accounts()
    }

    /// The connection as it stands, and its changes to come.
    pub fn vpn(&self) -> watch::Receiver<VpnState> {
        self.live.state.subscribe()
    }

    /// The store, the connection and the runtime this model works on, for the command line's requests.
    pub(crate) fn store(&self) -> &Arc<Store> {
        &self.store
    }

    pub(crate) fn live(&self) -> &'static Live {
        self.live
    }

    pub(crate) fn rt(&self) -> &Handle {
        &self.rt
    }

    // ---- catalogs and the exit checks --------------------------------------------------------------------------------

    // A stop or a restart retires every answer: they were about tunnels that no longer run. A tunnel that stops
    // answering retires its own.
    fn follow_exits(self: &Arc<Self>) {
        let (me, mut state) = (Arc::downgrade(self), self.live.state.subscribe());
        self.rt.spawn(async move {
            loop {
                {
                    let Some(ui) = me.upgrade() else { return };
                    ui.land_exits(&state.borrow_and_update(), IndexMap::new());
                }
                if state.changed().await.is_err() {
                    return;
                }
            }
        });
    }

    /// Adds the answers just taken, `new`, to those there are, and keeps the ones that hold with the connection as `v`
    /// has it: taken from the engine that runs, through a tunnel that still answers.
    fn land_exits(&self, v: &VpnState, new: IndexMap<String, ExitReport>) {
        let silent = self.tried(v).silent.clone();
        let holds = |id: &String, r: &ExitReport| v.phase == Phase::On && r.engine == v.engine && !silent.contains(id);
        self.exits.send_if_modified(|x| {
            let before = x.clone();
            x.retain(|id, r| holds(id, r));
            x.extend(new.into_iter().filter(|(id, r)| holds(id, r)));
            *x != before
        });
    }

    /// The rounds asked so far with the connection as `v` has it.
    fn tried(&self, v: &VpnState) -> MutexGuard<'_, Tried> {
        let running = self.live.running();
        let routes = running.iter().flat_map(Setup::active_routes);
        let silent: HashSet<String> = routes.filter(|r| routes::silent(v, r)).map(|r| r.id.clone()).collect();
        let mut tried = held(&self.tried);
        if (tried.engine, &tried.silent) != (v.engine, &silent) {
            *tried = Tried { engine: v.engine, silent, recoveries: tried.recoveries, ..Tried::default() };
        } else if tried.rounds == 4 && recovered_exit(&tried.failed, &v.passed, &self.exits.borrow()) {
            tried.rounds = 3;
            tried.recoveries += 1;
        }
        tried.failed.clone_from(&v.failed);
        tried
    }

    /// Changes when a route's recovery gives the exits one more round with the connection as `v` has it.
    pub fn exit_recoveries(&self, v: &VpnState) -> i32 {
        self.tried(v).recoveries
    }

    /// Whether the exits may still be asked as things stand.
    pub fn exit_tries_left(&self) -> bool {
        self.tried(&self.live.state.borrow()).rounds < 4
    }

    /// Asks the exits of running routes that have no answer yet from the engine that runs now, but for silent ones;
    /// routes sharing a tunnel share one request. Dropping the future stops the asking, so leaving the screen stops it.
    /// True when none is left to ask.
    pub async fn check_exits(self: &Arc<Self>) -> bool {
        let ui = self.clone();
        let mut asking = JoinSet::new();
        asking.spawn_on(async move { ui.ask_exits().await }, &self.rt);
        asking.join_next().await.and_then(Result::ok).unwrap_or(false)
    }

    async fn ask_exits(&self) -> bool {
        let now = self.live.state();
        if now.phase != Phase::On {
            return true;
        }
        let Some(running) = self.live.running() else { return true };
        let answered: HashSet<String> = self
            .exits
            .borrow()
            .iter()
            .filter(|(_, r)| r.engine == now.engine && r.ip.is_some())
            .map(|(id, _)| id.clone())
            .collect();
        let active: HashSet<&str> =
            running.active_routes().into_iter().filter(|r| !routes::silent(&now, r)).map(|r| r.id.as_str()).collect();
        let tags: IndexMap<String, String> = self
            .live
            .tags()
            .into_iter()
            .filter(|(id, _)| !answered.contains(id) && active.contains(id.as_str()))
            .collect();
        if tags.is_empty() {
            return true;
        }
        {
            let mut tried = self.tried(&now);
            if tried.rounds >= 4 {
                return false;
            }
            tried.rounds += 1;
        }
        exit_check::ask(&tags, |ids, ip| {
            let (at, engine) = (now_ms(), now.engine);
            let report = |id: &String| ExitReport { ip: ip.clone(), at, engine, server: now.servers.get(id).cloned() };
            let reports = ids.iter().map(|id| (id.clone(), report(id))).collect();
            // Held while they land, as the clearing above reads it: a restart while asking means these answers are stale.
            self.land_exits(&self.live.state.borrow(), reports);
        })
        .await
    }

    pub fn accept_disclosure(self: &Arc<Self>) {
        if let Some(p) = self.ui_prefs {
            self.rt.spawn_blocking(move || p.edit(|e| e.put_boolean("disclosure_accepted", true)));
        }
        if !*self.disclosed.borrow() {
            self.disclosed.send_replace(true);
            self.load_apps(crate::apps::scan);
        }
    }

    // ---- signing in and out -----------------------------------------------------------------------------------------

    /// Forgets a provider's half-filled sign-in form, on an explicit Back or Close. Leaving the window keeps it, so the
    /// user can fetch a key from the browser and come back.
    pub fn discard_form(&self, id: &str) {
        let mut pending = held(&self.pending);
        pending.bump(id);
        // A sign-in in flight still finishes (a device slot it registers must be saved), but its form is gone for good.
        if self.signing.borrow().contains(id) {
            pending.dismissed.insert(id.into());
        }
        let prefix = format!("{id}:");
        self.forms.send_modify(|f| {
            f.form.retain(|k, _| !k.starts_with(&prefix));
            f.forget_answer(id);
        });
    }

    /// Drops every offer to sign out other devices, agreed to or not, also for a sign-in under way: Add provider was left.
    /// A question that is open, or still comes, is answered without it.
    pub fn discard_forced(&self) {
        self.forms.send_modify(|f| {
            f.full.clear();
            f.agreed.clear();
        });
    }

    /// Takes back an agreement to sign out `id`'s other devices, also for a sign-in under way: nothing after that one
    /// signs them out unless the user agrees again.
    pub fn withdraw_forced(&self, id: &str) {
        self.forms.send_modify(|f| f.withdraw(id));
    }

    /// Signs in to `provider` using `input` as typed: secrets are never trimmed. The outcome lands in [`Forms::errors`]
    /// (or the accounts on success). Ignored while one is already running for this provider. `agreed`: the user has just
    /// agreed to the offer in [`Forms::full`].
    pub fn sign_in(self: &Arc<Self>, provider: &str, input: IndexMap<String, String>, agreed: bool) {
        let Some(p) = providers::get(provider) else { return };
        let id = p.id();
        if self.signing.borrow().contains(id) {
            return;
        }
        if self.store.accounts().borrow().get(id).is_some_and(|blob| !proton::lacks_list(id, blob)) {
            self.forms.send_modify(|f| {
                f.errors.insert(id.into(), format!("Already signed in to {}", p.name()));
            });
            return;
        }
        let asked = self.forms.borrow().challenges.get(id).cloned();
        let mut hidden = IndexMap::new();
        self.forms.send_modify(|f| hidden = f.begin(id, agreed));
        self.signing.send_modify(|s| {
            s.insert(id.into());
        });
        let ui = self.clone();
        self.rt.spawn(async move {
            let u = ui.clone();
            let question = asked.map(|c| c.field);
            let failure = match tokio::task::spawn_blocking(move || u.signed_in_to(p, &input, question, hidden)).await {
                Ok(done) => done.err(),
                // A sign-in that broke down is explained as one that went wrong.
                Err(_) => Some(Error::State(String::new())),
            };
            let error = failure
                .as_ref()
                .map(|e| if let Error::Challenge(c) = e { c.message.clone() } else { http::explain(e, p.name()) });
            // With the form's own changes, as Back makes them: a form closed now never gets this attempt's error.
            let mut pending = held(&ui.pending);
            ui.forms.send_modify(|f| {
                if error.is_none() {
                    // A file still being read must not refill the form just used.
                    pending.bump(id);
                    f.form.retain(|k, _| !k.starts_with(&format!("{id}:")));
                }
                if !pending.dismissed.remove(id) {
                    f.end(id, failure.as_ref(), error.as_ref());
                } else if let Some(Error::Challenge(c)) = &failure {
                    proton::abandon(&c.keep);
                } else if let (Some(Error::DeviceLeft(_)), Some(e)) = (&failure, &error) {
                    ui.warn(e); // no form to show it in, but the device still has to be removed by hand
                }
            });
            ui.signing.send_modify(|s| {
                s.shift_remove(id);
            });
        });
    }

    /// The sign-in itself: the account saved, a fresh install's placeholder route pointed at it, its countries read.
    /// `question` is the field the provider asked for besides its own; `hidden` goes along with what was typed.
    fn signed_in_to(
        self: &Arc<Self>,
        p: &'static dyn Provider,
        input: &IndexMap<String, String>,
        question: Option<Field>,
        hidden: IndexMap<String, String>,
    ) -> Result<(), Error> {
        let id = p.id();
        let mut fields = p.fields();
        fields.extend(question);
        let mut clean: IndexMap<String, String> = fields
            .iter()
            .map(|f| {
                let v = input.get(&f.key).map_or("", String::as_str);
                (f.key.clone(), if f.secret { v.to_string() } else { v.trim().to_string() })
            })
            .collect();
        clean.extend(hidden);
        if let Some((p, blob)) = proton::of(id).zip(self.store.current_accounts().get(id)) {
            self.add_list(p, blob, &clean)?;
            input.values().for_each(|v| clear_clip_if(v));
            return Ok(());
        }
        // No release of this provider runs meanwhile: it could remove the device this sign-in uses.
        let turn = crate::rotation::turn(id);
        let (saved, first) = {
            let _turn = held(&turn);
            let blob = p.sign_in(&clean)?;
            (self.slots.list.sign_in(id, &blob), p.first(&blob))
        };
        self.slots.ask();
        held(&providers::SIGNED_IN_AT).insert(id.into(), elapsed_realtime());
        // First provider on a fresh install: its placeholder route goes there. Nothing else moves.
        let before: Vec<String> = self.store.current_accounts().into_keys().filter(|k| k != id).collect();
        self.store.update(|s| s.signed_in(&first, &before));
        self.signed_in.send_replace(true);
        if saved {
            input.values().for_each(|v| clear_clip_if(v));
        }
        self.refresh_countries(id);
        Ok(())
    }

    /// Signs the account `blob` of `p` in to Proton, for Proton's own server list. Its config stays as it is.
    fn add_list(&self, p: &ProtonVpn, blob: &str, input: &IndexMap<String, String>) -> Result<(), Error> {
        let session = p.signs_in(input)?;
        let session = session.ok_or_else(|| Error::Fail("Enter the Proton account's username and password.".into()))?;
        // Only into the account it was asked for: that one may be signed out, or another signed in, by now.
        let with = proton::with_session(blob, Some(session.clone()));
        if with.is_some_and(|with| self.store.edit_account(p.id(), |now| (now == blob).then_some(with))) {
            return Ok(());
        }
        proton_directory::forget(&session.uid);
        proton_auth::revoke(&session);
        Err(Error::Fail("Couldn't save the Proton session. Open Proton's settings and try again.".into()))
    }

    /// Ends `provider`'s sign-in to Proton: its own server list goes, the account stays.
    pub fn drop_list(&self, provider: &str) {
        let mut ended = None;
        self.store.edit_account(provider, |blob| {
            ended = proton::session(blob);
            proton::with_session(blob, None).filter(|_| ended.is_some())
        });
        if let Some(session) = ended {
            proton_directory::forget(&session.uid);
            self.rt.spawn_blocking(move || proton_auth::revoke(&session));
        }
    }

    /// `provider`'s third-party server list ([`proton::SWITCH`]), on or off. The countries read until now were the other choice's.
    fn set_third_party_list(self: &Arc<Self>, provider: &str, on: bool) {
        let change = |blob: &str| proton::with_catalogue(blob, on).filter(|_| proton::third_party(blob) != on);
        if self.store.edit_account(provider, change) {
            self.countries.send_modify(|all| {
                all.shift_remove(provider);
            });
            self.refresh_countries(provider);
        }
    }

    /// A config file picked in a sign-in form, read off the window's thread, into `form_key`.
    pub fn load_form_file(self: &Arc<Self>, file: PathBuf, form_key: String, provider: String) {
        let mine = held(&self.pending).bump(&provider);
        let ui = self.clone();
        self.rt.spawn_blocking(move || {
            let text = importer::read_capped(&file);
            let pending = held(&ui.pending);
            if pending.reads.get(&provider) != Some(&mine) {
                return; // the form was closed, or another file chosen, meanwhile
            }
            ui.forms.send_modify(|f| match text {
                None => {
                    f.errors.insert(provider.clone(), importer::UNREADABLE.into());
                }
                Some(t) => {
                    f.form.insert(form_key, t);
                    f.errors.shift_remove(&provider);
                }
            });
        });
    }

    /// A QR code read for a sign-in field from the picture `file` (none: the chooser was cancelled), off the window's
    /// thread.
    pub fn read_qr(self: &Arc<Self>, file: Option<PathBuf>, form_key: String, provider: String) {
        let mine = held(&self.pending).bump(&provider);
        let Some(file) = file else { return };
        let ui = self.clone();
        self.rt.spawn_blocking(move || {
            let text = qr::decode(&file).filter(|t| !t.trim().is_empty());
            let pending = held(&ui.pending);
            if pending.reads.get(&provider) != Some(&mine) {
                return; // closed, or another read started meanwhile
            }
            ui.forms.send_modify(|f| match text {
                None => {
                    f.errors.insert(
                        provider.clone(),
                        "No QR code found in that picture. Try again closer, or type it in.".into(),
                    );
                }
                Some(t) => {
                    f.form.insert(form_key, t.trim().chars().take(200).collect());
                    f.forget_answer(&provider);
                }
            });
        });
    }

    /// Clears the clipboard of `secret` if it holds it, off the window's thread; see [`clear_clip_if`].
    pub fn clear_clipboard_if(&self, secret: String) {
        self.rt.spawn_blocking(move || clear_clip_if(&secret));
    }

    /// Adds `text` to the notice, once.
    fn warn(&self, text: &str) {
        self.notice.send_modify(|n| {
            *n = Some(match n.take() {
                Some(old) if old.lines().any(|l| l == text) => old,
                Some(old) => format!("{old}\n{text}"),
                None => text.into(),
            })
        });
    }

    /// Takes the line `text` out of the notice.
    pub(crate) fn unwarn(&self, text: &str) {
        self.notice.send_if_modified(|n| {
            let Some(old) = n.as_deref().filter(|n| n.lines().any(|l| l == text)) else { return false };
            let left = old.lines().filter(|l| *l != text).collect::<Vec<_>>().join("\n");
            *n = (!left.is_empty()).then_some(left);
            true
        });
    }

    /// Signs out of `provider`: the account goes at once, and its device slot is released, now or later.
    pub fn sign_out(self: &Arc<Self>, provider: &str) {
        let (ui, provider) = (self.clone(), provider.to_string());
        self.rt.spawn_blocking(move || {
            // A failed save shows the unsaved banner; the account is out of memory either way.
            ui.slots.list.sign_out(&provider, now_ms());
            ui.reset_if_empty();
            ui.slots.ask();
        });
    }

    /// Stops the VPN and waits for the engine to let go of its files. With `logout_tailscale` the node is first logged
    /// out of its tailnet, which only works while the engine runs: whether it was.
    async fn stop_vpn(&self, logout_tailscale: bool) -> bool {
        let out = logout_tailscale && ctl::tailscale_logout().await;
        ctl::stop();
        let mut state = self.live.state.subscribe();
        let _ = tokio::time::timeout(Duration::from_secs(5), state.wait_for(|v| v.phase == Phase::Off)).await;
        out
    }

    /// Runs `f` while the VPN is off and can't start, as deleting the engine's files needs; else asks the user to try
    /// `what` again.
    async fn while_stopped<T: Send + 'static>(
        &self,
        what: &str,
        f: impl Future<Output = T> + Send + 'static,
    ) -> Option<T> {
        let done = ctl::while_stopped(f).await;
        if done.is_none() {
            self.notice.send_replace(Some(not_stopped(what)));
        }
        done
    }

    /// Says what is left to do by hand once `node` is gone, if anything ("" nothing): a tailnet it had joined and wasn't
    /// logged out of still lists this computer.
    fn tailscale_left(&self, node: Option<SignIn>, logged_out: bool) -> &'static str {
        if logged_out || !ts_login::joined(node) {
            return "";
        }
        self.warn(TAILSCALE_LEFT);
        TAILSCALE_LEFT
    }

    /// Nothing left to route through: back to the first-run screen, but never by stopping a running VPN (its apps stay
    /// blocked).
    fn reset_if_empty(self: &Arc<Self>) {
        let s = self.store.current();
        let off = self.live.state.borrow().phase == Phase::Off;
        if off
            && self.store.accounts().borrow().is_empty()
            && !s.routes.iter().any(Route::imported)
            && s.servers.is_empty()
            && !s.home.tailscale
            && !s.home.netbird
            && !s.home.netbird_ready()
        {
            self.sign_out_all();
        }
    }

    /// Another control server (`url`; none is Tailscale's own) or a new auth key means a new node: this computer is
    /// logged out of the old one, which the engine deletes only once fully down, then signs in afresh if the VPN was on.
    /// Another server also takes the old one's exit routes, as signing out does: refused, changing nothing, while one of
    /// them is a default. The same server without a key changes nothing. The work ends with what is left to do by hand
    /// ("" nothing), or why nothing changed; the notice says either too.
    pub fn set_tailscale_server(
        self: &Arc<Self>,
        url: Option<String>,
        auth_key: Option<String>,
    ) -> Result<JoinHandle<Result<&'static str, String>>, CarriesDefault> {
        let s = self.store.current();
        let moves = !ts_login::same_server(url.as_deref(), s.home.ts_control_url.as_deref());
        let url = if moves { url } else { s.home.ts_control_url.clone() };
        if !moves && auth_key.is_none() {
            return Ok(self.rt.spawn(async { Ok("") }));
        }
        let hold = moves.then(|| self.store.reserve(ts_routes, "Tailscale")).transpose()?;
        let on = vpn_on(self.live.state.borrow().phase, *self.live.asked.borrow());
        let node = *self.store.ts_node.borrow();
        self.store.set_incoming(false); // before the old node goes, which can take a while
        let ui = self.clone();
        Ok(self.rt.spawn(async move {
            let _hold = hold;
            let (store, key) = (ui.store.clone(), auth_key.clone());
            let save = move || {
                store.set_ts_suffix(None);
                store.update(|s| {
                    let mut s = if moves { without(s, &ts_routes(s)) } else { s.clone() };
                    let h = &mut s.home;
                    h.ts_auth_key = key.clone().or_else(|| h.ts_auth_key.clone().filter(|_| !moves));
                    h.ts_control_url = url;
                    h.ts_suffix_allowed = None;
                    h.ts_dns = None;
                    s
                })
            };
            // Tailscale isn't in use: nothing runs on the old server.
            let used = s.tailscale() || node.is_some();
            let mut left = "";
            let saved = if used {
                let logged_out = ui.stop_vpn(s.tailscale()).await;
                let store = ui.store.clone();
                // The new server is saved before the lock opens: a connect waiting for it starts with the new node, never the old one.
                let switched = ui.while_stopped("switch servers", async move {
                    forget_node(&store, true).await; // kept, it is the old server's: no sign-in to the new one
                    blocking(save).await
                });
                let Some(saved) = switched.await else { return Err(not_stopped("switch servers")) };
                left = ui.tailscale_left(node, logged_out);
                saved
            } else {
                blocking(save).await
            };
            // Only now: a last status of the old node would end it.
            ui.live.ts_try.send_replace(auth_key.is_some().then_some(SignIn::Key));
            if let Some(k) = auth_key.filter(|_| saved) {
                blocking(move || clear_clip_if(&k)).await;
            }
            // Saved or not, as on a full disk: what can't start says so, a VPN left off wouldn't.
            if used && on {
                ctl::start();
            }
            Ok(left)
        }))
    }

    /// Signs in with the browser: a saved key goes, or the engine would keep signing in with it.
    pub fn forget_ts_key(&self) {
        self.live.ts_try.send_replace(Some(SignIn::Browser));
        if self.store.current().home.ts_auth_key.is_some() {
            self.store.edit(|s| {
                let mut s = s.clone();
                s.home.ts_auth_key = None;
                s
            });
        }
    }

    /// Turns Tailscale off, drops its exit routes (their apps follow the default) and logs this device out of its tailnet.
    /// A connected VPN that something else needs stays on: the engine starts again without Tailscale.
    /// Refused, changing nothing, while one of those routes is a default. The work ends as that of
    /// [`Ui::set_tailscale_server`] does.
    pub fn sign_out_tailscale(self: &Arc<Self>) -> Result<JoinHandle<Result<&'static str, String>>, CarriesDefault> {
        // Checked before anything that can't be undone (the log-out, the stop), and held: until the routes are gone, no
        // edit can make one of them a default.
        let hold = self.store.reserve(ts_routes, "Tailscale")?;
        let s = self.store.current();
        let tailscale = s.tailscale();
        let stays = sign_out_keeps_vpn(&s, &self.live.state.borrow());
        let node = *self.store.ts_node.borrow();
        self.live.ts_try.send_replace(None);
        self.store.set_incoming(false);
        let ui = self.clone();
        Ok(self.rt.spawn(async move {
            let _hold = hold;
            if stays {
                return ui.leave_tailscale(tailscale, node).await;
            }
            let logged_out = ui.stop_vpn(tailscale).await;
            let store = ui.store.clone();
            let off = ui.while_stopped("turn Tailscale off", async move {
                let st = store.clone();
                blocking(move || st.update(without_tailscale)).await;
                forget_node(&store, logged_out).await;
                blocking(move || store.set_ts_suffix(None)).await;
            });
            if off.await.is_none() {
                return Err(not_stopped("turn Tailscale off"));
            }
            let left = ui.tailscale_left(node, logged_out);
            ui.reset_if_empty();
            Ok(left)
        }))
    }

    /// [`Ui::sign_out_tailscale`] with the VPN left on: once the engine runs without Tailscale, it deletes the node.
    async fn leave_tailscale(&self, used: bool, node: Option<SignIn>) -> Result<&'static str, String> {
        let logged_out = used && ctl::tailscale_logout().await;
        let store = self.store.clone();
        blocking(move || store.update(without_tailscale)).await;
        let gone = async {
            while ctl::forget_tailscale(&self.store).await.is_err() {
                tokio::time::sleep(Duration::from_millis(200)).await;
            }
        };
        if tokio::time::timeout(LEAVES, gone).await.is_err() {
            if logged_out && self.store.ts_node.borrow().is_some() {
                self.store.set_ts_node(Some(SignIn::Asks));
            }
            self.warn(TAILSCALE_STAYS);
            return Err(TAILSCALE_STAYS.into());
        }
        let store = self.store.clone();
        blocking(move || store.set_ts_suffix(None)).await;
        Ok(self.tailscale_left(node, logged_out))
    }

    /// The NetBird server to sign in at (none is NetBird's own), only before signing in. A real change of server drops the
    /// old one's exit routes, as signing out does, and is refused while one of them is a default.
    pub fn set_netbird_server(&self, url: Option<String>) -> Result<(), CarriesDefault> {
        let s = self.store.current();
        let open = |h: &Home| !h.netbird_ready() || h.nb_new;
        if !open(&s.home) || !nb_server_changes(url.as_deref(), s.home.nb_management_url.as_deref()) {
            return Ok(());
        }
        if !nb_server_drops(&s, url.as_deref()).is_empty()
            && let Some(refused) = netbird_refused(&s)
        {
            return Err(refused);
        }
        self.nb_sign_in.cancel();
        let mut refused = None;
        // Looked at again: a sign-in can have finished before the cancel got through.
        self.store.edit(|s| {
            if !open(&s.home) {
                return s.clone();
            }
            let gone = nb_server_drops(s, url.as_deref());
            refused = s.refuses_removing(&gone, "NetBird");
            if refused.is_some() {
                return s.clone();
            }
            let mut s = without(s, &gone);
            let url = url.or_else(|| s.home.nb_new.then(|| nb_sign_in::CLOUD.into()));
            s.home = s.home.nb_server(url);
            s
        });
        refused.map_or(Ok(()), Err)
    }

    /// The name this computer gives itself at its NetBird server, which knows it by its first one: only before signing in.
    pub fn set_nb_host(&self, name: Option<String>) {
        self.set_home(|h| if h.netbird_ready() && !h.nb_new { h.clone() } else { Home { nb_host: name, ..h.clone() } });
    }

    /// Signs in to NetBird with the browser, at the chosen server: for the first time, or again once the server asks. The
    /// window opens the page unless whoever asked `shows` its link.
    pub fn sign_in_netbird(&self, shows: bool) {
        self.unwarn(NB_LEFT);
        self.nb_sign_in.start(shows);
    }

    /// Signs in to NetBird with setup key `key` at the chosen server; the running engine picks it up on its own. This
    /// computer's own key stays when it has one, so it stays the same device there. Refused, with why, for a server that
    /// isn't on HTTPS.
    pub fn set_netbird(&self, key: &str) -> Result<(), &'static str> {
        let h = self.store.current().home;
        if let Some(why) = nb_sign_in::refused(h.nb_management_url.as_deref().unwrap_or(nb_sign_in::CLOUD)) {
            return Err(why);
        }
        self.nb_sign_in.cancel();
        self.unwarn(NB_LEFT);
        // Nothing changes in the setup, so nothing restarts by itself.
        let failed = self.live.state.borrow().nb.as_ref().is_some_and(|nb| nb.state == "failed");
        if h.nb_setup_key.as_deref() == Some(key) && failed {
            let says = "This key is saved already. To try it once more, disconnect and connect again.";
            self.notice.send_replace(Some(says.into()));
        }
        // A first sign-in turns NetBird on; a new key for the one set up keeps the user's choice.
        self.set_home(|h| Home {
            netbird: h.netbird || !h.netbird_ready(),
            nb_management_url: Some(h.nb_management_url.clone().unwrap_or_else(|| nb_sign_in::CLOUD.into())),
            nb_setup_key: Some(key.into()),
            nb_new: h.nb_new || !h.netbird_ready(),
            nb_private_key: Some(h.nb_private_key.clone().unwrap_or_else(|| wg_keys::generate().private)),
            ..h.clone()
        });
        self.clear_clipboard_if(key.into());
        Ok(())
    }

    /// Turns NetBird off, drops its exit routes (their apps follow the default), forgets this computer's NetBird key and
    /// removes the computer from its server. Refused, changing nothing, while an exit route is a default. The work ends
    /// with what is left to do by hand ("" nothing), which the notice says too.
    pub fn sign_out_netbird(self: &Arc<Self>) -> Result<JoinHandle<&'static str>, CarriesDefault> {
        let hold = self.store.reserve(nb_routes, "NetBird")?;
        self.nb_sign_in.cancel();
        let ui = self.clone();
        Ok(self.rt.spawn(async move {
            let (store, was) = (ui.store.clone(), ui.store.current().home);
            // Signed out though the save failed (the banner retries it): the rest goes on.
            blocking(move || {
                store.update(without_netbird);
                store.drop_nb_map();
            })
            .await;
            drop(hold);
            // The next poll would clear it: until then the old server's domain would be offered for a new sign-in.
            ui.live.state.send_if_modified(|v| v.nb.take().is_some());
            let left = ui.netbird_left(&was).await;
            ui.reset_if_empty();
            left
        }))
    }

    /// Removes the computer signed out as `was` from its NetBird server; says so when it couldn't, unless no server ever
    /// took it.
    async fn netbird_left(&self, was: &Home) -> &'static str {
        let (Some(url), Some(key)) = (&was.nb_management_url, &was.nb_private_key) else { return "" };
        let account = NetbirdAccount { management_url: url.clone(), private_key: key.clone() };
        if ctl::netbird_sign_out(account).await || was.nb_new {
            return "";
        }
        self.warn(NB_LEFT);
        NB_LEFT
    }

    /// Signs out of everything: back to the first-run screen. The work's handle, for who waits for its end.
    pub fn sign_out_all(self: &Arc<Self>) -> JoinHandle<()> {
        let tailscale = self.store.current().tailscale();
        let node = *self.store.ts_node.borrow();
        self.live.ts_try.send_replace(None);
        self.store.set_incoming(false);
        self.nb_sign_in.cancel();
        let netbird = self.store.current().home;
        let ui = self.clone();
        self.rt.spawn(async move {
            let logged_out = ui.stop_vpn(tailscale).await;
            let (list, store) = (ui.slots.list.clone(), ui.store.clone());
            let out = async move {
                // Else the next connection would still be signed in to the tailnet.
                if node.is_some() {
                    forget_node(&store, logged_out).await;
                }
                blocking(move || list.sign_out_all(now_ms())).await
            };
            if ui.while_stopped("sign out", out).await.is_none() {
                return;
            }
            // Nothing a provider asked or linked to outlives signing out of everything.
            ui.forms.send_modify(|f| {
                f.challenges.values().for_each(|c| proton::abandon(&c.keep));
                *f = Forms::default();
            });
            ui.import_draft.send_modify(Draft::clear);
            ui.signed_in.send_replace(false);
            ui.tailscale_left(node, logged_out);
            ui.netbird_left(&netbird).await;
            // Released only now: a running tunnel would lose its key while still carrying traffic.
            ui.slots.ask();
        })
    }

    /// Reads `provider`'s countries again; none while signed out of it. [`Ui::fetches`] says how it goes.
    pub fn refresh_countries(self: &Arc<Self>, provider: &str) {
        let Some(p) = providers::get(provider) else { return };
        // What a list depends on: the account, and some of Mullvad's settings.
        let id = p.id();
        let wants = |ui: &Ui| (ui.store.current_accounts().get(id).cloned(), country_opts(&ui.store.current(), id));
        let start = |f: &mut IndexMap<_, _>| f.insert(id.to_string(), Fetch::Loading) != Some(Fetch::Loading);
        // One at a time: a Retry while one is under way starts no second.
        if wants(self).0.is_none() || !self.fetches.send_if_modified(start) {
            return;
        }
        let ui = self.clone();
        self.rt.spawn_blocking(move || {
            let mut again = true;
            while again {
                let asked = wants(&ui);
                // An empty reply is no list: it never takes the place of one read before.
                let some = |c: Vec<Country>| {
                    if c.is_empty() { Err(Error::Fail("No locations returned.".into())) } else { Ok(c) }
                };
                let got = asked.0.as_ref().map(|account| p.countries(account).and_then(some));
                if let Some(Ok(c)) = &got {
                    ui.countries.send_modify(|all| {
                        all.insert(id.to_string(), c.clone());
                    });
                }
                // The account or a setting changed while this list was read: read it again.
                ui.fetches.send_modify(|f| {
                    again = wants(&ui) != asked;
                    if again {
                        return;
                    }
                    match &got {
                        Some(Err(e)) => f.insert(id.to_string(), Fetch::Failed(http::explain_list(e, p.name()))),
                        _ => f.shift_remove(id),
                    };
                });
                // The country of a Proton config is no list: saved, it would pass for the third-party one, turned on later.
                let own = asked.0.as_ref().is_some_and(|a| proton::of(id).is_some() && !proton::third_party(a));
                // A fetched list is shown even when its cache can't be written; only a saved one counts as refreshed.
                if let (Some(Ok(c)), false) = (&got, again || own)
                    && ui.store.set_countries(id, c)
                {
                    ui.refreshed.send_modify(|n| *n += 1);
                }
            }
        });
    }

    /// Where a Nord specialty group has servers for `protocol`; none if unknown (offline). A Dedicated IP is the
    /// account's own, so it is read each time, and so is a list that came back empty.
    pub async fn nord_group_places(&self, group: &str, protocol: Option<&str>) -> Option<GroupPlaces> {
        let key = (group.to_string(), protocol.map(String::from));
        if let Some(known) = held(&self.group_places).get(&key) {
            return Some(known.clone());
        }
        let account = self.store.current_accounts().get("nord").cloned()?;
        let (g, p) = key.clone();
        let read = move || nord::group_places(&g, p.as_deref(), &account).ok();
        let found = self.rt.spawn_blocking(read).await.ok().flatten()?;
        if group != nord::DEDICATED_IP && !found.hosts.is_empty() {
            held(&self.group_places).insert(key, found.clone());
        }
        Some(found)
    }

    // ---- the apps -------------------------------------------------------------------------------------------------

    /// Reads the installed apps again (on every return to the window: the VPN keeps this process, and so this list,
    /// alive for days), so new apps can be routed and removed ones drop their route. Only after the installed-apps
    /// notice. An app missing from the list is looked for once more before its route goes, and one routed since the read
    /// began keeps it: a list read while a package is being replaced has holes.
    pub fn refresh_apps(self: &Arc<Self>) {
        if *self.disclosed.borrow() {
            self.load_apps(crate::apps::scan);
        }
    }

    /// `read`: every app with a desktop entry, read afresh.
    fn load_apps(self: &Arc<Self>, read: impl Fn() -> Vec<DesktopApp> + Send + 'static) {
        let n = {
            let mut asked = held(&self.apps_asked);
            *asked += 1;
            *asked
        };
        let ui = self.clone();
        self.rt.spawn_blocking(move || {
            let entries = read();
            // Programs routed by their own path (no desktop entry) are listed too, while they are installed.
            let known: HashSet<&str> = entries.iter().map(|e| e.key.as_str()).collect();
            let s0 = ui.store.current();
            let programs: IndexSet<String> = s0
                .apps
                .keys()
                .chain(s0.profiles.iter().flat_map(|p| p.apps.keys()))
                .filter(|k| k.starts_with('/') && !known.contains(k.as_str()) && Path::new(k).exists())
                .cloned()
                .collect();
            // A program one of the apps runs (added before that app was installed) joins that app's group, after its entries.
            let owned: Vec<(String, Vec<String>)> = programs
                .iter()
                .filter_map(|p| {
                    entries
                        .iter()
                        .find(|e| crate::apps::matches(&e.matchers, p))
                        .map(|o| (p.clone(), if o.group.is_empty() { vec![o.key.clone()] } else { o.group.clone() }))
                })
                .collect();
            let group = |g: &[String]| -> Vec<String> {
                let all: Vec<String> = g
                    .iter()
                    .cloned()
                    .chain(owned.iter().filter(|(_, o)| o.as_slice() == g).map(|(p, _)| p.clone()))
                    .collect();
                if all.len() > 1 { all } else { vec![] }
            };
            let mut listed: Vec<AppInfo> = entries
                .iter()
                .map(|e| AppInfo {
                    pkg: e.key.clone(),
                    label: e.label.clone(),
                    system: e.system,
                    routable: !e.matchers.is_empty(),
                    group: group(if e.group.is_empty() { std::slice::from_ref(&e.key) } else { &e.group }),
                    kind: e.kind,
                })
                .collect();
            listed.extend(programs.iter().map(|p| AppInfo {
                pkg: p.clone(),
                label: Path::new(p).file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default(),
                system: false,
                routable: crate::apps::unroutable(Path::new(p)).is_none(),
                group: owned.iter().find(|(q, _)| q == p).map(|(_, g)| group(g)).unwrap_or_default(),
                kind: "Program",
            }));
            // Before the lock: reading the entries takes a while.
            let missing = |k: &String| !listed.iter().any(|a| a.pkg == *k);
            let gone = gone_apps(&s0, missing, || read().into_iter().map(|e| e.key).collect());
            let asked = held(&ui.apps_asked);
            if *asked != n {
                return; // a newer read is under way
            }
            let mut sorted = listed.clone();
            sorted.sort_by_cached_key(|a| a.label.to_lowercase());
            ui.apps.send_replace(sorted);
            let installed: HashSet<&str> = listed.iter().filter(|a| a.routable).map(|a| a.pkg.as_str()).collect();
            let groups: IndexSet<&Vec<String>> = listed.iter().map(|a| &a.group).filter(|g| !g.is_empty()).collect();
            // The one of `k`'s group that leads in `apps`: the first with a route there.
            let lead = |k: &str, apps: &IndexMap<String, String>| {
                groups
                    .iter()
                    .find(|g| g.iter().any(|x| x == k))
                    .and_then(|g| g.iter().find(|x| apps.contains_key(x.as_str())))
                    .cloned()
            };
            // An uninstalled app must not keep its route (and a tunnel) alive, nor one the engine can't tell apart (a
            // script or an AppImage), which would show on a route its traffic never takes; nor, of apps that run as one
            // program, a route after the group's first (it takes that one). Saved profiles too: one used later must not
            // bring such an exception back.
            // One a restored backup chose waits a while to be installed.
            let listed_keys: HashSet<&str> = listed.iter().map(|a| a.pkg.as_str()).collect();
            let time = now_ms();
            let waits = |s: &Setup| -> IndexMap<String, i64> {
                let mut s = s.clone();
                crate::backup::waited(&mut s, |k| listed_keys.contains(k), time);
                s.waiting
            };
            let keep = |apps: &IndexMap<String, String>, waiting: &IndexMap<String, i64>| -> IndexMap<String, String> {
                let there = |k: &String| {
                    installed.contains(k.as_str())
                        || waiting.contains_key(k)
                        || !listed_keys.contains(k.as_str()) && !gone.contains(k)
                };
                apps.iter()
                    .filter(|(k, _)| there(k) && lead(k, apps).is_none_or(|l| l == **k))
                    .map(|(k, v)| (k.clone(), v.clone()))
                    .collect()
            };
            let now = ui.store.current();
            let waiting = waits(&now);
            // A route that loses to another of its group's is said, never dropped silently.
            let label: HashMap<&str, &str> = listed.iter().map(|a| (a.pkg.as_str(), a.label.as_str())).collect();
            let mut lost = vec![];
            for (profile, a) in
                std::iter::once((None, &now.apps)).chain(now.profiles.iter().map(|p| (Some(p.name.as_str()), &p.apps)))
            {
                let kept = keep(a, &waiting);
                for k in a.keys().filter(|k| installed.contains(k.as_str()) && !kept.contains_key(*k)) {
                    let (k, l) = (
                        label.get(k.as_str()).copied().unwrap_or_default(),
                        lead(k, a).map(|l| label.get(l.as_str()).copied().unwrap_or_default()).unwrap_or_default(),
                    );
                    lost.push(format!(
                        "{k} runs as {l}, so it takes {l}'s route now{}.",
                        profile.map(|p| format!(" in {p}")).unwrap_or_default()
                    ));
                }
            }
            if !lost.is_empty() {
                ui.warn(&lost.join(" "));
            }
            let left = |s: &Setup| {
                let waiting = waits(s);
                let profile = |p: &Profile| Profile { apps: keep(&p.apps, &waiting), ..p.clone() };
                Setup {
                    apps: keep(&s.apps, &waiting),
                    profiles: s.profiles.iter().map(profile).collect(),
                    waiting,
                    ..s.clone()
                }
            };
            if left(&now) != now {
                ui.store.edit(left);
            }
            drop(asked);
        });
    }

    /// A program without a desktop entry (a command-line tool, a game), picked by its file and routed by its own path,
    /// which becomes its key; none, with the reason in [`Ui::notice`], for one the engine can't tell apart
    /// ([`crate::apps::unroutable`]) or one a listed app runs, which takes that app's route. It stays listed once it
    /// has a route.
    pub async fn add_program(self: &Arc<Self>, file: PathBuf) -> Option<String> {
        let ui = self.clone();
        let added = self.rt.spawn_blocking(move || {
            if let Some(why) = crate::apps::unroutable(&file) {
                ui.notice.send_replace(Some(why));
                return None;
            }
            let path = std::fs::canonicalize(&file).ok()?.to_string_lossy().into_owned();
            let name = file.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
            let routed: Vec<String> = ui.store.current().apps.keys().cloned().collect();
            let k = crate::apps::key_of(&path, &routed.iter().map(String::as_str).collect::<Vec<_>>());
            if k != path {
                let app = ui.apps.borrow().iter().find(|a| a.pkg == k).map_or_else(|| k.clone(), |a| a.label.clone());
                ui.notice.send_replace(Some(format!("{name} is part of {app}: it takes {app}'s route.")));
                return None;
            }
            ui.apps.send_if_modified(|list| {
                if list.iter().any(|a| a.pkg == path) {
                    return false;
                }
                list.push(AppInfo { kind: "Program", ..AppInfo::new(&path, &name) });
                list.sort_by_cached_key(|a| a.label.to_lowercase());
                true
            });
            Some(path)
        });
        added.await.ok().flatten()
    }

    /// An app's icon from its desktop entry (PNG or SVG), as straight RGBA, an SVG at 96 px; cached.
    pub async fn icon(&self, pkg: &str) -> Option<Arc<RgbaImage>> {
        {
            let mut icons = held(&self.icons);
            if let Some(i) = icons.shift_remove(pkg) {
                icons.insert(pkg.into(), i.clone());
                return Some(i);
            }
        }
        let key = pkg.to_string();
        let drawn = Arc::new(
            self.rt
                .spawn_blocking(move || crate::apps::icon_file(&key).and_then(|f| raster(&f)))
                .await
                .ok()
                .flatten()?,
        );
        let mut icons = held(&self.icons);
        icons.insert(pkg.into(), drawn.clone());
        if icons.len() > 200 {
            icons.shift_remove_index(0);
        }
        Some(drawn)
    }

    // ---- connection -------------------------------------------------------------------------------------------------

    pub fn connect(&self) {
        ctl::start();
    }

    pub fn disconnect(&self) {
        ctl::stop();
    }

    pub fn pause(&self, minutes: i32) {
        ctl::pause(minutes);
    }

    // ---- routes -----------------------------------------------------------------------------------------------------

    /// Adds a route for `loc` (or reuses one already exiting there) to the profile shown, and returns its id.
    pub fn add_route(&self, loc: &Location) -> String {
        let id = self.route_at(loc);
        self.keep(&id);
        id
    }

    /// The route exiting at `loc`: an existing one, or a new one.
    fn route_at(&self, loc: &Location) -> String {
        let mut id = String::new();
        // Found or added in one edit, so asking twice at once adds one.
        self.store.edit(|s| {
            if let Some(r) = s.routes.iter().find(|r| !r.imported() && r.loc.ident() == loc.ident()) {
                id = r.id.clone();
                return s.clone();
            }
            id = new_id(s);
            let mut n = s.clone();
            n.routes.push(Route { hue: next_hue(s), ..Route::new(&id, loc.clone()) });
            n
        });
        id
    }

    /// Keeps route `id` on the profile shown, which then lists it even while no app uses it.
    fn keep(&self, id: &str) {
        let viewing = self.viewing.borrow().clone();
        self.store.edit(|s| {
            s.editing(draft_of(viewing.as_deref(), s).as_deref(), |mut p| {
                if !p.added.iter().any(|a| a == id) {
                    p.added.push(id.into());
                }
                p
            })
        });
    }

    /// Points route `id` at a provider location, dropping any imported source it had. `blocking`, when set, is the
    /// provider's own blocking chosen with it: one change, so a connection-limit question answered No leaves both as they
    /// were.
    pub fn set_location(&self, id: &str, loc: &Location, blocking: Option<bool>) {
        let (id, loc) = (id.to_string(), loc.clone());
        self.guarded(
            || {},
            move |s| {
                let routes = s
                    .routes
                    .iter()
                    .map(|r| {
                        if r.id != id {
                            return r.clone();
                        }
                        // A route's blocking choice belongs to its provider: another provider starts from its own page.
                        let filter = match blocking {
                            Some(on) => own_blocking(s, &loc.provider, on),
                            None => r.filter.filter(|_| r.loc.provider == loc.provider && !r.imported()),
                        };
                        Route {
                            loc: loc.clone(),
                            wg: None,
                            ovpn: None,
                            ss: None,
                            forti: None,
                            socks5: None,
                            keyless: false,
                            ts_exit: None,
                            ts_name: None,
                            nb_exit: None,
                            nb_name: None,
                            own: None,
                            filter,
                            ..r.clone()
                        }
                    })
                    .collect();
                Setup { routes, ..s.clone() }
            },
        );
    }

    /// Route `id` goes through route `via` first (none: straight to its server); `native`: in one tunnel, the provider's
    /// own multi-hop. The first route may be a tunnel more, so the limit is checked. Why it can't be
    /// ([`Setup::with_via`]), changing nothing.
    pub fn set_via(&self, id: &str, via: Option<&str>, native: bool) -> Result<(), String> {
        self.store.current().with_via(id, via, native)?;
        let (id, via) = (id.to_string(), via.map(str::to_string));
        // Checked again as it is saved: a question about the limit may be answered later.
        self.guarded(|| {}, move |s| s.with_via(&id, via.as_deref(), native).unwrap_or_else(|_| s.clone()));
        Ok(())
    }

    /// A new route for `loc` (or the one already exiting there) for app `pkg`, as one change; in the profile being
    /// viewed.
    pub fn add_route_for(&self, pkg: &str, loc: &Location) {
        let (pkg, loc, viewing) = (pkg.to_string(), loc.clone(), self.viewing.subscribe());
        let f = move |s: &Setup| {
            let r = s
                .routes
                .iter()
                .find(|r| !r.imported() && r.loc.ident() == loc.ident())
                .cloned()
                .unwrap_or_else(|| Route { hue: next_hue(s), ..Route::new(&new_id(s), loc.clone()) });
            let mut n = s.clone();
            if !n.routes.contains(&r) {
                n.routes.push(r.clone());
            }
            // As assign: the app chose this route, also when it is the default.
            n.editing(draft_of(viewing.borrow().as_deref(), s).as_deref(), |p| p.assigned(&pkg, Some(&r.id)))
        };
        if self.draft().is_some() { self.store.edit(f) } else { self.guarded(|| {}, f) }
    }

    /// Sets the default route of the profile being viewed to `loc` (a route already exiting there, or a new one).
    pub fn choose_default(&self, loc: &Location) {
        let id = if self.draft().is_some() { self.route_at(loc) } else { self.add_route(loc) };
        self.set_default(&id);
    }

    /// Saves `f`, unless it takes a provider over its limit ([`limits::over`]): then nothing changes until the user
    /// answers [`Ui::limit_ask`]. With one route of that provider already on a server, it offers to put both routes on
    /// that server, but not when one of them goes through another route or carries one: they can't meet there. `after`
    /// runs once `f` is saved, whether at once or on the user's yes.
    fn guarded(&self, after: impl Fn() + Send + Sync + 'static, f: impl Fn(&Setup) -> Setup + Send + Sync + 'static) {
        let old = self.store.current();
        let new = f(&old);
        let Some(o) = self.live.over(&old, &new, &self.store.current_accounts()) else {
            self.store.edit(&f);
            after();
            return;
        };
        let name = provider_name(&o.provider);
        // Only a route the engine runs as saved has a server worth sharing; checked again when the user answers.
        let running = self.live.running();
        let mut of = old.active_routes().into_iter().filter(|r| !r.imported() && r.loc.provider == o.provider);
        let theirs = |r: &Route| !r.imported() && r.loc.provider == o.provider;
        let paired = new
            .active_routes()
            .iter()
            .any(|r| r.via.is_some() && (theirs(r) || new.route(r.via.as_deref()).is_some_and(theirs)));
        let anchor = match (of.next(), of.next()) {
            (Some(a), None) if !paired => Some(a.clone())
                .filter(|a| running.as_ref().and_then(|s| s.route(Some(&a.id))).is_some_and(|r| r.loc == a.loc)),
            _ => None,
        };
        let server = anchor.as_ref().and_then(|a| self.live.state.borrow().servers.get(&a.id).cloned());
        let (f, after) = (Arc::new(f), Arc::new(after));
        // Answered after another profile came into use, it changes nothing: it was asked about the one before.
        let asked_in = old.profile.clone();
        let apply = {
            let (store, f, after, asked_in) = (self.store.clone(), f.clone(), after.clone(), asked_in.clone());
            move || {
                store.edit(|s| if s.profile == asked_in { f(s) } else { s.clone() });
                after();
            }
        };
        let share = anchor.zip(server).map(|(anchor, sv)| {
            let (store, live, provider, name) = (self.store.clone(), self.live, o.provider.clone(), sv.name.clone());
            let share = move || {
                let now = store.current();
                let same = now.profile == asked_in
                    && now.route(Some(&anchor.id)).is_some_and(|r| r.loc == anchor.loc)
                    && live.state.borrow().servers.get(&anchor.id) == Some(&sv);
                if !same {
                    return;
                }
                store.edit(|s| {
                    let mut n = f(s);
                    let active: HashSet<String> = n.active_routes().into_iter().map(|r| r.id.clone()).collect();
                    for r in n
                        .routes
                        .iter_mut()
                        .filter(|r| !r.imported() && r.loc.provider == provider && active.contains(&r.id))
                    {
                        r.loc = Location { pinned: Some(sv.clone()), ..anchor.loc.clone() };
                    }
                    n
                });
                after();
            };
            (name, Box::new(share) as Box<dyn Fn() + Send + Sync>)
        });
        let text = limits::warning(&name, &o);
        self.limit_ask.send_replace(Some(Arc::new(LimitAsk { text, apply: Box::new(apply), share })));
    }

    // ---- own servers ------------------------------------------------------------------------------------------------

    /// Before saved servers existed, an imported config lived only in its route: save each one once and link it.
    fn save_imported_servers(&self) {
        if self.store.current().with_saved_servers() != self.store.current() {
            self.store.edit(Setup::with_saved_servers);
        }
    }

    /// Saves one of the user's own servers; with a `target` ("" new route, "app:<key>" or a route id) that route uses
    /// it too, as does a new route for the first import into a new install: it replaces the placeholder. It applies at
    /// once; the future says whether it was written, so the window clears the clipboard only then.
    pub fn import_server(
        &self,
        target: Option<&str>,
        server: OwnServer,
    ) -> impl Future<Output = bool> + Send + 'static {
        let now = self.store.current();
        let target = target.or((self.alone() && now.untouched()).then_some(""));
        let s = OwnServer { id: new_server_id(&now.servers), ..server };
        let added = s.clone();
        self.store.edit(|c| {
            let mut c = c.clone();
            c.servers.push(added);
            c
        });
        self.signed_in.send_replace(true);
        if let Some(t) = target {
            self.use_server(t, &s);
        }
        self.saved()
    }

    /// Gives saved server `id`, restored without its keys, its config again: `server`'s, on its routes too. Why it can't,
    /// or as [`Ui::import_server`].
    pub fn refill_server(
        &self,
        id: &str,
        server: &OwnServer,
    ) -> Result<impl Future<Output = bool> + Send + use<>, String> {
        let mut said = Ok(());
        self.store.edit(|s| {
            s.refilled(id, server).unwrap_or_else(|why| {
                said = Err(why);
                s.clone()
            })
        });
        said.map(|()| self.saved())
    }

    /// Writes the setup as it stands now, off the window's thread: true once it is on disk.
    fn saved(&self) -> impl Future<Output = bool> + Send + use<> {
        let store = self.store.clone();
        let written = self.rt.spawn_blocking(move || store.update(Setup::clone));
        async move { written.await.unwrap_or(false) }
    }

    /// No provider is signed in, and the setup in use is the one shown: an import may replace a new install's placeholder.
    fn alone(&self) -> bool {
        self.store.accounts().borrow().is_empty() && self.draft().is_none()
    }

    /// Route `target` exits through saved server `s`; returns the route id. For a new route ("", "app:<key>",
    /// "default") a route already through `s` is reused, as a provider location's is, instead of adding another.
    pub fn use_server(&self, target: &str, s: &OwnServer) -> String {
        let now = self.store.current();
        let reuse = if now.route(Some(target)).is_none() { now.server_route(s, self.draft().as_deref()) } else { None };
        let Some(id) = reuse else {
            return self.add_imported(target, |r| s.on(r));
        };
        if let Some(pkg) = target.strip_prefix("app:") {
            self.assign(pkg, Some(&id));
        } else if target.is_empty() {
            self.keep(&id);
        }
        id
    }

    /// Saved proxy `was` becomes `to`, on its routes too ([`Setup::with_proxy`]); why it can't. Without its program
    /// named it carries the apps on it only, so that is refused while it carries more.
    pub fn change_proxy(&self, was: &OwnServer, to: Socks5Profile) -> Result<(), String> {
        if was.keyless && to.username.is_empty() && to.allow_udp {
            return Err(format!("Type {}'s login first: the backup it came from was saved without it.", was.name()));
        }
        let mut said = Err("This server has changed meanwhile. Try again.".to_string());
        self.store.edit(|s| {
            let Some(n) = s.with_proxy(was, to) else { return s.clone() };
            let views = n.profiles.iter().map(|p| n.view_as(Some(&p.name))).chain([n.clone()]);
            let more = views.into_iter().any(|v| v.routes.iter().any(|r| v.proxy_problem(r).is_some()));
            said = if more {
                Err(format!(
                    "{} is a default route, or carries websites, domains or networks, so the program that runs it has to \
                     stay on Direct.",
                    was.name()
                ))
            } else {
                Ok(())
            };
            if more { s.clone() } else { n }
        });
        said
    }

    /// Renames a saved server and every route using it.
    pub fn rename_server(&self, id: &str, name: &str) {
        let n = clean_name(name, importer::NAME);
        if n.is_empty() {
            return;
        }
        self.store.edit(|s| {
            let mut s = s.clone();
            for v in s.servers.iter_mut().filter(|v| v.id == id) {
                name_all(&n, &mut v.wg, &mut v.ovpn, &mut v.ss, &mut v.forti, &mut v.socks5);
            }
            for r in s.routes.iter_mut().filter(|r| r.own.as_deref() == Some(id)) {
                name_all(&n, &mut r.wg, &mut r.ovpn, &mut r.ss, &mut r.forti, &mut r.socks5);
            }
            s
        });
    }

    /// Removes a saved server and the routes using it; their apps follow the default route. Refused, changing nothing,
    /// while one of them is a default.
    pub fn remove_server(self: &Arc<Self>, id: &str) -> Option<CarriesDefault> {
        let mut refused = None;
        self.store.edit(|s| {
            refused = server_refused(s, id);
            let mut n = s.clone();
            if refused.is_none() {
                n = without(s, &server_routes(s, id));
                n.servers.retain(|v| v.id != id);
            }
            n
        });
        if refused.is_none() {
            self.reset_if_empty();
        }
        refused
    }

    /// Gives an imported source to a route and returns its id. `target` is "" (new route), "app:<key>" (new route for
    /// that app) or a route id (replace that route's source). `source` receives the blank route and sets wg/ovpn/ss or
    /// ts_exit. The first one into a new install, with no provider signed in, replaces its placeholder and is the default.
    pub fn add_imported(&self, target: &str, source: impl FnOnce(Route) -> Route) -> String {
        let s = self.store.current();
        let id = if s.route(Some(target)).is_some() { target.to_string() } else { new_id(&s) };
        let alone = self.alone();
        self.store.edit(|s| {
            let blank = match s.route(Some(&id)) {
                Some(r) => blank(r),
                None => Route { hue: next_hue(s), ..Route::new(&id, Location::default()) },
            };
            s.imported(source(blank), alone)
        });
        if let Some(pkg) = target.strip_prefix("app:") {
            self.assign(pkg, Some(&id));
        }
        if target.is_empty() {
            self.keep(&id); // a new route, added to the profile shown
        }
        self.signed_in.send_replace(true);
        id
    }

    /// Tailscale runs one exit node at a time: an existing exit route is retargeted instead of adding another. True if
    /// one was. `ip` is the node's tailnet address (what Tailscale is told, unambiguous); `name` is only for display.
    /// Nothing changes while [`Ui::ts_refused`]. An exit route left with a Via, which can't run, is never the one reused.
    pub fn add_ts_exit(&self, target: &str, ip: &str, name: Option<&str>) -> bool {
        if self.ts_refused(target, ip).is_some() {
            return false;
        }
        if let Some(d) = self.draft() {
            self.draft_ts_exit(&d, target, ip, name);
            return true;
        }
        let old = self.store.current().routes.into_iter().find(straight_exit);
        self.store.edit(|s| {
            let mut s = s.clone();
            for r in s.routes.iter_mut().filter(|r| straight_exit(r)) {
                r.ts_exit = Some(ip.into());
                r.ts_name = name.map(str::to_string);
            }
            s
        });
        let via = |r: Route| Route { ts_exit: Some(ip.into()), ts_name: name.map(str::to_string), ..r };
        let t = self.store.current().route(Some(target)).cloned();
        match (t, &old) {
            (Some(t), _) if t.ts_exit.is_none() => {
                self.add_imported(target, via);
            }
            (_, Some(o)) => {
                if let Some(pkg) = target.strip_prefix("app:") {
                    self.assign(pkg, Some(&o.id));
                } else if target.is_empty() {
                    self.keep(&o.id);
                } else if target == "default" {
                    self.set_default(&o.id);
                }
            }
            _ => {
                let id = self.add_imported(target, via);
                if target == "default" {
                    self.set_default(&id);
                }
            }
        }
        old.is_some()
    }

    /// Sends `target` (as in [`Ui::add_imported`], or "default") out through NetBird exit node `node`, called `name`: one
    /// node per profile, so the profile's other NetBird routes move to it, and other profiles keep theirs. The route's id;
    /// none, changing nothing, while [`Ui::nb_refused`].
    pub fn add_nb_exit(&self, target: &str, node: &str, name: &str) -> Option<String> {
        if self.nb_refused(target, node).is_some() {
            return None;
        }
        let (draft, alone) = (self.draft(), self.alone());
        let mut route = String::new();
        self.store.edit(|s| {
            let (picked, id) = pick_nb_exit(s, target, node, name, draft.as_deref(), alone && draft.is_none());
            route = id;
            picked
        });
        self.signed_in.send_replace(true);
        Some(route)
    }

    /// Why NetBird exit node `node` can't be what `target` goes out through ([`Ui::add_nb_exit`]): the route goes through
    /// another one first, which an exit node can't, or while a profile not in use is edited, the live setup uses another
    /// node, which must not change before Use.
    pub fn nb_refused(&self, target: &str, node: &str) -> Option<String> {
        let s = self.store.current();
        if s.route(Some(target)).is_some_and(|r| r.via.is_some()) {
            return Some(EXIT_VIA.replace("Tailscale", "NetBird"));
        }
        self.draft()?;
        let live =
            s.exit_route(|r| r.nb_exit.as_ref()).filter(|r| r.via.is_none() && r.nb_exit.as_deref() != Some(node));
        live.map(|r| picker::nb_lock_note(&s, r))
    }

    /// [`Ui::use_tailscale_only`] for NetBird.
    pub fn use_netbird_only(&self) {
        self.use_only(|h| h.netbird = true);
    }

    /// Skips providers: Tailscale becomes the only network feature. A new install's unusable placeholder route goes, and
    /// Direct is the default then; routes set up before stay.
    pub fn use_tailscale_only(&self) {
        self.use_only(|h| h.tailscale = true);
    }

    fn use_only(&self, turn_on: impl Fn(&mut Home)) {
        let no_accounts = self.store.accounts().borrow().is_empty();
        self.store.edit(|s| {
            let mut on = s.clone();
            turn_on(&mut on.home);
            if no_accounts && s.untouched() { Setup { routes: vec![], default_route: DIRECT.into(), ..on } } else { on }
        });
        self.signed_in.send_replace(true);
    }

    /// Renames one of the user's own servers (WireGuard, OpenVPN, Shadowsocks, Tailscale or NetBird exit); a saved one
    /// everywhere.
    pub fn rename_route(&self, id: &str, name: &str) {
        if let Some(own) = self.store.current().route(Some(id)).and_then(|r| r.own.clone()) {
            return self.rename_server(&own, name);
        }
        let n = clean_name(name, importer::NAME);
        if n.is_empty() {
            return;
        }
        self.store.edit(|s| {
            let mut s = s.clone();
            for r in s.routes.iter_mut().filter(|r| r.id == id) {
                name_all(&n, &mut r.wg, &mut r.ovpn, &mut r.ss, &mut r.forti, &mut r.socks5);
                r.ts_name = r.ts_exit.as_ref().map(|_| n.clone());
                r.nb_name = r.nb_exit.as_ref().map(|_| n.clone());
            }
            s
        });
    }

    /// Whether the app checks that own-server route `id` reaches the internet ([`Route::checks_internet`]). About the
    /// server, not a profile: it holds wherever the route is listed.
    pub fn set_check_internet(&self, id: &str, on: bool) {
        self.store.edit(|s| {
            let mut s = s.clone();
            for r in s.routes.iter_mut().filter(|r| r.id == id && r.own_server()) {
                r.check_internet = Some(on);
            }
            s
        });
    }

    /// Saves the domains and networks typed for route `id` (nothing while they can't be, see
    /// [`crate::compiler::destinations`]), and whether its VPN's own DNS answers for the domains. The profile shown keeps
    /// listing the route, so they keep applying. A profile not in use first gets its own copy of a route it shares
    /// ([`Ui::own_route`]): the live setup and the other profiles keep theirs. The same again changes nothing.
    pub fn set_destinations(&self, id: &str, text: &str, vpn_dns: bool) {
        let Some(d) = crate::compiler::destinations(text) else { return };
        if self.store.current().route(Some(id)).is_none_or(|r| r.destinations == d && r.vpn_dns == vpn_dns) {
            return;
        }
        let id = self.own_route(id);
        self.store.edit(|s| {
            let mut s = s.clone();
            for r in s.routes.iter_mut().filter(|r| r.id == id) {
                r.destinations = d.clone();
                r.vpn_dns = vpn_dns;
            }
            s
        });
        if !d.is_empty() {
            self.keep(&id);
        }
    }

    /// Removes route `id`; its apps follow the default, its websites their app. Refused, changing nothing, while it is a
    /// default.
    pub fn remove_route(&self, id: &str) -> Option<CarriesDefault> {
        let mut refused = None;
        self.store.edit(|s| {
            refused = route_refused(s, id);
            if refused.is_some() { s.clone() } else { without(s, &IndexSet::from([id.to_string()])) }
        });
        refused
    }

    /// Makes route `id` the default of the profile being viewed (saved only, nothing connects) or of the live setup. Apps
    /// that chose a route keep it; the others move with the default.
    pub fn set_default(&self, id: &str) {
        let id = id.to_string();
        self.edit_routes(move |p| Profile { default_route: id.clone(), ..p });
    }

    /// `f` on the profile being viewed when it isn't the one in use (nothing connects, no limit to check), else live and
    /// guarded.
    fn edit_routes(&self, f: impl Fn(Profile) -> Profile + Send + Sync + 'static) {
        match self.draft() {
            Some(d) => self.store.edit(|s| s.editing(Some(&d), &f)),
            None => self.guarded(|| {}, move |s| s.editing(None, &f)),
        }
    }

    // ---- viewing a profile ------------------------------------------------------------------------------------------

    /// The setup as the viewed profile routes it: what Routes and Apps show.
    pub fn shown(&self) -> Setup {
        self.store.current().view_as(self.viewing.borrow().as_deref())
    }

    /// The viewed profile, if it exists and isn't the one in use: edits go to it alone.
    pub(crate) fn draft(&self) -> Option<String> {
        draft_of(self.viewing.borrow().as_deref(), &self.store.current())
    }

    /// Route `id`, ready to be changed for the profile being viewed: if the live setup or another profile uses it too,
    /// the viewed one gets its own copy first (same exit, new id), so nothing live or elsewhere changes. Otherwise `id`
    /// itself.
    pub fn own_route(&self, id: &str) -> String {
        let Some(d) = self.draft() else { return id.into() };
        let s = self.store.current();
        if !shared(&s, Some(&d), id) || s.route(Some(id)).is_none() {
            return id.into();
        }
        let mut copy = String::new();
        self.store.edit(|s| {
            let (with, id) = copied(s, Some(&d), id);
            copy = id;
            with
        });
        copy
    }

    /// Takes route `id` out of the profile being viewed: its apps there follow that profile's default. The route stays
    /// for others; when no profile lists it any more it goes too, as it would be offered nowhere.
    pub fn drop_route(&self, id: &str) {
        if let Some(d) = self.draft() {
            self.store.edit(|s| dropped(s, &d, id).without_unlisted(&IndexSet::from([id.to_string()])));
        }
    }

    /// Exit node `ip` for profile `d`, not in use: only its own routes change, never another profile's. It reuses a route
    /// already through that node, else retargets one of its Tailscale routes (copied first if shared), else adds one.
    /// Tailscale uses one exit node at a time, so the profile's other Tailscale routes follow to the same node.
    fn draft_ts_exit(&self, d: &str, target: &str, ip: &str, name: Option<&str>) {
        let s = self.store.current();
        let own = s.profiles.iter().find(|p| p.name == d).map(Profile::own).unwrap_or_default();
        // Replaces the route's whole source (a saved server's config goes), in place.
        let via = |id: &str| {
            self.add_imported(id, |r| Route { ts_exit: Some(ip.into()), ts_name: name.map(str::to_string), ..r })
        };
        let id = if let Some(r) = s.route(Some(target)) {
            via(&r.id);
            r.id.clone()
        } else if let Some(r) = s.routes.iter().find(|r| straight_exit(r) && r.ts_exit.as_deref() == Some(ip)) {
            r.id.clone()
        } else if let Some(r) = s.routes.iter().find(|r| straight_exit(r) && own.contains(&r.id)) {
            let copy = self.own_route(&r.id);
            via(&copy);
            copy
        } else {
            via(target)
        };
        // Read again: a route copied above is the profile's now, the original no longer.
        let now = self.store.current();
        let mine = now.profiles.iter().find(|p| p.name == d).map(Profile::own).unwrap_or_default();
        let others: Vec<String> = now
            .routes
            .iter()
            .filter(|r| straight_exit(r) && r.ts_exit.as_deref() != Some(ip) && mine.contains(&r.id) && r.id != id)
            .map(|r| r.id.clone())
            .collect();
        for o in others {
            via(&self.own_route(&o));
        }
        if let Some(pkg) = target.strip_prefix("app:") {
            self.assign(pkg, Some(&id));
        } else if target == "default" {
            self.set_default(&id);
        } else if target.is_empty() {
            self.keep(&id);
        }
    }

    /// While a profile not in use is edited: the live route through another Tailscale exit node, which keeps `ip` from
    /// being chosen (Tailscale uses one exit node at a time, and the live one must not change before Use).
    pub fn ts_lock(&self, ip: &str) -> Option<Route> {
        self.draft()?;
        self.store
            .current()
            .exit_route(|r| r.ts_exit.as_ref())
            .filter(|r| straight_exit(r) && r.ts_exit.as_deref() != Some(ip))
            .cloned()
    }

    /// Why exit node `ip` can't be what `target` goes out through ([`Ui::add_ts_exit`]): the route goes through another
    /// one first, which an exit node can't, or [`Ui::ts_lock`].
    pub fn ts_refused(&self, target: &str, ip: &str) -> Option<String> {
        let s = self.store.current();
        if s.route(Some(target)).is_some_and(|r| r.via.is_some()) {
            return Some(EXIT_VIA.into());
        }
        self.ts_lock(ip).map(|r| picker::lock_note(&s, &r))
    }

    /// Shows profile `name` without using it: nothing reconnects until [`Ui::use_profile`].
    pub fn view(&self, name: Option<&str>) {
        let in_use = self.store.current().profile;
        self.viewing.send_replace(name.filter(|n| Some(*n) != in_use.as_deref()).map(str::to_string));
    }

    // ---- profiles ---------------------------------------------------------------------------------------------------

    /// Switches to profile `name` from outside the window (the tray), which can't ask: a setup no profile holds is saved
    /// as [`PREVIOUS`] first. True when the switch waits on the window: an empty profile, shown to be given a default
    /// route, a provider's limit to answer ([`Ui::limit_ask`], which only it shows), or no room left to save the setup
    /// ([`Ui::switch_ask`]).
    pub fn use_profile_outside(self: &Arc<Self>, name: &str) -> bool {
        self.switch_ask.send_replace(None);
        if !self.use_profile(name, Some(PREVIOUS)) {
            self.switch_ask.send_replace(Some(name.into()));
            return true;
        }
        self.limit_ask.borrow().is_some() || self.viewing.borrow().as_deref() == Some(name)
    }

    /// Switches to profile `name` from the window, which asks first when that would lose the setup in use
    /// ([`Ui::switch_ask`]).
    pub fn choose_profile(self: &Arc<Self>, name: &str) {
        let s = self.store.current();
        if s.loose() && s.profiles.iter().any(|p| p.name == name && p.ready()) {
            self.switch_ask.send_replace(Some(name.into()));
        } else {
            self.use_profile(name, None);
        }
    }

    /// The answer to [`Ui::switch_ask`]: the setup in use saved as `name` (blank: [`PREVIOUS`]), then the switch. What
    /// is wrong when it can't be, and the question stays.
    pub fn save_and_switch(self: &Arc<Self>, name: &str) -> Result<(), String> {
        let Some(to) = self.switch_ask.borrow().clone() else { return Ok(()) };
        let keep = profiles::keep_name(&self.store.current(), name, &to)?;
        if !self.use_profile(&to, Some(&keep)) {
            return Err(profiles::NO_ROOM.into());
        }
        self.switch_ask.send_replace(None);
        Ok(())
    }

    /// Switches to profile `name`, at once or after the user's yes to a provider's limit. With `keep_as`, a setup in use
    /// that no profile holds is first saved as that profile. False, changing nothing, when it can't be: too many
    /// profiles already, or `keep_as` is `name` itself. Once in use it holds on the network the computer is on, the one in
    /// use picked again too ([`auto_switch::Auto::picked`]).
    pub fn use_profile(self: &Arc<Self>, name: &str, keep_as: Option<&str>) -> bool {
        ctl::profiles::refused().send_replace(None);
        self.limit_ask.send_replace(None); // a question left from before: this switch replaces it
        let s = self.store.current();
        let Some(p) = s.profiles.iter().find(|p| p.name == name) else { return true };
        if s.profile.as_deref() == Some(name) {
            self.viewing.send_replace(None);
            self.live.auto.picked(&s);
            return true;
        }
        // An empty profile can't be used yet: it is shown, to be given a default route.
        if !p.ready() {
            self.viewing.send_replace(Some(name.into()));
            return true;
        }
        let (to, keep) = (name.to_string(), keep_as.map(str::to_string));
        let switched = move |s: &Setup| match &keep {
            Some(k) => s.use_keeping(&to, k),
            None => s.use_profile(&to),
        };
        if switched(&s).profile.as_deref() != Some(name) {
            return false;
        }
        let (me, to) = (Arc::downgrade(self), name.to_string());
        let after = move || {
            // A switch confirmed later may find no room left to keep the setup, and then changes nothing.
            if let Some(ui) = me.upgrade()
                && let s = ui.store.current()
                && s.profile.as_deref() == Some(&to)
            {
                ui.viewing.send_replace(None);
                ui.live.auto.picked(&s);
                ctl::profiles::started(&to);
            }
        };
        self.guarded(after, switched);
        true
    }

    /// A new profile `raw`: with none in use, the current setup saved as it and in use (nothing reconnects); otherwise a
    /// copy of the current setup, or `empty`, shown but not in use.
    pub fn new_profile(&self, raw: &str, empty: bool) {
        let mut added = None;
        self.store.edit(|s| {
            let Some(n) = s.profile_name(raw, None).filter(|_| s.profiles.len() < MAX_PROFILES) else {
                return s.clone();
            };
            if s.profile.is_none() && !empty {
                return s.save_as(&n);
            }
            let next = s.add(&n, empty);
            added = Some(n);
            next
        });
        self.viewing.send_replace(added);
    }

    pub fn rename_profile(&self, old: &str, name: &str) {
        self.store.edit(|s| s.profile_name(name, Some(old)).map_or_else(|| s.clone(), |n| s.rename(old, &n)));
        if self.store.current().profiles.iter().any(|p| p.name == old) {
            return;
        }
        self.live.auto.renamed(old, name.trim());
        // Renamed while shown: keep showing it under its new name.
        if self.viewing.borrow().as_deref() == Some(old) {
            self.viewing.send_replace(Some(name.trim().into()));
        }
    }

    pub fn forget_profile(&self, name: &str) {
        self.store.edit(|s| s.forget(name));
        self.live.auto.deleted(name);
        if self.viewing.borrow().as_deref() == Some(name) {
            self.viewing.send_replace(None);
        }
    }

    pub fn move_profile(&self, name: &str, by: i32) {
        self.store.edit(|s| s.move_profile(name, by));
    }

    /// On the network of the rule `key` ([`auto_switch::rules`]) the app switches to `profile` by itself; none = it
    /// doesn't. What is wrong when it can't be.
    pub fn set_rule(&self, key: &str, profile: Option<&str>) -> Result<(), String> {
        let mut said = Ok(());
        self.store.edit(|s| {
            auto_switch::with_rule(s, key, profile).unwrap_or_else(|why| {
                said = Err(why);
                s.clone()
            })
        });
        if said.is_ok() {
            self.live.auto.rule_edited(key);
        }
        said
    }

    /// App `pkg` chose route `route_id` (the default too: it stays there when the default changes); none = it follows the
    /// default.
    pub fn assign(&self, pkg: &str, route_id: Option<&str>) {
        let (pkg, route) = (pkg.to_string(), route_id.map(str::to_string));
        self.edit_routes(move |p| p.assigned(&pkg, route.as_deref()));
    }

    /// Apps of the profile being viewed on a route that no longer exists follow its default from now on.
    pub fn follow_missing(&self) {
        let missing: Vec<String> = self.shown().apps_on_missing().into_iter().map(str::to_string).collect();
        self.edit_routes(move |p| missing.iter().fold(p, |p, pkg| p.assigned(pkg, None)));
    }

    // ---- settings ---------------------------------------------------------------------------------------------------

    // Settings apply at once and reach the disk on the store's writer, in the order they were made, as every edit does.

    /// Route `id`'s own blocking choice ([`own_blocking`]).
    pub fn set_filter(&self, id: &str, on: bool) {
        self.store.edit(|s| {
            let mut n = s.clone();
            for r in n.routes.iter_mut().filter(|r| r.id == id) {
                r.filter = own_blocking(s, &r.loc.provider, on);
            }
            n
        });
    }

    /// One setting on `provider`'s page. One that changes which servers a provider lists has its countries read again.
    pub fn set_opt(self: &Arc<Self>, provider: &str, key: &str, value: &str) {
        // Part of the account: signing out takes it along.
        if key == proton::SWITCH {
            return self.set_third_party_list(provider, value == "on");
        }
        let before = country_opts(&self.store.current(), provider);
        self.store.edit(|s| {
            let mut n = s.clone();
            n.opts.entry(provider.into()).or_default().insert(key.into(), value.into());
            n
        });
        if country_opts(&self.store.current(), provider) != before {
            self.refresh_countries(provider);
        }
    }

    pub fn toggle_favorite(&self, loc: &Location) {
        self.store.edit(|s| {
            let mut n = s.clone();
            // Matched by identity, so favourites saved with older ids are found (and dropped) too.
            if n.favorites.iter().any(|f| f.is_favorite(loc)) {
                n.favorites.retain(|f| !f.is_favorite(loc));
            } else {
                n.favorites.push(loc.favorite());
            }
            n
        });
    }

    pub fn set_prefs(&self, f: impl FnOnce(&Prefs) -> Prefs) {
        self.store.edit(|s| Setup { prefs: f(&s.prefs), ..s.clone() });
    }

    /// Statistics on or off; while off nothing is recorded ([`app::init`] starts and stops the collector). What turning
    /// them on says covers websites too, but a no to those stays a no.
    pub fn set_stats(&self, on: bool) {
        self.set_prefs(|p| {
            let sites = if on && !p.stats { p.stats_sites.or(Some(true)) } else { p.stats_sites };
            Prefs { stats: on, stats_sites: sites, ..p.clone() }
        });
    }

    /// Whether statistics hold the websites with a route of their own.
    pub fn set_stats_sites(&self, on: bool) {
        self.set_prefs(|p| Prefs { stats_sites: Some(on), ..p.clone() });
    }

    /// Erases all statistics and the engine's record of looked-up domains. Recording, if on, carries on from now.
    pub fn delete_stats(&self) {
        crate::stats::delete();
        ctl::forget_lookups();
    }

    pub fn set_home(&self, f: impl FnOnce(&Home) -> Home) {
        self.store.edit(|s| Setup { home: f(&s.home), ..s.clone() });
    }

    /// The home tunnel from a router's WireGuard config: none once it applies, else why it can't. The clipboard is
    /// cleared of the config once it is written.
    pub fn import_home_wire_guard(&self, text: &str) -> Option<String> {
        let p = match wg_conf::parse(text, "Home") {
            Ok(p) => p,
            Err(e) => {
                let m = e.to_string();
                return Some(if m.is_empty() { "Not a WireGuard config".into() } else { m });
            }
        };
        self.set_home(|h| Home { wg: Some(p), ..h.clone() });
        let (saved, text) = (self.saved(), text.to_string());
        self.rt.spawn(async move {
            if saved.await {
                blocking(move || clear_clip_if(&text)).await;
            }
        });
        None
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// The connection, as these tests have it: commands do nothing, work that needs the VPN off runs unless
    /// [`ctl::REFUSES`], and Tailscale logs out as [`ctl::LOGS_OUT`] says and goes unless [`ctl::KEEPS_NODE`] or
    /// [`ctl::NO_ENGINE`].
    pub(crate) mod ctl {
        use crate::engine_api::unbraid::{NetbirdAccount, NetbirdSignInPage, NetbirdSignInRequest};
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
        use std::sync::{LazyLock, Mutex};
        use tokio::sync::watch;

        pub static REFUSES: AtomicBool = AtomicBool::new(false);
        pub static LOGS_OUT: AtomicBool = AtomicBool::new(true);
        pub static KEEPS_NODE: AtomicBool = AtomicBool::new(false);
        pub static NO_ENGINE: AtomicBool = AtomicBool::new(false);

        /// How often a start was asked for by a test that signs out.
        pub static STARTS: AtomicUsize = AtomicUsize::new(0);
        /// How often Tailscale was asked to log out.
        pub static LOGOUTS: AtomicUsize = AtomicUsize::new(0);

        pub fn start() {
            STARTS.fetch_add(1, Ordering::SeqCst);
        }
        pub fn stop() {}
        pub fn pause(_: i32) {}

        pub async fn while_stopped<T: Send + 'static>(f: impl Future<Output = T> + Send + 'static) -> Option<T> {
            if REFUSES.load(Ordering::SeqCst) { None } else { Some(f.await) }
        }

        pub async fn tailscale_logout() -> bool {
            LOGOUTS.fetch_add(1, Ordering::SeqCst);
            tokio::time::sleep(std::time::Duration::from_millis(50)).await; // the real one asks the control server
            LOGS_OUT.load(Ordering::SeqCst)
        }

        pub async fn forget_tailscale(store: &super::Store) -> Result<(), tonic::Status> {
            tokio::time::sleep(std::time::Duration::from_millis(100)).await; // the real one asks the engine
            if NO_ENGINE.load(Ordering::SeqCst) {
                Err(tonic::Status::unavailable("no socket"))
            } else if KEEPS_NODE.load(Ordering::SeqCst) {
                Err(tonic::Status::internal("in use"))
            } else {
                store.set_ts_node(None);
                Ok(())
            }
        }

        pub fn forget_lookups() -> bool {
            true
        }

        /// The NetBird servers, by their name: "waits" never hears from the user, "slow" takes a while to, "refuses" says
        /// no, "silent" gives no page, "elsewhere" and "plain" give one on another host and over HTTP, "gone" can't be
        /// reached to sign out; any other takes this computer at once. What was signed out.
        pub static NB_LEFT: Mutex<Vec<NetbirdAccount>> = Mutex::new(vec![]);

        pub async fn netbird_sign_in(
            r: NetbirdSignInRequest,
            mut page: impl FnMut(NetbirdSignInPage),
        ) -> Result<(), String> {
            let url = r.account.unwrap().management_url;
            let at = match () {
                _ if url.contains("elsewhere") => "https://login.other.example",
                _ if url.contains("plain") => "http://login.other.example",
                _ => &url,
            };
            if !url.contains("silent") {
                page(NetbirdSignInPage { url: format!("{at}/device?code=AB-CD"), code: "AB-CD".into() });
            }
            if ["waits", "silent", "elsewhere", "plain"].iter().any(|w| url.contains(w)) {
                std::future::pending::<()>().await;
            } else if url.contains("slow") {
                tokio::time::sleep(std::time::Duration::from_millis(300)).await;
            }
            if url.contains("refuses") {
                return Err("register: rpc error: code = PermissionDenied desc = peer limit reached".into());
            }
            Ok(())
        }

        pub async fn netbird_sign_out(a: NetbirdAccount) -> bool {
            let there = !a.management_url.contains("gone");
            super::held(&NB_LEFT).push(a);
            there
        }

        pub mod profiles {
            use super::*;
            pub use crate::vpn::profiles::Refused;

            static REFUSED: LazyLock<watch::Sender<Option<Refused>>> = LazyLock::new(watch::Sender::default);

            pub fn refused() -> &'static watch::Sender<Option<Refused>> {
                &REFUSED
            }

            pub fn started(_: &str) {
                REFUSED.send_replace(None);
            }
        }
    }

    use crate::limits::LIMIT_OPT;
    use crate::model::{Server, TailnetDns};
    use crate::nb_status::{NbStatus, Saved};
    use crate::providers::{airvpn, tests::offline};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Instant;

    /// A window's model on a store, a runtime and a connection of its own (the command line's tests use it too).
    pub(crate) struct World {
        pub(crate) ui: Arc<Ui>,
        pub(crate) live: &'static Live,
        rt: tokio::runtime::Runtime,
        dir: tempfile::TempDir,
    }

    impl World {
        pub(crate) fn setup(&self) -> Setup {
            self.ui.store.current()
        }

        /// Starts again on a setup that can't be opened; what it was before.
        pub(crate) fn broken(&mut self) -> Vec<u8> {
            self.ui.store.flush();
            let setup = self.dir.path().join("setup.bin");
            let good = std::fs::read(&setup).unwrap();
            std::fs::write(&setup, "garbage, and long enough").unwrap();
            self.restart();
            good
        }

        /// Starts again on what is saved.
        pub(crate) fn restart(&mut self) {
            self.ui = start(open_store(self.dir.path()), &self.rt, self.live);
        }
    }

    fn open_store(dir: &Path) -> Arc<Store> {
        Store::new(dir, Box::new(|_| Ok([5; 32])))
    }

    fn start(store: Arc<Store>, rt: &tokio::runtime::Runtime, live: &'static Live) -> Arc<Ui> {
        let prefs = Box::leak(Box::new(SharedPreferences::new(store.dir().join("unbraid_ui.properties"))));
        Ui::with(store, rt.handle().clone(), live, Some(prefs))
    }

    impl Drop for World {
        // The last edits reach the disk before the folder goes.
        fn drop(&mut self) {
            self.ui.store.flush();
        }
    }

    /// `setup` with `accounts` signed in, each with a catalogue just saved, so nothing is fetched.
    pub(crate) fn world(setup: Setup, accounts: &[(&str, &str)]) -> World {
        let dir = tempfile::tempdir().unwrap();
        let store = open_store(dir.path());
        store.update(|_| setup.clone());
        for (id, blob) in accounts {
            store.account(id, Some(blob));
            store.set_countries(id, &[]);
        }
        let rt = tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build().unwrap();
        let live: &'static Live = Box::leak(Box::default());
        World { ui: start(store, &rt, live), live, rt, dir }
    }

    /// Waits for `f` to hold, as the window would see it happen.
    pub(crate) fn until(what: &str, f: impl Fn() -> bool) {
        let end = Instant::now() + Duration::from_secs(5);
        while !f() {
            assert!(Instant::now() < end, "never: {what}");
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    /// Tests that sign out take turns: they share the connection's answers.
    pub(crate) fn signing_out() -> MutexGuard<'static, ()> {
        static TURN: Mutex<()> = Mutex::new(());
        held(&TURN)
    }

    pub(crate) fn nl() -> Route {
        Route::new("nl", Location::country("nord", 153, "NL", "Netherlands"))
    }

    pub(crate) fn us() -> Route {
        Route { hue: 1, ..Route::new("us", Location::country("nord", 228, "US", "United States")) }
    }

    pub(crate) fn base() -> Setup {
        Setup { routes: vec![nl(), us()], default_route: "nl".into(), ..Setup::default() }
    }

    fn apps(pairs: &[(&str, &str)]) -> IndexMap<String, String> {
        pairs.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect()
    }

    fn ids(s: &Setup) -> Vec<&str> {
        s.routes.iter().map(|r| r.id.as_str()).collect()
    }

    fn wg(name: &str) -> OwnServer {
        let peer =
            WgPeer::new(name, "priv", vec!["10.0.0.2/32".into()], "pub", "192.0.2.1:51820", vec!["0.0.0.0/0".into()]);
        OwnServer { id: String::new(), wg: Some(peer), ovpn: None, ss: None, forti: None, socks5: None, keyless: false }
    }

    fn profile<'a>(s: &'a Setup, name: &str) -> &'a Profile {
        s.profiles.iter().find(|p| p.name == name).unwrap()
    }

    /// A saved proxy changes on its routes too; it can't lose its program while a default, in use or in a profile, or a
    /// website depends on it, nor be changed from what it no longer is.
    #[test]
    fn a_proxy_changes_everywhere() {
        let w = world(base(), &[]);
        let p = Socks5Profile {
            name: "Tunnel".into(),
            port: 1080,
            program: Some("/usr/bin/ssh".into()),
            ..Default::default()
        };
        let v = OwnServer { socks5: Some(p.clone()), wg: None, ..wg("") };
        w.rt.block_on(w.ui.import_server(Some(""), v));
        let v = w.setup().servers[0].clone();
        assert_eq!(Some(&DIRECT.to_string()), w.setup().apps.get("/usr/bin/ssh"), "kept on Direct");
        let to = Socks5Profile { port: 1081, ..p.clone() };
        assert_eq!(Ok(()), w.ui.change_proxy(&v, to.clone()));
        let s = w.setup();
        assert_eq!(
            vec![Some(&to)],
            s.routes.iter().filter_map(|r| r.own.as_ref().map(|_| r.socks5.as_ref())).collect::<Vec<_>>()
        );
        assert!(w.ui.change_proxy(&v, p).is_err_and(|e| e.contains("changed meanwhile")));
        w.ui.rename_server(&v.id, "Work");
        let to = Socks5Profile { name: "Work".into(), ..to };
        let s = w.setup();
        assert_eq!((Some(&to), Some(&to)), (s.servers[0].socks5.as_ref(), s.routes.last().unwrap().socks5.as_ref()));

        let (id, v) = (s.routes.last().unwrap().id.clone(), s.servers[0].clone());
        let unnamed = Socks5Profile { program: None, ..to };
        w.ui.set_default(&id);
        assert!(w.ui.change_proxy(&v, unnamed.clone()).is_err_and(|e| e.contains("has to stay on Direct")));
        w.ui.set_default("nl");
        w.ui.store.edit(|s| Setup { profiles: vec![Profile::new("Trip", &id)], ..s.clone() });
        assert!(w.ui.change_proxy(&v, unnamed.clone()).is_err(), "a profile's default");
        w.ui.store.edit(|s| Setup { profiles: vec![], ..s.clone() });
        assert_eq!(Ok(()), w.ui.change_proxy(&v, unnamed.clone()));
        assert_eq!(Some(unnamed), w.setup().servers[0].socks5);
    }

    /// The warning still knows the account's other apps long after the start: they are counted again when the window opens,
    /// and the last count stays while AirVPN doesn't answer, which is asked again soon.
    #[test]
    fn other_apps_are_counted_again_when_the_window_opens() {
        let _held = offline();
        let (asked, open) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(4)));
        let (n, sessions) = (asked.clone(), open.clone());
        *airvpn::API_CALL.write().unwrap() = Arc::new(move |service, _, _| {
            n.fetch_add(usize::from(service == "userinfo"), Ordering::SeqCst);
            match sessions.load(Ordering::SeqCst) {
                0 => Err(Error::Io("offline".into())),
                n => Ok(serde_json::json!({ "user": { "login": "x" }, "sessions": vec![serde_json::json!({}); n] })
                    .to_string()),
            }
        });
        let account = serde_json::json!({ "privateKey": "k", "address": ["10.0.0.2/32"], "dns": ["10.0.0.1"], "port": 1637,
            "mtu": 1320, "apiKey": "a".repeat(32) });
        let route = |id: &str, code: &str| Route::new(id, Location::country("airvpn", 1, code, code));
        let s = Setup { routes: vec![route("nl", "NL"), route("de", "DE")], ..base() };
        let w = world(s, &[("airvpn", &account.to_string())]);
        let others = || w.live.counts.others("airvpn", w.ui.store.current_accounts().get("airvpn"));
        until("counted at the start", || others() == 4);
        w.live.counts.age(31 * 60_000);
        assert_eq!((0, 1), (others(), asked.load(Ordering::SeqCst)));
        // Closed and opened, as the first answer may still be on its way back.
        let reopened = || w.ui.shown.send_modify(|on| *on = !*on);
        until("counted again", || {
            reopened();
            others() == 4
        });
        assert!(asked.load(Ordering::SeqCst) > 1);
        // AirVPN can't be reached for a while, with the window open all the time.
        open.store(0, Ordering::SeqCst);
        w.live.counts.age(5 * 60_000);
        let n = asked.load(Ordering::SeqCst);
        until("asked without an answer", || {
            reopened();
            asked.load(Ordering::SeqCst) > n
        });
        w.ui.shown.send_replace(true);
        let n = asked.load(Ordering::SeqCst);
        until("asked again and again", || asked.load(Ordering::SeqCst) > n + 2);
        assert_eq!(4, others());
        w.ui.assign("firefox", Some("de"));
        let ask = w.ui.limit_ask.borrow().clone().expect("asked");
        assert_eq!(
            "AirVPN allows 5 connections. This would make it 6, 4 of them in your other apps. Over the limit, routes can stop working without an error.",
            ask.text
        );
        assert!(w.setup().apps.is_empty());
        open.store(5, Ordering::SeqCst);
        until("counted once it answers", || others() == 5);
    }

    /// Counts are asked for again when the window opens and when they are due while it stays open, never while it is
    /// hidden.
    #[tokio::test]
    async fn counts_are_due_only_with_the_window_open() {
        let (tx, mut rx) = watch::channel(false);
        let (past, later) = (elapsed_realtime(), elapsed_realtime() + limits::AGAIN);
        let soon = Duration::from_millis(50);
        let set = |on: bool| {
            let tx = &tx;
            async move {
                tokio::time::sleep(soon).await;
                tx.send_replace(on);
            }
        };
        assert!(tokio::time::timeout(soon, count_due(&mut rx, past)).await.is_err(), "hidden");
        assert!(tokio::join!(count_due(&mut rx, later), set(true)).0.is_ok(), "it opens");
        assert!(tokio::time::timeout(soon, count_due(&mut rx, later)).await.is_err(), "open, and not due yet");
        assert!(count_due(&mut rx, past).await.is_ok(), "open, and due");
        let closes = tokio::time::timeout(soon * 4, count_due(&mut rx, later));
        assert!(tokio::join!(closes, set(false)).0.is_err(), "it only closes");
        assert!(tokio::join!(count_due(&mut rx, later), set(true)).0.is_ok(), "it opens again");
        drop(tx);
        assert!(count_due(&mut rx, later).await.is_err(), "the app is gone");
    }

    /// A change that would take a provider over its limit waits for the user's answer; within it, it saves at once.
    /// Connected, with one route of that provider on a server, both routes can share it, if it still runs as asked.
    #[test]
    fn guarded_edits_ask_before_the_limit() {
        let mut s = base();
        s.opts.insert("nord".into(), IndexMap::from([(LIMIT_OPT.to_string(), "1".to_string())]));
        let w = world(s, &[("nord", "{}")]);
        w.ui.set_default("us");
        assert_eq!(("us", true), (w.setup().default_route.as_str(), w.ui.limit_ask.borrow().is_none()));
        w.ui.assign("firefox", Some("nl"));
        let ask = w.ui.limit_ask.borrow().clone().expect("asked");
        assert_eq!(
            "NordVPN allows 1 connection. This would make it 2. Over the limit, routes can stop working without an error.",
            ask.text
        );
        assert!(ask.share.is_none(), "nothing runs: no server to share");
        assert!(w.setup().apps.is_empty(), "nothing changes before the answer");
        (ask.apply)();
        assert_eq!(apps(&[("firefox", "nl")]), w.setup().apps);

        w.ui.assign("firefox", None);
        let sv = Server {
            name: "us5".into(),
            host: "us5.nordvpn.com".into(),
            ip: "192.0.2.5".into(),
            public_key: "k".into(),
            load: 3,
            ..Server::default()
        };
        *w.live.running.write().unwrap() = Some(w.setup());
        w.live.state.send_replace(VpnState {
            phase: Phase::On,
            servers: IndexMap::from([("us".to_string(), sv.clone())]),
            ..VpnState::default()
        });
        w.ui.assign("code", Some("nl"));
        let ask = w.ui.limit_ask.borrow().clone().expect("asked");
        let (name, share) = ask.share.as_ref().expect("a server to share");
        assert_eq!("us5", name);
        // Checked again on the answer: a server that changed meanwhile isn't offered any more.
        w.live.state.send_modify(|v| v.servers.clear());
        share();
        assert!(w.setup().apps.is_empty());
        w.live.state.send_modify(|v| {
            v.servers.insert("us".into(), sv.clone());
        });
        share();
        let s = w.setup();
        let pinned = Location { pinned: Some(sv), ..us().loc };
        assert_eq!(apps(&[("code", "nl")]), s.apps);
        assert_eq!((&pinned, &pinned), (&s.route(Some("us")).unwrap().loc, &s.route(Some("nl")).unwrap().loc));
    }

    /// A route put through another one first may open a tunnel more, so the limit is asked about; the two can never share
    /// a server, so that isn't offered.
    #[test]
    fn a_via_asks_before_the_limit() {
        let mut s = base();
        s.opts.insert("nord".into(), IndexMap::from([(LIMIT_OPT.to_string(), "1".to_string())]));
        let w = world(s, &[("nord", "{}")]);
        let via = |id: &str| w.setup().route(Some(id)).map(|r| (r.via.clone(), r.via_native)).unwrap();
        w.ui.set_via("us", Some("nl"), false).unwrap();
        assert_eq!((Some("nl".to_string()), false), via("us"), "a route nothing uses opens no tunnel");
        w.ui.set_via("us", None, true).unwrap();
        assert_eq!((None, false), via("us"));

        let sv = Server { name: "nl1".into(), host: "nl1.nordvpn.com".into(), ..Server::default() };
        *w.live.running.write().unwrap() = Some(w.setup());
        w.live.state.send_replace(VpnState {
            phase: Phase::On,
            servers: IndexMap::from([("nl".to_string(), sv)]),
            ..VpnState::default()
        });
        w.ui.set_via("nl", Some("us"), false).unwrap();
        let ask = w.ui.limit_ask.borrow().clone().expect("asked");
        assert!(ask.text.contains("This would make it 2."), "{}", ask.text);
        assert!(ask.share.is_none());
        assert_eq!((None, false), via("nl"), "nothing changes before the answer");
        (ask.apply)();
        assert_eq!((Some("us".to_string()), false), via("nl"));
    }

    /// New routes get unique ids ("r" and 8 hex digits) and the first free of seven hues, then one per route. A place
    /// already routed is reused; either way the route is kept on the profile shown.
    #[test]
    fn route_ids_and_hues() {
        let w = world(base(), &[("nord", "{}")]);
        let it = Location::country("nord", 106, "IT", "Italy");
        let id = w.ui.add_route(&it);
        assert!(id.len() == 9 && id.starts_with('r') && id[1..].bytes().all(|b| b.is_ascii_hexdigit()), "{id}");
        assert_eq!((2, vec![id.clone()]), (w.setup().route(Some(&id)).unwrap().hue, w.setup().added));
        assert_eq!(id, w.ui.add_route(&it));
        assert_eq!(3, w.setup().routes.len());
        w.ui.set_default("us");
        assert_eq!(None, w.ui.remove_route("nl"));
        let fr = w.ui.add_route(&Location::country("nord", 74, "FR", "France"));
        assert_eq!(0, w.setup().route(Some(&fr)).unwrap().hue, "a free hue comes back");
        for (i, c) in ["DE", "ES", "PT", "SE"].into_iter().enumerate() {
            w.ui.add_route(&Location::country("nord", 300 + i as i32, c, c));
        }
        let ch = w.ui.add_route(&Location::country("nord", 209, "CH", "Switzerland"));
        let s = w.setup();
        assert_eq!(7, s.route(Some(&ch)).unwrap().hue, "all seven taken: one per route");
        assert_eq!(8, s.routes.iter().map(|r| &r.id).collect::<HashSet<_>>().len());
    }

    /// A removed route's apps follow the default; a saved server takes the routes using it along. What carries a
    /// default, in use or in a saved profile, isn't removed: nothing picks another one by itself.
    #[test]
    fn removing_routes_and_servers() {
        let mut s = base();
        s.apps = apps(&[("firefox", "us"), ("code", "nl")]);
        let w = world(s, &[("nord", "{}")]);
        let refused = |live: bool, profiles: &[&str], name: &str| {
            Some(CarriesDefault { name: name.into(), live, profiles: profiles.iter().map(|p| p.to_string()).collect() })
        };
        let before = w.setup();
        assert_eq!(refused(true, &[], "Netherlands"), w.ui.remove_route("nl"));
        assert_eq!(before, w.setup());
        assert_eq!(None, w.ui.remove_route("us"));
        let s = w.setup();
        assert_eq!((vec!["nl"], "nl", apps(&[("code", "nl")])), (ids(&s), s.default_route.as_str(), s.apps.clone()));
        assert!(w.rt.block_on(w.ui.import_server(Some(""), wg("Home VPS"))));
        let server = w.setup().servers[0].clone();
        let app = w.ui.use_server("app:mpv", &server);
        assert_eq!((2, Some(&app)), (w.setup().routes.len(), w.setup().apps.get("mpv")), "its own route, reused");
        w.ui.store.update(|s| Setup { profiles: vec![Profile::new("Trip", &app)], ..s.clone() });
        assert_eq!(refused(false, &["Trip"], "Home VPS"), w.ui.remove_server(&server.id));
        assert_eq!((2, 1), (w.setup().routes.len(), w.setup().servers.len()));
        w.ui.store.update(|s| Setup { profiles: vec![], ..s.clone() });
        assert_eq!(None, w.ui.remove_server(&server.id));
        let s = w.setup();
        assert_eq!((vec!["nl"], 0, None), (ids(&s), s.servers.len(), s.apps.get("mpv")));
    }

    /// With no provider signed in, an import into a new install replaces its placeholder and is the default; into a
    /// setup of the user's it is one more route, and theirs and the default stay.
    #[test]
    fn an_import_becomes_a_new_installs_default() {
        let w = world(Setup::fresh(), &[]);
        assert!(!*w.ui.signed_in.borrow());
        let id = w.ui.use_server("", &wg("Home VPS"));
        let s = w.setup();
        assert_eq!((vec![id.as_str()], id.as_str()), (ids(&s), s.default_route.as_str()));
        assert!(*w.ui.signed_in.borrow());
        let more = w.ui.use_server("", &wg("Office"));
        let s = w.setup();
        assert_eq!((vec![id.as_str(), more.as_str()], id.as_str()), (ids(&s), s.default_route.as_str()));

        let mut s = base();
        s.apps = apps(&[("firefox", "us"), ("bank", DIRECT)]);
        let w = world(s, &[]);
        let id = w.ui.use_server("", &wg("Home VPS"));
        let s = w.setup();
        assert_eq!((vec!["nl", "us", id.as_str()], "nl"), (ids(&s), s.default_route.as_str()));
        assert_eq!(apps(&[("firefox", "us"), ("bank", DIRECT)]), s.apps);
    }

    /// The last thing to route through removed, once Direct is the default: the app goes back to its first run.
    #[test]
    fn removing_the_last_server_signs_out() {
        let _turn = signing_out();
        let w = world(Setup::fresh(), &[]);
        assert!(w.rt.block_on(w.ui.import_server(Some(""), wg("Home VPS"))));
        let s = w.setup();
        assert_eq!(vec![s.default_route.as_str()], ids(&s));
        assert!(w.ui.remove_server(&s.servers[0].id).is_some(), "it is the default");
        w.ui.set_default(DIRECT);
        assert_eq!(None, w.ui.remove_server(&s.servers[0].id));
        let s = w.setup();
        assert_eq!((0, DIRECT), (s.routes.len(), s.default_route.as_str()));
        until("signed out", || !*w.ui.signed_in.borrow());
    }

    /// Signs out of Tailscale; what it ends with.
    fn leave(w: &World) -> Result<&'static str, String> {
        w.rt.block_on(w.ui.sign_out_tailscale().unwrap()).unwrap()
    }

    /// Going back to the first run keeps the word of a tailnet this computer couldn't leave, said just now or before.
    #[test]
    fn the_first_run_still_names_the_tailnet_left_behind() {
        let _turn = signing_out();
        let mut s = Setup::fresh();
        s.home.tailscale = true;
        let w = world(s, &[]);
        w.ui.store.set_ts_node(Some(SignIn::Browser));
        ctl::LOGS_OUT.store(false, Ordering::SeqCst);
        assert_eq!(Ok(TAILSCALE_LEFT), leave(&w));
        until("Tailscale off", || !*w.ui.signed_in.borrow());
        ctl::LOGS_OUT.store(true, Ordering::SeqCst);
        assert_eq!(Some(TAILSCALE_LEFT), w.ui.notice.borrow().as_deref());

        let w = world(Setup::fresh(), &[("nord", "{}")]);
        w.ui.warn(TAILSCALE_LEFT);
        w.ui.sign_out("nord");
        until("the last provider out", || !*w.ui.signed_in.borrow());
        assert_eq!(Some(TAILSCALE_LEFT), w.ui.notice.borrow().as_deref());
    }

    /// Signing out of Tailscale takes its exit routes, unless one is a default: then nothing is stopped or logged out.
    #[test]
    fn a_default_keeps_tailscale_signed_in() {
        let _turn = signing_out();
        let mut s = base();
        s.home.tailscale = true;
        s.routes.push(Route { ts_exit: Some("100.64.0.1".into()), ..Route::new("ts", Location::default()) });
        s.apps = apps(&[("firefox", "ts")]);
        s.profiles = vec![Profile::new("Trip", "ts")];
        let w = world(s, &[("nord", "{}")]);
        let refused = w.ui.sign_out_tailscale().expect_err("Trip's default");
        assert_eq!(
            "Tailscale carries the default route of Trip. Choose another default route there first.",
            refused.text()
        );
        assert!(w.setup().home.tailscale && w.setup().routes.len() == 3);
        w.ui.view(Some("Trip"));
        w.ui.set_default("us");
        w.ui.view(None);
        assert_eq!(Ok(""), leave(&w));
        assert!(!w.setup().home.tailscale);
        assert_eq!((vec!["nl", "us"], IndexMap::new()), (ids(&w.setup()), w.setup().apps));
    }

    /// Signing out of Tailscale leaves a connection on that has something else to carry; an engine that keeps Tailscale is
    /// said, with nothing left that would bring it back. With Tailscale all there was, the VPN stops.
    #[test]
    fn signing_out_of_tailscale_keeps_the_other_routes_on() {
        let _turn = signing_out();
        let (w, _) = on_tailscale();
        let says = |w: &World| sign_out_text(&w.setup(), &w.live.state.borrow()).unwrap();
        assert!(says(&w).starts_with("Your other routes stay on"));
        ctl::REFUSES.store(true, Ordering::SeqCst); // the VPN isn't asked to stop
        let left = leave(&w);
        ctl::REFUSES.store(false, Ordering::SeqCst);
        assert_eq!((Ok(""), Phase::On), (left, w.live.state.borrow().phase));
        let s = w.setup();
        assert_eq!((vec!["nl", "us"], IndexMap::new()), (ids(&s), s.apps.clone()));
        assert_eq!((false, None, None), (s.home.tailscale, s.home.ts_auth_key, s.home.ts_dns));
        assert_eq!((None, None), (*w.ui.store.ts_node.borrow(), w.ui.store.ts_suffix()));
        assert_eq!("Your other routes stay on.", says(&w), "with Tailscale off already, nothing starts again");

        let (w, _) = on_tailscale();
        ctl::KEEPS_NODE.store(true, Ordering::SeqCst);
        let left = leave(&w);
        ctl::KEEPS_NODE.store(false, Ordering::SeqCst);
        assert_eq!(Err(TAILSCALE_STAYS.to_string()), left);
        assert_eq!((false, Some(SignIn::Asks)), (w.setup().home.tailscale, *w.ui.store.ts_node.borrow()));
        assert_eq!(Some(TAILSCALE_STAYS), w.ui.notice.borrow().as_deref());

        let (w, _) = on_tailscale();
        w.ui.store.update(|s| Setup { default_route: DIRECT.into(), ..s.clone() });
        assert!(says(&w).contains("also turns off"));
        w.live.state.send_modify(|v| v.phase = Phase::Off);
        assert_eq!(None, sign_out_text(&w.setup(), &w.live.state.borrow()));
    }

    /// Signed in to Tailscale by key, with an exit route Firefox takes, connected; and a server of its own to go to.
    fn on_tailscale() -> (World, Option<String>) {
        let mut s = base();
        s.home.tailscale = true;
        s.home.ts_auth_key = Some("tskey-old".into());
        s.home.ts_suffix_allowed = Some("old.example".into());
        s.home.ts_dns = Some(TailnetDns {
            control_url: "https://controlplane.tailscale.com".into(),
            tailnet: "old.example".into(),
            user: "1".into(),
            routes: vec![],
            confirmed: true,
        });
        s.routes.push(Route { ts_exit: Some("100.64.0.1".into()), ..Route::new("ts", Location::default()) });
        s.apps = apps(&[("firefox", "ts")]);
        let w = world(s, &[("nord", "{}")]);
        w.ui.store.set_ts_node(Some(SignIn::Key));
        w.ui.store.set_ts_suffix(Some("old.ts.net"));
        w.live.state.send_modify(|v| v.phase = Phase::On);
        (w, Some("https://hs.example.com".into()))
    }

    /// The server or the key changes, on a connection that stops when asked; what it ends with, and the starts it asks for.
    fn switch(w: &World, url: Option<&str>, key: Option<&str>) -> (Result<&'static str, String>, usize) {
        let before = ctl::STARTS.load(Ordering::SeqCst);
        let work = w.ui.set_tailscale_server(url.map(str::to_string), key.map(str::to_string)).unwrap();
        w.live.state.send_modify(|v| v.phase = Phase::Off);
        (w.rt.block_on(work).unwrap(), ctl::STARTS.load(Ordering::SeqCst) - before)
    }

    /// Another control server signs out of the old one first and takes its exit routes, its key, its node and its names;
    /// then the connection comes back, to sign in there.
    #[test]
    fn changing_the_server_signs_out_of_the_old_one() {
        let _turn = signing_out();
        let (w, hs) = on_tailscale();
        assert_eq!((Ok(""), 1), switch(&w, hs.as_deref(), None));
        let s = w.setup();
        assert_eq!((vec!["nl", "us"], IndexMap::new()), (ids(&s), s.apps.clone()));
        let h = s.home;
        assert_eq!((hs, None, None, true), (h.ts_control_url, h.ts_auth_key, h.ts_suffix_allowed, h.tailscale));
        assert_eq!(None, h.ts_dns, "nor its DNS rules");
        assert_eq!((None, None), (*w.ui.store.ts_node.borrow(), w.ui.store.ts_suffix()));
        assert_eq!((None, None), (*w.live.ts_try.borrow(), w.ui.notice.borrow().clone()));

        // The old server doesn't answer: it still lists this computer.
        let (w, hs) = on_tailscale();
        ctl::LOGS_OUT.store(false, Ordering::SeqCst);
        let ended = switch(&w, hs.as_deref(), Some("hskey-1"));
        assert_eq!((Ok(TAILSCALE_LEFT), 1), ended);
        assert_eq!(Some(TAILSCALE_LEFT), w.ui.notice.borrow().as_deref());
        assert_eq!((hs, Some("hskey-1".into())), (w.setup().home.ts_control_url, w.setup().home.ts_auth_key));
        assert_eq!(Some(SignIn::Key), *w.live.ts_try.borrow());

        // One that was never signed in leaves nothing behind there; a VPN that was off stays off.
        let (w, hs) = on_tailscale();
        w.ui.store.set_ts_node(Some(SignIn::Asks));
        w.live.state.send_modify(|v| v.phase = Phase::Off);
        assert_eq!((Ok(""), 0), switch(&w, hs.as_deref(), None));
        ctl::LOGS_OUT.store(true, Ordering::SeqCst);

        // A node the engine couldn't delete is the old server's: no sign-in to the new one.
        let (w, hs) = on_tailscale();
        ctl::KEEPS_NODE.store(true, Ordering::SeqCst);
        let ended = switch(&w, hs.as_deref(), None);
        ctl::KEEPS_NODE.store(false, Ordering::SeqCst);
        assert_eq!((Ok(""), Some(SignIn::Asks)), (ended.0, *w.ui.store.ts_node.borrow()));
    }

    /// Waiting for approval, or with its sign-in expired, this computer is on its tailnet's list too: it is logged out
    /// there before a server change, and named if that fails, as it does while unbraid is off.
    #[test]
    fn a_computer_that_is_only_listed_is_logged_out_too() {
        let _turn = signing_out();
        for (state, was) in [("NeedsMachineAuth", SignIn::Asks), ("NeedsLogin", SignIn::Browser)] {
            let listed = || {
                let (w, hs) = on_tailscale();
                w.ui.store.set_ts_node(Some(ts_login::sign_in(state, was, None, false)));
                (w, hs)
            };
            for (works, left) in [(true, ""), (false, TAILSCALE_LEFT)] {
                let (w, hs) = listed();
                let asked = ctl::LOGOUTS.load(Ordering::SeqCst);
                ctl::LOGS_OUT.store(works, Ordering::SeqCst);
                let ended = switch(&w, hs.as_deref(), None);
                ctl::LOGS_OUT.store(true, Ordering::SeqCst);
                let asked = ctl::LOGOUTS.load(Ordering::SeqCst) - asked;
                assert_eq!(((Ok(left), 1), 1), (ended, asked), "{state}, log-out works: {works}");
            }
            for everything in [true, false] {
                let (w, _) = listed();
                ctl::LOGS_OUT.store(false, Ordering::SeqCst);
                w.live.state.send_modify(|v| v.phase = Phase::Off);
                if everything {
                    w.rt.block_on(w.ui.sign_out_all()).unwrap();
                } else {
                    assert_eq!(Ok(TAILSCALE_LEFT), leave(&w));
                }
                ctl::LOGS_OUT.store(true, Ordering::SeqCst);
                let said = w.ui.notice.borrow().clone();
                assert_eq!(Some(TAILSCALE_LEFT), said.as_deref(), "{state}, everything: {everything}");
            }
        }
    }

    /// On a full disk the change is lost when the app quits, which it says; the VPN comes back all the same.
    #[test]
    fn a_server_change_that_isnt_saved_still_starts_again() {
        use std::os::unix::fs::PermissionsExt;
        let _turn = signing_out();
        let (w, hs) = on_tailscale();
        let mode = |m| std::fs::set_permissions(w.dir.path(), std::fs::Permissions::from_mode(m)).unwrap();
        mode(0o500);
        let ended = switch(&w, hs.as_deref(), Some("hskey-1"));
        mode(0o700);
        assert_eq!((Ok(""), 1), ended);
        assert_eq!((hs, Some("hskey-1".into())), (w.setup().home.ts_control_url, w.setup().home.ts_auth_key));
    }

    /// The same server again changes nothing; a new key on it signs in afresh and keeps the exit routes.
    #[test]
    fn only_a_real_server_change_drops_routes() {
        let _turn = signing_out();
        let (w, hs) = on_tailscale();
        w.ui.store.update(|s| Setup { home: Home { ts_control_url: hs.clone(), ..s.home.clone() }, ..s.clone() });
        let before = w.setup();
        for same in ["https://hs.example.com", "HTTPS://HS.example.com:443/"] {
            assert_eq!((Ok(""), 0), switch(&w, Some(same), None));
            assert_eq!((before.clone(), Some(SignIn::Key)), (w.setup(), *w.ui.store.ts_node.borrow()));
        }
        assert_eq!(Some("old.ts.net".into()), w.ui.store.ts_suffix());

        w.live.state.send_modify(|v| v.phase = Phase::On);
        assert_eq!((Ok(""), 1), switch(&w, Some("https://hs.example.com/"), Some("hskey-1")));
        let s = w.setup();
        assert_eq!((before.routes, before.apps, hs), (s.routes, s.apps, s.home.ts_control_url));
        assert_eq!((Some("hskey-1".into()), None), (s.home.ts_auth_key, *w.ui.store.ts_node.borrow()));
    }

    /// Nothing changes while an exit route is a default, or while the VPN won't stop.
    #[test]
    fn a_server_change_that_cant_be_done_changes_nothing() {
        let _turn = signing_out();
        let (w, hs) = on_tailscale();
        let before = w.setup();
        ctl::REFUSES.store(true, Ordering::SeqCst);
        let ended = switch(&w, hs.as_deref(), None);
        ctl::REFUSES.store(false, Ordering::SeqCst);
        assert_eq!((Err("Couldn't stop the VPN to switch servers. Try again.".into()), 0), ended);
        assert_eq!(ended.0.err(), *w.ui.notice.borrow());
        assert_eq!((before, Some(SignIn::Key)), (w.setup(), *w.ui.store.ts_node.borrow()));
        w.ui.set_default("ts");
        let refused = w.ui.set_tailscale_server(hs, None).expect_err("it is the default");
        assert!(refused.text().starts_with("Tailscale carries your default route"), "{}", refused.text());
        assert!(w.setup().home.ts_control_url.is_none() && w.setup().routes.len() == 3);
    }

    /// With Tailscale off and no node, nothing runs on the old server: the connection stays up.
    #[test]
    fn an_unused_tailscale_changes_servers_without_a_stop() {
        let _turn = signing_out();
        let w = world(base(), &[("nord", "{}")]);
        w.live.state.send_modify(|v| v.phase = Phase::On);
        ctl::REFUSES.store(true, Ordering::SeqCst);
        let ended = switch(&w, Some("https://hs.example.com"), None);
        ctl::REFUSES.store(false, Ordering::SeqCst);
        assert_eq!((Ok(""), 0), ended);
        assert_eq!(Some("https://hs.example.com".into()), w.setup().home.ts_control_url);
    }

    /// Signing in with the browser: a saved key goes, or the engine would sign in with it.
    #[test]
    fn a_browser_sign_in_forgets_the_key() {
        let (w, _) = on_tailscale();
        w.ui.forget_ts_key();
        assert_eq!((None, Some(SignIn::Browser)), (w.setup().home.ts_auth_key, *w.live.ts_try.borrow()));
    }

    /// Signing out of everything deletes the Tailscale node too, or the next connection would still be signed in; one left
    /// behind with Tailscale off can't be logged out, so the tailnet it stays in is named.
    #[test]
    fn signing_out_of_everything_forgets_the_node() {
        let _turn = signing_out();
        let (w, _) = on_tailscale();
        w.live.state.send_modify(|v| v.phase = Phase::Off);
        w.rt.block_on(w.ui.sign_out_all()).unwrap();
        assert_eq!((None, None), (*w.ui.store.ts_node.borrow(), w.ui.notice.borrow().clone()));
        assert_eq!(None, w.setup().home.ts_dns);
        // Out of Tailscale alone: its DNS rules go too.
        let (w, _) = on_tailscale();
        w.live.state.send_modify(|v| v.phase = Phase::Off);
        assert_eq!(Ok(""), leave(&w));
        assert_eq!((None, false), (w.setup().home.ts_dns, w.setup().home.tailscale));

        let w = world(base(), &[]);
        w.ui.store.set_ts_node(Some(SignIn::Unknown));
        w.rt.block_on(w.ui.sign_out_all()).unwrap();
        assert_eq!((None, Some(TAILSCALE_LEFT)), (*w.ui.store.ts_node.borrow(), w.ui.notice.borrow().as_deref()));
        // An engine that can't delete it now keeps it, and so does the note.
        w.ui.store.set_ts_node(Some(SignIn::Unknown));
        ctl::NO_ENGINE.store(true, Ordering::SeqCst);
        w.rt.block_on(w.ui.sign_out_all()).unwrap();
        ctl::NO_ENGINE.store(false, Ordering::SeqCst);
        assert_eq!(Some(SignIn::Unknown), *w.ui.store.ts_node.borrow());
    }

    /// Logged out, but its node couldn't be deleted: the next sign-out, which can't log it out again, has nothing to
    /// say. One that wasn't logged out stays noted, and named.
    #[test]
    fn a_node_that_stays_after_its_log_out_is_not_named() {
        let _turn = signing_out();
        for everything in [true, false] {
            for (works, noted, said) in [(true, SignIn::Asks, None), (false, SignIn::Listed, Some(TAILSCALE_LEFT))] {
                let (w, _) = on_tailscale();
                w.ui.store.set_ts_node(Some(SignIn::Listed)); // as the log-out's own status leaves it
                ctl::KEEPS_NODE.store(true, Ordering::SeqCst);
                ctl::LOGS_OUT.store(works, Ordering::SeqCst);
                let out = || match everything {
                    true => w.rt.block_on(w.ui.sign_out_all()).unwrap(),
                    false => drop(leave(&w)),
                };
                out();
                assert_eq!(Some(noted), *w.ui.store.ts_node.borrow(), "everything: {everything}");
                w.ui.notice.send_replace(None);
                ctl::KEEPS_NODE.store(false, Ordering::SeqCst);
                ctl::LOGS_OUT.store(false, Ordering::SeqCst); // Tailscale is off: nothing to log out with
                out();
                ctl::LOGS_OUT.store(true, Ordering::SeqCst);
                assert_eq!((None, said), (*w.ui.store.ts_node.borrow(), w.ui.notice.borrow().as_deref()));
            }
        }
    }

    /// A node that only asked to sign in is in no tailnet: it goes without a word, and so does the key it was trying.
    #[test]
    fn no_tailnet_is_named_that_was_never_joined() {
        let _turn = signing_out();
        ctl::LOGS_OUT.store(false, Ordering::SeqCst);
        for tailscale in [true, false] {
            for everything in [true, false] {
                let w = world(base(), &[("nord", "{}")]);
                w.ui.store.update(|s| Setup { home: Home { tailscale, ..s.home.clone() }, ..s.clone() });
                w.ui.store.set_ts_node(Some(SignIn::Asks));
                w.live.ts_try.send_replace(Some(SignIn::Key));
                if everything {
                    w.rt.block_on(w.ui.sign_out_all()).unwrap();
                } else {
                    assert_eq!(Ok(""), leave(&w));
                }
                let left = (*w.ui.store.ts_node.borrow(), *w.live.ts_try.borrow(), w.ui.notice.borrow().clone());
                assert_eq!((None, None, None), left, "Tailscale on: {tailscale}, everything: {everything}");
            }
        }
        ctl::LOGS_OUT.store(true, Ordering::SeqCst);
    }

    /// A quick double click asks for the same place, server or exit twice: one route.
    #[test]
    fn asking_twice_adds_one_route() {
        let w = world(base(), &[("nord", "{}")]);
        let it = Location::country("nord", 106, "IT", "Italy");
        std::thread::scope(|t| {
            for _ in 0..8 {
                t.spawn(|| w.ui.add_route(&it));
            }
        });
        assert_eq!(3, w.setup().routes.len());
        assert!(w.rt.block_on(w.ui.import_server(None, wg("Home VPS"))));
        let server = w.setup().servers[0].clone();
        let id = w.ui.use_server("", &server);
        assert_eq!((id, 4), (w.ui.use_server("", &server), w.setup().routes.len()));
        w.ui.add_ts_exit("", "100.64.0.9", None);
        w.ui.add_ts_exit("", "100.64.0.9", None);
        assert_eq!(5, w.setup().routes.len());
    }

    /// A route changed from a server of the user's own to a provider's place keeps nothing of the server, a FortiGate's
    /// too.
    #[test]
    fn a_new_location_drops_the_old_source() {
        let mut s = base();
        s.routes[1] = Route { forti: Some(FortiProfile::default()), own: Some("s1".into()), ..us() };
        let w = world(s, &[("nord", "{}")]);
        assert!(w.setup().routes[1].imported());
        w.ui.set_location("us", &us().loc, None);
        assert_eq!(us(), w.setup().routes[1]);
    }

    /// Apps on a route that no longer exists follow the default once asked, in the profile shown; a missing default
    /// gives way to any place chosen for it, a Tailscale exit too.
    #[test]
    fn missing_routes_are_replaced_when_asked() {
        let mut s = base();
        s.default_route = "gone".into();
        s.apps = apps(&[("firefox", "lost"), ("code", "us")]);
        s.profiles = vec![Profile::with_apps("Trip", "nl", &[("mpv", "lost")])];
        let w = world(s, &[("nord", "{}")]);
        assert_eq!(("gone", 2), (w.setup().default_route.as_str(), w.setup().apps.len()), "nothing is moved by itself");
        w.ui.follow_missing();
        assert_eq!(apps(&[("code", "us")]), w.setup().apps);
        assert_eq!(1, w.setup().profiles[0].apps.len(), "another profile's stay");
        w.ui.view(Some("Trip"));
        w.ui.follow_missing();
        assert!(w.setup().profiles[0].apps.is_empty());
        w.ui.view(None);
        w.ui.choose_default(&us().loc);
        assert_eq!("us", w.setup().default_route);
        w.ui.add_ts_exit("default", "100.64.0.9", None);
        let s = w.setup();
        assert_eq!(Some("100.64.0.9"), s.route(Some(&s.default_route)).unwrap().ts_exit.as_deref());
        w.ui.set_default("nl");
        w.ui.add_ts_exit("default", "100.64.0.8", None);
        assert_eq!(s.default_route, w.setup().default_route, "the one exit route, reused");
    }

    /// Switching from the window asks first when no profile holds the setup in use; saved under a name, or as Previous,
    /// it can be gone back to. Nothing is lost when it can't be saved.
    #[test]
    fn a_switch_asks_to_save_the_setup_in_use() {
        let mut s = base();
        s.apps = apps(&[("firefox", "us")]);
        s.profiles = vec![Profile::new("Solo", "nl")];
        let w = world(s.clone(), &[("nord", "{}")]);
        let names = || w.setup().profiles.iter().map(|p| p.name.clone()).collect::<Vec<_>>();
        w.ui.choose_profile("Solo");
        assert_eq!((None, Some("Solo".to_string())), (w.setup().profile, w.ui.switch_ask.borrow().clone()));
        assert!(w.ui.save_and_switch("solo").unwrap_err().contains("already have a profile"));
        assert!(w.ui.switch_ask.borrow().is_some(), "still asked");
        assert_eq!(Ok(()), w.ui.save_and_switch(""));
        assert_eq!((Some("Solo".to_string()), None), (w.setup().profile, w.ui.switch_ask.borrow().clone()));
        assert_eq!(vec!["Solo", PREVIOUS], names());
        assert_eq!(s.apps, profile(&w.setup(), PREVIOUS).apps);
        // In use and saved: a switch asks nothing.
        w.ui.choose_profile(PREVIOUS);
        assert_eq!((Some(PREVIOUS.to_string()), None), (w.setup().profile, w.ui.switch_ask.borrow().clone()));

        // No room for another profile: the tray leaves the question to the window, and saving says why it can't.
        s.profiles = (0..crate::model::MAX_PROFILES).map(|i| Profile::new(&format!("P{i}"), "nl")).collect();
        let w = world(s, &[("nord", "{}")]);
        assert!(w.ui.use_profile_outside("P1"));
        assert_eq!((None, Some("P1".to_string())), (w.setup().profile, w.ui.switch_ask.borrow().clone()));
        assert_eq!(Err(profiles::NO_ROOM.to_string()), w.ui.save_and_switch("Mine"));
        assert!(w.ui.use_profile("P1", None), "without saving");
        assert_eq!(Some("P1".to_string()), w.setup().profile);
    }

    /// A location takes the blocking chosen with it along as one change: before the limit's answer neither applies.
    #[test]
    fn a_location_and_its_blocking_are_one_change() {
        let mut s = base();
        s.opts.insert("nord".into(), IndexMap::from([(LIMIT_OPT.to_string(), "1".to_string())]));
        s.routes[1].loc.provider = "mullvad".into();
        s.apps = apps(&[("firefox", "us")]);
        let w = world(s.clone(), &[("nord", "{}")]);
        w.ui.set_location("us", &us().loc, Some(false));
        let ask = w.ui.limit_ask.borrow().clone().expect("asked");
        assert_eq!(s.routes, w.setup().routes);
        (ask.apply)();
        assert_eq!((us().loc, Some(false)), (w.setup().routes[1].loc.clone(), w.setup().routes[1].filter));
        w.ui.set_location("us", &us().loc, Some(true));
        assert_eq!(None, w.setup().routes[1].filter, "as NordVPN's page has it: the route follows the page");
    }

    /// A NordVPN server starred before favourites kept their type is taken away under the type it is listed in, and one of
    /// another type stays.
    #[test]
    fn an_older_nord_favourite_is_unstarred_in_its_type() {
        let pin = |group: Option<&str>| Location {
            pinned: Some(Server { name: "nl1".into(), host: "nl1".into(), ..Server::default() }),
            group: group.map(String::from),
            ..Location::of("nord")
        };
        let (p2p, double) = (pin(Some("legacy_p2p")), pin(Some("legacy_double_vpn")));
        let w = world(Setup { favorites: vec![pin(None), double.clone()], ..base() }, &[]);
        w.ui.toggle_favorite(&p2p);
        assert_eq!(vec![double.clone()], w.setup().favorites);
        w.ui.toggle_favorite(&p2p);
        assert_eq!(vec![double, p2p], w.setup().favorites);
    }

    /// Only what changes the places a provider lists has them read again.
    #[test]
    fn only_mullvads_list_depends_on_settings() {
        let with = |provider: &str, key: &str, value: &str| {
            let mut s = base();
            s.opts.insert(provider.into(), IndexMap::from([(key.to_string(), value.to_string())]));
            s
        };
        let changes = |provider: &str, key: &str, value: &str| {
            country_opts(&base(), provider) != country_opts(&with(provider, key, value), provider)
        };
        assert!(changes("mullvad", mullvad::OWNED, "on") && changes("mullvad", DISGUISE_OPT, "shadowsocks"));
        assert!(!changes("mullvad", mullvad::OWNED, "off") && !changes("mullvad", DISGUISE_OPT, "off"), "the defaults");
        assert!(!changes("mullvad", PROTECT, "on") && !changes("ivpn", DISGUISE_OPT, "shadowsocks"));
    }

    /// A server list that couldn't be read says why. One is read at a time, and again when the account it depends on
    /// changed meanwhile.
    #[test]
    fn a_failed_list_says_why() {
        let _held = offline();
        let account = r#"{"privateKey":"k","address":["10.0.0.2/32"],"dns":[],"port":1637,"mtu":1320,"publicKey":"PyLCXAQT8KkM4T+dUsOQfn+Ub3pGxfGlxkIApuig+hk="}"#;
        let w = world(base(), &[("airvpn", account)]);
        let fetch = || w.ui.fetches.borrow().get("airvpn").cloned();
        w.ui.refresh_countries("airvpn");
        assert!(fetch().is_some(), "from the moment it is asked for");
        until("failed", || fetch() == Some(Fetch::Failed("Couldn't reach AirVPN. Check the connection.".into())));
        let (reads, ui) = (Arc::new(AtomicUsize::new(0)), Arc::downgrade(&w.ui));
        let n = reads.clone();
        *airvpn::STATUS.write().unwrap() = Arc::new(move || {
            if n.fetch_add(1, Ordering::SeqCst) == 0 {
                let ui = ui.upgrade().unwrap();
                ui.set_opt("airvpn", "a setting", "on"); // no list depends on it
                ui.store.edit_account("airvpn", |a| Some(a.replace("1637", "1638")));
            }
            Ok(crate::providers::tests::fixture("providers/airvpn_status.json"))
        });
        w.ui.refresh_countries("airvpn");
        until("read", || fetch().is_none());
        assert_eq!(2, reads.load(Ordering::SeqCst));
        let list = || w.ui.countries.borrow()["airvpn"].clone();
        let read = list();
        assert!(!read.is_empty());
        // An empty reply is no list: it is said, and the one read before stays.
        *airvpn::STATUS.write().unwrap() = Arc::new(|| Ok(r#"{"servers":[]}"#.into()));
        *airvpn::CATALOGUE.write().unwrap() = Arc::new(|| Ok(vec![]));
        w.ui.refresh_countries("airvpn");
        until("empty", || fetch() == Some(Fetch::Failed("No locations returned.".into())));
        assert_eq!(read, list());
        w.ui.fetches.send_modify(IndexMap::clear);
        w.ui.refresh_countries("mullvad");
        assert!(w.ui.fetches.borrow().is_empty(), "nothing to read while signed out");
    }

    /// Signing out releases each provider's device slot once the VPN is down and says which it couldn't, after the
    /// tailnet this computer stays in; a VPN that won't stop signs nothing out and asks to try again.
    #[test]
    fn sign_out_releases_and_says_what_it_couldnt() {
        let _turn = signing_out();
        let mut s = base();
        s.home.tailscale = true;
        // Mullvad, IVPN and AirVPN can't read these accounts, so their slots can't be released; NordVPN has none.
        let w = world(s, &[("nord", "{}"), ("mullvad", "not an account"), ("ivpn", "neither"), ("airvpn", "nor this")]);
        let notice = || w.ui.notice.borrow().clone();
        w.ui.sign_out("mullvad");
        until("Mullvad's slot", || notice().is_some());
        assert_eq!(
            Some(
                "Couldn't release this computer's device slot at Mullvad yet. unbraid keeps trying until you dismiss this notice, or you can remove it in your Mullvad account."
            ),
            notice().as_deref()
        );
        assert_eq!(
            vec!["nord", "ivpn", "airvpn"],
            w.ui.store.current_accounts().keys().map(String::as_str).collect::<Vec<_>>()
        );
        assert!(*w.ui.signed_in.borrow());
        w.ui.notice.send_replace(None);

        ctl::REFUSES.store(true, Ordering::SeqCst);
        w.ui.sign_out_all();
        until("asked to try again", || notice().is_some());
        ctl::REFUSES.store(false, Ordering::SeqCst);
        assert_eq!(Some("Couldn't stop the VPN to sign out. Try again."), notice().as_deref());
        assert_eq!(3, w.ui.store.current_accounts().len());
        w.ui.notice.send_replace(None);

        w.ui.forms.send_modify(|f| {
            f.form.insert(form_key("pia", "username"), "p1234567".into());
            f.errors.insert("pia".into(), "Wrong password".into());
        });
        w.ui.import_draft.send_modify(Draft::shadowsocks);
        w.ui.store.set_ts_node(Some(SignIn::Browser));
        ctl::LOGS_OUT.store(false, Ordering::SeqCst);
        w.ui.sign_out_all();
        until("signed out", || !*w.ui.signed_in.borrow() && notice().is_some_and(|n| n.contains("at AirVPN")));
        ctl::LOGS_OUT.store(true, Ordering::SeqCst);
        assert_eq!(
            Some(
                "Couldn't log this computer out of Tailscale. Remove it in your tailnet's admin console.\nCouldn't release this computer's device slot at IVPN yet. unbraid keeps trying until you dismiss this notice, or you can remove it in your IVPN account.\nCouldn't release this computer's device slot at AirVPN yet. unbraid keeps trying until you dismiss this notice, or you can remove it in your AirVPN account."
            ),
            notice().as_deref()
        );
        assert!(w.ui.store.current_accounts().is_empty());
        let f = w.ui.forms.borrow().clone();
        assert!(f.form.is_empty() && f.errors.is_empty());
        assert_eq!(None, w.ui.import_draft.borrow().link);
    }

    /// A full account's offer goes along only with the sign-in the user agrees to, and only the once. The answer to a
    /// question asked meanwhile takes it along too, until it is taken back or Add provider is left.
    #[test]
    fn signing_out_the_others_is_agreed_to_each_time() {
        let w = world(base(), &[]);
        let agreed = IndexMap::from([("force".to_string(), "i-ABCD-EFGH-IJKL".to_string())]);
        let offer = SlotsFull {
            message: "All 5 IVPN devices are in use.".into(),
            url: "https://www.ivpn.net/account".into(),
            confirm: "They lose their connection.".into(),
            retry: agreed.clone(),
        };
        let full = Error::SlotsFull(Box::new(offer));
        let said = http::explain(&full, "IVPN");
        assert_eq!("All 5 IVPN devices are in use.", said);
        let mut f = Forms::default();
        f.end("ivpn", Some(&full), Some(&said));
        assert_eq!((&said, "https://www.ivpn.net/account"), (&f.errors["ivpn"], f.links["ivpn"].as_str()));
        let offered = f.clone();
        assert!(f.begin("ivpn", false).is_empty() && f.errors.is_empty() && f.links.is_empty() && f.full.is_empty());
        assert!(f.begin("ivpn", true).is_empty(), "the offer is spent");
        f = offered.clone();
        assert!(f.begin("mullvad", true).is_empty() && f.full.contains_key("ivpn"));
        assert_eq!(agreed, f.begin("ivpn", true));
        let field = Field { secret: false, ..Field::new("confirmation", "Code") };
        let question = |keep| Challenge { message: "Enter the code".into(), field: field.clone(), image: None, keep };
        let captcha = IndexMap::from([("captcha_id".to_string(), "c-1".to_string())]);
        let asks = Error::Challenge(Box::new(question(captcha.clone())));
        let under_way = f.clone();
        f.end("ivpn", Some(&asks), Some(&"Enter the code".to_string()));
        let both: IndexMap<_, _> = captcha.clone().into_iter().chain(agreed.clone()).collect();
        assert_eq!(both, f.clone().begin("ivpn", false));
        // Left or taken back, before the question comes or after it: the question stays, and its answer signs nothing out.
        for asked in [true, false] {
            for left in [true, false] {
                w.ui.forms.send_replace(if asked { f.clone() } else { under_way.clone() });
                if left {
                    w.ui.discard_forced()
                } else {
                    w.ui.withdraw_forced("ivpn")
                }
                let mut f = w.ui.forms.borrow().clone();
                if !asked {
                    f.end("ivpn", Some(&asks), Some(&"Enter the code".to_string()));
                }
                assert_eq!(!left, f.full.contains_key("ivpn"));
                assert_eq!(if left { &captcha } else { &both }, &f.clone().begin("ivpn", true), "agreed to again");
                assert_eq!(captcha, f.begin("ivpn", false));
            }
        }
        // Over, however it ended: neither the question nor the agreement is left.
        for (failure, taken_back) in [(None, true), (Some(&Error::State(String::new())), false)] {
            let mut f = f.clone();
            if taken_back {
                f.withdraw("ivpn");
            }
            f.end("ivpn", failure, None);
            assert!(f.full.is_empty() && f.begin("ivpn", true).is_empty());
        }
        w.ui.forms.send_replace(offered);
        w.ui.discard_form("ivpn");
        let f = w.ui.forms.borrow().clone();
        assert!(f.errors.is_empty() && f.links.is_empty() && f.full.is_empty());
    }

    /// The offer's hidden values reach the provider with what was typed.
    #[test]
    fn an_agreed_sign_in_says_so_to_the_provider() {
        let w = world(base(), &[]);
        let answer = |_: &str, url: &str, body: &str| {
            assert!(url.ends_with("/v4/session/new") && body.contains(r#""force":true"#), "{url}");
            (400, r#"{"status":602,"data":{"limit":5}}"#.to_string())
        };
        let typed = IndexMap::from([("account".to_string(), " i-ABCD-EFGH-IJKL ".to_string())]);
        let hidden = IndexMap::from([("force".to_string(), "i-ABCD-EFGH-IJKL".to_string())]);
        let p = providers::get("ivpn").unwrap();
        let full = http::fake::served(answer, || w.ui.signed_in_to(p, &typed, None, hidden));
        assert!(matches!(full, Err(Error::Auth { .. })), "still full: nothing more to offer");
    }

    /// A Proton that wants a two-factor code, for the sign-ins of other threads; what each request said is kept.
    pub(crate) fn proton<T>(f: impl FnOnce(&dyn Fn() -> Vec<String>) -> T) -> T {
        use crate::providers::proton_auth::tests as fake;
        let asked: Arc<Mutex<Vec<String>>> = Arc::default();
        let (seen, answers) = (asked.clone(), asked);
        let answer = move |url: &str, body: &str| {
            let path = url.trim_start_matches("https://vpn-api.proton.me").to_string();
            let reply = match path.as_str() {
                "/auth/info" => fake::INFO.into(),
                "/auth" => fake::needs_code(1),
                "/auth/2fa" if body.contains("123456") => fake::CODE_ACCEPTED.into(),
                "/auth/2fa" => r#"{"Code":8002}"#.into(),
                "/vpn/v2" => fake::PLAN.into(),
                fake::LOGICALS => fake::listed(&[fake::logical(
                    "NL#1",
                    0,
                    &[fake::peer("one", "8.8.8.8", fake::KEY_A, "nl-1.invalid")],
                )]),
                _ => fake::DONE.into(),
            };
            held(&answers).push(path);
            (200, reply)
        };
        http::fake::elsewhere("https://vpn-api.proton.me", answer, || f(&|| std::mem::take(&mut *held(&seen))))
    }

    fn typed(all: &[(&str, &str)]) -> IndexMap<String, String> {
        all.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect()
    }

    /// Signing in to Proton for its own list goes to the account that is there: its config stays, a wrong code is asked
    /// for again on the same sign-in, and disconnecting takes the list and gives the session back.
    #[test]
    fn protons_list_is_added_to_the_account_and_taken_away_again() {
        let _turn = signing_out();
        let blob = proton::tests::legacy();
        let w = world(base(), &[("proton", &blob)]);
        let session = || proton::session(&w.ui.store.current_accounts()["proton"]);
        let ends = |input: &[(&str, &str)]| {
            w.ui.sign_in("proton", typed(input), false);
            until("over", || !w.ui.signing.borrow().contains("proton"));
        };
        proton(|asked| {
            ends(&[("username", "someone"), ("password", "hunter2")]);
            let f = w.ui.forms.borrow().clone();
            assert_eq!("code", f.challenges["proton"].field.key);
            assert_eq!(vec!["/auth/info", "/auth"], asked());
            ends(&[("username", "someone"), ("password", "hunter2"), ("code", "000000")]);
            assert!(w.ui.forms.borrow().errors["proton"].starts_with("That code didn't work"));
            assert!(session().is_none());
            ends(&[("code", "123456")]);
            assert_eq!("uid-2", session().unwrap().uid);
            assert_eq!(vec!["/auth/2fa", "/auth/2fa", "/vpn/v2", "/vpn/v1/logicals?WithIpV6=1"], asked());
            assert_eq!(blob, proton::without_lists(&w.ui.store.current_accounts()["proton"]).unwrap());
            assert!(w.ui.forms.borrow().errors.is_empty() && w.ui.forms.borrow().form.is_empty());
            // With its list, another sign-in is one too many.
            ends(&[("username", "someone"), ("password", "hunter2")]);
            assert_eq!("Already signed in to Proton VPN", w.ui.forms.borrow().errors["proton"]);
            assert!(asked().is_empty());

            assert!(proton_directory::entries("uid-2").is_some());
            w.ui.drop_list("proton");
            until("given back", || asked() == ["/auth/v4"]);
            assert_eq!(&blob, &w.ui.store.current_accounts()["proton"]);
            assert!(proton_directory::entries("uid-2").is_none());
            w.ui.drop_list("proton");
            // Its third-party list is on already: saying so again doesn't make it a new account with new rules.
            w.ui.set_opt("proton", proton::SWITCH, "on");
            assert_eq!(&blob, &w.ui.store.current_accounts()["proton"]);
        });
    }

    /// The country a Proton config names is never saved as the third-party list: turned on while that can't be read, it
    /// would pass for all of it.
    #[test]
    fn a_configs_country_is_not_saved_as_a_list() {
        let blob = proton::tests::signed(&proton::PROTON, &proton::tests::conf("1.1.1.1:51820", "DE#1"), false);
        let w = world(base(), &[("proton", &blob)]);
        w.ui.refresh_countries("proton");
        until("read", || w.ui.countries.borrow().get("proton").is_some_and(|all| all.len() == 1));
        until("over", || !w.ui.fetches.borrow().contains_key("proton"));
        std::thread::sleep(Duration::from_millis(200));
        assert!(w.ui.store.countries("proton").is_empty());
    }

    /// A code nobody will type any more: the sign-in it was for is given back at once, whether the form was closed,
    /// something else in it was changed, or everything was signed out of.
    #[test]
    fn a_sign_in_that_is_left_is_given_back() {
        let _turn = signing_out();
        let w = world(base(), &[]);
        let answers =
            typed(&[("key", &proton::tests::conf("1.1.1.1:51820", "NL#1")), ("username", "a"), ("password", "b")]);
        proton(|asked| {
            let leaves: [fn(&Arc<Ui>); 3] = [
                |ui| ui.discard_form("proton"),
                |ui| ui.forms.send_modify(|f| f.forget_answer("proton")),
                |ui| drop(ui.sign_out_all()),
            ];
            for leave in leaves {
                w.ui.sign_in("proton", answers.clone(), false);
                until("asked", || w.ui.forms.borrow().challenges.contains_key("proton"));
                until("over", || w.ui.signing.borrow().is_empty());
                asked();
                leave(&w.ui);
                until("given back", || asked() == ["/auth/v4"]);
            }
            // Closed while it was under way: the question that comes then has no form.
            w.ui.sign_in("proton", answers.clone(), false);
            w.ui.discard_form("proton");
            until("given back", || asked().contains(&"/auth/v4".to_string()));
            until("over", || w.ui.signing.borrow().is_empty());
            assert!(w.ui.forms.borrow().challenges.is_empty() && w.ui.store.current_accounts().is_empty());
        });
    }

    /// An account that changed while Proton was asked gets no session: it is given back, and the form says so.
    #[test]
    fn a_session_goes_only_into_the_account_it_was_for() {
        let blob = proton::tests::legacy();
        let w = world(base(), &[("proton", &blob)]);
        let (p, fake) = (proton::of("proton").unwrap(), crate::providers::proton_auth::tests::Proton::default());
        use crate::providers::proton_auth::tests as answers;
        fake.answer("/auth/info", 200, answers::INFO);
        fake.answer("/auth", 200, &answers::accepted());
        fake.answer("/vpn/v2", 200, answers::PLAN);
        let row = answers::logical("NL#1", 0, &[answers::peer("one", "8.8.8.8", answers::KEY_A, "nl-1.invalid")]);
        fake.answer(answers::LOGICALS, 200, &answers::listed(&[row]));
        fake.answer("/auth/v4", 200, answers::DONE);
        let store = w.ui.store.clone();
        fake.on(answers::LOGICALS, move || assert!(store.account("proton", Some(&proton::tests::bare()))));
        let input = typed(&[("username", "someone"), ("password", "hunter2")]);
        let e = fake.serve(|| w.ui.add_list(p, &blob, &input)).unwrap_err().to_string();
        assert_eq!("Couldn't save the Proton session. Open Proton's settings and try again.", e);
        assert_eq!(Some("/auth/v4"), fake.seen().last().map(String::as_str));
        assert_eq!(proton::tests::bare(), w.ui.store.current_accounts()["proton"]);
        assert!(proton_directory::entries("uid-1").is_none());
    }

    /// While a profile not in use is shown, a route it shares gets a copy of its own before it changes, so the live
    /// setup and the other profiles keep theirs. Dropping a route takes it out of that profile only; one no other lists goes.
    #[test]
    fn a_draft_owns_and_drops_its_routes() {
        let mut s = base();
        s.apps = apps(&[("firefox", "us")]);
        s.sites = apps(&[("example.com", "us")]);
        let w = world(s.save_as("Home").add("Travel", false), &[("nord", "{}")]);
        assert_eq!("us", w.ui.own_route("us"), "the profile in use changes the route itself");
        w.ui.view(Some("Travel"));
        let us2 = w.ui.own_route("us");
        let nl2 = w.ui.own_route("nl");
        let s = w.setup();
        let travel = profile(&s, "Travel");
        assert_eq!((nl2.as_str(), Some(&us2)), (travel.default_route.as_str(), travel.apps.get("firefox")));
        assert_eq!(Some(&us2), travel.sites.get("example.com"));
        let live = "us".to_string();
        assert_eq!(
            ("nl", Some(&live), Some(&live)),
            (s.default_route.as_str(), s.apps.get("firefox"), s.sites.get("example.com")),
            "the live setup keeps its own"
        );
        assert_eq!(
            (us().loc, 2, 3),
            (
                s.route(Some(&us2)).unwrap().loc.clone(),
                s.route(Some(&us2)).unwrap().hue,
                s.route(Some(&nl2)).unwrap().hue
            )
        );
        assert_eq!(us2, w.ui.own_route(&us2), "its own already");
        w.ui.drop_route(&us2);
        let s = w.setup();
        assert!(profile(&s, "Travel").apps.is_empty() && profile(&s, "Travel").sites.is_empty());
        assert!(s.route(Some(&us2)).is_none(), "no other profile lists the copy: it goes");
        assert!(s.route(Some("us")).is_some());
        w.ui.view(None);
        w.ui.drop_route("us");
        assert_eq!(Some(&"us".to_string()), w.setup().apps.get("firefox"), "only a profile not in use drops routes");
    }

    /// The entry of a route another profile uses is shared like the route: changed for a profile, it is copied first.
    #[test]
    fn a_shared_entry_is_copied_first() {
        let mut s = base();
        s.routes[0].via = Some("us".into());
        s.apps = IndexMap::new();
        let s = s
            .save_as("Home")
            .editing(None, |p| Profile { added: vec![], ..p })
            .add("Trip", true)
            .editing(Some("Trip"), |p| Profile { default_route: "us".into(), ..p });
        assert!(!profile(&s, "Home").own().contains("us"));
        assert!(shared(&s, Some("Trip"), "us") && !shared(&s, Some("Trip"), "nope"));
        let saved = Setup { profile: None, default_route: DIRECT.into(), added: vec![], ..s.clone() };
        assert!(shared(&saved, Some("Trip"), "us"), "only a saved profile goes through it");
        let w = world(s, &[("nord", "{}")]);
        w.ui.view(Some("Trip"));
        let own = w.ui.own_route("us");
        assert_ne!("us", own);
        let s = w.setup();
        assert_eq!(Some("us"), s.route(Some("nl")).unwrap().via.as_deref());
        assert_eq!(own, profile(&s, "Trip").default_route);
    }

    /// The answer about a limit is for the profile it was asked in: after a switch it changes nothing, and the switch
    /// closes the question.
    #[test]
    fn a_limit_answer_is_for_its_own_profile() {
        let mut s = base();
        s.opts.insert("nord".into(), IndexMap::from([(LIMIT_OPT.to_string(), "1".to_string())]));
        let mut s = s.save_as("Home");
        s.profiles.push(Profile::new("Solo", "nl"));
        let w = world(s, &[("nord", "{}")]);
        w.ui.assign("firefox", Some("us"));
        let ask = w.ui.limit_ask.borrow().clone().expect("asked");
        w.ui.use_profile("Solo", None);
        assert!(w.ui.limit_ask.borrow().is_none());
        (ask.apply)();
        let s = w.setup();
        assert_eq!(Some("Solo".into()), s.profile);
        assert!(s.apps.is_empty() && s.profiles.iter().all(|p| p.apps.is_empty()));
    }

    /// Only an app missing twice is gone, and only one that had its route when the list was read.
    #[test]
    fn an_app_missing_from_one_read_keeps_its_route() {
        let dir = tempfile::tempdir().unwrap();
        let tool = dir.path().join("tool");
        std::fs::write(&tool, "").unwrap();
        let tool = tool.to_string_lossy().into_owned();
        let mut s = base();
        s.apps = apps(&[("back", "us"), ("gone", "us"), ("here", "us"), (&tool, "us")]);
        s.profiles = vec![Profile::with_apps("Trip", "nl", &[("gone too", "us")])];
        let read = || HashSet::from(["back".to_string()]);
        let gone = gone_apps(&s, |k| k != "here", read);
        assert_eq!(HashSet::from(["gone".to_string(), "gone too".to_string()]), gone);
        assert!(gone_apps(&s, |_| false, || panic!("nothing is missing")).is_empty());
    }

    /// A list read with a hole in it takes no app's route, in use or in a profile; two reads without the app do.
    #[test]
    fn a_hole_in_the_list_costs_no_route() {
        let app = |key: &str| DesktopApp {
            key: key.into(),
            label: key.into(),
            system: false,
            icon: None,
            matchers: crate::apps::Matchers { names: vec![key.into()], ..Default::default() },
            group: vec![],
            argc: 1,
            kind: "App",
        };
        let mut s = base();
        s.apps = apps(&[("firefox", "us")]);
        s.profiles = vec![Profile::with_apps("Trip", "nl", &[("firefox", "us")])];
        let w = world(s, &[]);
        let load = |second: &'static [&'static str]| {
            let first = std::sync::atomic::AtomicBool::new(true);
            w.ui.apps.send_replace(vec![]);
            w.ui.load_apps(move || {
                let keys = if first.swap(false, std::sync::atomic::Ordering::SeqCst) { &["gimp"][..] } else { second };
                keys.iter().map(|k| app(k)).collect()
            });
            until("the apps are read", || !w.ui.apps.borrow().is_empty());
            drop(held(&w.ui.apps_asked)); // the change is made by then
            let s = w.setup();
            (s.apps, s.profiles[0].apps.clone())
        };
        let kept = apps(&[("firefox", "us")]);
        assert_eq!((kept.clone(), kept), load(&["gimp", "firefox"]));
        assert_eq!((apps(&[]), apps(&[])), load(&["gimp"]));
    }

    /// The tray's switch says when it waits on the window: an empty profile, shown to be given a default route, or a
    /// provider's limit to answer. One that completes doesn't.
    #[test]
    fn a_tray_switch_says_when_it_waits_on_the_window() {
        let mut s = base();
        s.apps = apps(&[("firefox", "us")]);
        let mut s = s.save_as("Home");
        s.profiles.extend([Profile::new("Travel", ""), Profile::new("Solo", "nl")]);
        s.opts.insert("nord".into(), IndexMap::from([(LIMIT_OPT.to_string(), "1".to_string())]));
        let w = world(s, &[("nord", "{}")]);
        let in_use = || w.setup().profile;
        assert!(w.ui.use_profile_outside("Travel"));
        assert_eq!(Some("Travel"), w.ui.viewing.borrow().as_deref());
        w.ui.view(None);
        w.ui.use_profile("Solo", None); // NordVPN: the Netherlands only, within 1
        assert_eq!(Some("Solo".into()), in_use());
        assert!(w.ui.use_profile_outside("Home")); // and the United States: over 1
        assert_eq!(Some("Solo".into()), in_use());
        let ask = w.ui.limit_ask.borrow().clone().expect("asked");
        (ask.apply)();
        assert_eq!((Some("Home".into()), None), (in_use(), w.ui.viewing.borrow().clone()));
        w.ui.use_profile("Solo", None);
        w.ui.store.update(|s| {
            let mut s = s.clone();
            s.opts["nord"].insert(LIMIT_OPT.into(), "10".into());
            s
        });
        assert!(!w.ui.use_profile_outside("Home"));
        assert!(w.ui.limit_ask.borrow().is_none());
        assert_eq!(Some("Home".into()), in_use());
    }

    /// A route's domains and networks: saved as typed when they can be, the profile in use then lists the route (so
    /// they keep applying once no app uses it) and it connects; what can't be saved changes nothing.
    #[test]
    fn a_route_carries_domains_and_networks() {
        let w = world(base(), &[("nord", "{}")]);
        w.ui.set_destinations("us", "Corp.example.com, 10.20.3.4/16", false);
        let s = w.setup();
        assert_eq!(
            vec!["corp.example.com".to_string(), "10.20.0.0/16".into()],
            s.route(Some("us")).unwrap().destinations
        );
        assert!(s.added.contains(&"us".to_string()) && s.active_routes().iter().any(|r| r.id == "us"));
        w.ui.set_destinations("us", "corp.example.com 10.20.0.0/16", true);
        assert!(w.setup().route(Some("us")).unwrap().vpn_dns, "the same list, now on the VPN's own DNS");
        w.ui.set_destinations("us", "corp.example.com 0.0.0.0/0", false);
        assert_eq!(2, w.setup().route(Some("us")).unwrap().destinations.len(), "refused whole");
        w.ui.set_destinations("gone", "corp.example.com", false);
        assert!(w.setup().route(Some("gone")).is_none());
        w.ui.set_destinations("us", "", false);
        assert!(w.setup().route(Some("us")).unwrap().destinations.is_empty());
    }

    /// In a profile not in use, a shared route's domains and networks go on that profile's own copy of it: nothing
    /// live moves, and the profile in use lists nothing new.
    #[test]
    fn a_draft_sets_destinations_on_its_own_copy() {
        let mut s = base();
        s.apps = apps(&[("firefox", "us")]);
        let w = world(s.save_as("Home").add("Travel", false), &[("nord", "{}")]);
        w.ui.view(Some("Travel"));
        let before = w.setup();
        w.ui.set_destinations("us", "", false);
        assert_eq!(before, w.setup(), "saved unchanged: no copy");
        w.ui.set_destinations("us", "corp.example.com", false);
        let s = w.setup();
        assert!(s.route(Some("us")).unwrap().destinations.is_empty(), "the live route keeps none");
        assert!(s.active_routes().iter().all(|r| r.destinations.is_empty()), "nothing live moves");
        assert!(s.added.is_empty() && profile(&s, "Home").added.is_empty());
        let travel = profile(&s, "Travel");
        let copy = travel.apps.get("firefox").unwrap();
        assert_ne!("us", copy);
        assert_eq!(vec!["corp.example.com".to_string()], s.route(Some(copy)).unwrap().destinations);
        assert!(travel.added.contains(copy), "the copy stays listed in Travel");
        // Clearing them in the draft leaves the live route alone too.
        w.ui.set_destinations(copy, "", false);
        assert!(w.setup().route(Some(copy)).unwrap().destinations.is_empty());
    }

    /// Tailscale has one exit node at a time: an exit route is retargeted rather than another added. While a profile
    /// not in use is shown, the live setup's node can't change before Use, so another one is refused.
    #[test]
    fn tailscale_exits_one_at_a_time() {
        let w = world(base(), &[("nord", "{}")]);
        assert!(!w.ui.add_ts_exit("", "100.64.0.9", Some("nas")), "none to retarget: a new route");
        let s = w.setup();
        let r = s.routes.last().unwrap();
        assert_eq!(
            (Some("100.64.0.9"), "nas".to_string(), true),
            (r.ts_exit.as_deref(), r.name(), s.added.contains(&r.id))
        );

        let ts = Route {
            ts_exit: Some("100.64.0.1".into()),
            ts_name: Some("pi".into()),
            hue: 2,
            ..Route::new("ts", Location::default())
        };
        let mut s = base();
        s.routes.push(ts);
        s.apps = apps(&[("firefox", "ts")]);
        let w = world(s.save_as("Home").add("Travel", false), &[("nord", "{}")]);
        assert!(w.ui.ts_lock("100.64.0.2").is_none(), "the setup in use is never locked");
        assert!(w.ui.add_ts_exit("app:code", "100.64.0.2", Some("nas")));
        let s = w.setup();
        let r = s.route(Some("ts")).unwrap();
        assert_eq!(
            (3, Some("100.64.0.2"), Some("nas"), Some(&"ts".to_string())),
            (s.routes.len(), r.ts_exit.as_deref(), r.ts_name.as_deref(), s.apps.get("code"))
        );
        w.ui.view(Some("Travel"));
        assert_eq!("ts", w.ui.ts_lock("100.64.0.3").expect("locked").id);
        let before = w.setup();
        assert!(!w.ui.add_ts_exit("", "100.64.0.3", None));
        assert_eq!(before, w.setup());
        // The live node itself is free: the profile reuses the route through it, and the live setup doesn't change.
        assert!(w.ui.ts_lock("100.64.0.2").is_none());
        assert!(w.ui.add_ts_exit("app:mpv", "100.64.0.2", None));
        let s = w.setup();
        assert_eq!((Some(&"ts".to_string()), None), (profile(&s, "Travel").apps.get("mpv"), s.apps.get("mpv")));
    }

    fn on_netbird(url: &str) -> Home {
        Home { netbird: true, nb_management_url: Some(url.into()), nb_private_key: Some("k".into()), ..Home::default() }
    }

    fn nb_route(id: &str, node: &str) -> Route {
        Route { nb_exit: Some(node.into()), nb_name: Some(node.into()), hue: 2, ..Route::new(id, Location::default()) }
    }

    /// NetBird uses one exit node per profile: its routes move together, and another profile keeps its own.
    #[test]
    fn netbird_exits_one_per_profile() {
        let mut s = base();
        s.home = on_netbird("https://nb.example.org");
        let w = world(s.clone(), &[("nord", "{}")]);
        let id = w.ui.add_nb_exit("", "home", "nas").unwrap();
        let r = w.setup().route(Some(&id)).unwrap().clone();
        assert_eq!((Some("home"), "nas".to_string()), (r.nb_exit.as_deref(), r.name()));

        s.routes.push(nb_route("nbx", "home"));
        s.apps = apps(&[("firefox", "nbx")]);
        let w = world(s.save_as("Home").add("Travel", false), &[("nord", "{}")]);
        // Travel uses the route too: the setup in use gets its own.
        let id = w.ui.add_nb_exit("app:code", "office", "office").unwrap();
        let s = w.setup();
        assert_ne!("nbx", id);
        assert_eq!([Some(&id), Some(&id)], [s.apps.get("code"), s.apps.get("firefox")]);
        assert_eq!(Some("home"), s.route(Some("nbx")).unwrap().nb_exit.as_deref());
        assert_eq!(Some(&"nbx".to_string()), profile(&s, "Travel").apps.get("firefox"));

        w.ui.view(Some("Travel"));
        assert!(w.ui.nb_refused("", "third").unwrap().contains("one exit node at a time"));
        let before = w.setup();
        assert_eq!((None, before.clone()), (w.ui.add_nb_exit("", "third", "third"), w.setup()));
        // The live node is free, and the live setup stays as it is.
        let id = w.ui.add_nb_exit("app:mpv", "office", "office").unwrap();
        let s = w.setup();
        assert_eq!((Some(&id), None), (profile(&s, "Travel").apps.get("mpv"), s.apps.get("mpv")));
        assert_eq!(before.apps, s.apps);
    }

    /// A route with a Via doesn't become a NetBird exit until that is cleared.
    #[test]
    fn a_route_with_a_via_is_no_netbird_exit() {
        let mut s = base();
        s.home = on_netbird("https://nb.example.org");
        s.routes[1].via = Some(s.routes[0].id.clone());
        let id = s.routes[1].id.clone();
        let w = world(s, &[("nord", "{}")]);
        assert!(w.ui.nb_refused(&id, "home").unwrap().contains("NetBird"));
        assert_eq!(None, w.ui.add_nb_exit(&id, "home", "nas"));
    }

    /// Another server takes the old one's exit routes and key with it, and is refused while one of them is a default.
    #[test]
    fn changing_the_netbird_server_drops_its_exit_routes() {
        let own = || Some("https://nb.example.org".to_string());
        let mut s = base();
        s.home = Home { nb_new: true, nb_setup_key: Some("K".into()), ..on_netbird(nb_sign_in::CLOUD) };
        s.routes.push(nb_route("nbx", "home"));
        s.apps = apps(&[("firefox", "nbx")]);
        let w = world(Setup { default_route: "nbx".into(), ..s.clone() }, &[("nord", "{}")]);
        assert!(w.ui.set_netbird_server(own()).is_err());
        assert!(w.setup().home.nb_setup_key.is_some() && w.setup().route(Some("nbx")).is_some());
        let w = world(s.clone(), &[("nord", "{}")]);
        // The same server, written in full or not at all.
        for same in [None, Some("https://api.netbird.io/".to_string())] {
            assert!(w.ui.set_netbird_server(same).is_ok() && w.setup().route(Some("nbx")).is_some());
        }
        assert!(w.ui.set_netbird_server(own()).is_ok());
        let now = w.setup();
        let home = now.home.clone();
        assert_eq!((own(), None, None), (home.nb_management_url, home.nb_setup_key, home.nb_private_key));
        assert!(now.route(Some("nbx")).is_none() && now.apps.is_empty());
        // Signed in: only signing out changes it.
        s.home.nb_new = false;
        let w = world(s.clone(), &[("nord", "{}")]);
        assert!(w.ui.set_netbird_server(own()).is_ok());
        assert_eq!(s.home, w.setup().home);
    }

    /// A setup key goes to a server on HTTPS only. The first one makes this computer's own key and turns NetBird on; the
    /// next keeps both as they are.
    #[test]
    fn a_setup_key_is_saved_until_it_is_used() {
        let w = world(
            Setup {
                home: Home { nb_management_url: Some("http://nb.example.org".into()), ..Home::default() },
                ..base()
            },
            &[],
        );
        assert!(w.ui.set_netbird("K").is_err());
        assert_eq!(None, w.setup().home.nb_setup_key);
        let w = world(base(), &[]);
        assert!(w.ui.set_netbird("K").is_ok());
        let first = w.setup().home;
        assert!(first.netbird && first.nb_new && first.nb_private_key.is_some());
        assert_eq!(
            (Some("K"), Some(nb_sign_in::CLOUD)),
            (first.nb_setup_key.as_deref(), first.nb_management_url.as_deref())
        );
        w.ui.store().edit(|s| settings::set_netbird_reach(s, false));
        assert!(w.ui.set_netbird("L").is_ok());
        let next = w.setup().home;
        assert_eq!(
            (false, first.nb_private_key, Some("L")),
            (next.netbird, next.nb_private_key, next.nb_setup_key.as_deref())
        );
    }

    /// Out of one server and in to another with the page left open: the old one's domain is no longer offered.
    #[test]
    fn another_netbird_server_brings_no_domain_of_the_old_one() {
        let w = world(Setup { home: on_netbird("https://a.example"), ..base() }, &[("nord", "{}")]);
        let said = r#"{"state":"running","fqdn":"laptop.corp.example.com"}"#;
        let mut saved = Saved::default();
        let mut offered = || {
            let (h, v) = (w.setup().home, w.ui.vpn().borrow().clone());
            saved.read(w.ui.store(), &h, v.nb.is_some());
            v.nb.as_ref().or(saved.status.as_ref()).and_then(NbStatus::domain).map(String::from)
        };
        // Running, its map is saved a moment later; disconnected, it is read.
        w.live.state.send_modify(|v| v.nb = Some(NbStatus::parse(said)));
        assert_eq!(Some("corp.example.com"), offered().as_deref());
        assert!(w.ui.store().save_nb_map(&w.setup().home.nb_account().unwrap(), said));
        w.live.state.send_modify(|v| v.nb = None);
        assert_eq!(Some("corp.example.com"), offered().as_deref());
        w.live.state.send_modify(|v| v.nb = Some(NbStatus::parse(said)));
        w.rt.block_on(w.ui.sign_out_netbird().unwrap()).unwrap();
        assert!(w.ui.set_netbird_server(Some("https://b.example".into())).is_ok());
        assert!(w.ui.set_netbird("K").is_ok());
        assert!(w.setup().home.netbird_ready());
        assert_eq!(None, offered());
        // With the page kept from before, and the old map still there.
        let other = on_netbird("https://a.example");
        assert!(w.ui.store().save_nb_map(&other.nb_account().unwrap(), said));
        saved = Saved::default();
        saved.read(w.ui.store(), &other, false);
        assert!(saved.status.is_some());
        saved.read(w.ui.store(), &w.setup().home, false);
        assert_eq!(None, saved.status);
    }

    /// Signing out of everything gives up a browser sign-in that waits, or its server's yes would sign this computer in
    /// again, and removes this computer from NetBird.
    #[test]
    fn signing_out_of_everything_leaves_netbird() {
        let _turn = signing_out();
        let url = "https://waits.everything.example";
        let w = world(Setup { home: on_netbird(url), ..base() }, &[("nord", "{}")]);
        w.ui.sign_in_netbird(true);
        assert!(w.ui.nb_sign_in.state.borrow().is_some());
        w.rt.block_on(w.ui.sign_out_all()).unwrap();
        let waits = w.ui.nb_sign_in.state.borrow().is_some();
        let left = held(&ctl::NB_LEFT).iter().any(|a| a.management_url == url);
        assert_eq!((false, true, false), (waits, left, w.setup().home.netbird_ready()));
    }

    /// Signing out forgets this computer's key, drops the exit routes and removes the computer from its server; it says so
    /// when the server couldn't be reached. Refused, changing nothing, while an exit route is a default.
    #[test]
    fn signing_out_of_netbird() {
        let out = |url: &str, default: bool| {
            let mut s = base();
            s.home = on_netbird(url);
            s.routes.push(nb_route("nbx", "home"));
            s.apps = apps(&[("firefox", "nbx")]);
            if default {
                s.default_route = "nbx".into();
            }
            let w = world(s, &[("nord", "{}")]);
            let left = w.ui.sign_out_netbird().map(|work| w.ui.rt().block_on(work).unwrap());
            (left, w.setup())
        };
        let (left, s) = out("https://out.example", false);
        assert!(left.is_ok_and(|l| l.is_empty()));
        assert!(!s.home.netbird && !s.home.netbird_ready() && s.route(Some("nbx")).is_none() && s.apps.is_empty());
        assert!(held(&ctl::NB_LEFT).iter().any(|a| a.management_url == "https://out.example" && a.private_key == "k"));
        assert!(out("https://gone.example", false).0.is_ok_and(|l| l == NB_LEFT));
        let (refused, s) = out("https://kept.example", true);
        assert!(refused.is_err() && s.home.netbird_ready() && s.route(Some("nbx")).is_some());
        assert!(!held(&ctl::NB_LEFT).iter().any(|a| a.management_url == "https://kept.example"));
    }

    /// An exit left with a Via, which can't run, is never the one another choice reuses or locks out; a route with a Via
    /// doesn't become an exit until that is cleared. A Via that can't work changes nothing.
    #[test]
    fn an_exit_with_a_via_is_not_reused() {
        let mut s = base();
        let stuck = Route {
            ts_exit: Some("100.64.0.1".into()),
            via: Some("nl".into()),
            hue: 2,
            ..Route::new("ts", Location::default())
        };
        s.routes.push(stuck.clone());
        s.apps = apps(&[("firefox", "ts")]);
        let w = world(s.save_as("Home").add("Travel", false), &[("nord", "{}")]);
        assert!(!w.ui.add_ts_exit("app:code", "100.64.0.1", None), "a new route");
        let s = w.setup();
        let new = s.apps["code"].clone();
        assert_eq!((Some(&stuck), 4), (s.route(Some("ts")), s.routes.len()));
        assert_eq!(Some("100.64.0.1"), s.route(Some(&new)).unwrap().ts_exit.as_deref());
        assert!(w.ui.add_ts_exit("", "100.64.0.2", None));
        let s = w.setup();
        assert_eq!((Some(&stuck), 4), (s.route(Some("ts")), s.routes.len()));
        assert_eq!(Some("100.64.0.2"), s.route(Some(&new)).unwrap().ts_exit.as_deref());

        w.ui.set_via("us", Some("nl"), false).unwrap();
        let before = w.setup();
        for id in ["us", "ts"] {
            assert_eq!(Some(EXIT_VIA), w.ui.ts_refused(id, "100.64.0.2").as_deref());
            assert!(!w.ui.add_ts_exit(id, "100.64.0.2", None));
        }
        assert!(w.ui.set_via("nl", Some(&new), false).unwrap_err().contains("can't go through a Tailscale exit node"));
        assert!(w.ui.set_via("nl", Some("us"), false).is_err(), "the one it would go through goes through it");
        assert_eq!(before, w.setup());
    }

    /// An engine start's exits are asked at most four times, also when Routes opens again: a fifth ask doesn't go out.
    /// A new engine start may be asked again; a restart or a stop drops every answer.
    #[test]
    fn exit_checks_ask_four_times_per_engine() {
        let w = world(base(), &[("nord", "{}")]);
        assert!(w.rt.block_on(w.ui.check_exits()), "nothing runs: nothing to ask");
        *w.live.running.write().unwrap() = Some(base());
        *w.live.tags.write().unwrap() =
            IndexMap::from([("nl".to_string(), "nl-tag".to_string()), ("us".to_string(), "us-tag".to_string())]);
        w.live.state.send_replace(VpnState { phase: Phase::On, engine: 1, ..VpnState::default() });
        // There is no way into these tunnels here: they never answer.
        for _ in 0..4 {
            assert!(w.ui.exit_tries_left());
            assert!(!w.rt.block_on(w.ui.check_exits()));
        }
        let asked = w.ui.exits.borrow().clone();
        assert_eq!(vec!["nl"], asked.keys().map(String::as_str).collect::<Vec<_>>(), "only routes that carry traffic");
        assert_eq!((None, 1), (asked["nl"].ip.clone(), asked["nl"].engine));
        assert!(!w.ui.exit_tries_left());
        assert!(!w.rt.block_on(w.ui.check_exits()));
        assert_eq!(asked, *w.ui.exits.borrow(), "the fifth didn't go out");
        w.live.state.send_replace(VpnState { phase: Phase::On, engine: 2, ..VpnState::default() });
        until("the last engine's answers dropped", || w.ui.exits.borrow().is_empty());
        assert!(w.ui.exit_tries_left());
        assert!(!w.rt.block_on(w.ui.check_exits()));
        assert_eq!(2, w.ui.exits.borrow()["nl"].engine);
        w.live.state.send_replace(VpnState::default());
        until("stopped", || w.ui.exits.borrow().is_empty());
    }

    /// A provider's route whose tunnel stops answering loses its address, the one it had and one just read. It isn't
    /// asked meanwhile, which uses up no attempt; once it answers it is asked again, though the engine had its four.
    #[test]
    fn a_silent_routes_exit_waits_until_it_answers() {
        let w = world(base(), &[("nord", "{}")]);
        *w.live.running.write().unwrap() = Some(base());
        *w.live.tags.write().unwrap() = IndexMap::from([("nl".to_string(), "nl-tag".to_string())]);
        let on = VpnState { phase: Phase::On, engine: 1, ..VpnState::default() };
        w.live.state.send_replace(on.clone());
        while w.ui.exit_tries_left() {
            assert!(!w.rt.block_on(w.ui.check_exits()));
        }
        let read = ExitReport { ip: Some("192.0.2.20".into()), at: 1, engine: 1, server: None };
        let read = IndexMap::from([("nl".to_string(), read)]);
        w.ui.land_exits(&on, read.clone());
        assert_eq!(read, *w.ui.exits.borrow());
        w.live.state.send_modify(|v| v.not_answering = ["nl".to_string()].into());
        until("its address dropped", || w.ui.exits.borrow().is_empty());
        w.ui.land_exits(&w.live.state(), read);
        assert!(w.ui.exits.borrow().is_empty(), "one read just before");
        for _ in 0..5 {
            assert!(w.rt.block_on(w.ui.check_exits()), "nothing to ask");
        }
        assert_eq!(0, w.ui.tried(&w.live.state()).rounds);
        w.live.state.send_replace(on);
        assert!(w.ui.exit_tries_left());
        assert!(!w.rt.block_on(w.ui.check_exits()));
        assert_eq!(1, w.ui.exits.borrow().len(), "asked again");
    }

    /// A route still without its address after the four rounds gets one more when its checks recover, on the same engine
    /// only. One with its address needs none.
    #[test]
    fn only_a_recovered_route_still_missing_its_address_gets_another_exit_check() {
        let w = world(base(), &[("nord", "{}")]);
        *w.live.running.write().unwrap() = Some(base());
        *w.live.tags.write().unwrap() = IndexMap::from([("nl".to_string(), "nl-tag".to_string())]);
        let nl = || IndexSet::from(["nl".to_string()]);
        let ok = VpnState { phase: Phase::On, engine: 1, passed: nl(), ..VpnState::default() };
        let failed = VpnState { passed: IndexSet::new(), failed: nl(), ..ok.clone() };
        // As it lands and as the window reads it, whichever comes first.
        let now = |v: &VpnState| {
            w.live.state.send_replace(v.clone());
            w.ui.exit_recoveries(v)
        };
        now(&ok);
        while w.ui.exit_tries_left() {
            assert!(!w.rt.block_on(w.ui.check_exits()));
        }
        assert_eq!([0, 0, 1, 1], [&ok, &failed, &ok, &ok].map(now));
        assert!(w.ui.exit_tries_left());
        assert!(!w.rt.block_on(w.ui.check_exits()));
        assert!(!w.ui.exit_tries_left(), "one more, no others");
        assert_eq!(1, now(&failed));
        w.ui.land_exits(&failed, [("nl".to_string(), read_from("192.0.2.20", None))].into());
        assert_eq!(1, now(&ok), "it has its address");
        now(&failed);
        now(&VpnState { engine: 2, ..ok.clone() });
        let rounds = w.ui.tried(&w.live.state()).rounds;
        assert_eq!((0, 1), (rounds, w.ui.exit_recoveries(&w.live.state())), "another engine");
    }

    /// A Tailscale exit device that goes offline takes its address with it, and is asked afresh when it returns.
    #[test]
    fn an_offline_exit_device_loses_its_address() {
        let mut s = base();
        let ts = Route { ts_exit: Some("100.64.0.2".into()), ..Route::new("ts", Location::default()) };
        s.routes.push(ts);
        s.apps.insert("mail".into(), "ts".into());
        let w = world(s.clone(), &[]);
        *w.live.running.write().unwrap() = Some(s);
        let exit = Server { host: "100.64.0.2".into(), ..Server::default() };
        let of = |online: bool| VpnState {
            phase: Phase::On,
            engine: 1,
            ts_state: Some("Running".into()),
            servers: IndexMap::from([("ts".to_string(), exit.clone())]),
            ts_exit_nodes: vec![crate::vpn::TsNode { online, ip: "100.64.0.2".into(), ..Default::default() }],
            ..VpnState::default()
        };
        let read = IndexMap::from([("ts".to_string(), read_from("192.0.2.20", Some(exit.clone())))]);
        w.live.state.send_replace(of(true));
        w.ui.land_exits(&of(true), read.clone());
        assert_eq!(read, *w.ui.exits.borrow());
        w.live.state.send_replace(of(false));
        until("its address dropped", || w.ui.exits.borrow().is_empty());
        w.live.state.send_replace(of(true));
        assert!(w.ui.exit_tries_left() && w.ui.exits.borrow().is_empty());
    }

    fn read_from(ip: &str, server: Option<Server>) -> ExitReport {
        ExitReport { ip: Some(ip.into()), at: 1, engine: 1, server }
    }
}
