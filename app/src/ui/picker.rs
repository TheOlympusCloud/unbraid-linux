//! The location picker: providers, countries, cities and servers to route through.
//!
//! Two tabs: Providers (the provider and protocol fields, then their locations) and Own servers (Tailscale devices,
//! NetBird exit nodes and the servers saved in Settings). The country list starts collapsed; a country's cities and servers open beside it.

use super::{Fetch, nb_replacements, straight_exit};
use crate::model::{Country, Location, Route, Server, Setup, eq_ignore_case};
use crate::nb_status::{NbExitNode, NbStatus};
use crate::providers::nord::{DEDICATED_IP, OPEN_VPN_ONLY};
use crate::providers::nord_api::GroupPlaces;
use crate::providers::{self, Protocol, Provider, key_provider, proton, proton_directory};
use crate::ui::routes::{nb_exit_gone, nb_login_refused, via_entries, via_labels};
use crate::vpn::{TsNode, VpnState};
use crate::wg_conf::valid_wg_key;
use crate::{addr, http};
use indexmap::IndexMap;
use regex::Regex;
use std::collections::HashSet;
use std::sync::{Arc, LazyLock};

/// Nord's server types, as the picker offers them and a route's place names them; none = standard servers.
pub const NORD_GROUPS: [(Option<&str>, &str); 5] = [
    (None, "Standard"),
    (Some("legacy_p2p"), "P2P"),
    (Some("legacy_dedicated_ip"), "Dedicated IP"),
    (Some("legacy_double_vpn"), "Double VPN"),
    (Some("legacy_onion_over_vpn"), "Onion"),
];

/// Most servers a manual list shows; NordVPN's comes from its recommendations, best 20 only.
pub const SERVER_LIMIT: usize = 200;

static NODE_NAME: LazyLock<Regex> = LazyLock::new(|| Regex::new("^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$").unwrap());
static DOTTED: LazyLock<Regex> = LazyLock::new(|| Regex::new("^[0-9.]+$").unwrap());

/// A city saved before regions were stored: Mullvad, IVPN and PIA can't tell which city it was, so it must be picked
/// again. Also a pinned favourite saved without its server's address and key (before favourites kept them): star it
/// again.
pub fn stale(l: &Location) -> bool {
    l.provider != "nord" && l.city.is_some() && l.region.is_none()
        || l.pinned.as_ref().is_some_and(|p| p.host.is_empty())
}

/// A node name, or a Tailscale address: 100.64.0.0/10, so the second octet is 64 to 127.
pub fn valid_node(s: &str) -> bool {
    if !NODE_NAME.is_match(s) {
        return false;
    }
    if !DOTTED.is_match(s) {
        return true;
    }
    let o: Vec<i32> = s.split('.').filter_map(|n| n.parse().ok().filter(|n| (0..=255).contains(n))).collect();
    o.len() == 4 && s.matches('.').count() == 3 && o[0] == 100 && (64..=127).contains(&o[1])
}

/// Whether `s` can be a NetBird exit node's network ID, which may have spaces ("Exit Node (raspberrypi)").
pub fn valid_nb_exit(s: &str) -> bool {
    !s.trim().is_empty() && s.len() <= 253 && !s.contains(char::is_control)
}

/// Up to [`SERVER_LIMIT`] of `loc`'s servers for a manual pick (NordVPN's best 20), least loaded first and those with a
/// problem last, or why they couldn't be read; none without an account. It asks the provider: run it off the window's
/// thread.
pub fn servers(loc: &Location, account: Option<&str>) -> Result<Vec<Server>, String> {
    let (Some(p), Some(account)) = (providers::get(&loc.provider), account) else { return Ok(vec![]) };
    let limit = if p.id() == "nord" { 20 } else { SERVER_LIMIT };
    let list = p.servers(&Location { pinned: None, ..loc.clone() }, account, limit);
    list.map(sorted).map_err(|e| http::explain_list(&e, p.name()))
}

fn sorted(mut list: Vec<Server>) -> Vec<Server> {
    list.sort_by_key(|s| (s.note.problem, if s.load < 0 { i32::MAX } else { s.load }));
    list
}

/// What a click on `l` hands on: a Nord server found over OpenVPN may have no NordLynx key, so under NordLynx its
/// country is picked instead. A pin without an address wasn't looked up yet and stays: Nord's list finds it, or refuses
/// it for NordLynx.
pub fn picked(l: &Location) -> Location {
    let keyless = l.protocol.is_some() || l.group.as_deref().is_some_and(|g| OPEN_VPN_ONLY.contains(&g));
    let usable = |p: &Server| l.provider != "nord" || keyless || !p.public_key.is_empty() || p.ip.is_empty();
    Location { pinned: l.pinned.clone().filter(usable), ..l.clone() }
}

/// `l`, picked, as its list has it now: Proton's own list may have changed under the picker. None when it no longer has it
/// as it was shown.
pub fn still_listed(l: &Location, accounts: &IndexMap<String, String>) -> Option<Location> {
    match proton::of(&l.provider).filter(|_| proton::on(l, proton::DIRECT)) {
        Some(p) => p.current_direct(l, &key_provider::account(accounts.get(p.id())?).ok()?),
        None => Some(l.clone()),
    }
}

/// The server type (NordVPN's) and protocol the picker opens on for `l`. It may name the standard servers and NordLynx
/// as Nord's API does, which these lists say as none.
pub fn opening(l: Option<&Location>) -> (Option<String>, Option<String>) {
    let other = |v: Option<&String>, default: &str| v.filter(|v| *v != default).cloned();
    (
        other(l.and_then(|l| l.group.as_ref()), "legacy_standard"),
        other(l.and_then(|l| l.protocol.as_ref()), "wireguard_udp"),
    )
}

/// The label of Nord's server type `group`: one its list lacks is Other, kept until another is picked.
pub fn group_label(group: Option<&str>) -> &'static str {
    NORD_GROUPS.iter().find(|(k, _)| *k == group).map_or("Other", |(_, label)| label)
}

/// [`group_label`] for a provider's protocol.
fn protocol_label(all: &[Protocol], protocol: Option<&str>) -> &'static str {
    all.iter().find(|(k, _, _)| *k == protocol).map_or("Other", |(_, label, _)| label)
}

/// Whether the picker ticks `l` for the route's `current` place: whatever protocol is pending, the standard servers
/// however they are named.
fn ticked(current: Option<&Location>, l: &Location) -> bool {
    let place = |l: &Location| Location { protocol: None, group: opening(Some(l)).0, ..l.ident() };
    current.is_some_and(|c| !stale(l) && place(c) == place(l))
}

/// Whether the favourite `saved` is offered under Nord's server type `group` (none: standard), which has `places`; none
/// while they aren't known. One saved without its type is of the one that lists its server.
fn matches_nord_group(saved: &Location, group: Option<&str>, places: Option<&GroupPlaces>) -> bool {
    if saved.provider != "nord" {
        return true;
    }
    let Some(group) = group else { return saved.pinned.is_none() || opening(Some(saved)).0.is_none() };
    let Some(places) = places else { return false };
    if let Some(pin) = &saved.pinned {
        return saved.group.as_deref().is_none_or(|g| g == group) && places.hosts.contains(&pin.host);
    }
    let Some(code) = &saved.country_code else { return true };
    places.cities.get(code).is_some_and(|cities| saved.city.as_ref().is_none_or(|c| cities.contains(c)))
}

/// The favourite P2P servers `protocol` can reach from what was saved, offered while Nord's P2P list can't be read. An
/// older favourite doesn't say it is one: a saved P2P route to the same server does.
fn saved_p2p_pins<'a>(s: &'a Setup, protocol: Option<&str>) -> Vec<&'a Location> {
    const P2P: Option<&str> = Some("legacy_p2p");
    let p2p = s.routes.iter().filter(|r| !r.imported() && r.loc.provider == "nord" && r.loc.group.as_deref() == P2P);
    let hosts: HashSet<&str> = p2p.filter_map(|r| Some(r.loc.pinned.as_ref()?.host.as_str())).collect();
    let keyless = protocol.is_some_and(|p| p.starts_with("openvpn"));
    let usable = |f: &&Location| {
        let Some(pin) = f.pinned.as_ref().filter(|_| f.provider == "nord" && !stale(f)) else { return false };
        (f.group.as_deref() == P2P || f.group.is_none() && hosts.contains(pin.host.as_str()))
            && addr::server(&pin.ip)
            && (keyless || valid_wg_key(&pin.public_key))
    };
    s.favorites.iter().filter(usable).collect()
}

/// The provider blocking a picked location takes along: the `pending` choice when it differs from what the route has
/// `now`, else none (nothing to change). Closing the picker drops it.
fn blocking_to_apply(pending: Option<bool>, now: bool) -> Option<bool> {
    pending.filter(|p| *p != now)
}

/// The blocking to set with `loc` on `route`: it belongs to the route's provider, so only when the route stays with it.
pub fn blocking_for(route: &Route, loc: &Location, pending: Option<bool>, now: bool) -> Option<bool> {
    blocking_to_apply(pending, now).filter(|_| !route.imported() && route.loc.provider == loc.provider)
}

/// What [`Choice::key`] of a route in the Via menu starts with when it is for one tunnel through it.
const ONE_TUNNEL: &str = "one:";

/// The Via field of route `r`: what it says, and its menu, straight to the server first; with `hops`, its provider's own
/// multi-hop too. "" and no menu when the route can't go through another one: only WireGuard can. One that goes through
/// another all the same (its protocol changed, say) keeps the field, so that can be undone.
fn via(s: &Setup, r: &Route, hops: bool) -> (String, Vec<Choice>) {
    let openvpn = r.loc.protocol.as_deref().is_some_and(|p| p.starts_with("openvpn"));
    if r.via.is_none() && r.wg.is_none() && (r.imported() || openvpn) {
        return (String::new(), vec![]);
    }
    let entries = via_entries(s, r);
    let labels = via_labels(s, &entries);
    let choice =
        |key: String, label: String, sub: &str, on: bool| Choice { key, label, sub: sub.into(), on, enabled: true };
    let straight = "Straight to the server".to_string();
    let mut all = vec![choice(String::new(), straight.clone(), "", r.via.is_none())];
    for e in entries {
        let (label, on) = (&labels[&e.id], r.via.as_ref() == Some(&e.id));
        all.push(choice(e.id.clone(), label.clone(), "", on && !r.via_native));
        // The provider's own multi-hop: one tunnel, which its first server passes on.
        if hops && !r.imported() && !e.imported() && e.loc.provider == r.loc.provider {
            let sub = "Faster; your network can see the exit server";
            let key = format!("{ONE_TUNNEL}{}", e.id);
            all.push(choice(key, format!("{label}, one tunnel"), sub, on && r.via_native));
        }
    }
    let says = match r.via.as_deref().map(|v| s.route(Some(v))) {
        None => straight,
        Some(None) => "Entry route removed".into(),
        Some(Some(e)) => {
            let label = labels.get(&e.id).cloned().unwrap_or_else(|| via_labels(s, &[e])[&e.id].clone());
            if r.via_native { format!("{label}, one tunnel") } else { label }
        }
    };
    (says, all)
}

/// What a click on a row of the Via menu asks for: the route to go through first (none: straight to the server), and
/// whether in one tunnel.
pub fn via_picked(key: &str) -> (Option<&str>, bool) {
    match key.strip_prefix(ONE_TUNNEL) {
        Some(id) => (Some(id), true),
        None => (Some(key).filter(|k| !k.is_empty()), false),
    }
}

/// What the picker says while a provider lists no location: loading (`fetch` under way or not started), why the last
/// fetch failed, or (with a list that server type `group` `narrowed` to nothing) that no country offers it. True with a
/// Retry.
fn no_locations(narrowed: bool, fetch: Option<&Fetch>, group: &str) -> (String, bool) {
    match fetch {
        _ if narrowed => {
            (format!("No country offers {group} right now. Choose another server type in Route options."), false)
        }
        Some(Fetch::Failed(why)) => (why.clone(), true),
        _ => ("Loading locations…".into(), false),
    }
}

/// What the picker says in place of Proton's places on `list`: that it needs a sign-in to Proton or a config, or that
/// Proton's own list isn't here (`own`: its countries, once it is).
fn no_places(a: &key_provider::Account, list: Option<&str>, own: Option<&[Country]>) -> Option<PickRow> {
    let settings = |text: &str| PickRow {
        kind: PickKind::Settings,
        title: text.into(),
        action: "Open Settings".into(),
        ..PickRow::default()
    };
    match (list, &a.proton_session) {
        (None, _) if a.public_key.is_none() => Some(settings(
            "In Settings, turn on the third-party server list or sign in again with a WireGuard config from Proton.",
        )),
        (Some(proton::DIRECT), None) => Some(settings("Sign in to Proton in Settings to use its server list.")),
        (Some(proton::DIRECT), Some(session)) => match own {
            None if proton_directory::failed(&session.uid) => {
                Some(message("Proton's server list is unavailable. Trying again.", ""))
            }
            None => Some(message("Loading Proton's server list…", "")),
            Some([]) => Some(message("Proton lists no servers for this plan right now.", "")),
            Some(_) => None,
        },
        _ => None,
    }
}

/// The line under the list while choices wait for a location (`protocol` and `blocking`, none = unchanged); "" none do.
fn pending_note(protocol: Option<&str>, blocking: Option<(&str, bool)>) -> String {
    let blocking = blocking.map(|(name, on)| format!("{name} blocking {}", if on { "on" } else { "off" }));
    let parts: Vec<String> = protocol.map(str::to_string).into_iter().chain(blocking).collect();
    if parts.is_empty() {
        return String::new();
    }
    let them = if parts.len() == 1 { "it" } else { "them" };
    format!("{}: click a location to use {them}. Close keeps the route as it is.", parts.join(" and "))
}

/// Why a Tailscale exit can't be chosen while a profile not in use is edited: `r`, a live route, uses another one.
pub fn lock_note(s: &Setup, r: &Route) -> String {
    format!(
        "{} uses the Tailscale exit {}. Tailscale uses one exit node at a time: pick that one here, or this one once this profile is in use.",
        s.profile.as_deref().unwrap_or("The setup in use"),
        r.ts_name.as_deref().or(r.ts_exit.as_deref()).unwrap_or_default(),
    )
}

/// [`lock_note`] for a NetBird exit.
pub fn nb_lock_note(s: &Setup, r: &Route) -> String {
    format!(
        "{} uses the NetBird exit node {}. NetBird uses one exit node at a time: pick that one here, or this one once this profile is in use.",
        s.profile.as_deref().unwrap_or("The setup in use"),
        r.name(),
    )
}

/// What this computer's NetBird sign-in needs before `route` can go out through a node of it: a refused one also for a new
/// route or a node named by hand.
fn nb_exit_sign_in(s: &Setup, nb: Option<&NbStatus>, route: Option<&Route>) -> Option<&'static str> {
    match s.home.netbird_ready() {
        true if nb_login_refused(&s.home, nb) => {
            Some("NetBird's server refused this computer. Sign in again, or pick another exit for this route.")
        }
        false if route.is_some_and(|r| r.nb_exit.is_some()) => {
            Some("This computer isn't signed in to NetBird. Sign in, or pick another exit for this route.")
        }
        _ => None,
    }
}

/// `s` holds `q`, as Kotlin's `contains(q, ignoreCase = true)` finds it: character by character.
fn holds(s: &str, q: &str) -> bool {
    let (s, q): (Vec<char>, Vec<char>) = (s.chars().collect(), q.chars().collect());
    q.is_empty()
        || s.windows(q.len()).any(|w| {
            w.iter().zip(&q).all(|(a, b)| eq_ignore_case(a.encode_utf8(&mut [0; 4]), b.encode_utf8(&mut [0; 4])))
        })
}

/// What is open beside the list, or over it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Sheet {
    #[default]
    None,
    /// Route options.
    Options,
    /// A country's cities and servers, by the country's id.
    Country(i32),
}

/// What the picker keeps while it is open: the tab, the search, the provider and the route options chosen, and what
/// is open. A new one each time it opens ([`Picks::open`]).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Picks {
    /// The provider chosen in its field; none shows the route's, else the first signed in.
    pub chosen: Option<String>,
    pub query: String,
    /// Nord's server type, and the provider's protocol (with whose it is) and blocking on the route (none = unchanged):
    /// they wait for the next pick, and go with it.
    pub group: Option<String>,
    /// Which of Proton's lists shows, once one is chosen; and whether it changed under a pick, which has to be made again.
    pub list: Option<String>,
    pub list_changed: bool,
    pub protocol: Option<(String, Option<String>)>,
    pub blocking: Option<bool>,
    /// Own servers is open, not Providers.
    pub mine: bool,
    pub all_open: bool,
    pub sheet: Sheet,
    /// The open country's servers show.
    pub servers_open: bool,
    /// Why the exit node ([`lock_note`]) or the saved server ([`Setup::proxy_refused`]) clicked couldn't be chosen.
    pub ts_note: Option<String>,
}

impl Picks {
    /// The picker opening for `target`: on the route's server type. A route that already uses a Tailscale exit or a
    /// saved server opens on Own servers, as does a setup with servers of its own and no provider signed in.
    pub fn open(s: &Setup, target: &str, accounts: &IndexMap<String, String>) -> Picks {
        let route = s.route(Some(target));
        let current = route.filter(|r| !r.imported()).map(|r| &r.loc);
        let none = shown(None, current, &signed(accounts)).is_none();
        Picks {
            group: opening(current.filter(|l| l.provider == "nord")).0,
            mine: route.is_some_and(Route::imported)
                || none && (s.tailscale() || s.home.netbird_ready() || !s.servers.is_empty()),
            ..Picks::default()
        }
    }

    /// Another tab: each tab searches only itself, so the search starts over, and what was refused was on the other.
    pub fn tab(&mut self, mine: bool) {
        self.mine = mine;
        self.query.clear();
        self.ts_note = None;
    }

    /// Another provider, from its field: All countries closes.
    pub fn provider(&mut self, id: &str) {
        self.chosen = Some(id.into());
        self.all_open = false;
        self.list(None);
    }

    /// Another of Proton's lists, or with none the one it opens on.
    pub fn list(&mut self, list: Option<&str>) {
        self.list = list.map(String::from);
        self.list_changed = false;
        self.show(Sheet::None);
    }

    /// Another protocol of `provider`, from its field.
    pub fn protocol(&mut self, provider: &str, key: &str) {
        self.protocol = Some((provider.into(), Some(key.to_string()).filter(|k| !k.is_empty())));
    }

    /// Opens `sheet`, or closes what is open ([`Sheet::None`]); another country starts with its servers hidden.
    pub fn show(&mut self, sheet: Sheet) {
        let country = |s: Sheet| if let Sheet::Country(id) = s { Some(id) } else { None };
        if country(sheet) != country(self.sheet) {
            self.servers_open = false;
        }
        self.sheet = sheet;
    }

    /// Opens the country of a country row's place ([`PickerView::places`]).
    pub fn open_country(&mut self, l: &Location) {
        if let Some(id) = l.country_id {
            self.show(Sheet::Country(id));
        }
    }
}

/// The providers signed in, in the sign-in list's order.
fn signed(accounts: &IndexMap<String, String>) -> Vec<&'static dyn Provider> {
    providers::all().into_iter().filter(|p| accounts.contains_key(p.id())).collect()
}

/// The provider the picker shows: the one chosen, else the route's, else the first signed in; never one signed out.
fn shown(
    chosen: Option<&str>,
    current: Option<&Location>,
    signed: &[&'static dyn Provider],
) -> Option<&'static dyn Provider> {
    let find = |id: &str| signed.iter().copied().find(|p| p.id() == id);
    chosen.and_then(find).or_else(|| current.and_then(|c| find(&c.provider))).or_else(|| signed.first().copied())
}

/// What the picker reads: the store's setup and accounts, the catalogues, the tailnet, and what the window fetched for
/// it.
pub struct Inputs<'a> {
    pub setup: &'a Setup,
    /// What the picker was opened for: "" a new route, "default" the default route of the profile shown, a route's id
    /// (its location), or "app:<key>" (a new route for that app).
    pub target: &'a str,
    pub picks: &'a Picks,
    /// The accounts signed in, by provider id.
    pub accounts: &'a IndexMap<String, String>,
    /// Each provider's countries with their cities.
    pub catalogs: &'a IndexMap<String, Vec<Country>>,
    /// The saved catalogues have been read: an empty list is being fetched, or couldn't be.
    pub catalogs_read: bool,
    /// Each provider's fetch under way or failed ([`crate::ui::Ui::fetches`]).
    pub fetches: &'a IndexMap<String, Fetch>,
    /// The profile edited, when it isn't the one in use ([`crate::ui::Ui::draft`]).
    pub draft: Option<&'a str>,
    /// The connection: the tailnet's devices that offer an exit, and NetBird's exit nodes.
    pub vpn: &'a VpnState,
    /// What NetBird last said, for while it isn't running ([`crate::store::Store::nb_map`]).
    pub nb_saved: Option<&'a NbStatus>,
    /// Where [`PickerView::narrow`]'s server type has servers: none while loading, `Some(None)` when that couldn't be
    /// read.
    pub allowed: Option<&'a Option<GroupPlaces>>,
    /// The servers of [`PickerView::load`] ([`servers`]); none while loading.
    pub servers: Option<&'a Result<Vec<Server>, String>>,
}

/// What a row of the picker's lists is.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum PickKind {
    /// A place to pick: Fastest, Direct, a favourite, a country, a city or a server.
    #[default]
    Place,
    /// A section's name, with `action` at its end (the servers' Show or Hide).
    Label,
    /// The open country's name, atop its panel.
    Title,
    /// All countries: `code` is how many, `on` whether they show.
    All,
    /// A note in the page's gutters, in the text's ink when `on`.
    Note,
    /// A quiet line, with its button (`action`): Retry, Add a provider; No matches has none.
    Message,
    /// A Tailscale device offering an exit; `key` is its address. A NetBird one's (`netbird`) is its network ID.
    Device,
    /// A device typed in the search, which its network hasn't listed: `key` is what was typed.
    Typed,
    /// A server saved in Settings; `key` is its id.
    Server,
    /// Where servers are set up, with Open Settings; for signing in to NetBird, `netbird`.
    Settings,
    /// The list shown, of the two a Proton account can use: a click shows the other one, `key`.
    Source,
}

/// What a place row has at its start.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Lead {
    #[default]
    None,
    /// The country's code, in an outlined chip.
    Code,
    /// The bolt: any country, picked on connect.
    Fastest,
    Direct,
}

/// One row of the list or of the country's panel.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct PickRow {
    pub kind: PickKind,
    /// What a click acts on: a place's key ([`PickerView::places`]), a device's address, a saved server's id.
    pub key: String,
    pub title: String,
    pub sub: String,
    pub lead: Lead,
    /// The leading chip's code; All countries: how many.
    pub code: String,
    /// The place or exit in use: tinted, with a check. See [`PickKind`] for All countries and notes.
    pub on: bool,
    /// A device: online (offline ones are dim).
    pub online: bool,
    /// The favourite star, and whether it is starred.
    pub star: bool,
    pub starred: bool,
    /// A country's ⋯: its cities and servers, beside the list.
    pub more: bool,
    /// The button at the row's end.
    pub action: String,
    /// A device's or a saved server's place in its group, for the corners.
    pub i: i32,
    pub n: i32,
    /// A server: a smaller row.
    pub small: bool,
    /// Of NetBird, not Tailscale or Settings' own page.
    pub netbird: bool,
}

/// One choice of a field's menu, or a server type's chip. `key` "" is none (NordLynx, Standard).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Choice {
    pub key: String,
    pub label: String,
    pub sub: String,
    pub on: bool,
    pub enabled: bool,
}

/// The provider's own blocking for this route, in Route options.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Blocking {
    pub title: String,
    pub sub: String,
    pub on: bool,
    /// Off while unbraid's own filter replaces it.
    pub enabled: bool,
}

/// Everything the picker shows.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct PickerView {
    pub overline: String,
    pub title: String,
    pub sub: String,
    /// The route's colour: what is in use is tinted with it, the chosen tab too.
    pub hue: i32,
    pub mine: bool,
    /// The provider and protocol fields, on Providers with a provider signed in.
    pub fields: bool,
    /// The provider shown: its id ("" none) and name; the providers signed in, for its menu.
    pub provider_id: String,
    pub provider: String,
    pub providers: Vec<Choice>,
    /// The protocol, and its menu: NordVPN's alone has one, else the field is read-only.
    pub protocol: String,
    pub protocols: Vec<Choice>,
    /// The route this one goes through first, or that it goes straight to its server, and the menu; "" hides the field.
    pub via: String,
    pub vias: Vec<Choice>,
    /// The search, and what it searches.
    pub query: String,
    pub placeholder: String,
    pub rows: Vec<PickRow>,
    /// The protocol and blocking chosen here, which wait for a location; "" none do.
    pub pending: String,
    /// Route options' value at the bottom ("Standard", "Protection on", "App settings"); "" hides it.
    pub options: String,
    /// The country open beside the list ("" none) and its panel; what the panel says while none is.
    pub country: String,
    pub panel: Vec<PickRow>,
    pub hint: String,
    /// Route options' sheet: Nord's server types (none for other providers) and the provider's blocking.
    pub options_open: bool,
    pub groups: Vec<Choice>,
    pub blocking: Option<Blocking>,
    /// What each place row picks, by its key: the window hands [`picked`] of it on, or stars it as it is.
    pub places: IndexMap<String, Location>,
    /// The provider whose countries the window asks for again: none listed once the saved lists are read.
    pub refresh: Option<String>,
    /// The Nord server type, with the protocol, whose places narrow the list: the window fetches them as
    /// [`Inputs::allowed`].
    pub narrow: Option<(String, Option<String>)>,
    /// The place whose servers the window loads ([`servers`]) as [`Inputs::servers`].
    pub load: Option<Location>,
}

fn label(text: &str) -> PickRow {
    PickRow { kind: PickKind::Label, title: text.into(), ..PickRow::default() }
}

fn note(text: impl Into<String>, on: bool) -> PickRow {
    PickRow { kind: PickKind::Note, title: text.into(), on, ..PickRow::default() }
}

fn message(text: &str, action: &str) -> PickRow {
    PickRow { kind: PickKind::Message, title: text.into(), action: action.into(), ..PickRow::default() }
}

/// The picker's lists as `i` has them.
pub fn view(i: &Inputs) -> PickerView {
    let (s, p, target) = (i.setup, i.picks, i.target);
    let route = s.route(Some(target));
    let current = route.filter(|r| !r.imported()).map(|r| &r.loc);
    let signed = signed(i.accounts);
    let provider = shown(p.chosen.as_deref(), current, &signed);
    let id = provider.map_or("", |x| x.id());
    let nord = id == "nord";
    // Proton's places come from one of three sources, and are saved under it.
    let proton = proton::of(id).zip(i.accounts.get(id).and_then(|a| key_provider::account(a).ok()));
    let saved = current.filter(|c| c.provider == id).and_then(|c| c.group.as_deref());
    let list = proton.as_ref().and_then(|(x, a)| x.browsing(a, p.list.as_deref().or(saved)));
    let direct = list == Some(proton::DIRECT);
    let group = match &proton {
        Some((x, a)) => x.group(a, list),
        None => p.group.clone().filter(|_| nord),
    };
    // Double VPN and Onion only run over OpenVPN: UDP unless TCP was chosen.
    let openvpn_only = group.as_deref().is_some_and(|g| OPEN_VPN_ONLY.contains(&g));
    let protocols = provider.map_or(&[][..], |x| x.protocols());
    // The route's, until another is chosen for this provider.
    let opened = opening(current.filter(|c| c.provider == id && !protocols.is_empty())).1;
    let chosen = p.protocol.as_ref().filter(|(of, _)| of == id).map_or(&opened, |(_, key)| key).clone();
    let protocol = chosen
        .filter(|x| !openvpn_only || x.starts_with("openvpn"))
        .or_else(|| openvpn_only.then(|| "openvpn_udp".into()));
    // Specialty groups exist in a few countries only: list just those.
    let special = group.as_deref().filter(|_| nord);
    let narrow = special.map(|g| (g.to_string(), protocol.clone()));
    let places_of = i.allowed.filter(|_| narrow.is_some()).and_then(Option::as_ref);
    let failed = narrow.is_some() && matches!(i.allowed, Some(None));
    let own = match &proton {
        Some((x, a)) if direct => x.direct_countries(a),
        Some((x, a)) if list.is_none() => Some(Arc::new(x.configured_countries(a))),
        _ => None,
    };
    // Only gluetun's list is one of the saved ones.
    let cached = proton.is_none() || list == Some(proton::CATALOGUE);
    let catalog = match provider.and_then(|x| i.catalogs.get(x.id())).filter(|_| cached) {
        Some(all) => all.as_slice(),
        None => own.as_deref().map_or(&[][..], Vec::as_slice),
    };
    let narrowed = places_of.map(|a| a.countries(catalog)).unwrap_or_default();
    let countries: Vec<&Country> = if narrow.is_some() { &narrowed } else { catalog }.iter().collect();
    let has_load = direct || provider.is_some_and(|x| x.has_load());
    let query = p.query.trim();
    let hit = |t: &str| query.is_empty() || holds(t, query);
    let on = |l: &Location| ticked(current, l);
    let protocol_label = protocol_label(protocols, protocol.as_deref());
    // What carries the tunnel counts too where a server is reached through it.
    let disguised = id == "mullvad" && s.disguise(id).as_deref() == Some("shadowsocks");
    let at = |l: Location| Location { group: group.clone(), protocol: protocol.clone(), ..l };
    let mut seen = HashSet::new();
    // Surfshark lists only places that have a server, so a favourite one can be gone.
    let listed = |f: &Location| {
        let at = |c: &&Country| f.country_code.as_ref().is_none_or(|code| *code == c.code);
        let has = |c: &Country| f.region.is_none() || c.cities.iter().any(|t| t.key == f.region);
        f.provider != "surfshark" || f.pinned.is_some() || countries.iter().copied().filter(at).any(has)
    };
    let offered = if failed && special == Some("legacy_p2p") {
        saved_p2p_pins(s, protocol.as_deref())
    } else {
        s.favorites.iter().filter(|f| matches_nord_group(f, special, places_of)).collect()
    };
    let own_favs: Vec<&Location> = offered
        .into_iter()
        .filter(|f| f.provider == id && provider.is_some() && !stale(f) && listed(f))
        .filter(|f| proton.as_ref().is_none_or(|(x, a)| x.favourite_available(f, a, list)))
        .filter(|f| seen.insert(f.fav_key()))
        .collect();
    let ts_nodes = &i.vpn.ts_exit_nodes;
    let mut nodes: Vec<&TsNode> = ts_nodes.iter().collect();
    nodes.sort_by_key(|n| !n.online);
    let exit_node =
        s.routes.iter().find(|r| straight_exit(r)).and_then(|r| r.ts_name.clone().or_else(|| r.ts_exit.clone()));
    let custom = s.prefs.filter.routes && !s.prefs.filter.servers().is_empty();
    let type_label = group_label(group.as_deref());
    // What an empty list says, and whether with a Retry.
    let nothing = match i.allowed {
        _ if narrow.is_none() => no_locations(false, i.fetches.get(id), type_label),
        None => ("Loading locations…".into(), false),
        Some(None) => (format!("Couldn't load {type_label} locations."), true),
        Some(Some(a)) if special == Some(DEDICATED_IP) && a.hosts.is_empty() => {
            ("No Dedicated IP is available for this account and protocol.".into(), false)
        }
        _ => no_locations(!catalog.is_empty(), i.fetches.get(id), type_label),
    };
    let mut rows: Vec<PickRow> = p.ts_note.iter().map(|n| note(n.clone(), true)).collect();
    let mut places = IndexMap::new();
    let mut place = |rows: &mut Vec<PickRow>, row: PickRow, l: Location| {
        places.insert(row.key.clone(), l);
        rows.push(row);
    };

    let country_row = |c: &Country| {
        let all = at(Location::country(id, c.id, &c.code, &c.name));
        (
            PickRow {
                key: format!("c:{}", c.id),
                lead: Lead::Code,
                code: c.code.clone(),
                title: c.name.clone(),
                on: on(&all),
                more: true,
                ..PickRow::default()
            },
            all,
        )
    };
    let favorites = |rows: &mut Vec<PickRow>,
                     place: &mut dyn FnMut(&mut Vec<PickRow>, PickRow, Location),
                     shown: &dyn Fn(&Location) -> bool| {
        let favs: Vec<(usize, &&Location)> = own_favs.iter().enumerate().filter(|(_, f)| shown(f)).collect();
        if favs.is_empty() {
            return;
        }
        rows.push(label("Favorites"));
        for (n, f) in favs {
            let l = match &proton {
                Some((x, a)) => x.picked_favourite(f, a, list),
                None => Location { group: group.clone(), protocol: protocol.clone(), ..(*f).clone() },
            };
            let row = PickRow {
                key: format!("fav:{n}"),
                lead: Lead::Code,
                code: f.code(),
                title: f.label(),
                sub: proton::list_name(&l).unwrap_or_default().into(),
                on: on(&l),
                star: true,
                starred: true,
                ..PickRow::default()
            };
            place(rows, row, l);
        }
    };
    let tailscale = |rows: &mut Vec<PickRow>, list: &[&TsNode], searching: bool, typed: Option<&str>| {
        if !s.tailscale() {
            return;
        }
        rows.push(label("Tailscale exit node"));
        let said = [
            ts_nodes.is_empty().then(|| "Connect and sign in to Tailscale to see your devices.".to_string()),
            exit_node.as_ref().map(|e| format!("One exit node at a time. Choosing another replaces {e}.")),
        ];
        let said = said.into_iter().flatten().collect::<Vec<_>>().join(" ");
        if !said.is_empty() && !searching {
            rows.push(note(said, false));
        }
        for (k, d) in list.iter().enumerate() {
            rows.push(PickRow {
                kind: PickKind::Device,
                key: d.ip.clone(),
                title: d.name.clone(),
                sub: format!("{} · {}", d.ip, if d.online { "online" } else { "offline" }),
                online: d.online,
                on: route.is_some_and(|r| r.ts_exit.as_deref() == Some(d.ip.as_str())),
                i: k as i32,
                n: list.len() as i32,
                ..PickRow::default()
            });
        }
        // A device the tailnet hasn't listed yet (not connected, or just added) can still be named.
        if let Some(t) = typed {
            rows.push(PickRow {
                kind: PickKind::Typed,
                key: t.into(),
                title: format!("Use {t}"),
                sub: "As this route's Tailscale exit node".into(),
                n: 1,
                ..PickRow::default()
            });
        }
    };
    // The live list while NetBird runs (none there means none); what it last offered while it doesn't.
    let nb = i.vpn.nb.as_ref();
    let nb_runs = nb.is_some_and(NbStatus::running);
    let nb_nodes = nb.filter(|_| nb_runs).or(i.nb_saved).map_or(&[][..], |n| n.exit_nodes.as_slice());
    let netbird = |rows: &mut Vec<PickRow>, list: &[&NbExitNode], typed: Option<&str>| {
        if let Some(why) = nb_exit_sign_in(s, nb, route) {
            rows.push(label("NetBird exit node"));
            rows.push(PickRow {
                kind: PickKind::Settings,
                title: why.into(),
                action: "Sign in to NetBird".into(),
                netbird: true,
                ..PickRow::default()
            });
            return;
        }
        if !s.home.netbird_ready() {
            return;
        }
        rows.push(label("NetBird exit node"));
        let hint = match () {
            _ if !nb_nodes.is_empty() || !query.is_empty() => None,
            _ if !s.netbird() => Some(
                "In Settings › NetBird, turn on “Reach your NetBird network” and connect. Or type the exit node's network \
                 ID above.",
            ),
            _ if nb_runs => Some("Your NetBird network offers this computer no exit nodes."),
            _ => Some("Connect to see your NetBird exit nodes, or type a network ID above."),
        };
        let used: Vec<String> = nb_replacements(s, target, i.draft).into_iter().map(Route::name).collect();
        let moves = (!used.is_empty())
            .then(|| format!("One exit node at a time. Picking another moves {} to it.", used.join(", ")));
        let said = hint.map(str::to_string).into_iter().chain(moves).collect::<Vec<_>>().join(" ");
        if !said.is_empty() {
            rows.push(note(said, false));
        }
        if let Some(r) = route.filter(|r| query.is_empty() && nb_exit_gone(i.vpn, r)) {
            let node = r.nb_name.as_ref().or(r.nb_exit.as_ref()).map_or("", String::as_str);
            let gone = format!(
                "NetBird no longer offers this route's exit node, {node}. This route is offline until you pick another."
            );
            rows.push(note(gone, true));
        }
        for (k, n) in list.iter().enumerate() {
            let state = if n.online { "connected" } else { "not connected" };
            let state = if nb_runs { state } else { "" };
            let sub = [if n.id == n.label() { "" } else { &n.id }, state];
            rows.push(PickRow {
                kind: PickKind::Device,
                key: n.id.clone(),
                title: n.label().into(),
                sub: sub.into_iter().filter(|t| !t.is_empty()).collect::<Vec<_>>().join(" · "),
                online: nb_runs && n.online,
                on: route.is_some_and(|r| r.nb_exit.as_ref() == Some(&n.id)),
                i: k as i32,
                n: list.len() as i32,
                netbird: true,
                ..PickRow::default()
            });
        }
        if let Some(t) = typed {
            rows.push(PickRow {
                kind: PickKind::Typed,
                key: t.into(),
                title: format!("Use {t}"),
                sub: "As this route's NetBird exit node".into(),
                n: 1,
                netbird: true,
                ..PickRow::default()
            });
        }
    };
    let saved = |rows: &mut Vec<PickRow>, list: &[&crate::model::OwnServer]| {
        if list.is_empty() {
            return;
        }
        rows.push(label("Saved servers"));
        for (k, v) in list.iter().enumerate() {
            let row = PickRow {
                kind: PickKind::Server,
                key: v.id.clone(),
                title: v.name(),
                sub: v.kind().into(),
                code: v.code().into(),
                i: k as i32,
                n: list.len() as i32,
                ..PickRow::default()
            };
            rows.push(PickRow { on: route.is_some_and(|r| r.own.as_ref() == Some(&v.id)), ..row });
        }
    };

    // An empty profile's default can also be Direct (Routes lists Direct only once an app uses it): on either tab, and
    // with no provider signed in too.
    if query.is_empty() && target == "default" {
        rows.push(PickRow {
            key: "direct".into(),
            lead: Lead::Direct,
            title: "Direct".into(),
            sub: "No VPN: apps use your normal connection".into(),
            ..PickRow::default()
        });
    }
    // Proton: the list a click shows instead, then the config's own server, beside either list.
    if let Some((_, a)) = proton.as_ref().filter(|_| query.is_empty() && !p.mine) {
        if proton::uses_catalogue(a) && (direct || a.proton_session.is_some()) {
            let shown = Location { group: list.map(String::from), ..Location::of(id) };
            rows.push(PickRow {
                kind: PickKind::Source,
                key: if direct { proton::CATALOGUE } else { proton::DIRECT }.into(),
                title: proton::list_name(&shown).unwrap_or_default().into(),
                sub: format!("Click to browse {} instead", if direct { "Gluetun" } else { "Proton" }),
                ..PickRow::default()
            });
        }
        if list.is_some() && a.public_key.is_some() {
            let own = Location { group: Some(proton::CONFIGURED.into()), ..Location::of(id) };
            let row = PickRow {
                key: "configured".into(),
                title: proton::CONFIGURED_NAME.into(),
                sub: "From your Proton WireGuard file".into(),
                on: on(&own),
                ..PickRow::default()
            };
            place(&mut rows, row, own);
        }
        if p.list_changed && direct {
            rows.push(note("Proton's server list changed. Choose a location from the updated list.", true));
        }
    }
    // Search covers the open tab: favourites, countries and cities, or devices and saved servers.
    if !query.is_empty() && p.mine {
        let devices: Vec<&TsNode> = nodes.iter().copied().filter(|d| hit(&d.name) || hit(&d.ip)).collect();
        let own: Vec<_> = s.servers.iter().filter(|v| hit(&v.name()) || hit(v.kind())).collect();
        let typed = Some(query).filter(|q| {
            s.tailscale() && valid_node(q) && ts_nodes.iter().all(|d| d.ip != *q && !eq_ignore_case(&d.name, q))
        });
        let nb_hits: Vec<&NbExitNode> = nb_nodes.iter().filter(|n| hit(n.label()) || hit(&n.id)).collect();
        // Only while NetBird doesn't run, as its list may be
        // old: a running one lists every exit node there is.
        let nb_typed = Some(query)
            .filter(|q| s.home.netbird_ready() && !nb_runs && valid_nb_exit(q) && nb_nodes.iter().all(|n| n.id != *q));
        let nb_found = !nb_hits.is_empty() || nb_typed.is_some();
        if devices.is_empty() && own.is_empty() && typed.is_none() && !nb_found {
            rows.push(message("No matches", ""));
        }
        if !devices.is_empty() || typed.is_some() {
            tailscale(&mut rows, &devices, true, typed);
        }
        if nb_found {
            netbird(&mut rows, &nb_hits, nb_typed);
        }
        saved(&mut rows, &own);
    } else if !query.is_empty() {
        let by_name: Vec<&Country> = countries.iter().copied().filter(|c| hit(&c.name) || hit(&c.code)).collect();
        let cities: Vec<_> = countries
            .iter()
            .flat_map(|c| c.cities.iter().filter(|t| hit(&t.name)).map(move |t| (*c, t)))
            .filter(|(c, _)| !by_name.contains(c))
            .collect();
        if !own_favs.iter().any(|f| hit(&f.label())) && by_name.is_empty() && cities.is_empty() {
            let (text, retry) =
                if narrowed.is_empty() && narrow.is_some() { &nothing } else { &("No matches".into(), false) };
            rows.push(message(text, if *retry { "Retry" } else { "" }));
        } else {
            favorites(&mut rows, &mut place, &|f| hit(&f.label()));
            if !by_name.is_empty() || !cities.is_empty() {
                rows.push(label("Locations"));
            }
            for c in by_name {
                let (row, l) = country_row(c);
                place(&mut rows, row, l);
            }
            for (c, t) in cities {
                let l = at(Location {
                    city_id: Some(t.id),
                    city: Some(t.name.clone()),
                    region: t.key.clone(),
                    ..Location::country(id, c.id, &c.code, &c.name)
                });
                let row = PickRow {
                    key: format!("city:{}:{}", c.id, t.id),
                    lead: Lead::Code,
                    code: c.code.clone(),
                    title: t.name.clone(),
                    sub: c.name.clone(),
                    on: on(&l),
                    ..PickRow::default()
                };
                place(&mut rows, row, l);
            }
        }
    } else if p.mine {
        tailscale(&mut rows, &nodes, false, None);
        netbird(&mut rows, &nb_nodes.iter().collect::<Vec<_>>(), None);
        saved(&mut rows, &s.servers.iter().collect::<Vec<_>>());
        // Setting servers up happens in Settings; this tab only picks among them.
        let empty = !s.tailscale() && !s.home.netbird_ready() && s.servers.is_empty();
        rows.push(PickRow {
            kind: PickKind::Settings,
            title: if empty {
                "No servers yet. Add a WireGuard, OpenVPN or Shadowsocks server, or turn on Tailscale or NetBird, in Settings."
            } else {
                "Add or manage servers in Settings."
            }
            .into(),
            action: "Open Settings".into(),
            ..PickRow::default()
        });
    } else if provider.is_none() {
        rows.push(message("No providers signed in. Sign in to browse their locations.", "Add a provider"));
    } else if let Some(row) = proton.as_ref().and_then(|(_, a)| no_places(a, list, own.as_deref().map(Vec::as_slice))) {
        rows.push(row);
    } else if countries.is_empty() && cached {
        // While the saved lists are still being read there is nothing to say yet.
        if i.catalogs_read {
            rows.push(message(&nothing.0, if nothing.1 { "Retry" } else { "" }));
        }
        if failed {
            favorites(&mut rows, &mut place, &|_| true);
        }
    } else {
        let any = at(Location::of(id));
        let (title, sub) = match list {
            _ if proton.is_none() => ("", "Any country, picked on connect"),
            Some(proton::DIRECT) => ("", "Any country from Proton's list"),
            Some(_) => ("", "Any country from Gluetun's list"),
            None => (proton::CONFIGURED_NAME, "The server in your Proton WireGuard file"),
        };
        let row = PickRow {
            key: "fastest".into(),
            lead: Lead::Fastest,
            title: match title {
                "" if has_load => "Fastest anywhere",
                "" => "Automatic",
                own => own,
            }
            .into(),
            sub: sub.into(),
            on: on(&any),
            ..PickRow::default()
        };
        place(&mut rows, row, any);
        favorites(&mut rows, &mut place, &|_| true);
        if !countries.is_empty() {
            rows.push(PickRow {
                kind: PickKind::All,
                title: "All countries".into(),
                sub: if p.all_open { "" } else { "Click a country to use its fastest server" }.into(),
                code: countries.len().to_string(),
                on: p.all_open,
                ..PickRow::default()
            });
        }
        if p.all_open {
            for c in &countries {
                let (row, l) = country_row(c);
                place(&mut rows, row, l);
            }
        }
    }

    // A country's cities and, on request, its servers, beside the list.
    let country = match p.sheet {
        Sheet::Country(c) => countries.iter().copied().find(|x| x.id == c),
        _ => None,
    };
    let mut panel = Vec::new();
    let mut load = None;
    if let Some(c) = country {
        let all = at(Location::country(id, c.id, &c.code, &c.name));
        let starred = |l: &Location| own_favs.iter().any(|f| f.is_favorite(l));
        let row = |key: String, l: &Location, title: String, sub: String| PickRow {
            key,
            title,
            sub,
            on: on(l),
            star: true,
            starred: starred(l),
            ..PickRow::default()
        };
        panel.push(PickRow { kind: PickKind::Title, title: c.name.clone(), ..PickRow::default() });
        place(
            &mut panel,
            row(
                format!("in:{}", c.id),
                &all,
                format!("{} in {}", if has_load { "Fastest" } else { "Automatic" }, c.name),
                String::new(),
            ),
            all.clone(),
        );
        if c.cities.len() > 1 {
            panel.push(label("Cities"));
            for t in &c.cities {
                let l =
                    Location { city_id: Some(t.id), city: Some(t.name.clone()), region: t.key.clone(), ..all.clone() };
                place(&mut panel, row(format!("in:{}:{}", c.id, t.id), &l, t.name.clone(), String::new()), l);
            }
        }
        panel.push(PickRow { action: if p.servers_open { "Hide" } else { "Show" }.into(), ..label("Servers") });
        if p.servers_open {
            match i.servers {
                None => panel.push(note("Loading servers", false)),
                Some(Err(why)) => panel.push(note(why.clone(), false)),
                Some(Ok(list)) if list.is_empty() => panel.push(note("No servers found", false)),
                Some(Ok(list)) => {
                    for (k, v) in list.iter().enumerate() {
                        let l = Location { pinned: Some(v.clone()), ..all.clone() };
                        let sub = [
                            Some(v.city.clone()).filter(|c| !c.trim().is_empty()),
                            (has_load && v.load >= 0).then(|| format!("{}% load", v.load)),
                            Some(v.note.text.clone()).filter(|t| !t.is_empty()),
                        ];
                        let sub = sub.into_iter().flatten().collect::<Vec<_>>().join(" · ");
                        place(
                            &mut panel,
                            PickRow { small: true, ..row(format!("pin:{k}"), &l, v.name.clone(), sub) },
                            l,
                        );
                    }
                }
            }
            load = Some(all);
        }
    }

    let name = provider.map_or("", |x| x.name());
    let here = current.filter(|c| c.provider == id);
    let blocker = route.filter(|_| here.is_some()).zip(provider.and_then(|x| x.protection()));
    let blocking = blocker.as_ref().and_then(|(r, _)| blocking_to_apply(p.blocking, s.protects(r)));
    let blocks = |r: &Route| blocking.unwrap_or(s.protects(r)) && !custom;
    let protocol_changed = here.is_some() && opened != protocol;
    let options = match () {
        _ if p.mine || !query.is_empty() || provider.is_none() => String::new(),
        _ if nord => group_label(group.as_deref()).into(),
        _ if blocker.is_some() => {
            if blocker.as_ref().is_some_and(|(r, _)| blocks(r)) { "Protection on" } else { "Protection off" }.into()
        }
        _ => "App settings".into(),
    };
    let hops = |r: &Route| providers::get(&r.loc.provider).is_some_and(|p| p.native_hop());
    let (via, vias) = route.map(|r| via(s, r, hops(r))).unwrap_or_default();
    PickerView {
        overline: match route {
            Some(r) => format!("{} route · location", r.code()),
            None if target == "default" => "Default route".into(),
            None => "New route".into(),
        },
        title: route.map_or_else(|| "Choose a location".into(), Route::name),
        sub: match current {
            _ if route.is_some_and(|r| r.ts_exit.is_some()) => "Tailscale exit node".into(),
            _ if route.is_some_and(|r| r.nb_exit.is_some()) => "NetBird exit node".into(),
            _ if route.is_some_and(Route::imported) => "Your own server".into(),
            None if target == "default" => "Apps that follow the default go where you pick".into(),
            None => "Pick where this route exits".into(),
            Some(c) => {
                let how = match () {
                    _ if proton::on(c, proton::CONFIGURED) => "configured server",
                    _ if has_load => "fastest server",
                    _ => "automatic server",
                };
                let how = c.pinned.is_none().then(|| how.to_string());
                [route.map(Route::source), c.pin_name().or_else(|| c.city.clone()), how]
                    .into_iter()
                    .flatten()
                    .collect::<Vec<_>>()
                    .join(" · ")
            }
        },
        hue: route.map_or(0, |r| r.hue),
        mine: p.mine,
        fields: !p.mine && provider.is_some(),
        provider_id: id.into(),
        provider: name.into(),
        providers: signed
            .iter()
            .map(|x| Choice {
                key: x.id().into(),
                label: x.name().into(),
                sub: String::new(),
                on: x.id() == id,
                enabled: true,
            })
            .collect(),
        protocol: match provider {
            Some(x) if disguised => format!("{} · Shadowsocks", x.protocol()),
            Some(x) if protocols.is_empty() => x.protocol(),
            Some(_) => protocol_label.into(),
            None => String::new(),
        },
        protocols: protocols
            .iter()
            .map(|(k, label, sub)| {
                let ok = k.is_some() || !openvpn_only;
                Choice {
                    key: k.unwrap_or_default().into(),
                    label: label.to_string(),
                    sub: if ok { *sub } else { "Double VPN and Onion use OpenVPN" }.into(),
                    on: *k == protocol.as_deref(),
                    enabled: ok,
                }
            })
            .collect(),
        via,
        vias,
        query: p.query.clone(),
        placeholder: if p.mine { "Server or device" } else { "Country or city" }.into(),
        rows,
        pending: if p.mine {
            String::new()
        } else {
            pending_note(protocol_changed.then_some(protocol_label), blocking.map(|on| (name, on)))
        },
        options,
        country: country.map(|c| c.name.clone()).unwrap_or_default(),
        panel,
        hint: format!(
            "Click a country to use its {} server, or its ⋯ to choose a city or a server here.",
            if has_load { "fastest" } else { "automatic" }
        ),
        options_open: p.sheet == Sheet::Options,
        groups: if nord {
            NORD_GROUPS
                .iter()
                .map(|(k, label)| Choice {
                    key: k.unwrap_or_default().into(),
                    label: label.to_string(),
                    sub: String::new(),
                    on: *k == group.as_deref(),
                    enabled: true,
                })
                .collect()
        } else {
            vec![]
        },
        // unbraid's filter on VPN routes replaces the provider's blocking resolver: shown off, the choice kept.
        blocking: blocker.map(|(r, o)| Blocking {
            title: format!("{name} blocking"),
            sub: if custom {
                "Off while unbraid's filter is on for VPN routes".into()
            } else {
                format!(
                    "{} · {}",
                    o.label,
                    if blocking.is_some() {
                        "click a location to use it".into()
                    } else if r.filter.is_none() {
                        format!("as set for {name} in Settings")
                    } else {
                        "for this route only".into()
                    }
                )
            },
            on: blocks(r),
            enabled: !custom,
        }),
        places,
        refresh: provider.filter(|_| i.catalogs_read && cached && catalog.is_empty()).map(|x| x.id().to_string()),
        narrow,
        load,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{City, Note, OwnServer, WgPeer};
    use crate::providers::nord::Nord;

    const KEY: &str = "5p4RkybdRU5uaDi90eu4KZPTFif0lKCg4Qp6t1c4F30=";

    /// NordVPN's countries as the approved screenshots list them.
    fn nord_countries() -> Vec<Country> {
        let country = |id: i32, name: &str, code: &str, cities: &[(i32, &str)]| Country {
            id,
            name: name.into(),
            code: code.into(),
            server_count: 0,
            cities: cities.iter().map(|(id, name)| City { id: *id, name: name.to_string(), key: None }).collect(),
        };
        vec![
            country(81, "Germany", "DE", &[(2, "Frankfurt"), (3, "Berlin"), (4, "Hamburg")]),
            country(74, "France", "FR", &[(5, "Paris"), (6, "Marseille")]),
            country(106, "Italy", "IT", &[(15, "Milan"), (16, "Rome")]),
            country(108, "Japan", "JP", &[(14, "Tokyo")]),
            country(153, "Netherlands", "NL", &[(1, "Amsterdam")]),
            country(208, "Sweden", "SE", &[(8, "Stockholm")]),
            country(209, "Switzerland", "CH", &[(7, "Zurich")]),
            country(227, "United Kingdom", "GB", &[(9, "London"), (10, "Manchester")]),
            country(228, "United States", "US", &[(11, "New York"), (12, "Los Angeles"), (13, "Chicago")]),
        ]
    }

    /// The set-up app of the screenshots: three Nord countries and a WireGuard server, Nord signed in.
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
            ..Setup::default()
        }
    }

    struct World {
        setup: Setup,
        accounts: IndexMap<String, String>,
        catalogs: IndexMap<String, Vec<Country>>,
        vpn: VpnState,
        nb_saved: Option<NbStatus>,
        draft: Option<&'static str>,
        fetches: IndexMap<String, Fetch>,
        allowed: Option<Option<GroupPlaces>>,
        servers: Option<Result<Vec<Server>, String>>,
    }

    impl World {
        fn new() -> World {
            World {
                setup: set_up(),
                accounts: IndexMap::from([("nord".to_string(), "test".to_string())]),
                catalogs: IndexMap::from([("nord".to_string(), nord_countries())]),
                vpn: VpnState::default(),
                nb_saved: None,
                draft: None,
                fetches: IndexMap::new(),
                allowed: None,
                servers: None,
            }
        }

        fn view(&self, target: &str, p: &Picks) -> PickerView {
            view(&Inputs {
                setup: &self.setup,
                target,
                picks: p,
                accounts: &self.accounts,
                catalogs: &self.catalogs,
                catalogs_read: true,
                fetches: &self.fetches,
                vpn: &self.vpn,
                nb_saved: self.nb_saved.as_ref(),
                draft: self.draft,
                allowed: self.allowed.as_ref(),
                servers: self.servers.as_ref(),
            })
        }

        fn open(&self, target: &str) -> Picks {
            Picks::open(&self.setup, target, &self.accounts)
        }
    }

    /// A server type's places: whole countries, and its host names.
    fn offering(codes: &[&str], hosts: &[&str]) -> GroupPlaces {
        GroupPlaces {
            cities: codes.iter().map(|c| (c.to_string(), HashSet::new())).collect(),
            hosts: hosts.iter().map(|h| h.to_string()).collect(),
        }
    }

    fn titles(rows: &[PickRow]) -> Vec<&str> {
        rows.iter().map(|r| r.title.as_str()).collect()
    }

    fn node(name: &str, ip: &str, online: bool) -> TsNode {
        TsNode { name: name.into(), ip: ip.into(), online, ..TsNode::default() }
    }

    /// NetBird's exit nodes: what it last offered while it doesn't run, the live list while it does, and an ID typed only
    /// before that. Which routes move with the choice is said first.
    #[test]
    fn netbirds_exit_nodes() {
        let p = Picks { mine: true, ..Picks::default() };
        let after = |w: &World, target: &str, p: &Picks| -> Vec<String> {
            let rows = w.view(target, p).rows;
            let at = rows.iter().position(|r| r.title == "NetBird exit node");
            let rest = rows.iter().skip(at.map_or(rows.len(), |at| at + 1)).map(|r| r.title.clone());
            rest.take_while(|t| t != "Saved servers" && t != "Add or manage servers in Settings.").collect()
        };
        let mut w = World::new();
        assert!(after(&w, "nl", &p).is_empty(), "not signed in, and nothing uses it");
        let node = |id: &str, name: &str| NbExitNode { id: id.into(), name: name.into(), ..NbExitNode::default() };
        w.setup.home.nb_management_url = Some("https://nb.example.org".into());
        w.setup.home.nb_private_key = Some("k".into());
        w.setup.home.netbird = true;
        assert_eq!(vec!["Connect to see your NetBird exit nodes, or type a network ID above."], after(&w, "nl", &p));
        w.nb_saved = Some(NbStatus { exit_nodes: vec![node("home", "nas.netbird.cloud")], ..NbStatus::default() });
        assert_eq!(vec!["nas"], after(&w, "nl", &p));
        let typed = Picks { query: "Exit Node (pi)".into(), ..p.clone() };
        assert_eq!(vec!["Use Exit Node (pi)"], after(&w, "nl", &typed));

        w.vpn.nb = Some(NbStatus {
            state: "running".into(),
            exit_nodes: vec![node("home", "nas.netbird.cloud"), node("office", "")],
            ..NbStatus::default()
        });
        assert_eq!(vec!["nas", "office"], after(&w, "nl", &p));
        assert!(after(&w, "nl", &typed).is_empty(), "a running NetBird lists every one");
        let exit = |id: &str, node: &str| Route {
            nb_exit: Some(node.into()),
            nb_name: Some(node.into()),
            ..Route::new(id, Location::default())
        };
        w.setup.routes.push(exit("nbx", "home"));
        w.setup.apps.insert("firefox".into(), "nbx".into());
        let moves = "One exit node at a time. Picking another moves home to it.";
        assert_eq!(vec![moves, "nas", "office"], after(&w, "nl", &p));
        w.setup.routes.last_mut().unwrap().nb_exit = Some("old".into());
        w.vpn.servers.insert("nbx".into(), crate::model::Server { host: "old".into(), ..Default::default() });
        let rows = after(&w, "nbx", &p);
        assert!(rows[1].starts_with("NetBird no longer offers this route's exit node"), "{rows:?}");
        // The server refused this computer: signing in again is all there is to do, whatever the route.
        w.setup.home.nb_refused = true;
        w.vpn.nb = None;
        for target in ["nl", "nbx", ""] {
            assert!(after(&w, target, &p)[0].contains("Sign in again"));
        }
        w.setup.home = crate::model::Home::default();
        assert!(after(&w, "nbx", &p)[0].contains("isn't signed in to NetBird"));
    }

    #[test]
    fn a_netbird_exits_id_may_have_spaces() {
        assert!(valid_nb_exit("Exit Node (raspberrypi)") && valid_nb_exit(&"a".repeat(253)));
        assert!(!valid_nb_exit(" ") && !valid_nb_exit("a\nb") && !valid_nb_exit(&"a".repeat(254)));
    }

    #[test]
    fn valid_node_takes_names_and_tailnet_addresses() {
        for ok in ["laptop", "my-pc.tail1234.ts.net", "100.64.0.1", "100.127.255.255", "pi4", &"a".repeat(63)] {
            assert!(valid_node(ok), "{ok}");
        }
        for bad in [
            "",
            "-laptop",
            "my pc",
            "10.0.0.1",
            "100.63.0.1",
            "100.128.0.1",
            "100.64.0",
            "100.64.0.256",
            "100.64..1",
            &"a".repeat(64),
        ] {
            assert!(!valid_node(bad), "{bad}");
        }
    }

    #[test]
    fn stale_places_are_picked_again() {
        let city = Location { city: Some("Gothenburg".into()), ..Location::country("mullvad", 1, "SE", "Sweden") };
        assert!(stale(&city), "a city saved before regions were");
        assert!(!stale(&Location { region: Some("se-got".into()), ..city.clone() }));
        assert!(
            !stale(&Location { city: Some("Amsterdam".into()), ..Location::country("nord", 153, "NL", "Netherlands") }),
            "Nord's cities have ids of their own"
        );
        let pin = |host: &str| Location {
            pinned: Some(Server { name: "nl1".into(), host: host.into(), ..Server::default() }),
            ..Location::of("nord")
        };
        assert!(stale(&pin("")), "a favourite pinned without its address");
        assert!(!stale(&pin("nl1.nordvpn.com")));
    }

    #[test]
    fn holds_ignores_case_as_kotlin_does() {
        assert!(holds("United States", "STAT"));
        assert!(holds("Zürich", "ZÜR"));
        assert!(!holds("Italy", "France"));
        assert!(holds("Italy", ""));
    }

    /// Proton's places come from three sources, a list at a time: Proton's own once signed in to Proton, gluetun's while the
    /// user allows it, and the config's server. What is picked is saved under the one it was picked on.
    #[test]
    fn protons_lists_are_browsed_apart() {
        use crate::catalog;
        use crate::model::stable_id;
        use crate::providers::proton::tests::{conf, legacy, on_list, own, row, signed, with_uid};
        use crate::providers::proton_auth::tests::{self as fake, Proton};
        use crate::providers::proton_directory;
        use proton::{CATALOGUE, CONFIGURED, DIRECT, PROTON};
        let mut w = World::new();
        w.catalogs.insert("proton".into(), catalog::countries(&[row("Norway", "NO#1", "1.1.1.2")]));
        let shown = |w: &mut World, blob: &str, p: &Picks| {
            w.accounts = IndexMap::from([("proton".to_string(), blob.to_string())]);
            w.view("", p)
        };
        let group = |v: &PickerView, key: &str| v.places[key].group.clone();
        let (file, new) = (conf("1.1.1.1:51820", "DE#1"), Picks { all_open: true, ..Picks::default() });

        // The config alone: its server, by its name or its country. No list is asked for.
        let v = shown(&mut w, &signed(&PROTON, &file, false), &new);
        assert_eq!(["Configured server", "All countries", "Germany"], titles(&v.rows)[..]);
        assert!(v.places.values().all(|l| proton::on(l, CONFIGURED)) && v.refresh.is_none());
        let v = shown(&mut w, &signed(&PROTON, &conf("1.1.1.1:51820", ""), false), &new);
        assert_eq!(
            (vec!["Configured server"], None),
            (titles(&v.rows), v.refresh.clone()),
            "a file that names no country"
        );

        // Gluetun's list, once turned on.
        let blob = signed(&PROTON, &file, true);
        let v = shown(&mut w, &blob, &new);
        assert_eq!(["Configured server", "Automatic", "All countries", "Norway"], titles(&v.rows)[..]);
        assert_eq!(Some(CONFIGURED.into()), group(&v, "configured"));
        assert_eq!(Some(CATALOGUE.into()), group(&v, "fastest"));
        // An account saved before the switch existed picks from it as it did.
        let v = shown(&mut w, &legacy(), &new);
        assert_eq!((None, "Any country from Gluetun's list"), (group(&v, "fastest"), v.rows[1].sub.as_str()));

        // Proton's own, once it is here.
        let blob = with_uid(&blob, "picker");
        let v = shown(&mut w, &blob, &new);
        assert_eq!(["Proton's server list", "Configured server", "Loading Proton's server list…"], titles(&v.rows)[..]);
        assert!(v.refresh.is_none());
        let none = Proton::new(&[("/vpn/v2", fake::PLAN), (fake::LOGICALS, &fake::listed(&[]))]);
        assert_eq!(0, none.serve(|| proton_directory::load(&PROTON, &fake::session("picker"))).unwrap());
        let v = shown(&mut w, &blob, &new);
        assert_eq!(Some(&"Proton lists no servers for this plan right now."), titles(&v.rows).last());
        let nl = fake::logical("NL#1", 0, &[fake::peer("one", "8.8.8.8", fake::KEY_A, "nl-1.invalid")]);
        let answers = Proton::new(&[("/vpn/v2", fake::PLAN), (fake::LOGICALS, &fake::listed(&[nl]))]);
        assert_eq!(1, answers.serve(|| proton_directory::load(&PROTON, &fake::session("picker"))).unwrap());
        let v = shown(&mut w, &blob, &new);
        assert_eq!(
            ["Proton's server list", "Configured server", "Fastest anywhere", "All countries", "Netherlands"],
            titles(&v.rows)[..]
        );
        assert_eq!((PickKind::Source, CATALOGUE), (v.rows[0].kind, v.rows[0].key.as_str()));
        assert_eq!(Some(DIRECT.into()), group(&v, "fastest"));
        let mut other = new.clone();
        other.list(Some(&v.rows[0].key));
        let v = shown(&mut w, &blob, &other);
        assert_eq!(("Gluetun's server list", DIRECT), (v.rows[0].title.as_str(), v.rows[0].key.as_str()));
        assert_eq!(Some(CATALOGUE.into()), group(&v, "fastest"));

        // A place Proton's list no longer has can't be picked: the picker says so, over the list as it is now.
        let picked = |l: Location| still_listed(&l, &w.accounts);
        let at = |code: &str, name: &str| Location::country("proton", stable_id(name), code, name);
        let gone = on_list(at("NO", "Norway"), DIRECT);
        assert!(picked(on_list(Location::of("proton"), DIRECT)).is_some() && picked(gone.clone()).is_none());
        assert_eq!(Some(own(&PROTON)), picked(own(&PROTON)));
        let v = shown(&mut w, &blob, &Picks { list_changed: true, ..new.clone() });
        assert!(titles(&v.rows).contains(&"Proton's server list changed. Choose a location from the updated list."));

        // Each list shows its own favourites, and the config's with either, but not on Proton's own.
        let fav = |list: &str| on_list(at("DE", "Germany"), list).favorite();
        w.setup.favorites = vec![fav(CATALOGUE), fav(CONFIGURED), gone.favorite()];
        let subs = |v: &PickerView| -> Vec<String> {
            v.rows.iter().filter(|r| r.key.starts_with("fav:")).map(|r| r.sub.clone()).collect()
        };
        assert!(subs(&shown(&mut w, &blob, &new)).is_empty());
        assert_eq!(["Gluetun's server list", "Configured server"], subs(&shown(&mut w, &blob, &other))[..]);

        // Signed out of Proton, a route on its list still opens there, and says what it takes.
        w.setup.routes[0].loc = on_list(Location::of("proton"), DIRECT);
        w.accounts = IndexMap::from([("proton".to_string(), signed(&PROTON, &file, false))]);
        let v = w.view("nl", &w.open("nl"));
        assert_eq!(["Configured server", "Sign in to Proton in Settings to use its server list."], titles(&v.rows)[..]);
        assert_eq!(PickKind::Settings, v.rows[1].kind);
    }

    /// The new route of the approved screenshot: Fastest, the three favourites, All countries closed; Standard.
    #[test]
    fn a_new_route_as_approved() {
        let w = World::new();
        let v = w.view("", &w.open(""));
        assert_eq!(
            ("New route", "Choose a location", "Pick where this route exits"),
            (v.overline.as_str(), v.title.as_str(), v.sub.as_str())
        );
        assert!(!v.mine && v.fields);
        assert_eq!(
            ("NordVPN", "NordLynx", "Country or city"),
            (v.provider.as_str(), v.protocol.as_str(), v.placeholder.as_str())
        );
        assert_eq!(
            vec!["Fastest anywhere", "Favorites", "United States", "Italy", "Netherlands", "All countries"],
            titles(&v.rows)
        );
        let all = &v.rows[5];
        assert_eq!(
            (PickKind::All, "9", "Click a country to use its fastest server", false),
            (all.kind, all.code.as_str(), all.sub.as_str(), all.on)
        );
        assert!(v.rows[2..5].iter().all(|r| r.star && r.starred && r.lead == Lead::Code && !r.on));
        assert_eq!("Standard", v.options);
        assert_eq!(
            vec!["Standard", "P2P", "Dedicated IP", "Double VPN", "Onion"],
            v.groups.iter().map(|g| g.label.as_str()).collect::<Vec<_>>()
        );
        assert_eq!("Click a country to use its fastest server, or its ⋯ to choose a city or a server here.", v.hint);
        assert_eq!(Some(&Location::of("nord")), v.places.get("fastest"));
        assert_eq!((None, None, None), (v.refresh, v.narrow, v.load));
    }

    /// All countries opens the list; a country's ⋯ opens its cities and servers beside it, its servers on request.
    #[test]
    fn a_country_beside_the_list() {
        let mut w = World::new();
        let mut p = w.open("");
        p.all_open = true;
        let v = w.view("", &p);
        assert_eq!(9, v.rows.iter().filter(|r| r.more).count());
        assert!(v.rows.iter().find(|r| r.kind == PickKind::All).is_some_and(|r| r.on && r.sub.is_empty()));
        p.open_country(&v.places["c:81"]);
        let v = w.view("", &p);
        assert_eq!("Germany", v.country);
        assert_eq!(
            vec!["Germany", "Fastest in Germany", "Cities", "Frankfurt", "Berlin", "Hamburg", "Servers"],
            titles(&v.panel)
        );
        assert_eq!("Show", v.panel[6].action);
        assert_eq!(Some(2), v.places["in:81:2"].city_id);
        p.servers_open = true;
        assert_eq!(
            ("Hide", "Loading servers"),
            (w.view("", &p).panel[6].action.as_str(), w.view("", &p).panel[7].title.as_str())
        );
        let server = |name: &str, load: i32, city: &str| Server {
            name: name.into(),
            host: format!("{name}.nordvpn.com"),
            load,
            city: city.into(),
            ..Server::default()
        };
        let ill = Server { note: Note { text: "Low packet loss".into(), problem: true }, ..server("de3", 1, "Berlin") };
        w.servers = Some(Ok(sorted(vec![ill, server("de877", -1, ""), server("de1012", 9, "Frankfurt")])));
        w.setup.favorites.push(Location {
            pinned: Some(server("de1012", 30, "Frankfurt")),
            ..Location::country("nord", 81, "DE", "Germany")
        });
        let v = w.view("", &p);
        let pins: Vec<_> =
            v.panel.iter().filter(|r| r.small).map(|r| (r.title.as_str(), r.sub.as_str(), r.starred)).collect();
        assert_eq!(
            vec![
                ("de1012", "Frankfurt · 9% load", true),
                ("de877", "", false),
                ("de3", "Berlin · 1% load · Low packet loss", false)
            ],
            pins,
            "a pin is a favourite by its server's name; one with a problem is last"
        );
        assert_eq!(Some(&Location::country("nord", 81, "DE", "Germany")), v.load.as_ref());
        for (servers, says) in [(Err("No answer".to_string()), "No answer"), (Ok(vec![]), "No servers found")] {
            w.servers = Some(servers);
            assert_eq!(Some(says), w.view("", &p).panel.last().map(|r| r.title.as_str()));
        }
        // Another country starts with its servers hidden; Route options closes the panel.
        p.show(Sheet::Country(74));
        assert!(!p.servers_open);
        p.show(Sheet::Options);
        let v = w.view("", &p);
        assert!(v.options_open && v.country.is_empty() && v.panel.is_empty());
    }

    /// A route that can go through another one first has the Via field: straight to its server, then the routes it can go
    /// through, told apart. One that can't any more keeps it, so that it can be undone.
    #[test]
    fn a_route_goes_through_another_one_first() {
        let mut w = World::new();
        let field = |w: &World, target: &str| {
            let v = w.view(target, &Picks::default());
            let menu = v.vias.iter().map(|c| (c.key.clone(), c.label.clone(), c.on)).collect::<Vec<_>>();
            (v.via, menu)
        };
        let row = |key: &str, label: &str, on| (key.to_string(), label.to_string(), on);
        let straight = "Straight to the server";
        let mut us = vec![
            row("", straight, true),
            row("nl", "Netherlands · Nord", false),
            row("it", "Italy · Nord", false),
            row("lab", "Home lab", false),
        ];
        assert_eq!((straight.to_string(), us.clone()), field(&w, "us"));
        assert_eq!(straight, field(&w, "lab").0, "a WireGuard server of one's own");
        assert_eq!((String::new(), vec![]), field(&w, "default"), "no route yet");
        w.setup.routes[1].via = Some("it".into());
        (us[0].2, us[2].2) = (false, true);
        assert_eq!(("Italy · Nord".to_string(), us), field(&w, "us"));
        assert_eq!(3, field(&w, "nl").1.len(), "one that goes through another isn't offered");
        // Over OpenVPN it can't, whichever server type or protocol waits for a location.
        let openvpn = Some("openvpn_tcp".to_string());
        w.setup.routes[0].loc.protocol = openvpn.clone();
        assert_eq!("", field(&w, "nl").0);
        w.setup.routes[1].loc.protocol = openvpn;
        assert_eq!("Italy · Nord", field(&w, "us").0, "still there to undo");
        w.setup.routes.remove(2);
        assert_eq!("Entry route removed", field(&w, "us").0);
        assert!(field(&w, "us").1.iter().all(|c| !c.2));

        let mut s = set_up();
        (s.routes[1].via, s.routes[1].via_native) = (Some("nl".into()), true);
        let (says, menu) = via(&s, &s.routes[1], true);
        assert_eq!("Netherlands · Nord, one tunnel", says);
        let one = menu.iter().filter(|c| via_picked(&c.key).1).collect::<Vec<_>>();
        assert_eq!(
            ["Netherlands · Nord, one tunnel", "Italy · Nord, one tunnel"],
            one.iter().map(|c| c.label.as_str()).collect::<Vec<_>>()[..],
            "routes of its provider only"
        );
        assert_eq!((true, false, false), (one[0].on, one[1].on, menu[1].on));
        assert_eq!((Some("nl"), true), via_picked(&one[0].key));
        assert_eq!(((Some("nl"), false), (None, false)), (via_picked(&menu[1].key), via_picked("")));
        assert_eq!(4, via(&s, &s.routes[1], false).1.len());
        assert_eq!(3, via(&s, &s.routes[3], true).1.len(), "an own server has no provider's multi-hop");
    }

    /// Search covers the open tab: favourites, then countries by name or code, then cities of the others.
    #[test]
    fn search_finds_favourites_countries_and_cities() {
        let w = World::new();
        let mut p = w.open("");
        p.query = " lAnd ".into();
        let v = w.view("", &p);
        assert_eq!(vec!["Favorites", "Netherlands", "Locations", "Netherlands", "Switzerland"], titles(&v.rows));
        assert_eq!("", v.options, "no Route options while searching");
        p.query = "ham".into();
        let v = w.view("", &p);
        assert_eq!(vec!["Locations", "Hamburg"], titles(&v.rows));
        assert_eq!(("Germany", Some("Hamburg")), (v.rows[1].sub.as_str(), v.places["city:81:4"].city.as_deref()));
        p.query = "us".into();
        assert_eq!(vec!["Locations", "United States"], titles(&w.view("", &p).rows), "a code finds its country");
        p.query = "Atlantis".into();
        assert_eq!(vec!["No matches"], titles(&w.view("", &p).rows));
    }

    /// The route's own location shows as picked, in the route's colour; the header names where it exits.
    #[test]
    fn a_route_shows_where_it_exits() {
        let mut w = World::new();
        let v = w.view("it", &w.open("it"));
        assert_eq!(
            ("IT route · location", "Italy", "Nord · fastest server", 2),
            (v.overline.as_str(), v.title.as_str(), v.sub.as_str(), v.hue)
        );
        assert_eq!(vec!["Italy"], v.rows.iter().filter(|r| r.on).map(|r| r.title.as_str()).collect::<Vec<_>>());
        w.setup.routes[2].loc = Location {
            pinned: Some(Server { name: "it201".into(), host: "it201.nordvpn.com".into(), ..Server::default() }),
            ..w.setup.routes[2].loc.clone()
        };
        assert_eq!("Nord · it201", w.view("it", &w.open("it")).sub);
        w.setup.routes[2].loc =
            Location { city: Some("Milan".into()), city_id: Some(15), ..Location::country("nord", 106, "IT", "Italy") };
        assert_eq!("Nord · Milan · fastest server", w.view("it", &w.open("it")).sub);
        let v = w.view("lab", &w.open("lab"));
        assert_eq!(
            ("WG route · location", "Home lab", "Your own server", true),
            (v.overline.as_str(), v.title.as_str(), v.sub.as_str(), v.mine),
            "a saved server opens on Own servers"
        );
        let v = w.view("default", &w.open("default"));
        assert_eq!(
            ("Default route", "Choose a location", "Apps that follow the default go where you pick"),
            (v.overline.as_str(), v.title.as_str(), v.sub.as_str())
        );
        assert_eq!(
            (Lead::Direct, "Direct", "No VPN: apps use your normal connection"),
            (v.rows[0].lead, v.rows[0].title.as_str(), v.rows[0].sub.as_str())
        );
    }

    /// Double VPN and Onion run over OpenVPN only: UDP unless TCP was chosen, and NordLynx can't be.
    #[test]
    fn nord_server_types_and_protocols() {
        let mut w = World::new();
        let mut p = w.open("");
        p.group = Some("legacy_double_vpn".into());
        let v = w.view("", &p);
        assert_eq!(("OpenVPN UDP", "Double VPN"), (v.protocol.as_str(), v.options.as_str()));
        assert_eq!(Some(("legacy_double_vpn".into(), Some("openvpn_udp".into()))), v.narrow);
        let lynx = &v.protocols[0];
        assert_eq!(
            ("NordLynx", "Double VPN and Onion use OpenVPN", false),
            (lynx.label.as_str(), lynx.sub.as_str(), lynx.enabled)
        );
        assert!(v.protocols[1].on && v.groups[3].on);
        assert_eq!(vec!["Loading locations…"], titles(&v.rows));
        // Specialty groups exist in a few places only: once known, just those are listed.
        w.allowed = Some(Some(offering(&["NL", "CH"], &[])));
        p.all_open = true;
        let v = w.view("", &p);
        assert_eq!(Some("openvpn_udp"), v.places["fastest"].protocol.as_deref());
        assert_eq!(
            vec!["Netherlands", "Switzerland"],
            v.rows.iter().filter(|r| r.more).map(|r| r.title.as_str()).collect::<Vec<_>>()
        );
        p.protocol("nord", "openvpn_tcp");
        assert_eq!("OpenVPN TCP", w.view("", &p).protocol);
        // Another provider has neither: its protocol is said, not chosen.
        w.accounts.insert("mullvad".into(), "test".into());
        p.provider("mullvad");
        let v = w.view("", &p);
        assert_eq!(("Mullvad", "WireGuard", true), (v.provider.as_str(), v.protocol.as_str(), v.protocols.is_empty()));
        assert!(v.groups.is_empty() && v.narrow.is_none() && !p.all_open);
        assert_eq!(Some("mullvad".to_string()), v.refresh, "no countries listed: asked for again");
        assert_eq!(vec!["Loading locations…"], titles(&v.rows));
    }

    #[test]
    fn picker_names_the_mullvad_wrapper() {
        let said = |provider: &str, disguise: &str| {
            let mut w = World::new();
            w.accounts.insert(provider.into(), "test".into());
            w.setup.opts.insert(provider.into(), [("disguise".to_string(), disguise.to_string())].into());
            let mut p = w.open("");
            p.provider(provider);
            w.view("", &p).protocol
        };
        assert_eq!("WireGuard · Shadowsocks", said("mullvad", "shadowsocks"));
        assert_eq!("WireGuard", said("mullvad", "off"));
        assert_eq!("WireGuard", said("ivpn", "shadowsocks"));
    }

    /// AirVPN's protocols are its own: a choice made for another provider never carries over, and comes back with it.
    #[test]
    fn a_protocol_belongs_to_its_provider() {
        let mut w = World::new();
        w.accounts.insert("airvpn".into(), "test".into());
        w.catalogs.insert("airvpn".into(), w.catalogs["nord"].clone());
        let at =
            Location { protocol: Some("openvpn_tcp".into()), ..Location::country("airvpn", 1, "NL", "Netherlands") };
        w.setup.routes.iter_mut().find(|r| r.id == "nl").unwrap().loc = at;
        let mut p = w.open("nl");
        let said = |v: &PickerView| (v.provider.clone(), v.protocol.clone(), v.pending.is_empty());
        let as_said = |p: &str, protocol: &str, same: bool| (p.to_string(), protocol.to_string(), same);
        let v = w.view("nl", &p);
        assert_eq!(as_said("AirVPN", "OpenVPN TCP", true), said(&v));
        assert_eq!(vec![false, false, true, false], v.protocols.iter().map(|c| c.on).collect::<Vec<_>>());
        assert_eq!(Some("openvpn_tcp"), v.places["fastest"].protocol.as_deref());
        p.protocol("airvpn", "");
        assert_eq!(as_said("AirVPN", "WireGuard", false), said(&w.view("nl", &p)));
        p.provider("nord");
        let v = w.view("nl", &p);
        assert_eq!((as_said("NordVPN", "NordLynx", true), None), (said(&v), v.places["fastest"].protocol.clone()));
        p.protocol("nord", "openvpn_udp");
        assert_eq!("OpenVPN UDP", w.view("nl", &p).protocol);
        p.provider("airvpn");
        assert_eq!(as_said("AirVPN", "OpenVPN TCP", true), said(&w.view("nl", &p)), "the route's own again");
    }

    /// The picker says it is loading, or why the list failed (with Retry), or that a server type narrowed it to nothing.
    #[test]
    fn empty_picker_says_why() {
        let failed = Fetch::Failed("NordVPN didn't answer.".into());
        let loading = ("Loading locations…".to_string(), false);
        assert_eq!(loading, no_locations(false, None, "Standard"));
        assert_eq!(loading, no_locations(false, Some(&Fetch::Loading), "Standard"));
        assert_eq!(("NordVPN didn't answer.".to_string(), true), no_locations(false, Some(&failed), "Standard"));
        let none = "No country offers P2P right now. Choose another server type in Route options.";
        assert_eq!((none.to_string(), false), no_locations(true, None, "P2P"));
        let mut w = World::new();
        let mut p = w.open("");
        p.group = Some("legacy_p2p".into());
        w.allowed = Some(Some(GroupPlaces::default()));
        let says = |v: PickerView| (v.rows[0].title.clone(), v.rows[0].action.clone());
        assert_eq!((none.to_string(), String::new()), says(w.view("", &p)));
        w.catalogs.clear();
        w.fetches.insert("nord".into(), failed);
        assert_eq!(("NordVPN didn't answer.".to_string(), "Retry".to_string()), says(w.view("", &p)));
    }

    fn nord_pin(host: &str, group: Option<&str>, key: &str) -> Location {
        let pinned = Server {
            name: host.into(),
            host: host.into(),
            ip: "203.0.113.1".into(),
            public_key: key.into(),
            ..Server::default()
        };
        Location { pinned: Some(pinned), group: group.map(String::from), ..Location::of("nord") }
    }

    /// A server type's places load, fail with a Retry of their own, or are an account's own.
    #[test]
    fn a_server_types_places_load_or_fail() {
        let mut w = World::new();
        let mut p = w.open("");
        p.group = Some("legacy_p2p".into());
        let says = |w: &World, p: &Picks| {
            let v = w.view("", p);
            assert_eq!(None, v.refresh, "the countries are here");
            (v.rows[0].title.clone(), v.rows[0].action.clone(), v.rows.len())
        };
        let is = |t: &str, retry: &str, n| (t.to_string(), retry.to_string(), n);
        assert_eq!(is("Loading locations…", "", 1), says(&w, &p));
        w.allowed = Some(None);
        assert_eq!(is("Couldn't load P2P locations.", "Retry", 1), says(&w, &p));
        p.query = "Germany".into();
        assert_eq!(is("Couldn't load P2P locations.", "Retry", 1), says(&w, &p));
        p.query.clear();
        // Saved P2P servers don't need the list.
        w.setup.favorites = vec![nord_pin("p2p", Some("legacy_p2p"), KEY), nord_pin("standard", None, KEY)];
        let v = w.view("", &p);
        assert_eq!(["Couldn't load P2P locations.", "Favorites", "p2p"], titles(&v.rows)[..]);
        assert_eq!(Some("legacy_p2p"), v.places["fav:0"].group.as_deref());
        p.group = Some(DEDICATED_IP.into());
        w.allowed = Some(Some(GroupPlaces::default()));
        assert_eq!(is("No Dedicated IP is available for this account and protocol.", "", 1), says(&w, &p));
    }

    /// A server starred before favourites kept their type is starred in its country too, under the type that lists it.
    #[test]
    fn an_older_nord_favourite_is_starred_in_its_country() {
        let mut w = World::new();
        let pin = nord_pin("p2p", None, KEY).pinned;
        w.setup.favorites =
            vec![Location { pinned: pin.clone(), ..Location::country("nord", 153, "NL", "Netherlands") }];
        w.allowed = Some(Some(offering(&["NL"], &["p2p"])));
        w.servers = Some(Ok(pin.into_iter().collect()));
        let mut p = w.open("");
        p.group = Some("legacy_p2p".into());
        (p.sheet, p.servers_open) = (Sheet::Country(153), true);
        let v = w.view("", &p);
        assert!(v.panel.iter().any(|r| r.key == "pin:0" && r.starred));
        assert!(
            w.setup.favorites[0].is_favorite(&v.places["pin:0"])
                && w.setup.favorites[0].is_favorite(&v.places["fav:0"])
        );
    }

    /// Favourites are offered under the server types that have them, by place or by server.
    #[test]
    fn nord_favourites_follow_the_server_type() {
        let double = Some("legacy_double_vpn");
        let group = GroupPlaces {
            cities: IndexMap::from([("US".to_string(), HashSet::from(["East".to_string()]))]),
            hosts: HashSet::from(["a".to_string()]),
        };
        let at = |code: &str, city: Option<&str>| Location {
            city: city.map(String::from),
            ..Location::country("nord", 1, code, code)
        };
        let fits = |l: &Location| matches_nord_group(l, double, Some(&group));
        assert!(fits(&at("US", None)) && fits(&at("US", Some("East"))));
        assert!(!fits(&at("US", Some("North"))) && !fits(&at("NL", None)));
        // Saved before the server type was: the list says whose it is.
        assert!(fits(&nord_pin("a", None, "")) && !fits(&nord_pin("b", None, "")));
        assert!(fits(&nord_pin("a", double, "")));
        assert!(!fits(&nord_pin("a", Some("legacy_standard"), "")));
        assert!(!matches_nord_group(&at("US", None), double, None), "not known yet");
        assert!(
            matches_nord_group(&at("US", None), None, None) && matches_nord_group(&Location::of("pia"), double, None)
        );
        assert!(matches_nord_group(&nord_pin("a", Some("legacy_standard"), "").favorite(), None, None));
        assert!(!matches_nord_group(&nord_pin("a", double, "").favorite(), None, None));
    }

    #[test]
    fn known_p2p_favourites_stay_while_the_list_is_down() {
        const P2P: Option<&str> = Some("legacy_p2p");
        let (tagged, route) = (nord_pin("one", P2P, KEY), nord_pin("two", P2P, KEY));
        let old = Location { group: None, ..route.clone() };
        let tcp = nord_pin("tcp", P2P, "");
        let bare = {
            let mut l = nord_pin("bare", P2P, "");
            l.pinned.as_mut().unwrap().ip.clear();
            l
        };
        let mut s = Setup {
            routes: vec![Route::new("r", route.clone())],
            favorites: vec![
                tagged.clone(),
                old.clone(),
                tcp.clone(),
                nord_pin("unknown", None, KEY),
                Location { group: Some("legacy_standard".into()), ..route },
                bare,
                Location { pinned: None, ..tagged.clone() },
            ],
            ..Setup::default()
        };
        assert_eq!(vec![&tagged, &old], saved_p2p_pins(&s, None));
        assert_eq!(vec![&tagged, &old, &tcp], saved_p2p_pins(&s, Some("openvpn_tcp")));
        s.routes.clear();
        assert_eq!(vec![&tagged], saved_p2p_pins(&s, None));
    }

    /// Protocol and blocking wait for a location, which applies only a real change; Close drops them.
    #[test]
    fn picker_applies_pending_choices_only_with_a_location() {
        assert_eq!(None, blocking_to_apply(None, true), "nothing chosen here");
        assert_eq!(None, blocking_to_apply(Some(true), true), "chosen back to what the route has");
        assert_eq!(Some(false), blocking_to_apply(Some(false), true));
        // Sent with the location only while the route stays with its provider.
        let nl = Route::new("nl", Location::country("nord", 153, "NL", "Netherlands"));
        let de = |provider: &str| Location::country(provider, 81, "DE", "Germany");
        assert_eq!(Some(false), blocking_for(&nl, &de("nord"), Some(false), true));
        assert_eq!(None, blocking_for(&nl, &de("mullvad"), Some(false), true));
        let exit = Route { ts_exit: Some("100.64.0.9".into()), ..nl.clone() };
        assert_eq!(None, blocking_for(&exit, &nl.loc, Some(false), true));
        assert_eq!("", pending_note(None, None));
        assert_eq!(
            "OpenVPN TCP: click a location to use it. Close keeps the route as it is.",
            pending_note(Some("OpenVPN TCP"), None)
        );
        let both =
            "OpenVPN TCP and NordVPN blocking off: click a location to use them. Close keeps the route as it is.";
        assert_eq!(both, pending_note(Some("OpenVPN TCP"), Some(("NordVPN", false))));
        // In the picker: the route's place stays ticked, and any location takes the protocol along.
        let w = World::new();
        let mut p = w.open("nl");
        assert_eq!("", w.view("nl", &p).pending);
        p.protocol("nord", "openvpn_tcp");
        p.blocking = Some(false);
        let v = w.view("nl", &p);
        assert_eq!((both, "OpenVPN TCP"), (v.pending.as_str(), v.protocol.as_str()));
        let b = v.blocking.unwrap();
        assert!(!b.on && b.sub.ends_with(" · click a location to use it"), "{}", b.sub);
        let ticks: Vec<_> = v.rows.iter().filter(|r| r.on).map(|r| r.title.as_str()).collect();
        assert_eq!(vec!["Netherlands"], ticks);
        assert_eq!(Some("openvpn_tcp"), v.places["fastest"].protocol.as_deref());
        assert_eq!("", w.view("", &p).pending, "a new route has nothing to change");
        p.tab(true);
        assert_eq!("", w.view("nl", &p).pending);
    }

    /// A Nord route naming NordLynx or the standard servers as Nord's API does opens on them; one these lists lack shows
    /// as Other.
    #[test]
    fn picker_opens_on_restored_nord_choices() {
        let nl = |group: Option<&str>, protocol: Option<&str>| Location {
            group: group.map(str::to_string),
            protocol: protocol.map(str::to_string),
            ..Location::country("nord", 153, "NL", "Netherlands")
        };
        let api = nl(Some("legacy_standard"), Some("wireguard_udp"));
        assert_eq!((None, None), opening(Some(&api)));
        let labels = |group, protocol| (group_label(group), protocol_label(Nord.protocols(), protocol));
        assert_eq!(("Standard", "NordLynx"), labels(None, None));
        let p2p = nl(Some("legacy_p2p"), Some("openvpn_tcp"));
        assert_eq!((p2p.group.clone(), p2p.protocol.clone()), opening(Some(&p2p)));
        assert_eq!(("Other", "Other"), labels(Some("legacy_obfuscated_servers"), Some("openvpn_xor_udp")));
        assert_eq!((None, None), opening(None));
        // The place stays ticked however the standard servers are named.
        assert!(ticked(Some(&api), &nl(None, None)));
        assert!(!ticked(Some(&p2p), &nl(None, None)));
    }

    /// A Nord server found over OpenVPN may lack a NordLynx key: under NordLynx its country is picked instead.
    #[test]
    fn picked_drops_a_pin_without_a_nordlynx_key() {
        let pinned = |provider: &str, protocol: Option<&str>, key: &str| Location {
            protocol: protocol.map(str::to_string),
            pinned: Some(Server {
                name: "x1".into(),
                host: "x1".into(),
                ip: "203.0.113.9".into(),
                public_key: key.into(),
                ..Server::default()
            }),
            ..Location::of(provider)
        };
        assert_eq!(None, picked(&pinned("nord", None, "")).pinned);
        assert!(picked(&pinned("nord", Some("openvpn_udp"), "")).pinned.is_some());
        assert!(picked(&pinned("nord", None, KEY)).pinned.is_some());
        assert!(picked(&pinned("mullvad", None, "")).pinned.is_some());
        let named = pinned("nord", None, "");
        let named = Location { pinned: named.pinned.map(|p| Server { ip: String::new(), ..p }), ..named };
        assert_eq!(named, picked(&named), "no address yet: Nord's list finds it");
    }

    /// Own servers: the tailnet's devices, online first, the saved servers, and where both are set up.
    #[test]
    fn my_servers() {
        let mut w = World::new();
        let mut p = w.open("");
        p.tab(true);
        let v = w.view("", &p);
        assert_eq!(
            vec![
                "No servers yet. Add a WireGuard, OpenVPN or Shadowsocks server, or turn on Tailscale or NetBird, in Settings."
            ],
            titles(&v.rows)
        );
        assert_eq!(("Server or device", false, ""), (v.placeholder.as_str(), v.fields, v.options.as_str()));
        w.setup.home.tailscale = true;
        w.setup.servers = vec![OwnServer {
            id: "s1".into(),
            wg: w.setup.routes[3].wg.clone(),
            ovpn: None,
            ss: None,
            forti: None,
            socks5: None,
            keyless: false,
        }];
        w.setup.routes[3].own = Some("s1".into());
        let v = w.view("lab", &p);
        assert_eq!(
            vec![
                "Tailscale exit node",
                "Connect and sign in to Tailscale to see your devices.",
                "Saved servers",
                "Home lab",
                "Add or manage servers in Settings."
            ],
            titles(&v.rows)
        );
        assert_eq!(("WireGuard", "WG", true), (v.rows[3].sub.as_str(), v.rows[3].code.as_str(), v.rows[3].on));
        w.vpn.ts_exit_nodes = vec![node("nas", "100.101.1.2", false), node("pi", "100.101.1.3", true)];
        w.setup.routes.push(Route {
            ts_exit: Some("100.101.1.3".into()),
            ts_name: Some("pi".into()),
            ..Route::new("ts", Location::default())
        });
        let v = w.view("ts", &p);
        assert_eq!(
            vec!["Tailscale exit node", "One exit node at a time. Choosing another replaces pi.", "pi", "nas"],
            titles(&v.rows)[..4]
        );
        assert_eq!(
            ("100.101.1.3 · online", true, true, 0, 2),
            (v.rows[2].sub.as_str(), v.rows[2].online, v.rows[2].on, v.rows[2].i, v.rows[2].n)
        );
        assert_eq!("Tailscale exit node", v.sub);
        // An exit left with a Via isn't the one replaced.
        w.setup.routes.last_mut().unwrap().via = Some("nl".into());
        assert_eq!(vec!["Tailscale exit node", "pi", "nas"], titles(&w.view("lab", &p).rows)[..3]);
        w.setup.routes.last_mut().unwrap().via = None;
        // A device the tailnet hasn't listed can be typed; one it lists, by name or address, isn't offered twice.
        p.query = "100.100.7.7".into();
        let v = w.view("ts", &p);
        assert_eq!(vec!["Tailscale exit node", "Use 100.100.7.7"], titles(&v.rows));
        assert_eq!((PickKind::Typed, "100.100.7.7"), (v.rows[1].kind, v.rows[1].key.as_str()));
        p.query = "PI".into();
        assert_eq!(vec!["Tailscale exit node", "pi"], titles(&w.view("ts", &p).rows));
        p.query = "wireguard".into();
        assert_eq!(
            vec!["Tailscale exit node", "Use wireguard", "Saved servers", "Home lab"],
            titles(&w.view("ts", &p).rows),
            "saved servers are found by their kind"
        );
        p.query = "nothing here!".into();
        assert_eq!(vec!["No matches"], titles(&w.view("ts", &p).rows));
        // While a profile not in use is edited, another live exit keeps this one from being chosen.
        p.query.clear();
        w.setup.profile = Some("Work".into());
        p.ts_note = Some(lock_note(&w.setup, &w.setup.routes[4]));
        let v = w.view("ts", &p);
        assert_eq!(
            (
                "Work uses the Tailscale exit pi. Tailscale uses one exit node at a time: pick that one here, or this one once this profile is in use.",
                true
            ),
            (v.rows[0].title.as_str(), v.rows[0].on)
        );
        // A saved server found by typing can be refused too.
        p.query = "wireguard".into();
        p.ts_note = Some("why not".into());
        assert_eq!("why not", w.view("ts", &p).rows[0].title);
        // So can a place, on the other tab; what was refused here isn't said there.
        p.tab(false);
        assert_ne!(PickKind::Note, w.view("ts", &p).rows[0].kind);
        p.ts_note = Some("why not".into());
        assert_eq!("why not", w.view("ts", &p).rows[0].title);
    }

    /// No provider signed in: Add a provider, or Direct for a default; servers of your own open Own servers.
    #[test]
    fn no_provider_signed_in() {
        let mut w = World::new();
        w.accounts.clear();
        let p = w.open("default");
        assert!(!p.mine);
        let v = w.view("default", &p);
        assert_eq!(vec!["Direct", "No providers signed in. Sign in to browse their locations."], titles(&v.rows));
        assert_eq!(("Add a provider", false, ""), (v.rows[1].action.as_str(), v.fields, v.options.as_str()));
        w.setup.home.tailscale = true;
        assert!(w.open("default").mine);
        w.setup.home.tailscale = false;
        w.setup.servers = vec![OwnServer {
            id: "s1".into(),
            wg: w.setup.routes[3].wg.clone(),
            ovpn: None,
            ss: None,
            forti: None,
            socks5: None,
            keyless: false,
        }];
        assert!(w.open("").mine);
    }

    /// Route options: a provider's own blocking for this route, off while unbraid's filter replaces it.
    #[test]
    fn route_options_and_blocking() {
        let mut w = World::new();
        w.accounts.insert("mullvad".into(), "test".into());
        w.catalogs.insert("mullvad".into(), nord_countries());
        w.setup.routes.push(Route {
            hue: 4,
            ..Route::new(
                "se",
                Location { region: Some("se-got".into()), ..Location::country("mullvad", 1, "SE", "Sweden") },
            )
        });
        let v = w.view("se", &w.open("se"));
        assert_eq!(("Mullvad", "Protection off"), (v.provider.as_str(), v.options.as_str()));
        let b = v.blocking.unwrap();
        assert_eq!(("Mullvad blocking", false, true), (b.title.as_str(), b.on, b.enabled));
        assert!(b.sub.ends_with(" · as set for Mullvad in Settings"), "{}", b.sub);
        w.setup.routes[4].filter = Some(true);
        let v = w.view("se", &w.open("se"));
        assert_eq!(("Protection on", true), (v.options.as_str(), v.blocking.as_ref().unwrap().on));
        assert!(v.blocking.unwrap().sub.ends_with(" · for this route only"));
        w.setup.prefs.filter = crate::model::Filter {
            id: Some("nextdns".into()),
            value: "abc123".into(),
            routes: true,
            ..Default::default()
        };
        let v = w.view("se", &w.open("se"));
        let b = v.blocking.unwrap();
        assert_eq!(
            ("Protection off", "Off while unbraid's filter is on for VPN routes", false, false),
            (v.options.as_str(), b.sub.as_str(), b.on, b.enabled)
        );
        // A new route has no blocking of its own yet; a provider with none offers App settings.
        assert_eq!(None, w.view("", &w.open("")).blocking);
        let mut p = w.open("");
        p.provider("mullvad");
        assert_eq!("App settings", w.view("", &p).options);
    }

    /// A stale favourite isn't listed; two that are the same place show once.
    #[test]
    fn favourites_once_and_fresh() {
        let mut w = World::new();
        w.setup.favorites.push(Location {
            group: Some("legacy_p2p".into()),
            ..Location::country("nord", 228, "US", "United States")
        });
        w.setup.favorites.push(Location {
            pinned: Some(Server { name: "nl9".into(), ..Server::default() }),
            ..Location::of("nord")
        });
        let v = w.view("", &w.open(""));
        assert_eq!(
            vec!["Fastest anywhere", "Favorites", "United States", "Italy", "Netherlands", "All countries"],
            titles(&v.rows)
        );
    }
}
