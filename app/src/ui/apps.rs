//! The Apps page: which apps go out through which route. The installed apps as a table (search, filter by exit, sort
//! by any column); the selected app's route choices in the panel beside it, and in its menu at a right click.

use crate::ui::stats::bytes_text;
use std::cmp::Reverse;
use std::collections::HashMap;

use crate::APP;
use crate::model::{BLOCK, DIRECT, Prefs, Route, Setup, take_graphemes};

/// An app the Apps page lists, by `pkg`: the key the setup routes it by (a desktop entry's id, or a program's path).
/// `routable`: the engine can tell its traffic apart (not a script, an interpreter or an AppImage,
/// [`crate::apps::unroutable`]). `group`: the apps it runs as one program with, itself included, in the order that
/// picks which leads (LibreOffice's Writer and Calc, a browser and its web apps); empty for an app on its own.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AppInfo {
    pub pkg: String,
    pub label: String,
    pub system: bool,
    pub routable: bool,
    pub group: Vec<String>,
    /// "App", "Flatpak", "Snap", or "Program" for one added by its file.
    pub kind: &'static str,
}

impl AppInfo {
    /// An app on its own, routable, of kind "App".
    pub fn new(pkg: &str, label: &str) -> Self {
        AppInfo { pkg: pkg.into(), label: label.into(), system: false, routable: true, group: vec![], kind: "App" }
    }

    /// The app whose route this one takes in `s`: the first of its group with a route there, when that isn't itself.
    pub fn follows(&self, s: &Setup) -> Option<&str> {
        self.group.iter().find(|k| s.apps.contains_key(k.as_str())).filter(|k| **k != self.pkg).map(String::as_str)
    }
}

/// The column the table sorts by.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Sort {
    #[default]
    Name,
    Kind,
    Route,
    Today,
}

impl Sort {
    /// The columns in their order: a head's index is its column.
    pub const ALL: [Sort; 4] = [Sort::Name, Sort::Kind, Sort::Route, Sort::Today];

    fn label(self) -> &'static str {
        match self {
            Sort::Name => "Name",
            Sort::Kind => "Kind",
            Sort::Route => "Route",
            Sort::Today => "Today",
        }
    }
}

/// What the page keeps while it shows: the search, the exit filter, whether system apps show, the order and the
/// selected app. The Websites list keeps one of its own, without the order and the system apps.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Table {
    pub query: String,
    /// The exit the table is narrowed to: a route's id, [`DIRECT`], [`BLOCK`], or "" for apps without one yet; none for
    /// all.
    pub filter: Option<String>,
    pub system: bool,
    pub sort: Sort,
    /// The other way round.
    pub down: bool,
    pub selected: Option<String>,
}

impl Table {
    /// A column head: sorts by it, or the other way round when it already does.
    pub fn sort_by(&mut self, s: Sort) {
        if s == self.sort {
            self.down = !self.down;
        } else {
            self.sort = s;
            self.down = false;
        }
    }

    /// The arrow keys walk the table, as in any desktop list: `by` rows on from the selected one, or the first.
    pub fn step(&mut self, rows: &[&str], by: i32) {
        let at = rows.iter().position(|key| self.selected.as_deref() == Some(*key));
        let i = at.map_or(0, |at| (at as i32 + by).clamp(0, rows.len() as i32 - 1) as usize);
        if let Some(key) = rows.get(i) {
            self.selected = Some(key.to_string());
        }
    }

    /// Another profile shown: a filter by the last one's exits starts over; the search stays.
    pub fn viewed(&mut self) {
        self.filter = None;
    }

    /// The page's own entry clicked again: the selection and the filter go; with neither, true, and the table goes
    /// back to its top.
    pub fn reselected(&mut self) -> bool {
        if self.selected.is_none() && self.filter.is_none() {
            return true;
        }
        self.selected = None;
        self.filter = None;
        false
    }

    /// Another page shows: the selection goes; the search, the filters and the order are still there on coming back.
    pub fn left(&mut self) {
        self.selected = None;
    }

    /// A program just added: shown and selected, whatever the search and the filter would leave out.
    pub fn added(&mut self, key: &str) {
        self.query.clear();
        self.filter = None;
        self.selected = Some(key.into());
    }
}

/// An exit filter: a route's chip (a dot in its colour), "Not set" (no dot), Direct or Block (their glyphs).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ExitChip {
    /// What the filter becomes: a route's id, "" for apps without an exit, [`DIRECT`] or [`BLOCK`].
    pub id: String,
    pub label: String,
    /// The route's colour; -1 for none.
    pub hue: i32,
    pub direct: bool,
    pub block: bool,
    pub on: bool,
}

/// A column head: its words with the order's arrow, what a click on it does, and whether the table sorts by it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ColumnHead {
    pub text: String,
    pub label: String,
    pub on: bool,
}

/// A row of the table.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AppRow {
    pub key: String,
    pub label: String,
    /// The initial its icon shows without a picture.
    pub letter: String,
    pub kind: String,
    /// "Not set", in place of the route's mark, while the app has no exit (an empty profile's default); "" otherwise.
    pub unset: String,
    /// The route it goes out through, as its mark: the code, the colour (-1: Direct's), filled for the app's own
    /// choice and outlined when it follows the default or another app, Direct's or Block's glyph.
    pub code: String,
    /// Two slashes in its mark: it goes through another route first.
    pub via: bool,
    pub hue: i32,
    pub filled: bool,
    pub direct: bool,
    pub block: bool,
    /// Beside the mark: "Runs as Firefox", "Default only", a route that no longer exists, or "".
    pub note: String,
    /// Today's data, "—" for none; "" while statistics are off.
    pub today: String,
}

/// Where the selected app or website can go: a tile in the panel, a row of the app's menu.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RouteChoice {
    /// The route's id, [`DIRECT`], [`BLOCK`], or "" to follow the default.
    pub id: String,
    pub name: String,
    /// The tile's second line: "Default · Nord", the city or who carries it; "No VPN" for Direct; "No traffic" for
    /// Block; the default's name for Follow default.
    pub sub: String,
    /// The menu's words: the name, with "(default)" after the default route's.
    pub menu: String,
    pub code: String,
    /// Two slashes in its mark: it goes through another route first.
    pub via: bool,
    /// The route's colour; -1 for Direct and Block.
    pub hue: i32,
    pub direct: bool,
    pub block: bool,
    /// What the app chose; an app that chose nothing follows the default.
    pub on: bool,
}

/// An app that runs as the selected one, and so takes its route.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AlsoRow {
    pub key: String,
    pub label: String,
    pub letter: String,
    /// "runs as Spotify".
    pub note: String,
}

/// The selected app, in the panel beside the table and in its right-click menu. `key` is "" with none selected.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AppDetail {
    pub key: String,
    pub label: String,
    pub letter: String,
    /// The program it runs, else its key.
    pub program: String,
    /// What Copy program path copies: the program, "" when it isn't known.
    pub copy: String,
    /// The app it runs as, whose route it takes ("" when it can have its own), and what the panel and the menu say.
    pub leader: String,
    pub leader_note: String,
    pub leader_menu: String,
    pub show_leader: String,
    /// It can only follow the default route: the engine can't tell its traffic apart.
    pub default_only: bool,
    /// What it can choose: Follow default, the routes of the profile shown (the default's first: a choice that stays when
    /// the default changes), then Direct and Block; none when it can't have its own.
    pub choices: Vec<RouteChoice>,
    /// It can go to a new route as well.
    pub can_add: bool,
    /// Why it has no other choice, or what Block means for it; "" else.
    pub note: String,
    /// The apps that take its route.
    pub also: Vec<AlsoRow>,
    /// The switch for a Direct app's lookups, offered while unbraid's filter is set: its line, and its state.
    pub lookups: bool,
    pub lookups_sub: String,
    pub lookups_on: bool,
    /// Today's data and where it went; "" while statistics are off.
    pub today: String,
}

/// What the Apps page shows.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AppsView {
    /// The overline: "14 installed · 4 routed · 2 direct · 1 blocked".
    pub counts: String,
    /// The installed apps may be read. Until then the page asks, and lists nothing.
    pub disclosed: bool,
    /// While a profile not in use is shown: which, and which is ("" otherwise).
    pub editing: String,
    /// What the shown profile needs before it can be used ("" for nothing).
    pub editing_hint: String,
    /// The buttons under it: back to the profile in use, and Use the shown one ("" while it can't be used).
    pub back_label: String,
    pub use_label: String,
    pub query: String,
    /// The filters: All, the exits' chips, System.
    pub all: bool,
    pub chips: Vec<ExitChip>,
    pub system: bool,
    pub heads: Vec<ColumnHead>,
    /// Statistics are recorded: the Today column, and today's data in the panel.
    pub stats: bool,
    pub rows: Vec<AppRow>,
    /// With no rows, why ("" otherwise), and the button that brings apps back ("" for none): the system apps with
    /// `empty_system`, else every exit's.
    pub empty: String,
    pub empty_action: String,
    pub empty_system: bool,
    pub selected: String,
    /// The selected app's row, -1 when it has none.
    pub selected_index: i32,
    pub detail: AppDetail,
}

/// Why the list shows nothing, and the button that brings apps back ("" for none): `query` typed, `filter` the exit it
/// is narrowed to by name, `hidden` matching system apps left out.
fn empty_apps(query: &str, filter: Option<&str>, hidden: usize) -> (String, &'static str) {
    match filter {
        _ if hidden == 1 => ("1 system app matches. System apps are hidden.".into(), "Show system apps"),
        _ if hidden > 1 => (format!("{hidden} system apps match. System apps are hidden."), "Show system apps"),
        Some("") if query.is_empty() => ("Every app has a route.".into(), "Show all"),
        Some(f) if query.is_empty() => (format!("No apps use {f}."), "Show all"),
        Some("") => (format!("No apps match \"{query}\"."), "Show all"),
        Some(f) => (format!("No apps on {f} match \"{query}\"."), "Show all"),
        None if !query.is_empty() => (format!("No apps match \"{query}\"."), ""),
        None => ("No apps".into(), ""),
    }
}

/// What Block means for an app, where that isn't plain: what goes around the engine, or comes from another program.
const BLOCK_NOTE: &str = "Block: this app can't connect to anything through unbraid while unbraid is connected. Devices \
                          on your local network and another VPN's networks stay reachable, and names it asks the \
                          system for may still be looked up. Paused or disconnected, unbraid blocks nothing.";

/// The exit a list is narrowed to; one no longer `offered` (its route went) filters nothing.
pub(super) fn narrowed<'a>(setup: &Setup, offered: &[&Route], filter: Option<&'a str>) -> Option<&'a str> {
    filter.filter(|f| {
        [DIRECT, BLOCK].contains(f)
            || (f.is_empty() && setup.default_route.is_empty())
            || offered.iter().any(|r| r.id == *f)
    })
}

/// The exits' filters, `filter` the one on: the routes `offered`, Not set where it applies (`unset`), Direct and Block.
pub(super) fn exits(offered: &[&Route], filter: Option<&str>, unset: bool) -> Vec<ExitChip> {
    let chip = |id: &str, label: &str| ExitChip {
        id: id.into(),
        label: label.into(),
        hue: -1,
        direct: id == DIRECT,
        block: id == BLOCK,
        on: filter == Some(id),
    };
    let routes = offered.iter().map(|r| {
        let code = r.code();
        // Two routes with one country code are told apart by provider (NordVPN NL, Mullvad NL), or by name when that is
        // the same too (two servers of the user's own, or two a provider's routes are pinned to).
        let alike: Vec<_> = offered.iter().filter(|o| o.id != r.id && o.code() == code).collect();
        let label = if alike.is_empty() {
            code
        } else if alike.iter().any(|o| o.source() == r.source()) {
            format!("{code} · {}", r.choice_name())
        } else {
            format!("{code} · {}", r.source())
        };
        ExitChip { hue: r.hue, ..chip(&r.id, &label) }
    });
    routes.chain(unset.then(|| chip("", "Not set"))).chain([chip(DIRECT, "Direct"), chip(BLOCK, "Block")]).collect()
}

/// What an app or a website can be given, `on` what it has: the routes `offered`, the default's first, then Direct and
/// Block.
pub(super) fn choices(setup: &Setup, offered: &[&Route], on: Option<&str>) -> Vec<RouteChoice> {
    let mut routes = offered.to_vec();
    routes.sort_by_key(|r| r.id != setup.default_route);
    let routes = routes.into_iter().map(|r| {
        let default = r.id == setup.default_route;
        RouteChoice {
            id: r.id.clone(),
            name: r.choice_name(),
            sub: if default {
                format!("Default · {}", r.source())
            } else {
                r.loc.city.clone().unwrap_or_else(|| r.source())
            },
            menu: if default { format!("{} (default)", r.choice_name()) } else { r.choice_name() },
            code: r.code(),
            via: r.via.is_some(),
            hue: r.hue,
            on: on == Some(&r.id),
            ..RouteChoice::default()
        }
    });
    let built_in = [(DIRECT, "Direct", "No VPN"), (BLOCK, "Block", "No traffic")].map(|(id, name, sub)| RouteChoice {
        id: id.into(),
        name: name.into(),
        sub: sub.into(),
        menu: name.into(),
        code: String::new(),
        via: false,
        hue: -1,
        direct: id == DIRECT,
        block: id == BLOCK,
        on: on == Some(id),
    });
    routes.chain(built_in).collect()
}

/// The page: `apps` as `setup` routes them (the profile shown, `viewing`, or the one in use for none), each app's data
/// `today` while statistics are recorded, and the page's own `table`. `program_of` names the program an app runs
/// ([`crate::apps::program_of`]).
pub fn view(
    apps: &[AppInfo],
    setup: &Setup,
    viewing: Option<&str>,
    disclosed: bool,
    today: &HashMap<String, i64>,
    table: &Table,
    program_of: impl Fn(&str) -> Option<String>,
) -> AppsView {
    let stats = setup.prefs.stats;
    let draft = viewing.is_some() && viewing != setup.profile.as_deref();
    let place = |a: &AppInfo| setup.route_of(a.follows(setup).unwrap_or(&a.pkg));
    let name_of = |id: &str| if id.is_empty() { String::new() } else { setup.route_name(id) };
    let label_of = |key: &str| apps.iter().find(|a| a.pkg == key).map_or(key, |a| a.label.as_str()).to_string();
    let on = |id: &str| apps.iter().filter(|a| setup.apps.get(&a.pkg).is_some_and(|r| r == id)).count();
    let (direct, blocked) = (on(DIRECT), on(BLOCK));
    let routed = apps.iter().filter(|a| setup.apps.contains_key(&a.pkg)).count() - direct - blocked;
    let blocked = if blocked > 0 { format!(" · {blocked} blocked") } else { String::new() };

    let (editing, editing_hint, back_label, use_label) = match viewing.filter(|_| draft) {
        Some(v) => (
            format!(
                "Editing {v} · not in use. {}",
                setup.profile.as_ref().map_or_else(|| "No profile is in use.".into(), |p| format!("{p} is in use."))
            ),
            if setup.default_route.is_empty() { "Choose a default route on Routes".into() } else { String::new() },
            format!("Back to {}", setup.profile.as_deref().unwrap_or("current setup")),
            if setup.default_route.is_empty() { String::new() } else { format!("Use {v}") },
        ),
        None => Default::default(),
    };

    // Only the routes the profile shown lists: another one's would be added to it by a choice here.
    let offered = setup.offered(viewing);
    let filter = narrowed(setup, &offered, table.filter.as_deref());
    let chips = exits(&offered, filter, setup.default_route.is_empty());

    let heads = Sort::ALL
        .into_iter()
        .filter(|s| stats || *s != Sort::Today)
        .map(|s| {
            let on = s == table.sort;
            let arrow = match (on, table.down) {
                (false, _) => "",
                (true, false) => " ▲",
                (true, true) => " ▼",
            };
            ColumnHead {
                text: format!("{}{arrow}", s.label().to_uppercase()),
                label: format!("Sort by {}", s.label()),
                on,
            }
        })
        .collect();

    let query = table.query.trim().to_lowercase();
    let (shown, hidden): (Vec<&AppInfo>, Vec<&AppInfo>) = apps
        .iter()
        .filter(|a| {
            filter.is_none_or(|f| place(a) == f)
                && (query.is_empty()
                    || a.label.to_lowercase().contains(&query)
                    || a.pkg.to_lowercase().contains(&query))
        })
        .partition(|a| table.system || !a.system || setup.apps.contains_key(&a.pkg));
    let (empty, empty_action) = if shown.is_empty() {
        empty_apps(table.query.trim(), filter.map(name_of).as_deref(), hidden.len())
    } else {
        Default::default()
    };
    let keys: Vec<_> = shown
        .iter()
        .map(|a| {
            let label = a.label.to_lowercase();
            match table.sort {
                Sort::Name => (String::new(), Reverse(0), label),
                Sort::Kind => (a.kind.to_string(), Reverse(0), label),
                Sort::Route => (name_of(&place(a)).to_lowercase(), Reverse(0), label),
                Sort::Today => (String::new(), Reverse(today.get(&a.pkg).copied().unwrap_or(0)), label),
            }
        })
        .collect();
    let mut order: Vec<usize> = (0..shown.len()).collect();
    // Stable either way round: apps alike keep the list's order.
    order.sort_by(|&i, &j| if table.down { keys[j].cmp(&keys[i]) } else { keys[i].cmp(&keys[j]) });

    let rows: Vec<AppRow> = order
        .into_iter()
        .map(|i| {
            let a = shown[i];
            let follows = a.follows(setup);
            let current = setup.route_of(follows.unwrap_or(&a.pkg));
            let route = setup.route(Some(&current));
            // An empty profile has no default route yet: its unassigned apps have no exit.
            let unset = if current.is_empty() { "Not set".into() } else { String::new() };
            // An app that runs as another takes that one's route; one that can't be told apart only the default.
            let note = match follows {
                Some(o) => format!("Runs as {}", label_of(o)),
                None if !a.routable => "Default only".into(),
                None if route.is_none() && ![DIRECT, BLOCK, ""].contains(&current.as_str()) => {
                    setup.route_name(&current)
                }
                None => String::new(),
            };
            AppRow {
                key: a.pkg.clone(),
                label: a.label.clone(),
                letter: letter(&a.label),
                kind: a.kind.into(),
                unset,
                code: route.map_or_else(|| "··".into(), Route::code),
                via: route.is_some_and(|r| r.via.is_some()),
                hue: route.map_or(-1, |r| r.hue),
                filled: setup.apps.contains_key(&a.pkg),
                direct: current == DIRECT,
                block: current == BLOCK,
                note,
                today: if stats {
                    today.get(&a.pkg).map_or_else(|| "—".into(), |b| bytes_text(*b))
                } else {
                    String::new()
                },
            }
        })
        .collect();

    let selected = table.selected.clone().unwrap_or_default();
    let selected_index = rows.iter().position(|r| r.key == selected).map_or(-1, |i| i as i32);
    let detail = apps.iter().find(|a| a.pkg == selected).map(|a| {
        let follows = a.follows(setup);
        let explicit = setup.apps.get(&a.pkg);
        let current = setup.route_of(follows.unwrap_or(&a.pkg));
        let program = program_of(&a.pkg);
        let own_route = follows.is_none() && a.routable;
        let mut d = AppDetail {
            key: a.pkg.clone(),
            label: a.label.clone(),
            letter: letter(&a.label),
            program: program.clone().unwrap_or_else(|| a.pkg.clone()),
            copy: program.unwrap_or_default(),
            default_only: follows.is_none() && !a.routable,
            today: match today.get(&a.pkg) {
                _ if !stats => String::new(),
                Some(b) if current == BLOCK => bytes_text(*b),
                Some(b) => {
                    let to = setup.route(Some(&current)).map_or_else(
                        || if current == DIRECT { "your own connection".into() } else { "the default route".into() },
                        Route::choice_name,
                    );
                    format!("{} through {to}", bytes_text(*b))
                }
                None => "No traffic yet today".into(),
            },
            ..AppDetail::default()
        };
        if let Some(o) = follows.map(label_of) {
            d.leader = follows.unwrap_or_default().into();
            d.leader_note = format!("Takes {o}'s route: it runs as {o}, and {APP} can't tell their traffic apart.");
            d.leader_menu = format!("Takes {o}'s route");
            d.show_leader = format!("Show {o}");
        }
        if own_route {
            let default = setup.route(Some(&setup.default_route));
            let to = name_of(&setup.default_route);
            d.choices = vec![RouteChoice {
                id: String::new(),
                name: "Follow default".into(),
                menu: if to.is_empty() { "Follow default".into() } else { format!("Follow default ({to})") },
                sub: if to.is_empty() { "Not set yet".into() } else { to },
                code: default.map_or_else(|| "··".into(), Route::code),
                via: default.is_some_and(|r| r.via.is_some()),
                hue: default.map_or(-1, |r| r.hue),
                direct: setup.default_route == DIRECT,
                block: false,
                on: explicit.is_none(),
            }];
            d.choices.extend(choices(setup, &offered, explicit.map(String::as_str)));
            d.note = if current == BLOCK { BLOCK_NOTE.into() } else { String::new() };
            d.can_add = true;
            if let Some(why) = setup.stays_direct(&a.pkg) {
                d.can_add = false;
                d.choices.retain(|c| c.id == DIRECT);
                d.note = why;
            }
            d.also = apps
                .iter()
                .filter(|f| f.follows(setup) == Some(a.pkg.as_str()))
                .map(|f| AlsoRow {
                    key: f.pkg.clone(),
                    label: f.label.clone(),
                    letter: letter(&f.label),
                    note: format!("runs as {}", a.label),
                })
                .collect();
            // A Direct app's lookups: outside unbraid (the computer's DNS) or through it, with unbraid's filter. A setting of
            // every profile, so not offered while editing a profile not in use.
            let f = &setup.prefs.filter;
            let servers: Vec<String> = f.servers().into_iter().map(|d| d.name).collect();
            if !servers.is_empty() && explicit.is_some_and(|r| r == DIRECT) && !draft {
                d.lookups = true;
                d.lookups_on = f.through(&a.pkg);
                d.lookups_sub = if d.lookups_on {
                    format!("Through {APP}, with {}. The app can see a VPN is on", servers.join(", "))
                } else {
                    format!("Outside {APP}, with the computer's DNS")
                };
            }
        }
        d
    });

    AppsView {
        counts: format!("{} installed · {routed} routed · {direct} direct{blocked}", apps.len()),
        disclosed,
        editing,
        editing_hint,
        back_label,
        use_label,
        query: table.query.clone(),
        all: filter.is_none(),
        chips,
        system: table.system,
        heads,
        stats,
        rows,
        empty,
        empty_system: !hidden.is_empty(),
        empty_action: empty_action.into(),
        selected,
        selected_index,
        detail: detail.unwrap_or_default(),
    }
}

/// The switch of a Direct app's lookups: its filtering flips, and a choice equal to every Direct app's is dropped.
pub fn filter_lookups(p: &Prefs, pkg: &str) -> Prefs {
    let on = p.filter.through(pkg);
    let mut f = p.filter.clone();
    if !on == f.direct_apps {
        f.apps.shift_remove(pkg);
    } else {
        f.apps.insert(pkg.into(), !on);
    }
    Prefs { filter: f, ..p.clone() }
}

/// The initial an app's icon shows without a picture.
fn letter(label: &str) -> String {
    take_graphemes(label, 1).to_uppercase()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Filter, Location, OwnServer, Profile, Server, Socks5Profile, WgPeer};

    const KEY: &str = "5p4RkybdRU5uaDi90eu4KZPTFif0lKCg4Qp6t1c4F30=";

    fn app(pkg: &str, label: &str) -> AppInfo {
        AppInfo::new(pkg, label)
    }

    fn in_group(pkg: &str, label: &str, group: &[&str]) -> AppInfo {
        AppInfo { group: group.iter().map(|g| g.to_string()).collect(), ..app(pkg, label) }
    }

    /// The set-up app the approved screenshots show: provider routes, a WireGuard server, desktop apps on routes and
    /// Direct, after the list was read (Private Browsing's and Tool's routes went: one runs as Firefox, one is a script).
    fn setup() -> Setup {
        let lab = WgPeer::new(
            "Home lab",
            KEY,
            vec!["10.8.0.2/32".into()],
            KEY,
            "203.0.113.7:51820",
            vec!["0.0.0.0/0".into()],
        );
        let route = |id: &str, loc: Location, hue: i32| Route { hue, ..Route::new(id, loc) };
        let mut s = Setup {
            routes: vec![
                route("nl", Location::country("nord", 153, "NL", "Netherlands"), 0),
                route("us", Location::country("nord", 228, "US", "United States"), 1),
                route("it", Location::country("nord", 106, "IT", "Italy"), 2),
                Route { wg: Some(lab), ..route("lab", Location::default(), 3) },
            ],
            default_route: "nl".into(),
            profiles: vec![
                Profile::with_apps("Work", "nl", &[("firefox-private", "it")]),
                Profile::with_apps("Home", "nl", &[("firefox", "us")]),
            ],
            added: vec!["lab".into()],
            ..Setup::default()
        };
        for (k, v) in [
            ("firefox", "us"),
            ("spotify", "it"),
            ("org.gnome.Terminal", DIRECT),
            ("thunderbird", "us"),
            ("discord", "it"),
            ("code", DIRECT),
        ] {
            s.apps.insert(k.into(), v.into());
        }
        s.prefs.stats = true;
        s
    }

    fn apps() -> Vec<AppInfo> {
        let firefox = ["alacarte-made-1", "firefox", "firefox-private"];
        let office = ["libreoffice-startcenter", "libreoffice-writer"];
        vec![
            in_group("alacarte-made-1", "Browser", &firefox),
            app("chromium", "Chromium"),
            app("discord", "Discord"),
            in_group("firefox", "Firefox", &firefox),
            app("org.gimp.GIMP", "GIMP"),
            in_group("libreoffice-startcenter", "LibreOffice", &office),
            in_group("libreoffice-writer", "LibreOffice Writer", &office),
            in_group("firefox-private", "Private Browsing", &firefox),
            app("signal-desktop", "Signal"),
            app("spotify", "Spotify"),
            AppInfo { routable: false, ..app("steam", "Steam") },
            app("org.gnome.Terminal", "Terminal"),
            app("thunderbird", "Thunderbird"),
            AppInfo { routable: false, ..app("org.example.Tool", "Tool") },
            app("code", "Visual Studio Code"),
        ]
    }

    fn today() -> HashMap<String, i64> {
        [
            ("chromium", 16_000_000),
            ("discord", 4_000_000),
            ("firefox", 25_000_000),
            ("signal-desktop", 2_000_000),
            ("spotify", 10_000_000),
            ("thunderbird", 6_000_000),
        ]
        .into_iter()
        .map(|(k, v)| (k.to_string(), v))
        .collect()
    }

    fn program(key: &str) -> Option<String> {
        Some(format!("/tmp/unbraid-ui-test/opt/{key}/{key}"))
    }

    fn page(table: &Table) -> AppsView {
        view(&apps(), &setup(), None, true, &today(), table, program)
    }

    fn selected(key: &str) -> Table {
        Table { selected: Some(key.into()), ..Table::default() }
    }

    fn row<'a>(v: &'a AppsView, key: &str) -> &'a AppRow {
        v.rows.iter().find(|r| r.key == key).unwrap()
    }

    fn keys(v: &AppsView) -> Vec<&str> {
        v.rows.iter().map(|r| r.key.as_str()).collect()
    }

    /// The first of a group with a route leads it; the others take its route, the leader keeps its own.
    #[test]
    fn the_first_routed_app_of_a_group_leads() {
        let s = setup();
        let firefox = &apps()[3];
        let private = &apps()[7];
        assert_eq!(None, firefox.follows(&s));
        assert_eq!(Some("firefox"), private.follows(&s));
        assert_eq!(Some("firefox"), apps()[0].follows(&s), "Browser sorts first in the group, but has no route");
        let work = s.use_profile("Work");
        assert_eq!(None, private.follows(&work), "in Work only Private Browsing has a route: it leads");
        assert_eq!(Some("firefox-private"), firefox.follows(&work));
        assert_eq!(None, apps()[5].follows(&s), "a group without a route has no leader");
        assert_eq!(None, app("chromium", "Chromium").follows(&s));
    }

    /// The table as the approved screenshot has it: every installed app by name, its route's mark and today's data.
    #[test]
    fn the_table_lists_every_app_with_its_route() {
        let v = page(&Table::default());
        assert_eq!("15 installed · 4 routed · 2 direct", v.counts);
        assert_eq!(
            vec![
                "alacarte-made-1",
                "chromium",
                "discord",
                "firefox",
                "org.gimp.GIMP",
                "libreoffice-startcenter",
                "libreoffice-writer",
                "firefox-private",
                "signal-desktop",
                "spotify",
                "steam",
                "org.gnome.Terminal",
                "thunderbird",
                "org.example.Tool",
                "code"
            ],
            keys(&v)
        );
        let firefox = row(&v, "firefox");
        assert_eq!(
            ("US", 1, true, false, "", "25 MB"),
            (
                firefox.code.as_str(),
                firefox.hue,
                firefox.filled,
                firefox.direct,
                firefox.note.as_str(),
                firefox.today.as_str()
            )
        );
        let private = row(&v, "firefox-private");
        assert_eq!(
            ("US", false, "Runs as Firefox", "—"),
            (private.code.as_str(), private.filled, private.note.as_str(), private.today.as_str())
        );
        assert_eq!("Runs as Firefox", row(&v, "alacarte-made-1").note);
        let steam = row(&v, "steam");
        assert_eq!(
            ("NL", 0, false, "Default only"),
            (steam.code.as_str(), steam.hue, steam.filled, steam.note.as_str())
        );
        assert_eq!("Default only", row(&v, "org.example.Tool").note);
        let terminal = row(&v, "org.gnome.Terminal");
        assert_eq!(("··", -1, true, true), (terminal.code.as_str(), terminal.hue, terminal.filled, terminal.direct));
        let writer = row(&v, "libreoffice-writer");
        assert_eq!(
            ("NL", false, ""),
            (writer.code.as_str(), writer.filled, writer.note.as_str()),
            "a group with no route: the default, no note"
        );
        assert_eq!(
            ("C", "App", ""),
            (
                row(&v, "chromium").letter.as_str(),
                row(&v, "chromium").kind.as_str(),
                row(&v, "chromium").unset.as_str()
            )
        );
        assert_eq!(
            vec!["NAME ▲", "KIND", "ROUTE", "TODAY"],
            v.heads.iter().map(|h| h.text.as_str()).collect::<Vec<_>>()
        );
        assert_eq!(("Sort by Name", true), (v.heads[0].label.as_str(), v.heads[0].on));
        assert!(v.all && !v.system && v.disclosed && v.stats);
        assert_eq!(
            vec!["NL", "US", "IT", "WG", "Direct", "Block"],
            v.chips.iter().map(|c| c.label.as_str()).collect::<Vec<_>>()
        );
        assert_eq!((3, true), (v.chips[3].hue, v.chips[4].direct));
        assert_eq!(("", -1, ""), (v.selected.as_str(), v.selected_index, v.detail.key.as_str()));
        assert_eq!("", v.editing);
    }

    /// While statistics are off there is no Today column, and nothing about today in the panel.
    #[test]
    fn no_today_without_statistics() {
        let mut s = setup();
        s.prefs.stats = false;
        let v = view(&apps(), &s, None, true, &HashMap::new(), &selected("spotify"), program);
        assert_eq!(3, v.heads.len());
        assert!(!v.stats && v.rows.iter().all(|r| r.today.is_empty()));
        assert_eq!("", v.detail.today);
    }

    /// One that runs as another takes its route, and says so; Show takes you to it.
    #[test]
    fn an_app_that_runs_as_another_takes_its_route() {
        for key in ["firefox-private", "alacarte-made-1"] {
            let d = page(&selected(key)).detail;
            assert_eq!(
                "Takes Firefox's route: it runs as Firefox, and unbraid can't tell their traffic apart.",
                d.leader_note
            );
            assert_eq!(
                ("firefox", "Takes Firefox's route", "Show Firefox"),
                (d.leader.as_str(), d.leader_menu.as_str(), d.show_leader.as_str())
            );
            assert!(d.choices.is_empty() && !d.default_only);
            assert_eq!("No traffic yet today", d.today);
        }
        let firefox = page(&selected("firefox")).detail;
        assert_eq!(
            vec![
                ("alacarte-made-1", "Browser", "runs as Firefox"),
                ("firefox-private", "Private Browsing", "runs as Firefox")
            ],
            firefox.also.iter().map(|a| (a.key.as_str(), a.label.as_str(), a.note.as_str())).collect::<Vec<_>>()
        );
        assert_eq!("25 MB through United States", firefox.today);
    }

    /// The program that runs a proxy stays on Direct: nothing else to choose, and why.
    #[test]
    fn the_program_of_a_proxy_stays_on_direct() {
        let mut s = setup();
        let p =
            Socks5Profile { name: "Tunnel".into(), port: 1080, program: Some("firefox".into()), ..Default::default() };
        s.servers = vec![OwnServer {
            id: "p".into(),
            wg: None,
            ovpn: None,
            ss: None,
            forti: None,
            socks5: Some(p),
            keyless: false,
        }];
        s.apps.insert("firefox".into(), DIRECT.into());
        let d = view(&apps(), &s, None, true, &today(), &selected("firefox"), program).detail;
        assert_eq!(vec![(DIRECT, true)], d.choices.iter().map(|c| (c.id.as_str(), c.on)).collect::<Vec<_>>());
        assert_eq!("It runs Tunnel, a proxy server, so it stays on Direct.", d.note);
        assert!(!d.can_add);
        assert!(view(&apps(), &s, None, true, &today(), &selected("discord"), program).detail.can_add);
    }

    /// A script, an interpreter or an AppImage only follows the default route: no choices, in the panel or the menu.
    #[test]
    fn an_app_that_cannot_be_told_apart_follows_the_default() {
        let d = page(&selected("org.example.Tool")).detail;
        assert!(d.default_only && d.choices.is_empty() && d.leader.is_empty());
        assert_eq!("/tmp/unbraid-ui-test/opt/org.example.Tool/org.example.Tool", d.copy);
    }

    /// What to choose: Follow default, the routes with the default's first, then Direct; what the app chose checked.
    #[test]
    fn the_panel_and_the_menu_offer_every_route() {
        let d = page(&selected("spotify")).detail;
        let tiles: Vec<_> =
            d.choices.iter().map(|c| (c.id.as_str(), c.name.as_str(), c.sub.as_str(), c.menu.as_str(), c.on)).collect();
        assert_eq!(
            vec![
                ("", "Follow default", "Netherlands", "Follow default (Netherlands)", false),
                ("nl", "Netherlands", "Default · Nord", "Netherlands (default)", false),
                ("us", "United States", "Nord", "United States", false),
                ("it", "Italy", "Nord", "Italy", true),
                ("lab", "Home lab", "WireGuard", "Home lab", false),
                (DIRECT, "Direct", "No VPN", "Direct", false),
                (BLOCK, "Block", "No traffic", "Block", false),
            ],
            tiles
        );
        assert_eq!(
            ("WG", 3, -1, true),
            (d.choices[4].code.as_str(), d.choices[4].hue, d.choices[5].hue, d.choices[5].direct)
        );
        assert_eq!(
            ("Spotify", "S", "/tmp/unbraid-ui-test/opt/spotify/spotify"),
            (d.label.as_str(), d.letter.as_str(), d.program.as_str())
        );
        assert_eq!("/tmp/unbraid-ui-test/opt/spotify/spotify", d.copy);
        assert!(d.also.is_empty() && !d.lookups);
        assert_eq!("10 MB through Italy", d.today);
        let v = page(&selected("spotify"));
        assert_eq!((9, "spotify"), (v.selected_index, v.selected.as_str()));
        let chromium = page(&selected("chromium")).detail;
        let on = |d: &AppDetail| {
            d.choices.iter().filter(|c| c.on).map(|c| (c.id.clone(), c.code.clone())).collect::<Vec<_>>()
        };
        assert_eq!(vec![(String::new(), "NL".to_string())], on(&chromium), "it follows the default route");
        assert_eq!("16 MB through Netherlands", chromium.today);
        let terminal = page(&selected("org.gnome.Terminal")).detail;
        assert_eq!("No traffic yet today", terminal.today);
        let unknown = view(&apps(), &setup(), None, true, &today(), &selected("spotify"), |_| None).detail;
        assert_eq!(
            ("spotify", ""),
            (unknown.program.as_str(), unknown.copy.as_str()),
            "no program known: its key, and nothing to copy"
        );
    }

    /// An app on Block counts as blocked, not as routed, wears Block's mark, and its panel says what still gets through.
    #[test]
    fn a_blocked_app_says_so() {
        let mut s = setup();
        s.apps.insert("firefox".into(), BLOCK.into());
        let at = |t: &Table| view(&apps(), &s, None, true, &today(), t, program);
        let v = at(&selected("firefox"));
        assert_eq!("15 installed · 3 routed · 2 direct · 1 blocked", v.counts);
        let r = row(&v, "firefox");
        assert_eq!((true, false, true, ""), (r.block, r.direct, r.filled, r.note.as_str()));
        assert!(row(&v, "firefox-private").block, "one that runs as it is blocked with it");
        assert_eq!(vec![BLOCK], v.detail.choices.iter().filter(|c| c.on).map(|c| c.id.as_str()).collect::<Vec<_>>());
        assert!(v.detail.choices.last().unwrap().block);
        assert!(v.detail.note.contains("names it asks the system for may still be looked up"), "{}", v.detail.note);
        assert_eq!("", at(&selected("spotify")).detail.note);
        let blocked = at(&Table { filter: Some(BLOCK.into()), ..Table::default() });
        assert_eq!(vec!["alacarte-made-1", "firefox", "firefox-private"], keys(&blocked));
        assert!(blocked.chips.last().unwrap().on);
    }

    /// The default's own route is a choice too: it stays when the default changes, so it isn't Follow default.
    #[test]
    fn choosing_the_default_route_is_not_following_it() {
        let detail = |s: &Setup| view(&apps(), s, None, true, &today(), &selected("spotify"), program).detail;
        let on = |s: &Setup| detail(s).choices.iter().filter(|c| c.on).map(|c| c.id.clone()).collect::<Vec<_>>();
        let mut s = setup();
        s.apps.insert("spotify".into(), "nl".into());
        assert_eq!(vec!["nl"], on(&s));
        s.apps.shift_remove("spotify");
        assert_eq!(vec![""], on(&s));
        // With Direct as the default, Follow default says so, and Direct is still a choice of its own.
        s.default_route = DIRECT.into();
        let d = detail(&s);
        assert_eq!(("Direct", true, true), (d.choices[0].sub.as_str(), d.choices[0].direct, d.choices[0].on));
        assert!(!d.choices.iter().any(|c| c.id == DIRECT && c.on));
        s.default_route = String::new();
        let follow = detail(&s).choices[0].clone();
        assert_eq!(("Not set yet", "Follow default"), (follow.sub.as_str(), follow.menu.as_str()));
    }

    /// The chips and the choices are the shown profile's routes only.
    #[test]
    fn only_the_shown_profiles_routes_are_offered() {
        let s = setup();
        let ids = |v: &AppsView| v.chips.iter().map(|c| c.id.clone()).collect::<Vec<_>>();
        let at = |name: &str, t: &Table| view(&apps(), &s.view_as(Some(name)), Some(name), true, &today(), t, program);
        let work = at("Work", &selected("spotify"));
        assert_eq!(vec!["nl", "it", DIRECT, BLOCK], ids(&work));
        assert_eq!(
            vec!["", "nl", "it", DIRECT, BLOCK],
            work.detail.choices.iter().map(|c| c.id.as_str()).collect::<Vec<_>>()
        );
        assert_eq!(vec!["nl", "us", DIRECT, BLOCK], ids(&at("Home", &Table::default())));
        // A filter by an exit that isn't offered any more hides nothing.
        let stale = at("Work", &Table { filter: Some("us".into()), ..Table::default() });
        assert!(stale.all && stale.rows.len() == 15);
    }

    /// An empty list says why, and offers what brings apps back.
    #[test]
    fn an_empty_list_says_why() {
        let mut listed = apps();
        listed.push(AppInfo { system: true, ..app("nm-applet", "Network") });
        let at = |query: &str, filter: Option<&str>| {
            let t = Table { query: query.into(), filter: filter.map(str::to_string), ..Table::default() };
            let v = view(&listed, &setup(), None, true, &today(), &t, program);
            (v.empty, v.empty_action, v.empty_system)
        };
        let says = |text: &str, action: &str, system: bool| (text.to_string(), action.to_string(), system);
        assert_eq!(says("", "", true), at("", None), "nothing to say while apps show");
        assert_eq!(says("No apps use Home lab.", "Show all", false), at("", Some("lab")));
        assert_eq!(says("No apps on Italy match \"fire\".", "Show all", false), at(" fire ", Some("it")));
        assert_eq!(says("No apps match \"zzz\".", "", false), at("zzz", None));
        assert_eq!(
            says("1 system app matches. System apps are hidden.", "Show system apps", true),
            at("network", None)
        );
        assert_eq!("2 system apps match. System apps are hidden.", empty_apps("", None, 2).0);
        assert_eq!(("No apps".to_string(), ""), empty_apps("", None, 0));
        assert_eq!(("Every app has a route.".to_string(), "Show all"), empty_apps("", Some(""), 0));
    }

    /// A Direct app's lookups go through unbraid's filter or around it, while one is set and the profile in use is shown.
    #[test]
    fn a_direct_app_offers_its_lookups_switch() {
        let mut s = setup();
        assert!(!view(&apps(), &s, None, true, &today(), &selected("code"), program).detail.lookups, "no filter set");
        s.prefs.filter = Filter { id: Some("quad9".into()), ..Filter::default() };
        let d = view(&apps(), &s, None, true, &today(), &selected("code"), program).detail;
        assert_eq!(
            (true, false, "Outside unbraid, with the computer's DNS"),
            (d.lookups, d.lookups_on, d.lookups_sub.as_str())
        );
        s.prefs = filter_lookups(&s.prefs, "code");
        let d = view(&apps(), &s, None, true, &today(), &selected("code"), program).detail;
        assert_eq!(
            (true, "Through unbraid, with Quad9. The app can see a VPN is on"),
            (d.lookups_on, d.lookups_sub.as_str())
        );
        assert!(
            !view(&apps(), &s, None, true, &today(), &selected("spotify"), program).detail.lookups,
            "only for Direct apps"
        );
        s.profiles.push(Profile::with_apps("Solo", "nl", &[("code", DIRECT)]));
        let shown = s.view_as(Some("Solo"));
        assert!(
            !view(&apps(), &shown, Some("Solo"), true, &today(), &selected("code"), program).detail.lookups,
            "a setting of every profile"
        );
    }

    /// The switch flips an app's own choice, and drops it once it equals every Direct app's.
    #[test]
    fn the_lookups_switch_keeps_only_choices_that_differ() {
        let mut p = Prefs { filter: Filter { id: Some("quad9".into()), ..Filter::default() }, ..Prefs::default() };
        p = filter_lookups(&p, "code");
        assert_eq!(Some(&true), p.filter.apps.get("code"));
        p = filter_lookups(&p, "code");
        assert!(p.filter.apps.is_empty());
        p.filter.direct_apps = true;
        p = filter_lookups(&p, "code");
        assert_eq!(Some(&false), p.filter.apps.get("code"));
        assert!(!p.filter.through("code"));
    }

    /// A column head sorts by it; again, the other way round. Apps alike keep their order either way.
    #[test]
    fn the_heads_sort_the_table() {
        let mut t = Table::default();
        t.sort_by(Sort::Today);
        let v = page(&t);
        assert_eq!(
            vec!["firefox", "chromium", "spotify", "thunderbird", "discord", "signal-desktop", "alacarte-made-1"],
            keys(&v)[..7].to_vec()
        );
        assert_eq!(
            vec!["NAME", "KIND", "ROUTE", "TODAY ▲"],
            v.heads.iter().map(|h| h.text.as_str()).collect::<Vec<_>>()
        );
        t.sort_by(Sort::Today);
        let v = page(&t);
        assert_eq!("TODAY ▼", v.heads[3].text);
        assert_eq!(
            vec!["code", "org.example.Tool", "org.gnome.Terminal"],
            keys(&v)[..3].to_vec(),
            "least data first, then by name backwards"
        );
        assert_eq!("firefox", *keys(&v).last().unwrap());
        t.sort_by(Sort::Route);
        assert!(!t.down);
        let v = page(&t);
        assert_eq!(vec!["org.gnome.Terminal", "code"], keys(&v)[..2].to_vec(), "Direct sorts as \"Direct\"");
        assert_eq!(vec!["discord", "spotify"], keys(&v)[2..4].to_vec(), "then Italy");
        assert_eq!(
            vec!["alacarte-made-1", "firefox", "firefox-private", "thunderbird"],
            keys(&v)[11..].to_vec(),
            "United States, with the apps that take its route"
        );
        let mut kinds = apps();
        kinds[1].kind = "Flatpak";
        t.sort_by(Sort::Kind);
        let v = view(&kinds, &setup(), None, true, &today(), &t, program);
        assert_eq!(vec!["alacarte-made-1", "discord"], keys(&v)[..2].to_vec());
        assert_eq!("chromium", *keys(&v).last().unwrap(), "App before Flatpak");
    }

    /// The exits filter the table by where each app goes out, the search by name or key; system apps show on demand,
    /// and always once they have a route.
    #[test]
    fn filters_and_the_search_narrow_the_table() {
        let mut t = Table { filter: Some("us".into()), ..Table::default() };
        let v = page(&t);
        assert_eq!(vec!["alacarte-made-1", "firefox", "firefox-private", "thunderbird"], keys(&v));
        assert!(!v.all && v.chips[1].on && !v.chips[0].on);
        t.filter = Some(DIRECT.into());
        assert_eq!(vec!["org.gnome.Terminal", "code"], keys(&page(&t)));
        assert!(page(&t).chips[4].on);
        t.filter = Some("lab".into());
        assert!(page(&t).rows.is_empty());
        t.filter = None;
        t.query = "  OFFICE ".into();
        assert_eq!(vec!["libreoffice-startcenter", "libreoffice-writer"], keys(&page(&t)));
        t.query = "gnome".into();
        assert_eq!(vec!["org.gnome.Terminal"], keys(&page(&t)), "its key matches too");
        let mut listed = apps();
        listed.push(AppInfo { system: true, ..app("nm-applet", "Network") });
        listed.push(AppInfo { system: true, ..app("settings-daemon", "Settings Daemon") });
        let mut s = setup();
        s.apps.insert("settings-daemon".into(), "it".into());
        let t = Table::default();
        let v = view(&listed, &s, None, true, &today(), &t, program);
        assert!(!keys(&v).contains(&"nm-applet") && keys(&v).contains(&"settings-daemon"));
        let v = view(&listed, &s, None, true, &today(), &Table { system: true, ..t }, program);
        assert!(keys(&v).contains(&"nm-applet") && v.system);
    }

    /// Two routes pinned to servers of one country show the servers' names wherever one is chosen or named.
    #[test]
    fn pinned_routes_read_apart() {
        let mut s = setup();
        for (id, server) in [("nl", "nl1"), ("us", "nl2")] {
            let r = s.routes.iter_mut().find(|r| r.id == id).unwrap();
            let pinned = Some(Server { name: server.into(), ..Server::default() });
            r.loc = Location { pinned, ..Location::country("nord", 153, "NL", "Netherlands") };
        }
        let table = |filter: Option<&str>| Table {
            selected: Some("firefox".into()),
            filter: filter.map(String::from),
            query: filter.map_or("", |_| "zzz").into(),
            ..Table::default()
        };
        let v = view(&apps(), &s, None, true, &HashMap::new(), &table(None), |_| None);
        assert_eq!(["NL · nl1", "NL · nl2"], [&v.chips[0].label, &v.chips[1].label].map(String::as_str));
        let chosen: Vec<_> = v.detail.choices.iter().take(3).map(|c| (c.name.as_str(), c.menu.as_str())).collect();
        assert_eq!([("Follow default", "Follow default (nl1)"), ("nl1", "nl1 (default)"), ("nl2", "nl2")], chosen[..]);
        let v = view(&apps(), &s, None, true, &HashMap::new(), &table(Some("us")), |_| None);
        assert_eq!("No apps on nl2 match \"zzz\".", v.empty);
    }

    /// Routes with one code are told apart by provider, or by name when that is one too; an empty profile's apps have no exit, and a chip finds them.
    #[test]
    fn chips_and_marks_for_odd_setups() {
        let mut s = setup();
        s.routes.push(Route { hue: 4, ..Route::new("mnl", Location::country("mullvad", 153, "NL", "Netherlands")) });
        s.added.push("mnl".into());
        let v = view(&apps(), &s, None, true, &today(), &Table::default(), program);
        assert_eq!(
            vec!["NL · Nord", "US", "IT", "WG", "NL · Mullvad", "Direct", "Block"],
            v.chips.iter().map(|c| c.label.as_str()).collect::<Vec<_>>()
        );
        let mut two = s.clone();
        two.routes.push(Route {
            hue: 5,
            wg: s.routes[3].wg.clone().map(|w| WgPeer { name: "Office".into(), ..w }),
            ..Route::new("office", Location::default())
        });
        two.added.push("office".into());
        let v2 = view(&apps(), &two, None, true, &today(), &Table::default(), program);
        assert_eq!(("WG · Home lab", "WG · Office"), (v2.chips[3].label.as_str(), v2.chips[5].label.as_str()));
        s.profiles
            .push(Profile { added: s.routes.iter().map(|r| r.id.clone()).collect(), ..Profile::new("Travel", "") });
        let travel = s.view_as(Some("Travel"));
        let t = Table { filter: Some(String::new()), ..Table::default() };
        let v = view(&apps(), &travel, Some("Travel"), true, &today(), &t, program);
        assert_eq!(
            vec!["NL · Nord", "US", "IT", "WG", "NL · Mullvad", "Not set", "Direct", "Block"],
            v.chips.iter().map(|c| c.label.as_str()).collect::<Vec<_>>()
        );
        assert!(v.chips[5].on && v.chips[5].hue == -1);
        assert_eq!(15, v.rows.len(), "nothing has an exit yet");
        assert_eq!("Not set", v.rows[0].unset);
        assert_eq!(
            "0 installed · 0 routed · 0 direct",
            view(&[], &travel, Some("Travel"), true, &today(), &t, program).counts
        );
        s.apps.insert("chromium".into(), "gone".into());
        let v = view(&apps(), &s, None, true, &today(), &Table::default(), program);
        assert_eq!(("··", -1, false, "A route that no longer exists"), {
            let r = row(&v, "chromium");
            (r.code.as_str(), r.hue, r.direct, r.note.as_str())
        });
    }

    /// Showing a profile not in use says so, and how to go back or use it.
    #[test]
    fn a_profile_not_in_use_is_edited_apart() {
        let mut s = setup();
        s.profiles.push(Profile::new("Travel", ""));
        let v = view(&apps(), &s.view_as(Some("Home")), Some("Home"), true, &today(), &Table::default(), program);
        assert_eq!(
            ("Editing Home · not in use. No profile is in use.", "", "Back to current setup", "Use Home"),
            (v.editing.as_str(), v.editing_hint.as_str(), v.back_label.as_str(), v.use_label.as_str())
        );
        let work = s.use_profile("Work");
        let v =
            view(&apps(), &work.view_as(Some("Travel")), Some("Travel"), true, &today(), &Table::default(), program);
        assert_eq!(
            ("Editing Travel · not in use. Work is in use.", "Choose a default route on Routes", "Back to Work", ""),
            (v.editing.as_str(), v.editing_hint.as_str(), v.back_label.as_str(), v.use_label.as_str())
        );
        let v = view(&apps(), &work, Some("Work"), true, &today(), &Table::default(), program);
        assert_eq!("", v.editing, "the profile in use isn't a draft");
    }

    /// The arrow keys move the selection through the table, from the first row with none, and stop at its ends.
    #[test]
    fn the_arrow_keys_walk_the_table() {
        let mut t = Table::default();
        let v = page(&t);
        let rows = keys(&v);
        t.step(&rows, 1);
        assert_eq!(Some("alacarte-made-1"), t.selected.as_deref());
        t.step(&rows, -1);
        assert_eq!(Some("alacarte-made-1"), t.selected.as_deref());
        t.step(&rows, 1);
        assert_eq!(Some("chromium"), t.selected.as_deref());
        t.selected = Some("code".into());
        t.step(&rows, 1);
        assert_eq!(Some("code"), t.selected.as_deref());
        t.selected = Some("gone".into());
        t.step(&rows, 1);
        assert_eq!(Some("alacarte-made-1"), t.selected.as_deref(), "one no longer listed: the first");
        t.step(&[], 1);
        assert_eq!(Some("alacarte-made-1"), t.selected.as_deref());
    }

    /// Reselecting the page clears its selection and filter first; a program added shows, selected; the search stays
    /// when another profile is shown.
    #[test]
    fn the_table_starts_over_when_asked() {
        let mut t = Table {
            query: "fire".into(),
            filter: Some("us".into()),
            selected: Some("firefox".into()),
            ..Table::default()
        };
        assert!(!t.reselected());
        assert_eq!((None, None), (t.filter.clone(), t.selected.clone()));
        assert!(t.reselected());
        t.filter = Some("us".into());
        t.viewed();
        assert_eq!((None, "fire"), (t.filter.clone(), t.query.as_str()));
        t.filter = Some(DIRECT.into());
        t.added("/usr/bin/true");
        assert_eq!(Table { selected: Some("/usr/bin/true".into()), ..Table::default() }, t);
        // Another page: only the selection goes.
        t = Table { query: "fire".into(), filter: Some("us".into()), system: true, down: true, ..t };
        let kept = Table { selected: None, ..t.clone() };
        t.left();
        assert_eq!(kept, t);
    }

    /// Data reads as on the Stats page, rounded half up.
    #[test]
    fn data_reads_as_on_the_stats_page() {
        assert_eq!("980 kB", bytes_text(980_400));
        assert_eq!("1000 kB", bytes_text(999_500));
        assert_eq!("3 MB", bytes_text(2_500_000));
        assert_eq!("16 MB", bytes_text(16_000_000));
        assert_eq!("1.3 GB", bytes_text(1_250_000_000));
        assert_eq!("0 kB", bytes_text(0));
    }

    /// An icon's initial is the label's first character people see, in capitals.
    #[test]
    fn the_initial_is_one_character() {
        assert_eq!("É", letter("éclair"));
        assert_eq!("", letter(""));
        assert_eq!("👩‍💻", letter("👩‍💻 Dev"));
    }
}
