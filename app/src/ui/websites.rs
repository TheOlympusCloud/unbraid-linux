//! Websites with a route of their own: the list beside the apps with its dialogs, and what the window and the command
//! line do with them. Their rules are [`crate::sites`].

use super::Ui;
use crate::model::{BLOCK, DIRECT, Profile, Route, Setup};
use crate::site_import::{self, Batch, Preview};
use crate::sites::{self, Answered};
use crate::ui::apps::{ExitChip, RouteChoice, Table, choices, exits, narrowed};
use indexmap::IndexSet;
use std::sync::Arc;
use std::time::Duration;

const FULL: &str = "A profile holds up to 5,000 websites";
/// How long the page offers to undo an imported list.
const UNDO: Duration = Duration::from_secs(10);
/// How many of a list's skipped lines the dialog says.
const SKIPPED: usize = 3;

/// The website in `raw`, a typed address or a pasted link, as `s` holds or can take it; else why it can't.
pub fn named(s: &Setup, raw: &str) -> Result<String, String> {
    let name = sites::clean(raw)?;
    if s.sites.contains_key(&name) {
        return Ok(name);
    }
    if let Some(why) = sites::refusal(&name) {
        return Err(why);
    }
    // Only what a route already carries stops a block.
    if let Some(why) = Answered::new(s, None).why(&name, BLOCK) {
        return Err(format!("{why}, so it can't have another route. Take it out there first"));
    }
    if s.sites.len() >= sites::MAX { Err(FULL.into()) } else { Ok(name) }
}

/// "1 website", "5,000 websites".
pub fn count(n: usize) -> String {
    if n == 1 { "1 website".into() } else { format!("{} websites", grouped(n)) }
}

fn grouped(n: usize) -> String {
    if n >= 1000 { format!("{},{:03}", grouped(n / 1000), n % 1000) } else { n.to_string() }
}

/// `name` cut in the middle when it is too long for a line, so its start and its end, which tell it apart, both show.
pub fn short(name: &str) -> String {
    let c: Vec<char> = name.chars().collect();
    if c.len() <= 56 {
        return name.into();
    }
    [&c[..26], &['…'], &c[c.len() - 26..]].concat().into_iter().collect()
}

/// A row of the list.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SiteRow {
    /// The website as it is saved.
    pub name: String,
    /// As people read it ([`sites::shown`]).
    pub shown: String,
    /// Where it goes, in words: "Netherlands", "Direct, skips the VPN", or why its rule doesn't apply now.
    pub state: String,
    /// Its route no longer exists.
    pub bad: bool,
    /// Its route's mark, outlined while the rule doesn't apply.
    pub code: String,
    /// Two slashes in its mark: it goes through another route first.
    pub via: bool,
    pub hue: i32,
    pub direct: bool,
    pub block: bool,
    pub applied: bool,
}

/// The selected website, in the panel beside the list; `name` is "" with none selected.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SiteDetail {
    pub name: String,
    pub shown: String,
    /// What the rule covers.
    pub covers: String,
    /// Why it doesn't apply now, or that its route is gone; "" when it applies.
    pub why: String,
    pub choices: Vec<RouteChoice>,
    /// What Direct or Block means for it; "" on a route.
    pub note: String,
}

/// The Websites list.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct WebsitesView {
    /// The overline: "3 websites · 1 not applied".
    pub counts: String,
    pub query: String,
    /// The filters: All, then the routes', Direct's and Block's.
    pub all: bool,
    pub chips: Vec<ExitChip>,
    pub rows: Vec<SiteRow>,
    /// With no rows, why; `empty_all`: a filter hides them, and Show all brings them back.
    pub empty: String,
    pub empty_all: bool,
    /// The profile is full, said beside the buttons; "" while it has room.
    pub full: String,
    pub selected: String,
    /// The selected website's row, -1 when it has none.
    pub selected_index: i32,
    pub detail: SiteDetail,
}

/// What being on Direct or on Block means for a website; "" on a route.
fn note(id: &str) -> &'static str {
    match id {
        DIRECT => {
            "Direct skips the VPN, whichever app opens the website. One whose name your own network or a work VPN gives \
             stays with that network; if it has a public address, it usually follows the app's route instead."
        }
        BLOCK => {
            "Block: no app can look up a blocked website through unbraid, or reach it by name, while unbraid is connected. \
             A browser that uses its own secure DNS isn't covered. Paused or disconnected, unbraid blocks nothing."
        }
        _ => "",
    }
}

fn covers(name: &str) -> String {
    format!("Covers {} and every name under it", sites::shown(name))
}

/// The list of the profile shown (`setup`, as `viewing` routes it), with the tailnet's domain as Tailscale `reported` it.
pub fn view(setup: &Setup, viewing: Option<&str>, reported: Option<&str>, table: &Table) -> WebsitesView {
    let answered = Answered::new(setup, reported);
    let offered = offered(setup, viewing);
    let filter = narrowed(setup, &offered, table.filter.as_deref());
    let query = table.query.trim().to_lowercase();
    // Grouped as people look for them: the other routes A to Z, Direct, Block, then what is on the default.
    let mut names: Vec<&Route> = setup.routes.iter().collect();
    names.sort_by_key(|r| r.choice_name().to_lowercase());
    let groups: Vec<&str> =
        names.iter().map(|r| r.id.as_str()).chain([DIRECT, BLOCK]).filter(|id| *id != setup.default_route).collect();
    let rank = |id: &str| groups.iter().position(|g| *g == id).unwrap_or(groups.len());
    let mut found: Vec<(usize, &str, &str, String)> = setup
        .sites
        .iter()
        .filter(|(_, id)| filter.is_none_or(|f| f == id.as_str()))
        .map(|(name, id)| (rank(id), name.as_str(), id.as_str(), sites::shown(name)))
        // An international name is found by either way it is written: both are shown.
        .filter(|(.., shown)| query.is_empty() || shown.to_lowercase().contains(&query))
        .collect();
    found.sort_by_key(|(rank, name, ..)| (*rank, *name));
    let rows: Vec<SiteRow> = found
        .into_iter()
        .map(|(_, name, id, shown)| {
            let (route, why) = (setup.route(Some(id)), answered.why(name, id));
            SiteRow {
                name: name.into(),
                shown,
                applied: why.is_none(),
                state: match why {
                    Some(why) => format!("Not applied: {why}"),
                    None if id == DIRECT => "Direct, skips the VPN".into(),
                    None if id == BLOCK => "Blocked, no traffic".into(),
                    None => setup.route_name(id),
                },
                bad: route.is_none() && id != DIRECT && id != BLOCK,
                code: route.map_or_else(|| "··".into(), Route::code),
                via: route.is_some_and(|r| r.via.is_some()),
                hue: route.map_or(-1, |r| r.hue),
                direct: id == DIRECT,
                block: id == BLOCK,
            }
        })
        .collect();
    let off = setup.sites.iter().filter(|(name, id)| answered.why(name, id).is_some()).count();
    let empty_all = rows.is_empty() && filter.is_some();
    let typed = table.query.trim();
    let empty = match filter.map(|f| setup.route_name(f)) {
        _ if !rows.is_empty() => String::new(),
        _ if setup.sites.is_empty() => {
            "No websites yet. Add one to send it through a route of its own, in any browser or app.".into()
        }
        Some(f) if typed.is_empty() => format!("No websites use {f}."),
        Some(f) => format!("No websites on {f} match \"{typed}\"."),
        None => format!("No websites match \"{typed}\"."),
    };
    let selected = table.selected.clone().unwrap_or_default();
    WebsitesView {
        counts: count(setup.sites.len()) + &if off > 0 { format!(" · {off} not applied") } else { String::new() },
        query: table.query.clone(),
        all: filter.is_none(),
        chips: exits(&offered, filter, false),
        empty,
        empty_all,
        full: if setup.sites.len() < sites::MAX {
            String::new()
        } else {
            "This profile is full (5,000 websites). Remove one to add another.".into()
        },
        selected_index: rows.iter().position(|r| r.name == selected).map_or(-1, |i| i as i32),
        detail: setup.sites.get(&selected).map_or_else(SiteDetail::default, |id| SiteDetail {
            name: selected.clone(),
            shown: sites::shown(&selected),
            covers: covers(&selected),
            why: match answered.why(&selected, id) {
                Some(why) => format!("Not applied now: {why}."),
                None if setup.sites_on_missing().contains(&selected.as_str()) => {
                    "Its route no longer exists, so it's blocked. Choose another, or remove it.".into()
                }
                None => String::new(),
            },
            choices: choices(setup, &offered, Some(id)),
            note: note(id).into(),
        }),
        rows,
        selected,
    }
}

/// The routes a website can be given: not a proxy whose program isn't named ([`Setup::needs_program`]).
fn offered<'a>(s: &'a Setup, viewing: Option<&str>) -> Vec<&'a Route> {
    s.offered(viewing).into_iter().filter(|r| s.needs_program(&r.id).is_none()).collect()
}

/// The Add dialog: what is typed, and the route chosen (none until the user picks one).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Adding {
    pub address: String,
    pub to: Option<String>,
}

/// What the Add dialog shows.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AddView {
    /// Under the address: what to type, what the rule covers, or (`bad`) why it can't be added.
    pub hint: String,
    pub bad: bool,
    pub choices: Vec<RouteChoice>,
    pub note: String,
    pub ready: bool,
    /// What Add saves: the website, and its route.
    pub name: String,
    pub to: String,
}

pub fn add_view(s: &Setup, viewing: Option<&str>, reported: Option<&str>, a: &Adding) -> AddView {
    let offered = offered(s, viewing);
    // At first a route that isn't the default: a website on the default's own route changes little.
    let to =
        a.to.clone().filter(|t| t == DIRECT || t == BLOCK || offered.iter().any(|r| r.id == *t)).unwrap_or_else(|| {
            offered.iter().find(|r| r.id != s.default_route).or(offered.first()).map_or(DIRECT.into(), |r| r.id.clone())
        });
    let name = match named(s, &a.address) {
        Ok(n) if s.sites.contains_key(&n) => Err("This website is already on the list".into()),
        n => n,
    };
    let blank = a.address.trim().is_empty();
    AddView {
        hint: match &name {
            _ if blank => "Type the address or paste a link".into(),
            Err(why) => why.clone(),
            Ok(n) => match Answered::new(s, reported).why(n, &to) {
                Some(why) => format!("{}. Not applied now: {why}", covers(n)),
                None => covers(n),
            },
        },
        bad: !blank && name.is_err(),
        choices: choices(s, &offered, Some(&to)),
        note: note(&to).into(),
        ready: name.is_ok(),
        name: name.unwrap_or_default(),
        to,
    }
}

/// The Import dialog: whose list it is, and what it would add once that is worked out.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Importing {
    /// The profile it was opened for; none for a setup in no profile.
    pub target: Option<String>,
    /// The lines of a list longer than [`EDITABLE`].
    pub lines: Option<usize>,
    /// Why the file or the list can't be used.
    pub error: Option<String>,
    /// None without a list, and while a changed one is read.
    pub preview: Option<Preview>,
}

/// What the Import dialog shows.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ImportView {
    /// "Profile: Work", "Current setup"; "" with no profiles.
    pub profile: String,
    /// In place of a list too long to edit: "5,000 lines, too many to edit here"; "" for one that is shown.
    pub long: String,
    /// "12 websites will be blocked · 2 already listed · 3 skipped"; "" while it is being worked out.
    pub counts: String,
    /// The first skipped lines, and why.
    pub skipped: Vec<String>,
    pub problem: String,
    pub note: String,
    /// The button: "Block 12 websites".
    pub confirm: String,
    pub ready: bool,
}

/// The longest list the Import dialog shows to edit, in bytes: its field lays all of it out anew at every key.
pub const EDITABLE: usize = 16 * 1024;
pub const TOO_LARGE: &str = "This list is too large. The limit is 512 KB.";
pub const UNREADABLE: &str = "Couldn't read that file. Choose a text file of up to 512 KB.";
pub const NOT_ADDED: &str = "Couldn't add these websites. Close the list and try again.";

/// `s`: the setup as profile `now` routes it, the one the page shows.
pub fn import_view(s: &Setup, now: Option<&str>, i: &Importing) -> ImportView {
    let none = Preview::default();
    let list = i.preview.as_ref().unwrap_or(&none);
    let (n, room) = (list.names.len(), sites::MAX.saturating_sub(s.sites.len()));
    let problem = if i.target.as_deref() != now {
        "The profile changed. Open Import list again.".into()
    } else if let Some(e) = &i.error {
        e.clone()
    } else if n > room {
        no_room(room)
    } else {
        String::new()
    };
    ImportView {
        profile: match &i.target {
            _ if s.profiles.is_empty() => String::new(),
            Some(p) => format!("Profile: {p}"),
            None => "Current setup".into(),
        },
        long: i.lines.map(|n| format!("{} lines, too many to edit here", grouped(n))).unwrap_or_default(),
        counts: i
            .preview
            .as_ref()
            .map_or_else(String::new, |list| summary(list, if n <= room { "will be blocked" } else { "to block" })),
        skipped: list.skipped.iter().take(SKIPPED).map(skipped).collect(),
        note: note(BLOCK).into(),
        confirm: format!("Block {}", count(n)),
        ready: problem.is_empty() && n > 0,
        problem,
    }
}

/// What a list holds, in words, and what becomes of its websites: "12 websites will be blocked · 2 already listed ·
/// 3 skipped".
pub fn summary(list: &Preview, becomes: &str) -> String {
    format!(
        "{} {becomes} · {} already listed · {} skipped",
        count(list.names.len()),
        list.listed.len(),
        list.skipped.len()
    )
}

pub fn skipped(s: &site_import::Skipped) -> String {
    format!("Line {}: {} · {}", s.line, short(&s.text), s.reason)
}

/// Said beside Undo once a list of `n` websites was added.
pub fn blocked(n: usize) -> String {
    format!("{} blocked", count(n))
}

/// Said when a list holds more than fit, `room` websites.
pub fn no_room(room: usize) -> String {
    format!("You can add {}. Shorten the list or remove websites first.", count(room))
}

impl Ui {
    /// Website `name` goes through route `id` in the profile being viewed; none = with the app that opens it.
    pub fn set_site(&self, name: &str, id: Option<&str>) {
        let (name, id) = (name.to_string(), id.map(str::to_string));
        self.edit_routes(move |mut p: Profile| {
            match &id {
                Some(id) => p.sites.insert(name.clone(), id.clone()),
                None => p.sites.shift_remove(&name),
            };
            p
        });
    }

    /// Websites of the profile being viewed on a route that no longer exists go with the app that opens them.
    pub fn drop_missing_sites(&self) {
        let missing: Vec<String> = self.shown().sites_on_missing().into_iter().map(str::to_string).collect();
        self.edit_routes(move |mut p| {
            p.sites.retain(|n, _| !missing.contains(n));
            p
        });
    }

    /// The profile an imported list goes to: the one viewed, else the one in use; none for a setup in no profile.
    pub fn list_target(&self) -> Option<String> {
        self.draft().or_else(|| self.store.current().profile)
    }

    /// Blocks `names` in profile `target`, all at once, and offers to undo it for a while. False, changing nothing, when
    /// another profile is viewed by now, or it no longer takes every one of them.
    pub fn block_sites(&self, names: IndexSet<String>, target: Option<String>) -> bool {
        if self.list_target() != target {
            return false;
        }
        let batch = Batch { target, names };
        let before = self.shown().sites;
        let b = batch.clone();
        self.edit_routes(move |p| b.add(p));
        let added = self.shown().sites != before;
        if added {
            self.offer_undo(batch, UNDO);
        }
        added
    }

    fn offer_undo(&self, batch: Batch, wait: Duration) {
        let (undo, batch) = (self.site_undo.clone(), Arc::new(batch));
        undo.send_replace(Some(batch.clone()));
        self.rt.spawn(async move {
            tokio::time::sleep(wait).await;
            // A list imported since has its own time, the same list too.
            undo.send_if_modified(|u| u.take_if(|u| Arc::ptr_eq(u, &batch)).is_some());
        });
    }

    /// Takes out what the last imported list added.
    pub fn undo_sites(&self) {
        if let Some(batch) = self.site_undo.send_replace(None) {
            self.store.edit(|s| batch.undo(s));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Home, Location, Prefs, Socks5Profile};
    use crate::ui::tests::{until, world};
    use indexmap::IndexMap;

    fn setup(sites: &[(&str, &str)]) -> Setup {
        let route = |id: &str, code: &str, name: &str, hue| Route {
            hue,
            ..Route::new(id, Location::country("nord", 1, code, name))
        };
        Setup {
            routes: vec![
                route("nl", "NL", "Netherlands", 0),
                route("us", "US", "United States", 1),
                route("it", "IT", "Italy", 2),
            ],
            default_route: "nl".into(),
            sites: sites.iter().map(|(n, r)| (n.to_string(), r.to_string())).collect(),
            ..Setup::default()
        }
    }

    fn some() -> Setup {
        setup(&[
            ("default.example", "nl"),
            ("ads.example", BLOCK),
            ("work.example", "us"),
            ("bank.example", DIRECT),
            ("a.example", "us"),
            ("xn--bcher-kva.example", "it"),
            ("lost.example", "gone"),
        ])
    }

    fn page(s: &Setup, table: &Table) -> WebsitesView {
        view(s, None, None, table)
    }

    fn names(v: &WebsitesView) -> Vec<&str> {
        v.rows.iter().map(|r| r.name.as_str()).collect()
    }

    fn row<'a>(v: &'a WebsitesView, name: &str) -> &'a SiteRow {
        v.rows.iter().find(|r| r.name == name).unwrap()
    }

    fn at(query: &str, filter: Option<&str>) -> Table {
        Table { query: query.into(), filter: filter.map(String::from), ..Table::default() }
    }

    /// The other routes' websites first, A to Z, then Direct's, Block's and the default's.
    #[test]
    fn the_list_groups_websites_by_route() {
        let v = page(&some(), &Table::default());
        assert_eq!(
            vec![
                "xn--bcher-kva.example",
                "a.example",
                "work.example",
                "bank.example",
                "ads.example",
                "default.example",
                "lost.example"
            ],
            names(&v)
        );
        assert_eq!("7 websites", v.counts);
        assert_eq!(
            vec!["NL", "US", "IT", "Direct", "Block"],
            v.chips.iter().map(|c| c.label.as_str()).collect::<Vec<_>>()
        );
        let states: Vec<&str> = v.rows.iter().map(|r| r.state.as_str()).collect();
        assert_eq!(
            vec![
                "Italy",
                "United States",
                "United States",
                "Direct, skips the VPN",
                "Blocked, no traffic",
                "Netherlands",
                "A route that no longer exists"
            ],
            states
        );
        let marks = |n: &str| {
            let r = row(&v, n);
            (r.code.as_str(), r.hue, r.direct, r.block, r.bad)
        };
        assert_eq!(("US", 1, false, false, false), marks("a.example"));
        assert_eq!(("··", -1, true, false, false), marks("bank.example"));
        assert_eq!(("··", -1, false, true, false), marks("ads.example"));
        assert_eq!(("··", -1, false, false, true), marks("lost.example"));
        assert_eq!("bücher.example (xn--bcher-kva.example)", row(&v, "xn--bcher-kva.example").shown);
    }

    /// A rule something else answers first says so and why, in the list, the counts and the panel.
    #[test]
    fn a_website_that_does_not_apply_says_why() {
        let mut s =
            setup(&[("corp.example", "us"), ("nas.tail1.ts.net", "us"), ("printer.local", BLOCK), ("a.example", "us")]);
        s.routes[2].destinations = vec!["corp.example".into()];
        s.added = vec!["it".into()];
        s.home = Home { tailscale: true, ..Home::default() };
        s.prefs = Prefs { lan: true, ..Prefs::default() };
        let v =
            view(&s, None, Some("tail1.ts.net"), &Table { selected: Some("corp.example".into()), ..Table::default() });
        assert_eq!("4 websites · 2 not applied", v.counts);
        let corp = row(&v, "corp.example");
        assert_eq!(
            ("Not applied: Italy carries this name (Domains and networks)", false),
            (corp.state.as_str(), corp.applied)
        );
        assert!(row(&v, "nas.tail1.ts.net").state.starts_with("Not applied: Tailscale answers"));
        assert_eq!(
            "Blocked, no traffic",
            row(&v, "printer.local").state,
            "a block refuses the lookup before anyone answers"
        );
        assert_eq!("Not applied now: Italy carries this name (Domains and networks).", v.detail.why);
    }

    #[test]
    fn the_search_and_the_chips_narrow_the_list() {
        let s = some();
        assert_eq!(vec!["a.example", "work.example"], names(&page(&s, &at("", Some("us")))));
        assert_eq!(vec!["work.example"], names(&page(&s, &at(" WORK ", None))));
        // Either way an international name is written finds it.
        for q in ["bücher", "xn--bch", "BÜCHER"] {
            assert_eq!(vec!["xn--bcher-kva.example"], names(&page(&s, &at(q, None))), "{q}");
        }
        assert_eq!(vec!["ads.example"], names(&page(&s, &at("", Some(BLOCK)))));
        let stale = page(&s, &at("", Some("gone")));
        assert!(stale.all && stale.rows.len() == 7, "a route that isn't offered filters nothing");
        let says = |t: Table| {
            let v = page(&s, &t);
            (v.empty, v.empty_all)
        };
        assert_eq!((String::new(), false), says(at("", None)));
        assert_eq!(("No websites match \"zzz\".".into(), false), says(at("zzz", None)));
        assert_eq!(("No websites on Italy match \"work\".".into(), true), says(at("work", Some("it"))));
        let v = page(&setup(&[("a.example", "nl")]), &at("", Some(DIRECT)));
        assert_eq!(("No websites use Direct.", true), (v.empty.as_str(), v.empty_all));
        let v = page(&setup(&[]), &at("", Some(DIRECT)));
        assert!(v.empty.starts_with("No websites yet."), "{}", v.empty);
    }

    /// The panel: what the rule covers, the routes the profile offers, Direct and Block, and what those two mean.
    #[test]
    fn the_panel_offers_the_routes_direct_and_block() {
        let pick = |name: &str| page(&some(), &Table { selected: Some(name.into()), ..Table::default() });
        let v = pick("work.example");
        assert_eq!((2, "Covers work.example and every name under it"), (v.selected_index, v.detail.covers.as_str()));
        let tiles: Vec<_> = v.detail.choices.iter().map(|c| (c.id.as_str(), c.on)).collect();
        assert_eq!(vec![("nl", false), ("us", true), ("it", false), (DIRECT, false), (BLOCK, false)], tiles);
        assert_eq!(("", ""), (v.detail.why.as_str(), v.detail.note.as_str()));
        assert!(pick("bank.example").detail.note.starts_with("Direct skips the VPN"));
        assert!(pick("ads.example").detail.note.starts_with("Block: no app"));
        assert!(pick("lost.example").detail.why.starts_with("Its route no longer exists, so it's blocked."));
        let none = pick("elsewhere.example");
        assert_eq!((-1, ""), (none.selected_index, none.detail.name.as_str()));
    }

    fn typed(address: &str, to: Option<&str>) -> Adding {
        Adding { address: address.into(), to: to.map(String::from) }
    }

    #[test]
    fn a_proxy_takes_websites_once_its_program_is_named() {
        let mut s = some();
        let mut p = Socks5Profile { name: "Tunnel".into(), port: 1080, ..Default::default() };
        s.routes.push(Route { socks5: Some(p.clone()), ..Route::new("s5", Default::default()) });
        s.added = vec!["s5".into()];
        let offered = |s: &Setup| add_view(s, None, None, &Adding::default()).choices.iter().any(|c| c.id == "s5");
        assert!(!offered(&s));
        p.program = Some("/usr/bin/ssh".into());
        s.routes.last_mut().unwrap().socks5 = Some(p);
        assert!(offered(&s));
    }

    #[test]
    fn the_add_dialog_says_what_it_saves_or_why_not() {
        let mut s = some();
        s.routes[2].destinations = vec!["corp.example".into()];
        s.home.tailscale = true;
        let add = |address: &str, to: Option<&str>| add_view(&s, None, None, &typed(address, to));
        let blank = add("", None);
        assert_eq!(("Type the address or paste a link", false, false), (blank.hint.as_str(), blank.bad, blank.ready));
        assert_eq!("us", blank.to, "the first route that isn't the default");
        let ok = add("https://www.Example.com/news", Some(BLOCK));
        assert_eq!(("Covers example.com and every name under it", false, true), (ok.hint.as_str(), ok.bad, ok.ready));
        assert_eq!(("example.com", BLOCK, true), (ok.name.as_str(), ok.to.as_str(), ok.note.starts_with("Block")));
        for (address, why) in [
            ("WWW.work.example", "This website is already on the list"),
            ("10.0.0.1", "An IP address can't have a rule. Add the website's name"),
            (
                "corp.example",
                "Italy carries this name (Domains and networks), so it can't have another route. Take it out there first",
            ),
        ] {
            let v = add(address, None);
            assert_eq!((why, true, false), (v.hint.as_str(), v.bad, v.ready));
        }
        let off = add("nas.tail1.ts.net", None);
        assert!(off.ready && off.hint.contains("Not applied now: Tailscale answers"), "{}", off.hint);
        assert_eq!("us", add("a.com", Some("gone")).to, "a route that went isn't chosen any more");
        let bare = Setup { routes: vec![], default_route: DIRECT.into(), ..Setup::default() };
        assert_eq!(DIRECT, add_view(&bare, None, None, &typed("a.com", None)).to);
    }

    /// Room for one more until the limit, in the page and the Add dialog alike.
    #[test]
    fn another_website_needs_room_under_the_limit() {
        let of = |n: usize| Setup {
            sites: (0..n).map(|k| (format!("s{k}.example"), DIRECT.into())).collect(),
            ..setup(&[])
        };
        let add = |s: &Setup| add_view(s, None, None, &typed("new.example", None));
        assert!(add(&of(sites::MAX - 1)).ready && page(&of(sites::MAX - 1), &Table::default()).full.is_empty());
        let full = of(sites::MAX);
        assert_eq!((FULL, false), (add(&full).hint.as_str(), add(&full).ready));
        let v = page(&full, &Table::default());
        assert_eq!("This profile is full (5,000 websites). Remove one to add another.", v.full);
        assert_eq!("5,000 websites", v.counts);
    }

    #[test]
    fn the_import_dialog_says_what_a_list_adds() {
        let s = setup(&[("a.example", "us")]).save_as("Home");
        let text = "a.example\nb.example\nc.example\n||x\nsingle\n1.2.3.4\nco.uk";
        let i =
            Importing { target: Some("Home".into()), preview: site_import::parse(text, &s), ..Importing::default() };
        let v = import_view(&s, Some("Home"), &i);
        assert_eq!("Profile: Home", v.profile);
        assert_eq!("2 websites will be blocked · 1 already listed · 4 skipped", v.counts);
        assert_eq!("Line 4: ||x · Unsupported filter", v.skipped[0]);
        assert_eq!((3, "Block 2 websites", true), (v.skipped.len(), v.confirm.as_str(), v.ready));
        assert!(v.note.starts_with("Block: no app can look up a blocked website"), "{}", v.note);

        assert_eq!("", v.long);
        let long = import_view(&s, Some("Home"), &Importing { lines: Some(5000), ..i.clone() });
        assert_eq!(("5,000 lines, too many to edit here", true), (long.long.as_str(), long.ready));

        let moved = import_view(&s, Some("Trip"), &i);
        assert_eq!(("The profile changed. Open Import list again.", false), (moved.problem.as_str(), moved.ready));
        let bad = import_view(&s, Some("Home"), &Importing { error: Some(TOO_LARGE.into()), ..i.clone() });
        assert_eq!((TOO_LARGE, false), (bad.problem.as_str(), bad.ready));
        // While a changed list is being read, the last one's websites can't be added.
        let reading = import_view(&s, Some("Home"), &Importing { preview: None, ..i.clone() });
        assert_eq!(("", false), (reading.counts.as_str(), reading.ready));
        let full =
            Setup { sites: (1..sites::MAX).map(|n| (format!("s{n}.example"), DIRECT.into())).collect(), ..s.clone() };
        let over = import_view(&full, Some("Home"), &i);
        assert_eq!("2 websites to block · 1 already listed · 4 skipped", over.counts);
        assert_eq!(
            ("You can add 1 website. Shorten the list or remove websites first.", false),
            (over.problem.as_str(), over.ready)
        );
        assert_eq!("", import_view(&setup(&[]), None, &Importing::default()).profile);
    }

    fn set(names: &[&str]) -> IndexSet<String> {
        names.iter().map(|n| n.to_string()).collect()
    }

    /// An imported list is blocked at once in the profile it was read for, and undone at once.
    #[test]
    fn an_imported_list_is_blocked_and_undone_at_once() {
        let s = setup(&[("a.example", "us")]).save_as("Home").add("Trip", false);
        let w = world(s, &[("nord", "{}")]);
        assert_eq!(Some("Home".to_string()), w.ui.list_target());
        assert!(!w.ui.block_sites(set(&["b.example"]), Some("Trip".into())), "another profile is viewed");
        assert!(!w.ui.block_sites(set(&["a.example", "b.example"]), Some("Home".into())), "one is listed by now");
        assert!(!w.ui.block_sites(set(&[]), Some("Home".into())));
        assert!(w.ui.site_undo.borrow().is_none());
        assert!(w.ui.block_sites(set(&["b.example", "c.example"]), Some("Home".into())));
        let all = [("a.example", "us"), ("b.example", BLOCK), ("c.example", BLOCK)];
        assert_eq!(IndexMap::from(all.map(|(n, r)| (n.to_string(), r.to_string()))), w.setup().sites);
        w.ui.set_site("c.example", Some("nl"));
        w.ui.undo_sites();
        assert_eq!(
            vec!["a.example", "c.example"],
            w.setup().sites.keys().collect::<Vec<_>>(),
            "one given a route since stays"
        );
        assert!(w.ui.site_undo.borrow().is_none());

        // A profile not in use is changed alone.
        w.ui.view(Some("Trip"));
        assert!(w.ui.block_sites(set(&["d.example"]), w.ui.list_target()));
        assert!(!w.setup().sites.contains_key("d.example"));
        assert_eq!(Some(BLOCK), w.setup().view_as(Some("Trip")).sites.get("d.example").map(String::as_str));
        w.ui.undo_sites();
        assert!(!w.setup().view_as(Some("Trip")).sites.contains_key("d.example"));
    }

    /// Undo is offered for a while; a list imported meanwhile keeps its own, also when it is the same list again.
    #[test]
    fn undo_goes_after_a_while() {
        let w = world(setup(&[]), &[]);
        let batch = || Batch { target: None, names: set(&["a.example"]) };
        w.ui.offer_undo(batch(), Duration::from_millis(30));
        w.ui.offer_undo(batch(), Duration::from_secs(1));
        std::thread::sleep(Duration::from_millis(100));
        assert!(w.ui.site_undo.borrow().is_some(), "the first one's time is over, not this one's");
        until("the offer goes", || w.ui.site_undo.borrow().is_none());
    }

    #[test]
    fn websites_on_a_missing_route_are_dropped_together() {
        let w = world(setup(&[("a.example", "gone"), ("b.example", "us"), ("c.example", "gone")]), &[("nord", "{}")]);
        w.ui.drop_missing_sites();
        assert_eq!(vec!["b.example"], w.setup().sites.keys().collect::<Vec<_>>());
    }

    #[test]
    fn long_names_keep_both_ends() {
        let long = format!("{}.example.com", "a".repeat(60));
        assert_eq!("example.com", short("example.com"));
        assert_eq!((53, true), (short(&long).chars().count(), short(&long).ends_with(".example.com")));
        assert_eq!(("1 website", "0 websites", "1,005 websites"), (&*count(1), &*count(0), &*count(1005)));
    }
}
