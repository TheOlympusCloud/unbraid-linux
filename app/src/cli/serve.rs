//! The running unbraid's side of the command line: each command done as the window does it, on the window's own model
//! ([`Ui`]) and with the functions its pages call, then answered. Nothing here decides what a change means: that
//! stays in the model, so the window and the command line can't drift apart.

use super::*;
use crate::autostart::Autostart;
use crate::desktop_settings as ds;
use crate::limits::LIMIT_OPT;
use crate::model::{Country, DIRECT, Location, OWN, OwnServer, Route, Setup, filters};
use crate::providers::Provider;
use crate::ui::importer::Draft;
use crate::ui::picker::{self, NORD_GROUPS};
use crate::ui::{LimitAsk, Ui, apps as apps_logic, settings as logic, tour};
use crate::vpn::{Phase, TsNode, VpnState};
use crate::{speed_test, stats, taildrop};
use indexmap::IndexMap;
use serde_json::json;
use std::sync::{Arc, Mutex, PoisonError};

/// One change at a time. The launcher's words (connect, disconnect, pause, status) never take it: they don't wait
/// behind a slow command.
static TURN: Mutex<()> = Mutex::new(());

/// How long a request waits for what runs off its thread: a sign-in, a catalogue, a sign-out.
const WAIT: Duration = Duration::from_secs(60);

/// Does `req` on `ui`, the window's model, and answers it. Only route and app changes see the profile `--profile`
/// names, as the window does while it shows one, and only for the length of the change itself.
pub fn answer(ui: &Arc<Ui>, req: Request) -> Reply {
    // As the window's thread does for the speed test: what the model starts with tokio::spawn runs on the app's runtime.
    let _inside = ui.rt().enter();
    match &req.cmd {
        Cmd::Connect { wait } => return connect(ui, *wait),
        Cmd::Disconnect => {
            ui.disconnect();
            return Reply::ok("");
        }
        Cmd::Pause { minutes } => {
            return match instance::pause_minutes(minutes.as_deref().unwrap_or("")) {
                Some(m) => {
                    ui.pause(m);
                    Reply::ok("")
                }
                None => Reply::fail(USAGE, instance::PAUSE_REFUSED.trim_start_matches("error: ")),
            };
        }
        Cmd::Status => return status(ui),
        _ => {}
    }
    let _turn = TURN.lock().unwrap_or_else(PoisonError::into_inner);
    let asked = ui.limit_ask.borrow().clone();
    let mut r = run(ui, &req);
    if let Err(e) = settle(ui, req.over_limit, &asked) {
        r = e;
    }
    ui.store().flush();
    if r.code == OK && *ui.store().unsaved.borrow() {
        r.text = format!("{}\nCouldn't save this: it is lost when unbraid quits.", r.text).trim().into();
        r.code = FAILED;
    }
    r
}

/// `f`, after which the window shows again the profile it showed (if it still can): the model shows a profile it
/// makes or can't use yet. Nothing is sent to the window when nothing moved.
fn keep_view<T>(ui: &Arc<Ui>, f: impl FnOnce() -> T) -> T {
    let before = ui.viewing.borrow().clone();
    let r = f();
    let s = ui.store().current();
    let back = before.filter(|b| Some(b) != s.profile.as_ref() && s.profiles.iter().any(|p| p.name == *b));
    ui.viewing.send_if_modified(|v| std::mem::replace(v, back.clone()) != back);
    r
}

/// A route or app change `f` on profile `p` (none: the one in use), as the window makes it while showing that
/// profile, with the answer to a provider's limit it may raise. Its lookups and waits come before: the window shows
/// another profile only for the change itself.
fn change(ui: &Arc<Ui>, req: &Request, f: impl FnOnce() -> Reply) -> Reply {
    keep_view(ui, || {
        let s = ui.store().current();
        let want = req.profile.clone().filter(|p| Some(p) != s.profile.as_ref());
        ui.viewing.send_if_modified(|v| std::mem::replace(v, want.clone()) != want);
        let asked = ui.limit_ask.borrow().clone();
        let r = f();
        settle(ui, req.over_limit, &asked).map_or_else(|e| e, |()| r)
    })
}

/// The setup as profile `p` routes it (none: the one in use), and whether `p` exists.
fn as_shown(ui: &Arc<Ui>, p: Option<&str>) -> Result<Setup, Reply> {
    let s = ui.store().current();
    match p {
        Some(p) if !s.profiles.iter().any(|x| x.name == p) => Err(no_profile(p)),
        p => Ok(s.view_as(p)),
    }
}

/// A change that would take a provider over its limit waits on an answer, which the window asks for: here it's the
/// one given with --over-limit, else none, and the change is dropped. `asked` is a question that waited before.
fn settle(ui: &Arc<Ui>, over_limit: Option<OverLimit>, asked: &Option<Arc<LimitAsk>>) -> Result<(), Reply> {
    let ask = ui.limit_ask.borrow().clone();
    let Some(ask) = ask.filter(|a| asked.as_ref().is_none_or(|b| !Arc::ptr_eq(a, b))) else { return Ok(()) };
    ui.limit_ask.send_replace(None);
    match (over_limit, &ask.share) {
        (Some(OverLimit::Apply), _) => {
            (ask.apply)();
            Ok(())
        }
        (Some(OverLimit::Share), Some((_, share))) => {
            share();
            Ok(())
        }
        (Some(OverLimit::Share), None) => {
            Err(Reply::fail(ASK, format!("{}\nNo server to share: use --over-limit apply", ask.text)))
        }
        (None, share) => Err(Reply::fail(
            ASK,
            format!(
                "{}\nNot done. Again with --over-limit apply{}",
                ask.text,
                share
                    .as_ref()
                    .map_or(String::new(), |(name, _)| format!(", or --over-limit share to put both on {name}"))
            ),
        )),
    }
}

fn run(ui: &Arc<Ui>, req: &Request) -> Reply {
    match &req.cmd {
        Cmd::Show | Cmd::Quit | Cmd::Completions { .. } | Cmd::Man { .. } => Reply::fail(USAGE, "not a request"),
        Cmd::Connect { .. } | Cmd::Disconnect | Cmd::Pause { .. } | Cmd::Status => unreachable!("answered first"),
        Cmd::Profile(ProfileArgs { cmd: None, .. }) => Reply::fail(USAGE, "unbraid profile NAME opens the window"),
        Cmd::Profile(ProfileArgs { cmd: Some(c), .. }) => profile(ui, c, req),
        Cmd::Route(c) => route(ui, c, req),
        Cmd::App(c) => app(ui, c, req),
        Cmd::Locations(a) => locations(ui, a),
        Cmd::Favorite(c) => favorite(ui, c),
        Cmd::Provider(c) => provider(ui, c),
        Cmd::Server(c) => server(ui, c),
        Cmd::Tailscale(c) => tailscale(ui, c),
        Cmd::Home(c) => home(ui, c),
        Cmd::Dns(c) => dns(ui, c),
        Cmd::Settings(c) => settings(ui, c),
        Cmd::Stats(c) => statistics(ui, c),
        Cmd::SpeedTest(a) => speed(ui, a),
        Cmd::Consent(c) => consent(ui, c),
        Cmd::SignOutAll { yes } => sign_out_all(ui, *yes),
    }
}

// ---- answers ---------------------------------------------------------------------------------------------------------

fn no_profile(p: &str) -> Reply {
    Reply::fail(NOT_FOUND, format!("No profile {p} (unbraid profile list)"))
}

/// Rows under a head, in columns.
fn table(head: &[&str], rows: &[Vec<String>]) -> String {
    let mut width: Vec<usize> = head.iter().map(|h| h.chars().count()).collect();
    for r in rows {
        for (i, c) in r.iter().enumerate() {
            width[i] = width[i].max(c.chars().count());
        }
    }
    let line = |cells: Vec<&str>| {
        let n = cells.len();
        cells
            .into_iter()
            .enumerate()
            .map(|(i, c)| if i + 1 == n { c.to_string() } else { format!("{c:<w$}", w = width[i]) })
            .collect::<Vec<_>>()
            .join("  ")
            .trim_end()
            .to_string()
    };
    std::iter::once(line(head.to_vec()))
        .chain(rows.iter().map(|r| line(r.iter().map(String::as_str).collect())))
        .collect::<Vec<_>>()
        .join("\n")
}

fn on_off(on: bool) -> &'static str {
    if on { "on" } else { "off" }
}

/// Polls `f` until it holds, or `limit` passes.
fn until(limit: Duration, f: impl Fn() -> bool) -> bool {
    let end = Instant::now() + limit;
    loop {
        if f() {
            return true;
        }
        if Instant::now() >= end {
            return false;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// Waits for `done` after work the model runs off its thread; a notice it leaves meanwhile (something it couldn't do,
/// or asks to be tried again) is the answer instead.
fn wait_for(ui: &Arc<Ui>, what: &str, done: impl Fn() -> bool) -> Reply {
    let before = ui.notice.borrow().clone();
    let changed = || *ui.notice.borrow() != before;
    if !until(WAIT, || done() || changed()) {
        return Reply::fail(FAILED, format!("{what} is taking long; the window shows how it ends"));
    }
    match ui.notice.borrow().clone().filter(|_| changed()) {
        Some(n) if !done() => Reply::fail(FAILED, n),
        Some(n) => Reply::ok(n),
        None => Reply::ok(""),
    }
}

// ---- the connection ------------------------------------------------------------------------------------------------

/// What a connect still needs, with the command that gives it; none when it can connect.
pub fn unready(s: &Setup, accounts: &IndexMap<String, String>) -> Option<String> {
    if !tour::welcomed() {
        Some("Go through the welcome first: in the window, or unbraid consent welcome".into())
    } else if !tour::vpn_ok() {
        Some("Agree to how the VPN works first: in the window, or unbraid consent vpn".into())
    } else if accounts.is_empty() && !s.routes.iter().any(Route::imported) && s.servers.is_empty() && !s.home.tailscale
    {
        Some("Sign in to a provider or add a server of your own first: unbraid provider sign-in, unbraid server".into())
    } else {
        None
    }
}

fn connect(ui: &Arc<Ui>, wait: bool) -> Reply {
    if let Some(why) = unready(&ui.store().current(), &ui.store().current_accounts()) {
        return Reply::fail(ASK, why);
    }
    ui.connect();
    if !wait {
        return Reply::ok("");
    }
    let vpn = ui.vpn();
    let done = || {
        let v = vpn.borrow();
        v.phase == Phase::On || v.error.is_some() && v.phase != Phase::Connecting
    };
    until(Duration::from_secs(1), || vpn.borrow().phase != Phase::Off);
    if !until(WAIT, done) {
        return Reply::fail(FAILED, "Still connecting after a minute");
    }
    let v = vpn.borrow().clone();
    match v.error {
        Some(e) if v.phase != Phase::On => Reply::fail(FAILED, e),
        _ => status(ui),
    }
}

fn phase_name(p: Phase) -> &'static str {
    match p {
        Phase::Off => "off",
        Phase::Connecting => "connecting",
        Phase::On => "on",
        Phase::Paused => "paused",
    }
}

/// The plain `status` line: the phase, what runs, and the error on a line of its own.
pub fn status_line(v: &VpnState, summary: &str) -> String {
    let summary = if summary.is_empty() { String::new() } else { format!(" · {summary}") };
    format!("{}{summary}{}", phase_name(v.phase), v.error.as_ref().map(|e| format!("\n{e}")).unwrap_or_default())
}

/// `status` while unbraid isn't running.
pub fn off() -> Reply {
    Reply::ok("off").with(json!({ "phase": "off", "running": false }))
}

fn status(ui: &Arc<Ui>) -> Reply {
    let v = ui.vpn().borrow().clone();
    let summary = ui.live().summary.borrow().clone();
    let s = ui.store().current();
    let routes: Vec<Value> = s
        .active_routes()
        .iter()
        .map(|r| json!({ "id": r.id, "name": r.name(), "via": r.source(), "server": v.servers.get(&r.id).map(|x| &x.name) }))
        .collect();
    Reply::ok(status_line(&v, &summary)).with(json!({
        "running": true,
        "phase": phase_name(v.phase),
        "summary": summary,
        "error": v.error,
        "since": v.since,
        "paused_until": (v.phase == Phase::Paused).then_some(v.paused_until),
        "profile": s.profile,
        "routes": routes,
        "stuck": v.stuck,
        "dropping": v.dropping,
        "tailscale": { "state": v.ts_state, "login_url": v.ts_login_url },
        "unsaved": *ui.store().unsaved.borrow(),
    }))
}

// ---- profiles ------------------------------------------------------------------------------------------------------

fn profile(ui: &Arc<Ui>, c: &ProfileCmd, req: &Request) -> Reply {
    let s = ui.store().current();
    let exists = |n: &str| s.profiles.iter().any(|p| p.name == n);
    match c {
        ProfileCmd::List => {
            let rows: Vec<Vec<String>> = s
                .saved()
                .iter()
                .map(|p| {
                    let mark = if s.profile.as_deref() == Some(p.name.as_str()) { "*" } else { "" };
                    let default = s.route(Some(&p.default_route)).map_or_else(|| p.default_route.clone(), Route::name);
                    vec![mark.into(), p.name.clone(), default, p.apps.len().to_string()]
                })
                .collect();
            let data: Vec<Value> = s
                .saved()
                .iter()
                .map(|p| {
                    json!({ "name": p.name, "in_use": s.profile.as_deref() == Some(p.name.as_str()), "ready": p.ready(),
                        "default_route": p.default_route, "apps": p.apps })
                })
                .collect();
            let text = if rows.is_empty() {
                "No saved profiles".into()
            } else {
                table(&["", "PROFILE", "DEFAULT", "APPS"], &rows)
            };
            Reply::ok(text).with(json!(data))
        }
        ProfileCmd::Use { name } if !exists(name) => no_profile(name),
        ProfileCmd::Use { name } => keep_view(ui, || {
            let asked = ui.limit_ask.borrow().clone();
            ui.use_profile(name);
            settle(ui, req.over_limit, &asked)?;
            let s = ui.store().current();
            Ok(if s.profile.as_deref() == Some(name.as_str()) {
                Reply::ok("")
            } else if s.profiles.iter().any(|p| p.name == *name && !p.ready()) {
                Reply::fail(
                    ASK,
                    format!("{name} has no default route yet: unbraid route default ROUTE --profile {name}"),
                )
            } else {
                Reply::fail(FAILED, format!("Couldn't switch to {name}"))
            })
        })
        .unwrap_or_else(|e| e),
        ProfileCmd::New { name, empty } => match s.profile_name(name, None) {
            None => Reply::fail(
                FAILED,
                format!("A profile name is 1 to {} characters, not one already used", crate::model::PROFILE_NAME),
            ),
            Some(_) if s.profiles.len() >= crate::model::MAX_PROFILES => {
                Reply::fail(FAILED, format!("{} profiles at most", crate::model::MAX_PROFILES))
            }
            Some(n) => {
                keep_view(ui, || ui.new_profile(name, *empty));
                Reply::ok(format!("Saved {n}")).with(json!({ "name": n }))
            }
        },
        ProfileCmd::Rename { name, .. } if !exists(name) => no_profile(name),
        ProfileCmd::Rename { name, new_name } => match s.profile_name(new_name, Some(name)) {
            None => Reply::fail(
                FAILED,
                format!("A profile name is 1 to {} characters, not one already used", crate::model::PROFILE_NAME),
            ),
            Some(n) => {
                ui.rename_profile(name, new_name);
                Reply::ok("").with(json!({ "name": n }))
            }
        },
        ProfileCmd::Remove { name } if !exists(name) => no_profile(name),
        ProfileCmd::Remove { name } => {
            ui.forget_profile(name);
            Reply::ok("")
        }
        ProfileCmd::Move { name, .. } if !exists(name) => no_profile(name),
        ProfileCmd::Move { name, by } => {
            ui.move_profile(name, *by);
            Reply::ok("")
        }
    }
}

// ---- places --------------------------------------------------------------------------------------------------------

/// Where a route can exit, as the picker hands it on. Made once per request: its size doesn't matter.
#[allow(clippy::large_enum_variant)]
enum Target {
    Loc(Location),
    Own(OwnServer),
    Node { ip: String, name: Option<String> },
}

fn find_provider(id: &str) -> Option<&'static dyn Provider> {
    providers::all().into_iter().find(|p| p.id() == id || p.name().eq_ignore_ascii_case(id))
}

fn no_provider(id: &str) -> Reply {
    Reply::fail(NOT_FOUND, format!("No provider {id} (unbraid provider list)"))
}

/// A provider signed in, with its account.
fn signed_in(ui: &Arc<Ui>, id: &str) -> Result<(&'static dyn Provider, String), Reply> {
    let p = find_provider(id).ok_or_else(|| no_provider(id))?;
    let account = ui.store().current_accounts().get(p.id()).cloned();
    account.map(|a| (p, a)).ok_or_else(|| {
        Reply::fail(FAILED, format!("Sign in to {} first: unbraid provider sign-in {}", p.name(), p.id()))
    })
}

/// A provider's countries, as the picker reads them: the saved list, else read now.
fn countries(ui: &Arc<Ui>, id: &str, refresh: bool) -> Vec<Country> {
    until(Duration::from_secs(10), || *ui.catalogs_read.borrow());
    let have = || ui.countries.borrow().get(id).cloned().unwrap_or_default();
    if refresh || have().is_empty() {
        let n = *ui.refreshed.borrow();
        ui.refresh_countries(id);
        until(WAIT, || *ui.refreshed.borrow() != n);
    }
    have()
}

fn same(a: &str, b: &str) -> bool {
    crate::model::eq_ignore_case(a.trim(), b.trim())
}

/// A word as a Nord key: "Double VPN", "double-vpn" and "legacy_double_vpn" are the same.
fn key_of(word: &str) -> String {
    word.trim().to_lowercase().replace([' ', '-'], "_")
}

fn nord_group(word: &str) -> Result<Option<String>, Reply> {
    let w = key_of(word);
    NORD_GROUPS
        .iter()
        .find(|(k, label)| k.is_some_and(|k| k == w || k == format!("legacy_{w}")) || key_of(label) == w)
        .map(|(k, _)| k.map(str::to_string))
        .ok_or_else(|| Reply::fail(USAGE, format!("No server type {word}: p2p, dedicated-ip, double-vpn or onion")))
}

fn nord_protocol(word: &str) -> Result<Option<String>, Reply> {
    match key_of(word).as_str() {
        "nordlynx" | "wireguard" => Ok(None),
        p @ ("openvpn_udp" | "openvpn_tcp") => Ok(Some(p.into())),
        _ => Err(Reply::fail(USAGE, format!("No protocol {word}: nordlynx, openvpn-udp or openvpn-tcp"))),
    }
}

fn find_server<'a>(s: &'a Setup, key: &str) -> Result<&'a OwnServer, Reply> {
    let hits: Vec<&OwnServer> = s.servers.iter().filter(|v| v.id == key || same(&v.name(), key)).collect();
    match hits.as_slice() {
        [one] => Ok(one),
        [] => Err(Reply::fail(NOT_FOUND, format!("No server {key} (unbraid server list)"))),
        _ => {
            Err(Reply::fail(FAILED, format!("More than one server is called {key}: give its id (unbraid server list)")))
        }
    }
}

fn find_node<'a>(nodes: &'a [TsNode], key: &str) -> Option<&'a TsNode> {
    nodes.iter().find(|n| n.ip == key || n.id == key || same(&n.name, key))
}

/// The place `p` names, read as the picker shows it: the provider's catalogue, a server it lists, a saved server or a
/// tailnet node.
fn place(ui: &Arc<Ui>, p: &Place) -> Result<Target, Reply> {
    if let Some(key) = &p.own {
        return Ok(Target::Own(find_server(&ui.store().current(), key)?.clone()));
    }
    if let Some(key) = &p.tailscale_exit {
        let nodes = ui.vpn().borrow().ts_exit_nodes.clone();
        return match find_node(&nodes, key) {
            Some(n) => Ok(Target::Node { ip: n.ip.clone(), name: Some(n.name.clone()) }),
            None if picker::valid_node(key) && key.parse::<std::net::Ipv4Addr>().is_ok() => {
                Ok(Target::Node { ip: key.clone(), name: None })
            }
            None => Err(Reply::fail(
                NOT_FOUND,
                format!("No exit node {key} (unbraid tailscale exit-nodes; Tailscale lists them while connected)"),
            )),
        };
    }
    let Some(id) = &p.provider else {
        return Err(Reply::fail(USAGE, "Name a place: --provider, --own or --tailscale-exit"));
    };
    let (pr, account) = signed_in(ui, id)?;
    let nord = pr.id() == "nord";
    if !nord && (p.group.is_some() || p.protocol.is_some()) {
        return Err(Reply::fail(USAGE, "--group and --protocol are NordVPN's"));
    }
    let group = p.group.as_deref().map(nord_group).transpose()?.flatten();
    let protocol = p.protocol.as_deref().map(nord_protocol).transpose()?.flatten();
    let at = |l: Location| Location { group: group.clone(), protocol: protocol.clone(), ..l };
    let Some(cw) = &p.country else { return Ok(Target::Loc(at(Location::of(pr.id())))) };
    let list = countries(ui, pr.id(), false);
    let Some(c) = list.iter().find(|c| same(&c.code, cw) || same(&c.name, cw)) else {
        return Err(Reply::fail(
            NOT_FOUND,
            format!("{} has no country {cw} (unbraid locations {})", pr.name(), pr.id()),
        ));
    };
    let mut l = at(Location::country(pr.id(), c.id, &c.code, &c.name));
    if let Some(cw) = &p.city {
        let Some(t) = c.cities.iter().find(|t| same(&t.name, cw)) else {
            return Err(Reply::fail(NOT_FOUND, format!("{} has no city {cw} in {}", pr.name(), c.name)));
        };
        l = Location { city_id: Some(t.id), city: Some(t.name.clone()), region: t.key.clone(), ..l };
    }
    if let Some(name) = &p.server {
        let list = picker::servers(&l, Some(&account));
        let Some(v) = list.into_iter().find(|v| same(&v.name, name)) else {
            return Err(Reply::fail(
                NOT_FOUND,
                format!(
                    "{} lists no server {name} there (unbraid locations {} --country {} --servers)",
                    pr.name(),
                    pr.id(),
                    c.code
                ),
            ));
        };
        l = Location { pinned: Some(v), ..l };
    }
    Ok(Target::Loc(picker::picked(&l)))
}

// ---- routes --------------------------------------------------------------------------------------------------------

/// Route `key` in `s`: its id, "default", or its name when no other route has it.
fn find_route<'a>(s: &'a Setup, key: &str) -> Result<&'a Route, Reply> {
    let key = if key == "default" { s.default_route.as_str() } else { key };
    if let Some(r) = s.route(Some(key)) {
        return Ok(r);
    }
    let hits: Vec<&Route> = s.routes.iter().filter(|r| same(&r.name(), key)).collect();
    match hits.as_slice() {
        [one] => Ok(one),
        [] => Err(Reply::fail(NOT_FOUND, format!("No route {key} (unbraid route list)"))),
        many => Err(Reply::fail(
            FAILED,
            format!(
                "{} routes are called {key}: give one's id ({})",
                many.len(),
                many.iter().map(|r| r.id.as_str()).collect::<Vec<_>>().join(", ")
            ),
        )),
    }
}

/// What the command line shows of a route: never its keys or passwords.
fn route_json(s: &Setup, r: &Route, apps: usize) -> Value {
    let l = &r.loc;
    json!({
        "id": r.id, "name": r.name(), "via": r.source(), "code": r.code(), "default": s.default_route == r.id,
        "provider": (!r.imported()).then_some(&l.provider), "country": l.country, "country_code": l.country_code,
        "city": l.city, "server": l.pinned.as_ref().map(|p| &p.name), "group": l.group, "protocol": l.protocol,
        "own_server": r.own, "tailscale_exit": r.ts_exit, "destinations": r.destinations,
        "vpn_dns": r.vpn_dns, "protection": r.filter, "protected": s.protects(r), "apps": apps,
    })
}

fn route(ui: &Arc<Ui>, c: &RouteCmd, req: &Request) -> Reply {
    let s = match as_shown(ui, req.profile.as_deref()) {
        Ok(s) => s,
        Err(e) => return e,
    };
    match c {
        RouteCmd::List => {
            let hidden = ui.store().current().hidden_routes(req.profile.as_deref());
            let shown: Vec<&Route> = s.routes.iter().filter(|r| !hidden.contains(&r.id)).collect();
            let apps = |id: &str| s.apps.values().filter(|v| *v == id).count();
            let rows: Vec<Vec<String>> = shown
                .iter()
                .map(|r| {
                    let place = if r.imported() { r.source() } else { format!("{} · {}", r.source(), r.loc.label()) };
                    vec![
                        if s.default_route == r.id { "*".into() } else { String::new() },
                        r.id.clone(),
                        r.name(),
                        place,
                        apps(&r.id).to_string(),
                        r.destinations.join(", "),
                    ]
                })
                .collect();
            let mut text = table(&["", "ID", "NAME", "VIA", "APPS", "DOMAINS AND NETWORKS"], &rows);
            if s.default_route == DIRECT {
                text.push_str("\nDefault: Direct");
            }
            let data: Vec<Value> = shown.iter().map(|r| route_json(&s, r, apps(&r.id))).collect();
            Reply::ok(text).with(json!({ "default": s.default_route, "routes": data }))
        }
        RouteCmd::Add { place: p, default } => {
            let t = match place(ui, p) {
                Ok(t) => t,
                Err(r) => return r,
            };
            change(ui, req, || {
                // A new route, then the default if asked: the window's New route and Make default.
                let id = match t {
                    Target::Loc(l) => ui.add_route(&l),
                    Target::Own(v) => ui.use_server("", &v),
                    Target::Node { ip, name } => {
                        if let Some(r) = ui.ts_lock(&ip) {
                            return Reply::fail(FAILED, picker::lock_note(&ui.store().current(), &r));
                        }
                        ui.add_ts_exit("", &ip, name.as_deref());
                        let s = ui.shown();
                        s.routes
                            .iter()
                            .find(|r| r.ts_exit.as_deref() == Some(ip.as_str()))
                            .map(|r| r.id.clone())
                            .unwrap_or_default()
                    }
                };
                if *default {
                    ui.set_default(&id);
                }
                Reply::ok(id.clone()).with(json!({ "id": id }))
            })
        }
        RouteCmd::Set { route: key, place: p } => {
            let r = match find_route(&s, key) {
                Ok(r) => r.id.clone(),
                Err(e) => return e,
            };
            let t = match place(ui, p) {
                Ok(t) => t,
                Err(e) => return e,
            };
            change(ui, req, || {
                let own = ui.own_route(&r);
                match t {
                    Target::Loc(l) => ui.set_location(&own, &l),
                    Target::Own(v) => {
                        ui.use_server(&own, &v);
                    }
                    Target::Node { ip, name } => {
                        if let Some(r) = ui.ts_lock(&ip) {
                            return Reply::fail(FAILED, picker::lock_note(&ui.store().current(), &r));
                        }
                        ui.add_ts_exit(&own, &ip, name.as_deref());
                    }
                }
                Reply::ok(own.clone()).with(json!({ "id": own }))
            })
        }
        RouteCmd::Default { route: key } => {
            let id = if key.eq_ignore_ascii_case(DIRECT) {
                DIRECT.to_string()
            } else {
                match find_route(&s, key) {
                    Ok(r) => r.id.clone(),
                    Err(e) => return e,
                }
            };
            change(ui, req, || {
                ui.set_default(&id);
                Reply::ok("")
            })
        }
        RouteCmd::Rename { route: key, name } => match find_route(&s, key) {
            Err(e) => e,
            Ok(r) if !r.imported() => {
                Reply::fail(FAILED, "Only a route on one of your own servers or a Tailscale exit can be renamed")
            }
            Ok(_) if name.trim().is_empty() => Reply::fail(USAGE, "The name is empty"),
            Ok(r) => {
                ui.rename_route(&r.id, name);
                Reply::ok("")
            }
        },
        RouteCmd::Destinations { route: key, set, clear, vpn_dns } => {
            let r = match find_route(&s, key) {
                Ok(r) => r,
                Err(e) => return e,
            };
            let text = match (set, clear) {
                (_, true) => String::new(),
                (Some(t), _) => t.clone(),
                (None, false) if vpn_dns.is_some() => r.destinations.join(" "),
                (None, false) => {
                    let mut shown = r.destinations.join("\n");
                    if r.vpn_dns && !shown.is_empty() {
                        shown += "\nLooked up with this VPN's own DNS";
                    }
                    return Reply::ok(shown)
                        .with(json!({ "id": r.id, "destinations": r.destinations, "vpn_dns": r.vpn_dns }));
                }
            };
            let vpn_dns = vpn_dns.map_or(r.vpn_dns, |s| s.on());
            let Some(d) = crate::compiler::destinations(&text) else {
                return Reply::fail(
                    USAGE,
                    "Domains like corp.example.com, or IPv4 networks like 10.20.0.0/16 (/8 or narrower, not this computer's own or multicast)",
                );
            };
            change(ui, req, || {
                ui.set_destinations(&r.id, &text, vpn_dns);
                Reply::ok("").with(json!({ "destinations": d, "vpn_dns": vpn_dns }))
            })
        }
        RouteCmd::Protection { route: key, setting } => match find_route(&s, key) {
            Err(e) => e,
            Ok(r) if r.imported() => Reply::fail(
                FAILED,
                "Protection is set on a provider's routes; your own servers use the DNS filter (unbraid dns)",
            ),
            Ok(r) => {
                let page = s.opt(&r.loc.provider, providers::PROTECT).as_deref() == Some("on");
                ui.set_filter(
                    &r.id,
                    match setting {
                        Protection::On => true,
                        Protection::Off => false,
                        Protection::Provider => page,
                    },
                );
                Reply::ok("")
            }
        },
        RouteCmd::Remove { route: key } => match find_route(&s, key) {
            Err(e) => e,
            Ok(r) => {
                let id = r.id.clone();
                ui.remove_route(&id);
                if ui.store().current().route(Some(&id)).is_some() {
                    Reply::fail(FAILED, "The last route stays while it's the default: make another the default first")
                } else {
                    Reply::ok("")
                }
            }
        },
        RouteCmd::Drop { .. } if req.profile.is_none() => {
            Reply::fail(USAGE, "drop takes a route out of a profile: add --profile NAME")
        }
        RouteCmd::Drop { route: key } => match find_route(&s, key) {
            Err(e) => e,
            Ok(r) => change(ui, req, || {
                ui.drop_route(&r.id);
                Reply::ok("")
            }),
        },
    }
}

// ---- locations and favourites --------------------------------------------------------------------------------------

fn locations(ui: &Arc<Ui>, a: &LocationsArgs) -> Reply {
    let (p, account) = match signed_in(ui, &a.provider) {
        Ok(x) => x,
        Err(e) => return e,
    };
    let mut list = countries(ui, p.id(), a.refresh);
    if let Some(g) = &a.group {
        let group = match nord_group(g) {
            Ok(Some(g)) if p.id() == "nord" => g,
            Ok(_) => return Reply::fail(USAGE, "--group is NordVPN's: p2p, dedicated-ip, double-vpn or onion"),
            Err(e) => return e,
        };
        let Some(allowed) = ui.rt().block_on(ui.nord_group_countries(&group)) else {
            return Reply::fail(FAILED, "Couldn't read which countries have that server type");
        };
        list.retain(|c| allowed.iter().any(|x| same(x, &c.code)));
    }
    if list.is_empty() {
        return Reply::fail(FAILED, format!("{} lists no countries: unbraid provider refresh {}", p.name(), p.id()));
    }
    let Some(cw) = &a.country else {
        let rows: Vec<Vec<String>> = list
            .iter()
            .map(|c| {
                vec![
                    c.code.clone(),
                    c.name.clone(),
                    c.cities.iter().map(|t| t.name.as_str()).collect::<Vec<_>>().join(", "),
                ]
            })
            .collect();
        let data: Vec<Value> = list
            .iter()
            .map(|c| json!({ "code": c.code, "name": c.name, "servers": c.server_count, "cities": c.cities.iter().map(|t| &t.name).collect::<Vec<_>>() }))
            .collect();
        return Reply::ok(table(&["CODE", "COUNTRY", "CITIES"], &rows)).with(json!(data));
    };
    let Some(c) = list.iter().find(|c| same(&c.code, cw) || same(&c.name, cw)) else {
        return Reply::fail(NOT_FOUND, format!("{} has no country {cw}", p.name()));
    };
    let mut text = format!(
        "{} {}\nCities: {}",
        c.code,
        c.name,
        c.cities.iter().map(|t| t.name.as_str()).collect::<Vec<_>>().join(", ")
    );
    let mut data =
        json!({ "code": c.code, "name": c.name, "cities": c.cities.iter().map(|t| &t.name).collect::<Vec<_>>() });
    if a.servers {
        let list = picker::servers(&Location::country(p.id(), c.id, &c.code, &c.name), Some(&account));
        let rows: Vec<Vec<String>> = list
            .iter()
            .map(|v| {
                vec![v.name.clone(), v.city.clone(), if v.load >= 0 { format!("{}%", v.load) } else { String::new() }]
            })
            .collect();
        text = format!("{text}\n{}", table(&["SERVER", "CITY", "LOAD"], &rows));
        data["servers"] = json!(
            list.iter()
                .map(|v| json!({ "name": v.name, "city": v.city, "load": (v.load >= 0).then_some(v.load) }))
                .collect::<Vec<_>>()
        );
    }
    Reply::ok(text).with(data)
}

fn favorite(ui: &Arc<Ui>, c: &FavoriteCmd) -> Reply {
    let s = ui.store().current();
    let (p, add) = match c {
        FavoriteCmd::List => {
            let rows: Vec<Vec<String>> =
                s.favorites.iter().map(|f| vec![providers::short(&f.provider), f.code(), f.label()]).collect();
            let data: Vec<Value> = s
                .favorites
                .iter()
                .map(|f| json!({ "provider": f.provider, "country_code": f.country_code, "label": f.label() }))
                .collect();
            return Reply::ok(table(&["PROVIDER", "CODE", "PLACE"], &rows)).with(json!(data));
        }
        FavoriteCmd::Add { place } => (place, true),
        FavoriteCmd::Remove { place } => (place, false),
    };
    if p.provider.is_none() {
        return Reply::fail(USAGE, "A favourite is a provider's place: --provider");
    }
    let l = match place(ui, p) {
        Ok(Target::Loc(l)) => l,
        Ok(_) => return Reply::fail(USAGE, "A favourite is a provider's place: --provider"),
        Err(e) => return e,
    };
    let starred = s.favorites.iter().any(|f| f.fav_key() == l.fav_key());
    if starred != add {
        ui.toggle_favorite(&l);
    }
    Reply::ok("")
}

// ---- apps ----------------------------------------------------------------------------------------------------------

/// The installed apps, read once the user agreed to it.
fn installed(ui: &Arc<Ui>) -> Result<Vec<apps_logic::AppInfo>, Reply> {
    if !*ui.disclosed.borrow() {
        return Err(Reply::fail(ASK, "unbraid reads your installed apps only once you agree: unbraid consent apps"));
    }
    if ui.apps.borrow().is_empty() {
        ui.refresh_apps();
        until(Duration::from_secs(20), || !ui.apps.borrow().is_empty());
    }
    Ok(ui.apps.borrow().clone())
}

fn find_app<'a>(apps: &'a [apps_logic::AppInfo], key: &str) -> Result<&'a apps_logic::AppInfo, Reply> {
    if let Some(a) = apps.iter().find(|a| a.pkg == key) {
        return Ok(a);
    }
    let hits: Vec<&apps_logic::AppInfo> = apps.iter().filter(|a| same(&a.label, key)).collect();
    match hits.as_slice() {
        [one] => Ok(one),
        [] => Err(Reply::fail(NOT_FOUND, format!("No app {key} (unbraid app list)"))),
        many => Err(Reply::fail(
            FAILED,
            format!(
                "{} apps are called {key}: give one's key ({})",
                many.len(),
                many.iter().map(|a| a.pkg.as_str()).collect::<Vec<_>>().join(", ")
            ),
        )),
    }
}

fn app(ui: &Arc<Ui>, c: &AppCmd, req: &Request) -> Reply {
    if let AppCmd::AddProgram { file } = c {
        let before = ui.notice.borrow().clone();
        return match ui.rt().block_on(ui.add_program(file.clone())) {
            Some(key) => Reply::ok(key.clone()).with(json!({ "app": key })),
            None => {
                let why = ui.notice.borrow().clone().filter(|n| Some(n) != before.as_ref());
                ui.notice.send_replace(before);
                Reply::fail(FAILED, why.unwrap_or_else(|| "Couldn't add that program".into()))
            }
        };
    }
    let s = match as_shown(ui, req.profile.as_deref()) {
        Ok(s) => s,
        Err(e) => return e,
    };
    let apps = match installed(ui) {
        Ok(a) => a,
        Err(e) => return e,
    };
    match c {
        AppCmd::List { all } => {
            // An app that runs as another's program takes that one's route, as the window shows it.
            let route_of = |a: &apps_logic::AppInfo| s.route_of(a.follows(&s).unwrap_or(&a.pkg));
            let own = |a: &apps_logic::AppInfo| s.apps.contains_key(&a.pkg) || a.follows(&s).is_some();
            let shown: Vec<&apps_logic::AppInfo> = apps.iter().filter(|a| *all || !a.system).collect();
            let rows: Vec<Vec<String>> = shown
                .iter()
                .map(|a| {
                    let r = route_of(a);
                    let via = if !a.routable {
                        "default (can't be told apart)".into()
                    } else if r == DIRECT {
                        "Direct".into()
                    } else {
                        s.route(Some(&r)).map_or(r.clone(), Route::name)
                    };
                    let via = match a.follows(&s) {
                        Some(k) => format!("{via} (with {k})"),
                        None if !own(a) && a.routable => format!("{via} (default)"),
                        None => via,
                    };
                    vec![a.pkg.clone(), a.label.clone(), a.kind.into(), via]
                })
                .collect();
            let data: Vec<Value> = shown
                .iter()
                .map(|a| {
                    json!({ "app": a.pkg, "name": a.label, "kind": a.kind, "system": a.system, "routable": a.routable,
                    "route": route_of(a), "exception": own(a), "with": a.follows(&s),
                    "filter_lookups": s.prefs.filter.through(&a.pkg) })
                })
                .collect();
            Reply::ok(table(&["APP", "NAME", "KIND", "ROUTE"], &rows)).with(json!(data))
        }
        AppCmd::Set { app: key, route: r, place: p } => {
            let a = match find_app(&apps, key) {
                Ok(a) => a,
                Err(e) => return e,
            };
            if !a.routable {
                return Reply::fail(
                    FAILED,
                    format!("{} can't be told apart from other programs, so it follows the default route", a.label),
                );
            }
            if p.given() {
                let (target, t) = match place(ui, p) {
                    Err(e) => return e,
                    Ok(t) => (format!("app:{}", a.pkg), t),
                };
                return change(ui, req, || {
                    match t {
                        Target::Loc(l) => ui.add_route_for(&a.pkg, &l),
                        Target::Own(v) => {
                            ui.use_server(&target, &v);
                        }
                        Target::Node { ip, name } => {
                            if let Some(r) = ui.ts_lock(&ip) {
                                return Reply::fail(FAILED, picker::lock_note(&ui.store().current(), &r));
                            }
                            ui.add_ts_exit(&target, &ip, name.as_deref());
                        }
                    }
                    Reply::ok("")
                });
            }
            let r = r.as_deref().unwrap_or("default");
            let to = match r {
                "default" => None,
                d if d.eq_ignore_ascii_case(DIRECT) => Some(DIRECT.to_string()),
                k => match find_route(&s, k) {
                    Ok(x) => Some(x.id.clone()),
                    Err(e) => return e,
                },
            };
            change(ui, req, || {
                ui.assign(&a.pkg, to.as_deref());
                Reply::ok("")
            })
        }
        AppCmd::Filter { app: key, switch } => {
            let a = match find_app(&apps, key) {
                Ok(a) => a,
                Err(e) => return e,
            };
            if s.prefs.filter.servers().is_empty() {
                return Reply::fail(FAILED, "Choose a DNS filter first: unbraid dns set");
            }
            if s.prefs.filter.through(&a.pkg) != switch.on() {
                ui.set_prefs(|p| apps_logic::filter_lookups(p, &a.pkg));
            }
            Reply::ok("")
        }
        AppCmd::AddProgram { .. } => unreachable!(),
    }
}

// ---- providers -----------------------------------------------------------------------------------------------------

fn fields_json(p: &dyn Provider) -> Vec<Value> {
    p.fields().iter().map(|f| json!({ "key": f.key, "label": f.label, "secret": f.secret, "file": f.file, "qr": f.qr, "hint": f.hint })).collect()
}

fn provider(ui: &Arc<Ui>, c: &ProviderCmd) -> Reply {
    let accounts = ui.store().current_accounts();
    match c {
        ProviderCmd::List => {
            let all = providers::all();
            let rows: Vec<Vec<String>> = all
                .iter()
                .map(|p| {
                    let fields = p
                        .fields()
                        .iter()
                        .map(|f| if f.secret { format!("{}*", f.key) } else { f.key.clone() })
                        .collect::<Vec<_>>()
                        .join(", ");
                    vec![
                        if accounts.contains_key(p.id()) { "*".into() } else { String::new() },
                        p.id().into(),
                        p.name().into(),
                        fields,
                    ]
                })
                .collect();
            let data: Vec<Value> = all
                .iter()
                .map(|p| json!({ "id": p.id(), "name": p.name(), "signed_in": accounts.contains_key(p.id()), "fields": fields_json(*p) }))
                .collect();
            Reply::ok(format!(
                "{}\n* signed in; a field marked * is secret: give it on stdin or in a file",
                table(&["", "ID", "NAME", "SIGN-IN FIELDS"], &rows)
            ))
            .with(json!(data))
        }
        ProviderCmd::Show { provider: id } => {
            let Some(p) = find_provider(id) else { return no_provider(id) };
            let s = ui.store().current();
            let mut data = json!({ "id": p.id(), "name": p.name(), "signed_in": accounts.contains_key(p.id()), "fields": fields_json(p), "help": p.help() });
            let mut text = format!(
                "{} ({})\nSign-in fields: {}",
                p.name(),
                p.id(),
                p.fields()
                    .iter()
                    .map(|f| format!("{}{}", f.key, if f.secret { " (secret)" } else { "" }))
                    .collect::<Vec<_>>()
                    .join(", ")
            );
            if let Some(account) = accounts.get(p.id()) {
                let opts = logic::provider_opts(p, account);
                let value =
                    |k: &str| s.opt(p.id(), k).or_else(|| providers::default_opt(p.id(), k)).unwrap_or_default();
                let rows: Vec<Vec<String>> = opts
                    .iter()
                    .map(|o| {
                        let choices = if o.choices.is_empty() {
                            "on, off".into()
                        } else {
                            o.choices.iter().map(|(k, _)| k.as_str()).collect::<Vec<_>>().join(", ")
                        };
                        vec![o.key.clone(), value(&o.key), choices, o.label.clone()]
                    })
                    .collect();
                let limit = p.limit(account);
                let device = p.device(account);
                let plan = p.plan(account);
                text = format!(
                    "{text}\nSigned in{}{}\nConnection limit: {} {}s{}\n{}",
                    plan.as_ref().map_or(String::new(), |v| format!(" · {v}")),
                    device.as_ref().map_or(String::new(), |d| format!("\n{}", d.line)),
                    s.opt(p.id(), LIMIT_OPT).or(limit.value.map(|v| v.to_string())).unwrap_or_else(|| "unknown".into()),
                    limit.unit,
                    if limit.per_tunnel { ", one per tunnel" } else { "" },
                    table(&["SETTING", "VALUE", "CHOICES", "WHAT"], &rows),
                );
                data["settings"] = json!(opts.iter().map(|o| json!({ "key": o.key, "label": o.label, "value": value(&o.key),
                    "choices": o.choices.iter().map(|(k, l)| json!({ "value": k, "label": l })).collect::<Vec<_>>(), "advanced": o.advanced })).collect::<Vec<_>>());
                data["limit"] = json!({ "unit": limit.unit, "per_tunnel": limit.per_tunnel, "provider_says": limit.value, "set": s.opt(p.id(), LIMIT_OPT) });
                data["device"] = json!(device.map(|d| json!({ "line": d.line, "url": d.url, "used": d.used })));
                data["plan"] = json!(plan);
            }
            Reply::ok(text).with(data)
        }
        ProviderCmd::SignIn { provider: id, fields, input, .. } => sign_in(ui, id, fields, input),
        ProviderCmd::SignOut { provider: id } => {
            let Some(p) = find_provider(id) else { return no_provider(id) };
            if !accounts.contains_key(p.id()) {
                return Reply::ok(format!("Not signed in to {}", p.name()));
            }
            ui.sign_out(p.id());
            wait_for(ui, "Signing out", || !ui.store().current_accounts().contains_key(p.id()))
        }
        ProviderCmd::Set { provider: id, key, value } => {
            let (p, account) = match signed_in(ui, id) {
                Ok(x) => x,
                Err(e) => return e,
            };
            if key == "limit" || key == LIMIT_OPT {
                let v = logic::clean(&format!("limit:{}", p.id()), value);
                if v != *value || !logic::valid(&format!("limit:{}", p.id()), &v) {
                    return Reply::fail(USAGE, "The limit is 1 to 999, or \"\" for what the provider says");
                }
                ui.set_opt(p.id(), LIMIT_OPT, &v);
                return Reply::ok("");
            }
            let opts = logic::provider_opts(p, &account);
            let Some(o) = opts.iter().find(|o| o.key == *key) else {
                return Reply::fail(
                    NOT_FOUND,
                    format!("{} has no setting {key} (unbraid provider show {})", p.name(), p.id()),
                );
            };
            let ok = if o.choices.is_empty() {
                value == "on" || value == "off"
            } else {
                o.choices.iter().any(|(k, _)| k == value)
            };
            if !ok {
                let choices = if o.choices.is_empty() {
                    "on or off".into()
                } else {
                    o.choices.iter().map(|(k, _)| k.as_str()).collect::<Vec<_>>().join(", ")
                };
                return Reply::fail(USAGE, format!("{key} takes {choices}"));
            }
            ui.set_opt(p.id(), key, value);
            Reply::ok("")
        }
        ProviderCmd::Refresh { provider: id } => {
            let (p, _) = match signed_in(ui, id) {
                Ok(x) => x,
                Err(e) => return e,
            };
            let n = countries(ui, p.id(), true).len();
            Reply::ok(format!("{n} countries")).with(json!({ "countries": n }))
        }
    }
}

/// Signs in as the window's form does, then answers with how it went: signed in, the provider's question (exit code
/// 4: answer it with the field it names), or why not.
fn sign_in(ui: &Arc<Ui>, id: &str, typed_in: &[String], input: &[(String, String)]) -> Reply {
    let Some(p) = find_provider(id) else { return no_provider(id) };
    let id = p.id();
    if ui.store().current_accounts().contains_key(id) {
        return Reply::ok(format!("Already signed in to {}", p.name()));
    }
    let mut typed = IndexMap::new();
    for (k, v) in input {
        match k.strip_prefix("qr:") {
            Some(k) => match crate::ui::qr::decode(Path::new(v)).filter(|t| !t.trim().is_empty()) {
                Some(t) => typed.insert(k.to_string(), t.trim().chars().take(200).collect()),
                None => return Reply::fail(FAILED, format!("No QR code found in {v}")),
            },
            None => typed.insert(k.clone(), v.clone()),
        };
    }
    let asked = ui.forms.borrow().challenges.get(id).map(|c| c.field.clone());
    let known: Vec<String> = p.fields().into_iter().chain(asked.clone()).map(|f| f.key).collect();
    if let Some(k) = typed.keys().find(|k| !known.contains(k)) {
        return Reply::fail(USAGE, format!("{} asks for {}, not {k}", p.name(), known.join(", ")));
    }
    // The question's field is known only here: a secret answer given on the command line is refused as the form's are.
    if let Some(f) = asked.filter(|f| f.secret && typed_in.iter().any(|t| t.split('=').next() == Some(f.key.as_str())))
    {
        return Reply::fail(
            USAGE,
            format!("{} is secret: give it with --stdin {} or --field-file {}=FILE", f.key, f.key, f.key),
        );
    }
    ui.sign_in(id, typed);
    until(Duration::from_secs(1), || {
        ui.signing.borrow().contains(id) || ui.store().current_accounts().contains_key(id)
    });
    if !until(Duration::from_secs(120), || !ui.signing.borrow().contains(id)) {
        return Reply::fail(FAILED, "The sign-in is taking long; the window shows how it ends");
    }
    if ui.store().current_accounts().contains_key(id) {
        return Reply::ok(format!("Signed in to {}", p.name()));
    }
    let f = ui.forms.borrow().clone();
    if let Some(c) = f.challenges.get(id) {
        let mut text = format!(
            "{}\nAnswer with: unbraid provider sign-in {id} {} again",
            c.message,
            if c.field.secret { format!("--stdin {}", c.field.key) } else { format!("--field {}=…", c.field.key) }
        );
        let mut picture = None;
        if let Some(img) = &c.image {
            let file = crate::paths::runtime().map(|d| d.join(format!("captcha-{id}.png")));
            if let Ok(file) = file
                && std::fs::write(&file, img).is_ok()
            {
                text = format!("{text}\nThe picture: {}", file.display());
                picture = Some(file);
            }
        }
        return Reply::fail(ASK, text).with(
            json!({ "question": c.message, "field": c.field.key, "secret": c.field.secret, "picture": picture }),
        );
    }
    let error = f.errors.get(id).cloned().unwrap_or_else(|| "The sign-in didn't finish".into());
    let link = f.links.get(id).map(|l| format!("\n{l}")).unwrap_or_default();
    Reply::fail(FAILED, format!("{error}{link}"))
}

// ---- own servers ---------------------------------------------------------------------------------------------------

fn server_json(s: &Setup, v: &OwnServer) -> Value {
    let endpoint =
        v.wg.as_ref()
            .map(|w| w.endpoint.clone())
            .or_else(|| v.ss.as_ref().map(|x| format!("{}:{}", x.server, x.port)))
            .or_else(|| v.forti.as_ref().map(|f| f.gateway.clone()))
            .or_else(|| v.ovpn.as_ref().map(|o| crate::manual::ovpn_servers(o).join(", ")));
    json!({ "id": v.id, "name": v.name(), "kind": v.kind(), "endpoint": endpoint,
        "routes": s.routes.iter().filter(|r| r.own.as_deref() == Some(v.id.as_str())).map(|r| &r.id).collect::<Vec<_>>() })
}

/// Imports what the importer's prompt `d` holds, as its Import button does: a weak cipher stops it once, unless
/// `accept_weak`.
fn import(ui: &Arc<Ui>, mut d: Draft, accept_weak: bool) -> Reply {
    let mut made = d.import();
    if made.is_none() && d.error.is_none() && d.warning.is_some() && accept_weak {
        made = d.import();
    }
    let Some(server) = made else {
        return match (d.error, d.warning) {
            (Some(e), _) => Reply::fail(FAILED, e),
            (None, Some(w)) => Reply::fail(ASK, format!("{w}\nImport it anyway with --accept-weak")),
            (None, None) => Reply::fail(FAILED, "Nothing to import"),
        };
    };
    let before: Vec<String> = ui.store().current().servers.iter().map(|v| v.id.clone()).collect();
    if !ui.rt().block_on(ui.import_server(None, server)) {
        return Reply::fail(FAILED, "Couldn't save the server");
    }
    let s = ui.store().current();
    match s.servers.iter().find(|v| !before.contains(&v.id)) {
        Some(v) => Reply::ok(format!("{}  {}", v.id, v.name())).with(server_json(&s, v)),
        None => Reply::fail(FAILED, "Couldn't save the server"),
    }
}

fn server(ui: &Arc<Ui>, c: &ServerCmd) -> Reply {
    let s = ui.store().current();
    match c {
        ServerCmd::List => {
            let rows: Vec<Vec<String>> = s
                .servers
                .iter()
                .map(|v| {
                    let j = server_json(&s, v);
                    vec![v.id.clone(), v.name(), v.kind().into(), j["endpoint"].as_str().unwrap_or_default().into()]
                })
                .collect();
            Reply::ok(table(&["ID", "NAME", "KIND", "ADDRESS"], &rows))
                .with(json!(s.servers.iter().map(|v| server_json(&s, v)).collect::<Vec<_>>()))
        }
        ServerCmd::Import { text, file_name, name, username, secret, accept_weak, .. } => {
            let mut d = Draft::default();
            d.file("any", None);
            if let Some(e) = d.picked(Some(text), file_name) {
                return Reply::fail(FAILED, e);
            }
            let forti = d.forti.clone().unwrap_or_default();
            let user = username.clone().unwrap_or_else(|| d.user.clone());
            let pass = secret.password.clone().unwrap_or_else(|| d.pass.clone());
            let name = name.clone().unwrap_or_else(|| d.name.clone());
            let link = if d.forti.is_some() { forti.gateway.clone() } else { String::new() };
            d.edited(&name, &user, &pass, &link, &forti.realm, &forti.certs);
            import(ui, d, *accept_weak)
        }
        ServerCmd::Shadowsocks { key, name, accept_weak, .. } => {
            let mut d = Draft::default();
            d.shadowsocks();
            d.edited(name.as_deref().unwrap_or(""), "", "", key, "", "");
            import(ui, d, *accept_weak)
        }
        ServerCmd::Fortigate { gateway, username, secret, realm, trusted_certs, name } => {
            let mut d = Draft::default();
            d.fortinet();
            let pass = secret.password.clone().unwrap_or_default();
            d.edited(
                name.as_deref().unwrap_or(""),
                username,
                &pass,
                gateway,
                realm.as_deref().unwrap_or(""),
                &trusted_certs.join(", "),
            );
            import(ui, d, false)
        }
        ServerCmd::Rename { server: key, name } => match find_server(&s, key) {
            Err(e) => e,
            Ok(_) if !logic::valid("server:", name) => Reply::fail(USAGE, "The name is empty"),
            Ok(v) => {
                ui.rename_server(&v.id, &logic::clean("server:", name));
                Reply::ok("")
            }
        },
        ServerCmd::Remove { server: key } => match find_server(&s, key) {
            Err(e) => e,
            Ok(v) => {
                ui.remove_server(&v.id);
                Reply::ok("")
            }
        },
    }
}

// ---- Tailscale and home --------------------------------------------------------------------------------------------

fn nodes_reply(nodes: &[TsNode], what: &str) -> Reply {
    let rows: Vec<Vec<String>> = nodes
        .iter()
        .map(|n| {
            vec![
                n.name.clone(),
                n.ip.clone(),
                n.id.clone(),
                on_off(n.online).replace("on", "online").replace("off", "offline"),
            ]
        })
        .collect();
    let data: Vec<Value> =
        nodes.iter().map(|n| json!({ "name": n.name, "ip": n.ip, "id": n.id, "online": n.online })).collect();
    let text = if nodes.is_empty() {
        format!("No {what}: Tailscale lists them while unbraid is connected")
    } else {
        table(&["NAME", "ADDRESS", "ID", ""], &rows)
    };
    Reply::ok(text).with(json!(data))
}

fn tailscale(ui: &Arc<Ui>, c: &TailscaleCmd) -> Reply {
    let s = ui.store().current();
    let v = ui.vpn().borrow().clone();
    match c {
        TailscaleCmd::Status => {
            let h = &s.home;
            let text = format!(
                "{}\n{}{}{}",
                logic::tailscale_sub(h.tailscale, v.phase == Phase::On, v.ts_state.as_deref()),
                h.ts_control_url
                    .as_deref()
                    .map_or_else(|| "Tailscale's control server".into(), |u| format!("Control server: {u}")),
                v.ts_login_url.as_deref().map_or(String::new(), |u| format!("\nSign in: {u}")),
                if h.subnets.is_empty() && h.domains.is_empty() {
                    String::new()
                } else {
                    format!("\nThrough Tailscale: {}", [h.subnets.clone(), h.domains.clone()].concat().join(", "))
                },
            );
            Reply::ok(text).with(json!({
                "on": h.tailscale, "state": v.ts_state, "login_url": v.ts_login_url, "control_url": h.ts_control_url,
                "auth_key_set": h.ts_auth_key.is_some(), "subnets": h.subnets, "domains": h.domains, "dns_suffix": v.ts_suffix,
                "dns_suffix_allowed": h.ts_suffix_allowed, "exit_node": s.ts_exit(), "files": v.ts_files, "node_kept": *ui.ts_stored.borrow(),
            }))
        }
        TailscaleCmd::On | TailscaleCmd::Off => {
            ui.store().edit(|x| logic::set_tailscale(x, matches!(c, TailscaleCmd::On)));
            Reply::ok("")
        }
        TailscaleCmd::Login => match v.ts_login_url {
            None => Reply::fail(
                FAILED,
                if s.home.tailscale {
                    "No sign-in asked for: Tailscale gives one while unbraid is connected and this computer isn't signed in"
                } else {
                    "Tailscale is off: unbraid tailscale on, then connect"
                },
            ),
            Some(u) => {
                use crate::ts_login::Verdict;
                // The window's own check: a link to another host is asked about, a bad one refused.
                let c = crate::ts_login::check(&u, s.home.ts_control_url.as_deref());
                match (c.verdict, c.url) {
                    (Verdict::Open, Some(url)) => Reply::ok(url.clone()).with(json!({ "url": url })),
                    (Verdict::Ask, Some(url)) => {
                        let host = c.host.unwrap_or_default();
                        let warning = format!(
                            "This sign-in link goes to {host}, not your control server: open it only if you trust {host}"
                        );
                        Reply::ok(format!("{url}\n{warning}")).with(json!({ "url": url, "warning": warning }))
                    }
                    _ => Reply::fail(FAILED, "The tailnet gave a sign-in link unbraid won't open"),
                }
            }
        },
        TailscaleCmd::Only => {
            ui.use_tailscale_only();
            Reply::ok("")
        }
        TailscaleCmd::Server { url, auth_key, .. } => {
            let url = match url.as_deref() {
                None => s.home.ts_control_url.clone(),
                Some("default") | Some("") => None,
                Some(u) if logic::valid("tsserver", u) => Some(u.trim().to_string()),
                Some(_) => return Reply::fail(USAGE, "Use a full https:// address"),
            };
            if url == s.home.ts_control_url && auth_key.is_none() {
                return Reply::ok("Nothing changed");
            }
            ui.set_tailscale_server(url.clone(), auth_key.clone());
            let (store, key) = (ui.store().clone(), auth_key.clone());
            wait_for(ui, "Switching servers", move || {
                let h = store.current().home;
                h.ts_control_url == url && (key.is_none() || h.ts_auth_key == key)
            })
        }
        TailscaleCmd::SignOut => {
            ui.sign_out_tailscale();
            let store = ui.store().clone();
            wait_for(ui, "Signing out of Tailscale", move || {
                let h = store.current().home;
                !h.tailscale && h.ts_auth_key.is_none()
            })
        }
        TailscaleCmd::Subnets { set, clear } => {
            let text = match (set, clear) {
                (_, true) => String::new(),
                (Some(t), _) => t.clone(),
                (None, false) => {
                    let all = [s.home.subnets.clone(), s.home.domains.clone()].concat();
                    return Reply::ok(all.join("\n"))
                        .with(json!({ "subnets": s.home.subnets, "domains": s.home.domains }));
                }
            };
            if !logic::valid("subnets", &text) {
                return Reply::fail(USAGE, "Give private ranges in CIDR notation (192.168.1.0/24) and domains");
            }
            ui.store().edit(|x| logic::set_subnets(x, &text).unwrap_or_else(|| x.clone()));
            Reply::ok("")
        }
        TailscaleCmd::DnsSuffix { switch } => match v.ts_suffix.or_else(|| ui.store().ts_suffix()) {
            None => Reply::fail(FAILED, "The tailnet hasn't said its DNS suffix yet: connect with Tailscale on"),
            Some(suffix) => {
                ui.store().edit(|x| logic::allow_suffix(x, &suffix, switch.on()));
                Reply::ok("")
            }
        },
        TailscaleCmd::ExitNodes => nodes_reply(&v.ts_exit_nodes, "exit nodes"),
        TailscaleCmd::Devices => nodes_reply(&v.ts_targets, "devices that take files"),
        TailscaleCmd::Send { device, files, wait } => {
            let Some(n) = find_node(&v.ts_targets, device).cloned() else {
                return Reply::fail(NOT_FOUND, format!("No device {device} takes files (unbraid tailscale devices)"));
            };
            let mut rx = taildrop::sending().subscribe();
            rx.borrow_and_update();
            taildrop::send(crate::engine::get(), n.id.clone(), n.name.clone(), files.clone());
            if !wait {
                return Reply::ok(format!("Sending to {}", n.name));
            }
            if !until(Duration::from_secs(3600), || {
                taildrop::sending().borrow().as_ref().is_some_and(|x| x.to == n.name && !x.running())
                    && rx.has_changed().unwrap_or(true)
            }) {
                return Reply::fail(FAILED, "Still sending after an hour");
            }
            match taildrop::sending().borrow().clone() {
                Some(x) if x.error.is_none() => Reply::ok(format!("Sent {} to {}", x.files, n.name)),
                Some(x) => Reply::fail(FAILED, x.error.unwrap_or_default()),
                None => Reply::fail(FAILED, "The send ended"),
            }
        }
        TailscaleCmd::CancelSend => {
            taildrop::cancel();
            Reply::ok("")
        }
    }
}

fn home(ui: &Arc<Ui>, c: &HomeCmd) -> Reply {
    match c {
        HomeCmd::Import { text, .. } => match ui.import_home_wire_guard(text) {
            None => Reply::ok(""),
            Some(e) => Reply::fail(FAILED, e),
        },
        HomeCmd::Remove => {
            ui.store().edit(logic::remove_home_wg);
            Reply::ok("")
        }
    }
}

// ---- protection, settings, statistics ------------------------------------------------------------------------------

fn dns(ui: &Arc<Ui>, c: &DnsCmd) -> Reply {
    let s = ui.store().current();
    let f = &s.prefs.filter;
    let edit = |g: fn(&Setup, bool) -> Setup, on: bool| {
        ui.store().edit(|x| g(x, on));
        Reply::ok("")
    };
    match c {
        DnsCmd::List => {
            let mut rows: Vec<Vec<String>> = filters()
                .iter()
                .map(|d| {
                    vec![
                        if f.id.as_deref() == Some(d.id.as_str()) { "*".into() } else { String::new() },
                        d.id.clone(),
                        d.name.clone(),
                        d.blocks.clone(),
                    ]
                })
                .collect();
            rows.push(vec![
                if f.id.as_deref() == Some(OWN) { "*".into() } else { String::new() },
                OWN.into(),
                "Your own servers".into(),
                "As it's set up".into(),
            ]);
            let text = format!(
                "{}\nOn VPN routes: {}  On Direct: {}  Direct apps through it: {}",
                table(&["", "ID", "FILTER", "BLOCKS"], &rows),
                on_off(f.routes),
                on_off(f.direct),
                on_off(f.direct_apps)
            );
            Reply::ok(text).with(json!({ "filter": f.id, "value": f.value, "routes": f.routes, "direct": f.direct, "direct_apps": f.direct_apps,
                "filters": filters().iter().map(|d| json!({ "id": d.id, "name": d.name, "blocks": d.blocks })).collect::<Vec<_>>() }))
        }
        DnsCmd::Set { filter, value } => {
            let id = filter.trim().to_lowercase();
            match (id.as_str(), value) {
                ("none", _) => ui.store().edit(|x| logic::set_filter(x, None)),
                (i @ (OWN | "nextdns"), Some(v)) => {
                    let key = format!("filter:{i}");
                    let v = logic::clean(&key, v);
                    if !logic::valid(&key, &v) {
                        return Reply::fail(
                            USAGE,
                            if i == OWN {
                                "Your servers, up to three with commas between them: https://host/path, tls://host or an IPv4 address each"
                            } else {
                                "Your NextDNS profile ID, as its setup page shows it"
                            },
                        );
                    }
                    ui.store().edit(|x| logic::save_filter(x, i, &v));
                }
                (OWN | "nextdns", None) => {
                    return Reply::fail(
                        USAGE,
                        "It needs --value: your NextDNS profile ID, or your own servers' addresses",
                    );
                }
                (i, _) if filters().iter().any(|d| d.id == i) => ui.store().edit(|x| logic::set_filter(x, Some(i))),
                (i, _) => return Reply::fail(NOT_FOUND, format!("No filter {i} (unbraid dns list)")),
            }
            Reply::ok("")
        }
        DnsCmd::Routes { switch } => edit(logic::set_filter_routes, switch.on()),
        DnsCmd::Direct { switch } => edit(logic::set_filter_direct, switch.on()),
        DnsCmd::DirectApps { switch } => edit(logic::set_filter_direct_apps, switch.on()),
    }
}

fn settings(ui: &Arc<Ui>, c: &SettingsCmd) -> Reply {
    let login = |on: bool, connect: Option<bool>, minimised: Option<bool>| match Autostart::user()
        .set(on, connect, minimised)
    {
        Ok(()) => Reply::ok(""),
        Err(e) => Reply::fail(FAILED, format!("Couldn't change starting at login: {e}")),
    };
    match c {
        SettingsCmd::Show => {
            let s = ui.store().current();
            let a = Autostart::user();
            let theme = match *ds::theme().borrow() {
                ds::Theme::System => "system",
                ds::Theme::Dark => "dark",
                ds::Theme::Light => "light",
            };
            let (close, remember) = (*ds::close_to_tray().borrow(), *ds::remember_window().borrow());
            let rows = vec![
                vec!["lan".into(), on_off(s.prefs.lan).into()],
                vec!["start-at-login".into(), on_off(a.enabled()).into()],
                vec!["connect-at-login".into(), on_off(a.connects()).into()],
                vec!["start-minimised".into(), on_off(a.minimised()).into()],
                vec!["close-to-tray".into(), on_off(close).into()],
                vec!["remember-window".into(), on_off(remember).into()],
                vec!["theme".into(), theme.into()],
                vec!["statistics".into(), on_off(s.prefs.stats).into()],
            ];
            Reply::ok(table(&["SETTING", "VALUE"], &rows)).with(json!({
                "lan": s.prefs.lan, "start_at_login": a.enabled(), "connect_at_login": a.connects(), "start_minimised": a.minimised(),
                "close_to_tray": close, "remember_window": remember, "theme": theme, "statistics": s.prefs.stats,
            }))
        }
        SettingsCmd::Lan { switch } => {
            ui.store().edit(|x| logic::set_lan(x, switch.on()));
            Reply::ok("")
        }
        SettingsCmd::StartAtLogin { switch } => login(switch.on(), None, None),
        SettingsCmd::ConnectAtLogin { switch } => login(true, Some(switch.on()), None),
        SettingsCmd::StartMinimised { switch } => login(true, None, Some(switch.on())),
        SettingsCmd::CloseToTray { switch } => {
            ds::set_close_to_tray(switch.on());
            Reply::ok("")
        }
        SettingsCmd::RememberWindow { switch } => {
            ds::set_remember_window(switch.on());
            Reply::ok("")
        }
        SettingsCmd::Theme { theme } => {
            ds::set_theme(match theme {
                Theme::System => ds::Theme::System,
                Theme::Dark => ds::Theme::Dark,
                Theme::Light => ds::Theme::Light,
            });
            crate::window::poke();
            Reply::ok("")
        }
    }
}

fn statistics(ui: &Arc<Ui>, c: &StatsCmd) -> Reply {
    match c {
        StatsCmd::On | StatsCmd::Off => {
            ui.set_stats(matches!(c, StatsCmd::On));
            Reply::ok("")
        }
        StatsCmd::Delete { yes: false } => Reply::fail(ASK, "This erases every statistic: again with --yes"),
        StatsCmd::Delete { yes: true } => {
            ui.delete_stats();
            Reply::ok("")
        }
        StatsCmd::Show { days } => {
            let today = stats::day_of(chrono::Utc::now().timestamp_millis());
            let from = today - i64::from(*days);
            let s = ui.store().current();
            let Some((apps, exits)) = stats::read(move |w| (w.apps(from, today), w.exits())) else {
                let why =
                    if s.prefs.stats { "Couldn't read the statistics" } else { "No statistics: unbraid stats on" };
                return Reply::fail(FAILED, why);
            };
            let names: IndexMap<String, String> =
                ui.apps.borrow().iter().map(|a| (a.pkg.clone(), a.label.clone())).collect();
            let exit_name = |id: &str| exits.get(id).map_or_else(|| id.to_string(), |e| e.name.clone());
            let rows: Vec<Vec<String>> = apps
                .iter()
                .map(|(app, exit, bytes)| {
                    vec![
                        names.get(app).cloned().unwrap_or_else(|| app.clone()),
                        exit_name(exit),
                        crate::ui::stats::bytes_text(*bytes),
                    ]
                })
                .collect();
            let note = if s.prefs.stats { "" } else { "\nStatistics are off: unbraid stats on" };
            let data: Vec<Value> = apps.iter().map(|(app, exit, bytes)| json!({ "app": app, "exit": exit, "exit_name": exit_name(exit), "bytes": bytes })).collect();
            Reply::ok(format!("{}{note}", table(&["APP", "EXIT", "DATA"], &rows)))
                .with(json!({ "from_day": from, "to_day": today, "recording": s.prefs.stats, "apps": data }))
        }
    }
}

fn speed(ui: &Arc<Ui>, a: &SpeedTestArgs) -> Reply {
    if !ui.store().mlab_consent() && !a.agree_mlab {
        return Reply::fail(
            ASK,
            "The speed test uses M-Lab's servers, which publish each test's results and your exit's address (https://www.measurementlab.net/privacy/). Agree with --agree-mlab",
        );
    }
    if ui.vpn().borrow().phase != Phase::On {
        return Reply::fail(FAILED, "Connect first: an exit is tested through the running connection");
    }
    // Agreed to only for a test that runs.
    if !ui.store().mlab_consent() {
        ui.store().set_mlab_consent(true);
    }
    let s = ui.live().running().unwrap_or_else(|| ui.store().current());
    let exit = match a.route.as_deref() {
        Some(d) if d.eq_ignore_ascii_case(DIRECT) => DIRECT.to_string(),
        Some(k) => match find_route(&s, k) {
            Ok(r) => r.id.clone(),
            Err(e) => return e,
        },
        None => s.default_route.clone(),
    };
    let mut rx = speed_test::run();
    rx.borrow_and_update();
    if !speed_test::start(&exit, a.anywhere) {
        return match speed_test::run().borrow().clone().and_then(|r| r.error) {
            Some(e) => Reply::fail(FAILED, e),
            None => Reply::fail(FAILED, "That route isn't running now"),
        };
    }
    let finished = || {
        speed_test::run().borrow().as_ref().is_some_and(|r| {
            r.exit == exit
                && (matches!(r.phase, speed_test::Phase::Done | speed_test::Phase::Failed) || r.missing.is_some())
        })
    };
    if !until(Duration::from_secs(120), finished) {
        speed_test::cancel();
        return Reply::fail(FAILED, "The test didn't finish in two minutes");
    }
    let Some(r) = speed_test::run().borrow().clone() else { return Reply::fail(FAILED, "The test ended") };
    if let Some(country) = r.missing.filter(|_| r.phase != speed_test::Phase::Done) {
        speed_test::cancel();
        return Reply::fail(
            ASK,
            format!("M-Lab has no server in {country}: again with --anywhere to use the nearest one"),
        );
    }
    if r.phase == speed_test::Phase::Failed {
        return Reply::fail(FAILED, r.error.unwrap_or_else(|| "The test failed".into()));
    }
    let mbit = |b: Option<i64>| b.map_or_else(|| "-".into(), |b| format!("{:.1} Mbit/s", b as f64 / 1e6));
    let ping = r.ping.as_ref().map(|p| p.median);
    Reply::ok(format!("Download {}  Upload {}  Ping {}", mbit(r.down), mbit(r.up), ping.map_or_else(|| "-".into(), |p| format!("{p} ms"))))
        .with(json!({ "route": exit, "download_bps": r.down, "upload_bps": r.up, "ping_ms": ping, "server": r.server.map(|v| v.city) }))
}

// ---- consents and signing out of everything ------------------------------------------------------------------------

/// The window's disclosures, word for word (`ui/disclosures.slint`).
pub const VPN_DISCLOSURE: [&str; 5] = [
    "unbraid creates a VPN on this computer to route each app through the exit you chose.",
    "Traffic goes to the exits you chose: VPN providers, your own servers or Tailscale.",
    "Apps set to Direct and your local network use your normal connection.",
    "unbraid has no servers and collects nothing.",
    "Apps use your normal connection whenever unbraid is off: before you log in, while paused and if it stops.",
];
pub const APPS_DISCLOSURE: [&str; 3] = [
    "unbraid reads the list of installed apps, only on this computer.",
    "It needs the list to let you give each app its own exit.",
    "The list never leaves this computer and is not uploaded.",
];

fn consent(ui: &Arc<Ui>, c: &ConsentCmd) -> Reply {
    match c {
        ConsentCmd::Show => {
            let (w, v, a) = (tour::welcomed(), tour::vpn_ok(), *ui.disclosed.borrow());
            let mark = |on: bool| if on { "agreed" } else { "not yet" };
            let text = format!(
                "Welcome: {}\nHow the VPN works: {}\n  {}\nYour installed apps: {}\n  {}\nPrivacy policy: {}",
                if w { "done" } else { "not yet" },
                mark(v),
                VPN_DISCLOSURE.join("\n  "),
                mark(a),
                APPS_DISCLOSURE.join("\n  "),
                logic::PRIVACY
            );
            Reply::ok(text).with(json!({ "welcome": w, "vpn": v, "apps": a }))
        }
        ConsentCmd::Welcome => {
            if !tour::welcomed() {
                tour::welcome_seen(true);
            }
            Reply::ok("")
        }
        ConsentCmd::Vpn => {
            tour::accept_vpn();
            Reply::ok(VPN_DISCLOSURE.join("\n"))
        }
        ConsentCmd::Apps => {
            ui.accept_disclosure();
            Reply::ok(APPS_DISCLOSURE.join("\n"))
        }
    }
}

fn sign_out_all(ui: &Arc<Ui>, yes: bool) -> Reply {
    if !yes {
        return Reply::fail(ASK, "This signs out of every provider and Tailscale: again with --yes");
    }
    ui.sign_out_all();
    let store = ui.store().clone();
    wait_for(ui, "Signing out", move || store.current_accounts().is_empty() && !store.current().tailscale())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::limits::LIMIT_OPT;
    use crate::model::{City, Profile};
    use crate::ui::tests::{World, base, world};

    const PRIVATE: &str = "yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=";

    fn ask(w: &World, cmd: Cmd) -> Reply {
        answer(&w.ui, Request { cmd, profile: None, over_limit: None })
    }

    fn ask_as(w: &World, profile: &str, cmd: Cmd) -> Reply {
        answer(&w.ui, Request { cmd, profile: Some(profile.into()), over_limit: None })
    }

    /// Signed in to NordVPN, its catalogue already read: Germany with Berlin.
    fn nord(s: Setup) -> World {
        let w = world(s, &[("nord", "{}")]);
        let de = Country {
            id: 81,
            name: "Germany".into(),
            code: "DE".into(),
            server_count: 3,
            cities: vec![City { id: 7, name: "Berlin".into(), key: None }],
        };
        until(Duration::from_secs(5), || *w.ui.catalogs_read.borrow());
        w.ui.countries.send_modify(|c| {
            c.insert("nord".into(), vec![de.clone()]);
        });
        w
    }

    fn at(country: &str) -> Place {
        Place { provider: Some("nord".into()), country: Some(country.into()), ..Place::default() }
    }

    /// The command line adds, points, names and removes routes on the window's own model: the window sees each
    /// change, made as its picker and menus make it.
    #[test]
    fn routes_change_as_the_window_changes_them() {
        let w = nord(base());
        let r = ask(
            &w,
            Cmd::Route(RouteCmd::Add { place: Place { city: Some("berlin".into()), ..at("de") }, default: false }),
        );
        assert_eq!(OK, r.code, "{}", r.text);
        let id = r.data["id"].as_str().unwrap().to_string();
        let added = w.setup().route(Some(&id)).cloned().unwrap();
        assert_eq!((Some("DE"), Some("Berlin")), (added.loc.country_code.as_deref(), added.loc.city.as_deref()));

        assert_eq!(OK, ask(&w, Cmd::Route(RouteCmd::Default { route: "Germany".into() })).code, "by its name");
        assert_eq!(id, w.setup().default_route);
        let list = ask(&w, Cmd::Route(RouteCmd::List));
        assert_eq!(json!(id), list.data["default"]);
        assert!(list.text.contains("Germany"), "{}", list.text);

        let edit = |set: Option<&str>, vpn_dns: Option<Switch>| {
            Cmd::Route(RouteCmd::Destinations {
                route: id.clone(),
                set: set.map(str::to_string),
                clear: false,
                vpn_dns,
            })
        };
        let set = |t: &str| edit(Some(t), None);
        assert_eq!(USAGE, ask(&w, set("10.0.0.0/4")).code, "wider than /8");
        assert_eq!(OK, ask(&w, set("*.Example.com, 10.1.2.3/16")).code);
        assert_eq!(vec!["example.com", "10.1.0.0/16"], w.setup().route(Some(&id)).unwrap().destinations);
        assert_eq!("example.com\n10.1.0.0/16", ask(&w, edit(None, None)).text);
        // Its VPN's own DNS for them: switched without retyping the list, kept when the list changes.
        assert_eq!(OK, ask(&w, edit(None, Some(Switch::On))).code);
        assert_eq!(OK, ask(&w, set("example.com")).code);
        let shown = ask(&w, edit(None, None));
        assert_eq!(
            (json!(["example.com"]), json!(true)),
            (shown.data["destinations"].clone(), shown.data["vpn_dns"].clone())
        );
        assert_eq!("example.com\nLooked up with this VPN's own DNS", shown.text);

        assert_eq!(NOT_FOUND, ask(&w, Cmd::Route(RouteCmd::Remove { route: "nowhere".into() })).code);
        assert_eq!(NOT_FOUND, ask(&w, Cmd::Route(RouteCmd::Add { place: at("Atlantis"), default: false })).code);
        assert_eq!(OK, ask(&w, Cmd::Route(RouteCmd::Default { route: "direct".into() })).code);
        assert_eq!(OK, ask(&w, Cmd::Route(RouteCmd::Remove { route: id.clone() })).code);
        assert!(w.setup().route(Some(&id)).is_none());
    }

    /// --profile edits that saved profile alone, as the window does while it shows it; the window keeps showing
    /// what it showed.
    #[test]
    fn a_profile_not_in_use_changes_alone() {
        let mut s = base();
        s.profiles = vec![Profile::new("Home", "nl"), Profile::new("Work", "nl")];
        s.profile = Some("Home".into());
        let w = nord(s);
        w.ui.view(Some("Home"));
        let r = ask_as(&w, "Work", Cmd::Route(RouteCmd::Default { route: "us".into() }));
        assert_eq!(OK, r.code, "{}", r.text);
        let s = w.setup();
        assert_eq!("nl", s.default_route, "the setup in use stays");
        assert_eq!("us", s.profiles.iter().find(|p| p.name == "Work").unwrap().default_route);
        assert_eq!(None, *w.ui.viewing.borrow(), "Home is the one in use: the window shows the live setup");
        assert_eq!(NOT_FOUND, ask_as(&w, "Play", Cmd::Route(RouteCmd::List)).code);
        assert_eq!(USAGE, ask(&w, Cmd::Route(RouteCmd::Drop { route: "us".into() })).code, "drop needs --profile");
    }

    #[test]
    fn profiles() {
        let w = nord(base());
        let r = ask(
            &w,
            Cmd::Profile(ProfileArgs { name: None, cmd: Some(ProfileCmd::New { name: "Home".into(), empty: false }) }),
        );
        assert_eq!((OK, Some("Home")), (r.code, w.setup().profile.as_deref()), "{}", r.text);
        let r = ask(
            &w,
            Cmd::Profile(ProfileArgs { name: None, cmd: Some(ProfileCmd::New { name: "Away".into(), empty: true }) }),
        );
        assert_eq!(OK, r.code);
        assert_eq!(None, *w.ui.viewing.borrow(), "the window doesn't jump to the new profile");
        let r = ask(&w, Cmd::Profile(ProfileArgs { name: None, cmd: Some(ProfileCmd::Use { name: "Away".into() }) }));
        assert_eq!(ASK, r.code, "an empty profile needs a default route first: {}", r.text);
        assert_eq!(Some("Home"), w.setup().profile.as_deref());
        let p = |cmd| ask(&w, Cmd::Profile(ProfileArgs { name: None, cmd: Some(cmd) }));
        assert_eq!(OK, p(ProfileCmd::Rename { name: "Away".into(), new_name: "Trip".into() }).code);
        assert_eq!(FAILED, p(ProfileCmd::Rename { name: "Trip".into(), new_name: "Home".into() }).code, "taken");
        assert_eq!(OK, p(ProfileCmd::Remove { name: "Trip".into() }).code);
        assert_eq!(NOT_FOUND, p(ProfileCmd::Remove { name: "Trip".into() }).code);
        let list = p(ProfileCmd::List);
        assert_eq!(1, list.data.as_array().unwrap().len());
    }

    /// On the profile in use, a route added with --default is the default, for a provider's place and a Tailscale
    /// exit alike; over the provider's limit it waits for --over-limit like any change.
    #[test]
    fn a_route_added_as_default_is_the_default() {
        let w = nord(base());
        let r = ask(&w, Cmd::Route(RouteCmd::Add { place: at("de"), default: true }));
        assert_eq!(OK, r.code, "{}", r.text);
        let de = r.data["id"].as_str().unwrap().to_string();
        assert_eq!(
            (de.as_str(), Some("DE")),
            (w.setup().default_route.as_str(), w.setup().route(Some(&de)).and_then(|r| r.loc.country_code.as_deref()))
        );
        let node = Place { tailscale_exit: Some("100.64.0.9".into()), ..Place::default() };
        let r = ask(&w, Cmd::Route(RouteCmd::Add { place: node, default: true }));
        assert_eq!(OK, r.code, "{}", r.text);
        let ts = w.setup().default_route;
        assert_eq!(Some("100.64.0.9"), w.setup().route(Some(&ts)).and_then(|r| r.ts_exit.as_deref()));

        let mut s = base();
        s.opts.insert("nord".into(), IndexMap::from([(LIMIT_OPT.to_string(), "1".to_string())]));
        s.default_route = DIRECT.into();
        s.apps = IndexMap::from([("firefox".to_string(), "us".to_string())]);
        let w = nord(s);
        let add = || Cmd::Route(RouteCmd::Add { place: at("de"), default: true });
        assert_eq!(ASK, ask(&w, add()).code, "a second NordVPN route in use");
        assert_eq!(DIRECT, w.setup().default_route);
        let r = answer(&w.ui, Request { cmd: add(), profile: None, over_limit: Some(OverLimit::Apply) });
        assert_eq!(OK, r.code, "{}", r.text);
        assert_eq!(r.data["id"].as_str(), Some(w.setup().default_route.as_str()));
    }

    /// Only route and app changes touch the profile the window shows, and only that one moment: reads, other
    /// commands and a route list for a profile leave it alone, without a single notification.
    #[test]
    fn the_window_keeps_its_profile() {
        let mut s = base();
        s.profiles = vec![Profile::new("Home", "nl"), Profile::new("Work", "us")];
        s.profile = Some("Home".into());
        let w = nord(s);
        w.ui.view(Some("Work"));
        let mut seen = w.ui.viewing.subscribe();
        seen.borrow_and_update();
        for cmd in [
            Cmd::Dns(DnsCmd::List),
            Cmd::Status,
            Cmd::Route(RouteCmd::List),
            Cmd::Profile(ProfileArgs { name: None, cmd: Some(ProfileCmd::List) }),
            Cmd::Settings(SettingsCmd::Lan { switch: Switch::On }),
        ] {
            assert_eq!(OK, ask(&w, cmd).code);
        }
        let r = ask_as(&w, "Work", Cmd::Route(RouteCmd::List));
        assert_eq!(json!("us"), r.data["default"], "Work's routes, read without showing it");
        assert!(!seen.has_changed().unwrap(), "the window was never told to show another profile");
        assert_eq!(OK, ask_as(&w, "Work", Cmd::Route(RouteCmd::Default { route: "nl".into() })).code);
        assert!(!seen.has_changed().unwrap(), "Work changed as shown");
        assert_eq!(OK, ask(&w, Cmd::Route(RouteCmd::Default { route: "us".into() })).code);
        assert_eq!(Some("Work"), w.ui.viewing.borrow().as_deref(), "back on Work after a change to the one in use");
        let s = w.setup();
        assert_eq!(
            ("us", "nl"),
            (s.default_route.as_str(), s.profiles.iter().find(|p| p.name == "Work").unwrap().default_route.as_str())
        );
    }

    /// The launcher's words don't wait for the turn a slow command holds.
    #[test]
    fn the_launchers_words_never_wait() {
        let w = nord(base());
        let _slow = TURN.lock().unwrap();
        for cmd in
            [Cmd::Disconnect, Cmd::Pause { minutes: Some("15".into()) }, Cmd::Status, Cmd::Connect { wait: false }]
        {
            let (ui, (tx, rx)) = (w.ui.clone(), std::sync::mpsc::channel());
            std::thread::spawn(move || tx.send(answer(&ui, Request { cmd, profile: None, over_limit: None }).code));
            assert!(rx.recv_timeout(Duration::from_secs(5)).is_ok(), "answered while a slow command runs");
        }
    }

    /// The speed test is started as the window starts it, on the app's runtime, also from a request's own thread.
    #[test]
    fn a_speed_test_starts_from_a_request() {
        let w = nord(base());
        crate::app::set_store(w.ui.store().clone());
        w.ui.store().set_mlab_consent(true);
        w.live.state.send_modify(|v| v.phase = Phase::On);
        crate::vpn::live().tags.write().unwrap().insert("nl".into(), "test-nl".into());
        // Without the engine's way into the exit the test fails at once: no network is asked.
        let r = std::thread::spawn({
            let ui = w.ui.clone();
            move || {
                answer(
                    &ui,
                    Request {
                        cmd: Cmd::SpeedTest(SpeedTestArgs {
                            route: Some("nl".into()),
                            anywhere: false,
                            agree_mlab: false,
                        }),
                        profile: None,
                        over_limit: None,
                    },
                )
            }
        })
        .join()
        .expect("no panic on the request's thread");
        crate::vpn::live().tags.write().unwrap().shift_remove("nl");
        assert_eq!(FAILED, r.code, "{}", r.text);
        assert!(r.text.contains("couldn't finish"), "{}", r.text);
    }

    /// A question's secret field isn't taken from the command line either.
    #[test]
    fn a_secret_answer_stays_off_the_command_line() {
        let w = nord(base());
        let field = crate::providers::Field::new("code", "Code");
        let c = crate::error::Challenge { message: "Type the code".into(), field, image: None, keep: IndexMap::new() };
        w.ui.forms.send_modify(|f| {
            f.challenges.insert("mullvad".into(), c);
        });
        let sign_in = |fields: Vec<String>| {
            Cmd::Provider(ProviderCmd::SignIn {
                provider: "mullvad".into(),
                input: fields.iter().map(|f| f.split_once('=').map(|(k, v)| (k.into(), v.into())).unwrap()).collect(),
                fields,
                files: vec![],
                stdin: None,
                qr: vec![],
            })
        };
        let r = ask(&w, sign_in(vec!["code=123456".into()]));
        assert_eq!(USAGE, r.code, "{}", r.text);
        assert!(r.text.contains("--stdin code"), "{}", r.text);
    }

    /// The M-Lab consent is kept only for a test that runs.
    #[test]
    fn the_mlab_consent_waits_for_a_test() {
        let w = nord(base());
        let r = ask(&w, Cmd::SpeedTest(SpeedTestArgs { route: None, anywhere: false, agree_mlab: true }));
        assert_eq!(FAILED, r.code, "not connected: {}", r.text);
        assert!(!w.ui.store().mlab_consent());
    }

    /// Over a provider's connection limit nothing changes without an answer; --over-limit apply gives it.
    #[test]
    fn the_limit_asks_first() {
        let mut s = base();
        s.opts.insert("nord".into(), IndexMap::from([(LIMIT_OPT.to_string(), "1".to_string())]));
        s.default_route = "us".into();
        let w = nord(s);
        w.ui.disclosed.send_replace(true);
        w.ui.apps.send_replace(vec![apps_logic::AppInfo::new("firefox", "Firefox")]);
        let set = || Cmd::App(AppCmd::Set { app: "Firefox".into(), route: Some("nl".into()), place: Place::default() });
        let r = ask(&w, set());
        assert_eq!(ASK, r.code, "{}", r.text);
        assert!(r.text.contains("--over-limit apply"), "{}", r.text);
        assert!(w.setup().apps.is_empty() && w.ui.limit_ask.borrow().is_none(), "nothing changed, nothing left asking");
        let r = answer(&w.ui, Request { cmd: set(), profile: None, over_limit: Some(OverLimit::Apply) });
        assert_eq!(OK, r.code, "{}", r.text);
        assert_eq!(Some("nl"), w.setup().apps.get("firefox").map(String::as_str));
    }

    /// The installed apps are read only once the user agreed to it.
    #[test]
    fn apps_wait_for_the_consent() {
        let w = nord(base());
        assert_eq!(ASK, ask(&w, Cmd::App(AppCmd::List { all: false })).code);
    }

    /// Keys and passwords go in, never out: not in a server's listing, nor in a route's.
    #[test]
    fn secrets_never_come_back() {
        let w = nord(base());
        let conf = format!(
            "[Interface]\nPrivateKey = {PRIVATE}\nAddress = 10.2.0.2/32\n\n[Peer]\nPublicKey = xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg=\nEndpoint = 192.0.2.1:51820\nAllowedIPs = 0.0.0.0/0\n"
        );
        let import = Cmd::Server(ServerCmd::Import {
            file: "home.conf".into(),
            name: Some("Home".into()),
            username: None,
            secret: Secret::default(),
            accept_weak: false,
            text: conf,
            file_name: "home".into(),
        });
        let r = ask(&w, import);
        assert_eq!(OK, r.code, "{}", r.text);
        let id = r.data["id"].as_str().unwrap().to_string();
        let r = ask(
            &w,
            Cmd::Route(RouteCmd::Add { place: Place { own: Some("Home".into()), ..Place::default() }, default: false }),
        );
        assert_eq!(OK, r.code, "{}", r.text);
        for c in [Cmd::Server(ServerCmd::List), Cmd::Route(RouteCmd::List)] {
            let r = ask(&w, c);
            let all = format!("{} {}", r.text, r.data);
            assert!(all.contains("Home") && !all.contains(PRIVATE), "{all}");
        }
        assert_eq!(OK, ask(&w, Cmd::Server(ServerCmd::Remove { server: id })).code);
        assert!(w.setup().servers.is_empty() && !w.setup().routes.iter().any(|r| r.wg.is_some()));
    }

    #[test]
    fn dns_filters() {
        let w = nord(base());
        let set = |f: &str, v: Option<&str>| {
            ask(&w, Cmd::Dns(DnsCmd::Set { filter: f.into(), value: v.map(str::to_string) }))
        };
        assert_eq!(USAGE, set("nextdns", None).code);
        assert_eq!(USAGE, set("own", Some("ftp://x")).code);
        assert_eq!(OK, set("own", Some("10.0.0.53, tls://dns.example.org")).code);
        assert_eq!(2, w.setup().prefs.filter.servers().len());
        assert_eq!(NOT_FOUND, set("nope", None).code);
        assert_eq!(OK, set("adguard", None).code);
        assert_eq!(Some("adguard"), w.setup().prefs.filter.id.as_deref());
        assert_eq!(OK, ask(&w, Cmd::Dns(DnsCmd::Routes { switch: Switch::On })).code);
        assert!(w.setup().prefs.filter.routes);
        assert_eq!(OK, set("none", None).code);
        assert_eq!(None, w.setup().prefs.filter.id);
    }

    /// What is final asks for --yes; a provider's settings take only what its page offers.
    #[test]
    fn confirmations_and_settings() {
        let w = nord(base());
        assert_eq!(ASK, ask(&w, Cmd::Stats(StatsCmd::Delete { yes: false })).code);
        assert_eq!(ASK, ask(&w, Cmd::SignOutAll { yes: false }).code);
        assert_eq!(1, w.ui.store().current_accounts().len(), "still signed in");
        let set = |k: &str, v: &str| {
            ask(&w, Cmd::Provider(ProviderCmd::Set { provider: "nord".into(), key: k.into(), value: v.into() }))
        };
        assert_eq!(USAGE, set("limit", "1000").code);
        assert_eq!(OK, set("limit", "3").code);
        assert_eq!(Some("3"), w.setup().opt("nord", LIMIT_OPT).as_deref());
        assert_eq!(NOT_FOUND, ask(&w, Cmd::Provider(ProviderCmd::Show { provider: "acme".into() })).code);
        let r = ask(
            &w,
            Cmd::Provider(ProviderCmd::SignIn {
                provider: "mullvad".into(),
                fields: vec![],
                files: vec![],
                stdin: None,
                qr: vec![],
                input: vec![("pin".into(), "1".into())],
            }),
        );
        assert_eq!(USAGE, r.code, "{}", r.text);
    }

    /// The command line shows the disclosures the window shows, word for word.
    #[test]
    fn disclosures_are_the_windows() {
        let slint = include_str!("../../ui/disclosures.slint");
        for line in VPN_DISCLOSURE.iter().chain(&APPS_DISCLOSURE) {
            assert!(slint.contains(&format!("\"{line}\"")), "{line}");
        }
    }
}
