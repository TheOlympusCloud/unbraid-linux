//! NetBird: reaching its peers and their networks, signing in with the browser or a setup key, its server, the names it
//! may answer, its exit nodes and signing out.

use super::devices::nb_devices_row;
use super::local_names::local_names_row;
use super::tailscale::ts_server_name;
use super::*;
use crate::compiler::nb_switches;
use crate::nb_sign_in::{self, State};
use crate::nb_status::NbStatus;
use crate::ui::routes::nb_login_refused;
use crate::ui::{nb_server_changes, netbird_refused, netbird_text};

/// The server a NetBird sign-in goes to: NetBird's own, or the user's host.
pub fn nb_server_name(url: Option<&str>) -> String {
    if nb_server_changes(url, None) { ts_server_name(url) } else { "NetBird".into() }
}

/// NetBird's state while it is in use: `ready` signed in or with a key saved, `on` unbraid is on.
pub fn netbird_sub(ready: bool, on: bool, nb: Option<&NbStatus>) -> String {
    let asks = nb.is_some_and(|n| n.needs_login);
    match nb {
        Some(n) if on && n.state == "failed" && !asks => {
            let why = nb_sign_in::reason(n.error.as_deref().unwrap_or_default());
            match why.as_str() {
                "" => "Couldn't connect: unknown error".into(),
                w if w.starts_with("NetBird stopped") => why,
                w => format!("Couldn't connect: {w}"),
            }
        }
        _ if !ready || asks => "Sign-in needed".into(),
        _ if !on => format!("Connects with {APP}"),
        Some(n) if n.untrusted() => nb_sign_in::UNTRUSTED.into(),
        Some(n) if n.retrying() => "Can't reach its server yet, trying again".into(),
        Some(n) if n.running() && n.management => "Connected".into(),
        Some(n) if n.running() => "Connected · management server unreachable".into(),
        _ => "Starting".into(),
    }
}

/// NetBird's state now.
pub fn netbird_state(s: &Setup, v: &VpnState) -> String {
    let ready = s.home.netbird_ready() && !nb_login_refused(&s.home, v.nb.as_ref());
    netbird_sub(ready, v.phase == Phase::On, v.nb.as_ref())
}

/// The row that leads to the page: an exit-node route runs NetBird on its own.
pub(super) fn netbird_hub_sub(s: &Setup, v: &VpnState) -> String {
    match () {
        _ if s.home.netbird => netbird_state(s, v),
        _ if s.netbird() => format!("Exit node only · {}", netbird_state(s, v)),
        _ if s.home.netbird_ready() => "Off".into(),
        _ => "Not signed in".into(),
    }
}

/// Under the sign-in code: what to do if the page differs, and that the browser skips the VPN meanwhile.
fn nb_code_note(let_out: bool) -> String {
    let out = if let_out { " Your browser connects directly until you're signed in." } else { "" };
    format!("If the page asks for a code, enter this one. If it shows a different code, cancel the sign-in.{out}")
}

fn nb_domain_sub(domain: &str, on: bool) -> String {
    if on {
        format!("On · your NetBird server answers every lookup for names ending in {domain}")
    } else {
        format!(
            "Off · turn on to reach your devices by name. Your NetBird server then answers every lookup for names \
             ending in {domain}"
        )
    }
}

/// What the page says under its first rows; `ready`: a sign-in or a saved key is there.
fn nb_page_note(ready: bool) -> String {
    let more = if ready {
        "To send apps' internet through one of your devices, choose it as a route's exit node in Routes. Not possible yet: \
         networks shared by website name or with public addresses, and reaching this computer from your other devices."
    } else {
        "It connects this computer to your own devices and networks. If you run your own NetBird, change the server first. \
         A setup key works with any server; browser sign-in works if your server offers it. The server isn't told this \
         computer's serial number, hardware ID or network card addresses: a company server that checks them may refuse \
         this computer."
    };
    format!("This feature is new and experimental. {more}")
}

/// What a saved key still needs before it signs in. The first key turns Reach on; a replacement keeps it off if the user
/// turned it off.
pub fn nb_key_wait(s: &Setup) -> Option<&'static str> {
    let h = &s.home;
    let used = h.netbird || s.active_routes().iter().any(|r| r.nb_exit.is_some() && r.via.is_none());
    match h.nb_refused {
        _ if !h.netbird_ready() || used => None,
        true => Some("To sign in, turn on “Reach your NetBird network”."),
        false => Some("To sign in, turn on “Reach your NetBird network” or use a NetBird exit route."),
    }
}

/// How this computer signed in to NetBird, and where.
pub fn nb_signed_in(s: &Setup) -> (&'static str, String) {
    let server = nb_server_name(s.home.nb_management_url.as_deref());
    if s.home.nb_browser_sign_in.is_some() {
        ("Signed in with your browser", server)
    } else if s.home.nb_setup_key.is_some() {
        let wait = nb_key_wait(s).map(str::to_string);
        ("Setup key saved", wait.unwrap_or_else(|| format!("Signs in to {server} when {APP} connects")))
    } else {
        ("Signed in with a setup key", format!("{server} · the key was erased after sign-in"))
    }
}

/// The rows for signing in: the wait for the browser, the ways in, or how it was done.
fn sign_in_rows(i: &Inputs, failed: bool) -> Vec<Row> {
    let (s, h) = (i.setup, &i.setup.home);
    let server = nb_server_name(h.nb_management_url.as_deref());
    let joined = h.netbird_ready() && !h.nb_new;
    let cancel = row("Cancel sign-in", "").act(Act::NbCancel, "");
    let done = || {
        let (title, sub) = nb_signed_in(s);
        row(title, sub).icon(Glyph::VpnKey)
    };
    match i.nb_sign_in.filter(|n| n.waiting()) {
        Some(n) if n.page.is_some() && !n.code.is_empty() => return vec![], // the code has a card of its own
        Some(State { page: None, .. }) => {
            return vec![row("Getting the sign-in page…", server).icon(Glyph::VpnKey), cancel];
        }
        Some(_) => {
            let out = if h.nb_sign_in_app.is_some() { "This browser connects directly until then. " } else { "" };
            let open = row("Waiting for your browser", format!("{out}Click to open it again"));
            let open = open.act(Act::NbOpen, "").icon(Glyph::VpnKey).end(End::External);
            return vec![Row { cta: true, ..open }, cancel];
        }
        None => {}
    }
    // Its server no longer takes this computer, or never did (a wrong key): the same computer signs in there again.
    if joined && !failed {
        let devices = s.netbird().then(|| nb_devices_row(i));
        return [Some(done()), devices].into_iter().flatten().collect();
    }
    let mut rows = vec![];
    if h.nb_setup_key.is_some() && i.vpn.nb.as_ref().is_none_or(|n| n.state != "failed") {
        rows.push(done());
    }
    let at = row("Server", &server).icon(Glyph::Dns);
    rows.push(if joined { at } else { at.act(Act::Dialog, "nbserver").end(End::Chevron) });
    let browser = if joined { "Sign in again with your browser" } else { "Sign in with your browser" };
    let said = i.nb_sign_in.and_then(|n| n.error.clone());
    rows.push(Row {
        cta: true,
        ..row(browser, said.unwrap_or_else(|| format!("Opens the sign-in page of {server}")))
            .act(Act::NbLogin, "")
            .end(End::External)
    });
    if h.nb_browser_sign_in.is_none() {
        let key = if h.netbird_ready() { "Use another setup key" } else { "Sign in with a setup key" };
        let key = row(key, "No browser: paste a key").act(Act::Dialog, "nbkey");
        rows.push(key.icon(Glyph::VpnKey).end(End::Chevron));
    }
    if !joined {
        let name = h.nb_host.as_deref().unwrap_or("unbraid");
        let name = row("This computer's name", format!("{name} · the name it gets in your NetBird network"));
        rows.push(name.act(Act::Dialog, "nbname").icon(Glyph::Phone).end(End::Chevron));
    }
    rows
}

pub(super) fn netbird_page(i: &Inputs) -> (Vec<Group>, Vec<Dialog>) {
    let (s, h) = (i.setup, &i.setup.home);
    let nb = i.vpn.nb.as_ref();
    let ready = h.netbird_ready();
    // The refusal outlives the connection it came on.
    let failed = nb.is_some_and(|n| n.state == "failed") || nb_login_refused(h, nb);
    let mut rows = vec![];
    if h.netbird || ready {
        let sub = if h.netbird || failed {
            netbird_state(s, i.vpn)
        } else if s.netbird() {
            "Off · NetBird still runs for your exit-node route".into()
        } else {
            format!("Peers and their networks, from apps routed through {APP}")
        };
        rows.push(row("Reach your NetBird network", sub).act(Act::Netbird, "").icon(Glyph::Hub).switch(h.netbird));
    }
    rows.extend(sign_in_rows(i, failed));
    rows.extend(ready.then(|| local_names_row(i)));
    let mut groups = if rows.is_empty() { vec![] } else { vec![group("", rows)] };
    if let Some(n) = i.nb_sign_in.filter(|n| n.waiting() && n.page.is_some() && !n.code.is_empty()) {
        let note = nb_code_note(h.nb_sign_in_app.is_some());
        groups.push(Group { code: n.code.clone(), caption: note, ..Group::default() });
        let open = row("Open the page again", "").act(Act::NbOpen, "").end(End::External);
        let cancel = row("Cancel sign-in", "").act(Act::NbCancel, "");
        groups.push(group("", vec![Row { cta: true, ..open }, cancel]));
    }
    groups.push(caption(nb_page_note(ready)));
    // A server of the user's can name any domain: its devices' names answer apps only once the user allows it.
    let reported = nb.and_then(NbStatus::domain).or(i.nb_saved.and_then(NbStatus::domain));
    let domains = if ready { nb_switches(reported, h, i.vpn.ts_suffix.as_deref()) } else { vec![] };
    if let Some(first) = domains.first() {
        let allowed = |d: &String| h.nb_suffix_allowed.as_ref() == Some(d);
        let switch = |d: &String| {
            row(format!("Device names under {d}"), nb_domain_sub(d, allowed(d)))
                .act(Act::NbSuffix, d)
                .switch(allowed(d))
        };
        let summary = format!("Device names under {first} · {}", if allowed(first) { "On" } else { "Off" });
        groups.extend(advanced(summary, domains.iter().map(switch).collect()));
    }
    if let Some(n) = nb.filter(|n| !n.exit_nodes.is_empty()) {
        let node = |n: &crate::nb_status::NbExitNode| {
            let used = s.routes.iter().filter(|r| r.nb_exit.as_ref() == Some(&n.id)).count();
            let id = if n.id == n.label() { String::new() } else { format!("{} · ", n.id) };
            let used = if used == 0 { "not used".into() } else { format!("used by {}", routes_word(used)) };
            row(n.label(), format!("{} · {id}{used}", if n.online { "Connected" } else { "Not connected" }))
        };
        groups.push(group("Exit nodes", n.exit_nodes.iter().map(node).collect()));
    }
    if ready {
        let change = if h.nb_new { "" } else { ". Sign out to change the server or this computer's name" };
        let out = format!("Its exit routes are removed; their apps follow the default route{change}");
        groups.push(group("", vec![row("Sign out of NetBird", out).act(Act::Dialog, "nbout").danger()]));
    } else if h.netbird {
        let out = row("Stop using NetBird", "Not signed in").act(Act::SignOutNetbird, "").danger();
        groups.push(group("", vec![out]));
    }
    (groups, dialogs(i))
}

fn dialogs(i: &Inputs) -> Vec<Dialog> {
    let (s, h) = (i.setup, &i.setup.home);
    let server = nb_server_name(h.nb_management_url.as_deref());
    let gone = netbird_text(s);
    let refused = netbird_refused(s);
    let unless_refused = |d: Dialog| refused.as_ref().map_or(d.clone(), |r| choose_first(d.key, r));
    let out = prompt(
        "nbout",
        "Sign out of NetBird?",
        format!(
            "{} This computer is removed from your NetBird network.",
            gone.as_deref().unwrap_or("It isn't used by any route.")
        ),
        row("Sign out", "").act(Act::SignOutNetbird, "").danger(),
    );
    let drops = [
        h.nb_setup_key.as_ref().map(|_| "If you change the server, the key you saved is forgotten.".to_string()),
        gone.filter(|_| h.netbird_ready()).map(|g| format!("Its exit nodes go with the old server. {g}")),
    ];
    let own = h.nb_management_url.clone().filter(|_| server != "NetBird").unwrap_or_default();
    let change = Dialog {
        inputs: vec![input("Server address", "https://netbird.example.com", own)],
        hint: "Leave it empty for NetBird's own. Your own server needs its full https:// address.".into(),
        error: "Use a full https:// address, without a path".into(),
        ..prompt(
            "nbserver",
            "Server",
            ["Where this computer signs in.".to_string()]
                .into_iter()
                .chain(drops.into_iter().flatten())
                .collect::<Vec<_>>()
                .join(" "),
            row("Save", "").act(Act::NbServer, ""),
        )
    };
    let (off, wait) = (i.vpn.phase != Phase::On, nb_key_wait(s));
    let then = match wait {
        Some(w) => format!("The key is saved for {server}. {w}"),
        None if off => format!("Signs in to {server}. {APP} is off, so the key is saved and used when it connects."),
        None => format!("Signs in to {server}."),
    };
    let key = Dialog {
        inputs: vec![Input { secret: true, ..input("Setup key", "Paste the key", "") }],
        hint:
            "Where to get one: NetBird dashboard › Setup Keys. On your own server, ask whoever runs it. A one-off key \
               is enough."
                .into(),
        ..prompt(
            "nbkey",
            "Sign in with a setup key",
            then,
            row(if off || wait.is_some() { "Save key" } else { "Sign in" }, "").act(Act::NbKey, ""),
        )
    };
    let name = Dialog {
        inputs: vec![input("Name", "unbraid", h.nb_host.clone().unwrap_or_default())],
        hint: "Once signed in, it is changed in the NetBird dashboard. Leave it empty for unbraid.".into(),
        error: "Letters, digits and hyphens, up to 63".into(),
        ..prompt(
            "nbname",
            "This computer's name",
            "Shown in your NetBird network.",
            row("Save", "").act(Act::NbHost, ""),
        )
    };
    let change = if h.netbird_ready() { unless_refused(change) } else { change };
    vec![unless_refused(out), change, key, name]
}

/// The server typed: none is NetBird's own, an address that can't be one is refused.
pub fn nb_server_typed(text: &str) -> Option<Option<String>> {
    if text.trim().is_empty() { Some(None) } else { nb_sign_in::server(text).map(Some) }
}

/// The user's own server, whose sign-in page opens without asking; none for NetBird's, which has several hosts.
pub fn nb_own_server(url: Option<&str>) -> Option<&str> {
    url.filter(|u| nb_server_changes(Some(u), None))
}

/// Reaching the NetBird network, on or off.
pub fn set_netbird_reach(s: &Setup, on: bool) -> Setup {
    let mut s = s.clone();
    s.home.netbird = on;
    s
}

/// Lets NetBird's server answer every lookup under `domain`, or stops.
pub fn allow_nb_suffix(s: &Setup, domain: &str, on: bool) -> Setup {
    let mut s = s.clone();
    s.home.nb_suffix_allowed = on.then(|| domain.into());
    s
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{DIRECT, Location};
    use crate::nb_status::{NbExitNode, NbPeer};
    use crate::ui::settings::tests::{World, titles};

    const OWN: &str = "https://nb.example.org";

    fn status(state: &str, error: &str) -> NbStatus {
        NbStatus {
            state: state.into(),
            error: Some(error.to_string()).filter(|e| !e.is_empty()),
            ..NbStatus::default()
        }
    }

    fn running() -> NbStatus {
        NbStatus { management: true, ..status("running", "") }
    }

    fn joined() -> Home {
        Home { nb_management_url: Some(OWN.into()), nb_private_key: Some("k".into()), ..Home::default() }
    }

    fn exit(id: &str) -> Route {
        Route { nb_exit: Some("home".into()), ..Route::new(id, Location::default()) }
    }

    #[test]
    fn netbird_says_its_state_and_its_sign_in() {
        let sub = |ready, on, n: NbStatus| netbird_sub(ready, on, Some(&n));
        assert_eq!("Sign-in needed", netbird_sub(false, true, None));
        assert_eq!("Sign-in needed", sub(true, true, NbStatus { needs_login: true, ..status("failed", "x") }));
        let retry = status("failed", "sign in: setup key is invalid");
        assert_eq!("Couldn't connect: the server refused this setup key", sub(false, true, retry.clone()));
        assert_eq!("Sign-in needed", sub(false, true, NbStatus { needs_login: true, ..retry }));
        assert_eq!("Sign-in needed", netbird_sub(false, false, None));
        assert_eq!("Connects with unbraid", netbird_sub(true, false, None));
        assert_eq!("Starting", netbird_sub(true, true, None));
        assert_eq!("Connected", sub(true, true, running()));
        assert_eq!(
            "Connected · management server unreachable",
            sub(true, true, NbStatus { management: false, ..running() })
        );
        assert_eq!(
            "Can't reach its server yet, trying again",
            sub(true, true, status("starting", "dial tcp: timeout"))
        );
        let unknown = "dial context: certificate not trusted: x509: certificate signed by unknown authority";
        assert_eq!(nb_sign_in::UNTRUSTED, sub(true, true, status("starting", unknown)));
        let refused = "login: rpc error: code = PermissionDenied desc = setup key is invalid";
        assert_eq!("Couldn't connect: the server refused this setup key", sub(true, true, status("failed", refused)));
        let stopped = "NetBird stopped. Connect again.";
        assert_eq!(stopped, sub(true, true, status("failed", stopped)));
        assert_eq!("Couldn't connect: no route", sub(true, true, status("failed", "no route")));
        assert_eq!("Couldn't connect: unknown error", sub(true, true, status("failed", "")));

        assert_eq!("NetBird", nb_server_name(None));
        assert_eq!("NetBird", nb_server_name(Some("https://API.netbird.io/")));
        assert_eq!("nb.example.org", nb_server_name(Some("https://nb.example.org:8443")));
        let s = Setup { home: joined(), ..Setup::default() };
        let browser = Setup { home: Home { nb_browser_sign_in: Some(1), ..joined() }, ..s.clone() };
        assert_eq!(("Signed in with your browser", "nb.example.org".into()), nb_signed_in(&browser));
        let key = "nb.example.org · the key was erased after sign-in";
        assert_eq!(("Signed in with a setup key", key.into()), nb_signed_in(&s));
    }

    #[test]
    fn the_row_that_leads_there_says_why_it_runs() {
        let v = VpnState { phase: Phase::On, nb: Some(running()), ..VpnState::default() };
        let mut s = Setup::default();
        assert_eq!("Not signed in", netbird_hub_sub(&s, &v));
        s.home = joined();
        assert_eq!("Off", netbird_hub_sub(&s, &v));
        (s.routes, s.default_route) = (vec![exit("nb")], "nb".into());
        assert_eq!("Exit node only · Connected", netbird_hub_sub(&s, &v));
        s.home.netbird = true;
        assert_eq!("Connected", netbird_hub_sub(&s, &v));
    }

    #[test]
    fn a_replacement_key_waits_for_reach_or_an_exit() {
        let key = Home { nb_setup_key: Some("K".into()), ..joined() };
        let s = Setup { home: key.clone(), routes: vec![exit("nb")], default_route: DIRECT.into(), ..Setup::default() };
        assert_eq!(None, nb_key_wait(&Setup { home: Home::default(), ..s.clone() }), "a first key");
        assert!(nb_signed_in(&s).1.contains("Reach your NetBird network"));
        let ready = ("Setup key saved", "Signs in to nb.example.org when unbraid connects".to_string());
        assert_eq!(ready, nb_signed_in(&Setup { home: Home { netbird: true, ..key }, ..s.clone() }));
        let used = Setup { default_route: "nb".into(), ..s };
        assert_eq!(ready, nb_signed_in(&used));
        let mut via = used;
        via.routes[0].via = Some("entry".into());
        assert!(nb_signed_in(&via).1.contains("Reach your NetBird network"), "an exit node can't go through another");
    }

    /// The page calls itself experimental, and the code's note names the browser only when it was let out.
    #[test]
    fn page_and_code_notes() {
        for ready in [false, true] {
            assert!(nb_page_note(ready).starts_with("This feature is new and experimental. "));
        }
        assert!(nb_page_note(true).contains("Routes") && nb_page_note(false).contains("serial number"));
        assert_eq!(
            "If the page asks for a code, enter this one. If it shows a different code, cancel the sign-in.",
            nb_code_note(false)
        );
        assert!(nb_code_note(true).ends_with("connects directly until you're signed in."));
    }

    fn first(w: &World) -> Vec<String> {
        titles(&w.view().groups[0]).iter().map(|t| t.to_string()).collect()
    }

    /// Before signing in: the server, both ways in and the name. The sign-in's own steps take their place, then what
    /// was done.
    #[test]
    fn the_ways_to_sign_in() {
        let mut w = World::new().at(&["netbird"]);
        let ways = ["Server", "Sign in with your browser", "Sign in with a setup key", "This computer's name"];
        assert_eq!(ways.to_vec(), first(&w));
        assert!(!w.view().groups.iter().any(|g| g.rows.iter().any(|r| r.danger)), "nothing to sign out of");

        w.nb_sign_in = Some(State { error: Some("The sign-in page expired. Start again.".into()), ..State::default() });
        assert_eq!("The sign-in page expired. Start again.", w.view().groups[0].rows[1].sub);
        w.nb_sign_in = Some(State::default());
        assert_eq!(vec!["Getting the sign-in page…", "Cancel sign-in"], first(&w));
        w.nb_sign_in = Some(State { page: Some("https://x/".into()), ..State::default() });
        assert_eq!(vec!["Waiting for your browser", "Cancel sign-in"], first(&w));
        w.nb_sign_in.as_mut().unwrap().code = "AB-CD".into();
        let v = w.view();
        assert_eq!(("AB-CD", true), (v.groups[0].code.as_str(), v.groups[0].rows.is_empty()));
        assert_eq!(vec!["Open the page again", "Cancel sign-in"], titles(&v.groups[1]));

        w.nb_sign_in = None;
        w.setup.home = Home { netbird: true, ..joined() };
        w.vpn = VpnState { phase: Phase::On, nb: Some(running()), ..VpnState::default() };
        let done = ["Reach your NetBird network", "Signed in with a setup key", "Devices", "Local names"];
        assert_eq!(done.to_vec(), first(&w));
        // The server refuses it: the same computer signs in there again, at the same server and by the same name.
        w.vpn.nb = Some(NbStatus { needs_login: true, ..status("failed", "x") });
        let again =
            ["Reach your NetBird network", "Server", "Sign in again with your browser", "Use another setup key"];
        assert_eq!(again.to_vec(), first(&w)[..4]);
        assert_eq!(Act::None, w.view().groups[0].rows[1].act);
    }

    /// Only a server of the user's asks, and what was allowed stays there to be taken back.
    #[test]
    fn the_domain_switch() {
        let mut w = World::new().at(&["netbird"]);
        w.setup.home = Home { netbird: true, ..joined() };
        let switches = |w: &World| {
            let v = w.view();
            let g = v.groups.iter().find(|g| g.advanced).cloned();
            g.map_or(vec![], |g| g.rows.iter().map(|r| (r.arg.clone(), r.sub.clone(), r.checked)).collect::<Vec<_>>())
        };
        let named = |fqdn: &str| Some(NbStatus { fqdn: Some(fqdn.into()), ..running() });
        w.vpn.nb = named("laptop.netbird.cloud");
        assert!(switches(&w).is_empty());
        w.vpn.nb = named("laptop.corp.example.com");
        let off = switches(&w);
        assert_eq!(("", "Device names under corp.example.com · Off"), (&*off[0].0, &*off[0].1));
        assert!(off[1].1.starts_with("Off · turn on") && !off[1].2);
        w.setup = allow_nb_suffix(&w.setup, "corp.example.com", true);
        assert!(switches(&w)[1].1.starts_with("On · "));
        // Off, the last map read still names it.
        w.setup = allow_nb_suffix(&w.setup, "corp.example.com", false);
        w.nb_saved = w.vpn.nb.take();
        assert_eq!(2, switches(&w).len());
        w.setup = allow_nb_suffix(&w.setup, "old.example.com", true);
        assert_eq!(3, switches(&w).len(), "the one allowed and the one reported");
    }

    #[test]
    fn exit_nodes_and_leaving() {
        let mut w = World::new().at(&["netbird"]);
        w.setup.home = joined();
        w.setup.routes.push(exit("nb"));
        w.setup.apps.insert("firefox".into(), "nb".into());
        let node =
            |id: &str, name: &str, online| NbExitNode { id: id.into(), name: name.into(), online, selected: true };
        let nodes = vec![node("home", "pi.netbird.cloud", true), node("office", "", false)];
        let peers = vec![NbPeer { ip: "100.92.0.2".into(), ..NbPeer::default() }];
        w.vpn = VpnState { phase: Phase::On, nb: Some(NbStatus { exit_nodes: nodes, peers, ..running() }), ..w.vpn };
        let v = w.view();
        assert_eq!("Off · NetBird still runs for your exit-node route", v.groups[0].rows[0].sub);
        let g = v.groups.iter().find(|g| g.label == "Exit nodes").unwrap();
        assert_eq!(vec!["pi", "office"], titles(g));
        assert_eq!("Connected · home · used by 1 route", g.rows[0].sub);
        assert_eq!("Not connected · not used", g.rows[1].sub);
        let out = v.dialogs.iter().find(|d| d.key == "nbout").unwrap();
        assert_eq!(Act::SignOutNetbird, out.confirm.act);
        assert!(out.text.ends_with("This computer is removed from your NetBird network."));
        // One of its routes is the default: another one is chosen first, before leaving or changing the server.
        w.setup.default_route = "nb".into();
        w.setup.home.nb_new = true;
        for key in ["nbout", "nbserver"] {
            let v = w.view();
            assert_eq!(Act::ChooseDefault, v.dialogs.iter().find(|d| d.key == key).unwrap().confirm.act, "{key}");
        }
    }

    /// The key's field hides it, and the server's takes only an address a client can reach.
    #[test]
    fn what_the_dialogs_take() {
        let w = World::new().at(&["netbird"]);
        let v = w.view();
        let key = v.dialogs.iter().find(|d| d.key == "nbkey").unwrap();
        assert!(key.inputs[0].secret && key.inputs[0].value.is_empty());
        assert_eq!("Save key", key.confirm.title);
        assert!(!valid("nbkey", " ") && valid("nbkey", "A-B"));
        assert!(valid("nbserver", "") && valid("nbserver", "https://nb.example.org:8443/"));
        for bad in ["http://nb.example.org", "nb.example.org", "https://nb.example.org/path"] {
            assert!(!valid("nbserver", bad), "{bad}");
        }
        assert!(valid("nbname", "") && valid("nbname", "my-laptop"));
        assert!(!valid("nbname", "-x") && !valid("nbname", "a b") && !valid("nbname", &"a".repeat(64)));
    }
}
