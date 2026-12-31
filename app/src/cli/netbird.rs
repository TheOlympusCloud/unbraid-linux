//! `unbraid netbird`: signing in to a NetBird server and out, its devices, and the names it may answer.

use super::serve::{WAIT, on_off, until};
use super::tailscale::{devices_reply, find_device, ping_reply};
use super::*;
use crate::compiler::nb_switches;
use crate::nb_status::{NbExitNode, NbStatus};
use crate::ts_login::{self, Verdict};
use crate::ui::routes::nb_login_refused;
use crate::ui::{Ui, nb_server_changes, netbird_refused, netbird_text, settings as logic};
use crate::vpn::Phase;
use crate::{let_out, ts_ping};
use serde_json::json;
use std::sync::Arc;

#[derive(Subcommand, Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(rename_all = "kebab-case")]
pub enum NetbirdCmd {
    /// Whether unbraid reaches your NetBird network, how this computer signed in, and the exit nodes offered to it
    Status,
    /// Sign this computer in: gives the page to open in a browser, or takes a setup key from stdin or a file
    ///
    /// unbraid erases the setup key once the server has accepted it.
    SignIn {
        /// The https:// address of your own NetBird server; "default" for NetBird's own
        #[arg(long)]
        server: Option<String>,
        /// The name this computer gets in your NetBird network: letters, digits and hyphens
        #[arg(long)]
        name: Option<String>,
        /// Read a setup key from stdin (signs in without a browser)
        #[arg(long, conflicts_with = "setup_key_file")]
        #[serde(skip)]
        setup_key_stdin: bool,
        #[arg(long, value_name = "FILE")]
        #[serde(skip)]
        setup_key_file: Option<PathBuf>,
        #[arg(skip)]
        setup_key: Option<String>,
        /// Let your default browser connect directly until you are signed in, for ten minutes at most: for when it goes
        /// through a NetBird exit node, which doesn't work before
        #[arg(long, conflicts_with_all = ["setup_key_stdin", "setup_key_file"])]
        direct: bool,
        /// Stop a sign-in that waits for your browser
        #[arg(long, conflicts_with_all = ["server", "name", "setup_key_stdin", "setup_key_file", "direct", "yes"])]
        cancel: bool,
        /// Yes, another server: remove the old one's exit routes
        #[arg(long)]
        yes: bool,
    },
    /// Sign this computer out and remove it from your NetBird network; NetBird exit routes go
    SignOut,
    /// Reach your NetBird network from every app, or stop
    Reach { switch: Switch },
    /// Your NetBird network's devices and their addresses
    Devices,
    /// Ping a device through NetBird: five replies, or ten seconds
    Ping {
        /// The device: its name, address or key (unbraid netbird devices)
        device: String,
    },
    /// Show the domains your NetBird server names devices under, or let it answer every lookup there, or stop
    Domain {
        switch: Option<Switch>,
        /// Which one, when there are two
        #[arg(requires = "switch")]
        domain: Option<String>,
    },
}

/// The exit node `key` names in what NetBird offers, by network ID or by name. Several of a name are refused.
pub(super) fn find_exit<'a>(nodes: &'a [NbExitNode], key: &str) -> Result<Option<&'a NbExitNode>, Reply> {
    if let Some(n) = nodes.iter().find(|n| n.id == key) {
        return Ok(Some(n));
    }
    let named: Vec<&NbExitNode> = nodes.iter().filter(|n| place::same(n.label(), key)).collect();
    match named[..] {
        [] => Ok(None),
        [n] => Ok(Some(n)),
        _ => {
            let ids: Vec<&str> = named.iter().map(|n| n.id.as_str()).collect();
            let text = format!("More than one exit node is called {key}: give its network ID ({})", ids.join(", "));
            Err(Reply::fail(FAILED, text))
        }
    }
}

/// What NetBird says while it runs, else what it last said.
pub(super) fn known(ui: &Ui) -> Option<NbStatus> {
    let now = ui.vpn().borrow().nb.clone().filter(NbStatus::running);
    now.or_else(|| saved(ui))
}

fn saved(ui: &Ui) -> Option<NbStatus> {
    let account = ui.store().current().home.nb_account()?;
    Some(NbStatus::parse(&ui.store().nb_map(&account)?))
}

fn status(ui: &Ui) -> Reply {
    let (s, v) = (ui.store().current(), ui.vpn().borrow().clone());
    let h = &s.home;
    let joined = h.netbird_ready() || h.netbird;
    let sign_in = ui.nb_sign_in.state.borrow().clone();
    let mut lines = vec![if joined { logic::netbird_state(&s, &v) } else { "Not signed in".into() }];
    if joined && !h.netbird {
        lines.push("Reaching your NetBird network is off (unbraid netbird reach on)".into());
    }
    if h.netbird_ready() {
        let (how, server) = logic::nb_signed_in(&s);
        lines.push(format!("{how}: {server}"));
    }
    if let Some(n) = &sign_in {
        lines.extend(n.error.clone());
        lines.extend(n.page.as_ref().map(|page| format!("Waiting for you to sign in: {page}")));
    }
    let nb = v.nb.as_ref();
    lines.extend(nb.and_then(|n| n.ip.as_ref()).map(|ip| format!("This computer: {ip}")));
    let nodes = known(ui).map(|n| n.exit_nodes).unwrap_or_default();
    for n in &nodes {
        let id = if n.id == n.label() { String::new() } else { format!(" ({})", n.id) };
        lines.push(format!("Exit node: {}{id}", n.label()));
    }
    let nodes: Vec<Value> = nodes
        .iter()
        .map(|n| json!({ "id": n.id, "name": n.label(), "online": n.online, "used": n.selected }))
        .collect();
    Reply::ok(lines.join("\n")).with(json!({
        "reach": h.netbird, "signed_in": h.netbird_ready() && !h.nb_new, "state": nb.map(|n| &n.state),
        "error": nb.and_then(|n| n.error.as_deref()).map(crate::nb_sign_in::reason),
        "needs_login": nb_login_refused(h, nb), "management": nb.is_some_and(|n| n.management),
        "server": h.nb_management_url, "setup_key_set": h.nb_setup_key.is_some(),
        "login_url": sign_in.as_ref().and_then(|n| n.page.as_ref()), "login_code": sign_in.as_ref().map(|n| &n.code),
        "login_error": sign_in.as_ref().and_then(|n| n.error.as_ref()),
        "ip": nb.and_then(|n| n.ip.as_ref()), "ipv6": nb.and_then(|n| n.ipv6.as_ref()),
        "name": nb.and_then(|n| n.fqdn.as_ref()), "networks": nb.map(|n| &n.routes), "exit_nodes": nodes,
        "domain_allowed": h.nb_suffix_allowed,
    }))
}

/// The server and name to sign in with, set before the sign-in: why they can't be, if so.
fn prepare(ui: &Ui, server: Option<&str>, name: Option<&str>, yes: bool) -> Result<(), Reply> {
    let s = ui.store().current();
    let url = match server.map(str::trim) {
        None => None,
        Some("default" | "") => Some(None),
        Some(u) => match logic::nb_server_typed(u) {
            Some(url) => Some(url),
            None => return Err(Reply::fail(USAGE, "Use a full https:// address, without a path")),
        },
    };
    let name = match name.map(str::trim) {
        None => None,
        Some("") => Some(None),
        Some(n) => match ts_login::computer_name(n) {
            Some(n) => Some(Some(n)),
            None => return Err(Reply::fail(USAGE, "The name takes letters, digits and hyphens, up to 63")),
        },
    };
    let url = url.filter(|u| nb_server_changes(u.as_deref(), s.home.nb_management_url.as_deref()));
    let name = name.filter(|n| *n != s.home.nb_host);
    if (url.is_some() || name.is_some()) && s.home.netbird_ready() && !s.home.nb_new {
        let text = "Sign out first to change the server or this computer's name: unbraid netbird sign-out";
        return Err(Reply::fail(FAILED, text));
    }
    if let Some(url) = url {
        if let Some(gone) = netbird_text(&s).filter(|_| !yes && s.home.netbird_ready() && netbird_refused(&s).is_none())
        {
            return Err(Reply::fail(ASK, format!("Its exit nodes go with the old server. {gone} Again with --yes")));
        }
        ui.set_netbird_server(url).map_err(|refused| Reply::fail(FAILED, refused.text()))?;
    }
    if let Some(name) = name {
        // One that waits already gave its server the old name.
        ui.nb_sign_in.cancel();
        ui.set_nb_host(name);
    }
    Ok(())
}

/// Saves setup key `key`, which signs in when NetBird next runs, and says when that is.
fn with_key(ui: &Ui, key: &str) -> Reply {
    if ui.store().current().home.nb_browser_sign_in.is_some() {
        let text = "This computer signed in with a browser: sign in again without a setup key, or sign out first";
        return Reply::fail(FAILED, text);
    }
    if let Err(why) = ui.set_netbird(key) {
        return Reply::fail(FAILED, why);
    }
    let s = ui.store().current();
    let (_, when) = logic::nb_signed_in(&s);
    Reply::ok(if ui.vpn().borrow().phase == Phase::On && logic::nb_key_wait(&s).is_none() {
        "The key is saved, and unbraid signs in with it now (unbraid netbird status)".into()
    } else {
        format!("The key is saved. {when}")
    })
}

/// Asks for the sign-in page and gives its link, for any browser, on this computer or another.
fn with_browser(ui: &Ui, direct: bool) -> Reply {
    let before = ui.store().current().home.nb_browser_sign_in;
    ui.sign_in_netbird(true);
    let state = || ui.nb_sign_in.state.borrow().clone();
    until(WAIT, || state().is_none_or(|n| n.page.is_some() || n.error.is_some()));
    let (page, code) = match state() {
        // Over before its page was looked at.
        None if ui.store().current().home.nb_browser_sign_in != before => return Reply::ok("Signed in"),
        None => return Reply::fail(FAILED, "The sign-in was cancelled"),
        Some(n) if n.error.is_some() => return Reply::fail(FAILED, n.error.unwrap_or_default()),
        Some(n) => match n.page {
            Some(page) => (page, n.code),
            None => {
                ui.nb_sign_in.cancel();
                return Reply::fail(FAILED, "The server gave no sign-in page. Try again");
            }
        },
    };
    let (s, v) = (ui.store().current(), ui.vpn().borrow().clone());
    // The window's own check: a link to another host is asked about, a bad one refused.
    let own = logic::nb_own_server(s.home.nb_management_url.as_deref());
    let check = ts_login::check(&page, own, ts_login::netbird_host);
    let Some(url) = check.url.filter(|_| check.verdict != Verdict::Refuse) else {
        ui.nb_sign_in.cancel();
        return Reply::fail(FAILED, "The server gave a sign-in link unbraid won't open");
    };
    let warning = (check.verdict == Verdict::Ask).then(|| {
        let host = check.destination.unwrap_or_default();
        format!("This sign-in link goes to {host}, not your NetBird server: open it only if you trust {host}")
    });
    let cut_off = let_out::nb_cut_off(&s, &v);
    let browser = cut_off.clone().filter(|_| direct);
    if !ui.nb_sign_in.opening(&url, browser.clone()) {
        return Reply::fail(FAILED, "The sign-in ended. Try again");
    }
    if let Some(b) = &browser {
        // Before the engine has the browser out, its first page would be refused.
        let out = || ui.live().running().is_none_or(|s| s.home.nb_sign_in_app.as_ref() == Some(b));
        until(Duration::from_secs(10), out);
    }
    let hint = match (&cut_off, direct) {
        (Some(_), false) => Some(
            "Your browser goes through your NetBird exit node, which doesn't work until you are signed in. --direct lets \
             it connect directly for that, for ten minutes at most",
        ),
        (None, true) => Some(
            "Your default browser wasn't let out: it doesn't go through a NetBird exit node that waits for this sign-in, \
             or unbraid can't tell which one it is",
        ),
        _ => None,
    };
    let code_line = (!code.is_empty())
        .then(|| format!("Code: {code} (if the page shows another one, unbraid netbird sign-in --cancel)"));
    let lines = [Some(url.clone()), code_line, warning.clone(), hint.map(String::from)];
    Reply::ok(lines.into_iter().flatten().collect::<Vec<_>>().join("\n"))
        .with(json!({ "url": url, "code": code, "warning": warning, "hint": hint }))
}

fn domain(ui: &Ui, switch: Option<Switch>, domain: Option<&str>) -> Reply {
    let (s, v) = (ui.store().current(), ui.vpn().borrow().clone());
    let saved = saved(ui);
    let reported = v.nb.as_ref().and_then(NbStatus::domain).or(saved.as_ref().and_then(NbStatus::domain));
    let all = if s.home.netbird_ready() { nb_switches(reported, &s.home, v.ts_suffix.as_deref()) } else { vec![] };
    let allowed = |d: &String| s.home.nb_suffix_allowed.as_ref() == Some(d);
    let Some(switch) = switch else {
        let lines: Vec<String> = all.iter().map(|d| format!("{d}: {}", on_off(allowed(d)))).collect();
        let data: Vec<Value> = all.iter().map(|d| json!({ "domain": d, "allowed": allowed(d) })).collect();
        let none = "Your NetBird server hasn't named a domain unbraid can ask you about";
        return Reply::ok(if lines.is_empty() { none.into() } else { lines.join("\n") }).with(json!(data));
    };
    let found = match domain {
        Some(d) => all.iter().find(|x| place::same(x, d.trim_matches('.'))),
        // Off means the one that is on, which is first.
        None if all.len() > 1 && switch.on() => {
            return Reply::fail(USAGE, format!("Say which one: {}", all.join(" or ")));
        }
        None => all.first(),
    };
    let Some(d) = found else {
        let text = "Your NetBird server hasn't named that domain (unbraid netbird domain): connect with NetBird on";
        return Reply::fail(NOT_FOUND, text);
    };
    if switch.on() || allowed(d) {
        ui.store().edit(|x| logic::allow_nb_suffix(x, d, switch.on()));
    }
    Reply::ok("")
}

pub(super) fn netbird(ui: &Arc<Ui>, c: &NetbirdCmd) -> Reply {
    let (s, v) = (ui.store().current(), ui.vpn().borrow().clone());
    let nb = v.nb.as_ref();
    let directory = || nb.filter(|_| v.phase == Phase::On && s.netbird()).and_then(NbStatus::directory);
    match c {
        NetbirdCmd::Status => status(ui),
        NetbirdCmd::SignIn { cancel: true, .. } => {
            ui.nb_sign_in.cancel();
            Reply::ok("")
        }
        NetbirdCmd::SignIn { server, name, setup_key, direct, yes, .. } => {
            let failed = nb.is_some_and(|n| n.state == "failed") || nb_login_refused(&s.home, nb);
            if s.home.netbird_ready() && !s.home.nb_new && !failed {
                let (_, at) = logic::nb_signed_in(&s);
                return Reply::fail(FAILED, format!("This computer is signed in already: {at}"));
            }
            if let Err(why) = prepare(ui, server.as_deref(), name.as_deref(), *yes) {
                return why;
            }
            match setup_key {
                Some(key) => with_key(ui, key),
                None => with_browser(ui, *direct),
            }
        }
        NetbirdCmd::SignOut => match ui.sign_out_netbird() {
            Err(refused) => Reply::fail(FAILED, refused.text()),
            Ok(work) => match ui.rt().block_on(async { tokio::time::timeout(WAIT, work).await }) {
                Ok(Ok(left)) => {
                    let said = [netbird_text(&s), Some(left.to_string()).filter(|t| !t.is_empty())];
                    Reply::ok(said.into_iter().flatten().collect::<Vec<_>>().join("\n"))
                }
                Ok(Err(_)) => Reply::fail(FAILED, "Signing out of NetBird failed"),
                Err(_) => Reply::fail(FAILED, "Signing out of NetBird is taking long; the window shows how it ends"),
            },
        },
        NetbirdCmd::Reach { switch } if switch.on() && !s.home.netbird_ready() => {
            Reply::fail(FAILED, "Sign in first: unbraid netbird sign-in")
        }
        NetbirdCmd::Reach { switch } => {
            ui.store().edit(|x| logic::set_netbird_reach(x, switch.on()));
            Reply::ok("")
        }
        NetbirdCmd::Devices => {
            devices_reply(directory().as_ref(), "No devices: NetBird lists them while unbraid is connected")
        }
        NetbirdCmd::Ping { device } => {
            let Some(d) = directory() else {
                return Reply::fail(FAILED, "NetBird isn't running: connect with it on");
            };
            match find_device(&d, device) {
                Err(several) => several,
                Ok(None) => Reply::fail(NOT_FOUND, format!("No device {device} (unbraid netbird devices)")),
                Ok(Some(x)) if x.me => Reply::fail(USAGE, format!("{} is this computer", x.name)),
                Ok(Some(x)) => {
                    let ping = ts_ping::ping_netbird(crate::engine::get(), x.id.clone(), x.ip(), |_| ());
                    ping_reply(x, &ui.rt().block_on(ping))
                }
            }
        }
        NetbirdCmd::Domain { switch, domain: d } => domain(ui, *switch, d.as_deref()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cli::serve::tests::ask;
    use crate::model::{Home, Location, Route, Setup};
    use crate::nb_status::NbPeer;
    use crate::ui::tests::{World, base, world};

    fn at(home: Home) -> World {
        world(Setup { home, ..base() }, &[("nord", "{}")])
    }

    fn joined() -> Home {
        Home {
            netbird: true,
            nb_management_url: Some("https://nb.example.org".into()),
            nb_private_key: Some("k".into()),
            ..Home::default()
        }
    }

    fn sign_in(server: Option<&str>, name: Option<&str>, key: Option<&str>) -> Cmd {
        Cmd::Netbird(NetbirdCmd::SignIn {
            server: server.map(String::from),
            name: name.map(String::from),
            setup_key_stdin: false,
            setup_key_file: None,
            setup_key: key.map(String::from),
            direct: false,
            cancel: false,
            yes: false,
        })
    }

    fn said(w: &World, cmd: Cmd) -> (i32, String) {
        let r = ask(w, cmd);
        (r.code, r.text)
    }

    /// The link comes with its code, and the window doesn't open it too; asked for again, it is the same one.
    #[test]
    fn a_browser_sign_in_gives_its_link() {
        let w = at(Home::default());
        let r = ask(&w, sign_in(Some("https://waits.example"), Some("desk"), None));
        assert_eq!(OK, r.code, "{}", r.text);
        assert_eq!(json!("https://waits.example/device?code=AB-CD"), r.data["url"]);
        assert_eq!((json!("AB-CD"), json!(null)), (r.data["code"].clone(), r.data["warning"].clone()));
        assert!(w.ui.nb_sign_in.state.borrow().as_ref().unwrap().opened);
        assert_eq!(Some("desk"), w.setup().home.nb_host.as_deref());
        assert_eq!(r.data["url"], ask(&w, sign_in(None, None, None)).data["url"]);
        assert_eq!(r.data["url"], ask(&w, Cmd::Netbird(NetbirdCmd::Status)).data["login_url"]);
        let cancel = NetbirdCmd::SignIn {
            server: None,
            name: None,
            setup_key_stdin: false,
            setup_key_file: None,
            setup_key: None,
            direct: false,
            cancel: true,
            yes: false,
        };
        assert_eq!(OK, ask(&w, Cmd::Netbird(cancel)).code);
        assert!(w.ui.nb_sign_in.state.borrow().is_none());
    }

    #[test]
    fn a_link_to_another_host_comes_with_a_warning() {
        let w = at(Home::default());
        let r = ask(&w, sign_in(Some("https://elsewhere.example"), None, None));
        let warning = r.data["warning"].as_str().unwrap_or_default();
        assert!(r.code == OK && warning.contains("goes to login.other.example") && r.text.contains(warning));
    }

    #[test]
    fn a_link_over_plain_http_is_not_given() {
        let w = at(Home::default());
        let r = ask(&w, sign_in(Some("https://plain.example"), None, None));
        assert_eq!((FAILED, false), (r.code, r.text.contains("http://")), "{}", r.text);
        assert!(w.ui.nb_sign_in.state.borrow().is_none());
    }

    /// Cancelled while the command waits: not signed in, though this computer once was with a browser.
    #[test]
    fn a_cancelled_repeat_isnt_signed_in() {
        let home = Home { nb_management_url: Some("https://silent.example".into()), nb_refused: true, ..joined() };
        let w = at(Home { nb_browser_sign_in: Some(5), ..home });
        std::thread::scope(|t| {
            let said = t.spawn(|| said(&w, sign_in(None, None, None)));
            // Behind the other commands' tests it may take long to begin; cancelled either way, so none waits for it.
            let began = until(WAIT, || w.ui.nb_sign_in.state.borrow().is_some());
            w.ui.nb_sign_in.cancel();
            assert!(began, "it never began");
            assert_eq!((FAILED, "The sign-in was cancelled".to_string()), said.join().unwrap());
        });
        let (code, text) = said(&w, sign_in(None, None, Some("KEY-1")));
        assert!(code == FAILED && text.contains("signed in with a browser"), "{text}");
    }

    /// Nothing is sent over plain HTTP, and a bad address or name changes nothing.
    #[test]
    fn a_sign_in_is_checked_first() {
        let w = at(Home::default());
        for (server, name) in [
            (Some("http://nb.example.org"), None),
            (Some("https://nb.example.org/path"), None),
            (None, Some("my desk")),
        ] {
            assert_eq!(USAGE, ask(&w, sign_in(server, name, Some("KEY-1"))).code, "{server:?} {name:?}");
        }
        assert_eq!(Home::default(), w.setup().home);
        // A restored setup may hold one never typed in here.
        let w = at(Home { nb_management_url: Some("http://nb.example.org".into()), ..Home::default() });
        for key in [Some("KEY-1"), None] {
            let (code, text) = said(&w, sign_in(None, None, key));
            assert!(code == FAILED && text.contains("https://"), "{text}");
        }
        assert_eq!(None, w.setup().home.nb_setup_key);
    }

    /// A setup key is saved for the next connection, and no answer has it.
    #[test]
    fn a_setup_key_is_never_shown() {
        let w = at(Home::default());
        let r = ask(&w, sign_in(Some("https://nb.example.org"), None, Some("KEY-1")));
        assert_eq!(
            (OK, "The key is saved. Signs in to nb.example.org when unbraid connects"),
            (r.code, r.text.as_str())
        );
        assert_eq!(Some("KEY-1"), w.setup().home.nb_setup_key.as_deref());
        let status = ask(&w, Cmd::Netbird(NetbirdCmd::Status));
        assert_eq!(
            (json!(true), json!(false)),
            (status.data["setup_key_set"].clone(), status.data["signed_in"].clone())
        );
        assert!(!format!("{r:?}{status:?}").contains("KEY-1"));
    }

    /// Signed in, another sign-in is refused until this computer signs out, or its server takes it no longer.
    #[test]
    fn signed_in_is_signed_in() {
        let w = at(joined());
        let (code, text) = said(&w, sign_in(None, None, Some("KEY-1")));
        assert_eq!((FAILED, true), (code, text.contains("signed in already: nb.example.org")), "{text}");
        let w = at(Home { nb_refused: true, ..joined() });
        let (code, text) = said(&w, sign_in(Some("https://other.example"), None, Some("KEY-1")));
        assert_eq!((FAILED, true), (code, text.contains("Sign out first")), "{text}");
        assert_eq!(OK, said(&w, sign_in(None, None, Some("KEY-1"))).0);
    }

    fn running() -> NbStatus {
        let peer = |name: &str, n: u8, connected| NbPeer {
            fqdn: format!("{name}.nb.example.org"),
            ip: format!("100.101.0.{n}"),
            key: name.to_uppercase(),
            connected,
            ..NbPeer::default()
        };
        let node = |id: &str, name: &str| NbExitNode { id: id.into(), name: name.into(), ..NbExitNode::default() };
        NbStatus {
            state: "running".into(),
            management: true,
            ip: Some("100.101.0.1".into()),
            fqdn: Some("desk.nb.example.org".into()),
            peers: vec![peer("nas", 2, true), peer("tv", 3, false)],
            exit_nodes: vec![node("home", "nas.nb.example.org"), node("office", "box"), node("attic", "box")],
            ..NbStatus::default()
        }
    }

    fn connected() -> World {
        let w = at(joined());
        w.live.state.send_modify(|v| (v.phase, v.nb) = (Phase::On, Some(running())));
        w
    }

    #[test]
    fn devices_are_listed_and_found() {
        let w = at(joined());
        let devices = || ask(&w, Cmd::Netbird(NetbirdCmd::Devices));
        assert!(devices().text.starts_with("No devices: NetBird"));
        w.live.state.send_modify(|v| (v.phase, v.nb) = (Phase::On, Some(running())));
        let r = devices();
        let lines: Vec<&str> = r.text.lines().collect();
        assert!(lines[1].starts_with("desk") && lines[1].ends_with("connected, this computer"), "{}", lines[1]);
        assert!(lines[2].starts_with("nas") && lines[2].ends_with("connected · direct"), "{}", lines[2]);
        assert!(lines[3].starts_with("tv") && lines[3].ends_with("not connected"), "{}", lines[3]);
        let ping = |device: &str| said(&w, Cmd::Netbird(NetbirdCmd::Ping { device: device.into() })).0;
        assert_eq!((USAGE, NOT_FOUND), (ping("desk"), ping("gone")));
    }

    /// The server's own domain answers only once allowed, and no other can be.
    #[test]
    fn a_domain_waits_for_a_yes() {
        let w = connected();
        let domain = |switch: Option<Switch>, name: Option<&str>| {
            ask(&w, Cmd::Netbird(NetbirdCmd::Domain { switch, domain: name.map(String::from) }))
        };
        assert_eq!(json!([{ "domain": "nb.example.org", "allowed": false }]), domain(None, None).data);
        assert_eq!(NOT_FOUND, domain(Some(Switch::On), Some("example.com")).code);
        assert_eq!(None, w.setup().home.nb_suffix_allowed);
        assert_eq!(OK, domain(Some(Switch::On), None).code);
        assert_eq!(Some("nb.example.org"), w.setup().home.nb_suffix_allowed.as_deref());
        assert_eq!(OK, domain(Some(Switch::Off), None).code);
        assert_eq!(None, w.setup().home.nb_suffix_allowed);
    }

    /// A route goes out through an exit node NetBird offers, by name or network ID; a second one moves it.
    #[test]
    fn a_route_through_an_exit_node() {
        let add = |w: &World, node: &str| {
            let place = Place { netbird_exit: Some(node.into()), ..Place::default() };
            ask(w, Cmd::Route(RouteCmd::Add { place, default: false }))
        };
        let w = at(Home::default());
        assert!(add(&w, "home").text.starts_with("Sign in to NetBird first"));
        let w = connected();
        assert_eq!(NOT_FOUND, add(&w, "gone").code);
        let several = add(&w, "box");
        assert!(several.code == FAILED && several.text.contains("office, attic"), "{}", several.text);
        let r = add(&w, "NAS");
        let id = r.data["id"].as_str().unwrap().to_string();
        let exit = |w: &World| {
            let r = w.setup().route(Some(&id)).cloned().unwrap();
            (r.nb_exit.unwrap(), r.nb_name.unwrap())
        };
        assert_eq!((OK, ("home".to_string(), "nas".to_string())), (r.code, exit(&w)));
        assert_eq!(id, add(&w, "office").data["id"].as_str().unwrap());
        assert_eq!("office", exit(&w).0);
        // Before NetBird runs, a network ID is taken as typed.
        w.live.state.send_modify(|v| (v.phase, v.nb) = (Phase::Off, None));
        assert_eq!(OK, add(&w, "Exit Node (pi)").code);
        assert_eq!("Exit Node (pi)", exit(&w).0);
    }

    /// Another server before the first sign-in went through: the exit routes go with the old one, only after a yes.
    #[test]
    fn another_server_asks_about_its_exit_routes() {
        let mut s = Setup { home: Home { nb_new: true, ..joined() }, ..base() };
        s.routes.push(Route { nb_exit: Some("home".into()), ..Route::new("nbx", Location::default()) });
        let w = world(s, &[("nord", "{}")]);
        let other = |yes: bool| {
            let mut cmd = sign_in(Some("https://other.example"), None, Some("KEY-1"));
            if let Cmd::Netbird(NetbirdCmd::SignIn { yes: y, .. }) = &mut cmd {
                *y = yes;
            }
            let code = ask(&w, cmd).code;
            (code, w.setup().route(Some("nbx")).is_some(), w.setup().home.nb_management_url)
        };
        assert_eq!((ASK, true, Some("https://nb.example.org".into())), other(false));
        assert_eq!((OK, false, Some("https://other.example".into())), other(true));
    }

    #[test]
    fn signing_out_says_who_it_affects() {
        let mut s =
            Setup { home: Home { nb_management_url: Some("https://gone.example".into()), ..joined() }, ..base() };
        s.routes.push(Route { nb_exit: Some("home".into()), ..Route::new("nbx", Location::default()) });
        s.apps.insert("firefox".into(), "nbx".into());
        let w = world(s, &[("nord", "{}")]);
        let who = "The route through it is removed. 1 app chose it and follows the default route from now on.";
        let left = "Couldn't remove this computer from your NetBird network. Remove it in the NetBird dashboard.";
        assert_eq!((OK, format!("{who}\n{left}")), said(&w, Cmd::Netbird(NetbirdCmd::SignOut)));
        assert!(!w.setup().home.netbird_ready() && w.setup().apps.is_empty());
    }

    #[test]
    fn reaching_it_needs_a_sign_in() {
        let reach = |w: &World, switch| ask(w, Cmd::Netbird(NetbirdCmd::Reach { switch })).code;
        let w = at(Home::default());
        assert_eq!((FAILED, false), (reach(&w, Switch::On), w.setup().home.netbird));
        let w = at(joined());
        assert_eq!((OK, false), (reach(&w, Switch::Off), w.setup().home.netbird));
        assert_eq!((OK, true), (reach(&w, Switch::On), w.setup().home.netbird));
    }
}
