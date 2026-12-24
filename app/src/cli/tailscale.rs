//! `unbraid tailscale`: the tailnet, its exit nodes, home subnets and sending files.

use super::place::same;
use super::serve::{WAIT, on_off, table, until};
use super::*;
use crate::taildrop;
use crate::ts_login::{self, SignIn};
use crate::ui::{Ui, server_change_text, settings as logic, tailscale_refused, tailscale_text};
use crate::vpn::TsNode;
use serde_json::json;
use std::sync::Arc;
use tokio::task::JoinHandle;

#[derive(Subcommand, Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(rename_all = "kebab-case")]
pub enum TailscaleCmd {
    /// Whether unbraid reaches your tailnet, and what the tailnet says
    Status,
    /// Reach your tailnet from every app
    On,
    /// Stop reaching your tailnet
    Off,
    /// The address to open in a browser to sign this computer in to the tailnet
    Login,
    /// Skip VPN providers: Tailscale only
    Only,
    /// Use a self-hosted control server (Headscale), and an auth key read from stdin or a file. Another server signs this
    /// computer out of the old one first, and its exit routes go; unbraid erases the key once it has signed in
    Server {
        /// The control server's https:// address; "default" for Tailscale's own
        #[arg(long)]
        url: Option<String>,
        /// Read an auth key from stdin (signs in without a browser)
        #[arg(long, conflicts_with = "auth_key_file")]
        #[serde(skip)]
        auth_key_stdin: bool,
        #[arg(long, value_name = "FILE")]
        #[serde(skip)]
        auth_key_file: Option<PathBuf>,
        #[arg(skip)]
        auth_key: Option<String>,
        /// Yes, remove the exit routes too
        #[arg(long)]
        yes: bool,
    },
    /// Sign this computer out of its tailnet; Tailscale exit routes go
    SignOut,
    /// Show or set the home subnets (private ranges) and domains reached through Tailscale
    Subnets {
        /// Subnets and domains, commas or spaces between them
        #[arg(long, conflicts_with = "clear")]
        set: Option<String>,
        #[arg(long)]
        clear: bool,
    },
    /// Let the tailnet's DNS answer for the names under its suffix, or stop
    DnsSuffix { switch: Switch },
    /// The tailnet's exit nodes
    ExitNodes,
    /// The tailnet's devices that take files
    Devices,
    /// Send files to a device on the tailnet
    Send {
        /// The device: its name or Tailscale ID (unbraid tailscale devices)
        device: String,
        #[arg(required = true)]
        files: Vec<PathBuf>,
        /// Wait until they're sent
        #[arg(long)]
        wait: bool,
    },
    /// Stop the files being sent
    CancelSend,
}

pub(super) fn find_node<'a>(nodes: &'a [TsNode], key: &str) -> Option<&'a TsNode> {
    nodes.iter().find(|n| n.ip == key || n.id == key || same(&n.name, key))
}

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

/// Waits for the `work` of `what`, which stops the VPN: what it leaves to do by hand, if anything, or why it changed
/// nothing.
fn ended(ui: &Ui, what: &str, work: JoinHandle<Result<&'static str, String>>) -> Reply {
    match ui.rt().block_on(async { tokio::time::timeout(WAIT, work).await }) {
        Ok(Ok(Ok(left))) => Reply::ok(left),
        Ok(Ok(Err(e))) => Reply::fail(FAILED, e),
        Ok(Err(_)) => Reply::fail(FAILED, format!("{what} failed")),
        Err(_) => Reply::fail(FAILED, format!("{what} is taking long; the window shows how it ends")),
    }
}

pub(super) fn tailscale(ui: &Arc<Ui>, c: &TailscaleCmd) -> Reply {
    let s = ui.store().current();
    let v = ui.vpn().borrow().clone();
    match c {
        TailscaleCmd::Status => {
            let h = &s.home;
            let node = *ui.store().ts_node.borrow();
            let signed_in = ts_login::signed_in(node).filter(|_| s.tailscale());
            let text = format!(
                "{}\n{}{}{}{}",
                logic::tailscale_sub(h, &v),
                h.ts_control_url
                    .as_deref()
                    .map_or_else(|| "Tailscale's control server".into(), |u| format!("Control server: {u}")),
                signed_in.map_or(String::new(), |how| {
                    let (how, server) = logic::ts_signed_in(how, h.ts_control_url.as_deref());
                    format!("\n{how}: {server}")
                }),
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
                "dns_suffix_allowed": h.ts_suffix_allowed, "exit_node": s.ts_exit(), "files": v.ts_files, "node_kept": node.is_some(),
                "signed_in": signed_in.map(|how| match how { SignIn::Key => "key", SignIn::Browser => "browser", _ => "unknown" }),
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
                // The browser signs in with it, unless a saved key gets there first.
                if c.url.is_some() && s.home.ts_auth_key.is_none() {
                    ui.live().ts_try.send_replace(Some(SignIn::Browser));
                }
                match (c.verdict, c.url) {
                    (Verdict::Open, Some(url)) => Reply::ok(url.clone()).with(json!({ "url": url })),
                    (Verdict::Ask, Some(url)) => {
                        let host = c.destination.unwrap_or_default();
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
        TailscaleCmd::Server { url, auth_key, yes, .. } => {
            let url = match url.as_deref().map(str::trim) {
                None => s.home.ts_control_url.clone(),
                Some("default" | "") => None,
                Some(u) if logic::valid("tsserver", u) => Some(u.to_string()),
                Some(_) => return Reply::fail(USAGE, "Use a full https:// address"),
            };
            let moves = !ts_login::same_server(url.as_deref(), s.home.ts_control_url.as_deref());
            if !moves && auth_key.is_none() {
                return Reply::ok("Nothing changed");
            }
            if moves && !yes && tailscale_text(&s).is_some() && tailscale_refused(&s).is_none() {
                let takes = server_change_text(&s, *ui.store().ts_node.borrow(), &v).unwrap_or_default();
                return Reply::fail(ASK, format!("{takes} Again with --yes"));
            }
            match ui.set_tailscale_server(url, auth_key.clone()) {
                Err(refused) => Reply::fail(FAILED, refused.text()),
                Ok(work) => ended(ui, "Switching servers", work),
            }
        }
        TailscaleCmd::SignOut => match ui.sign_out_tailscale() {
            Err(refused) => Reply::fail(FAILED, refused.text()),
            Ok(work) => {
                let r = ended(ui, "Signing out of Tailscale", work);
                if r.code != OK {
                    return r;
                }
                // Who it affected, then what is left to do by hand, if anything.
                Reply::ok(format!("{}\n{}", tailscale_text(&s).unwrap_or_default(), r.text).trim())
            }
        },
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cli::serve::tests::{ask, nord};
    use crate::model::{Home, Location, Route, Setup};
    use crate::ui::tests::{base, ctl, signing_out};
    use std::sync::atomic::Ordering;

    /// Signing out answers with what went and whose choices went with it, then with the tailnet that still lists this
    /// computer; or with why it couldn't.
    #[test]
    fn signing_out_says_who_it_affects() {
        let _turn = signing_out();
        let mut s = base();
        s.home.tailscale = true;
        s.routes.push(Route { ts_exit: Some("100.64.0.9".into()), ..Route::new("ts", Location::default()) });
        s.apps.insert("firefox".into(), "ts".into());
        let w = nord(s);
        w.ui.store().set_ts_node(Some(SignIn::Listed));
        let sign_out = |stuck: bool| {
            ctl::REFUSES.store(stuck, Ordering::SeqCst);
            ctl::LOGS_OUT.store(false, Ordering::SeqCst);
            let r = ask(&w, Cmd::Tailscale(TailscaleCmd::SignOut));
            ctl::LOGS_OUT.store(true, Ordering::SeqCst);
            ctl::REFUSES.store(false, Ordering::SeqCst);
            (r.code, r.text)
        };
        assert_eq!((FAILED, "Couldn't stop the VPN to turn Tailscale off. Try again.".into()), sign_out(true));
        assert!(w.setup().home.tailscale && w.setup().route(Some("ts")).is_some());
        let who = "The route through it is removed. 1 app chose it and follows the default route from now on.";
        assert_eq!((OK, format!("{who}\n{}", crate::ui::TAILSCALE_LEFT)), sign_out(false));
        assert!(w.setup().route(Some("ts")).is_none() && w.setup().apps.is_empty());
    }

    fn server(url: Option<&str>, key: Option<&str>, yes: bool) -> Cmd {
        Cmd::Tailscale(TailscaleCmd::Server {
            url: url.map(str::to_string),
            auth_key_stdin: false,
            auth_key_file: None,
            auth_key: key.map(str::to_string),
            yes,
        })
    }

    /// Another server takes the old one's exit routes only with --yes, once told who that affects, and never while one of
    /// them is a default; the same server changes nothing, and a new key on it needs no --yes.
    #[test]
    fn changing_the_server_asks_before_routes_go() {
        let _turn = signing_out();
        let mut s = base();
        s.home.tailscale = true;
        s.routes.push(Route { ts_exit: Some("100.64.0.9".into()), ..Route::new("ts", Location::default()) });
        s.apps.insert("firefox".into(), "ts".into());
        let w = nord(s);
        w.ui.store().set_ts_node(Some(SignIn::Browser));
        let hs = "https://hs.example.com:8443/team";
        let said = |cmd: Cmd| {
            let r = ask(&w, cmd);
            (r.code, r.text)
        };
        let before = w.setup();
        assert_eq!((OK, "Nothing changed".into()), said(server(Some("default"), None, false)));
        let who = "the route through the old server's exit node is removed. 1 app chose it and follows the default route \
                   from now on.";
        let connect = "Connect before you change the server: unbraid can only sign this computer out of Tailscale while \
                       connected. Otherwise it stays listed there.";
        assert_eq!(
            (ASK, format!("If you change the server, {who} {connect} Again with --yes")),
            said(server(Some(hs), None, false))
        );
        w.live.state.send_modify(|v| v.phase = crate::vpn::Phase::On);
        assert_eq!(
            (
                ASK,
                format!(
                    "If you change the server, this computer is signed out of Tailscale first and {who} Again with --yes"
                )
            ),
            said(server(Some(hs), None, false))
        );
        w.live.state.send_modify(|v| v.phase = crate::vpn::Phase::Off);
        assert_eq!((USAGE, "Use a full https:// address".into()), said(server(Some("https://hs:99999"), None, true)));
        assert_eq!(before, w.setup());
        assert_eq!((OK, String::new()), said(server(None, Some("tskey-1"), false)));
        assert_eq!((before.routes, Some("tskey-1".into())), (w.setup().routes, w.setup().home.ts_auth_key));

        w.ui.set_default("ts");
        let (code, text) = said(server(Some(hs), None, true));
        assert!(code == FAILED && text.starts_with("Tailscale carries your default route"), "{text}");
        w.ui.set_default("nl");
        w.ui.store().set_ts_node(Some(SignIn::Key));
        ctl::LOGS_OUT.store(false, Ordering::SeqCst);
        let left = said(server(Some(&format!(" {hs} ")), None, true));
        ctl::LOGS_OUT.store(true, Ordering::SeqCst);
        assert_eq!((OK, crate::ui::TAILSCALE_LEFT.to_string()), left);
        assert_eq!((Some(hs.into()), None), (w.setup().home.ts_control_url, w.setup().route(Some("ts")).cloned()));
        assert_eq!((OK, "Nothing changed".into()), said(server(Some(hs), None, false)));
        // Without exit routes nothing is asked.
        assert_eq!((OK, String::new()), said(server(Some("default"), None, false)));
        assert_eq!(None, w.setup().home.ts_control_url);
        ctl::REFUSES.store(true, Ordering::SeqCst);
        let stuck = said(server(Some(hs), Some("hskey-1"), false));
        ctl::REFUSES.store(false, Ordering::SeqCst);
        assert_eq!((FAILED, "Couldn't stop the VPN to switch servers. Try again.".into()), stuck);
    }

    /// The link is for the browser, which then signs in: noted, unless a saved key may get there first or the link is
    /// refused.
    #[test]
    fn a_sign_in_link_is_for_the_browser() {
        let mut s = base();
        s.home.tailscale = true;
        let w = nord(s);
        for (link, key, code, tries) in [
            ("https://login.tailscale.com/a/1", None, OK, Some(SignIn::Browser)),
            ("https://login.tailscale.com/a/1", Some("tskey-1"), OK, None),
            ("file:///etc/passwd", None, FAILED, None),
        ] {
            w.live.ts_try.send_replace(None);
            w.live.state.send_modify(|v| v.ts_login_url = Some(link.into()));
            w.ui.store().update(|s| Setup {
                home: Home { ts_auth_key: key.map(str::to_string), ..s.home.clone() },
                ..s.clone()
            });
            let r = ask(&w, Cmd::Tailscale(TailscaleCmd::Login));
            assert_eq!((code, tries), (r.code, *w.live.ts_try.borrow()), "{link} {key:?}");
        }
    }

    /// How this computer is signed in, and where, in words and for scripts.
    #[test]
    fn status_says_how_it_signed_in() {
        let mut s = base();
        s.home.tailscale = true;
        let w = nord(s);
        for (node, line, id) in [
            (None, "", json!(null)),
            (Some(SignIn::Asks), "", json!(null)),
            (Some(SignIn::Unknown), "\nSigned in: Tailscale", json!("unknown")),
            (Some(SignIn::Browser), "\nSigned in with your browser: Tailscale", json!("browser")),
            (
                Some(SignIn::Key),
                "\nSigned in with an auth key: Tailscale · the key was erased after sign-in",
                json!("key"),
            ),
        ] {
            w.ui.store().set_ts_node(node);
            let r = ask(&w, Cmd::Tailscale(TailscaleCmd::Status));
            assert_eq!(format!("Connects with unbraid\nTailscale's control server{line}"), r.text);
            let data = r.data;
            assert_eq!((&id, &json!(node.is_some())), (&data["signed_in"], &data["node_kept"]));
        }
    }
}
