//! `unbraid tailscale`: the tailnet, its devices and exit nodes, home subnets, and sending and receiving files.

use super::place::same;
use super::serve::{WAIT, on_off, table, until};
use super::*;
use crate::inbound::Incoming;
use crate::ts_devices::{self, TsDevice, TsDirectory};
use crate::ts_login::{self, SignIn};
use crate::ui::{Ui, server_change_text, settings as logic, sign_out_text, tailscale_refused, tailscale_text};
use crate::vpn::{Phase, TsNode, VpnState};
use crate::{taildrop, ts_ping};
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
    Login {
        /// Let your default browser connect directly until you are signed in, for ten minutes at most: for when it goes
        /// through a Tailscale exit node, which doesn't work before
        #[arg(long)]
        direct: bool,
        /// Put a browser let out with --direct back on its route now
        #[arg(long, conflicts_with = "direct")]
        end_direct: bool,
    },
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
    /// The tailnet's devices: their names in its admin console, addresses, and when they were last seen
    Devices,
    /// Ping a device through Tailscale: five replies, or ten seconds
    Ping {
        /// The device: its name, address or Tailscale ID (unbraid tailscale devices)
        device: String,
    },
    /// Let your tailnet's devices send files to this computer, or stop; off also ends the ones arriving
    Receive { switch: Switch },
    /// Let your tailnet's devices reach programs on this computer, or stop; off closes their connections at once. Kept on
    /// this computer only; signing out turns it off
    Incoming { switch: Switch },
    /// Send files to a device on the tailnet
    Send {
        /// The device: its name, address or Tailscale ID (unbraid tailscale devices)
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

/// What the first of `ways` that finds any finds for `key`. Several are refused: files must not go to the wrong one. An
/// empty key finds nothing, rather than what has no address or host name.
fn the_one<'a, T>(
    key: &str,
    all: impl Iterator<Item = &'a T> + Clone,
    ways: &[&dyn Fn(&T) -> bool],
) -> Result<Option<&'a T>, Reply> {
    if key.is_empty() {
        return Ok(None);
    }
    let mut found = ways.iter().map(|is| all.clone().filter(|x| is(x)).collect::<Vec<_>>());
    match found.find(|x| !x.is_empty()).unwrap_or_default()[..] {
        [] => Ok(None),
        [x] => Ok(Some(x)),
        _ => Err(Reply::fail(FAILED, format!("More than one device is called {key}: give its address or ID"))),
    }
}

/// The node `key` names: by its address, ID or MagicDNS name, by its name, or by the host name it gives itself, which
/// was its name here before.
pub(super) fn find_node<'a>(nodes: &'a [TsNode], key: &str) -> Result<Option<&'a TsNode>, Reply> {
    let exact = |n: &TsNode| n.ip == key || n.id == key || is_dns(&n.dns, key);
    the_one(key, nodes.iter(), &[&exact, &|n| same(&n.name, key), &|n| same(&n.host, key)])
}

/// The device `key` names, this computer too, found as [`find_node`] does.
pub(super) fn find_device<'a>(d: &'a TsDirectory, key: &str) -> Result<Option<&'a TsDevice>, Reply> {
    let exact = |x: &TsDevice| [&x.ipv4, &x.ipv6, &x.id].contains(&&key.into()) || is_dns(&x.dns, key);
    the_one(key, d.me.iter().chain(d.others()), &[&exact, &|x| same(&x.name, key), &|x| same(&x.host, key)])
}

fn is_dns(dns: &str, key: &str) -> bool {
    !dns.is_empty() && same(dns, key.trim_end_matches('.'))
}

/// This computer, then the others as the Devices page lists them; `none` when there is no list.
pub(super) fn devices_reply(d: Option<&TsDirectory>, none: &str) -> Reply {
    let Some(d) = d else { return Reply::ok(none).with(json!([])) };
    let now = chrono::Utc::now().timestamp();
    let (mut rows, mut data) = (vec![], vec![]);
    let mine = d.me.iter().map(|m| (m, None));
    for (x, owner) in mine.chain(d.owners.iter().flat_map(|o| o.devices.iter().map(|d| (d, Some(&o.label))))) {
        let state = match () {
            _ if x.expired => "needs to sign in again",
            _ if x.online => "online",
            _ => "offline",
        };
        let mut said = vec![x.status.map_or(state.into(), str::to_lowercase)];
        said.extend(ts_devices::seen(x.last_seen, now).filter(|_| !x.online && !x.expired));
        said.extend(x.me.then(|| "this computer".into()));
        said.extend(x.exit_option.then(|| "exit node".into()));
        said.extend((x.takes_files && !x.me).then(|| "takes files".into()));
        said.extend(x.shared_from.as_ref().map(|o| format!("shared from {o}")));
        rows.push(vec![x.name.clone(), x.ip().into(), x.id.clone(), said.join(", ")]);
        data.push(json!({
            "name": x.name, "ip": x.ip(), "id": x.id, "online": x.online, "ipv6": x.ipv6, "dns": x.dns, "os": x.os,
            "last_seen": x.last_seen, "expired": x.expired, "exit_node": x.exit_option, "files": x.takes_files && !x.me,
            "owner": owner, "this_computer": x.me,
        }));
    }
    Reply::ok(table(&["NAME", "ADDRESS", "ID", ""], &rows)).with(json!(data))
}

/// Pings `x` and waits for the end, ten seconds at most.
fn ping(ui: &Ui, x: &TsDevice) -> Reply {
    if x.ip().is_empty() {
        return Reply::fail(FAILED, format!("{} has no address yet", x.name));
    }
    let p = ui.rt().block_on(ts_ping::ping(crate::engine::get(), x.id.clone(), x.ip(), |_| ()));
    ping_reply(x, &p)
}

pub(super) fn ping_reply(x: &TsDevice, p: &ts_ping::Ping) -> Reply {
    let lines: Vec<String> = p.replies.iter().map(ts_ping::line).chain(p.summary().map(String::from)).collect();
    let replies: Vec<Value> = p
        .replies
        .iter()
        .map(|r| match r {
            Ok(r) => json!({ "ms": r.ms, "path": r.path }),
            Err(e) => json!({ "error": e }),
        })
        .collect();
    let data = json!({ "name": x.name, "ip": x.ip(), "id": x.id, "replies": replies, "timed_out": p.timed_out });
    let text = lines.join("\n");
    if p.answered() { Reply::ok(text).with(data) } else { Reply::fail(FAILED, text).with(data) }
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

/// Waits for the `work` of `what`, which may stop the VPN: what it leaves to do by hand, if anything, or why it changed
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
            let direct = ui.live().let_out.borrow().is_some();
            let incoming = ui.store().incoming.borrow().is_some();
            let address = match &v.incoming {
                Incoming::Open(ip) if incoming => Some(ip),
                _ => None,
            };
            let text = format!(
                "{}\n{}{}{}{}{}{}{}",
                logic::tailscale_sub(h, &v),
                h.ts_control_url
                    .as_deref()
                    .map_or_else(|| "Tailscale's control server".into(), |u| format!("Control server: {u}")),
                signed_in.map_or(String::new(), |how| {
                    let (how, server) = logic::ts_signed_in(how, h.ts_control_url.as_deref());
                    format!("\n{how}: {server}")
                }),
                v.ts_login_url.as_deref().map_or(String::new(), |u| format!("\nSign in: {u}")),
                if direct {
                    "\nYour browser connects directly until you are signed in, for ten minutes at most (--end-direct ends it)"
                } else {
                    ""
                },
                if h.subnets.is_empty() && h.domains.is_empty() {
                    String::new()
                } else {
                    format!("\nThrough Tailscale: {}", [h.subnets.clone(), h.domains.clone()].concat().join(", "))
                },
                if h.ts_receive_off { "\nReceiving files is off" } else { "" },
                if incoming {
                    let at = address.map_or(String::new(), |ip| format!(" ({ip})"));
                    format!("\nIncoming connections: {}{at}", logic::incoming_sub(&s, true, &v))
                } else {
                    String::new()
                },
            );
            Reply::ok(text).with(json!({
                "on": h.tailscale, "state": v.ts_state, "login_url": v.ts_login_url, "control_url": h.ts_control_url,
                "auth_key_set": h.ts_auth_key.is_some(), "subnets": h.subnets, "domains": h.domains, "dns_suffix": v.ts_suffix,
                "browser_direct": direct,
                "dns_suffix_allowed": h.ts_suffix_allowed, "exit_node": s.ts_exit(), "files": v.ts_files, "node_kept": node.is_some(),
                "receive": !h.ts_receive_off,
                "incoming": incoming, "incoming_address": address,
                "signed_in": signed_in.map(|how| match how { SignIn::Key => "key", SignIn::Browser => "browser", _ => "unknown" }),
            }))
        }
        TailscaleCmd::On | TailscaleCmd::Off => {
            ui.store().edit(|x| logic::set_tailscale(x, matches!(c, TailscaleCmd::On)));
            Reply::ok("")
        }
        TailscaleCmd::Login { end_direct: true, .. } => {
            ui.live().let_out.send_replace(None);
            Reply::ok("")
        }
        TailscaleCmd::Login { direct, .. } => match v.ts_login_url.clone() {
            None => Reply::fail(
                FAILED,
                if s.home.tailscale {
                    "No sign-in asked for: Tailscale gives one while unbraid is connected and this computer isn't signed in"
                } else {
                    "Tailscale is off: unbraid tailscale on, then connect"
                },
            ),
            Some(mut u) => {
                use crate::{let_out::Link, ts_login::Verdict};
                let out = ui.live().let_out.borrow().clone();
                let cut_off = crate::let_out::cut_off(&s, &v, out.as_ref());
                if let Some(browser) = cut_off.clone().filter(|_| *direct) {
                    match ui.rt().block_on(crate::vpn::let_out(browser)) {
                        Link::Came(new) => u = new,
                        Link::Late => {
                            return Reply::fail(
                                FAILED,
                                "Tailscale gave no sign-in link. Your browser stays on its route",
                            );
                        }
                        Link::Ended => {
                            return Reply::fail(
                                FAILED,
                                "Your browser is back on its route before a sign-in link came: it was taken back, \
                                 Tailscale no longer waits for a sign-in, or unbraid disconnected",
                            );
                        }
                    }
                }
                // Said beside the link, which any other browser or device can open too.
                let hint = match (&cut_off, *direct) {
                    (Some(_), false) => Some(
                        "Your browser goes through your Tailscale exit node, which doesn't work until you are signed in. \
                         --direct lets it connect directly for that, for ten minutes at most",
                    ),
                    (None, true) if out.is_none() => Some(
                        "Your default browser wasn't let out: it doesn't go through your Tailscale exit node, or unbraid \
                         can't tell which one it is",
                    ),
                    _ => None,
                };
                let with_hint =
                    |text: String| [Some(text.as_str()), hint].into_iter().flatten().collect::<Vec<_>>().join("\n");
                // The window's own check: a link to another host is asked about, a bad one refused.
                let c = crate::ts_login::check(&u, s.home.ts_control_url.as_deref(), crate::ts_login::tailscale_host);
                // The browser signs in with it, unless a saved key gets there first.
                if c.url.is_some() && s.home.ts_auth_key.is_none() {
                    ui.live().ts_try.send_replace(Some(SignIn::Browser));
                }
                match (c.verdict, c.url) {
                    (Verdict::Open, Some(url)) => {
                        Reply::ok(with_hint(url.clone())).with(json!({ "url": url, "hint": hint }))
                    }
                    (Verdict::Ask, Some(url)) => {
                        let host = c.destination.unwrap_or_default();
                        let warning = format!(
                            "This sign-in link goes to {host}, not your control server: open it only if you trust {host}"
                        );
                        Reply::ok(with_hint(format!("{url}\n{warning}")))
                            .with(json!({ "url": url, "warning": warning, "hint": hint }))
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
                // Who it affected, whether the VPN is still on, then what is left to do by hand, if anything.
                let said = [tailscale_text(&s), sign_out_text(&s, &v), Some(r.text).filter(|t| !t.is_empty())];
                Reply::ok(said.into_iter().flatten().collect::<Vec<_>>().join("\n"))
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
        TailscaleCmd::Devices => {
            let d = v.ts_devices.as_deref().filter(|_| s.tailscale());
            devices_reply(d, "No devices: Tailscale lists them while unbraid is connected")
        }
        TailscaleCmd::Ping { device } => {
            let Some(d) = v.ts_devices.as_deref().filter(|_| s.tailscale()) else {
                return Reply::fail(FAILED, "Tailscale isn't running: connect with it on");
            };
            match find_device(d, device) {
                Err(several) => several,
                Ok(None) => Reply::fail(NOT_FOUND, format!("No device {device} (unbraid tailscale devices)")),
                Ok(Some(x)) if x.me => Reply::fail(USAGE, format!("{} is this computer", x.name)),
                Ok(Some(x)) => ping(ui, x),
            }
        }
        TailscaleCmd::Receive { switch } => {
            ui.store().edit(|x| logic::set_receiving(x, switch.on()));
            Reply::ok("")
        }
        TailscaleCmd::Incoming { switch } => {
            let on = switch.on();
            if on && !s.home.tailscale {
                return Reply::fail(FAILED, "Tailscale is off: unbraid tailscale on, then sign in");
            }
            if on && ts_login::signed_in(*ui.store().ts_node.borrow()).is_none() {
                return Reply::fail(FAILED, "This computer isn't signed in to a tailnet (unbraid tailscale login)");
            }
            if !ui.store().set_incoming(on) {
                return Reply::fail(FAILED, logic::INCOMING_UNSAVED);
            }
            Reply::ok(if on { logic::INCOMING_ON } else { "" })
        }
        TailscaleCmd::Send { device, files, wait } => {
            // A reload starts Tailscale again, and it lists nobody until it runs.
            let starting = |v: &VpnState| {
                v.phase == Phase::On && matches!(v.ts_state.as_deref(), None | Some("" | "NoState" | "Starting"))
            };
            if s.tailscale() && starting(&v) {
                until(Duration::from_secs(20), || !starting(&ui.vpn().borrow()));
            }
            let targets = ui.vpn().borrow().ts_targets.clone();
            let n = match find_node(&targets, device) {
                Err(several) => return several,
                Ok(None) => {
                    let none = format!("No device {device} takes files (unbraid tailscale devices)");
                    return Reply::fail(NOT_FOUND, none);
                }
                Ok(Some(n)) => n.clone(),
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
    use crate::ts_devices::TsOwner;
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

        w.ui.store().update(|s| Setup { home: Home { tailscale: true, ..s.home.clone() }, ..s.clone() });
        w.live.state.send_modify(|v| v.phase = Phase::On);
        let text = "Your other routes stay on; connections start again once.";
        assert_eq!((OK, text.to_string()), sign_out(false));
    }

    /// Whatever ends this computer's sign-in stops letting devices in first, even when the VPN then won't stop for it.
    #[test]
    fn a_sign_out_that_fails_still_lets_nobody_in() {
        let _turn = signing_out();
        let mut s = base();
        s.home.tailscale = true;
        let w = nord(s);
        w.ui.store().set_ts_node(Some(SignIn::Browser));
        let hs = server(Some("https://hs.example.com"), None, true);
        for cmd in [Cmd::Tailscale(TailscaleCmd::SignOut), hs, Cmd::SignOutAll { yes: true }] {
            assert!(w.ui.store().set_incoming(true));
            ctl::REFUSES.store(true, Ordering::SeqCst);
            let r = ask(&w, cmd);
            ctl::REFUSES.store(false, Ordering::SeqCst);
            let kept = w.ui.store().ts_node.borrow().is_some();
            assert_eq!((FAILED, true, None), (r.code, kept, w.ui.store().incoming.borrow().clone()), "{}", r.text);
        }
    }

    /// A tailnet with this computer, and a renamed device beside one that has its old name.
    fn tailnet() -> TsDirectory {
        let device = |id: &str, name: &str, n: u8| TsDevice {
            id: id.into(),
            name: name.into(),
            dns: format!("{name}.tail1234.ts.net"),
            ipv4: format!("100.64.0.{n}"),
            ipv6: format!("fd7a::{n}"),
            os: "linux".into(),
            ..TsDevice::default()
        };
        let phone = TsDevice { online: true, takes_files: true, ..device("n2", "phone", 2) };
        let nas = TsDevice {
            host: "diskstation".into(),
            exit_option: true,
            last_seen: 1,
            shared_from: Some("co@x".into()),
            ..device("n3", "nas", 3)
        };
        TsDirectory {
            me: Some(TsDevice { me: true, online: true, takes_files: true, ..device("n1", "laptop", 1) }),
            owners: vec![
                TsOwner { label: "me@x".into(), devices: vec![phone] },
                TsOwner { label: "co@x".into(), devices: vec![nas] },
            ],
        }
    }

    /// Every device is listed, this computer first, for people and for scripts, while Tailscale is on.
    #[test]
    fn devices_are_listed() {
        let mut s = base();
        s.home.tailscale = true;
        let w = nord(s);
        let ask = || ask(&w, Cmd::Tailscale(TailscaleCmd::Devices));
        assert_eq!((OK, json!([])), (ask().code, ask().data));
        assert!(ask().text.starts_with("No devices"));
        w.live.state.send_modify(|v| v.ts_devices = Some(Arc::new(tailnet())));
        let r = ask();
        let lines: Vec<&str> = r.text.lines().collect();
        assert_eq!(4, lines.len());
        assert!(lines[1].starts_with("laptop") && lines[1].ends_with("online, this computer"), "{}", lines[1]);
        assert!(lines[2].contains("100.64.0.2") && lines[2].ends_with("online, takes files"), "{}", lines[2]);
        assert!(lines[3].contains(" days ago, exit node, shared from co@x"), "{}", lines[3]);
        let phone = json!({
            "name": "phone", "ip": "100.64.0.2", "id": "n2", "online": true, "ipv6": "fd7a::2",
            "dns": "phone.tail1234.ts.net", "os": "linux", "last_seen": 0, "expired": false, "exit_node": false,
            "files": true, "owner": "me@x", "this_computer": false,
        });
        assert_eq!(phone, r.data[1]);
        assert_eq!((json!(null), json!(true), json!(false)), {
            let me = &r.data[0];
            (me["owner"].clone(), me["this_computer"].clone(), me["files"].clone())
        });
        w.ui.store().edit(|s| logic::set_tailscale(s, false));
        assert_eq!(json!([]), ask().data);
    }

    /// A node is found by address, ID, MagicDNS name, its name in the admin console, or the host name it had here before;
    /// a name two of them share is refused as such.
    #[test]
    fn nodes_are_found_by_one_name() {
        let node = |id: &str, name: &str, host: &str| TsNode {
            name: name.into(),
            ip: format!("100.64.0.{id}"),
            online: true,
            id: format!("n{id}"),
            dns: format!("{name}.{}.ts.net", if id == "5" { "other" } else { "mine" }),
            host: host.into(),
        };
        let nodes = [
            node("1", "unbraid", "unbraid"),
            node("2", "unbraid-1", "unbraid"),
            node("3", "office", "NAS-Box"),
            node("4", "laptop", "a"),
            node("5", "laptop", "b"),
        ];
        let several = |r: Reply| (r.code, r.text);
        let found = |key: &str| find_node(&nodes, key).map(|n| n.map(|n| n.id.as_str())).map_err(several);
        for (key, want) in [
            ("100.64.0.2", Some("n2")),
            ("n3", Some("n3")),
            ("Office", Some("n3")),
            ("nas-box", Some("n3")),
            ("unbraid", Some("n1")), // its name, though the other one's host name too
            ("laptop.other.ts.net.", Some("n5")),
            ("", None),
            ("gone", None),
        ] {
            assert_eq!(Ok(want), found(key), "{key:?}");
        }
        let refused = (FAILED, "More than one device is called laptop: give its address or ID".to_string());
        assert_eq!(Err(refused), found("laptop"));
        let d = tailnet();
        for (key, want) in [
            ("fd7a::3", Some("n3")),
            ("NAS", Some("n3")),
            ("DiskStation", Some("n3")),
            ("laptop", Some("n1")),
            ("", None),
        ] {
            assert_eq!(want, find_device(&d, key).unwrap().map(|x| x.id.as_str()), "{key:?}");
        }
        assert!(find_node(&[TsNode::default()], "").unwrap().is_none());
        let nameless = TsDirectory { me: Some(TsDevice::default()), owners: vec![] };
        assert!(
            find_device(&nameless, "100.64.0.1").unwrap().is_none() && find_device(&nameless, "").unwrap().is_none()
        );
    }

    /// Where a name several devices share is given, the answer says so, and nothing is sent or routed.
    #[test]
    fn a_shared_name_is_not_a_missing_one() {
        let mut s = base();
        s.home.tailscale = true;
        let w = nord(s);
        let node =
            |id: &str| TsNode { id: id.into(), name: "nas".into(), ip: format!("100.64.0.{id}"), ..TsNode::default() };
        w.live.state.send_modify(|v| {
            let mut d = tailnet();
            d.owners[0].devices[0].name = "nas".into();
            v.ts_devices = Some(Arc::new(d));
            v.ts_targets = vec![node("2"), node("3")];
            v.ts_exit_nodes = v.ts_targets.clone();
        });
        let (ping, send) = (
            |device: String| TailscaleCmd::Ping { device },
            |device: String| TailscaleCmd::Send { device, files: vec!["/none".into()], wait: false },
        );
        let route = |name: String| RouteCmd::Add {
            place: Place { tailscale_exit: Some(name), ..Place::default() },
            default: false,
        };
        let several = (FAILED, "More than one device is called nas: give its address or ID".to_string());
        for (cmd, none) in [
            (Cmd::Tailscale(ping("nas".into())), Cmd::Tailscale(ping("gone".into()))),
            (Cmd::Tailscale(send("nas".into())), Cmd::Tailscale(send("gone".into()))),
            (Cmd::Route(route("nas".into())), Cmd::Route(route("gone".into()))),
        ] {
            let r = ask(&w, cmd);
            assert_eq!(several, (r.code, r.text));
            let r = ask(&w, none);
            assert_eq!((NOT_FOUND, true), (r.code, r.text.contains(" gone ")), "{}", r.text);
        }
    }

    /// A ping says each reply and how it travelled; without any it fails, so a script can tell.
    #[test]
    fn pings_answer_scripts_too() {
        use crate::ts_ping::{Ping, Reply as Pong};
        let mut s = base();
        s.home.tailscale = true;
        let w = nord(s);
        let ping = |device: &str| {
            let r = ask(&w, Cmd::Tailscale(TailscaleCmd::Ping { device: device.into() }));
            (r.code, r.text)
        };
        assert_eq!((FAILED, "Tailscale isn't running: connect with it on".into()), ping("nas"));
        w.live.state.send_modify(|v| v.ts_devices = Some(Arc::new(tailnet())));
        assert_eq!(NOT_FOUND, ping("gone").0);
        assert_eq!((USAGE, "laptop is this computer".into()), ping("laptop"));

        let nas = find_device(&tailnet(), "nas").unwrap().unwrap().clone();
        let replies = vec![Ok(Pong { ms: 23.4, path: Some("direct".into()) }), Err("i/o timeout".into())];
        let r = ping_reply(&nas, &Ping { replies, done: true, ..Ping::default() });
        assert_eq!((OK, "23 ms · direct\nNo reply: i/o timeout"), (r.code, r.text.as_str()));
        let data = json!({
            "name": "nas", "ip": "100.64.0.3", "id": "n3", "timed_out": false,
            "replies": [{ "ms": 23.4, "path": "direct" }, { "error": "i/o timeout" }],
        });
        assert_eq!(data, r.data);
        let r = ping_reply(&nas, &Ping { done: true, timed_out: true, ..Ping::default() });
        assert_eq!((FAILED, true), (r.code, r.text.starts_with("No answer in 10 s")));
    }

    /// Receiving files goes off and on, and the status says which.
    #[test]
    fn receiving_is_switched() {
        let w = nord(base());
        let on = || {
            let r = ask(&w, Cmd::Tailscale(TailscaleCmd::Status));
            assert_eq!(r.data["receive"] == false, r.text.ends_with("\nReceiving files is off"));
            r.data["receive"].clone()
        };
        assert_eq!(json!(true), on());
        for switch in [Switch::Off, Switch::On] {
            let r = ask(&w, Cmd::Tailscale(TailscaleCmd::Receive { switch }));
            assert_eq!((OK, json!(switch == Switch::On), json!(!w.setup().home.ts_receive_off)), (r.code, on(), on()));
        }
    }

    /// Letting devices in needs a sign-in with Reach your tailnet on, and says what it opens; the status has the address
    /// only while the engine says it is open.
    #[test]
    fn incoming_connections_are_switched() {
        let w = nord(base());
        let turn = |switch| {
            let r = ask(&w, Cmd::Tailscale(TailscaleCmd::Incoming { switch }));
            (r.code, r.text)
        };
        let status = || ask(&w, Cmd::Tailscale(TailscaleCmd::Status));
        let (code, text) = turn(Switch::On);
        assert!(code == FAILED && text.starts_with("Tailscale is off"), "{text}");
        w.ui.store().update(|s| Setup { home: Home { tailscale: true, ..s.home.clone() }, ..s.clone() });
        let (code, text) = turn(Switch::On);
        assert!(code == FAILED && text.contains("isn't signed in"), "{text}");
        assert_eq!((OK, String::new()), turn(Switch::Off));
        w.ui.store().set_ts_node(Some(SignIn::Browser));
        assert_eq!((OK, logic::INCOMING_ON.to_string()), turn(Switch::On));

        let r = status();
        assert!(r.text.ends_with("\nIncoming connections: On · closed while unbraid is off"), "{}", r.text);
        assert_eq!((json!(true), json!(null)), (r.data["incoming"].clone(), r.data["incoming_address"].clone()));
        w.live.state.send_modify(|v| {
            (v.phase, v.incoming) = (crate::vpn::Phase::On, Incoming::Open("100.64.0.5".into()));
        });
        let r = status();
        assert!(r.text.ends_with("On · open to the devices your tailnet allows (100.64.0.5)"), "{}", r.text);
        assert_eq!(json!("100.64.0.5"), r.data["incoming_address"]);
        assert_eq!((OK, String::new()), turn(Switch::Off));
        let r = status();
        assert!(!r.text.contains("Incoming"), "{}", r.text);
        assert_eq!((json!(false), json!(null)), (r.data["incoming"].clone(), r.data["incoming_address"].clone()));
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
            let r = ask(&w, Cmd::Tailscale(TailscaleCmd::Login { direct: false, end_direct: false }));
            assert_eq!((code, tries), (r.code, *w.live.ts_try.borrow()), "{link} {key:?}");
        }
    }

    /// Asked to let a browser out that needs no way out, or that isn't known, the command says nobody was; not when one is
    /// out already, which the status names and --end-direct puts back.
    #[test]
    fn a_browser_not_let_out_is_said() {
        let mut s = base();
        s.home.tailscale = true;
        let w = nord(s);
        let link = "https://login.tailscale.com/a/1";
        w.live.state.send_modify(|v| v.ts_login_url = Some(link.into()));
        let login = |direct, end_direct| ask(&w, Cmd::Tailscale(TailscaleCmd::Login { direct, end_direct }));
        let status = || ask(&w, Cmd::Tailscale(TailscaleCmd::Status));
        let r = login(true, false);
        assert!(
            r.code == OK && r.text.starts_with(&format!("{link}\nYour default browser wasn't let out")),
            "{}",
            r.text
        );
        assert!(r.data["hint"].as_str().unwrap().contains("wasn't let out"));
        assert_eq!(link, login(false, false).text);

        w.live.let_out.send_replace(Some(crate::let_out::LetOut::new("firefox".into())));
        assert_eq!((link, json!(null)), (login(true, false).text.as_str(), login(true, false).data["hint"].clone()));
        assert!(status().text.contains("connects directly") && status().data["browser_direct"] == true);
        assert_eq!(OK, login(false, true).code);
        assert_eq!(None, *w.live.let_out.borrow());
        assert!(!status().text.contains("connects directly") && status().data["browser_direct"] == false);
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
