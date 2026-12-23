//! Tailscale: reaching the tailnet, its exit nodes, sending files, the control server and signing out.

use super::*;
use crate::compiler::official_ts;
use crate::ts_login::{self, SignIn};
use crate::ui::stats::bytes_text;

/// The Tailscale row while Tailscale is off.
const IDLE: &str = "Reach your tailnet from every app";

/// The Tailscale row's line: off, waiting for the connection, or what the tailnet says of itself.
pub fn tailscale_sub(enabled: bool, connected: bool, state: Option<&str>) -> String {
    match state {
        _ if !enabled => IDLE.into(),
        _ if !connected => format!("Connects with {APP}"),
        Some("NeedsLogin") => "Sign-in needed".into(),
        Some("NeedsMachineAuth") => "Waiting for approval in the Tailscale admin console".into(),
        Some("InUseOtherUser") => "In use by another user on this device".into(),
        None | Some("" | "Starting" | "NoState") => "Starting".into(),
        Some("Running") => "Connected".into(),
        Some("Stopped") => "Stopped".into(),
        _ => IDLE.into(),
    }
}

/// The server a Tailscale sign-in goes to: Tailscale, or the own server's host.
pub fn ts_server_name(control_url: Option<&str>) -> String {
    control_url.map_or("Tailscale".into(), |u| ts_login::control(u).map_or(u.into(), |c| c.host))
}

/// How the node on this computer signed in, and where.
pub fn ts_signed_in(how: SignIn, control_url: Option<&str>) -> (&'static str, String) {
    let server = ts_server_name(control_url);
    match how {
        SignIn::Key => ("Signed in with an auth key", format!("{server} · the key was erased after sign-in")),
        SignIn::Browser => ("Signed in with your browser", server),
        _ => ("Signed in", server),
    }
}

pub(super) fn tailscale_page(i: &Inputs) -> (Vec<Group>, Vec<Dialog>) {
    let s = i.setup;
    let h = &s.home;
    let status = tailscale_sub(h.tailscale, i.vpn.phase == Phase::On, i.vpn.ts_state.as_deref());
    let reach_sub = if h.tailscale {
        status
    } else if s.ts_exit().is_some() {
        "Off · Tailscale still runs for your exit-node route".into()
    } else {
        "From apps routed through unbraid".into()
    };
    let login = i.vpn.ts_login_url.as_ref().filter(|_| s.tailscale()).map(|u| Row {
        cta: true,
        ..row("Sign in to Tailscale", "Opens your browser").act(Act::TsLogin, u).end(End::External)
    });
    let mut groups = vec![group(
        "",
        std::iter::once(
            row("Reach your tailnet", reach_sub).act(Act::Tailscale, "").icon(Glyph::Hub).switch(h.tailscale),
        )
        .chain(login)
        .collect(),
    )];
    if s.tailscale() && !i.vpn.ts_exit_nodes.is_empty() {
        let mut nodes = i.vpn.ts_exit_nodes.clone();
        nodes.sort_by_key(|n| !n.online);
        let rows = nodes
            .iter()
            .map(|n| {
                let used = s.routes.iter().filter(|r| r.ts_exit.as_deref() == Some(&n.ip)).count();
                row(
                    &n.name,
                    format!(
                        "{} · {}",
                        if n.online { "Online" } else { "Offline" },
                        if used == 0 { "not used".into() } else { format!("used by {}", routes_word(used)) }
                    ),
                )
            })
            .collect();
        groups.push(group("Exit nodes", rows));
    }
    if s.tailscale() && i.vpn.ts_files {
        groups.push(files_group(i));
    } else if s.tailscale() && i.vpn.ts_state.as_deref() == Some("Running") {
        groups.push(caption(
            "Your tailnet doesn't let devices send files. On Tailscale, turn on Send Files in the admin console.",
        ));
    }
    if s.tailscale() {
        groups.push(caption("Pick an exit node for a route in Routes. Reaching your home network through Tailscale is under Local & home access."));
        // A Headscale server can name any domain: its devices' names answer apps only once the user allows that suffix.
        let suffix = i.vpn.ts_suffix.as_ref().filter(|_| h.tailscale && !official_ts(h)).map(|d| {
            let on = h.ts_suffix_allowed.as_ref() == Some(d);
            let sub = if on {
                format!("On · your server answers every lookup under {d}")
            } else {
                format!("Off · allow to reach devices by name; your server then answers every lookup under {d}")
            };
            row(format!("Device names under {d}"), sub).act(Act::Suffix, d).switch(on)
        });
        let server = row("Control server", h.ts_control_url.clone().unwrap_or_else(|| "Tailscale (default)".into()))
            .act(Act::Dialog, "tsserver")
            .icon(Glyph::Dns)
            .end(End::Chevron);
        groups.extend(advanced(
            format!("Control server: {}", h.ts_control_url.as_deref().unwrap_or("Tailscale")),
            std::iter::once(server).chain(suffix).collect(),
        ));
    }
    // Whatever the sign-in's state, and also with Tailscale off while its node is still kept on the computer.
    if s.tailscale() || i.ts_node.is_some() {
        groups.push(group(
            "",
            vec![
                row("Sign out of Tailscale", "Its exit routes are removed; their apps follow the default route")
                    .act(Act::Dialog, "tsout")
                    .danger(),
            ],
        ));
    }
    let sign_out = || {
        prompt(
            "tsout",
            "Sign out of Tailscale?",
            crate::ui::tailscale_text(s).unwrap_or_else(|| "It isn't used by any route.".into()),
            row("Sign out", "").act(Act::SignOutTailscale, "").danger(),
        )
    };
    let dialogs = vec![
        crate::ui::tailscale_refused(s).map_or_else(sign_out, |r| choose_first("tsout", &r)),
        Dialog {
            inputs: vec![
                input("Server URL", "https://headscale.example.com", h.ts_control_url.clone().unwrap_or_default()),
                Input { secret: true, ..input("Auth key (optional)", "Signs in without a browser", "") },
            ],
            error: "Use a full https:// address".into(),
            ..prompt(
                "tsserver",
                "Control server",
                "For a self-hosted Headscale. Changing it signs this computer out of the current tailnet.",
                row("Save", "").act(Act::TsServer, ""),
            )
        },
    ];
    (groups, dialogs)
}

/// The tailnet's devices that take files, online first (a click picks the files), and the last send.
fn files_group(i: &Inputs) -> Group {
    let busy = i.sending.is_some_and(Sending::running);
    let mut devices = i.vpn.ts_targets.clone();
    devices.sort_by_key(|n| !n.online);
    let mut rows: Vec<Row> = devices
        .iter()
        .map(|n| match n.online {
            true if !busy => row(&n.name, "Online").act(Act::SendFiles, &n.id).end(End::Chevron),
            true => row(&n.name, "Online"),
            false => row(&n.name, "Offline"),
        })
        .collect();
    if rows.is_empty() {
        rows.push(row("No device takes files yet", "Your other devices show here once they're on the tailnet"));
    }
    if let Some(s) = i.sending {
        let files = if s.files == 1 { "1 file".to_string() } else { format!("{} files", s.files) };
        let (sent, total) = (bytes_text(s.sent as i64), bytes_text(s.total as i64));
        rows.push(match &s.error {
            Some(e) => row(format!("Couldn't send to {}", s.to), e).danger(),
            None if s.done => row(format!("Sent {files} to {}", s.to), total),
            None => row(format!("Sending {files} to {}", s.to), format!("{sent} of {total}")),
        });
        if busy {
            rows.push(row("Cancel sending", "").act(Act::CancelSend, "").danger());
        }
    }
    Group {
        caption: "Files your devices send to this computer are saved in Downloads.".into(),
        ..group("Send files", rows)
    }
}

/// Reaching the tailnet, on or off.
pub fn set_tailscale(s: &Setup, on: bool) -> Setup {
    let mut s = s.clone();
    s.home.tailscale = on;
    s
}

/// Lets the tailnet's DNS answer every lookup under `suffix`, or stops.
pub fn allow_suffix(s: &Setup, suffix: &str, on: bool) -> Setup {
    let mut s = s.clone();
    s.home.ts_suffix_allowed = on.then(|| suffix.into());
    s
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ui::settings::tests::{World, titles};

    /// Tailscale's states read as what they are; no status yet while connected is starting, not idle.
    #[test]
    fn tailscale_status_text() {
        assert_eq!("Starting", tailscale_sub(true, true, None));
        assert_eq!("Starting", tailscale_sub(true, true, Some("")));
        assert_eq!("In use by another user on this device", tailscale_sub(true, true, Some("InUseOtherUser")));
        assert_eq!("Sign-in needed", tailscale_sub(true, true, Some("NeedsLogin")));
        assert_eq!("Connected", tailscale_sub(true, true, Some("Running")));
        assert_eq!("Connects with unbraid", tailscale_sub(true, false, None));
    }

    /// Signing out takes the routes through an exit device with it: while one is a default, its dialog says to choose
    /// another first.
    #[test]
    fn a_default_through_tailscale_refuses_signing_out() {
        let mut w = World::new().at(&["tailscale"]);
        w.setup.home.tailscale = true;
        let ask = |w: &World| {
            let d = w.view().dialogs.into_iter().find(|d| d.key == "tsout").unwrap();
            (d.confirm.act, d.text)
        };
        assert_eq!((Act::SignOutTailscale, "It isn't used by any route.".into()), ask(&w));
        w.setup.routes.push(Route { ts_exit: Some("100.64.0.9".into()), ..Route::new("ts", Default::default()) });
        w.setup.apps.insert("steam".into(), "ts".into());
        let who = "The route through it is removed. 1 app chose it and follows the default route from now on.";
        assert_eq!((Act::SignOutTailscale, who.into()), ask(&w));
        w.setup.default_route = "ts".into();
        assert_eq!(Act::ChooseDefault, ask(&w).0);
    }

    /// Sending files: the devices that take them, online first and only those clickable; while a send runs no other
    /// starts and it can be cancelled; how it ended stays. A tailnet that doesn't allow it says where to turn it on.
    #[test]
    fn send_files() {
        use crate::vpn::TsNode;
        let mut w = World::new().at(&["tailscale"]);
        w.setup.home.tailscale = true;
        w.vpn.phase = Phase::On;
        w.vpn.ts_state = Some("Running".into());
        let page = |w: &World| w.view().groups;
        assert!(page(&w).iter().all(|g| g.label != "Send files"));
        assert!(page(&w).iter().any(|g| g.caption.contains("turn on Send Files in the admin console")));
        w.vpn.ts_files = true;
        let node = |name: &str, online: bool, id: &str| TsNode {
            name: name.into(),
            online,
            id: id.into(),
            ..TsNode::default()
        };
        w.vpn.ts_targets = vec![node("nas", false, "n1"), node("phone", true, "n2")];
        let groups = page(&w);
        let files = groups.iter().find(|g| g.label == "Send files").unwrap();
        assert_eq!(vec!["phone", "nas"], titles(files));
        assert_eq!(
            (Act::SendFiles, "n2", "Online"),
            (files.rows[0].act, files.rows[0].arg.as_str(), files.rows[0].sub.as_str())
        );
        assert_eq!((Act::None, "Offline"), (files.rows[1].act, files.rows[1].sub.as_str()));
        assert_eq!("Files your devices send to this computer are saved in Downloads.", files.caption);

        w.sending =
            Some(Sending { to: "phone".into(), files: 2, sent: 42_400_000, total: 118_000_000, ..Sending::default() });
        let groups = page(&w);
        let files = groups.iter().find(|g| g.label == "Send files").unwrap();
        assert_eq!(vec!["phone", "nas", "Sending 2 files to phone", "Cancel sending"], titles(files));
        assert_eq!(Act::None, files.rows[0].act);
        assert_eq!("42 MB of 118 MB", files.rows[2].sub);
        assert_eq!(Act::CancelSend, files.rows[3].act);

        w.sending = Some(Sending { to: "phone".into(), files: 1, total: 2048, done: true, ..Sending::default() });
        let groups = page(&w);
        let files = groups.iter().find(|g| g.label == "Send files").unwrap();
        assert_eq!(vec!["phone", "nas", "Sent 1 file to phone"], titles(files));
        assert_eq!(Act::SendFiles, files.rows[0].act);
        w.sending =
            Some(Sending { to: "phone".into(), files: 1, error: Some("Cancelled".into()), ..Sending::default() });
        let groups = page(&w);
        let last = groups.iter().find(|g| g.label == "Send files").unwrap().rows.last().unwrap().clone();
        assert_eq!(
            ("Couldn't send to phone", "Cancelled", true),
            (last.title.as_str(), last.sub.as_str(), last.danger)
        );

        w.vpn.ts_targets.clear();
        let groups = page(&w);
        assert_eq!("No device takes files yet", groups.iter().find(|g| g.label == "Send files").unwrap().rows[0].title);
    }
}
