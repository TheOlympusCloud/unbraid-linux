//! Tailscale: reaching the tailnet, signing in and out, its server, its exit nodes, and sending and receiving files.

use super::devices::devices_row;
use super::*;
use crate::compiler::official_ts;
use crate::inbound::Incoming;
use crate::ts_login::{self, SignIn};
use crate::ui::stats::bytes_text;
use crate::vpn::setup_hash;
use std::time::Instant;

/// The Tailscale row while Tailscale is off.
const IDLE: &str = "Reach your tailnet from every app";
/// How long a key may take to sign in before the page says it hasn't.
pub const KEY_SLOW: Duration = Duration::from_secs(20);

/// The Tailscale row's line: off, waiting for the connection, or what the tailnet says of itself.
pub fn tailscale_sub(h: &Home, vpn: &VpnState) -> String {
    match vpn.ts_state.as_deref() {
        _ if !h.tailscale => IDLE.into(),
        _ if vpn.phase != Phase::On && h.ts_auth_key.is_some() => format!("Key saved · turn on {APP} to sign in"),
        _ if vpn.phase != Phase::On => format!("Connects with {APP}"),
        Some("NeedsLogin") => "Sign-in needed".into(),
        Some("NeedsMachineAuth") => "Waiting for your administrator to approve this computer".into(),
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

/// The browser sign-in row's line: what a click does now.
fn ts_browser_sub(control_url: Option<&str>, off: bool, waiting: bool) -> String {
    match control_url {
        _ if waiting => "Getting the sign-in page…".into(),
        _ if off => format!("Turns on {APP}, then opens the sign-in page"),
        None => "Opens the sign-in page of Tailscale".into(),
        url => format!("Follow the steps on {}. Whoever runs it may need to finish it.", ts_server_name(url)),
    }
}

/// While a route uses a Tailscale exit node and this computer isn't signed in: only the server's own sign-in pages skip
/// the exit, so another company's can't load through it. No browser leaves its route without the user's yes.
const EXIT_NOTE: &str = "A sign-in page of another company, like Google or GitHub, can't load through a Tailscale exit \
                         node before this computer is signed in. If your browser uses one, unbraid asks to let it \
                         connect directly for the sign-in.";

/// A key sign-in that still asks to sign in: never while starting or waiting for approval, never a browser one.
pub fn ts_key_waits(trying: Option<SignIn>, vpn: &VpnState) -> bool {
    trying == Some(SignIn::Key) && vpn.phase == Phase::On && vpn.ts_state.as_deref() == Some("NeedsLogin")
}

/// A browser sign-in asked for before the engine has its link: it opens as soon as the link comes.
pub struct AwaitedLink {
    pub since: Instant,
    /// A link from before a saved key was forgotten: never opened, the engine brings another.
    pub old: Option<String>,
}

impl AwaitedLink {
    /// A start that never brings a link ends here.
    pub const LIMIT: Duration = Duration::from_secs(45);

    /// The link to open now, if any, and whether the wait is over.
    pub fn look(&self, vpn: &VpnState, now: Instant) -> (Option<String>, bool) {
        let link = vpn.ts_login_url.clone().filter(|u| Some(u) != self.old.as_ref());
        let done = matches!(vpn.ts_state.as_deref(), Some("Running" | "NeedsMachineAuth"));
        let over = link.is_some() || done || now.duration_since(self.since) >= Self::LIMIT;
        (link, over)
    }
}

/// Said wherever the way in is turned on: what that opens, and what still decides.
pub const INCOMING_ON: &str = "Almost every program here that accepts connections can be reached, system services such as \
                               SSH too. Your tailnet's access rules decide which devices can connect: if nobody has \
                               changed them, usually all of them. This computer's own firewall still applies.";

pub const INCOMING_UNSAVED: &str = "Couldn't save this choice, so it is off for now. If it was on before, it may be on \
                                    again after a restart.";

/// The line under the switch that lets the tailnet's devices in. Only the engine's own word makes it say open.
pub fn incoming_sub(s: &Setup, on: bool, vpn: &VpnState) -> String {
    let refused = || vpn.refused != 0 && vpn.refused == setup_hash(s);
    match vpn.phase {
        _ if !s.home.tailscale && s.ts_exit().is_some() => {
            "Turn on Reach your tailnet first. An exit node alone isn't enough."
        }
        _ if !s.home.tailscale => "Turn on Reach your tailnet first.",
        _ if !on => "Off · devices in your tailnet can't connect to programs here",
        Phase::Off => "On · closed while unbraid is off",
        Phase::Paused => "On · closed while unbraid is paused",
        Phase::On if matches!(vpn.incoming, Incoming::Open(_)) => "On · open to the devices your tailnet allows",
        Phase::On if vpn.incoming == Incoming::NoIpv4 => {
            "On · closed, this computer has no IPv4 address in your tailnet"
        }
        Phase::On if refused() => "On · closed, the last change couldn't be applied. See Routes.",
        _ => "On · closed for now, waiting for the connection",
    }
    .into()
}

/// The way in from the tailnet: its switch, and the address while it is open.
fn incoming_group(i: &Inputs) -> Group {
    let on = i.incoming && i.setup.home.tailscale;
    let switch = row("Let devices reach this computer", incoming_sub(i.setup, on, i.vpn)).icon(Glyph::Lan).switch(on);
    // Asked each time it is turned on.
    let switch = match (i.setup.home.tailscale, on) {
        (false, _) => switch.fixed(),
        (_, true) => switch.act(Act::Incoming, ""),
        (_, false) => switch.act(Act::Dialog, "incoming"),
    };
    let mut rows = vec![switch];
    let mut note = vec!["This feature is new and experimental.".to_string()];
    if on
        && i.vpn.phase == Phase::On
        && let Incoming::Open(ip) = &i.vpn.incoming
    {
        let sub = match i.copied {
            None => "This computer's tailnet address · click to copy",
            Some(true) => "Copied",
            Some(false) => "Couldn't copy it",
        };
        rows.push(row(ip, sub).act(Act::Copy, ip).icon(Glyph::Dns));
        note.push(format!(
            "On the other device, enter this address and the port the program shows, for example {ip}:8080."
        ));
    }
    if on {
        note.push("Devices connect to this computer's IPv4 address, not its IPv6 address.".into());
    }
    rows.push(row("Who can connect, and to what", "").act(Act::Open, "incoming").icon(Glyph::Info).end(End::Chevron));
    Group { caption: note.join(" "), ..group("Incoming connections", rows) }
}

/// Asked before the way in is turned on.
fn incoming_dialog() -> Dialog {
    let ask = format!(
        "{INCOMING_ON} You can't pick single programs.\n\nTurning it off closes every incoming connection at once."
    );
    prompt("incoming", "Let devices reach this computer?", ask, row("Turn on", "").act(Act::Incoming, ""))
}

/// Who can connect, and to what.
pub(super) fn incoming_page() -> Vec<Group> {
    [
        (
            "Who can connect",
            "Devices in your tailnet that run Tailscale themselves, if its access rules allow them. People outside your \
             tailnet stay out, even if you shared this computer with them.",
        ),
        (
            "What they reach",
            "Programs that accept connections, system services such as SSH included. Programs that only follow a Direct \
             default route can be reached too. This computer's own firewall still applies.",
        ),
        (
            "What they don't",
            "Apps on Block, apps you set to Direct, apps kept offline because their route can't be used, the program of \
             your SOCKS5 proxy, other people's programs on this computer, and unbraid itself. While your default route \
             can't be used, only apps on a route that works can be reached.",
        ),
        (
            "While it is on",
            "Every program here can see this computer's tailnet address, even one on Block or Direct. It stays the same \
             on every network, so a program could recognise this computer by it.",
        ),
        (
            "What ends a connection",
            "Any change to your setup, even a small one such as adding a favourite. A speed test can too. Devices can \
             connect again once it has taken effect.",
        ),
        (
            "Where it is saved",
            "Only on this computer. Signing out of Tailscale or turning off Reach your tailnet turns it off. Receive \
             files has its own switch.",
        ),
    ]
    .map(|(label, text)| Group { label: label.into(), ..caption(text) })
    .into()
}

pub(super) fn tailscale_page(i: &Inputs) -> (Vec<Group>, Vec<Dialog>) {
    let s = i.setup;
    let h = &s.home;
    let url = h.ts_control_url.as_deref();
    let on = i.vpn.phase == Phase::On;
    let reach_sub = if h.tailscale {
        tailscale_sub(h, i.vpn)
    } else if s.ts_exit().is_some() {
        "Off · Tailscale still runs for your exit-node route".into()
    } else {
        "From apps routed through unbraid".into()
    };
    let server = row("Server", ts_server_name(url)).act(Act::Dialog, "tsserver").icon(Glyph::Dns).end(End::Chevron);
    let key = |title: &str, sub: &str| row(title, sub).act(Act::Dialog, "tskey").icon(Glyph::VpnKey).end(End::Chevron);
    let mut rows =
        vec![row("Reach your tailnet", reach_sub).act(Act::Tailscale, "").icon(Glyph::Hub).switch(h.tailscale)];
    // Signing in again needs no sign-out first: these rows are then under Advanced settings.
    let again = [server.clone(), key("Sign in with another auth key", "This computer joins again, as a new device")];
    let signed_in = ts_login::signed_in(i.ts_node);
    let asks = s.tailscale() && signed_in.is_none() && !(on && i.vpn.ts_state.as_deref() == Some("NeedsMachineAuth"));
    if let Some(how) = signed_in.filter(|_| s.tailscale()) {
        let (title, sub) = ts_signed_in(how, url);
        rows.push(row(title, sub).icon(Glyph::VpnKey));
    } else if asks {
        rows.extend([
            server,
            Row {
                cta: true,
                ..row(
                    if url.is_none() { "Sign in with your browser" } else { "Open registration page" },
                    ts_browser_sub(url, !on, i.ts_waiting),
                )
                .act(Act::TsLogin, "")
                .end(End::External)
            },
            key(
                "Sign in with an auth key",
                if h.ts_auth_key.is_some() && !on {
                    "Key saved · click to use another one"
                } else {
                    "No browser: paste a key"
                },
            ),
        ]);
    }
    let mut groups = vec![Group {
        error: match () {
            _ if s.tailscale() && url.is_some_and(|u| ts_login::control(u).is_none()) => ts_login::CONTROL_ERROR.into(),
            _ if i.ts_key_slow => {
                "Sign-in hasn't finished. The key may have expired or been used already. If it is new, check your \
                 connection and the server address."
                    .into()
            }
            _ => String::new(),
        },
        caption: if asks {
            "Using Headscale? Change the server first. Both ways to sign in work with Tailscale and with your own server."
                .into()
        } else {
            String::new()
        },
        ..group("", rows)
    }];
    if i.ts_let_out {
        let sub = "Until you are signed in, for ten minutes at most · click to end it now";
        groups.push(group("", vec![row("Your browser connects directly", sub).act(Act::EndLetOut, "")]));
    } else if asks && s.ts_exit().is_some() {
        groups.push(caption(EXIT_NOTE));
    }
    if s.tailscale() {
        groups.push(caption("Pick an exit node for a route in Routes. Reaching your home network through Tailscale is under Local & home access."));
        let on = !h.ts_receive_off;
        let sub = if on {
            "Files your devices send here arrive in Downloads"
        } else {
            "Off · your devices can't send files here"
        };
        let receive = row("Receive files", sub).act(Act::Receive, "").icon(Glyph::File).switch(on);
        groups.push(group("", vec![devices_row(i), receive]));
    }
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
    if signed_in.is_some() {
        groups.push(incoming_group(i));
    }
    if s.tailscale() {
        groups.push(group("", vec![super::local_names::local_names_row(i)]));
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
        groups.extend(advanced(
            format!("Server: {}", ts_server_name(url)),
            again.into_iter().filter(|_| !asks).chain(suffix).collect(),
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
    let refused = crate::ui::tailscale_refused(s);
    // Signing out and moving to another server both take the routes through this tailnet's exit nodes.
    let unless_refused = |key: &str, d: Dialog| refused.as_ref().map_or(d, |r| choose_first(key, r));
    let gone = crate::ui::tailscale_text(s);
    let mut dialogs = vec![
        unless_refused(
            "tsout",
            prompt(
                "tsout",
                "Sign out of Tailscale?",
                [
                    gone.unwrap_or_else(|| "It isn't used by any route.".into()),
                    crate::ui::sign_out_text(s, i.vpn).unwrap_or_default(),
                ]
                .join(" ")
                .trim_end(),
                row("Sign out", "").act(Act::SignOutTailscale, "").danger(),
            ),
        ),
        unless_refused(
            "tsserver",
            Dialog {
                inputs: vec![input("Server address", "https://headscale.example.com", url.unwrap_or_default())],
                hint: "Leave it empty for Tailscale. Your own server needs its full https:// address.".into(),
                error: "Use a full https:// address".into(),
                ..prompt(
                    "tsserver",
                    "Server",
                    format!(
                        "Where this computer signs in. {}",
                        crate::ui::server_change_text(s, i.ts_node, i.vpn).unwrap_or_default()
                    )
                    .trim_end(),
                    row("Save", "").act(Act::TsServer, ""),
                )
            },
        ),
        Dialog {
            inputs: vec![Input { secret: true, ..input("Auth key", "Paste the key", "") }],
            hint: "For a personal computer, use a key without a tag, and not Ephemeral. A tagged key can limit which \
                   devices and exit nodes this computer can use. An ephemeral one is removed whenever the computer goes \
                   offline."
                .into(),
            ..prompt(
                "tskey",
                "Sign in with an auth key",
                format!(
                    "Signs in to {}.{} Where to get a key: Tailscale admin console › Settings › Keys. On your own server, \
                     ask whoever runs it. A single-use key is enough.",
                    ts_server_name(url),
                    if on { String::new() } else { format!(" {APP} is off, so the key is saved and used when it connects.") }
                ),
                row(if on { "Sign in" } else { "Save key" }, "").act(Act::TsKey, ""),
            )
        },
    ];
    // Gone with its row: nothing to agree to any more.
    if signed_in.is_some() && h.tailscale {
        dialogs.push(incoming_dialog());
    }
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
        rows.push(sending_row(s));
        if busy {
            rows.push(row("Cancel sending", "").act(Act::CancelSend, "").danger());
        }
    }
    group("Send files", rows)
}

/// How the last send goes, or ended.
pub(super) fn sending_row(s: &Sending) -> Row {
    let files = if s.files == 1 { "1 file".to_string() } else { format!("{} files", s.files) };
    let (sent, total) = (bytes_text(s.sent as i64), bytes_text(s.total as i64));
    match &s.error {
        Some(e) => row(format!("Couldn't send to {}", s.to), e).danger(),
        None if s.done => row(format!("Sent {files} to {}", s.to), total),
        None => row(format!("Sending {files} to {}", s.to), format!("{sent} of {total}")),
    }
}

/// Reaching the tailnet, on or off.
pub fn set_tailscale(s: &Setup, on: bool) -> Setup {
    let mut s = s.clone();
    s.home.tailscale = on;
    s
}

/// Taking files from the tailnet's devices, on or off.
pub fn set_receiving(s: &Setup, on: bool) -> Setup {
    let mut s = s.clone();
    s.home.ts_receive_off = !on;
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
    use crate::model::Location;
    use crate::ui::settings::tests::{World, titles};

    fn vpn(phase: Phase, state: Option<&str>) -> VpnState {
        VpnState { phase, ts_state: state.map(str::to_string), ..VpnState::default() }
    }

    /// Tailscale's states read as what they are; no status yet while connected is starting, not idle.
    #[test]
    fn tailscale_status_text() {
        let h = Home { tailscale: true, ..Home::default() };
        let sub = |state| tailscale_sub(&h, &vpn(Phase::On, state));
        assert_eq!("Starting", sub(None));
        assert_eq!("Starting", sub(Some("")));
        assert_eq!("In use by another user on this device", sub(Some("InUseOtherUser")));
        assert_eq!("Sign-in needed", sub(Some("NeedsLogin")));
        assert_eq!("Waiting for your administrator to approve this computer", sub(Some("NeedsMachineAuth")));
        assert_eq!("Connected", sub(Some("Running")));
        assert_eq!("Connects with unbraid", tailscale_sub(&h, &vpn(Phase::Off, None)));
    }

    /// A key saved while unbraid is off says so; once connected the engine's own state speaks again.
    #[test]
    fn a_key_saved_while_off_says_so() {
        let mut h = Home { tailscale: true, ts_auth_key: Some("tskey-1".into()), ..Home::default() };
        assert_eq!("Key saved · turn on unbraid to sign in", tailscale_sub(&h, &vpn(Phase::Off, None)));
        assert_eq!("Sign-in needed", tailscale_sub(&h, &vpn(Phase::On, Some("NeedsLogin"))));
        h.tailscale = false;
        assert_eq!("Reach your tailnet from every app", tailscale_sub(&h, &vpn(Phase::Off, None)));
    }

    #[test]
    fn rows_name_the_server_and_what_a_click_does() {
        assert_eq!("Tailscale", ts_server_name(None));
        assert_eq!("headscale.example.com", ts_server_name(Some("https://headscale.example.com:8443/")));
        let hs = Some("https://hs.example.org");
        assert_eq!(
            ("Signed in with an auth key", "Tailscale · the key was erased after sign-in".into()),
            ts_signed_in(SignIn::Key, None)
        );
        assert_eq!(("Signed in with your browser", "hs.example.org".into()), ts_signed_in(SignIn::Browser, hs));
        assert_eq!(("Signed in", "Tailscale".into()), ts_signed_in(SignIn::Unknown, None));
        assert_eq!("Turns on unbraid, then opens the sign-in page", ts_browser_sub(None, true, false));
        assert_eq!("Getting the sign-in page…", ts_browser_sub(None, true, true));
        assert_eq!("Opens the sign-in page of Tailscale", ts_browser_sub(None, false, false));
        assert_eq!(
            "Follow the steps on hs.example.org. Whoever runs it may need to finish it.",
            ts_browser_sub(hs, false, false)
        );
    }

    fn incoming(w: &World) -> Option<Group> {
        w.view().groups.into_iter().find(|g| g.label == "Incoming connections")
    }

    /// Open is said on the engine's word alone, and a switch that is off reads off whatever the engine still says.
    #[test]
    fn only_the_engine_says_open() {
        let mut w = World::new().at(&["tailscale"]);
        w.setup.home.tailscale = true;
        w.ts_node = Some(SignIn::Browser);
        let open = Incoming::Open("100.64.0.12".into());
        for phase in [Phase::Off, Phase::Connecting, Phase::On, Phase::Paused] {
            for says in [Incoming::Shut, Incoming::NoIpv4, open.clone()] {
                (w.incoming, w.vpn) = (true, VpnState { phase, incoming: says.clone(), ..VpnState::default() });
                let g = incoming(&w).unwrap();
                let opened = phase == Phase::On && says == open;
                assert!(g.rows[0].checked && g.rows[0].act == Act::Incoming);
                assert_eq!(
                    (opened, !opened, opened, opened),
                    (
                        g.rows[0].sub.starts_with("On · open"),
                        g.rows[0].sub.starts_with("On · closed"),
                        g.rows.iter().any(|r| r.act == Act::Copy && r.arg == "100.64.0.12"),
                        g.caption.contains("for example 100.64.0.12:8080"),
                    ),
                    "{phase:?} {says:?}"
                );
                assert_eq!(phase == Phase::On && says == Incoming::NoIpv4, g.rows[0].sub.contains("no IPv4"));
                w.incoming = false;
                let g = incoming(&w).unwrap();
                assert!(!g.rows[0].checked && g.rows[0].sub.starts_with("Off") && g.rows.len() == 2, "{phase:?}");
                assert_eq!((Act::Dialog, "incoming"), (g.rows[0].act, g.rows[0].arg.as_str()), "asked first");
            }
        }
        // A change the engine refused is not waited for.
        w.incoming = true;
        w.vpn = VpnState { phase: Phase::On, refused: setup_hash(&w.setup), ..VpnState::default() };
        assert!(incoming(&w).unwrap().rows[0].sub.contains("couldn't be applied"));
    }

    /// Signed out there is nothing to let in to; without Reach your tailnet the switch is there but can't be used.
    #[test]
    fn letting_devices_in_needs_reach_and_a_sign_in() {
        let mut w = World::new().at(&["tailscale"]);
        w.setup.home.tailscale = true;
        for node in [None, Some(SignIn::Listed)] {
            w.ts_node = node;
            assert_eq!(None, incoming(&w).map(|g| g.label), "{node:?}");
            assert!(w.view().dialogs.iter().all(|d| d.key != "incoming"));
        }
        (w.ts_node, w.incoming) = (Some(SignIn::Browser), true);
        let ask = |w: &World| w.view().dialogs.into_iter().find(|d| d.key == "incoming");
        incoming(&w).unwrap();
        assert!(ask(&w).unwrap().text.starts_with(INCOMING_ON));
        w.setup.home.tailscale = false;
        w.setup.routes.push(Route { ts_exit: Some("100.64.0.9".into()), ..Route::new("ts", Location::default()) });
        w.setup.default_route = "ts".into();
        let switch = incoming(&w).unwrap().rows[0].clone();
        assert_eq!((false, Act::None), (switch.checked, switch.act));
        assert!(switch.sub.contains("An exit node alone isn't enough") && ask(&w).is_none());
    }

    /// The notice after a while is for a key that still asks to sign in: nothing else.
    #[test]
    fn only_a_key_that_still_asks_is_slow() {
        assert!(ts_key_waits(Some(SignIn::Key), &vpn(Phase::On, Some("NeedsLogin"))));
        assert!(!ts_key_waits(Some(SignIn::Browser), &vpn(Phase::On, Some("NeedsLogin"))));
        assert!(!ts_key_waits(None, &vpn(Phase::On, Some("NeedsLogin"))));
        assert!(!ts_key_waits(Some(SignIn::Key), &vpn(Phase::Connecting, Some("NeedsLogin"))));
        for s in [None, Some("NoState"), Some("Starting"), Some("NeedsMachineAuth"), Some("Running")] {
            assert!(!ts_key_waits(Some(SignIn::Key), &vpn(Phase::On, s)), "{s:?}");
        }
    }

    /// A browser sign-in opens the link that comes, never the one from before the saved key went; it waits no longer once
    /// signed in, or after a while without any.
    #[test]
    fn a_browser_sign_in_opens_the_link_that_comes() {
        let since = Instant::now();
        let wait = AwaitedLink { since, old: Some("https://login.tailscale.com/a/old".into()) };
        let look = |url: Option<&str>, state: &str, after: u64| {
            let v = VpnState { ts_login_url: url.map(str::to_string), ..vpn(Phase::On, Some(state)) };
            wait.look(&v, since + Duration::from_secs(after))
        };
        assert_eq!((None, false), look(None, "NeedsLogin", 1));
        assert_eq!((None, false), look(wait.old.as_deref(), "NeedsLogin", 44));
        let new = "https://login.tailscale.com/a/new";
        assert_eq!((Some(new.into()), true), look(Some(new), "NeedsLogin", 1));
        for state in ["Running", "NeedsMachineAuth"] {
            assert_eq!((None, true), look(None, state, 1));
        }
        assert_eq!((None, true), look(None, "NeedsLogin", 45));
    }

    /// Before signing in, both ways side by side with the server they go to; signed in, one line says how and where, and
    /// another server or key is under Advanced settings; waiting for approval, nothing is left to do here.
    #[test]
    fn signing_in_offers_both_ways() {
        let mut w = World::new().at(&["tailscale"]);
        let first = |w: &World| w.view().groups[0].clone();
        assert_eq!(vec!["Reach your tailnet"], titles(&first(&w)));
        w.setup.home.tailscale = true;
        let both = ["Reach your tailnet", "Server", "Sign in with your browser", "Sign in with an auth key"];
        for asks in [None, Some(SignIn::Asks), Some(SignIn::Listed)] {
            w.ts_node = asks;
            let g = first(&w);
            assert_eq!(both.to_vec(), titles(&g));
            assert!(g.caption.starts_with("Using Headscale? Change the server first."));
            assert_eq!(
                vec![(Act::Dialog, "tsserver"), (Act::TsLogin, ""), (Act::Dialog, "tskey")],
                g.rows[1..].iter().map(|r| (r.act, r.arg.as_str())).collect::<Vec<_>>()
            );
            assert!(w.view().groups.iter().all(|g| !g.advanced), "nothing more to set");
        }
        w.setup.home.ts_control_url = Some("https://hs.example.org".into());
        let g = first(&w);
        assert_eq!(("hs.example.org", "Open registration page"), (g.rows[1].sub.as_str(), g.rows[2].title.as_str()));
        w.ts_key_slow = true;
        assert!(first(&w).error.contains("The key may have expired"));
        w.ts_key_slow = false;
        w.setup.home.ts_control_url = Some("https://hs.example.org:99999".into());
        assert_eq!(ts_login::CONTROL_ERROR, first(&w).error);
        w.setup.home.ts_control_url = None;

        let set = |w: &World| {
            let groups = w.view().groups;
            titles(groups.iter().find(|g| g.advanced).unwrap())[1..].iter().map(|t| t.to_string()).collect::<Vec<_>>()
        };
        w.ts_node = Some(SignIn::Browser);
        let g = first(&w);
        assert_eq!((vec!["Reach your tailnet", "Signed in with your browser"], ""), (titles(&g), g.caption.as_str()));
        assert_eq!(vec!["Server", "Sign in with another auth key"], set(&w));
        w.ts_node = Some(SignIn::Listed);
        w.vpn = vpn(Phase::On, Some("NeedsMachineAuth"));
        assert_eq!(vec!["Reach your tailnet"], titles(&first(&w)));
        assert_eq!(vec!["Server", "Sign in with another auth key"], set(&w));
    }

    /// With a route through an exit node, the page says before the sign-in what a browser there can't load; one let out has
    /// a row that takes it back.
    #[test]
    fn a_browser_let_out_can_be_taken_back() {
        let mut w = World::new().at(&["tailscale"]);
        w.setup.home.tailscale = true;
        let notes = |w: &World| w.view().groups.iter().filter(|g| g.caption == EXIT_NOTE).count();
        assert_eq!(0, notes(&w));
        w.setup.routes.push(Route { ts_exit: Some("100.64.0.9".into()), ..Route::new("ts", Default::default()) });
        w.setup.apps.insert("steam".into(), "ts".into());
        assert_eq!(1, notes(&w));
        w.ts_let_out = true;
        assert_eq!(0, notes(&w));
        let ends = |g: &Group| g.rows.iter().any(|r| r.act == Act::EndLetOut);
        assert!(w.view().groups.iter().any(ends));
        w.ts_let_out = false;
        w.ts_node = Some(SignIn::Browser);
        assert_eq!(0, notes(&w));
    }

    /// The server's dialog says first what a change takes: the sign-in, a saved key and the exit routes. While one of
    /// those is a default, it says to choose another first.
    #[test]
    fn changing_the_server_warns_first() {
        let mut w = World::new().at(&["tailscale"]);
        w.setup.home.tailscale = true;
        let ask = |w: &World| {
            let d = w.view().dialogs.into_iter().find(|d| d.key == "tsserver").unwrap();
            (d.confirm.act, d.text)
        };
        assert_eq!((Act::TsServer, "Where this computer signs in.".into()), ask(&w));
        let says = |w: &World, takes: &str| {
            assert_eq!((Act::TsServer, format!("Where this computer signs in. {takes}")), ask(w));
        };
        // On the tailnet's list, signed in now or not, it can be signed out there only while connected.
        let only = "before you change the server: unbraid can only sign this computer out of Tailscale while connected. \
                    Otherwise it stays listed there.";
        for listed in [SignIn::Key, SignIn::Listed] {
            w.ts_node = Some(listed);
            w.vpn = vpn(Phase::Off, None);
            says(&w, &format!("Connect {only}"));
            w.vpn = vpn(Phase::On, Some("Running"));
            says(&w, "If you change the server, this computer is signed out of Tailscale first.");
        }
        // With Tailscale off, being connected isn't enough.
        w.setup.home.tailscale = false;
        says(&w, &format!("Turn Tailscale on and connect {only}"));
        w.setup.home.tailscale = true;
        // Not signed in, only the routes go.
        w.ts_node = Some(SignIn::Asks);
        w.setup.routes.push(Route { ts_exit: Some("100.64.0.9".into()), ..Route::new("ts", Default::default()) });
        says(&w, "If you change the server, the route through the old server's exit node is removed. No app chose it.");
        w.ts_node = Some(SignIn::Key);
        w.setup.home.ts_auth_key = Some("tskey-1".into());
        w.setup.apps.insert("steam".into(), "ts".into());
        says(
            &w,
            "If you change the server, this computer is signed out of Tailscale first, the key you saved is forgotten \
             and the route through the old server's exit node is removed. 1 app chose it and follows the default route \
             from now on.",
        );
        w.setup.default_route = "ts".into();
        assert_eq!(Act::ChooseDefault, ask(&w).0);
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
        w.vpn = vpn(Phase::On, Some("Running"));
        let (_, text) = ask(&w);
        assert!(text.starts_with(&format!("{who} ")) && text.len() > who.len() + 1, "what the connection does: {text}");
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
