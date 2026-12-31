//! Tailscale › Devices and NetBird › Devices: this computer and every other device by its owner, the search, and
//! the sheet of the one opened.

use super::tailscale::sending_row;
use super::*;
use crate::ts_devices::{TsDevice, TsDirectory, matches, seen};
use crate::ts_ping::{Ping, line};
use crate::ui::routes::nb_login_refused;
use std::borrow::Cow;

/// The sheet of one device. Its buttons' titles are the text, "" for none; `sends` and `pings` say whether they can be
/// used now.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct DeviceSheet {
    pub id: String,
    pub name: String,
    pub about: String,
    /// Each address' name and itself, to copy.
    pub addresses: Vec<(String, String)>,
    pub send: String,
    pub sends: bool,
    /// The button stops the send that runs.
    pub cancels: bool,
    /// How the last send to it went, or goes.
    pub sending: String,
    pub ping: String,
    pub pings: bool,
    /// The button stops the ping that runs.
    pub stops: bool,
    pub replies: Vec<String>,
    pub note: String,
}

/// The network's devices, while it is in use and running: NetBird's when `nb`, else the tailnet's.
fn directory<'a>(i: &Inputs<'a>, nb: bool) -> Option<Cow<'a, TsDirectory>> {
    if nb {
        let n = i.vpn.nb.as_ref().filter(|_| i.vpn.phase == Phase::On && i.setup.netbird())?;
        return n.directory().map(Cow::Owned);
    }
    i.vpn.ts_devices.as_deref().filter(|_| i.vpn.phase == Phase::On && i.setup.tailscale()).map(Cow::Borrowed)
}

/// Why no device is listed yet.
fn waits(v: &VpnState) -> String {
    match v.ts_state.as_deref() {
        _ if v.phase != Phase::On => format!("Turn on {APP} to see your devices"),
        Some("NeedsLogin") => "Sign in to Tailscale first".into(),
        Some("NeedsMachineAuth") => "Waiting for your administrator to approve this computer".into(),
        _ => "Waiting for Tailscale…".into(),
    }
}

/// [`waits`] for NetBird's.
fn nb_waits(s: &Setup, v: &VpnState) -> String {
    let nb = v.nb.as_ref();
    let ready = s.home.netbird_ready() && !nb_login_refused(&s.home, nb);
    match nb {
        _ if !ready => "Sign in to NetBird first".into(),
        _ if v.phase != Phase::On => format!("Turn on {APP} to see your devices"),
        Some(n) if n.state == "failed" => "NetBird couldn't connect".into(),
        Some(n) if n.untrusted() => nb_sign_in::UNTRUSTED.into(),
        Some(n) if n.retrying() => "NetBird can't reach its server yet, trying again".into(),
        _ => "Waiting for NetBird…".into(),
    }
}

fn why(i: &Inputs, nb: bool) -> String {
    if nb { nb_waits(i.setup, i.vpn) } else { waits(i.vpn) }
}

/// The Devices row, on Tailscale's page.
pub(super) fn devices_row(i: &Inputs) -> Row {
    list_row(i, false).act(Act::Open, "devices")
}

/// The Devices row, on NetBird's page.
pub(super) fn nb_devices_row(i: &Inputs) -> Row {
    list_row(i, true).act(Act::Open, "nbdevices")
}

fn list_row(i: &Inputs, nb: bool) -> Row {
    let on = if nb { "connected" } else { "online" };
    let sub = directory(i, nb).map_or_else(
        || why(i, nb),
        |d| {
            let online = d.others().filter(|d| d.online).count();
            match d.others().count() {
                0 => "This computer only".into(),
                1 => format!("This computer and 1 other · {online} {on}"),
                n => format!("This computer and {n} others · {online} {on}"),
            }
        },
    );
    row("Devices", sub).icon(Glyph::Phone).end(End::Chevron)
}

/// Whether `d` is reachable now, or since when it isn't, and whether it offers an exit.
fn state(d: &TsDevice, now: i64) -> String {
    if d.expired {
        return "Needs to sign in again".into();
    }
    // Of NetBird's, only one never used yet or asleep has an age to tell: this computer's own state has none.
    let mut said = vec![d.status.unwrap_or(if d.online { "Online" } else { "Offline" }).to_string()];
    said.extend(seen(d.last_seen, now / 1000).filter(|_| !d.online));
    said.extend(d.exit_option.then(|| "Exit node".into()));
    said.join(" · ")
}

pub(super) fn devices_page(i: &Inputs) -> (Vec<Group>, Vec<Dialog>) {
    (list(i, false), vec![])
}

pub(super) fn nb_devices_page(i: &Inputs) -> (Vec<Group>, Vec<Dialog>) {
    let mut groups = list(i, true);
    if directory(i, true).is_some_and(|d| !d.owners.is_empty()) {
        groups.push(caption("NetBird links to a device when you first use it. Until then it shows Not connected."));
    }
    (groups, vec![])
}

fn list(i: &Inputs, nb: bool) -> Vec<Group> {
    let Some(d) = directory(i, nb) else { return vec![caption(why(i, nb))] };
    let one = |d: &TsDevice| {
        let sub = [state(d, i.now), d.ip().into()].join(" · ");
        let tone = if d.online { Tone::Good } else { Tone::Idle };
        Row { tone, ..row(&d.name, sub.trim_end_matches(" · ")).act(Act::Device, &d.id).end(End::Dot) }
    };
    let found = |d: &&TsDevice| matches(d, i.query);
    let mut groups: Vec<Group> = d.me.iter().filter(found).map(|m| group("This computer", vec![one(m)])).collect();
    for o in &d.owners {
        let rows: Vec<Row> = o.devices.iter().filter(found).map(one).collect();
        if !rows.is_empty() {
            groups.push(group(&format!("{} · {}", o.label, rows.len()), rows));
        }
    }
    if groups.is_empty() && !i.query.trim().is_empty() {
        groups.push(caption("No matches"));
    } else if d.owners.is_empty() {
        groups.push(caption("No other devices"));
    }
    groups
}

/// The sheet of the device opened: as the tailnet lists it now, or as it last did, with nothing to do but copy, while
/// Tailscale starts again or once it is gone.
pub(super) fn device_sheet(i: &Inputs) -> Option<DeviceSheet> {
    let last = i.device_open?;
    let nb = last.status.is_some();
    let dir = directory(i, nb);
    let now = dir.as_ref().and_then(|d| d.device(&last.id));
    let d = now.unwrap_or(last);
    let owner = d.shared_from.as_ref().map(|o| format!("Shared from {o}"));
    let about = match now {
        Some(_) => state(d, i.now),
        None if dir.is_some() && nb => "No longer in your NetBird network".into(),
        None if dir.is_some() => "No longer on your tailnet".into(),
        None => why(i, nb),
    };
    let about = [Some(about), Some(d.os.clone()), d.me.then(|| "This computer".into()), owner];
    let addresses = [("IPv4", &d.ipv4), ("IPv6", &d.ipv6), (if nb { "NetBird name" } else { "MagicDNS name" }, &d.dns)];
    let mut sheet = DeviceSheet {
        id: d.id.clone(),
        name: d.name.clone(),
        about: about.into_iter().flatten().filter(|t| !t.is_empty()).collect::<Vec<_>>().join(" · "),
        addresses: addresses
            .iter()
            .filter(|(_, a)| !a.is_empty())
            .map(|(n, a)| (n.to_string(), a.to_string()))
            .collect(),
        ..DeviceSheet::default()
    };
    if d.me {
        return Some(sheet);
    }
    let busy = i.sending.filter(|s| s.running());
    let here = i.sending.filter(|s| s.peer == d.id);
    if d.takes_files && i.vpn.ts_files || here.is_some() {
        sheet.cancels = busy.is_some() && here.is_some();
        sheet.send = if sheet.cancels { "Cancel sending" } else { "Send files" }.into();
        sheet.sends =
            sheet.cancels || busy.is_none() && now.is_some_and(|d| d.online && d.takes_files) && i.vpn.ts_files;
        sheet.sending = here.map(sending_row).map(|r| format!("{} · {}", r.title, r.sub)).unwrap_or_default();
    }
    if !d.ip().is_empty() {
        let ping = i.ping.filter(|p| p.peer == d.id);
        sheet.stops = ping.is_some_and(|p| !p.done);
        sheet.ping = if sheet.stops { "Stop" } else { "Ping" }.into();
        sheet.pings = sheet.stops || now.is_some();
        sheet.replies = ping.map(|p| p.replies.iter().map(line).collect()).unwrap_or_default();
        sheet.note = ping.and_then(Ping::summary).unwrap_or_default().into();
    }
    Some(sheet)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ts_devices::TsOwner;
    use crate::ts_ping::Reply;
    use crate::ui::settings::tests::{World, titles};
    use std::sync::Arc;

    fn device(id: &str, name: &str, online: bool) -> TsDevice {
        TsDevice {
            id: id.into(),
            name: name.into(),
            dns: format!("{name}.tail1234.ts.net"),
            ipv4: format!("100.64.0.{}", id.len()),
            os: "linux".into(),
            online,
            takes_files: true,
            ..TsDevice::default()
        }
    }

    /// Connected to a tailnet with this computer, two devices of its owner's and one of a colleague's.
    fn world() -> World {
        let mut w = World::new().at(&["tailscale", "devices"]);
        w.setup.home.tailscale = true;
        w.vpn.phase = Phase::On;
        w.vpn.ts_state = Some("Running".into());
        w.vpn.ts_files = true;
        let nas = TsDevice { last_seen: 1, exit_option: true, ..device("nas", "nas", false) };
        let shared =
            TsDevice { shared_from: Some("co@x".into()), ipv4: String::new(), ..device("co", "printer", true) };
        w.vpn.ts_devices = Some(Arc::new(TsDirectory {
            me: Some(TsDevice { me: true, ..device("me", "laptop", true) }),
            owners: vec![
                TsOwner { label: "me@x".into(), devices: vec![device("phone", "phone", true), nas] },
                TsOwner { label: "co@x".into(), devices: vec![shared] },
            ],
        }));
        w
    }

    /// Tailscale's page, then back on the Devices page.
    fn on_tailscale(w: &mut World) -> Vec<Row> {
        w.stack.pop();
        let rows = w.view().groups.into_iter().flat_map(|g| g.rows).collect();
        w.stack.push("devices".into());
        rows
    }

    fn devices(w: &mut World) -> Row {
        on_tailscale(w).into_iter().find(|r| r.arg == "devices").unwrap()
    }

    /// One whose sign-in ran out says that, not that it is offline.
    #[test]
    fn an_expired_device_says_so() {
        let mut w = world();
        let d = TsDevice { expired: true, last_seen: 1, ..device("old", "old", false) };
        w.vpn.ts_devices = Some(Arc::new(TsDirectory {
            me: None,
            owners: vec![TsOwner { label: "me@x".into(), devices: vec![d.clone()] }],
        }));
        assert_eq!("Needs to sign in again · 100.64.0.3", w.view().groups[0].rows[0].sub);
        w.device_open = Some(d);
        let sheet = w.view().device.unwrap();
        assert!(sheet.about.starts_with("Needs to sign in again · ") && !sheet.sends);
    }

    /// Until Tailscale lists its devices, the page and the row that leads to it say what is missing.
    #[test]
    fn says_why_nothing_is_listed() {
        let said = |w: &mut World| {
            let page = w.view();
            assert_eq!((1, true), (page.groups.len(), page.groups[0].rows.is_empty()));
            assert_eq!(page.groups[0].caption, devices(w).sub);
            page.groups[0].caption.clone()
        };
        let mut w = world();
        w.vpn.phase = Phase::Connecting;
        assert_eq!("Turn on unbraid to see your devices", said(&mut w));
        w = world();
        w.vpn.ts_devices = None;
        for (state, want) in [
            ("NeedsLogin", "Sign in to Tailscale first"),
            ("NeedsMachineAuth", "Waiting for your administrator to approve this computer"),
            ("Starting", "Waiting for Tailscale…"),
        ] {
            w.vpn.ts_state = Some(state.into());
            assert_eq!(want, said(&mut w));
        }
        // What was listed before Tailscale was turned off isn't there now.
        w = world();
        w.setup.home.tailscale = false;
        assert!(w.view().groups[0].rows.is_empty());
    }

    /// This computer first, then everyone's devices under their owner; a search finds names and addresses.
    #[test]
    fn lists_and_finds_devices() {
        let mut w = world();
        let page = w.view();
        assert_eq!(("Tailscale", "Devices", true), (page.over.as_str(), page.title.as_str(), page.back));
        let labels = |v: &SettingsView| v.groups.iter().map(|g| g.label.clone()).collect::<Vec<_>>();
        assert_eq!(vec!["This computer", "me@x · 2", "co@x · 1"], labels(&page));
        assert_eq!(vec!["phone", "nas"], titles(&page.groups[1]));
        let row = |r: &Row| (r.act, r.arg.clone(), r.sub.clone(), r.tone);
        assert_eq!((Act::Device, "me".into(), "Online · 100.64.0.2".into(), Tone::Good), row(&page.groups[0].rows[0]));
        assert_eq!("Offline · seen just now · Exit node · 100.64.0.3", page.groups[1].rows[1].sub);
        assert_eq!("Online", page.groups[2].rows[0].sub, "no address yet");
        assert_eq!("This computer and 3 others · 2 online", devices(&mut w).sub);

        w.query = " NAS ".into();
        assert_eq!(vec!["me@x · 1"], labels(&w.view()));
        w.query = "100.64.0.5".into();
        assert_eq!(vec!["phone"], titles(&w.view().groups[0]));
        w.query = "nothing".into();
        assert_eq!("No matches", w.view().groups[0].caption);
        w.query.clear();
        let me = TsDirectory { owners: vec![], ..(**w.vpn.ts_devices.as_ref().unwrap()).clone() };
        w.vpn.ts_devices = Some(Arc::new(me));
        assert_eq!(("No other devices", 2), (w.view().groups[1].caption.as_str(), w.view().groups.len()));
        assert_eq!("This computer only", devices(&mut w).sub);
    }

    fn open(w: &mut World, id: &str) -> DeviceSheet {
        w.device_open = w.vpn.ts_devices.as_ref().unwrap().device(id).cloned();
        w.view().device.unwrap()
    }

    /// A device's sheet has each address to copy, and only its own ping and send. This computer's has nothing to do.
    #[test]
    fn the_sheet_of_a_device() {
        let mut w = world();
        assert_eq!(None, w.view().device);
        let d = open(&mut w, "nas");
        assert_eq!(("nas", "Offline · seen just now · Exit node · linux"), (d.name.as_str(), d.about.as_str()));
        let addresses = [("IPv4", "100.64.0.3"), ("MagicDNS name", "nas.tail1234.ts.net")];
        assert_eq!(addresses.map(|(n, a)| (n.to_string(), a.to_string())).to_vec(), d.addresses);
        assert_eq!(("Send files", false, "Ping", true), (d.send.as_str(), d.sends, d.ping.as_str(), d.pings));
        let d = open(&mut w, "co");
        assert_eq!(
            ("Online · linux · Shared from co@x", ""),
            (d.about.as_str(), d.ping.as_str()),
            "no address to ping"
        );
        let d = open(&mut w, "me");
        assert_eq!(("Online · linux · This computer", "", ""), (d.about.as_str(), d.send.as_str(), d.ping.as_str()));

        w.ping = Some(Ping { peer: "phone".into(), ..Ping::default() });
        let d = open(&mut w, "nas");
        assert_eq!(("Ping", false, true), (d.ping.as_str(), d.stops, d.replies.is_empty()));
        let d = open(&mut w, "phone");
        assert_eq!(("Stop", true, true), (d.ping.as_str(), d.stops, d.pings));
        let replies = vec![Ok(Reply { ms: 23.4, path: Some("direct".into()) }), Err("i/o timeout".into())];
        w.ping = Some(Ping { peer: "phone".into(), replies, done: true, timed_out: true });
        let d = open(&mut w, "phone");
        assert_eq!(vec!["23 ms · direct", "No reply: i/o timeout"], d.replies);
        assert_eq!(("Ping", ""), (d.ping.as_str(), d.note.as_str()));
        w.ping = Some(Ping { peer: "phone".into(), done: true, timed_out: true, ..Ping::default() });
        assert!(open(&mut w, "phone").note.starts_with("No answer in 10 s"));
    }

    /// NetBird's devices by what it says of each, never as offline, with nothing to send them; its own reasons while none
    /// are listed.
    #[test]
    fn netbirds_devices() {
        use crate::nb_status::NbPeer;
        let mut w = World::new().at(&["netbird", "nbdevices"]);
        let said = |w: &World| w.view().groups[0].caption.clone();
        assert_eq!("Sign in to NetBird first", said(&w));
        w.setup.home = Home {
            netbird: true,
            nb_management_url: Some("https://nb.example.org".into()),
            nb_private_key: Some("k".into()),
            ..Home::default()
        };
        assert_eq!("Turn on unbraid to see your devices", said(&w));
        w.vpn.phase = Phase::On;
        assert_eq!("Waiting for NetBird…", said(&w));
        let status = |state: &str| NbStatus { state: state.into(), ..NbStatus::default() };
        w.vpn.nb = Some(status("failed"));
        assert_eq!("NetBird couldn't connect", said(&w));
        w.vpn.nb = Some(NbStatus { needs_login: true, ..status("failed") });
        assert_eq!("Sign in to NetBird first", said(&w));
        w.vpn.nb = Some(NbStatus { error: Some("dial tcp: timeout".into()), ..status("starting") });
        assert_eq!("NetBird can't reach its server yet, trying again", said(&w));

        let peer = |name: &str, ip: &str, connected| NbPeer {
            fqdn: format!("{name}.netbird.cloud"),
            ip: ip.into(),
            key: name.into(),
            connected,
            ..NbPeer::default()
        };
        w.vpn.nb = Some(NbStatus {
            ip: Some("100.92.0.1".into()),
            fqdn: Some("laptop.netbird.cloud".into()),
            management: true,
            peers: vec![peer("pi", "100.92.0.2", true), peer("nas", "100.92.0.3", false)],
            ..status("running")
        });
        let v = w.view();
        assert_eq!(("NetBird", "Devices"), (v.over.as_str(), v.title.as_str()));
        assert_eq!("Connected · 100.92.0.1", v.groups[0].rows[0].sub);
        let subs: Vec<&str> = v.groups[1].rows.iter().map(|r| r.sub.as_str()).collect();
        assert_eq!(vec!["Connected · direct · 100.92.0.2", "Not connected · 100.92.0.3"], subs);
        assert!(v.groups[2].caption.contains("when you first use it"));
        // Its age is told as the page shows, from when it last answered.
        w.vpn.nb.as_mut().unwrap().peers[1].handshake = 1_000;
        for (now, seen) in [(1_060, "just now"), (1_360, "6 min ago")] {
            let d = w.vpn.nb.as_ref().unwrap().directory().unwrap();
            assert_eq!(format!("Not connected · seen {seen}"), state(&d.owners[0].devices[1], now * 1000));
        }

        w.device_open = w.vpn.nb.as_ref().unwrap().directory().unwrap().device("pi").cloned();
        let d = w.view().device.unwrap();
        assert_eq!(("Connected · direct", "", "Ping", true), (&*d.about, &*d.send, &*d.ping, d.pings));
        assert_eq!("NetBird name", d.addresses[1].0);
        w.vpn.nb.as_mut().unwrap().peers.clear();
        let d = w.view().device.unwrap();
        assert_eq!(("No longer in your NetBird network", false), (&*d.about, d.pings));
    }

    /// Files go to one device at a time, told apart by ID, and only where the tailnet lets them.
    #[test]
    fn sends_from_a_devices_sheet() {
        let mut w = world();
        let of = |w: &mut World, id: &str| {
            let d = open(w, id);
            assert_eq!(d.cancels, d.send == "Cancel sending");
            (d.send, d.sends, d.sending)
        };
        assert_eq!(("Send files".into(), true, String::new()), of(&mut w, "phone"));
        let mut s = Sending { peer: "phone".into(), to: "phone".into(), files: 1, total: 2048, ..Sending::default() };
        w.sending = Some(s.clone());
        let going = "Sending 1 file to phone · 0 kB of 2 kB";
        assert_eq!(("Cancel sending".into(), true, going.into()), of(&mut w, "phone"));
        assert_eq!(("Send files".into(), false, String::new()), of(&mut w, "co"));
        s.error = Some("Cancelled".into());
        w.sending = Some(s);
        assert_eq!(("Send files".into(), true, "Couldn't send to phone · Cancelled".into()), of(&mut w, "phone"));
        w.sending = None;
        w.vpn.ts_files = false;
        assert_eq!((String::new(), false, String::new()), of(&mut w, "phone"));
    }

    /// The sheet stays while Tailscale starts again, or the device goes: its addresses can be copied, nothing else done.
    #[test]
    fn a_sheet_outlives_its_device() {
        let mut w = world();
        open(&mut w, "phone");
        let directory = w.vpn.ts_devices.take();
        w.vpn.ts_state = Some("Starting".into());
        let left = |w: &World| {
            let d = w.view().device.unwrap();
            assert_eq!((false, false, 2), (d.pings, d.sends, d.addresses.len()));
            d.about
        };
        assert_eq!("Waiting for Tailscale… · linux", left(&w));
        w.vpn.ts_devices = Some(Arc::new(TsDirectory { owners: vec![], ..(*directory.unwrap()).clone() }));
        assert_eq!("No longer on your tailnet · linux", left(&w));
        // This computer's is still its own, with no button to offer.
        open(&mut w, "me");
        w.vpn.ts_devices = None;
        let d = w.view().device.unwrap();
        assert_eq!(("Waiting for Tailscale… · linux · This computer", "", ""), (&*d.about, &*d.send, &*d.ping));
    }

    /// Receiving files is on until switched off, whether unbraid is on or not, and there only with Tailscale.
    #[test]
    fn the_receive_switch() {
        let mut w = world();
        w.vpn = VpnState::default();
        let switch = |w: &mut World| on_tailscale(w).into_iter().find(|r| r.act == Act::Receive);
        let on = switch(&mut w).unwrap();
        assert_eq!((End::Toggle, true), (on.end, on.checked));
        w.setup = set_receiving(&w.setup, false);
        let off = switch(&mut w).unwrap();
        assert!(!off.checked && off.sub.starts_with("Off"));
        w.setup = set_receiving(&w.setup, true);
        assert_eq!(Some(on), switch(&mut w));
        w.setup.home.tailscale = false;
        assert_eq!(None, switch(&mut w));
    }
}
