//! The tailnet's devices, from Tailscale's status: how each is named, whose it is, and what the Devices page, the exit
//! lists and the command line show of them.

use crate::engine_api::daemon::{TailscaleEndpointStatus, TailscalePeer};
use crate::vpn::TsNode;
use regex::Regex;
use std::cmp::Reverse;
use std::sync::LazyLock;

/// A member with no login and no display name: still listed, under a label of its own.
const OTHER: &str = "Other devices";

/// One device as it is shown.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TsDevice {
    pub id: String,
    pub name: String,
    /// The host name it gives itself.
    pub host: String,
    /// This computer.
    pub me: bool,
    /// Its full MagicDNS name, without the final dot; empty when it has none, as its addresses are.
    pub dns: String,
    pub ipv4: String,
    pub ipv6: String,
    pub os: String,
    pub online: bool,
    /// Its sign-in ran out: it reaches nothing until someone signs in on it again.
    pub expired: bool,
    pub exit_option: bool,
    /// Epoch seconds; 0 when Tailscale doesn't say.
    pub last_seen: i64,
    /// Tailscale lets files be sent to it. Whether it is on, or takes them, is another matter.
    pub takes_files: bool,
    /// Whose it is, when it is another member's: by Tailscale's own user data, never a name the device gives itself.
    pub shared_from: Option<String>,
    /// NetBird's word for how it stands, in place of online or offline.
    pub status: Option<&'static str>,
}

impl TsDevice {
    /// The address it is pinged at.
    pub fn ip(&self) -> &str {
        if self.ipv4.is_empty() { &self.ipv6 } else { &self.ipv4 }
    }
}

/// One member's devices, under the name they are listed by.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TsOwner {
    pub label: String,
    pub devices: Vec<TsDevice>,
}

/// A running tailnet: this computer, and everyone's other devices.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TsDirectory {
    pub me: Option<TsDevice>,
    pub owners: Vec<TsOwner>,
}

impl TsDirectory {
    /// The devices other than this computer, as listed.
    pub fn others(&self) -> impl Iterator<Item = &TsDevice> + Clone {
        self.owners.iter().flat_map(|o| &o.devices)
    }

    /// The device with Tailscale ID `id`, this computer too.
    pub fn device(&self, id: &str) -> Option<&TsDevice> {
        self.me.iter().chain(self.others()).find(|d| d.id == id)
    }
}

/// What a device or member is called, without the invisible and direction-changing characters that could pass it off as
/// another: a device picks its own host name.
pub fn label(raw: &str) -> String {
    static HIDDEN: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]").unwrap());
    let short: String = raw.chars().take(128).collect();
    HIDDEN.replace_all(&short, "").trim().into()
}

/// The name `p` is shown by: the first label of its MagicDNS name, which the admin console gives it, so a renamed device
/// shows its new name; else the host name it gives itself.
fn shown_name(p: &TailscalePeer) -> String {
    let console = label(p.dns_name.split('.').next().unwrap_or_default());
    if console.is_empty() { label(&p.host_name) } else { console }
}

/// The peers `pick` takes, as the exit lists and the command line know them, by name.
fn nodes(ep: &TailscaleEndpointStatus, pick: fn(&TailscalePeer) -> bool) -> Vec<TsNode> {
    let peers = ep.user_groups.iter().flat_map(|g| &g.peers);
    let mut nodes: Vec<TsNode> = peers
        .filter(|p| pick(p) && !p.tailscale_i_ps.is_empty())
        .map(|p| TsNode {
            name: shown_name(p),
            ip: p.tailscale_i_ps[0].clone(),
            online: p.online,
            id: p.stable_id.clone(),
            dns: p.dns_name.trim().trim_end_matches('.').into(),
            host: p.host_name.clone(),
        })
        .collect();
    nodes.sort_by_key(|n| n.name.to_lowercase());
    nodes
}

/// The devices that offer themselves as exit nodes.
pub fn exit_nodes(ep: &TailscaleEndpointStatus) -> Vec<TsNode> {
    nodes(ep, |p| p.exit_node_option && !p.expired)
}

/// The devices files can be sent to: as Tailscale says, but none it hides from this computer, or can't name yet.
pub fn send_targets(ep: &TailscaleEndpointStatus) -> Vec<TsNode> {
    nodes(ep, |p| p.can_receive_files && listed(p))
}

/// Left out are peers known only because something was shared with their owner, which Tailscale's own apps hide too, and
/// one that is still settling during a change and has no ID yet.
fn listed(p: &TailscalePeer) -> bool {
    !p.sharee_node && !p.stable_id.trim().is_empty()
}

fn device(p: &TailscalePeer) -> TsDevice {
    let ip = |v6: bool| p.tailscale_i_ps.iter().find(|ip| ip.contains(':') == v6).cloned().unwrap_or_default();
    TsDevice {
        id: p.stable_id.clone(),
        name: shown_name(p),
        host: p.host_name.clone(),
        me: false,
        dns: p.dns_name.trim().trim_end_matches('.').into(),
        ipv4: ip(false),
        ipv6: ip(true),
        os: label(&p.os),
        online: p.online && !p.expired,
        expired: p.expired,
        exit_option: p.exit_node_option && !p.expired,
        last_seen: p.last_seen,
        takes_files: p.can_receive_files,
        shared_from: None,
        status: None,
    }
}

/// Every device by its owner, the one with the most first; none unless Tailscale runs. This computer is never one of the
/// others.
pub fn directory(ep: &TailscaleEndpointStatus) -> Option<TsDirectory> {
    if ep.backend_state != "Running" {
        return None;
    }
    let me = ep.self_.as_ref().filter(|p| !p.stable_id.trim().is_empty());
    let is_me = |p: &TailscalePeer| me.is_some_and(|m| m.stable_id == p.stable_id);
    let other = |p: &&TailscalePeer| listed(p) && !is_me(p);
    // The engine doesn't say whose this computer is: the member it is listed under, else the one a personal tailnet is
    // named after. Neither known, every owner is named if there are several: none is ever hidden.
    let (groups, tailnet) = (&ep.user_groups, ep.network_name.trim());
    let mine = groups.iter().position(|g| g.peers.iter().any(is_me)).or_else(|| {
        groups.iter().position(|g| !tailnet.is_empty() && g.login_name.to_lowercase() == tailnet.to_lowercase())
    });
    let several = groups.iter().filter(|g| g.peers.iter().any(|p| other(&p))).count() > 1;
    let mut owners: Vec<TsOwner> = vec![];
    for (i, g) in groups.iter().enumerate() {
        let name = label(if g.login_name.is_empty() { &g.display_name } else { &g.login_name });
        let name = if name.is_empty() { OTHER.to_string() } else { name };
        let from = ((mine.is_some() || several) && mine != Some(i)).then(|| name.clone());
        let mut devices: Vec<TsDevice> =
            g.peers.iter().filter(other).map(|p| TsDevice { shared_from: from.clone(), ..device(p) }).collect();
        devices.sort_by_cached_key(|d| (!d.online, d.name.to_lowercase()));
        if !devices.is_empty() {
            owners.push(TsOwner { label: name, devices });
        }
    }
    owners.sort_by_cached_key(|o| (Reverse(o.devices.len()), o.label.clone()));
    // Its own entry may say otherwise, but Tailscale runs here.
    Some(TsDirectory { me: me.map(|p| TsDevice { me: true, online: true, ..device(p) }), owners })
}

/// Whether `d` answers a search for `query`: its name, its MagicDNS name or an address. An empty one finds everything.
pub fn matches(d: &TsDevice, query: &str) -> bool {
    let q = query.trim().to_lowercase();
    [&d.name, &d.dns, &d.ipv4, &d.ipv6].iter().any(|t| t.to_lowercase().contains(&q))
}

/// How long ago `last_seen` was (both epoch seconds); none when Tailscale doesn't say.
pub fn seen(last_seen: i64, now: i64) -> Option<String> {
    if last_seen <= 0 {
        return None;
    }
    Some(match (now - last_seen).max(0) {
        ..120 => "seen just now".into(),
        s @ ..3600 => format!("seen {} min ago", s / 60),
        s @ ..172_800 => format!("seen {} h ago", s / 3600),
        s => format!("seen {} days ago", s / 86_400),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine_api::daemon::TailscaleUserGroup;

    /// A device whose sign-in ran out reaches nothing, whatever Tailscale last heard of it.
    #[test]
    fn an_expired_device_is_no_exit_and_not_online() {
        let old = TailscalePeer { expired: true, exit_node_option: true, online: true, ..peer("n9", "old") };
        let new = TailscalePeer { exit_node_option: true, ..peer("n8", "new") };
        let d = device(&old);
        assert_eq!((true, false, false), (d.expired, d.online, d.exit_option));
        let ep = TailscaleEndpointStatus {
            user_groups: vec![TailscaleUserGroup { peers: vec![old, new], ..Default::default() }],
            ..Default::default()
        };
        assert_eq!(vec!["n8"], exit_nodes(&ep).iter().map(|n| n.id.as_str()).collect::<Vec<_>>());
    }

    fn peer(id: &str, name: &str) -> TailscalePeer {
        TailscalePeer {
            stable_id: id.into(),
            host_name: name.into(),
            dns_name: format!("{name}.example.ts.net."),
            tailscale_i_ps: vec!["100.64.0.1".into()],
            ..Default::default()
        }
    }

    fn online(p: TailscalePeer) -> TailscalePeer {
        TailscalePeer { online: true, ..p }
    }

    fn sharee(p: TailscalePeer) -> TailscalePeer {
        TailscalePeer { sharee_node: true, ..p }
    }

    fn group(login: &str, peers: &[TailscalePeer]) -> TailscaleUserGroup {
        TailscaleUserGroup { login_name: login.into(), peers: peers.to_vec(), ..Default::default() }
    }

    fn status(me: Option<TailscalePeer>, groups: &[TailscaleUserGroup], tailnet: &str) -> TailscaleEndpointStatus {
        TailscaleEndpointStatus {
            backend_state: "Running".into(),
            self_: me,
            user_groups: groups.to_vec(),
            network_name: tailnet.into(),
            ..Default::default()
        }
    }

    fn names(o: &TsOwner) -> Vec<&str> {
        o.devices.iter().map(|d| d.name.as_str()).collect()
    }

    fn whose(d: &TsDirectory) -> Vec<Option<&str>> {
        d.others().map(|d| d.shared_from.as_deref()).collect()
    }

    #[test]
    fn only_a_running_tailnet_has_a_directory() {
        assert_eq!(Some(TsDirectory::default()), directory(&status(None, &[], "")));
        for state in ["", "NoState", "NeedsLogin", "Starting", "Stopped", "NeedsMachineAuth"] {
            let ep = status(Some(peer("me", "laptop")), &[group("ana", &[peer("pc", "pc")])], "tail");
            assert_eq!(None, directory(&TailscaleEndpointStatus { backend_state: state.into(), ..ep }), "{state}");
        }
    }

    /// The bigger owner comes first; a peer known only through a share is hidden, and this computer is no other's.
    #[test]
    fn devices_are_grouped_by_owner() {
        let me = peer("me", "laptop");
        let ana = [me.clone(), peer("mac", "mac"), online(peer("pc", "pc")), sharee(peer("lent", "lent"))];
        let d =
            directory(&status(Some(me), &[group("", &[peer("nas", "nas")]), group("ana@x.com", &ana)], "t")).unwrap();
        assert_eq!(vec!["ana@x.com", OTHER], d.owners.iter().map(|o| o.label.as_str()).collect::<Vec<_>>());
        assert_eq!((vec!["pc", "mac"], vec!["nas"]), (names(&d.owners[0]), names(&d.owners[1])));
        assert_eq!((3, Some("laptop")), (d.others().count(), d.me.as_ref().map(|m| m.name.as_str())));
        assert!(
            d.me.as_ref().is_some_and(|m| m.me && m.online) && !d.others().any(|o| o.me),
            "online, whatever it says"
        );
        assert_eq!(["me", "nas"], ["me", "nas"].map(|id| d.device(id).unwrap().id.as_str()));
        assert_eq!([None, None], ["lent", ""].map(|id| d.device(id)));
    }

    /// One still settling during a change has no ID: two of them would be one to the page. The exit lists go by address.
    #[test]
    fn devices_without_an_id_are_left_out() {
        let alpha = TailscalePeer { exit_node_option: true, can_receive_files: true, ..peer("a", "Alpha") };
        let ghost = TailscalePeer { exit_node_option: true, can_receive_files: true, ..peer("", "ghost") };
        let ep =
            status(Some(peer("", "laptop")), &[group("ana", &[ghost.clone(), ghost, peer("pc", "pc"), alpha])], "");
        let d = directory(&ep).unwrap();
        assert_eq!((vec!["Alpha", "pc"], None), (names(&d.owners[0]), d.me));
        assert_eq!(3, exit_nodes(&ep).len());
        assert_eq!(vec!["a"], send_targets(&ep).into_iter().map(|n| n.id).collect::<Vec<_>>());
    }

    /// By their first address, sorted by name whatever its case; one without an address, or offering nothing, isn't one.
    #[test]
    fn exit_nodes_are_sorted_by_name() {
        let exit = |p| TailscalePeer { exit_node_option: true, ..p };
        let ips = |p, ips: &[&str]| TailscalePeer { tailscale_i_ps: ips.iter().map(|s| s.to_string()).collect(), ..p };
        let peers = [
            exit(peer("z", "Zulu")),
            exit(ips(peer("a", "Alpha"), &["100.64.0.2", "fd7a::2"])),
            exit(TailscalePeer { host_name: String::new(), ..peer("b", "beta") }),
            exit(ips(peer("c", "carol"), &[])),
            peer("d", "Delta"),
        ];
        let nodes = exit_nodes(&status(None, &[group("ana", &peers)], ""));
        assert_eq!(vec!["Alpha", "beta", "Zulu"], nodes.iter().map(|n| n.name.as_str()).collect::<Vec<_>>());
        assert_eq!(("100.64.0.2", "Alpha.example.ts.net"), (nodes[0].ip.as_str(), nodes[0].dns.as_str()));
    }

    #[test]
    fn addresses_and_names_are_told_apart() {
        let both = TailscalePeer {
            host_name: String::new(),
            tailscale_i_ps: vec!["fd7a::5".into(), "100.64.0.5".into()],
            ..peer("p", "phone")
        };
        let d = device(&both);
        assert_eq!(["phone", "phone.example.ts.net", "100.64.0.5", "fd7a::5"], [&d.name, &d.dns, &d.ipv4, &d.ipv6]);
        assert_eq!("100.64.0.5", d.ip());
        let bare = TailscalePeer { dns_name: "  ".into(), tailscale_i_ps: vec![], ..peer("q", "quiet") };
        let d = device(&bare);
        assert_eq!(["quiet", "", "", "", ""], [&d.name, &d.dns, &d.ipv4, &d.ipv6, d.ip()]);
        assert_eq!("fd7a::1", device(&TailscalePeer { tailscale_i_ps: vec!["fd7a::1".into()], ..bare }).ip());
    }

    /// A device renamed in the admin console has that name everywhere, not the host name it reports.
    #[test]
    fn renamed_devices_show_their_console_name() {
        let at = |id: &str, dns: &str| TailscalePeer {
            dns_name: dns.into(),
            exit_node_option: true,
            can_receive_files: true,
            online: true,
            ..peer(id, "unbraid")
        };
        let peers = [at("1", "office-phone.example.ts.net."), at("2", "unbraid-1.example.ts.net."), at("3", " ")];
        let ep = status(None, &[group("ana", &peers)], "");
        let want = vec!["office-phone", "unbraid", "unbraid-1"];
        assert_eq!(want, names(&directory(&ep).unwrap().owners[0]));
        for list in [exit_nodes(&ep), send_targets(&ep)] {
            assert_eq!(want, list.iter().map(|n| n.name.as_str()).collect::<Vec<_>>());
            assert!(list.iter().all(|n| n.host == "unbraid"));
        }
    }

    #[test]
    fn search_finds_names_and_addresses() {
        let d = TsDevice {
            name: "Pixel".into(),
            dns: "pixel.tail.ts.net".into(),
            ipv4: "100.64.0.7".into(),
            ipv6: "fd7a::7".into(),
            ..Default::default()
        };
        for q in ["", " ", "pix", " Pix ", "TAIL.TS", "0.7", "::7"] {
            assert!(matches(&d, q), "{q:?}");
        }
        assert!(!matches(&d, "laptop"));
        assert!(!matches(&TsDevice { name: "naked".into(), ..Default::default() }, "100.64"));
    }

    #[test]
    fn last_seen_reads_in_plain_words() {
        let now = 1_000_000;
        assert_eq!(None, seen(0, now)); // Tailscale doesn't say
        for (ago, want) in [
            (0, "seen just now"),
            (-60, "seen just now"), // a clock set back
            (119, "seen just now"),
            (120, "seen 2 min ago"),
            (3_599, "seen 59 min ago"),
            (3_600, "seen 1 h ago"),
            (47 * 3_600, "seen 47 h ago"),
            (48 * 3_600, "seen 2 days ago"),
        ] {
            assert_eq!(Some(want), seen(now - ago, now).as_deref());
        }
    }

    /// Files go to whom Tailscale says, other members' devices too; never to one it hides, or can't name.
    #[test]
    fn files_go_where_tailscale_says() {
        let p = |id: &str, can| TailscalePeer { can_receive_files: can, ..peer(id, id) };
        let mine = [p("own", true), p("off", false), sharee(p("lent", true)), p("", true)];
        let ep = status(Some(p("me", true)), &[group("ana", &mine), group("bob", &[p("granted", true)])], "");
        assert_eq!(vec!["granted", "own"], send_targets(&ep).into_iter().map(|n| n.id).collect::<Vec<_>>());
        let d = directory(&ep).unwrap();
        assert_eq!([Some(true), Some(false)], ["own", "off"].map(|id| d.device(id).map(|d| d.takes_files)));
    }

    #[test]
    fn names_show_no_invisible_characters() {
        assert_eq!("laptop", label("lap\u{202E}top\u{200B}"));
        assert_eq!("a b", label(" a\u{2028} b\n"));
        assert_eq!(128, label(&"x".repeat(1_000_000)).len());
        let ro = TailscalePeer { dns_name: "Ro\u{202E}bin.ts.net.".into(), ..peer("2", "x") };
        let me = peer("1", "mine");
        let ep = status(Some(me.clone()), &[group("me@x", &[me]), group("co\u{200B}worker@x", &[ro])], "tn");
        let o = &directory(&ep).unwrap().owners[0];
        assert_eq!(("coworker@x", vec!["Robin"]), (o.label.as_str(), names(o)));
        assert_eq!(Some("coworker@x"), o.devices[0].shared_from.as_deref());
    }

    /// The user's own devices are never called shared; whose this computer is unknown, several owners are all named.
    #[test]
    fn other_members_devices_say_whose_they_are() {
        let (me, x, y) = (peer("1", "a"), peer("2", "laptop"), peer("3", "laptop-1"));
        let listed = [group("me", &[me.clone(), x.clone()])];
        assert_eq!(vec![None], whose(&directory(&status(Some(me.clone()), &listed, "t")).unwrap()));
        assert_eq!(vec![None], whose(&directory(&status(None, &[group("x", std::slice::from_ref(&y))], "t")).unwrap()));
        // The engine may list this computer apart from its member's devices.
        let two = [group("me@x", &[x]), group("co@x", &[y])];
        let both = directory(&status(Some(me.clone()), &two, "org.example")).unwrap();
        assert_eq!(vec![Some("co@x"), Some("me@x")], whose(&both));
        assert_eq!(vec![None], whose(&directory(&status(Some(me.clone()), &two[..1], "org.example")).unwrap()));
        // A personal tailnet has its member's name.
        let own = directory(&status(Some(me), &two, "Me@x")).unwrap();
        assert_eq!(vec![Some("co@x"), None], whose(&own));
    }
}
