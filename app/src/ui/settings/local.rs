//! Local & home access: the local network, the home tunnel, and the home subnets and domains through Tailscale.

use super::netbird::netbird_hub_sub;
use super::*;
use crate::auto_switch::{WIFI_NAME, wifi_full};
use crate::compiler::{canonical, destinations, home_cidrs, is_private, lan_cidrs, pauses};
use crate::model::{MAX_WIFI_RULES, WIFI};
use crate::ui::profiles::NEEDS_NM;
use regex::Regex;
use std::sync::LazyLock;

/// The file choosers' titles: the home tunnel's config.
pub const PICK_HOME_CONFIG: &str = "Choose your router's WireGuard config";

pub(super) fn local_page(i: &Inputs) -> (Vec<Group>, Vec<Dialog>) {
    let s = i.setup;
    let h = &s.home;
    let status = if h.tailscale { tailscale_sub(h, i.vpn) } else { "Off".into() };
    let wg = match &h.wg {
        Some(w) => {
            row("Home WireGuard tunnel", format!("{} · {}", w.name, w.endpoint)).end(End::Remove).value("wgremove")
        }
        None => row("Home WireGuard tunnel", "Not set up · import your router's .conf").end(End::Chevron),
    };
    let mut home = vec![
        row("Through Tailscale", status).act(Act::Open, "tailscale").icon(Glyph::Hub).end(End::Chevron),
        row("Through NetBird", netbird_hub_sub(s, i.vpn)).act(Act::Open, "netbird").icon(Glyph::Hub).end(End::Chevron),
        wg.act(Act::HomeConfig, "").icon(Glyph::Tunnel),
    ];
    if h.wg.is_some() {
        let (sub, problem) = trusted_wifi(h, i.vpn.phase, i.network, i.paused_on);
        home.push(Row {
            cta: problem,
            ..row("Pause on trusted Wi-Fi", sub).act(Act::Open, "trusted").icon(Glyph::Wifi).end(End::Chevron)
        });
    }
    let subnets = [h.subnets.as_slice(), h.domains.as_slice()].concat().join(", ");
    let mut groups = vec![
        group(
            "This network",
            vec![
                row("Local network bypasses the VPN", "Printers, casting and NAS on this network stay reachable")
                    .act(Act::Lan, "")
                    .icon(Glyph::Lan)
                    .switch(s.prefs.lan),
            ],
        ),
        Group {
            error: i.wg_error.unwrap_or_default().into(),
            caption:
                "Reach home from anywhere through Tailscale, NetBird, or a WireGuard tunnel to your router (e.g. a FRITZ!Box)."
                    .into(),
            ..group("Home, from anywhere", home)
        },
    ];
    let line = format!(
        "{} · a WireGuard tunnel uses its own config's ranges",
        if subnets.is_empty() { "None" } else { &subnets }
    );
    groups.extend(advanced(
        format!("Through Tailscale: {}", if subnets.is_empty() { "none" } else { &subnets }),
        vec![
            row("Home subnets and domains through Tailscale", line)
                .act(Act::Dialog, "subnets")
                .icon(Glyph::Router)
                .end(End::Chevron),
        ],
    ));
    let remove = prompt(
        "wgremove",
        "Remove the home tunnel?",
        format!("{APP} forgets this tunnel's config and key. To use it again you need your router's .conf file."),
        row("Remove", "").act(Act::RemoveHome, "").danger(),
    );
    let subnets = Dialog {
        inputs: vec![input("", "192.168.178.0/24, corp.example.com", subnets)],
        hint: "Separate several with commas.".into(),
        error: "Private ranges only, in CIDR notation, e.g. 192.168.178.0/24".into(),
        ..prompt(
            "subnets",
            "Through Tailscale",
            "Every app reaches these through your tailnet. A domain covers the names under it.",
            row("Save", "").act(Act::Subnets, ""),
        )
    };
    (groups, vec![subnets, remove])
}

/// Where the pause on trusted Wi-Fi stands now: the line over the state, the state, what follows from it, and whether
/// something is in the way.
struct Pause {
    label: &'static str,
    title: String,
    text: String,
    problem: bool,
}

fn pause(h: &Home, phase: Phase, now: &Status, paused_on: Option<&str>) -> Pause {
    let net = now.net.as_ref();
    let wifi = net.filter(|n| n.kind == Some(WIFI));
    let p = |label, title: &str, text: &str| Pause { label, title: title.into(), text: text.into(), problem: false };
    const STAYS: &str = "Home tunnel stays on";
    const IN_USE: &str = "Home tunnel in use";
    let kept = h.wg.as_ref().is_some_and(|w| home_cidrs(w).len() > lan_cidrs(w).len());
    match wifi.and_then(|n| n.name.as_deref()) {
        _ if !h.pause_on_wifi => p(
            "Before you turn it on",
            "On Wi-Fi you choose, home devices are reached directly",
            "The rest of the VPN stays on. Another network can copy a trusted name: if this computer joins it, the home \
             tunnel pauses there too.",
        ),
        _ if now.missing => Pause {
            problem: true,
            ..p(
                STAYS,
                "NetworkManager is needed",
                &format!("{NEEDS_NM} without it {APP} can't read the Wi-Fi's name, so it never pauses."),
            )
        },
        _ if phase != Phase::On => p(
            "Not connected",
            "Nothing is routed right now",
            "The home tunnel isn't running. Your trusted Wi-Fi list is kept for when you connect.",
        ),
        _ if kept && !pauses(h) => p(
            STAYS,
            "Its addresses stay in the tunnel",
            "They are all in Tailscale's range (100.64.0.0/10), which no Wi-Fi is the home of.",
        ),
        _ if let Some(on) = paused_on => p(
            "Home tunnel paused",
            &format!("On {on}"),
            &format!(
                "Home devices are reached directly{}. This traffic counts as Direct in Stats. The rest of the VPN stays \
                 on.",
                if kept { ", but for addresses in 100.64.0.0/10, which stay in the tunnel" } else { "" }
            ),
        ),
        Some(name) if wifi.is_some_and(|n| !n.secure) => Pause {
            problem: h.trusted_wifi.iter().any(|t| t == name),
            ..p(
                STAYS,
                "This Wi-Fi isn't secure enough",
                &format!(
                    "{APP} pauses only on Wi-Fi protected by WPA2 or newer. Another network could copy this one's name."
                ),
            )
        },
        _ if h.trusted_wifi.is_empty() => {
            p(IN_USE, "No trusted Wi-Fi yet", "Add one below. On it, home devices are reached directly.")
        }
        _ if net.is_none() => {
            p("No network", "No connection right now", "Home goes through the tunnel once you're online.")
        }
        _ if wifi.is_none() => p(IN_USE, "Not on Wi-Fi", "Home goes through the tunnel: only Wi-Fi can be trusted."),
        Some(name) if !h.trusted_wifi.iter().any(|t| t == name) => {
            p(IN_USE, &format!("{name} isn't on your list"), "Home goes through the tunnel, as everywhere else.")
        }
        _ => Pause {
            problem: true,
            ..p(
                STAYS,
                "Can't verify this Wi-Fi",
                &format!(
                    "The connection is changing, or another VPN carries this computer's traffic. {APP} pauses only when \
                     it is sure."
                ),
            )
        },
    }
}

/// The pause on trusted Wi-Fi in a line, and whether something is in the way.
pub fn trusted_wifi(h: &Home, phase: Phase, now: &Status, paused_on: Option<&str>) -> (String, bool) {
    let now = pause(h, phase, now, paused_on);
    let line = match (h.trusted_wifi.len(), paused_on) {
        _ if !h.pause_on_wifi => "Off".into(),
        _ if now.problem => now.title,
        (_, Some(on)) => format!("Paused on {on}"),
        (0, _) => "On · No trusted Wi-Fi yet".into(),
        (1, _) => "On · 1 network".into(),
        (n, _) => format!("On · {n} networks"),
    };
    (line, now.problem)
}

pub(super) fn trusted_page(i: &Inputs) -> (Vec<Group>, Vec<Dialog>) {
    let h = &i.setup.home;
    let now = pause(h, i.vpn.phase, i.network, i.paused_on);
    let mut groups = vec![
        group(now.label, vec![row(now.title, now.text).icon(Glyph::Wifi)]),
        group("", vec![row("Pause on trusted Wi-Fi", "").act(Act::PauseWifi, "").switch(h.pause_on_wifi)]),
    ];
    if !h.pause_on_wifi {
        return (groups, vec![]);
    }
    let trusted: Vec<Row> = h
        .trusted_wifi
        .iter()
        .map(|n| {
            row(n, if i.paused_on == Some(n) { "You're on it now" } else { "" })
                .end(End::Remove)
                .value(format!("distrust:{n}"))
        })
        .collect();
    let none = if trusted.is_empty() { "None yet. Nothing is paused until you add one." } else { "" };
    groups.push(Group { caption: none.into(), ..group("Trusted Wi-Fi", trusted) });
    let add = row("Add the Wi-Fi I'm on now", "").icon(Glyph::Wifi);
    let add = match i.network.wifi() {
        Err(why) => Row { sub: why.into(), ..add },
        Ok(n) if h.trusted_wifi.iter().any(|t| t == n) => Row { sub: "Already trusted".into(), ..add },
        Ok(n) => Row { sub: n.into(), cta: true, ..add }.act(Act::TrustWifi, n),
    };
    groups.push(if h.trusted_wifi.len() < MAX_WIFI_RULES {
        group("", vec![add, row("Type a name", "").act(Act::Dialog, "wifi").end(End::Chevron)])
    } else {
        caption(wifi_full())
    });
    let typed = Dialog {
        inputs: vec![input("Wi-Fi name", "", "")],
        hint: "Exactly as the network shows it, capitals included.".into(),
        error: "1 to 32 bytes, exactly as the network shows it, capitals included.".into(),
        ..prompt("wifi", "Type a Wi-Fi name", "", row("Add", "").act(Act::TrustWifi, ""))
    };
    let remove = h.trusted_wifi.iter().map(|n| {
        prompt(
            format!("distrust:{n}"),
            format!("Stop trusting {n}?"),
            "Home goes through the tunnel there again.",
            row("Remove", "").act(Act::DistrustWifi, n).danger(),
        )
    });
    (groups, std::iter::once(typed).chain(remove).collect())
}

static OCTET: &str = r"(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)";
static CIDR: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(&format!(r"^{OCTET}(\.{OCTET}){{3}}/([12]?\d|3[0-2])$")).unwrap());

/// The home subnets and domains typed for Tailscale, as they're saved: subnets as each range's own start, domains as
/// [`destinations`] writes them, once each. None while one is neither a private range in CIDR notation nor a domain.
/// Empty clears them.
pub fn home_subnets(text: &str) -> Option<(Vec<String>, Vec<String>)> {
    let l: Vec<&str> = text.split([',', ' ', '\t', '\n', '\r']).filter(|t| !t.is_empty()).collect();
    let (nets, names): (Vec<&str>, Vec<&str>) =
        l.into_iter().partition(|c| c.chars().all(|x| x.is_ascii_digit() || x == '.' || x == '/'));
    if nets.iter().any(|c| !CIDR.is_match(c) || !is_private(c)) {
        return None;
    }
    let subnets = nets.into_iter().filter_map(canonical).collect::<indexmap::IndexSet<_>>();
    Some((subnets.into_iter().collect(), destinations(&names.join(" "))?))
}

pub fn set_lan(s: &Setup, on: bool) -> Setup {
    let mut s = s.clone();
    s.prefs.lan = on;
    s
}

pub fn remove_home_wg(s: &Setup) -> Setup {
    let mut s = s.clone();
    s.home.wg = None;
    s
}

pub fn set_pause_on_wifi(s: &Setup, on: bool) -> Setup {
    let mut s = s.clone();
    s.home.pause_on_wifi = on && s.home.wg.is_some();
    s
}

/// Trusts the Wi-Fi called `name`. What is wrong when it can't be.
pub fn trust_wifi(s: &Setup, name: &str) -> Result<Setup, String> {
    let mut s = s.clone();
    if !s.home.trusted_wifi.iter().any(|t| t == name) {
        if !wifi_name(name) {
            return Err(WIFI_NAME.into());
        }
        if s.home.trusted_wifi.len() >= MAX_WIFI_RULES {
            return Err(wifi_full());
        }
        s.home.trusted_wifi.push(name.into());
    }
    Ok(s)
}

pub fn distrust_wifi(s: &Setup, name: &str) -> Setup {
    let mut s = s.clone();
    s.home.trusted_wifi.retain(|t| t != name);
    s
}

/// Saves the home subnets typed; none while they aren't [`valid`].
pub fn set_subnets(s: &Setup, text: &str) -> Option<Setup> {
    let mut s = s.clone();
    (s.home.subnets, s.home.domains) = home_subnets(text)?;
    Some(s)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{CABLE, Home};
    use crate::networks::Net;
    use crate::ui::settings::tests::World;

    /// The home tunnel's Remove button opens a question; only its yes removes the tunnel.
    #[test]
    fn removing_the_home_tunnel_asks_first() {
        let mut w = World::new().at(&["local"]);
        w.setup.home = Home { wg: w.setup.routes[3].wg.clone(), ..Home::default() };
        let v = w.view();
        let row = &v.groups[1].rows[2];
        assert_eq!((End::Remove, Act::HomeConfig), (row.end, row.act), "a click still picks another config");
        let ask = v.dialogs.iter().find(|d| d.key == row.value).expect("its question");
        assert_eq!(
            ("Remove the home tunnel?", Act::RemoveHome, true),
            (ask.title.as_str(), ask.confirm.act, ask.confirm.danger)
        );
        assert_eq!(None, remove_home_wg(&w.setup).home.wg);
    }

    /// Home subnets: private ranges in CIDR notation only, saved as each range's start, once; domains beside them.
    #[test]
    fn home_subnets_typed() {
        assert_eq!(
            Some((vec!["192.168.178.0/24".to_string(), "10.0.0.0/8".to_string()], vec![])),
            home_subnets("192.168.178.7/24, 10.1.2.3/8 192.168.178.0/24")
        );
        assert_eq!(Some((vec![], vec![])), home_subnets(" "));
        assert_eq!(None, home_subnets("8.8.8.0/24"));
        assert_eq!(None, home_subnets("192.168.1.0"));
        assert_eq!(None, home_subnets("192.168.1.0/33"));
        let s = set_subnets(&Setup::default(), "192.168.178.1/24 Corp.Example.com").unwrap();
        assert_eq!(vec!["192.168.178.0/24".to_string()], s.home.subnets);
        assert_eq!(vec!["corp.example.com".to_string()], s.home.domains);
        assert_eq!(None, home_subnets("192.168.178.0/24 internal"), "a domain of one label");
    }

    fn wifi(name: Option<&str>, secure: bool) -> Status {
        let net = Net { id: "1".into(), kind: Some(WIFI), name: name.map(String::from), secure, ..Net::default() };
        Status { missing: false, net: Some(net) }
    }

    /// Connected, with a home tunnel that pauses on `trusted`.
    fn paused(trusted: &[&str]) -> World {
        let mut w = World::new().at(&["local", "trusted"]);
        w.vpn.phase = Phase::On;
        let trusted_wifi = trusted.iter().map(|n| n.to_string()).collect();
        w.setup.home = Home { wg: w.setup.routes[3].wg.clone(), pause_on_wifi: true, trusted_wifi, ..Home::default() };
        w
    }

    /// The page says where the pause stands on this network, and why it doesn't pause where it could be expected to.
    #[test]
    fn where_the_pause_stands() {
        let stands = |w: &World| {
            let v = w.view();
            (v.groups[0].label.clone(), v.groups[0].rows[0].title.clone())
        };
        let is = |label: &str, title: &str| (label.to_string(), title.to_string());
        let mut w = paused(&["My house"]);
        assert_eq!(is("No network", "No connection right now"), stands(&w));
        w.network = wifi(Some("My house"), true);
        assert_eq!(is("Home tunnel stays on", "Can't verify this Wi-Fi"), stands(&w), "the engine wasn't told yet");
        w.paused_on = Some("My house".into());
        assert_eq!(is("Home tunnel paused", "On My house"), stands(&w));
        w.paused_on = None;
        w.network = wifi(Some("My house"), false);
        assert_eq!(is("Home tunnel stays on", "This Wi-Fi isn't secure enough"), stands(&w));
        w.network = wifi(Some("Cafe"), true);
        assert_eq!(is("Home tunnel in use", "Cafe isn't on your list"), stands(&w));
        w.network = Status { missing: false, net: Some(Net { kind: Some(CABLE), ..Net::default() }) };
        assert_eq!(is("Home tunnel in use", "Not on Wi-Fi"), stands(&w));
        w.network = Status { missing: true, net: None };
        assert_eq!(is("Home tunnel stays on", "NetworkManager is needed"), stands(&w));
        w.vpn.phase = Phase::Paused;
        w.network = wifi(Some("My house"), true);
        assert_eq!(is("Not connected", "Nothing is routed right now"), stands(&w));
        w.setup.home.pause_on_wifi = false;
        assert_eq!("Before you turn it on", stands(&w).0);
        assert_eq!(2, w.view().groups.len(), "no list while it is off");
    }

    /// A home tunnel's addresses in Tailscale's range never go to the Wi-Fi: with others it says so, and with none it says
    /// that it stays on.
    #[test]
    fn the_pause_keeps_tailscales_range() {
        let mut w = paused(&["My house"]);
        w.network = wifi(Some("My house"), true);
        w.paused_on = Some("My house".into());
        let mut on = |nets: &[&str]| {
            w.setup.home.wg.as_mut().unwrap().allowed_ips = nets.iter().map(|n| n.to_string()).collect();
            let v = w.view();
            (v.groups[0].label.clone(), v.groups[0].rows[0].title.clone(), v.groups[0].rows[0].sub.clone())
        };
        let (label, _, text) = on(&["192.168.1.0/24"]);
        assert!(label == "Home tunnel paused" && !text.contains("100.64"), "{text}");
        let (label, _, text) = on(&["192.168.1.0/24", "100.80.0.0/16"]);
        assert!(label == "Home tunnel paused" && text.contains("but for addresses in 100.64.0.0/10"), "{text}");
        let (label, title, _) = on(&["100.80.0.0/16"]);
        assert_eq!(("Home tunnel stays on", "Its addresses stay in the tunnel"), (label.as_str(), title.as_str()));
    }

    /// The line on Local network: how many are trusted, where it is paused, or what is in the way.
    #[test]
    fn the_pause_in_a_line() {
        let line = |w: &World| trusted_wifi(&w.setup.home, w.vpn.phase, &w.network, w.paused_on.as_deref());
        let is = |text: &str, problem| (text.to_string(), problem);
        let mut w = paused(&[]);
        assert_eq!(is("On · No trusted Wi-Fi yet", false), line(&w));
        w = paused(&["My house"]);
        assert_eq!(is("On · 1 network", false), line(&w));
        w.network = wifi(Some("My house"), true);
        w.paused_on = Some("My house".into());
        assert_eq!(is("Paused on My house", false), line(&w));
        (w.network, w.paused_on) = (wifi(Some("My house"), false), None);
        assert_eq!(is("This Wi-Fi isn't secure enough", true), line(&w));
        w.network = wifi(Some("Cafe"), false);
        assert_eq!(is("On · 1 network", false), line(&w), "an open network nobody trusts");
        w.setup.home.pause_on_wifi = false;
        assert_eq!(is("Off", false), line(&w));
        // On the page of the home tunnel only while there is one.
        let has = |w: &World| {
            let v = World { stack: vec!["local".into()], setup: w.setup.clone(), ..World::new() }.view();
            v.groups.iter().flat_map(|g| &g.rows).any(|r| r.title == "Pause on trusted Wi-Fi")
        };
        assert!(has(&w));
        w.setup.home.wg = None;
        assert!(!has(&w));
    }

    /// The Wi-Fi in use is added with a click, any other by name; each asks before it goes.
    #[test]
    fn the_trusted_networks() {
        let mut w = paused(&["My house", "Office"]);
        let add = |w: &World| {
            let v = w.view();
            let r = &v.groups.last().unwrap().rows[0];
            (r.sub.clone(), r.act)
        };
        let is = |sub: &str, act| (sub.to_string(), act);
        assert_eq!(is("Not on Wi-Fi now", Act::None), add(&w));
        w.network = wifi(Some("My house"), true);
        assert_eq!(is("Already trusted", Act::None), add(&w));
        w.network = wifi(Some("Cafe"), false);
        assert_eq!(is("This Wi-Fi isn't protected by WPA2 or newer", Act::None), add(&w));
        w.network = wifi(Some("Cafe"), true);
        assert_eq!(is("Cafe", Act::TrustWifi), add(&w));
        let v = w.view();
        let asks: Vec<_> = v.dialogs.iter().map(|d| (d.key.as_str(), d.title.as_str())).collect();
        assert_eq!(
            vec![
                ("wifi", "Type a Wi-Fi name"),
                ("distrust:My house", "Stop trusting My house?"),
                ("distrust:Office", "Stop trusting Office?")
            ],
            asks
        );
        let s = trust_wifi(&w.setup, "Cafe").unwrap();
        assert_eq!(vec!["My house", "Office", "Cafe"], s.home.trusted_wifi);
        assert_eq!(s, trust_wifi(&s, "Cafe").unwrap(), "once");
        assert_eq!(vec!["Office", "Cafe"], distrust_wifi(&s, "My house").home.trusted_wifi);
        assert_eq!(Err(WIFI_NAME.into()), trust_wifi(&s, "Bad\tname"));
        let names: Vec<String> = (0..MAX_WIFI_RULES).map(|n| format!("n{n}")).collect();
        w = paused(&names.iter().map(String::as_str).collect::<Vec<_>>());
        assert_eq!(Err("unbraid keeps up to 64 Wi-Fi names.".into()), trust_wifi(&w.setup, "Cafe"));
        assert!(trust_wifi(&w.setup, "n3").is_ok(), "one it has");
        assert_eq!("unbraid keeps up to 64 Wi-Fi names.", w.view().groups.last().unwrap().caption);
        assert!(!set_pause_on_wifi(&remove_home_wg(&w.setup), true).home.pause_on_wifi, "nothing to pause");
    }
}
