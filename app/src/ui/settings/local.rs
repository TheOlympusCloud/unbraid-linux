//! Local & home access: the local network, the home tunnel, and the home subnets and domains through Tailscale.

use super::*;
use crate::compiler::{canonical, destinations, is_private};
use regex::Regex;
use std::sync::LazyLock;

/// The file choosers' titles: the home tunnel's config.
pub const PICK_HOME_CONFIG: &str = "Choose your router's WireGuard config";

pub(super) fn local_page(i: &Inputs) -> (Vec<Group>, Vec<Dialog>) {
    let s = i.setup;
    let h = &s.home;
    let status = if h.tailscale {
        tailscale_sub(h.tailscale, i.vpn.phase == Phase::On, i.vpn.ts_state.as_deref())
    } else {
        "Off".into()
    };
    let wg = match &h.wg {
        Some(w) => {
            row("Home WireGuard tunnel", format!("{} · {}", w.name, w.endpoint)).end(End::Remove).value("wgremove")
        }
        None => row("Home WireGuard tunnel", "Not set up · import your router's .conf").end(End::Chevron),
    };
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
                "Reach home from anywhere through Tailscale, or a WireGuard tunnel to your router (e.g. a FRITZ!Box)."
                    .into(),
            ..group(
                "Home, from anywhere",
                vec![
                    row("Through Tailscale", status).act(Act::Open, "tailscale").icon(Glyph::Hub).end(End::Chevron),
                    wg.act(Act::HomeConfig, "").icon(Glyph::Tunnel),
                ],
            )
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

/// Saves the home subnets typed; none while they aren't [`valid`].
pub fn set_subnets(s: &Setup, text: &str) -> Option<Setup> {
    let mut s = s.clone();
    (s.home.subnets, s.home.domains) = home_subnets(text)?;
    Some(s)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::Home;
    use crate::ui::settings::tests::World;

    /// The home tunnel's Remove button opens a question; only its yes removes the tunnel.
    #[test]
    fn removing_the_home_tunnel_asks_first() {
        let mut w = World::new().at(&["local"]);
        w.setup.home = Home { wg: w.setup.routes[3].wg.clone(), ..Home::default() };
        let v = w.view();
        let row = &v.groups[1].rows[1];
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
}
