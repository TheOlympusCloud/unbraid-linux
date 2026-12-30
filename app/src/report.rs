//! The plain-text report people can paste into a bug report. Built only from fixed labels, counts, yes or no answers and
//! validated codes: nothing the user typed or a server sent (names, keys, addresses, ports, apps, error text) is ever
//! copied in, so there is nothing to scrub.

use crate::model::{BLOCK, DIRECT, OWN, Route, Setup};
use crate::nb_status::NbStatus;
use crate::ui::Ui;
use crate::vpn::{self, VpnState};
use crate::{providers, sites, updates};
use indexmap::IndexSet;

const TAILSCALE: [&str; 7] =
    ["Running", "NeedsLogin", "NeedsMachineAuth", "Stopped", "Starting", "NoState", "InUseOtherUser"];

/// What the system calls itself: the version, the distribution and the desktop. Anything unusual is dropped anyway.
struct Computer {
    app: String,
    system: String,
    desktop: String,
}

impl Computer {
    fn this() -> Computer {
        let os = ["/etc/os-release", "/usr/lib/os-release"].iter().find_map(|f| std::fs::read_to_string(f).ok());
        Computer {
            app: updates::INSTALLED.into(),
            system: pretty_name(&os.unwrap_or_default()),
            desktop: desktop(|name| std::env::var(name).ok()),
        }
    }
}

/// The desktop and the kind of session, as `env` has them.
fn desktop(env: impl Fn(&str) -> Option<String>) -> String {
    let get = |name| env(name).filter(|v| !v.is_empty()).unwrap_or_else(|| "unknown".into());
    format!("{} ({})", get("XDG_CURRENT_DESKTOP"), get("XDG_SESSION_TYPE"))
}

/// The distribution's name in os-release(5).
fn pretty_name(os: &str) -> String {
    let name = os.lines().find_map(|l| l.strip_prefix("PRETTY_NAME="));
    name.unwrap_or("unknown").trim_matches(['"', '\'']).into()
}

fn plain(s: &str) -> String {
    s.chars().filter(|&c| c.is_alphanumeric() || " .-_()/:".contains(c)).take(40).collect()
}

fn on(b: bool) -> &'static str {
    if b { "on" } else { "off" }
}

fn kind(r: &Route) -> &'static str {
    match r {
        Route { wg: Some(_), .. } => "Own WireGuard",
        Route { ovpn: Some(_), .. } => "Own OpenVPN",
        Route { ss: Some(_), .. } => "Own Shadowsocks",
        Route { forti: Some(_), .. } => "Own FortiGate",
        Route { socks5: Some(p), .. } if p.allow_udp => "Own SOCKS5 proxy with UDP",
        Route { socks5: Some(_), .. } => "Own SOCKS5 proxy",
        Route { ts_exit: Some(_), .. } => "Tailscale exit",
        Route { nb_exit: Some(_), .. } => "NetBird exit",
        r => providers::get(&r.loc.provider).map_or("Other provider", |p| p.name()),
    }
}

fn netbird_state(nb: &NbStatus) -> String {
    let state = Some(nb.state.as_str()).filter(|s| ["starting", "running", "failed"].contains(s));
    let sign_in = if nb.needs_login { ", needs sign-in" } else { "" };
    state.map(|s| format!(" ({s}{sign_in})")).unwrap_or_default()
}

/// The report on the setup and connection of this unbraid.
pub fn text(ui: &Ui) -> String {
    let live = vpn::live();
    let running = live.running.read().unwrap().clone();
    let installed = ui.disclosed.borrow().then(|| ui.apps.borrow().len());
    build(&Computer::this(), &ui.store().current(), &live.state(), running.as_ref(), installed)
}

/// `setup` is what the user has now, `running` what the engine runs (none: not running); the report describes the running
/// one and says when they differ. `installed` is how many apps are known, none until the user allowed reading them.
fn build(pc: &Computer, setup: &Setup, vpn: &VpnState, running: Option<&Setup>, installed: Option<usize>) -> String {
    let s = running.unwrap_or(setup);
    // Websites whose rule applies in what runs: a saved one a lookup rule answers first carries nothing.
    let sites = sites::applied(s, vpn.ts_suffix.as_deref());
    let used: IndexSet<&str> = s.active_routes().iter().map(|r| r.id.as_str()).collect();
    let on_route = |id: &str| s.apps.values().filter(|r| *r == id).count();
    let count = |n: usize, one: &str| if n == 1 { format!("1 {one}") } else { format!("{n} {one}s") };
    // Counts only, never an app or an address. On the default route: the apps that follow it plus those chosen for it.
    let apps = |id: &str| {
        if id == s.default_route {
            let rest = installed.map(|n| format!(" ({})", n.saturating_sub(s.apps.len()) + on_route(id)));
            return format!("the rest of the apps{}", rest.unwrap_or_default());
        }
        let websites = sites.values().filter(|r| **r == id).count();
        let websites = if websites == 0 { String::new() } else { format!(", {}", count(websites, "website")) };
        count(on_route(id), "app") + &websites
    };
    let mut lines = vec![
        "unbraid report".to_string(),
        format!("App: {}", plain(&pc.app)),
        format!("System: {}", plain(&pc.system)),
        format!("Desktop: {}", plain(&pc.desktop)),
        format!("VPN: {}", format!("{:?}", vpn.phase).to_lowercase()),
        format!("Unapplied changes: {}", if running.is_some_and(|r| !same(r, setup)) { "yes" } else { "no" }),
        String::new(),
        "Settings".into(),
        format!("Local network bypasses the VPN: {}", on(s.prefs.lan)),
        format!("Protection filter: {}", filter(s)),
        format!("Own DNS servers: {}", s.prefs.custom_dns.len()),
        format!(
            "Tailscale: {}{}",
            on(s.tailscale()),
            vpn.ts_state.as_deref().filter(|t| TAILSCALE.contains(t)).map(|t| format!(" ({t})")).unwrap_or_default()
        ),
        format!("NetBird: {}{}", on(s.netbird()), vpn.nb.as_ref().map(netbird_state).unwrap_or_default()),
        format!("Domains through Tailscale: {}", s.home.domains.len()),
        format!("Home WireGuard: {}", on(s.home.wg.is_some())),
        format!("Profiles: {}", s.profiles.len()),
        format!("Local name rules: {}", s.prefs.dns_rules.len()),
        String::new(),
        "Problems".into(),
        format!("Current error: {}", if vpn.error.is_some() { "yes" } else { "none" }),
        format!(
            "Providers refusing sign-in: {}, without a tunnel: {}",
            vpn.stuck.values().filter(|refused| **refused).count(),
            vpn.stuck.len()
        ),
        String::new(),
        format!(
            "Routes (default: {})",
            match s.routes.iter().position(|r| r.id == s.default_route) {
                _ if s.default_route == DIRECT => "Direct".into(),
                Some(i) => format!("#{}", i + 1),
                None => "none".to_string(),
            }
        ),
    ];
    for (i, r) in s.routes.iter().enumerate() {
        let status = match r.id.as_str() {
            id if vpn.proxies.contains_key(id) => "proxy not usable",
            id if vpn.not_answering.contains(id) => "not answering",
            id if vpn.dropping.contains(id) => "dropping",
            id if used.contains(id) => "active",
            _ => "unused",
        };
        let code = r.loc.country_code.as_deref().filter(|c| c.len() == 2 && c.bytes().all(|b| b.is_ascii_alphabetic()));
        let place = match code {
            _ if r.imported() => "n/a".into(),
            Some(c) => c.to_uppercase(),
            None => "unknown".to_string(),
        };
        let destinations = match r.destinations.len() {
            0 => String::new(),
            n => format!(", {}{}", count(n, "destination"), if r.vpn_dns { " on its own DNS" } else { "" }),
        };
        lines.push(format!("{}. {}, {place}, {status}, {}{destinations}", i + 1, kind(r), apps(&r.id)));
    }
    let listed = |id: &str| s.apps.values().any(|r| r == id) || sites.values().any(|r| *r == id);
    if s.default_route == DIRECT || listed(DIRECT) {
        lines.push(format!("- Direct, active, {}", apps(DIRECT)));
    }
    if listed(BLOCK) {
        lines.push(format!("- Block, active, {}", apps(BLOCK)));
    }
    lines.join("\n")
}

fn filter(s: &Setup) -> String {
    let f = &s.prefs.filter;
    let kind = match f.id.as_deref() {
        None => return "off".into(),
        Some(OWN) => "own server",
        Some("nextdns") => "personal profile",
        Some(_) => "public resolver",
    };
    format!("{kind} (VPN routes {}, Direct {})", on(f.routes), on(f.direct))
}

/// Whether the engine runs `setup`, leaving out what it never sees: lists, names and rules for switching profiles. The
/// routes a profile lists (`added`) count only for the destinations they carry.
fn same(running: &Setup, setup: &Setup) -> bool {
    let r = running.clone();
    let shown = Setup {
        favorites: r.favorites,
        profiles: r.profiles,
        profile: r.profile,
        added: r.added,
        servers: r.servers,
        on_net: r.on_net,
        on_wifi: r.on_wifi,
        version: r.version,
        pristine: r.pristine,
        testing: r.testing,
        ..setup.clone()
    };
    *running == shown && running.with_destinations() == setup.with_destinations()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{
        DnsRule, Filter, FortiProfile, Home, Location, OvpnProfile, Prefs, Profile, Server, Socks5Profile, SsProfile,
    };
    use crate::vpn::Phase;
    use crate::wg_conf;
    use indexmap::IndexMap;

    /// Everything below that could identify someone, or open something.
    const SECRETS: &[&str] = &[
        "SECRET-NAME",
        "wgPRIVATE",
        "wgPUBLIC",
        "10.66.66.2",
        "secret-host.example",
        "51820",
        "OVPN-PASS",
        "ovpn-user",
        "ss-passw0rd",
        "forti-user",
        "forti-passw0rd",
        "forti-realm",
        "s5-user",
        "s5-passw0rd",
        "secret-proxy",
        "41080",
        "10443",
        "deadbeef",
        "intranet.example",
        "172.30.0.0",
        "com.secret.app",
        "100.64.1.9",
        "tailnet-secret.ts.net",
        "TS-AUTH-KEY",
        "1.2.3.4",
        "dns.secret.example",
        "headscale.secret.example",
        "Home-WiFi",
        "SECRET-ERROR",
        "SECRET-REGION",
        "SECRETLAND",
        "secretcity",
        "nl9999",
        "profile-secret",
        "secretnames.lan",
        "203.0.113.77",
        "secretsite.example",
        "nas.secret.example",
        "192.168",
    ];

    fn strs(all: &[&str]) -> Vec<String> {
        all.iter().map(|s| s.to_string()).collect()
    }

    fn map(all: &[(&str, &str)]) -> IndexMap<String, String> {
        all.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect()
    }

    fn setup() -> Setup {
        let server = Server {
            name: "nl9999".into(),
            host: "nl9999.secret-host.example".into(),
            ip: "1.2.3.4".into(),
            ..Server::default()
        };
        let nord = Location {
            city: Some("secretcity".into()),
            pinned: Some(server),
            ..Location::country("nord", 1, "NL", "Netherlands")
        };
        let at = |id: &str, provider: &str, code: &str| {
            Route::new(
                id,
                Location {
                    country_code: Some(code.into()),
                    region: Some("SECRET-REGION".into()),
                    ..Location::of(provider)
                },
            )
        };
        let own = |id: &str| Route::new(id, Location::of("nord"));
        let (private, public) =
            ("wgPRIVATE".to_string() + &"A".repeat(34) + "=", "wgPUBLIC".to_string() + &"A".repeat(35) + "=");
        let conf = format!(
            "[Interface]\nPrivateKey = {private}\nAddress = 10.66.66.2/32\nDNS = dns.secret.example\n[Peer]\nPublicKey = {public}\nAllowedIPs = 0.0.0.0/0\nEndpoint = vpn.secret-host.example:51820"
        );
        let wg = wg_conf::parse(&conf, "SECRET-NAME wg").unwrap();
        let ovpn = OvpnProfile {
            name: "SECRET-NAME ovpn".into(),
            config: "remote vpn.secret-host.example 1194".into(),
            username: "ovpn-user".into(),
            password: "OVPN-PASS".into(),
        };
        let ss = SsProfile {
            name: "SECRET-NAME ss".into(),
            server: "ss.secret-host.example".into(),
            port: 8388,
            method: "aes".into(),
            password: "ss-passw0rd".into(),
            plugin: None,
            plugin_opts: None,
        };
        let forti = FortiProfile {
            name: "SECRET-NAME forti".into(),
            gateway: "forti.secret-host.example:10443".into(),
            username: "forti-user".into(),
            password: "forti-passw0rd".into(),
            realm: "forti-realm".into(),
            trusted_cert: vec!["deadbeef".repeat(8)],
        };
        Setup {
            routes: vec![
                Route { hue: 1, ..Route::new("a", nord) },
                Route { wg: Some(wg), ..own("b") },
                Route { ovpn: Some(ovpn), ..own("c") },
                Route { ss: Some(ss), ..own("d") },
                Route {
                    ts_exit: Some("100.64.1.9".into()),
                    ts_name: Some("SECRET-NAME ts.tailnet-secret.ts.net".into()),
                    ..own("e")
                },
                at("f", "secret-provider-id", "SECRETLAND"),
                at("g", "mullvad", "se"),
                Route {
                    forti: Some(forti),
                    destinations: strs(&["intranet.example", "172.30.0.0/16"]),
                    vpn_dns: true,
                    ..own("h")
                },
                Route {
                    socks5: Some(Socks5Profile {
                        name: "SECRET-NAME s5".into(),
                        port: 41080,
                        username: "s5-user".into(),
                        password: "s5-passw0rd".into(),
                        allow_udp: false,
                        program: Some("/opt/secret-proxy".into()),
                    }),
                    ..own("i")
                },
            ],
            default_route: "a".into(),
            apps: map(&[
                ("com.secret.app", "b"),
                ("com.secret.two", "b"),
                ("com.secret.three", DIRECT),
                ("com.secret.four", "d"),
            ]),
            sites: map(&[("secretsite.example", "b"), ("ads.secretsite.example", BLOCK)]),
            home: Home {
                tailscale: true,
                ts_auth_key: Some("TS-AUTH-KEY".into()),
                ts_control_url: Some("https://headscale.secret.example".into()),
                subnets: strs(&["192.168.1.0/24"]),
                ts_suffix_allowed: Some("tailnet-secret.ts.net".into()),
                domains: strs(&["nas.secret.example"]),
                ..Home::default()
            },
            prefs: Prefs {
                custom_dns: strs(&["9.9.9.9", "203.0.113.77"]),
                filter: Filter {
                    id: Some(OWN.into()),
                    value: "https://dns.secret.example/dns-query".into(),
                    routes: true,
                    direct: false,
                    ..Filter::default()
                },
                dns_rules: vec![DnsRule {
                    names: "secretnames.lan".into(),
                    server: "203.0.113.77".into(),
                    via: "ts".into(),
                }],
                ..Prefs::default()
            },
            profiles: vec![Profile::new("profile-secret", "a")],
            profile: Some("profile-secret".into()),
            added: strs(&["h"]),
            ..Setup::default()
        }
    }

    fn vpn() -> VpnState {
        VpnState {
            phase: Phase::On,
            error: Some("SECRET-ERROR Home-WiFi 1.2.3.4".into()),
            ts_state: Some("SECRET-ERROR".into()),
            stuck: [("nord".to_string(), true), ("mullvad".to_string(), false)].into(),
            not_answering: ["c".to_string()].into(),
            dropping: ["d".to_string()].into(),
            proxies: [("i".to_string(), "secret-proxy listens on port 41080".to_string())].into(),
            servers: [("a".to_string(), Server { name: "nl9999".into(), ip: "1.2.3.4".into(), ..Server::default() })]
                .into(),
            ..VpnState::default()
        }
    }

    fn pc() -> Computer {
        Computer {
            app: "2.8.4-1".into(),
            system: "Debian GNU/Linux 13 (trixie)".into(),
            desktop: "KDE (wayland)".into(),
        }
    }

    fn report(setup: &Setup, vpn: &VpnState, running: Option<&Setup>, installed: Option<usize>) -> String {
        build(&pc(), setup, vpn, running, installed)
    }

    fn has(text: &str, line: &str) {
        assert!(text.lines().any(|l| l == line), "no line \"{line}\" in\n{text}");
    }

    #[test]
    fn no_secret_appears() {
        let s = setup();
        // Everything it must keep out is in the setup, or in the connection's state, in the first place.
        let known = format!("{s:?} {} {:?}", serde_json::to_string(&s).unwrap(), vpn()).to_lowercase();
        let text = report(&s, &vpn(), Some(&s), Some(20)).to_lowercase();
        for secret in SECRETS {
            assert!(known.contains(&secret.to_lowercase()), "{secret} is nowhere");
            assert!(!text.contains(&secret.to_lowercase()), "leaked {secret}");
        }
        // What the system says of itself is cleaned too.
        let odd =
            Computer { app: "<b>1.0</b>\nSECRET".into(), system: "Linux;rm -rf /".into(), desktop: "x".repeat(200) };
        let text = build(&odd, &s, &vpn(), None, None);
        assert!(!text.contains(['<', ';']) && !text.contains("\nSECRET") && !text.contains(&"x".repeat(41)), "{text}");
    }

    #[test]
    fn the_whole_report() {
        let s = setup();
        let expected = "unbraid report
App: 2.8.4-1
System: Debian GNU/Linux 13 (trixie)
Desktop: KDE (wayland)
VPN: on
Unapplied changes: no

Settings
Local network bypasses the VPN: on
Protection filter: own server (VPN routes on, Direct off)
Own DNS servers: 2
Tailscale: on
NetBird: off
Domains through Tailscale: 1
Home WireGuard: off
Profiles: 1
Local name rules: 1

Problems
Current error: yes
Providers refusing sign-in: 1, without a tunnel: 2

Routes (default: #1)
1. NordVPN, NL, active, the rest of the apps (16)
2. Own WireGuard, n/a, active, 2 apps, 1 website
3. Own OpenVPN, n/a, not answering, 0 apps
4. Own Shadowsocks, n/a, dropping, 1 app
5. Tailscale exit, n/a, unused, 0 apps
6. Other provider, unknown, unused, 0 apps
7. Mullvad, SE, unused, 0 apps
8. Own FortiGate, n/a, active, 0 apps, 2 destinations on its own DNS
9. Own SOCKS5 proxy, n/a, proxy not usable, 0 apps
- Direct, active, 1 app
- Block, active, 0 apps, 1 website";
        assert_eq!(expected, report(&s, &vpn(), Some(&s), Some(20)));
        assert_eq!(expected, report(&s, &vpn(), None, Some(20)));
        let mut s = s;
        s.routes[8].socks5.as_mut().unwrap().allow_udp = true;
        has(&report(&s, &VpnState::default(), None, None), "9. Own SOCKS5 proxy with UDP, n/a, unused, 0 apps");
    }

    /// Started outside a desktop session, unbraid has no variables to name one.
    #[test]
    fn a_desktop_that_says_nothing() {
        assert_eq!("unknown (unknown)", desktop(|_| None));
        assert_eq!("unknown (tty)", desktop(|name| Some(if name == "XDG_SESSION_TYPE" { "tty" } else { "" }.into())));
        assert_eq!("KDE (wayland)", desktop(|n| Some(if n == "XDG_SESSION_TYPE" { "wayland" } else { "KDE" }.into())));
    }

    /// Apps chosen for the default route count with those that follow it.
    #[test]
    fn apps_chosen_on_the_default_count() {
        let mut s = setup();
        s.apps.insert("com.secret.five".into(), "a".into());
        has(&report(&s, &vpn(), Some(&s), Some(20)), "1. NordVPN, NL, active, the rest of the apps (16)");
        // Without the app list nothing is guessed.
        has(&report(&s, &vpn(), Some(&s), None), "1. NordVPN, NL, active, the rest of the apps");
    }

    #[test]
    fn direct_as_the_default() {
        let s = Setup { default_route: DIRECT.into(), apps: IndexMap::new(), prefs: Prefs::default(), ..setup() };
        let text = report(&s, &VpnState { ts_state: Some("NeedsLogin".into()), ..VpnState::default() }, None, None);
        for line in [
            "VPN: off",
            "Routes (default: Direct)",
            "- Direct, active, the rest of the apps",
            "1. NordVPN, NL, unused, 0 apps",
            "Current error: none",
            "Protection filter: off",
            "Own DNS servers: 0",
            "Tailscale: on (NeedsLogin)",
            "Local name rules: 0",
        ] {
            has(&text, line);
        }
        has(&report(&Setup { default_route: "gone".into(), ..s }, &vpn(), None, None), "Routes (default: none)");
    }

    /// Two setups that differ only in what the user typed read the same.
    #[test]
    fn counts_say_nothing_else() {
        let s = setup();
        let mut other = s.clone();
        other.prefs.dns_rules =
            vec![DnsRule { names: "other.example".into(), server: "10.0.0.53".into(), via: "wg".into() }];
        other.prefs.custom_dns = strs(&["1.1.1.1", "1.0.0.1"]);
        other.home.domains = strs(&["printer.other.example"]);
        other.routes[7].destinations = strs(&["other.example", "10.9.0.0/16"]);
        other.routes[7].forti = Some(FortiProfile { gateway: "gate.other.example".into(), ..FortiProfile::default() });
        assert_eq!(report(&s, &vpn(), Some(&s), Some(20)), report(&other, &vpn(), Some(&other), Some(20)));
    }

    #[test]
    fn unapplied_changes_are_said() {
        let s = setup();
        let changed = |running: Setup| report(&s, &vpn(), Some(&running), None).contains("Unapplied changes: yes");
        assert!(!changed(s.clone()));
        assert!(changed(Setup { default_route: "b".into(), ..s.clone() }));
        assert!(changed(Setup { prefs: Prefs::default(), ..s.clone() }));
        // The engine sees no profiles and no favourites, and of the listed routes only those with destinations.
        assert!(!changed(Setup {
            profiles: vec![],
            profile: None,
            favorites: vec![],
            on_net: map(&[("wifi", "x")]),
            ..s.clone()
        }));
        assert!(!changed(Setup { added: strs(&["h", "g"]), ..s.clone() }));
        assert!(changed(Setup { added: vec![], ..s.clone() }));
    }

    #[test]
    fn the_system_names_itself() {
        assert_eq!("Arch Linux", pretty_name("NAME=\"Arch\"\nPRETTY_NAME=\"Arch Linux\"\nID=arch\n"));
        assert_eq!("Debian GNU/Linux 13 (trixie)", pretty_name("PRETTY_NAME='Debian GNU/Linux 13 (trixie)'"));
        assert_eq!("unknown", pretty_name(""));
    }
}
