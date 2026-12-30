use super::*;
use crate::compiler::tests::{KEY, forti, home_peer, input, pairs, raw, strs};
use crate::compiler::{self, Input, NB_TAG, NbNames, TS_TAG, nb_filter, nb_home, nb_suffix_ask, netbird_routes};
use crate::dns_rules::{Rules, VIA_NB, held};
use crate::link_picker::pick;
use crate::model::{BLOCK, DnsRule, Filter, Location, OWN, Prefs, Route, TailnetDns, VERSION, WITH_NETBIRD, WgPeer};
use crate::sites::tests::{Asked, Compiled, Says};
use indexmap::IndexSet;

const PEER: &str = "100.101.0.7";

// ---- the status --------------------------------------------------------------------------------------------------------

fn map(n: usize) -> NbNets {
    NbNets { own: None, routed: (1..=n).map(|i| format!("192.168.{i}.0/24")).collect() }
}

fn at(addr: &str, inside: bool) -> TsDnsServer {
    TsDnsServer { addr: addr.into(), tailnet: inside }
}

fn route(names: &str, servers: &[TsDnsServer]) -> TsDnsRoute {
    TsDnsRoute { names: names.into(), servers: servers.to_vec(), applies: true }
}

fn unused(names: &str, servers: &[TsDnsServer]) -> TsDnsRoute {
    TsDnsRoute { applies: false, ..route(names, servers) }
}

#[test]
fn reads_the_engines_status() {
    let s = NbStatus::parse(
        r#"{"state":"running","registered":true,"ip":"100.101.0.9","fqdn":"laptop.netbird.cloud","network":"100.101.0.0/16",
        "management":true,"routes":["192.168.1.0/24"],"peers":[{"fqdn":"nas.netbird.cloud","ip":"100.101.0.7","connected":true},
        {"fqdn":"","ip":"100.101.0.8"}],"exit_nodes":[{"id":"exit-home","name":"box.netbird.cloud","selected":true,"online":true},
        {"id":"exit-2"}],"extra":1}"#,
    );
    assert!(s.running() && s.registered && s.exits("exit-home") && !s.exits("exit-2"));
    assert_eq!(nets(&["192.168.1.0/24"]), s.networks());
    assert_eq!(Some("netbird.cloud"), s.domain());
    assert_eq!(["box", "exit-2"], [0, 1].map(|n| s.exit_nodes[n].label()));
    // The server took this computer, though NetBird isn't connected yet.
    let s = NbStatus::parse(r#"{"state":"starting","error":"signal unavailable","registered":true}"#);
    assert!(s.registered && s.retrying() && !s.running() && !s.untrusted());
    let s =
        NbStatus::parse(r#"{"state":"failed","error":"login: denied","needs_login":true,"peers":null,"routes":null}"#);
    assert!(s.needs_login && !s.registered && s.peers.is_empty());
    assert_eq!(("failed", Some("login: denied")), (s.state.as_str(), s.error.as_deref()));
    for bad in ["", "nonsense", r#"{"state":"#] {
        assert_eq!(NbStatus::default(), NbStatus::parse(bad), "{bad}");
    }
}

/// Networks that are new don't wait for those that are gone.
#[test]
fn new_networks_go_at_once_and_ones_that_go_wait() {
    let mut r = Reloads::default();
    let t = 1_000_000;
    for n in 1..=4 {
        assert!(r.due(&map(n - 1), &map(n), t + n as i64 * 30_000, false));
    }
    assert!(r.due(&map(4), &map(3), t + 145_000, false));
    assert!(r.due(&map(3), &map(4), t + 146_000, false));
    assert!(!r.due(&map(4), &map(3), t + 150_000, false));
    assert!(r.due(&map(3), &map(4), t + 151_000, false));
}

/// What keeps changing restarts the tunnels less and less.
#[test]
fn reloads_are_spaced_out() {
    let (mut r, mut running) = (Reloads::default(), 0);
    let grows: Vec<i64> = (0..60)
        .filter(|n| {
            let due = r.due(&map(running), &map(*n as usize + 1), 1_000_000 + n * 5_000, false);
            running = if due { *n as usize + 1 } else { running };
            due
        })
        .map(|n| n * 5)
        .collect();
    assert_eq!([0, 5, 10, 20, 40, 80, 140, 200, 260].to_vec(), grows);
    assert!(r.due(&map(1), &map(2), 1_860_000, false), "ten quiet minutes: at once again");

    let (mut r, mut left) = (Reloads::default(), 20);
    let shrinks: Vec<i64> = (0..1_000)
        .step_by(5)
        .filter(|s| {
            let due = r.due(&map(left), &map(left - 1), 1_000_000 + s * 1_000, false);
            left -= usize::from(due);
            due
        })
        .collect();
    assert_eq!([0, 10, 30, 70, 150, 310, 610, 910].to_vec(), shrinks);

    let mut r = Reloads::default();
    let dns = (0..20).filter(|n| r.due(&map(1), &map(1), 1_000_000 + n * 5_000, true)).count();
    assert!((3..=9).contains(&dns), "{dns}");

    // A routing peer gone for 15 seconds and back for 15, for an hour.
    let (mut r, mut running) = (Reloads::default(), 1);
    let restarts = (1_000_000..4_600_000)
        .step_by(5_000)
        .filter(|now| {
            let reported = usize::from(now / 15_000 % 2 != 0);
            let due = reported != running && r.due(&map(running), &map(reported), *now, false);
            running = if due { reported } else { running };
            due
        })
        .count();
    assert!(restarts < 40, "{restarts}");
}

/// A server counts as reached through NetBird only inside its private networks; what a rule can't do is kept, so its names
/// are refused or listed, never left to another resolver.
#[test]
fn its_dns_rules_say_which_servers_netbird_reaches() {
    let s = NbStatus::parse(
        r#"{"state":"running","network":"100.101.0.0/16","routes":["192.168.1.0/24","8.8.8.0/24"],"dns":[
        {"names":"Corp.Example.","servers":["100.101.0.53:53"]},{"names":"lan","servers":["192.168.1.1:53","10.9.0.1:53"]},
        {"names":"pub.example","servers":["8.8.8.8:53"]},{"names":"own.example"},{"names":"corp.example","servers":["1.1.1.1:53"]},
        {"names":"corp.example"},{"names":""},{"names":"com","servers":["100.101.0.53:53"]},{"names":"co.uk","servers":["100.101.0.53:53"]},
        {"names":"*.bank","servers":[]},{"names":"*.dev.example"},{"names":"10.in-addr.arpa","servers":["100.101.0.53:53"]},
        {"names":"1.0.101.100.in-addr.arpa"},{"names":"x.ts.net","servers":["9.9.9.9:53"]}]}"#,
    );
    let inside = [at("100.101.0.53:53", true)];
    let want = [
        unused("*.bank", &[]),
        route("*.dev.example", &[]),
        unused("10.in-addr.arpa", &inside),
        unused("co.uk", &inside),
        unused("com", &inside),
        // A record of the very name a group answers is kept beside it.
        route("corp.example", &[]),
        route("corp.example", &inside),
        route("lan", &[at("192.168.1.1:53", true), at("10.9.0.1:53", false)]),
        route("own.example", &[]),
        route("pub.example", &[at("8.8.8.8:53", false)]),
        unused("x.ts.net", &[at("9.9.9.9:53", false)]),
    ];
    assert_eq!(want.to_vec(), s.dns_routes());
}

// ---- where names and addresses go --------------------------------------------------------------------------------------

fn nets(routed: &[&str]) -> NbNets {
    NbNets { own: Some("100.101.0.0/16".into()), routed: strs(routed) }
}

fn nl() -> Route {
    Route::new("nl", Location::country("nord", 153, "NL", "Netherlands"))
}

fn exit(id: &str, node: &str) -> Route {
    Route { nb_exit: Some(node.into()), ..Route::new(id, Location::default()) }
}

fn signed_in() -> Home {
    Home {
        netbird: true,
        nb_management_url: Some("https://nb.example.org".into()),
        nb_private_key: Some(KEY.into()),
        ..Home::default()
    }
}

fn peer(networks: &[&str]) -> WgPeer {
    WgPeer { allowed_ips: strs(networks), ..home_peer() }
}

/// The Netherlands by default, without the local network's bypass, and `home`.
fn setup(home: Home) -> Setup {
    Setup {
        routes: vec![nl()],
        default_route: "nl".into(),
        home,
        prefs: Prefs { lan: false, ..Prefs::default() },
        ..Setup::default()
    }
}

fn own_filter(value: &str) -> Filter {
    Filter { id: Some(OWN.into()), value: value.into(), routes: true, ..Filter::default() }
}

fn tailnet(url: &str, routes: &[TsDnsRoute]) -> TailnetDns {
    TailnetDns {
        control_url: url.into(),
        tailnet: String::new(),
        user: String::new(),
        routes: routes.to_vec(),
        confirmed: true,
    }
}

const TAILSCALE: &str = "https://controlplane.tailscale.com";

fn ran(s: &Setup, nets: &NbNets, suffix: Option<&str>, blocked: &[&str]) -> Input {
    let mut i = Input {
        lockdown: true,
        nb_nets: nets.clone(),
        ts_suffix: suffix.map(String::from),
        blocked: blocked.iter().map(|b| b.to_string()).collect(),
        ..input(s)
    };
    i.links.retain(|id, _| !blocked.contains(&id.as_str()));
    i
}

fn read(i: &Input) -> Compiled {
    Compiled(serde_json::from_str(&raw(i)).unwrap())
}

fn with(s: &Setup, nets: &NbNets) -> Compiled {
    read(&ran(s, nets, None, &[]))
}

/// The server asked for `name` (a text record: an address may come as a stand-in, whoever answers).
fn asked(c: &Compiled, name: &str) -> String {
    c.lookup("mail", name, "TXT")
}

fn dial(c: &Compiled, ip: &str) -> String {
    c.dial(Asked { app: "mail", name: None, kind: "tcp", ip }, "")
}

/// Where a connection to `name` by a stand-in address the app kept goes, when the name's address is `real`.
fn kept(c: &Compiled, name: &str, real: &'static str) -> String {
    c.dial(Asked { app: "mail", name: Some(name), kind: "tcp", ip: "198.18.0.5" }, real)
}

/// Where the DNS server called `tag` is and through what it is asked.
fn server(c: &Compiled, tag: &str) -> (String, String) {
    let list = c.0["dns"]["servers"].as_array().unwrap();
    let s = list.iter().find(|d| d["tag"] == tag).unwrap_or_else(|| panic!("no {tag}"));
    let text = |k: &str| s[k].as_str().unwrap_or_default().to_string();
    (text("server"), text("detour"))
}

// What the user set up, and any other VPN, comes before NetBird: one test per case.

/// FortiGate and NetBird name the same network or domain: the FortiGate has both, and the rest stays NetBird's.
#[test]
fn a_fortigates_networks_and_domains_come_first() {
    let work = Route {
        forti: Some(forti()),
        destinations: strs(&["corp.example", "10.20.0.0/16", "nas.netbird.cloud"]),
        ..Route::new("fg", Location::default())
    };
    let home =
        Home { nb_dns: vec![route("corp.example", &[at(PEER, true)]), route("other.example", &[])], ..signed_in() };
    let s = Setup { routes: vec![nl(), work], added: strs(&["fg"]), ..setup(home) };
    let c = with(&s, &nets(&["10.20.0.0/16", "10.30.0.0/16"]));
    assert_eq!(["r-fg", NB_TAG, NB_TAG], ["10.20.0.9", "10.30.0.9", PEER].map(|ip| dial(&c, ip)));
    for name in ["wiki.corp.example", "nas.netbird.cloud"] {
        assert_eq!("dns-oc-r-fg", asked(&c, name), "{name}");
        assert_eq!("r-fg", kept(&c, name, "10.20.0.9"), "{name}");
    }
    assert_eq!(["dns-netbird"; 2], ["other.example", "tv.netbird.cloud"].map(|n| asked(&c, n)));
    // Nor by a record of NetBird's that points there.
    assert_eq!("r-fg", kept(&c, "other.example", "10.20.0.9"));
    // Without its tunnel they are refused, never NetBird's.
    let down = read(&ran(&s, &nets(&["10.20.0.0/16"]), None, &["fg"]));
    assert_eq!(["reject", "reject"], [dial(&down, "10.20.0.9"), asked(&down, "wiki.corp.example")]);
}

/// Another VPN on this computer, NetBird's own app included, keeps the names it gives: it is asked before NetBird here.
/// Its networks never enter the engine: the computer's own routes come first.
#[test]
fn another_vpns_names_stay_with_it() {
    let home = Home { nb_dns: vec![route("corp.example", &[at(PEER, true)])], ..signed_in() };
    let s = Setup { sites: pairs(&[("ads.netbird.cloud", BLOCK)]), ..setup(home) };
    let i = ran(&s, &nets(&[]), None, &[]);
    // The engine asks who else gives these names: here, somebody gives the devices'.
    let given = raw(&i).replace(r#""preferred_by":["local"]"#, r#""domain_suffix":["netbird.cloud"]"#);
    let with_vpn = Compiled(serde_json::from_str(&given).unwrap());
    assert_eq!(["dns-netbird", "local"], [read(&i), with_vpn].map(|c| asked(&c, "nas.netbird.cloud")));
    assert_eq!("reject", asked(&Compiled(serde_json::from_str(&given).unwrap()), "ads.netbird.cloud"));
    // And before any of NetBird's rules, as before the tailnet's.
    let apps = |k: &str| crate::apps::Matchers { names: strs(&[k]), ..Default::default() };
    let linux: Value = serde_json::from_str(&crate::linux_pass::config(&raw(&i), apps, None, 1000)).unwrap();
    let rules = linux["dns"]["rules"].as_array().unwrap();
    let given = rules.iter().position(|r| *r == serde_json::json!({"preferred_by": ["local"], "server": "local"}));
    let office = rules.iter().position(|r| r.to_string().contains("dns-rule-0"));
    assert!(given.is_some() && given < office, "{given:?} {office:?}");
}

/// Tailscale and NetBird together: NetBird's smaller range goes first, and a MagicDNS name still reaches the tailnet, also
/// where its device has an address of NetBird's range.
#[test]
fn tailscale_and_netbird_run_together() {
    let s = Setup { sites: pairs(&[("ads.tail.ts.net", BLOCK)]), ..setup(Home { tailscale: true, ..signed_in() }) };
    let c = with(&s, &nets(&[]));
    assert_eq!([NB_TAG, TS_TAG], [PEER, "100.64.0.9"].map(|ip| dial(&c, ip)));
    let look = |name: &str, says: Says| c.asked("mail", name, "A", says);
    assert_eq!("dns-tailnet > respond", look("nas.tail.ts.net", Says::At("100.64.0.9")));
    assert_eq!("dns-tailnet > fake", look("nas.tail.ts.net", Says::At("100.101.1.1")));
    assert_eq!("dns-tailnet > respond", look("gone.tail.ts.net", Says::NoAddress));
    assert_eq!("dns-tailnet > reject", look("nas.tail.ts.net", Says::Nothing));
    assert_eq!(TS_TAG, kept(&c, "nas.tail.ts.net", "100.101.1.1"));
    assert_eq!("reject", kept(&c, "ads.tail.ts.net", "100.101.1.1"));
    let both: Vec<&str> = c.0["endpoints"].as_array().unwrap().iter().filter_map(|e| e["type"].as_str()).collect();
    assert!(both.contains(&"tailscale") && both.contains(&"netbird"), "{both:?}");
}

/// One device-name domain in both is the tailnet's; one inside the other's belongs to whose it is.
#[test]
fn a_domain_of_both_is_the_tailnets() {
    let both = |nb: &str, ts: &str| {
        setup(Home {
            tailscale: true,
            ts_control_url: Some("https://hs.example.org".into()),
            ts_suffix_allowed: Some(ts.into()),
            nb_suffix_allowed: Some(nb.into()),
            ..signed_in()
        })
    };
    let ask = |s: &Setup, suffix: Option<&str>, name: &str| asked(&read(&ran(s, &nets(&[]), suffix, &[])), name);
    let same = both("mesh.example", "mesh.example");
    assert_eq!("dns-tailnet", ask(&same, Some("mesh.example"), "nas.mesh.example"));
    // Tailscale doesn't report it now: NetBird answers, never the route's resolver.
    assert_eq!("dns-netbird", ask(&same, None, "nas.mesh.example"));
    for (nb, ts) in [("example.net", "ts.example.net"), ("nb.example.net", "example.net")] {
        let s = both(nb, ts);
        assert_eq!("dns-netbird", ask(&s, Some(ts), &format!("nas.{nb}")), "{nb}");
        assert_eq!("dns-tailnet", ask(&s, Some(ts), &format!("nas.{ts}")), "{ts}");
    }
}

/// *Use this VPN's DNS*: those domains never go to NetBird's DNS.
#[test]
fn a_routes_own_dns_keeps_its_domains() {
    let work = Route {
        wg: Some(peer(&["10.20.0.0/16"])),
        destinations: strs(&["corp.example"]),
        vpn_dns: true,
        ..Route::new("work", Location::default())
    };
    let home = Home {
        nb_dns: vec![route("corp.example", &[at(PEER, true)]), route("db.corp.example", &[]), route("*.example", &[])],
        nb_suffix_allowed: Some("corp.example".into()),
        ..signed_in()
    };
    let s = Setup { routes: vec![nl(), work], added: strs(&["work"]), ..setup(home) };
    let c = with(&s, &nets(&[]));
    for name in ["corp.example", "db.corp.example", "x.db.corp.example"] {
        let by = asked(&c, name);
        assert!(!by.contains("netbird") && !by.contains("rule"), "{name}: {by}");
        assert_eq!("r-work", kept(&c, name, "93.184.216.34"), "{name}");
    }
    assert_eq!("dns-netbird", asked(&c, "other.example"));
}

/// Domains through Tailscale stay there, ahead of NetBird's rules.
#[test]
fn domains_through_tailscale_stay_there() {
    let home = Home {
        tailscale: true,
        domains: strs(&["corp.example", "tv.netbird.cloud"]),
        nb_dns: vec![
            route("corp.example", &[at(PEER, true)]),
            route("db.corp.example", &[]),
            route("example", &[at(PEER, true)]),
        ],
        ..signed_in()
    };
    let s = setup(home);
    // What the pages say of a name agrees.
    let says = NbNames::new(&s);
    assert_eq!([true, false, false], ["nas", "tv", "x.tv"].map(|n| says.answers(&format!("{n}.netbird.cloud"))));
    let c = with(&s, &nets(&[]));
    for name in ["corp.example", "db.corp.example", "tv.netbird.cloud"] {
        assert_eq!("dns-tailnet", asked(&c, name), "{name}");
        assert_eq!(TS_TAG, kept(&c, name, "93.184.216.34"), "{name}");
    }
    assert_eq!("dns-rule-0", asked(&c, "other.example"));
}

/// What this computer is directly on stays local: with the bypass on, only a network NetBird itself reaches is taken out of
/// it. (Such a network never enters the engine: the computer's own routes come first.)
#[test]
fn the_local_network_stays_local() {
    let s = Setup { prefs: Prefs::default(), ..setup(signed_in()) };
    let c = with(&s, &nets(&["192.168.7.0/24"]));
    assert_eq!(["direct", NB_TAG, NB_TAG], ["192.168.1.9", "192.168.7.9", PEER].map(|ip| dial(&c, ip)));
    assert_eq!("local", asked(&c, "printer.lan"));
    // Also where NetBird has a rule for the local network's names.
    let lan = Setup { home: Home { nb_dns: vec![route("lan", &[at(PEER, true)])], ..signed_in() }, ..s };
    assert_eq!("local", asked(&with(&lan, &nets(&[])), "printer.lan"));
}

/// Several DNS servers of the user's: each is asked through whatever holds it, one inside NetBird through NetBird.
#[test]
fn each_own_dns_server_is_asked_where_it_is() {
    let mut s = setup(signed_in());
    s.prefs.filter = own_filter("192.168.77.53, 9.9.9.9");
    let i = ran(&s, &nets(&["192.168.77.0/24"]), None, &[]);
    let c = read(&i);
    let list = c.0["dns"]["servers"].as_array().unwrap();
    let through = |ip: &str| -> IndexSet<String> {
        list.iter().filter(|d| d["server"] == ip).map(|d| d["detour"].as_str().unwrap_or("").to_string()).collect()
    };
    assert_eq!(IndexSet::from([NB_TAG.to_string()]), through("192.168.77.53"));
    assert_eq!(IndexSet::from(["r-nl".to_string()]), through("9.9.9.9"));
    assert_eq!(strs(&["192.168.77.53"]), nb_filter(&i));
    // Its network gone, the server is still never asked on the computer's own network.
    s.home.nb_filter = nb_filter(&i);
    for nets in [NbNets::default(), i.nb_nets.clone()] {
        let c = with(&s, &nets);
        let list = c.0["dns"]["servers"].as_array().unwrap();
        assert!(list.iter().filter(|d| d["server"] == "192.168.77.53").all(|d| d["detour"] == NB_TAG));
    }
    // A home tunnel or a tailnet subnet added later that holds it takes it over.
    let via = |home: Home, nets: &NbNets| {
        let s = Setup { home, ..s.clone() };
        compiler::filter_via(&s, &s.prefs.filter.servers()[0], None, nets)
    };
    assert_eq!(Some("home-wg"), via(Home { wg: Some(peer(&["192.168.77.0/24"])), ..s.home.clone() }, &i.nb_nets));
    let subnet = Home { tailscale: true, subnets: strs(&["192.168.77.0/24"]), ..s.home.clone() };
    assert_eq!(Some(TS_TAG), via(subnet, &i.nb_nets));
    assert_eq!(Some(NB_TAG), via(Home { tailscale: true, ..s.home.clone() }, &NbNets::default()));
    assert_eq!(None, via(Home { netbird: false, ..s.home.clone() }, &i.nb_nets));
}

/// One exit device per network and profile: the default's, else the first that can run. A route on another is blocked with
/// the reason, and the rest runs, a Tailscale exit too.
#[test]
fn a_second_exit_device_is_blocked_and_the_rest_runs() {
    let ts = Route { ts_exit: Some("100.64.0.9".into()), ..Route::new("ts", Location::default()) };
    let s = Setup {
        routes: vec![nl(), exit("two", "node-2"), exit("one", "node-1"), ts],
        default_route: "one".into(),
        apps: pairs(&[("two", "two"), ("one", "one"), ("dutch", "nl"), ("tail", "ts"), ("game", BLOCK)]),
        sites: pairs(&[("site.example.com", "two")]),
        ..setup(signed_in())
    };
    let none = IndexMap::new();
    let picked = |s: &Setup| {
        let (links, accounts) = (IndexMap::new(), IndexMap::new());
        pick(s, &links, None, &accounts, &accounts, &links, &IndexSet::new(), &none, true, &IndexMap::new(), &|_| None)
    };
    let p = picked(&s);
    let why = "NetBird uses one exit node at a time, now the one of node-1. Choose the same node for node-2";
    assert_eq!(why, p.blocked["two"].to_string());
    assert!(!p.blocked.contains_key("one") && !p.blocked.contains_key("ts"));
    // The compiler decides the same on its own.
    for blocked in [&["two"][..], &[]] {
        let i = ran(&s, &nets(&[]), None, blocked);
        let c = read(&i);
        let to = |app: &str| c.go(app, "www.example.com");
        assert_eq!([NB_TAG, "r-nl", TS_TAG], ["mail", "dutch", "tail"].map(to));
        assert!(["reject", "none"].contains(&to("two").as_str()) && to("game") == "none", "{}", to("two"));
        assert_eq!("reject", asked(&c, "site.example.com"));
        assert_eq!(IndexSet::from(["one".to_string()]), netbird_routes(&i));
        assert!(!c.0.to_string().contains("node-2"));
    }
    // Two routes on one device both run; without an exit as the default the first route's is used.
    let mut same = s.clone();
    same.routes[1].nb_exit = Some("node-1".into());
    assert!(!picked(&same).blocked.contains_key("two"));
    let first = Setup { default_route: "nl".into(), ..s.clone() };
    assert_eq!(vec!["one"], first.other_nodes().keys().collect::<Vec<_>>());
    // Signed out of NetBird, its routes wait for a sign-in; the endpoint isn't started for a blocked one.
    let out = Setup { home: Home::default(), ..s.clone() };
    assert_eq!("Sign in to NetBird in Settings for node-1", picked(&out).blocked["one"].to_string());
    let reach_off = Setup { home: Home { netbird: false, ..signed_in() }, ..s };
    let starts = |blocked: &[&str]| raw(&ran(&reach_off, &nets(&[]), None, blocked)).contains(r#""type":"netbird""#);
    assert_eq!([true, false], [starts(&["two"]), starts(&["one", "two"])]);
}

/// *Via*: a NetBird exit can't be either part, like a Tailscale one.
#[test]
fn a_netbird_exit_is_neither_part_of_a_via() {
    let via = |first: Route, second: Route| {
        let id = Some(first.id.clone());
        let s = Setup { routes: vec![first, Route { via: id, ..second.clone() }], ..setup(signed_in()) };
        s.via_problem(s.route(Some(&second.id)).unwrap())
    };
    let own = |id: &str| Route { wg: Some(peer(&["0.0.0.0/0"])), ..Route::new(id, Location::default()) };
    assert!(via(exit("nb", "node-1"), own("w")).unwrap().contains("can't go through a NetBird exit node"));
    assert!(via(own("w"), exit("nb", "node-1")).is_some());
    let s = Setup { routes: vec![exit("nb", "node-1"), own("w"), own("x")], ..setup(signed_in()) };
    let offered: Vec<&str> = crate::ui::routes::via_entries(&s, &s.routes[1]).iter().map(|r| r.id.as_str()).collect();
    assert!(!offered.contains(&"nb"), "{offered:?}");
}

/// A server that claims a whole ending: listed, never used.
#[test]
fn a_whole_ending_is_never_a_servers() {
    let status = r#"{"state":"running","network":"100.101.0.0/16","dns":[{"names":"com","servers":["100.101.0.53:53"]},
        {"names":"co.uk","servers":["100.101.0.53:53"]},{"names":"bank"},{"names":"*.zip"},{"names":"corp.example"}]}"#;
    let home = Home { nb_dns: NbStatus::parse(status).dns_routes(), ..signed_in() };
    assert_eq!(5, home.nb_dns.len());
    let c = with(&setup(home), &nets(&[]));
    for name in ["www.example.com", "www.example.co.uk", "my.bank", "bank", "x.zip"] {
        assert_eq!("dns-r-nl", asked(&c, name), "{name}");
    }
    assert_eq!("dns-netbird", asked(&c, "corp.example"));
}

/// An own server with its own domain: names there only after the user allows it, and never a shared or a Tailscale one.
#[test]
fn a_servers_own_domain_needs_the_users_yes() {
    let allowed = |d: &str| Home { nb_suffix_allowed: Some(d.into()), ..signed_in() };
    let look = |h: Home| asked(&with(&setup(h), &nets(&[])), "nas.mesh.example");
    assert_eq!(["dns-r-nl", "dns-netbird"], [look(signed_in()), look(allowed("mesh.example"))]);
    for d in ["ts.net", "tail1.ts.net", "com", "bank", "co.uk", "not a name"] {
        assert_eq!(2, NbNames::new(&setup(allowed(d))).domains.len(), "{d}");
    }
    let asks = |d| nb_suffix_ask(Some(d), &signed_in(), Some("hs.example"));
    assert_eq!(Some("mesh.example"), asks("Mesh.Example.").as_deref());
    for d in ["", "netbird.cloud", "eu.netbird.cloud", "co.uk", "zip", "tail1.ts.net", "single", "hs.example"] {
        assert_eq!(None, asks(d), "{d}");
    }
    // The yes goes with the account and with a change of server.
    let yes = allowed("mesh.example");
    assert_eq!(None, yes.clone().without_netbird().nb_suffix_allowed);
    assert_eq!(None, yes.clone().nb_server(Some("https://other.example".into())).nb_suffix_allowed);
    assert_eq!(yes, yes.clone().nb_server(yes.nb_management_url.clone()));
}

// The rest of what NetBird answers and reaches.

/// Its two domains are asked of NetBird alone, and a stand-in address kept for one is refused; nothing of it off.
#[test]
fn its_whole_domain_is_netbirds() {
    let c = with(&setup(signed_in()), &nets(&[]));
    for name in ["nas.netbird.cloud", "a.b.netbird.selfhosted"] {
        assert_eq!(("dns-netbird", "reject"), (asked(&c, name).as_str(), kept(&c, name, "93.184.216.34").as_str()));
    }
    assert_eq!(["dns-r-nl"; 2], ["notnetbird.cloud", "nas.mesh.example"].map(|n| asked(&c, n)));
    for off in [Home { netbird: false, ..signed_in() }, Home { nb_private_key: None, ..signed_in() }] {
        assert_eq!("dns-r-nl", asked(&with(&setup(off), &nets(&[])), "nas.netbird.cloud"));
    }
}

/// A device's address is given only once the rules take it to NetBird; a record under the same domain may point anywhere.
#[test]
fn a_device_waits_for_its_network() {
    let home = Home {
        wg: Some(peer(&["10.6.0.0/24"])),
        nb_suffix_allowed: Some("mesh.example".into()),
        nb_dns: vec![route("web.apps.mesh.example", &[]), route("*.dev.apps.mesh.example", &[])],
        ..signed_in()
    };
    let s = setup(home);
    for (own, ready) in [(None, false), (Some("100.102.0.0/16"), false), (Some("100.101.0.0/16"), true)] {
        let c = with(&s, &NbNets { own: own.map(String::from), routed: vec![] });
        let look = |name: &str, says: Says| c.asked("mail", name, "A", says);
        let want = format!("dns-netbird > {}", if ready { "respond" } else { "reject" });
        assert_eq!(want, look("nas.mesh.example", Says::At(PEER)), "{own:?}");
        assert_eq!("dns-netbird > reject", look("nas.mesh.example", Says::At("10.6.0.3")), "the home tunnel's");
        assert_eq!("dns-netbird > respond", look("gone.mesh.example", Says::NoAddress));
        for record in ["web.apps.mesh.example", "box.dev.apps.mesh.example"] {
            assert_eq!("dns-netbird", look(record, Says::At("192.0.2.3")), "{record}");
        }
    }
}

/// A record answers its own name alone, so a website of that name keeps its route for the names under it, and says so.
#[test]
fn a_website_with_a_records_name_says_what_takes_its_route() {
    let sites = |home: Home, to: &str| {
        let sites = ["corp.example", "nas.corp.example"].map(|n| (n.to_string(), to.to_string()));
        let home = Home { nb_dns: vec![route("nas.corp.example", &[])], ..home };
        Setup { sites: sites.into(), ..setup(home) }
    };
    let off = |s: &Setup, name: &str| crate::sites::Answered::new(s, None).off(name, &s.sites[name]);
    let s = sites(signed_in(), "nl");
    assert!(off(&s, "nas.corp.example").unwrap().starts_with("NetBird answers this name itself while"));
    assert_eq!(None, off(&s, "corp.example"));
    assert_eq!(2, crate::sites::applied(&s, None).len(), "the names under it take the route");
    let refused = sites(Home { nb_refused: true, ..signed_in() }, "nl");
    assert!(off(&refused, "nas.corp.example").unwrap().starts_with("this name is refused until you sign in"));
    assert_eq!(None, off(&sites(signed_in(), BLOCK), "nas.corp.example"));
}

/// What the user set up comes before what a server routes, and its own network counts first only as one NetBird gives out.
#[test]
fn the_users_networks_come_first() {
    let home =
        Home { tailscale: true, subnets: strs(&["192.168.7.0/24"]), wg: Some(peer(&["10.6.0.0/24"])), ..signed_in() };
    let far = nets(&["10.0.0.0/8", "192.168.7.0/24", "100.64.0.0/10", "0.0.0.0/0", "8.8.8.0/24"]);
    let c = with(&setup(home.clone()), &far);
    for (ip, to) in [
        (PEER, NB_TAG),
        ("100.64.0.9", TS_TAG),
        ("192.168.7.4", TS_TAG),
        ("10.6.0.3", "home-wg"),
        ("10.9.0.3", NB_TAG),
        ("8.8.8.8", "r-nl"),
        ("192.168.9.9", "r-nl"),
    ] {
        assert_eq!(to, dial(&c, ip), "{ip}");
    }
    for own in ["100.64.0.0/10", "192.168.7.0/24", "0.0.0.0/0", "nonsense"] {
        let c = with(&setup(home.clone()), &NbNets { own: Some(own.into()), routed: vec![] });
        assert_eq!([TS_TAG, TS_TAG, "r-nl"], ["100.64.0.9", "192.168.7.4", "1.1.1.1"].map(|ip| dial(&c, ip)), "{own}");
    }
    // One inside another adds no rule, so it needs no restart.
    let s = setup(signed_in());
    let (outer, both) = (nets(&["10.20.0.0/16"]), nets(&["10.20.7.0/24", "10.20.0.0/16"]));
    assert_eq!(outer, nb_home(&s, &both));
    assert_eq!(raw(&ran(&s, &outer, None, &[])), raw(&ran(&s, &both, None, &[])));
}

/// The most specific rule answers, a record before a rule for its very name; the tailnet's rules and the user's come first.
#[test]
fn the_order_of_its_dns_rules() {
    let to = |a: &str| [at(a, true)];
    let mut s = setup(Home {
        nb_dns: vec![
            route("*.example", &[]),
            route("b.example", &[]),
            route("b.example", &to("100.101.0.53")),
            route("c.example", &to("100.101.0.54")),
            route("a.example", &to("100.101.0.55")),
        ],
        ..signed_in()
    });
    s.prefs.dns_rules = vec![DnsRule { names: "a.example".into(), server: "192.168.1.1".into(), via: VIA_NB.into() }];
    let c = with(&s, &nets(&["192.168.1.0/24"]));
    for (name, by) in [
        ("x.a.example", "192.168.1.1"),
        ("x.b.example", "100.101.0.53"),
        ("x.c.example", "100.101.0.54"),
        ("b.example", ""),
        ("z.example", ""),
    ] {
        let tag = asked(&c, name);
        let got = if tag == "dns-netbird" { String::new() } else { server(&c, &tag).0 };
        assert_eq!(by, got, "{name}: {tag}");
    }
    s.home.tailscale = true;
    s.home.ts_dns = Some(tailnet(TAILSCALE, &[route("b.example", &to("100.100.0.53"))]));
    let answer =
        |s: &Setup, name: &str| Rules::new(s, None, &IndexSet::new()).answer(name).map(|r| r.rule.server.clone());
    assert_eq!(["100.100.0.53"; 2], ["b.example", "x.b.example"].map(|n| answer(&s, n).unwrap()));
    assert_eq!(Some("100.101.0.54"), answer(&s, "c.example").as_deref());
    // One the tailnet's leaves no name to isn't listed as if it ran.
    let theirs = Rules::new(&s, None, &IndexSet::new()).list.into_iter().filter(|r| r.netbird);
    assert_eq!(["c.example", "*.example"], theirs.map(|r| r.rule.names).collect::<Vec<_>>()[..]);
    s.prefs.netbird_dns = false;
    assert_eq!(None, answer(&s, "c.example"));
}

/// A private server NetBird doesn't reach refuses its names, never asking the public one after it; so does a server that
/// doesn't take this computer any more.
#[test]
fn a_server_out_of_reach_is_no_leak() {
    let group = |servers: &[TsDnsServer]| setup(Home { nb_dns: vec![route("corp.example", servers)], ..signed_in() });
    for first in ["192.168.1.1:53", "", "[fd00::53]:53", "192.168.1.1:5353"] {
        let s = group(&[at(first, false), at("9.9.9.9:53", false)]);
        assert_eq!("reject", asked(&with(&s, &nets(&[])), "db.corp.example"), "{first}");
    }
    let public = group(&[at("9.9.9.9:53", false)]);
    let c = with(&public, &nets(&[]));
    assert_eq!(("9.9.9.9".into(), "r-nl".into()), server(&c, &asked(&c, "db.corp.example")));
    let mut refused = group(&[at(PEER, true)]);
    refused.home.nb_dns.push(route("own.example", &[]));
    refused.home.nb_refused = true;
    let c = with(&refused, &nets(&[]));
    assert_eq!(
        ["reject", "reject", "dns-r-nl"],
        ["db.corp.example", "own.example", "x.own.example"].map(|n| asked(&c, n))
    );
}

/// After a failed change what runs answers no rule in a way that isn't saved any more.
#[test]
fn a_rule_changed_since_is_refused_when_what_ran_comes_back() {
    let ran = setup(signed_in());
    let mut saved = ran.clone();
    saved.home.nb_dns = vec![route("app.example", &[]), route("*.dev.example", &[])];
    let c = with(&held(ran, &saved), &nets(&[]));
    let names = ["app.example", "x.dev.example", "x.app.example", "dev.example"];
    assert_eq!(["reject", "reject", "dns-r-nl", "dns-r-nl"], names.map(|n| asked(&c, n)));
    let same = with(&held(saved.clone(), &saved), &nets(&[]));
    assert_eq!("dns-netbird", asked(&same, "app.example"));
}

/// Block holds for everything of NetBird: a website it has a record for, one on a route that can't run, and a blocked app.
#[test]
fn a_block_comes_before_netbird() {
    let home = Home { nb_dns: vec![route("nas.corp.example", &[])], ..signed_in() };
    let s = Setup {
        routes: vec![nl(), exit("nb", "node-1")],
        apps: pairs(&[("game", BLOCK)]),
        sites: pairs(&[("corp.example", BLOCK), ("ads.netbird.cloud", BLOCK), ("nas.corp.example", "nl")]),
        ..setup(home)
    };
    let c = with(&s, &nets(&["192.168.77.0/24"]));
    assert_eq!(
        ["dns-netbird", "reject", "reject"],
        ["nas.corp.example", "x.corp.example", "ads.netbird.cloud"].map(|n| asked(&c, n))
    );
    assert_eq!("reject", c.lookup("game", "nas.netbird.cloud", "A"));
    for ip in [PEER, "192.168.77.9"] {
        assert_eq!("reject", c.dial(Asked { app: "game", name: None, kind: "tcp", ip }, ""));
    }
    let mut down = s.clone();
    down.sites.insert("nas.corp.example".into(), "nb".into());
    for names in ["nas.corp.example", "x.nas.corp.example", "*.nas.corp.example"] {
        down.home.nb_dns = vec![route(names, &[])];
        let c = read(&ran(&down, &nets(&[]), None, &["nb"]));
        let name = names.replace('*', "y");
        assert_eq!(
            ("reject", "reject"),
            (asked(&c, &name).as_str(), kept(&c, &name, "93.184.216.34").as_str()),
            "{names}"
        );
    }
}

/// While its sign-in page is open, that page and NetBird's server are reached past a NetBird exit, also one that can't run,
/// and the browser let out may go anywhere; nothing else does.
#[test]
fn a_sign_in_page_is_reached_past_the_exit() {
    let open = Home {
        nb_management_url: Some("https://api.netbird.io".into()),
        nb_sign_in_host: Some("login.netbird.io".into()),
        nb_sign_in_app: Some("browser".into()),
        ..signed_in()
    };
    let s = Setup {
        routes: vec![nl(), exit("nb", "node-1")],
        apps: pairs(&[("mail", "nb"), ("browser", "nb")]),
        sites: pairs(&[("login.netbird.io", "nb"), ("docs.netbird.io", "nb")]),
        ..setup(open)
    };
    for blocked in [&[][..], &["nb"]] {
        let c = read(&ran(&s, &nets(&[]), None, blocked));
        let to = |app: &str, name: &str| {
            c.dial(Asked { app, name: Some(name), kind: "tcp", ip: "198.18.0.5" }, "93.184.216.34")
        };
        let exit = if blocked.is_empty() { NB_TAG } else { "reject" };
        assert_eq!(["direct", "direct"], [to("other", "login.netbird.io"), to("mail", "api.netbird.io")]);
        assert_eq!(
            [exit, exit, "direct"],
            [to("mail", "www.example.com"), to("other", "docs.netbird.io"), to("browser", "www.example.com")]
        );
    }
    let closed = Setup { home: Home { nb_sign_in_host: None, ..s.home.clone() }, ..s };
    let c = with(&closed, &nets(&[]));
    assert_eq!([NB_TAG; 2], ["www.example.com", "login.netbird.io"].map(|n| kept(&c, n, "93.184.216.34")));
}

// ---- what is saved ---------------------------------------------------------------------------------------------------

/// The server took the setup key: it goes from what is saved and from what runs, without another start.
#[test]
fn an_accepted_setup_key_is_forgotten() {
    let done = setup(signed_in());
    let starting =
        Setup { home: Home { nb_new: true, nb_setup_key: Some("first".into()), ..signed_in() }, ..done.clone() };
    let account = done.home.nb_account().unwrap();
    assert_eq!(Some(&done), after_registration(&starting, &account, "first").as_ref());
    assert!(raw(&ran(&starting, &nets(&[]), None, &[])).contains(r#""setup_key":"first""#));
    assert!(!raw(&ran(&done, &nets(&[]), None, &[])).contains("setup_key"));
    assert_eq!(None, after_registration(&starting, &account, "another"), "typed meanwhile: it stays");
    assert_eq!(None, after_registration(&starting, "another account", "first"));
}

/// A setup without NetBird writes nothing of it and keeps its format; only what an earlier build would misread earns the
/// newer one.
#[test]
fn only_netbird_earns_the_newer_format() {
    let plain = Setup { version: VERSION, ..setup(Home::default()) };
    let text = serde_json::to_string(&plain).unwrap();
    assert!(!text.contains("nb") && !text.to_lowercase().contains("netbird"), "{text}");
    let version = |home: Home| Setup { home, ..plain.clone() }.stamped().version;
    let left = Home {
        nb_management_url: Some("https://nb.example.org".into()),
        nb_host: Some("laptop".into()),
        nb_suffix_allowed: Some("corp.example".into()),
        ..Home::default()
    };
    assert_eq!([VERSION; 2], [version(Home::default()), version(left)]);
    for home in [
        Home { netbird: true, ..Home::default() },
        Home { nb_setup_key: Some("k".into()), ..Home::default() },
        Home { nb_private_key: Some(KEY.into()), ..Home::default() },
    ] {
        assert_eq!(WITH_NETBIRD, version(home));
    }
    let mut s = Setup { routes: vec![nl(), exit("nb", "node-1")], ..plain.clone() };
    assert_eq!(WITH_NETBIRD, s.clone().stamped().version);
    s = plain.clone();
    s.prefs.dns_rules = vec![DnsRule { names: "lan".into(), server: "192.168.1.1".into(), via: VIA_NB.into() }];
    assert_eq!(WITH_NETBIRD, s.clone().stamped().version);
    // And back, once nothing of it is left.
    assert_eq!(VERSION, Setup { version: WITH_NETBIRD, ..plain }.stamped().version);
}

/// Nothing reaches the engine over plain HTTP, nor with a key the engine's error would quote.
#[test]
fn a_bad_server_or_key_is_refused_here() {
    let refused = |h: Home| compiler::compile(&ran(&setup(h), &nets(&[]), None, &[])).unwrap_err().to_string();
    let http = refused(Home { nb_management_url: Some("http://nb.example.org".into()), ..signed_in() });
    assert!(http.contains("https://"), "{http}");
    let key = refused(Home { nb_private_key: Some("not-a-key".into()), ..signed_in() });
    assert!(key.contains("Invalid NetBird key") && !key.contains("not-a-key"), "{key}");
}

/// Every peer once with an address, the connected ones first; never called offline.
#[test]
fn its_peers_are_listed_as_devices() {
    let s = NbStatus::parse(
        r#"{"state":"running","ip":"100.101.0.9","ipv6":"fd00::9","fqdn":"laptop.netbird.cloud","management":true,"peers":[
        {"fqdn":"zed.netbird.cloud","ip":"100.101.0.6","key":"Z","handshake":0},
        {"fqdn":"nas.netbird.cloud","ip":"100.101.0.7","key":"N","connected":true,"exit":true},
        {"fqdn":"","ip":"100.101.0.8","key":"X","connected":true,"relayed":true},{"fqdn":"gone.netbird.cloud","ip":""}]}"#,
    );
    let d = s.directory().unwrap();
    let me = d.me.as_ref().unwrap();
    assert_eq!(("laptop", "fd00::9", Some("Connected")), (me.name.as_str(), me.ipv6.as_str(), me.status));
    let listed: Vec<_> =
        d.owners[0].devices.iter().map(|d| (d.name.as_str(), d.status.unwrap(), d.exit_option)).collect();
    let want = [
        ("100.101.0.8", "Connected · relayed", false),
        ("nas", "Connected · direct", true),
        ("zed", "Not connected", false),
    ];
    assert_eq!((want.to_vec(), "nas.netbird.cloud"), (listed, d.owners[0].devices[1].dns.as_str()));
    let alone = NbStatus { management: false, ..s.clone() }.directory().unwrap().me.unwrap();
    assert_eq!(Some("Connected · management server unreachable"), alone.status);
    assert_eq!(None, NbStatus { state: "starting".into(), ..s }.directory());
}
