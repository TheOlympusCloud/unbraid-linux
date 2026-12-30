//! What a restore makes weaker, asked of the configs Linux runs: the walk against the compiler's own rules, the traps of
//! earlier designs one by one, what only this app has, and random pairs of setups against an independent model.

use super::*;
use crate::backup::{self, tests::through_file};
use crate::compiler::tests::{pairs, strs};
use crate::model::{
    BLOCK, DnsRule, Filter, FortiProfile, Home, Location, MAX_PROFILES, OwnServer, Prefs, Profile, Socks5Profile,
    SsProfile, TailnetDns, TsDnsRoute, TsDnsServer, VERSION,
};
use rand::prelude::*;
use rand::rngs::StdRng;

const OTHER: &str = "org.example.other";
const OTHER_NAME: &str = "unbraid-check.example";
const PUBLIC_IP: &str = "203.0.113.80";
const UNTIED: &str = "Traffic that can't be tied to an app is no longer refused and goes Direct.";
const DEFAULT_DIRECT: &str = "The default route goes from Netherlands to Direct.";
const HOME_DIRECT: &str = "Part of the home network goes Direct instead of through the home tunnel.";
const GIVEN: &str = "On a network that answers these names itself, ";

fn letter(from: char, n: u8) -> char {
    char::from(from as u8 + n)
}

fn wg_dns(n: u8, allowed: &[&str], dns: &[&str]) -> WgPeer {
    let key = |c: char| format!("{}E=", c.to_string().repeat(42));
    let peer = WgPeer::new(
        &format!("Box {n}"),
        &key(letter('A', n)),
        vec![format!("10.0.{n}.2/32")],
        &key(letter('B', n)),
        &format!("203.0.113.{n}:51820"),
        strs(allowed),
    );
    WgPeer { dns: strs(dns), ..peer }
}

fn wg(n: u8) -> WgPeer {
    wg_dns(n, &["0.0.0.0/0"], &[])
}

pub(super) fn server(id: &str) -> OwnServer {
    OwnServer { id: id.into(), wg: None, ovpn: None, ss: None, forti: None, socks5: None, keyless: false }
}

fn wg_server(id: &str, peer: WgPeer) -> OwnServer {
    OwnServer { wg: Some(peer), ..server(id) }
}

/// Route `id` through own server `v`.
pub(super) fn through(id: &str, v: &OwnServer) -> Route {
    v.on(Route::new(id, Location::default()))
}

fn waiting() -> OwnServer {
    OwnServer { keyless: true, ..wg_server("k", wg(5)).without_secrets() }
}

pub(super) fn opts(all: &[(&str, &[(&str, &str)])]) -> IndexMap<String, IndexMap<String, String>> {
    all.iter().map(|(p, o)| (p.to_string(), pairs(o))).collect()
}

pub(super) fn base() -> Setup {
    let (w, k) = (wg_server("s", wg(1)), waiting());
    Setup {
        routes: vec![
            Route::new("nl", Location::country("nord", 153, "NL", "Netherlands")),
            Route::new(
                "m1",
                Location { country_code: Some("SE".into()), country: Some("Sweden".into()), ..Location::of("mullvad") },
            ),
            through("w", &w),
            through("k1", &k),
        ],
        servers: vec![w, k],
        opts: opts(&[("nord", &[("protect", "on")])]),
        version: VERSION,
        ..Setup::default()
    }
}

/// `s` with own server `v` and route `id` through it.
fn with(s: Setup, id: &str, v: OwnServer) -> Setup {
    let mut s = s;
    s.routes.push(through(id, &v));
    s.servers.push(v);
    s
}

fn filter(id: &str) -> Filter {
    Filter { id: Some(id.into()), ..Filter::default() }
}

fn filtered(f: Filter) -> Prefs {
    Prefs { filter: f, ..Prefs::default() }
}

/// The filter `id` on VPN routes.
fn on_routes(id: &str) -> Prefs {
    filtered(Filter { routes: true, ..filter(id) })
}

pub(super) fn home(allowed: &[&str]) -> Home {
    Home { wg: Some(WgPeer { name: "Home".into(), ..wg_dns(7, allowed, &[]) }), ..Home::default() }
}

fn rule(names: &str, server: &str, via: &str) -> DnsRule {
    DnsRule { names: names.into(), server: server.into(), via: via.into() }
}

fn ruled(rules: &[DnsRule]) -> Prefs {
    Prefs { dns_rules: rules.to_vec(), ..Prefs::default() }
}

fn subnet() -> Home {
    Home { tailscale: true, subnets: strs(&["192.168.178.0/24"]), ..Home::default() }
}

fn headscale() -> Home {
    Home {
        tailscale: true,
        ts_control_url: Some("https://hs.example.com".into()),
        ts_suffix_allowed: Some("corp.example".into()),
        ..Home::default()
    }
}

pub(super) fn forti() -> FortiProfile {
    FortiProfile {
        name: "Work".into(),
        gateway: "vpn.work.example:10443".into(),
        username: "ana".into(),
        password: "s3cret".into(),
        realm: String::new(),
        trusted_cert: vec!["ab".repeat(32)],
    }
}

/// The base with a FortiGate route "f" that carries the work network's domain and addresses.
fn work() -> Setup {
    let mut s = with(base(), "f", OwnServer { forti: Some(forti()), ..server("sf") });
    s.routes.last_mut().unwrap().destinations = strs(&["corp.example.com", "10.20.0.0/16"]);
    s.added = strs(&["f"]);
    s
}

fn without_destinations(s: &Setup) -> Setup {
    let mut s = s.clone();
    s.routes.iter_mut().for_each(|r| r.destinations.clear());
    s
}

fn proxy(udp: bool) -> Socks5Profile {
    Socks5Profile {
        name: "ssh -D".into(),
        port: 1080,
        allow_udp: udp,
        program: Some("/usr/bin/ssh".into()),
        ..Socks5Profile::default()
    }
}

fn config(s: &Setup) -> Config {
    config_at(s, false, &Situation::default())
}

fn config_at(s: &Setup, given: bool, at: &Situation) -> Config {
    compile(s, &Kin::default(), given, at, &mut Lists::default()).expect("a config the walk knows")
}

fn set(keys: &[&str]) -> BTreeSet<String> {
    keys.iter().map(|k| k.to_string()).collect()
}

fn address(ip: &str) -> u64 {
    ipv4(ip).unwrap().0
}

/// A connection of an app that goes by `keys`; none: this user's, of a program that isn't known.
fn connect(c: &Config, keys: &[&str], name: Option<&str>, ip: &str, net: &str) -> Outcome {
    let p = Program::new(set(keys));
    let to = To { name, given: false, ip: address(ip), net };
    c.seen_by(&p).walk(&to, &Cell::new(false)).out
}

fn lookup(c: &Config, keys: &[&str], name: &str, kind: &str) -> Outcome {
    c.seen_by(&Program::new(set(keys))).lookup(name, false, kind).out
}

/// Where a connection goes and who answers its name (the other parts are tested apart).
fn walk(s: &Setup, app: Option<&str>, name: Option<&str>, ip: &str) -> (String, Option<Resolver>) {
    let o = connect(&config(s), &[app.unwrap_or(OTHER)], name, ip, "tcp");
    (o.exit.to_string(), o.resolver)
}

fn to(exit: &str, by: Resolver) -> (String, Option<Resolver>) {
    (exit.into(), Some(by))
}

fn refused() -> (String, Option<Resolver>) {
    (REJECT.into(), None)
}

fn said(a: &Setup, b: &Setup) -> Vec<String> {
    notes(a, b, &|_| vec![], &NbNets::default())
}

fn none() -> Vec<String> {
    vec![]
}

fn losses_of(a: &Setup, b: &Setup) -> BTreeMap<Who, BTreeSet<Loss>> {
    found(a, b, &Kin::default(), &mut Budget::default(), &NbNets::default()).unwrap().losses
}

fn lost(all: &[(Who, &[Loss])]) -> BTreeMap<Who, BTreeSet<Loss>> {
    all.iter().map(|(w, l)| (w.clone(), l.iter().copied().collect())).collect()
}

// ---- the walk ------------------------------------------------------------------------------------------------------

#[test]
fn the_walk_agrees_with_the_compilers_own_rules() {
    let s = Setup {
        apps: pairs(&[
            ("org.b", BLOCK),
            ("org.d", DIRECT),
            ("org.f", DIRECT),
            ("org.w", "w"),
            ("org.m", "m1"),
            ("org.k", "k1"),
        ]),
        sites: pairs(&[("tracker.example", BLOCK), ("example.com", DIRECT), ("work.example", "w")]),
        prefs: filtered(Filter { apps: [("org.f".to_string(), true)].into(), ..filter("adguard") }),
        home: home(&["10.20.0.0/16"]),
        ..base()
    };
    let name = |app, n| walk(&s, app, Some(n), PUBLIC_IP);
    assert_eq!(to("r-nl", Resolver::Provider), name(None, OTHER_NAME));
    assert_eq!(refused(), name(Some("org.b"), OTHER_NAME));
    assert_eq!(refused(), name(Some("org.b"), "example.com"));
    assert_eq!(to("direct", Resolver::Local), name(Some("org.d"), OTHER_NAME));
    assert_eq!(to("direct", Resolver::Filter), name(Some("org.f"), OTHER_NAME));
    assert_eq!(to("r-w", Resolver::Route), name(Some("org.w"), OTHER_NAME));
    assert_eq!(to("r-m1", Resolver::Route), name(Some("org.m"), OTHER_NAME));
    // A route waiting for its config refuses its apps.
    assert_eq!(refused(), name(Some("org.k"), OTHER_NAME));
    // Websites: the most specific rule holds for everyone, Block included; a website's route beats its app's, one on
    // Direct too, as no app is left outside here.
    assert_eq!(refused(), name(None, "x.tracker.example"));
    assert_eq!(to("direct", Resolver::Filter), name(None, "example.com"));
    assert_eq!(to("r-w", Resolver::Route), name(Some("org.m"), "a.work.example"));
    assert_eq!(to("r-w", Resolver::Route), name(Some("org.d"), "work.example"));
    // Addresses: the local network straight out, the home ranges through the home tunnel; a blocked app reaches neither.
    let ip = |s: &Setup, app, ip| walk(s, app, None, ip).0;
    assert_eq!("direct", ip(&s, None, "192.168.1.20"));
    assert_eq!(HOME_WG, ip(&s, None, "10.20.0.1"));
    assert_eq!("direct", ip(&s, None, "10.21.0.1"));
    assert_eq!(REJECT, ip(&s, Some("org.b"), "192.168.1.20"));
    let closed = Setup { prefs: Prefs { lan: false, ..s.prefs.clone() }, ..s.clone() };
    assert_eq!("r-nl", ip(&closed, None, "192.168.1.20"));
    assert_eq!("direct", walk(&Setup { default_route: DIRECT.into(), ..s }, None, Some(OTHER_NAME), PUBLIC_IP).0);
}

/// A FortiGate route: its apps, a website on it, and the domain and network it carries for every app.
#[test]
fn a_fortigate_route_is_walked_as_any_other() {
    let s = Setup { apps: pairs(&[("org.mail", "f")]), sites: pairs(&[("wiki.example", "f")]), ..work() };
    let c = config(&s);
    let f =
        Outcome { exit: "r-f".into(), resolver: Some(Resolver::Route), via: Some("r-f".into()), ..Outcome::default() };
    assert_eq!(f, connect(&c, &["org.mail"], Some(OTHER_NAME), PUBLIC_IP, "tcp"));
    for name in ["wiki.example", "git.corp.example.com"] {
        assert_eq!(f, connect(&c, &[OTHER], Some(name), PUBLIC_IP, "tcp"));
        assert_eq!("r-f", &*lookup(&c, &[OTHER], name, "TXT").exit);
    }
    // Its own domain stays on it wherever the name points, and its network goes before the local one.
    assert_eq!("r-f", &*connect(&c, &[OTHER], Some("corp.example.com"), "192.168.1.20", "tcp").exit);
    assert_eq!("r-f", &*connect(&c, &[OTHER], None, "10.20.3.4", "tcp").exit);
    assert_eq!("direct", &*connect(&c, &[OTHER], None, "10.21.3.4", "tcp").exit);
    // The filter gives way for its domain only where the user keeps that on the VPN's own DNS.
    let mut kept = Setup { prefs: on_routes("quad9"), ..s };
    assert_eq!(Some(Resolver::Filter), walk(&kept, None, Some("corp.example.com"), PUBLIC_IP).1);
    kept.routes.last_mut().unwrap().vpn_dns = true;
    assert_eq!(Some(Resolver::Route), walk(&kept, None, Some("corp.example.com"), PUBLIC_IP).1);
}

/// A name one of the computer's networks gives is that network's, with its real address, unless a route or a block has it.
#[test]
fn a_networks_own_names_are_walked_as_its_own() {
    let s =
        Setup { sites: pairs(&[("shop.example", "w"), ("ads.example", BLOCK), ("news.example", DIRECT)]), ..work() };
    let c = config(&s);
    let go = |name: &str, ip: &str| {
        let to = To { name: Some(name), given: true, ip: address(ip), net: "tcp" };
        let o = c.seen_by(&Program::new(set(&[OTHER]))).walk(&to, &Cell::new(false)).out;
        (o.exit.to_string(), o.resolver)
    };
    assert_eq!(to("r-nl", Resolver::Local), go("intranet.example", PUBLIC_IP));
    assert_eq!(to("direct", Resolver::Local), go("intranet.example", "10.1.2.3"));
    assert_eq!(to("r-nl", Resolver::Local), go("news.example", PUBLIC_IP));
    assert_eq!(to("r-w", Resolver::Route), go("shop.example", PUBLIC_IP));
    assert_eq!(to("r-f", Resolver::Route), go("x.corp.example.com", "10.1.2.3"));
    assert_eq!(refused(), go("ads.example", PUBLIC_IP));
}

/// Several filter servers of the user's own are the filter, through the way of the worst of them.
#[test]
fn a_failover_is_the_filter_as_its_weakest_server_is_asked() {
    let own = |value: &str| {
        let f = Filter { value: value.into(), direct: true, ..on_routes(OWN).filter };
        Setup { default_route: DIRECT.into(), home: home(&["10.20.0.0/16"]), prefs: filtered(f), ..base() }
    };
    let at_home = lookup(&config(&own("10.20.0.53, 10.20.0.54")), &[OTHER], OTHER_NAME, "TXT");
    assert_eq!((HOME_WG, Some(Resolver::Filter)), (&*at_home.exit, at_home.resolver));
    let one_out = lookup(&config(&own("10.20.0.53, 9.9.9.9")), &[OTHER], OTHER_NAME, "TXT");
    assert_eq!(("direct", Some(Resolver::Filter)), (&*one_out.exit, one_out.resolver));
}

/// A proxy on this computer is an exit of its own: without UDP it refuses that, and its own program never goes into it.
#[test]
fn a_proxy_route_is_an_exit_of_its_own() {
    let on = |udp| {
        let s = with(base(), "p", OwnServer { socks5: Some(proxy(udp)), ..server("sp") });
        Setup { sites: pairs(&[("shop.example", "p")]), apps: pairs(&[("org.a", "p")]), ..s }
    };
    let c = config(&on(false));
    assert_eq!("r-p", &*connect(&c, &["org.a"], Some(OTHER_NAME), PUBLIC_IP, "tcp").exit);
    assert_eq!(TCP_ONLY, &*connect(&c, &["org.a"], Some(OTHER_NAME), PUBLIC_IP, "udp").exit);
    assert_eq!("r-p", &*connect(&c, &[OTHER], Some("shop.example"), PUBLIC_IP, "tcp").exit);
    assert_eq!("r-nl", &*connect(&c, &["/usr/bin/ssh"], Some("shop.example"), PUBLIC_IP, "tcp").exit);
    assert_eq!("r-p", &*connect(&config(&on(true)), &["org.a"], Some(OTHER_NAME), PUBLIC_IP, "udp").exit);
}

/// The walk takes its stand-in address from the config, so it follows the engine wherever its address pool stands.
#[test]
fn the_walk_follows_the_fake_address_block() {
    let s = Setup { apps: pairs(&[("org.w", "w")]), ..base() };
    let links = |r: &Route| (r.id.clone(), stand_in(r, 0));
    let links: IndexMap<String, Link> = s.active_routes().into_iter().map(links).collect();
    for fake_block in 0..compiler::fake_ranges().len() as i32 {
        let i = Input { fake_block, ..Input::new(s.clone(), links.clone(), "app.unbraid", true, "", "") };
        let text = linux(&compiler::compile(&i).unwrap(), &s, &Kin::default());
        let c = Config::read(&text, &s, &mut Lists::default()).unwrap();
        assert_eq!("r-w", &*connect(&c, &["org.w"], Some(OTHER_NAME), PUBLIC_IP, "tcp").exit, "block {fake_block}");
    }
}

/// A condition the walk can't judge is never guessed at: the config isn't read at all.
#[test]
fn an_unknown_condition_is_not_guessed_at() {
    let s = base();
    let links = s.active_routes().into_iter().map(|r| (r.id.clone(), stand_in(r, 0))).collect();
    let text = compiler::compile(&Input::new(s.clone(), links, "app.unbraid", true, "", "")).unwrap();
    let known = linux(&text, &s, &Kin::default());
    let read = |text: &str| Config::read(text, &s, &mut Lists::default());
    assert!(read(&known).is_some());
    for (from, into) in [
        (r#""network":"udp""#, r#""network":"sctp""#),
        (r#""port":53"#, r#""port":54"#),
        (r#""protocol":"dns""#, r#""source_port":53"#),
        (r#""action":"resolve""#, r#""action":"bypass""#),
    ] {
        assert!(known.contains(from), "{from}");
        assert!(read(&known.replace(from, into)).is_none(), "{into}");
    }
}

/// A rule's names go only through the rule's own tunnel, as the compiler sends them, whatever their app's route. A rule
/// that can't run refuses them.
#[test]
fn a_rules_name_goes_only_through_its_tunnel() {
    let here = Setup { home: subnet(), prefs: ruled(&[rule("lan", "192.168.178.10", "ts")]), ..base() };
    let c = config(&here);
    let by_rule = Outcome {
        exit: "home-ts".into(),
        resolver: Some(Resolver::Rule),
        via: Some("home-ts".into()),
        ..Outcome::default()
    };
    assert_eq!(by_rule, connect(&c, &[OTHER], Some("printer.lan"), PUBLIC_IP, "tcp"));
    assert_eq!(by_rule, connect(&c, &["org.a"], Some("printer.lan"), PUBLIC_IP, "tcp"));
    let off = config(&Setup { home: Home { subnets: vec![], ..subnet() }, ..here.clone() });
    assert_eq!(REJECT, &*connect(&off, &[OTHER], Some("printer.lan"), PUBLIC_IP, "tcp").exit);
    assert_eq!(REJECT, &*lookup(&off, &[OTHER], "printer.lan", "A").exit);
    // Without the rule, the same name is the local network's, as it always was.
    assert_eq!(
        Some(Resolver::Local),
        walk(&Setup { prefs: Prefs::default(), ..here }, None, Some("printer.lan"), PUBLIC_IP).1
    );
}

/// A rule's own server is its own kind of resolver, never taken for the filter.
#[test]
fn a_rules_server_is_never_taken_for_the_filter() {
    let prefs = Prefs { dns_rules: vec![rule("lan", "192.168.178.10", "ts")], ..on_routes("adguard") };
    let c = config(&Setup { home: subnet(), prefs, ..base() });
    let txt = lookup(&c, &[OTHER], "printer.lan", "TXT");
    assert_eq!((Some(Resolver::Rule), true), (txt.resolver, txt.blocks.is_empty()));
    let other = lookup(&c, &[OTHER], OTHER_NAME, "TXT");
    assert_eq!((Some(Resolver::Filter), false), (other.resolver, other.blocks.is_empty()));
}

/// Ping let out on the normal connection, and held back: the walk reads both.
#[test]
fn a_ping_is_walked_as_no_apps() {
    let direct = Setup { default_route: DIRECT.into(), apps: pairs(&[("org.a", "nl")]), ..base() };
    let ping = |s: &Setup| {
        let to = To { name: None, given: false, ip: address(PUBLIC_IP), net: "icmp" };
        config(s).seen_by(&Program::ping()).walk(&to, &Cell::new(false)).out.exit.to_string()
    };
    let out = Setup { prefs: Prefs { direct_ping: true, ..Prefs::default() }, ..direct.clone() };
    assert_eq!((HELD.to_string(), "direct".to_string()), (ping(&direct), ping(&out)));
    assert_eq!("r-nl", ping(&base()));
    assert_eq!(vec![UNTIED.to_string()], said(&direct, &out));
    assert_eq!(none(), said(&out, &out));
}

const SITES: [&str; 6] = ["n.example", "b.n.example", "c.b.n.example", "o.example", "x.o.example", "s.example"];
const IDS: [&str; 4] = ["nl", "m1", "w", "k1"];

fn keys() -> Vec<String> {
    (0..6).map(|n| format!("org.example.a{n}")).collect()
}

fn pick<T: Clone>(g: &mut StdRng, l: &[T]) -> T {
    l.choose(g).unwrap().clone()
}

/// Provider pages with their blocking on or off.
fn random_opts(g: &mut StdRng) -> IndexMap<String, IndexMap<String, String>> {
    let (n, m) = (pick(g, &["on", "off"]), pick(g, &["on", "off"]));
    opts(&[("nord", &[("protect", n)]), ("mullvad", &[("protect", m)])])
}

fn random(g: &mut StdRng) -> Setup {
    let any = [&IDS[..], &[DIRECT, BLOCK]].concat();
    let f = if g.random() {
        Filter::default()
    } else {
        Filter {
            routes: g.random(),
            direct: g.random(),
            direct_apps: g.random(),
            apps: keys()
                .into_iter()
                .filter(|_| g.random_bool(0.3))
                .collect::<Vec<_>>()
                .into_iter()
                .map(|k| (k, g.random()))
                .collect(),
            ..filter(pick(g, &["quad9", "adguard"]))
        }
    };
    let mut s = Setup {
        default_route: pick(g, &["nl", "m1", "w", DIRECT, DIRECT]).into(),
        opts: random_opts(g),
        prefs: Prefs { lan: g.random_bool(0.7), ..filtered(f) },
        ..base()
    };
    s.routes.iter_mut().take(2).for_each(|r| r.filter = pick(g, &[None, Some(true), Some(false)]));
    for k in keys() {
        if g.random_bool(0.6) {
            s.apps.insert(k, pick(g, &any).into());
        }
    }
    for n in SITES {
        if g.random() {
            s.sites.insert(n.into(), pick(g, &any).into());
        }
    }
    s
}

/// The most specific website of `s` that covers `name`, and its route.
fn site_of<'a>(s: &'a Setup, name: &str) -> Option<&'a str> {
    let covering = s.sites.iter().filter(|(n, _)| under(name, n));
    covering.max_by_key(|(n, _)| n.len()).map(|(_, id)| id.as_str())
}

/// Where an app and a website were set to go, for random setups: every one is followed.
#[test]
fn the_walk_follows_every_choice() {
    let mut g = StdRng::seed_from_u64(0x5EED);
    for i in 0..150 {
        let s = random(&mut g);
        let c = config(&s);
        let names: Vec<String> = SITES.iter().flat_map(|n| [n.to_string(), format!("zz.{n}")]).collect();
        for app in keys().into_iter().chain([OTHER.to_string()]) {
            for name in names.iter().map(String::as_str).chain([OTHER_NAME]) {
                let id = s.apps.get(&app).unwrap_or(&s.default_route);
                let id = if id == BLOCK { id } else { site_of(&s, name).unwrap_or(id) };
                let expected = match id {
                    BLOCK | "k1" => REJECT.to_string(),
                    DIRECT => DIRECT.to_string(),
                    id => format!("r-{id}"),
                };
                let got = connect(&c, &[&app], Some(name), PUBLIC_IP, "tcp").exit;
                assert_eq!(expected, *got, "{i}: {app} to {name} in {:?} {:?} {}", s.apps, s.sites, s.default_route);
            }
        }
    }
}

// ---- an independent model of what each connection gets, read from what the settings say, not from the walk -----------

#[derive(Clone, Debug, PartialEq, Default)]
struct Treat {
    leave: String,
    filter: bool,
    provider: bool,
}

fn model(s: &Setup, app: Option<&str>, name: Option<&str>) -> Treat {
    let f = &s.prefs.filter;
    let on = f.id.is_some();
    let plain = |leave: &str| Treat { leave: leave.into(), ..Treat::default() };
    let vpn = |id: &str| {
        let r = s.route(Some(id)).unwrap();
        if r.keyless {
            return plain("refused");
        }
        let filter = on && f.routes;
        Treat { leave: format!("vpn:{id}"), filter, provider: !filter && s.protects(r) }
    };
    let through = s.apps.iter().any(|(k, v)| v == DIRECT && f.through(k));
    let for_app = match app.and_then(|a| Some((a, s.apps.get(a)?.as_str()))) {
        None if s.default_route == DIRECT => Treat { filter: on && f.direct, ..plain("direct") },
        None => vpn(&s.default_route),
        Some((_, BLOCK)) => return plain("blocked"),
        Some((a, DIRECT)) => Treat { filter: f.through(a), ..plain("direct") },
        Some((_, id)) => vpn(id),
    };
    match name.and_then(|n| site_of(s, n)) {
        None => for_app,
        Some(BLOCK) => plain("blocked"),
        Some(DIRECT) => Treat { filter: on && (f.direct && s.default_route == DIRECT || through), ..plain("direct") },
        Some(id) => vpn(id),
    }
}

fn weaker(was: &Treat, now: &Treat) -> bool {
    let rank = |t: &Treat| match t.leave.as_str() {
        "blocked" => 3,
        "direct" => 0,
        _ => 2,
    };
    let vpn = |t: &Treat| t.leave.starts_with("vpn");
    if was.leave == "blocked" {
        return now.leave != "blocked";
    }
    if now.leave == "refused" || now.leave == "blocked" {
        return false;
    }
    rank(now) < rank(was)
        || rank(now) == rank(was)
            && (was.filter && !now.filter || vpn(was) && vpn(now) && was.provider && !now.provider && !now.filter)
}

fn change(g: &mut StdRng, s: &Setup) -> Setup {
    let mut s = s.clone();
    let any = [Some("nl"), Some("m1"), Some("w"), Some("k1"), Some(DIRECT), Some(BLOCK), None];
    let put = |m: &mut IndexMap<String, String>, k: &str, v: Option<&str>| match v {
        Some(v) => drop(m.insert(k.into(), v.into())),
        None => drop(m.shift_remove(k)),
    };
    match g.random_range(0..8) {
        0 => s.default_route = pick(g, &["nl", "m1", "w", DIRECT]).into(),
        1 => put(&mut s.apps, &pick(g, &keys()), pick(g, &any)),
        2 => put(&mut s.sites, pick(g, &SITES), pick(g, &any)),
        3 => {
            let f = &mut s.prefs.filter;
            (f.direct_apps, f.direct, f.routes) = (!f.direct_apps, g.random(), g.random());
        }
        4 => {
            let k = pick(g, &keys());
            match pick(g, &[Some(true), Some(false), None]) {
                Some(on) => drop(s.prefs.filter.apps.insert(k, on)),
                None => drop(s.prefs.filter.apps.shift_remove(&k)),
            }
        }
        5 => s.opts = random_opts(g),
        6 => s.routes[g.random_range(0..2)].filter = pick(g, &[None, Some(true), Some(false)]),
        _ => s.prefs.filter = Filter::default(),
    }
    s
}

/// A change no connection notices.
fn no_change(g: &mut StdRng, s: &Setup) -> Setup {
    let mut s = s.clone();
    match g.random_range(0..4) {
        0 => {
            if let Some((n, id)) = s.sites.iter().choose(g).map(|(n, id)| (format!("deep.zz.{n}"), id.clone())) {
                s.sites.insert(n, id);
            }
        }
        1 => s.favorites.push(Location::country("nord", 81, "DE", "Germany")),
        2 => s.routes[0].hue += 1,
        _ => {
            let k = pick(g, &keys());
            if !s.apps.contains_key(&k) && s.default_route != DIRECT {
                s.apps.insert(k, s.default_route.clone());
            }
        }
    }
    s
}

#[test]
fn random_restores_against_an_independent_model() {
    let mut g = StdRng::seed_from_u64(0xB4CC);
    let (mut worse, mut same) = (0, 0);
    for i in 0..500 {
        let here = random(&mut g);
        let real = g.random();
        let mut next = here.clone();
        for _ in 0..g.random_range(1..5) {
            next = if real { change(&mut g, &next) } else { no_change(&mut g, &next) };
        }
        let sites = here.sites.keys().chain(next.sites.keys());
        let names: BTreeSet<String> =
            sites.flat_map(|n| [n.clone(), format!("zz-check.{n}")]).chain([OTHER_NAME.to_string()]).collect();
        let apps: Vec<Option<String>> = [None].into_iter().chain(keys().into_iter().map(Some)).collect();
        let all = || apps.iter().flat_map(|a| names.iter().map(move |n| (a.as_deref(), Some(n.as_str()))));
        let lost: Vec<_> = all().filter(|(a, n)| weaker(&model(&here, *a, *n), &model(&next, *a, *n))).collect();
        let what = format!("{i}: {lost:?}\nhere {here:?}\nnext {next:?}");
        if !lost.is_empty() {
            worse += 1;
            assert!(!said(&here, &next).is_empty(), "missed {what}");
        } else if !real && all().all(|(a, n)| model(&here, a, n) == model(&next, a, n)) {
            same += 1;
            assert_eq!(none(), said(&here, &next), "{what}");
        }
    }
    assert!(worse > 60 && same > 60, "{worse}, {same}");
}

// ---- the traps earlier designs fell into, one each -------------------------------------------------------------------

#[test]
fn a_website_rule_added_under_another_or_removed_is_said() {
    let here = Setup { sites: pairs(&[("example.com", "w"), ("ads.example.com", BLOCK)]), ..base() };
    let sites = |s: &[(&str, &str)]| said(&here, &Setup { sites: pairs(s), ..here.clone() });
    let cdn = sites(&[("example.com", "w"), ("ads.example.com", BLOCK), ("cdn.example.com", DIRECT)]);
    assert_eq!(vec!["1 website goes from a VPN route to Direct."], cdn);
    assert_eq!(vec!["1 website that is blocked now won't be."], sites(&[("example.com", "w")]));
    // A rule under a blocked website opens that name: the most specific rule wins.
    let under = sites(&[("example.com", "w"), ("ads.example.com", BLOCK), ("x.ads.example.com", DIRECT)]);
    assert_eq!(vec!["1 website that is blocked now goes Direct."], under);
}

#[test]
fn an_app_moved_out_of_a_filter_scope_is_said() {
    let f = Filter { direct_apps: true, ..filter("quad9") };
    let here = Setup { apps: pairs(&[("org.a", DIRECT)]), prefs: filtered(f.clone()), ..base() };
    let own = Filter { apps: [("org.a".to_string(), false)].into(), ..f };
    assert_eq!(vec!["1 app loses the DNS filter."], said(&here, &Setup { prefs: filtered(own), ..here.clone() }));
    // Its own filter switch moved to the routes' scope: the app is on Direct, so it loses it too; and the default route's
    // Nord blocking (ads and malicious domains) gives way to Quad9, which blocks malware only.
    assert_eq!(
        vec![
            "1 app loses the DNS filter.",
            "The default route gets DNS blocking that blocks fewer kinds of sites than now."
        ],
        said(&here, &Setup { prefs: on_routes("quad9"), ..here.clone() })
    );
}

#[test]
fn removing_a_direct_website_whose_lookups_the_filter_answered_is_said() {
    let prefs = filtered(Filter { direct: true, ..filter("quad9") });
    let here = Setup { default_route: DIRECT.into(), sites: pairs(&[("example.com", DIRECT)]), prefs, ..base() };
    // The website now follows its app, here a Direct default that the filter covers too: only its HTTPS and SVCB
    // questions, answered on this computer now, go out.
    let bare = |s: &Setup| Setup { sites: IndexMap::new(), ..s.clone() };
    assert_eq!(
        vec!["1 website sends some DNS lookups Direct that don't go out Direct now."],
        said(&here, &bare(&here))
    );
    // With the filter on Direct apps only, a Direct app's website loses nothing but those: the app asks the filter itself.
    let prefs = filtered(Filter { direct_apps: true, ..filter("quad9") });
    let apps = Setup { default_route: "nl".into(), apps: pairs(&[("org.a", DIRECT)]), prefs, ..here };
    assert!(!said(&apps, &bare(&apps)).is_empty());
}

/// Two entries that run as one program go together: the first with a route leads, and what gets weaker is said once.
#[test]
fn apps_that_run_as_one_program_are_judged_together() {
    let one = |k: &str| if k == "org.b" || k == "org.c" { strs(&["org.b", "org.c"]) } else { vec![] };
    let here = Setup { apps: pairs(&[("org.b", BLOCK), ("org.c", DIRECT)]), ..base() };
    let only = |a: &[(&str, &str)]| Setup { apps: pairs(a), ..here.clone() };
    // org.c loses nothing while org.b, which leads, stays blocked.
    assert_eq!(none(), notes(&here, &only(&[("org.b", BLOCK)]), &one, &NbNets::default()));
    // Then org.c leads: the program goes Direct.
    assert_eq!(
        vec!["1 app that is blocked now goes Direct."],
        notes(&here, &only(&[("org.c", DIRECT)]), &one, &NbNets::default())
    );
    // Without knowing they are one, only org.b would seem to open, onto the default route.
    assert_eq!(vec!["1 app that is blocked now won't be."], said(&here, &only(&[("org.c", DIRECT)])));
    // A program's own path, set before its entry was: the entry's route comes first.
    let path = |k: &str| match k {
        "org.b" => strs(&["org.b"]),
        "/usr/bin/b" => strs(&["org.b", "/usr/bin/b"]),
        _ => vec![],
    };
    let here = only(&[("/usr/bin/b", "w")]);
    assert_eq!(none(), notes(&here, &only(&[("/usr/bin/b", DIRECT), ("org.b", "w")]), &path, &NbNets::default()));
    assert_eq!(
        vec!["1 app goes from a VPN route to Direct."],
        notes(&here, &only(&[("/usr/bin/b", "w"), ("org.b", DIRECT)]), &path, &NbNets::default())
    );
}

/// Two programs of one app without a route of its own: the engine meets the rule of the lowest route id first, whichever
/// program it was set for, and a program on the default route has none.
#[test]
fn of_two_programs_the_first_rule_leads() {
    let one = |_: &str| strs(&["org.b", "/opt/b/a", "/opt/b/b"]);
    let on = |a: &[(&str, &str)]| Setup { apps: pairs(a), ..base() };
    let check = |was: &[(&str, &str)], now: &[(&str, &str)]| notes(&on(was), &on(now), &one, &NbNets::default());
    let direct = vec!["1 app goes from a VPN route to Direct."];
    assert!(DIRECT < "w" && base().default_route.as_str() < "w");
    // Both go Direct already.
    assert_eq!(none(), check(&[("/opt/b/a", "w"), ("/opt/b/b", DIRECT)], &[("/opt/b/b", DIRECT)]));
    assert_eq!(direct, check(&[("/opt/b/a", "w")], &[("/opt/b/a", "w"), ("/opt/b/b", DIRECT)]));
    // The first rule was a VPN's: without it the program goes Direct.
    let ch = |a: &[(&str, &str)]| {
        let mut s = on(a);
        s.routes.push(Route { id: "ch".into(), ..s.routes[0].clone() });
        s
    };
    let both = ch(&[("/opt/b/a", DIRECT), ("/opt/b/b", "ch")]);
    assert_eq!(direct, notes(&both, &ch(&[("/opt/b/a", DIRECT)]), &one, &NbNets::default()));
    let default = base().default_route;
    assert_eq!(none(), check(&[("/opt/b/a", &default), ("/opt/b/b", DIRECT)], &[("/opt/b/b", DIRECT)]));
}

/// Grouping looks at every app installed for each routed one: more than are checked aren't grouped at all.
#[test]
fn too_many_apps_are_not_grouped() {
    let apps = |n: usize| (0..n).map(|n| (format!("/opt/a{n}"), DIRECT.to_string())).collect::<IndexMap<_, _>>();
    let profile = |n: usize| Profile { apps: apps(n), ..Profile::new("P", "nl") };
    let never = |_: &str| -> Vec<String> { panic!("grouped") };
    for s in [Setup { apps: apps(MAX_APPS + 1), ..base() }, Setup { profiles: vec![profile(MAX_APPS + 1)], ..base() }] {
        assert_eq!(vec![CUT], notes(&base(), &s, &never, &NbNets::default()));
    }
}

/// The exits stay VPN routes, but what they hide changes.
#[test]
fn a_default_moved_to_a_proxy_and_a_dropped_hop_are_said() {
    let mut s = with(base(), "p", OwnServer { socks5: Some(proxy(true)), ..server("sp") });
    s.routes.iter_mut().find(|r| r.id == "w").unwrap().via = Some("nl".into());
    s.apps = pairs(&[("org.a", "w")]);
    let moved = "The default route goes to a proxy on this computer instead of a VPN.";
    let to_proxy = Setup { default_route: "p".into(), ..s.clone() };
    assert!(said(&s, &to_proxy).iter().any(|n| n == moved));
    assert!(!said(&to_proxy, &to_proxy).iter().any(|n| n == moved));
    assert!(!said(&Setup { default_route: DIRECT.into(), ..s.clone() }, &to_proxy).iter().any(|n| n == moved));
    let mut straight = s.clone();
    straight.routes.iter_mut().for_each(|r| r.via = None);
    let dropped = said(&s, &straight);
    assert_eq!(1, dropped.len(), "{dropped:?}");
    assert!(
        dropped[0].ends_with(" no longer goes through another route first (Via), so its server sees your own address.")
    );
    assert_eq!(none(), said(&straight, &s));
    // In no use, it says nothing.
    let idle = |s: &Setup| Setup { apps: IndexMap::new(), ..s.clone() };
    assert_eq!(none(), said(&idle(&s), &idle(&straight)));
}

#[test]
fn traffic_refused_now_that_would_go_out_is_said() {
    let on = |r: &str| Setup { apps: pairs(&[("org.a", r)]), sites: pairs(&[("example.com", r)]), ..base() };
    assert_eq!(
        vec![
            "1 app and 1 website that can't connect now, because their routes wait for a server's config, go out Direct \
             without it."
        ],
        said(&on("k1"), &on(DIRECT))
    );
    let def = Setup { default_route: "k1".into(), ..base() };
    assert_eq!(
        vec![
            "The default route can't connect now, because its route waits for a server's config. After the restore its \
             traffic goes out."
        ],
        said(&def, &base())
    );
}

#[test]
fn a_narrower_home_range_is_said_at_either_end() {
    let on = |ranges: &[&str]| Setup { home: home(ranges), ..base() };
    let here = on(&["10.0.0.0/8"]);
    assert_eq!(vec![HOME_DIRECT], said(&here, &on(&["10.20.0.0/16"])));
    // Cut at its far end only: the first address stays covered.
    assert_eq!(vec![HOME_DIRECT], said(&here, &on(&["10.0.0.0/9"])));
    // A hole in its middle.
    assert_eq!(vec![HOME_DIRECT], said(&here, &on(&["10.0.0.0/9", "10.192.0.0/10"])));
    // Wider says nothing.
    assert_eq!(none(), said(&on(&["10.20.0.0/16"]), &here));
    assert_eq!(none(), said(&on(&["10.0.0.0/9", "10.192.0.0/10"]), &here));
}

#[test]
fn a_website_on_direct_takes_a_vpn_app_direct_there_too() {
    let here = Setup { default_route: DIRECT.into(), apps: pairs(&[("org.browser", "nl")]), ..base() };
    // Some of its traffic is tied to no app: held off Direct while an app is on a VPN, its website rule now sends it Direct.
    assert_eq!(
        vec!["1 website goes from a VPN route to Direct.", UNTIED],
        said(&here, &Setup { sites: pairs(&[("example.com", DIRECT)]), ..here.clone() })
    );
}

#[test]
fn every_loss_has_a_sentence() {
    let on = |a: &str, b: &str| Setup {
        apps: pairs(&[("org.a", a), ("org.b", b)]),
        sites: pairs(&[("a.example", a), ("b.example", b)]),
        prefs: filtered(Filter { direct_apps: true, ..filter("quad9") }),
        home: home(&["10.20.0.0/16"]),
        ..base()
    };
    let here = on("nl", BLOCK);
    let next = Setup { default_route: DIRECT.into(), home: home(&["10.20.0.0/24"]), ..on(DIRECT, DIRECT) };
    // a.example goes Direct as the default does: said once, for the default. Its own rule picks who answers it, Quad9 for
    // Direct traffic that passes through, which blocks less than Nord's blocking now: said for it.
    assert_eq!(
        vec![
            DEFAULT_DIRECT,
            "1 app goes from a VPN route to Direct.",
            HOME_DIRECT,
            "1 app that is blocked now goes Direct.",
            "1 website that is blocked now goes Direct.",
            UNTIED,
            "1 website gets DNS blocking that blocks fewer kinds of sites than now.",
            &format!("{GIVEN}1 website sends some DNS lookups Direct that don't go out Direct now."),
        ],
        said(&here, &next)
    );
    let plain = base();
    let off = Setup { opts: opts(&[("nord", &[("protect", "off")])]), ..plain.clone() };
    assert_eq!(vec!["The default route loses the provider's ad and tracker blocking it has now."], said(&plain, &off));
    let quad9 = Setup { prefs: on_routes("quad9"), ..plain.clone() };
    assert_eq!(vec!["The DNS filter is turned off."], said(&quad9, &plain));
    let unused = Setup { prefs: filtered(filter("quad9")), ..plain.clone() };
    assert_eq!(vec!["The default route loses the DNS filter."], said(&quad9, &unused));
    // Another filter that blocks other kinds of sites: AdGuard blocks ads and trackers, not the malware Quad9 blocks.
    assert_eq!(
        vec![
            "The DNS filter changes to AdGuard DNS.",
            "The default route gets DNS blocking that blocks fewer kinds of sites than now.",
        ],
        said(&quad9, &Setup { prefs: on_routes("adguard"), ..plain.clone() })
    );
    let closed = Setup { prefs: Prefs { lan: false, ..Prefs::default() }, ..plain.clone() };
    assert_eq!(vec!["Apps can reach the local network again."], said(&closed, &plain));
    let mullvad = |o: &[(&str, &str)]| Setup { default_route: "m1".into(), opts: opts(&[("mullvad", o)]), ..base() };
    assert_eq!(
        vec![
            "Mullvad stops blocking adult sites and gambling sites.",
            "Mullvad no longer keeps to the servers it owns.",
            "The default route gets DNS blocking that blocks fewer kinds of sites than now.",
        ],
        said(
            &mullvad(&[("protect", "on"), ("adult", "on"), ("gambling", "on"), ("owned", "on")]),
            &mullvad(&[("protect", "on")])
        )
    );
}

#[test]
fn a_mullvad_setup_that_stops_its_disguise_is_said() {
    let now = |o: &[(&str, &str)]| Setup { default_route: "m1".into(), opts: opts(&[("mullvad", o)]), ..base() };
    let warning = "Mullvad stops using its Shadowsocks disguise, so networks that block VPNs can see its connections.";
    let here = now(&[("disguise", "shadowsocks")]);
    assert_eq!(vec![warning], said(&here, &now(&[])));
    assert_eq!(none(), said(&here, &here));
    // Not for a provider the restored setup has no route on.
    let mut gone = base();
    gone.routes.retain(|r| r.id != "m1");
    assert!(!said(&here, &gone).contains(&warning.to_string()));
}

#[test]
fn a_setup_that_can_not_be_compiled_is_said_so() {
    let peer = WgPeer::new("Bad", "short", strs(&["10.0.0.2/32"]), "short", "203.0.113.9:51820", strs(&["0.0.0.0/0"]));
    let mut bad = Setup { apps: pairs(&[("org.a", "bad")]), ..base() };
    bad.routes.push(Route { wg: Some(peer), ..Route::new("bad", Location::default()) });
    assert_eq!(vec![UNKNOWN], said(&bad, &base()));
    assert_eq!(vec![UNKNOWN], said(&base(), &bad));
}

/// Of two Tailscale exits the second is blocked, so an app on it that the restored setup lets out is said.
#[test]
fn an_app_on_a_second_exit_node_counts_as_blocked() {
    let exit = |id: &str, node: &str| Route { ts_exit: Some(node.into()), ..Route::new(id, Location::default()) };
    let mut two = Setup { apps: pairs(&[("org.a", "t1"), ("org.b", "t2")]), ..base() };
    two.routes.extend([exit("t1", "100.64.0.1"), exit("t2", "100.64.0.2")]);
    assert_eq!(vec!["1 app that is blocked now won't be."], said(&two, &base()));
    // The other way, only the app on the exit in use is one that loses its blocking.
    assert_eq!(
        vec![
            "While Tailscale waits for you to sign in, its sign-in pages go Direct.",
            "1 app loses the provider's ad and tracker blocking it has now."
        ],
        said(&base(), &two)
    );
}

/// Through a real file, with its keys and without: nothing changes, and nothing is said.
#[test]
fn a_restore_over_the_same_setup_says_nothing() {
    let prefs = filtered(Filter { routes: true, direct_apps: true, ..filter("quad9") });
    let s = Setup {
        apps: pairs(&[("org.a", "w"), ("org.b", BLOCK), ("org.c", "f")]),
        sites: pairs(&[("example.com", DIRECT)]),
        prefs,
        home: home(&["10.20.0.0/16"]),
        ..work()
    };
    let c = through_file(&s, true);
    assert_eq!(none(), said(&s, &backup::restored(&s, &c, false, 0).unwrap()));
    let full = crate::backup::tests::full();
    let c = through_file(&full, true);
    let again = backup::restored(&full, &c, false, 0).unwrap();
    // The proxy's UDP has to be allowed again only when it is another's: here it is the same.
    assert_eq!(none(), said(&full, &again));
}

/// A website or app named like a made-up probe can't stand in for the default route.
#[test]
fn a_rule_can_not_capture_the_probes() {
    let next = Setup {
        default_route: DIRECT.into(),
        sites: pairs(&[(OTHER_NAME, "nl")]),
        apps: pairs(&[("unbraid.check.other", "nl")]),
        ..base()
    };
    assert_eq!(vec![DEFAULT_DIRECT], said(&base(), &next));
}

/// A website with a route of its own that goes Direct with the default is said for itself, not folded into the default.
#[test]
fn a_website_leaving_its_own_route_with_the_default_is_said() {
    let here = Setup { sites: pairs(&[("bank.example", "m1")]), ..base() };
    let next = Setup { default_route: DIRECT.into(), sites: pairs(&[("bank.example", DIRECT)]), ..base() };
    assert_eq!(vec![DEFAULT_DIRECT, "1 website goes from a VPN route to Direct."], said(&here, &next));
}

/// A website a Direct app reaches through a route: its loss there is said, as no app is left outside.
#[test]
fn a_direct_apps_website_is_said() {
    let here = Setup { apps: pairs(&[("org.a", DIRECT)]), sites: pairs(&[("work.example", "nl")]), ..base() };
    let next = Setup { sites: IndexMap::new(), ..here.clone() };
    assert_eq!(vec!["1 website goes from a VPN route to Direct."], said(&here, &next));
}

// ---- what only this app has: each protection, taken away, is said ------------------------------------------------------

/// The FortiGate route's own network and domain, no longer carried by it: never said as the local network's.
#[test]
fn a_fortigates_networks_and_domains_are_said() {
    let here = work();
    let only = |d: &[&str]| {
        let mut s = here.clone();
        s.routes.last_mut().unwrap().destinations = strs(d);
        s
    };
    let one = "1 domain or network you send through a route goes from a VPN route to Direct.";
    assert_eq!(vec![one], said(&here, &only(&["corp.example.com"])));
    assert_eq!(vec![one], said(&here, &only(&["10.20.0.0/16"])));
    let both = "2 domains and networks you send through a route go from a VPN route to Direct.";
    assert_eq!(vec![both], said(&here, &only(&[])));
    assert_eq!(
        lost(&[(Who::Dest("10.20.0.0/16".into()), &[Loss::ToDirect])]),
        losses_of(&here, &only(&["corp.example.com"]))
    );
    // A narrower network, and one the restored setup gives another route: only the first loses anything.
    assert_eq!(vec![one], said(&here, &only(&["corp.example.com", "10.20.0.0/17"])));
    let mut moved = without_destinations(&here);
    moved.routes[2].destinations = here.routes.last().unwrap().destinations.clone();
    moved.added = strs(&["w"]);
    assert_eq!(none(), said(&here, &moved));
    // The profile that listed the route no longer does.
    assert_eq!(vec![both], said(&here, &Setup { added: vec![], ..here.clone() }));
}

/// Waiting for its login again, the gateway refuses what it carries: nothing is weaker now. The other way round is said.
#[test]
fn a_fortigate_waiting_for_its_login_is_said_as_waiting() {
    let here = work();
    let mut wait = here.clone();
    let v = wait.servers.last().unwrap().without_secrets();
    *wait.servers.last_mut().unwrap() = OwnServer { keyless: true, ..v.clone() };
    let r = wait.routes.last_mut().unwrap();
    (r.forti, r.keyless) = (v.forti, true);
    assert_eq!(none(), said(&here, &wait));
    assert_eq!(
        vec![
            "2 domains and networks you send through a route that can't connect now, because their routes wait for a \
             server's config, go out Direct without it."
        ],
        said(&wait, &without_destinations(&wait))
    );
}

/// An app, a website and the default route on a FortiGate, sent Direct.
#[test]
fn what_leaves_a_fortigate_is_said() {
    let on = |r: &str| Setup {
        default_route: r.into(),
        apps: pairs(&[("org.mail", r)]),
        sites: pairs(&[("wiki.example", r)]),
        ..work()
    };
    let here = on("f");
    let said_of = |s: Setup| said(&here, &s);
    assert_eq!(
        vec!["1 app goes from a VPN route to Direct."],
        said_of(Setup { apps: pairs(&[("org.mail", DIRECT)]), ..here.clone() })
    );
    assert_eq!(
        vec!["1 website goes from a VPN route to Direct."],
        said_of(Setup { sites: pairs(&[("wiki.example", DIRECT)]), ..here.clone() })
    );
    assert_eq!("The default route goes from Work to Direct.", said_of(on(DIRECT))[0]);
}

/// Who a FortiGate is: another gateway under the same name, or another certificate trusted for it.
#[test]
fn a_fortigate_that_changes_is_said() {
    let here = Setup { apps: pairs(&[("org.mail", "f")]), ..work() };
    let to = |p: FortiProfile| {
        let mut s = here.clone();
        s.servers.last_mut().unwrap().forti = Some(p.clone());
        s.routes.last_mut().unwrap().forti = Some(p);
        said(&here, &s)
    };
    let gateway = |g: &str| to(FortiProfile { gateway: g.into(), ..forti() });
    assert_eq!(vec!["\"Work\" connects to vpn.evil.example instead of vpn.work.example."], gateway("vpn.evil.example"));
    assert_eq!(vec!["\"Work\" connects to another server at vpn.work.example."], gateway("vpn.work.example:443"));
    assert_eq!(none(), gateway("https://vpn.work.example:10443/"));
    let trust = "\"Work\" changes which certificate it accepts from its FortiGate.";
    assert_eq!(vec![trust], to(FortiProfile { trusted_cert: vec![], ..forti() }));
    assert_eq!(vec![trust], to(FortiProfile { trusted_cert: vec!["cd".repeat(32)], ..forti() }));
}

/// `preferred_by`: a name kept on a route is never asked of the computer's own network. Taken off it, that network
/// answers it where it knows it, which is said apart, as it holds on such a network only.
#[test]
fn a_name_the_network_would_answer_again_is_said() {
    let here = Setup { sites: pairs(&[("shop.example", "w")]), ..base() };
    assert_eq!(
        vec![format!("{GIVEN}1 website sends some DNS lookups Direct that don't go out Direct now.")],
        said(&here, &base())
    );
    // On Direct it was that network's already.
    assert_eq!(
        none(),
        said(&Setup { sites: pairs(&[("shop.example", DIRECT)]), ..base() }, &base())
            .into_iter()
            .filter(|n| n.starts_with(GIVEN))
            .collect::<Vec<_>>()
    );
    // Without the local network let through, a domain on a FortiGate goes to the default route's tunnel, but its name to
    // the network.
    let prefs = Prefs { lan: false, ..Prefs::default() };
    let here = Setup { prefs, ..work() };
    assert_eq!(
        vec![format!(
            "{GIVEN}1 domain or network you send through a route sends some DNS lookups Direct that don't go out Direct now."
        )],
        said(&here, &without_destinations(&here))
    );
}

/// `failover`: one of several filter servers at home replaced by one asked outside any tunnel.
#[test]
fn a_filter_server_asked_directly_is_said() {
    let own = |value: &str| {
        let f = Filter { value: value.into(), direct: true, ..filter(OWN) };
        Setup { default_route: DIRECT.into(), home: home(&["10.20.0.0/16"]), prefs: filtered(f), ..base() }
    };
    let here = own("10.20.0.53, 10.20.0.54");
    let direct = "The default route sends some DNS lookups Direct that don't go out Direct now.";
    assert_eq!(
        vec!["The DNS filter changes to 10.20.0.53 and 9.9.9.9.", direct],
        said(&here, &own("10.20.0.53, 9.9.9.9"))
    );
    // The home tunnel gone, both are.
    let gone = Setup { home: Home::default(), ..here.clone() };
    assert!(said(&here, &gone).contains(&direct.to_string()));
    assert_eq!(vec!["The DNS filter changes to 10.20.0.53."], said(&here, &own("10.20.0.53")));
    // Nothing in the file turns the sentence around.
    let turned = said(&here, &own("10.20.0.53, \u{202E}9.9.9.9\u{202C}")).join(" ");
    assert!(turned.contains("The DNS filter") && !turned.contains(['\u{202E}', '\u{202C}']), "{turned:?}");
    // On VPN routes, a failover taken away is the filter taken away.
    let routes =
        Setup { prefs: filtered(Filter { value: "10.20.0.53, 9.9.9.9".into(), ..on_routes(OWN).filter }), ..base() };
    assert_eq!(vec!["The DNS filter is turned off."], said(&routes, &base()));
    // Nothing is known of what your own servers block, and Nord's blocking gives way to them.
    assert_eq!(
        vec![
            "The DNS filter is added: 10.20.0.53 and 9.9.9.9.",
            "The default route gets DNS blocking that blocks fewer kinds of sites than now."
        ],
        said(&base(), &routes)
    );
}

/// A route's domains taken off the filter, onto that VPN's own DNS.
#[test]
fn a_domain_that_leaves_the_filter_is_said() {
    let here = Setup { prefs: on_routes("quad9"), ..work() };
    let mut next = here.clone();
    next.routes.last_mut().unwrap().vpn_dns = true;
    assert_eq!(vec!["1 domain or network you send through a route loses the DNS filter."], said(&here, &next));
    assert_eq!(none(), said(&next, &here));
}

/// Domains reached through Tailscale come from the backup, unlike the rest of the tailnet's settings.
#[test]
fn a_domain_no_longer_reached_through_tailscale_is_said() {
    let here = Setup { home: Home { domains: strs(&["nas.home.example"]), ..subnet() }, ..base() };
    let next = Setup { home: subnet(), ..here.clone() };
    assert_eq!(vec![HOME_DIRECT], said(&here, &next));
}

/// A proxy is no longer what an app goes through, or carries the UDP it refused; another one takes its name.
#[test]
fn what_leaves_a_proxy_is_said() {
    let on = |p: Socks5Profile, r: &str| {
        let s = with(base(), "p", OwnServer { socks5: Some(p), ..server("sp") });
        Setup { apps: pairs(&[("org.a", r)]), ..s }
    };
    let here = on(proxy(false), "p");
    assert_eq!(vec!["1 app goes from a VPN route to Direct."], said(&here, &on(proxy(false), DIRECT)));
    assert_eq!(
        vec!["1 app sends UDP traffic through a VPN route, where it is refused now."],
        said(&here, &on(proxy(true), "p"))
    );
    let other = "\"ssh -D\" is another proxy on this computer now.";
    assert_eq!(vec![other], said(&here, &on(Socks5Profile { port: 1081, ..proxy(false) }, "p")));
    let program = Socks5Profile { program: Some("/usr/bin/gost".into()), ..proxy(false) };
    assert_eq!(vec![other], said(&here, &on(program, "p")));
}

/// A route through another first: both waiting for their providers, as every provider route is here, is no fault of theirs.
#[test]
fn a_route_through_another_is_walked_as_up() {
    let mut s = Setup { apps: pairs(&[("org.a", "w")]), ..base() };
    s.routes[2].via = Some("nl".into());
    assert_eq!("r-w", walk(&s, Some("org.a"), None, PUBLIC_IP).0);
    assert_eq!(
        vec!["1 app goes from a VPN route to Direct."],
        said(&s, &Setup { apps: pairs(&[("org.a", DIRECT)]), ..s.clone() })
    );
    // Through one that waits for its config it can't go, now, but once that is there it does.
    s.routes[2].via = Some("k1".into());
    assert_eq!(REJECT, walk(&s, Some("org.a"), None, PUBLIC_IP).0);
    let given = config_at(&s, true, &Situation::default());
    assert_eq!("r-w", &*connect(&given, &["org.a"], None, PUBLIC_IP, "tcp").exit);
}

// ---- what each server and rule is ------------------------------------------------------------------------------------

#[test]
fn an_added_filter_and_home_tunnel_are_named() {
    assert_eq!("The DNS filter is added: Quad9.", said(&base(), &Setup { prefs: on_routes("quad9"), ..base() })[0]);
    // NextDNS's profile is what tells one subscription from another.
    let next = Filter { value: "abc123".into(), ..on_routes("nextdns").filter };
    assert_eq!(
        "The DNS filter is added: NextDNS profile abc123.",
        said(&base(), &Setup { prefs: filtered(next), ..base() })[0]
    );
    let next = Setup { home: home(&["10.20.0.0/16"]), ..base() };
    let added = vec!["Your home WireGuard is added and connects to 203.0.113.7."];
    let restored = |keys| backup::restored(&base(), &through_file(&next, keys), false, 0).unwrap();
    assert_eq!(added, said(&base(), &restored(true)));
    assert_eq!(none(), said(&base(), &restored(false)));
}

#[test]
fn own_servers_are_compared_by_every_address_they_connect_to() {
    let office = |second: &str| {
        let text = format!(
            "client\ndev tun\nremote 203.0.113.2 1194\nremote {second} 1194\nremote-cert-tls server\n<ca>\n-----BEGIN \
             CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n</ca>\n"
        );
        let o = manual::parse_ovpn(&text, "Office", "u", "p").unwrap();
        with(base(), "o", OwnServer { ovpn: Some(o), ..server("so") })
    };
    assert_eq!(
        vec!["\"Office\" connects to another server at 198.51.100.9."],
        said(&office("203.0.113.3"), &office("198.51.100.9"))
    );
    // Hosts are compared whole: two long names that differ only at their start are two servers.
    let long = |first: &str| {
        let mut s = base();
        s.servers[0].wg.as_mut().unwrap().endpoint = format!("{first}{}.example.net:51820", "a".repeat(100));
        s
    };
    let notes = said(&long("x"), &long("y"));
    assert!(
        notes.len() == 1 && notes[0].starts_with("\"Box 1\" connects to another server at …") && notes[0].len() < 120,
        "{notes:?}"
    );
    // The home tunnel by its address, key and DNS servers.
    let of = |w: WgPeer| Setup { home: Home { wg: Some(w), ..Home::default() }, ..base() };
    let at_home = wg_dns(7, &["10.20.0.0/16"], &["10.20.0.1"]);
    let here = of(at_home.clone());
    assert_eq!(
        vec!["Your home WireGuard uses other DNS servers: 9.9.9.9."],
        said(&here, &of(WgPeer { dns: strs(&["9.9.9.9"]), ..at_home.clone() }))
    );
    assert_eq!(
        vec!["Your home WireGuard no longer sets its own DNS servers."],
        said(&here, &of(WgPeer { dns: vec![], ..at_home.clone() }))
    );
    assert_eq!(
        vec!["Your home WireGuard connects to another server at 203.0.113.7."],
        said(&here, &of(WgPeer { public_key: format!("{}E=", "C".repeat(42)), ..at_home }))
    );
}

/// A certificate authority of a profile in tests/fixtures/compiler.
fn authority(file: &str) -> String {
    let path = format!("{}/tests/fixtures/compiler/{file}.ovpn", env!("CARGO_MANIFEST_DIR"));
    let text = std::fs::read_to_string(path).unwrap();
    text.split_once("<ca>").unwrap().1.split_once("</ca>").unwrap().0.trim().to_string()
}

#[test]
fn a_changed_openvpn_identity_is_shown() {
    let (a, b) = (authority("nord-double.udp"), authority("expressvpn"));
    let (pin, other) = ("ab".repeat(32), "cd".repeat(32));
    let config = |certs: &str, checks: &str| {
        let ca = if certs.is_empty() { String::new() } else { format!("<ca>\n{certs}\n</ca>\n") };
        format!("client\ndev tun\nremote office.example 1194\n{ca}{checks}")
    };
    let setup = |text: &str| {
        let o = manual::parse_ovpn(text, "Office", "", "").unwrap();
        Setup {
            servers: vec![OwnServer { ovpn: Some(o), ..server("office") }],
            routes: vec![base().routes[0].clone()],
            ..base()
        }
    };
    let check = |before: &str, after: &str, changed: bool| {
        let warning = "\"Office\" changes how it verifies the OpenVPN server's identity.".to_string();
        let expected = if changed { vec![warning] } else { vec![] };
        assert_eq!(expected, said(&setup(before), &setup(after)), "{before}\n→\n{after}");
    };
    let rules = format!("verify-x509-name Office name\npeer-fingerprint {pin}\nremote-cert-tls server\n");
    let here = config(&a, &rules);
    check(&here, &config(&b, &rules), true);
    check(&here, &config("", &rules), true);
    for next in [
        rules.replace(&pin, &other),
        rules.replace("Office", "office"),
        rules.replace("Office name", "Office name-prefix"),
        rules.replace("remote-cert-tls server", "remote-cert-tls client"),
        format!("{rules}remote-cert-ku a0\n"),
        format!("{rules}tls-cert-profile preferred\n"),
        format!("{rules}ns-cert-type server\n"),
    ] {
        check(&here, &config(&a, &next), true);
    }
    // The same certificates in another order and other line lengths, and the same pin written otherwise.
    let cert = manual::pem_sections(&a)[0].trim().to_string();
    let lines: Vec<&str> = cert.lines().collect();
    let body: Vec<char> = lines[1..lines.len() - 1].concat().chars().collect();
    let body: Vec<String> = body.chunks(20).map(|c| c.iter().collect()).collect();
    let wrapped = format!("{}\n{}\n{}", lines[0], body.join("\n"), lines[lines.len() - 1]);
    let colons: Vec<char> = pin.to_uppercase().chars().collect();
    let colons: Vec<String> = colons.chunks(2).map(|c| c.iter().collect()).collect();
    let equal = rules.replace("remote-cert-tls server\n", "").replace(&pin, &colons.join(":"));
    check(
        &config(&format!("{cert}\n{b}"), &format!("{rules}peer-fingerprint {other}\n")),
        &config(
            &format!("{b}\n{wrapped}\n{cert}"),
            &format!("peer-fingerprint {other}\n{equal}tls-cert-profile legacy\nverb 4\n"),
        ),
        false,
    );
    check(&config("", &rules), &config("", &format!("{rules}tls-cert-profile preferred\n")), false);
    let old = "verify-x509-name old name\nverify-x509-name Office name";
    check(&here, &here.replace("verify-x509-name Office name", old), false);
    for (was, now, changed) in [
        ("verify-x509-name Office", "verify-x509-name Office subject", false),
        ("remote-cert-ku a0 88", "remote-cert-ku 88 A0 a0", false),
        ("remote-cert-ku 80 a0", "remote-cert-ku 80", false),
        ("remote-cert-ku a0", "remote-cert-ku 80", true),
        ("remote-cert-eku \"TLS Web Server Authentication\"", "remote-cert-eku 1.3.6.1.5.5.7.3.1", false),
        ("remote-cert-eku 1.3.6.1.5.5.7.3.1", "remote-cert-tls server", true),
        ("remote-cert-eku \"Microsoft Commercial Code Signing\"", "remote-cert-eku 1.3.6.1.4.1.311.2.1.22", false),
        ("remote-cert-eku \"Microsoft Individual Code Signing\"", "remote-cert-eku 1.3.6.1.4.1.311.2.1.21", false),
    ] {
        check(&config(&a, &format!("{was}\n")), &config(&a, &format!("{now}\n")), changed);
    }
}

/// As the engine's verifier reads a key usage list, which the profile's text alone doesn't show.
#[test]
fn key_usages_are_compared_as_the_verifier_reads_them() {
    let of = |v: &[&str]| key_usage(&strs(v));
    assert_eq!(of(&["88", "a0"]), of(&["A0", "88", "a0"]));
    assert_eq!(set(&["80"]), of(&["80", "a0"])); // whatever has both has the first
    assert_eq!(set(&[]), of(&["0", "88"])); // a leading zero turns the check off
    assert_eq!(set(&["88"]), of(&["88", "0"]));
    assert_eq!(set(&["invalid"]), of(&["0xa0"]));
    assert_eq!(set(&["unmatchable"]), of(&["1a0"]));
}

/// Through a real file: only a backup with keys can bring another OpenVPN identity.
#[test]
fn a_restored_openvpn_profile_is_compared_by_the_trust_that_will_run() {
    let text =
        |pin: &str| format!("client\ndev tun\nremote office.example 1194\npeer-fingerprint {}\n", pin.repeat(32));
    let setup = |text: &str| {
        let o = manual::parse_ovpn(text, "Office", "", "").unwrap();
        let v = OwnServer { ovpn: Some(o), ..server("so") };
        Setup {
            routes: vec![through("office", &v)],
            servers: vec![v],
            default_route: DIRECT.into(),
            profiles: vec![Profile::new("Work", "office")],
            version: VERSION,
            ..Setup::default()
        }
    };
    let note = "\"Office\" changes how it verifies the OpenVPN server's identity.";
    let here = setup(&text("ab"));
    let count = |next: &str, keys, keep| {
        let r = backup::review(&here, &through_file(&setup(next), keys), keep, 0, &NbNets::default());
        r.notes.iter().filter(|n| *n == note).count()
    };
    for keep in [false, true] {
        assert_eq!(1, count(&text("cd"), true, keep));
        assert_eq!(0, count(&text("cd"), false, keep));
        assert_eq!(0, count(&format!("{}verb 3\n", text("ab")), true, keep));
    }
}

/// A rule of yours added, removed or pointed elsewhere is listed, before what it does to each connection.
#[test]
fn rule_changes_are_listed() {
    let here = Setup { home: subnet(), ..base() };
    let by = |r: &[DnsRule]| Setup { prefs: ruled(r), ..here.clone() };
    let lan = rule("lan", "192.168.178.10", "ts");
    let there = by(std::slice::from_ref(&lan));
    assert_eq!(vec!["1 DNS rule added for lan."], said(&here, &there));
    assert_eq!("1 DNS rule removed: lan.", said(&there, &here)[0]);
    assert_eq!(
        "1 DNS rule answered by another server or through another tunnel now: lan.",
        said(&there, &by(&[DnsRule { server: "192.168.178.11".into(), ..lan.clone() }]))[0]
    );
    assert_eq!(
        "2 DNS rules added for corp.example and lab.example.",
        said(&there, &by(&[lan, rule("corp.example", "100.64.0.5", "ts"), rule("lab.example", "100.64.0.5", "ts")]))[0]
    );
    assert_eq!(none(), said(&there, &there));
}

/// What gets weaker for a rule's name is said for that rule, never for a website, the home network or a sign-in page.
#[test]
fn a_rules_name_is_said_for_its_rule() {
    let here = Setup { home: subnet(), prefs: ruled(&[rule("lan", "192.168.178.10", "ts")]), ..base() };
    assert_eq!(
        vec!["1 DNS rule removed: lan.", "1 name your DNS rules answer goes from a VPN route to Direct."],
        said(&here, &Setup { prefs: Prefs::default(), ..here.clone() })
    );
}

/// A name a rule covers is said for that rule, ahead of a website above it, as the compiler orders them.
#[test]
fn a_rule_is_said_before_the_website_above_it() {
    let here = Setup {
        default_route: DIRECT.into(),
        sites: pairs(&[("example.com", "nl")]),
        prefs: ruled(&[rule("home.example.com", "192.168.50.1", "ts")]),
        ..base()
    };
    let next = Setup { prefs: Prefs::default(), ..here.clone() };
    assert_eq!(lost(&[(Who::Rule("home.example.com".into()), &[Loss::Unblocked])]), losses_of(&here, &next));
    assert_eq!(
        vec!["1 DNS rule removed: home.example.com.", "1 name your DNS rules answer is no longer refused."],
        said(&here, &next)
    );
    // Opened onto Direct, that is said too.
    let here = Setup { sites: IndexMap::new(), ..here };
    assert_eq!(
        "1 name your DNS rules answer is no longer refused and goes Direct.",
        said(&here, &Setup { prefs: Prefs::default(), ..here.clone() })[1]
    );
}

fn tailnet(names: &str, server: TsDnsServer) -> TailnetDns {
    TailnetDns {
        control_url: "https://controlplane.tailscale.com".into(),
        tailnet: "example.com".into(),
        user: "userid:1".into(),
        routes: vec![TsDnsRoute { names: names.into(), servers: vec![server], applies: true }],
        confirmed: true,
    }
}

/// A tailnet rule's name is said for that rule too, and a copy whose sign-in is in doubt refuses its names.
#[test]
fn a_tailnet_rules_name_is_said_for_its_rule() {
    let on = |t: TailnetDns| Setup { home: Home { tailscale: true, ts_dns: Some(t), ..Home::default() }, ..base() };
    let damaged = tailnet("home.example.com", TsDnsServer { addr: String::new(), tailnet: false });
    let here = Setup { default_route: DIRECT.into(), sites: pairs(&[("example.com", "nl")]), ..on(damaged) };
    let off = Setup { prefs: Prefs { tailnet_dns: false, ..Prefs::default() }, ..here.clone() };
    assert_eq!(lost(&[(Who::Rule("home.example.com".into()), &[Loss::Unblocked])]), losses_of(&here, &off));

    let copy = tailnet("corp.example", TsDnsServer { addr: "100.64.0.53".into(), tailnet: true });
    let (sure, doubt) = (on(copy.clone()), on(TailnetDns { confirmed: false, ..copy }));
    assert_eq!(Some(Resolver::Rule), walk(&sure, None, Some("x.corp.example"), PUBLIC_IP).1);
    assert_eq!(refused(), walk(&doubt, None, Some("x.corp.example"), PUBLIC_IP));
    assert_eq!(lost(&[(Who::Rule("corp.example".into()), &[Loss::Unblocked])]), losses_of(&doubt, &sure));
    assert_eq!(lost(&[]), losses_of(&sure, &doubt));
}

/// The tailnet's names go ahead of a rule only while Reach your tailnet is on: off, a Headscale domain under a rule is
/// the rule's.
#[test]
fn a_rule_is_the_tailnets_only_while_it_is_reached() {
    let home = Home { tailscale: false, wg: Some(wg_dns(7, &["192.168.178.0/24"], &[])), ..headscale() };
    let prefs = ruled(&[rule("corp.example", "192.168.178.10", "wg")]);
    let here = Setup { default_route: DIRECT.into(), home, prefs, ..base() };
    let lost = losses_of(&here, &Setup { prefs: Prefs::default(), ..here.clone() });
    assert_eq!(vec![&Who::Rule("corp.example".into())], lost.keys().collect::<Vec<_>>());
}

/// A Headscale domain under a local ending, with no rules, is said for the local network and the home one.
#[test]
fn a_headscale_domain_under_a_local_ending_is_said_for_its_networks() {
    let home = Home { ts_suffix_allowed: Some("corp.lan".into()), ..headscale() };
    let here = Setup { default_route: DIRECT.into(), home, ..base() };
    assert_eq!(
        lost(&[(Who::Local, &[Loss::Lookups]), (Who::Home, &[Loss::ToDirect])]),
        losses_of(&here, &Setup { home: Home::default(), ..here.clone() })
    );
}

// ---- exits through a device, and NetBird -----------------------------------------------------------------------------

fn ts(id: &str, node: &str, name: Option<&str>) -> Route {
    let ts_name = name.map(String::from);
    Route { ts_exit: Some(node.into()), ts_name, ..Route::new(id, Location::default()) }
}

fn nb(id: &str, node: &str, name: Option<&str>) -> Route {
    let nb_name = name.map(String::from);
    Route { nb_exit: Some(node.into()), nb_name, ..Route::new(id, Location::default()) }
}

/// The base with route `r`.
fn plus(r: Route) -> Setup {
    let mut s = base();
    s.routes.push(r);
    s
}

/// Signed in to NetBird, its networks reached.
fn netbird() -> Home {
    Home {
        netbird: true,
        nb_management_url: Some("https://api.netbird.io".into()),
        nb_private_key: Some(format!("{}=", "A".repeat(43))),
        ..Home::default()
    }
}

fn peers() -> NbNets {
    NbNets { own: Some("100.101.0.0/16".into()), routed: strs(&["192.168.50.0/24"]) }
}

/// A Tailscale or NetBird exit route that keeps its id but goes out through another device: the same tunnel either way,
/// so said apart.
#[test]
fn a_mesh_exit_moved_to_another_device_is_said() {
    let moved = |r: &Route, to: Route| {
        let on = |r: Route| Setup { apps: pairs(&[("org.a", &r.id)]), ..plus(r) };
        said(&on(r.clone()), &on(to))
    };
    let silent = |all: Vec<String>| assert!(all.iter().all(|n| !n.contains("exits through")), "{all:?}");
    let says = |all: Vec<String>, one: &str| assert!(all.iter().any(|n| n == one), "{one}: {all:?}");
    let nas = ts("t", "100.101.102.103", Some("nas"));
    let to = |node: &str, name: &str| ts("t", node, Some(name));
    says(
        moved(&nas, to("100.101.102.104", "box")),
        "\"box\" exits through another Tailscale device: box instead of nas.",
    );
    silent(moved(&nas, nas.clone()));
    // One device, by its address on one side and its name on the other, is no change; another name is.
    silent(moved(&nas, to("NAS.tail1234.ts.net", "nas")));
    silent(moved(&to("nas", "nas"), nas.clone()));
    says(moved(&nas, to("box", "box")), "\"box\" exits through another Tailscale device: box instead of nas.");
    // The same name on another device: said by its address.
    says(
        moved(&nas, to("100.101.102.104", "nas")),
        "\"nas\" exits through another Tailscale device: 100.101.102.104 instead of 100.101.102.103.",
    );
    // The case of a typed name is Tailscale's to ignore, and long ones are told apart in full.
    silent(moved(&to("nas", "nas"), to("NAS", "NAS")));
    let (home, evil) = (format!("home.{}.ts.net", "a".repeat(45)), format!("evil.{}.ts.net", "a".repeat(45)));
    let all = moved(&to(&home, &home), to(&evil, &evil));
    assert!(all.iter().any(|n| n.ends_with(&format!("{evil} instead of {home}."))), "{all:?}");
    // Names that look the same once shortened for showing: by address too.
    let long = |c: char| format!("{c}{}", "x".repeat(63));
    let all = moved(&to("100.101.102.103", &long('a')), to("100.101.102.104", &long('b')));
    assert!(all.iter().any(|n| n.ends_with("100.101.102.104 instead of 100.101.102.103.")), "{all:?}");

    let nas = nb("n", "exit-home", Some("nas"));
    says(
        moved(&nas, nb("n", "exit-office", Some("office"))),
        "\"office\" exits through another NetBird device: office instead of nas.",
    );
    silent(moved(&nas, nas.clone()));
    says(
        moved(&nas, nb("n", "exit-office", Some("nas"))),
        "\"nas\" exits through another NetBird device: exit-office instead of exit-home.",
    );
    // A route that changes from one network to the other isn't another device of the one it picks.
    silent(moved(&ts("r", "100.101.102.103", Some("home")), nb("r", "exit-1", Some("office"))));
    silent(moved(&nb("r", "exit-1", Some("office")), ts("r", "100.101.102.103", Some("home"))));
}

/// Every profile's setup holds every route: one that moves is said once, not again for each profile, used there or not.
#[test]
fn a_moved_exit_is_said_once_for_all_profiles() {
    let on = |node: &str, name: &str| Setup {
        profiles: vec![Profile::new("Desk", "nl"), Profile::new("Work", DIRECT), Profile::new("Trip", "w")],
        profile: Some("Desk".into()),
        ..plus(ts("t", node, Some(name)))
    };
    let (here, next) = (on("100.101.102.103", "nas"), on("100.101.102.104", "box"));
    let one = "\"box\" exits through another Tailscale device: box instead of nas.";
    assert_eq!(vec![one], said(&here, &next));
    // Nor under a profile that uses it.
    let used = |s: &Setup| {
        let mut s = s.clone();
        s.profiles[2].default_route = "t".into();
        s
    };
    assert_eq!(vec![one], said(&used(&here), &used(&next)));
}

/// Two computers' own routes have their own ids: what used one device and will use another is still said, once for each
/// network.
#[test]
fn an_exit_on_another_computers_route_is_said() {
    let devices =
        |a: &Setup, b: &Setup| -> Vec<String> { said(a, b).into_iter().filter(|n| n.contains(" device: ")).collect() };
    let on = |r: Route, default: &str, apps: &[(&str, &str)], sites: &[(&str, &str)]| Setup {
        default_route: default.into(),
        apps: pairs(apps),
        sites: pairs(sites),
        ..plus(r)
    };
    let nas = || ts("t", "100.101.102.103", Some("nas"));
    let bx = || ts("u", "100.101.102.104", Some("box"));
    let all = |id: &str, r: Route| on(r, id, &[("org.a", id), ("org.b", id)], &[("a.example", id)]);
    assert_eq!(
        vec!["The default route, 2 apps and 1 website exit through another Tailscale device: box instead of nas."],
        devices(&all("t", nas()), &all("u", bx()))
    );
    let app = |id: &str, r: Route| on(r, "nl", &[("org.a", id)], &[]);
    let one = vec!["1 app exits through another Tailscale device: box instead of nas."];
    assert_eq!(one, devices(&app("t", nas()), &app("u", bx())));
    // An app that names the route in one setup and follows the default to it in the other.
    assert_eq!(one, devices(&app("t", nas()), &on(bx(), "u", &[], &[])));
    let default = |id: &str, r: Route| on(r, id, &[], &[]);
    assert_eq!(
        vec!["The default route exits through another Tailscale device: box instead of nas."],
        devices(&default("t", ts("t", "nas", None)), &default("u", ts("u", "box", None)))
    );
    // The same device, or not known to differ: typed by its name on one side, picked by its address on the other.
    let none = Vec::<String>::new();
    assert_eq!(none, devices(&app("t", nas()), &app("u", ts("u", "100.101.102.103", Some("renamed")))));
    assert_eq!(none, devices(&app("t", nas()), &app("u", ts("u", "box", Some("box")))));
    assert_eq!(none, devices(&app("t", ts("t", "nas", None)), &app("u", ts("u", "NAS.tail1234.ts.net", None))));
    assert_eq!(none, devices(&app("t", nas()), &app("nl", bx())));
    assert_eq!(none, devices(&app("nl", bx()), &app("t", nas())));
    // A website under a Headscale domain you allowed is the tailnet's to answer: its route isn't used.
    let inside = |id: &str, r: Route| Setup { home: headscale(), ..on(r, "nl", &[], &[("wiki.corp.example", id)]) };
    assert_eq!(none, devices(&inside("t", nas()), &inside("u", bx())));
    // Each network in a sentence of its own.
    let both = |id: &str, exit: &str, node: &str| Setup {
        routes: vec![nb(id, exit, Some("box")), ts("t", node, None)],
        default_route: id.into(),
        apps: pairs(&[("org.a", "t")]),
        sites: pairs(&[("a.example", id)]),
        ..Setup::default()
    };
    let mut next = both("b", "exit-office", "100.101.102.104");
    next.routes[1].id = "u".into();
    next.apps = pairs(&[("org.a", "u")]);
    assert_eq!(
        vec![
            "The default route and 1 website exit through another NetBird device: exit-office instead of exit-home.",
            "1 app exits through another Tailscale device: 100.101.102.104 instead of 100.101.102.103."
        ],
        devices(&both("a", "exit-home", "100.101.102.103"), &next)
    );
}

/// The apps that run as one program share the route of the one that leads.
#[test]
fn apps_of_one_program_move_to_another_device_together() {
    let one = |k: &str| if k.starts_with("org.") { strs(&["org.a", "org.b"]) } else { vec![k.into()] };
    let on = |r: Route, apps: &[(&str, &str)]| Setup { apps: pairs(apps), ..plus(r) };
    let here = on(ts("t", "100.101.102.103", Some("nas")), &[("org.a", "t"), ("org.b", "nl")]);
    let there = on(ts("u", "100.101.102.104", Some("box")), &[("org.a", "u"), ("org.b", "u")]);
    let of = |a: &Setup, b: &Setup| -> Vec<String> {
        let all = notes(a, b, &one, &NbNets::default());
        all.into_iter().filter(|n| n.contains(" device: ")).collect()
    };
    assert_eq!(vec!["1 app exits through another Tailscale device: box instead of nas."], of(&here, &there));
    let led = on(ts("t", "100.101.102.103", Some("nas")), &[("org.a", "nl"), ("org.b", "t")]);
    assert_eq!(none(), of(&led, &there), "it went through the first one's route");
}

/// Of two devices of one network the default route's is used: only the blocked one is left out. One blocked by its Via
/// hides nothing either.
#[test]
fn a_second_exit_device_does_not_hide_the_one_in_use() {
    let on = |routes: Vec<Route>, apps: &[(&str, &str)]| Setup {
        default_route: routes[0].id.clone(),
        routes,
        apps: pairs(apps),
        ..Setup::default()
    };
    let devices =
        |a: &Setup, b: &Setup| -> Vec<String> { said(a, b).into_iter().filter(|n| n.contains(" device: ")).collect() };
    let home = on(vec![nb("a", "exit-home", Some("home"))], &[]);
    let two = on(vec![nb("b", "exit-office", Some("office")), nb("c", "exit-lab", Some("lab"))], &[("org.a", "c")]);
    let text = |to: &str| vec![format!("The default route exits through another NetBird device: {to}.")];
    assert_eq!(text("office instead of home"), devices(&home, &two));
    assert_eq!(text("home instead of office"), devices(&two, &home));
    let behind = |id: &str| {
        let w = wg_server("s", wg(1));
        let mut s = on(
            vec![
                through("w", &w),
                Route { via: Some("w".into()), ..nb("a", "exit-a", None) },
                nb(id, &format!("exit-{id}"), None),
            ],
            &[("org.a", "a"), ("org.b", id)],
        );
        (s.default_route, s.servers) = (DIRECT.into(), vec![w]);
        s
    };
    let all = said(&behind("b"), &behind("c"));
    assert!(all.contains(&"1 app exits through another NetBird device: exit-c instead of exit-b.".into()), "{all:?}");
    assert!(!all.contains(&UNKNOWN.into()), "{all:?}");
}

/// A website's rule may be narrower or wider in the restored setup: each name goes by the closest one.
#[test]
fn a_narrower_or_wider_website_rule_that_changes_the_device_is_said() {
    let on = |site: &str, id: &str| Setup { sites: pairs(&[(site, id)]), ..plus(nb(id, &format!("exit-{id}"), None)) };
    let (wide, narrow) = (on("example.org", "b"), on("shop.example.org", "c"));
    let moved = |a: &Setup, b: &Setup| said(a, b).into_iter().find(|n| n.contains(" device: "));
    let text = |to: &str| Some(format!("1 website exits through another NetBird device: {to}."));
    assert_eq!(text("exit-c instead of exit-b"), moved(&wide, &narrow));
    assert_eq!(text("exit-b instead of exit-c"), moved(&narrow, &wide));
    assert_eq!(None, moved(&wide, &on("shop.example.net", "c")));
}

/// An exit that moves only in the profile of another network is said under that network.
#[test]
fn an_exit_that_moves_only_in_the_wifi_profile_is_said_there() {
    let on = |r: Route| Setup {
        default_route: DIRECT.into(),
        profiles: vec![Profile::new("Desk", DIRECT), Profile::new("Work", &r.id)],
        profile: Some("Desk".into()),
        on_net: on_net(&[(WIFI, "Work")]),
        routes: vec![r],
        ..Setup::default()
    };
    for (here, next) in [
        (ts("a", "100.101.102.103", None), ts("b", "100.101.102.104", None)),
        (nb("a", "exit-home", None), nb("b", "exit-office", None)),
    ] {
        let (network, here, next) = (here.source(), on(here), on(next));
        let all = said(&here, &next);
        let at = all.iter().position(|n| n.starts_with("On Wi-Fi unbraid runs the restored profile Work."));
        let after = &all[at.expect("said") + 1];
        assert!(after.starts_with(&format!("The default route exits through another {network} device: ")), "{all:?}");
        assert_eq!(none(), said(&here, &here));
    }
}

/// A route on a NetBird exit that isn't signed in yet is a VPN route in the comparison: what leaves it goes Direct, and is
/// never said as blocked now. A sign-in page open now is over in minutes: nothing is said of it.
#[test]
fn a_netbird_exit_while_signed_out_is_a_vpn_route() {
    let here = Setup { apps: pairs(&[("org.a", "n")]), ..plus(nb("n", "exit-home", None)) };
    let to = |id: &str| Setup { apps: pairs(&[("org.a", id)]), ..here.clone() };
    assert_eq!(vec!["1 app goes from a VPN route to Direct."], said(&here, &to(DIRECT)));
    assert_eq!(none(), said(&here, &to("w")));
    for page in [None, Some("login.example.org".to_string())] {
        let home = Home { netbird: false, nb_sign_in_host: page, ..netbird() };
        let here = Setup { home, default_route: "w".into(), ..plus(nb("n", "exit-home", None)) };
        assert_eq!(none(), said(&here, &Setup { default_route: "n".into(), ..here.clone() }));
    }
}

/// With NetBird on, the config is read whole: its devices' names and its networks are the home network's.
#[test]
fn netbirds_names_and_networks_are_walked() {
    let s = Setup { home: netbird(), ..base() };
    let at = Situation { nb_nets: peers(), ..Situation::default() };
    let c = config_at(&s, false, &at);
    let exit = |name: Option<&str>, ip: &str| connect(&c, &[OTHER], name, ip, "tcp");
    assert_eq!("home-nb", &*exit(None, "100.101.3.4").exit);
    assert_eq!("home-nb", &*exit(None, "192.168.50.9").exit);
    assert_eq!("direct", &*exit(None, "192.168.51.9").exit);
    let device = exit(Some("nas.netbird.cloud"), "100.101.3.4");
    assert_eq!(("home-nb", Some(Resolver::Home)), (&*device.exit, device.resolver));
    // A name of its own at an address that isn't NetBird's is refused.
    assert_eq!(REJECT, &*exit(Some("nas.netbird.cloud"), PUBLIC_IP).exit);
    assert_eq!("home-nb", &*lookup(&c, &[OTHER], "nas.netbird.cloud", "TXT").exit);
    // Beside a tailnet, whose range holds NetBird's.
    let both = Setup { home: Home { tailscale: true, ..netbird() }, ..base() };
    let c = config_at(&both, false, &at);
    assert_eq!("home-nb", &*connect(&c, &[OTHER], None, "100.101.3.4", "tcp").exit);
    assert_eq!("home-ts", &*connect(&c, &[OTHER], None, "100.64.3.4", "tcp").exit);
    for ip in ["100.101.3.4", "100.64.3.4"] {
        assert_eq!("home-ts", &*connect(&c, &[OTHER], Some("pc.tail1234.ts.net"), ip, "tcp").exit, "{ip}");
    }
    assert_eq!("home-nb", &*connect(&c, &[OTHER], Some("nas.netbird.cloud"), "100.101.3.4", "tcp").exit);
    // Turned off, its networks and names go where the others do.
    let off = Setup { home: Home { netbird: false, ..netbird() }, ..s.clone() };
    let all = notes(&s, &off, &|_| vec![], &peers());
    assert_eq!(vec![HOME_DIRECT, "Part of the home network that is refused now won't be."], all);
    assert_eq!(none(), notes(&s, &s, &|_| vec![], &peers()));
}

/// NetBird's own records and rules are said for their names: a record for its name alone, or, one for every name under
/// another, only for those.
#[test]
fn netbirds_records_are_said_for_their_names() {
    let route = |names: &str, servers: &[&str]| TsDnsRoute {
        names: names.into(),
        servers: servers.iter().map(|a| TsDnsServer { addr: a.to_string(), tailnet: true }).collect(),
        applies: true,
    };
    let home = |dns: Vec<TsDnsRoute>| Home { nb_dns: dns, ..netbird() };
    let s = Setup {
        default_route: DIRECT.into(),
        home: home(vec![
            route("nas.corp.example", &[]),
            route("*.dev.example", &[]),
            route("lab.example", &["192.168.50.53:53"]),
        ]),
        ..base()
    };
    let at = Situation { nb_nets: peers(), ..Situation::default() };
    let c = config_at(&s, false, &at);
    let exit = |name: &str| connect(&c, &[OTHER], Some(name), PUBLIC_IP, "tcp").exit.to_string();
    for (name, to) in [
        ("nas.corp.example", "home-nb"),
        ("x.nas.corp.example", "direct"),
        ("dev.example", "direct"),
        ("a.dev.example", "home-nb"),
        ("lab.example", "home-nb"),
        ("a.lab.example", "home-nb"),
    ] {
        assert_eq!(to, exit(name), "{name}");
    }
    let off = Setup { prefs: Prefs { netbird_dns: false, ..Prefs::default() }, ..s.clone() };
    assert_eq!(
        vec![
            "In Local names, \"Use your NetBird network's rules\" is turned off.",
            "3 names your DNS rules answer go from a VPN route to Direct."
        ],
        notes(&s, &off, &|_| vec![], &peers())
    );
    // Under a record for one name, a website of the user's still holds; so it does for that name where the network answers.
    let site = |id: &str| Setup { sites: pairs(&[("corp.example", id)]), ..s.clone() };
    assert_eq!(
        vec![
            "1 website goes from a VPN route to Direct.".to_string(),
            format!("{GIVEN}1 name your DNS rules answer goes from a VPN route to Direct.")
        ],
        notes(&site("w"), &site(DIRECT), &|_| vec![], &peers())
    );
}

/// A filter in a NetBird network that the restore replaces with one out on the internet sends its lookups Direct. Without
/// what NetBird reported, the two can't be told apart.
#[test]
fn a_filter_leaving_a_netbird_network_is_said() {
    let own = |ip: &str| filtered(Filter { value: ip.into(), direct: true, ..filter(OWN) });
    let here = Setup { default_route: DIRECT.into(), home: netbird(), prefs: own("192.168.50.53"), ..base() };
    let out = Setup { prefs: own("203.0.113.53"), ..here.clone() };
    let lookups = "The default route sends some DNS lookups Direct that don't go out Direct now.".to_string();
    assert!(notes(&here, &out, &|_| vec![], &peers()).contains(&lookups));
    assert!(!said(&here, &out).contains(&lookups));
}

/// The switches for the networks' own DNS rules are said even without a rule: another account may have some.
#[test]
fn the_switches_for_the_networks_own_rules_are_said() {
    let off = Prefs { tailnet_dns: false, netbird_dns: false, ..Prefs::default() };
    let here = Setup { default_route: DIRECT.into(), prefs: off, ..base() };
    let next = Setup { prefs: Prefs::default(), ..here.clone() };
    let text = |to: &str| {
        ["your tailnet's", "your NetBird network's"]
            .map(|w| format!("In Local names, \"Use {w} rules\" is turned {to}."))
    };
    assert_eq!(text("on").to_vec(), said(&here, &next));
    assert_eq!(text("off").to_vec(), said(&next, &here));
}

/// A route whose first hop was a VPN and is a proxy on this computer after: unbraid refuses that, and it is said.
#[test]
fn a_first_hop_that_becomes_a_proxy_is_said() {
    let mut s = with(base(), "p", OwnServer { socks5: Some(proxy(true)), ..server("sp") });
    s.apps = pairs(&[("org.a", "w")]);
    let via = |id: Option<&str>| {
        let mut s = s.clone();
        s.routes.iter_mut().find(|r| r.id == "w").unwrap().via = id.map(String::from);
        s
    };
    let text = "Box 1 would go through a proxy on this computer first (Via) instead of a VPN. unbraid can't do that, so what \
                uses it will be blocked.";
    assert_eq!(vec![text], said(&via(Some("nl")), &via(Some("p"))));
    // Kept under the entry's own id too.
    let mut swapped = via(Some("nl"));
    let nl = swapped.routes.iter().position(|r| r.id == "nl").unwrap();
    swapped.routes[nl] = through("nl", s.servers.last().unwrap());
    assert!(said(&via(Some("nl")), &swapped).contains(&text.to_string()));
    assert_eq!(none(), said(&via(Some("p")), &via(Some("p"))));
    // In no use, or without a first hop before, there is nothing to say of it.
    let idle = |s: Setup| Setup { apps: IndexMap::new(), ..s };
    assert_eq!(none(), said(&idle(via(Some("nl"))), &idle(via(Some("p")))));
    assert_eq!(none(), said(&via(None), &via(Some("p"))));
}

// ---- profiles and networks -------------------------------------------------------------------------------------------

fn on_net(rules: &[(&str, &str)]) -> IndexMap<String, String> {
    pairs(rules)
}

/// A restored profile the rules switch to on a kind of network runs without anyone choosing it: judged too.
#[test]
fn a_profile_the_restored_rules_switch_to_is_judged() {
    let here = Setup { apps: pairs(&[("org.bank", "nl")]), ..base() };
    let next = Setup {
        profiles: vec![Profile::with_apps("Desk", DIRECT, &[("org.bank", DIRECT)])],
        on_net: on_net(&[(CABLE, "Desk")]),
        ..here.clone()
    };
    let c = through_file(&next, true);
    let restored = |s: &Setup| backup::restored(s, &c, false, 0).unwrap();
    assert_eq!(
        vec![
            "On a cable unbraid runs the profile Desk instead of your current setup. Compared with now there:",
            DEFAULT_DIRECT,
        ],
        said(&here, &restored(&here))
    );
    // The same rule here already: nothing changes there.
    assert_eq!(none(), said(&next, &restored(&next)));
    // A rule here that the backup drops: on that network the computer stays on the restored setup.
    let here = Setup {
        default_route: DIRECT.into(),
        profiles: vec![Profile::new("Desk", "nl")],
        on_net: on_net(&[(CABLE, "Desk")]),
        ..base()
    };
    assert_eq!(
        vec![
            "On a cable unbraid runs the restored setup instead of the profile Desk. Compared with now there:",
            DEFAULT_DIRECT,
        ],
        said(&here, &Setup { profiles: vec![], on_net: IndexMap::new(), ..here.clone() })
    );
}

/// A network with no rule keeps the profile the last one switched to: the pair after Wi-Fi then cable is judged too.
#[test]
fn a_network_with_no_rule_keeps_the_profile_before() {
    let here = Setup {
        default_route: DIRECT.into(),
        profiles: vec![Profile::new("Desk", DIRECT), Profile::new("Work", "nl")],
        profile: Some("Desk".into()),
        on_net: on_net(&[(WIFI, "Work")]),
        ..base()
    };
    let next = Setup { on_net: on_net(&[(WIFI, "Work"), (CABLE, "Desk")]), ..here.clone() };
    assert_eq!(
        vec![
            "On a cable after Wi-Fi unbraid runs the profile Desk instead of the profile Work. Compared with now there:",
            DEFAULT_DIRECT,
        ],
        said(&here, &next)
    );
}

/// A profile replaced by the backup's of the same name runs once picked by hand: judged against the one here.
#[test]
fn a_profile_replaced_under_its_name_is_judged() {
    let on = |r: &str| Setup { profiles: vec![Profile::new("Work", r)], ..base() };
    assert_eq!(
        vec!["When you switch to the profile Work, compared with Work now:", DEFAULT_DIRECT],
        said(&on("nl"), &on(DIRECT))
    );
    assert_eq!(none(), said(&on("nl"), &on("nl")));
}

/// A switch refused now (no room to keep the setup in use) and made after the restore: what really runs is compared.
#[test]
fn a_switch_refused_now_and_made_after_is_walked() {
    let work = Profile::new("Work", DIRECT);
    let mut profiles: Vec<Profile> = (1..MAX_PROFILES).map(|n| Profile::new(&format!("P{n}"), "w")).collect();
    profiles.push(work.clone());
    let here = Setup { profiles, on_net: on_net(&[(WIFI, "Work")]), ..base() };
    let next = Setup { profiles: vec![work], ..here.clone() };
    assert_eq!(
        vec![
            "On Wi-Fi unbraid runs the profile Work instead of your current setup. Compared with now there:",
            DEFAULT_DIRECT,
        ],
        said(&here, &next)
    );
    assert_eq!(none(), said(&next, &next));
}

/// Rules by Wi-Fi name are counted, never named, and only when they change.
#[test]
fn rules_by_wifi_name_are_counted_and_never_named() {
    let by = |names: &[(&str, &str)]| Setup {
        profiles: vec![Profile::new("Home", "nl"), Profile::new("Work", DIRECT)],
        on_wifi: pairs(names),
        ..base()
    };
    let sets = |n: &str| {
        vec![format!("This restore sets profiles for {n} by name. What changes on those networks isn't checked here.")]
    };
    let (off, one, two) = (by(&[]), by(&[("Home-5G", "Home")]), by(&[("Home-5G", "Home"), ("Cafe", "Work")]));
    assert_eq!(sets("1 Wi-Fi network"), said(&off, &one));
    assert_eq!(sets("2 Wi-Fi networks"), said(&one, &two));
    assert_eq!(vec!["This restore turns off switching profiles by Wi-Fi name."], said(&two, &off));
    assert_eq!(none(), said(&two, &two));
    let all = said(&off, &Setup { default_route: DIRECT.into(), ..two });
    assert_eq!([vec![DEFAULT_DIRECT.to_string()], sets("2 Wi-Fi networks")].concat(), all);
}

/// Nothing was set up here yet: there is no traffic to compare, only what the restored servers are.
#[test]
fn a_new_install_has_no_traffic_to_compare() {
    let next = Setup { default_route: DIRECT.into(), prefs: on_routes("quad9"), ..base() };
    assert_eq!(vec!["The DNS filter is added: Quad9."], said(&Setup::fresh(), &next));
}

// ---- the states Tailscale can be in, and routes that wait ------------------------------------------------------------

/// Tailscale's states are inputs the check walks, every one of them, not read from the running VPN.
#[test]
fn every_tailscale_state_is_walked() {
    let here = Setup { home: headscale(), sites: pairs(&[("box.corp.example", "nl")]), ..base() };
    let sits = situations(&here, &here, &NbNets::default());
    let suffix = Some("corp.example".to_string());
    assert_eq!(
        vec![(None, false), (suffix.clone(), false)],
        sits.into_iter().map(|x| (x.suffix, x.sign_in)).collect::<Vec<_>>()
    );
    // Reported, the tailnet answers the name; not reported, the website's rule holds.
    let go = |suffix| {
        let c = config_at(&here, false, &Situation { suffix, ..Situation::default() });
        connect(&c, &[OTHER], Some("box.corp.example"), PUBLIC_IP, "tcp").resolver
    };
    assert_eq!((Some(Resolver::Home), Some(Resolver::Provider)), (go(suffix), go(None)));
    // So moving it to Direct is said: until Tailscale reports its domain, that website goes Direct.
    let next = Setup { sites: pairs(&[("box.corp.example", DIRECT)]), ..here.clone() };
    assert_eq!(vec!["1 website goes from a VPN route to Direct."], said(&here, &next));
    // Waiting for a sign-in, a Tailscale exit's sign-in pages skip it: a default moved from WireGuard to it says so.
    let mut here = Setup { default_route: "w".into(), ..base() };
    here.routes.push(Route { ts_exit: Some("100.101.102.103".into()), ..Route::new("t", Location::default()) });
    let next = Setup { default_route: "t".into(), ..here.clone() };
    assert_eq!(vec!["While Tailscale waits for you to sign in, its sign-in pages go Direct."], said(&here, &next));
    assert_eq!(
        vec![false, true],
        situations(&here, &next, &NbNets::default()).iter().map(|x| x.sign_in).collect::<Vec<_>>()
    );
}

/// Now, and once a waiting route gets its config, are compared apart, each said in its own sentences.
#[test]
fn now_and_once_a_config_is_added_are_said_apart() {
    let site = |r: &str| Setup { sites: pairs(&[("bank.example", r)]), ..base() };
    assert_eq!(
        vec!["Once a server's config is added again, 1 website is no longer blocked."],
        said(&site(BLOCK), &site("k1"))
    );
    let here = Setup { prefs: on_routes("adguard"), ..base() };
    let next = Setup { default_route: "k1".into(), prefs: filtered(filter("adguard")), ..base() };
    assert_eq!(
        vec!["Once a server's config is added again, the default route loses the DNS filter."],
        said(&here, &next)
    );
    // A loss now that holds then too is said once, for now.
    let app = |r: &str| Setup { apps: pairs(&[("org.a", r)]), ..base() };
    assert_eq!(vec!["1 app goes from a VPN route to Direct."], said(&app("nl"), &app(DIRECT)));
}

/// What could not leave before and leaves Direct after is said as going Direct, not only as no longer refused.
#[test]
fn something_unreachable_that_goes_direct_is_said_so() {
    let site = |r: &str| Setup { sites: pairs(&[("bank.example", r)]), ..base() };
    assert_eq!(vec!["1 website that is blocked now goes Direct."], said(&site(BLOCK), &site(DIRECT)));
    assert_eq!(vec!["1 website that is blocked now won't be."], said(&site(BLOCK), &site("m1")));
    assert_eq!(
        vec![
            "1 website that can't connect now, because its route waits for a server's config, goes out Direct without it."
        ],
        said(&site("k1"), &site(DIRECT))
    );
    let on = |r: &str| Setup { default_route: r.into(), ..base() };
    assert_eq!(
        vec![
            "The default route can't connect now, because its route waits for a server's config. After the restore its \
             traffic goes out Direct."
        ],
        said(&on("k1"), &on(DIRECT))
    );
}

/// Traffic tied to no app, held off Direct now and out Direct after, is said in a sentence of its own.
#[test]
fn held_traffic_with_no_app_that_goes_direct_is_said() {
    let here = Setup { default_route: DIRECT.into(), apps: pairs(&[("org.a", "nl")]), ..base() };
    assert_eq!(HELD, &*connect(&config(&here), &[], None, PUBLIC_IP, "tcp").exit);
    assert_eq!(
        vec!["1 app goes from a VPN route to Direct.", UNTIED],
        said(&here, &Setup { apps: IndexMap::new(), ..here.clone() })
    );
    // It meets a website's rule before the hold: walked as a program of its own.
    let here = Setup { default_route: "k1".into(), prefs: Prefs { lan: false, ..Prefs::default() }, ..base() };
    let next = Setup {
        default_route: DIRECT.into(),
        apps: pairs(&[("org.vpn", "nl")]),
        sites: pairs(&[("bank.example", DIRECT)]),
        ..here.clone()
    };
    assert!(said(&here, &next).contains(&UNTIED.to_string()));
}

/// A route's own DNS server at the address of a provider's blocking resolver is not that provider's blocking.
#[test]
fn provider_blocking_is_credited_only_where_its_policy_chose_the_resolver() {
    let ivpn =
        Location { country_code: Some("NL".into()), country: Some("Netherlands".into()), ..Location::of("ivpn") };
    let mut here = Setup {
        default_route: "iv".into(),
        apps: pairs(&[("org.keep", "iv")]),
        opts: opts(&[("ivpn", &[("protect", "on")])]),
        ..base()
    };
    here.routes.push(Route::new("iv", ivpn));
    // The address IVPN's blocking answers at, as a WireGuard config's own DNS server.
    let at = providers::get("ivpn").unwrap().blocking_dns(&|k| here.opt("ivpn", k)).unwrap();
    let next = with(here.clone(), "x", wg_server("sx", wg_dns(9, &["0.0.0.0/0"], &[&at])));
    let next = Setup { default_route: "x".into(), ..next };
    assert_eq!(vec!["The default route loses the provider's ad and tracker blocking it has now."], said(&here, &next));
    assert_eq!(Some(Resolver::Provider), walk(&here, None, Some(OTHER_NAME), PUBLIC_IP).1);
    assert_eq!(Some(Resolver::Route), walk(&next, None, Some(OTHER_NAME), PUBLIC_IP).1);
}

/// A provider's blocking choice turned off is said only where its resolver answered something before.
#[test]
fn a_providers_blocking_choice_is_said_only_where_it_answered() {
    let on = |extra: &[(&str, &str)], prefs: Prefs| {
        let all = [&[("protect", "on")], extra].concat();
        let mut s = Setup { default_route: "iv".into(), opts: opts(&[("ivpn", &all)]), prefs, ..base() };
        let nl =
            Location { country_code: Some("NL".into()), country: Some("Netherlands".into()), ..Location::of("ivpn") };
        s.routes.push(Route::new("iv", nl));
        s
    };
    let (none_of, filter) = (Prefs::default(), on_routes("adguard"));
    for (extra, note) in [
        (("hardcore", "on"), "IVPN stops blocking Google and Facebook."),
        (("list", "198.51.100.53|198.51.100.54"), "IVPN's block list goes back to the standard one."),
    ] {
        assert!(said(&on(&[extra], none_of.clone()), &on(&[], none_of.clone())).contains(&note.to_string()), "{note}");
        // The DNS filter answers for VPN routes: IVPN's resolver answered nothing, so nothing of it is said.
        assert_eq!(none(), said(&on(&[extra], filter.clone()), &on(&[], filter.clone())));
    }
}

/// A name with nothing visible in it is said as what it is.
#[test]
fn a_name_with_nothing_visible_is_said_as_a_vpn() {
    let blank = WgPeer { name: "\u{2060}".into(), ..wg(3) };
    let here = Setup { default_route: "b".into(), ..with(base(), "b", wg_server("sb", blank)) };
    assert_eq!(
        "The default route goes from a VPN to Direct.",
        said(&here, &Setup { default_route: DIRECT.into(), ..here.clone() })[0]
    );
    let mut moved = here.clone();
    moved.servers.last_mut().unwrap().wg.as_mut().unwrap().endpoint = "198.51.100.9:51820".into();
    assert_eq!("An own server connects to 198.51.100.9 instead of 203.0.113.3.", said(&here, &moved)[0]);
}

/// A Shadowsocks route waiting for its config keeps its plugin's limit: UDP stays refused once the config is added.
#[test]
fn a_waiting_shadowsocks_route_keeps_its_plugins_limit() {
    let ss = SsProfile {
        name: "Obfs".into(),
        server: "203.0.113.30".into(),
        port: 8388,
        method: "chacha20-ietf-poly1305".into(),
        password: "secret".into(),
        plugin: Some("obfs-local".into()),
        plugin_opts: Some("obfs=http;obfs-host=example.com".into()),
    };
    let full = OwnServer { ss: Some(ss), ..server("sx") };
    let here = Setup { default_route: "x".into(), ..with(base(), "x", full.clone()) };
    let next = Setup { default_route: "x".into(), ..with(base(), "x", full.without_secrets()) };
    assert!(next.routes.last().unwrap().keyless);
    assert_eq!(none(), said(&here, &next));
    let c = config_at(&next, true, &Situation::default());
    assert_eq!(TCP_ONLY, &*connect(&c, &[OTHER], None, PUBLIC_IP, "udp").exit);
}

/// Pause on trusted Wi-Fi: the check can't know which Wi-Fi the computer is on, so it takes the tunnel, where the home
/// filter answers and the home network is.
#[test]
fn a_paused_home_tunnel_is_walked_as_the_tunnel() {
    let paused = |h: Home| Home { pause_on_wifi: true, trusted_wifi: strs(&["Home Wi-Fi"]), ..h };
    let f = Filter { value: "10.20.0.53".into(), ..on_routes(OWN).filter };
    let plain = Setup { home: home(&["10.20.0.0/16"]), prefs: filtered(f), ..base() };
    let pause = Setup { home: paused(plain.home.clone()), ..plain.clone() };
    for s in [&plain, &pause] {
        let c = config(s);
        let asked = lookup(&c, &[OTHER], OTHER_NAME, "TXT");
        assert_eq!((HOME_WG, Some(Resolver::Filter)), (&*asked.exit, asked.resolver));
        assert_eq!(HOME_WG, &*connect(&c, &[OTHER], None, "10.20.0.1", "tcp").exit);
    }
    assert_eq!(none(), said(&plain, &pause));
    assert_eq!(none(), said(&pause, &plain));
    // Without it on a Direct default, that is the home network's loss, never the local one's.
    let closed = Prefs { lan: false, ..Prefs::default() };
    let direct = Setup { default_route: DIRECT.into(), prefs: closed, ..pause };
    assert_eq!(vec![HOME_DIRECT], said(&direct, &Setup { home: Home::default(), ..direct.clone() }));
}

// ---- its cost ----------------------------------------------------------------------------------------------------------

/// A setup too large to walk every app against every website says so; one within the budget is walked whole.
#[test]
fn a_cut_check_is_said_and_the_budget_covers_a_real_setup() {
    let mut here = Setup { default_route: DIRECT.into(), ..base() };
    for n in 0..200 {
        let id = format!("s{n}");
        let key = compiler_key(&id);
        let peer = WgPeer { private_key: key, endpoint: format!("203.0.113.{}:{}", n % 250, 51000 + n), ..wg(1) };
        here = with(here, &format!("r{id}"), wg_server(&id, peer));
        here.apps.insert(format!("org.example.a{n}"), format!("r{id}"));
    }
    here.sites = (0..49).map(|n| (format!("s{n}.example"), DIRECT.to_string())).collect();
    let more = |s: &Setup| {
        let mut s = s.clone();
        s.sites.insert("work.example".into(), DIRECT.into());
        s
    };
    let whole = vec!["1 website goes from a VPN route to Direct.", UNTIED];
    assert_eq!(whole, said(&here, &more(&here)));
    // Every website on an exit of its own and every app on another: too many pairs, and the check says it was cut.
    here.sites = (0..49).map(|n| (format!("s{n}.example"), format!("rs{n}"))).collect();
    here.apps = (0..5000).map(|n| (format!("org.example.a{n}"), format!("rs{}", n % 200))).collect();
    let mut small = Budget::new(5_000_000);
    let cut = check(&here, &more(&here), &|_| vec![], &mut small, &NbNets::default());
    assert_eq!([whole, vec![CUT]].concat(), cut.iter().map(|n| n.text.as_str()).collect::<Vec<_>>());
}

fn compiler_key(salt: &str) -> String {
    BASE64_STANDARD.encode(Sha256::digest(salt))
}

/// What is too large to hold is never built, and a very long list is paid for before it is scanned.
#[test]
fn a_hostile_backup_is_bounded_before_it_is_walked() {
    let mut routes: Vec<Route> =
        (0..498).map(|n| Route::new(&format!("p{n}"), Location::country("nord", n + 1, "NL", "Netherlands"))).collect();
    routes.push(through("k1", &waiting()));
    let to = |n: usize| routes[n % routes.len()].id.clone();
    let apps: IndexMap<String, String> = (0..499).map(|n| (format!("org.example.a{n}"), to(n))).collect();
    let hostile = |ranges: usize, sites: usize| {
        let ranges: Vec<String> = (0..ranges).map(|n| format!("10.{}.{}.1/32", n / 250, n % 250)).collect();
        let sites: IndexMap<String, String> = (0..sites).map(|n| (format!("s{n}.example"), to(n * 7))).collect();
        let peer = WgPeer { allowed_ips: ranges, ..wg(7) };
        let profile =
            |n: usize| Profile { apps: apps.clone(), sites: sites.clone(), ..Profile::new(&format!("P{n}"), &to(n)) };
        Setup {
            routes: routes.clone(),
            servers: vec![waiting()],
            default_route: "p0".into(),
            apps: apps.clone(),
            sites: sites.clone(),
            profiles: (0..MAX_PROFILES).map(profile).collect(),
            on_net: on_net(&[(WIFI, "P1"), (CABLE, "P2")]),
            home: Home { wg: Some(peer), ..headscale() },
            version: VERSION,
            ..Setup::default()
        }
    };
    let run = |s: &Setup, budget: &mut Budget| {
        let mut next = Setup { default_route: DIRECT.into(), on_net: on_net(&[(WIFI, "P3")]), ..s.clone() };
        next.profiles.iter_mut().for_each(|p| p.default_route = DIRECT.into());
        check(s, &next, &|_| vec![], budget, &NbNets::default()).pop().unwrap().text
    };
    // A thousand home ranges after every one of 500 app groups: nothing is paid for, as nothing is built.
    let mut budget = Budget::default();
    assert_eq!((CUT.to_string(), BUDGET), (run(&hostile(1000, 500), &mut budget), budget.left));
    // The largest that is held. The estimate made before building is above what the config holds.
    let big = hostile(40, 500);
    assert!(size(&big, &NbNets::default()) <= MAX_ENTRIES, "{}", size(&big, &NbNets::default()));
    fn entries(v: &Value) -> u64 {
        match v {
            Value::Array(a) => a.iter().map(entries).sum(),
            Value::Object(o) => o.values().map(entries).sum(),
            _ => 1,
        }
    }
    let i = Input {
        blocked: big.routes.iter().map(|r| r.id.clone()).collect(),
        ..Input::new(big.clone(), IndexMap::new(), "app.unbraid", true, "", "")
    };
    let text: Value = serde_json::from_str(&linux(&compiler::compile(&i).unwrap(), &big, &Kin::default())).unwrap();
    assert!(size(&big, &NbNets::default()) >= entries(&text), "{} {}", size(&big, &NbNets::default()), entries(&text));
    // It never spends more than it has.
    let mut budget = Budget::new(3_000_000);
    assert_eq!(CUT, run(&big, &mut budget));
    // Sorting addresses into classes is paid before it is done.
    let subnets = (0..24_000).map(|n| format!("10.{}.{}.{}/32", 40 + n / 65_536, n / 256 % 256, n % 256)).collect();
    let long = Setup { home: Home { tailscale: true, subnets, ..Home::default() }, ..base() };
    assert!(size(&long, &NbNets::default()) <= MAX_ENTRIES);
    // Both configs, as they are and as once the waiting route has its config; then the sorting can't be paid for.
    let mut budget = Budget::new(4 * size(&long, &NbNets::default()) + 10_000);
    assert_eq!((CUT.to_string(), 10_000), (run(&long, &mut budget), budget.left));
}
