use super::*;
use crate::compiler::tests::{input, pairs, raw, strs};
use crate::model::{DnsRule, Filter, FortiProfile, OvpnProfile, Prefs, Profile, TailnetDns, TsDnsRoute};
use rand::prelude::*;
use serde_json::{Value, json};

const FAST: Cost = Cost(10, 8, 1);
const PASS: &str = "correct horse";

fn key(c: char) -> String {
    format!("{}E=", c.to_string().repeat(42))
}

fn wg(name: &str) -> WgPeer {
    WgPeer {
        preshared_key: Some(key('P')),
        dns: strs(&["10.0.0.1"]),
        keepalive: Some(15),
        ..WgPeer::new(name, &key('A'), strs(&["10.0.0.2/32"]), &key('B'), "203.0.113.1:51820", strs(&["0.0.0.0/0"]))
    }
}

fn ovpn(name: &str) -> OvpnProfile {
    let config = "client\ndev tun\nremote 203.0.113.2 1194\nremote-cert-tls server\nredirect-gateway def1\n<ca>\n-----BEGIN \
                  CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n</ca>\n";
    manual::parse_ovpn(config, name, "user-secret", "pass-secret").unwrap()
}

fn ss(name: &str) -> SsProfile {
    SsProfile {
        name: name.into(),
        server: "2001:db8::1".into(),
        port: 8388,
        method: "chacha20-ietf-poly1305".into(),
        password: "p@ss+w rd".into(),
        plugin: Some("obfs-local".into()),
        plugin_opts: Some("obfs=http;obfs-host=hidden.example".into()),
    }
}

fn forti() -> FortiProfile {
    FortiProfile {
        name: "Work".into(),
        gateway: "vpn.work.example:10443".into(),
        username: "forti-user".into(),
        password: "forti-pass".into(),
        realm: "staff".into(),
        trusted_cert: vec!["ab".repeat(32)],
    }
}

fn socks() -> Socks5Profile {
    Socks5Profile {
        name: "ssh -D".into(),
        port: 1080,
        username: "proxy-user".into(),
        password: "proxy-pass".into(),
        allow_udp: true,
        program: Some("/usr/bin/ssh".into()),
    }
}

fn none(id: &str) -> OwnServer {
    OwnServer { id: id.into(), wg: None, ovpn: None, ss: None, forti: None, socks5: None, keyless: false }
}

fn own(id: &str, w: WgPeer) -> OwnServer {
    OwnServer { wg: Some(w), ..none(id) }
}

/// `id` through server `v`.
fn route(id: &str, v: &OwnServer) -> Route {
    v.on(Route::new(id, Location::default()))
}

fn nl() -> Route {
    Route::new("nl", Location::country("nord", 153, "NL", "Netherlands"))
}

fn pinned(l: Location) -> Location {
    let pin = Server {
        name: "se-got-wg-001".into(),
        host: "se-got-wg-001.example".into(),
        ip: "198.51.100.66".into(),
        public_key: key('C'),
        load: 3,
        city: "Gothenburg".into(),
        country: "Sweden".into(),
        ..Server::default()
    };
    Location { pinned: Some(pin), ..l }
}

/// A setup using every part a backup carries, one server of each kind.
pub(crate) fn full() -> Setup {
    let servers = vec![
        own("s1", wg("Home box")),
        OwnServer { ovpn: Some(ovpn("Office")), ..none("s2") },
        OwnServer { ss: Some(ss("Outline é")), ..none("s3") },
        OwnServer { forti: Some(forti()), ..none("s4") },
        OwnServer { socks5: Some(socks()), ..none("s5") },
    ];
    let [w, o, x, f, p] = [0, 1, 2, 3, 4].map(|i| &servers[i]);
    let work = Route {
        destinations: strs(&["work.example", "10.20.0.0/16"]),
        vpn_dns: true,
        check_internet: Some(false),
        ..route("f1", f)
    };
    let home = WgPeer { allowed_ips: strs(&["192.168.1.0/24"]), public_key: key('D'), ..wg("LAN") };
    Setup {
        routes: vec![
            nl(),
            route("w1", w),
            route("o1", o),
            route("x1", x),
            work,
            route("p1", p),
            Route::new("m1", Location { country_code: Some("SE".into()), ..Location::of("mullvad") }),
        ],
        default_route: "nl".into(),
        apps: pairs(&[
            ("org.example.a", "w1"),
            ("org.example.b", DIRECT),
            ("org.example.c", "m1"),
            ("/usr/bin/curl", "p1"),
            ("org.example.game", BLOCK),
        ]),
        sites: pairs(&[("tracker.example", BLOCK), ("wiki.example", "x1")]),
        added: strs(&["f1", "o1"]),
        servers,
        favorites: vec![Location::country("nord", 106, "IT", "Italy")],
        home: Home {
            tailscale: true,
            ts_auth_key: Some("tskey-auth-SECRET".into()),
            ts_control_url: Some("https://hs.example".into()),
            subnets: strs(&["192.168.77.0/24"]),
            domains: strs(&["corp.example"]),
            pause_on_wifi: true,
            trusted_wifi: strs(&["Home Wi-Fi"]),
            wg: Some(home),
            ..Home::default()
        },
        prefs: Prefs {
            stats: true,
            stats_sites: Some(true),
            lan: false,
            filter: Filter {
                id: Some("own".into()),
                value: "https://dns.example/query, 9.9.9.9".into(),
                routes: true,
                apps: IndexMap::from([("org.example.b".to_string(), true)]),
                ..Filter::default()
            },
            dns_rules: vec![DnsRule { names: "lan".into(), server: "192.168.1.1".into(), via: "wg".into() }],
            direct_ping: true,
            ..Prefs::default()
        },
        opts: IndexMap::from([("nord".to_string(), pairs(&[("protect", "off")]))]),
        profiles: vec![
            Profile::with_apps("Work", "o1", &[("org.example.a", "x1")]),
            Profile::with_apps("Home", "nl", &[("org.example.c", "m1")]),
        ],
        profile: Some("Home".into()),
        on_net: pairs(&[(CABLE, "Work")]),
        on_wifi: pairs(&[("Café 5G", "Home")]),
        version: VERSION,
        ..Setup::default()
    }
    .proxies_direct()
}

/// [`full`] as a backup without keys brings it to a new computer.
pub(crate) fn keyless() -> Setup {
    restore(&Setup::fresh(), &through_file(&full(), false), false)
}

fn small() -> Setup {
    Setup { routes: vec![nl()], favorites: vec![], version: VERSION, ..Setup::default() }
}

/// `s` through a backup, as [`read`] gives it.
pub(crate) fn through_file(s: &Setup, keys: bool) -> Contents {
    read(&export(s, "2.8.2", 0, keys)).unwrap()
}

fn restore(here: &Setup, c: &Contents, keep: bool) -> Setup {
    let s = restored(here, c, keep, 0).unwrap();
    valid(named(Setup { waiting: IndexMap::new(), ..s.clone() })).unwrap();
    s
}

fn why<T: fmt::Debug>(r: Result<T>) -> Reason {
    r.expect_err("accepted").reason
}

fn refused(s: Setup) -> String {
    let e = valid(s).expect_err("accepted");
    assert_eq!(Reason::Invalid, e.reason);
    e.to_string()
}

fn resum(f: &mut [u8]) {
    let n = f.len() - SUM;
    let sum = Sha256::digest(&f[..n]);
    f[n..].copy_from_slice(&sum);
}

/// The engine's config for `s`, every provider signed in.
fn config(s: &Setup) -> String {
    let empty = IndexMap::new();
    let (keep, avoid) = (IndexMap::new(), IndexSet::new());
    let own = link_picker::pick(
        s,
        &keep,
        None,
        &empty,
        &empty,
        &keep,
        &avoid,
        &IndexMap::new(),
        true,
        &IndexMap::new(),
        &providers::get,
    );
    let mut i = input(s);
    i.links.extend(own.links);
    raw(&i)
}

// ---- the file

#[test]
fn round_trip_with_the_default_settings() {
    let s = full();
    let file = make(&s, true, "correct horse battery staple").unwrap();
    let back = open(&file, "correct horse battery staple").unwrap();
    assert_eq!((contents(&s, true), crate::VERSION_NAME, true), (back.setup, back.app.as_str(), back.keys));
    // The same text written with a separate accent opens it too.
    let f = seal(b"x", "caf\u{e9}", FAST).unwrap();
    assert_eq!(b"x".to_vec(), unseal(&f, "cafe\u{301}").unwrap());
    assert_ne!(seal(b"same", PASS, FAST), seal(b"same", PASS, FAST));
}

/// Files another implementation of the format wrote (Node's own scrypt, HMAC and AES), as the Android and Mac apps do.
#[test]
fn other_apps_backups_open_and_are_named() {
    let of = |app: &str| std::fs::read(format!("{}/tests/fixtures/backup/{app}.unbraid", env!("CARGO_MANIFEST_DIR")));
    let (android, mac) = (of("android").unwrap(), of("mac").unwrap());
    assert!(unseal(&android, "caf\u{e9} 12345").unwrap().starts_with(br#"{"format":1,"app":"3.7.4""#));
    assert_eq!(Reason::Android, why(open(&android, "cafe\u{301} 12345")));
    assert_eq!(Reason::Mac, why(open(&mac, "caf\u{e9} 12345")));
    assert_eq!(Reason::Passphrase, why(open(&mac, "cafe 12345")));
    for r in [Reason::Android, Reason::Mac] {
        assert!(r.text().contains("Its apps have other names here"), "{}", r.text());
    }
    // Not theirs just because a key is called that.
    assert_eq!(Reason::Invalid, why(read(br#"{"mac":1,"setup":5}"#)));
    assert_eq!(Reason::Invalid, why(read(br#"{"mac":{},"linux":5}"#)));
}

#[test]
fn every_kind_of_damage_is_caught() {
    let f = seal(&export(&small(), "2.8.2", 0, true), PASS, FAST).unwrap();
    for i in 0..f.len() {
        let mut d = f.clone();
        d[i] ^= if i == 15 { 2 } else { 1 };
        // The magic itself: not a backup; a larger version: newer; everything else: damaged.
        let want = if i < 15 {
            Reason::NotBackup
        } else if i == 15 {
            Reason::Newer
        } else {
            Reason::Damaged
        };
        assert_eq!(want, why(precheck(&d)), "byte {i}");
    }
    // Damage that also mends the checksum: the cipher's own check still catches it, and the header is bound to it.
    for (i, want) in
        [(30, Reason::Passphrase), (40, Reason::Damaged), (55, Reason::Passphrase), (f.len() - 40, Reason::Damaged)]
    {
        let mut d = f.clone();
        d[i] ^= 0x40;
        resum(&mut d);
        assert_eq!(want, why(unseal(&d, PASS)), "byte {i}");
    }
    for n in [0, 5, 15, 16, 40, 100, f.len() - 33, f.len() - 1] {
        let want = if n < 15 { Reason::NotBackup } else { Reason::Damaged };
        assert_eq!(want, why(unseal(&f[..n], PASS)), "cut at {n}");
    }
    assert_eq!(Reason::Damaged, why(unseal(&[&f[..], b"0"].concat(), PASS)));
    assert_eq!(Reason::NotBackup, why(open(b"[Interface]\nPrivateKey = x", "p")));
    assert_eq!(Reason::Passphrase, why(unseal(&f, "correct horsE")));
    assert_eq!(Reason::Passphrase, why(unseal(&f, "")));
}

#[test]
fn hostile_files_are_bounded() {
    let f = seal(b"x", PASS, FAST).unwrap();
    // Settings asking for gigabytes or hours are refused before any key is derived.
    for (at, v) in [(17, 30), (17, 21), (18, 255), (19, 255), (16, 2), (17, 0), (18, 0), (19, 0)] {
        let mut d = f.clone();
        d[at] = v;
        resum(&mut d);
        assert_eq!(Reason::Damaged, why(unseal(&d, PASS)), "byte {at} = {v}");
    }
    assert!(!Cost(20, 16, 4).allowed() && COST.allowed());
    // A higher N than so small a block allows.
    let mut d = f.clone();
    d[17..20].copy_from_slice(&[16, 1, 1]);
    resum(&mut d);
    assert_eq!(Reason::Damaged, why(unseal(&d, PASS)));
    for (n, r, p) in (0..=255).flat_map(|n| (0..=17).flat_map(move |r| (0..=5).map(move |p| (n, r, p)))) {
        let taken = scrypt::Params::new(n, r.into(), p.into(), 32).is_ok();
        assert!(taken || !Cost(n, r, p).allowed(), "{n}/{r}/{p}");
    }
    assert_eq!(Reason::TooLarge, why(precheck(&vec![0; MAX + 1])));
    assert_eq!(Reason::TooBig, why(seal(&vec![0; MAX], PASS, FAST)));
    let deep = format!("{{\"linux\":{{\"routes\":{}", "[".repeat(100_000));
    let zeros = "\0".repeat(1000);
    let junk = ["", "{", "[]", "null", "\"mac\"", r#"{"linux":5}"#, r#"{"linux":{"routes":[{}]}}"#, &deep, &zeros];
    for j in junk {
        assert_eq!(Reason::Invalid, why(read(j.as_bytes())), "{}", &j[..j.len().min(20)]);
    }
    let many = Setup { routes: (0..=MAX_EACH).map(|i| Route { id: format!("r{i}"), ..nl() }).collect(), ..small() };
    assert!(refused(many).contains("more than unbraid keeps"));
}

#[test]
fn a_newer_backup_is_refused_plainly() {
    let edited = |f: &dyn Fn(&mut Value)| {
        let mut v: Value = serde_json::from_slice(&export(&small(), "9.0", 0, true)).unwrap();
        f(&mut v);
        read(v.to_string().as_bytes())
    };
    assert_eq!(Reason::Newer, why(edited(&|v| v["format"] = json!(CONTENTS + 1))));
    assert_eq!(Reason::Newer, why(edited(&|v| v["linux"]["version"] = json!(WITH_NETBIRD + 1))));
    assert_eq!(Reason::Invalid, why(edited(&|v| v["format"] = json!(0))));
    // An older setup is brought up to date.
    assert_eq!(VERSION, edited(&|v| v["linux"]["version"] = json!(1)).unwrap().setup.version);
    // The version that made it: a short version string or nothing.
    for (app, shown) in
        [("2.8.2-6+1", "2.8.2-6+1"), ("<b>3</b>", ""), ("3.0\u{202e}", ""), (&*"3".repeat(33), ""), (" 3", "")]
    {
        assert_eq!(shown, edited(&|v| v["app"] = json!(app)).unwrap().app);
    }
}

// ---- what it holds

/// A route waits for its config exactly when its own server does.
#[test]
fn a_route_and_its_own_server_must_match() {
    for (mut s, waits) in [(full(), true), (keyless(), false)] {
        let r = s.routes.iter_mut().find(|r| r.id == "w1").unwrap();
        assert_eq!(!waits, r.keyless);
        r.keyless = waits;
        assert!(refused(s).contains("a route and its own server don't match"), "{waits}");
    }
}

/// A proxy runs on this computer: a route can't bring one that its own server doesn't have.
#[test]
fn a_proxys_route_must_be_its_servers() {
    let other = |f: fn(&mut Route)| {
        let mut s = full();
        f(s.routes.iter_mut().find(|r| r.id == "p1").unwrap());
        refused(s)
    };
    for said in [
        other(|r| r.socks5.as_mut().unwrap().port = 1081),
        other(|r| r.socks5 = Some(Socks5Profile { program: None, ..socks() })),
        other(|r| r.own = None),
        other(|r| r.own = Some("gone".into())),
    ] {
        assert!(said.contains("a proxy and its route don't match"), "{said}");
    }
}

/// Everything of the app's own is in it, and put back on the same computer it runs as before.
#[test]
fn a_full_setup_round_trips_to_the_same_config() {
    let s = full();
    let was = config(&s);
    for mark in
        ["cert-sha256:abab", "vpn.work.example", "work.example", "10.20.0.0/16", "corp.example", "dns.example", "1080"]
    {
        assert!(was.contains(mark), "{mark}");
    }
    let c = through_file(&s, true);
    let r = restore(&s, &c, false);
    assert_eq!(was, config(&r));
    for name in ["Work", "Home"] {
        assert_eq!(config(&s.view_as(Some(name))), config(&r.view_as(Some(name))), "{name}");
    }
    let s = Setup { profiles: s.saved(), ..s };
    assert_eq!(Setup { waiting: r.waiting.clone(), ..s.clone() }, r);
    // On a new computer all of it but Tailscale, which has its own sign-in there, and the proxy's UDP.
    let r = restore(&Setup::fresh(), &c, false);
    let mut new =
        Setup { home: Home { domains: s.home.domains.clone(), wg: s.home.wg.clone(), ..Home::default() }, ..s };
    (new.prefs.stats, new.prefs.stats_sites) = (false, None);
    new.servers[4].socks5.as_mut().unwrap().allow_udp = false;
    new.routes[5].socks5.as_mut().unwrap().allow_udp = false;
    assert_eq!(Setup { waiting: r.waiting.clone(), ..new.clone() }, r);
    assert_eq!(config(&new), config(&r));
}

#[test]
fn no_sign_in_or_tailscale_secret_gets_in() {
    let text = String::from_utf8(export(&full(), "", 0, true)).unwrap();
    for left in [
        "tskey-auth-SECRET",
        "hs.example",
        "192.168.77.0/24",
        "\"tailscale\"",
        "\"stats\"",
        "statsSites",
        "Home Wi-Fi",
        "pristine",
    ] {
        assert!(!text.contains(left), "{left}");
    }
    // Own servers are what the file is for, so their keys and passwords are in it (sealed).
    for own in [&*key('A'), "user-secret", "pass-secret", "forti-pass", "proxy-pass"] {
        assert!(text.contains(own), "{own}");
    }
}

/// A backup has the routes through NetBird and the rules asked through it, and nothing of this computer's sign-in: not
/// its keys, server, allowed domain, filter or what the server sent. One made to hold a key is refused.
#[test]
fn nothing_of_a_netbird_sign_in_gets_in() {
    let mut s = small();
    s.routes.push(Route {
        nb_exit: Some("exit-home".into()),
        nb_name: Some("box".into()),
        ..Route::new("nb", Location::default())
    });
    s.home = Home {
        netbird: true,
        nb_management_url: Some("https://nb.secret.example".into()),
        nb_setup_key: Some("SETUP-SECRET".into()),
        nb_private_key: Some(key('N')),
        nb_host: Some("secret-host".into()),
        nb_suffix_allowed: Some("secret.example".into()),
        nb_filter: strs(&["192.168.77.53"]),
        nb_dns: vec![TsDnsRoute { names: "corp.secret".into(), servers: vec![], applies: true }],
        ..Home::default()
    };
    let file = export(&s, "", 0, true);
    let text = String::from_utf8(file.clone()).unwrap();
    for left in ["ecret", "SECRET", "192.168.77", &*key('N')] {
        assert!(!text.contains(left), "{left}: {text}");
    }
    let c = read(&file).unwrap();
    assert_eq!((WITH_NETBIRD, Some("exit-home")), (c.setup.version, c.setup.routes[1].nb_exit.as_deref()));
    let here = Setup { home: s.home.clone(), ..small() };
    assert_eq!(s.home, restore(&here, &c, false).home, "this computer stays signed in");

    let edited = |f: &dyn Fn(&mut Value)| {
        let mut v: Value = serde_json::from_slice(&file).unwrap();
        f(&mut v["linux"]);
        read(v.to_string().as_bytes()).map(|_| ())
    };
    assert!(edited(&|_| ()).is_ok());
    assert_eq!(Reason::Invalid, why(edited(&|v| v["home"]["nbPrivateKey"] = json!(key('N')))));
    assert_eq!(Reason::Invalid, why(edited(&|v| v["home"]["nbSetupKey"] = json!("k"))));
    // Nor without keys, nor in the format of before NetBird; nor may that hold any other part of it.
    let keyless = export(&s, "", 0, false);
    for left in ["ecret", "SECRET", "192.168.77", &*key('N')] {
        assert!(!String::from_utf8(keyless.clone()).unwrap().contains(left), "{left}");
    }
    let plain: Value = serde_json::from_slice(&export(&small(), "", 0, true)).unwrap();
    let older = |f: &dyn Fn(&mut Value)| {
        let mut v = plain.clone();
        f(&mut v["linux"]);
        read(v.to_string().as_bytes()).map(|_| ())
    };
    assert!(older(&|_| ()).is_ok());
    let rule = json!([{"names": "corp.example", "server": "192.168.50.53", "via": "nb"}]);
    assert_eq!(Reason::Invalid, why(older(&|v| v["prefs"]["dnsRules"] = rule.clone())));
    assert_eq!(Reason::Invalid, why(older(&|v| v["home"]["netbird"] = json!(true))));
    assert_eq!(Reason::Invalid, why(older(&|v| v["home"]["nbSetupKey"] = json!("k"))));
    assert_eq!(Reason::Invalid, why(edited(&|v| v["version"] = json!(VERSION))));
    assert_eq!(Reason::Invalid, why(edited(&|v| v["routes"][1]["nbExit"] = json!("a\u{7}b"))));
    // Without NetBird the file keeps the format earlier versions restore.
    assert_eq!(VERSION, through_file(&small(), true).setup.version);
}

#[test]
fn without_keys_no_secret_is_in_the_file() {
    let mut s = full();
    // One from before saved servers existed.
    s.routes.push(Route { wg: Some(wg("Loose")), ..Route::new("w2", Location::default()) });
    let file = make(&s, false, "abcdefgh").unwrap();
    let text = String::from_utf8(unseal(&file, "abcdefgh").unwrap()).unwrap();
    let secrets = [
        &*key('A'),
        &*key('P'),
        "user-secret",
        "pass-secret",
        "p@ss+w rd",
        "hidden.example",
        "BEGIN CERTIFICATE",
        "forti-user",
        "forti-pass",
        "proxy-user",
        "proxy-pass",
        "10.0.0.",
        "tskey-auth-SECRET",
        &*key('D'),
    ];
    for secret in secrets {
        assert!(!text.contains(secret), "{secret}");
    }
    let c = open(&file, "abcdefgh").unwrap();
    assert!(!c.keys && c.setup.servers.iter().all(|v| v.keyless) && c.setup.home.wg.is_none());
    let left: Vec<&str> = c.setup.routes.iter().filter(|r| r.keyless).map(|r| r.id.as_str()).collect();
    assert_eq!(vec!["w1", "o1", "x1", "f1", "p1", "w2"], left);
    // A route that had no own server gets one, to be given its config back through.
    let loose = c.setup.route(Some("w2")).unwrap().own.clone().unwrap();
    assert!(c.setup.servers.iter().any(|v| v.id == loose && v.keyless));
    // Their routes are blocked, never tried or run on the normal connection: also one that isn't marked itself.
    let mut used = c.setup.clone();
    used.apps.extend(left.iter().map(|id| (format!("app.{id}"), id.to_string())));
    used.routes[1].keyless = false;
    let (e, empty) = (IndexMap::new(), IndexMap::new());
    let p = link_picker::pick(
        &used,
        &e,
        None,
        &empty,
        &empty,
        &e,
        &IndexSet::new(),
        &IndexMap::new(),
        true,
        &IndexMap::new(),
        &providers::get,
    );
    for id in left {
        let said = p.blocked[id].to_string();
        assert!(said.starts_with("Add the config for ") && !p.links.contains_key(id), "{id}: {said}");
    }
    assert!(has_secrets(&full()) && !has_secrets(&Setup::fresh()));
}

#[test]
fn a_file_saved_without_keys_must_hold_none() {
    let c = through_file(&full(), false);
    let with = |f: &dyn Fn(&mut Setup)| {
        let mut c = c.clone();
        f(&mut c.setup);
        read(&serde_json::to_vec(&c).unwrap())
    };
    assert!(with(&|_| {}).is_ok());
    assert_eq!(Reason::Invalid, why(with(&|s| s.servers[0].wg.as_mut().unwrap().private_key = key('A'))));
    assert_eq!(Reason::Invalid, why(with(&|s| s.servers[1].ovpn = Some(ovpn("Office")))));
    assert_eq!(Reason::Invalid, why(with(&|s| s.servers[3].forti = Some(forti()))));
    assert_eq!(Reason::Invalid, why(with(&|s| s.servers[4].socks5 = Some(socks()))));
    assert_eq!(Reason::Invalid, why(with(&|s| s.routes[1].keyless = false)));
    assert_eq!(Reason::Invalid, why(with(&|s| s.routes[0].keyless = true)));
    assert_eq!(Reason::Invalid, why(with(&|s| s.routes[2].ovpn = Some(ovpn("Office")))));
    assert_eq!(Reason::Invalid, why(with(&|s| s.home.wg = Some(wg("LAN")))));
}

#[test]
fn a_backup_never_brings_a_providers_address_or_key() {
    let l = pinned(Location { country_code: Some("SE".into()), ..Location::of("mullvad") });
    let mut s = Setup { routes: vec![nl(), Route::new("se", l.clone())], favorites: vec![l.clone()], ..small() };
    s.default_route = "se".into();
    s.opts.insert("ivpn".into(), pairs(&[("list", "198.51.100.53|198.51.100.54"), ("protect", "on")]));
    let c = through_file(&s, true);
    let pin = c.setup.routes[1].loc.pinned.clone().unwrap();
    assert_eq!(("", "", -1, "se-got-wg-001.example"), (&*pin.ip, &*pin.public_key, pin.load, &*pin.host));
    assert_eq!(Some(pin), c.setup.favorites[0].pinned);
    assert_eq!(pairs(&[("protect", "on")]), c.setup.opts["ivpn"]);
    // Kept beside a backup of this very computer, the route is shared and keeps the pin trusted here.
    let r = restore(&s, &c, true);
    assert_eq!((2, Some(&l)), (r.routes.len(), r.route(Some("se")).map(|x| &x.loc)));
    assert_eq!("se", r.profiles[0].default_route);
    assert_eq!("", restore(&s, &c, false).routes[1].loc.pinned.as_ref().unwrap().ip);
}

#[test]
fn text_from_a_file_is_bounded_where_it_is_shown_or_sent() {
    for bad in ["Den\0Haag\n", "\u{202e}Haag\u{2066}", "Ha\u{200b}ag\u{feff}", "Den\u{2028}Haag", &"x".repeat(10_000)] {
        let mut l = pinned(Location { city: Some(bad.into()), ..Location::country("nord", 1, "SE", "Sweden") });
        let pin = l.pinned.as_mut().unwrap();
        (pin.city, pin.country, pin.name) = (bad.into(), bad.into(), bad.into());
        let ts = Route {
            ts_exit: Some("100.101.102.103".into()),
            ts_name: Some(bad.into()),
            ..Route::new("t", Location::default())
        };
        let s = Setup { routes: vec![nl(), Route::new("p", l.clone()), ts], ..small() };
        let s = through_file(&s, true).setup;
        let pin = s.routes[1].loc.pinned.clone().unwrap();
        for t in [&pin.city, &pin.country, s.routes[2].ts_name.as_ref().unwrap()] {
            assert!(t.chars().count() <= SHOWN && !UNSEEN.is_match(t), "{t:?}");
        }
        // What finds the place in its provider's list again stays as it was.
        assert_eq!((Some(bad), bad), (s.routes[1].loc.city.as_deref(), pin.name.as_str()));
    }
    let sent = [
        ("SE", true),
        ("GBR", true),
        ("", true),
        ("··", true),
        ("SÉ", true),
        ("S\r\nX: 1", false),
        ("SE\n", false),
        ("a&b", false),
    ];
    for (code, kept) in sent {
        let l = Location { country_code: Some(code.into()), group: Some("legacy_p2p\r\nX: y".into()), ..nl().loc };
        let s = through_file(&Setup { routes: vec![Route::new("nl", l)], ..small() }, true).setup;
        assert_eq!(
            (kept.then_some(code), None),
            (s.routes[0].loc.country_code.as_deref(), s.routes[0].loc.group.as_deref())
        );
    }
    // An error names a server from the file without its direction marks or line breaks.
    let e = refused(Setup { servers: vec![own("k", wg("\u{202e}evil\nname"))], ..small() });
    assert!(e.contains("evilname") && !e.contains(['\u{202e}', '\n']), "{e}");
    for n in ["\u{200d}", "\u{2060}\u{ad}\u{feff}\u{200d}", " \u{200d} ", "\u{34f}\u{fe0f}", "\u{3164}", "\u{e0001}"] {
        assert_eq!("a VPN", label(n, "a VPN"), "{n:?}");
    }
    for n in ["👩\u{200d}💻", "می\u{200c}خواهم"] {
        assert_eq!(n, label(n, "a VPN"));
    }
    assert_eq!("LabVPN", label("\u{2060}Lab\u{ad}VPN\u{feff}", "a VPN"));
}

#[test]
fn validation_reuses_the_import_checks() {
    let with = |f: &dyn Fn(&mut Setup)| {
        let mut s = contents(&full(), true);
        f(&mut s);
        s
    };
    assert_eq!(contents(&full(), true), valid(with(&|_| {})).unwrap());
    let e = refused(with(&|s| s.servers[0].wg.as_mut().unwrap().private_key = "short".into()));
    assert!(e.contains("own server Home box") && !e.contains("short"), "{e}");
    refused(with(&|s| s.servers[0].wg.as_mut().unwrap().endpoint = "nowhere".into()));
    refused(with(&|s| s.servers[0].wg.as_mut().unwrap().junk = 9));
    refused(with(&|s| s.routes[3].ss.as_mut().unwrap().method = "none".into()));
    refused(with(&|s| s.routes[3].ss.as_mut().unwrap().plugin_opts = Some("cert=/etc/passwd".into())));
    refused(with(&|s| s.routes[2].ovpn.as_mut().unwrap().config = "dev tun\n".into()));
    refused(with(&|s| s.servers[3].forti.as_mut().unwrap().gateway = "a b".into()));
    refused(with(&|s| s.routes[4].forti.as_mut().unwrap().trusted_cert = strs(&["ab"])));
    refused(with(&|s| s.servers[4].socks5.as_mut().unwrap().port = 0));
    refused(with(&|s| s.servers[4].socks5.as_mut().unwrap().password.clear()));
    refused(with(&|s| s.routes[4].destinations = strs(&["127.0.0.0/8"])));
    refused(with(&|s| s.routes[4].destinations = strs(&["Work.Example"])));
    refused(with(&|s| s.home.domains = strs(&["no spaces.example"])));
    refused(with(&|s| s.home.wg.as_mut().unwrap().endpoint = "nowhere".into()));
    refused(with(&|s| s.default_route = "gone".into()));
    refused(with(&|s| s.default_route = BLOCK.into()));
    refused(with(&|s| drop(s.apps.insert("org.example.d".into(), "gone".into()))));
    refused(with(&|s| drop(s.apps.insert("a\nb".into(), DIRECT.into()))));
    refused(with(&|s| drop(s.sites.insert("x.example".into(), "gone".into()))));
    refused(with(&|s| drop(s.sites.insert("Example.com".into(), DIRECT.into()))));
    refused(with(&|s| s.routes.push(nl())));
    refused(with(&|s| s.routes.push(Route::new("zz", Location::of("nobody")))));
    refused(with(&|s| s.routes.push(Route::new(DIRECT, Location::default()))));
    refused(with(&|s| {
        s.routes.push(Route { wg: Some(wg("a")), forti: Some(forti()), ..Route::new("zz", Location::default()) })
    }));
    refused(with(&|s| {
        s.routes.push(Route { ts_exit: Some("100.64.0.1 x".into()), ..Route::new("zz", Location::default()) })
    }));
    refused(with(&|s| s.servers.push(none("s9"))));
    refused(with(&|s| s.profiles.push(Profile::new("work", "nl"))));
    refused(with(&|s| s.profiles.push(Profile::new("Work", "nl"))));
    refused(with(&|s| s.profiles.push(Profile::new("Bad", "gone"))));
    refused(with(&|s| s.profiles.extend((0..MAX_PROFILES).map(|i| Profile::new(&format!("P{i}"), "nl")))));
    refused(with(&|s| s.profile = Some("Gone".into())));
    refused(with(&|s| drop(s.on_net.insert("5g".into(), "Work".into()))));
    refused(with(&|s| drop(s.on_wifi.insert("Attic".into(), "Gone".into()))));
    refused(with(&|s| drop(s.on_wifi.insert("a\u{7}b".into(), "Work".into()))));
    refused(with(&|s| s.prefs.filter.value = "ftp://x".into()));
    refused(with(&|s| s.prefs.filter.id = Some("no-such-filter".into())));
    refused(with(&|s| s.prefs.dns_rules[0].server = "127.0.0.1".into()));
    refused(with(&|s| s.prefs.dns_rules[0].names = "ts.net".into()));
    refused(with(&|s| drop(s.opts.insert("nord".into(), pairs(&[("x", &"y".repeat(300))])))));
    // Routes on two exit nodes run: the second one is blocked.
    let exit = |id: &str, node: &str| Route { ts_exit: Some(node.into()), ..Route::new(id, Location::default()) };
    valid(with(&|s| {
        s.routes.extend([exit("t1", "100.64.0.1"), exit("t2", "100.64.0.2")]);
        s.profiles.push(Profile::with_apps("Odd", "t1", &[("org.example.a", "t2")]));
    }))
    .unwrap();
    // A route still naming an own server that is gone keeps its config, no longer tied to it.
    let s = valid(with(&|s| drop(s.servers.remove(0)))).unwrap();
    assert_eq!((None, true), (s.routes[1].own.clone(), s.routes[1].wg.is_some()));
}

/// A setup that couldn't be restored is said when it is saved, and nothing is.
#[test]
fn a_backup_that_could_not_be_restored_is_never_made() {
    let s = Setup { apps: pairs(&[("org.example.a", "gone")]), ..small() };
    let e = make(&s, true, PASS).unwrap_err();
    let said = "Nothing was saved, because this backup couldn't be restored: an app or the default route names a route that \
                isn't there";
    assert_eq!(said, e.to_string());
}

#[test]
fn shared_ending_website_rules_are_left_out() {
    let mut s = Setup { sites: pairs(&[("co.uk", BLOCK), ("example.co.uk", BLOCK)]), ..small() };
    s.profiles = vec![Profile { sites: s.sites.clone(), ..Profile::new("P", "nl") }];
    let c = through_file(&s, true);
    assert_eq!(vec!["co.uk"], c.dropped_sites);
    let left = pairs(&[("example.co.uk", BLOCK)]);
    assert_eq!((&left, &left), (&c.setup.sites, &c.setup.profiles[0].sites));
}

// ---- restoring it

#[test]
fn a_restore_keeps_this_computers_tailscale_and_consent() {
    let dns =
        TailnetDns { control_url: "x".into(), tailnet: "t".into(), user: "u".into(), routes: vec![], confirmed: true };
    let home = Home { tailscale: true, ts_auth_key: Some("here".into()), ts_dns: Some(dns), ..Home::default() };
    let here = Setup { home: home.clone(), ..small() };
    let c = through_file(&full(), true);
    let r = restore(&here, &c, false);
    assert_eq!(Home { wg: c.setup.home.wg.clone(), domains: c.setup.home.domains.clone(), ..home }, r.home);
    assert!(!r.prefs.stats && !r.pristine);
    assert_eq!((&c.setup.profiles, &c.setup.apps), (&r.profiles, &r.apps));
    let waits: IndexSet<&String> = r.waiting.keys().collect();
    assert_eq!(all_apps(&r).collect::<IndexSet<_>>(), waits);
    assert!(r.waiting.values().all(|t| *t == WAIT_MS));
}

/// The pause on trusted Wi-Fi is this computer's, and only for the home peer it was set for.
#[test]
fn trusted_wifi_stays_with_its_home_tunnel() {
    let here = full();
    let mut other = full();
    other.home.wg.as_mut().unwrap().public_key = key('C');
    let trusted = |c: &Contents| {
        let h = restore(&here, c, false).home;
        (h.wg.unwrap().public_key, h.pause_on_wifi, h.trusted_wifi.len())
    };
    assert_eq!((key('C'), false, 0), trusted(&through_file(&other, true)));
    // Without keys the backup has no peer: this computer's stays, and with it the trust set for it.
    assert_eq!((key('D'), true, 1), trusted(&through_file(&other, false)));
    other.home.wg = Some(WgPeer { endpoint: "203.0.113.9:51820".into(), ..here.home.wg.clone().unwrap() });
    assert_eq!((key('D'), true, 1), trusted(&through_file(&other, true)));
}

#[test]
fn keeping_the_setup_in_use_renames_what_clashes() {
    let mine = own("s1", wg("Mine")); // the backup's names, with other content
    let here = Setup {
        routes: vec![
            nl(),
            route("w1", &mine),
            Route::new("only", Location::country("nord", 228, "US", "United States")),
        ],
        default_route: "w1".into(),
        apps: pairs(&[("org.example.z", "only"), ("org.example.y", "gone")]),
        sites: pairs(&[("lost.example", "gone")]),
        servers: vec![mine.clone(), own("spare", wg("Spare"))],
        ..small()
    };
    let c = through_file(&full(), true);
    let r = restore(&here, &c, true);
    let kept = r.profiles.last().unwrap();
    assert_eq!((BEFORE_RESTORE, Some("Home")), (kept.name.as_str(), r.profile.as_deref()));
    // "w1" got a new name; "nl" is the same route in both, and is shared.
    let moved = r.route(Some(&kept.default_route)).unwrap();
    assert_eq!(("Mine", "Home box"), (&*moved.name(), &*r.route(Some("w1")).unwrap().name()));
    assert_ne!("s1", moved.own.as_deref().unwrap());
    assert_eq!(Some(&mine.wg), r.servers.iter().find(|v| Some(&v.id) == moved.own.as_ref()).map(|v| &v.wg));
    // A choice whose route is gone was blocked here; it stays so, and doesn't go to the kept default.
    let apps = [("org.example.z", "only"), ("org.example.y", BLOCK), ("/usr/bin/ssh", DIRECT)];
    assert_eq!(pairs(&apps), kept.apps, "the program of the backup's proxy goes Direct in every profile");
    assert_eq!(pairs(&[("lost.example", BLOCK)]), kept.sites);
    assert_eq!(c.setup.routes.len() + 2, r.routes.len());
    // A server no route uses stays too, and a route none uses is listed; without keeping, the backup's replace them.
    assert!(r.servers.iter().any(|v| v.id == "spare") && kept.added.contains(&"nl".to_string()));
    assert_eq!(c.setup.servers.len(), restore(&here, &c, false).servers.len());
    // The backup's own "Old setup" stays; this one gets a number.
    let again = restore(&r, &through_file(&r, true), true);
    assert_eq!("Old setup 2", again.profiles.last().unwrap().name);
    // A backup without profiles: its routes stay listed once the kept one makes the first.
    let mut plain = c.clone();
    (plain.setup.profiles, plain.setup.profile) = (vec![], None);
    (plain.setup.on_net, plain.setup.on_wifi) = Default::default();
    let hidden = restore(&here, &plain, true).hidden_routes(None);
    assert!(c.setup.routes.iter().all(|x| !hidden.contains(&x.id)), "{hidden:?}");
    // No room, or nothing to keep.
    let mut packed = plain.clone();
    packed.setup.profiles = (0..MAX_PROFILES).map(|i| Profile::new(&format!("P{i}"), "nl")).collect();
    assert_eq!(None, restored(&here, &packed, true, 0));
    let mut many = plain.clone();
    many.setup.servers = (0..MAX_EACH - 1).map(|i| own(&format!("m{i}"), wg("M"))).collect();
    many.setup.routes.retain(|r| !r.imported());
    many.setup = Setup { apps: IndexMap::new(), sites: IndexMap::new(), added: vec![], ..many.setup };
    assert_eq!(None, restored(&here, &many, true, 0));
    many.setup.servers.pop();
    assert_eq!(MAX_EACH, restored(&here, &many, true, 0).unwrap().servers.len());
    let new = Setup::fresh();
    assert_eq!(restored(&new, &c, false, 0), restored(&new, &c, true, 0));
}

/// A kept Via route keeps its own entry, also one whose id the backup has for another route; one already gone stays gone.
#[test]
fn keeping_a_setup_keeps_each_via_entry() {
    let servers = vec![own("s1", wg("Entry")), own("s8", wg("Lost")), own("s9", wg("Exit"))];
    let here = Setup {
        routes: vec![
            nl(),
            Route { via: Some("w1".into()), ..route("ex", &servers[2]) },
            route("w1", &servers[0]),
            Route { via: Some("gone".into()), ..route("lx", &servers[1]) },
        ],
        apps: pairs(&[("org.example.z", "ex"), ("org.example.y", "lx")]),
        profiles: vec![Profile::new("Mine", "nl")],
        profile: Some("Mine".into()),
        servers,
        ..small()
    };
    let r = restore(&here, &through_file(&full(), true), true);
    let kept = r.profiles.last().unwrap();
    let of = |app: &str| r.route(kept.apps.get(app).map(String::as_str)).unwrap();
    let x = of("org.example.z");
    assert_eq!(("Exit", "Entry"), (&*x.name(), &*r.route(x.via.as_deref()).unwrap().name()));
    assert_eq!(None, r.via_problem(x));
    let l = of("org.example.y");
    assert!(r.route(l.via.as_deref()).is_none() && r.via_problem(l).is_some());
    // Nor does an entry gone from the backup come back as the route kept here under its id.
    let broken = Setup {
        routes: vec![Route { via: Some("nl".into()), ..route("ex", &here.servers[2]) }],
        default_route: "ex".into(),
        servers: vec![here.servers[2].clone()],
        ..small()
    };
    let r = restore(&here, &through_file(&broken, true), true);
    assert!(r.route(Some("nl")).is_none() && r.via_problem(r.route(Some("ex")).unwrap()).is_some());
    let kept = r.route(Some(&r.profiles.last().unwrap().default_route)).unwrap();
    assert_eq!("nord", kept.loc.provider);
}

/// The profile in use is saved as it is now, not as it was when last switched to: its old default may be gone.
#[test]
fn the_profile_in_use_is_saved_with_its_latest_changes() {
    let us = Route::new("us", Location::country("nord", 228, "US", "United States"));
    let s = Setup {
        routes: vec![us],
        default_route: "us".into(),
        apps: pairs(&[("org.a", "us")]),
        profiles: vec![Profile::new("Work", "nl"), Profile::new("Home", "us")],
        profile: Some("Work".into()),
        ..small()
    };
    let saved = through_file(&s, true).setup.profiles;
    assert_eq!(vec![Profile::with_apps("Work", "us", &[("org.a", "us")]), Profile::new("Home", "us")], saved);
}

/// Older versions could cut a server's name just after a space: it is saved without it, and still found here again.
#[test]
fn a_server_name_cut_after_a_space_still_backs_up() {
    let mut here = full();
    let cut = |v: &mut OwnServer| {
        v.ovpn.iter_mut().for_each(|o| o.name = "Office ".into());
        v.ss.iter_mut().for_each(|x| x.name = "Outline ".into());
        v.wg.iter_mut().for_each(|w| w.name = "Home box ".into());
        v.forti.iter_mut().for_each(|f| f.name = "Work ".into());
        v.socks5.iter_mut().for_each(|p| p.name = "ssh -D ".into());
    };
    here.servers.iter_mut().for_each(cut);
    here.routes = on_their_servers(here.routes, &here.servers);
    here.home.wg.as_mut().unwrap().name = "LAN ".into();
    let names = ["Home box", "Office", "Outline", "Work", "ssh -D"];
    for keys in [true, false] {
        let c = through_file(&here, keys);
        assert_eq!(names.to_vec(), c.setup.servers.iter().map(OwnServer::name).collect::<Vec<_>>());
        for keep in [true, false] {
            let r = restore(&here, &c, keep);
            // Without keys too, all but WireGuard have their configs back.
            let waits: Vec<&str> = r.servers.iter().filter(|v| v.keyless).map(|v| v.id.as_str()).collect();
            assert_eq!(if keys { vec![] } else { vec!["s1"] }, waits, "{keys} {keep}");
            assert!(r.routes.iter().all(|x| x.name() == x.name().trim_end()));
        }
    }
    let c = through_file(&here, false);
    here.servers[2].ss.as_mut().unwrap().port = 8389;
    assert!(restore(&here, &c, false).servers[2].keyless);
    // A weak one accepted here isn't asked about again for its name.
    let old = SsProfile { method: "aes-256-cfb".into(), plugin: None, plugin_opts: None, ..ss("Old box ") };
    let here = Setup { servers: vec![OwnServer { ss: Some(old), ..none("sx") }], ..small() };
    assert_eq!(Vec::<String>::new(), review(&here, &through_file(&here, true), false, 0, &NbNets::default()).weak);
}

/// A Tailscale exit is an address, or a device's name as the picker takes it.
#[test]
fn a_tailscale_exit_is_an_address_or_a_device_name() {
    let with = |exit: &str| {
        let mut s = small();
        s.routes.push(Route { ts_exit: Some(exit.into()), ..Route::new("t", Location::default()) });
        s.apps = pairs(&[("org.a", "t")]);
        s
    };
    for ok in ["100.101.102.103", "fd7a:115c:a1e0::1", "nas", "node.example", "Home-Mac_2", "nas.tail1234.ts.net"] {
        assert_eq!(Some(ok), through_file(&with(ok), true).setup.routes[1].ts_exit.as_deref());
    }
    for bad in [
        "100.64.0.1\u{202E}",
        "100.64.0.0/10",
        "1.2.3",
        ":::",
        "1::2::3",
        "12345::1",
        " 100.64.0.1",
        "fe80::1%wlan0",
        "",
        "my nas",
        "nas\n",
        "-nas",
        "nás",
        "256.1.1.1",
        &"n".repeat(64),
    ] {
        assert_eq!(Reason::Invalid, why(read(&export(&with(bad), "", 0, true))), "{bad:?}");
    }
}

/// Two NetBird exit devices are kept as saved, as two Tailscale ones are: the engine blocks the second.
#[test]
fn two_netbird_exit_devices_dont_stop_the_backup() {
    let exit = |id: &str, node: &str| Route { nb_exit: Some(node.into()), ..Route::new(id, Location::default()) };
    let mut s = small();
    s.routes.extend([exit("a", "exit-a"), exit("b", "exit-b")]);
    s.apps = pairs(&[("org.example.a", "a"), ("org.example.b", "b")]);
    s.profiles = vec![Profile::with_apps("Odd", "a", &[("org.example.a", "b")])];
    let back = through_file(&s, true).setup;
    assert_eq!((&s.routes[1].nb_exit, &s.routes[2].nb_exit), (&back.routes[1].nb_exit, &back.routes[2].nb_exit));
    assert_eq!(s.apps, back.apps);
}

#[test]
fn a_server_saved_without_keys_waits_for_its_config() {
    let c = through_file(&full(), false);
    let r = restore(&Setup::fresh(), &c, false);
    assert_eq!(5, review(&Setup::fresh(), &c, true, 0, &NbNets::default()).missing);
    let back = r.refilled("s1", &own("", wg("A name"))).unwrap();
    assert_eq!((Some(wg("A name")), false), (back.servers[0].wg.clone(), back.servers[0].keyless));
    assert_eq!((Some(wg("A name")), false), (back.routes[1].wg.clone(), back.routes[1].keyless));
    assert_eq!((None, true), (back.needs_config(&back.routes[1]), back.needs_config(&back.routes[2]).is_some()));
    assert!(back.refilled("s1", &own("", wg("A file"))).is_err(), "it has one now");
    assert!(back.refilled("gone", &own("", wg("A file"))).is_err());
    assert!(r.refilled("s2", &own("", wg("A file"))).unwrap_err().contains("Office needs its OpenVPN config"));
    let back = r.refilled("s4", &OwnServer { forti: Some(forti()), ..none("") }).unwrap();
    assert_eq!(full().routes[4], back.routes[4]);
    // A proxy gets its login typed again on its own page: until then it waits, whatever else changes.
    let was = r.servers[4].clone();
    let bare = was.socks5.clone().unwrap();
    for to in [
        Socks5Profile { port: 1081, ..bare.clone() },
        Socks5Profile { program: None, ..bare.clone() },
        Socks5Profile { allow_udp: true, ..bare.clone() },
    ] {
        let still = r.with_proxy(&was, to).unwrap();
        assert!(still.servers[4].keyless && still.needs_config(&still.routes[5]).is_some());
        assert!(!still.servers[4].socks5.as_ref().unwrap().allow_udp);
        valid(Setup { waiting: IndexMap::new(), ..still }).unwrap();
    }
    let back = r.with_proxy(&r.servers[4], Socks5Profile { allow_udp: false, ..socks() }).unwrap();
    assert!(!back.servers[4].keyless && !back.routes[5].keyless);
}

/// On the same computer a server saved without keys has them back, only from the very same server; WireGuard never.
#[test]
fn a_keyless_server_takes_its_config_only_from_the_same_one() {
    let here = full();
    let c = through_file(&here, false);
    let kept = |here: &Setup| -> Vec<String> {
        let r = restore(here, &c, false);
        let pairs = r.routes.iter().filter(|x| x.own.is_some());
        assert!(
            pairs.clone().all(|x| r.servers.iter().any(|v| x.own.as_ref() == Some(&v.id) && v.keyless == x.keyless))
        );
        r.servers.iter().filter(|v| v.keyless).map(|v| v.id.clone()).collect()
    };
    assert_eq!(vec!["s1"], kept(&here));
    let r = restore(&here, &c, false);
    assert_eq!((&here.servers[1..], &here.routes[2..]), (&r.servers[1..], &r.routes[2..]));
    let moved = |f: &dyn Fn(&mut OwnServer), i: usize| {
        let mut h = here.clone();
        f(&mut h.servers[i]);
        kept(&h)
    };
    assert_eq!(vec!["s1", "s3"], moved(&|v| v.ss.as_mut().unwrap().plugin = None, 2));
    assert_eq!(vec!["s1", "s4"], moved(&|v| v.forti.as_mut().unwrap().gateway = "other.example".into(), 3));
    assert_eq!(vec!["s1", "s5"], moved(&|v| v.socks5.as_mut().unwrap().port = 1081, 4));
    assert_eq!(vec!["s1", "s2"], moved(&|v| v.id = "s7".into(), 1));
}

/// What an import refuses now stays readable: a server saved by an older version is in its backups.
#[test]
fn servers_an_older_version_let_in_are_still_read() {
    let mut s = full();
    let o = s.servers[1].ovpn.as_mut().unwrap();
    o.config = o.config.replace("vpn.example", "YOUR_SERVER_IP") + "remote YOUR_SERVER_IP 1194\nfragment 1300 mtu\n";
    let o = o.clone();
    let x = s.servers[2].ss.as_mut().unwrap();
    (x.plugin, x.plugin_opts) = (Some("v2ray-plugin".into()), Some("mode=quic".into()));
    let x = x.clone();
    for r in &mut s.routes {
        match r.own.as_deref() {
            Some("s2") => r.ovpn = Some(o.clone()),
            Some("s3") => r.ss = Some(x.clone()),
            _ => {}
        }
    }
    let back = through_file(&s, true).setup;
    assert_eq!((Some(&o), Some(&x)), (back.servers[1].ovpn.as_ref(), back.servers[2].ss.as_ref()));
}

/// A second link pasted along could end up in a server's name: a backup without keys doesn't carry it, in an older
/// version's file neither.
#[test]
fn a_link_in_a_servers_name_stays_out_of_a_keyless_backup() {
    const LINK: &str = "One ss://aes-256-gcm:hidden-pass@b.example:443";
    let mut s = full();
    s.servers[2].ss.as_mut().unwrap().name = LINK.into();
    for r in s.routes.iter_mut().filter(|r| r.own.as_deref() == Some("s3")) {
        r.ss.as_mut().unwrap().name = LINK.into();
    }
    let back = through_file(&s, false).setup;
    assert_eq!("Shadowsocks", back.servers[2].ss.as_ref().unwrap().name);
    assert!(!format!("{back:?}").contains("hidden-pass"));
    assert_eq!(LINK, through_file(&s, true).setup.servers[2].ss.as_ref().unwrap().name, "with keys it is all there");
}

/// Another computer can't say whose a port is there: a proxy's UDP has to be allowed again.
#[test]
fn a_proxys_udp_stays_only_with_the_very_same_proxy() {
    let c = through_file(&full(), true);
    let udp = |here: &Setup| {
        let r = restore(here, &c, false);
        (r.servers[4].socks5.as_ref().unwrap().allow_udp, r.routes[5].socks5.as_ref().unwrap().allow_udp)
    };
    assert_eq!((true, true), udp(&full()));
    let mut here = full();
    here.servers[4].socks5.as_mut().unwrap().program = None;
    assert_eq!((false, false), udp(&here));
    // One without a login isn't secret: it is whole in a backup without keys.
    let open =
        OwnServer { socks5: Some(Socks5Profile { username: "".into(), password: "".into(), ..socks() }), ..none("p") };
    let s = Setup { routes: vec![nl(), route("p1", &open)], servers: vec![open.clone()], ..small() };
    assert_eq!(vec![open], through_file(&s, false).setup.servers);
}

#[test]
fn weak_own_servers_are_named_until_accepted() {
    let old = SsProfile { method: "aes-256-cfb".into(), plugin: None, plugin_opts: None, ..ss("Old box") };
    let v = OwnServer { ss: Some(old), ..none("sx") };
    let mut s = full();
    s.routes.push(route("x", &v));
    s.servers.push(v.clone());
    let c = through_file(&s, true);
    let said = review(&small(), &c, false, 0, &NbNets::default()).weak;
    assert!(said.len() == 1 && said[0].starts_with("Old box: "), "{said:?}");
    // Already here, accepted at its import: not asked again. Saved without keys: its import will ask.
    let here = Setup { servers: vec![v], ..small() };
    assert_eq!(Vec::<String>::new(), review(&here, &c, false, 0, &NbNets::default()).weak);
    assert_eq!(Vec::<String>::new(), review(&small(), &through_file(&s, false), false, 0, &NbNets::default()).weak);
}

#[test]
fn restored_apps_wait_to_be_installed() {
    let c = through_file(&Setup { apps: pairs(&[("a", BLOCK), ("b", DIRECT)]), ..small() }, true);
    let first = restored(&small(), &c, false, 1000).unwrap();
    let wait = |s: &Setup, installed: &[&str], now: i64| {
        let mut s = s.clone();
        waited(&mut s, |a| installed.contains(&a), now);
        s.waiting.keys().cloned().collect::<Vec<_>>()
    };
    assert_eq!(vec!["a", "b"], wait(&first, &[], 1000));
    assert_eq!(vec!["b"], wait(&first, &["a"], 2000));
    assert_eq!(vec!["a", "b"], wait(&first, &[], 999 + WAIT_MS));
    assert_eq!(Vec::<String>::new(), wait(&first, &[], 1000 + WAIT_MS));
    let dropped = Setup { apps: pairs(&[("b", DIRECT)]), ..first.clone() };
    assert_eq!(vec!["b"], wait(&dropped, &[], 2000), "one without a choice any more");
    // Kept by a second restore, its own wait goes on; the new backup's start again.
    let other = through_file(&Setup { apps: pairs(&[("b", "nl")]), ..small() }, true);
    let second = restored(&first, &other, true, 5000).unwrap();
    assert_eq!(Some(BLOCK), second.profiles[0].apps.get("a").map(String::as_str));
    assert_eq!([Some(&(1000 + WAIT_MS)), Some(&(5000 + WAIT_MS))], ["a", "b"].map(|a| second.waiting.get(a)));
}

// ---- the passphrase

#[test]
fn every_save_needs_eight_characters_and_keys_a_hard_one() {
    let says = |a: &str, b: &str, keys: bool| pass_problem(a, b, keys);
    assert_eq!(Some(""), says("", "", false).as_deref());
    assert_eq!(Some("A passphrase needs at least 8 characters."), says("😀😀😀😀😀😀😀", "", false).as_deref());
    assert_eq!(None, says("abcdefgh", "abcdefgh", false));
    assert_eq!(Some(""), says("abcdefgh", "", false).as_deref());
    assert_eq!(Some("The two passphrases are different."), says("abcdefgh", "abcdefgx", false).as_deref());
    assert!(says("abcdefgh", "abcdefgh", true).unwrap().contains("harder to guess"));
    assert_eq!((1, false), (strength("kittenrain42").0, hard("kittenrain42")));
    assert!(hard("correct horse battery staple"));
}

/// Good enough to guard keys.
fn hard(p: &str) -> bool {
    pass_problem(p, p, true).is_none()
}

#[test]
fn obvious_patterns_are_easy_to_guess() {
    let series = |n: usize, by: &str, f: &dyn Fn(usize) -> String| (1..=n).map(f).collect::<Vec<_>>().join(by);
    let mut all: Vec<String> = strs(&[
        "qwertyuiop",
        "asdfghjkl;",
        "zxcvbnm,./",
        "1qaz2wsx3edc4rfv",
        "!QAZ2wsx#EDC4rfv",
        "zaq1xsw2cde3vfr4",
        "qazwsxedcrfvtgbyhn",
        "1q2w3e4r5t6y7u8i",
        "qwertzuiopasdfgh",
        "azertyuiopqsdfgh",
        "poiuytrewqlkjhgf",
        "1234qwerasdfzxcv",
        "q1w2e3r4t5y6u7i8o9p0",
        "pass1 pass2 pass3 pass4",
        "aaaaaaaaaaaaaaaaaaaaaaaa",
        "abcabcabcabcabcabc",
        "Password1234!",
        "qwertyqwertyqwerty",
        "unbraid unbraid unbraid unbraid",
        "1234567890123456",
        "zyxwvutsrqponmlkjihgfedcba",
        "Aa1!Aa1!Aa1!Aa1!",
        "horse horse horse horse",
        "password1 password2 password3 password0",
        "一二三四五六七八",
        "八七六五四三二一",
        "壹贰叁肆伍陆柒捌",
        "甲乙丙丁戊己庚辛",
        "あいうえおかきく",
        "αβγδεζηθ",
        "абвгдежз",
        "ⅠⅡⅢⅣⅤⅥⅦⅧ",
        "가나다라마바사아",
        "①②③④⑤⑥⑦⑧",
        "➀➁➂➃➄➅➆➇",
        "❶❷❸❹❺❻❼❽",
        "ａｂｃｄｅｆｇｈ",
        "¹²³⁴⁵⁶⁷⁸",
        "𝟏𝟐𝟑𝟒𝟓𝟔𝟕𝟖",
        "⑴⑵⑶⑷⑸⑹⑺⑻",
        "①2③4⑤6⑦8ａbｃdｅfｇh",
        "١٢٣٤٥٦٧٨٩٠",
    ]);
    for stem in ["pass", "horse", "Summer", "word"] {
        all.extend(["", " ", "-", "+", "/"].map(|by| series(20, by, &|i| format!("{stem}{i}"))));
        all.push(series(10, " ", &|i| format!("{i}{stem}")));
    }
    for p in &all {
        assert!(!hard(p), "{p} {:?}", strength(p));
    }
}

#[test]
fn good_passphrases_are_taken() {
    for p in ["龍一象山水火風雷木金土日月星雲花", "🇳🇱🇯🇵🇧🇷🇨🇦🇮🇹🇰🇪🇳🇴🇦🇺🇲🇽🇮🇳", "Xk9#mQ2$vL7@pR4!"]
    {
        assert!(hard(p), "{p} {:?}", strength(p));
    }
    // Equivalent spellings are judged alike, and a long repeat at the start doesn't hide what follows.
    assert_eq!(strength("caf\u{e9} cr\u{e8}me na\u{ef}ve"), strength("cafe\u{301} cre\u{300}me nai\u{308}ve"));
    assert!(hard(&("0".repeat(5000) + "Xk9#mQ2$vL7@pR4!")));
    // Diceware-style: five to seven words of a list, one of them twice.
    let mut g = StdRng::seed_from_u64(0x9A55);
    let part = [
        "ba", "ko", "ri", "tem", "lu", "mor", "vash", "pel", "dri", "qua", "zon", "fi", "gut", "hes", "jor", "nix",
        "sal", "wey",
    ];
    let mut list = std::collections::BTreeSet::new();
    while list.len() < 300 {
        let third = if g.random() { *part.choose(&mut g).unwrap() } else { "" };
        list.insert(format!("{}{}{third}", part.choose(&mut g).unwrap(), part.choose(&mut g).unwrap()));
    }
    let list: Vec<String> = list.into_iter().collect();
    for _ in 0..300 {
        let n = g.random_range(5..8);
        let mut words: Vec<&str> = list.choose_multiple(&mut g, n).map(String::as_str).collect();
        words.push(words[0]);
        words.shuffle(&mut g);
        let p = words.join(" ");
        assert!(hard(&p), "{p} {:?}", strength(&p));
    }
}

/// The meter runs as the user types, so its worst shapes are judged at once: repeats, two letters at random, any text.
#[test]
fn long_texts_are_judged_quickly() {
    let mut g = StdRng::seed_from_u64(7);
    let two: String = (0..5000).map(|_| if g.random() { 'a' } else { 'b' }).collect();
    let any: String = (0..5000).map(|_| char::from(g.random_range(33..127u8))).collect();
    for p in ["correct horse ".repeat(20_000), two, any] {
        let t = std::time::Instant::now();
        strength(&p);
        assert!(t.elapsed().as_secs() < 10, "{}: {:?}", &p[..20], t.elapsed());
    }
}
