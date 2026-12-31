//! Turns what [`crate::compiler`] writes into the config the Linux engine runs. Compiled with `lockdown`, the path where
//! the system leaves no app out of the VPN, as Linux can't: Direct apps and the LAN pass through the engine and leave
//! directly, so no lookup (not even one sent to the router) gets past it.
//!
//! - `package_name` becomes the process the app runs as ([`Matchers`]); an app no process is known for matches nothing.
//! - A connection without an app, which Android's compiler tells by `package_name_regex`, is one of this user's sockets
//!   whose program isn't known (it quit, or can't be read). Never one no socket here belongs to: a container's or a
//!   virtual machine's, which keep the default route. Its address wouldn't tell them apart, as Docker and libvirt give
//!   theirs the tunnel's own address. A program that sends one UDP packet and quits can leave no socket either, so that
//!   packet follows the default route as well.
//! - The TUN loses the package lists; the app's own process (`own`) goes out directly, as if left out of the VPN.
//! - The engine's cache file goes: it would keep every name looked up on disk, where only root could delete it. Each
//!   engine start is a new domain table ([`crate::compiler::next_block`]).
//! - Every connection is matched to its process, so statistics can name the app.
//! - A name under a domain one of the computer's networks gives (a work VPN's, through systemd-resolved or
//!   resolv.conf) gets its real address from that network, asked through it: the engine's `local` server knows them.
//!   A domain or website the user gave a VPN route, or blocked, keeps it, and so does a name of the user's own DNS rules;
//!   the tailnet's rules come after.

use crate::apps::Matchers;
use crate::compiler::network_names;
use indexmap::IndexSet;
use serde_json::{Map, Value, json};

/// Keys that say what a rule does rather than what it matches.
pub const ACTION: [&str; 16] = [
    "action",
    "outbound",
    "server",
    "no_drop",
    "rewrite_ttl",
    "method",
    "strategy",
    "disable_cache",
    "disable_optimistic_cache",
    "client_subnet",
    "timeout",
    "speculative",
    "rcode",
    "answer",
    "ns",
    "extra",
];

/// `json` for this computer: `apps` gives the processes of an app, `own` is this program, `user` the user it runs as.
pub fn config(json: &str, apps: impl Fn(&str) -> Matchers, own: Option<&str>, user: u32) -> String {
    let mut c: Map<String, Value> = serde_json::from_str(json).expect("the compiler's own config");
    let mut dns_rules = rules(&c["dns"]["rules"], &apps, user);
    // Ahead of the tailnet's DNS rules, whose place the compiler marks, and of the fake addresses for every name (the last
    // rule that gives some), which would send such a name to an exit that doesn't know it.
    let place = dns_rules.iter().position(|r| *r == network_names());
    if let Some(at) = place {
        dns_rules.remove(at);
    }
    let fake = dns_rules.iter().rposition(|r| r["server"] == "fake").unwrap_or(dns_rules.len());
    // Except the domains the user sends through a route (the rules after the fake addresses that name some): a real
    // address from the network would carry no name, so the connection would miss its route. Websites on Direct stay with
    // the network: the engine would dial them over the default connection, which doesn't reach a work VPN's networks.
    let connections = c["route"]["rules"].as_array().expect("a rule list");
    let is_direct = |d: &Value| connections.iter().any(|r| r["outbound"] == "direct" && r["domain_suffix"] == *d);
    // Those on a proxy are in a rule of rules, which leaves out the program that runs it.
    let suffixes = |r: &Value| {
        let inner = || r.get("rules")?.as_array()?.iter().find_map(|r| r.get("domain_suffix")).cloned();
        r.get("domain_suffix").cloned().or_else(inner)
    };
    let named: Vec<Value> =
        dns_rules[fake..].iter().filter(|r| r.get("query_type").is_none()).filter_map(suffixes).collect();
    let (direct, routed): (Vec<&Value>, Vec<&Value>) = named.iter().partition(|d| is_direct(d));
    let names = |d| Value::as_array(d).expect("a domain list").iter().filter_map(Value::as_str);
    let routed: IndexSet<&str> = routed.into_iter().flat_map(names).collect();
    let below = |d: &str, any: &IndexSet<&str>| d.match_indices('.').any(|(i, _)| any.contains(&d[i + 1..]));
    // The most specific names come first, as in the rules they are from: those on Direct below a routed one, without the
    // routed ones below them again. The last rule is for every other name.
    let direct = direct.into_iter().map(|d| names(d).filter(|d| below(d, &routed)).collect::<IndexSet<_>>());
    let mut network: Vec<Value> = direct
        .filter(|only| !only.is_empty())
        .map(|only| {
            let but: Vec<&&str> = routed.iter().filter(|d| below(d, &only)).collect();
            let mut rules = vec![json!({"preferred_by": ["local"]}), json!({"domain_suffix": only})];
            if !but.is_empty() {
                rules.push(json!({"domain_suffix": but, "invert": true}));
            }
            json!({"type": "logical", "mode": "and", "server": "local", "rules": rules})
        })
        .collect();
    network.push(if routed.is_empty() {
        network_names()
    } else {
        json!({"type": "logical", "mode": "and", "server": "local", "rules": [
            {"preferred_by": ["local"]},
            {"domain_suffix": routed, "invert": true},
        ]})
    });
    let at = place.unwrap_or(fake);
    dns_rules.splice(at..at, network);
    c["dns"]["rules"] = Value::Array(dns_rules);
    for i in c["inbounds"].as_array_mut().into_iter().flatten() {
        if let Some(i) = i.as_object_mut() {
            i.remove("exclude_package");
            i.remove("include_package");
        }
    }
    let mut route_rules = rules(&c["route"]["rules"], &apps, user);
    if let Some(own) = own {
        // After the DNS hijacks and the refusal of stale fake IPs, before any exit: as early as a left-out app.
        // Only from the TUN: the app's own tests come in on the probe inbound and must leave through the exit they test.
        let at = route_rules
            .iter()
            .position(|r| r["action"] == "reject" && r.get("ip_cidr").is_some() && r.get("inbound").is_none())
            .or_else(|| route_rules.iter().rposition(|r| r["action"] == "hijack-dns"))
            .map_or(0, |i| i + 1);
        route_rules
            .insert(at, json!({"inbound": ["tun"], "process_path": [own], "action": "resolve", "server": "local"}));
        route_rules.insert(at + 1, json!({"inbound": ["tun"], "process_path": [own], "outbound": "direct"}));
    }
    c["route"]["rules"] = Value::Array(route_rules);
    c["route"]["find_process"] = json!(true);
    if let Some(Value::Object(e)) = c.get_mut("experimental") {
        e.remove("cache_file");
        if e.is_empty() {
            c.remove("experimental");
        }
    }
    Value::Object(c).to_string()
}

fn rules(list: &Value, apps: &impl Fn(&str) -> Matchers, user: u32) -> Vec<Value> {
    let rule = |r: &Value| {
        let (mut out, matches): (Map<_, _>, Map<_, _>) =
            r.as_object().expect("a rule").clone().into_iter().partition(|(k, _)| ACTION.contains(&k.as_str()));
        out.extend(matcher(&matches, apps, user)?);
        Some(Value::Object(out))
    };
    list.as_array().into_iter().flatten().filter_map(rule).collect()
}

/// What `r` matches, by process instead of by package: none when that is nothing, as no process is known for its apps;
/// empty when it is everything.
fn matcher(r: &Map<String, Value>, apps: &impl Fn(&str) -> Matchers, user: u32) -> Option<Map<String, Value>> {
    let object = |v: Value| v.as_object().cloned().expect("a rule");
    let always = |matches: bool| (matches != (r.get("invert") == Some(&json!(true)))).then(Map::new);
    if let Some(parts) = r.get("rules") {
        let and = r["mode"] == "and";
        let mut kept = vec![];
        for part in parts.as_array().expect("a rule list") {
            match matcher(part.as_object().expect("a rule"), apps, user) {
                None if and => return always(false),
                Some(m) if m.is_empty() && !and => return always(true),
                Some(m) if !m.is_empty() => kept.push(Value::Object(m)),
                _ => {}
            }
        }
        if kept.is_empty() {
            return always(and);
        }
        let mut out = r.clone();
        out.insert("rules".into(), Value::Array(kept));
        return Some(out);
    }
    if r.contains_key("package_name_regex") {
        assert_eq!(&object(json!({"package_name_regex": ["."], "invert": true})), r, "only: no app is known");
        return Some(object(json!({"type": "logical", "mode": "and", "rules": [
            {"user_id": [user]},
            {"process_path_regex": ["."], "invert": true},
        ]})));
    }
    let Some(pkgs) = r.get("package_name") else { return Some(r.clone()) };
    let all: Vec<Matchers> =
        pkgs.as_array().expect("a package list").iter().map(|p| apps(p.as_str().expect("a package"))).collect();
    let distinct = |f: fn(&Matchers) -> &Vec<String>| {
        all.iter().flat_map(f).cloned().collect::<IndexSet<_>>().into_iter().collect::<Vec<_>>()
    };
    let m = Matchers { paths: distinct(|m| &m.paths), dirs: distinct(|m| &m.dirs), names: distinct(|m| &m.names) };
    let mut rest = r.clone();
    rest.remove("package_name");
    let invert = rest.remove("invert");
    let mut kinds: Vec<Map<String, Value>> = [
        ("process_path", m.paths),
        ("process_path_regex", m.dirs.iter().map(|d| format!("^{}", quote(d))).collect()),
        ("process_name", m.names),
    ]
    .into_iter()
    .filter(|(_, v)| !v.is_empty())
    .map(|(k, v)| rest.iter().map(|(k, v)| (k.clone(), v.clone())).chain([(k.to_string(), json!(v))]).collect())
    .collect();
    let mut out = match kinds.len() {
        0 => return always(false),
        1 => kinds.remove(0),
        // The engine ANDs different fields of one rule: either process kind matches, each with the rule's other conditions.
        _ => object(json!({"type": "logical", "mode": "or", "rules": kinds})),
    };
    out.extend(invert.map(|i| ("invert".to_string(), i)));
    Some(out)
}

/// `s` as a literal in the engine's (RE2) regular expressions.
pub fn quote(s: &str) -> String {
    let mut q = String::with_capacity(s.len());
    for c in s.chars() {
        if "\\.+*?()|[]{}^$".contains(c) {
            q.push('\\');
        }
        q.push(c);
    }
    q
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::compiler::tests::{KEY, PUB, has, keep, pairs, wg_link};
    use crate::compiler::{Input, compile};
    use crate::model::{DIRECT, Link, Location, Route, Server, Setup};
    use crate::providers::nord;
    use indexmap::IndexMap;

    const OWN: &str = "/usr/lib/unbraid/bin/unbraid";

    // Each route its own server: routes on one server with one key share a tunnel.
    fn sv(n: &str) -> Server {
        let c: Vec<u32> = n.chars().map(u32::from).collect();
        Server {
            name: format!("{n} #1"),
            host: format!("{n}.nordvpn.com"),
            ip: format!("10.9.{}.{}", c[0], c[1]),
            public_key: PUB.into(),
            load: 10,
            ..Server::default()
        }
    }

    fn setup() -> Setup {
        Setup {
            routes: vec![
                Route::new("nl", Location::country("nord", 153, "NL", "Netherlands")),
                Route { hue: 1, ..Route::new("us", Location::country("nord", 228, "US", "United States")) },
            ],
            default_route: "nl".into(),
            apps: pairs(&[("firefox", "us"), ("/usr/bin/curl", "us"), ("spotify", DIRECT), ("gone", "us")]),
            ..Setup::default()
        }
    }

    fn apps(k: &str) -> Matchers {
        let s = |v: &[&str]| v.iter().map(|x| x.to_string()).collect();
        match k {
            _ if k.starts_with('/') => Matchers { paths: vec![k.into()], ..Matchers::default() },
            "firefox" => Matchers {
                paths: s(&["/usr/lib/firefox/firefox"]),
                dirs: s(&["/usr/lib/firefox/"]),
                names: s(&["firefox"]),
            },
            "spotify" => Matchers { paths: s(&["/opt/spotify/spotify"]), ..Matchers::default() },
            _ => Matchers::default(),
        }
    }

    fn links(s: &Setup) -> IndexMap<String, Link> {
        s.active_routes().iter().map(|r| (r.id.clone(), wg_link(sv(&r.id), nord::peer(&sv(&r.id), KEY)))).collect()
    }

    fn linux(s: &Setup, own: Option<&str>) -> Value {
        let i = Input {
            probe: Some((40000, "pw".into())),
            ..Input::new(s.clone(), links(s), "app.unbraid", true, "tailscale", "cache.db")
        };
        let out = config(&compile(&i).unwrap(), apps, own, 1000);
        keep("compiled-linux", &out);
        serde_json::from_str(&out).unwrap()
    }

    fn rules(c: &Value) -> &Vec<Value> {
        c["route"]["rules"].as_array().unwrap()
    }

    /// No package rule is left; each app is known by its processes, all of its kinds in one OR rule.
    #[test]
    fn apps_are_matched_by_process() {
        let c = linux(&setup(), Some(OWN));
        assert!(!c.to_string().contains("package_name"));
        let us: Vec<&Value> =
            rules(&c).iter().filter(|r| r["outbound"] == "r-us" && r.get("inbound").is_none()).collect(); // the app's own probe has a rule of its own
        // firefox and curl share the route: one rule, with the paths of both, firefox's folder and its name.
        assert_eq!(1, us.len());
        let rule = us[0];
        assert_eq!("logical", rule["type"]);
        assert_eq!("or", rule["mode"]);
        let branch =
            |k: &str| rule["rules"].as_array().unwrap().iter().find(|b| b.get(k).is_some()).unwrap()[k].clone();
        assert_eq!(json!(["/usr/bin/curl", "/usr/lib/firefox/firefox"]), branch("process_path"));
        assert_eq!(json!(["^/usr/lib/firefox/"]), branch("process_path_regex"));
        assert_eq!(json!(["firefox"]), branch("process_name"));
        // The lookup at the app's exit comes first, for the same processes.
        let resolve = rules(&c)
            .iter()
            .find(|r| r["action"] == "resolve" && r["server"] == "dns-r-us" && r.get("inbound").is_none())
            .unwrap();
        assert_eq!("logical", resolve["type"]);
    }

    /// An app no process is known for (uninstalled) matches nothing: its traffic can't be told apart, so it follows the default.
    #[test]
    fn app_without_process_matches_nothing() {
        let c = linux(&Setup { apps: pairs(&[("gone", "us")]), ..setup() }, Some(OWN));
        assert!(rules(&c).iter().all(|r| !(r["outbound"] == "r-us" && r.get("inbound").is_none())));
        assert_eq!("r-nl", c["route"]["final"]);
    }

    /// Linux can't leave an app out of the VPN: Direct apps pass through the engine and go out directly, like the LAN.
    #[test]
    fn direct_apps_leave_through_the_engine() {
        let c = linux(&setup(), Some(OWN));
        let tun = &c["inbounds"][0];
        assert!(
            tun.get("exclude_package").is_none()
                && tun.get("route_exclude_address").is_none()
                && tun.get("route_address").is_none()
        );
        let direct: Vec<&Value> =
            rules(&c).iter().filter(|r| r["process_path"] == json!(["/opt/spotify/spotify"])).collect();
        assert_eq!(vec![Some("local"), None], direct.iter().map(|r| r["server"].as_str()).collect::<Vec<_>>());
        assert_eq!("direct", direct.last().unwrap()["outbound"]);
        assert!(rules(&c).iter().any(|r| has(&r["ip_cidr"], "192.168.0.0/16") && r["outbound"] == "direct"));
    }

    /// The app itself goes out directly, as if left out of the VPN, but only from the TUN: its tests must use the exit they test.
    #[test]
    fn own_traffic_goes_direct_only_from_the_tun() {
        let c = linux(&setup(), Some(OWN));
        let rs = rules(&c);
        let own: Vec<(usize, &Value)> =
            rs.iter().enumerate().filter(|(_, r)| r["process_path"] == json!([OWN])).collect();
        assert_eq!(2, own.len());
        own.iter().for_each(|(_, r)| assert_eq!(json!(["tun"]), r["inbound"]));
        assert_eq!("direct", own[1].1["outbound"]);
        // After stale fake IPs are refused, before any exit.
        let stale = rs.iter().position(|r| r["action"] == "reject" && r.get("ip_cidr").is_some()).unwrap();
        assert_eq!(stale + 1, own[0].0);
        assert!(
            rs.iter().position(|r| r["outbound"].as_str().is_some_and(|o| o.starts_with("r-"))).unwrap() > own[1].0
        );
        assert!(
            rules(&linux(&setup(), None))
                .iter()
                .all(|r| !(r.get("process_path").is_some() && r.get("inbound").is_some()))
        );
    }

    /// Nothing about lookups is kept on disk, and every connection is matched to its process (for statistics).
    #[test]
    fn no_cache_file_and_every_process_found() {
        let c = linux(&setup(), Some(OWN));
        assert!(c.get("experimental").is_none());
        assert_eq!(true, c["route"]["find_process"]);
    }

    /// A name under a domain one of the computer's networks gives, such as a work VPN's, is looked up on that network
    /// for its real address, ahead of the fake ones: no exit knows it.
    #[test]
    fn network_domains_are_looked_up_on_their_network() {
        let c = linux(&setup(), Some(OWN));
        let dns = c["dns"]["rules"].as_array().unwrap();
        let at = dns.iter().position(|r| r["preferred_by"] == json!(["local"])).unwrap();
        assert_eq!("local", dns[at]["server"]);
        assert_eq!(Some(at + 1), dns.iter().position(|r| r["server"] == "fake"));
    }

    /// A domain the user sends through a route stays on it when a network gives it too (a work FortiGate's domain,
    /// also the office network's search domain): looked up there, it would get its real address and no route.
    #[test]
    fn route_domains_stay_off_network_lookups() {
        let mut s = setup();
        s.routes[1].destinations = vec!["corp.example.com".into(), "10.20.0.0/16".into()];
        let c = linux(&s, Some(OWN));
        let dns = c["dns"]["rules"].as_array().unwrap();
        let fake = dns.iter().position(|r| r["server"] == "fake").unwrap();
        assert_eq!(
            json!({"type": "logical", "mode": "and", "server": "local", "rules": [
                {"preferred_by": ["local"]},
                {"domain_suffix": ["corp.example.com"], "invert": true},
            ]}),
            dns[fake - 1]
        );
    }

    /// So does a website on a proxy, whose rules leave out the program that runs it.
    #[test]
    fn a_proxys_websites_stay_off_network_lookups() {
        use crate::model::{OwnServer, Socks5Profile};
        let proxy = Socks5Profile {
            name: "Proxy".into(),
            port: 1080,
            program: Some("/usr/bin/gost".into()),
            ..Socks5Profile::default()
        };
        let v = OwnServer {
            id: "p".into(),
            wg: None,
            ovpn: None,
            ss: None,
            forti: None,
            socks5: Some(proxy.clone()),
            keyless: false,
        };
        let mut s = Setup { sites: pairs(&[("shop.example", "p1"), ("corp.example", DIRECT)]), ..setup() };
        s.routes.push(v.on(Route::new("p1", Location::default())));
        s.servers.push(v);
        let mut links = links(&s);
        links.insert("p1".into(), Link::Socks5 { server: sv("p1"), profile: proxy });
        let text = compile(&Input::new(s, links, "app.unbraid", false, "/x/ts", "/x/cache.db")).unwrap();
        let c: Value = serde_json::from_str(&config(&text, apps, Some(OWN), 1000)).unwrap();
        let dns = c["dns"]["rules"].as_array().unwrap();
        let fake = dns.iter().position(|r| r["server"] == "fake").unwrap();
        assert_eq!(json!({"domain_suffix": ["shop.example"], "invert": true}), dns[fake - 1]["rules"][1]);
    }

    /// A website on Direct stays with a network that gives its name (a work VPN's): dialed by the engine, it would leave
    /// over the default connection, which doesn't reach that network. One on a route, or blocked, still keeps its own.
    #[test]
    fn direct_websites_stay_with_their_network() {
        let local = |rules: Value| json!({"type": "logical", "mode": "and", "server": "local", "rules": rules});
        let lookups = |sites: &[(&str, &str)], filter: bool| {
            let mut s = Setup { sites: pairs(sites), ..setup() };
            if filter {
                s.default_route = DIRECT.into();
                s.prefs.filter.id = Some("quad9".into());
                s.prefs.filter.direct = true;
            }
            let c = linux(&s, Some(OWN));
            assert_eq!(filter, c["dns"]["rules"].to_string().contains("dns-filter"));
            let dns = c["dns"]["rules"].as_array().unwrap();
            let network: Vec<Value> = dns.iter().filter(|r| r.to_string().contains("preferred_by")).cloned().collect();
            let fake = dns.iter().position(|r| r["server"] == "fake").unwrap();
            assert_eq!(network, dns[fake - network.len()..fake], "right ahead of the fake addresses");
            network
        };
        let any = json!({"preferred_by": ["local"]});
        for filter in [false, true] {
            assert_eq!(
                vec![json!({"preferred_by": ["local"], "server": "local"})],
                lookups(&[("corp.example", DIRECT)], filter)
            );
            // A name on a route under it, or beside it, keeps its route.
            assert_eq!(
                vec![local(json!([any, {"domain_suffix": ["git.corp.example", "shop.example"], "invert": true}]))],
                lookups(&[("corp.example", DIRECT), ("git.corp.example", "us"), ("shop.example", "us")], filter)
            );
        }
        // Under one on a route it is Direct's again, and so on down.
        assert_eq!(
            vec![
                local(json!([any, {"domain_suffix": ["ci.git.corp.example"]}])),
                local(json!([
                    any,
                    {"domain_suffix": ["corp.example"]},
                    {"domain_suffix": ["git.corp.example"], "invert": true},
                ])),
                local(json!([any, {"domain_suffix": ["git.corp.example", "example"], "invert": true}])),
            ],
            lookups(
                &[
                    ("example", "us"),
                    ("corp.example", DIRECT),
                    ("git.corp.example", "us"),
                    ("ci.git.corp.example", DIRECT)
                ],
                false
            )
        );
    }

    /// `list` as DNS rules of an otherwise empty config, for the computer.
    fn passed(list: Value) -> Vec<Value> {
        let c = json!({"dns": {"rules": list}, "inbounds": [], "route": {"rules": []}}).to_string();
        let c: Value = serde_json::from_str(&config(&c, apps, None, 1000)).unwrap();
        c["dns"]["rules"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|r| !r.to_string().contains("preferred_by"))
            .cloned()
            .collect()
    }

    /// Rules inside rules are matched by process too, whatever the rule then does.
    #[test]
    fn nested_rules_are_matched_by_process() {
        let https = json!({"query_type": ["HTTPS", "SVCB"]});
        let spotify = json!({"process_path": ["/opt/spotify/spotify"]});
        assert_eq!(
            vec![
                json!({"type": "logical", "mode": "and", "rules": [spotify, https], "action": "predefined", "rcode": "NOERROR"})
            ],
            passed(json!([{"type": "logical", "mode": "and", "rules": [{"package_name": ["spotify"]}, https],
                "action": "predefined", "rcode": "NOERROR"}]))
        );
        // What a rule does stays outside the OR of the ways to know an app.
        let r = &passed(json!([{"package_name": ["firefox"], "query_type": ["A"], "action": "evaluate", "server": "x",
            "disable_optimistic_cache": true}]))[0];
        assert_eq!(
            (&json!("evaluate"), &json!("x"), &json!(true)),
            (&r["action"], &r["server"], &r["disable_optimistic_cache"])
        );
        let kinds = r["rules"].as_array().unwrap();
        assert_eq!(3, kinds.len());
        assert!(kinds.iter().all(|k| k.as_object().unwrap().len() == 2 && k["query_type"] == json!(["A"])));
        // `match_response` is a condition, so it goes in with the others.
        let r = &passed(json!([{"package_name": ["firefox"], "match_response": true, "action": "respond"}]))[0];
        assert!(
            r.get("match_response").is_none()
                && r["rules"].as_array().unwrap().iter().all(|k| k["match_response"] == true)
        );
        // "Any app but this one" stays one condition over all the ways to know it.
        let r = &passed(json!([{"package_name": ["firefox"], "invert": true, "action": "reject"}]))[0];
        assert_eq!((&json!("or"), &json!(true)), (&r["mode"], &r["invert"]));
        assert!(!r["rules"].to_string().contains("invert"));
    }

    /// An app without a process: a rule that needs it never applies, one that only lists it goes on without it, and one
    /// for every app but it applies to all.
    #[test]
    fn nested_rules_lose_apps_without_a_process() {
        let a = json!({"query_type": ["A"]});
        let gone = json!({"package_name": ["gone"]});
        let not_gone = json!({"package_name": ["gone"], "invert": true});
        let of = |mode: &str, rules: Value| {
            passed(json!([{"type": "logical", "mode": mode, "rules": rules, "action": "reject"}]))
        };
        let only_a = |mode: &str| vec![json!({"type": "logical", "mode": mode, "rules": [a], "action": "reject"})];
        let all = vec![json!({"action": "reject"})];
        assert!(of("and", json!([gone, a])).is_empty());
        assert_eq!(only_a("or"), of("or", json!([gone, a])));
        assert!(of("or", json!([gone])).is_empty());
        assert_eq!(only_a("and"), of("and", json!([not_gone, a])));
        assert_eq!(all, of("or", json!([not_gone, a])));
        assert_eq!(all, of("and", json!([not_gone])));
        assert_eq!(
            all,
            passed(json!([{"type": "logical", "mode": "and", "rules": [gone, a], "invert": true, "action": "reject"}]))
        );
    }

    /// Only this user's own sockets count as "no app known": a container's connection has none here.
    #[test]
    fn an_unknown_program_is_told_by_its_user() {
        assert_eq!(
            vec![json!({"type": "logical", "mode": "and", "action": "reject", "rules": [
                {"user_id": [1000]},
                {"process_path_regex": ["."], "invert": true},
            ]})],
            passed(json!([{"package_name_regex": ["."], "invert": true, "action": "reject"}]))
        );
    }

    /// The network's own names go ahead of the fake addresses for every name, not of a rule that gives some earlier.
    #[test]
    fn network_lookups_go_before_the_last_fake_rule() {
        let list = json!([
            {"domain_suffix": ["db.corp"], "server": "fake"},
            {"query_type": ["A", "AAAA"], "server": "fake"},
            {"domain_suffix": ["corp"], "server": "x"},
            {"domain_suffix": ["corp"], "server": "y"},
        ]);
        let c = json!({"dns": {"rules": list}, "inbounds": [], "route": {"rules": []}}).to_string();
        let c: Value = serde_json::from_str(&config(&c, apps, None, 1000)).unwrap();
        assert_eq!(json!({"preferred_by": ["local"]}), c["dns"]["rules"][1]["rules"][0]);
        assert_eq!(json!({"domain_suffix": ["corp"], "invert": true}), c["dns"]["rules"][1]["rules"][1]);
    }

    /// A network's own names go after the user's DNS rules and before the tailnet's, where the compiler marks it; the
    /// mark itself is gone.
    #[test]
    fn network_lookups_go_where_the_compiler_marks_them() {
        let list = json!([
            {"domain_suffix": ["mine"], "server": "fake"},
            {"preferred_by": ["local"], "server": "local"},
            {"domain_suffix": ["theirs"], "server": "fake"},
            {"query_type": ["A", "AAAA"], "server": "fake"},
            {"domain_suffix": ["corp"], "server": "x"},
        ]);
        let c = json!({"dns": {"rules": list}, "inbounds": [], "route": {"rules": []}}).to_string();
        let c: Value = serde_json::from_str(&config(&c, apps, None, 1000)).unwrap();
        let dns = c["dns"]["rules"].as_array().unwrap();
        assert_eq!(
            (5, json!(["mine"]), json!(["theirs"])),
            (dns.len(), dns[0]["domain_suffix"].clone(), dns[2]["domain_suffix"].clone())
        );
        assert_eq!(json!([{"preferred_by": ["local"]}, {"domain_suffix": ["corp"], "invert": true}]), dns[1]["rules"]);
    }

    #[test]
    fn folders_are_quoted_for_the_engine() {
        assert_eq!(r"/opt/My App \(2\)/v1\.0\+x/", quote("/opt/My App (2)/v1.0+x/"));
        assert_eq!(r"/a\[b\]\{c\}\^\$\|\*\?\\/", quote(r"/a[b]{c}^$|*?\/"));
    }
}
