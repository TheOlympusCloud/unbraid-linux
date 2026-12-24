//! The tailnet's split DNS settings as the engine reports them, and when the app's last known copy of them
//! ([`Home::ts_dns`]) changes.

use crate::compiler::ts_suffix;
use crate::dns_rules::{canonical, refusal, resolver};
use crate::model::{Home, TailnetDns, TsDnsRoute, TsDnsServer};
use crate::sites::under;
use crate::ts_login::same_server;
use serde::Deserialize;

/// Routes a copy keeps, and as many of an admin's reverse lookups apart from them; and resolvers of each.
const MAX_ROUTES: usize = 64;
const MAX_SERVERS: usize = 4;
const MAX_ADDR: usize = 255;

/// Whether `names` is a lookup of an address.
pub fn is_reverse(names: &str) -> bool {
    under(names, "in-addr.arpa") || under(names, "ip6.arpa")
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Report {
    available: bool,
    #[serde(default, rename = "controlURL")]
    control_url: String,
    #[serde(default)]
    tailnet: String,
    #[serde(default)]
    self_user: String,
    #[serde(default, rename = "magicDNSSuffix")]
    magic_dns_suffix: String,
    routes: Option<Vec<Route>>,
}

#[derive(Deserialize)]
struct Route {
    domain: String,
    #[serde(default)]
    resolvers: Vec<Resolver>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", default)]
#[derive(Default)]
struct Resolver {
    addr: String,
    tailnet: bool,
    use_with_exit_node: bool,
}

/// The copy the engine's report `text` gives; none when it is no answer (signed out, starting, damaged). A report without
/// routes is a tailnet without rules.
///
/// Names are kept as [`canonical`] writes them ("." for the root), sorted, each once. The root, and a route with
/// resolvers for a name no rule can have or for the MagicDNS domain, are kept to be listed only. Reverse lookups the
/// tailnet makes by itself (no resolvers) are dropped, so they keep their usual lookup; an admin's are kept, after the
/// others, to be refused. A damaged resolver stays as "", so that its route isn't left to the next one.
pub fn parse(text: &str) -> Option<TailnetDns> {
    let r: Report = serde_json::from_str(text).ok()?;
    let routes = r.routes.filter(|_| r.available && !r.control_url.trim().is_empty())?;
    let magic = ts_suffix(Some(&r.magic_dns_suffix));
    let mut kept: Vec<TsDnsRoute> = routes
        .into_iter()
        .filter_map(|route| {
            let root = route.domain.trim() == ".";
            let names = if root { ".".to_string() } else { canonical(&route.domain)? };
            if is_reverse(&names) && route.resolvers.is_empty() {
                return None;
            }
            let server = |r: Resolver| TsDnsServer {
                addr: Some(r.addr.trim().to_string()).filter(|a| a.len() <= MAX_ADDR).unwrap_or_default(),
                tailnet: r.tailnet,
                with_exit_node: r.use_with_exit_node,
            };
            let servers: Vec<_> = route.resolvers.into_iter().take(MAX_SERVERS).map(server).collect();
            let applies = !root && (servers.is_empty() || Some(&names) != magic.as_ref() && refusal(&names).is_none());
            Some(TsDnsRoute { names, servers, applies })
        })
        .collect();
    // Sorted in full before duplicates go, so the same rules in any order give the same copy.
    kept.sort_by_cached_key(|r| (r.names.clone(), r.servers.len(), format!("{:?}", r.servers)));
    kept.dedup_by(|b, a| a.names == b.names);
    let (reverse, ordinary): (Vec<_>, Vec<_>) = kept.into_iter().partition(|r| is_reverse(&r.names));
    Some(TailnetDns {
        control_url: r.control_url.trim().into(),
        tailnet: r.tailnet,
        user: r.self_user,
        routes: ordinary.into_iter().take(MAX_ROUTES).chain(reverse.into_iter().take(MAX_ROUTES)).collect(),
        confirmed: true,
    })
}

/// The copy a status of the running engine leaves in place of `h`'s; none when it stays as it is.
///
/// A sign-in or an admin's approval wanted (`lost`, or the status itself) leaves the copy unconfirmed, its names refused,
/// until a running Tailscale reports it again: the user may sign in on the same server as another account. `parsed`, of a
/// running Tailscale from the control server the app is set to, replaces it. An answer that can't tell never clears it;
/// signing out and changing the server do.
pub fn publish(h: &Home, parsed: Option<TailnetDns>, backend: &str, lost: bool) -> Option<TailnetDns> {
    let next = if lost || wants_sign_in(backend) {
        TailnetDns { confirmed: false, ..h.ts_dns.clone()? }
    } else {
        let new = parsed
            .filter(|p| backend == "Running" && same_server(h.ts_control_url.as_deref(), Some(&p.control_url)))?;
        sticky(h.ts_dns.as_ref(), new)
    };
    (h.ts_dns.as_ref() != Some(&next)).then_some(next)
}

fn wants_sign_in(backend: &str) -> bool {
    matches!(backend, "NeedsLogin" | "NeedsMachineAuth")
}

/// `new` with each server `old` had reached through the tailnet still so, for the same names and address: a subnet route
/// withdrawn makes the engine report its resolver as outside the tailnet, which must fail through Tailscale rather than be
/// asked through the default route. A copy whose sign-in was in doubt says so only for the same tailnet and user, both
/// named.
fn sticky(old: Option<&TailnetDns>, mut new: TailnetDns) -> TailnetDns {
    let same = |o: &TailnetDns| {
        !o.tailnet.trim().is_empty() && o.tailnet == new.tailnet && !o.user.trim().is_empty() && o.user == new.user
    };
    let Some(old) = old.filter(|o| o.confirmed || same(o)) else { return new };
    let id = |x: &TsDnsServer| resolver(&x.addr).unwrap_or_else(|| x.addr.clone());
    for r in &mut new.routes {
        let was = old.routes.iter().filter(|o| o.names == r.names).flat_map(|o| &o.servers);
        let was: Vec<String> = was.filter(|x| x.tailnet).map(id).collect();
        for x in &mut r.servers {
            x.tailnet |= was.contains(&id(x));
        }
    }
    new
}

/// Whether `backend` leaves the copy in doubt: Tailscale was running on this same engine start (`ran_on`; `starts` is the
/// current one) and now wants a sign-in or an admin's approval (the device was removed, its key expired).
pub fn lost(ran_on: Option<i32>, starts: i32, backend: &str) -> bool {
    ran_on == Some(starts) && wants_sign_in(backend)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{Value, json};

    const OFFICIAL: &str = "https://controlplane.tailscale.com";

    fn res(addr: &str, tailnet: bool) -> Value {
        json!({"addr": addr, "tailnet": tailnet, "bootstrap": [], "useWithExitNode": false})
    }

    fn route(domain: &str, resolvers: &[Value]) -> Value {
        json!({"domain": domain, "resolvers": resolvers})
    }

    fn report(routes: &[Value]) -> Value {
        json!({"available": true, "controlURL": OFFICIAL, "tailnet": "example.com", "selfUser": "userid:42", "magicDNS": true,
            "magicDNSSuffix": "tail1234.ts.net", "routes": routes, "searchDomains": ["corp.example"]})
    }

    fn read(routes: &[Value]) -> TailnetDns {
        parse(&report(routes).to_string()).unwrap()
    }

    fn with(routes: &[Value], key: &str, value: &str) -> TailnetDns {
        let mut r = report(routes);
        r[key] = json!(value);
        parse(&r.to_string()).unwrap()
    }

    fn at(addr: &str, tailnet: bool) -> TsDnsServer {
        TsDnsServer { addr: addr.into(), tailnet, with_exit_node: false }
    }

    fn kept(names: &str, servers: &[TsDnsServer], applies: bool) -> TsDnsRoute {
        TsDnsRoute { names: names.into(), servers: servers.to_vec(), applies }
    }

    fn corp() -> TailnetDns {
        read(&[route("corp.example", &[res("100.64.0.2:53", true), res("192.0.2.53", false)])])
    }

    fn home(control: Option<&str>, copy: Option<&TailnetDns>) -> Home {
        Home { tailscale: true, ts_control_url: control.map(Into::into), ts_dns: copy.cloned(), ..Home::default() }
    }

    /// The copy that replaces `stored` on Tailscale's own server; none when it stays.
    fn next(stored: Option<&TailnetDns>, parsed: Option<TailnetDns>, state: &str) -> Option<TailnetDns> {
        publish(&home(None, stored), parsed, state, false)
    }

    #[test]
    fn an_unavailable_or_damaged_report_is_no_answer() {
        for text in [
            "".to_string(),
            "{".into(),
            "[]".into(),
            json!({"available": false}).to_string(),
            // Without its routes or its server it is never read as "no rules".
            json!({"available": true, "controlURL": OFFICIAL, "tailnet": "t", "selfUser": "u"}).to_string(),
            json!({"available": true, "controlURL": "", "routes": []}).to_string(),
            json!({"available": true, "controlURL": OFFICIAL, "routes": [{"domain": "a.test", "resolvers": [{"addr": 5}]}]}).to_string(),
        ] {
            assert_eq!(None, parse(&text), "{text}");
        }
    }

    #[test]
    fn a_report_is_kept_with_its_identity_and_the_admins_order() {
        let mut exit = res("100.64.0.2:53", true);
        exit["useWithExitNode"] = json!(true);
        let t = read(&[
            route("Corp.Example.", &[exit, res("192.0.2.53", false)]),
            route("a.test", &[res("192.0.2.1", false)]),
        ]);
        assert_eq!([OFFICIAL, "example.com", "userid:42"], [&t.control_url, &t.tailnet, &t.user].map(String::as_str));
        let corp = [TsDnsServer { with_exit_node: true, ..at("100.64.0.2:53", true) }, at("192.0.2.53", false)];
        assert_eq!(vec![kept("a.test", &[at("192.0.2.1", false)], true), kept("corp.example", &corp, true)], t.routes);
        assert!(t.confirmed && read(&[]).routes.is_empty(), "an empty report is an answer too");
        // A damaged or endless resolver stays, unusable, so its route isn't left to the next one.
        let t = read(&[route("m.test", &[res("", false), res(&"1".repeat(300), false), res("100.64.0.3", true)])]);
        assert_eq!(vec![at("", false), at("", false), at("100.64.0.3", true)], t.routes[0].servers);
    }

    /// The root, a name no rule can have and the MagicDNS domain with resolvers are listed, never applied; what isn't a
    /// name is dropped.
    #[test]
    fn what_never_applies_is_listed_only() {
        let s = [res("192.0.2.1", false)];
        let t = read(&[
            route("localhost", &s),
            route("home.arpa", &s),
            route("bad_name", &s),
            route(".", &s),
            route("LAN", &s),
            route("lan.", &[res("192.0.2.9", false)]),
            route("other.ts.net", &s),
            route("tail1234.ts.net", &[]),
        ]);
        let s = [at("192.0.2.1", false)];
        let want = [
            kept(".", &s, false),
            kept("home.arpa", &s, true),
            kept("lan", &s, true),
            kept("localhost", &s, false),
            kept("other.ts.net", &s, false),
            kept("tail1234.ts.net", &[], true),
        ];
        assert_eq!(want.to_vec(), t.routes);
        assert_eq!(vec![kept(".", &[], false)], read(&[route(".", &[])]).routes);
        let own = with(&[route("net.example", &[res("192.0.2.1", false)])], "magicDNSSuffix", "net.example");
        assert_eq!(vec![kept("net.example", &s, false)], own.routes);
    }

    /// A Headscale's own reverse lookups never crowd out the admin's routes; an admin's reverse lookup is kept after them,
    /// under a limit of its own.
    #[test]
    fn reverse_lookups_never_take_a_routes_place() {
        let server = [res("192.0.2.53", false)];
        let auto = (64..128).map(|n| route(&format!("{n}.100.in-addr.arpa"), &[]));
        let ordinary = (0..MAX_ROUTES + 6).map(|n| route(&format!("n{n:03}.test"), &server));
        let reverse = (0..MAX_ROUTES + 2).map(|n| route(&format!("{n}.10.in-addr.arpa"), &server));
        let mut all: Vec<Value> = auto.chain(reverse).chain(ordinary).collect();
        let t = read(&all);
        let names: Vec<&str> = t.routes.iter().map(|r| r.names.as_str()).collect();
        assert_eq!(2 * MAX_ROUTES, names.len());
        assert!(names[..MAX_ROUTES].iter().enumerate().all(|(n, name)| *name == format!("n{n:03}.test")));
        assert!(names[MAX_ROUTES..].iter().all(|n| is_reverse(n) && n.ends_with(".10.in-addr.arpa")));
        assert!(t.routes[MAX_ROUTES..].iter().all(|r| !r.applies));
        all.reverse();
        assert_eq!(t, read(&all), "in any order");
        let six = route("w.test", &["1", "2", "3", "4", "5", "6"].map(|n| res(&format!("192.0.2.{n}"), false)));
        assert_eq!(MAX_SERVERS, read(&[six]).routes[0].servers.len());
    }

    #[test]
    fn a_reordered_report_is_no_change() {
        let mut routes = vec![
            route("b.test", &[res("192.0.2.1", false)]),
            route("a.test", &[]),
            route("A.test.", &[res("192.0.2.2", false)]),
            route("c.test", &[res("192.0.2.3", false), res("192.0.2.4", false)]),
        ];
        let stored = read(&routes);
        assert!(stored.routes[0].servers.is_empty() && stored.routes.len() == 3);
        for _ in 0..4 {
            routes.rotate_left(1);
            assert_eq!(None, next(Some(&stored), Some(read(&routes)), "Running"));
        }
    }

    /// Starting, a sign-in wanted, an engine that can't tell, then the same rules again: never once cleared, and in doubt
    /// only until a running Tailscale reports them.
    #[test]
    fn a_restart_keeps_the_copy() {
        let mut copy = corp();
        let statuses = [
            ("Starting", None),
            ("NeedsLogin", None),
            ("Running", None),
            ("Starting", Some(corp())),
            ("Running", Some(corp())),
        ];
        let confirmed = statuses.map(|(state, parsed)| {
            copy = next(Some(&copy), parsed, state).unwrap_or_else(|| copy.clone());
            assert_eq!(corp().routes, copy.routes, "{state}");
            copy.confirmed
        });
        assert_eq!([true, false, false, false, true], confirmed);
        // No copy, nothing to doubt; nor does anything but a running Tailscale bring one.
        for state in ["NeedsLogin", "NeedsMachineAuth", "Starting", "Stopped", "NoState", ""] {
            assert_eq!(None, next(None, Some(corp()), state), "{state}");
        }
    }

    #[test]
    fn a_changed_set_changes_once() {
        let other = read(&[route("corp.example", &[res("192.0.2.53", false), res("100.64.0.2:53", true)])]);
        assert_eq!(Some(other.clone()), next(Some(&corp()), Some(other.clone()), "Running"));
        assert_eq!(None, next(Some(&other), Some(other.clone()), "Running"));
        assert_eq!(Some(read(&[])), next(Some(&corp()), Some(read(&[])), "Running"), "no rules any more");
        assert_eq!(Some(corp()), next(None, Some(corp()), "Running"));
    }

    /// Only the rules of the control server the app is set to are kept, on its port and path too.
    #[test]
    fn only_the_configured_servers_rules_are_kept() {
        let of = |control: &str| with(&[route("corp.example", &[res("192.0.2.53", false)])], "controlURL", control);
        let own = "https://hs.example:8443/base";
        for (set, reported, takes) in [
            (None, OFFICIAL, true),
            (None, "https://login.tailscale.com/", true),
            (Some("https://login.tailscale.com"), OFFICIAL, true),
            (Some("https://HS.example:8443/base/"), own, true),
            (None, own, false),
            (Some(own), OFFICIAL, false),
            (Some("https://hs.example/base"), own, false),
            (Some("https://other.example:8443/base"), own, false),
            (None, "https://tailscale.com.evil.example", false),
            (None, "https://controlplane.tailscale.com:8443/other", false),
            (None, "https://controlplane.tailscale.com/other", false),
        ] {
            let new = publish(&home(set, None), Some(of(reported)), "Running", false);
            assert_eq!(takes, new.is_some(), "{set:?} {reported}");
        }
    }

    /// A resolver reached through the tailnet stays so when its subnet route is withdrawn. After a sign-in in doubt, only
    /// when the report names the same tailnet and user.
    #[test]
    fn a_withdrawn_route_keeps_its_resolver_on_the_tailnet() {
        let routes = |addr: &str, tailnet| [route("corp.example", &[res(addr, tailnet), res("192.0.2.53", false)])];
        let stored = read(&routes("10.1.0.53", true));
        let withdrawn = read(&routes("10.1.0.53", false));
        assert_eq!(None, next(Some(&stored), Some(withdrawn.clone()), "Running"));
        let port = next(Some(&stored), Some(read(&routes("10.1.0.53:53", false))), "Running").unwrap();
        assert_eq!(vec![at("10.1.0.53:53", true), at("192.0.2.53", false)], port.routes[0].servers);
        let moved = read(&[routes("10.1.0.54", false)[0].clone(), route("other.example", &[res("10.1.0.53", false)])]);
        assert_eq!(Some(moved.clone()), next(Some(&stored), Some(moved), "Running"));
        assert_eq!(Some(withdrawn.clone()), next(None, Some(withdrawn.clone()), "Running"));

        let doubt = next(Some(&stored), None, "NeedsLogin").unwrap();
        assert_eq!(Some(stored.clone()), next(Some(&doubt), Some(withdrawn.clone()), "Running"));
        for other in [("selfUser", "userid:7"), ("tailnet", "other.example"), ("selfUser", ""), ("tailnet", " ")] {
            let other = with(&routes("10.1.0.53", false), other.0, other.1);
            assert_eq!(Some(other.clone()), next(Some(&doubt), Some(other), "Running"));
        }
        let nameless = TailnetDns { tailnet: String::new(), user: String::new(), ..doubt };
        assert_eq!(Some(withdrawn.clone()), next(Some(&nameless), Some(withdrawn), "Running"));
    }

    /// In doubt only when Tailscale ran on the same engine start and then wants a sign-in, or while it wants one.
    #[test]
    fn a_sign_in_wanted_leaves_the_copy_in_doubt() {
        for state in ["NoState", "Starting", "NeedsLogin", "NeedsMachineAuth", "Running", "Stopped", ""] {
            assert!(!lost(None, 1, state) && !lost(Some(1), 2, state));
            assert_eq!(state.starts_with("Needs"), lost(Some(2), 2, state));
        }
        let doubt = publish(&home(None, Some(&corp())), None, "NeedsLogin", true).unwrap();
        assert_eq!(TailnetDns { confirmed: false, ..corp() }, doubt);
        assert_eq!(None, publish(&home(None, Some(&doubt)), None, "NeedsMachineAuth", true));
        // Read back as it is.
        assert_eq!(doubt, serde_json::from_str(&serde_json::to_string(&doubt).unwrap()).unwrap());
    }
}
