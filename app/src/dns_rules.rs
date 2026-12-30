//! *Local names*, the user's own DNS rules ("names ending in lan are answered by 192.168.1.1 through Tailscale"), and
//! those of the tailnet and of NetBird: how a rule's name and server are written, which can never have one, and which
//! rules a setup runs.

use crate::compiler::{
    LOCAL_NAMES, NbNames, TAILNET, canonical as network, home_cidrs, home_subnets, is_private, ts_domains, ts_suffix,
    within,
};
use crate::model::{BLOCK, DIRECT, DnsRule, Setup, TsDnsRoute, WgPeer, is_ipv4};
use crate::sites::{carried, shares, under};
use crate::ts_dns::is_reverse;
use crate::ts_login::same_server;
use indexmap::IndexSet;
use regex::Regex;
use std::sync::LazyLock;
use url::quirks::domain_to_ascii;

/// How many rules a setup holds.
pub const MAX: usize = 32;
/// The tunnels a rule of the user's goes through: Tailscale, NetBird, or the home WireGuard tunnel. NetBird's own rules go
/// through it too.
pub const VIA_TS: &str = "ts";
pub const VIA_NB: &str = "nb";
pub const VIA_WG: &str = "wg";
/// How a tailnet rule is asked: through Tailscale (its server there, or Tailscale itself), or the default route's tunnel.
pub const VIA_TAILNET: &str = "tailnet";
pub const VIA_EXIT: &str = "exit";
/// Tailscale's own resolver: the server of a tailnet rule Tailscale answers itself. A rule of the user's never names it.
pub const TAILNET_DNS: &str = "100.100.100.100";

static LABEL: LazyLock<Regex> = LazyLock::new(|| Regex::new("^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$").unwrap());

/// `name` as a rule keeps it: lower case, without a final dot, international names in their ASCII form ("bücher.lan" is
/// "xn--bcher-kva.lan"). One label is enough ("lan"). None when it is no name.
pub fn canonical(name: &str) -> Option<String> {
    let ascii = domain_to_ascii(name.trim());
    let name = ascii.strip_suffix('.').unwrap_or(&ascii);
    (name.len() <= 253 && name.split('.').all(|l| LABEL.is_match(l))).then(|| name.to_string())
}

/// One of NetBird's own records, which it answers itself: it covers the names it is written with ([`covers`]), none under
/// them.
pub fn record(r: &DnsRule) -> bool {
    r.via == VIA_NB && r.server.is_empty()
}

/// The ending `names` is about: a record may stand for the names under one ("*.dev.lan").
pub fn ending(names: &str) -> &str {
    names.strip_prefix("*.").unwrap_or(names)
}

/// Whether `r` answers `name`: its names and every name under them; a [`record`] only its own, and "*.dev.lan" the names
/// under dev.lan.
fn covers(r: &DnsRule, name: &str) -> bool {
    match r.names.strip_prefix('*') {
        Some(below) => name.ends_with(below),
        None if record(r) => name == r.names,
        None => under(name, &r.names),
    }
}

/// How specific `r` is, the highest answering a name: the longest ending, and a [`record`] before a rule for the same one.
fn rank(r: &DnsRule) -> usize {
    ending(&r.names).len() * 2 + usize::from(record(r))
}

/// Why `name` (as [`canonical`] writes it) can never have a rule; none when it can.
pub fn refusal(name: &str) -> Option<&'static str> {
    if name.is_empty() || name == "." {
        Some("A rule for every name there is can't be made. Add a name ending, such as lan")
    } else if under(name, "localhost") {
        Some("This computer's own names are never looked up, so no rule can answer them")
    } else if under(name, "ts.net") {
        Some("Your tailnet's names are answered through Tailscale already")
    } else if under(name, "arpa") && !under(name, "home.arpa") {
        Some("A name under arpa is a lookup of an address, not a name a rule answers")
    } else {
        None
    }
}

/// The warning for `name` (as [`canonical`] writes it) when it is an ending of public names, which a home network never
/// means; none otherwise. It can be saved all the same.
pub fn public_ending(name: &str) -> Option<String> {
    (!name.contains('.') && shares(name)).then(|| {
        format!(
            "Every name ending in .{name} would be answered by this server. Use a longer ending, such as \
             example.{name}, unless that is what you want."
        )
    })
}

/// Whether `rules` are as the app saves them: each name once, each server one a rule can have.
pub fn valid(rules: &[DnsRule]) -> bool {
    let names: IndexSet<&str> = rules.iter().map(|r| r.names.as_str()).collect();
    names.len() == rules.len()
        && rules.len() <= MAX
        && rules.iter().all(|r| {
            canonical(&r.names).as_deref() == Some(r.names.as_str())
                && refusal(&r.names).is_none()
                && server(&r.server).as_deref() == Some(r.server.as_str())
                && [VIA_TS, VIA_NB, VIA_WG].contains(&r.via.as_str())
        })
}

/// The IPv4 address in `raw` as a rule keeps it; none when no DNS server can have it (this computer, multicast,
/// broadcast), or when it is Tailscale's own resolver.
pub fn server(raw: &str) -> Option<String> {
    let t = raw.trim();
    let first: u8 = t.split('.').next()?.parse().ok()?;
    let never = matches!(first, 0 | 127 | 224..=239) || t == TAILNET_DNS || t == "255.255.255.255";
    (is_ipv4(t) && !never).then(|| t.to_string())
}

/// The default route a tailnet rule's public server is asked through; none when the default is Direct, blocked or has no
/// tunnel now (`unusable`).
fn exit<'a>(s: &'a Setup, unusable: &IndexSet<String>) -> Option<&'a str> {
    let id = s.default_route.as_str();
    (id != DIRECT && id != BLOCK && !unusable.contains(id) && s.route(Some(id)).is_some()).then_some(id)
}

/// Whether `p` sends every address through its peer ("0.0.0.0/0", or the two halves of it).
fn routes_all(p: &WgPeer) -> bool {
    let has = |net: &str| p.allowed_ips.iter().any(|c| network(c).as_deref() == Some(net));
    has("0.0.0.0/0") || has("0.0.0.0/1") && has("128.0.0.0/1")
}

/// Whether `rule` can run in `s`: its own tunnel is there and reaches its server. Another tunnel that happens to cover the
/// same address never counts. `unusable`: routes that have no tunnel now.
pub fn placeable(rule: &DnsRule, s: &Setup, unusable: &IndexSet<String>) -> bool {
    let reached = |nets: &[String]| nets.iter().any(|n| within(&rule.server, n));
    if rule.via == VIA_TAILNET {
        return s.home.tailscale;
    }
    let netbird = s.home.netbird && s.home.netbird_ready();
    if record(rule) {
        return netbird && !s.home.nb_refused;
    }
    server(&rule.server).as_deref() == Some(rule.server.as_str())
        && match rule.via.as_str() {
            VIA_TS => s.home.tailscale && (within(&rule.server, TAILNET) || reached(&home_subnets(s))),
            VIA_NB => netbird && is_private(&rule.server),
            VIA_WG => s.home.wg.as_ref().is_some_and(|w| routes_all(w) || reached(&home_cidrs(w))),
            VIA_EXIT => exit(s, unusable).is_some(),
            _ => false,
        }
}

/// Why the names of a tailnet rule, or of one of NetBird's, are refused.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Refused {
    /// Whose rules these are is in doubt until Tailscale is signed in ([`crate::model::TailnetDns::confirmed`]), or NetBird
    /// ([`crate::model::Home::nb_refused`]).
    SignIn,
    /// Its public server is asked through the default route, which has no tunnel.
    NoExit,
    /// Its server is a private address outside the tailnet.
    Outside(String),
    /// No server the app can use: damaged, IPv6, a name, another port.
    NoServer,
}

/// A tailnet resolver's address, "8.8.8.8" and "8.8.8.8:53" alike; none when no rule can use it.
pub fn resolver(addr: &str) -> Option<String> {
    let t = addr.trim();
    server(t.strip_suffix(":53").unwrap_or(t))
}

/// Tailnet route `r` as it runs: the first of its servers that can be used, in the admin's order. One in the tailnet is
/// asked through Tailscale, a public one through the default route's tunnel; an IPv6 or named one outside the tailnet is
/// passed over. A damaged one, or one in the tailnet the app can't use, refuses the names: never a later public server.
pub fn tailnet(r: &TsDnsRoute, s: &Setup, unusable: &IndexSet<String>, confirmed: bool) -> Result<DnsRule, Refused> {
    if !confirmed {
        return Err(Refused::SignIn);
    }
    if r.servers.is_empty() {
        return Ok(DnsRule { names: r.names.clone(), server: TAILNET_DNS.into(), via: VIA_TAILNET.into() });
    }
    first_server(r, s, unusable, VIA_TAILNET)
}

/// Route `r` of NetBird's own DNS as it runs, read as the tailnet's is with NetBird in Tailscale's place. Only the first
/// server decides for a private one NetBird doesn't reach (now): its names are private too, so no later public one is
/// asked them.
pub fn netbird(r: &TsDnsRoute, s: &Setup, unusable: &IndexSet<String>) -> Result<DnsRule, Refused> {
    if s.home.nb_refused {
        return Err(Refused::SignIn);
    }
    if r.servers.is_empty() {
        return Ok(DnsRule { names: r.names.clone(), server: String::new(), via: VIA_NB.into() });
    }
    first_server(r, s, unusable, VIA_NB)
}

/// The first server of `r` that can be used: one inside the network that gave the rule is asked through `via`.
fn first_server(r: &TsDnsRoute, s: &Setup, unusable: &IndexSet<String>, via: &str) -> Result<DnsRule, Refused> {
    let rule = |server: &str, via: &str| DnsRule { names: r.names.clone(), server: server.into(), via: via.into() };
    let (mut no_exit, mut outside) = (false, None);
    for x in &r.servers {
        match resolver(&x.addr) {
            Some(ip) if x.tailnet => return Ok(rule(&ip, via)),
            Some(ip) if is_private(&ip) => {
                outside = outside.or(Some(ip));
                if via == VIA_NB {
                    break;
                }
            }
            Some(ip) if exit(s, unusable).is_some() => return Ok(rule(&ip, VIA_EXIT)),
            Some(_) => no_exit = true,
            None if x.addr.is_empty() || x.tailnet || via == VIA_NB => break,
            None => {}
        }
    }
    Err(if no_exit { Refused::NoExit } else { outside.map_or(Refused::NoServer, Refused::Outside) })
}

/// A rule as it runs in one setup.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Running {
    pub rule: DnsRule,
    /// The tailnet's or NetBird's, not the user's: the local network and the networks this computer is on answer their
    /// names first.
    pub tailnets: bool,
    /// NetBird's, of those.
    pub netbird: bool,
    /// Its tunnel is there and reaches its server; else its names are refused, never asked elsewhere.
    pub placed: bool,
    /// Endings under its own that it leaves alone: what the user sends through a route or Tailscale by name, and for a
    /// tailnet rule the local network's names and a tailnet domain the user hasn't let the tailnet answer.
    pub except: Vec<String>,
}

/// The rules one setup runs.
#[derive(Clone, Debug, Default)]
pub struct Rules {
    /// The user's, then the tailnet's, then NetBird's; in each the longest ending first, so the most specific rule
    /// answers a name.
    pub list: Vec<Running>,
    /// The domains the tailnet's DNS answers before any rule, and those NetBird's does.
    tailnet: Vec<String>,
    netbird: NbNames,
}

impl Rules {
    /// `reported`: the tailnet's domain as Tailscale gave it. `unusable`: routes that have no tunnel now.
    ///
    /// A rule for a name the user already sends through a route, or Tailscale, is left out: that choice stands. So is a
    /// tailnet rule for a name under one, under a rule of the user's, under the local network's names, or one the tailnet
    /// answers anyway, and one never applied. An admin's reverse lookup is refused, so it isn't asked elsewhere. NetBird's
    /// are held to the same, and to the tailnet's before them.
    pub fn new(s: &Setup, reported: Option<&str>, unusable: &IndexSet<String>) -> Rules {
        let h = &s.home;
        let tailnet_names = if h.tailscale { ts_domains(h, reported) } else { vec![] };
        let copy = h.ts_dns.as_ref().filter(|c| {
            s.prefs.tailnet_dns && h.tailscale && same_server(h.ts_control_url.as_deref(), Some(&c.control_url))
        });
        let theirs = s.prefs.netbird_dns && h.netbird && h.netbird_ready() && !h.nb_dns.is_empty();
        if s.prefs.dns_rules.is_empty() && copy.is_none() && !theirs {
            return Rules { list: vec![], tailnet: tailnet_names, netbird: NbNames::new(s) };
        }
        let carried: Vec<&str> = carried(s).into_keys().collect();
        let run = |rule: DnsRule, tailnets: bool, taken: &[&str]| Running {
            placed: placeable(&rule, s, unusable),
            except: taken
                .iter()
                .filter(|n| under(n, ending(&rule.names)))
                .map(|n| n.to_string())
                .collect::<IndexSet<_>>()
                .into_iter()
                .collect(),
            netbird: false,
            rule,
            tailnets,
        };
        let own = s.prefs.dns_rules.iter().filter(|r| !carried.contains(&r.names.as_str()));
        let mut list: Vec<Running> = own.map(|r| run(r.clone(), false, &carried)).collect();
        list.sort_by_key(|r| std::cmp::Reverse(r.rule.names.len()));
        let magic = ts_suffix(reported);
        let kept = [carried.as_slice(), if s.prefs.lan { &LOCAL_NAMES } else { &[] }].concat();
        let own = s.prefs.dns_rules.iter().map(|r| r.names.as_str());
        let first: Vec<&str> = kept.iter().copied().chain(own).chain(["ts.net"]).chain(magic.as_deref()).collect();
        let refused = |names: &str| DnsRule { names: names.into(), server: String::new(), via: String::new() };
        let asked = |r: &&TsDnsRoute| {
            if is_reverse(&r.names) { !r.servers.is_empty() } else { r.applies && r.names != "." }
        };
        if let Some(copy) = copy {
            let carved = magic.as_deref().filter(|m| !tailnet_names.iter().any(|d| d == m));
            let taken: Vec<&str> = kept.iter().copied().chain(carved).collect();
            let mut theirs: Vec<Running> = copy
                .routes
                .iter()
                .filter(asked)
                .filter(|r| !first.iter().any(|n| under(&r.names, n)))
                .map(|r| match tailnet(r, s, unusable, copy.confirmed) {
                    Ok(rule) if !is_reverse(&r.names) => run(rule, true, &taken),
                    _ => run(refused(&r.names), true, &taken),
                })
                .collect();
            theirs.sort_by_key(|r| std::cmp::Reverse(r.rule.names.len()));
            list.extend(theirs);
        }
        if theirs {
            // One under a rule of the tailnet's never answers, but for the names that rule leaves alone.
            let shadowed = |names: &str| {
                let cut = |r: &Running| r.except.iter().any(|n| under(names, n) || under(n, ending(names)));
                list.iter().any(|r| r.tailnets && under(names, &r.rule.names) && !cut(r))
            };
            let mut netbirds: Vec<Running> = h
                .nb_dns
                .iter()
                .filter(asked)
                .filter(|r| !first.iter().any(|n| under(&r.names, n)) && !shadowed(&r.names))
                .map(|r| {
                    let rule = match netbird(r, s, unusable) {
                        Ok(rule) if !is_reverse(&r.names) => rule,
                        // A record in doubt is refused as one: the names under it are not its own.
                        _ if r.servers.is_empty() => DnsRule { via: VIA_NB.into(), ..refused(&r.names) },
                        _ => refused(&r.names),
                    };
                    Running { netbird: true, ..run(rule, true, &kept) }
                })
                .collect();
            netbirds.sort_by_key(|r| std::cmp::Reverse(rank(&r.rule)));
            list.extend(netbirds);
        }
        Rules { list, tailnet: tailnet_names, netbird: NbNames::new(s) }
    }

    /// The rule that answers `name` (any case, a final dot or not); none when no rule does, or the own lookup of the
    /// tailnet or NetBird does first.
    pub fn answer(&self, name: &str) -> Option<&Running> {
        self.which(name).map(|n| &self.list[n])
    }

    /// Where in [`Rules::list`] the rule is that [`Rules::answer`] gives.
    pub fn which(&self, name: &str) -> Option<usize> {
        let name = name.to_lowercase();
        let name = name.trim_end_matches('.');
        let any = |l: &[String]| l.iter().any(|n| under(name, n));
        let first = any(&self.tailnet) || self.netbird.answers(name);
        self.list.iter().position(|r| covers(&r.rule, name) && !any(&r.except)).filter(|_| !first)
    }
}

/// `ran` (what the engine ran) with the rules `saved` has now, for when the engine goes back to it: a rule that ran
/// exactly so, through the same tunnel, keeps running; a removed one is gone; any other has its names refused.
pub fn held(ran: Setup, saved: &Setup) -> Setup {
    let none = IndexSet::new();
    let same_ts = ran.home.tailscale == saved.home.tailscale && ran.home.ts_control_url == saved.home.ts_control_url;
    let same_nb = ran.home.netbird == saved.home.netbird && ran.home.nb_account() == saved.home.nb_account();
    let keeps = |r: &DnsRule| {
        ran.prefs.dns_rules.contains(r)
            && match r.via.as_str() {
                VIA_WG => ran.home.wg == saved.home.wg,
                VIA_NB => same_nb,
                _ => same_ts,
            }
            && placeable(r, saved, &none)
    };
    let own = saved
        .prefs
        .dns_rules
        .iter()
        .map(|r| if keeps(r) { r.clone() } else { DnsRule { via: String::new(), ..r.clone() } });
    let dns_rules = own.collect();
    let exit = |s: &Setup| s.route(Some(&s.default_route)).cloned();
    let same_exit = exit(&ran) == exit(saved);
    let as_ran = same_ts && ran.home.ts_dns == saved.home.ts_dns && same_exit;
    let nb_as_ran = same_nb && ran.home.nb_dns == saved.home.nb_dns && same_exit && ran.prefs.netbird_dns;
    let mut s = ran;
    s.home.nb_dns = saved.home.nb_dns.clone();
    s.home.nb_refused = saved.home.nb_refused || !nb_as_ran && !s.home.nb_dns.is_empty();
    s.prefs.netbird_dns = saved.prefs.netbird_dns;
    s.home.ts_dns = saved.home.ts_dns.clone();
    if let Some(copy) = s.home.ts_dns.as_mut().filter(|_| !(as_ran && s.prefs.tailnet_dns)) {
        copy.confirmed = false;
    }
    s.prefs.dns_rules = dns_rules;
    s.prefs.tailnet_dns = saved.prefs.tailnet_dns;
    s
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::compiler::tests::{home_peer, strs};
    use crate::model::{Home, Location, Prefs, Route, TailnetDns, TsDnsServer};
    use crate::sites::tests::{Asked, Compiled, Says};

    fn rule(names: &str, server: &str, via: &str) -> DnsRule {
        DnsRule { names: names.into(), server: server.into(), via: via.into() }
    }

    fn at(addr: &str, tailnet: bool) -> TsDnsServer {
        TsDnsServer { addr: addr.into(), tailnet }
    }

    fn route(names: &str, servers: &[TsDnsServer]) -> TsDnsRoute {
        TsDnsRoute { names: names.into(), servers: servers.to_vec(), applies: true }
    }

    fn copy(routes: &[TsDnsRoute]) -> TailnetDns {
        TailnetDns {
            control_url: "https://controlplane.tailscale.com".into(),
            tailnet: String::new(),
            user: String::new(),
            routes: routes.to_vec(),
            confirmed: true,
        }
    }

    /// The Netherlands by default, Tailscale with a home subnet, the rules `own` and the tailnet's `routes`.
    fn setup(own: &[DnsRule], routes: &[TsDnsRoute]) -> Setup {
        Setup {
            routes: vec![Route::new("nl", Location::country("nord", 153, "NL", "Netherlands"))],
            default_route: "nl".into(),
            home: Home {
                tailscale: true,
                subnets: strs(&["192.168.1.0/24"]),
                ts_dns: Some(copy(routes)),
                ..Home::default()
            },
            prefs: Prefs { dns_rules: own.to_vec(), ..Prefs::default() },
            ..Setup::default()
        }
    }

    fn none() -> IndexSet<String> {
        IndexSet::new()
    }

    /// The rules `s` runs, the user's first.
    fn all(s: &Setup) -> Vec<DnsRule> {
        Rules::new(s, None, &none()).list.into_iter().map(|r| r.rule).collect()
    }

    fn placed(s: &Setup, name: &str) -> Option<bool> {
        Rules::new(s, None, &none()).answer(name).map(|r| r.placed)
    }

    #[test]
    fn a_name_is_kept_as_its_ending() {
        for (raw, want) in [
            ("lan", "lan"),
            ("LAN", "lan"),
            ("home.arpa.", "home.arpa"),
            ("  Fritz.Box  ", "fritz.box"),
            ("bücher.lan", "xn--bcher-kva.lan"),
            ("corp.example.net", "corp.example.net"),
            // The full stops written beside Chinese, Japanese and Korean text end a name too.
            ("home.arpa\u{3002}", "home.arpa"),
            ("home.arpa\u{ff0e}", "home.arpa"),
            ("bücher.lan\u{ff61}", "xn--bcher-kva.lan"),
        ] {
            assert_eq!(Some(want), canonical(raw).as_deref(), "{raw}");
            assert_eq!(Some(want), canonical(want).as_deref(), "what is kept reads back as itself");
        }
        let long = format!("{}.lan", "a".repeat(64));
        let deep = format!("{}lan", format!("{}.", "a".repeat(60)).repeat(5));
        for bad in [
            "",
            "   ",
            ".",
            "-x.lan",
            "x-.lan",
            "a..lan",
            "lan..",
            "lan/24",
            "la n",
            "a_b.lan",
            "*.lan",
            "192.168.1.1",
            "xn--",
            "xn--.lan",
            "xn--bcher-kva-.lan",
            &long,
            &deep,
        ] {
            assert_eq!(None, canonical(bad), "{bad}");
        }
    }

    #[test]
    fn some_endings_can_never_have_a_rule() {
        for bad in
            ["", ".", "localhost", "x.localhost", "ts.net", "x.ts.net", "arpa", "1.0.192.in-addr.arpa", "x.ip6.arpa"]
        {
            assert!(refusal(bad).is_some(), "{bad}");
        }
        for good in
            ["lan", "home.arpa", "nas.home.arpa", "fritz.box", "corp.example.net", "notts.net", "x.arpa.example"]
        {
            assert_eq!(None, refusal(good), "{good}");
        }
        // Allowed, with a warning: they answer names all over the internet.
        for public in ["com", "de", "ai", "cloud"] {
            assert!(public_ending(public).unwrap().contains(&format!("example.{public}")));
        }
        assert_eq!([None, None, None], ["lan", "example.com", "home"].map(public_ending));
    }

    #[test]
    fn only_an_ipv4_address_that_can_answer() {
        for ok in ["192.168.1.1", "10.0.0.53", "1.1.1.1", "100.100.100.101"] {
            assert_eq!(Some(ok), server(&format!(" {ok} ")).as_deref());
        }
        for bad in [
            TAILNET_DNS,
            "0.0.0.0",
            "0.1.2.3",
            "127.0.0.1",
            "127.1.2.3",
            "255.255.255.255",
            "224.0.0.1",
            "239.1.1.1",
            "999.1.1.1",
            "192.168.1",
            "192.168.1.1/24",
            "fd00::1",
            "dns.example",
            "",
            "192.168.001.1",
        ] {
            assert_eq!(None, server(bad), "{bad}");
        }
    }

    /// Whether a rule can run follows the tunnel it names, never another one that happens to cover the same address.
    #[test]
    fn placeable_follows_the_chosen_tunnel() {
        let peer = |nets: &[&str]| Some(WgPeer { allowed_ips: strs(nets), ..home_peer() });
        let with = |tailscale: bool, subnets: &[&str], wg: Option<WgPeer>| Setup {
            home: Home { tailscale, subnets: strs(subnets), wg, ..Home::default() },
            ..setup(&[], &[])
        };
        let ts = with(true, &["192.168.1.0/24", "8.8.8.0/24"], None);
        let exit_only = Setup {
            routes: vec![Route { ts_exit: Some("nas".into()), ..Route::new("ts", Location::default()) }],
            default_route: "ts".into(),
            ..with(false, &["192.168.1.0/24"], None)
        };
        let wg = with(false, &[], peer(&["192.168.1.0/24"]));
        let every = with(false, &[], peer(&["0.0.0.0/0"]));
        let halves = with(false, &[], peer(&["0.0.0.0/1", "128.0.0.0/1"]));
        let apart = with(true, &["192.168.1.0/24"], peer(&["10.20.0.0/16"]));
        for (s, server, via, runs) in [
            (&ts, "100.64.0.5", VIA_TS, true),
            (&ts, "192.168.1.1", VIA_TS, true),
            (&ts, TAILNET_DNS, VIA_TS, false),
            (&ts, "192.168.50.1", VIA_TS, false),
            (&ts, "8.8.8.8", VIA_TS, false), // a home subnet is private
            (&ts, "192.168.1.1", VIA_WG, false),
            (&ts, "192.168.1.1", "", false),
            (&exit_only, "100.64.0.5", VIA_TS, false),
            (&exit_only, "192.168.1.1", VIA_TS, false),
            (&wg, "192.168.1.1", VIA_WG, true),
            (&wg, "10.0.0.53", VIA_WG, false),
            (&wg, "192.168.1.1", VIA_TS, false),
            (&every, "10.0.0.53", VIA_WG, true),
            (&every, "1.1.1.1", VIA_WG, true),
            (&every, TAILNET_DNS, VIA_WG, false),
            (&halves, "1.1.1.1", VIA_WG, true),
            (&apart, "192.168.1.1", VIA_TS, true),
            (&apart, "192.168.1.1", VIA_WG, false),
            (&apart, "10.20.0.53", VIA_WG, true),
            (&apart, "10.20.0.53", VIA_TS, false),
        ] {
            assert_eq!(runs, placeable(&rule("lan", server, via), s, &none()), "{server} {via}");
        }
    }

    /// The longest ending answers, and a rule whose server its tunnel can't reach refuses its names. The tailnet's own
    /// names stay with it.
    #[test]
    fn answer_names_the_longest_rule_and_whether_it_runs() {
        let own = [
            rule("lan", "192.168.1.1", "ts"),
            rule("media.lan", "192.168.50.1", "ts"),
            rule("corp.example", "100.64.0.5", "ts"),
        ];
        let s = setup(&own, &[]);
        let by = |s: &Setup, name: &str, reported| {
            Rules::new(s, reported, &none()).answer(name).map(|r| r.rule.names.clone())
        };
        for (name, want) in [
            ("tv.media.lan", Some("media.lan")),
            ("TV.Media.LAN.", Some("media.lan")),
            ("printer.lan", Some("lan")),
            ("lan", Some("lan")),
            ("nas.corp.example", Some("corp.example")),
            ("example.com", None),
            ("nolan", None),
        ] {
            assert_eq!(want, by(&s, name, None).as_deref(), "{name}");
        }
        assert_eq!([Some(true), Some(false)], ["printer.lan", "tv.media.lan"].map(|n| placed(&s, n)));
        let mut hs = s.clone();
        hs.home.ts_control_url = Some("https://hs.example.org".into());
        hs.home.ts_suffix_allowed = Some("corp.example".into());
        assert_eq!(None, by(&hs, "wiki.corp.example", Some("corp.example")));
        assert_eq!(Some("corp.example"), by(&hs, "nas.corp.example", None).as_deref());
        assert_eq!(None, by(&setup(&[], &[]), "printer.lan", None));
    }

    /// The user's rules, then the tailnet's as each runs: through Tailscale, Tailscale's own, the default route's, or refused.
    #[test]
    fn the_tailnets_rules_come_after_the_users() {
        let own = [rule("home.test", "192.168.1.1", "ts")];
        let s = setup(
            &own,
            &[
                route("printer.home.test", &[at("100.64.0.9", true)]), // under the user's: that one answers
                route("a.example", &[at("100.64.0.53:53", true)]),
                route("b.example", &[]),
                route("c.example", &[at("2001:4860:4860::8888", false), at("9.9.9.9", false)]),
                route("d.example", &[at("", false), at("100.64.0.53", true)]),
                route("e.example", &[at("10.0.0.53", false)]),
                TsDnsRoute { applies: false, ..route(".", &[]) },
                TsDnsRoute { applies: false, ..route("f.example", &[]) },
                route("x.ts.net", &[]),
            ],
        );
        let refused = |n: &str| rule(n, "", "");
        let want = [
            own[0].clone(),
            rule("a.example", "100.64.0.53", "tailnet"),
            rule("b.example", TAILNET_DNS, "tailnet"),
            rule("c.example", "9.9.9.9", "exit"),
            refused("d.example"),
            refused("e.example"),
        ];
        assert_eq!(want.to_vec(), all(&s));
        assert_eq!([Some(true), Some(false)], ["x.c.example", "x.d.example"].map(|n| placed(&s, n)));
        // No tunnel for the public server: refused, never asked on the normal connection.
        let no_exit = Rules::new(&s, None, &IndexSet::from(["nl".to_string()]));
        assert_eq!(refused("c.example"), no_exit.list[3].rule);
        for default in [DIRECT, BLOCK] {
            assert_eq!(refused("c.example"), all(&Setup { default_route: default.into(), ..s.clone() })[3]);
        }
        // Off, for another control server, or without Reach your tailnet, none of it runs.
        let mut others = [s.clone(), s.clone(), s.clone()];
        others[0].prefs.tailnet_dns = false;
        others[1].home.ts_control_url = Some("https://hs.example.org".into());
        others[2].home.tailscale = false;
        others.iter().for_each(|s| assert_eq!(own.to_vec(), all(s)));
        // Why each is refused, for its row.
        let why =
            |r: &TsDnsRoute, unusable: &IndexSet<String>, confirmed| tailnet(r, &s, unusable, confirmed).unwrap_err();
        let routes = &s.home.ts_dns.as_ref().unwrap().routes;
        assert_eq!(Refused::NoExit, why(&routes[3], &IndexSet::from(["nl".to_string()]), true));
        assert_eq!(Refused::NoServer, why(&routes[4], &none(), true));
        assert_eq!(Refused::Outside("10.0.0.53".into()), why(&routes[5], &none(), true));
        assert_eq!(Refused::SignIn, why(&routes[1], &none(), false));
        // One in the tailnet the app can't use is never passed over for a public one.
        assert_eq!(
            Refused::NoServer,
            why(&route("g.example", &[at("fd7a::1", true), at("9.9.9.9", false)]), &none(), true)
        );
    }

    /// While the sign-in is in doubt the copy refuses every name it would answer and asks no server; the user's rules run.
    #[test]
    fn an_unconfirmed_copy_refuses_its_names() {
        let own = [rule("home.test", "192.168.1.1", "ts")];
        let routes = [
            route("a.example", &[at("100.64.0.53", true)]),
            route("b.example", &[]),
            route("c.example", &[at("9.9.9.9", false)]),
            route("home.test", &[at("100.64.0.54", true)]),
        ];
        let mut s = setup(&own, &routes);
        s.home.ts_dns.as_mut().unwrap().confirmed = false;
        let refused = ["a.example", "b.example", "c.example"].map(|n| rule(n, "", ""));
        assert_eq!([own.to_vec(), refused.to_vec()].concat(), all(&s));
        s.prefs.tailnet_dns = false;
        assert_eq!(own.to_vec(), all(&s));
    }

    /// An admin's reverse lookup is refused, so it is never asked elsewhere; one the tailnet makes by itself is left alone.
    #[test]
    fn an_admins_reverse_lookup_is_refused() {
        let listed = |names, servers: &[TsDnsServer]| TsDnsRoute { applies: false, ..route(names, servers) };
        let s = setup(
            &[],
            &[
                route("corp.example", &[at("100.64.0.53", true)]),
                listed("10.in-addr.arpa", &[at("100.64.0.53", true)]),
                listed("8.b.d.0.1.0.0.2.ip6.arpa", &[at("8.8.8.8", false)]),
                route("64.100.in-addr.arpa", &[]),
            ],
        );
        for (name, want) in [
            ("1.0.0.10.in-addr.arpa", Some(false)),
            ("1.8.b.d.0.1.0.0.2.ip6.arpa", Some(false)),
            ("1.0.64.100.in-addr.arpa", None),
            ("x.corp.example", Some(true)),
        ] {
            assert_eq!(want, placed(&s, name), "{name}");
        }
    }

    /// What the user already sends through a route or Tailscale by name stays there: a tailnet rule at or under such a name
    /// is left out, and a rule above it leaves the name alone. So do the local network's names, but not for the user's own
    /// rule.
    #[test]
    fn names_already_sent_somewhere_stay_there() {
        let server = [at("100.64.0.53", true)];
        let admin = ["work.example", "example", "corp.example", "wiki.corp.example", "box", "lan", "nas.lan"];
        let mut s = setup(&[rule("home.test", "192.168.1.1", "ts")], &admin.map(|n| route(n, &server)));
        s.routes[0].destinations = strs(&["corp.example", "10.9.0.0/16", "cam.home.test"]);
        s.home.domains = strs(&["work.example"]);
        let by = |s: &Setup, name: &str| Rules::new(s, None, &none()).answer(name).map(|r| r.rule.names.clone());
        for (name, want) in [
            ("a.corp.example", None),
            ("wiki.corp.example", None),
            ("x.work.example", None),
            ("other.example", Some("example")),
            ("x.fritz.box", None),
            ("x.box", Some("box")),
            ("nas.lan", None),
            ("tv.home.test", Some("home.test")),
            ("cam.home.test", None),
            ("x.cam.home.test", None),
        ] {
            assert_eq!(want, by(&s, name).as_deref(), "{name}");
        }
        // The user's own rule for the network's names beats the network, and the tailnet answers them when it doesn't.
        s.prefs.dns_rules.push(rule("lan", "192.168.1.1", "ts"));
        assert_eq!(Some("lan"), by(&s, "nas.lan").as_deref());
        s.prefs.dns_rules.clear();
        s.prefs.lan = false;
        assert_eq!(Some("nas.lan"), by(&s, "nas.lan").as_deref());
        // A domain given to a route after the rule was made: the route has it.
        s.prefs.dns_rules = vec![rule("corp.example", "192.168.1.1", "ts")];
        assert_eq!(None, by(&s, "a.corp.example"));
        assert!(all(&s).iter().all(|r| r.names != "corp.example"));
    }

    // ---- where the compiled config sends their names -------------------------------------------------------------------

    /// A stand-in address an app holds for `name`, whose real address is `real`.
    fn kept(c: &Compiled, name: &str, real: &'static str) -> String {
        c.dial(Asked { app: "mail", name: Some(name), kind: "tcp", ip: "198.18.0.5" }, real)
    }

    /// Whatever its app's route, a rule's name is asked of its own server and goes into its own tunnel, or nowhere: not
    /// where that tunnel doesn't carry the address, nor to another resolver when its server says nothing.
    #[test]
    fn a_rules_names_go_through_its_own_tunnel_or_nowhere() {
        let mut s = setup(
            &[rule("lan", "192.168.1.1", "ts"), rule("tv.lan", "10.20.0.53", "wg"), rule("off.lan", "10.9.9.9", "ts")],
            &[],
        );
        s.home.wg = Some(WgPeer { allowed_ips: strs(&["10.20.0.0/16"]), ..home_peer() });
        s.apps = crate::compiler::tests::pairs(&[("mail", DIRECT), ("gone", "no-such-route")]);
        s.sites = crate::compiler::tests::pairs(&[("shop.lan.example", "nl")]);
        let c = Compiled::new(&s);
        let dns =
            |tag: &str| c.0["dns"]["servers"].as_array().unwrap().iter().find(|d| d["tag"] == tag).cloned().unwrap();
        assert_eq!(
            serde_json::json!({"type": "udp", "tag": "dns-rule-2", "server": "192.168.1.1", "detour": "home-ts"}),
            dns("dns-rule-2")
        );
        assert_eq!(
            serde_json::json!({"type": "udp", "tag": "dns-rule-1", "server": "10.20.0.53", "detour": "home-wg"}),
            dns("dns-rule-1")
        );
        for app in ["mail", "gone", "other", ""] {
            assert_eq!("dns-rule-2 > fake", c.lookup(app, "nas.lan", "A"));
            assert_eq!("dns-rule-2 > respond", c.asked(app, "nas.lan", "A", Says::NoAddress));
            assert_eq!("dns-rule-2 > reject", c.asked(app, "nas.lan", "AAAA", Says::Nothing));
            assert_eq!(["empty", "dns-rule-2"], ["HTTPS", "TXT"].map(|kind| c.lookup(app, "nas.lan", kind)));
            assert_eq!("dns-rule-1 > fake", c.lookup(app, "x.tv.lan", "A"));
            assert_eq!(["reject", "reject"], ["A", "TXT"].map(|kind| c.lookup(app, "x.off.lan", kind)));
            assert_eq!("home-ts", c.go_to(app, "nas.lan", "192.168.1.9"));
            assert_eq!("home-wg", c.go_to(app, "tv.lan", "10.20.0.9"));
        }
        // A public address isn't the tailnet's to carry, nor one outside the home tunnel's ranges that tunnel's.
        assert_eq!(
            ["reject", "reject"],
            [("nas.lan", "9.9.9.9"), ("tv.lan", "192.168.1.9")].map(|(n, ip)| kept(&c, n, ip))
        );
        assert_eq!("reject", kept(&c, "off.lan", "192.168.1.9"));
        // An address alone goes where it always did.
        let ip = Asked { app: "other", name: None, kind: "tcp", ip: "10.20.0.9" };
        assert_eq!("home-wg", c.dial(ip, ""));
        assert_eq!("r-nl", c.go("other", "example.com"));
    }

    /// Block first, then the tailnet's names, the user's rules, the local network's names, the tailnet's rules.
    #[test]
    fn the_order_of_the_lookups() {
        let server = [at("100.64.0.53", true)];
        let mut s = setup(
            &[rule("home.arpa", "192.168.1.1", "ts"), rule("example.com", "192.168.1.1", "ts")],
            &[route("lan", &server), route("corp.test", &server), route("test", &[])],
        );
        s.sites = crate::compiler::tests::pairs(&[
            ("ads.example.com", BLOCK),
            ("news.example.com", "nl"),
            ("www.corp.test", "nl"),
        ]);
        s.apps = crate::compiler::tests::pairs(&[("game", BLOCK)]);
        let c = Compiled::of(&s, Some("tail1.ts.net"), &[]);
        for (name, by) in [
            ("ads.example.com", "reject"),
            ("nas.tail1.ts.net", "dns-tailnet"),
            ("nas.home.arpa", "dns-rule-1 > fake"),
            ("news.example.com", "dns-rule-0 > fake"),
            ("nas.lan", "local"),
            ("wiki.corp.test", "dns-rule-2 > fake"),
            ("www.corp.test", "dns-rule-2 > fake"),
            ("other.test", "dns-tailnet > fake"),
            ("example.org", "fake"),
        ] {
            assert_eq!(by, c.lookup("mail", name, "A"), "{name}");
            assert_eq!("reject", c.lookup("game", name, "A"), "a blocked app gets no answer");
        }
        // A lookup without a known app may be the blocked one's: neither the tailnet nor a rule's server hears of it.
        let held = ["nas.tail1.ts.net", "nas.home.arpa", "wiki.corp.test"];
        assert_eq!(["reject"; 3], held.map(|n| c.lookup("", n, "A")));
        assert_eq!("fake", c.lookup("", "example.org", "A"));
        // Nor does an address handed out before let a blocked website, or a name the tailnet answers now, through.
        assert_eq!("reject", kept(&c, "ads.example.com", "192.168.1.9"));
        assert_eq!("reject", kept(&c, "nas.tail1.ts.net", "192.168.1.9"));
        // The websites under them say who answers.
        let why = |name: &str| crate::sites::Answered::new(&s, None).why(name, "nl");
        assert_eq!(
            Some("a DNS rule answers this name (names ending in example.com)"),
            why("news.example.com").as_deref()
        );
        assert_eq!(Some("a DNS rule answers this name (names ending in corp.test)"), why("www.corp.test").as_deref());
    }

    /// A tailnet's public server is asked through the default route, whose tunnel its names take; without one they're refused.
    #[test]
    fn a_public_server_of_the_tailnets_is_asked_through_the_default_route() {
        let s = setup(&[], &[route("corp.test", &[at("9.9.9.9", false)])]);
        let c = Compiled::new(&s);
        let dns = &c.0["dns"]["servers"];
        assert!(
            dns.as_array().unwrap().contains(
                &serde_json::json!({"type": "udp", "tag": "dns-rule-0", "server": "9.9.9.9", "detour": "r-nl"})
            )
        );
        assert_eq!("r-nl", c.go_to("mail", "www.corp.test", "93.184.215.14"));
        let down = Compiled::of(&s, None, &["nl"]);
        assert_eq!(["reject", "reject"], ["A", "TXT"].map(|kind| down.lookup("mail", "www.corp.test", kind)));
        assert_eq!("reject", kept(&down, "www.corp.test", "93.184.215.14"));
    }

    /// On a Headscale server that names a domain the user hasn't allowed, a tailnet rule above it leaves that domain alone.
    #[test]
    fn a_domain_not_allowed_is_left_out_of_the_tailnets_rules() {
        let mut s = setup(&[], &[route("example.org", &[at("100.64.0.53", true)])]);
        s.home.ts_control_url = Some("https://hs.example.org".into());
        s.home.ts_dns.as_mut().unwrap().control_url = "https://hs.example.org".into();
        let c = Compiled::of(&s, Some("net.example.org"), &[]);
        assert_eq!(
            ["dns-rule-0 > fake", "fake"],
            ["www.example.org", "nas.net.example.org"].map(|n| c.lookup("mail", n, "A"))
        );
        assert_eq!("r-nl", kept(&c, "nas.net.example.org", "93.184.215.14"));
        s.home.ts_suffix_allowed = Some("net.example.org".into());
        let c = Compiled::of(&s, Some("net.example.org"), &[]);
        assert_eq!("dns-tailnet", c.lookup("mail", "nas.net.example.org", "A"));
    }

    /// Back on what ran before: a rule that ran exactly so keeps running, a removed one is gone, and any other refuses its
    /// names. The tailnet's are refused while anything of theirs is different now.
    #[test]
    fn what_ran_before_answers_only_as_saved_now() {
        let own = [
            rule("lan", "192.168.1.1", "ts"),
            rule("tv.lan", "10.20.0.53", "wg"),
            rule("old.lan", "192.168.1.1", "ts"),
        ];
        let theirs = [route("corp.test", &[at("100.64.0.53", true)])];
        let mut ran = setup(&own, &theirs);
        ran.home.wg = Some(WgPeer { allowed_ips: strs(&["10.20.0.0/16"]), ..home_peer() });
        assert_eq!(ran, held(ran.clone(), &ran));
        let mut saved = ran.clone();
        saved.prefs.dns_rules = vec![own[0].clone(), own[1].clone(), rule("new.lan", "192.168.1.1", "ts")];
        saved.home.wg.as_mut().unwrap().endpoint = "other.example:51820".into();
        let now = held(ran.clone(), &saved);
        assert_eq!(ran.home.wg, now.home.wg, "the tunnels stay as they ran");
        let runs = |s: &Setup| ["a.lan", "a.tv.lan", "a.new.lan", "a.old.lan", "a.corp.test"].map(|n| placed(s, n));
        assert_eq!([Some(true), Some(false), Some(false), Some(true), Some(true)], runs(&now));
        // Another set of the tailnet's rules, or another default route.
        let mut other = saved.clone();
        other.home.ts_dns.as_mut().unwrap().routes.push(route("new.test", &[]));
        assert_eq!(
            [Some(false), Some(false)],
            ["a.corp.test", "a.new.test"].map(|n| placed(&held(ran.clone(), &other), n))
        );
        let moved = Setup { default_route: DIRECT.into(), ..saved.clone() };
        assert_eq!(Some(false), placed(&held(ran.clone(), &moved), "a.corp.test"));
        // Turned off or signed out of since: gone, as saved.
        saved.prefs.tailnet_dns = false;
        assert_eq!(None, placed(&held(ran.clone(), &saved), "a.corp.test"));
        saved.prefs.tailnet_dns = true;
        saved.home.ts_dns = None;
        assert_eq!(None, placed(&held(ran, &saved), "a.corp.test"));
    }
}
