//! What a restore does to the traffic, asked of the config Linux runs rather than worked out beside it.
//!
//! 1. Situations. What is compiled depends on more than the setup: the tailnet domain Tailscale reported and whether
//!    Tailscale waits for a sign-in. Each is an input ([`Situation`]), every value it can take is walked, and none is read
//!    from the running VPN. Routes waiting for their config are walked as they are and as once it is added.
//! 2. Traffic classes. Both setups are compiled as the engine gets them ([`crate::linux_pass`] included, so the names the
//!    computer's own networks give are in their place), each provider route with a stand-in tunnel of its own: nothing
//!    about its protection depends on its tunnel. A connection is a program (an app, or none known), the name it looked up
//!    (or none), whether a network of the computer gives that name itself, the address it really goes to, and how: TCP,
//!    UDP or a ping. A lookup alone has a question type. The classes are read from the configs' own rules: every program,
//!    name and question type a rule names and one that none does, and one address between every two range boundaries.
//! 3. Outcomes, part by part ([`Outcome`]): the exit, who answered the name and the way that question went out, and what
//!    that resolver blocks. Each part is compared on its own ([`losses`]): refused above any tunnel above Direct; a question
//!    kept here or sent through a tunnel above one sent Direct; the filter above the provider's blocking above any other
//!    resolver; and blocking that covers every kind of site it covered. A hold ([`HELD`]) ranks against Direct only.
//! 4. Setups compared: the one in use against the restored one, then every other pair the computer can run without asking
//!    ([`pairs`]).
//! 5. Sentences. A weaker class is said for what decides it ([`Who`]), each thing once, for the worst it loses.
//! 6. Cost. Before anything is built or walked its cost is taken from one [`Budget`]: nothing is done that it can't pay
//!    for, and what is left out is said ([`CUT`]).
//!
//! What a network of the computer answers itself ([`Found::given`]) is said apart, as it holds on such a network only. A
//! proxy on this computer is an exit like any other: while its port isn't this user's, the engine refuses what goes to it.

use crate::apps::Matchers;
use crate::auto_switch::{self, Step as Switch};
use crate::backup::{count, label, list, safe};
use crate::compiler::{self, HOME_SWITCH, HOME_WG, Input, LOCAL_NAMES, NB_TAG, NbNames, NbNets, TS_TAG, ipv4};
use crate::dns_rules::TAILNET_DNS;
use crate::error::Error;
use crate::model::{
    BLOCK, CABLE, DIRECT, Dns, DnsRule, Link, OWN, OvpnProfile, OwnServer, PREVIOUS, Route, Server, Setup, WIFI, WgPeer,
};
use crate::providers::{self, Provider};
use crate::sites::{self, under};
use crate::{fortinet, link_picker, linux_pass, manual};
use base64::{Engine as _, prelude::BASE64_STANDARD};
use indexmap::{IndexMap, IndexSet};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use std::cell::Cell;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::rc::Rc;

const REJECT: &str = "reject";
/// An answer the engine makes up, empty (a website's HTTPS and SVCB records): the question never leaves the computer.
const EMPTY: &str = "empty";
/// Refused because no app is known for it, or a ping: held off Direct, as a VPN app's traffic would be.
const HELD: &str = "held";
/// UDP an exit can't carry (behind a Shadowsocks plugin, or a proxy without it): refused there.
const TCP_ONLY: &str = "tcp-only";
/// How the compiler tags a rule's own DNS server (`dns-rule-0`): one kind of resolver, never the filter.
const RULE_TAG: &str = "dns-rule-";
/// An address no rule names.
const PUBLIC: &str = "203.0.113.80";

/// Bounds the work a hostile backup can ask for; a real setup needs far less.
const BUDGET: u64 = 60_000_000;
/// The most entries one config may hold to be checked: a few megabytes in memory, far beyond any real setup.
const MAX_ENTRIES: u64 = 100_000;
/// The most app choices that are checked.
const MAX_APPS: usize = 5000;

const UNKNOWN: &str = "What this restore changes for each app and website couldn't be worked out.";
const CUT: &str = "This setup is too large to check in full, so not everything that changes may be said here.";
const FILTER_OFF: &str = "The DNS filter is turned off.";

/// What the whole check may spend: config entries built and rule tests walked.
pub struct Budget {
    left: u64,
}

impl Budget {
    fn new(left: u64) -> Budget {
        Budget { left }
    }

    /// Takes `n` when there is that much left.
    fn take(&mut self, n: usize) -> bool {
        let left = self.left.checked_sub(n as u64);
        self.left = left.unwrap_or(self.left);
        left.is_some()
    }
}

impl Default for Budget {
    fn default() -> Budget {
        Budget::new(BUDGET)
    }
}

// ---- outcomes ------------------------------------------------------------------------------------------------------

/// Who answered a connection's name: unbraid's filter, the provider's own blocking, the computer's network, a route's own
/// server, the home network's, a rule's own.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Resolver {
    Filter,
    Provider,
    Local,
    Route,
    Home,
    Rule,
}

/// The kinds of sites a resolver blocks.
type Blocks = Rc<BTreeSet<&'static str>>;

/// How one connection leaves: `exit` ([`REJECT`], [`HELD`], [`EMPTY`], [`TCP_ONLY`], Direct or a tunnel's tag); who
/// answered its name, through exit `via`; and what that resolver blocks. For a lookup alone, `exit` is the way the
/// question goes out.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Outcome {
    exit: Rc<str>,
    resolver: Option<Resolver>,
    via: Option<Rc<str>>,
    blocks: Blocks,
}

impl Default for Outcome {
    fn default() -> Outcome {
        Outcome { exit: REJECT.into(), resolver: None, via: None, blocks: Blocks::default() }
    }
}

/// What decided an outcome: the default; an app's own rule; an app before any rule for a name (Block); an address range
/// (or a ping); a name.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum By {
    None,
    App,
    AppFirst,
    Address,
    Name,
}

/// An outcome, what decided its exit (`by`), what decided who answered its name (`rby`), and that resolver.
#[derive(Clone, Debug)]
struct Step {
    out: Outcome,
    by: By,
    rby: By,
    asked: Option<Rc<Resolves>>,
}

impl Step {
    fn exit(exit: &str, by: By) -> Step {
        Step { out: Outcome { exit: exit.into(), ..Outcome::default() }, by, rby: by, asked: None }
    }
}

/// One state of the computer that changes what the compiler builds.
#[derive(Clone, Debug, Default, PartialEq)]
struct Situation {
    suffix: Option<String>,
    sign_in: bool,
    /// The networks NetBird reported, the same in all: without them a server on one is taken for one on the internet.
    nb_nets: NbNets,
}

/// Every situation a computer with `a` or `b` can be in: Tailscale's states, where they change the config.
fn situations(a: &Setup, b: &Setup, nb_nets: &NbNets) -> Vec<Situation> {
    // Tailscale's own server: all of ts.net is the tailnet's anyway. A Headscale's domain counts only once reported, and
    // only the allowed one.
    let own = |s: &&Setup| s.home.tailscale && !compiler::official_ts(&s.home);
    let allowed = [a, b].into_iter().filter(own).filter_map(|s| s.home.ts_suffix_allowed.clone());
    let suffixes: IndexSet<Option<String>> = [None].into_iter().chain(allowed.map(Some)).collect();
    let exits = a.ts_exit().is_some() || b.ts_exit().is_some();
    let sign_in: &[bool] = if exits { &[false, true] } else { &[false] };
    let each = |suffix: Option<String>| {
        sign_in.iter().map(move |x| Situation { suffix: suffix.clone(), sign_in: *x, nb_nets: nb_nets.clone() })
    };
    suffixes.into_iter().flat_map(each).collect()
}

// ---- a config, read for walking --------------------------------------------------------------------------------------

/// Address ranges merged into sorted stretches: whether one holds an address is a binary search.
#[derive(Debug)]
struct Ranges(Vec<(u64, u64)>);

/// The first address of a range and the one after its last.
fn bounds((address, len): (u64, u32)) -> (u64, u64) {
    let size = 1u64 << (32 - len);
    let from = address & !(size - 1);
    (from, from + size)
}

impl Ranges {
    fn new<'a>(cidrs: impl IntoIterator<Item = &'a String>) -> Ranges {
        let mut all: Vec<(u64, u64)> = cidrs.into_iter().filter_map(|c| ipv4(c)).map(bounds).collect();
        all.sort_unstable();
        let mut merged: Vec<(u64, u64)> = vec![];
        for (from, to) in all {
            match merged.last_mut() {
                Some(last) if from <= last.1 => last.1 = last.1.max(to),
                _ => merged.push((from, to)),
            }
        }
        Ranges(merged)
    }

    fn has(&self, ip: u64) -> bool {
        let after = self.0.partition_point(|(from, _)| *from <= ip);
        after > 0 && ip < self.0[after - 1].1
    }
}

type Names = Rc<HashSet<String>>;

/// The lists the rules of the configs compared test, each once: what they tell apart is what makes a class.
#[derive(Default)]
struct Lists {
    apps: IndexMap<Vec<String>, Names>,
    exact: IndexMap<Vec<String>, Names>,
    under: IndexMap<Vec<String>, Names>,
    below: IndexMap<Vec<String>, Names>,
    types: IndexMap<Vec<String>, Names>,
    ranges: IndexMap<Vec<String>, Rc<Ranges>>,
}

fn once(all: &mut IndexMap<Vec<String>, Names>, list: Vec<String>) -> Names {
    all.entry(list).or_insert_with_key(|l| Rc::new(l.iter().cloned().collect())).clone()
}

/// One condition of a rule.
#[derive(Debug)]
enum Test {
    /// A name, one that is it or under it, or one only under it.
    Name {
        exact: Names,
        under: Names,
        below: Names,
    },
    /// An app, by its key.
    App(Names),
    /// Any program that is known.
    Known,
    /// One of this user's sockets: anything but a ping.
    Mine,
    Range(Rc<Ranges>),
    Net(Vec<String>),
    Type(Names),
    /// A name one of the computer's networks gives.
    Given,
    /// From the TUN, or from a tunnel or the app's own tests, which nothing walked here is.
    Tun(bool),
    /// DNS taken over, and the app's own tests: never a connection walked here.
    Never,
    All(Vec<Rule>),
    Any(Vec<Rule>),
}

#[derive(Clone, Debug)]
enum Then {
    /// To an outbound.
    Out(Rc<str>),
    /// Refused, as this exit.
    Refuse(&'static str),
    /// To a DNS server; `Evaluate` asks it for a rule of the user's, and `Respond` hands its answer on.
    Ask(Rc<Resolves>),
    Resolve(Rc<Resolves>),
    Evaluate(Rc<Resolves>),
    Respond,
    /// Answered with nothing.
    Empty,
    /// Not of a connection walked here.
    Pass,
}

#[derive(Debug)]
struct Rule {
    tests: Vec<Test>,
    invert: bool,
    then: Then,
    by: By,
}

/// A DNS server, as what a question to it gets.
#[derive(Clone, Debug)]
struct Resolves {
    tag: String,
    kind: Resolver,
    via: Rc<str>,
    blocks: Blocks,
    /// The provider whose own blocking it is.
    provider: Option<String>,
    /// A rule's own server's address: it is taken to answer with one its tunnel carries, as its own is.
    at: Option<u64>,
}

struct Config {
    dns: Vec<Rule>,
    dns_final: Rc<Resolves>,
    route: Vec<Rule>,
    last: Rc<str>,
    /// Answers a name no rule looked up.
    resolver: Rc<Resolves>,
    /// What the fake resolver hands out.
    fake: u64,
    tcp_only: IndexSet<String>,
    /// The ranges a home tunnel carries, and those that go to the local network straight.
    home: Vec<String>,
    local: Vec<String>,
}

fn strings(v: &Value) -> Vec<String> {
    match v {
        Value::Array(a) => a.iter().filter_map(Value::as_str).map(String::from).collect(),
        Value::String(s) => vec![s.clone()],
        _ => vec![],
    }
}

/// What a resolver's description says it blocks; "?" when it names nothing unbraid knows (a NextDNS profile, an own
/// server).
fn blocks(text: &str) -> BTreeSet<&'static str> {
    let text = text.to_lowercase();
    let words: HashSet<&str> = text.split(|c: char| !c.is_ascii_lowercase()).collect();
    let known = [
        ("ads", "ads"),
        ("trackers", "trackers"),
        ("malware", "malware"),
        ("malicious", "malware"),
        ("adult", "adult"),
    ];
    let out: BTreeSet<&str> = known.into_iter().filter(|(w, _)| words.contains(w)).map(|(_, kind)| kind).collect();
    if out.is_empty() { ["?"].into() } else { out }
}

/// Provider choices that add to what its blocking blocks, by their key.
const EXTRA: [(&str, &str); 4] = [
    ("adult", "adult sites"),
    ("gambling", "gambling sites"),
    ("social", "social media"),
    ("hardcore", "Google and Facebook"),
];

/// What provider `p`'s own blocking blocks with `s`'s choices: what its switch says, and each extra choice that is on.
fn provider_blocks(p: &dyn Provider, s: &Setup) -> BTreeSet<&'static str> {
    let extra = EXTRA.iter().map(|(k, _)| *k).filter(|k| s.opt(p.id(), k).as_deref() == Some("on"));
    blocks(&p.protection().map(|o| o.sub).unwrap_or_default()).into_iter().chain(extra).collect()
}

/// The home tunnel is walked as up: whether it is paused depends on the Wi-Fi, which isn't known here.
fn way(tag: &str) -> Rc<str> {
    if tag == HOME_SWITCH { HOME_WG } else { tag }.into()
}

/// The DNS servers of a config, by tag. `nb`: an address NetBird carries.
fn resolvers(list: &[Value], s: &Setup, nb: Option<u64>) -> Option<HashMap<String, Rc<Resolves>>> {
    let by_tag: HashMap<&str, &Value> = list.iter().filter_map(|d| Some((d["tag"].as_str()?, d))).collect();
    let via = |d: &Value| way(d["detour"].as_str().or(d["endpoint"].as_str()).unwrap_or(DIRECT));
    let filter = s.prefs.filter.servers().first().map(|d| Rc::new(blocks(&d.blocks))).unwrap_or_default();
    // A provider's blocking answers only where that route's provider policy chose it: another resolver at the same address
    // (a WireGuard config's own DNS server) blocks nothing known.
    let mut policy: HashMap<String, (String, Blocks)> = HashMap::new();
    for r in s.routes.iter().filter(|r| s.protects(r)) {
        let Some(p) = providers::get(&r.loc.provider) else { continue };
        let Some(at) = p.blocking_dns(&|k| s.opt(p.id(), k)) else { continue };
        for tag in [format!("dns-r-{}", r.id), format!("dns-vpn-{}", r.id)] {
            if by_tag.get(&*tag).is_some_and(|d| d["server"] == *at) {
                policy.insert(tag, (p.id().into(), Rc::new(provider_blocks(p, s))));
            }
        }
    }
    let read = |(tag, d): (&&str, &&Value)| {
        let members = (d["type"] == "failover").then(|| strings(&d["servers"]));
        let provider = policy.get(*tag);
        let kind = match *tag {
            "dns-filter" => Resolver::Filter,
            "local" => Resolver::Local,
            "dns-tailnet" | "dns-netbird" => Resolver::Home,
            t if t.starts_with(RULE_TAG) => Resolver::Rule,
            // The filter is written with its own port, or as several servers; a route's resolver as neither.
            _ if members.is_some() || d.get("server_port").is_some() => Resolver::Filter,
            _ if provider.is_some() => Resolver::Provider,
            _ => Resolver::Route,
        };
        // Any of several may be asked, so they go out as the one with the weakest way does.
        let via = match members {
            None => via(d),
            Some(tags) => {
                let ways: Option<Vec<Rc<str>>> = tags.iter().map(|t| Some(via(by_tag.get(&**t)?))).collect();
                let ways = ways?;
                ways.iter().find(|w| &***w == DIRECT).or(ways.first())?.clone()
            }
        };
        let blocks = match kind {
            Resolver::Filter => filter.clone(),
            Resolver::Provider => provider?.1.clone(),
            _ => Blocks::default(),
        };
        let at = match kind {
            Resolver::Home if *tag == "dns-netbird" && nb.is_some() => nb,
            Resolver::Home => ipv4(TAILNET_DNS).map(|(ip, _)| ip),
            Resolver::Rule => ipv4(d["server"].as_str()?).map(|(ip, _)| ip),
            _ => None,
        };
        let provider = provider.filter(|_| kind == Resolver::Provider).map(|(id, _)| id.clone());
        let tag = tag.to_string();
        Some((tag.clone(), Rc::new(Resolves { tag, kind, via, blocks, provider, at })))
    };
    by_tag.iter().map(read).collect()
}

/// Reads a config's rules into [`Rule`]s. `dns`: its DNS rules, not the route's.
struct Reader<'a> {
    lists: &'a mut Lists,
    servers: &'a HashMap<String, Rc<Resolves>>,
    dns: bool,
}

impl Reader<'_> {
    /// The rules of `list`, or none when one holds a condition or does a thing this walk doesn't know.
    fn rules(&mut self, list: &Value) -> Option<Vec<Rule>> {
        let list = list.as_array()?;
        let keys: Vec<BTreeSet<&str>> = list.iter().map(keys).collect();
        let place = |k: &BTreeSet<&str>| {
            let of =
                ["domain", "domain_suffix", "preferred_by", "ip_cidr", "network", "port", "protocol", "query_type"];
            of.iter().any(|p| k.contains(p))
        };
        // An app's rule before any rule about where or how a connection goes holds for all of them.
        let first = keys.iter().position(place).unwrap_or(list.len());
        let each = list.iter().zip(&keys).enumerate().map(|(n, (r, k))| {
            let (tests, invert) = self.tests(r, r)?;
            let by = if ["domain", "domain_suffix", "preferred_by"].iter().any(|n| k.contains(n)) {
                By::Name
            } else if k.contains("ip_cidr") {
                By::Address
            } else if ["process_name", "process_path_regex"].iter().any(|n| k.contains(n)) {
                if n < first { By::AppFirst } else { By::App }
            } else if holds(&tests, |t| is_net(t, "icmp")) {
                By::Address
            } else {
                By::None
            };
            Some(Rule { then: self.then(r, &tests)?, tests, invert, by })
        });
        each.collect()
    }

    fn then(&self, r: &Value, tests: &[Test]) -> Option<Then> {
        let server = || self.servers.get(r["server"].as_str()?).cloned();
        Some(match (r["action"].as_str(), self.dns) {
            (None, true) => Then::Ask(server()?),
            (None, false) => Then::Out(way(r["outbound"].as_str()?)),
            // Held off Direct, rather than refused by choice: what no app is known for, and pings.
            (Some("reject"), _) if holds(tests, |t| matches!(t, Test::Known) || is_net(t, "icmp")) => {
                Then::Refuse(HELD)
            }
            (Some("reject"), _) if holds(tests, |t| is_net(t, "udp")) => Then::Refuse(TCP_ONLY),
            (Some("reject"), _) => Then::Refuse(REJECT),
            (Some("predefined"), true) => Then::Empty,
            (Some("evaluate"), true) => Then::Evaluate(server()?),
            (Some("respond"), true) => Then::Respond,
            // A stand-in of the tailnet's own, for a device whose address NetBird's network holds too: that is asked again.
            (Some("resolve"), false) if keys(r).contains("inbound") => {
                Then::Resolve(Rc::new(Resolves { at: None, ..(*server()?).clone() }))
            }
            (Some("resolve"), false) => Then::Resolve(server()?),
            (Some("hijack-dns"), false) => Then::Pass,
            _ => return None,
        })
    }

    /// The conditions of `r`, a rule of `top` or that itself, and whether they are inverted.
    fn tests(&mut self, r: &Value, top: &Value) -> Option<(Vec<Test>, bool)> {
        let r = r.as_object()?;
        let mut tests = vec![];
        // A rule's name conditions are one: any of them matching is enough, as in the engine.
        if r.contains_key("domain") || r.contains_key("domain_suffix") {
            let list = |k: &str| r.get(k).map(strings).unwrap_or_default();
            let exact = list("domain");
            let (below, under): (Vec<_>, Vec<_>) = list("domain_suffix").into_iter().partition(|n| n.starts_with('.'));
            let below: Vec<String> = below.iter().map(|n| n[1..].into()).collect();
            if exact.iter().chain(&below).any(|n| n.starts_with('.')) {
                return None;
            }
            tests.push(Test::Name {
                exact: once(&mut self.lists.exact, exact),
                under: once(&mut self.lists.under, under),
                below: once(&mut self.lists.below, below),
            });
        }
        for (k, v) in r {
            tests.push(match k.as_str() {
                "domain" | "domain_suffix" | "invert" | "mode" => continue,
                k if linux_pass::ACTION.contains(&k) => continue,
                "type" if v == "logical" => continue,
                // A rule's own server is taken to have answered (as the sentence about one rule says).
                "match_response" | "ip_accept_any" if self.dns => continue,
                "rules" => {
                    let sub = |x| {
                        let (tests, invert) = self.tests(x, top)?;
                        Some(Rule { tests, invert, then: Then::Pass, by: By::None })
                    };
                    let all = v.as_array()?.iter().map(sub).collect::<Option<_>>()?;
                    if r.get("mode")? == "or" { Test::Any(all) } else { Test::All(all) }
                }
                "process_name" => Test::App(once(&mut self.lists.apps, strings(v))),
                "process_path_regex" if *v == serde_json::json!(["."]) => Test::Known,
                "user_id" => Test::Mine,
                "preferred_by" if self.dns && *v == serde_json::json!(["local"]) => Test::Given,
                "query_type" if self.dns => Test::Type(once(&mut self.lists.types, strings(v))),
                "inbound" => Test::Tun(strings(v).iter().any(|i| i == "tun")),
                "auth_user" | "protocol" if !self.dns => Test::Never,
                // Port 53 only: taken over as a lookup, or refused at the tunnel's own DNS address.
                "port" if !self.dns && *v == 53 => {
                    let (net, action) = (top["network"].as_str(), top["action"].as_str());
                    if ![(Some("udp"), Some("hijack-dns")), (Some("tcp"), Some("reject"))].contains(&(net, action)) {
                        return None;
                    }
                    Test::Never
                }
                "network" if !self.dns => {
                    let nets = strings(v);
                    // UDP apart from TCP is only refused, or taken over as a lookup.
                    let udp = top["action"] == "reject" || top["action"] == "hijack-dns";
                    if nets.iter().any(|n| !(n == "tcp" || n == "icmp" || n == "udp" && udp)) {
                        return None;
                    }
                    Test::Net(nets)
                }
                // Of a lookup's answer: the real address, as no stand-in is given yet.
                "ip_cidr" => {
                    let list = strings(v);
                    let ranges = self.lists.ranges.entry(list).or_insert_with_key(|l| Rc::new(Ranges::new(l)));
                    Test::Range(ranges.clone())
                }
                _ => return None,
            });
        }
        Some((tests, r.get("invert") == Some(&Value::Bool(true))))
    }
}

/// The conditions of `r`, those of the rules inside it too.
fn keys(r: &Value) -> BTreeSet<&str> {
    let inner = r["rules"].as_array().into_iter().flatten().flat_map(keys);
    r.as_object().into_iter().flat_map(Map::keys).map(String::as_str).chain(inner).collect()
}

/// Whether `is` holds of a condition in `tests`, or in the rules inside.
fn holds(tests: &[Test], is: fn(&Test) -> bool) -> bool {
    tests.iter().any(|t| match t {
        Test::All(rules) | Test::Any(rules) => rules.iter().any(|r| holds(&r.tests, is)),
        t => is(t),
    })
}

fn is_net(t: &Test, net: &str) -> bool {
    matches!(t, Test::Net(nets) if nets.iter().any(|n| n == net))
}

impl Config {
    /// The config `text` that `setup` compiled to; none when it holds something this walk doesn't know.
    fn read(text: &str, setup: &Setup, lists: &mut Lists) -> Option<Config> {
        let c: Value = serde_json::from_str(text).ok()?;
        let (dns, route) = (&c["dns"], &c["route"]);
        let list = dns["servers"].as_array()?;
        let pool = list.iter().find(|d| d["tag"] == "fake")?["inet4_range"].as_str()?;
        let ranges = |to: &[&str]| -> Vec<String> {
            let rules = route["rules"].as_array().into_iter().flatten();
            let sent = rules.filter(|r| r["outbound"].as_str().is_some_and(|o| to.contains(&o)));
            sent.flat_map(|r| strings(&r["ip_cidr"])).collect::<IndexSet<_>>().into_iter().collect()
        };
        let nb = ranges(&[NB_TAG]).first().and_then(|c| ipv4(c)).map(|c| bounds(c).0);
        let servers = resolvers(list, setup, nb)?;
        let server = |tag: &Value| servers.get(tag.as_str()?).cloned();
        Some(Config {
            dns: Reader { lists, servers: &servers, dns: true }.rules(&dns["rules"])?,
            route: Reader { lists, servers: &servers, dns: false }.rules(&route["rules"])?,
            dns_final: server(&dns["final"])?,
            last: way(route["final"].as_str()?),
            resolver: server(&route["default_domain_resolver"])?,
            fake: ipv4(pool)?.0 + 5,
            tcp_only: compiler::tcp_only(text),
            home: ranges(&[HOME_WG, HOME_SWITCH, TS_TAG, NB_TAG]),
            local: ranges(&[DIRECT]),
        })
    }

    /// This config as `program` meets it: a rule for apps that names none of it is left out, only for speed.
    fn seen_by<'a>(&'a self, program: &'a Program) -> View<'a> {
        let meets = |r: &&Rule| r.invert || !r.tests.iter().any(|t| matches!(t, Test::App(l) if !program.is_one(l)));
        View {
            c: self,
            program,
            dns: self.dns.iter().filter(meets).collect(),
            route: self.route.iter().filter(meets).collect(),
        }
    }
}

// ---- compiling one ---------------------------------------------------------------------------------------------------

/// Apps the engine can't tell apart, by key: they share one route, the first routed one's ([`crate::apps::matchers`]).
#[derive(Default)]
struct Kin(HashMap<String, Rc<Vec<String>>>);

impl Kin {
    /// Of every app `setups` route, `one` giving the keys that run as one program with a key, first the one that leads.
    /// None for more than [`MAX_APPS`]: `one` compares each with every app installed.
    fn of(setups: [&Setup; 2], one: &dyn Fn(&str) -> Vec<String>) -> Option<Kin> {
        let live = setups.into_iter().flat_map(|s| s.apps.keys());
        let saved = setups.into_iter().flat_map(|s| s.profiles.iter().flat_map(|p| p.apps.keys()));
        let all: BTreeSet<&String> = live.chain(saved).collect();
        if all.len() > MAX_APPS {
            return None;
        }
        let mut groups: BTreeMap<String, IndexSet<String>> = BTreeMap::new();
        for k in all {
            let group = one(k);
            if let Some(first) = group.first() {
                groups.entry(first.clone()).or_default().extend(group);
            }
        }
        let shared = groups.into_values().filter(|g| g.len() > 1).map(|g| Rc::new(g.into_iter().collect::<Vec<_>>()));
        Some(Kin(shared.flat_map(|g| (*g).clone().into_iter().map(move |k| (k, g.clone()))).collect()))
    }

    fn group(&self, key: &str) -> Vec<String> {
        self.0.get(key).map_or_else(|| vec![key.into()], |g| (**g).clone())
    }

    /// The app of `keys`' program whose route `s` gives it: the first routed one, else, of programs added by their file,
    /// the one whose rule the engine meets first (each has the whole app's matchers).
    fn lead<'a>(&self, keys: &'a [String], s: &Setup) -> Option<&'a String> {
        let mut routed = keys.iter().filter(|k| s.apps.contains_key(*k));
        let filter = &s.prefs.filter;
        // As the compiler orders its app rules: Block, then by route. The default route has none, unless it is Direct
        // with the filter.
        let turn = |k: &String| match s.apps[k].as_str() {
            BLOCK => (0, ""),
            DIRECT if filter.through(k) => (1, compiler::FILTERED),
            r if r == s.default_route && !(r == DIRECT && filter.direct && !filter.servers().is_empty()) => (2, r),
            r => (1, r),
        };
        let programs = routed.clone().filter(|k| k.starts_with('/'));
        routed.find(|k| !k.starts_with('/')).or_else(|| programs.min_by_key(|k| turn(k)))
    }
}

/// `text`, which the compiler wrote for `s`, as Linux runs it, with each app known by its key alone.
fn linux(text: &str, s: &Setup, kin: &Kin) -> String {
    let named = |k: &str| {
        let group = kin.group(k);
        let leads = kin.lead(&group, s).is_none_or(|first| first == k);
        Matchers { names: if leads { vec![k.into()] } else { vec![] }, ..Matchers::default() }
    };
    linux_pass::config(text, named, None, 0)
}

/// `s` compiled with stand-in tunnels for its provider routes (and, `given`, for routes waiting for their config, as once
/// it is added), in situation `at`; none when the compiler refuses it or the walk can't read it.
fn compile(s: &Setup, kin: &Kin, given: bool, at: &Situation, lists: &mut Lists) -> Option<Config> {
    let mut s = s.clone();
    // A sign-in page open now is over in minutes. An exit through NetBird is a VPN route before the sign-in too, as one
    // through Tailscale is.
    (s.home.nb_sign_in_host, s.home.nb_sign_in_app) = (None, None);
    if !s.home.netbird_ready() && s.active_routes().iter().any(|r| r.nb_exit.is_some()) {
        s.home.netbird = false;
        s.home.nb_management_url.get_or_insert_with(|| "https://api.netbird.io".into());
        s.home.nb_private_key.get_or_insert_with(|| BASE64_STANDARD.encode([1; 32]));
    }
    let s = &s;
    let none = IndexMap::new();
    let p = link_picker::pick(
        s,
        &IndexMap::new(),
        None,
        &none,
        &none,
        &IndexMap::new(),
        &IndexSet::new(),
        &IndexMap::new(),
        true,
        &IndexMap::new(),
        &providers::get,
    );
    let active = s.active_routes();
    let mut links = p.links;
    let mut blocked: IndexSet<String> = p.blocked.keys().cloned().collect();
    for (n, r) in active.iter().enumerate() {
        let waits = s.needs_config(r).is_some();
        // Blocked only as the route it goes through has no tunnel yet: that one gets a stand-in here.
        let behind = matches!(p.blocked.get(&r.id), Some(Error::Via(_)));
        let up = if waits { given } else { !r.imported() || behind };
        if up && s.via_problem(r).is_none() && s.proxy_problem(r).is_none() {
            links.insert(r.id.clone(), stand_in(r, n));
            blocked.shift_remove(&r.id);
        }
    }
    // What goes through a refused route is refused with it.
    for _ in &active {
        let behind = |r: &&&Route| !r.via_native && r.via.as_ref().is_some_and(|v| blocked.contains(v));
        let more: Vec<String> = active.iter().filter(behind).map(|r| r.id.clone()).collect();
        blocked.extend(more);
    }
    links.retain(|id, _| !blocked.contains(id));
    let i = Input {
        blocked,
        ts_suffix: at.suffix.clone(),
        ts_login_pending: at.sign_in,
        nb_nets: at.nb_nets.clone(),
        ..Input::new(s.clone(), links, "app.unbraid", true, "", "")
    };
    Config::read(&linux(&compiler::compile(&i).ok()?, s, kin), s, lists)
}

/// A tunnel of its own for route `r`, made up: no two routes share one. A WireGuard one, but for a Shadowsocks server or a
/// proxy waiting for its config: those keep what the backup says of the UDP they carry.
fn stand_in(r: &Route, n: usize) -> Link {
    let key = |salt: &str| BASE64_STANDARD.encode(Sha256::digest(format!("{salt}{}", r.id)));
    let host = format!("198.51.{}.{}", 100 + n / 250, n % 250 + 1);
    let server = Server { name: r.name(), host: host.clone(), ip: host.clone(), ..Server::default() };
    if let Some(ss) = &r.ss {
        let profile = crate::model::SsProfile { server: host, password: key("password"), ..ss.clone() };
        return Link::Ss { server, profile };
    }
    if let Some(p) = &r.socks5 {
        return Link::Socks5 { server, profile: p.clone() };
    }
    let all = vec!["0.0.0.0/0".to_string()];
    let at = format!("{host}:51820");
    let peer = WgPeer::new(&r.name(), &key("private"), vec!["10.5.0.2/32".into()], &key("public"), &at, all);
    Link::Wg { server, peer, ports: vec![], entries: vec![], port_entry: Default::default(), ways: Default::default() }
}

/// About how many entries `s`'s config holds, known before it is built: the address rules come again after every app
/// group and every run of websites. `nb_nets`: the networks NetBird reported.
fn size(s: &Setup, nb_nets: &NbNets) -> u64 {
    let carrying = s.with_destinations();
    let destinations: usize = carrying.iter().map(|r| r.destinations.len()).sum();
    let home = s.home.wg.as_ref().map_or(0, |w| compiler::home_cidrs(w).len());
    let ranges = home + nb_nets.routed.len() + s.home.subnets.len() + destinations + 4 * carrying.len() + 12;
    let sites = sites::applied(s, None);
    let runs: HashSet<(usize, &str)> = sites.iter().map(|(n, id)| (n.matches('.').count(), *id)).collect();
    let groups = s.apps.values().collect::<HashSet<_>>().len() + runs.len() + 3;
    let networks = s.home.ts_dns.as_ref().map_or(0, |t| t.routes.len()) + s.home.nb_dns.len();
    // A rule of the user's is a dozen in the config, each with the names it leaves alone.
    let rules = (s.prefs.dns_rules.len() + networks) * (80 + 12 * (destinations + s.home.domains.len()));
    let rest =
        s.apps.len() * 4 + sites.len() * 8 + (runs.len() + destinations) * 24 + s.routes.len() * 24 + rules + 200;
    (groups * (ranges + 8) + rest) as u64
}

// ---- walking it --------------------------------------------------------------------------------------------------------

/// What a connection comes from: the app of `keys`, one of this user's whose program isn't known (no keys), or a ping,
/// which never has an app. A connection of no user here (a container's) meets the rules as an app without a choice does.
struct Program {
    keys: BTreeSet<String>,
    ping: bool,
}

impl Program {
    fn new(keys: BTreeSet<String>) -> Program {
        Program { keys, ping: false }
    }

    fn ping() -> Program {
        Program { keys: BTreeSet::new(), ping: true }
    }

    fn is_one(&self, of: &Names) -> bool {
        self.keys.iter().any(|k| of.contains(k))
    }
}

/// A connection to `name` (looked up as the app would) whose real address is `ip`, by `net` ("tcp", "udp" or "icmp").
/// `given`: a network of the computer gives that name.
#[derive(Clone, Copy)]
struct To<'a> {
    name: Option<&'a str>,
    given: bool,
    ip: u64,
    net: &'a str,
}

/// What a rule is asked: `kind` is the question's type, or the connection's network.
struct Asked<'a> {
    host: Option<&'a str>,
    given: bool,
    ip: u64,
    real: bool,
    kind: &'a str,
    /// Set when the real address is tested: while it isn't, every address goes the same way.
    touched: &'a Cell<bool>,
}

struct View<'a> {
    c: &'a Config,
    program: &'a Program,
    dns: Vec<&'a Rule>,
    route: Vec<&'a Rule>,
}

/// `name` and the names it is under, longest first.
fn endings(name: &str) -> impl Iterator<Item = &str> {
    std::iter::successors(Some(name), |n| n.split_once('.').map(|(_, rest)| rest))
}

impl View<'_> {
    fn matches(&self, r: &Rule, a: &Asked) -> bool {
        let hit = r.tests.iter().all(|t| match t {
            Test::Name { exact, under, below } => a.host.is_some_and(|h| {
                exact.contains(h)
                    || endings(h).any(|e| under.contains(e))
                    || endings(h).skip(1).any(|e| below.contains(e))
            }),
            Test::App(list) => self.program.is_one(list),
            Test::Known => !self.program.keys.is_empty(),
            Test::Mine => !self.program.ping,
            Test::Range(ranges) => {
                if a.real {
                    a.touched.set(true);
                }
                ranges.has(a.ip)
            }
            Test::Net(nets) => nets.iter().any(|n| n == a.kind),
            Test::Type(types) => types.contains(a.kind),
            Test::Given => a.given,
            Test::Tun(tun) => *tun,
            Test::Never => false,
            Test::All(rules) => rules.iter().all(|r| self.matches(r, a)),
            Test::Any(rules) => rules.iter().any(|r| self.matches(r, a)),
        });
        hit != r.invert
    }

    fn walk(&self, to: &To, touched: &Cell<bool>) -> Step {
        let mut a = Asked { host: to.name, given: to.given, ip: to.ip, real: true, kind: "A", touched };
        let mut asked: Option<&Rc<Resolves>> = None;
        let mut rby = By::None;
        if to.name.is_some() {
            // The app's lookup: refused, a stand-in address (the name goes on with the connection), or the real one.
            // A server asked for its answer first (`evaluate`) is taken to have answered with the real address.
            let mut evaluated = None;
            let mut real = Some((&self.c.dns_final, By::None));
            for r in self.dns.iter().filter(|r| self.matches(r, &a)) {
                real = match &r.then {
                    Then::Refuse(how) => return Step::exit(how, r.by),
                    Then::Empty => return Step::exit(EMPTY, r.by),
                    Then::Evaluate(server) => {
                        evaluated = Some(server);
                        continue;
                    }
                    Then::Respond => Some((evaluated.unwrap_or(&self.c.dns_final), r.by)),
                    // The connection carries the name on: the route rules look it up again, a rule's own at its server,
                    // and send it only into that rule's tunnel.
                    Then::Ask(server) if server.tag == "fake" => None,
                    Then::Ask(server) => Some((server, r.by)),
                    _ => continue,
                };
                break;
            }
            match real {
                Some((server, by)) => (asked, a.host, rby) = (Some(server), None, by),
                None => (a.ip, a.real) = (self.c.fake, false),
            }
        }
        a.kind = to.net;
        let out = |exit: &Rc<str>, by, rby, asked: Option<&Rc<Resolves>>| {
            if to.net == "udp" && self.c.tcp_only.contains(&**exit) {
                return Step { by, rby, ..Step::exit(TCP_ONLY, by) };
            }
            let asked = to.name.map(|_| asked.unwrap_or(&self.c.resolver).clone());
            let out = Outcome {
                exit: exit.clone(),
                resolver: asked.as_ref().map(|s| s.kind),
                via: asked.as_ref().map(|s| s.via.clone()),
                blocks: asked.as_ref().map(|s| s.blocks.clone()).unwrap_or_default(),
            };
            Step { out, by, rby, asked }
        };
        for r in &self.route {
            if !self.matches(r, &a) {
                continue;
            }
            match &r.then {
                // Sent on with its name not yet looked up: the exit looks it up, as this rule decided.
                Then::Out(exit) => return out(exit, r.by, if a.host.is_some() && !a.real { r.by } else { rby }, asked),
                Then::Refuse(TCP_ONLY) => return Step { rby, ..Step::exit(TCP_ONLY, r.by) },
                Then::Refuse(how) => return Step::exit(how, r.by),
                Then::Resolve(server) if a.host.is_some() && !a.real => {
                    (asked, rby) = (Some(server), r.by);
                    (a.ip, a.real) = (server.at.unwrap_or(to.ip), true);
                }
                _ => {}
            }
        }
        out(&self.c.last, By::None, rby, asked)
    }

    /// A lookup alone, of question `kind`, for `name`: refused, answered empty, or by which resolver through which exit.
    fn lookup(&self, name: &str, given: bool, kind: &str) -> Step {
        let touched = Cell::new(false);
        let a = Asked { host: Some(name), given, ip: 0, real: false, kind, touched: &touched };
        let answer = |s: &Rc<Resolves>, by| {
            let out = Outcome { exit: s.via.clone(), resolver: Some(s.kind), via: None, blocks: s.blocks.clone() };
            Step { out, by, rby: by, asked: Some(s.clone()) }
        };
        let mut evaluated = None; // the server a rule of the user's asked
        for r in self.dns.iter().filter(|r| self.matches(r, &a)) {
            match &r.then {
                Then::Refuse(how) => return Step::exit(how, r.by),
                Then::Empty => return Step::exit(EMPTY, r.by),
                Then::Evaluate(server) => evaluated = Some(server),
                Then::Respond => return answer(evaluated.unwrap_or(&self.c.dns_final), r.by),
                Then::Ask(server) => return answer(server, r.by),
                _ => {}
            }
        }
        answer(&self.c.dns_final, By::None)
    }
}

// ---- what gets weaker ------------------------------------------------------------------------------------------------

/// How a connection protects less after the restore, the worst first.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Loss {
    Unblocked,
    ToDirect,
    Lookups,
    Filter,
    ProviderBlocking,
    Blocking,
    Udp,
}

impl Loss {
    /// Whether what chose the resolver decides it, not what chose the exit.
    fn answered(self) -> bool {
        matches!(self, Loss::Lookups | Loss::Filter | Loss::ProviderBlocking | Loss::Blocking)
    }
}

fn level(o: &Outcome) -> u8 {
    match &*o.exit {
        REJECT | TCP_ONLY | EMPTY => 2,
        DIRECT => 0,
        _ => 1,
    }
}

fn shield(o: &Outcome) -> u8 {
    match o.resolver {
        Some(Resolver::Filter) => 2,
        Some(Resolver::Provider) => 1,
        _ => 0,
    }
}

/// `now` against `was`, part by part: empty when it protects as much. `lookup`: a question alone, whose exit is the way it
/// goes out; one answered on this computer counts only against one sent Direct.
fn losses(was: &Outcome, now: &Outcome, lookup: bool) -> Vec<Loss> {
    let direct = &*now.exit == DIRECT;
    // Held off Direct, then out Direct: a refusal lifted, and Direct.
    if &*was.exit == HELD || &*now.exit == HELD {
        return if direct { vec![Loss::Unblocked, Loss::ToDirect] } else { vec![] };
    }
    if &*was.exit == EMPTY || &*now.exit == EMPTY {
        return if direct { vec![Loss::Lookups] } else { vec![] };
    }
    let mut out = vec![];
    if level(now) < level(was) {
        out.push(match &*was.exit {
            TCP_ONLY if !direct => Loss::Udp,
            REJECT => Loss::Unblocked,
            _ if lookup => Loss::Lookups,
            _ => Loss::ToDirect,
        });
    }
    // What could not leave and now leaves outside any VPN is both: a refusal lifted, and Direct.
    if !lookup && &*was.exit == REJECT && direct {
        out.push(Loss::ToDirect);
    }
    if level(was) == 2 || level(now) == 2 {
        return out;
    }
    // The way the name's question went out.
    let went = |o: &Outcome| o.via.as_deref().map(|v| v == DIRECT);
    if !lookup && went(was) == Some(false) && went(now) == Some(true) {
        out.push(Loss::Lookups);
    }
    if shield(now) < shield(was) {
        out.push(if was.resolver == Some(Resolver::Filter) { Loss::Filter } else { Loss::ProviderBlocking });
    } else if !was.blocks.is_subset(&now.blocks) {
        out.push(Loss::Blocking);
    }
    out
}

/// What a weaker class is said for.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Who {
    Default,
    /// An app, by the key that leads its program.
    App(String),
    Site(String),
    /// A domain or network the user sends through a route.
    Dest(String),
    /// A name a DNS rule answers (or refuses, when its tunnel can't carry its server).
    Rule(String),
    /// Connections no app is known for, pings included.
    NoApp,
    /// Tailscale's sign-in pages, which skip the exit while Tailscale waits for a sign-in.
    SignIn,
    /// The local network, its addresses and the names it answers.
    Local,
    /// The home network behind a home tunnel, its addresses and the names the tailnet answers.
    Home,
}

type Lost = BTreeMap<Who, BTreeSet<Loss>>;

/// What a restore makes weaker, by what it is said for. `later`: what gets weaker once the routes waiting for their config
/// get it, both setups compared that way. `given`: what does where a network of the computer gives the name itself. `cut`:
/// the budget left part of it unchecked. `answered`: each provider whose own blocking answered some traffic before, with
/// what that traffic no longer gets blocked.
#[derive(Debug, Default)]
struct Found {
    losses: Lost,
    later: Lost,
    given: Lost,
    cut: bool,
    answered: BTreeMap<String, BTreeSet<&'static str>>,
    /// Part of the home network leaves its tunnel for Direct, whatever else of it was refused: both are said.
    left_home: bool,
}

/// Two steps and what the second loses.
#[derive(Clone)]
struct Duo {
    was: Step,
    now: Step,
    losses: Vec<Loss>,
}

/// The names of one class: `name` is walked for all of `members`; none = a connection to an address.
struct Named {
    name: Option<String>,
    members: Vec<String>,
}

struct Place {
    ip: u64,
    /// The network it is said for: one the user sends through a route, the home one or the local one.
    of: Option<Who>,
}

/// The first of `base` numbered from 0 that `taken` refuses: a probe no rule names.
fn fresh(base: impl Fn(usize) -> String, taken: impl Fn(&str) -> bool) -> String {
    (0..).map(base).find(|b| !taken(b)).expect("one is free")
}

/// Whether `a` goes as `b` does, for loss `l`: by its exits for a lower exit, by the way its questions go out for those,
/// by its whole outcomes for what answered.
fn alike(a: &Duo, b: &Duo, l: Option<Loss>) -> bool {
    let same = |x: &Outcome, y: &Outcome| match l {
        Some(Loss::Unblocked | Loss::ToDirect | Loss::Udp) => x.exit == y.exit,
        Some(Loss::Lookups) => x.via.as_ref().unwrap_or(&x.exit) == y.via.as_ref().unwrap_or(&y.exit),
        _ => x == y,
    };
    same(&a.was.out, &b.was.out) && same(&a.now.out, &b.now.out)
}

/// What loss `loss` of `d`, a class other than a program's own traffic `own` (said for `pe`), is said for. `place`: whose
/// a name is, given whether the home network answered it.
fn who(
    n: &Named,
    at: Option<&Place>,
    d: &Duo,
    own: &Duo,
    pe: &BTreeSet<Who>,
    place: &dyn Fn(&str, bool) -> Who,
    loss: Loss,
) -> BTreeSet<Who> {
    let near = at.and_then(|a| a.of.clone());
    // Held off Direct only for want of an app to tie it to: said for that traffic. The local and home networks are left as
    // they are for every app without a hold: by address, and for a lookup by name.
    if &*d.was.out.exit == HELD {
        let nearby = |m: &String| matches!(place(m, false), Who::Local | Who::Home);
        let reached = near.is_some() || at.is_none() && n.members.iter().all(nearby);
        return if reached { BTreeSet::new() } else { pe.clone() };
    }
    let lifted = d.losses.contains(&Loss::Unblocked);
    // A refusal lifted to the local or home network by an address range is said as opened, not as gone Direct.
    let theirs = matches!(near, Some(Who::Dest(_)));
    if loss == Loss::ToDirect && lifted && d.now.by == By::Address && !theirs {
        return BTreeSet::new();
    }
    // One lifted to Direct is said for what refused it, both ways.
    let l = if loss == Loss::ToDirect && lifted { Loss::Unblocked } else { loss };
    let own_exit = |a: &Step, b: &Step| a.by == By::AppFirst && a.out.exit == b.out.exit;
    // Going as the app's own traffic goes, or blocked as all of it now is: the app's.
    // UDP that the app's exit doesn't carry now goes with the rest of its traffic.
    let udp = &*d.was.out.exit == TCP_ONLY && d.was.by == own.was.by && d.now.out.exit == own.now.out.exit;
    if alike(d, own, Some(l)) || own_exit(&d.now, &own.now) || udp {
        return pe.clone();
    }
    let one = |w: Option<Who>| w.map_or_else(|| pe.clone(), |w| [w].into());
    let home = [&d.was, &d.now].iter().any(|s| s.out.resolver == Some(Resolver::Home));
    let names = || n.members.iter().map(|m| place(m, home)).collect::<BTreeSet<_>>();
    if l == Loss::Unblocked {
        return match d.was.by {
            By::Name if n.name.is_some() => names(),
            By::App | By::AppFirst if own.losses.contains(&l) => pe.clone(),
            By::App | By::AppFirst | By::Address => one(near),
            By::Name | By::None => pe.clone(),
        };
    }
    // What answered a name is decided by what chose the resolver; a lower exit by what chose the exit.
    let (was, now) = if l.answered() { (d.was.rby, d.now.rby) } else { (d.was.by, d.now.by) };
    if own.losses.contains(&l) && was == By::AppFirst && d.was.out.exit == own.was.out.exit {
        return pe.clone();
    }
    // A name that the local network answers now, but didn't before, is said for the name there.
    let answers = |s: &Step| s.rby == By::Name && s.out.resolver == Some(Resolver::Local);
    let moved = near == Some(Who::Local) && answers(&d.now) && !answers(&d.was);
    let range = near.filter(|_| !l.answered() && !moved);
    // An address range decides when the name was resolved alike on both sides; else what resolved it does.
    if range.is_some() && (was == By::Address || now == By::Address) && d.was.rby == d.now.rby {
        return one(range);
    }
    if n.name.is_some() && [was, now, d.was.rby, d.now.rby].contains(&By::Name) {
        return names();
    }
    one(range)
}

/// What an app's own traffic is said for: the app when its own rule decides it on either side, else the default route.
/// `apps`: the apps of its class, by the key that leads each.
fn entity(p: &Program, apps: &[String], own: &Duo, default: Option<&Duo>) -> BTreeSet<Who> {
    // Traffic with no app goes as the default route's when it leaves as that does; a ping, which has no name, by its exits.
    if p.keys.is_empty() {
        let l = if p.ping { Some(Loss::ToDirect) } else { own.losses.iter().min().copied() };
        return [if default.is_some_and(|d| !alike(own, d, l)) { Who::NoApp } else { Who::Default }].into();
    }
    let by = [own.was.by, own.now.by, own.was.rby, own.now.rby];
    if apps.is_empty() || !by.iter().any(|b| matches!(b, By::App | By::AppFirst)) {
        return [Who::Default].into();
    }
    apps.iter().cloned().map(Who::App).collect()
}

/// Whose a name or address is, in either setup.
struct Owners<'a> {
    sites: HashSet<String>,
    /// The domains and networks each setup sends through a route, and the domains it reaches through Tailscale.
    domains: HashSet<&'a String>,
    networks: Vec<(&'a String, Ranges)>,
    home: HashSet<&'a String>,
    /// The user's DNS rules, the tailnet's and NetBird's.
    rules: HashSet<String>,
    /// NetBird's own records: each for its name alone, or ("*.dev.lan") for every name under one.
    records: HashSet<String>,
    /// The tailnet's own names and NetBird's: while they are reached, in this situation, and in any.
    now: Vec<String>,
    ever: Vec<String>,
}

impl<'a> Owners<'a> {
    fn new(current: &'a Setup, next: &'a Setup, sits: &[Situation], at: &Situation) -> Owners<'a> {
        let both = [current, next];
        let applied = |s: &Setup| -> Vec<String> {
            let of = |x: &Situation| {
                sites::applied(s, x.suffix.as_deref()).into_keys().map(String::from).collect::<Vec<_>>()
            };
            sits.iter().flat_map(of).collect()
        };
        let sent = |s: &'a Setup| s.with_destinations().into_iter().flat_map(|r| &r.destinations);
        // Only what the setup here sends can lose its route.
        let networks = sent(current).filter(|d| ipv4(d).is_some()).map(|d| (d, Ranges::new([d])));
        let netbirds = |s: &'a Setup| {
            let on = s.prefs.netbird_dns && s.home.netbird && s.home.netbird_ready();
            s.home.nb_dns.iter().filter(move |_| on)
        };
        let rules = both.into_iter().flat_map(|s| {
            let own = s.prefs.dns_rules.iter().map(|r| r.names.clone());
            let tailnets = s.home.ts_dns.iter().flat_map(|t| t.routes.iter().map(|r| r.names.clone()));
            own.chain(tailnets).chain(netbirds(s).filter(|r| !r.servers.is_empty()).map(|r| r.names.clone()))
        });
        let records = both.into_iter().flat_map(netbirds).filter(|r| r.servers.is_empty()).map(|r| r.names.clone());
        let nb_names = || both.into_iter().flat_map(|s| NbNames::new(s).domains);
        let reached = both.into_iter().filter(|s| s.home.tailscale);
        let allowed = |s: &Setup| compiler::ts_domains(&s.home, s.home.ts_suffix_allowed.as_deref());
        Owners {
            sites: both.into_iter().flat_map(applied).collect(),
            domains: both.into_iter().flat_map(sent).filter(|d| ipv4(d).is_none()).collect(),
            networks: networks.collect(),
            home: reached.clone().flat_map(|s| &s.home.domains).collect(),
            rules: rules.collect(),
            records: records.collect(),
            now: reached.flat_map(|s| compiler::ts_domains(&s.home, at.suffix.as_deref())).chain(nb_names()).collect(),
            ever: both.into_iter().flat_map(allowed).chain(nb_names()).collect(),
        }
    }

    /// Whose name `m` is: what the most specific choice for it says; else the local network's, the tailnet's (`home`: it
    /// answered), or one of Tailscale's sign-in pages.
    fn name(&self, m: &str, home: bool) -> Who {
        let below = |l: &[String]| l.iter().any(|d| under(m, d));
        for e in endings(m) {
            let own = || e.to_string();
            if self.domains.contains(&own()) {
                return Who::Dest(own());
            }
            if self.home.contains(&own()) {
                return Who::Home;
            }
            let record = if e == m { own() } else { format!("*.{e}") };
            for rule in [record, own()] {
                if self.records.contains(&rule) && (e == m || rule.starts_with('*')) || self.rules.contains(&rule) {
                    // The tailnet's own names, and NetBird's, stay theirs, ahead of any rule.
                    return if below(&self.now) { Who::Home } else { Who::Rule(rule) };
                }
            }
            if self.sites.contains(e) {
                return Who::Site(own());
            }
        }
        if LOCAL_NAMES.iter().any(|d| under(m, d)) {
            Who::Local
        } else if home || below(&self.ever) {
            Who::Home
        } else {
            Who::SignIn
        }
    }

    fn network(&self, ip: u64) -> Option<Who> {
        let holding = self.networks.iter().filter(|(_, r)| r.has(ip));
        holding.max_by_key(|(d, _)| ipv4(d).map(|(_, len)| len)).map(|(d, _)| Who::Dest(d.to_string()))
    }
}

/// The classes of a set of configs' rules, read from their `lists`.
struct Classes {
    /// Each with the apps it stands for. The default's first, then what no app is known for.
    programs: Vec<(Program, Vec<String>)>,
    /// A connection to an address first, then a name no rule names.
    names: Vec<Named>,
    top: String,
    types: Vec<String>,
}

/// `items` grouped by what `sig` says of each, in order.
fn classes<T, S: std::hash::Hash + Eq>(items: impl IntoIterator<Item = T>, sig: impl Fn(&T) -> S) -> Vec<Vec<T>> {
    let mut out: IndexMap<S, Vec<T>> = IndexMap::new();
    for i in items {
        out.entry(sig(&i)).or_default().push(i);
    }
    out.into_values().collect()
}

/// Which lists of `all` name a word, by the word.
fn index(all: &IndexMap<Vec<String>, Names>) -> HashMap<&str, Vec<usize>> {
    let mut out: HashMap<&str, Vec<usize>> = HashMap::new();
    for (n, list) in all.values().enumerate() {
        list.iter().for_each(|w| out.entry(w).or_default().push(n));
    }
    out
}

impl Classes {
    fn new(current: &Setup, next: &Setup, kin: &Kin, lists: &Lists) -> Classes {
        let of = |s: &Setup| s.apps.keys().chain(s.prefs.filter.apps.keys()).cloned().collect::<BTreeSet<_>>();
        let routed = &of(current) | &of(next);
        let in_lists = index(&lists.apps);
        let named: BTreeSet<&str> = in_lists.keys().copied().chain(routed.iter().map(String::as_str)).collect();
        let numbered = |n: usize| if n == 0 { String::new() } else { n.to_string() };
        let other = fresh(|n| format!("unbraid.check.other{}", numbered(n)), |k| named.contains(k));
        let groups: IndexSet<Vec<String>> =
            [vec![other], vec![]].into_iter().chain(named.iter().map(|k| kin.group(k))).collect();
        let sig = |g: &Vec<String>| {
            let of = g.iter().filter_map(|k| in_lists.get(k.as_str())).flatten().copied();
            (g.is_empty(), of.collect::<BTreeSet<usize>>())
        };
        let lead = |g: &Vec<String>| {
            let own = kin.lead(g, current).or(kin.lead(g, next)).or(g.iter().find(|k| routed.contains(*k)));
            own.cloned()
        };
        let program =
            |c: Vec<Vec<String>>| (Program::new(c[0].iter().cloned().collect()), c.iter().filter_map(lead).collect());
        let mut programs: Vec<_> = classes(groups, sig).into_iter().map(program).collect();
        programs.push((Program::ping(), vec![]));

        let (exact, under, below) = (index(&lists.exact), index(&lists.under), index(&lists.below));
        // A name under a rule's name meets the same rules as that name, but where a rule is for the name alone or only for
        // those under it: there one is walked too.
        let inner = exact.keys().filter(|n| endings(n).any(|e| under.contains_key(e))).chain(below.keys());
        let inner: Vec<String> = inner.map(|n| format!("unbraid-check.{n}")).collect();
        let named = exact.keys().chain(under.keys()).chain(below.keys()).copied();
        let roots: BTreeSet<&str> = named.chain(inner.iter().map(String::as_str)).collect();
        let example = |n| if n == 0 { "unbraid-check.example".into() } else { format!("unbraid-check-{n}.t{n}") };
        let top = fresh(example, |n| endings(n).any(|e| roots.contains(e)));
        let sig = |n: &&str| {
            let suffixes: BTreeSet<usize> = endings(n).filter_map(|e| under.get(e)).flatten().copied().collect();
            let inside: BTreeSet<usize> = endings(n).skip(1).filter_map(|e| below.get(e)).flatten().copied().collect();
            (exact.get(n).cloned().unwrap_or_default(), suffixes, inside)
        };
        let of_names = classes([&*top].into_iter().chain(roots), sig)
            .into_iter()
            .map(|c| Named { name: Some(c[0].into()), members: c.into_iter().map(String::from).collect() });
        let names = [Named { name: None, members: vec![] }].into_iter().chain(of_names).collect();

        let listed: IndexSet<&String> = lists.types.values().flat_map(|l| l.iter()).collect();
        let odd = fresh(
            |n| format!("{}{}", ["TXT", "NULL", "CAA", "NAPTR"][n % 4], numbered(n / 4)),
            |t| listed.iter().any(|l| *l == t),
        );
        let sig = |t: &String| lists.types.values().map(|l| l.contains(t)).collect::<Vec<_>>();
        let of_types = classes(listed.into_iter().cloned().chain(["HTTPS".into(), odd]), sig);
        let types = of_types.into_iter().map(|mut c| c.swap_remove(0)).filter(|t| sig(t) != sig(&"A".into())).collect();
        Classes { programs, names, top, types }
    }
}

/// One address between every two range boundaries, those alike everywhere once; [`PUBLIC`] first. None when `budget` can't
/// pay for sorting them.
fn places(all: &[&Config], owners: &Owners, lists: &Lists, budget: &mut Budget) -> Option<Vec<Place>> {
    let ranges = |of: fn(&Config) -> &Vec<String>| Ranges::new(all.iter().flat_map(|c| of(c)));
    let (home, local) = (ranges(|c| &c.home), ranges(|c| &c.local));
    let pool = compiler::fake_ranges();
    let public = ipv4(PUBLIC).expect("an address");
    let written = lists.ranges.keys().flatten().collect::<HashSet<_>>();
    let edges = written.into_iter().chain(&pool).filter_map(|c| ipv4(c)).chain([public, (0, 0)]).map(bounds);
    let edges: BTreeSet<u64> = edges.flat_map(|(from, to)| [from, to]).collect();
    // Paid before it is done: every address against every range list.
    if !budget.take(edges.len() * (lists.ranges.len() + owners.networks.len() + 1)) {
        return None;
    }
    // The stand-in pool (a benchmark range) is no real destination: only lookups' stand-ins point there.
    let pool = Ranges::new(&pool);
    let edges: Vec<u64> = edges.into_iter().collect();
    let between = edges.windows(2).map(|w| if w[1] - w[0] > 2 { w[0] + 1 } else { w[0] }).filter(|ip| !pool.has(*ip));
    let place = |ip: u64| {
        let near = || home.has(ip).then_some(Who::Home).or_else(|| local.has(ip).then_some(Who::Local));
        Place { ip, of: owners.network(ip).or_else(near) }
    };
    let own = [public.0].into_iter().chain(between).map(place);
    let sig = |p: &Place| {
        let of = p.of.as_ref().map(|w| format!("{w:?}"));
        (of, lists.ranges.values().map(|r| r.has(p.ip)).collect::<Vec<_>>())
    };
    Some(classes(own, sig).into_iter().map(|mut c| c.swap_remove(0)).collect())
}

/// Adds what `d` loses, for `phase` (0: now, 1: once a waiting route has its config).
fn say(found: &mut Found, phase: usize, who: BTreeSet<Who>, l: Loss) {
    let to = if phase == 0 { &mut found.losses } else { &mut found.later };
    for w in who {
        to.entry(w).or_default().insert(l);
    }
}

/// What restoring `next` over `current` makes weaker, class by class, in every situation; none when a config can't be built
/// or walked. Paid from `budget`: what it can't pay for is left out and [`Found::cut`] set.
fn found(current: &Setup, next: &Setup, kin: &Kin, budget: &mut Budget, nb_nets: &NbNets) -> Option<Found> {
    let both = [current, next];
    let cut = |f: Found| Some(Found { cut: true, ..f });
    // Too large to hold and walk, or more app choices than are checked: said so before anything is built.
    let many = |s: &&Setup| s.apps.len().max(s.prefs.filter.apps.len()) > MAX_APPS || size(s, nb_nets) > MAX_ENTRIES;
    let mut found = Found::default();
    if both.iter().any(many) {
        return cut(found);
    }
    let waits = |s: &&Setup| s.routes.iter().any(|r| s.needs_config(r).is_some());
    let phases: &[bool] = if both.iter().any(waits) { &[false, true] } else { &[false] };
    let sits = situations(current, next, nb_nets);
    // One situation at a time, so only its configs are held.
    for at in &sits {
        if !budget.take(phases.len() * (size(current, nb_nets) + size(next, nb_nets)) as usize) {
            return cut(found);
        }
        let mut lists = Lists::default();
        let mut sides: Vec<[Config; 2]> = vec![];
        for given in phases {
            sides.push([compile(current, kin, *given, at, &mut lists)?, compile(next, kin, *given, at, &mut lists)?]);
        }
        let all: Vec<&Config> = sides.iter().flatten().collect();
        let owners = Owners::new(current, next, &sits, at);
        let place = |m: &str, home: bool| owners.name(m, home);
        let classes = Classes::new(current, next, kin, &lists);
        let Some(places) = places(&all, &owners, &lists, budget) else { return cut(found) };
        // UDP goes as TCP does but where an exit carries TCP only.
        let udp = all.iter().any(|c| !c.tcp_only.is_empty());
        let mut default: Option<(Vec<Duo>, Vec<Vec<Duo>>)> = None;
        for (program, apps) in &classes.programs {
            // Paid before it is done: the rules this program can meet, times every walk it may take.
            if !budget.take(all.iter().map(|c| c.dns.len() + c.route.len()).sum()) {
                return cut(found);
            }
            let views: Vec<[View; 2]> = sides.iter().map(|s| [s[0].seen_by(program), s[1].seen_by(program)]).collect();
            let met: usize = views.iter().flatten().map(|v| v.dns.len() + v.route.len()).sum();
            let nets: &[&str] = if program.ping {
                &["icmp"]
            } else if udp {
                &["tcp", "udp"]
            } else {
                &["tcp"]
            };
            let names: &[Named] = if program.ping { &classes.names[..1] } else { &classes.names };
            // Each name by each way to each address, once more where a network gives it, and its lookups.
            let cost = |n: usize| met * n * ((nets.len() + 1) * (1 + places.len()) + classes.types.len());
            let mut names = names;
            if !budget.take(cost(names.len())) {
                // Beyond the budget an app meets only its own traffic, and the check says so.
                found.cut = true;
                names = &names[..names.len().min(2)];
                if !budget.take(cost(names.len())) {
                    return Some(found);
                }
            }
            let mut answered = |d: &Duo| {
                if let Some(p) = d.was.asked.as_ref().filter(|_| d.was.out.resolver == Some(Resolver::Provider)) {
                    let gone = d.was.out.blocks.difference(&d.now.out.blocks).copied();
                    let by = p.provider.clone().expect("a provider's own blocking");
                    found.answered.entry(by).or_default().extend(gone);
                }
            };
            // Now, and once the routes waiting for their config get it: two comparisons, each on its own.
            let mut duos = |lookup: bool, f: &dyn Fn(&View) -> Step| -> Vec<Duo> {
                let each = views.iter().map(|[was, now]| {
                    let (was, now) = (f(was), f(now));
                    let d = Duo { losses: losses(&was.out, &now.out, lookup), was, now };
                    answered(&d);
                    d
                });
                each.collect()
            };
            let public = places[0].ip;
            let first = if program.ping { None } else { Some(classes.top.as_str()) };
            let at_first = To { name: first, given: false, ip: public, net: nets[0] };
            let own = duos(false, &|v| v.walk(&at_first, &Cell::new(false)));
            let given = |v: &View| v.walk(&To { given: true, ..at_first }, &Cell::new(false));
            let own_given = duos(false, &given).swap_remove(0);
            let asks = if program.ping { &[][..] } else { &classes.types[..] };
            let own_asks: Vec<Vec<Duo>> =
                asks.iter().map(|q| duos(true, &|v| v.lookup(&classes.top, false, q))).collect();
            // Every other class of this program, with what its own traffic of that kind does.
            let mut others: Vec<(&Named, Option<&Place>, Vec<Duo>, usize)> = vec![];
            let mut networks: Vec<(&Named, &Place, Duo)> = vec![];
            for n in names {
                let name = n.name.as_deref();
                for net in nets {
                    let touched = Cell::new(false);
                    let to = To { name, given: false, ip: public, net };
                    let one = duos(false, &|v| v.walk(&to, &touched));
                    for (k, p) in places.iter().enumerate() {
                        if k == 0 && *net == nets[0] && name == first {
                            continue;
                        }
                        let d = if k == 0 || !touched.get() {
                            one.clone()
                        } else {
                            duos(false, &|v| v.walk(&To { ip: p.ip, ..to }, &touched))
                        };
                        if d.iter().any(|d| !d.losses.is_empty()) {
                            others.push((n, Some(p), d, usize::MAX));
                        }
                    }
                }
                if name.is_some() && name != first {
                    for (k, q) in asks.iter().enumerate() {
                        let d = duos(true, &|v| v.lookup(name.expect("a name"), false, q));
                        others.push((n, None, d, k));
                    }
                }
                if name.is_some() {
                    let touched = Cell::new(false);
                    for (k, p) in places.iter().enumerate() {
                        if k > 0 && !touched.get() {
                            break;
                        }
                        let to = To { name, given: true, ip: p.ip, net: nets[0] };
                        let d = duos(false, &|v| v.walk(&to, &touched)).swap_remove(0);
                        if !d.losses.is_empty() {
                            networks.push((n, p, d));
                        }
                    }
                }
            }
            let entities = |own: &[Duo], default: Option<&Vec<Duo>>| -> Vec<BTreeSet<Who>> {
                own.iter().enumerate().map(|(i, d)| entity(program, apps, d, default.map(|x| &x[i]))).collect()
            };
            let pe = entities(&own, default.as_ref().map(|d| &d.0));
            let pe_asks: Vec<Vec<BTreeSet<Who>>> =
                own_asks.iter().enumerate().map(|(k, own)| entities(own, default.as_ref().map(|d| &d.1[k]))).collect();
            for (own, pe) in [(&own, &pe)].into_iter().chain(own_asks.iter().zip(&pe_asks)) {
                for (i, d) in own.iter().enumerate() {
                    d.losses.iter().for_each(|l| say(&mut found, i, pe[i].clone(), *l));
                }
            }
            for (n, p, d, ask) in others {
                let (own, pe) = own_asks.get(ask).zip(pe_asks.get(ask)).unwrap_or((&own, &pe));
                for (i, d) in d.iter().enumerate() {
                    for l in &d.losses {
                        let who = who(n, p, d, &own[i], &pe[i], &place, *l);
                        let left = *l == Loss::ToDirect && !d.losses.contains(&Loss::Unblocked);
                        found.left_home |= i == 0 && left && who.contains(&Who::Home);
                        say(&mut found, i, who, *l);
                    }
                }
            }
            for (n, p, d) in networks {
                for l in &d.losses {
                    for w in who(n, Some(p), &d, &own_given, &BTreeSet::new(), &place, *l) {
                        found.given.entry(w).or_default().insert(*l);
                    }
                }
            }
            if default.is_none() {
                default = Some((own, own_asks));
            }
        }
    }
    Some(found)
}

// ---- in sentences ----------------------------------------------------------------------------------------------------

/// A sentence, and what it is said for when it comes from the walk.
#[derive(Clone, Debug, PartialEq)]
struct Note {
    text: String,
    who: BTreeSet<Who>,
}

fn note(text: impl Into<String>) -> Note {
    Note { text: text.into(), who: BTreeSet::new() }
}

/// What restoring `next` over `current` makes weaker, in a few sentences. `one`: the keys of the apps that run as one
/// program with an app, the one that leads first ([`crate::apps::sharing`]). `nb_nets`: the networks NetBird reported.
/// Slow for a large setup.
pub fn notes(current: &Setup, next: &Setup, one: &dyn Fn(&str) -> Vec<String>, nb_nets: &NbNets) -> Vec<String> {
    check(current, next, one, &mut Budget::default(), nb_nets).into_iter().map(|n| n.text).collect()
}

/// What the computer runs on a network of `kind` after `s`: the setup the switch by network makes of it there. A
/// provider's connection limit is not known here.
fn on(s: &Setup, kind: &str) -> Setup {
    match s.on_net.get(kind) {
        Some(name) if auto_switch::decide(s, name, |_, _| false) == Switch::Switch => s.use_keeping(name, PREVIOUS),
        _ => s.clone(),
    }
}

const NAMELESS: &str = "with no visible name";

/// Every other pair of setups the computer can run after the restore without asking, each with the sentence that says when:
/// after any order of networks, what the switch by network makes of the setup before; then each ready profile both have by
/// name, picked by hand.
fn pairs(current: &Setup, next: &Setup) -> Vec<(String, Setup, Setup)> {
    let start = (current.clone(), next.clone());
    let mut reached: Vec<((Setup, Setup), Vec<&str>)> = vec![(start.clone(), vec![])];
    let mut queue = VecDeque::from([0]);
    // Each switch takes a saved profile, so few setups are reached; the bound only guards that.
    while let Some(at) = queue.pop_front().filter(|_| reached.len() < 64) {
        for kind in [CABLE, WIFI] {
            let ((a, b), way) = &reached[at];
            let pair = (on(a, kind), on(b, kind));
            if !reached.iter().any(|(p, _)| *p == pair) {
                let way = way.iter().copied().chain([kind]).collect();
                queue.push_back(reached.len());
                reached.push((pair, way));
            }
        }
    }
    let place = |kind: &&str| if *kind == WIFI { "Wi-Fi" } else { "a cable" };
    let runs = |s: &Setup, or: &str| match &s.profile {
        Some(p) => format!("the profile {}", label(p, NAMELESS)),
        None => or.to_string(),
    };
    let mut seen = vec![start];
    let mut out = vec![];
    for (pair, way) in reached {
        if pair.0 == pair.1 || seen.contains(&pair) {
            continue;
        }
        let (was, now) = (runs(&pair.0, "your current setup"), runs(&pair.1, "the restored setup"));
        let what = if was == now {
            format!("the restored {}", now.trim_start_matches("the "))
        } else {
            format!("{now} instead of {was}")
        };
        let way: Vec<&str> = way.iter().rev().map(place).collect();
        let when = format!("On {} unbraid runs {what}. Compared with now there:", way.join(" after "));
        out.push((when, pair.0.clone(), pair.1.clone()));
        seen.push(pair);
    }
    let ready = |s: &Setup, name: &str| s.profiles.iter().any(|p| p.name == name && p.ready());
    for p in current.profiles.iter().filter(|p| p.ready() && ready(next, &p.name)) {
        let pair = (current.view_as(Some(&p.name)), next.view_as(Some(&p.name)));
        if pair.0 != pair.1 && !seen.contains(&pair) {
            let name = label(&p.name, NAMELESS);
            let when = format!("When you switch to the profile {name}, compared with {name} now:");
            out.push((when, pair.0.clone(), pair.1.clone()));
            seen.push(pair);
        }
    }
    out
}

/// [`notes`], paid from one `budget`: settings that are not per connection compared directly, then what each connection
/// gets, then the same for every other pair of setups the computer can run, under the sentence that says when.
fn check(
    current: &Setup,
    next: &Setup,
    one: &dyn Fn(&str) -> Vec<String>,
    budget: &mut Budget,
    nb_nets: &NbNets,
) -> Vec<Note> {
    let mut out = vec![];
    let (was, now) = (current.prefs.filter.servers(), next.prefs.filter.servers());
    let off = !was.is_empty() && now.is_empty();
    if !now.is_empty() && was != now {
        let names = list(&now.iter().map(filter_name).collect::<Vec<_>>());
        let what = if was.is_empty() { "is added:" } else { "changes to" };
        out.push(note(format!("The DNS filter {what} {names}.")));
    }
    // More app choices than are checked: said below.
    let kin = if current.untouched() { None } else { Kin::of([current, next], one) };
    let moved = |a: &Setup, b: &Setup| kin.as_ref().map(|k| moved_exits(a, b, k)).unwrap_or_default();
    let changes = exit_changes(current, next).into_iter().chain(moved_routes(current, next));
    let changes = changes.chain(moved(current, next)).chain(rule_changes(current, next));
    out.extend(changes.map(note));
    let wifi = wifi_note(current, next).map(note);
    let mut first = vec![];
    // A new install's placeholder isn't the user's: there is no traffic to compare.
    if current.untouched() {
        first.extend(off.then(|| note(FILTER_OFF)));
        return first.into_iter().chain(out).chain(wifi).collect();
    }
    let mut found = |a: &Setup, b: &Setup| match &kin {
        Some(kin) => found(a, b, kin, budget, nb_nets),
        None => Some(Found { cut: true, ..Found::default() }),
    };
    let own = found(current, next);
    let others: Vec<_> = pairs(current, next).into_iter().map(|(when, a, b)| (when, found(&a, &b), a, b)).collect();
    // A provider's blocking is said where it answered traffic, in any of the setups compared.
    let mut answered: BTreeMap<String, BTreeSet<&str>> = BTreeMap::new();
    let every = || [&own].into_iter().chain(others.iter().map(|(_, f, ..)| f)).flatten();
    for (p, gone) in every().flat_map(|f| &f.answered) {
        answered.entry(p.clone()).or_default().extend(gone);
    }
    let cut = every().any(|f| f.cut);
    out.extend(provider_weakens(current, next, &answered).into_iter().map(note));
    let traffic = |f: &Option<Found>, s: &Setup| match f {
        Some(f) => traffic_notes(f, s, off),
        None => off.then(|| note(FILTER_OFF)).into_iter().chain([note(UNKNOWN)]).collect(),
    };
    let (is_off, said): (Vec<Note>, Vec<Note>) = traffic(&own, current).into_iter().partition(|n| n.text == FILTER_OFF);
    first.extend(is_off);
    out.extend(said.into_iter().chain(way_changes(current, next)));
    for (when, f, a, b) in &others {
        let said = traffic(f, a).into_iter().filter(|n| n.text != FILTER_OFF);
        let said: Vec<Note> = moved(a, b).into_iter().map(note).chain(said).chain(way_changes(a, b)).collect();
        if !said.is_empty() {
            out.push(note(when));
            out.extend(said);
        }
    }
    out.extend(wifi);
    out.extend(cut.then(|| note(CUT)));
    first.into_iter().chain(out).collect()
}

/// What stays a VPN route by the exits, but hides less: a default that a proxy on this computer carries now, and routes in
/// use that no longer go through another one first, or would go through a proxy there.
fn way_changes(current: &Setup, next: &Setup) -> Vec<Note> {
    let proxy = |s: &Setup| s.route(Some(&s.default_route)).map(|r| r.socks5.is_some());
    let to_proxy = proxy(current) == Some(false) && proxy(next) == Some(true);
    let mut out: Vec<Note> = to_proxy
        .then(|| note("The default route goes to a proxy on this computer instead of a VPN."))
        .into_iter()
        .collect();
    let hopped = |id: &str| current.route(Some(id)).is_some_and(|r| r.via.is_some());
    let straight: Vec<String> = next
        .active_routes()
        .into_iter()
        .filter(|r| r.via.is_none() && hopped(&r.id))
        .map(|r| label(&r.name(), "a route with no visible name"))
        .collect();
    if !straight.is_empty() {
        let (go, its) = if straight.len() == 1 { ("goes", "its server sees") } else { ("go", "their servers see") };
        let names = list(&straight);
        out.push(note(format!("{names} no longer {go} through another route first (Via), so {its} your own address.")));
    }
    // The first hop was a VPN: a route whose Via worked, through anything but a proxy.
    let first =
        |s: &Setup, id: &str| s.route(Some(id)).and_then(|r| s.route(r.via.as_deref())).map(|e| e.socks5.is_some());
    let by_vpn = |r: &&Route| {
        let was = current.route(Some(&r.id));
        first(current, &r.id) == Some(false) && was.is_some_and(|r| current.via_problem(r).is_none())
    };
    let to_proxy: Vec<String> = next
        .active_routes()
        .into_iter()
        .filter(|r| first(next, &r.id) == Some(true))
        .filter(by_vpn)
        .map(|r| label(&r.name(), "a route with no visible name"))
        .collect();
    if !to_proxy.is_empty() {
        let them = if to_proxy.len() == 1 { "it" } else { "them" };
        out.push(note(format!(
            "{} would go through a proxy on this computer first (Via) instead of a VPN. unbraid can't do that, so what \
             uses {them} will be blocked.",
            list(&to_proxy)
        )));
    }
    out
}

/// What a restore does to the rules by Wi-Fi name: how many it sets, or that they stop; never a network's name, as no
/// network is walked here. None when they are as they are now.
fn wifi_note(current: &Setup, next: &Setup) -> Option<String> {
    if current.on_wifi == next.on_wifi {
        return None;
    }
    if next.on_wifi.is_empty() {
        return Some("This restore turns off switching profiles by Wi-Fi name.".into());
    }
    let networks = count(next.on_wifi.len(), "Wi-Fi network");
    Some(format!(
        "This restore sets profiles for {networks} by name. What changes on those networks isn't checked here."
    ))
}

/// The host of "host:port" or "host:port/network".
fn host_of(remote: &str) -> &str {
    let r = remote.split('/').next().unwrap_or(remote);
    r.rsplit_once(':').map_or(r, |(host, _)| host).trim_matches(['[', ']'])
}

/// A host or name as a sentence shows it: without invisible characters, and at most 60, its end kept (where names differ
/// most).
fn shown(s: &str) -> String {
    let s = &safe(s, usize::MAX);
    let n = s.chars().count();
    if n <= 60 { s.into() } else { format!("…{}", s.chars().skip(n - 59).collect::<String>()) }
}

/// A filter server as a sentence names it: your own by its address, NextDNS by its profile, a public one by its name.
fn filter_name(d: &Dns) -> String {
    match d.id.as_str() {
        OWN => shown(&d.ip),
        "nextdns" => format!("NextDNS profile {}", d.path.as_deref().unwrap_or("").trim_start_matches('/')),
        _ => d.name.clone(),
    }
}

/// How an exit makes sure of the server it reaches, beyond its address and key.
#[derive(PartialEq)]
enum Trust {
    Ovpn(OvpnTrust),
    /// The certificates a FortiGate may show; none = any the computer's authorities signed.
    Forti(BTreeSet<String>),
}

#[derive(PartialEq)]
struct OvpnTrust {
    authorities: BTreeSet<String>,
    fingerprints: BTreeSet<String>,
    name: Option<String>,
    name_type: Option<String>,
    key_usage: BTreeSet<String>,
    needs_key_usage: bool,
    extended_usage: String,
    netscape_type: Option<String>,
    chain_profile: Option<String>,
}

/// One exit the user set up: its key (a server's or route's id), name, where it connects, the DNS servers it sets and how
/// it knows its server.
struct Exit {
    key: String,
    name: String,
    host: Option<String>,
    remotes: Vec<String>,
    peer: Option<String>,
    dns: Vec<String>,
    trust: Option<Trust>,
    proxy: bool,
}

/// The names of extended key usages that the verifier takes for their number.
const USAGES: [(&str, &str); 16] = [
    ("server", "1.3.6.1.5.5.7.3.1"),
    ("TLS Web Server Authentication", "1.3.6.1.5.5.7.3.1"),
    ("client", "1.3.6.1.5.5.7.3.2"),
    ("TLS Web Client Authentication", "1.3.6.1.5.5.7.3.2"),
    ("Code Signing", "1.3.6.1.5.5.7.3.3"),
    ("E-mail Protection", "1.3.6.1.5.5.7.3.4"),
    ("IPSec End System", "1.3.6.1.5.5.7.3.5"),
    ("IPSec Tunnel", "1.3.6.1.5.5.7.3.6"),
    ("IPSec User", "1.3.6.1.5.5.7.3.7"),
    ("Time Stamping", "1.3.6.1.5.5.7.3.8"),
    ("OCSP Signing", "1.3.6.1.5.5.7.3.9"),
    ("Any Extended Key Usage", "2.5.29.37.0"),
    ("Microsoft Individual Code Signing", "1.3.6.1.4.1.311.2.1.21"),
    ("Microsoft Commercial Code Signing", "1.3.6.1.4.1.311.2.1.22"),
    ("Microsoft Server Gated Crypto", "1.3.6.1.4.1.311.10.3.3"),
    ("Netscape Server Gated Crypto", "2.16.840.1.113730.4.1"),
];

/// The certificates in `pem`, however their lines are cut.
fn authorities(pem: &str) -> BTreeSet<String> {
    let certs = manual::pem_sections(pem).into_iter().filter(|c| c.starts_with("-----BEGIN CERTIFICATE-----"));
    let body = |c: &str| {
        let inner = c.strip_prefix("-----BEGIN CERTIFICATE-----")?.strip_suffix("-----END CERTIFICATE-----")?;
        BASE64_STANDARD.decode(inner.split_whitespace().collect::<String>()).ok()
    };
    // An older import may have kept a malformed one: compared as it is written.
    certs.map(|c| body(c).map_or_else(|| c.into(), |der| BASE64_STANDARD.encode(Sha256::digest(der)))).collect()
}

/// A key usage list as the verifier reads it: hexadecimal masks, any one of which is enough.
fn key_usage(values: &[String]) -> BTreeSet<String> {
    let hex: Vec<String> = values.iter().map(|v| v.to_lowercase().trim_start_matches('0').to_string()).collect();
    // A prefixed or overflowing value keeps the endpoint from starting.
    if hex.iter().any(|v| v.contains('x') || v.len() > 16) {
        return ["invalid".to_string()].into();
    }
    // The verifier turns its check off on a leading zero.
    if hex.first().is_none_or(String::is_empty) {
        return BTreeSet::new();
    }
    // It checks eight bits. A mask outside them can never match.
    let masks: BTreeSet<u8> = hex.iter().filter_map(|v| u8::from_str_radix(v, 16).ok()).filter(|m| *m > 0).collect();
    if masks.is_empty() {
        return ["unmatchable".to_string()].into();
    }
    let narrowest = masks.iter().filter(|m| !masks.iter().any(|o| o != *m && *m & o == *o));
    narrowest.map(|m| format!("{m:x}")).collect()
}

/// Only what admits a server's certificate; the compiled endpoint has already settled repeated directives.
fn ovpn_trust(tls: &Value) -> OvpnTrust {
    let text = |k: &str| tls[k].as_str().map(String::from);
    let fingerprints: BTreeSet<String> = strings(&tls["peer_fingerprint"]).into_iter().collect();
    let key_usage = key_usage(&strings(&tls["remote_certificate_ku"]));
    let eku = text("remote_certificate_eku");
    let role = text("remote_certificate_tls").or(eku.is_none().then(|| "server".into()));
    let usage = eku.or(role.clone()).unwrap_or_default();
    let number = |part: &str| part.parse::<u64>().map_or(part.to_string(), |n| n.to_string());
    let extended_usage = match USAGES.iter().find(|(name, _)| *name == usage) {
        Some((_, oid)) => oid.to_string(),
        None => usage.split('.').map(number).collect::<Vec<_>>().join("."),
    };
    let certificate = text("certificate");
    let pinned_only = certificate.is_none() && !fingerprints.is_empty();
    OvpnTrust {
        authorities: authorities(certificate.as_deref().unwrap_or("")),
        fingerprints,
        name: text("server_name"),
        name_type: text("server_name_type"),
        needs_key_usage: role.is_some() || !key_usage.is_empty(),
        key_usage,
        extended_usage,
        netscape_type: text("ns_certificate_type"),
        chain_profile: (!pinned_only).then(|| text("certificate_profile").unwrap_or_else(|| "legacy".into())),
    }
}

/// Every remote the engine may pick for `p`, with the port and protocol it gets, and how it knows the server.
fn ovpn_exit(p: &OvpnProfile) -> (Vec<String>, Option<Trust>) {
    let Ok(e) = manual::ovpn_endpoint("check", p) else { return (vec![], None) };
    let e = Value::Object(e);
    let remote = |s: &Value| {
        let text = |k: &str| s[k].as_str().unwrap_or("").to_string();
        format!("{}:{}/{}", text("server"), s["server_port"], text("network"))
    };
    let remotes = match e["servers"].as_array() {
        Some(all) => all.iter().map(remote).collect(),
        None => vec![remote(&e)],
    };
    (remotes, e.get("tls").map(|tls| Trust::Ovpn(ovpn_trust(tls))))
}

fn exit(key: String, v: &OwnServer) -> Exit {
    let mut x = Exit {
        key,
        name: v.name(),
        host: None,
        remotes: vec![],
        peer: None,
        dns: vec![],
        trust: None,
        proxy: v.socks5.is_some(),
    };
    if let Some(w) = &v.wg {
        (x.remotes, x.peer, x.dns) = (vec![w.endpoint.clone()], Some(w.public_key.clone()), w.dns.clone());
    } else if let Some(s) = &v.ss {
        x.remotes = vec![format!("{}:{}", s.server, s.port)];
    } else if let Some(p) = &v.ovpn {
        (x.remotes, x.trust) = ovpn_exit(p);
    } else if let Some(f) = &v.forti {
        x.remotes = fortinet::gateway(&f.gateway).map(|(host, port)| format!("{host}:{port}")).into_iter().collect();
        x.trust = Some(Trust::Forti(f.trusted_cert.iter().cloned().collect()));
    } else if let Some(p) = &v.socks5 {
        (x.remotes, x.peer) = (vec![format!("127.0.0.1:{}", p.port)], p.program.clone());
    }
    x.remotes.iter_mut().for_each(|r| *r = r.to_lowercase());
    x.host = x.remotes.first().map(|r| host_of(r).to_string());
    x
}

/// Every own server, every route through one (it runs its own copy) and the home tunnel; none waiting for its config.
fn exits(s: &Setup) -> Vec<Exit> {
    let servers = s.servers.iter().filter(|v| !v.keyless).map(|v| exit(format!("s:{}", v.id), v));
    let own = s.routes.iter().filter(|r| r.own_server() && s.needs_config(r).is_none());
    let own = own.map(|r| exit(format!("r:{}", r.id), &r.server()));
    let home = s.home.wg.iter().map(|w| {
        let v = OwnServer {
            id: String::new(),
            wg: Some(w.clone()),
            ovpn: None,
            ss: None,
            forti: None,
            socks5: None,
            keyless: false,
        };
        exit("home".into(), &v)
    });
    servers.chain(own).chain(home).collect()
}

/// An own server, a route through one or the home tunnel that keeps its id or name but connects to another host, port,
/// server or key, knows its server otherwise, or sets other DNS servers: a familiar name is no sign the traffic goes where
/// it went. Hosts are compared whole and shortened only to be shown; never a key.
fn exit_changes(current: &Setup, next: &Setup) -> IndexSet<String> {
    let was = exits(current);
    let mut out = IndexSet::new();
    for n in exits(next) {
        let home = n.key == "home";
        let host = n.host.as_deref().map(shown).unwrap_or_default();
        let named = |c: &&Exit| !home && c.key != "home" && c.name == n.name;
        let Some(c) = was.iter().find(|c| c.key == n.key).or_else(|| was.iter().find(named)) else {
            if home {
                out.insert(format!("Your home WireGuard is added and connects to {host}."));
            }
            continue;
        };
        let name = label(&n.name, "");
        let who = match () {
            _ if home => "Your home WireGuard".to_string(),
            _ if name.is_empty() => "An own server".into(),
            _ => format!("\"{}\"", shown(&name)),
        };
        let moved = n.host != c.host;
        if n.proxy && c.proxy {
            if n.remotes != c.remotes || n.peer != c.peer {
                out.insert(format!("{who} is another proxy on this computer now."));
            }
        } else if let Some(old) = c.host.as_deref().map(shown).filter(|old| moved && n.host.is_some() && *old != host) {
            out.insert(format!("{who} connects to {host} instead of {old}."));
        } else if moved || n.remotes != c.remotes || n.peer != c.peer {
            let other = n.remotes.iter().find(|r| !c.remotes.contains(r)).map(|r| shown(host_of(r)));
            out.insert(format!("{who} connects to another server at {}.", other.unwrap_or(host)));
        }
        match (&n.trust, &c.trust) {
            (Some(Trust::Ovpn(a)), Some(Trust::Ovpn(b))) if a != b => {
                out.insert(format!("{who} changes how it verifies the OpenVPN server's identity."));
            }
            (Some(Trust::Forti(a)), Some(Trust::Forti(b))) if a != b => {
                out.insert(format!("{who} changes which certificate it accepts from its FortiGate."));
            }
            _ => {}
        }
        if n.dns != c.dns {
            let servers: Vec<String> = n.dns.iter().map(|d| label(&shown(d), "one with no visible name")).collect();
            out.insert(if servers.is_empty() {
                format!("{who} no longer sets its own DNS servers.")
            } else {
                format!("{who} uses other DNS servers: {}.", servers.join(", "))
            });
        }
    }
    out
}

/// Whether two Tailscale exit nodes, as addresses or names, can't be one device. An address and a name may be.
fn other_device(a: &str, b: &str) -> bool {
    match (ipv4(a), ipv4(b)) {
        (Some(a), Some(b)) => a != b,
        (None, None) => !a.contains(':') && !b.contains(':') && !same_name(a, b),
        _ => false,
    }
}

/// Whether two device names are one, whole or without their tailnet's.
fn same_name(a: &str, b: &str) -> bool {
    let first = |n: &str| n.split('.').next().unwrap_or(n).to_lowercase();
    first(a) == first(b)
}

/// The Tailscale or NetBird device route `r` exits through: its address or network ID, and the name it was picked by.
fn device(r: &Route) -> (&str, Option<&str>) {
    match &r.ts_exit {
        Some(ip) => (ip, r.ts_name.as_deref()),
        None => (r.nb_exit.as_deref().unwrap_or(""), r.nb_name.as_deref()),
    }
}

/// "box instead of nas": each device by its name, or by its address or ID when the names look the same.
fn devices(was: &Route, now: &Route) -> String {
    let id = |r: &Route| label(&shown(device(r).0), "one with no visible name");
    let named = |r: &Route| label(&shown(device(r).1.unwrap_or("")), &id(r));
    let (from, to) = (named(was), named(now));
    let (from, to) = if from == to { (id(was), id(now)) } else { (from, to) };
    format!("{to} instead of {from}")
}

/// Each route that keeps its id but goes out through another Tailscale or NetBird device: the same tunnel either way, so
/// the walk sees no change. Said once: every profile's setup has all the routes.
fn moved_routes(current: &Setup, next: &Setup) -> Vec<String> {
    let mut out = vec![];
    for n in next.routes.iter().filter(|r| r.mesh_exit()) {
        let Some(c) = current.route(Some(&n.id)).filter(|c| c.mesh_exit() && c.source() == n.source()) else {
            continue;
        };
        let ((was, was_name), (now, now_name)) = (device(c), device(n));
        // Saved by its address on one side and typed by its name on the other.
        let one = |ip: &str, name: Option<&str>, typed: &str| {
            ipv4(ip).is_some() && ipv4(typed).is_none() && name.is_some_and(|n| same_name(n, typed))
        };
        let same = if n.nb_exit.is_some() {
            was == now
        } else {
            was.eq_ignore_ascii_case(now) || one(was, was_name, now) || one(now, now_name, was)
        };
        if !same {
            let name = shown(&label(&n.name(), &n.source()));
            out.push(format!("\"{name}\" exits through another {} device: {}.", n.source(), devices(c, n)));
        }
    }
    out
}

/// The default, apps and websites that go out through one Tailscale or NetBird device and after the restore through
/// another, on a route with another id, as two computers' routes have: in one sentence for each network.
fn moved_exits(current: &Setup, next: &Setup, kin: &Kin) -> Vec<String> {
    // Each network has one device in use: a route on another is blocked, as is one with a Via.
    let exits = |s: &Setup| -> HashMap<String, Route> {
        let others = s.other_nodes();
        let used = s.active_routes().into_iter().filter(|r| r.mesh_exit() && r.via.is_none());
        used.filter(|r| !others.contains_key(&r.id)).map(|r| (r.id.clone(), r.clone())).collect()
    };
    let (before, after) = (exits(current), exits(next));
    let moved = |a: &str, b: &str| -> Option<(&Route, &Route)> {
        let (was, now) = (before.get(a)?, after.get(b)?);
        let other = match (&was.ts_exit, &now.ts_exit) {
            (Some(x), Some(y)) => other_device(x, y),
            (None, None) => was.nb_exit != now.nb_exit,
            _ => false,
        };
        (a != b && other).then_some((was, now))
    };
    let default = moved(&current.default_route, &next.default_route);
    // Apps of one program go by the route of the one that leads.
    let groups: IndexSet<Vec<String>> = current.apps.keys().chain(next.apps.keys()).map(|k| kin.group(k)).collect();
    let route = |s: &Setup, g: &[String]| kin.lead(g, s).map_or(s.default_route.clone(), |k| s.route_of(k));
    let apps: Vec<_> = groups.iter().filter_map(|g| moved(&route(current, g), &route(next, g))).collect();
    // A name under a domain of the tailnet's you allowed is the tailnet's to answer. Each other one goes by the closest rule.
    let was = sites::applied(current, current.home.ts_suffix_allowed.as_deref());
    let now = sites::applied(next, next.home.ts_suffix_allowed.as_deref());
    let names: IndexSet<&str> = was.keys().chain(now.keys()).copied().collect();
    let site = |name: &&str| {
        let closest = |rules: &IndexMap<&str, &str>| endings(name).find_map(|e| rules.get(e).map(|id| id.to_string()));
        moved(&closest(&was)?, &closest(&now)?)
    };
    let sites: Vec<_> = names.iter().filter_map(site).collect();
    let (mut out, mut said) = (vec![], IndexSet::new());
    for (from, to) in default.iter().chain(&apps).chain(&sites) {
        let network = from.source();
        if !said.insert(network.clone()) {
            continue;
        }
        let of = |all: &[(&Route, &Route)]| all.iter().filter(|(r, _)| r.source() == network).count();
        let (main, n, m) = (of(default.as_slice()), of(&apps), of(&sites));
        let mut what: Vec<String> = vec![];
        what.extend((main > 0).then(|| "The default route".into()));
        what.extend((n > 0).then(|| count(n, "app")));
        what.extend((m > 0).then(|| count(m, "website")));
        let exit = if main + n + m == 1 { "exits" } else { "exit" };
        out.push(format!("{} {exit} through another {network} device: {}.", list(&what), devices(from, to)));
    }
    out
}

/// The switches for the networks' own DNS rules, and your own rules added, removed, or answered by another server or sent
/// through another tunnel: a rule takes a name off every website and app rule, so a change of one moves traffic as a change
/// of a route does.
fn rule_changes(current: &Setup, next: &Setup) -> Vec<String> {
    let (was, now) = (&current.prefs.dns_rules, &next.prefs.dns_rules);
    let same = |rules: &[DnsRule], r: &DnsRule| rules.iter().find(|x| x.names == r.names).cloned();
    let names = |rules: &[DnsRule], keep: &dyn Fn(&DnsRule) -> bool| -> Option<(String, String)> {
        let names: Vec<&str> = rules.iter().filter(|r| keep(r)).map(|r| r.names.as_str()).collect();
        (!names.is_empty()).then(|| (count(names.len(), "DNS rule"), list(&names)))
    };
    let added = names(now, &|r| same(was, r).is_none()).map(|(n, l)| format!("{n} added for {l}."));
    let removed = names(was, &|r| same(now, r).is_none()).map(|(n, l)| format!("{n} removed: {l}."));
    let changed = names(now, &|r| same(was, r).is_some_and(|x| x != *r))
        .map(|(n, l)| format!("{n} answered by another server or through another tunnel now: {l}."));
    let switch = |is: fn(&Setup) -> bool, whose: &str| {
        let on = if is(next) { "on" } else { "off" };
        (is(current) != is(next)).then(|| format!("In Local names, \"Use your {whose} rules\" is turned {on}."))
    };
    let tailnet = switch(|s| s.prefs.tailnet_dns, "tailnet's");
    let netbird = switch(|s| s.prefs.netbird_dns, "NetBird network's");
    [tailnet, netbird, added, removed, changed].into_iter().flatten().collect()
}

/// Provider settings that block more, or choose more carefully, turned off for a provider `next` has routes on. A blocking
/// one only where that provider's blocking answered traffic before (`answered`: and what it no longer blocks).
fn provider_weakens(current: &Setup, next: &Setup, answered: &BTreeMap<String, BTreeSet<&str>>) -> Vec<String> {
    let mut out = vec![];
    let ids: BTreeSet<&str> = next.routes.iter().filter(|r| !r.imported()).map(|r| &*r.loc.provider).collect();
    for p in ids.into_iter().filter_map(providers::get) {
        let (id, defaults) = (p.id(), p.defaults());
        let on = |s: &Setup, k: &str| s.opt(id, k).as_deref() == Some("on");
        let off = |k: &str| defaults.contains_key(k) && on(current, k) && !on(next, k);
        if let Some(gone) = answered.get(id) {
            let extra = EXTRA.iter().filter(|(k, _)| off(k) && gone.contains(k)).map(|(_, what)| *what);
            let extra: Vec<&str> = extra.collect();
            if !extra.is_empty() {
                out.push(format!("{} stops blocking {}.", p.name(), list(&extra)));
            }
            let standard = |s: &Setup| s.opt(id, "list").as_ref() == defaults.get("list");
            if defaults.contains_key("list") && !standard(current) && standard(next) {
                out.push(format!("{}'s block list goes back to the standard one.", p.name()));
            }
        }
        if off("owned") {
            out.push(format!("{} no longer keeps to the servers it owns.", p.name()));
        }
        let hides = |s: &Setup| s.disguise(id).as_deref() == Some("shadowsocks");
        if id == "mullvad" && hides(current) && !hides(next) {
            out.push(
                "Mullvad stops using its Shadowsocks disguise, so networks that block VPNs can see its connections."
                    .into(),
            );
        }
    }
    out
}

/// How a loss is said of one thing and of several. [`Loss::Unblocked`] has sentences of its own.
const VERBS: [(Loss, &str, &str); 6] = [
    (Loss::ToDirect, "goes from a VPN route to Direct", "go from a VPN route to Direct"),
    (
        Loss::Lookups,
        "sends some DNS lookups Direct that don't go out Direct now",
        "send some DNS lookups Direct that don't go out Direct now",
    ),
    (Loss::Filter, "loses the DNS filter", "lose the DNS filter"),
    (
        Loss::ProviderBlocking,
        "loses the provider's ad and tracker blocking it has now",
        "lose the provider's ad and tracker blocking they have now",
    ),
    (
        Loss::Blocking,
        "gets DNS blocking that blocks fewer kinds of sites than now",
        "get DNS blocking that blocks fewer kinds of sites than now",
    ),
    (
        Loss::Udp,
        "sends UDP traffic through a VPN route, where it is refused now",
        "send UDP traffic through a VPN route, where it is refused now",
    ),
];

/// `who` as the subject of a sentence, and whether it reads as many: apps, websites and the like counted, the rest in their
/// own words.
fn subject(who: &BTreeSet<Who>) -> Option<(String, bool)> {
    let mut parts: Vec<(String, bool)> = vec![];
    let counted = |is: fn(&Who) -> bool, one: &str, many: &str| {
        let n = who.iter().filter(|w| is(w)).count();
        (n > 0).then(|| (format!("{n} {}", if n == 1 { one } else { many }), n > 1))
    };
    let named = |w: Who, text: &str, many| who.contains(&w).then(|| (text.to_string(), many));
    parts.extend(named(Who::Default, "the default route", false));
    parts.extend(counted(|w| matches!(w, Who::App(_)), "app", "apps"));
    parts.extend(counted(|w| matches!(w, Who::Site(_)), "website", "websites"));
    parts.extend(counted(
        |w| matches!(w, Who::Dest(_)),
        "domain or network you send through a route",
        "domains and networks you send through a route",
    ));
    parts.extend(counted(|w| matches!(w, Who::Rule(_)), "name your DNS rules answer", "names your DNS rules answer"));
    parts.extend(named(Who::NoApp, "traffic that can't be tied to an app", false));
    parts.extend(named(Who::SignIn, "Tailscale's sign-in pages", true));
    parts.extend(named(Who::Local, "the local network", false));
    parts.extend(named(Who::Home, "the home network", false));
    let many = parts.len() > 1 || parts.first()?.1;
    Some((list(&parts.into_iter().map(|(text, _)| text).collect::<Vec<_>>()), many))
}

/// "`before` `who` does it", where `verb` says it of one or of many; nothing when there is no one.
fn sentence(who: BTreeSet<Who>, before: &str, verb: impl Fn(bool) -> String) -> Option<Note> {
    let (subject, many) = subject(&who)?;
    let text = format!("{before}{subject} {}.", verb(many));
    let first = text.chars().next()?.to_uppercase();
    Some(Note { text: first.chain(text.chars().skip(1)).collect(), who })
}

/// What a network answers itself, said apart: it holds where the computer is on such a network.
const GIVEN: &str = "on a network that answers these names itself, ";
const AGAIN: &str = "once a server's config is added again, ";

/// The losses in sentences: for each kind of loss, one sentence for each kind of thing it is said for; then what gets
/// weaker only on a network that answers the names itself, and once a waiting route gets its config.
fn traffic_notes(found: &Found, current: &Setup, filter_off: bool) -> Vec<Note> {
    let mut out: Vec<Note> = vec![];
    // Each thing is said once, for the worst it loses.
    let with = |l: Loss| -> BTreeSet<Who> {
        let worst = |(_, lost): &(&Who, &BTreeSet<Loss>)| lost.first() == Some(&l);
        found.losses.iter().filter(worst).map(|(w, _)| w.clone()).collect()
    };
    let only =
        |of: &BTreeSet<Who>, is: &dyn Fn(&Who) -> bool| of.iter().filter(|w| is(w)).cloned().collect::<BTreeSet<_>>();
    let one = |w: Who, text: &str| Note { text: text.into(), who: [w].into() };
    let says = |who: BTreeSet<Who>, before: &str, l: Loss| {
        let (_, single, many) = VERBS.iter().find(|(x, ..)| *x == l)?;
        sentence(who, before, |several| if several { many } else { single }.to_string())
    };

    let mut direct = with(Loss::ToDirect);
    direct.extend(found.left_home.then_some(Who::Home));
    if direct.contains(&Who::Default) {
        let name = current.route(Some(&current.default_route)).map(|r| label(&r.name(), "a VPN"));
        let name = name.unwrap_or_else(|| "a VPN".into());
        out.push(one(Who::Default, &format!("The default route goes from {name} to Direct.")));
    }
    let apart = |w: &Who| matches!(w, Who::Default | Who::SignIn | Who::Home | Who::Local);
    out.extend(says(only(&direct, &|w| !apart(w)), "", Loss::ToDirect));
    for (w, text) in [
        (Who::SignIn, "While Tailscale waits for you to sign in, its sign-in pages go Direct."),
        (Who::Home, "Part of the home network goes Direct instead of through the home tunnel."),
        (Who::Local, "Apps can reach the local network again."),
    ] {
        out.extend(direct.contains(&w).then(|| one(w, text)));
    }

    // Refused now because its route waits for its server's config, rather than blocked by choice: said apart.
    let applied = sites::applied(current, None);
    let waits = |id: &str| current.route(Some(id)).is_some_and(|r| current.needs_config(r).is_some());
    let waiting = |w: &Who| match w {
        Who::Default => waits(&current.default_route),
        Who::App(k) => waits(&current.route_of(k)),
        Who::Site(name) => endings(name).find_map(|e| applied.get(e)).is_some_and(|id| waits(id)),
        Who::Dest(d) => current.with_destinations().iter().any(|r| r.destinations.contains(d) && waits(&r.id)),
        _ => false,
    };
    let opened = with(Loss::Unblocked);
    // Said Direct where it then leaves outside any VPN.
    let to_direct = |w: &Who| found.losses.get(w).is_some_and(|l| l.contains(&Loss::ToDirect));
    if opened.contains(&Who::Default) {
        let why = if waiting(&Who::Default) { ", because its route waits for a server's config" } else { "" };
        let goes = if to_direct(&Who::Default) { "goes out Direct" } else { "goes out" };
        let text = format!("The default route can't connect now{why}. After the restore its traffic {goes}.");
        out.push(one(Who::Default, &text));
    }
    let chosen: [fn(&Who) -> bool; 3] =
        [|w| matches!(w, Who::App(_)), |w| matches!(w, Who::Site(_)), |w| matches!(w, Who::Dest(_))];
    for is in chosen {
        for gone in [true, false] {
            let who = only(&opened, &|w| is(w) && !waiting(w) && to_direct(w) == gone);
            out.extend(sentence(who, "", |many| {
                let (are, goes) = if many { ("are", "go") } else { ("is", "goes") };
                let then = if gone { format!("{goes} Direct") } else { "won't be".into() };
                format!("that {are} blocked now {then}")
            }));
        }
    }
    for gone in [true, false] {
        let who = only(&opened, &|w| *w != Who::Default && waiting(w) && to_direct(w) == gone);
        out.extend(sentence(who, "", |many| {
            let (wait, go) = if many { ("their routes wait", "go") } else { ("its route waits", "goes") };
            let direct = if gone { " Direct" } else { "" };
            format!("that can't connect now, because {wait} for a server's config, {go} out{direct} without it")
        }));
    }
    let free = |what: &'static str, gone: bool| {
        move |many: bool| {
            let (are, go) = if many { ("are", "go") } else { ("is", "goes") };
            format!("{are} no longer {what}{}", if gone { format!(" and {go} Direct") } else { String::new() })
        }
    };
    // Each in a sentence of its own, the names of DNS rules together.
    let freed: [fn(&Who) -> bool; 3] = [|w| *w == Who::NoApp, |w| *w == Who::SignIn, |w| matches!(w, Who::Rule(_))];
    for is in freed {
        for gone in [true, false] {
            out.extend(sentence(only(&opened, &|w| is(w) && to_direct(w) == gone), "", free("refused", gone)));
        }
    }
    for (w, text) in [
        (Who::Local, "Blocked apps can reach the local network."),
        (Who::Home, "Part of the home network that is refused now won't be."),
    ] {
        out.extend(opened.contains(&w).then(|| one(w, text)));
    }

    out.extend(says(with(Loss::Lookups), "", Loss::Lookups));
    // Said once for all when the filter is turned off.
    if filter_off {
        out.push(Note { text: FILTER_OFF.into(), who: with(Loss::Filter) });
    } else {
        out.extend(says(with(Loss::Filter), "", Loss::Filter));
    }
    for l in [Loss::ProviderBlocking, Loss::Blocking, Loss::Udp] {
        out.extend(says(with(l), "", l));
    }
    // Elsewhere or later: where it is worse than what is said for now.
    for (lost, before) in [(&found.given, GIVEN), (&found.later, AGAIN)] {
        let worse = |l: Loss| -> BTreeSet<Who> {
            let said = |w: &Who| found.losses.get(w).and_then(|n| n.first()).is_some_and(|n| *n <= l);
            lost.iter().filter(|(w, x)| x.first() == Some(&l) && !said(w)).map(|(w, _)| w.clone()).collect()
        };
        for gone in [true, false] {
            let direct = |w: &Who| lost[w].contains(&Loss::ToDirect) == gone;
            out.extend(sentence(only(&worse(Loss::Unblocked), &direct), before, free("blocked", gone)));
        }
        for (l, ..) in VERBS {
            out.extend(says(worse(l), before, l));
        }
    }
    out
}

#[cfg(test)]
mod oracle;
#[cfg(test)]
mod tests;
