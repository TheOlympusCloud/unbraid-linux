//! The restore check against a model that never reads a config: what each connection gets is worked out here from the
//! setup, by the rules the compiler states (Block first, then the networks sent through a route, the home ranges and the
//! local network, names before apps, the default last), for concrete apps, names, addresses, protocols and question types,
//! with the routes waiting for their config with and without it, and on a network that answers the names itself. The order
//! of outcomes is this file's own. Then, for random pairs of setups: every connection that gets weaker is said for what it
//! is said for, and nothing is said that no connection backs.

use super::tests::{base, forti, home, opts, server, through};
use super::*;
use crate::model::{BLOCK, Filter, Home, OwnServer, Prefs, Socks5Profile, SsProfile, WgPeer};
use rand::prelude::*;
use rand::rngs::StdRng;

const APPS: [&str; 5] = ["org.example.a0", "org.example.a1", "org.example.a2", "org.example.a3", "org.example.a4"];
/// Runs as the first app's program, and leads when both have a route.
const KIN: &str = "org.example.kin";
/// Runs the proxy, so nothing of its own goes into that.
const PROXY: &str = "/usr/bin/gost";
const SITES: [&str; 6] = ["n.example", "b.n.example", "o.example", "x.o.example", "s.example", "in.d.example"];
/// Domains and networks sent through a route: below a website, above one, and one of its own.
const DESTINATIONS: [&str; 6] =
    ["c.b.n.example", "d.example", "alone.example", "10.20.5.0/24", "8.8.8.0/24", "192.168.0.0/16"];
const HOMES: [&[&str]; 5] =
    [&[], &["10.20.0.0/16"], &["10.0.0.0/8"], &["10.0.0.0/9", "10.192.0.0/10"], &["192.168.1.0/24"]];
const LAN: [&str; 6] =
    ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16", "224.0.0.0/4", "255.255.255.255/32"];
const ROUTES: [&str; 7] = ["nl", "m1", "w", "k1", "ss", "fg", "px"];
const ADDRESSES: [&str; 22] = [
    PUBLIC,
    "192.168.1.20",
    "192.168.1.1",
    "192.168.1.53",
    "192.168.200.1",
    "172.16.0.5",
    "169.254.1.1",
    "224.0.0.251",
    "255.255.255.255",
    "10.0.0.1",
    "10.20.0.1",
    "10.20.5.9",
    "10.20.255.254",
    "10.21.0.1",
    "10.127.255.254",
    "10.128.0.1",
    "10.140.0.7",
    "10.191.255.254",
    "10.192.0.1",
    "10.255.255.254",
    "100.64.0.1",
    "8.8.8.8",
];
const FREE: &str = "free.test";
const OTHER: &str = "org.example.none";
const UNKNOWN_APP: &str = "";
const PING: &str = "ping";
/// Two servers of the user's own, the first at home when a home tunnel reaches it.
const PAIR: &str = "192.168.1.53 9.9.9.10";

fn kin(p: &str) -> Vec<String> {
    if [APPS[0], KIN].contains(&p) { vec![KIN.into(), APPS[0].into()] } else { vec![] }
}

fn all_routes() -> Setup {
    let mut s = base();
    let plugged = SsProfile {
        name: "Plugged".into(),
        server: "203.0.113.30".into(),
        port: 8388,
        method: "aes-256-gcm".into(),
        password: "pw".into(),
        plugin: Some("obfs-local".into()),
        plugin_opts: Some("obfs=http".into()),
    };
    // Carries no UDP.
    let proxy =
        Socks5Profile { name: "Proxy".into(), port: 1080, program: Some(PROXY.into()), ..Socks5Profile::default() };
    for (id, v) in [
        ("ss", OwnServer { ss: Some(plugged), ..server("x") }),
        ("fg", OwnServer { forti: Some(forti()), ..server("f") }),
        ("px", OwnServer { socks5: Some(proxy), ..server("p") }),
    ] {
        s.routes.push(through(id, &v));
        s.servers.push(v);
    }
    Setup { default_route: "nl".into(), apps: [(PROXY.to_string(), DIRECT.to_string())].into(), ..s }
}

// ---- the model -------------------------------------------------------------------------------------------------------

fn holds(ip: &str, cidr: &str) -> bool {
    let ((a, len), (b, _)) = (ipv4(cidr).unwrap(), ipv4(ip).unwrap());
    len == 0 || (a ^ b) >> (32 - len) == 0
}

fn local(n: &str) -> bool {
    ["local", "lan", "home.arpa", "fritz.box"].iter().any(|s| under(n, s))
}

fn covers(id: &str) -> Blocks {
    Rc::new(match id {
        "quad9" => ["malware"].into(),
        "adguard" => ["ads", "trackers"].into(),
        "nord" => ["ads", "malware"].into(),
        "mullvad" => ["ads", "trackers", "malware"].into(),
        _ => ["?"].into(),
    })
}

/// What the user chose for a name.
#[derive(Clone, Copy, PartialEq)]
enum Choice<'a> {
    Site(&'a str),
    Destination(&'a str),
}

struct Model<'a> {
    s: &'a Setup,
    given: bool,
    apps: IndexMap<&'a str, &'a str>,
    names: Vec<(&'a str, Choice<'a>)>,
    networks: Vec<(&'a str, &'a str)>,
    home: Vec<String>,
    /// Where each address of a network goes: the exit, or refused.
    to: HashMap<&'static str, Outcome>,
}

fn answer(exit: &str, kind: Resolver, blocks: Blocks) -> Outcome {
    Outcome { exit: exit.into(), resolver: Some(kind), via: None, blocks }
}

fn stop(exit: &str) -> Outcome {
    Outcome { exit: exit.into(), ..Outcome::default() }
}

fn step(out: Outcome, by: By) -> Step {
    Step { out, by, rby: by, asked: None }
}

impl<'a> Model<'a> {
    fn new(s: &'a Setup, given: bool) -> Model<'a> {
        // Of two that run as one program the first with a route has it.
        let led = |k: &str| k == APPS[0] && s.apps.contains_key(KIN);
        let sites = sites::applied(s, None).into_iter().map(|(n, id)| (n, Choice::Site(id)));
        let sent = || s.with_destinations().into_iter().flat_map(|r| r.destinations.iter().map(|d| (&**d, &*r.id)));
        let mut m = Model {
            s,
            given,
            to: HashMap::new(),
            apps: s.apps.iter().filter(|(k, _)| !led(k)).map(|(k, v)| (&**k, &**v)).collect(),
            names: sites
                .chain(sent().filter(|(d, _)| ipv4(d).is_none()).map(|(d, r)| (d, Choice::Destination(r))))
                .collect(),
            networks: sent().filter(|(d, _)| ipv4(d).is_some()).collect(),
            home: s.home.wg.as_ref().map(compiler::home_cidrs).unwrap_or_default(),
        };
        m.to = ADDRESSES.into_iter().filter_map(|ip| Some((ip, m.network(ip)?))).collect();
        m
    }

    fn filter(&self) -> Option<&str> {
        self.s.prefs.filter.id.as_deref()
    }

    fn refused(&self, id: &str) -> bool {
        id == BLOCK || !self.given && self.s.route(Some(id)).is_some_and(|r| r.keyless)
    }

    /// Whether a Direct app is sent to the filter.
    fn through(&self, app: &str) -> bool {
        let f = &self.s.prefs.filter;
        self.filter().is_some() && self.s.apps[app] == DIRECT && f.apps.get(app).copied().unwrap_or(f.direct_apps)
    }

    fn direct_filtered(&self) -> bool {
        self.filter().is_some() && self.s.prefs.filter.direct && self.s.default_route == DIRECT
    }

    /// The rules of app `app`'s own; none when it follows the default or is blocked.
    fn group(&self, app: &str) -> Option<&str> {
        let route = &**self.s.apps.get(app)?;
        if route == BLOCK {
            return None;
        }
        if self.through(app) {
            return Some("filtered");
        }
        (route != self.s.default_route || route == DIRECT && self.direct_filtered()).then_some(route)
    }

    fn any_group(&self, is: fn(&str) -> bool) -> bool {
        self.s.apps.keys().filter_map(|k| self.group(k)).any(is)
    }

    fn barred(&self) -> bool {
        self.s.apps.values().any(|r| r == BLOCK)
    }

    fn exit(&self, id: &str) -> String {
        if [DIRECT, "filtered"].contains(&id) { "direct".into() } else { format!("r-{id}") }
    }

    /// The way the filter is asked by what leaves through `exit`: its first server at home goes through the home tunnel,
    /// and of two the one that goes out Direct counts.
    fn filter_via(&self, exit: &str) -> String {
        let own = self.filter() == Some(OWN);
        let sent = self.networks.iter().any(|(n, _)| holds("192.168.1.53", n));
        let at_home = own && !sent && self.home.iter().any(|c| holds("192.168.1.53", c));
        let two = self.s.prefs.filter.value == PAIR;
        if at_home && !(two && exit == "direct") { "home-wg".into() } else { exit.into() }
    }

    /// Who answers what goes the way of route `id`, how it is asked and what it blocks.
    fn resolver(&self, id: &str) -> Outcome {
        let exit = self.exit(id);
        let filtered = || answer(&self.filter_via(&exit), Resolver::Filter, covers(self.filter().unwrap()));
        if id == "filtered" || id != DIRECT && self.filter().is_some() && self.s.prefs.filter.routes {
            return filtered();
        }
        if id == DIRECT {
            return answer("direct", Resolver::Local, Blocks::default());
        }
        let provider = match id {
            "nl" => "nord",
            "m1" => "mullvad",
            _ => return answer(&exit, Resolver::Route, Blocks::default()),
        };
        let own = self.s.route(Some(id)).unwrap().filter;
        let switch = self.s.opts.get(provider).and_then(|o| o.get("protect")).is_some_and(|v| v == "on");
        if own.unwrap_or(switch) {
            answer(&exit, Resolver::Provider, covers(provider))
        } else {
            answer(&exit, Resolver::Route, Blocks::default())
        }
    }

    fn named(&self, choice: Choice) -> Outcome {
        match choice {
            // Websites on Direct ask the filter as soon as anything Direct does.
            Choice::Site(DIRECT) if self.direct_filtered() || self.s.apps.keys().any(|k| self.through(k)) => {
                self.resolver("filtered")
            }
            Choice::Site(id) => self.resolver(id),
            // A route's own domains may stay on its own DNS.
            Choice::Destination(id) if self.s.route(Some(id)).unwrap().vpn_dns => {
                answer(&self.exit(id), Resolver::Route, Blocks::default())
            }
            Choice::Destination(id) => self.resolver(id),
        }
    }

    fn default_resolver(&self) -> Outcome {
        self.resolver(if self.direct_filtered() { "filtered" } else { &self.s.default_route })
    }

    /// The most specific choice for `n`.
    fn choice(&self, n: &str) -> Option<Choice<'a>> {
        self.choice_but(n, &[])
    }

    /// The most specific choice for `n` but those for `not`.
    fn choice_but(&self, n: &str, not: &[&str]) -> Option<Choice<'a>> {
        let kept = |c: &Choice| !matches!(c, Choice::Site(id) if not.contains(id));
        let over = self.names.iter().filter(|(name, c)| under(n, name) && kept(c));
        over.max_by_key(|(name, _)| name.len()).map(|(_, c)| *c)
    }

    fn network(&self, ip: &str) -> Option<Outcome> {
        let sent = self.networks.iter().filter(|(n, _)| holds(ip, n));
        if let Some((_, id)) = sent.max_by_key(|(n, _)| ipv4(n).unwrap().1) {
            return Some(stop(&if self.refused(id) { REJECT.to_string() } else { self.exit(id) }));
        }
        if self.home.iter().any(|c| holds(ip, c)) {
            return Some(stop("home-wg"));
        }
        (self.s.prefs.lan && LAN.iter().any(|c| holds(ip, c))).then(|| stop("direct"))
    }

    /// A connection of `p`; `near`: a network of the computer gives the name.
    fn connect(&self, p: &str, name: Option<&str>, near: bool, ip: &str, net: &str) -> Step {
        let s = self.tcp(p, name, near, ip);
        let dry = ["r-ss", "r-px"].contains(&&*s.out.exit);
        if net == "udp" && dry { Step { out: stop(TCP_ONLY), ..s } } else { s }
    }

    fn tcp(&self, p: &str, name: Option<&str>, near: bool, ip: &str) -> Step {
        let app = Some(p).filter(|p| ![UNKNOWN_APP, PING].contains(p));
        let app = app.map(|p| if p == APPS[0] && self.s.apps.contains_key(KIN) { KIN } else { p });
        let choice = name.and_then(|n| self.choice(n));
        if app.is_some_and(|a| self.apps.get(a) == Some(&BLOCK)) {
            return step(stop(REJECT), By::AppFirst);
        }
        if choice == Some(Choice::Site(BLOCK)) {
            return step(stop(REJECT), By::Name);
        }
        // Answered by a network here: the local names, and what it gives itself but for the names sent through a route.
        let nearby = name.is_some_and(|n| {
            self.s.prefs.lan && local(n) || near && matches!(choice, None | Some(Choice::Site(DIRECT)))
        });
        // Each part of the answer once a server gave it: who decided it, and what it is.
        let out = |exit: &Outcome, by: By, asked: Option<(&Outcome, By)>| {
            if &*exit.exit == REJECT {
                return step(stop(REJECT), by);
            }
            let Some((a, rby)) = asked else { return step(stop(&exit.exit), by) };
            let out = Outcome {
                exit: exit.exit.clone(),
                resolver: a.resolver,
                via: Some(a.exit.clone()),
                blocks: a.blocks.clone(),
            };
            Step { rby, ..step(out, by) }
        };
        if self.barred() && p == PING {
            return step(stop(HELD), By::Address);
        }
        if self.barred() && app.is_none() {
            return step(stop(HELD), By::App);
        }
        let here = answer("direct", Resolver::Local, Blocks::default());
        let known = if nearby { Some((&here, By::Name)) } else { None };
        if let Some(to) = self.to.get(ip).filter(|_| name.is_none() || nearby) {
            let went = out(to, By::Address, known);
            let rby = known.map_or(By::None, |(_, by)| by);
            return if &*to.exit == REJECT { went } else { Step { rby, ..went } };
        }
        // The exit chosen, after its own lookup when no network here answered, and the networks once more.
        let go = |exit: &str, by: By, ask: Outcome, networks: bool| {
            let asked = name.map(|_| known.unwrap_or((&ask, by)));
            if let Some(to) = self.to.get(ip).filter(|_| networks) {
                return out(to, By::Address, asked);
            }
            let went = out(&stop(exit), by, asked);
            if name.is_none() { Step { rby: By::None, ..went } } else { went }
        };
        // The proxy's own program never goes into it: the next choice holds.
        let choice = if p == PROXY { name.and_then(|n| self.choice_but(n, &["px"])) } else { choice };
        if let Some(c) = choice.filter(|_| !nearby) {
            let (Choice::Site(id) | Choice::Destination(id)) = c;
            if self.refused(id) {
                return step(stop(REJECT), By::Name);
            }
            // A website may turn out to be at home; a route's own domain never leaves its route.
            return go(&self.exit(id), By::Name, self.named(c), matches!(c, Choice::Site(_)));
        }
        if let Some(g) = app.and_then(|a| self.group(a)) {
            if self.refused(g) {
                return step(stop(REJECT), By::App);
            }
            return go(&self.exit(g), By::App, self.resolver(g), true);
        }
        let default = &*self.s.default_route;
        if self.refused(default) {
            return step(stop(REJECT), By::None);
        }
        // It may be an app's that is kept on another route, or the proxy's own.
        if p == UNKNOWN_APP && (default == "px" || self.any_group(|g| ![DIRECT, "filtered"].contains(&g))) {
            return step(stop(HELD), By::App);
        }
        if p == PING
            && (default == "px" || default == DIRECT && self.any_group(|g| g != DIRECT) && !self.s.prefs.direct_ping)
            && !self.to.contains_key(ip)
        {
            return step(stop(HELD), By::Address);
        }
        go(&self.exit(default), By::None, self.default_resolver(), true)
    }

    /// A lookup alone, of a question that isn't for an address.
    fn lookup(&self, p: &str, name: &str, kind: &str) -> Step {
        let app = Some(p).filter(|p| *p != UNKNOWN_APP);
        let app = app.map(|p| if p == APPS[0] && self.s.apps.contains_key(KIN) { KIN } else { p });
        if app.is_some_and(|a| self.apps.get(a) == Some(&BLOCK)) {
            return step(stop(REJECT), By::AppFirst);
        }
        let choice = self.choice(name);
        if choice == Some(Choice::Site(BLOCK)) {
            return step(stop(REJECT), By::Name);
        }
        if self.s.prefs.lan && local(name) {
            return step(answer("direct", Resolver::Local, Blocks::default()), By::Name);
        }
        let into_itself = p == PROXY && choice == Some(Choice::Site("px"));
        if into_itself && kind != "TXT" {
            return step(stop(EMPTY), By::Name);
        }
        let choice = if into_itself { self.choice_but(name, &["px", BLOCK]) } else { choice };
        if let Some(c) = choice {
            let (Choice::Site(id) | Choice::Destination(id)) = c;
            let out = match kind {
                _ if self.refused(id) => stop(REJECT),
                "HTTPS" | "SVCB" => stop(EMPTY),
                _ => self.named(c),
            };
            return step(out, By::Name);
        }
        if let Some(g) = app.and_then(|a| self.group(a)) {
            return step(if self.refused(g) { stop(REJECT) } else { self.resolver(g) }, By::App);
        }
        let refused = self.refused(&self.s.default_route);
        step(if refused { stop(REJECT) } else { self.default_resolver() }, By::None)
    }
}

// ---- this file's own order of outcomes, and what a loss is said for ----------------------------------------------------

fn weaker(a: &Outcome, b: &Outcome, lookup: bool) -> BTreeSet<Loss> {
    let (from, to) = (&*a.exit, &*b.exit);
    match (from, to) {
        // A hold keeps traffic off Direct: lifted to Direct, it is a refusal lifted, and Direct.
        (HELD, "direct") => return [Loss::Unblocked, Loss::ToDirect].into(),
        (HELD, _) | (_, HELD) => return [].into(),
        // A question answered here loses only by being sent out Direct.
        (EMPTY, "direct") => return [Loss::Lookups].into(),
        (EMPTY, _) | (_, EMPTY) => return [].into(),
        (_, REJECT | TCP_ONLY) => return [].into(),
        (REJECT, "direct") if !lookup => return [Loss::Unblocked, Loss::ToDirect].into(),
        (REJECT, _) => return [Loss::Unblocked].into(),
        (TCP_ONLY, "direct") => return [Loss::ToDirect].into(),
        (TCP_ONLY, _) => return [Loss::Udp].into(),
        _ => {}
    }
    let mut l = BTreeSet::new();
    if from != "direct" && to == "direct" {
        l.insert(if lookup { Loss::Lookups } else { Loss::ToDirect });
    }
    if !lookup && a.via.as_deref().is_some_and(|v| v != "direct") && b.via.as_deref() == Some("direct") {
        l.insert(Loss::Lookups);
    }
    l.extend(match (a.resolver, b.resolver) {
        (Some(Resolver::Filter), to) if to != Some(Resolver::Filter) => Some(Loss::Filter),
        (Some(Resolver::Provider), Some(Resolver::Filter | Resolver::Provider)) | (Some(Resolver::Filter), _) => {
            (!a.blocks.is_subset(&b.blocks)).then_some(Loss::Blocking)
        }
        (Some(Resolver::Provider), _) => Some(Loss::ProviderBlocking),
        _ => None,
    });
    l
}

struct Two {
    was: Step,
    now: Step,
    losses: BTreeSet<Loss>,
}

/// `f` of both setups, now and once every waiting route has its config.
fn two(a: &[Model; 2], b: &[Model; 2], lookup: bool, f: impl Fn(&Model) -> Step) -> [Two; 2] {
    [0, 1].map(|i| {
        let (was, now) = (f(&a[i]), f(&b[i]));
        Two { losses: weaker(&was.out, &now.out, lookup), was, now }
    })
}

fn same(a: &Two, b: &Two, l: Option<Loss>) -> bool {
    let alike = |x: &Outcome, y: &Outcome| match l {
        Some(Loss::Unblocked | Loss::ToDirect | Loss::Udp) => x.exit == y.exit,
        Some(Loss::Lookups) => x.via.as_ref().unwrap_or(&x.exit) == y.via.as_ref().unwrap_or(&y.exit),
        _ => x == y,
    };
    alike(&a.was.out, &b.was.out) && alike(&a.now.out, &b.now.out)
}

/// Whose traffic this program's own is.
fn owner(p: &str, a: &Setup, b: &Setup, own: &Two, default: &Two) -> BTreeSet<Who> {
    let same = match p {
        OTHER => true,
        UNKNOWN_APP => same(own, default, own.losses.first().copied()),
        PING => same(own, default, Some(Loss::ToDirect)),
        _ => {
            let by = [own.was.by, own.now.by, own.was.rby, own.now.rby];
            if !by.iter().any(|b| [By::App, By::AppFirst].contains(b)) {
                return [Who::Default].into();
            }
            let lead = |s: &Setup| [KIN, APPS[0]].into_iter().find(|k| s.apps.contains_key(*k));
            let first = if p == APPS[0] { lead(a).or(lead(b)).unwrap_or(p) } else { p };
            return [Who::App(first.into())].into();
        }
    };
    [if same { Who::Default } else { Who::NoApp }].into()
}

struct Around<'a> {
    name: Option<&'a str>,
    whose: Option<Who>,
    place: Option<Who>,
}

fn said_for(at: &Around, d: &Two, own: &Two, pe: &BTreeSet<Who>, loss: Loss) -> BTreeSet<Who> {
    let to = |w: &Option<Who>| w.clone().map_or_else(|| pe.clone(), |w| [w].into());
    // A hold lifted is the unattributed traffic's own, but at the local and home networks, which every app reaches.
    if &*d.was.out.exit == HELD {
        return if at.place.is_some() { [].into() } else { pe.clone() };
    }
    let lifted = d.losses.contains(&Loss::Unblocked);
    let theirs = matches!(at.place, Some(Who::Dest(_)));
    if loss == Loss::ToDirect && lifted && d.now.by == By::Address && !theirs {
        return [].into();
    }
    let l = if loss == Loss::ToDirect && lifted { Loss::Unblocked } else { loss };
    // UDP its exit doesn't carry now goes with the rest.
    if &*d.was.out.exit == TCP_ONLY && (d.was.by, &d.now.out.exit) == (own.was.by, &own.now.out.exit) {
        return pe.clone();
    }
    if same(d, own, Some(l)) || d.now.by == By::AppFirst && d.now.out.exit == own.now.out.exit {
        return pe.clone();
    }
    if l == Loss::Unblocked {
        return match d.was.by {
            By::Name if at.name.is_some() => to(&at.whose),
            By::App | By::AppFirst if own.losses.contains(&l) => pe.clone(),
            By::App | By::AppFirst | By::Address => to(&at.place),
            _ => pe.clone(),
        };
    }
    let resolver = [Loss::Lookups, Loss::Filter, Loss::ProviderBlocking, Loss::Blocking].contains(&l);
    let (was, now) = if resolver { (d.was.rby, d.now.rby) } else { (d.was.by, d.now.by) };
    if own.losses.contains(&l) && was == By::AppFirst && d.was.out.exit == own.was.out.exit {
        return pe.clone();
    }
    // A name that the local network answers only now is said for the name there.
    let nearby = |s: &Step| s.rby == By::Name && s.out.resolver == Some(Resolver::Local);
    let place = at.place.clone().filter(|_| !resolver);
    let place = place.filter(|w| *w != Who::Local || nearby(&d.was) || !nearby(&d.now));
    if place.is_some() && [was, now].contains(&By::Address) && d.was.rby == d.now.rby {
        return to(&place);
    }
    if at.name.is_some() && [was, now, d.was.rby, d.now.rby].contains(&By::Name) {
        return to(&at.whose);
    }
    to(&place)
}

/// Every concrete connection's losses, by what they are said for: now, once waiting routes get their config, and where a
/// network answers the names itself.
fn expected(a: &Setup, b: &Setup) -> [Lost; 3] {
    let mut out = [Lost::new(), Lost::new(), Lost::new()];
    let mut add = |to: usize, who: BTreeSet<Who>, l: Loss| {
        for w in who {
            out[to].entry(w).or_default().insert(l);
        }
    };
    let (x, y) = ([false, true].map(|g| Model::new(a, g)), [false, true].map(|g| Model::new(b, g)));
    let known = SITES.iter().chain(&DESTINATIONS[..3]);
    let names: Vec<String> = known.flat_map(|n| [n.to_string(), format!("zz.{n}")]).collect();
    let names: Vec<&str> = names.iter().map(String::as_str).chain([FREE, "printer.lan", "x.home.arpa"]).collect();
    // A name is its most specific choice's, in either setup; an address its narrowest network's here.
    let whose = |n: &str| {
        let over = [&x[0], &y[0]].into_iter().flat_map(|m| &m.names).filter(|(d, _)| under(n, d));
        let best = over.max_by_key(|(d, c)| (d.len(), matches!(c, Choice::Destination(_))));
        match best {
            Some((d, Choice::Site(_))) => Who::Site(d.to_string()),
            Some((d, Choice::Destination(_))) => Who::Dest(d.to_string()),
            None if local(n) => Who::Local,
            None => Who::SignIn,
        }
    };
    let place = |ip: &str| {
        let sent = x[0].networks.iter().filter(|(n, _)| holds(ip, n)).max_by_key(|(n, _)| ipv4(n).unwrap().1);
        if let Some((n, _)) = sent {
            return Some(Who::Dest(n.to_string()));
        }
        if [&x[0], &y[0]].iter().any(|m| m.home.iter().any(|c| holds(ip, c))) {
            return Some(Who::Home);
        }
        ((a.prefs.lan || b.prefs.lan) && LAN.iter().any(|c| holds(ip, c))).then_some(Who::Local)
    };
    let places: Vec<(&str, Option<Who>)> = ADDRESSES.into_iter().map(|ip| (ip, place(ip))).collect();
    let default = two(&x, &y, false, |m| m.connect(OTHER, Some(FREE), false, PUBLIC, "tcp"));
    const ASKS: [&str; 3] = ["TXT", "HTTPS", "SVCB"];
    let default_asks = ASKS.map(|q| two(&x, &y, true, |m| m.lookup(OTHER, FREE, q)));
    for p in [OTHER, UNKNOWN_APP, PING].into_iter().chain(APPS).chain([PROXY]) {
        let own_name = (p != PING).then_some(FREE);
        let own = two(&x, &y, false, |m| m.connect(p, own_name, false, PUBLIC, "tcp"));
        let mine = [0, 1].map(|i| owner(p, a, b, &own[i], &default[i]));
        for i in [0, 1] {
            own[i].losses.iter().for_each(|l| add(i, mine[i].clone(), *l));
        }
        let every: Vec<Option<&str>> =
            [None].into_iter().chain(names.iter().copied().map(Some).filter(|_| p != PING)).collect();
        for net in if p == PING { &["icmp"][..] } else { &["tcp", "udp"] } {
            for name in &every {
                let mut at = Around { name: *name, whose: name.map(whose), place: None };
                for (ip, place) in &places {
                    at.place.clone_from(place);
                    let d = two(&x, &y, false, |m| m.connect(p, *name, false, ip, net));
                    for i in [0, 1] {
                        for l in &d[i].losses {
                            add(i, said_for(&at, &d[i], &own[i], &mine[i], *l), *l);
                        }
                    }
                }
            }
        }
        if p == PING {
            continue;
        }
        for (q, default) in ASKS.iter().zip(&default_asks) {
            let own = two(&x, &y, true, |m| m.lookup(p, FREE, q));
            let mine = [0, 1].map(|i| owner(p, a, b, &own[i], &default[i]));
            for i in [0, 1] {
                own[i].losses.iter().for_each(|l| add(i, mine[i].clone(), *l));
            }
            for n in names.iter().filter(|n| **n != FREE) {
                let at = Around { name: Some(n), whose: Some(whose(n)), place: None };
                let d = two(&x, &y, true, |m| m.lookup(p, n, q));
                for i in [0, 1] {
                    for l in &d[i].losses {
                        add(i, said_for(&at, &d[i], &own[i], &mine[i], *l), *l);
                    }
                }
            }
        }
        // Where a network answers them itself, against the program's own traffic there.
        let own = two(&x, &y, false, |m| m.connect(p, Some(FREE), true, PUBLIC, "tcp"));
        for n in &names {
            let mut at = Around { name: Some(n), whose: Some(whose(n)), place: None };
            for (ip, place) in &places {
                at.place.clone_from(place);
                let d = two(&x, &y, false, |m| m.connect(p, Some(n), true, ip, "tcp"));
                for l in &d[0].losses {
                    add(2, said_for(&at, &d[0], &own[0], &BTreeSet::new(), *l), *l);
                }
            }
        }
    }
    out
}

// ---- random setups and restores ----------------------------------------------------------------------------------------

fn pick<'a, T: ?Sized>(g: &mut StdRng, of: &[&'a T]) -> &'a T {
    of.choose(g).copied().unwrap()
}

/// A route, Direct or Block.
fn choice(g: &mut StdRng) -> String {
    let all: Vec<&str> = ROUTES.into_iter().chain([DIRECT, BLOCK]).collect();
    pick(g, &all).into()
}

fn protect(g: &mut StdRng) -> IndexMap<String, IndexMap<String, String>> {
    let (nord, mullvad) = (pick(g, &["on", "off"]), pick(g, &["on", "off"]));
    opts(&[("nord", &[("protect", nord)]), ("mullvad", &[("protect", mullvad)])])
}

fn at_home(g: &mut StdRng) -> Home {
    let ranges = HOMES.choose(g).unwrap();
    if ranges.is_empty() { Home::default() } else { home(ranges) }
}

fn filter_of(g: &mut StdRng, f: Filter) -> Filter {
    Filter { id: Some(pick(g, &["quad9", "adguard", OWN]).into()), value: pick(g, &["192.168.1.53", PAIR]).into(), ..f }
}

/// Each destination on one of the user's own servers, or on none.
fn send(g: &mut StdRng, s: &mut Setup) {
    let to: Vec<Option<&str>> =
        DESTINATIONS.iter().map(|_| *[None, Some("w"), Some("k1"), Some("fg")].choose(g).unwrap()).collect();
    for r in &mut s.routes {
        let mine = DESTINATIONS.iter().zip(&to).filter(|(_, to)| **to == Some(&*r.id));
        r.destinations = mine.map(|(d, _)| d.to_string()).collect();
        r.vpn_dns = !r.destinations.is_empty() && g.random();
    }
    s.added = s.routes.iter().filter(|r| !r.destinations.is_empty()).map(|r| r.id.clone()).collect();
}

fn random(g: &mut StdRng) -> Setup {
    let mut s = all_routes();
    let some: Vec<&str> = APPS.into_iter().chain([KIN]).collect();
    if g.random() {
        let apps = some.iter().filter(|_| g.random_ratio(3, 10)).map(|k| k.to_string()).collect::<Vec<_>>();
        let f = Filter {
            routes: g.random(),
            direct: g.random(),
            direct_apps: g.random(),
            apps: apps.into_iter().map(|k| (k, g.random())).collect(),
            ..Filter::default()
        };
        s.prefs = Prefs { filter: filter_of(g, f), ..Prefs::default() };
    }
    s.prefs.lan = g.random_ratio(6, 10);
    s.prefs.direct_ping = g.random_ratio(3, 10);
    for r in s.routes.iter_mut().filter(|r| ["nl", "m1"].contains(&&*r.id)) {
        r.filter = *[None, Some(true), Some(false)].choose(g).unwrap();
    }
    s.default_route = pick(g, &["nl", "m1", "w", "k1", "ss", "fg", "px", DIRECT, DIRECT, DIRECT]).into();
    let routed: Vec<&str> = some.into_iter().filter(|_| g.random_ratio(5, 10)).collect();
    s.apps.extend(routed.into_iter().map(|k| (k.to_string(), choice(g))));
    let chosen: Vec<&str> = SITES.into_iter().filter(|_| g.random()).collect();
    s.sites = chosen.into_iter().map(|k| (k.to_string(), choice(g))).collect();
    if g.random() {
        send(g, &mut s);
    }
    Setup { home: at_home(g), opts: protect(g), ..s }
}

fn set(of: &mut IndexMap<String, String>, g: &mut StdRng, key: &str) {
    if g.random_ratio(1, 8) {
        of.shift_remove(key);
    } else {
        of.insert(key.into(), choice(g));
    }
}

fn change(g: &mut StdRng, mut s: Setup) -> Setup {
    let apps: Vec<&str> = APPS.into_iter().chain([KIN]).collect();
    let app = pick(g, &apps);
    match g.random_range(0..13) {
        0 => s.default_route = pick(g, &["nl", "m1", "w", "k1", "ss", "fg", "px", DIRECT]).into(),
        1 => set(&mut s.apps, g, app),
        2 => {
            let site = pick(g, &SITES);
            set(&mut s.sites, g, site);
        }
        3 => {
            let f = &mut s.prefs.filter;
            (f.direct_apps, f.direct, f.routes) = (!f.direct_apps, g.random(), g.random());
        }
        4 if g.random_ratio(1, 3) => {
            s.prefs.filter.apps.shift_remove(app);
        }
        4 => {
            s.prefs.filter.apps.insert(app.into(), g.random());
        }
        5 => s.opts = protect(g),
        6 => s.prefs.lan = !s.prefs.lan,
        7 => s.prefs.direct_ping = !s.prefs.direct_ping,
        8 => s.home = at_home(g),
        9 => s.prefs.filter = filter_of(g, s.prefs.filter.clone()),
        10 => send(g, &mut s),
        11 => s.routes.iter_mut().filter(|r| !r.destinations.is_empty()).for_each(|r| r.vpn_dns = !r.vpn_dns),
        _ => s.prefs.filter = Filter::default(),
    }
    s
}

/// One pair: what the walk finds against the model, and every finding has a sentence that names it. Whether anything is
/// weaker.
fn agree(a: &Setup, b: &Setup, at: &str) -> bool {
    let shown = |s: &Setup| {
        let sent: Vec<_> = s
            .routes
            .iter()
            .filter(|r| !r.destinations.is_empty())
            .map(|r| (&r.id, &r.destinations, r.vpn_dns))
            .collect();
        let home = s.home.wg.as_ref().map(|w: &WgPeer| &w.allowed_ips);
        let f = &s.prefs.filter;
        format!(
            "{} {:?} {:?} sent {sent:?} home {home:?} lan {} ping {} filter {:?} {} {} {} {} {:?}",
            s.default_route,
            s.apps,
            s.sites,
            s.prefs.lan,
            s.prefs.direct_ping,
            f.id,
            f.value,
            f.routes,
            f.direct,
            f.direct_apps,
            f.apps
        )
    };
    let at = format!("{at}: {}\n -> {}", shown(a), shown(b));
    let found =
        found(a, b, &Kin::of([a, b], &kin).unwrap(), &mut Budget::new(u64::MAX), &NbNets::default()).expect(&at);
    let [now, later, given] = expected(a, b);
    assert_eq!(now, found.losses, "now, {at}");
    assert_eq!(later, found.later, "later, {at}");
    assert_eq!(given, found.given, "given, {at}");
    let notes = traffic_notes(&found, a, false);
    for w in found.losses.keys() {
        assert!(notes.iter().any(|n| n.who.contains(w)), "{at}: {w:?} unsaid in {notes:?}");
    }
    for n in &notes {
        let backed = |w: &Who| [&found.losses, &found.later, &found.given].iter().any(|l| l.contains_key(w));
        assert!(!n.who.is_empty() && n.who.iter().all(backed), "{at}: {} backs nothing", n.text);
    }
    !now.is_empty()
}

#[test]
fn every_weaker_connection_is_said_and_nothing_else() {
    let set = |k: &str, or: u64| std::env::var(k).ok().and_then(|n| n.parse().ok()).unwrap_or(or);
    let g = &mut StdRng::seed_from_u64(set("RESTORE_SEED", 0x0AC1E));
    let pairs = set("RESTORE_PAIRS", 30) as usize;
    let mut weaker = 0;
    for n in 0..pairs {
        let a = random(g);
        let b = (0..g.random_range(1..4)).fold(a.clone(), |s, _| change(g, s));
        weaker += usize::from(agree(&a, &b, &format!("{n}")));
    }
    assert!(weaker > pairs / 3 && weaker < pairs, "{weaker} of {pairs}");
}

/// Cases that were wrong in an earlier design, as the model judges them, and each has the loss it is about.
#[test]
fn the_known_cases_agree() {
    let own = |routes, direct| Filter {
        id: Some(OWN.into()),
        value: "192.168.1.53".into(),
        routes,
        direct,
        ..Filter::default()
    };
    let on = |id: &str| Prefs {
        filter: Filter { id: Some(id.into()), routes: true, ..Filter::default() },
        ..Prefs::default()
    };
    let to = |s: Setup, default: &str| Setup { default_route: default.into(), ..s };
    let apps = |all: &[(&str, &str)]| {
        let mut s = all_routes();
        s.apps.extend(all.iter().map(|(k, v)| (k.to_string(), v.to_string())));
        s
    };
    let app = |id: &str| apps(&[(APPS[1], id)]);
    let site = |id: &str| Setup { sites: [("s.example".to_string(), id.to_string())].into(), ..all_routes() };
    let sent = |id: &str, vpn_dns, prefs: Prefs| {
        let mut s = Setup { prefs, ..all_routes() };
        let r = s.routes.iter_mut().find(|r| r.id == id).unwrap();
        (r.destinations, r.vpn_dns) = (vec!["d.example".into(), "10.20.5.0/24".into()], vpn_dns);
        s.added = [id.to_string()].into_iter().collect();
        s
    };
    let direct = || to(all_routes(), DIRECT);
    let filtered = |s: Setup, filter: Filter| Setup { prefs: Prefs { filter, ..Prefs::default() }, ..s };
    let cases = [
        // Provider blocking replaced by a filter that blocks less.
        (all_routes(), Setup { prefs: on("quad9"), ..all_routes() }, Loss::Blocking),
        // The filter at home is asked Direct once the home tunnel is gone.
        (
            Setup { home: home(&["192.168.1.0/24"]), ..filtered(direct(), own(false, true)) },
            filtered(direct(), own(false, true)),
            Loss::Lookups,
        ),
        // A website's HTTPS questions answered here, then sent out.
        (to(site(DIRECT), DIRECT), direct(), Loss::Lookups),
        // UDP refused where the exit carries none, then carried; or out Direct with the rest.
        (app("ss"), app("w"), Loss::Udp),
        (app("px"), app("fg"), Loss::Udp),
        (app("px"), app(DIRECT), Loss::ToDirect),
        (to(all_routes(), "px"), direct(), Loss::ToDirect),
        // A website that could not be reached, blocked or on a route waiting for its config, goes Direct.
        (site(BLOCK), site(DIRECT), Loss::ToDirect),
        (site("k1"), site(DIRECT), Loss::ToDirect),
        // A work network's domain and range that lose their FortiGate; or its domain the filter, for the network's own DNS.
        (to(sent("fg", false, Prefs::default()), DIRECT), direct(), Loss::ToDirect),
        (sent("fg", false, on("adguard")), sent("fg", true, on("adguard")), Loss::Filter),
    ];
    for (n, (a, b, loss)) in cases.iter().enumerate() {
        assert!(agree(a, b, &format!("case {n}")), "case {n}");
        let found = found(a, b, &Kin::default(), &mut Budget::default(), &NbNets::default()).unwrap();
        assert!(found.losses.values().any(|l| l.contains(loss)), "case {n}: {found:?}");
    }
    // An app set to Direct that runs as the program of one that leads: it changes nothing.
    assert!(!agree(&apps(&[(KIN, "w")]), &apps(&[(KIN, "w"), (APPS[0], DIRECT)]), "kin"));
}

/// The walk's matching of names and ranges against the engine's own: every list of a few setups' rules, asked of
/// `sing-box rule-set match` for the names and addresses at its edges. Skipped without that binary, as `sing-box check` is.
#[test]
fn names_and_ranges_match_as_the_engine_matches_them() {
    let Some(engine) = crate::providers::tests::sing_box_cli() else {
        eprintln!("sing-box-cli not found: the engine's matching not checked");
        return;
    };
    let g = &mut StdRng::seed_from_u64(0xE461E);
    let mut lists = Lists::default();
    let mut read = vec![];
    for _ in 0..4 {
        read.push(compile(&random(g), &Kin::default(), true, &Situation::default(), &mut lists).unwrap());
    }
    let written = |ip: u64| [24, 16, 8, 0].map(|n| (ip >> n & 255).to_string()).join(".");
    let around = |n: &String| [n.clone(), format!("zz-check.{n}"), format!("x{n}"), FREE.into()];
    let edges = |c: &String| {
        let (from, to) = bounds(ipv4(c).unwrap());
        [Some(from), Some(to - 1), from.checked_sub(1), Some(to).filter(|ip| *ip < 1 << 32)].into_iter().flatten()
    };
    // Each list as the engine reads it, a probe, and what the walk says of it.
    let mut asked: BTreeSet<(String, String, bool)> = BTreeSet::new();
    let program = Program::new(BTreeSet::new());
    let view = read[0].seen_by(&program);
    let named = |tests: Vec<Test>, host: &str| {
        let touched = Cell::new(false);
        let a = Asked { host: Some(host), given: false, ip: 0, real: false, kind: "A", touched: &touched };
        view.matches(&Rule { tests, invert: false, then: Then::Pass, by: By::None }, &a)
    };
    let none = Names::default;
    let rule = |k: &str, list: &Vec<String>| {
        serde_json::json!({"version": 3, "rules": [IndexMap::from([(k, list)])]}).to_string()
    };
    for (list, names) in lists.under.iter().filter(|(l, _)| !l.is_empty()) {
        for probe in list.iter().flat_map(around) {
            let walk = named(vec![Test::Name { exact: none(), under: names.clone(), below: none() }], &probe);
            asked.insert((rule("domain_suffix", list), probe, walk));
        }
    }
    for (list, names) in lists.exact.iter().filter(|(l, _)| !l.is_empty()) {
        for probe in list.iter().flat_map(around) {
            let walk = named(vec![Test::Name { exact: names.clone(), under: none(), below: none() }], &probe);
            asked.insert((rule("domain", list), probe, walk));
        }
    }
    // Only the names under one, as NetBird's "*.dev.lan" is written.
    let dotted = vec![".dev.lan".to_string()];
    for probe in around(&"dev.lan".into()) {
        let names: Names = Rc::new(["dev.lan".to_string()].into());
        let walk = named(vec![Test::Name { exact: none(), under: none(), below: names }], &probe);
        asked.insert((rule("domain_suffix", &dotted), probe, walk));
    }
    for (list, ranges) in &lists.ranges {
        for ip in list.iter().flat_map(edges) {
            asked.insert((rule("ip_cidr", list), written(ip), ranges.has(ip)));
        }
    }
    let dir = tempfile::tempdir().unwrap();
    let asked: Vec<_> = asked.into_iter().collect();
    assert!(asked.iter().any(|a| a.2) && asked.iter().any(|a| !a.2) && asked.len() > 100, "{}", asked.len());
    std::thread::scope(|s| {
        for (n, part) in asked.chunks(asked.len().div_ceil(4)).enumerate() {
            let (file, engine) = (dir.path().join(format!("{n}.json")), &engine);
            s.spawn(move || {
                for (rules, probe, walk) in part {
                    std::fs::write(&file, rules).unwrap();
                    let mut ask = std::process::Command::new(engine);
                    let out = ask.args(["rule-set", "match"]).arg(&file).arg(probe).output().unwrap();
                    let said = [out.stdout, out.stderr].map(|o| String::from_utf8_lossy(&o).into_owned()).concat();
                    assert!(out.status.success(), "{said}");
                    assert_eq!(*walk, said.contains("match rules"), "{probe} against {rules}: {said}");
                }
            });
        }
    });
}
