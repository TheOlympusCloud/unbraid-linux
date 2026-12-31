//! Provider connection limits: what an account allows and what unbraid uses of it. The texts are the same for every
//! provider: only the name, numbers and unit change.

use crate::APP;
use crate::clock::elapsed_realtime;
use crate::model::Setup;
use crate::providers::{self, Limit, Provider};
use indexmap::{IndexMap, IndexSet};
use std::collections::HashMap;
use std::sync::{Mutex, MutexGuard, PoisonError};

/// Page setting with the user's own limit for a provider, a whole number; unset = the provider's.
pub const LIMIT_OPT: &str = "limit";

pub fn units(n: i32, unit: &str) -> String {
    format!("{n} {unit}{}", if n == 1 { "" } else { "s" })
}

/// The account's line on a provider page: `n` is what unbraid uses now, `limit` none when unknown, `all` what the
/// provider counts in use. Without a fixed cap, `limit` is the user's own warning.
pub fn line(name: &str, limit: Option<i32>, unit: &str, n: i32, all: Option<i32>, no_fixed_cap: bool) -> String {
    let using = format!("{APP} is using {}.", units(n, unit).replacen(' ', &format!(" {name} "), 1));
    if no_fixed_cap {
        return limit.map_or(using.clone(), |l| format!("{using} Your warning is set to {l}."));
    }
    // The provider can count late: never fewer than unbraid itself uses.
    match (limit, all.map(|all| all.max(n))) {
        (Some(limit), Some(all)) => format!(
            "{name} allows {}. {} in use, {}by {APP}.",
            units(limit, unit),
            if all == 1 { "1 is".to_string() } else { format!("{all} are") },
            if all == n { String::new() } else { format!("{n} of them ") }
        ),
        (Some(limit), None) => {
            format!("{name} allows {}. {APP} is using {n}. Your other devices aren't counted.", units(limit, unit))
        }
        (None, _) => {
            format!(
                "{using} Check how many your plan allows: over the limit, routes can stop working without an error."
            )
        }
    }
}

/// Before a change that would take `o`'s provider, `name`, over its limit.
pub fn warning(name: &str, o: &Over) -> String {
    let Over { limit, n, unit, others, .. } = o;
    let units = units(*limit, unit);
    if o.no_fixed_cap {
        return format!("You set a warning at {units} for {name}. This would make it {n}.");
    }
    let others = if *others > 0 { format!(", {others} of them in your other apps") } else { String::new() };
    format!(
        "{name} allows {units}. This would make it {n}{others}. Over the limit, routes can stop working without an error."
    )
}

/// A sign-in the provider refused because every slot is taken.
pub fn full(name: &str, limit: Option<i32>, unit: &str) -> String {
    format!(
        "All {}{name} {unit}s are in use. Sign out another device, then try again.",
        limit.map(|l| format!("{l} ")).unwrap_or_default()
    )
}

/// A route that fails on and off.
pub fn dropping(route: &str, name: &str, plan: &Limit) -> String {
    if plan.no_fixed_cap {
        return format!("{route} keeps dropping.");
    }
    format!("{route} keeps dropping. {name} may be over its {} limit.", plan.unit)
}

/// The limit that applies: the user's own ([`LIMIT_OPT`]) before the provider's.
pub fn effective(p: &Limit, own: Option<&str>) -> Option<i32> {
    own.and_then(|o| o.parse::<i32>().ok()).filter(|n| (1..=999).contains(n)).or(p.value)
}

/// A change that would take `provider` to `n` connections, over its `limit`; `others` of them are other apps'.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Over {
    pub provider: String,
    pub limit: i32,
    pub n: i32,
    pub unit: String,
    pub others: i32,
    pub no_fixed_cap: bool,
}

/// How long a provider's count is trusted (ms), so a change is checked without asking the provider.
const FRESH: i64 = 30 * 60_000;
/// While the window is open, a provider is asked again this long (ms) after the last time: before the count runs out.
pub const AGAIN: i64 = FRESH - 5 * 60_000;
/// The same after a question that brought no count.
const SOON: i64 = if cfg!(test) { 100 } else { 60_000 };

/// Connections each provider last counted beyond unbraid's own (its account's other apps'), from
/// [`Provider::in_use`].
#[derive(Default)]
pub struct Counts(Mutex<HashMap<String, Count>>);

struct Count {
    account: String,
    others: i32,
    at: i64,
}

impl Counts {
    fn held(&self) -> MutexGuard<'_, HashMap<String, Count>> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Only for the `account` it was counted for: another sign-in starts from nothing.
    pub fn others(&self, provider: &str, account: Option<&String>) -> i32 {
        self.others_at(provider, account, elapsed_realtime())
    }

    fn others_at(&self, provider: &str, account: Option<&String>, now: i64) -> i32 {
        let counts = self.held();
        let fresh = |c: &&Count| Some(&c.account) == account && now - c.at < FRESH;
        counts.get(provider).filter(fresh).map_or(0, |c| c.others)
    }

    /// Asks `p` what it counts in use for `account`, and notes it: `own` says how many tunnels unbraid runs to it.
    /// Blocks.
    pub fn ask(&self, p: &dyn Provider, account: &str, own: impl Fn() -> i32) -> Option<i32> {
        let before = own();
        let all = p.in_use(account);
        self.counted(p.id(), account, all, (before, own()), elapsed_realtime());
        all
    }

    /// Asks about all `accounts`, by provider, and says how long (ms) until they are to be asked about again; `own` as in
    /// [`Counts::ask`]. Blocks.
    pub fn ask_all(&self, accounts: &IndexMap<String, String>, own: impl Fn(&str) -> i32) -> i64 {
        let start = elapsed_realtime();
        let mut next = AGAIN;
        for (id, account) in accounts {
            let Some(p) = providers::get(id) else { continue };
            self.ask(p, account, || own(id));
            if p.counts_in_use(account) && !self.held().get(id).is_some_and(|c| c.account == *account && c.at >= start)
            {
                next = SOON;
            }
        }
        next
    }

    /// Notes what `provider` counts in use for `account` (none = not known). `own`: unbraid's tunnels before it was asked
    /// and once the answer came; a different figure makes the answer unreliable. Without a good answer the last count
    /// stays, until it runs out.
    fn counted(&self, provider: &str, account: &str, all: Option<i32>, own: (i32, i32), now: i64) {
        let Some(all) = all.filter(|_| own.0 == own.1) else { return };
        let count = Count { account: account.into(), others: (all - own.0).max(0), at: now };
        self.held().insert(provider.into(), count);
    }

    /// The counts of `accounts` don't run out yet: what they hold back stays so until their providers answer again.
    pub fn hold(&self, accounts: &IndexMap<String, String>) {
        let now = elapsed_realtime();
        let ours = |p: &String, c: &Count| accounts.get(p) == Some(&c.account);
        self.held().iter_mut().filter(|(p, c)| ours(p, c)).for_each(|(_, c)| c.at = now);
    }

    /// Every count as it would be `ms` later.
    #[cfg(test)]
    pub fn age(&self, ms: i64) {
        self.held().values_mut().for_each(|c| c.at -= ms);
    }

    /// Forgets the counts of providers no longer signed in.
    pub fn forget_except(&self, accounts: &IndexMap<String, String>) {
        self.held().retain(|p, _| accounts.contains_key(p));
    }
}

/// Separate tunnels `s` opens to `provider`: one per active route, since unpinned routes are spread over different
/// servers ([`crate::link_picker`]); routes pinned to one server over the same protocol share its tunnel. A server is its
/// host and name together, as AirVPN gives every server in a country one host name, and on PIA its city too.
pub fn tunnels(s: &Setup, provider: &str) -> usize {
    s.active_routes()
        .into_iter()
        .filter(|r| !r.imported() && r.loc.provider == provider)
        .map(|r| match &r.loc.pinned {
            Some(p) => {
                let protocol = r.loc.protocol.as_deref().unwrap_or("null");
                format!("{}|{}|{protocol}|{}", p.host, p.name, r.loc.pin_city().unwrap_or_default())
            }
            None => r.id.clone(),
        })
        .collect::<IndexSet<_>>()
        .len()
}

/// The first provider counted per tunnel that `new` takes over its known limit with more tunnels than `old` had, counting
/// the connections its other apps hold (`others`).
pub fn over(
    old: &Setup,
    new: &Setup,
    others: impl Fn(&str) -> i32,
    limit: impl Fn(&str) -> Option<Limit>,
) -> Option<Over> {
    let providers: IndexSet<String> =
        new.active_routes().into_iter().filter(|r| !r.imported()).map(|r| r.loc.provider.clone()).collect();
    providers.into_iter().find_map(|p| {
        let l = limit(&p).filter(|l| l.per_tunnel)?;
        let max = effective(&l, new.opt(&p, LIMIT_OPT).as_deref())?;
        let (mine, others) = (tunnels(new, &p), others(&p));
        let n = mine as i32 + others;
        (n > max && mine > tunnels(old, &p)).then_some(Over {
            provider: p,
            limit: max,
            n,
            unit: l.unit,
            others,
            no_fixed_cap: l.no_fixed_cap,
        })
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Location, Route, Server};
    use crate::providers::airvpn;
    use indexmap::IndexMap;
    use std::sync::Arc;

    fn limit(unit: &str, per_tunnel: bool, value: Option<i32>) -> Limit {
        Limit { unit: unit.into(), per_tunnel, value, no_fixed_cap: false }
    }

    fn over_at(limit: i32, n: i32, no_fixed_cap: bool) -> Over {
        Over { provider: "x".into(), limit, n, unit: "connection".into(), others: 0, no_fixed_cap }
    }

    /// A provider without a fixed cap: only the user's own number warns, and nothing blames a plan's limit.
    #[test]
    fn no_fixed_cap_wording() {
        let said = |limit, n| line("PIA", limit, "connection", n, None, true);
        assert_eq!("unbraid is using 2 PIA connections.", said(None, 2));
        assert_eq!("unbraid is using 1 PIA connection. Your warning is set to 3.", said(Some(3), 1));
        assert_eq!(
            "You set a warning at 3 connections for PIA. This would make it 4.",
            warning("PIA", &over_at(3, 4, true))
        );
        let plan = Limit { no_fixed_cap: true, ..limit("connection", true, None) };
        assert_eq!("Netherlands keeps dropping.", dropping("Netherlands", "PIA", &plan));
        assert_eq!((None, Some(3)), (effective(&plan, None), effective(&plan, Some("3"))));
    }

    /// On PIA, servers in two cities share a name: each city's is a tunnel of its own.
    #[test]
    fn a_pia_pin_counts_once_per_city() {
        let pin = |city: &str| Location {
            pinned: Some(Server {
                name: "shared".into(),
                host: "shared".into(),
                city: city.into(),
                ..Server::default()
            }),
            ..Location::of("pia")
        };
        let with = |city: &str| Setup {
            routes: vec![Route::new("a", pin("East")), Route::new("b", pin(city))],
            default_route: "a".into(),
            apps: IndexMap::from([("app".to_string(), "b".to_string())]),
            ..Setup::default()
        };
        assert_eq!((1, 2), (tunnels(&with("East"), "pia"), tunnels(&with("West"), "pia")));
    }

    /// One wording for every provider: only the name, the numbers and the unit change.
    #[test]
    fn fixed_wording() {
        assert_eq!(
            "Proton VPN Free allows 1 connection. unbraid is using 2. Your other devices aren't counted.",
            line("Proton VPN Free", Some(1), "connection", 2, None, false)
        );
        assert_eq!(
            "IVPN allows 5 devices. unbraid is using 1. Your other devices aren't counted.",
            line("IVPN", Some(5), "device", 1, None, false)
        );
        assert_eq!(
            "Mullvad allows 5 devices. 1 is in use, by unbraid.",
            line("Mullvad", Some(5), "device", 1, Some(1), false)
        );
        assert_eq!(
            "Mullvad allows 5 devices. 3 are in use, 1 of them by unbraid.",
            line("Mullvad", Some(5), "device", 1, Some(3), false)
        );
        assert_eq!(
            "Mullvad allows 5 devices. 2 are in use, by unbraid.",
            line("Mullvad", Some(5), "device", 2, Some(1), false),
            "a count that lags behind"
        );
        assert_eq!(
            "AirVPN allows 5 connections. 4 are in use, 2 of them by unbraid.",
            line("AirVPN", Some(5), "connection", 2, Some(4), false)
        );
        assert_eq!(
            "unbraid is using 2 PIA connections. Check how many your plan allows: over the limit, routes can stop working without an error.",
            line("PIA", None, "connection", 2, None, false)
        );
        assert_eq!(
            "unbraid is using 1 Proton VPN connection. Check how many your plan allows: over the limit, routes can stop working without an error.",
            line("Proton VPN", None, "connection", 1, None, false)
        );
        assert_eq!(
            "NordVPN allows 10 connections. This would make it 11. Over the limit, routes can stop working without an error.",
            warning("NordVPN", &over_at(10, 11, false))
        );
        assert_eq!(
            "All 5 IVPN devices are in use. Sign out another device, then try again.",
            full("IVPN", Some(5), "device")
        );
        assert_eq!(
            "All IVPN devices are in use. Sign out another device, then try again.",
            full("IVPN", None, "device")
        );
        assert_eq!(
            "Netherlands keeps dropping. Proton VPN Free may be over its connection limit.",
            dropping("Netherlands", "Proton VPN Free", &limit("connection", true, Some(1)))
        );
    }

    /// The user's own figure wins; empty or nonsense falls back to the provider's, which may be unknown.
    #[test]
    fn own_limit_first() {
        let p = limit("connection", true, Some(10));
        assert_eq!(Some(3), effective(&p, Some("3")));
        assert_eq!(Some(10), effective(&p, Some("")));
        assert_eq!(Some(10), effective(&p, None));
        assert_eq!(Some(10), effective(&p, Some("0")));
        assert_eq!(Some(10), effective(&p, Some("abc")));
        assert_eq!(None, effective(&limit("connection", true, None), Some("")));
        assert_eq!(Some(7), effective(&limit("connection", true, None), Some("7")));
    }

    /// What each provider declares: known figures only where documented or reported, how unbraid counts its own use.
    #[test]
    fn providers() {
        use crate::providers::Provider;
        use crate::providers::{
            ivpn::Ivpn, mullvad::Mullvad, nord::Nord, pia::Pia, proton::PROTON, proton::PROTON_FREE,
            surfshark::Surfshark, windscribe::Windscribe,
        };
        assert_eq!(limit("connection", true, Some(10)), Nord.limit(""));
        assert_eq!(limit("connection", true, Some(1)), PROTON_FREE.limit(""));
        assert_eq!(limit("connection", true, Some(10)), PROTON.limit(""));
        assert_eq!(limit("device", false, Some(5)), Mullvad.limit(""));
        for p in [&Pia as &dyn Provider, &Surfshark, &Windscribe] {
            assert_eq!(Limit { no_fixed_cap: true, ..limit("connection", true, None) }, p.limit(""), "{}", p.id());
        }
        let ivpn = r#"{"accountId":"i-AAAA-BBBB-CCCC","sessionToken":"t","privateKey":"k","ipAddress":"10.0.0.2","device":"Tidy Falcon","limit":5}"#;
        assert_eq!(limit("device", false, Some(5)), Ivpn.limit(ivpn));
        assert_eq!(
            limit("device", false, None),
            Ivpn.limit(r#"{"accountId":"a","sessionToken":"t","privateKey":"k","ipAddress":"10.0.0.2"}"#)
        );
        assert_eq!(limit("device", false, None), Ivpn.limit("not json"));
    }

    fn no() -> Server {
        Server {
            name: "NO-FREE#6".into(),
            host: "node-no-12.protonvpn.net".into(),
            ip: "1.2.3.4".into(),
            public_key: "k".into(),
            load: -1,
            ..Default::default()
        }
    }
    fn pf(id: &str, country: &str, pin: Option<Server>) -> Route {
        Route::new(
            id,
            Location {
                provider: "proton-free".into(),
                country_code: Some(country.into()),
                country: Some(country.into()),
                pinned: pin,
                ..Default::default()
            },
        )
    }
    fn nord() -> Route {
        Route::new("nl", Location::country("nord", 153, "NL", "Netherlands"))
    }
    fn limits(p: &str) -> Option<Limit> {
        match p {
            "proton-free" => Some(limit("connection", true, Some(1))),
            "nord" => Some(limit("connection", true, Some(10))),
            _ => None,
        }
    }
    fn apps(pairs: &[(&str, &str)]) -> IndexMap<String, String> {
        pairs.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect()
    }

    /// One tunnel per active route; routes pinned to one server share it; routes without apps open none.
    #[test]
    fn counts_tunnels() {
        let s = Setup {
            routes: vec![nord(), pf("a", "NO", None), pf("b", "NL", None), pf("c", "JP", None)],
            default_route: "nl".into(),
            apps: apps(&[("x", "a"), ("y", "b")]),
            ..Setup::default()
        };
        assert_eq!(2, tunnels(&s, "proton-free"));
        assert_eq!(1, tunnels(&s, "nord"));
        let pinned = Setup { routes: vec![nord(), pf("a", "NO", Some(no())), pf("b", "NO", Some(no()))], ..s.clone() };
        assert_eq!(1, tunnels(&pinned, "proton-free"));
        let nord_pin = Server {
            name: "nl1302".into(),
            host: "nl1302.nordvpn.com".into(),
            ip: "1.1.1.1".into(),
            public_key: "k".into(),
            load: 4,
            ..Default::default()
        };
        let protocols = Setup {
            routes: vec![
                Route::new("x", Location { pinned: Some(nord_pin.clone()), ..Location::of("nord") }),
                Route::new(
                    "y",
                    Location { pinned: Some(nord_pin), protocol: Some("openvpn_udp".into()), ..Location::of("nord") },
                ),
            ],
            default_route: "x".into(),
            apps: apps(&[("a", "y")]),
            ..Setup::default()
        };
        assert_eq!(2, tunnels(&protocols, "nord")); // one server, two protocols: two tunnels
        // AirVPN gives every server in a country one host name: two pinned servers there are two tunnels.
        let air = |id: &str, name: &str| {
            let sv = Server { name: name.into(), host: "nl.vpn.airdns.org".into(), ..Server::default() };
            Route::new(id, Location { pinned: Some(sv), ..Location::of("airvpn") })
        };
        let air = Setup {
            routes: vec![air("x", "Alchiba"), air("y", "Alhena"), air("z", "Alchiba")],
            default_route: "x".into(),
            apps: apps(&[("a", "y"), ("b", "z")]),
            ..Setup::default()
        };
        assert_eq!(2, tunnels(&air, "airvpn"));
    }

    /// Only a change that adds a tunnel over the limit asks; changes that keep or lower the count, or other providers, don't.
    #[test]
    fn asks_only_when_going_over() {
        let one = Setup {
            routes: vec![nord(), pf("a", "NO", None), pf("b", "NL", None)],
            default_route: "nl".into(),
            apps: apps(&[("x", "a")]),
            ..Setup::default()
        };
        let with = |s: &Setup, k: &str, v: &str| {
            let mut s = s.clone();
            s.apps.insert(k.into(), v.into());
            s
        };
        let two = with(&one, "y", "b");
        assert_eq!(
            Some(Over { provider: "proton-free".into(), ..over_at(1, 2, false) }),
            over(&one, &two, |_| 0, limits)
        );
        assert_eq!(None, over(&two, &with(&two, "z", "b"), |_| 0, limits)); // already over: no new tunnel
        assert_eq!(None, over(&two, &one, |_| 0, limits)); // fewer
        assert_eq!(None, over(&one, &with(&one, "z", "a"), |_| 0, limits)); // same route
        let shared =
            Setup { routes: vec![nord(), pf("a", "NO", Some(no())), pf("b", "NO", Some(no()))], ..one.clone() };
        assert_eq!(None, over(&shared, &with(&shared, "y", "b"), |_| 0, limits)); // same server
        assert_eq!(None, over(&one, &two, |_| 0, |_| None)); // not signed in or unknown: never asks
        let mut own = two.clone();
        own.opts.insert("proton-free".into(), [("limit".to_string(), "2".to_string())].into_iter().collect());
        assert_eq!(None, over(&one, &own, |_| 0, limits)); // the user's own limit counts
        assert_eq!(None, over(&one, &two, |_| 0, |_| Some(limit("device", false, Some(1))))); // one session for the account
        // Other apps' connections, as the provider last counted them, count too; a change that adds none never asks.
        let nl2 = Route::new("nl2", Location { city: Some("Amsterdam".into()), ..nord().loc });
        let first = Setup { routes: vec![nord(), nl2], default_route: "nl".into(), ..Setup::default() };
        let second = with(&first, "x", "nl2");
        assert_eq!(None, over(&first, &second, |_| 0, limits));
        let nine = |p: &str| if p == "nord" { 9 } else { 0 };
        let asked = Over { provider: "nord".into(), others: 9, ..over_at(10, 11, false) };
        assert_eq!(Some(asked.clone()), over(&first, &second, nine, limits));
        assert_eq!(None, over(&second, &with(&second, "y", "nl2"), nine, limits));
        assert_eq!(
            "NordVPN allows 10 connections. This would make it 11, 9 of them in your other apps. Over the limit, routes can stop working without an error.",
            warning("NordVPN", &asked)
        );
    }

    /// Trusted for half an hour, for the account it was counted for; dropped once signed out. An answer that says nothing,
    /// or came while unbraid's own changed, neither replaces a count nor makes it last longer.
    #[test]
    fn other_apps_are_counted_for_a_while() {
        let c = Counts::default();
        let (acct, another) = ("acct".to_string(), "another".to_string());
        let others = |account: &String, now| c.others_at("airvpn", Some(account), now);
        let counted_at = |all, own, now| c.counted("airvpn", &acct, all, own, now);
        let counted = |all, own| counted_at(all, own, 1_000);
        counted(Some(4), (1, 1));
        assert_eq!((3, 0), (others(&acct, 1_000 + FRESH - 1), others(&acct, 1_000 + FRESH)));
        assert_eq!((0, 0), (others(&another, 1_000), c.others_at("airvpn", None, 1_000)));
        counted(Some(0), (2, 2));
        assert_eq!(0, others(&acct, 1_000), "a count that lags behind");
        counted(Some(4), (0, 0));
        counted_at(Some(5), (0, 1), 2_000);
        counted_at(None, (0, 0), 2_000);
        assert_eq!((4, 0), (others(&acct, 2_000), others(&acct, 1_000 + FRESH)));
        c.forget_except(&IndexMap::from([("airvpn".to_string(), another.clone())]));
        assert_eq!(4, others(&acct, 1_000));
        c.forget_except(&IndexMap::from([("nord".to_string(), acct.clone())]));
        assert_eq!(0, others(&acct, 1_000));
    }

    /// Asked again soon when an account that can be counted wasn't; one that can't be waits like the rest.
    #[test]
    fn a_missing_count_is_asked_for_again_soon() {
        let _held = crate::providers::tests::offline();
        let c = Counts::default();
        let account = |key: Option<String>| {
            serde_json::json!({ "privateKey": "k", "address": ["10.0.0.2/32"], "dns": ["10.0.0.1"], "port": 1637,
                "mtu": 1320, "apiKey": key })
            .to_string()
        };
        let signed = |a: String| IndexMap::from([("airvpn".to_string(), a), ("nord".to_string(), "token".to_string())]);
        let (keyed, pasted) = (signed(account(Some("a".repeat(32)))), signed(account(None)));
        assert_eq!((SOON, AGAIN), (c.ask_all(&keyed, |_| 0), c.ask_all(&pasted, |_| 0)), "no answer");
        *airvpn::API_CALL.write().unwrap() =
            Arc::new(|_, _, _| Ok(r#"{"user":{"login":"x"},"sessions":[{},{}]}"#.into()));
        assert_eq!(AGAIN, c.ask_all(&keyed, |_| 0));
        // unbraid connects before the answer is there.
        let own = std::cell::Cell::new(0);
        let connecting = |_: &str| own.replace(own.get() + 1);
        std::thread::sleep(std::time::Duration::from_millis(2));
        assert_eq!((SOON, 2), (c.ask_all(&keyed, connecting), c.others("airvpn", keyed.get("airvpn"))));
    }
}
