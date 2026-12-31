//! Whether a tunnel still carries traffic: a STUN binding round trip (a ~100-byte UDP query) through it to either of
//! two servers, or HTTPS. A WireGuard tunnel whose server stopped answering (a key now used by another device on that
//! server, a server taken down) otherwise stays up but silent, and its apps just time out.

use crate::error::Error;
use crate::model::{Link, Route, Setup};
use crate::probe;
use crate::providers::nord::DEDICATED_IP;
use crate::providers::proton;
use crate::vpn::live;
use indexmap::{IndexMap, IndexSet};
use std::time::Duration;
use tokio::sync::RwLock;
use tokio::task::JoinSet;

/// Routes whose tunnel is checked: a provider's, and an own server meant to reach the internet.
pub fn eligible(r: &Route) -> bool {
    !r.imported() || r.checks_internet()
}

/// Routes that get another server when theirs is dead; a pinned one, a Dedicated IP or the server of Proton's config keeps
/// it.
pub fn movable(r: &Route) -> bool {
    let fixed = [DEDICATED_IP, proton::CONFIGURED];
    !r.imported() && r.loc.pinned.is_none() && !r.loc.group.as_deref().is_some_and(|g| fixed.contains(&g))
}

/// Routes shown as failing after a round: those `marked` before or `dead` now, still `eligible`, but for the ones that
/// `passed`.
pub fn failing(
    marked: &IndexSet<String>,
    eligible: &IndexSet<String>,
    passed: &IndexSet<String>,
    dead: &IndexSet<String>,
) -> IndexSet<String> {
    let still = marked.iter().filter(|id| !passed.contains(*id));
    still.chain(dead).filter(|id| eligible.contains(*id)).cloned().collect()
}

const SERVERS: [&str; 2] = ["stun.l.google.com:19302", "stun.cloudflare.com:3478"];
const SITES: [&str; 2] = ["www.google.com", "www.cloudflare.com"];

/// One check's whole budget; a slower answer counts as none.
pub const BUDGET: i64 = 8_000;
/// A failing tunnel is checked again this soon, twice, before waiting for [`RECOVER`].
pub const QUICK: i64 = 10_000;
/// How long a failing tunnel gets to come back on its own server (WireGuard re-handshakes, OpenVPN restarts).
pub const RECOVER: i64 = 60_000;
/// After a dead tunnel was handled, how long before the same route is handled again.
pub const COOLDOWN: i64 = 120_000;
/// No checks this long after a new network, an engine start or a wake from sleep: tunnels are still settling.
pub const GRACE: i64 = 30_000;
/// The computer's awake time falling this far behind real time means it slept in between.
pub const SLEPT: i64 = 6_000;
/// After a sleep, results older than this no longer count (ms): the computer may have slept all night.
pub const KEPT: i64 = 3_600_000;

/// Some networks and providers block STUN, so HTTPS is tried too, from 3 s on, and a second site 2 s after the first,
/// for an exit where one of them is blocked; the first answer wins and stops the others. Never takes much longer than
/// [`BUDGET`]. A tunnel that carries TCP only (a Shadowsocks plugin) gets HTTPS alone: the engine would send STUN
/// straight to its server, past the plugin.
pub async fn reachable(tag: &str) -> bool {
    let (stun, web) = (tag.to_string(), tag.to_string());
    let binding = move |server| {
        let t = stun.clone();
        async move { binding(server, &t).await }
    };
    let https = move |site| {
        let t = web.clone();
        async move { https(&t, site).await }
    };
    first_answer(!tcp_only(tag), binding, https).await
}

fn tcp_only(tag: &str) -> bool {
    live().tcp_only.read().unwrap().contains(tag)
}

async fn first_answer<S, H>(udp: bool, stun: impl Fn(&'static str) -> S, https: impl Fn(&'static str) -> H) -> bool
where
    S: Future<Output = bool> + Send + 'static,
    H: Future<Output = bool> + Send + 'static,
{
    let mut checks = JoinSet::new();
    let after = |ms: u64| tokio::time::sleep(Duration::from_millis(ms));
    // A quick answer saves a second lookup and STUN session on every healthy tunnel.
    for (server, wait) in SERVERS.into_iter().zip([0, 250]).filter(|_| udp) {
        let binding = stun(server);
        checks.spawn(async move {
            after(wait).await;
            binding.await
        });
    }
    for (site, wait) in SITES.into_iter().zip([0, 2_000]) {
        let handshake = https(site);
        checks.spawn(async move {
            after(wait + if udp { 3_000 } else { 0 }).await;
            handshake.await
        });
    }
    let first = async {
        while let Some(answered) = checks.join_next().await {
            if answered.unwrap_or(false) {
                return true;
            }
        }
        false
    };
    tokio::time::timeout(Duration::from_millis(BUDGET as u64), first).await.unwrap_or(false)
}

/// A TLS handshake with `site` through `tag`, over the app's own way into that exit ([`crate::probe`]).
async fn https(tag: &str, site: &'static str) -> bool {
    let t = tag.to_string();
    probe::cancellable(move |raw| probe::open(&t, site, 443, 5_000, raw, None).map(|c| c.close())).await.is_ok()
}

/// Tunnels a round's failures may be blamed on: none when every checked tunnel failed and neither site answered over the
/// computer's own network (`direct`), since then it is likely that network that is down, not the servers.
pub async fn blame(
    down: IndexSet<String>,
    checked: &IndexSet<String>,
    direct: impl AsyncFnOnce() -> bool,
) -> Option<IndexSet<String>> {
    if !down.is_empty() && down == *checked && !direct().await { None } else { Some(down) }
}

/// As [`blame`], also saying which of the `checked` tunnels the round judges. When not even the computer's own network
/// seemed to work, a `provider` that answers over it says otherwise: then the tunnels it can speak for (`its`) are blamed,
/// and the others left alone. A network can block the sites [`direct`] asks and still work.
pub async fn blame_with_provider(
    down: IndexSet<String>,
    checked: IndexSet<String>,
    its: &IndexSet<String>,
    direct: impl AsyncFnOnce() -> bool,
    provider: impl AsyncFnOnce() -> bool,
) -> (IndexSet<String>, Option<IndexSet<String>>) {
    let scoped: IndexSet<String> = down.intersection(its).cloned().collect();
    match blame(down, &checked, direct).await {
        None if !scoped.is_empty() && provider().await => (scoped.clone(), Some(scoped)),
        down => (checked, down),
    }
}

/// A quick round of only failures, `checked`, that not even the computer's own network explained can ask one other of the
/// tunnels `by_tag` (tag → its routes): one with a route that `passed` its latest check, as `running` has it and `saved`
/// still does. Only a fresh answer counts, and only the `checked` tunnels are blamed then.
pub async fn blame_with_witness(
    checked: &IndexSet<String>,
    by_tag: &IndexMap<String, Vec<String>>,
    passed: &IndexSet<String>,
    (running, saved): (&Setup, &Setup),
    probe: impl AsyncFnOnce(&str) -> bool,
) -> Option<IndexSet<String>> {
    let active: IndexSet<&str> = saved.active_routes().into_iter().map(|r| r.id.as_str()).collect();
    // What a check is about: everything but the route's colour.
    let as_checked = |s: &Setup, id: &str| s.route(Some(id)).map(|r| Route { hue: 0, ..r.clone() });
    let answers = |id: &String| {
        let now = as_checked(saved, id).filter(|r| active.contains(id.as_str()) && eligible(r));
        passed.contains(id) && now.is_some() && now == as_checked(running, id)
    };
    let (witness, _) = by_tag.iter().find(|(t, ids)| !checked.contains(*t) && ids.iter().any(answers))?;
    probe(witness).await.then(|| checked.clone())
}

/// Of the tunnels `by_tag` (tag → its routes), those Mullvad's API can speak for: in its Shadowsocks disguise, which
/// reaches a server the way that API is reached, and with no other provider's route on them.
pub fn mullvad_tags(
    s: &Setup,
    by_tag: &IndexMap<String, Vec<String>>,
    links: &IndexMap<String, Link>,
) -> IndexSet<String> {
    if s.disguise("mullvad").as_deref() != Some("shadowsocks") {
        return IndexSet::new();
    }
    let disguised = |id: &String| {
        s.route(Some(id)).is_some_and(|r| !r.imported() && r.loc.provider == "mullvad")
            && links.get(id).is_some_and(|l| l.offers("shadowsocks") && l.hop_entry().is_none())
    };
    let its = by_tag.iter().filter(|(_, ids)| !ids.is_empty() && ids.iter().all(disguised));
    its.map(|(t, _)| t.clone()).collect()
}

/// A tunnel's latest checks, oldest first (true = answered), as kept for [`dropping`]: the last six.
pub fn record(history: &[bool], ok: bool) -> Vec<bool> {
    let all = [history, &[ok]].concat();
    all[all.len().saturating_sub(6)..].to_vec()
}

/// A tunnel that keeps dropping: three or more of its last six checks failed and it hasn't answered three in a row
/// since. One that stays down is moved to another server instead; this catches the ones that come and go, like two
/// tunnels taking turns on an account with one connection.
pub fn dropping(history: &[bool]) -> bool {
    history.iter().filter(|ok| !**ok).count() >= 3 && !settled(history)
}

/// A tunnel's run of failed checks: how many, since when and the latest (elapsed-realtime ms). None = all well.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct Streak {
    pub fails: i32,
    pub since: i64,
    pub last: i64,
}

pub fn next(s: &Streak, ok: bool, now: i64) -> Streak {
    if ok {
        Streak::default()
    } else {
        Streak { fails: s.fails + 1, since: if s.fails == 0 { now } else { s.since }, last: now }
    }
}

/// When a failing tunnel is checked again on its own: twice [`QUICK`] apart, then once [`RECOVER`] after its first
/// failure, never before `hold`. None = only with the regular rounds.
pub fn due(s: &Streak, hold: i64) -> Option<i64> {
    if s.fails == 0 {
        None
    } else if s.fails < 3 {
        Some((s.last + QUICK).max(hold))
    } else {
        Some((s.since + RECOVER).max(hold))
    }
}

/// Dead: four failures over at least [`RECOVER`], so it had its chance to come back on the same server.
pub fn dead(s: &Streak, now: i64, hold: i64) -> bool {
    s.fails >= 4 && now - s.since >= RECOVER && now >= hold
}

/// After a dead tunnel was moved and its new server doesn't work either, the waits before the next move: 2, 5, 15, 30 min.
pub const BACKOFF: [i64; 4] = [COOLDOWN, 5 * 60_000, 15 * 60_000, 30 * 60_000];

/// A route's dead tunnels handled in a row on this network, and when it may be handled again (elapsed-realtime ms).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct Moves {
    pub count: usize,
    pub hold: i64,
}

/// A dead tunnel handled at `now`. Each move waits the next of [`BACKOFF`] before another; the move after the last wait
/// is judged as soon as it is dead again; dead after that too, it is never moved again on this network
/// ([`doesnt_work`]), but still handled every [`COOLDOWN`] while dead, which only checks whether its provider removed
/// this computer.
pub fn moved(m: Moves, now: i64) -> Moves {
    let wait = match BACKOFF.get(m.count) {
        Some(w) => *w,
        None if m.count == BACKOFF.len() => 0,
        None => COOLDOWN,
    };
    Moves { count: m.count + 1, hold: now + wait }
}

/// A dead tunnel handled at `now`: its run of moves and when it may be handled again. Only one the app `acts` on (moves
/// it, or tries another port: each restarts every tunnel) spends the move budget; any other (an own server, a pinned
/// one on a set port) is judged again after [`COOLDOWN`], so its warning keeps coming back while it fails. So is a
/// pinned one in Mullvad's disguise, whose next hop restarts every tunnel too: its few hops are the limit there.
pub fn handle(m: Option<Moves>, now: i64, acts: bool) -> (Option<Moves>, i64) {
    if acts {
        let next = moved(m.unwrap_or_default(), now);
        (Some(next), next.hold)
    } else {
        (m, now + COOLDOWN)
    }
}

/// Moved after every wait and still dead: it doesn't work on this network, so it stays where it is.
pub fn doesnt_work(m: &Moves) -> bool {
    m.count > BACKOFF.len() + 1
}

/// Answered its last three regular checks: the moves before no longer count.
pub fn settled(history: &[bool]) -> bool {
    history.len() >= 3 && history[history.len() - 3..].iter().all(|ok| *ok)
}

/// Whether `history` ends a route's run of moves `m`. One it gave up on ([`doesnt_work`]) stays given up until the
/// network changes or the user reconnects, however well it answers meanwhile: otherwise short recoveries would restart
/// the moves.
pub fn ends(m: Option<&Moves>, history: &[bool]) -> bool {
    settled(history) && !m.is_some_and(doesnt_work)
}

/// HTTPS over `network` itself, past every tunnel: the engine sends the app's own traffic out directly.
pub async fn direct(network: Option<&str>) -> bool {
    if network.is_none() {
        return false;
    }
    let answers = |url: &str| match crate::http::get(url, &[]) {
        Ok(_) => true,
        // A redirect isn't followed, but it is an answer.
        Err(Error::Status { code }) => (200..=399).contains(&code),
        Err(_) => false,
    };
    tokio::task::spawn_blocking(move || online(answers)).await.unwrap_or(false)
}

/// Where Google is blocked, another site can still show that the computer is online.
fn online(answers: impl Fn(&str) -> bool) -> bool {
    ["https://www.google.com/generate_204", "https://www.cloudflare.com/robots.txt"].into_iter().any(answers)
}

/// Held by each STUN check until the engine reports on it, which it does once it holds the running tunnel: a restart
/// ends such a check, while one the engine took but hadn't started could still start on the new engine.
static OPENING: RwLock<()> = RwLock::const_new(());

/// Runs `mark` (some tunnels are TCP-only from now on), then waits, up to 2 s, until every STUN check asked for before
/// it is under way. The next ones see the mark, so none reaches a tunnel that a restart turns TCP-only.
pub async fn no_more_udp(mark: impl FnOnce()) {
    mark();
    let _ = tokio::time::timeout(Duration::from_secs(2), OPENING.write()).await;
}

async fn binding(stun: &str, tag: &str) -> bool {
    let opening = OPENING.read().await;
    if tcp_only(tag) {
        return false;
    }
    // The STUN server's name is looked up through the tunnel's own DNS server, never the computer's network (an engine
    // patch reads "<dns server>|<host:port>"); a tunnel whose DNS server isn't known relies on HTTPS.
    let Some(dns) = live().tunnel_dns.read().unwrap().get(tag).cloned() else { return false };
    let server = format!("{dns}|{stun}");
    // The first answer with our outside address is enough: the NAT-type phases after it aren't needed.
    let first = async {
        let mut progress = crate::engine::get().stun(&server, tag).await.ok()?;
        let mut opening = Some(opening);
        while let Some(p) = progress.message().await.ok()? {
            opening.take();
            if !p.external_addr.is_empty() || !p.error.is_empty() || p.is_final {
                return Some(p.error.is_empty());
            }
        }
        None
    };
    tokio::time::timeout(Duration::from_millis(BUDGET as u64), first).await.ok().flatten().unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::compiler::tests::home_peer;
    use crate::model::{Location, Server, SsHop, Ways};

    fn set(s: &[&str]) -> IndexSet<String> {
        s.iter().map(|t| t.to_string()).collect()
    }

    async fn blamed(down: &[&str], checked: &[&str], direct: bool) -> Option<IndexSet<String>> {
        let (down, checked) = (set(down), set(checked));
        let mut asked = false;
        let r = blame(down.clone(), &checked, async || {
            asked = true;
            direct
        })
        .await;
        // The computer's own network is only checked when every tunnel failed.
        assert_eq!(!down.is_empty() && down == checked, asked);
        r
    }

    #[tokio::test]
    async fn every_tunnel_down_with_the_network_down_blames_no_server() {
        assert_eq!(None, blamed(&["a"], &["a"], false).await);
        assert_eq!(None, blamed(&["a", "b"], &["a", "b"], false).await);
    }

    #[tokio::test]
    async fn every_tunnel_down_while_the_network_works_blames_them() {
        assert_eq!(Some(set(&["a"])), blamed(&["a"], &["a"], true).await);
    }

    #[tokio::test]
    async fn some_partial_or_no_failures_need_no_network_check() {
        assert_eq!(Some(set(&["a"])), blamed(&["a"], &["a", "b"], false).await);
        assert_eq!(Some(set(&[])), blamed(&[], &["a"], false).await);
    }

    #[tokio::test]
    async fn provider_proof_only_judges_its_tunnels() {
        let judged = async |down: &[&str], its: &[&str], direct: Option<bool>, provider: Option<bool>| {
            let direct = async || direct.expect("a tunnel answered");
            let provider = async || provider.expect("not needed, or none of its tunnels");
            blame_with_provider(set(down), set(&["mullvad", "other"]), &set(its), direct, provider).await
        };
        let (all, its) = (["mullvad", "other"], ["mullvad"]);
        assert_eq!((set(&its), Some(set(&its))), judged(&all, &its, Some(false), Some(true)).await);
        assert_eq!((set(&all), None), judged(&all, &its, Some(false), Some(false)).await);
        assert_eq!((set(&all), Some(set(&all))), judged(&all, &its, Some(true), None).await);
        assert_eq!((set(&all), Some(set(&its))), judged(&its, &its, None, None).await);
        assert_eq!((set(&all), None), judged(&all, &[], Some(false), None).await);
        assert_eq!((set(&all), Some(set(&[]))), judged(&[], &its, None, None).await);
    }

    /// Without Google the other site is asked; only when neither answers is it the network that is down.
    #[tokio::test]
    async fn a_network_without_google_can_still_be_online() {
        let (google, cloudflare) = ("https://www.google.com/generate_204", "https://www.cloudflare.com/robots.txt");
        for (up, asked) in [
            (&[google, cloudflare][..], &[google][..]),
            (&[cloudflare], &[google, cloudflare]),
            (&[], &[google, cloudflare]),
        ] {
            let seen = std::cell::RefCell::new(vec![]);
            let direct = async || {
                online(|url| {
                    seen.borrow_mut().push(url.to_string());
                    up.contains(&url)
                })
            };
            let all = set(&["a", "b"]);
            assert_eq!((!up.is_empty()).then(|| all.clone()), blame(all.clone(), &all, direct).await);
            assert_eq!(asked, *seen.borrow());
        }
    }

    /// While not even the computer's own network seems to work, another exit's fresh answer confirms each of a tunnel's
    /// quick failures; its silence, or an exit no longer checked or saved with other settings, says nothing.
    #[tokio::test]
    async fn quick_failures_need_one_fresh_answer_from_another_eligible_exit() {
        use crate::compiler::tests::strs;
        let own = |allowed: &[&str]| Route {
            wg: Some(crate::model::WgPeer::new("w", "k", vec![], "p", "h.example:51820", strs(allowed))),
            ..Route::new("b", Location::default())
        };
        let ran = Setup {
            routes: vec![over("a", "nord"), own(&["0.0.0.0/0"]), over("c", "ivpn")],
            default_route: "a".into(),
            apps: [("one", "b"), ("two", "c")].map(|(a, r)| (a.to_string(), r.to_string())).into(),
            ..Setup::default()
        };
        let by_tag: IndexMap<String, Vec<String>> =
            [("A", "a"), ("B", "b"), ("C", "c")].map(|(t, id)| (t.to_string(), vec![id.to_string()])).into();
        let failed = set(&["A"]);
        let quick = async |passed: &[&str], saved: &Setup, ok: bool| {
            let mut asked = vec![];
            let probe = async |t: &str| {
                asked.push(t.to_string());
                ok
            };
            let blamed = blame_with_witness(&failed, &by_tag, &set(passed), (&ran, saved), probe).await;
            (blamed, asked)
        };
        let mut streak = next(&Streak::default(), false, 0);
        for now in [10_000, 20_000, 60_000] {
            assert_eq!((Some(failed.clone()), strs(&["B"])), quick(&["b", "c"], &ran, true).await);
            streak = next(&streak, false, now);
        }
        assert!(dead(&streak, 60_000, 0));
        assert_eq!((None, strs(&["B"])), quick(&["b", "c"], &ran, false).await);
        assert_eq!((None, vec![]), quick(&["a"], &ran, true).await, "none but the one that fails");
        let with = |r: Route| Setup { routes: vec![over("a", "nord"), r, over("c", "ivpn")], ..ran.clone() };
        assert_eq!((None, vec![]), quick(&["b"], &with(own(&["10.0.0.0/8"])), true).await, "not checked any more");
        assert_eq!((None, vec![]), quick(&["b"], &with(over("b", "nord")), true).await, "another tunnel now");
        let unused = Setup { apps: IndexMap::new(), ..ran.clone() };
        assert_eq!((None, vec![]), quick(&["b", "c"], &unused, true).await);
        let recoloured = with(Route { hue: 7, ..own(&["0.0.0.0/0"]) });
        assert_eq!((Some(failed.clone()), strs(&["B"])), quick(&["b"], &recoloured, true).await);
    }

    fn over(id: &str, provider: &str) -> Route {
        Route::new(id, Location::of(provider))
    }

    fn through_shadowsocks(ss: bool) -> Link {
        let hop = SsHop { server: "192.0.2.2".into(), port: 51900, method: "aes-256-gcm".into(), password: "x".into() };
        Link::Wg {
            server: Server::default(),
            peer: home_peer(),
            ports: vec![],
            entries: vec![],
            port_entry: Default::default(),
            ways: Ways { ss: ss.then_some(hop), ..Ways::default() },
        }
    }

    /// Its tunnels in the disguise, pinned or not, and none that another provider's or an own server's route shares.
    #[test]
    fn mixed_and_plain_tunnels_do_not_use_the_mullvad_witness() {
        let pin =
            Route { loc: Location { pinned: Some(Server::default()), ..Location::of("mullvad") }, ..over("pin", "") };
        let own = Route { wg: Some(home_peer()), ..over("own", "mullvad") };
        let mut s = Setup {
            routes: vec![over("auto", "mullvad"), pin, over("other", "ivpn"), own],
            opts: IndexMap::from([(
                "mullvad".to_string(),
                [("disguise".to_string(), "shadowsocks".to_string())].into(),
            )]),
            ..Setup::default()
        };
        let by_tag: IndexMap<String, Vec<String>> = [
            ("a", vec!["auto"]),
            ("p", vec!["pin"]),
            ("both", vec!["auto", "pin"]),
            ("mixed", vec!["auto", "other"]),
            ("o", vec!["other"]),
            ("w", vec!["own"]),
            ("none", vec![]),
        ]
        .into_iter()
        .map(|(t, ids)| (t.to_string(), ids.into_iter().map(String::from).collect()))
        .collect();
        let links = |ss: bool| -> IndexMap<String, Link> {
            s.routes.iter().map(|r| (r.id.clone(), through_shadowsocks(ss))).collect()
        };
        let (wrapped, plain) = (links(true), links(false));
        assert_eq!(set(&["a", "p", "both"]), mullvad_tags(&s, &by_tag, &wrapped));
        assert!(mullvad_tags(&s, &by_tag, &plain).is_empty());
        s.opts.clear();
        assert!(mullvad_tags(&s, &by_tag, &wrapped).is_empty());
    }

    /// A network where only Mullvad's API answers: its tunnel is dead after a minute of failures, the other provider's
    /// isn't blamed.
    #[tokio::test]
    async fn mullvad_evidence_allows_a_quick_failure_streak_without_blaming_another_provider() {
        let its = set(&["auto"]);
        let mut streak = Streak::default();
        for (attempted, now) in
            [(set(&["auto", "other"]), 1_000), (its.clone(), 11_000), (its.clone(), 21_000), (its.clone(), 61_000)]
        {
            let judged = blame_with_provider(attempted.clone(), attempted, &its, async || false, async || true).await;
            assert_eq!((its.clone(), Some(its.clone())), judged);
            streak = next(&streak, false, now);
        }
        assert!(dead(&streak, 61_000, 0));
    }

    /// On and off counts once three of the last six checks failed, and clears after three answers in a row.
    #[test]
    fn keeps_dropping() {
        let h = |ok: &[bool]| ok.iter().fold(vec![], |acc, b| record(&acc, *b));
        assert!(!dropping(&h(&[true, false, true, false, true])));
        assert!(dropping(&h(&[true, false, true, false, true, false])));
        assert!(dropping(&h(&[false, true, false, true, false])));
        assert!(!dropping(&h(&[false, true, false, true, false, true, true, true])));
        assert!(dropping(&h(&[false, false, false]))); // dead too: moved by the other rule, flagged meanwhile
        assert_eq!(6, h(&[true, true, true, true, true, true, true, false]).len());
    }

    /// A failing tunnel: checked again after 10 and 20 s, then a minute after its first failure; dead only then.
    #[test]
    fn a_failing_tunnel_gets_a_minute_on_its_own_server() {
        let mut s = Streak::default();
        assert_eq!(None, due(&s, 0));
        s = next(&s, false, 1_000);
        assert_eq!(Some(11_000), due(&s, 0));
        s = next(&s, false, 11_000);
        assert_eq!(Some(21_000), due(&s, 0));
        s = next(&s, false, 21_000);
        assert_eq!(Some(61_000), due(&s, 0));
        assert!(!dead(&s, 61_000, 0));
        s = next(&s, false, 61_000);
        assert!(dead(&s, 61_000, 0));
        // One answer ends the streak.
        assert_eq!(Streak::default(), next(&s, true, 62_000));
    }

    /// A regular round before the minute is up counts, but doesn't end the minute early.
    #[test]
    fn a_regular_round_doesnt_shorten_the_minute() {
        let mut s = Streak::default();
        for now in [0, 10_000, 20_000, 48_000] {
            s = next(&s, false, now);
        }
        assert!(!dead(&s, 48_000, 0));
        assert_eq!(Some(60_000), due(&s, 0));
        s = next(&s, false, 60_000);
        assert!(dead(&s, 60_000, 0));
        // One just before the minute doesn't push the deadline back.
        let mut late = Streak::default();
        for now in [0, 10_000, 20_000, 58_000] {
            late = next(&late, false, now);
        }
        assert_eq!(Some(60_000), due(&late, 0));
    }

    /// A route handled moments ago waits for its cooldown, and isn't checked on its own before then.
    #[test]
    fn a_held_route_waits_for_its_cooldown() {
        let mut s = Streak::default();
        for now in [0, 10_000, 20_000, 60_000] {
            s = next(&s, false, now);
        }
        let hold = 60_000 + COOLDOWN;
        assert!(!dead(&s, 70_000, hold));
        assert_eq!(Some(hold), due(&s, hold));
        assert!(dead(&next(&s, false, hold), hold, hold));
        assert_eq!(Some(hold), due(&next(&Streak::default(), false, 0), hold)); // quick re-checks wait too
    }

    const MIN: i64 = 60_000;

    /// A route whose new servers never work: moved at once, then after waits of 2, 5, 15 and 30 minutes, then left alone
    /// as not working on this network.
    #[test]
    fn a_route_that_never_works_backs_off_then_stops() {
        let (mut m, mut s, mut moved_at) = (Moves::default(), Streak::default(), vec![]);
        // Checked every 10 s: dead after a minute of failures, once its hold has passed.
        for now in (0..6 * 60 * MIN).step_by(10_000) {
            s = next(&s, false, now);
            if dead(&s, now, m.hold) {
                m = moved(m, now);
                if !doesnt_work(&m) {
                    moved_at.push(now);
                }
                s = Streak::default(); // the engine restart starts its checks again
            }
        }
        assert!(m.count >= 6 && doesnt_work(&m));
        assert!(m.hold < 7 * 60 * MIN); // still handled now and then, to check for a removed device
        // The first move after a minute of failures, then never sooner than each wait after the one before.
        assert_eq!(5, moved_at.len());
        for (at, wait) in moved_at.windows(2).zip([2, 5, 15, 30]) {
            assert!(at[1] - at[0] >= wait * MIN, "{moved_at:?}");
        }
        assert!(*moved_at.last().unwrap() < 60 * MIN);
        // Not before: four moves in, it still gets its fifth.
        assert!(!doesnt_work(&Moves { count: 5, hold: 0 }));
    }

    /// Three regular answers in a row end a run of moves; on and off doesn't.
    #[test]
    fn settled_after_three_answers() {
        assert!(!settled(&[true, true]));
        assert!(!settled(&[false, true, true, false, true, true]));
        assert!(settled(&[false, false, true, true, true]));
    }

    /// Given up on, a route that answers three regular checks on the same network stays given up: failing again, it gets
    /// no new run of moves. A route still being moved ends its run the same way.
    #[test]
    fn given_up_stays_until_the_network_changes() {
        #[derive(Default)]
        struct Route {
            clock: i64,
            m: Option<Moves>,
            hold: i64,
            s: Streak,
            history: Vec<bool>,
            moves: i32,
            stalled: bool,
        }
        impl Route {
            // As the connection does: checked every 10 s, regular checks counted in the history once a minute.
            fn check(&mut self, ok: bool) {
                self.s = next(&self.s, ok, self.clock);
                if self.clock % MIN == 0 {
                    self.history = record(&self.history, ok);
                    if ends(self.m.as_ref(), &self.history) {
                        (self.m, self.hold) = (None, 0);
                    }
                }
                let dead = dead(&self.s, self.clock, self.hold);
                if dead {
                    let m = moved(self.m.unwrap_or_default(), self.clock);
                    (self.m, self.hold) = (Some(m), m.hold);
                    self.moves += i32::from(!doesnt_work(&m));
                    self.s = Streak::default();
                }
                let on = |yes: bool| if yes { set(&["r"]) } else { set(&[]) };
                let settled = settled(&self.history);
                let warned = failing(&on(self.stalled), &on(self.given_up()), &on(settled), &on(dead));
                self.stalled = !warned.is_empty();
                self.clock += 10_000;
            }
            fn given_up(&self) -> bool {
                self.m.as_ref().is_some_and(doesnt_work)
            }
        }
        let mut r = Route::default();
        while !r.given_up() {
            r.check(false);
        }
        assert_eq!((5, true), (r.moves, r.stalled));
        r.history.clear(); // an edit restarted the engine
        (0..2 * 6).for_each(|_| r.check(true));
        assert!(r.stalled);
        (0..6).for_each(|_| r.check(true)); // the third regular answer
        assert!(settled(&r.history) && r.given_up() && !r.stalled);
        (0..6).for_each(|_| r.check(false)); // one missed regular check, still within the minute to recover
        assert!(!r.stalled);
        r.check(false);
        assert!(r.stalled);
        (0..6 * 60 * 6).for_each(|_| r.check(false)); // then six hours of failures
        assert_eq!((5, true), (r.moves, r.given_up()));
        // Still being moved: three answers end the run, so a later failure starts from the first wait again.
        assert!(ends(Some(&Moves { count: 3, hold: 0 }), &[true, true, true]));
        assert!(ends(None, &[true, true, true]));
        assert!(!ends(Some(&Moves { count: 3, hold: 0 }), &[true, false, true]));
    }

    /// Given up on and still failing, on the same network: never moved again, but its provider is still asked whether it
    /// removed this computer, at most once every [`COOLDOWN`] while it stays dead.
    #[test]
    fn given_up_is_still_checked_for_a_removed_device() {
        let (mut m, mut s, mut moves, mut asked) = (Moves::default(), Streak::default(), 0, vec![]);
        for now in (0..6 * 60 * MIN).step_by(10_000) {
            s = next(&s, false, now);
            if dead(&s, now, m.hold) {
                m = moved(m, now);
                if doesnt_work(&m) {
                    asked.push(now);
                } else {
                    moves += 1;
                    s = Streak::default(); // only a real move restarts the engine and its checks
                }
            }
        }
        assert_eq!(5, moves);
        assert!(asked.len() > 100);
        assert!(asked.windows(2).all(|w| (COOLDOWN..=COOLDOWN + 10_000).contains(&(w[1] - w[0]))));
    }

    /// An own server that keeps failing spends no move budget (nothing moves it): after an unrelated engine restart,
    /// which clears its warning, its failures bring the warning back on the same network.
    #[test]
    fn an_own_server_keeps_its_warning() {
        let (mut clock, mut m, mut hold, mut s) = (0, None, 0, Streak::default());
        let mut warned = |s: &mut Streak, rounds: i32| {
            let mut any = false;
            for _ in 0..rounds {
                *s = next(s, false, clock);
                if dead(s, clock, hold) {
                    (m, hold) = handle(m, clock, false);
                    any = true;
                }
                clock += 10_000;
            }
            any && m.is_none()
        };
        assert!(warned(&mut s, 2 * 60 * 6)); // two hours of failures
        // An engine restart (another route's move, a sleep) clears the warning and the checks, not the hold.
        s = Streak::default();
        assert!(warned(&mut s, 5 * 6));
        // A route the app does move spends the budget.
        assert_eq!(Some(Moves { count: 1, hold: 1_000 + COOLDOWN }), handle(None, 1_000, true).0);
    }

    /// Provider routes are checked, and moved unless pinned or on a Dedicated IP. Own servers are never moved, and are
    /// checked when their config takes all traffic or the user asks for it; a FortiGate gateway, whose config doesn't
    /// say, only when asked; a Tailscale exit never.
    #[test]
    fn route_eligibility_and_movement() {
        use crate::compiler::tests::{forti, strs};
        use crate::model::{Location, OvpnProfile, Server, Socks5Profile, SsProfile, WgPeer};
        let of = |loc: Location| Route::new("r", loc);
        let verdict = |r: &Route| (eligible(r), movable(r));
        assert_eq!((true, true), verdict(&of(Location::of("nord"))));
        assert_eq!((true, false), verdict(&of(Location { pinned: Some(Server::default()), ..Location::of("nord") })));
        assert_eq!((true, false), verdict(&of(Location { group: Some(DEDICATED_IP.into()), ..Location::of("nord") })));
        assert_eq!((true, false), verdict(&of(proton::tests::own(&proton::PROTON))));
        let own = of(Location::default());
        let wg = |allowed: &[&str]| Route {
            wg: Some(WgPeer::new("w", "k", vec![], "p", "h.example:51820", strs(allowed))),
            ..own.clone()
        };
        let ovpn = |config: &str| Route {
            ovpn: Some(OvpnProfile {
                name: "o".into(),
                config: config.into(),
                username: String::new(),
                password: String::new(),
            }),
            ..own.clone()
        };
        let ss = SsProfile {
            name: "s".into(),
            server: "h".into(),
            port: 1,
            method: "m".into(),
            password: "p".into(),
            plugin: None,
            plugin_opts: None,
        };
        let fortigate = Route { forti: Some(forti()), ..own.clone() };
        for (r, checked) in [
            (wg(&["0.0.0.0/0"]), true),
            (wg(&["0.0.0.0/1", "128.0.0.0/1"]), true),
            (wg(&["192.168.178.0/24"]), false),
            (ovpn("client\n  Redirect-Gateway def1\nremote h 1194"), true),
            (ovpn("client\n# redirect-gateway\nremote h 1194"), false),
            (Route { ss: Some(ss), ..own.clone() }, true),
            (fortigate, false),
            (Route { socks5: Some(Socks5Profile { port: 1080, ..Default::default() }), ..own.clone() }, true),
        ] {
            assert_eq!((checked, false), verdict(&r), "{}", r.source());
            for choice in [true, false] {
                assert_eq!((choice, false), verdict(&Route { check_internet: Some(choice), ..r.clone() }));
            }
        }
        assert_eq!(
            (false, false),
            verdict(&Route { ts_exit: Some("100.64.0.5".into()), check_internet: Some(true), ..own })
        );
    }

    #[test]
    fn marks_confirmed_failures_and_clears_passing_and_ineligible_routes() {
        let got = failing(
            &set(&["marked", "passed", "off"]),
            &set(&["marked", "passed", "dead"]),
            &set(&["passed"]),
            &set(&["dead", "gone"]),
        );
        assert_eq!(set(&["marked", "dead"]), got);
    }

    /// A tunnel that carries TCP only is checked over HTTPS alone, at once: no STUN query goes to its server past the
    /// plugin.
    #[tokio::test(start_paused = true)]
    async fn a_tcp_only_tunnel_gets_no_stun() {
        use std::sync::atomic::{AtomicI32, Ordering};
        static ASKED: AtomicI32 = AtomicI32::new(0);
        let stun = |ok: bool| {
            move |_| async move {
                ASKED.fetch_add(1, Ordering::SeqCst);
                ok
            }
        };
        let start = tokio::time::Instant::now();
        assert!(first_answer(false, stun(true), |_| async { true }).await);
        assert_eq!((0, 0), (ASKED.load(Ordering::SeqCst), start.elapsed().as_secs()));
        assert!(!first_answer(false, stun(true), |_| async { false }).await);
        assert_eq!((0, 2), (ASKED.load(Ordering::SeqCst), start.elapsed().as_secs()));
        // STUN blocked: HTTPS answers from 3 s on.
        assert!(first_answer(true, stun(false), |_| async { true }).await);
        assert_eq!((2, 5), (ASKED.load(Ordering::SeqCst), start.elapsed().as_secs()));
    }

    type Asked = std::sync::Arc<std::sync::Mutex<Vec<&'static str>>>;

    /// What a check asks: noted, then answered if it is in `answers`, else silent for good or refused.
    fn noted(
        asked: &Asked,
        answers: &'static [&'static str],
        silent: bool,
    ) -> impl Fn(&'static str) -> std::pin::Pin<Box<dyn Future<Output = bool> + Send>> {
        let asked = asked.clone();
        move |to| {
            let asked = asked.clone();
            Box::pin(async move {
                asked.lock().unwrap().push(to);
                if silent && !answers.contains(&to) {
                    std::future::pending::<()>().await;
                }
                answers.contains(&to)
            })
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_quick_binding_skips_the_second_server_but_silence_does_not() {
        for (up, n) in [(&SERVERS, 1), (&["stun.cloudflare.com:3478"; 2], 2)] {
            let asked = Asked::default();
            assert!(first_answer(true, noted(&asked, up, true), |_| async { false }).await);
            assert_eq!(SERVERS[..n], *asked.lock().unwrap());
        }
    }

    /// An exit where one of the two sites is blocked, refused or left silent, still works.
    #[tokio::test(start_paused = true)]
    async fn a_second_site_is_asked_when_the_first_does_not_answer() {
        for (up, silent, n) in [(&SITES[..], false, 1), (&SITES[1..], false, 2), (&SITES[1..], true, 2)] {
            for udp in [false, true] {
                let asked = Asked::default();
                assert!(first_answer(udp, |_| async { false }, noted(&asked, up, silent)).await);
                assert_eq!(SITES[..n], *asked.lock().unwrap());
            }
        }
    }

    /// A restart that turns a tunnel TCP-only waits for the STUN checks asked for before it, but not forever for one the
    /// engine never reports on.
    #[tokio::test(start_paused = true)]
    async fn a_restart_waits_for_queued_stun_checks() {
        let waited = async |silent_for: u64| {
            let check = OPENING.read().await;
            tokio::spawn(async move {
                tokio::time::sleep(Duration::from_millis(silent_for)).await;
                drop(check);
            });
            let (start, mut marked) = (tokio::time::Instant::now(), false);
            no_more_udp(|| marked = true).await;
            assert!(marked);
            start.elapsed().as_millis()
        };
        assert_eq!(300, waited(300).await);
        assert_eq!(2_000, waited(60_000).await);
    }
}
