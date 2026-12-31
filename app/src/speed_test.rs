//! On-demand speed test through one exit with M-Lab's ndt7 ([`crate::ndt7`]), on a server in the exit's own country
//! when known. Results go to [`crate::stats`] with the exit, provider and VPN server they were taken on.
//!
//! A Tailscale exit node that no route uses is tested by switching Tailscale to it for the test and back afterwards
//! (Tailscale has one exit node at a time); the store's `ts_test_from` remembers a switch a killed app couldn't undo.
//!
//! [`start_all`] tests several routed exits at the same time instead ([`All`]); one test or one combined run at a time.
//! Starting, cancelling and restoring spawn their work on the async runtime: call them inside it.

use crate::app::store;
use crate::clock::elapsed_realtime;
use crate::compiler::TS_TAG;
use crate::error::{Error, Result};
use crate::model::{Route, Setup, eq_ignore_case};
use crate::ndt7::{self, Ping, Server};
use crate::vpn::{TsNode, live};
use crate::{engine, limits, log, probe, providers, stats};
use indexmap::{IndexMap, IndexSet};
use std::collections::HashSet;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicI32, Ordering};
use std::sync::{Arc, LazyLock, Mutex, MutexGuard, OnceLock};
use std::time::Duration;
use tokio::sync::{mpsc, oneshot, watch};
use tokio::task::JoinSet;

/// `Deciding`: a combined run waits for the person (an exit without a server at home, or a metered network).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Phase {
    Preparing,
    Deciding,
    Download,
    Upload,
    Done,
    Failed,
}

/// Exit id of a Tailscale exit node tested without a route: "ts:" and its tailnet IP.
pub const NODE: &str = "ts:";

/// M-Lab's limit for interactive users (measurementlab.net/aup).
pub const PER_DAY: i32 = 40;

fn day_limit() -> String {
    format!("M-Lab allows {PER_DAY} tests a day. Try again tomorrow.")
}

/// The engine restarted during a Tailscale test, which puts Tailscale back on its configured exit node.
const MOVED: &str = "The connection changed during the test. Try again.";
const NOT_BACK: &str = "Tailscale couldn't go back to its exit node. Try again.";

/// What a failed single test says: before any data `flowed` the test server was out of reach, after it the test broke off.
fn fail_text(flowed: bool) -> &'static str {
    if flowed {
        "The test couldn't finish. Check the connection and try again."
    } else {
        "No test server can be reached through this route."
    }
}

/// What a combined run's leg says when its `phase` (lower case) stopped; `flowed`: data had arrived through it.
fn leg_fail_text(phase: &str, flowed: bool) -> String {
    if flowed {
        format!("Stopped during the {phase}: the route stopped answering. Not in the totals.")
    } else {
        "M-Lab's test server can't be reached through it. Not in the totals.".into()
    }
}

/// Whether `n` more tests fit in today's allowance after `used`.
fn fits(used: i32, n: i32) -> bool {
    used + n <= PER_DAY
}

/// The country a "no test server" note names: none when the test already ran `anywhere` (the nearest server), so the
/// page says that no server answered instead of repeating the same country.
fn missing_country(anywhere: bool, route_country: Option<&str>, country: Option<&str>) -> Option<String> {
    route_country.or(country).filter(|c| !anywhere && !c.trim().is_empty()).map(String::from)
}

/// The country route `r` leaves in, to find a test server by. Provider routes know theirs; imported servers and
/// Tailscale nodes are located by their address alone.
fn home(r: Option<&Route>) -> Option<String> {
    r.filter(|r| !r.imported() && r.ts_exit.is_none()).and_then(|r| r.loc.country_code.clone())
}

/// Speeds in bits/s, `ping` in ms (median, low, high); none = not measured yet. `server` is the M-Lab server once
/// located; `missing` names the exit's country when M-Lab has no server there (the user may then test with the nearest
/// one). `engine`: the engine start ([`crate::vpn::VpnState::engine`]) a Tailscale node test switched, 0 until done.
#[derive(Clone, Debug, PartialEq)]
pub struct Run {
    pub exit: String,
    pub phase: Phase,
    pub now: i64,
    pub down: Option<i64>,
    pub up: Option<i64>,
    pub ping: Option<Ping>,
    pub elapsed_ms: i64,
    pub server: Option<Server>,
    pub missing: Option<String>,
    pub error: Option<String>,
    pub engine: i32,
}

impl Run {
    pub fn new(exit: &str) -> Run {
        Run {
            exit: exit.into(),
            phase: Phase::Preparing,
            now: 0,
            down: None,
            up: None,
            ping: None,
            elapsed_ms: 0,
            server: None,
            missing: None,
            error: None,
            engine: 0,
        }
    }
}

/// Ten seconds each way.
pub const MAX_SECONDS: i32 = 20;

static RUN: LazyLock<watch::Sender<Option<Run>>> = LazyLock::new(|| watch::Sender::new(None));

pub fn run() -> watch::Receiver<Option<Run>> {
    RUN.subscribe()
}

static ATTEMPT: AtomicI32 = AtomicI32::new(0);

/// What [`LOCK`] holds: what [`go`] starts, bound to the run it belongs to (a cancelled run's never starts a newer one's
/// measuring), and the current test's own cancel.
struct Held {
    armed: Option<(i32, Arc<Combined>)>,
    ndt: Option<ndt7::Run>,
}

/// Guards the attempt with the run and the combined run: a cancelled test can't publish once a newer one (or none) took
/// over.
static LOCK: Mutex<Held> = Mutex::new(Held { armed: None, ndt: None });

fn lock() -> MutexGuard<'static, Held> {
    LOCK.lock().unwrap_or_else(|e| e.into_inner())
}

fn held<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

fn stopped(mine: i32) -> bool {
    ATTEMPT.load(Ordering::SeqCst) != mine
}

fn now_ms() -> i64 {
    chrono::Utc::now().timestamp_millis()
}

type Switch = Pin<Box<dyn Future<Output = ()> + Send>>;

/// Tailscale exit-node switches, in order: a restore never overtakes the next test's switch.
static TSQ: OnceLock<mpsc::UnboundedSender<Switch>> = OnceLock::new();

fn tsq(job: impl Future<Output = ()> + Send + 'static) {
    let q = TSQ.get_or_init(|| {
        let (tx, mut rx) = mpsc::unbounded_channel::<Switch>();
        tokio::spawn(async move {
            while let Some(job) = rx.recv().await {
                let _ = tokio::spawn(job).await;
            }
        });
        tx
    });
    let _ = q.send(Box::pin(job));
}

/// Tailscale exit nodes the test can switch to: online, and not already carrying a route (those test as the route).
pub fn nodes() -> Vec<TsNode> {
    let setup = store().current();
    if !live().tags().values().any(|t| t == TS_TAG) && !setup.tailscale() {
        return vec![];
    }
    let routed = setup.ts_exit();
    live()
        .state()
        .ts_exit_nodes
        .into_iter()
        .filter(|n| n.online && !n.id.is_empty() && Some(&n.ip) != routed.as_ref())
        .collect()
}

/// Counts a test against M-Lab's daily allowance, once its data flows: one that never gets there costs nothing. Fails
/// when the day's are used up; a cancelled test isn't counted.
fn reserve(mine: i32) -> Result<()> {
    let _g = lock();
    if stopped(mine) {
        return Ok(());
    }
    let used = store().tests_today();
    if !fits(used, 1) {
        return Err(Error::Fail(day_limit()));
    }
    store().set_tests_today(used + 1);
    Ok(())
}

/// Runs `f` on the located server, then on Locate's other candidates while they turn the test away.
fn any_of<T>(s: &Server, f: impl Fn(&Server) -> Result<T>) -> Result<(Server, T)> {
    let mut s = s.clone();
    loop {
        match f(&s) {
            Err(e) if ndt7::refused(&e) && !s.others.is_empty() => {
                let mut rest = std::mem::take(&mut s.others);
                let next = rest.remove(0);
                s = Server { others: rest, ..next };
            }
            r => return r.map(|t| (s, t)),
        }
    }
}

/// The blocking `f` on a thread of its own, waited for.
async fn blocking<T: Send + 'static>(f: impl FnOnce() -> Result<T> + Send + 'static) -> Result<T> {
    tokio::task::spawn_blocking(f).await.unwrap_or_else(|e| Err(Error::State(e.to_string())))
}

fn set_run(mine: i32, f: impl FnOnce(&mut Run)) {
    let _g = lock();
    if !stopped(mine) {
        RUN.send_if_modified(|r| r.as_mut().map(f).is_some());
    }
}

fn failed_run(mine: i32, why: String) {
    set_run(mine, |r| {
        r.phase = Phase::Failed;
        r.error = Some(why);
    });
}

/// Tests `exit`; `anywhere` = with the nearest M-Lab server even outside the exit's country.
pub fn start(exit: &str, anywhere: bool) -> bool {
    let node = match exit.strip_prefix(NODE) {
        Some(ip) => match nodes().into_iter().find(|n| n.ip == ip) {
            Some(n) => Some(n),
            None => return false,
        },
        None => None,
    };
    let tag = match &node {
        Some(_) => TS_TAG.to_string(),
        None => match live().tag(exit) {
            Some(t) => t,
            None => return false,
        },
    };
    cancel();
    if store().tests_today() >= PER_DAY {
        RUN.send_replace(Some(Run { phase: Phase::Failed, error: Some(day_limit()), ..Run::new(exit) }));
        return false;
    }
    // An engine restart (a reload, a new block of fake IPs) puts Tailscale back on its configured exit node.
    let engine = live().state().engine;
    let setup = live().running().unwrap_or_else(|| store().current()); // what the engine runs, for the label and the record
    let route = setup.route(Some(exit)).cloned();
    let vpn_server = live().state().servers.get(exit).cloned();
    let via =
        if node.is_some() { "Tailscale".to_string() } else { route.as_ref().map(Route::source).unwrap_or_default() };
    let name = node
        .as_ref()
        .map(|n| n.name.clone())
        .or_else(|| vpn_server.as_ref().map(|s| s.name.clone()))
        .unwrap_or_else(|| route.as_ref().map(Route::name).unwrap_or_default());
    let ip = node
        .as_ref()
        .map(|n| n.ip.clone())
        .unwrap_or_else(|| vpn_server.as_ref().map(|s| s.ip.clone()).unwrap_or_default());
    let country = home(route.as_ref());
    let epoch = stats::epoch();
    let record_as = stats::note(exit, &setup);
    let ndt = ndt7::Run::default();
    let mine = {
        let mut g = lock();
        g.ndt = Some(ndt.clone());
        RUN.send_replace(Some(Run::new(exit)));
        ATTEMPT.fetch_add(1, Ordering::SeqCst) + 1
    };
    let is_node = node.is_some();
    let on_ts = tag == TS_TAG;
    let moved = move || on_ts && live().state.borrow().engine != engine;
    let same = move || if moved() { Err(Error::Fail(MOVED.into())) } else { Ok(()) };
    let flowed = Arc::new(AtomicBool::new(false)); // data has come from the test server
    let measuring = {
        let (tag, exit, flowed) = (tag.clone(), exit.to_string(), flowed.clone());
        async move {
            same()?; // before any of its own traffic, which would go through another engine
            let located = {
                let (n, t, c) = (ndt.clone(), tag.clone(), country.clone());
                blocking(move || ndt7::locate(&n, &t, c.as_deref(), !anywhere)).await?
            };
            if stopped(mine) {
                return Ok(());
            }
            same()?;
            let Some(located) = located else {
                // With no country to name there is nothing for "missing" to say: say that no server answered.
                let named = missing_country(
                    anywhere,
                    route.as_ref().and_then(|r| r.loc.country.as_deref()),
                    country.as_deref(),
                );
                set_run(mine, |r| {
                    r.phase = Phase::Failed;
                    r.error = named.is_none().then(|| "No test server answered. Try again later.".into());
                    r.missing = named;
                });
                return Ok(());
            };
            set_run(mine, |r| r.server = Some(located.clone()));
            let ping = {
                let (n, t, s) = (ndt.clone(), tag.clone(), located.clone());
                blocking(move || ndt7::ping(&n, &t, &s)).await?
            };
            if stopped(mine) {
                return Ok(());
            }
            same()?;
            set_run(mine, |r| {
                r.ping = Some(ping);
                r.phase = Phase::Download;
            });
            let t0 = elapsed_realtime();
            let rate = move |bps: i64| {
                set_run(mine, |r| {
                    r.now = bps;
                    r.elapsed_ms = elapsed_realtime() - t0;
                })
            };
            let (server, down) = {
                let (n, t, l) = (ndt.clone(), tag.clone(), located.clone());
                let first = move || {
                    if flowed.swap(true, Ordering::SeqCst) {
                        return Ok(());
                    }
                    same()?;
                    reserve(mine)
                };
                let halt = move || stopped(mine) || moved();
                blocking(move || any_of(&l, |s| ndt7::download(&n, &t, &s.download, halt, "", |_, _| {}, &first, rate)))
                    .await?
            };
            if stopped(mine) {
                return Ok(());
            }
            same()?;
            set_run(mine, |r| {
                r.phase = Phase::Upload;
                r.down = Some(down);
                r.now = 0;
                r.server = Some(server.clone());
                r.ping = r.ping.filter(|_| server == located);
            });
            let up = {
                let (t, u) = (tag.clone(), server.upload.clone());
                let halt = move || stopped(mine) || moved();
                blocking(move || ndt7::upload(&ndt, &t, &u, halt, "", |_, _| {}, rate)).await?
            };
            if stopped(mine) {
                return Ok(());
            }
            same()?;
            // Moved to another provider or server meanwhile: the numbers belong to neither.
            if stats::id_in(&exit, &live().running().unwrap_or(setup)) != record_as {
                failed_run(mine, "The route changed during the test. Try again.".into());
                return Ok(());
            }
            set_run(mine, |r| {
                r.phase = Phase::Done;
                r.up = Some(up);
                r.now = 0;
                r.elapsed_ms = MAX_SECONDS as i64 * 1000;
            });
            let Some(done) = RUN.borrow().clone() else { return Ok(()) };
            let test = stats::Test {
                at: now_ms(),
                exit: record_as,
                via,
                server: name,
                ip,
                down,
                up,
                idle: done.ping.map_or(0, |p| p.median),
                busy_down: 0,
                busy_up: 0,
                grp: 0,
                n: 1,
            };
            stats::save_tests(vec![test], epoch);
            Ok::<_, Error>(())
        }
    };
    let test = async move {
        match tokio::spawn(measuring).await {
            Ok(Ok(())) => {}
            Ok(Err(e)) if ndt7::limited(&e) => failed_run(mine, "M-Lab is limiting tests from this route's address right now (VPN servers share theirs). Try again later.".into()),
            _ if moved() => failed_run(mine, MOVED.into()), // whatever broke first
            Ok(Err(Error::Fail(why))) => failed_run(mine, why),
            _ => failed_run(mine, fail_text(flowed.load(Ordering::SeqCst)).into()),
        }
        if is_node {
            restore_node();
        }
    };
    match node {
        // A test through Tailscale's routed node first switches back from a tested node, so it never measures that one.
        None if tag == TS_TAG => tsq(async move {
            if stopped(mine) {
                return;
            }
            if !switch_back().await {
                failed_run(mine, NOT_BACK.into());
                return;
            }
            tokio::spawn(test);
        }),
        None => drop(tokio::spawn(test)),
        Some(node) => tsq(async move {
            if stopped(mine) {
                return; // cancelled before its turn: switch nothing
            }
            if moved() {
                failed_run(mine, MOVED.into());
                return;
            }
            // The routed node's stable ID (the switch back needs one), noted with the route's setting it belongs to.
            if store().ts_test_from().is_none() {
                let from = match store().current().ts_exit() {
                    None => Some(String::new()),
                    Some(r) => restore_to(Some(&r), None, &live().state().ts_exit_nodes).map(|id| format!("{r}\n{id}")),
                };
                let Some(from) = from else {
                    failed_run(mine, "Tailscale couldn't confirm the exit to go back to. Try again.".into());
                    return;
                };
                // Without the note a killed app couldn't switch back.
                if !store().set_ts_test_from(Some(&from)) {
                    failed_run(
                        mine,
                        "Couldn't save which exit node to go back to, so Tailscale was left as it was.".into(),
                    );
                    return;
                }
            }
            // Give Tailscale a moment to reach the new node before measuring.
            let ok = engine::get().set_tailscale_exit_node(TS_TAG, &node.id).await.is_ok();
            if ok {
                // From here its tunnel carries everything on Tailscale's to the tested node, on this engine only.
                set_run(mine, |r| r.engine = engine);
                tokio::time::sleep(Duration::from_millis(1500)).await;
            }
            if stopped(mine) {
                return; // the cancel queued the switch back
            }
            if ok {
                tokio::spawn(test);
            } else {
                failed_run(mine, format!("Tailscale couldn't switch to {}.", node.name));
                restore_node();
            }
        }),
    }
    true
}

// ---- every exit at once ----------------------------------------------------------------------------------------------

/// Most routes in one combined run: a few people's worth of tests, well inside what M-Lab's terms expect. The page caps
/// the ticks at this and says so, so the count GO promises is the count that runs.
pub const MAX_TOGETHER: usize = 10;
/// A combined figure needs the exits to have run together at least this long.
pub const MIN_OVERLAP_MS: i64 = 3000;
/// The exit id of a combined run's own row in [`crate::stats`].
pub const ALL: &str = "all";

/// One exit's part in a combined run. `missing`: M-Lab has no server in its country (`server` is then the nearest
/// one, if any); `limited`: M-Lab turned its address away; `error`: it can't take part, or stopped.
#[derive(Clone, Debug, PartialEq)]
pub struct Leg {
    pub exit: String,
    pub server: Option<Server>,
    pub missing: bool,
    pub limited: bool,
    pub ping: Option<Ping>,
    pub now: i64,
    pub down: Option<i64>,
    pub up: Option<i64>,
    pub error: Option<String>,
}

impl Leg {
    pub fn new(exit: &str) -> Leg {
        Leg {
            exit: exit.into(),
            server: None,
            missing: false,
            limited: false,
            ping: None,
            now: 0,
            down: None,
            up: None,
            error: None,
        }
    }

    pub fn usable(&self) -> bool {
        self.server.is_some() && !self.limited && self.error.is_none()
    }
}

/// Several exits measured at the same time. `down` and `up` count only the stretch every remaining exit was running in
/// that direction; `download_bytes` is what each exit moved in the download's stretch, `window_ms` long. `now` is the
/// exits' live rates added up. `metered`: the sheet said so.
#[derive(Clone, Debug, PartialEq)]
pub struct All {
    pub id: i64,
    pub legs: Vec<Leg>,
    pub metered: bool,
    pub phase: Phase,
    pub now: i64,
    pub down: Option<i64>,
    pub up: Option<i64>,
    pub elapsed_ms: i64,
    pub window_ms: i64,
    pub error: Option<String>,
    pub download_bytes: IndexMap<String, i64>,
}

impl All {
    fn finish(&mut self, exits: &[String], download: &Overlap, upload: &Overlap) {
        self.phase = Phase::Done;
        self.down = Some(download.bps());
        self.up = Some(upload.bps());
        self.now = 0;
        self.elapsed_ms = MAX_SECONDS as i64 * 1000;
        self.window_ms = download.ms;
        self.download_bytes = exits.iter().cloned().zip(download.bytes.iter().copied()).collect();
    }
}

static TOGETHER: LazyLock<watch::Sender<Option<All>>> = LazyLock::new(|| watch::Sender::new(None));

pub fn all() -> watch::Receiver<Option<All>> {
    TOGETHER.subscribe()
}

/// Starts the measuring once the person decided: which exits without a server at home go via the nearest one.
pub fn go(nearest: IndexSet<String>) {
    let armed = lock().armed.take().filter(|(n, _)| !stopped(*n));
    if let Some((_, run)) = armed {
        run.start(nearest);
    }
}

/// The network turned metered: before the transfer the person can still be asked; one under way ends, and says why.
pub fn on_metered() {
    let g = lock();
    TOGETHER.send_if_modified(|a| {
        let Some(a) = a.as_mut().filter(|a| !a.metered && matches!(a.phase, Phase::Download | Phase::Upload)) else {
            return false;
        };
        if let Some(n) = &g.ndt {
            n.abort();
        }
        a.phase = Phase::Failed;
        a.now = 0;
        a.error = Some("Test stopped because the connection became metered. Start again to use it.".into());
        true
    });
}

/// Runs `f` for every exit at once, each on a thread of its own, and waits for all of them.
async fn parallel(exits: Vec<String>, f: impl Fn(&str) + Send + Sync + 'static) {
    let f = Arc::new(f);
    let mut all = JoinSet::new();
    for e in exits {
        let f = f.clone();
        all.spawn_blocking(move || f(&e));
    }
    while all.join_next().await.is_some() {}
}

/// Routes connected only for a combined run go down again (the engine reloads without them).
fn release() {
    if !store().setup().borrow().testing.is_empty() {
        store().update(|s| Setup { testing: IndexSet::new(), ..s.clone() });
    }
}

fn set_all(mine: i32, f: impl FnOnce(&mut All)) {
    let g = lock();
    // Cancelled and still the current attempt: ended by [`on_metered`], whose word stands.
    if !stopped(mine) && !g.ndt.as_ref().is_some_and(ndt7::Run::cancelled) {
        TOGETHER.send_if_modified(|a| a.as_mut().map(f).is_some());
    }
}

fn leg(mine: i32, exit: &str, f: impl FnOnce(&mut Leg)) {
    set_all(mine, |a| {
        if let Some(l) = a.legs.iter_mut().find(|l| l.exit == exit) {
            f(l);
        }
        a.now = a.legs.iter().map(|l| l.now).sum();
    });
}

fn failed(mine: i32, why: &str) {
    set_all(mine, |a| {
        a.phase = Phase::Failed;
        a.now = 0;
        a.error = Some(why.into());
    });
}

/// The probe's user for `exit`.
fn user(exit: &str) -> Result<String> {
    let tags = live().tags();
    let tag = tags.get(exit).ok_or_else(|| Error::State("The route isn't connected".into()))?;
    Ok(combined_user(tag, exit, &tags))
}

/// The probe's user for one route on a tunnel several share.
pub(crate) fn route_user(tag: &str, exit: &str) -> String {
    format!("{tag}/{exit}")
}

/// A tunnel's usual probe user, with the route too when several use the tunnel: its traffic is then counted there.
fn combined_user(tag: &str, exit: &str, tags: &IndexMap<String, String>) -> String {
    if tags.values().filter(|t| *t == tag).count() > 1 { route_user(tag, exit) } else { tag.into() }
}

fn missing() -> Error {
    Error::State("An exit's measurement went missing".into())
}

/// What a combined run was started with.
struct Combined {
    mine: i32,
    ndt: ndt7::Run,
    id: i64,
    epoch: i32,
    setup: Setup,
    record_as: IndexMap<String, String>,
    legs: Vec<String>,
}

/// The routes a combined run measures: the ones given, each once, at most [`MAX_TOGETHER`].
fn together_run(exits: impl IntoIterator<Item = String>) -> Vec<String> {
    exits.into_iter().collect::<IndexSet<_>>().into_iter().take(MAX_TOGETHER).collect()
}

/// Tests `exits` (route ids) at the same time. Routes without apps are connected for the run, as far as their
/// provider's connection limit allows; a Tailscale route can join only if Tailscale's one exit node is free or its.
/// Every exit first finds its M-Lab server; then, after [`go`], all download together and then all upload together.
pub fn start_all(exits: &[String], metered: bool) -> bool {
    let setup = store().current();
    let legs = together_run(exits.iter().filter(|e| setup.route(Some(e)).is_some()).cloned());
    if legs.len() < 2 || live().probe().is_none() {
        return false;
    }
    cancel();
    let id = now_ms();
    let epoch = stats::epoch();
    let record_as = legs.iter().map(|e| (e.clone(), stats::note(e, &setup))).collect();
    let ndt = ndt7::Run::default();
    let mine = {
        let mut g = lock();
        g.ndt = Some(ndt.clone());
        let all = All {
            id,
            legs: legs.iter().map(|e| Leg::new(e)).collect(),
            metered,
            phase: Phase::Preparing,
            now: 0,
            down: None,
            up: None,
            elapsed_ms: 0,
            window_ms: 0,
            error: None,
            download_bytes: IndexMap::new(),
        };
        TOGETHER.send_replace(Some(all));
        ATTEMPT.fetch_add(1, Ordering::SeqCst) + 1
    };
    let preparing = tokio::spawn(Arc::new(Combined { mine, ndt, id, epoch, setup, record_as, legs }).prepare(metered));
    tokio::spawn(async move {
        if preparing.await.is_err() {
            failed(mine, "The test couldn't start. Check the connection and try again.");
            done(mine);
        }
    });
    true
}

impl Combined {
    fn armed(self: &Arc<Self>) {
        let mut g = lock();
        if !stopped(self.mine) {
            g.armed = Some((self.mine, self.clone()));
        }
    }

    /// Cancelled, taken over by a newer run, or ended by [`on_metered`].
    fn ended(&self) -> bool {
        stopped(self.mine) || self.ndt.cancelled()
    }

    /// Goes on with `next`, unless the run ended or the network turned metered since the person agreed: that is asked
    /// first. Once it goes on with the transfer, [`on_metered`] stops it instead.
    fn goes_on(self: &Arc<Self>, next: Phase) -> bool {
        let mut g = lock();
        if self.ended() {
            return false;
        }
        let ask = live().metered() && TOGETHER.borrow().as_ref().is_some_and(|a| !a.metered);
        if ask {
            g.armed = Some((self.mine, self.clone()));
        }
        TOGETHER.send_modify(|a| {
            if let Some(a) = a {
                a.metered |= ask;
                a.phase = if ask { Phase::Deciding } else { next };
            }
        });
        !ask
    }

    /// Starts the measuring on a task of its own, never on the caller's (a tap on the sheet).
    fn start(self: &Arc<Self>, nearest: IndexSet<String>) {
        let (run, mine) = (self.clone(), self.mine);
        tokio::spawn(async move {
            if !matches!(tokio::spawn(run.measure(nearest)).await, Ok(Ok(()))) {
                failed(mine, "The test couldn't finish. Check the connection and try again.");
            }
            if !TOGETHER.borrow().as_ref().is_some_and(|a| a.phase == Phase::Deciding) {
                done(mine);
            }
        });
    }

    async fn prepare(self: Arc<Self>, metered: bool) {
        let mine = self.mine;
        // Routes without apps come up for the run, one at a time while each provider's limit allows.
        let accounts = store().current_accounts();
        let limit = |p: &str| accounts.get(p).and_then(|a| providers::get(p).map(|pr| pr.limit(a)));
        let testing = |t: &IndexSet<String>| Setup { testing: t.clone(), ..self.setup.clone() };
        let mut up = IndexSet::<String>::new();
        let active: Vec<String> = self.setup.active_routes().iter().map(|r| r.id.clone()).collect();
        for e in self.legs.iter().filter(|e| !active.contains(e)) {
            let r = self.setup.route(Some(e)).expect("a combined run's legs are routes");
            let more: IndexSet<String> = up.iter().chain([e]).cloned().collect();
            let others = |p: &str| live().counts.others(p, accounts.get(p));
            let over = limits::over(&testing(&up), &testing(&more), others, limit);
            let (ts, nb) = (testing(&up).ts_exit(), testing(&up).nb_exit());
            if let Some(why) = self.setup.via_problem(r) {
                leg(mine, e, |l| l.error = Some(format!("{why}.")));
            } else if r.ts_exit.is_some() && ts.is_some() && ts != r.ts_exit {
                leg(mine, e, |l| {
                    l.error = Some("Tailscale has one exit node at a time, and another route uses it.".into())
                });
            } else if r.nb_exit.is_some() && nb.is_some() && nb != r.nb_exit {
                leg(mine, e, |l| {
                    l.error = Some("NetBird uses one exit node at a time, and another route uses it.".into())
                });
            } else if let Some(o) = over {
                let name = providers::get(&o.provider).map_or_else(|| o.provider.clone(), |p| p.name().to_string());
                leg(mine, e, |l| {
                    let most = limits::units(o.limit, &o.unit);
                    l.error = Some(match o.no_fixed_cap {
                        true => format!("Your warning for {name} is set to {most}, all in use."),
                        false => format!("{name} allows {most}, all in use."),
                    })
                });
            } else {
                up = more;
            }
        }
        if !up.is_empty() {
            // With the attempt check, so a cancel either comes first (nothing goes up) or takes them down again.
            let went = {
                let _g = lock();
                !stopped(mine) && {
                    store().update(|s| Setup { testing: up.clone(), ..s.clone() });
                    true
                }
            };
            if !went {
                return;
            }
            let until = elapsed_realtime() + 30_000;
            // NetBird's endpoint runs before NetBird is connected through it.
            let ready = |e: &String| {
                let node = self.setup.route(Some(e)).and_then(|r| r.nb_exit.as_ref());
                live().tag(e).is_some()
                    && node.is_none_or(|n| live().state.borrow().nb.as_ref().is_some_and(|nb| nb.exits(n)))
            };
            while !stopped(mine) && !up.iter().all(ready) && elapsed_realtime() < until {
                tokio::time::sleep(Duration::from_millis(250)).await;
            }
            for e in up.iter().filter(|e| !ready(e)) {
                leg(mine, e, |l| l.error = Some("It didn't connect for the test.".into()));
            }
        }
        // A cut-off test of another node may have left Tailscale on it: the routed node first, as for a single test.
        let on_ts: Vec<&String> = self.legs.iter().filter(|e| live().tag(e).as_deref() == Some(TS_TAG)).collect();
        if store().ts_test_from().is_some() && !on_ts.is_empty() {
            let (switched, back) = oneshot::channel();
            tsq(async move {
                let _ = switched.send(switch_back().await);
            });
            if !back.await.unwrap_or(false) {
                for e in on_ts {
                    leg(mine, e, |l| l.error = Some("Tailscale couldn't go back to its exit node.".into()));
                }
            }
        }
        let legs = TOGETHER
            .borrow()
            .as_ref()
            .map(|a| a.legs.iter().filter(|l| l.error.is_none()).map(|l| l.exit.clone()).collect())
            .unwrap_or_default();
        let (setup, ndt) = (self.setup.clone(), self.ndt.clone());
        parallel(legs, move |e| {
            let country = home(setup.route(Some(e)));
            let locate = |strict| user(e).and_then(|t| ndt7::locate(&ndt, &t, country.as_deref(), strict));
            // None in its country: the nearest to it. Outside the lock: a slow answer mustn't hold up a cancel. When only
            // this second look fails, "none in its country" stands; M-Lab's limit still says so.
            let found = locate(true).and_then(|s| match s {
                Some(s) => Ok((Some(s), false)),
                None => match locate(false) {
                    Err(x) if ndt7::limited(&x) => Err(x),
                    near => Ok((near.ok().flatten(), true)),
                },
            });
            match found {
                Ok((server, missing)) => leg(mine, e, |l| {
                    l.server = server;
                    l.missing = missing;
                }),
                Err(x) if ndt7::limited(&x) => leg(mine, e, |l| l.limited = true),
                Err(_) => leg(mine, e, |l| l.error = Some("M-Lab couldn't be reached through it.".into())),
            }
        })
        .await;
        let Some(a) = TOGETHER.borrow().clone() else { return };
        if stopped(mine) {
            return;
        }
        let metered = metered || live().metered();
        if metered || a.legs.iter().any(|l| l.missing || !l.usable()) {
            set_all(mine, |a| {
                a.metered = metered;
                a.phase = Phase::Deciding;
            });
            self.armed();
        } else {
            self.start(IndexSet::new());
        }
    }

    /// One phase through every exit: their own results, and each one's (time, bytes) samples.
    async fn phase(
        &self,
        p: Phase,
        exits: Vec<String>,
        t0: i64,
        flowed: &Arc<Mutex<HashSet<String>>>,
        f: impl Fn(&str, &(dyn Fn(i64, i64) + Sync), &dyn Fn(i64)) -> Result<i64> + Send + Sync + 'static,
    ) -> IndexMap<String, Vec<(i64, i64)>> {
        let mine = self.mine;
        let samples = Arc::new(
            exits.iter().map(|e| (e.clone(), Mutex::new(Vec::<(i64, i64)>::new()))).collect::<IndexMap<_, _>>(),
        );
        let (all, flowed) = (samples.clone(), flowed.clone());
        parallel(exits, move |e| {
            let sample = |t: i64, b: i64| held(&all[e]).push((t, b));
            let rate = |bps: i64| {
                leg(mine, e, |l| l.now = bps);
                set_all(mine, |a| a.elapsed_ms = elapsed_realtime() - t0);
            };
            match f(e, &sample, &rate) {
                Ok(r) => leg(mine, e, |l| {
                    if p == Phase::Download {
                        l.down = Some(r)
                    } else {
                        l.up = Some(r)
                    }
                    l.now = 0;
                }),
                Err(x) => {
                    let name = format!("{p:?}").to_lowercase();
                    log::w("Unbraid", &format!("speed test: {name} through one exit stopped: {}", probe::kind(&x)));
                    leg(mine, e, |l| {
                        l.now = 0;
                        l.error = Some(match x {
                            Error::Fail(why) => why,
                            _ => leg_fail_text(&name, held(&flowed).contains(e)),
                        });
                    });
                }
            }
        })
        .await;
        samples.iter().map(|(e, s)| (e.clone(), held(s).clone())).collect()
    }

    async fn measure(self: Arc<Self>, nearest: IndexSet<String>) -> Result<()> {
        let mine = self.mine;
        if !self.goes_on(Phase::Preparing) {
            return Ok(());
        }
        let legs = TOGETHER.borrow().as_ref().map(|a| a.legs.clone()).unwrap_or_default();
        let going: Vec<Leg> =
            legs.into_iter().filter(|l| l.usable() && (!l.missing || nearest.contains(&l.exit))).collect();
        if going.len() < 2 {
            failed(mine, "At least two routes need a test server to run together.");
            return Ok(());
        }
        if !fits(store().tests_today(), going.len() as i32) {
            failed(
                mine,
                &format!(
                    "M-Lab allows {PER_DAY} tests a day; this run needs {} of them. Try fewer routes, or tomorrow.",
                    going.len()
                ),
            );
            return Ok(());
        }
        set_all(mine, |a| a.legs = going.clone());
        let located: Arc<IndexMap<String, Server>> =
            Arc::new(going.iter().filter_map(|l| Some((l.exit.clone(), l.server.clone()?))).collect());
        let exits: Vec<String> = going.iter().map(|l| l.exit.clone()).collect();
        let (servers, ndt) = (located.clone(), self.ndt.clone());
        parallel(exits.clone(), move |e| {
            if let Ok(p) = user(e).and_then(|t| ndt7::ping(&ndt, &t, &servers[e])) {
                leg(mine, e, |l| l.ping = Some(p));
            }
        })
        .await;
        if !self.goes_on(Phase::Download) {
            return Ok(());
        }
        // The server keeps this with each result, so M-Lab's data shows the line was shared. Nothing that ties the
        // exits' addresses to each other (no run id): they are published, and some are the person's own.
        let extra = format!("concurrent={}", going.len());
        let used = Arc::new(Mutex::new(IndexMap::<String, Server>::new()));
        let t0 = elapsed_realtime();
        let ok = || {
            TOGETHER
                .borrow()
                .as_ref()
                .map(|a| a.legs.iter().filter(|l| l.error.is_none()).map(|l| l.exit.clone()).collect::<Vec<_>>())
                .unwrap_or_default()
        };
        // Each exit counts as one test of the day once its data starts to flow; one that never gets there costs nothing.
        let flowed = Arc::new(Mutex::new(HashSet::<String>::new()));
        let (servers, taken, x, ndt, got) =
            (located.clone(), used.clone(), extra.clone(), self.ndt.clone(), flowed.clone());
        let down = self
            .phase(Phase::Download, exits, t0, &flowed, move |e, sample, rate| {
                let first = || if held(&got).insert(e.to_string()) { reserve(mine) } else { Ok(()) };
                let (s, r) = any_of(&servers[e], |s| {
                    ndt7::download(&ndt, &user(e)?, &s.download, || stopped(mine), &x, sample, first, rate)
                })?;
                // Another of Locate's servers took the test: its ping wasn't measured, and the card names it.
                if s != servers[e] {
                    leg(mine, e, |l| {
                        l.server = Some(s.clone());
                        l.ping = None;
                    });
                }
                held(&taken).insert(e.to_string(), s);
                Ok(r)
            })
            .await;
        if self.ended() {
            return Ok(());
        }
        let both = ok();
        let together = if both.len() >= 2 {
            both.iter().map(|e| down.get(e).cloned().ok_or_else(missing)).collect::<Result<Vec<_>>>()?
        } else {
            vec![]
        };
        let Some(shared) = combined(&together) else {
            failed(mine, &apart(ok().len()));
            return Ok(());
        };
        set_all(mine, |a| {
            a.down = Some(shared.bps());
            a.window_ms = shared.ms;
            a.phase = Phase::Upload;
        });
        let ndt = self.ndt.clone();
        let up = self
            .phase(Phase::Upload, ok(), t0, &flowed, move |e, sample, rate| {
                let s = held(&used).get(e).cloned().ok_or_else(missing)?;
                ndt7::upload(&ndt, &user(e)?, &s.upload, || stopped(mine), &extra, sample, rate)
            })
            .await;
        if self.ended() {
            return Ok(());
        }
        // An exit moved to another provider or server meanwhile: its numbers belong to neither.
        let running = live().running().unwrap_or_else(|| self.setup.clone());
        set_all(mine, |a| {
            for l in a
                .legs
                .iter_mut()
                .filter(|l| l.error.is_none() && Some(&stats::id_in(&l.exit, &running)) != self.record_as.get(&l.exit))
            {
                l.error = Some("The route changed during the test. Not counted.".into());
            }
        });
        // Both totals over the exits that made it through both phases, so the run adds up to the rows it lists.
        let last = ok();
        let d = combined(&last.iter().map(|e| down.get(e).cloned().ok_or_else(missing)).collect::<Result<Vec<_>>>()?);
        let u = combined(&last.iter().map(|e| up.get(e).cloned().ok_or_else(missing)).collect::<Result<Vec<_>>>()?);
        let (Some(d), Some(u), true) = (d, u, last.len() >= 2) else {
            failed(mine, &apart(last.len()));
            return Ok(());
        };
        set_all(mine, |a| a.finish(&last, &d, &u));
        let Some(done) = TOGETHER.borrow().clone().filter(|a| a.phase == Phase::Done) else { return Ok(()) };
        let servers = live().state().servers;
        let n = last.len() as i32;
        let mut tests = vec![stats::Test {
            at: self.id,
            exit: ALL.into(),
            via: String::new(),
            server: String::new(),
            ip: String::new(),
            down: d.bps(),
            up: u.bps(),
            idle: 0,
            busy_down: 0,
            busy_up: 0,
            grp: self.id,
            n,
        }];
        for (i, l) in done.legs.iter().filter(|l| l.error.is_none()).enumerate() {
            let r = self.setup.route(Some(&l.exit));
            tests.push(stats::Test {
                at: self.id + 1 + i as i64,
                exit: self.record_as[&l.exit].clone(),
                via: r.map(Route::source).unwrap_or_default(),
                server: servers.get(&l.exit).map(|s| s.name.clone()).or_else(|| r.map(Route::name)).unwrap_or_default(),
                ip: servers.get(&l.exit).map(|s| s.ip.clone()).unwrap_or_default(),
                down: l.down.unwrap_or(0),
                up: l.up.unwrap_or(0),
                idle: l.ping.map_or(0, |p| p.median),
                busy_down: 0,
                busy_up: 0,
                grp: self.id,
                n,
            });
        }
        stats::save_tests(tests, self.epoch);
        Ok(())
    }
}

/// A combined run `mine` ended: routes up only for it go down, unless a newer run took over.
fn done(mine: i32) {
    let _g = lock();
    if !stopped(mine) {
        release();
    }
}

fn apart(n: usize) -> String {
    if n < 2 {
        "Only one route kept going, so there's nothing to add up. Try again."
    } else {
        "The routes didn't run together long enough to add them up. Try again."
    }
    .into()
}

/// What several exits moved while all of them ran: each one's bytes, and that stretch in ms.
#[derive(Clone, Debug, PartialEq)]
pub(crate) struct Overlap {
    pub bytes: Vec<i64>,
    pub ms: i64,
}

impl Overlap {
    pub(crate) fn bps(&self) -> i64 {
        self.bytes.iter().sum::<i64>() * 8000 / self.ms
    }
}

/// Each exit's bytes counted only while all of them ran, and that stretch: from the latest first
/// sample to the earliest last one, each exit's bytes read off its (time, bytes) samples at both ends, linearly
/// between samples. None when they overlapped less than [`MIN_OVERLAP_MS`].
pub(crate) fn combined(legs: &[Vec<(i64, i64)>]) -> Option<Overlap> {
    if legs.is_empty() || legs.iter().any(Vec::is_empty) {
        return None;
    }
    let from = legs.iter().map(|l| l[0].0).max()?;
    let to = legs.iter().map(|l| l[l.len() - 1].0).min()?;
    if to - from < MIN_OVERLAP_MS {
        return None;
    }
    Some(Overlap { bytes: legs.iter().map(|l| bytes_at(l, to) - bytes_at(l, from)).collect(), ms: to - from })
}

pub(crate) fn bytes_at(s: &[(i64, i64)], t: i64) -> i64 {
    match s.iter().position(|p| p.0 >= t) {
        None => s[s.len() - 1].1,
        Some(0) => s[0].1,
        Some(i) => {
            let (a, b) = (s[i - 1], s[i]);
            a.1 + (b.1 - a.1) * (t - a.0) / (b.0 - a.0).max(1)
        }
    }
}

/// The exit a running test measures through tunnel `tag`, so its traffic is counted there; none = none. `engine`: the
/// engine the event came from. On a tunnel several routes share, the probe's `user` names the route ([`combined_user`]),
/// also in an event read after the test.
pub fn exit_on(tag: Option<&str>, engine: i32, user: &str) -> Option<String> {
    if let Some(route) = tag.and_then(|t| user.strip_prefix(t)).and_then(|r| r.strip_prefix('/')) {
        return Some(route.into());
    }
    if !testing() {
        return None;
    }
    let node = node_exit_on(tag, engine);
    if node.is_some() {
        return node;
    }
    let tags = live().tags();
    let single = RUN
        .borrow()
        .as_ref()
        .map(|r| r.exit.clone())
        .filter(|e| !e.starts_with(NODE) && tag == tags.get(e).map(String::as_str));
    single.or_else(|| {
        let all = TOGETHER.borrow();
        let mut on = all.iter().flat_map(|a| &a.legs).filter(|l| tags.get(&l.exit).map(String::as_str) == tag);
        on.next().filter(|_| on.next().is_none()).map(|l| l.exit.clone())
    })
}

/// The tested node's exit id while a Tailscale node test runs and `tag` is Tailscale's tunnel: whatever goes through it
/// then leaves by the tested node, the apps on the Tailscale route included, so it is counted there. Only on the `engine`
/// the test switched: a restart puts Tailscale back on its configured node.
fn node_exit(run: Option<&Run>, tag: Option<&str>, engine: i32) -> Option<String> {
    run.filter(|r| {
        busy(Some(r.phase)) && r.exit.starts_with(NODE) && tag == Some(TS_TAG) && r.engine > 0 && r.engine == engine
    })
    .map(|r| r.exit.clone())
}

/// The tested node an event of `engine` through tunnel `tag` leaves by, for the test running now.
pub fn node_exit_on(tag: Option<&str>, engine: i32) -> Option<String> {
    node_exit(RUN.borrow().as_ref(), tag, engine)
}

fn busy(p: Option<Phase>) -> bool {
    matches!(p, Some(Phase::Preparing | Phase::Download | Phase::Upload))
}

/// A test is under way (Tailscale may be on its test node on purpose).
pub fn testing() -> bool {
    busy(RUN.borrow().as_ref().map(|r| r.phase)) || busy(TOGETHER.borrow().as_ref().map(|a| a.phase))
}

/// Puts Tailscale back on the exit node the routes use (or none). Safe to call any time; runs off the caller's thread.
/// The node in use before the test comes back by its stable ID; failing that, the routed node by address or name. If
/// neither is known yet Tailscale is left with no exit (apps on its route wait, never using the tested node) and the
/// next Tailscale status tries again.
pub fn restore_node() {
    tsq(async {
        let own = {
            let _g = lock();
            testing() && RUN.borrow().as_ref().is_some_and(|r| r.exit.starts_with(NODE))
        };
        if !own {
            switch_back().await; // else that test switches back when it ends
        }
    });
}

/// On the switch queue only. True once Tailscale is on the exit node the routes use, with nothing left to undo.
async fn switch_back() -> bool {
    if store().ts_test_from().is_none() {
        return true;
    }
    let want = restore_to(
        store().current().ts_exit().as_deref(),
        store().ts_test_from().as_deref(),
        &live().state().ts_exit_nodes,
    );
    // A node Tailscale won't take back (gone, no longer an exit) is no reason to stay on the tested one: no exit then.
    async fn set(id: &str) -> bool {
        engine::get().set_tailscale_exit_node(TS_TAG, id).await.is_ok()
    }
    if set(want.as_deref().unwrap_or("")).await && want.is_some() {
        return store().set_ts_test_from(None);
    }
    if want.as_deref() != Some("") {
        set("").await;
    }
    false
}

/// The stable ID to switch back to, for the route's setting now (`routed`, an address, ID or name): "" for no exit
/// node; none when not known yet (then no exit meanwhile). A full MagicDNS name picks the node that has it, and a node
/// with one is never picked by the name it shares with another tailnet's node. A short name counts only if one node has
/// it; the `hint` noted at the test's start ("setting\nID") helps only while the setting is unchanged.
pub(crate) fn restore_to(routed: Option<&str>, hint: Option<&str>, nodes: &[TsNode]) -> Option<String> {
    let Some(routed) = routed else { return Some(String::new()) };
    let r = routed.trim_end_matches('.');
    let known = |n: &TsNode| Some(n.id.clone()).filter(|id| !id.trim().is_empty());
    if let Some(n) = nodes.iter().find(|n| n.ip == r || n.id == r) {
        return known(n);
    }
    let host = r.split('.').next().unwrap_or(r);
    let full: Vec<&TsNode> = nodes.iter().filter(|n| r.contains('.') && eq_ignore_case(&n.dns, r)).collect();
    let short = |n: &&TsNode| {
        eq_ignore_case(&n.name, r) || eq_ignore_case(&n.name, host) && (n.dns.is_empty() || !r.contains('.'))
    };
    let named = if full.is_empty() { nodes.iter().filter(short).collect() } else { full };
    match named[..] {
        [n] => known(n),
        [] => hint
            .and_then(|h| h.split_once('\n'))
            .filter(|(setting, id)| *setting == routed && !id.trim().is_empty() && !id.contains('\n'))
            .map(|(_, id)| id.into()),
        _ => None, // two nodes by that name: neither is surely the one
    }
}

/// Stops a running test or combined run (or one waiting for a decision); its sockets close as soon as they notice.
pub fn cancel() {
    let mut g = lock();
    let was_node = RUN.borrow().as_ref().is_some_and(|r| r.exit.starts_with(NODE));
    ATTEMPT.fetch_add(1, Ordering::SeqCst);
    g.armed = None;
    let ndt = g.ndt.take();
    let deciding = TOGETHER.borrow().as_ref().is_some_and(|a| a.phase == Phase::Deciding);
    if testing() || deciding {
        if let Some(n) = ndt {
            n.abort();
        }
        let running = busy(RUN.borrow().as_ref().map(|r| r.phase));
        if running {
            RUN.send_replace(None);
        }
        TOGETHER.send_replace(None);
        if was_node {
            restore_node();
        }
    }
    release();
}

/// Leaving the result screen forgets the last run (it's in History if stats are on).
pub fn clear() {
    let _g = lock();
    if !testing() {
        RUN.send_replace(None);
        let deciding = TOGETHER.borrow().as_ref().is_some_and(|a| a.phase == Phase::Deciding);
        if !deciding {
            TOGETHER.send_replace(None);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn node(name: &str, ip: &str, id: &str) -> TsNode {
        TsNode { name: name.into(), ip: ip.into(), online: true, id: id.into(), ..TsNode::default() }
    }

    /// After testing another node, Tailscale goes back to the node it used, else the routed one, else to no exit at all.
    #[test]
    fn the_exit_node_comes_back_or_none_is_used() {
        let nodes = vec![node("nas", "100.64.0.5", "nStable1"), node("pi", "100.64.0.6", "nStable2")];
        let some = |s: &str| Some(s.to_string());
        assert_eq!(some(""), restore_to(None, Some("100.64.0.5\nnStable1"), &nodes)); // no route on Tailscale's exit any more
        // The route's setting now, by address, ID or a unique name.
        assert_eq!(some("nStable2"), restore_to(Some("100.64.0.6"), Some(""), &nodes));
        assert_eq!(some("nStable1"), restore_to(Some("NAS"), None, &nodes));
        assert_eq!(some("nStable2"), restore_to(Some("pi.tail1234.ts.net."), Some(""), &nodes));
        // The route changed during the test: the new setting wins over the note from the start.
        assert_eq!(some("nStable2"), restore_to(Some("100.64.0.6"), Some("100.64.0.5\nnStable1"), &nodes));
        // The node isn't listed now: the note helps only for the same setting.
        assert_eq!(some("nStable1"), restore_to(Some("nas"), Some("nas\nnStable1"), &[]));
        assert_eq!(None, restore_to(Some("nas"), Some("pi\nnStable2"), &[]));
        // A name two nodes share is no match; not known at all: no exit node meanwhile (none), never the tested one.
        let twins = [nodes.clone(), vec![node("nas", "100.64.0.9", "nStable3")]].concat();
        assert_eq!(None, restore_to(Some("nas"), Some(""), &twins));
        assert_eq!(None, restore_to(Some("nas"), Some("nas\nnStable1"), &twins));
        assert_eq!(None, restore_to(Some("gone"), Some(""), &nodes));
    }

    /// A node with no stable ID yet can't be named to Tailscale: not known until it has one.
    #[test]
    fn an_exit_with_no_stable_id_is_unresolved_until_it_can_be_restored() {
        let nodes = [node("nas", "100.64.0.5", "nStable1"), node("settling", "100.64.0.7", "")];
        assert_eq!(None, restore_to(Some("100.64.0.7"), None, &nodes));
        assert_eq!(None, restore_to(Some("settling"), None, &nodes));
        assert_eq!(Some(String::new()), restore_to(None, None, &nodes));
    }

    #[test]
    fn an_invalid_legacy_hint_is_not_an_exit_node_id() {
        for hint in ["unknown", "unknown\n  ", "unknown\nnode-id\nsecond-id"] {
            assert_eq!(None, restore_to(Some("unknown"), Some(hint), &[]), "{hint:?}");
        }
    }

    /// A route may name its exit by its full MagicDNS name: two tailnets' "nas" are told apart, never swapped.
    #[test]
    fn a_full_name_never_restores_another_tailnets_node() {
        let peer =
            |id: &str, ip: &str, dns: &str| TsNode { dns: dns.into(), ..node(dns.split('.').next().unwrap(), ip, id) };
        let some = |s: &str| Some(s.to_string());
        let one = peer("nStable1", "100.64.0.5", "nas.one.example");
        let two = peer("nStable2", "100.64.0.6", "nas.two.example");
        let both = [one.clone(), two.clone()];
        assert_eq!(some("nStable1"), restore_to(Some("nas.one.example"), None, &both));
        assert_eq!(some("nStable2"), restore_to(Some("NAS.TWO.EXAMPLE."), None, &both));
        // The name they share is no match then: neither is surely the one. Nor is a full name two nodes have.
        assert_eq!(None, restore_to(Some("nas"), None, &both));
        assert_eq!(None, restore_to(Some("nas"), None, &[peer("nStable3", "100.64.0.7", "nas"), two.clone()]));
        assert_eq!(
            None,
            restore_to(
                Some("nas.one.example"),
                None,
                &[one.clone(), TsNode { id: "nStable4".into(), ip: "100.64.0.8".into(), ..one }]
            )
        );
        // The first one gone: no exit node rather than the other tailnet's "nas", unless the note names its ID.
        let left = [two];
        assert_eq!(None, restore_to(Some("nas.one.example"), Some("nas.one.example"), &left));
        assert_eq!(some("nStable1"), restore_to(Some("nas.one.example"), Some("nas.one.example\nnStable1"), &left));
        assert_eq!(some("nStable2"), restore_to(Some("nas.two.example"), Some("nas.one.example\nnStable1"), &left));
    }

    /// A test that never got data says no test server can be reached; one that broke off after data says so.
    #[test]
    fn an_unreachable_test_server_has_its_own_message() {
        assert_eq!("No test server can be reached through this route.", fail_text(false));
        assert_eq!("The test couldn't finish. Check the connection and try again.", fail_text(true));
        assert_eq!(
            "M-Lab's test server can't be reached through it. Not in the totals.",
            leg_fail_text("download", false)
        );
        assert_eq!(
            "Stopped during the upload: the route stopped answering. Not in the totals.",
            leg_fail_text("upload", true)
        );
    }

    #[test]
    fn the_allowance_checks_fit_without_counting() {
        assert!(fits(30, 10) && !fits(31, 10) && fits(0, 1));
    }

    /// "Test with the nearest server" must not answer with the same "no test server in <country>" again.
    #[test]
    fn the_nearest_server_retry_names_no_country() {
        assert_eq!(Some("Netherlands".to_string()), missing_country(false, Some("Netherlands"), Some("NL")));
        assert_eq!(Some("NL".to_string()), missing_country(false, None, Some("NL")));
        assert_eq!(None, missing_country(true, Some("Netherlands"), None));
        assert_eq!(None, missing_country(false, Some(""), None));
    }

    /// While another Tailscale node is tested, the apps on Tailscale's tunnel are counted to that node too, but only on
    /// the engine the test switched: a restart puts the configured node in place again.
    #[test]
    fn node_test_traffic_is_counted_to_the_tested_node() {
        let run = Run { phase: Phase::Download, engine: 3, ..Run::new("ts:100.64.0.5") };
        let exit = |run: &Run, tag, engine| node_exit(Some(run), Some(tag), engine);
        assert_eq!(Some("ts:100.64.0.5".to_string()), exit(&run, TS_TAG, 3));
        assert_eq!(None, exit(&run, TS_TAG, 4), "the engine restarted");
        assert_eq!(None, exit(&run, "direct", 3), "another tunnel");
        assert_eq!(None, exit(&Run { phase: Phase::Done, ..run.clone() }, TS_TAG, 3), "the test is over");
        assert_eq!(None, exit(&Run { exit: "r1".into(), ..run.clone() }, TS_TAG, 3), "a route's test");
        assert_eq!(None, node_exit(None, Some(TS_TAG), 3));
        // Not switched yet: Tailscale still sends by the configured node.
        assert_eq!(None, exit(&Run { phase: Phase::Preparing, engine: 0, ..run.clone() }, TS_TAG, 3));
        assert_eq!(None, exit(&Run { engine: 0, ..run }, TS_TAG, 0));
    }

    /// Twelve routes ticked, ten run; one ticked twice runs once.
    #[test]
    fn a_combined_run_takes_ten_routes_however_many_are_picked() {
        let picked: Vec<String> = (1..=12).map(|k| format!("r{k}")).collect();
        assert_eq!(picked[..MAX_TOGETHER], together_run(picked.clone()));
        assert_eq!(vec!["r1", "r2"], together_run(["r1", "r2", "r1"].map(String::from)));
    }

    fn leg_of(start: i64, end: i64, bytes_per_ms: i64) -> Vec<(i64, i64)> {
        (start..=end).step_by(20).map(|t| (t, (t - start) * bytes_per_ms)).collect()
    }

    /// A sample is returned as is, a time between two samples is interpolated, and outside the samples the nearest one holds.
    #[test]
    fn bytes_are_interpolated_and_clamped_at_the_ends() {
        let s = [(1000, 100), (2000, 300)];
        assert_eq!(100, bytes_at(&s, 1000));
        assert_eq!(300, bytes_at(&s, 2000));
        assert_eq!(200, bytes_at(&s, 1500));
        assert_eq!(150, bytes_at(&s, 1250));
        assert_eq!(100, bytes_at(&s, 500));
        assert_eq!(300, bytes_at(&s, 3000));
    }

    /// Only the stretch both legs ran counts, so a leg that was fast early on does not inflate the sum.
    #[test]
    fn only_the_overlap_counts() {
        // A: 2000 B/ms until 2 s, then 250 B/ms until 10 s. B: 100 B/ms from 2 s to 8 s. Overlap 2 s..8 s = 6000 ms.
        // A moves 5_500_000 - 4_000_000 = 1_500_000 B, B moves 600_000 B: 2_100_000 * 8000 / 6000 = 2_800_000 bit/s.
        let a = vec![(0, 0), (2000, 4_000_000), (10_000, 6_000_000)];
        let b = vec![(2000, 0), (8000, 600_000)];
        let r = combined(&[a, b]).unwrap();
        assert_eq!((2_800_000, 6000), (r.bps(), r.ms));
        // Summing each leg's whole-run average would give 4_800_000 + 800_000 = 5_600_000.
        assert_ne!(5_600_000, r.bps());
    }

    /// The total, the shares and the time shown come from the same stretch of the download, not the whole runs.
    #[test]
    fn download_shares_use_the_same_eight_seconds_as_the_total() {
        // Each route moves an extra 25 MB alone. Whole-run rates would split the bar 30/70.
        let a = vec![(0, 0), (2000, 25_000_000), (10_000, 45_000_000)];
        let b = vec![(2000, 0), (10_000, 80_000_000), (12_000, 105_000_000)];
        let down = combined(&[a, b]).unwrap();
        let up = combined(&[leg_of(0, 10_000, 10), leg_of(4000, 14_000, 10)]).unwrap();
        assert_eq!(6000, up.ms);
        let mut all = all_of(Phase::Upload, false);
        all.finish(&["a".into(), "b".into()], &down, &up);
        assert_eq!((Phase::Done, 8000, Some(100_000_000)), (all.phase, all.window_ms, all.down));
        assert_eq!(vec![("a", 20_000_000), ("b", 80_000_000)], {
            all.download_bytes.iter().map(|(e, b)| (e.as_str(), *b)).collect::<Vec<_>>()
        });
    }

    fn all_of(phase: Phase, metered: bool) -> All {
        All {
            id: 1,
            legs: vec![],
            metered,
            phase,
            now: 5,
            down: None,
            up: None,
            elapsed_ms: 0,
            window_ms: 0,
            error: None,
            download_bytes: IndexMap::new(),
        }
    }

    /// A transfer nobody agreed to on a metered network ends, and says why; what was agreed to or only prepares goes on.
    #[test]
    fn a_metered_network_stops_what_was_not_agreed_to() {
        use Phase::*;
        for phase in [Preparing, Deciding, Download, Upload, Done, Failed] {
            for agreed in [false, true] {
                let (ndt, before) = (ndt7::Run::default(), all_of(phase, agreed));
                lock().ndt = Some(ndt.clone());
                TOGETHER.send_replace(Some(before.clone()));
                on_metered();
                let after = TOGETHER.borrow().clone().unwrap();
                let stops = !agreed && matches!(phase, Download | Upload);
                assert_eq!(stops, ndt.cancelled(), "{phase:?} {agreed}");
                if stops {
                    assert_eq!((Failed, 0), (after.phase, after.now));
                    assert!(after.error.as_ref().unwrap().contains("metered"));
                    // What its routes say as they stop doesn't replace that.
                    failed(ATTEMPT.load(Ordering::SeqCst), "The test couldn't finish.");
                    assert_eq!(Some(after), *TOGETHER.borrow());
                } else {
                    assert_eq!(before, after);
                }
            }
        }
        // Between two phases of a run (here as it shares what is tested with the rest): asked again, unless agreed to.
        let run = Arc::new(Combined {
            mine: ATTEMPT.load(Ordering::SeqCst),
            ndt: ndt7::Run::default(),
            id: 1,
            epoch: 0,
            setup: Setup::default(),
            record_as: IndexMap::new(),
            legs: vec![],
        });
        for (metered, agreed) in [(false, false), (false, true), (true, true), (true, false)] {
            live().metered.store(metered, Ordering::SeqCst);
            lock().armed = None;
            TOGETHER.send_replace(Some(all_of(Preparing, agreed)));
            let goes = run.goes_on(Download);
            live().metered.store(false, Ordering::SeqCst);
            let asks = metered && !agreed;
            let after = TOGETHER.borrow().clone().unwrap();
            assert_eq!((!asks, asks), (goes, lock().armed.is_some()), "{metered} {agreed}");
            assert_eq!((if asks { Deciding } else { Download }, asks || agreed), (after.phase, after.metered));
        }
        (lock().armed, lock().ndt) = (None, None);
        TOGETHER.send_replace(None);
    }

    /// Routes that share a tunnel are told apart by the probe's user; one alone on its tunnel keeps the tunnel's.
    #[test]
    fn a_combined_test_counts_each_route_on_a_shared_tunnel() {
        let tags: IndexMap<String, String> =
            [("a", "r-a"), ("b", "r-a"), ("c", "r-c")].map(|(route, tag)| (route.to_string(), tag.to_string())).into();
        for (route, user, exit) in [("a", "r-a/a", Some("a")), ("b", "r-a/b", Some("b")), ("c", "r-c", None)] {
            assert_eq!(user, combined_user(&tags[route], route, &tags));
            assert_eq!(exit.map(String::from), exit_on(Some(&tags[route]), 3, user));
        }
    }

    /// An overlap under 3 s is too short to report; exactly 3 s is enough.
    #[test]
    fn a_short_overlap_gives_nothing() {
        let a = leg_of(0, 5000, 10);
        assert_eq!(None, combined(&[a.clone(), leg_of(2001, 5000, 10)]));
        assert_eq!(Some(3000), combined(&[a, leg_of(2000, 5000, 10)]).map(|r| r.ms));
    }

    /// No legs, or a leg that never got a sample, gives nothing.
    #[test]
    fn no_legs_or_an_empty_leg_gives_nothing() {
        assert_eq!(None, combined(&[]));
        assert_eq!(None, combined(&[leg_of(0, 5000, 10), vec![]]));
    }

    /// Three exits at 400, 200 and 100 Mbit/s that started a little apart add up to about 700 Mbit/s.
    #[test]
    fn three_staggered_legs_add_up() {
        let r =
            combined(&[leg_of(0, 10_000, 50_000), leg_of(150, 10_150, 25_000), leg_of(300, 10_300, 12_500)]).unwrap();
        assert_eq!(9700, r.ms);
        assert!((693_000_000..=707_000_000).contains(&r.bps()), "{r:?}");
    }
}
