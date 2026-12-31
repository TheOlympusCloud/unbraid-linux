//! The connection: compiles the setup, runs it on the engine, watches its tunnels and statistics. What the window shows
//! and what the speed tests, statistics and checks read of it live here, written only by the connection.
//!
//! Starts, stops and pauses are handled one at a time, in the order asked, by the connection's own task, which owns all
//! it knows ([`Session`]); the engine keeps the tunnels while the app's window is closed. What watches the connection
//! (edits, health checks, the engine's and Tailscale's status, timers) tells that task what it saw.

use crate::auto_switch::Auto;
use crate::clock::elapsed_realtime;
use crate::compiler::{self, Input, MISSING_DEFAULT, NB_TAG, NbNames, NbNets, TS_TAG, nb_home};
use crate::engine::{self, Engine};
use crate::engine_api::daemon::TailscaleEndpointStatus;
use crate::engine_api::unbraid::{NetbirdAccount, NetbirdSignInPage, NetbirdSignInRequest, TailnetInbound};
use crate::error::{Error, Result};
use crate::fake_pool::{self, Step};
use crate::health::{self, Moves, Streak};
use crate::inbound::{self, Incoming, Node};
use crate::let_out::{self, LetOut};
use crate::limits::{self, Counts};
use crate::link_picker::{self, Picked};
use crate::model::{Home, Link, Location, Route, Server, Setup, SsHop, TailnetDns, TsDnsRoute};
use crate::nb_status::{self, NbStatus, Reloads};
use crate::net::{self, NetMonitor};
use crate::networks;
use crate::providers::{self, AUTO, PORT_OPT, mullvad, proton, proton_directory};
use crate::store::Store;
use crate::ts_devices::{self, TsDirectory};
use crate::ts_login::{self, SignIn};
use crate::{
    APP, app, apps, clock, desktop, dns_rules, linux_pass, log, redact, rotation, speed_test, stats, taildrop, ts_dns,
};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use indexmap::{IndexMap, IndexSet};
use std::collections::{HashMap, HashSet};
use std::hash::{Hash, Hasher};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicI32, Ordering};
use std::sync::{Arc, LazyLock, Mutex, OnceLock, RwLock};
use std::task::Poll;
use std::time::Duration;
use tokio::sync::{mpsc, oneshot, watch};
use tokio::task::{JoinHandle, JoinSet};

#[derive(Clone, Debug, PartialEq, Eq, Hash, Default)]
pub struct TsNode {
    pub name: String,
    pub ip: String,
    pub online: bool,
    pub id: String,
    /// Its full MagicDNS name ("nas.tail1234.ts.net"), without the final dot; empty when it has none.
    pub dns: String,
    /// The host name it gives itself, which may not be its name in the admin console.
    pub host: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Default)]
pub enum Phase {
    #[default]
    Off,
    Connecting,
    On,
    Paused,
}

/// What the window shows. Lives in-process; the connection is the only writer.
#[derive(Clone, Debug, PartialEq, Default)]
pub struct VpnState {
    pub phase: Phase,
    pub since: i64,
    pub servers: IndexMap<String, Server>,
    /// Routes on the Automatic protocol that run over OpenVPN TCP, as WireGuard failed on this network.
    pub on_tcp: IndexSet<String>,
    pub error: Option<String>,
    pub ts_login_url: Option<String>,
    pub ts_state: Option<String>,
    /// The DNS suffix the tailnet reports (usable form); whether apps may use it is the home's `ts_suffix_allowed`.
    pub ts_suffix: Option<String>,
    /// Tailnet peers that offer themselves as exit nodes.
    pub ts_exit_nodes: Vec<TsNode>,
    /// The tailnet lets this computer send and receive files (Taildrop), to `ts_targets`.
    pub ts_files: bool,
    pub ts_targets: Vec<TsNode>,
    /// The tailnet's devices, while Tailscale runs.
    pub ts_devices: Option<Arc<TsDirectory>>,
    /// Whether the tailnet's devices reach this computer now ([`crate::inbound`]).
    pub incoming: Incoming,
    /// The built-in NetBird client, while it runs.
    pub nb: Option<NbStatus>,
    /// While paused: when the connection comes back (epoch ms), 0 = only when resumed by hand.
    pub paused_until: i64,
    /// While paused: when the pause began (epoch ms), for the countdown ring.
    pub paused_at: i64,
    /// While paused: it may resume somewhat after `paused_until`. Always false on Linux, where the timer is exact.
    pub paused_about: bool,
    /// Android's "Block connections without VPN"; Linux has none, so apps simply go out directly while paused.
    pub lockdown: bool,
    /// Android's "Always-on VPN"; on Linux the app starts at login instead ([`crate::autostart`]).
    pub always_on: bool,
    /// Providers whose routes have no tunnel right now: provider id → whether it refused the account (sign in again).
    pub stuck: IndexMap<String, bool>,
    /// Routes whose tunnel keeps dropping ([`crate::health`]).
    pub dropping: IndexSet<String>,
    /// Routes moved from server to server in vain ([`health::doesnt_work`]) that still don't answer: they don't work on
    /// this network.
    pub stalled: IndexSet<String>,
    /// Own servers that stopped reaching the internet ([`health::failing`]), and routes in Mullvad's disguise whose latest
    /// check failed.
    pub not_answering: IndexSet<String>,
    /// Routes whose latest check answered, and those whose latest failed, through this engine start on this network.
    pub passed: IndexSet<String>,
    pub failed: IndexSet<String>,
    /// The running proxies on this computer that nothing goes through now, by route, and why ([`crate::socks5`]).
    pub proxies: IndexMap<String, String>,
    /// Connecting again after a loss, with the engine refusing all but Direct apps until then ([`Session::lose`]).
    pub offline: bool,
    /// Counts engine starts, each of which restarts every tunnel: what was observed of an earlier one no longer holds.
    pub engine: i32,
    /// [`setup_hash`] of the setup the engine runs in full (no route still waiting for a server): a profile switch is done.
    pub applied: u64,
    /// [`setup_hash`] of the last setup the engine refused (the one before it still runs): a profile switch is undone.
    pub refused: u64,
}

impl VpnState {
    /// After every engine start, numbered `engine`: no route has been checked through this one yet.
    fn restarted(&mut self, engine: i32) {
        self.engine = engine;
        self.ts_login_url = None; // that of the engine before, which Tailscale has forgotten
        self.incoming = Incoming::Shut;
        self.unchecked();
    }

    /// What the checks found no longer holds. True if they had found anything.
    fn unchecked(&mut self) -> bool {
        let found = [&mut self.not_answering, &mut self.passed, &mut self.failed];
        found.into_iter().fold(false, |any, set| any | !std::mem::take(set).is_empty())
    }

    /// Tailscale carries nothing until someone acts: it is signed out, waits for approval or was stopped.
    pub fn ts_down(&self) -> bool {
        matches!(self.ts_state.as_deref(), Some("NeedsLogin" | "NeedsMachineAuth" | "InUseOtherUser" | "Stopped"))
    }

    /// Whether provider route `r`'s tunnel stopped answering, or it is a proxy nothing goes through now: its exit isn't
    /// asked, and no address of it shows.
    pub fn silent(&self, r: &Route) -> bool {
        self.proxies.contains_key(&r.id) || !r.imported() && self.not_answering.contains(&r.id)
    }
}

/// A start (`on`) or a stop or pause the connection hasn't handled yet, numbered in the order asked.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ask {
    pub n: i32,
    pub on: bool,
}

/// What the connection publishes for the rest of the app.
#[derive(Default)]
pub struct Live {
    pub state: watch::Sender<VpnState>,
    /// Route id → engine tunnel tag of the running setup (speed tests dial through it).
    pub tags: RwLock<IndexMap<String, String>>,
    /// Tunnel tag → the DNS server that tunnel's own lookups use (health checks look their servers up there).
    pub tunnel_dns: RwLock<IndexMap<String, String>>,
    /// Tunnel tags that carry TCP only ([`compiler::tcp_only`]): health checks send no UDP through them.
    pub tcp_only: RwLock<IndexSet<String>>,
    /// The setup the engine runs (not the one being edited): statistics attribute traffic against it.
    pub running: RwLock<Option<Setup>>,
    /// Loopback port and password of the app's own way into each exit ([`crate::compiler::PROBE`]); see [`crate::probe`].
    pub probe: RwLock<Option<(u16, String)>>,
    /// The computer's own network is metered, as NetworkManager says ([`networks`]): a combined speed test asks first.
    pub metered: AtomicBool,
    /// Servers ("provider|ip") that failed the last health check: the next connect, even a manual one, avoids them.
    pub failing: RwLock<IndexSet<String>>,
    /// Connections of the accounts' other apps, for the warning before a change goes over a limit.
    pub counts: Counts,
    /// The newest start, stop or pause the connection hasn't handled yet; see [`vpn_on`].
    pub asked: watch::Sender<Option<Ask>>,
    /// One line on what runs, for the tray and the command line.
    pub summary: watch::Sender<String>,
    /// The Tailscale sign-in under way: the way last chosen, by key or in the browser, until the node runs.
    pub ts_try: watch::Sender<Option<SignIn>>,
    /// The browser that connects directly until Tailscale is signed in, by the user's own yes ([`let_out`]).
    pub let_out: watch::Sender<Option<LetOut>>,
    /// The engine may have incoming connections open: set before it is asked to ([`inbound::watch`]).
    pub let_in: AtomicBool,
    /// The network the computer is on ([`crate::networks`]).
    pub network: watch::Sender<networks::Status>,
    /// The switch of profiles by network.
    pub auto: Auto,
    /// The trusted Wi-Fi the home tunnel is paused on, once the engine did so ([`home_pause`]); none while home goes
    /// through the tunnel.
    pub home_paused: watch::Sender<Option<String>>,
}

static LIVE: LazyLock<Live> = LazyLock::new(Live::default);

pub fn live() -> &'static Live {
    &LIVE
}

impl Live {
    pub fn state(&self) -> VpnState {
        self.state.borrow().clone()
    }
    pub fn tags(&self) -> IndexMap<String, String> {
        self.tags.read().unwrap().clone()
    }
    pub fn tag(&self, route: &str) -> Option<String> {
        self.tags.read().unwrap().get(route).cloned()
    }
    pub fn running(&self) -> Option<Setup> {
        self.running.read().unwrap().clone()
    }
    /// Separate tunnels the engine runs now to `provider`.
    pub fn tunnels(&self, provider: &str) -> i32 {
        let running = self.running.read().unwrap();
        let mine = |id: &str| {
            let route = running.as_ref().and_then(|s| s.route(Some(id)));
            route.is_some_and(|r| !r.imported() && r.loc.provider == provider)
        };
        let tags = self.tags.read().unwrap();
        tags.iter().filter(|(id, _)| mine(id)).map(|(_, tag)| tag).collect::<IndexSet<_>>().len() as i32
    }
    /// The provider that a change from `old` to `new` takes over its connection limit ([`limits::over`]), counting what
    /// `accounts` hold elsewhere.
    pub fn over(&self, old: &Setup, new: &Setup, accounts: &IndexMap<String, String>) -> Option<limits::Over> {
        let others = |p: &str| self.counts.others(p, accounts.get(p));
        limits::over(old, new, others, |p| accounts.get(p).and_then(|a| providers::get(p).map(|pr| pr.limit(a))))
    }
    pub fn probe(&self) -> Option<(u16, String)> {
        self.probe.read().unwrap().clone()
    }
    pub fn set_probe(&self, p: Option<(u16, String)>) {
        *self.probe.write().unwrap() = p;
    }
    pub fn metered(&self) -> bool {
        self.metered.load(Ordering::Relaxed)
    }
    pub fn failing(&self) -> IndexSet<String> {
        self.failing.read().unwrap().clone()
    }
}

/// A setup's identity for following a switch: equal setups hash alike, whatever order their maps were filled in, and a
/// copy read back from disk hashes as the one in memory. The routes up only for a speed test count too.
pub fn setup_hash(s: &Setup) -> u64 {
    // serde_json's own maps are sorted, so the text is the same for equal setups.
    let canonical = serde_json::to_value(s).map(|v| v.to_string()).unwrap_or_default();
    let mut h = std::collections::hash_map::DefaultHasher::new();
    canonical.hash(&mut h);
    let mut testing: Vec<&String> = s.testing.iter().collect();
    testing.sort();
    testing.hash(&mut h);
    h.finish()
}

/// For a profile switch to the setup hashed `h`: true once the engine runs it (or runs nothing), false if it refused
/// it, none meanwhile.
pub fn switch_done(v: &VpnState, h: u64) -> Option<bool> {
    if v.phase != Phase::On || v.applied == h {
        Some(true)
    } else if v.refused == h {
        Some(false)
    } else {
        None
    }
}

/// Whether the VPN is on or about to be, for toggles: the newest request the connection hasn't handled yet wins over
/// the phase, so a second quick click undoes the first instead of repeating it, however long the first one takes.
pub fn vpn_on(phase: Phase, ask: Option<Ask>) -> bool {
    ask.map(|a| a.on).unwrap_or(phase == Phase::On || phase == Phase::Connecting)
}

pub(crate) const TAG: &str = "Unbraid";

// ---- what the rest of the app asks of the connection ---------------------------------------------------------------

/// Connects, or resumes a pause.
pub fn start() {
    ask(true, Cmd::Start);
}

pub fn stop() {
    ask(false, Cmd::Stop);
}

/// Drops the tunnel for `minutes` (0 = until resumed); a start while paused resumes.
pub fn pause(minutes: i32) {
    ask(false, |n| Cmd::Pause(n, minutes));
}

static ASKS: AtomicI32 = AtomicI32::new(0);
/// Commands sent and not yet started; see [`while_stopped`].
static WAITING: AtomicI32 = AtomicI32::new(0);

/// Numbers a start (`on`), stop or pause, shows it as asked ([`Live::asked`]) and sends it.
fn ask(on: bool, cmd: impl FnOnce(i32) -> Cmd) {
    let a = Ask { n: ASKS.fetch_add(1, Ordering::SeqCst) + 1, on };
    live().asked.send_replace(Some(a));
    WAITING.fetch_add(1, Ordering::SeqCst);
    if !send(Msg::Cmd(cmd(a.n))) {
        WAITING.fetch_sub(1, Ordering::SeqCst);
        live().asked.send_if_modified(|v| {
            let mine = *v == Some(a);
            if mine {
                *v = None;
            }
            mine
        });
    }
}

/// The connection handled request `n` (or turned it away), and with it every earlier one.
fn handled(live: &Live, n: i32) {
    live.asked.send_if_modified(|a| {
        let done = n != 0 && a.is_some_and(|a| a.n <= n);
        if done {
            *a = None;
        }
        done
    });
}

/// Runs `f` only while the VPN is off with no command waiting, on the connection's task, so none can start meanwhile.
/// None when it didn't run.
pub async fn while_stopped<T: Send + 'static>(f: impl Future<Output = T> + Send + 'static) -> Option<T> {
    let (tx, rx) = oneshot::channel();
    send(Msg::WhileStopped(Box::pin(async move {
        let _ = tx.send(f.await);
    })));
    rx.await.ok()
}

/// Logs this computer out of its tailnet, which needs the engine running. False if it isn't, or the control server
/// didn't confirm.
pub async fn tailscale_logout() -> bool {
    if live().state.borrow().phase != Phase::On {
        return false;
    }
    // On a task of its own: the call goes on after this answer stops waiting for it.
    let call = tokio::spawn(async { engine::get().tailscale_logout(TS_TAG).await.is_ok() });
    matches!(tokio::time::timeout(Duration::from_secs(8), call).await, Ok(Ok(true)))
}

/// Signs in to a NetBird server in the browser ([`crate::nb_sign_in`]): `page` gets the page to open. Ends once the server
/// has taken this computer, or with why it didn't, in the engine's words. Dropping it cancels the sign-in.
pub async fn netbird_sign_in(
    r: NetbirdSignInRequest,
    mut page: impl FnMut(NetbirdSignInPage),
) -> std::result::Result<(), String> {
    let said = |e: tonic::Status| e.message().to_string();
    let mut pages = engine::get().netbird_sign_in(r).await.map_err(said)?;
    while let Some(p) = pages.message().await.map_err(said)? {
        page(p);
    }
    Ok(())
}

/// Removes this computer from its NetBird server, which must be reached: whether it is gone there.
pub async fn netbird_sign_out(account: NetbirdAccount) -> bool {
    engine::get().netbird_sign_out(account).await.is_ok()
}

/// Lets browser `app` out for a Tailscale sign-in ([`crate::let_out`]), instead of any let out before, and gives the link
/// to open there: the engine starts again with it, and Tailscale then has a new one. Without one nobody
/// is out.
pub async fn let_out(app: String) -> let_out::Link {
    static RUNS: Mutex<Option<JoinHandle<()>>> = Mutex::new(None);
    let Some(me) = INBOX.get().cloned() else { return let_out::Link::Ended };
    let live = live();
    let way = LetOut::new(app);
    let (tx, rx) = oneshot::channel();
    {
        let mut runs = RUNS.lock().unwrap();
        cancel(&mut runs);
        let from = live.state.borrow().engine;
        live.let_out.send_replace(Some(way.clone()));
        // A task of its own: it ends the way out whatever happens to who asked.
        *runs = Some(tokio::spawn(async move {
            let until = way.until;
            let _ = let_out::run(&Out { live, me, way, from }, until, |link| _ = tx.send(link)).await;
        }));
    }
    rx.await.unwrap_or(let_out::Link::Ended) // a newer yes took its place
}

/// Puts a browser let out back on its route.
pub fn end_let_out() {
    live().let_out.send_replace(None);
}

/// A way out as the connection has it.
struct Out {
    live: &'static Live,
    me: Inbox,
    way: LetOut,
    /// The engine start that ran at the yes.
    from: i32,
}

impl let_out::Connection for Out {
    fn now(&self) -> i64 {
        clock::elapsed_realtime()
    }
    async fn pause(&self, ms: i64) {
        tokio::time::sleep(Duration::from_millis(ms as u64)).await;
    }
    fn reload(&self) {
        let _ = self.me.send(Msg::Reload(Reload::default()));
    }
    async fn link(&self) -> Option<String> {
        let (app, from) = (self.way.app.clone(), self.from);
        let link = move |s: &mut Session| {
            let v = s.live.state.borrow();
            v.ts_login_url.clone().filter(|_| v.engine != from && s.lets_out().as_ref() == Some(&app))
        };
        locked(&self.me, link).await.flatten()
    }
    fn wanted(&self) -> bool {
        self.live.let_out.borrow().as_ref() == Some(&self.way)
    }
    async fn applied(&self) -> bool {
        locked(&self.me, |s| s.live.let_out.borrow().is_none() && s.lets_out().is_some()).await == Some(true)
    }
    fn end(&self) {
        self.live.let_out.send_if_modified(|l| l.take_if(|l| *l == self.way).is_some());
    }
}

/// Deletes the Tailscale node the engine keeps for this user (its state is the engine's, in its root-only folder);
/// refused while the engine runs Tailscale. An engine that never ran for this user has none to delete.
pub async fn forget_tailscale(store: &Store) -> std::result::Result<(), tonic::Status> {
    if let Err(e) = engine::get().forget().await
        && e.code() != tonic::Code::Unknown
    {
        log::w(TAG, &format!("tailscale: node not deleted: {}", redact::log(&e)));
        return Err(e);
    }
    store.set_ts_node(None);
    taildrop::forget_waiting();
    Ok(())
}

/// The engine's domain table (fake IP → domain) names every site looked up. The engine keeps it in memory only
/// ([`linux_pass`]): there is nothing to delete, and each engine start is a new table.
pub fn forget_lookups() -> bool {
    true
}

/// Quitting the app ends its connection. Waits for that at most 10 s: call it off the async runtime (from the window's
/// thread, or one of its own), since the connection's task does the work on it.
pub fn quit() {
    let (tx, rx) = std::sync::mpsc::channel();
    if send(Msg::Quit(tx)) {
        let _ = rx.recv_timeout(Duration::from_secs(10));
    }
}

// ---- the connection's task -----------------------------------------------------------------------------------------

/// Starts, stops and pauses, numbered as asked.
enum Cmd {
    Start(i32),
    Stop(i32),
    Pause(i32, i32),
}

type Job = Pin<Box<dyn Future<Output = ()> + Send>>;
type Inbox = mpsc::UnboundedSender<Msg>;

/// What the connection's task does, one at a time, in arrival order.
enum Msg {
    Cmd(Cmd),
    /// [`while_stopped`]'s work: dropped unless the VPN is off with no command waiting.
    WhileStopped(Job),
    Quit(std::sync::mpsc::Sender<()>),
    /// Apply the newest setup without dropping the tunnel ([`Session::reload`]).
    Reload(Reload),
    /// What the providers answered a reload: applied only if nothing changed since it asked.
    Picked(Box<(Pending, Picked)>),
    /// The setup or the accounts changed, and stayed so for 400 ms.
    Edited(Box<(Setup, IndexMap<String, String>)>),
    /// The computer moved to another network.
    NetChanged,
    /// A timed pause is over: it resumes only that pause.
    Resume(i32),
    /// The engine's service stopped while the connection numbered here ran, with what it said.
    Lost(i32, Option<String>),
    /// Try again to connect after a loss ([`Session::lose`]): it was time, the network changed or the engine is back.
    Reconnect,
    /// The engine start numbered here runs low on stand-in addresses ([`fake_pool`]).
    Rotate(i32),
    /// Tailscale's status while the connection numbered here runs.
    Tailscale(i32, Box<TailscaleEndpointStatus>, Option<TailnetDns>),
    /// What NetBird says of itself while that connection runs, and who was asked.
    Netbird(i32, NbAsk, String),
    /// A step of the connection's work done elsewhere ([`locked`]).
    Locked(Box<dyn FnOnce(&mut Session) + Send>),
    /// Incoming connections were closed, or may be opened now ([`inbound::watch`]).
    LetIn,
}

static INBOX: OnceLock<Inbox> = OnceLock::new();

/// To the connection's task, which the first message starts on the app's runtime. False once that task is gone.
fn send(m: Msg) -> bool {
    let inbox = INBOX.get_or_init(|| {
        let (tx, rx) = mpsc::unbounded_channel();
        let me = tx.clone();
        // Made on the runtime: the engine's channel starts a task of its own.
        app::runtime().spawn(async move {
            Session::new(live(), app::store().clone(), engine::get(), net::shared(), me).run(rx).await
        });
        tx
    });
    inbox.send(m).is_ok()
}

/// Runs `f` on the connection's task, after what it is doing now, as part of the connection's own work. None once that
/// task is gone.
async fn locked<T: Send + 'static>(me: &Inbox, f: impl FnOnce(&mut Session) -> T + Send + 'static) -> Option<T> {
    let (tx, rx) = oneshot::channel();
    me.send(Msg::Locked(Box::new(move |s| {
        let _ = tx.send(f(s));
    })))
    .ok()?;
    rx.await.ok()
}

/// A reload's own start: tunnels to keep while still valid (`keep_from`: the install they were taken at), servers to
/// avoid, and whether the health checks asked for it.
#[derive(Default)]
struct Reload {
    keep: Option<IndexMap<String, Link>>,
    avoid: IndexSet<String>,
    keep_from: i32,
    health: bool,
    /// Dead tunnels whose pinned server is looked up again ([`link_picker::nord_pins_to_refresh`]); each stays until the
    /// list answers. `pins_only`: nothing else asks for the reload.
    refresh: IndexSet<String>,
    pins_only: bool,
}

/// What a reload asked its providers with.
struct Pending {
    setup: Setup,
    accounts: IndexMap<String, String>,
    generation: i32,
    health: bool,
    refresh: IndexSet<String>,
    pins_only: bool,
}

/// The engine, by [`Session::generation`], that NetBird's status was asked of, with the account and setup key it ran.
struct NbAsk {
    generation: i32,
    account: String,
    key: Option<String>,
}

/// An account's networks and exit nodes (ID and name).
type NbMap = (String, NbNets, Vec<(String, String)>);

/// How a start of what already ran ended ([`Session::run_last`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Outcome {
    Ran,
    /// It failed before the engine let go of what runs.
    Kept,
    Failed,
}

/// Why nothing the user set up runs, while connecting is tried again ([`Session::lose`]).
struct Hold {
    why: String,
    state: Held,
}

/// Where apps go meanwhile.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Held {
    /// Nowhere: the engine refuses all but Direct ones.
    Offline,
    /// Over the normal connection: the engine started nothing, not even that.
    Broken,
    /// Over the normal connection: there is no engine.
    Missing,
}

/// How long an engine start must have run for its end not to count as one more failed try (ms).
const STEADY: i64 = 60_000;

/// Tunnels that stopped answering, to replace: the tunnels to keep, servers to avoid, the install they are about,
/// their providers, whether any route can move (or try another port), and the pins to look up again.
struct Move {
    keep: IndexMap<String, Link>,
    avoid: IndexSet<String>,
    generation: i32,
    providers: IndexSet<String>,
    any_movable: bool,
    nord_pins: IndexSet<String>,
}

/// What the health checks remember of the running tunnels, by tag.
#[derive(Default)]
struct Checks {
    /// Failed checks in a row; tags that answered have none.
    streaks: HashMap<String, Streak>,
    /// The latest regular checks, for routes that keep dropping.
    history: HashMap<String, Vec<bool>>,
    /// When a dead tunnel there may be handled again; survives restarts.
    holds: HashMap<String, i64>,
    /// Dead tunnels handled in a row on this network; survives restarts.
    moves: HashMap<String, Moves>,
    /// The Shadowsocks hops each tunnel stopped answering through on this network; survives restarts.
    hops: HashMap<String, HashSet<SsHop>>,
    /// Where each tunnel went ([`place`]) when `holds`, `moves` and `hops` were counted.
    places: HashMap<String, Option<Location>>,
    /// When checks last answered or failed.
    last: i64,
    /// How many times longer than usual a round waits: the computer's own network kept failing.
    slow: i64,
}

impl Checks {
    fn hold(&self, tag: &str) -> i64 {
        self.holds.get(tag).copied().unwrap_or(0)
    }

    /// What didn't work on the last network may work on this one.
    fn new_network(&mut self) {
        self.moves.clear();
        self.holds.clear();
        self.hops.clear();
    }

    /// What was tried for the tunnel no longer counts: it holds, or goes elsewhere.
    fn settle(&mut self, tag: &str) {
        self.moves.remove(tag);
        self.holds.remove(tag);
        self.hops.remove(tag);
    }

    /// The checks start again (after a sleep, an engine start or a new network): no server is failing until new checks
    /// say so. `keep`: this start was a move's own, and the history it was judged on stands, or a route that never works
    /// would never show as dropping. `same`: after a sleep the tunnels and the network are as before, and what they last
    /// answered stands until the new checks. The end of the next grace period, from `now`.
    fn restart(&mut self, live: &Live, now: i64, keep: bool, same: bool) -> i64 {
        self.streaks.clear();
        if !keep {
            self.history.clear();
        }
        live.failing.write().unwrap().clear();
        live.state
            .send_if_modified(|v| !same && v.unchecked() | (!keep && !std::mem::take(&mut v.dropping).is_empty()));
        now + health::GRACE
    }
}

/// A health round's answers.
#[derive(Default)]
struct Round {
    /// The engine start and the network they were made on.
    engine: i32,
    network: Option<String>,
    regular: bool,
    /// Every tag asked, and those that didn't answer, whatever the reason.
    asked: IndexSet<String>,
    failed: IndexSet<String>,
    /// The tags it judges, and those to blame; none when it was most likely the computer's own network.
    checked: IndexSet<String>,
    down: Option<IndexSet<String>>,
    now: i64,
    /// Tag → its routes, and tag → its servers as checked ("provider|ip"), before a reload could swap them.
    by_tag: ByTag,
    servers: ByTag,
}

/// Tunnel tag → its routes, or the servers they run on.
type ByTag = IndexMap<String, Vec<String>>;

/// Where route `id` of `s` goes, with its protocol and pinned server; none for an own server.
fn place<'a>(s: &'a Setup, id: &str) -> Option<&'a Location> {
    s.route(Some(id)).filter(|r| !r.imported()).map(|r| &r.loc)
}

/// The connection as its task owns it. Watchers and timers come and go with each connection; what they find comes back
/// as messages.
struct Session {
    live: &'static Live,
    store: Arc<Store>,
    engine: &'static Engine,
    /// The task's own inbox, for its watchers and timers.
    me: Inbox,
    net: Arc<NetMonitor>,
    /// This process, as the engine sees it ([`linux_pass`]): its own connections leave directly.
    own: Option<String>,
    watch: Option<JoinHandle<()>>,
    health: Option<JoinHandle<()>>,
    ts: Option<JoinHandle<()>>,
    nb: Option<JoinHandle<()>>,
    /// NetBird's networks as last reported while running, and the account ([`Home::nb_account`]) they belong to: kept
    /// through its restart on each reload.
    nb_nets: Option<(String, NbNets)>,
    /// What of it was saved last ([`Store::save_nb_map`]).
    nb_saved: Option<NbMap>,
    nb_reloads: Reloads,
    resume: Option<JoinHandle<()>>,
    engine_watch: Option<JoinHandle<()>>,
    pool: Option<JoinHandle<()>>,
    retry: Option<JoinHandle<()>>,
    /// The engine reports its service running; kept by [`Session::watch_engine`].
    engine_up: Arc<AtomicBool>,
    /// Counts engine starts in this process: each restarts every tunnel ([`VpnState::engine`]).
    starts: i32,
    /// The start the health checks last asked for.
    health_start: i32,
    /// Counts connections ended ([`Session::stop_engine`]): a stop from outside applies only to the one it was sent for.
    session: i32,
    /// Pauses in this process: a timed resume for an older one, or after a disconnect, does nothing.
    pauses: i32,
    /// Counts installs and stops: a reload's provider answers apply only if none happened since it asked.
    generation: i32,
    /// The setup and accounts the engine runs right now.
    applied: Option<Setup>,
    applied_accounts: IndexMap<String, String>,
    /// A setup and accounts the engine refused: not retried until either changes, so a sign-out is never skipped.
    rejected: Option<(Setup, IndexMap<String, String>)>,
    /// True between stopping the old engine and the new one running: only then is there something to restore.
    restarting: bool,
    last_good: Option<String>,
    /// What `last_good` was compiled from, so a failed reload can bring exactly that back with a new probe pair.
    last_input: Option<Input>,
    /// An engine runs a domain table: a reload that doesn't restart it keeps its fake-IP block.
    table_open: bool,
    /// The fake-IP block of the open or last table; the store only carries it across restarts of the app.
    last_block: Option<i32>,
    /// When the engine last came up, each time on a new block (elapsed-realtime ms).
    started: i64,
    /// Set while the connection is lost and tried again.
    hold: Option<Hold>,
    /// Tries that failed or ended soon since the connection last held for [`STEADY`].
    losses: usize,
    /// Tunnels the engine runs now, per route id.
    links: IndexMap<String, Link>,
    retries: usize,
    /// The running setup's blocked routes, which `retry` tries again.
    retrying: IndexMap<String, Error>,
    /// Pinned servers ([`link_picker::gone_key`]) their provider's list no longer has, while connected.
    gone: IndexMap<String, Error>,
    /// Providers that refused an account, with that account and why: their routes stay blocked until it changes.
    refusals: IndexMap<String, (Option<String>, Error)>,
    /// Tailscale gave a sign-in link and waits for the user ([`Input::ts_login_pending`]).
    ts_login_pending: bool,
    /// Whether the running engine was last told to take files from the tailnet; none = not told, or it didn't answer.
    receiving: Option<bool>,
    /// The node the running engine last named as its own.
    node: Option<Node>,
    /// The engine start and the node incoming connections were opened for, and whether the engine has said so since; none
    /// once they were closed.
    let_in: Option<((i32, Node), bool)>,
    /// The node, or none, a reload was asked for so that the engine runs with it: once for each.
    let_in_asked: Option<Option<Node>>,
    /// How many ports Automatic has moved past on this network ([`link_picker::ported`]).
    port_step: link_picker::Steps,
    /// The network `port_step` was learned on.
    port_net: Option<String>,
}

impl Session {
    fn new(
        live: &'static Live,
        store: Arc<Store>,
        engine: &'static Engine,
        net: Arc<NetMonitor>,
        me: Inbox,
    ) -> Session {
        // Only a program the engine can tell apart: one that other programs share would take them out of the VPN too.
        let own = std::env::current_exe()
            .ok()
            .filter(|p| apps::unroutable(p).is_none())
            .map(|p| p.to_string_lossy().into_owned());
        Session {
            live,
            store,
            engine,
            me,
            net,
            own,
            watch: None,
            health: None,
            ts: None,
            nb: None,
            nb_nets: None,
            nb_saved: None,
            nb_reloads: Reloads::default(),
            resume: None,
            engine_watch: None,
            pool: None,
            retry: None,
            engine_up: Arc::new(AtomicBool::new(false)),
            starts: 0,
            health_start: 0,
            session: 0,
            pauses: 0,
            generation: 0,
            applied: None,
            applied_accounts: IndexMap::new(),
            rejected: None,
            restarting: false,
            last_good: None,
            last_input: None,
            table_open: false,
            last_block: None,
            started: 0,
            hold: None,
            losses: 0,
            links: IndexMap::new(),
            retries: 0,
            retrying: IndexMap::new(),
            gone: IndexMap::new(),
            refusals: IndexMap::new(),
            ts_login_pending: false,
            receiving: None,
            node: None,
            let_in: None,
            let_in_asked: None,
            port_step: IndexMap::new(),
            port_net: None,
        }
    }

    async fn run(mut self, mut inbox: mpsc::UnboundedReceiver<Msg>) {
        let me = self.me.clone();
        tokio::spawn(inbound::watch(self.store.clone(), self.live, self.engine, move || _ = me.send(Msg::LetIn)));
        while let Some(m) = inbox.recv().await {
            let n = match &m {
                Msg::Cmd(Cmd::Start(n) | Cmd::Stop(n) | Cmd::Pause(n, _)) => {
                    WAITING.fetch_sub(1, Ordering::SeqCst);
                    *n
                }
                _ => 0,
            };
            // A panic (in provider or compiler code, say) ends the connection as a failed connect does, never this task:
            // quitting and every later command still need it.
            if caught(self.on(m)).await.is_none() {
                log::e(TAG, "the connection's work failed unexpectedly");
                if self.phase() != Phase::Off {
                    let _ = caught(self.teardown(Some("Could not connect".into()))).await;
                }
                handled(self.live, n);
            }
        }
    }

    async fn on(&mut self, m: Msg) {
        match m {
            Msg::Cmd(c) => {
                let (Cmd::Start(n) | Cmd::Stop(n) | Cmd::Pause(n, _)) = c;
                self.handle(c).await;
                handled(self.live, n);
            }
            Msg::WhileStopped(job) => {
                if self.phase() == Phase::Off && WAITING.load(Ordering::SeqCst) == 0 {
                    job.await;
                }
            }
            Msg::Quit(done) => {
                if self.phase() != Phase::Off {
                    self.teardown(None).await;
                }
                let _ = done.send(());
            }
            Msg::Reload(r) => self.reload(r).await,
            Msg::Picked(p) => {
                let (pending, picked) = *p;
                self.picked(pending, picked).await;
            }
            Msg::Edited(e) => {
                let (setup, accounts) = *e;
                self.edited(setup, accounts).await;
            }
            Msg::NetChanged => {
                cancel(&mut self.retry);
                self.reload(Reload::default()).await;
            }
            Msg::Resume(pause) => {
                if self.phase() == Phase::Paused && self.pauses == pause {
                    self.connect().await;
                }
            }
            Msg::Lost(mine, error) => self.lost(mine, error).await,
            Msg::Reconnect => self.reconnect().await,
            Msg::Rotate(start) => self.rotate(start).await,
            Msg::Tailscale(mine, ep, rules) => {
                // Not what was said before the engine started without Tailscale.
                if mine == self.session && self.ts.is_some() {
                    self.tailscale(&ep, rules).await;
                }
            }
            Msg::Netbird(mine, ask, status) => {
                if mine == self.session && self.nb.is_some() {
                    self.netbird(ask, status).await;
                }
            }
            Msg::Locked(f) => f(self),
            Msg::LetIn => self.let_in = None,
        }
        self.let_in().await;
    }

    /// Lets the tailnet's devices in ([`crate::inbound`]) if the user wants that and the engine runs what is saved, whatever
    /// was handled last. The only place that opens. A choice or an address the engine wasn't started with takes a reload.
    async fn let_in(&mut self) {
        if self.phase() != Phase::On || self.hold.is_some() {
            return;
        }
        if let Some(node) = self.node.clone().filter(|_| self.store.incoming.borrow().is_some()) {
            let store = self.store.clone();
            blocking(move || store.incoming_node(&node)).await;
        }
        let wanted = self.inbound_node();
        let Some(ran) = self.last_input.as_ref().map(|i| i.inbound.clone()) else { return };
        if ran != wanted {
            if self.let_in_asked.as_ref() != Some(&wanted) {
                self.let_in_asked = Some(wanted);
                let _ = self.me.send(Msg::Reload(Reload::default()));
            }
            return;
        }
        self.let_in_asked = None;
        let Some(to) = wanted.map(|node| (self.starts, node)) else { return };
        if self.let_in.as_ref().is_some_and(|(open, _)| *open == to) || !self.may_let_in() {
            return;
        }
        self.live.let_in.store(true, Ordering::SeqCst);
        let arm = match self.engine.next_tailnet_inbound_arm().await {
            Ok(arm) if arm.instance != 0 => arm,
            Ok(_) => return,
            Err(e) => return log::w(TAG, &format!("incoming connections: {}", redact::log(&e))),
        };
        // Looked at only now: whatever changes from here on closes, and this arm with it.
        let (true, Some(ran)) = (self.may_let_in(), self.last_input.clone()) else { return };
        let saved = self.store.current();
        let lists = blocking(move || {
            let own = std::env::current_exe().ok().map(|p| apps::running(&p));
            inbound::allowed(&ran, &saved, own, apps::matchers)
        })
        .await;
        let node = to.1.clone();
        let request = TailnetInbound {
            arm: arm.arm,
            instance: arm.instance,
            stable_id: node.id,
            user_id: node.user,
            addresses: node.ips,
            ..lists
        };
        match self.engine.open_tailnet_inbound(request).await {
            Ok(true) => self.let_in = Some((to, false)),
            Ok(false) => {}
            Err(e) => log::w(TAG, &format!("incoming connections: {}", redact::log(&e))),
        }
    }

    /// The engine runs exactly what is saved, for the node chosen, and nobody asked to stop it.
    fn may_let_in(&self) -> bool {
        self.live.asked.borrow().is_none_or(|a| a.on)
            && self.applied.as_ref() == Some(&self.store.current())
            && self.applied_accounts == self.store.current_accounts()
            && self.last_input.as_ref().is_some_and(|i| i.inbound == self.inbound_node())
            && !self.reduced()
    }

    /// The node devices are let in for, once its address is known.
    fn inbound_node(&self) -> Option<Node> {
        self.store.incoming.borrow().clone().filter(|n| n.ipv4().is_some())
    }

    /// What the engine says of this computer in the tailnet, and of incoming connections.
    fn note_node(&mut self, ep: &TailscaleEndpointStatus) {
        self.node = Node::of(ep);
        let ip = self.node.as_ref().map(|n| n.ipv4().map(str::to_string));
        let now = match ip {
            Some(None) => Incoming::NoIpv4,
            Some(Some(ip)) if ep.inbound == inbound::OPEN => Incoming::Open(ip),
            _ => Incoming::Shut,
        };
        // Shut by the engine itself, not while Tailscale only pauses: opened again.
        let open = matches!(now, Incoming::Open(_));
        if self.node.is_some() && self.let_in.take_if(|(_, said)| *said && !open).is_none() {
            self.let_in.iter_mut().for_each(|(_, said)| *said |= open);
        }
        self.live.state.send_modify(|v| v.incoming = now);
    }

    fn phase(&self) -> Phase {
        self.live.state.borrow().phase
    }

    /// One command, in arrival order.
    async fn handle(&mut self, cmd: Cmd) {
        match cmd {
            Cmd::Stop(_) => self.teardown(None).await,
            // Nothing to pause (a stale tray menu): nothing to do.
            Cmd::Pause(_, minutes) => {
                if self.phase() != Phase::Off {
                    self.pause_now(minutes).await;
                }
            }
            Cmd::Start(_) => self.connect().await,
        }
    }

    async fn connect(&mut self) {
        if self.hold.is_some() {
            return self.reconnect().await;
        }
        // A repeated start (tray, command line).
        if self.phase() == Phase::On {
            return self.notify(&self.store.current());
        }
        cancel(&mut self.resume);
        self.live.summary.send_replace(String::new());
        self.live.state.send_replace(VpnState { phase: Phase::Connecting, ..VpnState::default() });
        if let Err(e) = self.connecting().await {
            log::e(TAG, &format!("connect: {}", redact::log(&e)));
            self.teardown(Some(redact::message(&e, "Could not connect"))).await;
        }
    }

    async fn connecting(&mut self) -> Result<()> {
        if self.store.unreadable.borrow().is_some() {
            return Err(Error::State(crate::ui::recovery::TITLE.into()));
        }
        self.net.start();
        let setup = self.store.current();
        // Nothing stands in for a default that no longer exists: said before any provider is asked for a tunnel.
        if setup.default_missing() {
            return Err(Error::State(MISSING_DEFAULT.into()));
        }
        // After a loss, first with the tunnels there are: the user waits for apps to work again, not for the providers.
        let again = self.hold.is_some();
        if !again {
            // The user connects: WireGuard gets another chance on this network.
            self.port_step.retain(|k, _| !k.starts_with("tcp|"));
            // Due keys are replaced before any tunnel is built with them.
            let (store, setup) = (self.store.clone(), setup.clone());
            blocking(move || rotation::run(&store, &setup, now_ms(), false)).await;
        }
        let accounts = self.store.current_accounts();
        // The app's own tests get a fresh way in with each engine start (see apply); none until it runs.
        self.live.set_probe(None);
        let keep = if again { self.links.clone() } else { IndexMap::new() };
        // Before any server is picked, so no change is missed.
        let (owned, direct) = (mullvad::owned_changes(), proton_directory::changes());
        let picked = self.pick_links(&setup, keep, &accounts, IndexSet::new(), again).await;
        self.apply(&setup, &picked, &accounts).await?;
        self.retry_blocked(&setup, &picked.blocked);
        self.hold = None;
        self.live.state.send_replace(VpnState {
            phase: Phase::On,
            since: now_ms(),
            servers: servers(&picked.links),
            on_tcp: on_tcp(&setup, &picked.links),
            error: blocked_text(&setup, &picked.blocked),
            stuck: stuck(&setup, &picked.blocked),
            engine: self.starts,
            applied: if waits(&picked) { 0 } else { setup_hash(&setup) },
            ..VpnState::default()
        });
        self.notify(&setup);
        self.watch_engine();
        if setup.tailscale() {
            self.watch_tailscale();
        }
        if setup.netbird() {
            self.watch_netbird();
        }
        let engine = self.engine;
        let runtime = tokio::runtime::Handle::current();
        self.net.set_on_same_interface(Some(Arc::new(move || {
            runtime.spawn(async move {
                if let Err(e) = engine.network_changed().await {
                    log::w(TAG, &format!("network change: {}", redact::log(&e)));
                }
            });
        })));
        // Anything edited while connecting is picked up here: only the applied setup is skipped. Setup edits and
        // sign-ins and sign-outs both change what the engine must run.
        replace(&mut self.health, watch_health(self.me.clone(), self.live, self.net.clone(), self.store.clone()));
        let edits = watch_edits(self.store.clone(), self.me.clone(), self.live);
        let lists = (watch_lists(owned, self.me.clone()), watch_lists(direct, self.me.clone()));
        replace(&mut self.watch, async { _ = tokio::join!(edits, lists.0, lists.1) });
        replace(&mut self.pool, watch_pool(self.me.clone(), self.engine));
        if again && waits(&picked) {
            self.reload(Reload::default()).await;
        }
        Ok(())
    }

    /// Stops what the engine runs and starts `json` in its place, on stand-in addresses from `block`. While it fails with
    /// `restarting` unset, what ran still does.
    async fn launch(&mut self, json: String, block: i32) -> Result<()> {
        self.spend(block).await?;
        self.start(json).await
    }

    /// Notes `block` down as spent. That comes before the engine can hand out any of it, also if the start fails or the app
    /// dies now: a new table that couldn't be noted down doesn't start, or the next process would hand it out again.
    async fn spend(&mut self, block: i32) -> Result<()> {
        if self.last_block != Some(block) {
            let store = self.store.clone();
            engine(
                blocking(move || store.set_fake_block(block)).await,
                &format!("{APP} couldn't save its state. Try again."),
            )?;
        }
        self.last_block = Some(block);
        Ok(())
    }

    /// [`Session::launch`], once its block is spent.
    async fn start(&mut self, json: String) -> Result<()> {
        // Before the new engine runs a tunnel that carries TCP only, no health check may still send UDP to it.
        let (tcp_only, live) = (compiler::tcp_only(&json), self.live);
        if !tcp_only.is_subset(&live.tcp_only.read().unwrap()) {
            health::no_more_udp(|| live.tcp_only.write().unwrap().extend(tcp_only.iter().cloned())).await;
        }
        self.restarting = true;
        self.table_open = true;
        self.last_good = None;
        engine(self.engine.start(&json).await, "The connection engine couldn't start.")?;
        self.restarting = false;
        self.started = clock::elapsed_realtime();
        self.starts += 1;
        self.engine_up.store(true, Ordering::SeqCst);
        *live.tcp_only.write().unwrap() = tcp_only;
        self.last_good = Some(json);
        self.node = None;
        self.receiving = None; // its service may be a new one, whose switch is on
        self.receive_files(!self.store.current().home.ts_receive_off).await;
        Ok(())
    }

    /// Has the engine take files from the tailnet, or refuse them, which also ends uploads under way.
    async fn receive_files(&mut self, on: bool) {
        if self.receiving != Some(on) {
            let told = self.engine.set_taildrop_receive_allowed(on).await;
            self.receiving = told.is_ok().then_some(on);
            if let Err(e) = told {
                log::w(TAG, &format!("taildrop: receiving not switched: {}", redact::log(&e)));
            }
        }
    }

    /// Validates first, so a bad config never replaces a working engine. `accounts` is the snapshot `picked` was made
    /// with: a sign-out after it differs, so the watcher reloads again.
    async fn apply(&mut self, setup: &Setup, picked: &Picked, accounts: &IndexMap<String, String>) -> Result<()> {
        self.generation += 1;
        let links = &picked.links;
        let blocked: IndexSet<String> = picked.blocked.keys().cloned().collect();
        let mut input = self.input(setup, links, &blocked, self.live.probe(), false);
        // Receiving files is off already in an engine that started with it on: no reason to restart every tunnel.
        if self.receiving == Some(false) && self.last_input.as_ref().is_some_and(|i| !i.setup.home.ts_receive_off) {
            input.setup.home.ts_receive_off = false;
        }
        let mut json = compile(&input, &self.own).await?;
        // A favourite, a rename or a second sign-in changes the setup but not what the engine runs: keep every tunnel up.
        // Not so a new sign-in to NetBird: its client gave up on the old one, and only a start tries it.
        let signed_in = |s: &Setup| s.home.nb_browser_sign_in;
        let again =
            setup.netbird() && self.last_input.as_ref().is_some_and(|i| signed_in(&i.setup) != signed_in(setup));
        let fresh = again || self.last_good.as_ref() != Some(&json);
        if fresh {
            // Every engine start gets a new loopback port and password: while an old engine lets go of its port, a local
            // app could take it over and see that engine's password, which no later engine accepts. The app's own tests
            // get the new pair only once the new engine runs.
            let next = new_probe()?;
            // The engine keeps its domain table in memory: a restart is a new table, in the next block.
            input = self.input(setup, links, &blocked, Some(next.clone()), true);
            json = compile(&input, &self.own).await?;
            engine(self.engine.check(&json).await, "The connection engine rejected this setup.")?;
            // A node is kept in the engine from now on: Settings offers to sign it out even once Tailscale is off.
            if setup.tailscale() && self.store.ts_node.borrow().is_none() {
                self.store.set_ts_node(Some(SignIn::Asks));
            }
            self.launch(json.clone(), input.fake_block).await?;
            self.live.set_probe(Some(next));
            self.last_input = Some(input);
        } else if let Some(last) = &mut self.last_input {
            last.ts_login_app = input.ts_login_app; // one that changed no rule needs no restart
            last.inbound = input.inbound; // nor does an IPv6 address
        }
        *self.live.tunnel_dns.write().unwrap() = compiler::probe_dns(&json).unwrap_or_default();
        let mut tags = compiler::shared(setup, &link_picker::ported(setup, links, &self.port_step), &blocked)?;
        tags.extend(setup.active_routes().into_iter().filter(|r| r.mesh_exit() && !blocked.contains(&r.id)).map(|r| {
            let tag = if r.ts_exit.is_some() { TS_TAG } else { NB_TAG };
            (r.id.clone(), tag.to_string())
        }));
        *self.live.tags.write().unwrap() = tags;
        let was = self.live.running.write().unwrap().replace(setup.clone());
        // Published after tags and running: whoever sees this engine number also sees the tunnels it runs. The new
        // engine numbers its connections afresh; statistics read the new servers when they first see them.
        if fresh {
            let (servers, on_tcp, starts) = (servers(links), on_tcp(setup, links), self.starts);
            self.live.state.send_modify(|v| {
                (v.servers, v.on_tcp) = (servers, on_tcp);
                v.restarted(starts);
            });
        }
        // After tags and running, which statistics label new connections by; also when only the setup changed (a city
        // that resolves to the same server is still another place in the history).
        if fresh || was.as_ref() != Some(setup) {
            retime();
        }
        self.applied = Some(setup.clone());
        self.applied_accounts = accounts.clone();
        // A refusal is over once a setup runs again: a retry of the same one is judged afresh.
        let full = (!waits(picked)).then(|| setup_hash(setup));
        self.live.state.send_modify(|v| {
            if let Some(h) = full {
                v.applied = h;
            }
            v.refused = 0;
            // Said of where a route went before, not of where it goes now.
            v.stalled.retain(|id| was.as_ref().and_then(|w| place(w, id)) == place(setup, id));
        });
        self.rejected = None;
        self.links = links.clone();
        Ok(())
    }

    /// Compiled as under Android's lockdown, where the system leaves no app out (Linux can't), then made a Linux config.
    /// The paths are the engine's own: it keeps them in its root-only folder for this user.
    fn input(
        &self,
        setup: &Setup,
        links: &IndexMap<String, Link>,
        blocked: &IndexSet<String>,
        probe: Option<(u16, String)>,
        new_table: bool,
    ) -> Input {
        Input {
            ts_suffix: self.store.ts_suffix(),
            probe,
            fake_block: self.fake_block(new_table),
            blocked: blocked.clone(),
            ts_login_pending: self.ts_login_pending,
            ts_login_app: self.let_out_now(),
            nb_nets: self.nb_map(setup),
            inbound: self.inbound_node(),
            ..Input::new(
                setup.clone(),
                link_picker::ported(setup, links, &self.port_step),
                "app.unbraid",
                true,
                "tailscale",
                "cache.db",
            )
        }
    }

    /// The browser that may be out now.
    fn let_out_now(&self) -> Option<String> {
        self.live.let_out.borrow().as_ref().filter(|l| !l.over()).map(|l| l.app.clone())
    }

    /// The browser the engine has out.
    fn lets_out(&self) -> Option<String> {
        self.last_input.as_ref().and_then(|i| i.ts_login_app.clone())
    }

    /// The running table's fake-IP block, to compare a reload with what runs; a new table (an engine start) takes the
    /// next one.
    fn fake_block(&self, new_table: bool) -> i32 {
        compiler::next_block(self.last_block.unwrap_or_else(|| self.store.fake_block()), self.table_open && !new_table)
    }

    /// Routes blocked for a passing reason (no network, provider unreachable) try again after 5 s, 15 s, 30 s, 1 min,
    /// then every 5 min; the others ([`retry_needed`]) wait for a sign-in or an edit, which reloads by itself.
    fn retry_blocked(&mut self, setup: &Setup, blocked: &IndexMap<String, Error>) {
        cancel(&mut self.retry);
        self.retrying = blocked.clone();
        let removed = |l: &Location| link_picker::gone_key(l).is_some_and(|k| self.gone.contains_key(&k));
        if !retry_needed(setup, blocked, removed) {
            self.retries = 0;
            self.net.set_on_change(None);
            return;
        }
        let wait = [5, 15, 30, 60, 300][self.retries.min(4)];
        self.retries += 1;
        let me = self.me.clone();
        self.retry = Some(tokio::spawn(async move {
            tokio::time::sleep(Duration::from_secs(wait)).await;
            let _ = me.send(Msg::Reload(Reload::default()));
        }));
        // A new network is the likeliest fix: try at once, with the backoff kept for what follows.
        let me = self.me.clone();
        self.net.set_on_change(Some(Arc::new(move || {
            let _ = me.send(Msg::NetChanged);
        })));
    }

    /// The routes of `ran` whose tunnel may not go on as it is: plain or straight where a disguise or a Via is asked for
    /// since, or to a server its account no longer allows.
    fn taken_back(&self, ran: &Input) -> IndexSet<String> {
        let mut routes = link_picker::exposed_routes(&self.store.current(), Some(&ran.setup), &ran.links);
        let accounts = self.store.current_accounts();
        routes.extend(link_picker::withdrawn(&ran.setup, &self.links, &accounts, &providers::get));
        if self.stale_nb(ran) {
            routes.extend(ran.setup.routes.iter().filter(|r| r.nb_exit.is_some()).map(|r| r.id.clone()));
        }
        routes
    }

    /// `ran` uses a NetBird account signed out of or replaced since.
    fn stale_nb(&self, ran: &Input) -> bool {
        ran.setup.netbird() && ran.setup.home.nb_account() != self.store.setup().borrow().home.nb_account()
    }

    /// The running rules use other NetBird networks than its account reports now.
    fn moved_nb(&self) -> bool {
        self.last_input
            .as_ref()
            .is_some_and(|i| nb_home(&i.setup, &self.nb_map(&self.store.current())) != nb_home(&i.setup, &i.nb_nets))
    }

    /// The networks the NetBird account of `setup` reported last: another account starts from what it reported itself, or
    /// from nothing.
    fn nb_map(&self, setup: &Setup) -> NbNets {
        let Some(account) = setup.home.nb_account() else { return NbNets::default() };
        match &self.nb_nets {
            Some((of, nets)) if *of == account => nets.clone(),
            _ => self.store.nb_nets(setup),
        }
    }

    /// What the engine runs, or ran before a failed reload or its own end, started again exactly as it was compiled, with
    /// a fresh probe pair and in the next fake-IP block: the last start's may have answered lookups before it failed.
    /// Until it runs the app's own tests have no way in.
    async fn run_last(&mut self) -> Outcome {
        let failed = |s: &Session| if s.restarting { Outcome::Failed } else { Outcome::Kept };
        let (Some(mut last), Ok(next)) = (self.last_input.clone(), new_probe()) else { return failed(self) };
        // What ran, but never with tailnet DNS authority, a DNS rule or a sign-in way around the exit that was taken
        // back since, nor receiving files again, nor plain or straight where a disguise or a Via is asked for since,
        // nor a server from a list turned off since: that route waits blocked for the next change. Nor as a NetBird
        // account signed out of or replaced since, nor with a way out to a sign-in page that is closed, nor with a way in
        // that was closed.
        let saved = self.store.current();
        let exposed = self.taken_back(&last);
        let (stale, nb_filter) = (self.stale_nb(&last), compiler::nb_filter(&last));
        last.links.retain(|id, _| !exposed.contains(id));
        last.blocked.extend(exposed.iter().cloned());
        let mut setup = dns_rules::held(last.setup.clone(), &saved);
        setup.home.ts_receive_off = saved.home.ts_receive_off;
        setup.home.ts_suffix_allowed = saved.home.ts_suffix_allowed.clone();
        setup.home.nb_suffix_allowed = saved.home.nb_suffix_allowed.clone();
        setup.home.nb_filter = nb_filter;
        if setup.home.nb_sign_in() != saved.home.nb_sign_in() {
            (setup.home.nb_sign_in_host, setup.home.nb_sign_in_app) = (None, None);
        }
        if stale {
            setup.home = setup.home.without_netbird();
        }
        let fake_block = compiler::next_block(self.last_block.unwrap_or(last.fake_block), false);
        let ts_login_pending = last.ts_login_pending && self.ts_login_pending;
        let ts_login_app = last.ts_login_app.take().filter(|b| self.let_out_now().as_ref() == Some(b));
        let input = Input {
            nb_nets: self.nb_map(&setup),
            setup,
            ts_suffix: self.store.ts_suffix(),
            probe: Some(next.clone()),
            fake_block,
            ts_login_pending,
            ts_login_app,
            inbound: last.inbound.take().filter(|_| self.store.incoming.borrow().is_some()),
            ..last
        };
        let Ok(json) = compile(&input, &self.own).await else { return failed(self) };
        let probe = self.live.probe();
        self.live.set_probe(None);
        if self.launch(json, fake_block).await.is_err() {
            let outcome = failed(self);
            if outcome == Outcome::Kept {
                self.live.set_probe(probe);
            }
            return outcome;
        }
        let starts = self.starts;
        self.live.set_probe(Some(next));
        self.live.tags.write().unwrap().retain(|id, _| !exposed.contains(id));
        self.live.state.send_modify(|v| {
            v.servers.retain(|id, _| !exposed.contains(id));
            v.restarted(starts);
        });
        self.last_input = Some(input);
        retime(); // a new engine, numbered afresh
        Outcome::Ran
    }

    /// Moves the engine to the next block of stand-in addresses: what runs restarts on a new table. Open connections
    /// close, and apps holding the old block's addresses are refused and look their names up again.
    async fn rotate(&mut self, start: i32) {
        if self.phase() != Phase::On || self.starts != start {
            return;
        }
        let outcome = match self.run_last().await {
            // The old engine is gone: once more, in the block after.
            Outcome::Failed => self.run_last().await,
            o => o,
        };
        match outcome {
            Outcome::Ran => log::i(TAG, "stand-in addresses: moved to the next block"),
            Outcome::Kept => log::w(TAG, "stand-in addresses: move not started, tried again at the next check"),
            Outcome::Failed => self.lose("Connection lost.".into()).await,
        }
    }

    /// Has the engine refuse everything but apps on Direct, as the setup is saved now ([`compiler::offline`]). A block that
    /// can't be noted down (a full disk) is no reason to let the others out: then it starts without stand-in addresses.
    /// False if not even that starts.
    async fn refuse_all(&mut self) -> bool {
        let setup = self.store.current();
        let input = |new| compiler::offline(self.input(&setup, &IndexMap::new(), &IndexSet::new(), None, new));
        let (same, next) = (input(false), input(true));
        if self.last_good.is_some() && compile(&same, &self.own).await.ok() == self.last_good {
            return true;
        }
        let Ok(mut json) = compile(&next, &self.own).await else { return false };
        if self.engine.check(&json).await.is_err() {
            return false;
        }
        if let Err(e) = self.spend(next.fake_block).await {
            log::e(TAG, &format!("offline: {}", redact::log(&e)));
            json = compiler::no_stand_ins(&json);
        }
        self.last_good.as_ref() == Some(&json) || self.start(json).await.is_ok()
    }

    /// Nothing the user set up runs any more, and they didn't ask for that: neither the last change nor what ran before
    /// started, or the engine ended. While the engine is there, apps stay offline, but for those on Direct, and never on
    /// the normal connection; without one they are on it, as nothing else holds them back on Linux. Connecting is tried
    /// again after a while ([`lost_wait`]), or at once when the setup, the sign-ins or the network change or
    /// the engine comes back. Disconnect and Pause work as always. An engine that meanwhile is another user's ends the
    /// connection: it is taken over only when asked, never by itself.
    async fn lose(&mut self, why: String) {
        let was = self.hold.take().map(|h| h.state);
        // What kept apps offline ended, not a try to connect again: the next one stays due when it was.
        let due = was.is_some() && self.retry.is_some();
        if was.is_none() && self.steady() {
            self.losses = 0;
        }
        self.generation += 1;
        for job in [&mut self.health, &mut self.pool, &mut self.ts, &mut self.nb] {
            cancel(job);
        }
        self.retries = 0;
        self.retrying.clear();
        self.rejected = None;
        self.last_input = None;
        self.live.let_out.send_replace(None);
        self.forget_running();
        let state = match self.engine.ours().await {
            Ok(false) => return self.teardown(Some(why)).await,
            Ok(true) if self.refuse_all().await => Held::Offline,
            Err(e) if engine::missing(&e) => Held::Missing,
            _ => Held::Broken,
        };
        self.restarting = false;
        let (title, error) = match state {
            Held::Offline => {
                ("Apps are offline", format!("Apps on a route are offline while {APP} tries to connect again. {why}"))
            }
            Held::Broken => (
                "Apps aren't protected",
                format!("Apps use the normal connection while {APP} tries to connect again. {why}"),
            ),
            Held::Missing => (
                "Apps aren't protected",
                format!("Apps use the normal connection until the engine is back. {}", engine::MISSING),
            ),
        };
        log::w(TAG, &format!("lost ({state:?})"));
        self.live.state.send_replace(VpnState {
            phase: Phase::Connecting,
            error: Some(error.clone()),
            offline: state == Held::Offline,
            engine: self.starts,
            ..VpnState::default()
        });
        self.live.summary.send_replace(title.into());
        // Once, and again when apps go from offline to the normal connection.
        if was.is_none_or(|w| w == Held::Offline && state != w) {
            alert(&format!("{APP}: {title}"), &error);
        }
        self.hold = Some(Hold { why, state });
        if !due {
            let (wait, me) = (lost_wait(self.losses), self.me.clone());
            self.losses += 1;
            replace(&mut self.retry, async move {
                tokio::time::sleep(Duration::from_millis(wait as u64)).await;
                let _ = me.send(Msg::Reconnect);
            });
        }
        let me = self.me.clone();
        self.net.set_on_change(Some(Arc::new(move || {
            let _ = me.send(Msg::Reconnect);
        })));
    }

    /// Connects again after a loss, with the setup as saved now.
    async fn reconnect(&mut self) {
        let Some(Hold { why, state }) = &self.hold else { return };
        let (why, state) = (why.clone(), *state);
        match self.engine.ours().await {
            Ok(true) => {}
            // Still gone: [`Session::watch_engine`] says when it is back.
            Err(e) if engine::missing(&e) && state == Held::Missing => return,
            _ => {
                cancel(&mut self.retry);
                return self.lose(why).await;
            }
        }
        cancel(&mut self.retry);
        if let Err(e) = self.connecting().await {
            log::e(TAG, &format!("reconnect: {}", redact::log(&e)));
            self.lose(redact::message(&e, "Could not connect.")).await;
        }
    }

    /// The last engine start has run long enough that its end isn't one more of its failures.
    fn steady(&self) -> bool {
        clock::elapsed_realtime() - self.started >= STEADY
    }

    /// Nothing of the user's runs: no tunnel to test, check or attribute traffic to.
    fn forget_running(&self) {
        self.live.set_probe(None);
        *self.live.running.write().unwrap() = None;
        self.live.tags.write().unwrap().clear();
        self.live.tunnel_dns.write().unwrap().clear();
        self.live.tcp_only.write().unwrap().clear();
    }

    /// Applies the newest setup without dropping the tunnel; routes whose location is unchanged keep their server.
    /// Providers are asked for servers off this task ([`Msg::Picked`]), so a newer change (one that must block an app at
    /// once) never waits for them; what they answer is applied only if nothing changed meanwhile.
    async fn reload(&mut self, r: Reload) {
        if self.phase() != Phase::On {
            return;
        }
        let setup = self.store.current();
        self.receive_files(!setup.home.ts_receive_off).await; // at once, whatever a provider takes to answer
        let accounts = self.store.current_accounts();
        // `keep` was taken elsewhere: only valid if nothing was installed since (`keep_from`).
        let keep = r.keep.filter(|_| r.keep_from == self.generation).unwrap_or_else(|| self.links.clone());
        let as_judged = r.keep_from == self.generation
            && self.applied.as_ref() == Some(&setup)
            && accounts == self.applied_accounts;
        let ready = self.pick_links(&setup, keep, &accounts, r.avoid.clone(), true).await;
        // A pinned tunnel, and what goes through it, stays in place until the list answers.
        let mut refresh = r.refresh;
        refresh.retain(|id| as_judged && ready.links.contains_key(id));
        if refresh.is_empty() && !waits(&ready) {
            self.install(&setup, &ready, &accounts, r.health).await;
            return;
        }
        // Looking a pin up again must not try other blocked routes, nor ask their providers.
        let pins_only = !refresh.is_empty() && r.pins_only && self.links.keys().all(|id| ready.links.contains_key(id));
        if self.cant_wait(&setup, &ready) && !self.install(&setup, &ready, &accounts, r.health).await {
            return;
        }
        let mut refused = if pins_only { self.retrying.clone() } else { IndexMap::new() };
        refused.extend(self.refused_for(&setup, &accounts));
        let mut avoid = r.avoid;
        avoid.extend(self.live.failing());
        let mut keep = ready.links;
        keep.retain(|id, _| !refresh.contains(id));
        let pending = Pending {
            setup: setup.clone(),
            accounts: accounts.clone(),
            generation: self.generation,
            health: r.health,
            refresh,
            pins_only,
        };
        let (applied, applied_accounts, store, me, step) = (
            self.applied.clone(),
            self.applied_accounts.clone(),
            self.store.clone(),
            self.me.clone(),
            self.port_step.clone(),
        );
        tokio::spawn(async move {
            // A route without a tunnel (signed out, refused, unreachable) is blocked; the others keep running. Tunnels
            // come from the offline pass, which already dropped any a changed location or account can't keep.
            let picked = blocking(move || {
                link_picker::pick(
                    &setup,
                    &keep,
                    applied.as_ref(),
                    &applied_accounts,
                    &accounts,
                    &store.last_links(&accounts),
                    &avoid,
                    &refused,
                    false,
                    &step,
                    &providers::get,
                )
            })
            .await;
            let _ = me.send(Msg::Picked(Box::new((pending, picked))));
        });
    }

    /// While a provider is asked for a server, apps moving off Direct already leave through their new route, or wait
    /// blocked if that is the one still waiting (`ready`): never on their real address for the time it takes. A tunnel
    /// whose account was signed out or refused stops now too, not once the others are found. So does one whose server
    /// its provider's settings rule out, and one that goes another way now, through another route or in a disguise, and
    /// what moves onto such a route leaves its old one. A browser let out goes back at once too, and Tailscale stops as
    /// it is turned off. So does NetBird, and what it answers and reaches changes at once.
    fn cant_wait(&self, setup: &Setup, ready: &Picked) -> bool {
        let was = self.applied.as_ref();
        let running = |id: &String| self.links.contains_key(id);
        let via = |s: &Setup, id: &String| s.route(Some(id)).and_then(|r| r.via.clone());
        let blocked = |(id, e): (&String, &Error)| {
            matches!(e, Error::Auth { .. }) && running(id)
                || via(setup, id).is_some()
                    && (running(id) || was.is_some_and(|w| link_picker::moved_onto(w, setup, id)))
                || was.is_some_and(|w| link_picker::moved_onto_disguised(w, setup, id))
        };
        let routes: IndexSet<String> = setup.active_routes().into_iter().map(|r| r.id.clone()).collect();
        let netbird = |i: &Input| {
            self.stale_nb(i)
                || nb_home(&i.setup, &i.nb_nets) != nb_home(setup, &self.nb_map(setup))
                || NbNames::new(&i.setup) != NbNames::new(setup)
        };
        ready.blocked.iter().any(blocked)
            || self.last_input.as_ref().is_some_and(netbird)
            || self.lets_out() != self.let_out_now()
            || self.last_input.as_ref().is_some_and(|i| i.setup.tailscale()) && !setup.tailscale()
            || self.links.keys().any(|id| via(setup, id) != was.and_then(|w| via(w, id)))
            || !link_picker::exposed_routes(setup, was, &self.links).is_empty()
            || !link_picker::still_suits(setup, &self.links, &self.store.current_accounts(), &providers::get)
            || link_picker::leaves_direct(was, setup, &routes)
    }

    /// What the providers answered a reload: stopped, reloaded or edited meanwhile, the newer state wins (the watcher
    /// reloads an edit).
    async fn picked(&mut self, p: Pending, picked: Picked) {
        if self.phase() != Phase::On
            || self.generation != p.generation
            || self.store.current() != p.setup
            || self.store.current_accounts() != p.accounts
        {
            return;
        }
        // A list read meanwhile rules out a server picked from an older one: picked again.
        if !link_picker::still_suits(&p.setup, &picked.links, &p.accounts, &providers::get) {
            let _ = self.me.send(Msg::Reload(Reload::default()));
            return;
        }
        let peer = |links: &IndexMap<String, Link>, id: &String| match links.get(id) {
            Some(Link::Wg { peer, .. }) => Some(peer.clone()),
            _ => None,
        };
        // Pins still at the same address and key: nothing restarts, and the other routes' next try stays due.
        if p.pins_only && p.refresh.iter().all(|id| peer(&picked.links, id) == peer(&self.links, id)) {
            return;
        }
        self.note_refusals(&p.setup, &p.accounts, &picked);
        let (store, remember, accounts) = (self.store.clone(), picked.remember.clone(), p.accounts.clone());
        blocking(move || store.remember_links(&remember, &accounts)).await;
        self.install_picked(&p.setup, &picked, &p.accounts, p.health, p.pins_only).await;
    }

    /// What runs lacks a route that ran before ([`Session::run_last`]).
    fn reduced(&self) -> bool {
        self.last_input.as_ref().is_some_and(|i| i.links.len() < self.links.len())
    }

    /// The setup or the accounts changed: reloaded, unless that is what runs or what the engine refused.
    async fn edited(&mut self, setup: Setup, accounts: IndexMap<String, String>) {
        if self.hold.is_some() {
            return self.reconnect().await;
        }
        // Moved on from a refused setup (a switch put back): trying that one again later is a fresh attempt.
        if self.rejected.as_ref().is_some_and(|(s, _)| *s != setup) {
            self.rejected = None;
            self.live.state.send_modify(|v| v.refused = 0);
        }
        let now = (setup, accounts);
        if (self.applied.as_ref() != Some(&now.0) || now.1 != self.applied_accounts || self.reduced())
            && self.rejected.as_ref() != Some(&now)
        {
            self.reload(Reload::default()).await;
        }
    }

    /// [`Session::install_picked`], for more than pinned servers looked up again.
    async fn install(
        &mut self,
        setup: &Setup,
        picked: &Picked,
        accounts: &IndexMap<String, String>,
        health: bool,
    ) -> bool {
        self.install_picked(setup, picked, accounts, health, false).await
    }

    /// Runs `picked` on the engine and shows it; on failure brings back what ran. False if it didn't apply. `health`: the
    /// health checks asked for it, `pins_only` as in [`Reload`].
    async fn install_picked(
        &mut self,
        setup: &Setup,
        picked: &Picked,
        accounts: &IndexMap<String, String>,
        health: bool,
        pins_only: bool,
    ) -> bool {
        let e = match self.apply(setup, picked, accounts).await {
            Ok(()) => {
                if health {
                    self.health_start = self.starts;
                }
                // Blocked as before, by routes that weren't tried: their next try stays due.
                let due = self.retry.as_ref().is_some_and(|t| !t.is_finished());
                if renew_blocked_retry(pins_only && due, &self.retrying, &picked.blocked) {
                    self.retry_blocked(setup, &picked.blocked);
                }
                let (servers, on_tcp) = (servers(&picked.links), on_tcp(setup, &picked.links));
                let (error, stuck) = (blocked_text(setup, &picked.blocked), stuck(setup, &picked.blocked));
                self.live.state.send_modify(|v| {
                    (v.servers, v.on_tcp) = (servers, on_tcp);
                    v.error = error;
                    v.stuck = stuck;
                    // An own server that is no longer checked isn't said to fail.
                    v.not_answering.retain(|id| setup.route(Some(id)).is_some_and(health::eligible));
                });
                self.notify(setup);
                match setup.tailscale() {
                    true if self.ts.is_none() => self.watch_tailscale(),
                    false if self.ts.is_some() => self.leave_tailscale(),
                    _ => {}
                }
                match setup.netbird() {
                    true if self.nb.is_none() => self.watch_netbird(),
                    false if self.nb.is_some() => {
                        cancel(&mut self.nb);
                        self.live.state.send_modify(|v| v.nb = None);
                    }
                    _ => {}
                }
                return true;
            }
            Err(e) => e,
        };
        log::e(TAG, &format!("reload: {}", redact::log(&e)));
        // The same broken pair isn't retried in a loop; `applied` stays what runs.
        self.rejected = Some((setup.clone(), accounts.clone()));
        // The way out to a sign-in page that is closed, and a domain NetBird may not answer any more.
        let page_closed = |i: &Input| {
            i.setup.home.nb_sign_in_host.is_some()
                && i.setup.home.nb_sign_in() != self.store.current().home.nb_sign_in()
        };
        let domain_closed = |i: &Input| {
            let ran = &i.setup.home.nb_suffix_allowed;
            ran.is_some() && *ran != self.store.current().home.nb_suffix_allowed
        };
        // The engine stops the old service before starting the new one: only then bring the last good config back. It
        // comes back with a new probe pair too: the old password may have been seen while the old engine's port was free.
        // One that kept running doesn't go on where that was taken back since.
        // Nor on NetBird networks that changed meanwhile: the refused edit would keep the new ones out until it is undone.
        let exposed = self.moved_nb()
            || self.last_input.as_ref().is_some_and(|i| {
                !self.taken_back(i).is_empty() || self.stale_nb(i) || page_closed(i) || domain_closed(i)
            })
            || self.lets_out().is_some_and(|b| Some(b) != self.let_out_now());
        let restarted = self.restarting || exposed;
        if restarted && self.run_last().await != Outcome::Ran {
            self.lose(redact::message(&e, "Connection lost.")).await;
            return false;
        }
        // A retry of the running setup that failed before any engine restart is tried again later; one that restarted
        // every tunnel isn't, so a failing server never takes all apps offline every few minutes (a network change still
        // tries again). A refused edit is never retried this way: it waits for the next edit.
        if restarted {
            cancel(&mut self.retry);
        } else if self.applied.as_ref() == Some(setup) && *accounts == self.applied_accounts {
            let retrying = self.retrying.clone();
            self.retry_blocked(setup, &retrying);
        }
        let (error, refused) = (redact::message(&e, "Change not applied"), setup_hash(setup));
        self.live.state.send_modify(|v| {
            v.error = Some(error);
            v.refused = refused;
        });
        false
    }

    /// Tunnels for `setup`'s active routes ([`link_picker::pick`]); providers are asked, off this task, unless `offline`.
    async fn pick_links(
        &mut self,
        setup: &Setup,
        keep: IndexMap<String, Link>,
        accounts: &IndexMap<String, String>,
        mut avoid: IndexSet<String>,
        offline: bool,
    ) -> Picked {
        let refused = self.refused_for(setup, accounts);
        avoid.extend(self.live.failing());
        let (s, a, applied, applied_accounts, store, step) = (
            setup.clone(),
            accounts.clone(),
            self.applied.clone(),
            self.applied_accounts.clone(),
            self.store.clone(),
            self.port_step.clone(),
        );
        let r = blocking(move || {
            let r = link_picker::pick(
                &s,
                &keep,
                applied.as_ref(),
                &applied_accounts,
                &a,
                &store.last_links(&a),
                &avoid,
                &refused,
                offline,
                &step,
                &providers::get,
            );
            // Only a fallback cache: failing to write it never stops a connection.
            if !offline {
                store.remember_links(&r.remember, &a);
            }
            r
        })
        .await;
        self.note_refusals(setup, accounts, &r);
        r
    }

    /// Routes whose provider refused the account it still has, or whose pinned server it no longer offers. A refusal
    /// holds until that account changes (a sign-out or a new sign-in), a server's removal while connected: a later
    /// request that fails never brings the saved server back.
    fn refused_for(&mut self, setup: &Setup, accounts: &IndexMap<String, String>) -> IndexMap<String, Error> {
        self.refusals.retain(|p, (account, _)| account.as_ref() == accounts.get(p));
        let mut out = IndexMap::new();
        // The first route of a provider's own multi-hop too: it isn't an active one, but its server is used.
        let active = setup.active_routes();
        let first = active.iter().filter(|r| r.via_native).filter_map(|r| setup.route(r.via.as_deref()));
        for r in active.iter().copied().chain(first).filter(|r| !r.imported()) {
            let gone = || self.gone.get(&link_picker::gone_key(&r.loc)?);
            if let Some(e) = self.refusals.get(&r.loc.provider).map(|(_, e)| e).or_else(gone) {
                out.insert(r.id.clone(), e.clone());
            }
        }
        out
    }

    fn note_refusals(&mut self, setup: &Setup, accounts: &IndexMap<String, String>, r: &Picked) {
        for (id, e) in &r.blocked {
            let Some(route) = setup.route(Some(id)).filter(|r| !r.imported()) else { continue };
            let p = &route.loc.provider;
            if matches!(e, Error::Auth { .. }) {
                self.refusals.insert(p.clone(), (accounts.get(p).cloned(), e.clone()));
            }
            if let (Error::NoLongerOffered(_), Some(key)) = (e, link_picker::gone_key(&route.loc)) {
                self.gone.insert(key, e.clone());
            }
            let first = setup.route(route.via.as_deref()).and_then(|r| link_picker::gone_key(&r.loc));
            if let (Error::EntryGone { server, .. }, Some(key)) = (e, first) {
                self.gone.insert(key, Error::NoLongerOffered(server.clone()));
            }
        }
    }

    /// Providers that dropped this computer (its device removed on their website): their routes wait blocked for a new
    /// sign-in instead of trying server after server.
    fn dropped(&mut self, dropped: &[String], accounts: &IndexMap<String, String>) {
        for p in dropped {
            let name = providers::get(p).map_or(p.as_str(), |x| x.name());
            let e = Error::Auth {
                message: format!(
                    "{name} no longer has this computer (it was removed from your account). Sign in again"
                ),
                url: None,
            };
            self.refusals.insert(p.clone(), (accounts.get(p).cloned(), e));
        }
    }

    /// Ports Automatic learned on another network don't hold on `network`: true if some were let go (then reload).
    fn new_network(&mut self, network: Option<String>) -> bool {
        if network == self.port_net {
            return false;
        }
        self.port_net = network;
        !std::mem::take(&mut self.port_step).is_empty()
    }

    /// The engine start and whether the health checks asked for it, and the tunnels to check: tag → its routes, and tag →
    /// its providers' servers. Pinned and Dedicated IP routes are checked too (to notice a removed device), but never moved,
    /// and so is any route a provider's goes through first, as that one isn't moved while this one is down. A proxy nothing
    /// goes through now isn't: that is known already.
    fn checked_tags(&self) -> (i32, bool, ByTag, ByTag) {
        let (mut by_tag, mut servers) = (ByTag::new(), ByTag::new());
        if let Some(s) = self.live.running() {
            let tags = self.live.tags();
            let closed: IndexSet<String> =
                self.live.state.borrow().proxies.keys().filter_map(|id| tags.get(id).cloned()).collect();
            let two = s.active_routes().into_iter().filter(|r| !r.imported() && !r.via_native);
            let firsts: IndexSet<&String> = two.filter_map(|r| r.via.as_ref()).collect();
            for (id, l) in &self.links {
                let Some(r) = s.route(Some(id)).filter(|r| health::eligible(r) || firsts.contains(id)) else {
                    continue;
                };
                let Some(t) = tags.get(id).filter(|t| *t != TS_TAG && !closed.contains(*t)) else { continue };
                by_tag.entry(t.clone()).or_default().push(id.clone());
                if !r.imported() {
                    servers.entry(t.clone()).or_default().push(link_picker::server_key(r, l));
                }
            }
        }
        (self.starts, self.starts == self.health_start, by_tag, servers)
    }

    /// Automatic can try another port for route `id`'s tunnel. One in a disguise, or forwarded by its provider, has one only.
    fn steps(&self, s: &Setup, id: &str) -> bool {
        let ports = matches!(self.links.get(id), Some(l @ Link::Wg { ports, .. }) if ports.len() > 1 && l.hop_entry().is_none());
        let auto = |r: &Route| {
            let p = &r.loc.provider;
            !r.imported() && s.disguise(p).is_none() && s.opt(p, PORT_OPT).as_deref() == Some(AUTO)
        };
        ports && s.route(Some(id)).is_some_and(auto)
    }

    /// A health round's answers, judged: tunnels dead long enough to give another server (or, on Automatic, their
    /// provider's next port), if any.
    fn judge(&mut self, c: &mut Checks, r: &Round) -> Option<Move> {
        // Stopped, restarted or moved to another network meanwhile: this round says nothing (the next starts afresh).
        if self.phase() != Phase::On || self.starts != r.engine || self.net.network() != r.network {
            return None;
        }
        c.last = r.now;
        let s = self.live.running()?;
        let ids = |tags: &dyn Fn(&String) -> bool| -> IndexSet<String> {
            r.by_tag.iter().filter(|(t, _)| r.asked.contains(*t) && tags(t)).flat_map(|(_, ids)| ids.clone()).collect()
        };
        let (asked, failed) = (ids(&|_| true), ids(&|t| r.failed.contains(t)));
        self.live.state.send_if_modified(|v| {
            let was = (v.passed.clone(), v.failed.clone());
            v.passed.retain(|id| !asked.contains(id));
            v.failed.retain(|id| !asked.contains(id));
            v.passed.extend(asked.difference(&failed).cloned());
            v.failed.extend(failed);
            (&was.0, &was.1) != (&v.passed, &v.failed)
        });
        // A tunnel, named after the route it is for, starts over once the user points that route elsewhere.
        for t in r.by_tag.keys() {
            let to = t.strip_prefix("r-").and_then(|id| place(&s, id)).cloned();
            if c.places.insert(t.clone(), to.clone()).is_some_and(|was| was != to) {
                c.settle(t);
            }
        }
        let failing = |c: &Checks| -> IndexSet<String> {
            c.streaks.keys().flat_map(|t| r.servers.get(t).into_iter().flatten().cloned()).collect()
        };
        let Some(down) = &r.down else {
            // Most likely the computer's own network: no server is blamed for these checks.
            if r.regular {
                c.streaks.clear();
                c.slow = (c.slow * 2).min(8);
            } else {
                for t in &r.checked {
                    c.streaks.remove(t);
                }
            }
            *self.live.failing.write().unwrap() = failing(c);
            return None;
        };
        if r.regular {
            c.slow = 1;
        }
        // Tunnels whose first route fails too: no other server or port helps them while that one is down, so their own
        // failures say nothing. They start afresh once it is back.
        let fails = |t: &String| down.contains(t) || (!r.checked.contains(t) && c.streaks.contains_key(t));
        let first_fails = |id: &String| {
            let first = s.route(Some(id)).filter(|r| !r.via_native).and_then(|r| r.via.as_ref());
            first.is_some_and(|v| r.by_tag.iter().any(|(t, ids)| ids.contains(v) && fails(t)))
        };
        let waiting: IndexSet<&String> =
            down.iter().filter(|t| r.by_tag.get(*t).is_some_and(|ids| ids.iter().any(first_fails))).collect();
        for t in &r.checked {
            if waiting.contains(t) {
                c.streaks.remove(t);
                continue;
            }
            let ok = !down.contains(t);
            let s = health::next(&c.streaks.get(t).copied().unwrap_or_default(), ok, r.now);
            if s.fails == 0 {
                c.streaks.remove(t);
            } else {
                c.streaks.insert(t.clone(), s);
                log::i(TAG, &format!("health: {t} failed {}x, {} s", s.fails, (r.now - s.since) / 1000));
            }
            // Quick re-checks don't count here: one outage would look like a tunnel that keeps dropping.
            if r.regular {
                let h = health::record(c.history.get(t).map_or(&[][..], Vec::as_slice), ok);
                if health::ends(c.moves.get(t), &h) {
                    c.settle(t);
                }
                c.history.insert(t.clone(), h);
            }
        }
        // The next connect, even a manual one, avoids them.
        *self.live.failing.write().unwrap() = failing(c);
        let dead_tags: Vec<&String> =
            r.checked.iter().filter(|t| c.streaks.get(*t).is_some_and(|s| health::dead(s, r.now, c.hold(t)))).collect();
        // A server pinned in Mullvad's disguise stays, and is reached by its next hop instead: each once, until the tunnel
        // holds or the network changes.
        let mut retried: IndexMap<String, Link> = IndexMap::new();
        for t in &dead_tags {
            let ids = r.by_tag.get(*t).map_or(&[][..], Vec::as_slice);
            let hop = |l: &Link| if let Link::Wg { ways, .. } = l { ways.ss.clone() } else { None };
            let tried = c.hops.entry((*t).clone()).or_default();
            tried.extend(ids.iter().filter_map(|id| hop(self.links.get(id)?)));
            let next = link_picker::retry_pinned(&s, &self.links, ids, tried);
            tried.extend(next.values().filter_map(hop)); // also when the engine refuses it
            // The next hop restarts every tunnel like a move, but spends none of the move budget: the hops run out.
            let acts = next.is_empty()
                && ids.iter().any(|id| s.route(Some(id)).is_some_and(health::movable) || self.steps(&s, id));
            retried.extend(next);
            let (moves, hold) = health::handle(c.moves.get(*t).copied(), r.now, acts);
            if let Some(m) = moves {
                c.moves.insert((*t).clone(), m);
            }
            c.holds.insert((*t).clone(), hold);
        }
        let given_up = |t: &String| c.moves.get(t).is_some_and(health::doesnt_work);
        let on = |tags: &dyn Fn(&String) -> bool| -> IndexSet<String> {
            r.by_tag.iter().filter(|(t, _)| tags(t)).flat_map(|(_, ids)| ids.iter().cloned()).collect()
        };
        let provided = |mut ids: IndexSet<String>| -> IndexSet<String> {
            ids.retain(|id| s.route(Some(id)).is_some_and(|r| !r.imported()));
            ids
        };
        let history = |t: &String| c.history.get(t).map_or(&[][..], Vec::as_slice);
        let dropping = provided(on(&|t| health::dropping(history(t))));
        let (in_vain, settled) = (provided(on(&given_up)), on(&|t| health::settled(history(t))));
        let dead = on(&|t| dead_tags.contains(&t));
        let passed = on(&|t| r.checked.contains(t) && !down.contains(t));
        // Own servers as they run and as saved now: one just removed or no longer checked isn't said to fail.
        let saved = self.store.current();
        let now: IndexSet<&str> = saved.active_routes().into_iter().map(|r| r.id.as_str()).collect();
        let checked = |s: &Setup, id: &str| s.route(Some(id)).is_some_and(|r| r.imported() && health::eligible(r));
        let mut own = on(&|_| true);
        own.retain(|id| now.contains(id.as_str()) && checked(&s, id) && checked(&saved, id));
        let its = health::mullvad_tags(&s, &r.by_tag, &self.links);
        let silent = on(&|t| its.contains(t) && c.streaks.contains_key(t));
        self.live.state.send_if_modified(|v| {
            let stalled = health::failing(&v.stalled, &in_vain, &settled, &dead);
            let mut not_answering = health::failing(&v.not_answering, &own, &passed, &dead);
            not_answering.extend(silent);
            let same = (&v.dropping, &v.stalled, &v.not_answering) == (&dropping, &stalled, &not_answering);
            (v.dropping, v.stalled, v.not_answering) = (dropping, stalled, not_answering);
            !same
        });
        self.note_hops(&s, r.network.as_deref(), &passed, &dead);
        let dead = provided(dead);
        if dead.is_empty() {
            return None;
        }
        // Given up on: still looked up for a removed device, but neither moved nor on to another port or hop.
        let left = on(&given_up);
        retried.retain(|id, _| !left.contains(id));
        let moving: Vec<&String> = dead.iter().filter(|id| !left.contains(*id) && !retried.contains_key(*id)).collect();
        // A dead tunnel on Automatic also tries its next port: a failed check can't tell a blocked port from a dead server.
        // Per server, so one that died never moves its provider's healthy ones to a port this network may block. A route
        // that also moves takes its step along: a new server on the first port again would fail the same way.
        // On the Automatic protocol, WireGuard that failed on its server's last port gives way to OpenVPN TCP, pinned or not;
        // an account that can't use that goes on through the ports.
        let accounts = self.store.current_accounts();
        let to_tcp = |id: &String| {
            let (Some(r), Some(l @ Link::Wg { ports, .. })) = (s.route(Some(id)), self.links.get(id)) else {
                return false;
            };
            let step = || link_picker::step_of(&self.port_step, r, l, link_picker::alone(&s, &self.links, id));
            link_picker::falls_back(r, &accounts, &providers::get) && (!self.steps(&s, id) || step() + 1 >= ports.len())
        };
        let movable: Vec<&String> =
            moving.iter().copied().filter(|id| s.route(Some(id)).is_some_and(health::movable) || to_tcp(id)).collect();
        let mut step = self.port_step.clone();
        step.extend(
            moving.iter().filter(|id| to_tcp(id)).filter_map(|id| Some((link_picker::tcp_key(s.route(Some(id))?), 1))),
        );
        let stepped: Vec<&String> = moving.into_iter().filter(|id| !to_tcp(id) && self.steps(&s, id)).collect();
        for id in &stepped {
            let (Some(r), Some(l)) = (s.route(Some(id)), self.links.get(*id)) else { continue };
            let key = link_picker::server_key(r, l);
            step.insert(key.clone(), self.port_step.get(&key).copied().unwrap_or(0) + 1);
            if movable.contains(id) {
                let own = link_picker::step_of(&self.port_step, r, l, link_picker::alone(&s, &self.links, id));
                step.insert(link_picker::route_step_key(r), own + 1);
            }
        }
        self.port_step = step;
        log::w(
            TAG,
            &format!("health: {} route(s) stopped answering, {} to move to another server", dead.len(), movable.len()),
        );
        Some(Move {
            keep: self
                .links
                .iter()
                .filter(|(id, _)| !movable.contains(id))
                .map(|(id, l)| (id.clone(), retried.get(id).unwrap_or(l).clone()))
                .collect(),
            avoid: movable
                .iter()
                .filter_map(|id| Some(link_picker::server_key(s.route(Some(id))?, self.links.get(*id)?)))
                .collect(),
            generation: self.generation,
            providers: dead.iter().filter_map(|id| s.route(Some(id)).map(|r| r.loc.provider.clone())).collect(),
            any_movable: !movable.is_empty() || !stepped.is_empty() || !retried.is_empty(),
            nord_pins: link_picker::nord_pins_to_refresh(&s, &self.links, &dead),
        })
    }

    /// Notes what a round says of the hops of Mullvad's disguise on `network`: a pinned route's for the next connection
    /// there, and one that answers for the first time is saved with its tunnel.
    fn note_hops(&mut self, s: &Setup, network: Option<&str>, passed: &IndexSet<String>, dead: &IndexSet<String>) {
        if s.disguise("mullvad").as_deref() != Some("shadowsocks") {
            return;
        }
        let mut proven = IndexMap::new();
        for id in passed.iter().chain(dead) {
            let ok = passed.contains(id);
            let r = s.route(Some(id)).filter(|r| !r.imported() && r.loc.provider == "mullvad");
            let (Some(r), Some(l)) = (r, self.links.get_mut(id)) else { continue };
            if let (Some(n), Some(account)) = (network, self.applied_accounts.get("mullvad"))
                && r.loc.pinned.is_some()
            {
                mullvad::note_pinned_hop(n, account, l, !ok);
            }
            if let Link::Wg { ways, .. } = l
                && ok
                && std::mem::take(&mut ways.ss_unproven)
            {
                proven.insert(link_picker::cache_key(r), l.clone());
            }
        }
        if !proven.is_empty() {
            let (store, accounts) = (self.store.clone(), self.applied_accounts.clone());
            tokio::task::spawn_blocking(move || store.remember_links(&proven, &accounts));
        }
    }

    /// Tailscale's status: its sign-in link, state, exit nodes, devices and tailnet domain for the window. Beside it,
    /// the files the tailnet sends are moved to Downloads ([`taildrop::watch_inbox`]).
    fn watch_tailscale(&mut self) {
        let (mine, e, me) = (self.session, self.engine, self.me.clone());
        let status = async move {
            // The subscription outlives engine reloads; one the engine drops (it restarted) comes back.
            loop {
                match e.tailscale_status().await {
                    Ok(mut updates) => loop {
                        match updates.message().await {
                            Ok(Some(u)) => {
                                if let Some(ep) = u.endpoints.into_iter().next() {
                                    let rules = match ep.backend_state.as_str() {
                                        "Running" => e.tailscale_dns_config(TS_TAG).await.ok(),
                                        _ => None,
                                    };
                                    let rules = rules.and_then(|r| ts_dns::parse(&r));
                                    let _ = me.send(Msg::Tailscale(mine, Box::new(ep), rules));
                                }
                            }
                            Ok(None) => break,
                            Err(e) => {
                                log::w(TAG, &format!("tailscale status: {}", redact::log(&e)));
                                break;
                            }
                        }
                    },
                    Err(e) => log::w(TAG, &format!("tailscale status: {}", redact::log(&e))),
                }
                tokio::time::sleep(Duration::from_secs(2)).await;
            }
        };
        self.ts = Some(tokio::spawn(async move {
            tokio::join!(status, taildrop::watch_inbox(e));
        }));
    }

    /// The engine runs without Tailscale now: nothing of what it said holds any more.
    fn leave_tailscale(&mut self) {
        cancel(&mut self.ts);
        self.ts_login_pending = false;
        self.node = None;
        self.live.let_out.send_replace(None);
        self.live.state.send_modify(|v| {
            (v.ts_login_url, v.ts_state, v.ts_suffix, v.ts_devices) = (None, None, None, None);
            v.incoming = Incoming::Shut;
            v.ts_files = false;
            v.ts_exit_nodes.clear();
            v.ts_targets.clear();
        });
    }

    /// `rules`: the tailnet's own DNS rules, when a running Tailscale says them.
    async fn tailscale(&mut self, ep: &TailscaleEndpointStatus, rules: Option<TailnetDns>) {
        let (targets, nodes) = (ts_devices::send_targets(ep), ts_devices::exit_nodes(ep));
        let devices = ts_devices::directory(ep).map(Arc::new);
        self.note_node(ep);
        let running = ep.backend_state == "Running";
        let suffix = compiler::ts_suffix(Some(&ep.magic_dns_suffix));
        let stored = self.store.ts_suffix();
        // How this computer signed in is noted before the window hears the status, and before the key goes: one the engine
        // ran with says it was that.
        let ran = self.last_input.as_ref().and_then(|i| i.setup.home.ts_auth_key.clone());
        let (noted, trying) = (*self.store.ts_node.borrow(), *self.live.ts_try.borrow());
        let node = noted.map(|was| ts_login::sign_in(&ep.backend_state, was, trying, ran.is_some()));
        if node != noted {
            let store = self.store.clone();
            blocking(move || store.set_ts_node(node)).await;
        }
        let (url, backend, reported) = (
            Some(ep.auth_url.clone()).filter(|u| !u.is_empty() && !running),
            ep.backend_state.clone(),
            if running { suffix.clone() } else { stored.clone() },
        );
        self.live.state.send_modify(|v| {
            v.ts_login_url = url;
            v.ts_state = Some(backend);
            v.ts_exit_nodes = nodes;
            v.ts_files = running && ep.can_share_files;
            v.ts_targets = targets;
            v.ts_devices = devices;
            v.ts_suffix = reported;
        });
        // The sign-in pages' way around the exit opens with a sign-in link and closes only once signed in: a restarted
        // engine reports no link at first, which must not close it (each reload restarts Tailscale). Compared with what
        // the engine runs, so a reload that failed is tried again on the next status.
        self.ts_login_pending = ts_login::pending(&ep.auth_url, Some(&ep.backend_state), self.ts_login_pending);
        if matches!(ep.backend_state.as_str(), "Running" | "NeedsMachineAuth") {
            self.live.let_out.send_replace(None);
        }
        let mut reload = self.last_input.as_ref().is_some_and(|i| i.ts_login_pending != self.ts_login_pending)
            || self.lets_out().is_some_and(|b| Some(b) != self.let_out_now());
        // A speed test that was cut off left Tailscale on its test node: put the configured one back.
        if running && self.store.ts_test_from().is_some() && !speed_test::testing() {
            speed_test::restore_node();
        }
        // The tailnet's own domain is only known once signed in: reload once so DNS routes it to Tailscale.
        if running && suffix != stored {
            let store = self.store.clone();
            blocking(move || store.set_ts_suffix(suffix.as_deref())).await;
            reload = true;
        }
        // The tailnet's DNS rules, as it reports them; the edit reaches the engine as any other.
        let next = {
            let state = ep.backend_state.clone();
            move |s: &Setup| ts_dns::publish(&s.home, rules.clone(), &state)
        };
        if next(&self.store.current()).is_some() {
            let store = self.store.clone();
            blocking(move || {
                store.update(|s| {
                    let mut s = s.clone();
                    s.home.ts_dns = next(&s).or(s.home.ts_dns);
                    s
                })
            })
            .await;
        }
        // Signed in: the key did its work. Only the one the engine ran with goes, never a newer one saved meanwhile; the
        // same reload takes it out of the engine's config.
        if running {
            self.live.ts_try.send_if_modified(|t| t.take().is_some());
        }
        if running && ran.is_some() {
            let store = self.store.clone();
            blocking(move || {
                store.update(|s| {
                    let mut s = s.clone();
                    s.home.ts_auth_key = s.home.ts_auth_key.filter(|k| ran.as_ref() != Some(k));
                    s
                })
            })
            .await;
            reload = true;
        }
        if reload {
            self.reload(Reload::default()).await;
        }
    }

    /// Polls NetBird while the engine runs it: its state, devices and exit nodes for the window, and its networks for the
    /// engine's rules, as they are known only once it is connected.
    fn watch_netbird(&mut self) {
        (self.nb_saved, self.nb_reloads) = (None, Reloads::default());
        let (mine, e, me) = (self.session, self.engine, self.me.clone());
        replace(&mut self.nb, async move {
            loop {
                // Which engine, account and setup key the answer is about: one of an earlier engine says nothing.
                match locked(&me, |s| s.ask_netbird()).await {
                    Some(Some(ask)) => {
                        let status = e.netbird_status().await.unwrap_or_default();
                        let _ = me.send(Msg::Netbird(mine, ask, status));
                    }
                    Some(None) => {}
                    None => return,
                }
                tokio::time::sleep(Duration::from_secs(5)).await;
            }
        });
    }

    fn ask_netbird(&self) -> Option<NbAsk> {
        let ran = self.last_input.as_ref().filter(|i| i.setup.netbird() && !self.stale_nb(i));
        let ask = ran.and_then(|i| {
            let h = &i.setup.home;
            Some(NbAsk { generation: self.generation, account: h.nb_account()?, key: h.nb_setup_key.clone() })
        });
        if ask.is_none() {
            // The engine runs no NetBird of this account (rolled back, or not applied yet): nothing of another shows.
            self.live.state.send_if_modified(|v| v.nb.take().is_some());
        }
        ask
    }

    /// What NetBird answered `ask`.
    async fn netbird(&mut self, ask: NbAsk, status: String) {
        let home = self.store.current().home;
        if ask.generation != self.generation || home.nb_account().as_ref() != Some(&ask.account) {
            return;
        }
        let st = NbStatus::parse(&status);
        let shown = Some(st.clone()).filter(|s| s.state != "off");
        self.live.state.send_if_modified(|v| {
            let changed = v.nb != shown;
            v.nb = shown;
            changed
        });
        // Its server doesn't take this computer any more: nobody is asked its rules' names until it does again.
        if st.needs_login && !home.nb_refused {
            self.edit_nb(&ask.account, |h| h.nb_refused = true).await;
        }
        // The setup key is used once the server takes this computer, even if NetBird isn't connected yet.
        if let Some(key) = ask.key.filter(|_| st.registered) {
            let (store, account, used) = (self.store.clone(), ask.account.clone(), key.clone());
            blocking(move || {
                store.update(|s| nb_status::after_registration(s, &account, &used).unwrap_or_else(|| s.clone()))
            })
            .await;
            // A rollback forgets it too. Erasing it alone needn't restart what is still connecting.
            let ran = self.last_input.as_mut().zip(self.last_good.as_mut());
            if let Some((input, json)) = ran
                && let Some(setup) = nb_status::after_registration(&input.setup, &ask.account, &key)
            {
                input.setup = setup;
                if let Ok(now) = compile(input, &self.own).await {
                    *json = now;
                }
            }
        }
        if !st.running() {
            return;
        }
        // The filter's servers it carries, noted before the networks that say so are replaced.
        let kept = self.last_input.as_ref().map(compiler::nb_filter).filter(|f| !f.is_empty() && *f != home.nb_filter);
        if let Some(kept) = kept {
            self.edit_nb(&ask.account, |h| h.nb_filter = kept).await;
        }
        self.nb_nets = Some((ask.account.clone(), st.networks()));
        // For the next start and the picker; written only when it changed.
        let exits = st.exit_nodes.iter().map(|n| (n.id.clone(), n.name.clone())).collect();
        let map = (ask.account.clone(), st.networks(), exits);
        if self.nb_saved.as_ref() != Some(&map) {
            let (store, account) = (self.store.clone(), ask.account.clone());
            if blocking(move || store.save_nb_map(&account, &status)).await {
                self.nb_saved = Some(map);
            } else {
                log::w(TAG, "NetBird's networks weren't saved");
            }
        }
        // A name that is new, or answered by other servers, doesn't wait as long as a network that is gone.
        let dns = st.dns_routes();
        let answers = |l: &[TsDnsRoute]| -> Vec<(String, Vec<String>)> {
            l.iter().map(|r| (r.names.clone(), r.servers.iter().map(|s| s.addr.clone()).collect())).collect()
        };
        let moved = self.moved_nb();
        let named = if moved { answers(&dns) != answers(&home.nb_dns) } else { dns != home.nb_dns };
        let ran = self.last_input.as_ref().filter(|_| moved || named);
        let now = clock::elapsed_realtime();
        let due = ran.is_some_and(|i| self.nb_reloads.due(&i.nb_nets, &st.networks(), now, named));
        // Saved before the reload, so one restart takes both; else they wait with the networks.
        if home.nb_refused || dns != home.nb_dns && due {
            self.edit_nb(&ask.account, |h| (h.nb_dns, h.nb_refused) = (dns, false)).await;
        }
        if moved && due {
            self.reload(Reload::default()).await;
        }
    }

    /// Changes what is saved of NetBird, while `account` is still the one signed in.
    async fn edit_nb(&self, account: &str, f: impl FnOnce(&mut Home) + Send + 'static) {
        let (store, account) = (self.store.clone(), account.to_string());
        blocking(move || {
            store.update(|s| {
                let mut s = s.clone();
                if s.home.nb_account().as_ref() == Some(&account) {
                    f(&mut s.home);
                }
                s
            })
        })
        .await;
    }

    /// The engine's service: one that stops or fails while it runs ours (the system service restarted, a crash) is acted on
    /// once it stays stopped, since every reload stops and starts it too. An engine that was gone and is back is told at
    /// once.
    fn watch_engine(&mut self) {
        cancel(&mut self.engine_watch);
        let (mine, up, e, me) = (self.session, self.engine_up.clone(), self.engine, self.me.clone());
        up.store(true, Ordering::SeqCst);
        self.engine_watch = Some(tokio::spawn(async move {
            // Looked at again 3 s later, by the connection.
            let lost = |error: Option<String>| {
                let me = me.clone();
                tokio::spawn(async move {
                    tokio::time::sleep(Duration::from_secs(3)).await;
                    let _ = me.send(Msg::Lost(mine, error));
                });
            };
            let mut gone = false;
            loop {
                match e.service_status().await {
                    Ok(mut statuses) => loop {
                        if std::mem::take(&mut gone) {
                            let _ = me.send(Msg::Reconnect);
                        }
                        match statuses.message().await {
                            Ok(Some(s)) => {
                                let running = engine::running(&s);
                                up.store(running, Ordering::SeqCst);
                                if !running {
                                    lost(Some(s.error_message));
                                }
                            }
                            Ok(None) | Err(_) => {
                                up.store(false, Ordering::SeqCst);
                                gone = true;
                                lost(None);
                                break;
                            }
                        }
                    },
                    Err(_) => {
                        up.store(false, Ordering::SeqCst);
                        if !std::mem::replace(&mut gone, true) {
                            lost(None);
                        }
                    }
                }
                tokio::time::sleep(Duration::from_secs(2)).await;
            }
        }));
    }

    /// The engine stopped on its own while connection `mine` ran (a crash, or its package was updated), unless it came
    /// back or that connection already ended: what ran starts again, or is lost ([`Session::lose`]).
    async fn lost(&mut self, mine: i32, error: Option<String>) {
        if self.engine_up.load(Ordering::SeqCst) || self.session != mine || matches!(self.phase(), Phase::Off) {
            return;
        }
        let why = match error.filter(|e| !e.trim().is_empty()) {
            Some(e) => {
                log::w(TAG, &format!("engine stopped: {}", redact::engine_text(&e)));
                format!("The unbraid engine stopped: {}", redact::clean(&e))
            }
            None => "The unbraid engine stopped.".into(),
        };
        // One that ended soon after its start isn't started again at once: it would only end again.
        let steady = self.steady();
        self.last_good = None;
        match &self.hold {
            Some(Hold { state: Held::Offline, .. }) if steady => self.reconnect().await,
            Some(Hold { state: Held::Offline, .. }) => self.lose(why).await,
            // Nothing ran: tried again in a while, or once the engine is back.
            Some(_) => {}
            None => {
                self.restarting = true; // nothing to give up any more
                let again = steady && self.engine.ours().await.unwrap_or(false);
                if again && self.run_last().await == Outcome::Ran {
                    log::w(TAG, "the engine stopped; connected again");
                } else {
                    self.lose(why).await;
                }
            }
        }
    }

    /// Stops the engine and the tunnel; the connection's task stays. When the engine may still run them (its stop
    /// failed) while on, `keep` leaves the connection as it is, says why and returns false: a disconnect or a pause
    /// never shows off or paused while traffic may still go through the tunnel.
    async fn stop_engine(&mut self, keep: bool) -> bool {
        if let Err(e) = self.engine.stop().await {
            log::e(TAG, &format!("stop: {}", redact::log(&e)));
            if keep && (self.phase() == Phase::On || self.live.state.borrow().offline) {
                self.live.state.send_modify(|v| v.error = Some(NOT_STOPPED.into()));
                alert(&format!("{APP} is still on"), NOT_STOPPED);
                return false;
            }
        }
        for job in [
            &mut self.watch,
            &mut self.health,
            &mut self.pool,
            &mut self.retry,
            &mut self.ts,
            &mut self.nb,
            &mut self.engine_watch,
        ] {
            cancel(job);
        }
        self.net.set_on_same_interface(None);
        self.generation += 1;
        self.session += 1;
        self.hold = None;
        self.losses = 0;
        self.restarting = false;
        self.retries = 0;
        self.retrying.clear();
        self.net.set_on_change(None);
        self.refusals.clear();
        self.gone.clear();
        self.live.failing.write().unwrap().clear();
        self.ts_login_pending = false;
        self.live.let_out.send_replace(None);
        self.table_open = false;
        self.net.stop();
        self.applied = None;
        self.rejected = None;
        self.last_good = None;
        self.last_input = None;
        (self.node, self.let_in, self.let_in_asked) = (None, None, None);
        self.links.clear();
        self.applied_accounts.clear();
        self.forget_running();
        true
    }

    /// Ends the connection, with `error` if it failed. A disconnect or a quit (no error) keeps a connection the engine
    /// didn't stop ([`Session::stop_engine`]); one that failed or was lost ends all the same.
    async fn teardown(&mut self, error: Option<String>) {
        if !self.stop_engine(error.is_none()).await {
            return;
        }
        cancel(&mut self.resume);
        self.live.state.send_replace(VpnState { error: error.clone(), ..VpnState::default() });
        self.live.summary.send_replace(String::new());
        // A failure in the background (a resume after a pause, a revoked account) must not pass unnoticed.
        if let Some(e) = error {
            alert(&format!("{APP} is off"), &e);
        }
    }

    /// Traffic leaves without the VPN until resumed, by hand or after `minutes`.
    async fn pause_now(&mut self, minutes: i32) {
        if (self.phase() != Phase::On && self.hold.is_none()) || !self.stop_engine(true).await {
            return;
        }
        self.pauses += 1;
        let pause = self.pauses;
        let ms = i64::from(minutes) * 60_000;
        let until = if minutes > 0 { now_ms() + ms } else { 0 };
        // Short steps against the clock that counts suspend: a single sleep doesn't count while the computer sleeps.
        if until > 0 {
            let (wake, me) = (clock::elapsed_realtime() + ms, self.me.clone());
            self.resume = Some(tokio::spawn(async move {
                while clock::elapsed_realtime() < wake {
                    tokio::time::sleep(Duration::from_millis(
                        (wake - clock::elapsed_realtime()).clamp(1, 15_000) as u64
                    ))
                    .await;
                }
                let _ = me.send(Msg::Resume(pause));
            }));
        }
        self.live.summary.send_replace(paused_text(until));
        self.live.state.send_replace(VpnState {
            phase: Phase::Paused,
            paused_until: until,
            paused_at: now_ms(),
            ..VpnState::default()
        });
    }

    /// What the tray and the command line show of the running connection.
    fn notify(&self, setup: &Setup) {
        self.live.summary.send_replace(summary(setup));
    }
}

/// How long apps wait before try number `n` (0: the first) to connect again after the connection was lost, unless
/// something changes (ms).
fn lost_wait(n: usize) -> i64 {
    [5_000, 15_000, 30_000, 60_000, 120_000, 300_000].get(n).copied().unwrap_or(600_000)
}

/// Asks the engine how many stand-in addresses it can still give, and has it move to the next block in time
/// ([`fake_pool`]).
async fn watch_pool(me: Inbox, engine: &'static Engine) {
    let (mut wait, mut said) = (fake_pool::EVERY, None);
    loop {
        tokio::time::sleep(Duration::from_millis(wait as u64)).await;
        // Counted before the time is taken: a start in between makes an old block's count look too fresh to act on, never
        // the new one's look overdue.
        let left = engine.fake_ip_remaining().await.unwrap_or(-1);
        let Some((start, started)) = locked(&me, |s| (s.starts, s.started)).await else { return };
        let since = clock::elapsed_realtime() - started;
        let step = fake_pool::step(left, since);
        wait = fake_pool::next_check(step, since);
        match step {
            Step::Nothing | Step::Wait => {}
            Step::Rotate => {
                let _ = me.send(Msg::Rotate(start));
            }
            Step::Exhausted => {
                if said.replace(start) != Some(start) {
                    log::w(TAG, "stand-in addresses: used up before the next move is due, new lookups fail until then");
                }
            }
        }
    }
}

/// Checks each tunnel the app can move, and own servers meant to reach the internet ([`health`]), about once a minute.
/// One that fails is checked again 10 s and 20 s later, then once more a minute after its first failure: WireGuard and
/// OpenVPN usually come back on their own server within that minute. Still failing, it gets another server of its
/// location. A round where every tunnel fails while the computer's own network does too is most likely that network: no
/// server is blamed, and checks slow down (up to every ~8 min) until one works again. Nothing is judged for a while after
/// a new network, an engine start or a sleep. What it decides, it decides on the connection's task ([`locked`]).
async fn watch_health(me: Inbox, live: &'static Live, net: Arc<NetMonitor>, store: Arc<Store>) {
    let mut c = Checks { slow: 1, ..Checks::default() };
    let mut grace = clock::elapsed_realtime() + health::GRACE; // no check before this
    let mut round = clock::elapsed_realtime() + jitter(); // the next regular round
    let mut basis: Option<(i32, Option<String>)> = None; // the engine start and network the streaks are about
    loop {
        let wake = grace.max(c.streaks.iter().filter_map(|(t, s)| health::due(s, c.hold(t))).fold(round, i64::min));
        let slept = asleep();
        // At least 5 s, then in slices: waits don't count deep sleep, and a sleep, an engine start or a new network
        // ends one early.
        tokio::time::sleep(Duration::from_secs(5)).await;
        loop {
            let (now, engine) = (clock::elapsed_realtime(), live.state.borrow().engine);
            if now >= wake || asleep() - slept >= health::SLEPT || basis != Some((engine, net.network())) {
                break;
            }
            tokio::time::sleep(Duration::from_millis((wake - now).clamp(1, 15_000) as u64)).await;
        }
        let mut now = clock::elapsed_realtime();
        c.holds.retain(|_, h| *h > now);
        let network = net.network();
        // A sleep in between (the lid closed) says nothing about the servers.
        if asleep() - slept >= health::SLEPT {
            let as_before = basis == Some((live.state.borrow().engine, network));
            grace = c.restart(live, now, false, as_before && now - c.last < health::KEPT);
            round = grace;
            continue;
        }
        // Own servers may well answer on the new network, or once there is one again.
        if basis.as_ref().is_some_and(|(_, n)| *n != network) {
            live.state.send_if_modified(VpnState::unchecked);
        }
        let on = live.state.borrow().phase == Phase::On;
        if !on || network.is_none() || speed_test::testing() {
            if now >= round {
                round = now + jitter();
            }
            continue;
        }
        // Ports Automatic learned on another network don't hold here: back to each provider's first port.
        let n = network.clone();
        match locked(&me, move |s| s.new_network(n)).await {
            None => return,
            Some(true) => {
                let _ = me.send(Msg::Reload(Reload::default()));
                continue;
            }
            Some(false) => {}
        }
        let tags = locked(&me, |s| {
            let (engine, by_health, by_tag, servers) = s.checked_tags();
            let its = s.live.running().map(|r| health::mullvad_tags(&r, &by_tag, &s.links)).unwrap_or_default();
            (engine, by_health, by_tag, servers, its)
        });
        let Some((engine, by_health, by_tag, servers, its)) = tags.await else { return };
        // Restarted tunnels or another network: earlier checks don't carry over, and the new ones get time to settle.
        if basis.as_ref() != Some(&(engine, network.clone())) {
            let before = basis.replace((engine, network.clone()));
            if let Some((_, old)) = before {
                let moved = old != network;
                if moved {
                    c.new_network();
                    live.state.send_if_modified(|v| !std::mem::take(&mut v.stalled).is_empty());
                }
                c.slow = 1;
                grace = c.restart(live, now, by_health && !moved, false);
                round = grace;
                continue;
            }
        }
        if now < grace {
            continue;
        }
        let regular = now >= round;
        // A new key whose reply got lost may already be the only one the provider takes: finished as soon as it can be.
        if regular {
            let store = store.clone();
            blocking(move || rotation::run(&store, &store.current(), now_ms(), true)).await;
        }
        // A provider whose new key is still reaching its servers isn't judged yet.
        let setting_up = providers::setting_up(elapsed_realtime());
        let running = live.running();
        let settling = |id: &String| {
            let route = running.as_ref().and_then(|s| s.route(Some(id)));
            route.is_some_and(|r| !r.imported() && setting_up.contains(&r.loc.provider))
        };
        // A regular round checks every tunnel, a quick one only those due again.
        let due = |t: &String| c.streaks.get(t).and_then(|s| health::due(s, c.hold(t))).is_some_and(|d| d <= now);
        let judged: ByTag = by_tag.clone().into_iter().filter(|(_, ids)| !ids.iter().any(settling)).collect();
        let asked: IndexSet<String> = judged.keys().filter(|t| regular || due(t)).cloned().collect();
        if asked.is_empty() {
            if regular {
                round = now + jitter() * c.slow;
            }
            continue;
        }
        let answered = reachable(&asked).await;
        let failed: IndexSet<String> = asked.iter().filter(|t| answered.get(*t) != Some(&true)).cloned().collect();
        // Mullvad's API gets 4 s to answer: without it, only this round's say is lost.
        let api = async || {
            let asked = tokio::task::spawn_blocking(mullvad::reachable);
            matches!(tokio::time::timeout(Duration::from_secs(4), asked).await, Ok(Ok(true)))
        };
        let direct = async || health::direct(network.as_deref()).await;
        let (checked, mut down) = health::blame_with_provider(failed.clone(), asked.clone(), &its, direct, api).await;
        if let (None, false, Some(running)) = (&down, regular, &running)
            && basis == Some((live.state.borrow().engine, net.network()))
        {
            let (passed, saved) = (live.state.borrow().passed.clone(), store.current());
            let probe = async |tag: &str| health::reachable(tag).await;
            down = health::blame_with_witness(&checked, &judged, &passed, (running, &saved), probe).await;
        }
        now = clock::elapsed_realtime();
        if asleep() - slept >= health::SLEPT {
            grace = c.restart(live, now, false, now - c.last < health::KEPT);
            round = grace;
            continue;
        }
        let r = Round { engine, network, regular, asked, failed, checked, down, now, by_tag, servers };
        let judged = locked(&me, move |s| {
            let mut c = c;
            let m = s.judge(&mut c, &r);
            (c, m)
        });
        let Some((back, moved)) = judged.await else { return };
        c = back;
        if regular {
            round = now + jitter() * c.slow;
        }
        let Some(m) = moved else { continue };
        // A dead tunnel can mean the provider dropped this computer (its device removed on its website).
        let accounts = store.current_accounts();
        let (all, ps) = (accounts.clone(), m.providers.clone());
        let dropped: Vec<String> = blocking(move || {
            ps.into_iter()
                .filter(|p| all.get(p).is_some_and(|a| providers::get(p).is_some_and(|x| x.revoked(a))))
                .collect()
        })
        .await;
        if !dropped.is_empty() {
            let d = dropped.clone();
            locked(&me, move |s| s.dropped(&d, &accounts)).await;
        }
        // The newest setup, not the running one: a change still waiting to apply must never be undone here.
        if m.any_movable || !dropped.is_empty() || !m.nord_pins.is_empty() {
            let (keep, keep_from, pins_only) = (Some(m.keep), m.generation, !m.any_movable && dropped.is_empty());
            let r = Reload { keep, avoid: m.avoid, keep_from, health: true, refresh: m.nord_pins, pins_only };
            let _ = me.send(Msg::Reload(r));
        }
    }
}

/// Has the connection look at its tunnels again when a list read anywhere, a server picker's too, changes which relays
/// Mullvad owns ([`providers::Provider::suits`]) or which servers Proton has ([`providers::Provider::allows`]), or is the
/// one a route waits for.
async fn watch_lists<T>(mut list: watch::Receiver<T>, me: Inbox) {
    while list.changed().await.is_ok() {
        let suits = |s: &mut Session| {
            let Some(a) = &s.applied else { return true };
            let waits = |r: &&Route| proton::on(&r.loc, proton::DIRECT) && !s.links.contains_key(&r.id);
            !a.active_routes().iter().any(waits)
                && link_picker::still_suits(a, &s.links, &s.store.current_accounts(), &providers::get)
        };
        if locked(&me, suits).await == Some(false) {
            let _ = me.send(Msg::Reload(Reload::default()));
        }
    }
}

/// Each tunnel's health check, four at a time.
async fn reachable(tags: &IndexSet<String>) -> HashMap<String, bool> {
    let gate = Arc::new(tokio::sync::Semaphore::new(4));
    let mut checks = JoinSet::new();
    for t in tags.iter().cloned() {
        let gate = gate.clone();
        checks.spawn(async move {
            let _turn = gate.acquire().await;
            let ok = health::reachable(&t).await;
            (t, ok)
        });
    }
    checks.join_all().await.into_iter().collect()
}

/// Edits to the setup and sign-ins and sign-outs, once they stop for 400 ms; one that moves an app off Direct at once,
/// since until it is applied that app is on its real address, and so one that asks for a disguise.
async fn watch_edits(store: Arc<Store>, me: Inbox, live: &'static Live) {
    let (mut setup, mut accounts) = (store.setup(), store.accounts());
    let urgent = |s: &watch::Receiver<Setup>| {
        let s = s.borrow();
        let routes = s.active_routes().into_iter().map(|r| r.id.clone()).collect();
        let running = live.running.read().unwrap();
        link_picker::leaves_direct(running.as_ref(), &s, &routes)
            || link_picker::tightens_disguise(running.as_ref(), &s)
    };
    loop {
        while !urgent(&setup)
            && tokio::time::timeout(Duration::from_millis(400), changed(&mut setup, &mut accounts)).await.is_ok()
        {
        }
        let edit = (setup.borrow_and_update().clone(), accounts.borrow_and_update().clone());
        if me.send(Msg::Edited(Box::new(edit))).is_err() {
            return;
        }
        changed(&mut setup, &mut accounts).await;
    }
}

async fn changed(setup: &mut watch::Receiver<Setup>, accounts: &mut watch::Receiver<IndexMap<String, String>>) {
    tokio::select! {
        _ = setup.changed() => {}
        _ = accounts.changed() => {}
    }
}

/// Engine errors can quote the config, keys included: logged cleaned, shown as a fixed text, the cause dropped.
fn engine<T, E: std::error::Error + 'static>(r: std::result::Result<T, E>, failure: &str) -> Result<T> {
    r.map_err(|e| {
        log::e(TAG, &format!("engine: {}", redact::log(&e)));
        let missing = (&e as &dyn std::error::Error).downcast_ref::<tonic::Status>().is_some_and(engine::missing);
        Error::Fail(match () {
            _ if missing => engine::MISSING.into(),
            _ if ts_login::unreadable(&e.to_string()) => ts_login::UNREADABLE.into(),
            _ => failure.into(),
        })
    })
}

/// Compiles `i` and makes it the Linux engine's config, off the async threads (it may read the apps' entries).
async fn compile(i: &Input, own: &Option<String>) -> Result<String> {
    let (i, own) = (i.clone(), own.clone());
    blocking(move || {
        let routed: Vec<&str> = i.setup.apps.keys().chain(&i.ts_login_app).map(String::as_str).collect();
        // SAFETY: getuid has no preconditions and always succeeds.
        let user = unsafe { libc::getuid() };
        Ok(linux_pass::config(&compiler::compile(&i)?, |key| apps::matchers(key, &routed), own.as_deref(), user))
    })
    .await
}

/// The app's own way into each exit ([`compiler::PROBE`]): a free loopback port and a 24-byte random password.
fn new_probe() -> Result<(u16, String)> {
    let port = std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))?.local_addr()?.port();
    Ok((port, URL_SAFE_NO_PAD.encode(rand::random::<[u8; 24]>())))
}

/// Blocking work (providers, files, the apps' entries) off the async threads, waited for.
async fn blocking<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> T {
    match tokio::task::spawn_blocking(f).await {
        Ok(v) => v,
        Err(e) => std::panic::resume_unwind(e.into_panic()),
    }
}

/// `f` as `job`, on a task of its own, instead of what was.
fn replace(job: &mut Option<JoinHandle<()>>, f: impl Future<Output = ()> + Send + 'static) {
    cancel(job);
    *job = Some(tokio::spawn(f));
}

fn cancel(job: &mut Option<JoinHandle<()>>) {
    if let Some(j) = job.take() {
        j.abort();
    }
}

fn servers(links: &IndexMap<String, Link>) -> IndexMap<String, Server> {
    links.iter().map(|(id, l)| (id.clone(), l.server().clone())).collect()
}

/// The routes of [`VpnState::on_tcp`].
fn on_tcp(setup: &Setup, links: &IndexMap<String, Link>) -> IndexSet<String> {
    let auto = |id: &String| setup.route(Some(id)).is_some_and(link_picker::automatic);
    links.iter().filter(|(id, l)| matches!(l, Link::Ovpn { .. }) && auto(id)).map(|(id, _)| id.clone()).collect()
}

/// Whether any of `blocked` may connect when tried again: not one refused with its account, nor one whose server, or the
/// server of the route it goes through first, is known to be gone (`removed`).
fn retry_needed(setup: &Setup, blocked: &IndexMap<String, Error>, removed: impl Fn(&Location) -> bool) -> bool {
    let gone = |r: Option<&Route>| r.is_some_and(|r| removed(&r.loc));
    blocked.iter().any(|(id, e)| {
        let r = setup.route(Some(id));
        match e {
            Error::Auth { .. } => false,
            Error::NoLongerOffered(_) => !gone(r),
            Error::EntryGone { .. } => !gone(r.and_then(|r| setup.route(r.via.as_deref()))),
            _ => true,
        }
    })
}

/// Whether the blocked routes' next try is set anew: not when it is still `due` and they are blocked as `before`.
fn renew_blocked_retry(due: bool, before: &IndexMap<String, Error>, blocked: &IndexMap<String, Error>) -> bool {
    let same = |(id, e): (&String, &Error)| blocked.get(id).is_some_and(|x| x.to_string() == e.to_string());
    !due || before.len() != blocked.len() || !before.iter().all(same)
}

/// A route still waits for its provider to give it a server.
fn waits(p: &Picked) -> bool {
    p.blocked.values().any(link_picker::waiting)
}

/// Providers of `blocked` routes, and whether one refused its account. A route blocked for its Via says nothing of its
/// provider.
fn stuck(setup: &Setup, blocked: &IndexMap<String, Error>) -> IndexMap<String, bool> {
    let mut out = IndexMap::<String, bool>::new();
    for (id, e) in blocked {
        if let Some(r) = setup.route(Some(id)).filter(|r| !r.imported() && !matches!(e, Error::Via(_))) {
            *out.entry(r.loc.provider.clone()).or_default() |= matches!(e, Error::Auth { .. });
        }
    }
    out
}

/// Said while apps are on a route that no longer exists.
pub const MISSING_APPS: &str = "Apps on a route that no longer exists are blocked. Choose a route for them in unbraid.";

/// Said while websites are.
pub const MISSING_SITES: &str =
    "Websites on a route that no longer exists are blocked. Choose a route for them in unbraid, or remove them.";

/// What Routes says of blocked apps and websites: which routes' and why, and those whose route no longer exists.
fn blocked_text(setup: &Setup, blocked: &IndexMap<String, Error>) -> Option<String> {
    let routes = blocked.first().map(|(_, e)| {
        let names: Vec<String> =
            blocked.keys().map(|id| setup.route(Some(id)).map_or_else(|| id.clone(), |r| r.name())).collect();
        let sites = crate::sites::applied(setup, None).values().any(|id| blocked.contains_key(*id));
        let who = if sites { "Apps and websites" } else { "Apps" };
        format!("{who} on {} are blocked: {}", names.join(", "), redact::message(e, "no connection"))
    });
    let missing = (!setup.apps_on_missing().is_empty()).then(|| MISSING_APPS.to_string());
    let sites = (!setup.sites_on_missing().is_empty()).then(|| MISSING_SITES.to_string());
    let said: Vec<String> = routes.into_iter().chain(missing).chain(sites).collect();
    (!said.is_empty()).then(|| said.join(" "))
}

/// One line on what runs: each active route's code with "default" or its number of apps and websites. One that is up only
/// for another to go through isn't named.
fn summary(setup: &Setup) -> String {
    let sites = crate::sites::applied(setup, None);
    let line = setup
        .active_routes()
        .into_iter()
        .filter(|r| setup.carries(r))
        .map(|r| {
            if r.id == setup.default_route {
                format!("{} default", r.code())
            } else {
                let on = setup.apps.values().map(String::as_str).chain(sites.values().copied());
                format!("{} {}", r.code(), on.filter(|v| *v == r.id).count())
            }
        })
        .collect::<Vec<_>>()
        .join("  ·  ");
    if line.is_empty() { "Only selected apps".into() } else { line }
}

/// The summary while paused: until when, as the desktop's clock shows it, or only "Paused" until resumed by hand.
fn paused_text(until: i64) -> String {
    if until <= 0 {
        return "Paused".into();
    }
    let at = chrono::DateTime::from_timestamp_millis(until)
        .map(|t| t.with_timezone(&chrono::Local).format("%H:%M").to_string())
        .unwrap_or_default();
    format!("Paused until {at}")
}

pub(crate) fn alert(title: &str, text: &str) {
    // Unit tests end connections on purpose: they never reach the desktop.
    if !cfg!(test) {
        desktop::notify(title, text);
    }
}

/// What a disconnect or a pause says when the engine didn't stop.
const NOT_STOPPED: &str = "The unbraid engine didn't stop, so the connection is still on. Try again, or restart the engine: sudo systemctl restart unbraid-engine";

/// `f`'s output, or none if it panicked.
async fn caught<T>(f: impl Future<Output = T>) -> Option<T> {
    let mut f = std::pin::pin!(f);
    std::future::poll_fn(|cx| match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| f.as_mut().poll(cx))) {
        Ok(Poll::Ready(v)) => Poll::Ready(Some(v)),
        Ok(Poll::Pending) => Poll::Pending,
        Err(_) => Poll::Ready(None),
    })
    .await
}

/// Statistics take up the engine's connections again: it numbers them afresh, against the tunnels it runs now.
fn retime() {
    stats::post(|w| {
        w.retime_now();
        Ok(())
    });
}

/// A regular round's wait: about a minute, spread so tunnels of many computers don't line up.
fn jitter() -> i64 {
    48_000 + rand::random_range(0..24_000)
}

/// How long the computer has slept since boot: it grows only while it sleeps.
fn asleep() -> i64 {
    clock::elapsed_realtime() - clock::uptime_millis()
}

fn now_ms() -> i64 {
    chrono::Utc::now().timestamp_millis()
}

/// Profile switches, from the window, the tray or the command line alike, followed until the engine runs them.
pub mod profiles {
    use super::{Phase, VpnState, blocking, live, setup_hash, switch_done};
    use crate::model::Setup;
    use crate::store::Store;
    use std::sync::{Arc, LazyLock};
    use tokio::sync::watch;

    /// A switch to profile `to` the engine refused; `kept` is the profile still in use.
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct Refused {
        pub to: String,
        pub kept: Option<String>,
    }

    static SWITCHING: LazyLock<watch::Sender<Option<String>>> = LazyLock::new(watch::Sender::default);
    static REFUSED: LazyLock<watch::Sender<Option<Refused>>> = LazyLock::new(watch::Sender::default);

    /// The profile being switched to, until the engine runs it.
    pub fn switching() -> &'static watch::Sender<Option<String>> {
        &SWITCHING
    }

    /// The last switch the engine refused, until the next one starts (or the window lets it go).
    pub fn refused() -> &'static watch::Sender<Option<Refused>> {
        &REFUSED
    }

    /// A switch to `to` was saved: followed while the engine runs.
    pub fn started(to: &str) {
        REFUSED.send_replace(None);
        if live().state.borrow().phase == Phase::On {
            SWITCHING.send_replace(Some(to.into()));
        }
    }

    /// Done once the engine runs the saved setup; refused, the setup it still runs comes back into the app. Call it
    /// inside the async runtime.
    pub(crate) fn watch(store: Arc<Store>) {
        let (mut state, mut setup, mut to) = (live().state.subscribe(), store.setup(), SWITCHING.subscribe());
        tokio::spawn(async move {
            loop {
                let v = state.borrow_and_update().clone();
                look(&v, &store, live().running()).await;
                tokio::select! {
                    _ = state.changed() => {}
                    _ = setup.changed() => {}
                    _ = to.changed() => {}
                }
            }
        });
    }

    /// A look at the switch under way, with the connection as `v` shows it and `running` what the engine runs.
    pub(super) async fn look(v: &VpnState, store: &Arc<Store>, running: Option<Setup>) {
        let Some(to) = SWITCHING.borrow().clone() else { return };
        let Some(done) = switch_done(v, setup_hash(&store.current())) else { return };
        SWITCHING.send_replace(None);
        if done {
            return;
        }
        if let Some(ran) = running {
            let st = store.clone();
            blocking(move || st.update(|s| s.back(&ran))).await;
        }
        REFUSED.send_replace(Some(Refused { to, kept: store.current().profile }));
    }
}

/// Pause on trusted Wi-Fi ([`crate::model::Home::pause_on_wifi`]): the home tunnel's switch
/// ([`compiler::HOME_SWITCH`]) follows the network. On a task of its own, as the connection's can be busy for seconds.
pub mod home_pause {
    use super::{Live, Phase, TAG, live, log, redact};
    use crate::compiler::{HOME_SWITCH, HOME_WG, home_lan, pauses};
    use crate::engine;
    use crate::net::NetMonitor;
    use crate::networks::{Net, trusted};
    use crate::store::Store;
    use std::sync::Arc;
    use std::time::Duration;
    use tokio::time::Instant;

    /// How long a Wi-Fi keeps its name after NetworkManager lost sight of its access point, as it can for a moment between
    /// two of them. Ending the pause closes what is open to home.
    const UNSEEN: Duration = Duration::from_secs(2);

    /// Follows the network for as long as the app runs. Call it inside the async runtime.
    pub(crate) fn watch(store: Arc<Store>) {
        let turn = async |to: String| engine::get().select_outbound(HOME_SWITCH, &to).await;
        let net = NetMonitor::default();
        let route = move || net.read().and_then(|r| r.split(' ').next().map(str::to_string));
        tokio::spawn(async move { follow(&store, live(), route, turn).await });
    }

    /// Turns the switch with `turn`, to the tunnel or onto the local network ([`home_lan`]), whenever the network now is
    /// trusted or no longer is, and in each engine that starts: that one is on the tunnel, but the last call may have been
    /// meant for the one before. `route`: the default route's interface, looked at every few seconds too, as another
    /// program's VPN can replace that route without NetworkManager saying so.
    pub(super) async fn follow(
        store: &Store,
        live: &Live,
        route: impl Fn() -> Option<String>,
        turn: impl AsyncFn(String) -> Result<(), tonic::Status>,
    ) {
        let (mut state, mut setup, mut net) = (live.state.subscribe(), store.setup(), live.network.subscribe());
        let paused = &live.home_paused;
        // What the engine of that number was told last: straight on the network, or not.
        let mut told: Option<(i32, bool)> = None;
        let mut failing = false;
        // The network before its name went, and until when it stands in for it.
        let (mut seen, mut until): (Option<Net>, Option<Instant>) = (None, None);
        loop {
            let (on, engine) = {
                let v = state.borrow_and_update();
                (v.phase == Phase::On, v.engine)
            };
            let home = setup.borrow_and_update().home.clone();
            let now = net.borrow_and_update().net.clone();
            let unseen =
                matches!((&seen, &now), (Some(s), Some(n)) if s.id == n.id && s.name.is_some() && n.name.is_none());
            until = unseen.then(|| until.unwrap_or_else(|| Instant::now() + UNSEEN));
            if !unseen {
                seen.clone_from(&now);
            }
            let left = until.map(|t| t.saturating_duration_since(Instant::now())).filter(|d| !d.is_zero());
            let here = if left.is_some() { &seen } else { &now };
            let running = live.running();
            let has = on && running.as_ref().is_some_and(|s| pauses(&s.home));
            let wifi = trusted(&home, running.as_ref(), here.as_ref(), route().as_deref()).filter(|_| has);
            let want = (engine, wifi.is_some());
            if has && told != Some(want) {
                let to = if want.1 { home_lan(live.probe().as_ref()) } else { HOME_WG.into() };
                let said = turn(to).await;
                if let Err(e) = &said
                    && !failing
                {
                    log::w(TAG, &format!("home tunnel not switched: {}", redact::log(e)));
                }
                failing = said.is_err();
                told = said.is_ok().then_some(want);
            } else if !has {
                (told, failing) = (None, false);
            }
            let shown = wifi.filter(|_| told == Some(want));
            paused.send_if_modified(|p| std::mem::replace(p, shown.clone()) != shown);
            let wait = Duration::from_secs(if failing { 1 } else { 3 });
            let wait = left.map_or(wait, |d| d.min(wait));
            tokio::select! {
                r = state.changed() => if r.is_err() { return },
                r = setup.changed() => if r.is_err() { return },
                r = net.changed() => if r.is_err() { return },
                _ = tokio::time::sleep(wait), if has => {}
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine_api::daemon::TailscalePeer;
    use crate::engine_api::unbraid::TailnetInboundArm;
    use crate::model::{BLOCK, DIRECT, DnsRule, FortiProfile, Home, Location, Prefs, Profile, SsProfile, WgPeer};
    use serde_json::json;
    use std::path::{Path, PathBuf};
    use std::sync::Mutex;

    fn base() -> Setup {
        Setup {
            routes: vec![
                Route::new("nl", Location::country("nord", 153, "NL", "Netherlands")),
                Route::new("us", Location::country("nord", 228, "US", "United States")),
                Route::new("it", Location::country("nord", 106, "IT", "Italy")),
            ],
            default_route: "nl".into(),
            apps: [("netflix".to_string(), "us".to_string())].into_iter().collect(),
            ..Setup::default()
        }
    }

    fn state(phase: Phase, applied: u64, refused: u64) -> VpnState {
        VpnState { phase, applied, refused, ..Default::default() }
    }

    /// A switch is done once the engine runs that exact setup in full, undone once it refused it, and waits otherwise.
    #[test]
    fn switch_outcome() {
        let h = setup_hash(&base().save_as("Home"));
        assert_eq!(Some(true), switch_done(&state(Phase::On, h, 0), h));
        assert_eq!(Some(false), switch_done(&state(Phase::On, 1, h), h));
        assert_eq!(None, switch_done(&state(Phase::On, 1, 2), h)); // still waiting (e.g. a server being found)
        assert_eq!(None, switch_done(&state(Phase::On, 0, 0), h));
        assert_eq!(Some(true), switch_done(&state(Phase::Paused, 0, 0), h)); // nothing runs: nothing to wait for
        assert_eq!(Some(true), switch_done(&state(Phase::Off, 0, h), h));
    }

    /// The hash a switch waits for survives saving and loading (it compares a fresh copy with the one in memory).
    #[test]
    fn hash_survives_saving() {
        let s = base().save_as("Home").save_as("Travel");
        let again: Setup = serde_json::from_str(&serde_json::to_string(&s).unwrap()).unwrap();
        assert_eq!(setup_hash(&s), setup_hash(&again));
        // Equal setups hash alike whatever order their apps were added in.
        let mut a = base();
        a.apps.insert("bank".into(), DIRECT.into());
        let mut b = base();
        b.apps.shift_remove("netflix");
        b.apps.insert("bank".into(), DIRECT.into());
        b.apps.insert("netflix".into(), "us".into());
        assert_eq!(a, b);
        assert_eq!(setup_hash(&a), setup_hash(&b));
    }

    /// With nothing waiting, the phase decides: connecting already counts as on.
    #[test]
    fn phase_decides_without_request() {
        assert!(vpn_on(Phase::On, None));
        assert!(vpn_on(Phase::Connecting, None));
        assert!(!vpn_on(Phase::Off, None));
        assert!(!vpn_on(Phase::Paused, None));
    }

    /// A second quick tap undoes the first: a start not yet handled reads as on, a stop or pause as off.
    #[test]
    fn waiting_request_wins() {
        assert!(vpn_on(Phase::Off, Some(Ask { n: 1, on: true })));
        assert!(vpn_on(Phase::Paused, Some(Ask { n: 1, on: true })));
        assert!(!vpn_on(Phase::On, Some(Ask { n: 2, on: false })));
        assert!(!vpn_on(Phase::Connecting, Some(Ask { n: 2, on: false })));
    }

    fn test_store(dir: &Path) -> Arc<Store> {
        Store::new(dir, Box::new(|_| Ok([7; 32])))
    }

    /// A connection with its own store and published state, and an engine that isn't there: nothing listens on its
    /// socket and its program is missing, so starts fail as they would without one.
    fn session(dir: &Path) -> Session {
        session_on(dir, Engine::new(&dir.join("engine.sock"), &dir.join("unbraid-engine"), dir)).0
    }

    fn session_on(dir: &Path, engine: Engine) -> (Session, mpsc::UnboundedReceiver<Msg>) {
        let (me, inbox) = mpsc::unbounded_channel();
        let (live, engine) = (Box::leak(Box::default()), Box::leak(Box::new(engine)));
        (Session::new(live, test_store(dir), engine, Arc::default(), me), inbox)
    }

    /// A pinned server found no longer offered stays refused while connected, but not another one of its host name.
    #[tokio::test]
    async fn a_server_no_longer_offered_is_refused_by_name() {
        let dir = tempfile::tempdir().unwrap();
        let mut s = session(dir.path());
        let pin = |name: &str| {
            let sv = Server { name: name.into(), host: "us.vpn.airdns.org".into(), ..Server::default() };
            Location { pinned: Some(sv), ..Location::of("airvpn") }
        };
        let setup = Setup {
            routes: vec![Route::new("1", pin("Aladfar")), Route::new("2", pin("Aquila"))],
            default_route: "1".into(),
            apps: IndexMap::from([("mpv".to_string(), "2".to_string())]),
            ..Setup::default()
        };
        let blocked = IndexMap::from([("2".to_string(), Error::NoLongerOffered("Aquila".into()))]);
        let accounts = IndexMap::new();
        s.note_refusals(&setup, &accounts, &Picked { links: IndexMap::new(), remember: IndexMap::new(), blocked });
        assert_eq!(vec!["2"], s.refused_for(&setup, &accounts).keys().collect::<Vec<_>>());
    }

    /// Only routes that may connect when tried again are: a server known to be gone waits for an edit, as a refused
    /// account does.
    #[test]
    fn only_cached_removals_and_account_refusals_wait_for_an_edit() {
        let pin = Location { pinned: Some(Server::default()), ..Location::of("ivpn") };
        let exit = Route { via: Some("1".into()), ..Route::new("2", Location::of("ivpn")) };
        let s = Setup { routes: vec![Route::new("1", pin.clone()), exit], ..Setup::default() };
        let gone = || ("1".to_string(), Error::NoLongerOffered("a".into()));
        let entry = || ("2".to_string(), Error::EntryGone { message: "entry".into(), server: "a".into() });
        let auth = || ("3".to_string(), Error::Auth { message: "sign in".into(), url: None });
        let down = || ("3".to_string(), Error::Io("timeout".into()));
        let removed = |l: &Location| *l == pin;
        assert!(!retry_needed(&s, &[gone(), entry()].into(), removed));
        assert!(retry_needed(&s, &[gone(), entry()].into(), |_| false));
        assert!(!retry_needed(&s, &[gone(), entry(), auth()].into(), removed));
        assert!(retry_needed(&s, &[gone(), entry(), down()].into(), removed));
        assert!(!retry_needed(&s, &IndexMap::new(), |_| false));
        // A pin looked up again leaves the others' next try alone, unless something else is blocked now.
        let (before, now) = (IndexMap::from([down()]), IndexMap::from([gone(), down()]));
        assert!(!renew_blocked_retry(true, &before, &before));
        assert!(renew_blocked_retry(false, &before, &before));
        assert!(renew_blocked_retry(true, &before, &now) && renew_blocked_retry(true, &now, &before));
        assert!(renew_blocked_retry(true, &before, &[("3".to_string(), Error::Io("other".into()))].into()));
    }

    /// A dead NordVPN pin is looked up in the public list and stays up until that answers: the same address and key
    /// change nothing, others are applied. Another route that waits for its next try isn't tried along.
    #[test]
    fn a_dead_nord_pin_is_looked_up_again() {
        use crate::providers::{Provider, nord};
        let dir = tempfile::tempdir().unwrap();
        let rt = tokio::runtime::Runtime::new().unwrap();
        let _in = rt.enter();
        let engine = Engine::new(&dir.path().join("engine.sock"), &dir.path().join("unbraid-engine"), dir.path());
        let (mut s, mut inbox) = session_on(dir.path(), engine);
        let pin = Server {
            name: "Netherlands #1".into(),
            host: "nl1.nordvpn.com".into(),
            ip: "203.0.113.7".into(),
            public_key: "dW5icmFpZC10ZXN0LXB1YmxpYy1rZXktMDAwMDAwMDE=".into(),
            ..Server::default()
        };
        let dedicated = Location { group: Some(nord::DEDICATED_IP.into()), ..Location::of("nord") };
        let mut setup = base();
        setup.routes[0].loc.pinned = Some(pin.clone());
        setup.routes[1].loc = dedicated;
        connected(&mut s, &setup);
        const KEY: &str = "dW5icmFpZC10ZXN0LXByaXZhdGUta2V5LTAwMDAwMDE=";
        s.store.account("nord", Some(&format!(r#"{{"token":"t","key":"{KEY}","user":"u","pass":"p"}}"#)));
        s.applied_accounts = s.store.current_accounts();
        s.retry_blocked(&setup, &[("us".to_string(), Error::Io("timeout".into()))].into());
        let asked = Arc::new(Mutex::new(vec![]));
        let listed = Arc::new(Mutex::new(pin.clone()));
        let (seen, now) = (asked.clone(), listed.clone());
        let answer = move |url: &str, _: &str| {
            let sv = now.lock().unwrap();
            seen.lock().unwrap().push(url.split('?').next().unwrap().to_string());
            let key = json!([{ "name": "public_key", "value": sv.public_key }]);
            let tech = json!([{ "identifier": "wireguard_udp", "metadata": key }]);
            let row =
                json!({ "name": sv.name, "hostname": sv.host, "station": sv.ip, "load": 5, "technologies": tech });
            (200, json!([row]).to_string())
        };
        crate::http::fake::elsewhere("https://api.nordvpn.com", answer, || {
            // As NordVPN makes it, read once from its list.
            let made = nord::Nord.connect(&setup.routes[0].loc, &s.applied_accounts["nord"]).unwrap();
            s.links = [("nl".to_string(), made)].into();
            asked.lock().unwrap().clear();
            let mut look = |s: &mut Session| {
                let (keep, keep_from) = (Some(s.links.clone()), s.generation);
                let refresh = IndexSet::from(["nl".to_string()]);
                let r = Reload { keep, keep_from, health: true, refresh, pins_only: true, ..Reload::default() };
                rt.block_on(s.on(Msg::Reload(r)));
                assert_eq!(
                    (keep_from, true),
                    (s.generation, s.links.contains_key("nl")),
                    "it stays until the list answers"
                );
                let picked = rt.block_on(inbox.recv()).unwrap();
                let Msg::Picked(p) = &picked else { panic!("not asked") };
                let got = (
                    p.1.blocked.keys().cloned().collect::<Vec<_>>(),
                    p.1.links.get("nl").map(|l| l.server().ip.clone()),
                );
                rt.block_on(s.on(picked));
                (got, s.generation - keep_from)
            };
            let blocked = vec!["us".to_string()];
            assert_eq!(((blocked.clone(), Some("203.0.113.7".into())), 0), look(&mut s));
            *listed.lock().unwrap() = Server { ip: "203.0.113.8".into(), ..pin.clone() };
            assert_eq!(((blocked.clone(), Some("203.0.113.8".into())), 1), look(&mut s));
            *listed.lock().unwrap() = Server { host: "nl2.nordvpn.com".into(), ..pin.clone() };
            s.rejected = None;
            let ((_, ip), installs) = look(&mut s);
            assert_eq!((None, 1), (ip, installs), "no longer offered");
            assert!(asked.lock().unwrap().iter().all(|u| u.ends_with("/v1/servers")), "{:?}", asked.lock().unwrap());
        });
    }

    /// A new key cut short is settled before any tunnel is built; not while apps wait for a lost engine.
    #[test]
    fn keys_are_settled_before_connecting() {
        use crate::providers::{airvpn, key_provider};
        let _held = providers::tests::offline();
        let rt = tokio::runtime::Runtime::new().unwrap();
        let _in = rt.enter();
        // AirVPN still lists the old key, hours after the new one was asked for: that request was lost.
        let key = "dW5icmFpZC10ZXN0LXByaXZhdGUta2V5LTAwMDAwMDE=";
        *airvpn::API_CALL.write().unwrap() = Arc::new(move |service, _, _| {
            let list =
                format!(r#"{{"devices":[{{"id":"d","name":"d","status":"ready","wireguard_public_key":"{key}"}}]}}"#);
            if service == "devices" { Ok(list) } else { Err(Error::Io("down".into())) }
        });
        let asked = key_provider::Account {
            api_key: Some("k".into()),
            device_key: Some(key.into()),
            device_id: Some("d".into()),
            own_device: true,
            renewing: 1,
            ..key_provider::Account::new(key, vec!["10.0.0.2/32".into()], vec![], 1637, 1320)
        };
        let setup = Setup {
            routes: vec![Route::new("1", Location::of("airvpn"))],
            default_route: "1".into(),
            ..Setup::default()
        };
        for (lost, settled) in [(true, false), (false, true)] {
            let dir = tempfile::tempdir().unwrap();
            let mut s = session(dir.path());
            s.store.update(|_| setup.clone());
            assert!(s.store.account("airvpn", Some(&providers::encode(&asked).unwrap())));
            let tcp = link_picker::tcp_key(&setup.routes[0]);
            s.port_step = IndexMap::from([(tcp.clone(), 1), ("airvpn|1.2.3.4".to_string(), 1)]);
            if lost {
                connected(&mut s, &setup);
                rt.block_on(s.lost(s.session, None));
                assert!(s.hold.is_some());
                rt.block_on(s.on(Msg::Reconnect));
            } else {
                rt.block_on(s.handle(Cmd::Start(1)));
            }
            let now = key_provider::account(&s.store.current_accounts()["airvpn"]).unwrap();
            assert_eq!(settled, now.renewing == 0, "lost: {lost}");
            // The Automatic protocol starts with WireGuard again too, on the port that was reached.
            assert_eq!((!settled, true), (s.port_step.contains_key(&tcp), s.port_step.contains_key("airvpn|1.2.3.4")));
        }
    }

    /// As if `setup` had connected.
    fn connected(s: &mut Session, setup: &Setup) {
        s.store.update(|_| setup.clone());
        s.live.state.send_replace(VpnState {
            phase: Phase::On,
            since: now_ms(),
            engine: s.starts,
            ..VpnState::default()
        });
        *s.live.running.write().unwrap() = Some(setup.clone());
        s.applied = Some(setup.clone());
    }

    const REJECTED: &str = "The connection engine rejected this setup.";

    /// Settings that can't be opened start nothing: the setup in memory isn't the user's.
    #[tokio::test]
    async fn no_start_without_the_saved_settings() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("setup.bin"), "garbage").unwrap();
        let mut s = session(dir.path());
        s.handle(Cmd::Start(1)).await;
        let v = s.live.state();
        assert_eq!((Phase::Off, Some(crate::ui::recovery::TITLE)), (v.phase, v.error.as_deref()));
    }

    /// Each command's effect on the phase: with nothing running a pause does nothing and a stop just says off; a start
    /// the engine refuses ends off with why; a repeated start only refreshes the summary; a stop ends without an error.
    #[tokio::test]
    async fn commands_drive_the_phase() {
        let dir = tempfile::tempdir().unwrap();
        let mut s = session(dir.path());
        s.handle(Cmd::Pause(1, 5)).await;
        assert_eq!(VpnState::default(), s.live.state());
        s.handle(Cmd::Stop(2)).await;
        assert_eq!(VpnState::default(), s.live.state());
        s.handle(Cmd::Start(3)).await;
        let v = s.live.state();
        assert_eq!((Phase::Off, Some(REJECTED)), (v.phase, v.error.as_deref()));
        assert!(
            s.live.running().is_none()
                && s.live.probe().is_none()
                && s.live.tags().is_empty()
                && s.live.summary.borrow().is_empty()
        );
        connected(&mut s, &base());
        s.handle(Cmd::Start(4)).await;
        assert_eq!(Phase::On, s.phase());
        assert_eq!("NL default  ·  US 1", *s.live.summary.borrow());
        s.handle(Cmd::Stop(5)).await;
        assert_eq!(VpnState::default(), s.live.state());
        assert!(s.live.summary.borrow().is_empty() && s.live.running().is_none());
    }

    /// A pause drops the tunnel until resumed: by hand, or after its minutes by its own timer only.
    #[tokio::test]
    async fn pause_and_resume() {
        let dir = tempfile::tempdir().unwrap();
        let mut s = session(dir.path());
        connected(&mut s, &base());
        let before = now_ms();
        s.handle(Cmd::Pause(1, 15)).await;
        let v = s.live.state();
        assert_eq!(Phase::Paused, v.phase);
        assert!(v.paused_at >= before && v.paused_at <= now_ms());
        assert!((v.paused_until - v.paused_at - 15 * 60_000).abs() < 1_000);
        let at = s.live.summary.borrow().strip_prefix("Paused until ").unwrap().to_string();
        assert!(at.len() == 5 && at.as_bytes()[2] == b':', "{at}");
        assert!(s.resume.is_some() && s.live.running().is_none());
        // Paused already: another pause changes nothing.
        s.handle(Cmd::Pause(2, 5)).await;
        assert_eq!(v, s.live.state());
        // An earlier pause's timer doesn't resume this one; its own does (and with no engine here, ends off).
        s.on(Msg::Resume(s.pauses - 1)).await;
        assert_eq!(Phase::Paused, s.phase());
        s.on(Msg::Resume(s.pauses)).await;
        assert_eq!((Phase::Off, Some(REJECTED.into())), (s.phase(), s.live.state().error));
        assert!(s.resume.is_none());
        // Until resumed by hand: no timer; a stop ends it, a start resumes it.
        connected(&mut s, &base());
        s.handle(Cmd::Pause(3, 0)).await;
        assert_eq!(
            (Phase::Paused, 0, "Paused"),
            (s.phase(), s.live.state().paused_until, s.live.summary.borrow().as_str())
        );
        assert!(s.resume.is_none());
        s.handle(Cmd::Stop(4)).await;
        assert_eq!(VpnState::default(), s.live.state());
        connected(&mut s, &base());
        s.handle(Cmd::Pause(5, 0)).await;
        s.handle(Cmd::Start(6)).await;
        assert_eq!((Phase::Off, Some(REJECTED.into())), (s.phase(), s.live.state().error));
    }

    /// A disconnect or a pause whose engine didn't stop (here one that takes the call and never answers) leaves the
    /// connection on and says so, rather than showing off or paused while traffic may still go through the tunnel. A
    /// connection that failed or was lost ends all the same.
    #[tokio::test(start_paused = true)]
    async fn a_stop_the_engine_fails_keeps_the_connection() {
        let dir = tempfile::tempdir().unwrap();
        let mut s = session(dir.path());
        connected(&mut s, &base());
        let _deaf = std::os::unix::net::UnixListener::bind(dir.path().join("engine.sock")).unwrap();
        s.handle(Cmd::Pause(1, 15)).await;
        assert_eq!((Phase::On, Some(NOT_STOPPED)), (s.phase(), s.live.state().error.as_deref()));
        assert!(s.resume.is_none() && s.live.running().is_some());
        s.handle(Cmd::Stop(2)).await;
        assert_eq!((Phase::On, Some(NOT_STOPPED)), (s.phase(), s.live.state().error.as_deref()));
        // Nor while it keeps apps offline: they still are.
        s.hold = Some(Hold { why: "Connection lost.".into(), state: Held::Offline });
        for cmd in [Cmd::Pause(3, 15), Cmd::Stop(4)] {
            let lost = VpnState { phase: Phase::Connecting, offline: true, ..VpnState::default() };
            s.live.state.send_replace(lost.clone());
            s.handle(cmd).await;
            assert_eq!(VpnState { error: Some(NOT_STOPPED.into()), ..lost }, s.live.state());
            assert!(s.resume.is_none() && s.hold.is_some());
        }
        s.teardown(Some("Connection lost".into())).await;
        assert_eq!((Phase::Off, Some("Connection lost")), (s.phase(), s.live.state().error.as_deref()));
        assert!(s.live.running().is_none());
    }

    /// A panic in the connection's work (it prints below) ends the connection as a failed connect does; the task carries
    /// on, so quitting and later commands still reach it.
    #[tokio::test]
    async fn a_panic_ends_the_connection_not_its_task() {
        let dir = tempfile::tempdir().unwrap();
        let mut s = session(dir.path());
        connected(&mut s, &base());
        let live = s.live;
        let (me, inbox) = mpsc::unbounded_channel();
        tokio::spawn(s.run(inbox));
        me.send(Msg::Locked(Box::new(|_| panic!("a bug in provider code")))).unwrap();
        assert_eq!(Some(Phase::Off), locked(&me, |s| s.phase()).await);
        assert_eq!(Some("Could not connect".into()), live.state().error);
    }

    /// What the tray and the command line say of the connection, and what Routes says of blocked routes.
    #[test]
    fn summary_and_blocked_texts() {
        let mut s = base();
        s.apps.insert("spotify".into(), "us".into());
        assert_eq!("NL default  ·  US 2", summary(&s));
        s.testing.insert("it".into()); // up only for a speed test
        assert_eq!("NL default  ·  US 2  ·  IT 0", summary(&s));
        s.sites.insert("example.com".into(), "it".into());
        assert_eq!("NL default  ·  US 2  ·  IT 1", summary(&s));
        // One that only another goes through first carries no apps: it isn't an exit.
        s.testing.clear();
        s.sites.clear();
        s.routes.iter_mut().find(|r| r.id == "us").unwrap().via = Some("it".into());
        assert_eq!(3, s.active_routes().len());
        assert_eq!("NL default  ·  US 2", summary(&s));
        assert_eq!(
            "Only selected apps",
            summary(&Setup { default_route: DIRECT.into(), apps: IndexMap::new(), ..base() })
        );
        assert_eq!("Paused", paused_text(0));
        let auth = || Error::Auth { message: "Sign in to NordVPN for Netherlands".into(), url: None };
        let blocked: IndexMap<String, Error> =
            [("nl".to_string(), auth()), ("us".to_string(), Error::Io("connect timed out".into()))]
                .into_iter()
                .collect();
        assert_eq!(
            Some("Apps on Netherlands, United States are blocked: Sign in to NordVPN for Netherlands".into()),
            blocked_text(&base(), &blocked)
        );
        let io: IndexMap<String, Error> =
            [("us".to_string(), Error::Io("connect timed out".into()))].into_iter().collect();
        assert_eq!(
            Some("Apps on United States are blocked: Couldn't reach the server. Check the connection.".into()),
            blocked_text(&base(), &io)
        );
        let mut site = base();
        site.sites.insert("example.com".into(), "us".into());
        assert_eq!(
            Some(
                "Apps and websites on United States are blocked: Couldn't reach the server. Check the connection."
                    .into()
            ),
            blocked_text(&site, &io)
        );
        assert_eq!(None, blocked_text(&base(), &IndexMap::new()));
        // Apps on a route that no longer exists are blocked too, whatever else is.
        let mut gone = base();
        gone.apps.insert("steam".into(), "gone".into());
        assert_eq!(Some(MISSING_APPS.to_string()), blocked_text(&gone, &IndexMap::new()));
        assert!(blocked_text(&gone, &io).unwrap().ends_with(&format!(" {MISSING_APPS}")));
        gone.sites.insert("example.com".into(), "gone".into());
        assert_eq!(Some(format!("{MISSING_APPS} {MISSING_SITES}")), blocked_text(&gone, &IndexMap::new()));
        // Providers with blocked routes, and whether one refused its account; an imported route has no provider, and one
        // blocked for its Via leaves its provider's others running.
        let mut s = base();
        let via = IndexMap::from([("us".to_string(), Error::Via("United States waits for Netherlands".into()))]);
        assert!(stuck(&s, &via).is_empty());
        assert!(blocked_text(&s, &via).unwrap().ends_with("are blocked: United States waits for Netherlands"));
        s.routes.push(Route {
            wg: Some(WgPeer::new("Home", "k", vec![], "p", "h.example:51820", vec![])),
            ..Route::new("wg", Location::of("nord"))
        });
        s.apps.insert("ssh".into(), "wg".into());
        let mut b = io.clone();
        b.insert("wg".into(), Error::Fail("unreachable".into()));
        assert_eq!(IndexMap::from([("nord".to_string(), false)]), stuck(&s, &b));
        b.insert("nl".into(), auth());
        assert_eq!(IndexMap::from([("nord".to_string(), true)]), stuck(&s, &b));
    }

    /// Engine failures show a fixed text, or how to start a missing engine.
    #[test]
    fn engine_failures() {
        let failed = |e: tonic::Status| {
            engine::<(), _>(Err(e), "The connection engine couldn't start.").unwrap_err().to_string()
        };
        assert_eq!(engine::MISSING, failed(tonic::Status::unavailable("connect: no such file")));
        assert_eq!(
            "The connection engine couldn't start.",
            failed(tonic::Status::invalid_argument("private_key: \"aGVsbG8=\""))
        );
    }

    /// An engine that is gone (none is on the socket here) loses the connection, unless it came back or that connection
    /// already ended: apps are on the normal connection, which the window says with how to start the engine, and it
    /// stays so until the engine is back. Edits, sign-ins and a repeated start change nothing meanwhile; Pause and
    /// Disconnect work as always.
    #[tokio::test]
    async fn an_engine_that_is_gone_is_waited_for() {
        let dir = tempfile::tempdir().unwrap();
        let mut s = session(dir.path());
        connected(&mut s, &base());
        s.engine_up.store(true, Ordering::SeqCst);
        s.lost(s.session, None).await;
        s.engine_up.store(false, Ordering::SeqCst);
        s.lost(s.session - 1, None).await;
        assert_eq!((Phase::On, false), (s.phase(), s.hold.is_some()));
        s.losses = 3; // of a connection that has held since
        let generation = s.generation;
        s.lost(s.session, Some(" ".into())).await;
        let v = s.live.state();
        let error = v.error.clone().unwrap();
        assert!(error.starts_with("Apps use the normal connection") && error.ends_with(engine::MISSING), "{error}");
        assert_eq!((Phase::Connecting, false, 1), (v.phase, v.offline, s.losses));
        assert_eq!((Held::Missing, "The unbraid engine stopped."), {
            let h = s.hold.as_ref().unwrap();
            (h.state, h.why.as_str())
        });
        // Nothing runs, and what a provider or a health check still had to say is about nothing.
        assert!(s.live.running().is_none() && s.live.tags().is_empty() && s.live.probe().is_none());
        assert!(s.retry.is_some() && s.health.is_none() && s.pool.is_none() && s.generation > generation);
        s.store.update(|_| Setup { default_route: "us".into(), ..base() });
        let edit = Msg::Edited(Box::new((s.store.current(), IndexMap::new())));
        for m in [edit, Msg::Reconnect, Msg::NetChanged, Msg::Reload(Reload::default()), Msg::Rotate(s.starts)] {
            s.on(m).await;
            assert_eq!(v, s.live.state());
        }
        s.connect().await;
        s.lost(s.session, None).await;
        assert_eq!((v, 1), (s.live.state(), s.losses));
        // A pause resumes as always; a disconnect ends it all.
        s.handle(Cmd::Pause(1, 0)).await;
        assert_eq!((Phase::Paused, true, true), (s.phase(), s.hold.is_none(), s.retry.is_none()));
        connected(&mut s, &base());
        s.lost(s.session, Some("start tun: operation not permitted".into())).await;
        assert_eq!("The unbraid engine stopped: start tun: operation not permitted", s.hold.as_ref().unwrap().why);
        s.handle(Cmd::Stop(2)).await;
        assert_eq!((VpnState::default(), true, true), (s.live.state(), s.hold.is_none(), s.retry.is_none()));
        s.on(Msg::Reconnect).await;
        assert_eq!(Phase::Off, s.phase());
    }

    /// What keeps apps offline ending again and again doesn't put off the next try; a try that fails has the next one wait
    /// longer.
    #[tokio::test]
    async fn the_next_try_stays_due() {
        let dir = tempfile::tempdir().unwrap();
        let mut s = session(dir.path());
        connected(&mut s, &base());
        s.lost(s.session, None).await;
        let offline = |s: &mut Session| {
            s.hold.as_mut().unwrap().state = Held::Offline;
            s.started = clock::elapsed_realtime(); // a moment ago
        };
        offline(&mut s);
        let due = s.retry.as_ref().unwrap().id();
        s.lost(s.session, None).await;
        assert_eq!((due, 1), (s.retry.as_ref().unwrap().id(), s.losses));
        offline(&mut s);
        s.on(Msg::Reconnect).await;
        assert!(due != s.retry.as_ref().unwrap().id() && s.losses == 2);
    }

    /// A move to the next stand-in addresses that fails before the engine lets go of what runs (here: the block can't be
    /// noted down) changes nothing and is tried again. Once the old engine is gone it is tried once more, each time in
    /// the next block, never back in one whose addresses apps may hold; then the connection is lost.
    #[tokio::test]
    async fn a_move_gives_nothing_up_before_its_block_is_saved() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let mut s = session(dir.path());
        connected(&mut s, &base());
        s.store.set_fake_block(3).unwrap();
        (s.last_block, s.table_open) = (Some(3), true);
        let blocked = ["nl", "us"].map(String::from).into_iter().collect();
        s.last_input = Some(s.input(&base(), &IndexMap::new(), &blocked, None, false));
        let probe = Some((40_000, "pw".to_string()));
        s.live.set_probe(probe.clone());
        let mode = |m| std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(m)).unwrap();
        mode(0o500);
        s.on(Msg::Rotate(s.starts)).await;
        mode(0o700);
        s.on(Msg::Rotate(s.starts - 1)).await; // about an earlier start
        assert_eq!((Phase::On, false, Some(3), 3), (s.phase(), s.restarting, s.last_block, s.store.fake_block()));
        assert_eq!((probe, true), (s.live.probe(), s.live.running().is_some()));
        s.on(Msg::Rotate(s.starts)).await;
        assert_eq!((Some(5), 5), (s.last_block, s.store.fake_block()));
        assert_eq!((Some(Held::Missing), false), (s.hold.as_ref().map(|h| h.state), s.restarting));
    }

    /// What ran is started again with the DNS rules as saved now: one the user removed since doesn't come back with it,
    /// nor does the way in for the tailnet's devices once that is turned off.
    #[tokio::test]
    async fn what_ran_starts_again_without_what_was_removed() {
        let dir = tempfile::tempdir().unwrap();
        let started = Arc::new(Mutex::new(String::new()));
        let mut engine = Engine::new(&dir.path().join("engine.sock"), &dir.path().join("unbraid-engine"), dir.path());
        let sent = started.clone();
        engine.adapt = Some(Box::new(move |config| {
            *sent.lock().unwrap() = config.into();
            config.into()
        }));
        let mut s = session_on(dir.path(), engine).0;
        let rule = |names: &str| DnsRule { names: names.into(), server: "192.168.1.1".into(), via: "ts".into() };
        let mut ran = base();
        ran.home = Home { tailscale: true, subnets: vec!["192.168.1.0/24".into()], ..Home::default() };
        ran.prefs.dns_rules = vec![rule("kept.test"), rule("removed.test")];
        let mut saved = ran.clone();
        saved.prefs.dns_rules.pop();
        connected(&mut s, &saved);
        let blocked = ["nl", "us"].map(String::from).into_iter().collect();
        let inbound = Some(this_computer("100.64.0.5"));
        s.last_input = Some(Input { inbound, ..s.input(&ran, &IndexMap::new(), &blocked, None, false) });
        s.on(Msg::Rotate(s.starts)).await;
        let config = started.lock().unwrap().clone();
        assert_eq!([true, false, false], ["kept.test", "removed.test", "100.64.0.5"].map(|n| config.contains(n)));
    }

    /// An edit that moves an app off Direct is told at once, since the app is on its real address until it is applied;
    /// any other waits until edits stop.
    #[tokio::test(start_paused = true)]
    async fn an_app_moved_off_direct_doesnt_wait() {
        let dir = tempfile::tempdir().unwrap();
        let store = test_store(dir.path());
        let direct = Setup { apps: [("bank".to_string(), DIRECT.to_string())].into_iter().collect(), ..base() };
        store.update(|_| direct.clone());
        let live: &'static Live = Box::leak(Box::default());
        *live.running.write().unwrap() = Some(direct.clone());
        let (me, mut inbox) = mpsc::unbounded_channel();
        let watcher = tokio::spawn(watch_edits(store.clone(), me, live));
        let mut told = async |edit: Setup| {
            let start = tokio::time::Instant::now();
            store.update(|_| edit.clone());
            let Some(Msg::Edited(e)) = inbox.recv().await else { panic!("not an edit") };
            assert_eq!(edit, e.0);
            start.elapsed() >= Duration::from_millis(400)
        };
        assert!(told(direct.clone()).await);
        assert!(told(Setup { default_route: "us".into(), ..direct.clone() }).await);
        let moved = Setup { apps: [("bank".to_string(), "us".to_string())].into_iter().collect(), ..direct };
        assert!(!told(moved.clone()).await);
        // Applied: the next edit waits again.
        *live.running.write().unwrap() = Some(moved.clone());
        assert!(told(Setup { default_route: "it".into(), ..moved.clone() }).await);
        // Asking for a disguise doesn't: until then the tunnel runs without.
        let opts: IndexMap<_, _> = [("nord".into(), [("disguise".into(), "v2ray".into())].into())].into();
        assert!(!told(Setup { opts, ..moved }).await);
        watcher.abort();
    }

    /// An edit the engine refuses leaves what runs, says why and marks that setup refused; the same edit isn't tried
    /// again, and moving off it clears the refusal.
    #[tokio::test]
    async fn refused_edits_wait_for_the_next() {
        let dir = tempfile::tempdir().unwrap();
        let mut s = session(dir.path());
        let setup = base();
        connected(&mut s, &setup);
        s.store.update(|_| Setup { default_route: "us".into(), ..setup.clone() });
        let edit = |store: &Store| Msg::Edited(Box::new((store.current(), store.current_accounts())));
        s.on(edit(&s.store)).await;
        let v = s.live.state();
        assert_eq!(
            (Phase::On, Some(REJECTED), setup_hash(&s.store.current())),
            (v.phase, v.error.as_deref(), v.refused)
        );
        assert_eq!(Some(&setup), s.applied.as_ref());
        assert!(s.rejected.is_some());
        s.store.update(|_| setup.clone());
        s.on(edit(&s.store)).await;
        assert_eq!(0, s.live.state().refused);
        assert!(s.rejected.is_none());
    }

    /// A dead tunnel moves to another server of its location; on Automatic it also tries its provider's next port, which
    /// a new network takes back. A pinned route is checked but never moved.
    #[tokio::test]
    async fn dead_tunnels_move_and_step_ports() {
        let dir = tempfile::tempdir().unwrap();
        let mut s = session(dir.path());
        let pin = Server {
            name: "ch-zrh-wg-001".into(),
            host: "ch-zrh-wg-001".into(),
            ip: "193.32.127.66".into(),
            ..Server::default()
        };
        let setup = Setup {
            routes: vec![
                Route::new("se", Location::country("mullvad", 1, "SE", "Sweden")),
                Route::new(
                    "ch",
                    Location { pinned: Some(pin), ..Location::country("mullvad", 2, "CH", "Switzerland") },
                ),
                Route::new("nl", Location::country("nord", 153, "NL", "Netherlands")),
            ],
            default_route: "se".into(),
            apps: [("firefox".to_string(), "ch".to_string()), ("mpv".to_string(), "nl".to_string())]
                .into_iter()
                .collect(),
            ..Setup::default()
        };
        let wg = |ip: &str, ports: Vec<i32>| Link::Wg {
            server: Server { name: ip.into(), host: ip.into(), ip: ip.into(), ..Server::default() },
            peer: WgPeer::new(
                "x",
                "k",
                vec!["10.64.0.2/32".into()],
                "p",
                &format!("{ip}:51820"),
                vec!["0.0.0.0/0".into()],
            ),
            ports,
            entries: vec![],
            port_entry: Default::default(),
            ways: Default::default(),
        };
        s.links = IndexMap::from([
            ("se".into(), wg("185.65.134.1", vec![51820, 53, 443])),
            ("ch".into(), wg("193.32.127.66", vec![51820, 53])),
            ("nl".into(), wg("194.0.0.1", vec![51820, 443])),
        ]);
        connected(&mut s, &setup);
        *s.live.tags.write().unwrap() =
            IndexMap::from([("se".into(), "r-se".into()), ("ch".into(), "r-ch".into()), ("nl".into(), "r-nl".into())]);
        let (engine, _, by_tag, servers) = s.checked_tags();
        assert_eq!(vec!["mullvad|193.32.127.66".to_string()], servers["r-ch"]);
        // Every tunnel has failed for over a minute; this is its fourth failed check.
        let now = 10_000_000;
        let mut c = Checks { slow: 1, ..Checks::default() };
        for t in by_tag.keys() {
            c.streaks.insert(t.clone(), Streak { fails: 3, since: now - 61_000, last: now - 20_000 });
        }
        let checked: IndexSet<String> = by_tag.keys().cloned().collect();
        let r = Round {
            engine,
            network: None,
            regular: false,
            checked: checked.clone(),
            down: Some(checked),
            now,
            by_tag,
            servers,
            ..Round::default()
        };
        let m = s.judge(&mut c, &r).unwrap();
        assert_eq!(vec!["ch"], m.keep.keys().collect::<Vec<_>>());
        assert_eq!(IndexSet::from(["mullvad|185.65.134.1".to_string(), "nord|194.0.0.1".to_string()]), m.avoid);
        assert_eq!(IndexSet::from(["mullvad".to_string(), "nord".to_string()]), m.providers);
        assert!(m.any_movable);
        assert_eq!(3, s.live.failing().len());
        assert!(c.holds.values().all(|h| *h == now + health::COOLDOWN));
        // Mullvad is on Automatic, with more ports: each of its dead tunnels takes the next one, and the route that moves
        // takes its step along. NordVPN has no port setting here.
        let step = ["mullvad|185.65.134.1", "mullvad|193.32.127.66", &link_picker::route_step_key(&setup.routes[0])];
        assert_eq!(step.map(|k| (k.to_string(), 1)).into_iter().collect::<IndexMap<_, _>>(), {
            let mut got = s.port_step.clone();
            got.sort_keys();
            got
        });
        let input = s.input(&setup, &s.links.clone(), &IndexSet::new(), None, false);
        let endpoint = |id: &str| match &input.links[id] {
            Link::Wg { peer, .. } => peer.endpoint.clone(),
            _ => unreachable!(),
        };
        assert_eq!(("185.65.134.1:53".to_string(), "194.0.0.1:51820".to_string()), (endpoint("se"), endpoint("nl")));
        // Another network: back to each provider's first port.
        assert!(s.new_network(Some("wlp2s0 192.168.1.1".into())));
        assert!(s.port_step.is_empty());
        assert!(!s.new_network(Some("wlp2s0 192.168.1.1".into())));
    }

    /// On the Automatic protocol a dead WireGuard tunnel tries every port and then OpenVPN TCP, pinned or not; a route
    /// that asks for WireGuard only goes on through the ports. Another network starts with WireGuard again.
    #[tokio::test]
    async fn an_automatic_route_ends_on_open_vpn_tcp() {
        use crate::providers::key_provider;
        let dir = tempfile::tempdir().unwrap();
        let mut s = session(dir.path());
        let place = |ip: &str, protocol: Option<&str>, pinned: bool| {
            let server = Server { name: ip.into(), host: ip.into(), ip: ip.into(), ..Server::default() };
            let loc = Location {
                protocol: protocol.map(String::from),
                pinned: pinned.then(|| server.clone()),
                ..Location::country("airvpn", 1, "NL", "Netherlands")
            };
            let peer = WgPeer::new(
                "x",
                "k",
                vec!["10.64.0.2/32".into()],
                "p",
                &format!("{ip}:1637"),
                vec!["0.0.0.0/0".into()],
            );
            let ports = vec![1637, 47107, 51820];
            (
                loc,
                Link::Wg {
                    server,
                    peer,
                    ports,
                    entries: vec![],
                    port_entry: Default::default(),
                    ways: Default::default(),
                },
            )
        };
        let all = [
            ("auto", place("194.0.0.1", Some("auto"), false)),
            ("pin", place("194.0.0.2", Some("auto"), true)),
            ("wg", place("194.0.0.3", None, true)),
        ];
        let mut setup = Setup {
            routes: all.iter().map(|(id, (loc, _))| Route::new(id, loc.clone())).collect(),
            default_route: "auto".into(),
            apps: [("firefox", "pin"), ("mpv", "wg")].map(|(a, r)| (a.to_string(), r.to_string())).into(),
            ..Setup::default()
        };
        s.links = all.iter().map(|(id, (_, l))| (id.to_string(), l.clone())).collect();
        connected(&mut s, &setup);
        let account = |api_key: Option<&str>| {
            providers::encode(&key_provider::Account {
                api_key: api_key.map(String::from),
                device: Some("unbraid".into()),
                ..key_provider::Account::new("k", vec!["10.64.0.2/32".into()], vec![], 1637, 1320)
            })
            .unwrap()
        };
        assert!(s.store.account("airvpn", Some(&account(Some("key")))));
        *s.live.tags.write().unwrap() = all.iter().map(|(id, _)| (id.to_string(), format!("r-{id}"))).collect();
        let keys: Vec<(String, String)> =
            setup.routes.iter().map(|r| (link_picker::tcp_key(r), r.id.clone())).collect();
        let tcp = |s: &Session| -> Vec<String> {
            keys.iter().filter(|(k, _)| s.port_step.contains_key(k)).map(|(_, id)| id.clone()).collect()
        };
        let (mut c, mut now) = (Checks { slow: 1, ..Checks::default() }, 10_000_000);
        let mut dead = |s: &mut Session| {
            now += 31 * 60_000;
            let r = round(s, &mut c, now, &[], false);
            s.judge(&mut c, &r).unwrap().keep.keys().cloned().collect::<Vec<_>>()
        };
        for _ in 0..2 {
            assert_eq!((vec!["pin", "wg"], vec![]), (dead(&mut s).iter().map(String::as_str).collect(), tcp(&s)));
        }
        assert_eq!((vec!["wg".to_string()], vec!["auto".to_string(), "pin".to_string()]), (dead(&mut s), tcp(&s)));
        assert_eq!(
            (2, 3),
            (s.port_step["airvpn|194.0.0.1"], s.port_step["airvpn|194.0.0.3"]),
            "only WireGuard steps on"
        );
        assert!(s.new_network(Some("wlp2s0 192.168.1.1".into())) && tcp(&s).is_empty());

        // With one port set, there is no other port to try first.
        setup.opts = [("airvpn".to_string(), [(PORT_OPT.to_string(), "1637".to_string())].into())].into();
        connected(&mut s, &setup);
        let (mut c, now) = (Checks { slow: 1, ..Checks::default() }, now + 31 * 60_000);
        let r = Round { network: s.net.network(), ..round(&s, &mut c, now, &[], false) };
        assert_eq!(vec!["wg"], s.judge(&mut c, &r).unwrap().keep.keys().collect::<Vec<_>>());
        assert_eq!(vec!["auto", "pin"], tcp(&s));

        // A pasted config can't use OpenVPN: the ports are tried again.
        assert!(s.store.account("airvpn", Some(&account(None))));
        s.port_step.clear();
        let (mut c, now) = (Checks { slow: 1, ..Checks::default() }, now + 31 * 60_000);
        let r = Round { network: s.net.network(), ..round(&s, &mut c, now, &[], false) };
        assert!(s.judge(&mut c, &r).is_some() && tcp(&s).is_empty());

        // The window is told which Automatic routes are on OpenVPN.
        let over = |id: &str| {
            (
                id.to_string(),
                Link::Ovpn {
                    server: Server::default(),
                    profile: crate::model::OvpnProfile {
                        name: id.into(),
                        config: String::new(),
                        username: String::new(),
                        password: String::new(),
                    },
                },
            )
        };
        let links = IndexMap::from([over("auto"), ("pin".into(), s.links["pin"].clone()), over("wg")]);
        assert_eq!(IndexSet::from(["auto".to_string()]), on_tcp(&setup, &links));
    }

    /// Every tunnel in `by_tag` failed for the fourth time, over a minute, but for those in `up`.
    fn round(s: &Session, c: &mut Checks, now: i64, up: &[&str], regular: bool) -> Round {
        let (engine, _, by_tag, servers) = s.checked_tags();
        let checked: IndexSet<String> = by_tag.keys().cloned().collect();
        let down: IndexSet<String> = checked.iter().filter(|t| !up.contains(&t.as_str())).cloned().collect();
        for t in &down {
            c.streaks.insert(t.clone(), Streak { fails: 3, since: now - 61_000, last: now - 20_000 });
        }
        let (asked, failed) = (checked.clone(), down.clone());
        Round { engine, network: None, regular, asked, failed, checked, down: Some(down), now, by_tag, servers }
    }

    /// A route moved after each wait and still dead doesn't work on this network: it is said to, and no longer moved or
    /// given another port, while the others go on. That isn't said while it answers, but its moves stay spent until it
    /// goes elsewhere.
    #[tokio::test]
    async fn a_route_that_never_works_is_given_up() {
        let dir = tempfile::tempdir().unwrap();
        let mut s = session(dir.path());
        let link = |ip: &str| Link::Ovpn {
            server: Server { name: ip.into(), host: ip.into(), ip: ip.into(), ..Server::default() },
            profile: crate::model::OvpnProfile {
                name: ip.into(),
                config: String::new(),
                username: String::new(),
                password: String::new(),
            },
        };
        s.links = IndexMap::from([("nl".to_string(), link("194.0.0.1")), ("us".to_string(), link("194.0.0.2"))]);
        connected(&mut s, &base());
        *s.live.tags.write().unwrap() =
            IndexMap::from([("nl".to_string(), "r-nl".to_string()), ("us".to_string(), "r-us".to_string())]);
        let (mut c, mut now) = (Checks { slow: 1, ..Checks::default() }, 10_000_000);
        let mut waits = vec![];
        for _ in 0..5 {
            let r = round(&s, &mut c, now, &["r-us"], false);
            let m = s.judge(&mut c, &r).unwrap();
            assert_eq!((vec!["us"], true), (m.keep.keys().map(String::as_str).collect(), m.any_movable));
            waits.push((c.hold("r-nl") - now) / 60_000);
            if c.hold("r-nl") > now {
                let early = round(&s, &mut c, now + 1, &["r-us"], false);
                assert!(s.judge(&mut c, &early).is_none());
            }
            now += 31 * 60_000;
        }
        assert_eq!(vec![2, 5, 15, 30, 0], waits);
        assert!(s.live.state().stalled.is_empty());
        let r = round(&s, &mut c, now, &["r-us"], false);
        let m = s.judge(&mut c, &r).unwrap(); // only to look whether its provider removed this computer
        assert_eq!((2, false, 1), (m.keep.len(), m.any_movable, m.providers.len()));
        assert_eq!(IndexSet::from(["nl".to_string()]), s.live.state().stalled);
        // Said until it has answered three times in a row, and then only once it is dead again: an engine start of another
        // kind clears the history, not that.
        let mut said = |s: &mut Session, c: &mut Checks, up: &[&str], regular| {
            now += 31 * 60_000;
            let r = round(s, c, now, up, regular);
            let moves = s.judge(c, &r).is_some_and(|m| m.any_movable);
            (s.live.state().stalled.contains("nl"), moves)
        };
        let both = ["r-nl", "r-us"];
        assert_eq!([true, true, false, false], [(); 4].map(|_| said(&mut s, &mut c, &both, true).0));
        c.history.clear();
        assert_eq!((false, false), said(&mut s, &mut c, &both, true));
        assert_eq!((true, false), said(&mut s, &mut c, &["r-us"], false));
        // Pointed at another country, then to OpenVPN there, then at one of its servers: each starts over.
        let mut setup = base();
        let pin = Server { host: "de1.nordvpn.com".into(), ip: "194.0.0.9".into(), ..Server::default() };
        let de = Location::country("nord", 81, "DE", "Germany");
        let tcp = Location { protocol: Some("openvpn_tcp".into()), ..de.clone() };
        for loc in [de, tcp.clone(), Location { pinned: Some(pin), ..tcp }] {
            let pinned = loc.pinned.is_some();
            c.moves.insert("r-nl".into(), Moves { count: 6, hold: i64::MAX });
            c.holds.insert("r-nl".into(), i64::MAX);
            setup.routes.iter_mut().find(|r| r.id == "nl").unwrap().loc = loc;
            *s.live.running.write().unwrap() = Some(setup.clone());
            assert_eq!((false, !pinned), said(&mut s, &mut c, &["r-us"], false));
            assert_eq!(usize::from(!pinned), c.moves.get("r-nl").map_or(0, |m| m.count));
        }
    }

    /// A provider's route isn't moved, nor its moves spent, while the route it goes through first fails, a FortiGate whose
    /// own internet check is off too: nothing is said of that one. Once the first answers, the second gets the time any
    /// other has before it moves.
    #[tokio::test]
    async fn a_route_isnt_moved_for_its_first_one() {
        let dir = tempfile::tempdir().unwrap();
        let mut s = session(dir.path());
        let office = Route { forti: Some(FortiProfile::default()), ..Route::new("office", Location::default()) };
        let mut setup = Setup { routes: vec![base().routes[0].clone(), office], ..base() };
        setup.apps.clear();
        let forti = Link::Forti { server: Server::default(), profile: FortiProfile::default() };
        s.links = IndexMap::from([("nl".to_string(), disguisable("194.0.0.1")), ("office".to_string(), forti)]);
        *s.live.tags.write().unwrap() =
            IndexMap::from([("nl".to_string(), "r-nl".to_string()), ("office".to_string(), "r-office".to_string())]);
        connected(&mut s, &setup);
        assert_eq!(vec!["r-nl"], s.checked_tags().2.keys().collect::<Vec<_>>(), "its check is off");
        setup.routes[0].via = Some("office".into());
        connected(&mut s, &setup);

        let (mut c, now) = (Checks { slow: 1, ..Checks::default() }, 10_000_000);
        let r = round(&s, &mut c, now, &[], true);
        assert_eq!(2, r.checked.len());
        c.streaks.remove("r-office"); // it failed for the first time only now
        assert!(s.judge(&mut c, &r).is_none());
        assert!(c.moves.is_empty());
        assert!(s.live.state().not_answering.is_empty() && s.live.state().stalled.is_empty());
        let counted =
            |c: &Checks| (c.streaks.get("r-nl").map_or(0, |s| s.fails), c.history.get("r-nl").map_or(0, Vec::len));
        assert_eq!(((0, 0), true), (counted(&c), s.live.failing.read().unwrap().is_empty()), "nor its server blamed");
        // Checked on its own between two rounds, it still waits: the first hasn't answered since.
        let nl = || IndexSet::from(["r-nl".to_string()]);
        let r = Round { now: now + health::QUICK, regular: false, checked: nl(), down: Some(nl()), ..r };
        assert!(s.judge(&mut c, &r).is_none());
        assert_eq!((0, 0), counted(&c));
        // The first is back before the second.
        let checked = r.by_tag.keys().cloned().collect();
        let r = Round { now: now + health::COOLDOWN, regular: true, checked, ..r };
        assert!(s.judge(&mut c, &r).is_none());
        assert_eq!((1, 1), counted(&c));

        let r = round(&s, &mut c, now + 2 * health::COOLDOWN, &["r-office"], true);
        let m = s.judge(&mut c, &r).unwrap();
        assert_eq!((vec!["office"], true), (m.keep.keys().map(String::as_str).collect(), m.any_movable));
        assert_eq!(1, c.moves["r-nl"].count);
    }

    /// A route given up on is no longer said to be as soon as it is pointed elsewhere, before any check. Neither route has
    /// a tunnel here, so the config stays the same and no engine is asked.
    #[tokio::test]
    async fn a_new_place_takes_the_warning_back() {
        let dir = tempfile::tempdir().unwrap();
        let mut s = session(dir.path());
        let mut setup = base();
        let refused = |id: &str| (id.to_string(), Error::Auth { message: "Sign in".into(), url: None });
        let picked = Picked {
            links: IndexMap::new(),
            remember: IndexMap::new(),
            blocked: ["nl", "us"].iter().map(|id| refused(id)).collect(),
        };
        let blocked = picked.blocked.keys().cloned().collect();
        s.last_good = Some(compile(&s.input(&setup, &picked.links, &blocked, None, false), &s.own).await.unwrap());
        connected(&mut s, &setup);
        s.live.state.send_modify(|v| v.stalled = IndexSet::from(["nl".to_string(), "us".to_string()]));
        setup.routes[0].loc = Location::country("nord", 81, "DE", "Germany");
        s.apply(&setup, &picked, &IndexMap::new()).await.unwrap();
        assert_eq!(IndexSet::from(["us".to_string()]), s.live.state().stalled);
    }

    /// An own server meant to reach the internet is said not to answer once it is dead, until it answers, is no longer
    /// checked or the engine restarts; it is never moved. One for a private network only, as a FortiGate is unless the
    /// user says otherwise, isn't checked at all.
    #[tokio::test]
    async fn own_servers_that_stop_answering_are_said() {
        let dir = tempfile::tempdir().unwrap();
        let mut s = session(dir.path());
        let forti = |check| Route {
            forti: Some(FortiProfile { name: "Office".into(), ..FortiProfile::default() }),
            check_internet: check,
            ..Route::new("office", Location::default())
        };
        let ss = SsProfile {
            name: "Own".into(),
            server: "h.example".into(),
            port: 8388,
            method: "aes-256-gcm".into(),
            password: "pw".into(),
            plugin: None,
            plugin_opts: None,
        };
        let own = Route { ss: Some(ss.clone()), ..Route::new("own", Location::default()) };
        let with = |own: &Route, check| Setup {
            routes: vec![own.clone(), forti(check)],
            default_route: "own".into(),
            apps: [("outlook".to_string(), "office".to_string())].into_iter().collect(),
            ..Setup::default()
        };
        let server = Server::default;
        s.links = IndexMap::from([
            ("own".to_string(), Link::Ss { server: server(), profile: ss }),
            ("office".to_string(), Link::Forti { server: server(), profile: FortiProfile::default() }),
        ]);
        *s.live.tags.write().unwrap() =
            IndexMap::from([("own".to_string(), "r-own".to_string()), ("office".to_string(), "r-office".to_string())]);
        connected(&mut s, &with(&own, None));
        assert_eq!(vec!["r-own"], s.checked_tags().2.keys().collect::<Vec<_>>());
        connected(&mut s, &with(&own, Some(true)));
        let mut c = Checks { slow: 1, ..Checks::default() };
        let said = |s: &Session| s.live.state().not_answering.iter().cloned().collect::<Vec<_>>();
        let r = round(&s, &mut c, 10_000_000, &[], true);
        assert!(r.servers.is_empty());
        assert!(s.judge(&mut c, &r).is_none());
        assert_eq!((vec!["own".to_string(), "office".into()], 0), (said(&s), c.moves.len()));
        assert!(s.live.state().dropping.is_empty() && s.live.state().stalled.is_empty());
        let r = round(&s, &mut c, 10_060_000, &["r-own"], true);
        s.judge(&mut c, &r);
        assert_eq!(vec!["office"], said(&s));
        // Nothing goes through it now: not asked.
        s.live.state.send_modify(|v| v.proxies = [("office".to_string(), "why".to_string())].into());
        assert_eq!(vec!["r-own"], s.checked_tags().2.keys().collect::<Vec<_>>());
        assert!(s.live.state().silent(&s.live.running().unwrap().routes[1]));
        s.live.state.send_modify(|v| v.proxies.clear());
        // Switched off for it a moment ago, though the engine doesn't know yet.
        s.store.update(|_| with(&own, None));
        let r = round(&s, &mut c, 10_120_000, &["r-own"], true);
        s.judge(&mut c, &r);
        assert!(said(&s).is_empty());
    }

    /// A tunnel to Mullvad server `ip`, in its disguise through the first of three hops.
    fn through_shadowsocks(ip: &str) -> Link {
        let mut l = disguisable(ip);
        if let Link::Wg { ways, ports, .. } = &mut l {
            let hop = |port| SsHop {
                server: "45.142.26.12".into(),
                port,
                method: "aes-256-gcm".into(),
                password: "mullvad".into(),
            };
            *ports = vec![51820, 53];
            ways.ss_candidates = [51900, 51901, 51902].map(hop).into();
            ways.ss = ways.ss_candidates.first().cloned();
        }
        l
    }

    fn hop_of(l: &Link) -> (i32, bool) {
        let Link::Wg { ways, .. } = l else { panic!("not WireGuard") };
        (ways.ss.as_ref().unwrap().port, ways.ss_unproven)
    }

    fn mullvad_setup(pinned: bool) -> Setup {
        let server = through_shadowsocks("45.142.26.2").server().clone();
        let loc = Location { pinned: pinned.then_some(server), ..Location::of("mullvad") };
        Setup {
            routes: vec![Route::new("mv", loc)],
            default_route: "mv".into(),
            opts: [("mullvad".into(), [("disguise".into(), "shadowsocks".into())].into())].into(),
            ..Setup::default()
        }
    }

    /// A pinned tunnel in Mullvad's disguise that stops answering stays on its server and tries its other hops, each once,
    /// until it holds, goes elsewhere or the network changes; none of that is a move. An unpinned one moves instead.
    #[tokio::test]
    async fn a_pinned_disguised_tunnel_tries_its_other_hops() {
        let dir = tempfile::tempdir().unwrap();
        let mut s = session(dir.path());
        let setup = mullvad_setup(true);
        connected(&mut s, &setup);
        s.links = [("mv".to_string(), through_shadowsocks("45.142.26.2"))].into();
        *s.live.tags.write().unwrap() = [("mv".to_string(), "r-mv".to_string())].into();
        let mut c = Checks { slow: 1, ..Checks::default() };
        let mut now = 10_000_000;
        let mut fails = |s: &mut Session, c: &mut Checks| {
            now += health::COOLDOWN;
            let r = round(s, c, now, &[], false);
            let m = s.judge(c, &r).unwrap();
            assert!(m.avoid.is_empty() && c.moves.is_empty() && s.live.state().stalled.is_empty());
            assert_eq!(
                IndexSet::from(["mullvad".to_string()]),
                m.providers,
                "a removed device is looked for each time"
            );
            (hop_of(&m.keep["mv"]), m)
        };
        let (hop, first) = fails(&mut s, &mut c);
        assert_eq!(((51901, true), true), (hop, first.any_movable));
        // The engine refused that one, so the first still runs: the next is tried, not the same one again.
        let (hop, second) = fails(&mut s, &mut c);
        assert_eq!((51902, true), hop);
        // Taken up, that tunnel is the one kept, offline too.
        let picked = s.pick_links(&setup, second.keep, &IndexMap::new(), IndexSet::new(), true).await;
        assert_eq!((51902, true), hop_of(&picked.links["mv"]));
        s.links = picked.links;
        // None is left: it stays as it is, and is only judged again after a while.
        let (hop, third) = fails(&mut s, &mut c);
        assert_eq!(((51902, true), false), (hop, third.any_movable));
        // Another network, or a tunnel that holds: from the start.
        let again = c.hops.clone();
        c.new_network();
        assert_eq!((51900, true), fails(&mut s, &mut c).0);
        c.hops = again;
        let held = Round { regular: true, ..round(&s, &mut c, now + 1, &["r-mv"], true) };
        c.history.insert("r-mv".into(), vec![true, true]);
        assert!(s.judge(&mut c, &held).is_none() && c.hops.is_empty());

        // Unpinned, it is the server that is left.
        connected(&mut s, &mullvad_setup(false));
        let r = round(&s, &mut c, now + health::COOLDOWN * 2, &[], false);
        let m = s.judge(&mut c, &r).unwrap();
        assert!(m.keep.is_empty() && m.any_movable && c.moves.len() == 1);
        assert_eq!(IndexSet::from(["mullvad|45.142.26.2".to_string()]), m.avoid);

        // On the pinned one's tunnel it goes along to the next hop, which isn't a move either.
        let mut two = setup.clone();
        two.routes.push(Route::new("too", Location::of("mullvad")));
        two.apps.insert("steam".into(), "too".into());
        connected(&mut s, &two);
        s.links = ["mv", "too"].map(|id| (id.to_string(), through_shadowsocks("45.142.26.2"))).into();
        *s.live.tags.write().unwrap() = ["mv", "too"].map(|id| (id.to_string(), "r-mv".to_string())).into();
        let mut c = Checks { slow: 1, ..Checks::default() };
        let r = round(&s, &mut c, 10_000_000, &[], false);
        let m = s.judge(&mut c, &r).unwrap();
        assert_eq!([(51901, true); 2], ["mv", "too"].map(|id| hop_of(&m.keep[id])));
        assert!(m.avoid.is_empty() && c.moves.is_empty());
    }

    /// What a round says of a hop is kept: a pinned route's failure for the next connection on that network, and one that
    /// answers for the first time with its tunnel, for the next start.
    #[tokio::test]
    async fn a_hop_that_answers_is_saved() {
        let dir = tempfile::tempdir().unwrap();
        let mut s = session(dir.path());
        let setup = mullvad_setup(true);
        connected(&mut s, &setup);
        let account =
            r#"{"account":"1234567890123456","privateKey":"k","ipv4Address":"10.64.0.2/32","deviceId":"dev-1"}"#;
        let accounts: IndexMap<String, String> = [("mullvad".to_string(), account.to_string())].into();
        assert!(s.store.account("mullvad", Some(account)));
        s.applied_accounts = accounts.clone();
        s.links = [("mv".to_string(), through_shadowsocks("45.142.26.2"))].into();
        *s.live.tags.write().unwrap() = [("mv".to_string(), "r-mv".to_string())].into();
        s.net = Arc::new(NetMonitor::on("wlan0 test"));
        let mut c = Checks { slow: 1, ..Checks::default() };
        let on = |r| Round { network: Some("wlan0 test".into()), ..r };
        let r = on(round(&s, &mut c, 10_000_000, &[], false));
        s.links = s.judge(&mut c, &r).unwrap().keep;
        let port = |all: Vec<SsHop>| all.into_iter().map(|h| h.port).collect::<Vec<_>>();
        assert_eq!(vec![51900], port(mullvad::tests::failed()));
        assert!(s.store.last_links(&accounts).is_empty());
        let r = on(round(&s, &mut c, 10_100_000, &["r-mv"], false));
        assert!(s.judge(&mut c, &r).is_none());
        assert_eq!((51901, false), hop_of(&s.links["mv"]));
        let key = link_picker::cache_key(&setup.routes[0]);
        let saved = async {
            loop {
                if let Some(l) = s.store.last_links(&accounts).swap_remove(&key) {
                    return hop_of(&l);
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        };
        assert_eq!((51901, false), tokio::time::timeout(Duration::from_secs(10), saved).await.unwrap());
        // Working again, the first one is no longer passed over.
        s.links = [("mv".to_string(), through_shadowsocks("45.142.26.2"))].into();
        let r = on(round(&s, &mut c, 10_200_000, &["r-mv"], false));
        s.judge(&mut c, &r);
        assert!(mullvad::tests::failed().is_empty());
    }

    /// A route in Mullvad's disguise is said not to answer from its first failed check until one answers; one without it
    /// only drops or stalls.
    #[tokio::test]
    async fn a_silent_disguised_tunnel_is_said() {
        let dir = tempfile::tempdir().unwrap();
        let mut s = session(dir.path());
        connected(&mut s, &mullvad_setup(false));
        s.links = [("mv".to_string(), through_shadowsocks("45.142.26.2"))].into();
        *s.live.tags.write().unwrap() = [("mv".to_string(), "r-mv".to_string())].into();
        let mut c = Checks { slow: 1, ..Checks::default() };
        let mut check = |s: &mut Session, ok: bool| {
            let (engine, _, by_tag, servers) = s.checked_tags();
            let checked: IndexSet<String> = by_tag.keys().cloned().collect();
            let down = Some(if ok { IndexSet::new() } else { checked.clone() });
            let now = c.last + 30_000;
            let r = Round { engine, regular: true, checked, down, now, by_tag, servers, ..Round::default() };
            assert!(s.judge(&mut c, &r).is_none());
            s.live.state().not_answering.len()
        };
        assert_eq!([0, 1, 0], [true, false, true].map(|ok| check(&mut s, ok)));
        let plain = Setup { opts: IndexMap::new(), ..mullvad_setup(false) };
        connected(&mut s, &plain);
        assert_eq!(0, check(&mut s, false));
    }

    /// What each route's latest check found, whether or not its server is blamed for it; a route left out of a round
    /// keeps what the one before found. An engine start says nothing of any yet.
    #[tokio::test]
    async fn each_routes_latest_check_is_known() {
        let dir = tempfile::tempdir().unwrap();
        let mut s = session(dir.path());
        connected(&mut s, &mullvad_setup(false));
        s.links = [("mv".to_string(), through_shadowsocks("45.142.26.2"))].into();
        *s.live.tags.write().unwrap() = [("mv".to_string(), "r-mv".to_string())].into();
        let mut c = Checks { slow: 1, ..Checks::default() };
        let mut found = |s: &mut Session, failed: Option<bool>| {
            let (engine, _, by_tag, servers) = s.checked_tags();
            let asked: IndexSet<String> = by_tag.keys().filter(|_| failed.is_some()).cloned().collect();
            let failed = if failed == Some(true) { asked.clone() } else { IndexSet::new() };
            let r = Round { engine, now: c.last + 30_000, asked, failed, by_tag, servers, ..Round::default() };
            assert!(s.judge(&mut c, &r).is_none(), "no server is blamed");
            let v = s.live.state();
            (v.passed.len(), v.failed.len())
        };
        assert_eq!((0, 0), found(&mut s, None));
        assert_eq!((1, 0), found(&mut s, Some(false)));
        assert_eq!((0, 1), found(&mut s, Some(true)));
        assert_eq!((0, 1), found(&mut s, None));
        assert_eq!((1, 0), found(&mut s, Some(false)));
        s.live.state.send_modify(|v| v.restarted(9));
        assert!(s.live.state().passed.is_empty());
    }

    /// Mullvad-owned servers only, turned on or with a new list that says others are: a running route on another server
    /// stops at once, and a server picked from an older list isn't installed. A pinned one goes on.
    #[tokio::test]
    async fn a_rented_server_is_left_at_once() {
        let dir = tempfile::tempdir().unwrap();
        let engine = Engine::new(&dir.path().join("engine.sock"), &dir.path().join("unbraid-engine"), dir.path());
        let (mut s, mut inbox) = session_on(dir.path(), engine);
        let setup = mullvad_setup(false);
        connected(&mut s, &setup);
        s.links = [("mv".to_string(), through_shadowsocks("45.142.26.2"))].into();
        let server = s.links["mv"].server().clone();
        let picked = || Picked { links: s.links.clone(), remember: IndexMap::new(), blocked: IndexMap::new() };
        let (none, found) = (Picked { links: IndexMap::new(), ..picked() }, picked());
        assert!(!s.cant_wait(&setup, &none));
        providers::tests::give("mullvad", "owned", "on");
        mullvad::tests::owns(Some(&[&server]));
        assert!(!s.cant_wait(&setup, &none));

        // Another list, read by whoever: the connection looks again by itself, once its tunnels don't suit it.
        let watching = tokio::spawn(watch_lists(mullvad::owned_changes(), s.me.clone()));
        let mut asks = async |s: &mut Session| {
            let mut looked = false;
            loop {
                match tokio::time::timeout(Duration::from_millis(500), inbox.recv()).await {
                    Ok(Some(Msg::Locked(f))) => {
                        f(s);
                        looked = true;
                    }
                    Ok(Some(Msg::Reload(r))) => {
                        assert!(looked && r.keep.is_none() && !r.health);
                        return true;
                    }
                    Ok(_) => panic!("another message"),
                    Err(_) => return false,
                }
            }
        };
        tokio::task::yield_now().await;
        let other = Server { ip: "45.142.26.3".into(), ..server.clone() };
        mullvad::tests::owns(Some(&[&server, &other]));
        assert!(!asks(&mut s).await);
        mullvad::tests::owns(Some(&[&other]));
        assert!(asks(&mut s).await);
        watching.abort();
        assert!(s.cant_wait(&setup, &none));
        assert!(!s.cant_wait(&mullvad_setup(true), &none));

        let asked = |s: &Session, setup: &Setup| Pending {
            generation: s.generation,
            setup: setup.clone(),
            accounts: s.store.current_accounts(),
            health: false,
            refresh: IndexSet::new(),
            pins_only: false,
        };
        let starts = s.starts;
        s.picked(asked(&s, &setup), found).await;
        assert_eq!(starts, s.starts);
        assert!(matches!(inbox.try_recv(), Ok(Msg::Reload(_))));
        mullvad::tests::owns(None);
        providers::tests::give("mullvad", "owned", "off");
    }

    /// What the checks said before stands after a sleep, when nothing else changed; an engine start or a new network
    /// takes it back, though a route a move restarted keeps the history that move was judged on.
    #[test]
    fn checks_start_again() {
        let ids = |id: &str| IndexSet::from([id.to_string()]);
        let after = |keep, same| {
            let live = Live::default();
            live.state.send_modify(|v| {
                (v.dropping, v.not_answering, v.stalled) = (ids("a"), ids("b"), ids("c"));
                (v.passed, v.failed) = (ids("a"), ids("b"));
            });
            *live.failing.write().unwrap() = ids("nord|x");
            let mut c = Checks { slow: 1, ..Checks::default() };
            c.streaks.insert("r-a".into(), Streak::default());
            c.history.insert("r-a".into(), vec![false]);
            c.moves.insert("r-a".into(), Moves::default());
            assert_eq!(1_000 + health::GRACE, c.restart(&live, 1_000, keep, same));
            assert!(c.streaks.is_empty() && live.failing().is_empty() && c.moves.len() == 1);
            let v = live.state();
            assert_eq!(1, v.stalled.len());
            assert_eq!([v.not_answering.len(); 2], [v.passed.len(), v.failed.len()]);
            (v.dropping.len(), v.not_answering.len(), c.history.len())
        };
        assert_eq!((0, 0, 0), after(false, false)); // a new network, or a start of any other kind
        assert_eq!((1, 0, 1), after(true, false)); // a move's own start
        assert_eq!((1, 1, 0), after(false, true)); // a sleep
    }

    /// NetBird's status: a sign-in it needs is noted, an accepted setup key is forgotten without a new start, and its
    /// networks and DNS rules are kept for the next one. What an earlier engine or account said changes nothing.
    #[tokio::test]
    async fn netbird_status_is_taken_in() {
        let dir = tempfile::tempdir().unwrap();
        let mut s = session(dir.path());
        let home = Home {
            netbird: true,
            nb_management_url: Some("https://nb.example.org".into()),
            nb_private_key: Some(crate::compiler::tests::KEY.into()),
            nb_setup_key: Some("first-key".into()),
            nb_new: true,
            ..Home::default()
        };
        let setup = Setup { home, ..base() };
        connected(&mut s, &setup);
        let nets = NbNets { own: Some("100.101.0.0/16".into()), routed: vec!["192.168.50.0/24".into()] };
        s.last_input = Some(Input { nb_nets: nets.clone(), ..crate::compiler::tests::input(&setup) });
        s.last_good = Some("first-key".into());
        let starts = s.starts;
        let login = r#"{"state":"failed","error":"login: denied","needs_login":true}"#;

        let ask = s.ask_netbird().unwrap();
        s.netbird(NbAsk { generation: ask.generation - 1, ..ask }, login.into()).await;
        assert!(s.live.state().nb.is_none() && !s.store.current().home.nb_refused, "an earlier engine");
        let ask = s.ask_netbird().unwrap();
        s.netbird(ask, login.into()).await;
        assert!(s.live.state().nb.unwrap().needs_login && s.store.current().home.nb_refused);
        assert_eq!(Some("first-key"), s.store.current().home.nb_setup_key.as_deref());

        let ask = s.ask_netbird().unwrap();
        s.netbird(ask, r#"{"state":"starting","registered":true}"#.into()).await;
        let saved = s.store.current().home;
        assert_eq!((None, false), (saved.nb_setup_key, saved.nb_new));
        assert_eq!(None, s.last_input.as_ref().unwrap().setup.home.nb_setup_key);
        assert!(!s.last_good.as_ref().unwrap().contains("first-key"));

        let running = r#"{"state":"running","registered":true,"network":"100.101.0.0/16","routes":["192.168.50.0/24"],
            "dns":[{"names":"corp.example","servers":["192.168.50.53:53"]}]}"#;
        let ask = s.ask_netbird().unwrap();
        s.netbird(ask, running.into()).await;
        let now = s.store.current();
        assert_eq!((false, "corp.example"), (now.home.nb_refused, now.home.nb_dns[0].names.as_str()));
        assert_eq!((nets.clone(), starts), (s.nb_map(&now), s.starts));
        s.nb_nets = None;
        assert_eq!(nets, s.nb_map(&now), "from its file, as the next start");

        // Another account: nothing of the first shows, and its networks aren't the second's.
        let late = s.ask_netbird().unwrap();
        let key = Some(OTHER_KEY.to_string());
        s.store.update(|s| Setup { home: Home { nb_private_key: key, ..s.home.clone() }, ..s.clone() });
        assert!(s.ask_netbird().is_none() && s.live.state().nb.is_none());
        s.netbird(late, running.into()).await;
        assert!(s.live.state().nb.is_none());
        assert_eq!(NbNets::default(), s.nb_map(&s.store.current()));
        assert!(s.stale_nb(s.last_input.as_ref().unwrap()));
    }

    /// Tailscale's status: its sign-in link while it waits for one, its exit nodes by name, and once signed in its
    /// tailnet's domain, kept for the next start.
    #[tokio::test]
    async fn tailscale_status_is_shown() {
        use crate::engine_api::daemon::{TailscalePeer, TailscaleUserGroup};
        let dir = tempfile::tempdir().unwrap();
        let mut s = session(dir.path());
        let peer = |host: &str, dns: &str, ip: Option<&str>, exit: bool, online: bool, id: &str| TailscalePeer {
            host_name: host.into(),
            dns_name: dns.into(),
            tailscale_i_ps: ip.map(|i| vec![i.to_string()]).unwrap_or_default(),
            exit_node_option: exit,
            online,
            stable_id: id.into(),
            ..TailscalePeer::default()
        };
        let mut peers = vec![
            peer("", "pi.tail1234.ts.net.", Some("100.64.0.6"), true, true, "nPi"),
            peer("laptop", "", Some("100.64.0.7"), false, true, "nLaptop"),
            peer("NAS", "", Some("100.64.0.5"), true, false, "nNas"),
            peer("phone", "", None, true, true, "nPhone"),
        ];
        peers[1].can_receive_files = true;
        let mut ep = TailscaleEndpointStatus {
            backend_state: "NeedsLogin".into(),
            auth_url: "https://login.tailscale.com/a/1a2b3c".into(),
            user_groups: vec![TailscaleUserGroup { peers, ..TailscaleUserGroup::default() }],
            ..TailscaleEndpointStatus::default()
        };
        s.tailscale(&ep, None).await;
        let v = s.live.state();
        assert_eq!(
            (Some("https://login.tailscale.com/a/1a2b3c"), Some("NeedsLogin")),
            (v.ts_login_url.as_deref(), v.ts_state.as_deref())
        );
        let node = |name: &str, ip: &str, online: bool, id: &str| TsNode {
            name: name.into(),
            ip: ip.into(),
            online,
            id: id.into(),
            host: name.into(),
            ..TsNode::default()
        };
        let pi =
            TsNode { dns: "pi.tail1234.ts.net".into(), host: String::new(), ..node("pi", "100.64.0.6", true, "nPi") };
        assert_eq!(vec![node("NAS", "100.64.0.5", false, "nNas"), pi], v.ts_exit_nodes);
        assert_eq!(None, v.ts_devices);
        assert!(s.ts_login_pending);
        // Files go to the devices the tailnet names, once it runs and lets this computer send them.
        assert_eq!(vec![node("laptop", "100.64.0.7", true, "nLaptop")], v.ts_targets);
        assert!(!v.ts_files);
        ep.backend_state = "Running".into();
        ep.auth_url.clear();
        ep.magic_dns_suffix = "Tail1234.ts.net.".into();
        ep.can_share_files = true;
        s.tailscale(&ep, None).await;
        let v = s.live.state();
        assert!(v.ts_files);
        assert_eq!(4, v.ts_devices.unwrap().others().count());
        assert_eq!((None, Some("tail1234.ts.net")), (v.ts_login_url.as_deref(), v.ts_suffix.as_deref()));
        assert!(!s.ts_login_pending);
        assert_eq!(Some("tail1234.ts.net".into()), s.store.ts_suffix());
    }

    /// The tailnet's DNS rules are kept as a running Tailscale reports them, the user's own ones untouched. One that asks
    /// to sign in puts them in doubt until they are reported again; one that couldn't be read changes nothing.
    #[tokio::test]
    async fn the_tailnets_rules_follow_its_reports() {
        let dir = tempfile::tempdir().unwrap();
        let mut s = session(dir.path());
        let mine = DnsRule { names: "lan".into(), server: "100.64.0.9".into(), via: "ts".into() };
        s.store.update(|_| Setup {
            home: Home { tailscale: true, ..Home::default() },
            prefs: Prefs { dns_rules: vec![mine.clone()], ..Prefs::default() },
            ..Setup::default()
        });
        let status =
            |state: &str| TailscaleEndpointStatus { backend_state: state.into(), ..TailscaleEndpointStatus::default() };
        let rules = |server: &str| {
            let routes = json!([{"domain": "corp.example", "resolvers": [{"addr": server, "tailnet": true}]}]);
            ts_dns::parse(
                &json!({"available": true, "controlURL": "https://controlplane.tailscale.com", "tailnet": "example.com",
                    "selfUser": "userid:1", "routes": routes})
                .to_string(),
            )
        };
        let kept = |s: &Session| {
            let s = s.store.current();
            assert_eq!(std::slice::from_ref(&mine), s.prefs.dns_rules);
            s.home.ts_dns.map(|c| (c.routes[0].servers[0].addr.clone(), c.confirmed))
        };
        s.tailscale(&status("Starting"), None).await;
        assert_eq!(None, kept(&s));
        for (state, reported, want) in [
            ("Running", Some("100.64.0.53"), ("100.64.0.53", true)),
            ("Running", Some("100.64.0.54"), ("100.64.0.54", true)),
            ("Running", None, ("100.64.0.54", true)),
            ("NeedsLogin", None, ("100.64.0.54", false)),
            ("Running", None, ("100.64.0.54", false)),
            ("Running", Some("100.64.0.54"), ("100.64.0.54", true)),
        ] {
            s.tailscale(&status(state), reported.and_then(rules)).await;
            assert_eq!(Some((want.0.to_string(), want.1)), kept(&s), "{state} {reported:?}");
        }
    }

    /// Once signed in, how is noted and the key the engine ran with is erased, never a newer one saved meanwhile. A link
    /// that still comes with it isn't shown.
    #[tokio::test]
    async fn the_key_goes_once_it_signed_in() {
        let status = |state: &str| TailscaleEndpointStatus {
            backend_state: state.into(),
            auth_url: "https://login.tailscale.com/a/1a2b3c".into(),
            ..TailscaleEndpointStatus::default()
        };
        // The key the engine runs with, the one saved now, the way tried, then how it signed in and the key left.
        for (ran, saved, trying, how, left) in [
            (Some("k1"), Some("k1"), Some(SignIn::Key), SignIn::Key, None),
            (Some("k1"), Some("k1"), None, SignIn::Key, None),
            (Some("k1"), Some("k2"), None, SignIn::Key, Some("k2")),
            (None, None, Some(SignIn::Browser), SignIn::Browser, None),
            (None, Some("k2"), None, SignIn::Browser, Some("k2")),
        ] {
            let dir = tempfile::tempdir().unwrap();
            let mut s = session(dir.path());
            let with = |key: Option<&str>| {
                let home = Home { tailscale: true, ts_auth_key: key.map(str::to_string), ..Home::default() };
                Setup { home, ..Setup::default() }
            };
            s.last_input = Some(s.input(&with(ran), &IndexMap::new(), &IndexSet::new(), None, false));
            s.store.update(|_| with(saved));
            s.live.ts_try.send_replace(trying);
            let key = |s: &Session| s.store.current().home.ts_auth_key;
            // No node noted: nothing to say of one.
            s.tailscale(&status("Starting"), None).await;
            assert_eq!(None, *s.store.ts_node.borrow());
            s.store.set_ts_node(Some(SignIn::Unknown));
            s.tailscale(&status("NeedsLogin"), None).await;
            assert_eq!(Some(SignIn::Listed), *s.store.ts_node.borrow());
            assert_eq!((saved, trying), (key(&s).as_deref(), *s.live.ts_try.borrow()));
            assert!(s.live.state().ts_login_url.is_some());
            s.tailscale(&status("Running"), None).await;
            assert_eq!((Some(how), None), (*s.store.ts_node.borrow(), *s.live.ts_try.borrow()));
            assert_eq!((left, None), (key(&s).as_deref(), s.live.state().ts_login_url));
        }
    }

    /// The engine's refusal of a Tailscale sign-in it can't open is told from any other.
    #[test]
    fn an_unreadable_tailscale_sign_in_says_so() {
        let said = |e: &str| match engine::<(), _>(Err(tonic::Status::unknown(e)), "It couldn't start.") {
            Err(Error::Fail(text)) => text,
            other => panic!("{other:?}"),
        };
        assert_eq!(ts_login::UNREADABLE, said("start: endpoint/tailscale[ts]: tsnet: NewLocalBackend: bad profiles"));
        assert_eq!("It couldn't start.", said("start: inbound/tun[tun]: no permission"));
    }

    /// Work that needs the VPN off runs only while it is.
    #[tokio::test]
    async fn while_stopped_runs_only_when_off() {
        let dir = tempfile::tempdir().unwrap();
        let mut s = session(dir.path());
        let (tx, rx) = oneshot::channel();
        s.on(Msg::WhileStopped(Box::pin(async move {
            let _ = tx.send(1);
        })))
        .await;
        assert_eq!(Ok(1), rx.await);
        connected(&mut s, &base());
        let (tx, rx) = oneshot::channel::<i32>();
        s.on(Msg::WhileStopped(Box::pin(async move {
            let _ = tx.send(2);
        })))
        .await;
        assert!(rx.await.is_err());
    }

    /// The newest request shows as asked until the connection has handled it, or a later one.
    #[test]
    fn asked_until_handled() {
        let live = Live::default();
        live.asked.send_replace(Some(Ask { n: 3, on: true }));
        handled(&live, 0);
        handled(&live, 2);
        assert_eq!(Some(Ask { n: 3, on: true }), *live.asked.borrow());
        handled(&live, 3);
        assert_eq!(None, *live.asked.borrow());
    }

    /// A switch is followed while connected: done once the engine runs it, put back to what the engine still runs once
    /// it refused it. Started while not connected, nothing waits.
    #[tokio::test]
    async fn switching_profiles() {
        use profiles::{Refused, look, refused, started, switching};
        let dir = tempfile::tempdir().unwrap();
        let store = test_store(dir.path());
        let home = base().save_as("Home");
        let both = home.add("Travel", false).editing(Some("Travel"), |p| Profile { default_route: "us".into(), ..p });
        store.update(|_| both.use_profile("Travel"));
        started("Travel"); // the app isn't connected
        assert_eq!(None, *switching().borrow());
        let on = |applied, refused| VpnState { phase: Phase::On, applied, refused, ..VpnState::default() };
        let h = setup_hash(&store.current());
        switching().send_replace(Some("Travel".into()));
        look(&on(1, 2), &store, Some(home.clone())).await;
        assert_eq!(Some("Travel".into()), *switching().borrow());
        look(&on(h, 0), &store, Some(home.clone())).await;
        assert_eq!((None, None), (switching().borrow().clone(), refused().borrow().clone()));
        switching().send_replace(Some("Travel".into()));
        look(&on(1, h), &store, Some(home.clone())).await;
        assert_eq!(None, *switching().borrow());
        assert_eq!(Some(Refused { to: "Travel".into(), kept: Some("Home".into()) }), *refused().borrow());
        assert_eq!(
            ("Home", "nl"),
            (store.current().profile.as_deref().unwrap(), store.current().default_route.as_str())
        );
        started("Home");
        assert_eq!(None, *refused().borrow());
    }

    // ---- on the real engine ------------------------------------------------------------------------------------------

    /// The engine's service, run as this user, ended with the test.
    struct Daemon(std::process::Child);

    impl Drop for Daemon {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    /// The real engine on `dir`'s socket, with its files in `dir`; None while it isn't built (`UNBRAID_ENGINE_BIN`).
    fn daemon(dir: &Path) -> Option<(Daemon, PathBuf)> {
        let built = PathBuf::from(concat!(env!("CARGO_MANIFEST_DIR"), "/../engine/out/unbraid-engine"));
        let bin = std::env::var_os("UNBRAID_ENGINE_BIN").map_or(built, PathBuf::from);
        if !bin.is_file() || !Path::new("/usr/bin/curl").exists() {
            eprintln!("skipped: the engine isn't built (UNBRAID_ENGINE_BIN), or no curl");
            return None;
        }
        std::fs::create_dir_all(dir).unwrap();
        let log = std::fs::File::options().create(true).append(true).open(dir.join("log")).unwrap();
        let mut run = std::process::Command::new(&bin);
        run.args(["run", "--working-directory"]).arg(dir).arg("--socket").arg(dir.join("engine.sock"));
        let daemon = Daemon(run.stdout(log.try_clone().unwrap()).stderr(log).spawn().unwrap());
        for _ in 0..200 {
            if std::os::unix::net::UnixStream::connect(dir.join("engine.sock")).is_ok() {
                return Some((daemon, bin));
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        panic!("the engine didn't start: {}", std::fs::read_to_string(dir.join("log")).unwrap_or_default());
    }

    fn free_port() -> u16 {
        std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port()
    }

    /// The published state once `f` holds of it, within half a minute.
    async fn until(live: &Live, what: &str, f: impl FnMut(&VpnState) -> bool) -> VpnState {
        let mut state = live.state.subscribe();
        match tokio::time::timeout(Duration::from_secs(30), state.wait_for(f)).await {
            Ok(v) => v.unwrap().clone(),
            Err(_) => panic!("{what}: {:?}", live.state()),
        }
    }

    #[test]
    fn tries_slow_down_and_never_stop() {
        let waits: Vec<i64> = (0..9).map(lost_wait).collect();
        assert_eq!([5_000, 15_000, 30_000, 60_000, 120_000, 300_000, 600_000, 600_000, 600_000], waits[..]);
        assert_eq!(600_000, lost_wait(usize::MAX));
    }

    /// A tunnel to `ip`, which its provider's V2Ray server can also carry.
    fn disguisable(ip: &str) -> Link {
        let server = Server { name: ip.into(), host: ip.into(), ip: ip.into(), ..Server::default() };
        let key = crate::compiler::tests::KEY;
        let all = || vec!["0.0.0.0/0".to_string()];
        let peer = WgPeer::new(
            ip,
            key,
            vec!["10.64.0.2/32".into()],
            crate::compiler::tests::PUB,
            &format!("{ip}:51820"),
            all(),
        );
        let vmess =
            crate::model::Vmess { server: ip.into(), port: 443, uuid: "00000000-0000-0000-0000-000000000000".into() };
        let ways = crate::model::Ways {
            disguise: Some(crate::model::Disguise { vmess, wg_port: 2049 }),
            ..Default::default()
        };
        Link::Wg { server, peer, ports: vec![51820, 443], entries: vec![], port_entry: Default::default(), ways }
    }

    fn asking_for_v2ray(s: &Setup) -> Setup {
        Setup { opts: [("nord".into(), [("disguise".into(), "v2ray".into())].into())].into(), ..s.clone() }
    }

    /// What must not wait for a provider's answer: a tunnel that now goes another way, and what moves onto a route that
    /// waits for the one it goes through or for its disguise.
    #[tokio::test]
    async fn a_route_that_goes_another_way_stops_at_once() {
        let dir = tempfile::tempdir().unwrap();
        let mut s = session(dir.path());
        let on = |id: &str, app: &str| Setup { apps: [(app.to_string(), id.to_string())].into(), ..base() };
        let via = |mut s: Setup, id: &str, first: Option<&str>| {
            s.routes.iter_mut().find(|r| r.id == id).unwrap().via = first.map(String::from);
            s
        };
        let was = on("us", "mpv");
        connected(&mut s, &was);
        s.links = ["nl", "us"].map(|id| (id.to_string(), disguisable("194.0.0.1"))).into();
        let mut stops = |applied: &Setup, setup: &Setup, blocked: &[&str]| {
            s.applied = Some(applied.clone());
            let waiting = |id: &&str| (id.to_string(), Error::Fail(link_picker::WAITING.into()));
            let blocked = blocked.iter().map(waiting).collect();
            s.cant_wait(setup, &Picked { links: IndexMap::new(), remember: IndexMap::new(), blocked })
        };
        assert!(!stops(&was, &was, &[]) && !stops(&was, &on("it", "mpv"), &["it"]), "waits on its old route");
        assert!(stops(&was, &via(was.clone(), "us", Some("nl")), &[]), "now through another");
        assert!(stops(&via(was.clone(), "us", Some("nl")), &was, &[]), "now straight");
        let through = via(was.clone(), "us", Some("it"));
        assert!(stops(&through, &through, &["it", "us"]), "its first route is gone");
        let through = via(on("nl", "mpv"), "it", Some("us"));
        assert!(!stops(&through, &through, &["it"]));
        assert!(stops(&through, &via(on("it", "mpv"), "it", Some("us")), &["it"]), "an app moved onto it");
        assert!(stops(&was, &asking_for_v2ray(&was), &[]), "ran without the disguise");
        let asked = asking_for_v2ray(&was);
        assert!(!stops(&asked, &asked, &[]));
        assert!(stops(&asked, &asking_for_v2ray(&on("it", "mpv")), &["it"]), "moved onto one that waits for it");
    }

    /// The first server of a provider's multi-hop found no longer offered stays so while connected, though no app uses its
    /// route; and a tunnel by multi-hop or in a disguise has no other port to try.
    #[tokio::test]
    async fn a_multi_hops_first_server_stays_gone() {
        let dir = tempfile::tempdir().unwrap();
        let mut s = session(dir.path());
        let mut setup = base();
        let pinned = Server { name: "nl1".into(), host: "nl1.example".into(), ..Server::default() };
        setup.routes[0].loc.pinned = Some(pinned);
        (setup.routes[1].via, setup.routes[1].via_native) = (Some("nl".into()), true);
        setup.default_route = "us".into();
        let gone = Error::EntryGone { message: "gone".into(), server: "nl1".into() };
        let blocked = [("us".to_string(), gone)].into();
        let accounts = IndexMap::new();
        s.note_refusals(&setup, &accounts, &Picked { links: IndexMap::new(), remember: IndexMap::new(), blocked });
        let refused = s.refused_for(&setup, &accounts);
        assert!(matches!(&refused["nl"], Error::NoLongerOffered(name) if name == "nl1"));
        assert!(!refused.contains_key("us"));

        s.links = [("us".to_string(), disguisable("194.0.0.1"))].into();
        setup.opts = [("nord".into(), [(PORT_OPT.into(), AUTO.into())].into())].into();
        assert!(s.steps(&setup, "us"));
        let mut disguised = setup.clone();
        disguised.opts["nord"].insert("disguise".into(), "v2ray".into());
        assert!(!s.steps(&disguised, "us"));
        if let Some(Link::Wg { ways, .. }) = s.links.get_mut("us") {
            ways.hop_entry = Some("194.0.0.2".into());
        }
        assert!(!s.steps(&setup, "us"));
    }

    /// A change that asks for a disguise or a Via and fails doesn't leave the plain or straight tunnel running, though the
    /// engine never let go of it: that route is blocked and the other one goes on. With the change taken back, both run
    /// again.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_failed_change_never_keeps_a_tunnel_that_shows_more() {
        let dir = tempfile::tempdir().unwrap();
        let Some((_engine, bin)) = daemon(dir.path()) else { return };
        let mut engine = Engine::new(&dir.path().join("engine.sock"), &bin, dir.path());
        // No TUN, and no packet leaves this computer.
        engine.adapt = Some(Box::new(|config| {
            let mut c: serde_json::Value = serde_json::from_str(config).unwrap();
            c["inbounds"] = serde_json::json!([]);
            c["route"]["rules"] = serde_json::json!([]);
            for e in c["endpoints"].as_array_mut().into_iter().flatten() {
                (e["peers"][0]["address"], e["peers"][0]["port"]) = ("127.0.0.1".into(), 9.into());
            }
            c.to_string()
        }));
        let store = dir.path().join("store");
        std::fs::create_dir(&store).unwrap();
        let mut s = session_on(&store, engine).0;
        let Link::Wg { peer, .. } = disguisable("194.0.0.2") else { unreachable!() };
        let own = Route { wg: Some(peer), ..Route::new("own", Location::default()) };
        let setup = Setup {
            routes: vec![base().routes[0].clone(), own],
            default_route: "nl".into(),
            apps: [("mpv".to_string(), "own".to_string())].into(),
            ..Setup::default()
        };
        connected(&mut s, &setup);
        let accounts = IndexMap::new();
        let links: IndexMap<String, Link> =
            [("nl", "194.0.0.1"), ("own", "194.0.0.2")].map(|(id, ip)| (id.to_string(), disguisable(ip))).into();
        let picked = |links: &IndexMap<String, Link>| Picked {
            links: links.clone(),
            remember: IndexMap::new(),
            blocked: IndexMap::new(),
        };
        let runs = |s: &Session| {
            let config: serde_json::Value = serde_json::from_str(s.last_good.as_ref().unwrap()).unwrap();
            let tags = config["endpoints"].as_array().unwrap().iter().map(|e| e["tag"].as_str().unwrap().to_string());
            (tags.collect::<Vec<_>>(), s.live.tags().keys().cloned().collect::<Vec<_>>())
        };
        let both = (vec!["r-nl".to_string(), "r-own".into()], vec!["nl".to_string(), "own".into()]);
        assert!(s.install(&setup, &picked(&links), &accounts, false).await);
        assert_eq!((both.clone(), false), (runs(&s), s.reduced()));

        let mut bad = links.clone();
        if let Some(Link::Wg { peer, .. }) = bad.get_mut("own") {
            peer.private_key = "x".into(); // refused before the engine hears of it
        }
        let mut through = setup.clone();
        through.routes[1].via = Some("nl".into());
        for (asked, stops, stays) in [(asking_for_v2ray(&setup), "nl", "own"), (through, "own", "nl")] {
            s.store.update(|_| asked.clone());
            let starts = s.starts;
            assert!(!s.install(&asked, &picked(&bad), &accounts, false).await);
            assert_eq!((Phase::On, starts + 1, true), (s.phase(), s.starts, s.reduced()), "{stops}");
            assert_eq!((vec![format!("r-{stays}")], vec![stays.to_string()]), runs(&s));
            assert!(s.last_input.as_ref().unwrap().blocked.contains(stops));

            s.store.update(|_| setup.clone());
            s.edited(setup.clone(), accounts.clone()).await;
            assert_eq!((both.clone(), false), (runs(&s), s.reduced()), "{stops}");
        }
    }

    /// A browser let out for a Tailscale sign-in is out only in an engine that needs it, and one taken back doesn't come
    /// back with the last good config. Turned off, Tailscale leaves a connection that goes on, and its node can go.
    #[tokio::test(flavor = "multi_thread")]
    async fn tailscale_and_a_browser_let_out_leave_a_running_engine() {
        let dir = tempfile::tempdir().unwrap();
        let Some((_engine, bin)) = daemon(dir.path()) else { return };
        let mut engine = Engine::new(&dir.path().join("engine.sock"), &bin, dir.path());
        // No TUN, and no packet leaves this computer.
        engine.adapt = Some(Box::new(|config| {
            let mut c: serde_json::Value = serde_json::from_str(config).unwrap();
            c["inbounds"] = json!([]);
            c["route"]["rules"] = json!([]);
            for e in c["endpoints"].as_array_mut().into_iter().flatten() {
                if e["type"] == "tailscale" {
                    e["control_url"] = "http://127.0.0.1:9".into();
                } else {
                    (e["peers"][0]["address"], e["peers"][0]["port"]) = ("127.0.0.1".into(), 9.into());
                }
            }
            c.to_string()
        }));
        let store = dir.path().join("store");
        std::fs::create_dir(&store).unwrap();
        let mut s = session_on(&store, engine).0;
        let exit = Route { ts_exit: Some("100.64.0.9".into()), ..Route::new("ts", Location::default()) };
        let setup = Setup {
            routes: vec![base().routes[0].clone(), exit],
            default_route: "nl".into(),
            apps: [("/x/browser".to_string(), "ts".to_string())].into(),
            home: Home { tailscale: true, ..Home::default() },
            ..Setup::default()
        };
        connected(&mut s, &setup);
        s.store.update(|_| setup.clone());
        let accounts = IndexMap::new();
        let picked = |key: Option<&str>| {
            let mut link = disguisable("194.0.0.1");
            if let (Link::Wg { peer, .. }, Some(key)) = (&mut link, key) {
                peer.private_key = key.into();
            }
            let links = [("nl".to_string(), link)].into();
            Picked { links, remember: IndexMap::new(), blocked: IndexMap::new() }
        };
        let good = picked(None);
        let out = |s: &Session| {
            let config: serde_json::Value = serde_json::from_str(s.last_good.as_ref().unwrap()).unwrap();
            let rule = |r: &serde_json::Value| *r == json!({"process_path": ["/x/browser"], "outbound": "direct"});
            (s.lets_out().is_some(), config["route"]["rules"].as_array().unwrap().iter().any(rule))
        };

        assert!(s.install(&setup, &good, &accounts, false).await);
        assert!(s.ts.is_some());
        // Blocked, an exit has no tunnel to test or count; Tailscale runs on.
        assert_eq!(Some(TS_TAG.to_string()), s.live.tag("ts"));
        let blocked = [("ts".to_string(), Error::State("blocked".into()))].into();
        assert!(s.install(&setup, &Picked { blocked, ..picked(None) }, &accounts, false).await);
        assert_eq!((None, true), (s.live.tag("ts"), s.live.tag("nl").is_some() && s.ts.is_some()));
        assert!(s.install(&setup, &good, &accounts, false).await);
        // Nothing waits for a sign-in: noted, with no rule and no new start.
        let starts = s.starts;
        s.live.let_out.send_replace(Some(LetOut::new("/x/browser".into())));
        assert!(s.install(&setup, &good, &accounts, false).await);
        assert_eq!(((true, false), starts), (out(&s), s.starts));
        s.ts_login_pending = true;
        assert!(s.install(&setup, &good, &accounts, false).await);
        assert_eq!(((true, true), starts + 1), (out(&s), s.starts));

        s.live.let_out.send_replace(None);
        assert!(s.cant_wait(&setup, &good));
        assert!(!s.install(&setup, &picked(Some("x")), &accounts, false).await, "the engine refuses that key");
        assert_eq!((Phase::On, (false, false)), (s.phase(), out(&s)));

        assert!(s.engine.forget().await.is_err(), "Tailscale runs");
        s.live.state.send_modify(|v| {
            (v.ts_state, v.ts_login_url) = (Some("NeedsLogin".into()), Some("https://x".into()));
        });
        let off =
            Setup { routes: vec![setup.routes[0].clone()], apps: IndexMap::new(), home: Home::default(), ..setup };
        s.store.update(|_| off.clone());
        assert!(s.cant_wait(&off, &good));
        assert!(s.install(&off, &good, &accounts, false).await);
        let v = s.live.state();
        assert_eq!((Phase::On, None, None), (v.phase, v.ts_state, v.ts_login_url));
        assert!(s.ts.is_none() && !s.ts_login_pending);
        s.engine.forget().await.unwrap();
        assert_eq!(Phase::On, s.phase());
    }

    /// A connection with NetBird on the real engine, with an exit that a browser uses to sign in, and its first setup and
    /// tunnels applied. NetBird's server can't be reached, and no packet leaves this computer.
    async fn on_netbird(dir: &Path) -> Option<(Daemon, Session, Setup, Picked)> {
        let (daemon, bin) = daemon(dir)?;
        let mut engine = Engine::new(&dir.join("engine.sock"), &bin, dir);
        engine.adapt = Some(Box::new(|config| {
            let mut c: serde_json::Value = serde_json::from_str(config).unwrap();
            c["inbounds"] = json!([]);
            c["route"]["rules"] = json!([]);
            for e in c["endpoints"].as_array_mut().into_iter().flatten() {
                if e["type"] == "netbird" {
                    e["management_url"] = "https://127.0.0.1:9".into();
                } else {
                    (e["peers"][0]["address"], e["peers"][0]["port"]) = ("127.0.0.1".into(), 9.into());
                }
            }
            c.to_string()
        }));
        let store = dir.join("store");
        std::fs::create_dir(&store).unwrap();
        let mut s = session_on(&store, engine).0;
        let home = Home {
            netbird: true,
            nb_management_url: Some("https://nb.example.org".into()),
            nb_private_key: Some(crate::compiler::tests::KEY.into()),
            nb_suffix_allowed: Some("mesh.example".into()),
            nb_sign_in_host: Some("login.example.org".into()),
            nb_sign_in_app: Some("/x/browser".into()),
            ..Home::default()
        };
        let filter = crate::model::Filter {
            id: Some(crate::model::OWN.into()),
            value: "192.168.50.53".into(),
            routes: true,
            ..Default::default()
        };
        let exit = Route { nb_exit: Some("exit-home".into()), ..Route::new("nb", Location::default()) };
        let setup = Setup {
            routes: vec![base().routes[0].clone(), exit],
            default_route: "nl".into(),
            apps: [("/x/browser".to_string(), "nb".to_string())].into(),
            prefs: Prefs { filter, ..Prefs::default() },
            home,
            ..Setup::default()
        };
        connected(&mut s, &setup);
        s.nb_nets = Some((setup.home.nb_account().unwrap(), behind(&["192.168.50.0/24"])));
        let exit = Link::Nb { server: Server { host: "exit-home".into(), ..Server::default() } };
        let links = [("nl".to_string(), disguisable("194.0.0.1")), ("nb".to_string(), exit)].into();
        let good = Picked { links, remember: IndexMap::new(), blocked: IndexMap::new() };
        assert!(s.install(&setup, &good, &IndexMap::new(), false).await);
        Some((daemon, s, setup, good))
    }

    fn behind(routed: &[&str]) -> NbNets {
        NbNets { own: Some("100.101.0.0/16".into()), routed: routed.iter().map(|n| n.to_string()).collect() }
    }

    /// The key of another NetBird sign-in.
    const OTHER_KEY: &str = "QkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkI=";

    /// A change the engine refuses brings back what ran, but not what was taken back from NetBird since: an account signed
    /// out of or replaced, a domain it may no longer answer, and the way around its exit to a sign-in page that is closed.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_failed_change_gives_netbird_nothing_back() {
        let dir = tempfile::tempdir().unwrap();
        let Some((_engine, mut s, setup, good)) = on_netbird(dir.path()).await else { return };
        let accounts = IndexMap::new();
        // Whether NetBird runs, answers that domain, and lets the page and the browser past its exit.
        let runs = |s: &Session| {
            let text = s.last_good.as_ref().unwrap();
            let config: serde_json::Value = serde_json::from_str(text).unwrap();
            let out = json!({"process_path": ["/x/browser"], "outbound": "direct"});
            let browser = config["route"]["rules"].as_array().unwrap().contains(&out);
            let has = |t: &str| text.contains(t);
            [has(r#""type":"netbird""#), has("mesh.example"), has("login.example.org"), browser]
        };
        assert_eq!([true; 4], runs(&s));
        let mut bad = Picked { links: good.links.clone(), remember: IndexMap::new(), blocked: IndexMap::new() };
        if let Some(Link::Wg { peer, .. }) = bad.links.get_mut("nl") {
            peer.private_key = "x".into(); // refused before the engine hears of it
        }
        let h = &setup.home;
        for (what, home, want) in [
            ("signed out", h.clone().without_netbird(), [false; 4]),
            ("replaced", Home { nb_private_key: Some(OTHER_KEY.into()), ..h.clone() }, [false; 4]),
            ("domain", Home { nb_suffix_allowed: None, ..h.clone() }, [true, false, true, true]),
            ("page", Home { nb_sign_in_host: None, nb_sign_in_app: None, ..h.clone() }, [true, true, false, false]),
        ] {
            let changed = Setup { home, ..setup.clone() };
            s.store.update(|_| changed.clone());
            let starts = s.starts;
            assert!(!s.install(&changed, &bad, &accounts, false).await, "{what}");
            assert_eq!((Phase::On, starts + 1, want), (s.phase(), s.starts, runs(&s)), "{what}");
            assert_eq!(!want[0], s.last_input.as_ref().unwrap().blocked.contains("nb"), "{what}: its exit waits");
            s.store.update(|_| setup.clone());
            assert!(s.install(&setup, &good, &accounts, false).await, "{what}");
            assert_eq!([true; 4], runs(&s), "{what}");
        }

        // Networks that changed meanwhile come with it. The filter's server behind one that is gone stays NetBird's.
        s.nb_nets = Some((h.nb_account().unwrap(), behind(&["192.168.60.0/24"])));
        assert!(!s.install(&setup, &bad, &accounts, false).await);
        assert_eq!(behind(&["192.168.60.0/24"]), s.last_input.as_ref().unwrap().nb_nets);
        let config: serde_json::Value = serde_json::from_str(s.last_good.as_ref().unwrap()).unwrap();
        let filters: Vec<_> = config["dns"]["servers"].as_array().unwrap().iter().collect();
        let filters: Vec<_> = filters.into_iter().filter(|d| d["server"] == "192.168.50.53").collect();
        assert!(!filters.is_empty() && filters.iter().all(|d| d["detour"] == NB_TAG), "{filters:?}");
    }

    /// New networks reach the engine, and a new browser sign-in starts it again though its config is the same: NetBird's
    /// client gave up on the last one. The same answer or sign-in once more doesn't.
    #[tokio::test(flavor = "multi_thread")]
    async fn new_networks_and_sign_ins_of_netbird_start_the_engine_again() {
        let dir = tempfile::tempdir().unwrap();
        let Some((_engine, mut s, setup, good)) = on_netbird(dir.path()).await else { return };
        let status = r#"{"state":"running","registered":true,"network":"100.101.0.0/16","routes":["192.168.60.0/24"]}"#;
        let starts = s.starts;
        for _ in 0..2 {
            let ask = s.ask_netbird().unwrap();
            s.netbird(ask, status.into()).await;
            assert_eq!((Phase::On, starts + 1), (s.phase(), s.starts));
            assert_eq!(behind(&["192.168.60.0/24"]), s.last_input.as_ref().unwrap().nb_nets);
        }
        assert!(s.last_good.as_ref().unwrap().contains("192.168.60.0/24"));

        let mut again = s.store.current();
        assert_eq!(setup.home.nb_browser_sign_in, again.home.nb_browser_sign_in);
        again.home.nb_browser_sign_in = Some(1_800_000_000);
        s.store.update(|_| again.clone());
        for _ in 0..2 {
            assert!(s.install(&again, &good, &IndexMap::new(), false).await);
            assert_eq!(starts + 2, s.starts);
        }
    }

    /// NetBird signed out of, replaced or reaching other networks is applied at once, not when a slow provider answers.
    #[tokio::test]
    async fn changes_to_netbird_wait_for_no_provider() {
        let dir = tempfile::tempdir().unwrap();
        let mut s = session(dir.path());
        let home = Home {
            netbird: true,
            nb_management_url: Some("https://nb.example.org".into()),
            nb_private_key: Some(crate::compiler::tests::KEY.into()),
            ..Home::default()
        };
        let account = home.nb_account().unwrap();
        let setup = Setup { home, ..base() };
        connected(&mut s, &setup);
        s.nb_nets = Some((account.clone(), behind(&[])));
        s.last_input = Some(Input { nb_nets: behind(&[]), ..crate::compiler::tests::input(&setup) });
        let ready = Picked { links: IndexMap::new(), remember: IndexMap::new(), blocked: IndexMap::new() };
        assert!(!s.cant_wait(&setup, &ready));
        let other = Home { nb_private_key: Some(OTHER_KEY.into()), ..setup.home.clone() };
        for home in [setup.home.clone().without_netbird(), other] {
            let changed = Setup { home, ..setup.clone() };
            s.store.update(|_| changed.clone());
            assert!(s.cant_wait(&changed, &ready));
        }
        s.store.update(|_| setup.clone());
        assert!(!s.cant_wait(&setup, &ready));
        s.nb_nets = Some((account, behind(&["192.168.60.0/24"])));
        assert!(s.cant_wait(&setup, &ready));
    }

    /// Signed in, or waiting only for an approval, the browser goes back; while it still has to sign in it stays out.
    #[tokio::test]
    async fn signing_in_ends_the_browsers_way_out() {
        let dir = tempfile::tempdir().unwrap();
        let mut s = session(dir.path());
        for (state, stays) in
            [("NeedsLogin", true), ("Starting", true), ("NeedsMachineAuth", false), ("Running", false)]
        {
            s.live.let_out.send_replace(Some(LetOut::new("com.b".into())));
            let status = TailscaleEndpointStatus { backend_state: state.into(), ..Default::default() };
            s.tailscale(&status, None).await;
            assert_eq!(stays, s.live.let_out.borrow().is_some(), "{state}");
        }
        s.live.let_out.send_replace(Some(LetOut { app: "com.b".into(), until: 0 }));
        assert_eq!(None, s.let_out_now(), "its time is over");
        // A status from before the engine started without Tailscale says nothing any more.
        let late = TailscaleEndpointStatus { backend_state: "NeedsLogin".into(), ..Default::default() };
        s.live.state.send_modify(|v| v.ts_state = None);
        s.on(Msg::Tailscale(s.session, Box::new(late), None)).await;
        assert_eq!(None, s.live.state().ts_state);
        s.stop_engine(false).await;
        assert_eq!(None, *s.live.let_out.borrow());
    }

    /// Proton's third-party list turned off: a tunnel to one of its servers can't wait for another, and isn't started again
    /// when the change fails; nor is what goes through it. The config's own server goes on. A route that waits for Proton's
    /// own list has the connection look again when one arrives.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_list_taken_back_stops_its_tunnels() {
        use proton::tests::{conf, on_list, own, signed};
        let dir = tempfile::tempdir().unwrap();
        let (mut s, mut inbox) =
            session_on(dir.path(), Engine::new(&dir.path().join("engine.sock"), &dir.path().join("none"), dir.path()));
        let p = &proton::PROTON;
        let (on, id) = (signed(p, &conf("1.1.1.1:51820", "DE#1"), true), "proton");
        let off = proton::with_catalogue(&on, false).unwrap();
        let listed = on_list(Location { country_code: Some("DE".into()), ..Location::of(id) }, proton::CATALOGUE);
        let mut setup = Setup {
            routes: vec![
                Route::new("listed", listed.clone()),
                Route { via: Some("listed".into()), ..Route::new("through", Location::of("nord")) },
                Route::new("own", own(p)),
            ],
            default_route: "through".into(),
            apps: [("mpv".to_string(), "own".to_string())].into(),
            ..Setup::default()
        };
        connected(&mut s, &setup);
        s.store.account(id, Some(&on));
        let accounts = s.store.current_accounts();
        let file = providers::get(id).unwrap().connect(&own(p), &on).unwrap();
        let mut found = file.clone();
        if let Link::Wg { server, peer, .. } = &mut found {
            (server.name, server.host, server.ip) = ("DE#2".into(), "x.protonvpn.net".into(), "1.1.1.2".into());
            (peer.name, peer.endpoint) = ("DE#2".into(), "1.1.1.2:51820".into());
        }
        s.links = [("listed", found), ("through", disguisable("194.0.0.1")), ("own", file)]
            .map(|(id, l)| (id.to_string(), l))
            .into();
        let ran = s.input(&setup, &s.links, &IndexSet::new(), None, false);
        let none = Picked { links: IndexMap::new(), remember: IndexMap::new(), blocked: IndexMap::new() };
        assert!(s.taken_back(&ran).is_empty() && !s.cant_wait(&setup, &none));
        assert!(link_picker::still_suits(&setup, &s.links, &accounts, &providers::get));
        s.store.account(id, Some(&off));
        assert_eq!(IndexSet::from(["listed".to_string(), "through".into()]), s.taken_back(&ran));
        assert!(s.cant_wait(&setup, &none));

        // Nothing here waits for Proton's own list, then a route does.
        s.store.account(id, Some(&on));
        let watching = tokio::spawn(watch_lists(proton_directory::changes(), s.me.clone()));
        let mut asks = async |s: &mut Session| {
            tokio::task::yield_now().await;
            loop {
                proton_directory::tests::tick();
                match tokio::time::timeout(Duration::from_millis(300), inbox.recv()).await {
                    Ok(Some(Msg::Locked(f))) => {
                        f(s);
                        if let Ok(Some(m)) = tokio::time::timeout(Duration::from_millis(300), inbox.recv()).await {
                            return matches!(m, Msg::Reload(_));
                        }
                        return false;
                    }
                    Ok(_) => panic!("another message"),
                    Err(_) => {}
                }
            }
        };
        assert!(!asks(&mut s).await);
        setup.routes[0].loc.group = Some(proton::DIRECT.into());
        s.applied = Some(setup);
        s.links.shift_remove("listed");
        assert!(asks(&mut s).await);
        watching.abort();
    }

    /// The engine restarted under connected apps, as an update of its package does, gone for longer, on a full disk,
    /// unable to start any setup, and handed to another user. Two programs (copies of curl) fetch the address a web
    /// server sees them come from: one on the default route, a Shadowsocks exit leaving from 127.0.0.2, one on Direct,
    /// from 127.0.0.1. A local proxy stands in for the TUN.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_restarted_engine_is_connected_again() {
        use std::io::{Read, Write};
        use std::os::unix::fs::PermissionsExt;
        let tmp = tempfile::tempdir().unwrap();
        let dir = |n: &str| tmp.path().join(n);
        let Some((_exit, bin)) = daemon(&dir("exit")) else { return };
        let (exit_port, proxy) = (free_port(), free_port());
        let exit = Engine::new(&dir("exit").join("engine.sock"), &bin, &dir("exit"));
        let routing = serde_json::json!({
            "inbounds": [{"type": "shadowsocks", "listen": "127.0.0.1", "listen_port": exit_port, "method": "aes-128-gcm", "password": "one"}],
            "outbounds": [{"type": "direct", "inet4_bind_address": "127.0.0.2"}],
        });
        exit.start(&routing.to_string()).await.unwrap();
        let web = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/", web.local_addr().unwrap());
        std::thread::spawn(move || {
            for mut s in web.incoming().flatten() {
                let _ = s.read(&mut [0; 4096]);
                let ip = s.peer_addr().map(|a| a.ip().to_string()).unwrap_or_default();
                let _ = write!(s, "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{ip}", ip.len());
            }
        });
        let [routed, direct] = ["routed", "direct"].map(dir);
        for c in [&routed, &direct] {
            std::fs::copy("/usr/bin/curl", c).unwrap();
        }
        // Where the server sees both come from, off this thread: "" when refused.
        let seen = async || {
            let (url, curls) = (url.clone(), [routed.clone(), direct.clone()]);
            blocking(move || {
                curls.map(|curl| {
                    let args = ["-s", "--max-time", "5", "--proxy", &format!("socks5://127.0.0.1:{proxy}"), &url];
                    let out = std::process::Command::new(curl).args(args).output().unwrap();
                    String::from_utf8_lossy(&out.stdout).into_owned()
                })
            })
            .await
        };
        let both = ["127.0.0.2".to_string(), "127.0.0.1".to_string()];

        let mut service = daemon(&dir("engine")).unwrap().0;
        let restart = |service: &mut Daemon, meanwhile: &dyn Fn()| {
            let _ = service.0.kill();
            let _ = service.0.wait();
            meanwhile();
            *service = daemon(&dir("engine")).unwrap().0;
        };
        // While `broken`, a config with the exit in it starts nothing: it wants an address this computer doesn't have.
        let broken: &'static AtomicBool = Box::leak(Box::default());
        let mut engine = Engine::new(&dir("engine").join("engine.sock"), &bin, &dir("engine"));
        engine.adapt = Some(Box::new(move |config| {
            let mut c: serde_json::Value = serde_json::from_str(config).unwrap();
            let has_exit = c["outbounds"].as_array().unwrap().iter().any(|o| o["type"] == "shadowsocks");
            let listen = if has_exit && broken.load(Ordering::SeqCst) { "192.0.2.1" } else { "127.0.0.1" };
            for i in c["inbounds"].as_array_mut().unwrap().iter_mut().filter(|i| i["type"] == "tun") {
                *i = serde_json::json!({"type": "mixed", "tag": "tun", "listen": listen, "listen_port": proxy});
            }
            c.to_string()
        }));
        let store = tmp.path().join("store");
        std::fs::create_dir(&store).unwrap();
        let (mut s, inbox) = session_on(&store, engine);
        let ss = SsProfile {
            name: "Exit".into(),
            server: "127.0.0.1".into(),
            port: exit_port.into(),
            method: "aes-128-gcm".into(),
            password: "one".into(),
            plugin: None,
            plugin_opts: None,
        };
        let setup = Setup {
            routes: vec![Route { ss: Some(ss), ..Route::new("a", Location::default()) }],
            default_route: "a".into(),
            apps: [(direct.to_string_lossy().into_owned(), DIRECT.to_string())].into_iter().collect(),
            ..Setup::default()
        };
        s.store.update(|_| setup.clone());
        let (live, me, store) = (s.live, s.me.clone(), s.store.clone());
        s.connect().await;
        assert_eq!((Phase::On, None, 1), (s.phase(), live.state().error, live.state().engine));
        assert_eq!(both, seen().await);
        let block = store.fake_block();
        tokio::spawn(s.run(inbox));
        // As if it had been up for more than a minute.
        let long = || locked(&me, |s| s.started -= STEADY);

        // Restarted: what ran runs again, on fresh stand-in addresses. So does a move to fresh ones.
        long().await;
        restart(&mut service, &|| ());
        let v = until(live, "restarted", |v| v.engine == 2).await;
        assert_eq!((Phase::On, None, both.clone()), (v.phase, v.error, seen().await));
        me.send(Msg::Rotate(2)).unwrap();
        until(live, "moved to the next block", |v| v.engine == 3).await;
        assert_eq!((both.clone(), (block + 2) % 8), (seen().await, store.fake_block()));

        // Ended soon after that start: not started again at once, with apps offline until it is.
        restart(&mut service, &|| ());
        until(live, "ended soon", |v| v.offline).await;
        until(live, "tried again after a while", |v| v.phase == Phase::On).await;

        // Gone for longer: said, and connected again as soon as it is back, not only when the next try is due.
        long().await;
        restart(&mut service, &|| {
            let gone = waited(live, |v| v.phase == Phase::Connecting && v.error.is_some());
            assert!(gone.error.unwrap().ends_with(engine::MISSING));
            me.send(Msg::Locked(Box::new(|s| cancel(&mut s.retry)))).unwrap();
        });
        let v = until(live, "back", |v| v.phase == Phase::On).await;
        assert_eq!((None, both.clone()), (v.error, seen().await));

        // The next addresses can't be noted down, as on a full disk: apps are offline all the same, on none of them. A
        // try that fails for that leaves the engine as it is.
        let mode = |m| std::fs::set_permissions(dir("store"), std::fs::Permissions::from_mode(m)).unwrap();
        let block = store.fake_block();
        long().await;
        mode(0o500);
        restart(&mut service, &|| ());
        until(live, "offline on a full disk", |v| v.offline).await;
        assert_eq!([String::new(), both[1].clone()], seen().await);
        let held =
            || locked(&me, |s| (s.live.state().offline, s.last_good.as_ref()?.contains("fakeip"), s.starts).into());
        let before = held().await.flatten().unwrap();
        assert_eq!((true, false, block), (before.0, before.1, store.fake_block()));
        me.send(Msg::Reconnect).unwrap();
        assert_eq!(Some(before), held().await.flatten());
        mode(0o700);
        me.send(Msg::Reconnect).unwrap();
        until(live, "saved again", |v| v.phase == Phase::On).await;
        assert_eq!((both.clone(), (block + 1) % 8), (seen().await, store.fake_block()));

        // Neither an edit nor what ran before it starts: apps are offline, but for those on Direct. From a clean count:
        // after the failures above, the next try would come only when [`until`] gives up.
        long().await;
        broken.store(true, Ordering::SeqCst);
        store.update(|s| Setup { prefs: crate::model::Prefs { lan: !s.prefs.lan, ..s.prefs.clone() }, ..s.clone() });
        let v = until(live, "offline", |v| v.offline).await;
        assert!(v.phase == Phase::Connecting && v.error.unwrap().starts_with("Apps on a route are offline"));
        assert_eq!([String::new(), both[1].clone()], seen().await);
        assert!(live.running().is_none());
        broken.store(false, Ordering::SeqCst);
        let v = until(live, "tried again by itself", |v| v.phase == Phase::On).await;
        assert_eq!((None, both.clone()), (v.error, seen().await));
        assert_eq!(Some(store.current()), live.running());

        // Another user's by the time it is back: left to them.
        long().await;
        restart(&mut service, &|| {
            let owner = dir("engine").join("owner.json");
            let text = std::fs::read_to_string(&owner).unwrap();
            // SAFETY: getuid has no preconditions and always succeeds.
            let theirs = text.replace(&unsafe { libc::getuid() }.to_string(), "54321");
            assert_ne!(text, theirs);
            std::fs::write(&owner, theirs).unwrap();
        });
        let v = until(live, "another user's", |v| v.phase == Phase::Off).await;
        assert_eq!(Some("The unbraid engine stopped."), v.error.as_deref());
        // So is one that a waiting connection finds when its next try is due.
        let engine = locked(&me, |s| {
            s.hold = Some(Hold { why: "Connection lost.".into(), state: Held::Broken });
            s.live.state.send_modify(|v| v.phase = Phase::Connecting);
            s.engine
        });
        let engine = engine.await.unwrap();
        me.send(Msg::Reconnect).unwrap();
        let v = until(live, "still another user's", |v| v.phase == Phase::Off).await;
        assert_eq!((Some("Connection lost."), Some(false)), (v.error.as_deref(), engine.ours().await.ok()));
    }

    /// Receiving files goes off, and on again, in the engine that runs: no tunnel restarts for it. An engine started
    /// while it is off has that in its config, so only then does switching it on take another start.
    #[tokio::test(flavor = "multi_thread")]
    async fn receiving_files_switches_without_a_restart() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("engine");
        let Some((_service, bin)) = daemon(&dir) else { return };
        let (proxy, started) = (free_port(), Arc::new(Mutex::new(String::new())));
        let (mut engine, sent) = (Engine::new(&dir.join("engine.sock"), &bin, &dir), started.clone());
        engine.adapt = Some(Box::new(move |config| {
            let mut c: serde_json::Value = serde_json::from_str(config).unwrap();
            for i in c["inbounds"].as_array_mut().unwrap().iter_mut().filter(|i| i["type"] == "tun") {
                *i = serde_json::json!({"type": "mixed", "tag": "tun", "listen": "127.0.0.1", "listen_port": proxy});
            }
            *sent.lock().unwrap() = c.to_string();
            c.to_string()
        }));
        let (mut s, _inbox) = session_on(tmp.path(), engine);
        // Its control server never answers: signing in isn't what this is about.
        let home = Home {
            tailscale: true,
            ts_control_url: Some(format!("https://127.0.0.1:{}", free_port())),
            ..Home::default()
        };
        s.store.update(|_| Setup { default_route: DIRECT.into(), home: home.clone(), ..Setup::default() });
        s.connect().await;
        let now = |s: &Session| {
            let off = started.lock().unwrap().contains(r#""taildrop_receive":false"#);
            let ran = s.live.running().is_some_and(|r| r == s.store.current());
            assert_eq!((Phase::On, None, true), (s.phase(), s.live.state().error, ran));
            (s.starts, s.receiving, off)
        };
        assert_eq!((1, Some(true), false), now(&s));
        // A ping goes to the same endpoint, and says so when it finds no such device.
        let mut pings = s.engine.start_tailscale_ping(TS_TAG, "100.64.0.9").await.unwrap();
        let first = tokio::time::timeout(Duration::from_secs(5), pings.message()).await.expect("an answer at once");
        assert!(!first.unwrap().unwrap().error.is_empty());
        drop(pings);
        let switch = async |s: &mut Session, off: bool| {
            s.store.update(|v| Setup { home: Home { ts_receive_off: off, ..home.clone() }, ..v.clone() });
            s.on(Msg::Reload(Reload::default())).await;
        };
        switch(&mut s, true).await;
        assert_eq!((1, Some(false), false), now(&s));
        switch(&mut s, false).await;
        assert_eq!((1, Some(true), false), now(&s));
        switch(&mut s, true).await;
        s.on(Msg::Rotate(1)).await;
        assert_eq!((2, Some(false), true), now(&s), "started again, still off");
        switch(&mut s, false).await;
        assert_eq!((3, Some(true), false), now(&s));
        s.on(Msg::Quit(std::sync::mpsc::channel().0)).await;
    }

    // ---- Incoming connections ----

    type Meanwhile = Box<dyn FnOnce() + Send>;

    /// The engine's side of incoming connections, as [`crate::engine::Tailnet`] has it: every close makes the arms taken
    /// before it worthless.
    #[derive(Default)]
    struct WayIn {
        arm: std::sync::atomic::AtomicU64,
        opened: Mutex<Vec<TailnetInbound>>,
        open: AtomicBool,
        fails: AtomicBool,
        closed: tokio::sync::Notify,
        /// What happens just before an arm is taken, and just after.
        before: Mutex<Option<Meanwhile>>,
        after: Mutex<Option<Meanwhile>>,
    }

    impl engine::Tailnet for WayIn {
        fn next(&self) -> TailnetInboundArm {
            let run = |job: &Mutex<Option<Meanwhile>>| {
                if let Some(f) = job.lock().unwrap().take() {
                    f();
                }
            };
            run(&self.before);
            let arm = self.arm.load(Ordering::SeqCst);
            run(&self.after);
            TailnetInboundArm { arm, instance: 1 }
        }

        fn open(&self, r: TailnetInbound) -> bool {
            let takes = r.arm == self.arm.load(Ordering::SeqCst);
            if takes {
                self.open.store(true, Ordering::SeqCst);
                self.opened.lock().unwrap().push(r);
            }
            takes
        }

        fn close(&self) -> std::result::Result<(), tonic::Status> {
            if self.fails.swap(false, Ordering::SeqCst) {
                return Err(tonic::Status::deadline_exceeded("busy"));
            }
            self.arm.fetch_add(1, Ordering::SeqCst);
            self.open.store(false, Ordering::SeqCst);
            self.closed.notify_one();
            Ok(())
        }
    }

    impl WayIn {
        fn is_open(&self) -> bool {
            self.open.load(Ordering::SeqCst)
        }

        fn times(&self) -> usize {
            self.opened.lock().unwrap().len()
        }

        async fn shut(&self, what: &str) {
            let end = tokio::time::timeout(Duration::from_secs(5), async {
                while self.is_open() {
                    self.closed.notified().await;
                }
            });
            assert!(end.await.is_ok(), "{what}: still open");
        }
    }

    fn this_computer(ip: &str) -> Node {
        Node { id: "n1".into(), user: 7, ips: vec![ip.into(), "fd7a:115c:a1e0::5".into()] }
    }

    /// Tailscale's status, with incoming connections open or not.
    fn says(s: &Session, state: &str, ip: &str, open: bool) -> Msg {
        let node = this_computer(ip);
        let me = TailscalePeer { stable_id: node.id, tailscale_i_ps: node.ips, ..Default::default() };
        let status = TailscaleEndpointStatus {
            backend_state: state.into(),
            self_: Some(me),
            self_user_id: node.user,
            inbound: if open { inbound::OPEN } else { 0 },
            ..Default::default()
        };
        Msg::Tailscale(s.session, Box::new(status), None)
    }

    /// A connection that runs what is saved, with devices let in and the engine told so.
    async fn letting_in(dir: &Path) -> (Session, mpsc::UnboundedReceiver<Msg>, Arc<WayIn>) {
        let way = Arc::new(WayIn::default());
        let mut engine = Engine::new(&dir.join("engine.sock"), &dir.join("unbraid-engine"), dir);
        engine.tailnet = Some(way.clone());
        let (mut s, inbox) = session_on(dir, engine);
        let mut setup = Setup {
            routes: vec![Route::new("nl", Location::of("nord")), Route::new("us", Location::of("nord"))],
            default_route: "nl".into(),
            apps: [("mpv".to_string(), "us".to_string())].into(),
            home: Home { tailscale: true, ..Home::default() },
            ..Setup::default()
        };
        setup.profiles = vec![Profile {
            name: "Work".into(),
            default_route: "us".into(),
            apps: IndexMap::new(),
            sites: IndexMap::new(),
            added: vec![],
        }];
        (s.starts, s.ts) = (1, Some(tokio::spawn(std::future::pending())));
        connected(&mut s, &setup);
        assert!(s.store.account("nord", Some("{}")));
        s.applied_accounts = s.store.current_accounts();
        s.store.set_ts_node(Some(SignIn::Browser));
        assert!(s.store.set_incoming(true));
        s.store.incoming_node(&this_computer("100.64.0.5"));
        s.last_input = Some(Input { inbound: s.inbound_node(), ..crate::compiler::tests::input(&s.store.current()) });
        s.applied = Some(s.store.current());
        let me = s.me.clone();
        tokio::spawn(inbound::watch(s.store.clone(), s.live, s.engine, move || _ = me.send(Msg::LetIn)));
        let running = says(&s, "Running", "100.64.0.5", false);
        s.on(running).await;
        assert!(way.is_open() && way.times() == 1);
        let open = says(&s, "Running", "100.64.0.5", true);
        s.on(open).await;
        assert_eq!(Incoming::Open("100.64.0.5".into()), s.live.state().incoming);
        (s, inbox, way)
    }

    /// Everything that could change who may be reached closes incoming connections at once: here the connection's own task
    /// never gets to it. They open again only once the engine runs what is saved.
    #[tokio::test(flavor = "multi_thread")]
    async fn whatever_changes_closes_incoming_connections_at_once() {
        type End = fn(&Session);
        fn app(s: &Session, route: &str) {
            s.store.update(|v| Setup { apps: [("mpv".to_string(), route.to_string())].into(), ..v.clone() });
        }
        let ends: [(&str, End); 9] = [
            ("an app on Block", |s| app(s, BLOCK)),
            ("an app on Direct", |s| app(s, DIRECT)),
            ("the default on Block", |s| s.store.edit(|v| Setup { default_route: BLOCK.into(), ..v.clone() })),
            ("a profile", |s| _ = s.store.update(|v| v.use_profile("Work"))),
            ("a provider's sign-out", |s| _ = s.store.account("nord", None)),
            ("Tailscale's sign-out", |s| s.store.set_ts_node(None)),
            ("the switch", |s| _ = s.store.set_incoming(false)),
            ("Reach your tailnet", |s| _ = s.store.update(|v| Setup { home: Home::default(), ..v.clone() })),
            ("a stop or a pause", |s| _ = s.live.asked.send_replace(Some(Ask { n: 9, on: false }))),
        ];
        for (what, end) in ends {
            let dir = tempfile::tempdir().unwrap();
            let (mut s, mut inbox, way) = letting_in(dir.path()).await;
            end(&s);
            way.shut(what).await;
            assert!(matches!(inbox.recv().await, Some(Msg::LetIn)), "{what}");
            assert_eq!(Incoming::Shut, s.live.state().incoming, "{what}");
            // The engine still runs the setup before.
            s.on(Msg::LetIn).await;
            let shut = says(&s, "Running", "100.64.0.5", false);
            s.on(shut).await;
            assert_eq!((false, 1), (way.is_open(), way.times()), "{what}");
        }
    }

    /// One opening for each start of the engine, another one when the engine ended it or something closed it, and none
    /// while Tailscale only pauses.
    #[tokio::test(flavor = "multi_thread")]
    async fn incoming_connections_open_again() {
        let dir = tempfile::tempdir().unwrap();
        let (mut s, mut inbox, way) = letting_in(dir.path()).await;
        let r = way.opened.lock().unwrap()[0].clone();
        let node = this_computer("100.64.0.5");
        assert_eq!((node.id, node.user, node.ips, false), (r.stable_id, r.user_id, r.addresses, r.others_refused));
        let tell = async |s: &mut Session, state: &str, open: bool| {
            let m = says(s, state, "100.64.0.5", open);
            s.on(m).await;
            way.times()
        };
        assert_eq!(1, tell(&mut s, "Running", true).await);
        assert_eq!(1, tell(&mut s, "Stopped", false).await, "a pause of Tailscale's");
        assert_eq!(1, tell(&mut s, "Running", true).await);
        assert_eq!(2, tell(&mut s, "Running", false).await, "ended by the engine");
        assert_eq!(2, tell(&mut s, "Running", false).await, "a status from before it opened");
        s.starts += 1;
        assert_eq!(3, tell(&mut s, "Running", false).await, "another start");
        // A favourite closes too, and what is saved then runs.
        s.store.update(|v| Setup { favorites: vec![Location::of("nord")], ..v.clone() });
        way.shut("an edit").await;
        assert!(matches!(inbox.recv().await, Some(Msg::LetIn)));
        s.applied = Some(s.store.current());
        s.on(Msg::LetIn).await;
        assert_eq!((true, 4), (way.is_open(), way.times()));
    }

    /// A change while an opening is under way wins, whether its close comes before the opening's arm or after.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_close_during_an_opening_wins() {
        let dir = tempfile::tempdir().unwrap();
        let (mut s, _inbox, way) = letting_in(dir.path()).await;
        let (store, engine) = (s.store.clone(), way.clone());
        *way.before.lock().unwrap() = Some(Box::new(move || {
            store.update(|v| v.use_profile("Work"));
            while engine.is_open() {
                std::thread::sleep(Duration::from_millis(1));
            }
        }));
        s.starts += 1;
        s.on(Msg::LetIn).await;
        assert_eq!((false, 1), (way.is_open(), way.times()), "the engine runs the profile before");

        let dir = tempfile::tempdir().unwrap();
        let (mut s, _inbox, way) = letting_in(dir.path()).await;
        let closes = way.clone();
        *way.after.lock().unwrap() = Some(Box::new(move || _ = engine::Tailnet::close(&*closes)));
        s.starts += 1;
        s.on(Msg::LetIn).await;
        assert_eq!((false, 1), (way.is_open(), way.times()), "its arm is worthless");
    }

    /// The engine has to be started with this computer's address: asked for once for each, and none opens until it is.
    #[tokio::test(flavor = "multi_thread")]
    async fn another_address_takes_one_reload() {
        let dir = tempfile::tempdir().unwrap();
        let (mut s, mut inbox, way) = letting_in(dir.path()).await;
        for _ in 0..3 {
            let m = says(&s, "Running", "100.64.0.6", false);
            s.on(m).await;
        }
        let mut reloads = 0;
        while let Ok(Some(m)) = tokio::time::timeout(Duration::from_millis(300), inbox.recv()).await {
            reloads += i32::from(matches!(m, Msg::Reload(_)));
        }
        assert_eq!((1, 1), (reloads, way.times()));
        s.last_input.as_mut().unwrap().inbound = s.inbound_node();
        s.on(Msg::LetIn).await;
        assert_eq!("100.64.0.6", way.opened.lock().unwrap()[1].addresses[0]);
    }

    /// A close the engine didn't take is asked again, and what an earlier run of the app left open is closed as well.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_failed_close_is_tried_again() {
        let dir = tempfile::tempdir().unwrap();
        let (s, _inbox, way) = letting_in(dir.path()).await;
        way.fails.store(true, Ordering::SeqCst);
        s.store.set_incoming(false);
        way.shut("the second try").await;

        let live: &'static Live = Box::leak(Box::default());
        assert!(s.store.set_incoming(true));
        way.open.store(true, Ordering::SeqCst);
        tokio::spawn(inbound::watch(s.store.clone(), live, s.engine, || {}));
        s.store.set_incoming(false);
        way.shut("left open").await;
    }

    /// [`until`], from code that isn't async.
    fn waited(live: &Live, f: impl FnMut(&VpnState) -> bool) -> VpnState {
        tokio::task::block_in_place(|| tokio::runtime::Handle::current().block_on(until(live, "gone", f)))
    }

    // ---- Pause on trusted Wi-Fi ----

    /// The home tunnel's switch on an engine that runs `running`, with a stand-in for the engine.
    struct Pausing {
        live: &'static Live,
        store: Arc<Store>,
        told: Arc<Mutex<Vec<bool>>>,
        refuses: Arc<AtomicBool>,
        route: Arc<Mutex<&'static str>>,
        _dir: tempfile::TempDir,
    }

    impl Pausing {
        fn new(running: Setup) -> Pausing {
            let dir = tempfile::tempdir().unwrap();
            let p = Pausing {
                live: Box::leak(Box::default()),
                store: Store::new(dir.path(), Box::new(|_| Ok([5; 32]))),
                told: Arc::default(),
                refuses: Arc::default(),
                route: Arc::new(Mutex::new("wlan0")),
                _dir: dir,
            };
            // The networks trusted go with a new home tunnel, so it is there first.
            p.store.update(|_| running.clone());
            p.store.update(|_| running.clone());
            *p.live.running.write().unwrap() = Some(running);
            p.live.state.send_modify(|v| v.phase = Phase::On);
            p.starts(1);
            let (live, store, told, refuses, route) =
                (p.live, p.store.clone(), p.told.clone(), p.refuses.clone(), p.route.clone());
            let now = live.state.subscribe();
            tokio::spawn(async move {
                let turn = move |to: String| {
                    let direct = to != compiler::HOME_WG;
                    told.lock().unwrap().push(direct);
                    let known = !direct || to == format!("lan-4000{}", now.borrow().engine);
                    let no = refuses.load(Ordering::Relaxed) || !known;
                    std::future::ready(if no { Err(tonic::Status::unavailable("no engine")) } else { Ok(()) })
                };
                home_pause::follow(&store, live, move || Some(route.lock().unwrap().to_string()), turn).await
            });
            p
        }

        /// Engine `n` runs, with a probe port of its own.
        fn starts(&self, n: i32) {
            self.live.set_probe(Some((40_000 + n as u16, "pw".into())));
            self.live.state.send_modify(|v| v.engine = n);
        }

        fn joins(&self, name: &str, secure: bool) {
            let (kind, interface) = (Some(crate::model::WIFI), "wlan0".into());
            let net = networks::Net { id: name.into(), kind, name: Some(name.into()), secure, interface };
            self.live.network.send_replace(networks::Status { missing: false, net: Some(net) });
        }

        /// What the engine is told within `secs`, true for straight on the network, and where the pause is said to be then.
        async fn within(&self, secs: u64) -> (Vec<bool>, Option<String>) {
            tokio::time::sleep(Duration::from_secs(secs)).await;
            (std::mem::take(&mut *self.told.lock().unwrap()), self.live.home_paused.borrow().clone())
        }
    }

    fn with_pause() -> Setup {
        let wg = Some(crate::compiler::tests::home_peer());
        let trusted_wifi = vec!["My house".into()];
        Setup { home: Home { wg, pause_on_wifi: true, trusted_wifi, ..Home::default() }, ..base() }
    }

    /// Straight on the network on a trusted Wi-Fi only, told once; an open network of that name changes nothing.
    #[tokio::test(start_paused = true)]
    async fn the_home_tunnel_pauses_on_trusted_wifi() {
        let on = |told: &[bool]| (told.to_vec(), Some("My house".to_string()));
        let off = |told: &[bool]| (told.to_vec(), None);
        let p = Pausing::new(with_pause());
        assert_eq!(off(&[false]), p.within(10).await, "a new engine is told where it stands");
        p.joins("My house", false);
        assert_eq!(off(&[]), p.within(10).await);
        p.joins("My house", true);
        assert_eq!(on(&[true]), p.within(1).await);
        assert_eq!(on(&[]), p.within(60).await);
        p.joins("Cafe", true);
        assert_eq!(off(&[false]), p.within(1).await);
        // An engine that starts there is on the tunnel until it is told again.
        p.joins("My house", true);
        p.within(1).await;
        p.starts(2);
        assert_eq!(on(&[true]), p.within(1).await);
        // Another program's VPN takes the default route: home isn't next door for what goes out there.
        *p.route.lock().unwrap() = "tun0";
        assert_eq!(off(&[false]), p.within(4).await);
        *p.route.lock().unwrap() = "wlan0";
        assert_eq!(on(&[true]), p.within(4).await);
        // No longer trusted, and trusted again.
        p.store.update(|s| Setup { home: Home { trusted_wifi: vec![], ..s.home.clone() }, ..s.clone() });
        assert_eq!(off(&[false]), p.within(1).await);
        p.store.update(|_| with_pause());
        assert_eq!(on(&[true]), p.within(1).await);
        // Disconnected: nothing to tell and nothing paused.
        p.live.state.send_modify(|v| v.phase = Phase::Paused);
        assert_eq!(off(&[]), p.within(10).await);
    }

    /// NetworkManager losing sight of the access point for a moment changes nothing; for longer, or in another stay, on an
    /// open network or behind another VPN, the pause ends.
    #[tokio::test(start_paused = true)]
    async fn a_pause_outlasts_a_moment_without_the_wifis_name() {
        let on = |told: &[bool]| (told.to_vec(), Some("My house".to_string()));
        let off = |told: &[bool]| (told.to_vec(), None);
        let p = Pausing::new(with_pause());
        let unnamed = |id: &str| {
            p.live.network.send_modify(|s| {
                let n = s.net.as_mut().unwrap();
                (n.id, n.name, n.secure) = (id.into(), None, false);
            })
        };
        let home = async || {
            p.joins("My house", true);
            assert_eq!(Some("My house".into()), p.within(30).await.1);
        };
        home().await;
        for _ in 0..3 {
            unnamed("My house");
            assert_eq!(on(&[]), p.within(1).await);
            p.joins("My house", true);
            assert_eq!(on(&[]), p.within(10).await);
        }
        unnamed("My house");
        assert_eq!(on(&[]), p.within(1).await);
        assert_eq!(off(&[false]), p.within(2).await);
        assert_eq!(off(&[]), p.within(60).await);
        home().await;
        unnamed("another stay");
        assert_eq!(off(&[false]), p.within(1).await);
        home().await;
        p.joins("My house", false);
        assert_eq!(off(&[false]), p.within(1).await);
        home().await;
        *p.route.lock().unwrap() = "tun0";
        unnamed("My house");
        assert_eq!(off(&[false]), p.within(1).await);
    }

    /// An engine that can't be told: the pause isn't claimed before it is one, and either way it is told again until it is.
    #[tokio::test(start_paused = true)]
    async fn a_pause_is_said_once_it_is_one() {
        let p = Pausing::new(with_pause());
        p.within(1).await;
        p.refuses.store(true, Ordering::Relaxed);
        p.joins("My house", true);
        let (told, paused) = p.within(5).await;
        assert!(told.len() >= 4 && told.iter().all(|d| *d) && paused.is_none(), "{told:?} {paused:?}");
        p.refuses.store(false, Ordering::Relaxed);
        assert_eq!(Some("My house".into()), p.within(2).await.1);
        p.refuses.store(true, Ordering::Relaxed);
        p.joins("Cafe", true);
        let (told, paused) = p.within(5).await;
        assert!(told.len() >= 4 && told.iter().all(|d| !*d) && paused.is_none(), "{told:?} {paused:?}");
        p.refuses.store(false, Ordering::Relaxed);
        assert_eq!((vec![false], None), p.within(2).await);
        assert_eq!((vec![], None), p.within(20).await);
    }

    /// The engine still runs a setup without the pause, or with another home tunnel: no switch to turn there, or not this
    /// one's.
    #[tokio::test(start_paused = true)]
    async fn only_the_running_tunnel_pauses() {
        let mut without = with_pause();
        without.home.pause_on_wifi = false;
        let p = Pausing::new(without);
        p.store.update(|_| with_pause());
        p.joins("My house", true);
        assert_eq!((vec![], None), p.within(10).await);
        let mut other = with_pause();
        other.home.wg.as_mut().unwrap().public_key = "another".into();
        let p = Pausing::new(other);
        p.store.update(|_| with_pause());
        p.joins("My house", true);
        assert_eq!((vec![false], None), p.within(10).await);
    }

    /// A home tunnel that has only addresses of Tailscale's range never leaves them to the Wi-Fi: there is nothing to
    /// pause, nor a pause to show.
    #[tokio::test(start_paused = true)]
    async fn a_tunnel_of_tailscales_range_never_pauses() {
        let mut s = with_pause();
        s.home.wg.as_mut().unwrap().allowed_ips = vec!["100.64.0.0/10".into()];
        let p = Pausing::new(s);
        p.joins("My house", true);
        assert_eq!((vec![], None), p.within(10).await);
    }
}
