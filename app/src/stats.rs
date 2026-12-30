//! Local traffic statistics. Off until the user agrees; then the engine's per-connection byte counts are summed per
//! hour, day, app and exit into an app-private SQLite file. Never uploaded; no destinations kept, but for the websites
//! the user gave a route of their own, once they agreed to that too: what goes there counts under the website, not under
//! the app that opened it.
//!
//! One ordered worker thread owns all state and every write ([`Worker`]): engine callbacks, lifecycle (start, stop,
//! delete) and sessions are queued to it, so nothing needs a lock, and a callback from a stopped or deleted recording (an
//! older `generation`) is dropped. Reads run on the worker too, through [`read`].

use crate::app::store;
use crate::clock::elapsed_realtime;
use crate::compiler::{NB_TAG, PROBE, TAILNET, TS_TAG, ipv4, ts_domains};
use crate::dns_rules::{self, Rules};
use crate::engine_api::daemon::{Connection, ConnectionEvents};
use crate::error::{Error, Result};
use crate::model::{DIRECT, Route, Server, Setup};
use crate::providers::AUTO_PROTOCOL;
use crate::sqlite::{Cursor, Schema, SqliteDatabase, SqliteOpenHelper};
use crate::vpn::{self, Phase};
use crate::{apps, link_picker, log, manual, probe, speed_test};
use chrono::{DateTime, Local, TimeZone};
use indexmap::{IndexMap, IndexSet};
use rusqlite::params;
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet, VecDeque};
use std::fs;
use std::panic::AssertUnwindSafe;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicI32, Ordering};
use std::sync::{LazyLock, Mutex, MutexGuard, OnceLock, mpsc};
use std::thread;
use std::time::Duration;
use tokio::runtime::Handle;
use tokio::sync::watch;
use tokio::task::JoinHandle;

const FILE: &str = "stats.db";
pub const HOME: &str = "home";
const HOUR: i64 = 3_600_000;
const TESTS_KEPT: i32 = 100;
/// How often what is pending, and the open span's end, are saved.
const SAVE_EVERY: Duration = Duration::from_secs(25);
/// The table may exist when upgrading: 2.8.2 opens this version's file too, and calls it version 3 again.
const APP_TABLE: &str = "CREATE TABLE IF NOT EXISTS appname(pkg TEXT PRIMARY KEY, name TEXT NOT NULL) WITHOUT ROWID";
/// A test's combined run: its start (0 = tested alone) and how many exits shared the line.
const RUN_COLUMNS: &str = "grp INTEGER NOT NULL DEFAULT 0, n INTEGER NOT NULL DEFAULT 1";

/// The app's own traffic (speed tests, health checks), by the package name the earlier app recorded it under.
pub const SELF: &str = "app.unbraid";

/// The app of traffic whose user is known but not its program: the kernel's own sockets, a program already gone.
pub const OTHER: &str = "uid:";

/// Traffic of a website with a route of its own is recorded under this and its name, in place of an app.
pub const SITE: &str = "site:";

static DIR: OnceLock<PathBuf> = OnceLock::new();
/// The async runtime the engine's streams are read on ([`init`]).
static RT: OnceLock<Handle> = OnceLock::new();

type Job = Box<dyn FnOnce(&mut Worker) + Send>;

static WORKER: LazyLock<mpsc::Sender<Job>> = LazyLock::new(|| {
    let (tx, rx) = mpsc::channel::<Job>();
    thread::Builder::new()
        .name("stats".into())
        .spawn(move || {
            let mut w = Worker::new(None);
            for job in rx {
                // A job that panics is lost, never the worker.
                let _ = std::panic::catch_unwind(AssertUnwindSafe(|| job(&mut w)));
            }
        })
        .expect("start the statistics worker");
    tx
});

/// Runs `f` on the worker; failures are logged, never thrown into the app.
pub(crate) fn post(f: impl FnOnce(&mut Worker) -> Result<()> + Send + 'static) {
    let _ = WORKER.send(Box::new(move |w: &mut Worker| logged(f(w))));
}

fn logged(r: Result<()>) {
    if let Err(e) = r {
        log::w("Unbraid", &format!("stats: {}", probe::kind(&e)));
    }
}

/// Also when recording is off: what was kept goes when the consent text says, not only when Stats is used. Call it at
/// start, inside the async runtime: the engine's streams are read on it.
pub fn init(folder: &Path) {
    let _ = DIR.set(folder.to_path_buf());
    if let Ok(rt) = Handle::try_current() {
        let _ = RT.set(rt);
    }
    maintain();
    if let Some(rt) = RT.get() {
        rt.spawn(async {
            loop {
                // At most an hour: the timer stands still while the computer sleeps.
                tokio::time::sleep(until_midnight(&Local::now()).min(Duration::from_secs(3600))).await;
                maintain();
            }
        });
    }
}

/// How long until the next local day begins: a day of a clock change has 23 or 25 hours.
fn until_midnight<Tz: TimeZone>(now: &DateTime<Tz>) -> Duration {
    let tomorrow = now.date_naive().succ_opt().unwrap_or_default();
    // Where the clock skips midnight, the day begins at the first time there is.
    let start = (0..24).find_map(|h| now.timezone().from_local_datetime(&tomorrow.and_hms_opt(h, 0, 0)?).earliest());
    start.and_then(|t| (t - now.clone()).to_std().ok()).unwrap_or(Duration::from_secs(3600))
}

/// Retention, once a day: at the start, at midnight, on writes and before reads.
pub fn maintain() {
    post(Worker::maybe_prune);
}

/// Local hour and day numbers, so "today" and "Monday" match the computer's calendar.
pub fn hour_of(ms: i64) -> i64 {
    let offset = Local.timestamp_millis_opt(ms).single().map_or(0, |t| t.offset().local_minus_utc() as i64 * 1000);
    (ms + offset) / HOUR
}

pub fn day_of(ms: i64) -> i64 {
    hour_of(ms).div_euclid(24)
}

fn now_ms() -> i64 {
    chrono::Utc::now().timestamp_millis()
}

fn recording() -> bool {
    store().setup().borrow().prefs.stats
}

/// The tables, as the earlier app made and upgraded them.
struct Tables;

impl Schema for Tables {
    fn on_create(&mut self, d: &SqliteDatabase) -> Result<()> {
        for sql in [
            "CREATE TABLE hourly(h INTEGER, exit TEXT, up INTEGER, down INTEGER, PRIMARY KEY(h, exit)) WITHOUT ROWID",
            "CREATE TABLE daily(d INTEGER, app TEXT, exit TEXT, up INTEGER, down INTEGER, PRIMARY KEY(d, app, exit)) WITHOUT ROWID",
            "CREATE TABLE server(d INTEGER, exit TEXT, name TEXT, bytes INTEGER, PRIMARY KEY(d, exit, name)) WITHOUT ROWID",
            "CREATE TABLE peak(d INTEGER, exit TEXT, bps INTEGER, at INTEGER, up INTEGER NOT NULL DEFAULT 0, up_at INTEGER NOT NULL DEFAULT 0, PRIMARY KEY(d, exit)) WITHOUT ROWID",
            "CREATE TABLE span(start INTEGER PRIMARY KEY, end INTEGER, paused INTEGER)",
            "CREATE TABLE exit(id TEXT PRIMARY KEY, code TEXT, name TEXT, hue INTEGER, via TEXT)",
            APP_TABLE,
            &format!(
                "CREATE TABLE test(at INTEGER PRIMARY KEY, exit TEXT, via TEXT, server TEXT, ip TEXT, down INTEGER, up INTEGER, idle INTEGER, busy_down INTEGER, busy_up INTEGER, {RUN_COLUMNS})"
            ),
        ] {
            d.exec_sql(sql, [])?;
        }
        Ok(())
    }

    // 2: peaks keep upload apart from download (bps/at stay the download's). 3: tests remember a combined run.
    // 4: apps keep the name they had when first seen.
    fn on_upgrade(&mut self, d: &SqliteDatabase, old: i32, _new: i32) -> Result<()> {
        if old < 2 {
            d.exec_sql("ALTER TABLE peak ADD COLUMN up INTEGER NOT NULL DEFAULT 0", [])?;
            d.exec_sql("ALTER TABLE peak ADD COLUMN up_at INTEGER NOT NULL DEFAULT 0", [])?;
        }
        if old < 3 {
            for column in RUN_COLUMNS.split(", ") {
                d.exec_sql(&format!("ALTER TABLE test ADD COLUMN {column}"), [])?;
            }
        }
        if old < 4 {
            d.exec_sql(APP_TABLE, [])?;
        }
        Ok(())
    }
}

#[derive(Default)]
struct Sum {
    up: i64,
    down: i64,
}

/// What the worker thread owns: the database, the sums not yet written, the open session and the engine's streams.
pub struct Worker {
    /// None = the app's folder ([`init`]).
    dir: Option<PathBuf>,
    /// Whether statistics are on: [`recording`], but for the tests, whose process may have no store.
    recording: fn() -> bool,
    helper: Option<SqliteOpenHelper<Tables>>,
    hourly: HashMap<(i64, String), Sum>,
    daily: HashMap<(i64, String, String), Sum>,
    servers: HashMap<(i64, String, String), i64>,
    pruned_day: i64,
    sessions: Sessions,
    /// Keeps a pause's span current: while paused the engine sends no status to do it.
    pause_tick: Option<JoinHandle<()>>,
    /// Installed apps' names noted this run, by key, written with their data.
    app_labels: HashMap<String, String>,
    /// Why a query of the [`read`] under way failed: what it returned is not all there is.
    unread: Option<Error>,
    /// Bumped by every new or stopped subscription: callbacks carrying an older value are dropped.
    generation: i32,
    c: Collector,
}

/// The database in the worker's folder, opened (made or upgraded) on first use.
fn db(helper: &mut Option<SqliteOpenHelper<Tables>>, file: Option<PathBuf>) -> Result<&SqliteDatabase> {
    let file = file.ok_or_else(|| Error::State("Statistics have no folder".into()))?;
    helper.get_or_insert_with(|| SqliteOpenHelper::new(file, 4, Tables)).writable_database()
}

/// Exits keep the label they had when used, so history survives renames and removed routes.
fn label_exits(d: &SqliteDatabase, ids: impl IntoIterator<Item = String>) -> Result<()> {
    for id in ids.into_iter().collect::<IndexSet<_>>() {
        let Some(e) = lock(&LABELS).get(&id).cloned() else { continue };
        d.exec_sql("INSERT OR REPLACE INTO exit VALUES(?,?,?,?,?)", params![id, e.code, e.name, e.hue, e.via])?;
    }
    Ok(())
}

impl Worker {
    fn new(dir: Option<PathBuf>) -> Worker {
        Worker {
            dir,
            recording,
            helper: None,
            hourly: HashMap::new(),
            daily: HashMap::new(),
            servers: HashMap::new(),
            pruned_day: -1,
            sessions: Sessions::default(),
            pause_tick: None,
            app_labels: HashMap::new(),
            unread: None,
            generation: 0,
            c: Collector { count_from: i64::MAX, ..Collector::default() },
        }
    }

    fn file(&self) -> Option<PathBuf> {
        self.dir.as_deref().or(DIR.get().map(PathBuf::as_path)).map(|d| d.join(FILE))
    }

    fn db(&mut self) -> Result<&SqliteDatabase> {
        let file = self.file();
        db(&mut self.helper, file)
    }

    pub(crate) fn add(&mut self, now: i64, app: &str, exit: &str, server: Option<&str>, up: i64, down: i64) {
        if up <= 0 && down <= 0 {
            return;
        }
        let h = self.hourly.entry((hour_of(now), exit.to_string())).or_default();
        h.up += up;
        h.down += down;
        let d = day_of(now);
        let s = self.daily.entry((d, app.to_string(), exit.to_string())).or_default();
        s.up += up;
        s.down += down;
        if let Some(server) = server {
            *self.servers.entry((d, exit.to_string(), server.to_string())).or_default() += up + down;
        }
    }

    /// Pending sums and the exits' labels in one transaction (explicit conflict targets, as older SQLite needs).
    pub(crate) fn flush_now(&mut self, force: bool) -> Result<()> {
        if (!force && !(self.recording)()) || (self.hourly.is_empty() && self.daily.is_empty()) {
            return Ok(());
        }
        let file = self.file();
        let d = db(&mut self.helper, file)?;
        let (hourly, daily, servers, labels) = (&self.hourly, &self.daily, &self.servers, &self.app_labels);
        d.transaction(|d| {
            for ((h, exit), s) in hourly {
                d.exec_sql("INSERT INTO hourly VALUES(?,?,?,?) ON CONFLICT(h, exit) DO UPDATE SET up=up+excluded.up, down=down+excluded.down", params![h, exit, s.up, s.down])?;
            }
            for ((day, app, exit), s) in daily {
                d.exec_sql("INSERT INTO daily VALUES(?,?,?,?,?) ON CONFLICT(d, app, exit) DO UPDATE SET up=up+excluded.up, down=down+excluded.down", params![day, app, exit, s.up, s.down])?;
            }
            for ((day, exit, name), b) in servers {
                d.exec_sql("INSERT INTO server VALUES(?,?,?,?) ON CONFLICT(d, exit, name) DO UPDATE SET bytes=bytes+excluded.bytes", params![day, exit, name, b])?;
            }
            for (app, name) in daily.keys().map(|k| &k.1).collect::<HashSet<_>>().into_iter().filter_map(|a| labels.get_key_value(a)) {
                // The first name stays: the app may be gone when it is shown.
                d.exec_sql("INSERT INTO appname(pkg, name) VALUES(?,?) ON CONFLICT(pkg) DO NOTHING", params![app, name])?;
            }
            label_exits(d, daily.keys().map(|k| k.2.clone()).chain(hourly.keys().map(|k| k.1.clone())))
        })?;
        self.clear_pending();
        self.maybe_prune()
    }

    /// Retention runs once a day whatever else happens: on writes and before reads.
    fn maybe_prune(&mut self) -> Result<()> {
        let d = day_of(now_ms());
        if d != self.pruned_day {
            self.prune_now()?;
            self.pruned_day = d;
        }
        Ok(())
    }

    fn clear_pending(&mut self) {
        self.hourly.clear();
        self.daily.clear();
        self.servers.clear();
    }

    /// Keeps what the consent text promises, whatever else happens.
    pub(crate) fn prune_now(&mut self) -> Result<()> {
        if !self.file().is_some_and(|f| f.exists()) {
            return Ok(());
        }
        let now = now_ms();
        let today = day_of(now);
        let d = self.db()?;
        d.exec_sql("DELETE FROM hourly WHERE h < ?", params![(today - 8) * 24])?;
        for table in ["daily", "server"] {
            d.exec_sql(&format!("DELETE FROM {table} WHERE d < ?"), params![today - 399])?;
        }
        d.exec_sql("DELETE FROM peak", [])?; // speeds seen in use, no longer kept (the table stays for older databases)
        d.exec_sql("DELETE FROM span WHERE start < ?", params![now - 400 * 24 * HOUR])?;
        // The last 100 tests, a combined run counting once and kept or dropped whole.
        d.exec_sql(
            &format!(
                "DELETE FROM test WHERE at < ? OR (CASE grp WHEN 0 THEN at ELSE grp END) NOT IN (SELECT DISTINCT CASE grp WHEN 0 THEN at ELSE grp END k FROM test ORDER BY k DESC LIMIT {TESTS_KEPT})"
            ),
            params![now - 400 * 24 * HOUR],
        )?;
        // An app's name, and an exit's name and colour, go with the last row that needs them.
        d.exec_sql("DELETE FROM appname WHERE pkg NOT IN (SELECT app FROM daily)", [])?;
        d.exec_sql("DELETE FROM exit WHERE id NOT IN (SELECT exit FROM hourly UNION SELECT exit FROM daily UNION SELECT exit FROM server UNION SELECT exit FROM test)", [])
    }

    fn write_span(&mut self, start: i64, end: i64, paused: bool) -> Result<()> {
        self.db()?.exec_sql("INSERT OR REPLACE INTO span VALUES(?,?,?)", params![start, end, paused as i32])
    }

    /// Keeps the open span's end current, so a killed process loses at most half a minute.
    pub(crate) fn checkpoint_now(&mut self) -> Result<()> {
        self.save_spans((self.recording)())
    }

    /// Writes the spans closed since the last time, then the open one while recording.
    fn save_spans(&mut self, recording: bool) -> Result<()> {
        let mut sessions = std::mem::take(&mut self.sessions);
        let closed = sessions.flush_closed(|start, end, paused| self.write_span(start, end, paused));
        self.sessions = sessions;
        closed?;
        match self.sessions.open {
            Some((start, paused)) if recording => self.write_span(start, now_ms(), paused),
            _ => Ok(()),
        }
    }

    // ---- reading (call through `read`) ----------------------------------------------------------------------------

    fn rows<T>(&mut self, sql: &str, args: &[&str], read: impl Fn(&Cursor) -> Result<T>) -> Vec<T> {
        if !self.file().is_some_and(|f| f.exists()) {
            return vec![];
        }
        let mut all = || -> Result<Vec<T>> {
            let mut c = self.db()?.raw_query(sql, args)?;
            let mut all = vec![];
            while c.move_to_next() {
                all.push(read(&c)?);
            }
            Ok(all)
        };
        all().unwrap_or_else(|e| {
            self.unread = Some(e);
            vec![]
        })
    }

    /// `f`'s result, after writing what is pending; none when the file is there but can't be read.
    fn read_now<T>(&mut self, f: impl FnOnce(&mut Worker) -> T) -> Option<T> {
        logged(self.save_spans(false)); // the end of a connection that couldn't be saved then
        logged(self.flush_now(false));
        logged(self.maybe_prune());
        self.unread = None;
        let all = f(self);
        match self.unread.take() {
            None => Some(all),
            Some(e) => {
                logged(Err(e));
                None
            }
        }
    }

    pub fn exits(&mut self) -> IndexMap<String, Exit> {
        let all = self.rows("SELECT id, code, name, hue, via FROM exit", &[], |c| {
            Ok(Exit {
                id: c.get_string(0)?,
                code: c.get_string(1)?,
                name: c.get_string(2)?,
                hue: c.get_int(3)?,
                via: c.get_string(4)?,
            })
        });
        all.into_iter().map(|e| (e.id.clone(), e)).collect()
    }

    /// Bytes per exit per day, for days [from, to].
    pub fn per_day(&mut self, from: i64, to: i64) -> IndexMap<i64, IndexMap<String, Bytes>> {
        by_key(self.rows(
            "SELECT d, exit, SUM(up), SUM(down) FROM daily WHERE d BETWEEN ? AND ? GROUP BY d, exit",
            &[&from.to_string(), &to.to_string()],
            |c| Ok((c.get_long(0)?, c.get_string(1)?, Bytes { up: c.get_long(2)?, down: c.get_long(3)? })),
        ))
    }

    /// Bytes per exit per hour of one day (the Day view).
    pub fn per_hour(&mut self, day: i64) -> IndexMap<i64, IndexMap<String, Bytes>> {
        by_key(self.rows(
            "SELECT h, exit, up, down FROM hourly WHERE h BETWEEN ? AND ?",
            &[&(day * 24).to_string(), &(day * 24 + 23).to_string()],
            |c| Ok((c.get_long(0)? - day * 24, c.get_string(1)?, Bytes { up: c.get_long(2)?, down: c.get_long(3)? })),
        ))
    }

    /// Bytes per app and exit over days [from, to], largest first.
    pub fn apps(&mut self, from: i64, to: i64) -> Vec<(String, String, i64)> {
        self.rows("SELECT app, exit, SUM(up)+SUM(down) b FROM daily WHERE d BETWEEN ? AND ? GROUP BY app, exit ORDER BY b DESC", &[&from.to_string(), &to.to_string()], |c| {
            Ok((c.get_string(0)?, c.get_string(1)?, c.get_long(2)?))
        })
    }

    /// The names apps had when first seen, by key, for those still in the data.
    pub fn app_names(&mut self) -> IndexMap<String, String> {
        self.rows("SELECT pkg, name FROM appname", &[], |c| Ok((c.get_string(0)?, c.get_string(1)?)))
            .into_iter()
            .collect()
    }

    pub fn servers(&mut self, exit: &str, from: i64, to: i64) -> Vec<(String, i64)> {
        self.rows(
            "SELECT name, SUM(bytes) b FROM server WHERE exit = ? AND d BETWEEN ? AND ? GROUP BY name ORDER BY b DESC",
            &[exit, &from.to_string(), &to.to_string()],
            |c| Ok((c.get_string(0)?, c.get_long(1)?)),
        )
    }

    /// Spans overlapping [from, to) ms: start, end, paused. The open span counts up to now.
    pub fn spans(&mut self, from: i64, to: i64) -> Vec<(i64, i64, bool)> {
        let stored = self.rows(
            "SELECT start, end, paused FROM span WHERE end > ? AND start < ? ORDER BY start",
            &[&from.to_string(), &to.to_string()],
            |c| Ok((c.get_long(0)?, c.get_long(1)?, c.get_int(2)? == 1)),
        );
        let live = self.sessions.open.map(|(s, p)| (s, now_ms(), p));
        stored
            .into_iter()
            .filter(|s| Some(s.0) != live.map(|l| l.0))
            .chain(live)
            .map(|(s, e, p)| (s.max(from), e.min(to), p))
            .filter(|s| s.1 > s.0)
            .collect()
    }

    pub fn tests(&mut self) -> Vec<Test> {
        self.rows(
            "SELECT at, exit, via, server, ip, down, up, idle, busy_down, busy_up, grp, n FROM test ORDER BY at DESC",
            &[],
            |c| {
                Ok(Test {
                    at: c.get_long(0)?,
                    exit: c.get_string(1)?,
                    via: c.get_string(2)?,
                    server: c.get_string(3)?,
                    ip: c.get_string(4)?,
                    down: c.get_long(5)?,
                    up: c.get_long(6)?,
                    idle: c.get_int(7)?,
                    busy_down: c.get_int(8)?,
                    busy_up: c.get_int(9)?,
                    grp: c.get_long(10)?,
                    n: c.get_int(11)?,
                })
            },
        )
    }
}

fn by_key(rows: Vec<(i64, String, Bytes)>) -> IndexMap<i64, IndexMap<String, Bytes>> {
    let mut all: IndexMap<i64, IndexMap<String, Bytes>> = IndexMap::new();
    for (k, exit, b) in rows {
        all.entry(k).or_default().insert(exit, b);
    }
    all
}

/// Each exit's label as last noted, taken when its connections open or its test starts, not when the bytes are written.
static LABELS: LazyLock<Mutex<HashMap<String, Exit>>> = LazyLock::new(|| Mutex::new(HashMap::new()));

/// Notes the label of exit `route_id` as `setup` has it, and returns the id its usage is recorded under ([`id_of`]).
pub fn note(route_id: &str, setup: &Setup) -> String {
    let r = setup.route(Some(route_id));
    let id = id_in(route_id, setup);
    let label = if let Some(r) = r {
        Some(Exit { id: id.clone(), code: r.code(), name: r.choice_name(), hue: r.hue, via: via(r) })
    } else if id == HOME {
        let h = &setup.home;
        let netbird = h.netbird && h.netbird_ready();
        let networks = [(setup.tailscale(), "Tailscale"), (netbird, "NetBird"), (h.wg.is_some(), "WireGuard")];
        let via = networks.into_iter().filter(|n| n.0).map(|n| n.1).collect::<Vec<_>>().join(" & ");
        Some(Exit {
            id: id.clone(),
            code: "HM".into(),
            name: "Home network".into(),
            hue: 3,
            via: if via.is_empty() { "Tailscale".into() } else { via },
        })
    } else if let Some(ip) = id.strip_prefix(speed_test::NODE) {
        let name = vpn::live()
            .state()
            .ts_exit_nodes
            .iter()
            .find(|n| n.ip == ip)
            .map_or_else(|| ip.to_string(), |n| n.name.clone());
        Some(Exit { id: id.clone(), code: "TS".into(), name, hue: -1, via: "Tailscale".into() })
    } else {
        None
    };
    if let Some(l) = label {
        lock(&LABELS).insert(id.clone(), l);
    }
    id
}

/// What carries route `r`, for its history's label: the source, and a provider's OpenVPN or Automatic protocol, whose
/// history is apart.
pub fn via(r: &Route) -> String {
    match r.loc.protocol.as_deref().filter(|_| !r.imported()) {
        Some("openvpn_udp") => format!("{} · OpenVPN", r.source()),
        Some("openvpn_tcp") => format!("{} · OpenVPN TCP", r.source()),
        Some(AUTO_PROTOCOL) => format!("{} · Automatic", r.source()),
        _ => r.source(),
    }
}

/// The id route `route_id` of `setup` is recorded under.
pub fn id_in(route_id: &str, setup: &Setup) -> String {
    setup.route(Some(route_id)).map_or_else(|| route_id.to_string(), |r| id_of(r, Some(setup)))
}

/// A route's id plus a digest of what carries it (provider and place, or the imported server), so a route moved to
/// another provider or server, or sent through another route first, starts a new history instead of relabelling the old
/// one. The route it goes through first counts as `setup` has it, one hop only: its server can change in place too.
/// Name, colour and the filter don't count. Only addresses, names and public keys go in, never a private key or password.
fn id_of(r: &Route, setup: Option<&Setup>) -> String {
    let l = &r.loc;
    let text = |v: Option<String>| v.unwrap_or_else(|| "null".into());
    let mut what: Vec<String> = if let Some(wg) = &r.wg {
        vec!["wg".into(), wg.endpoint.clone(), wg.public_key.clone()]
    } else if let Some(o) = &r.ovpn {
        [vec!["ovpn".to_string()], manual::ovpn_servers(o)].concat()
    } else if let Some(ss) = &r.ss {
        vec!["ss".into(), ss.server.clone(), ss.port.to_string()]
    } else if let Some(f) = &r.forti {
        vec!["forti".into(), f.gateway.to_lowercase()]
    } else if let Some(p) = &r.socks5 {
        vec!["socks5".into(), p.port.to_string()]
    } else if let Some(ts) = &r.ts_exit {
        vec!["ts".into(), ts.clone()]
    } else if let Some(nb) = &r.nb_exit {
        vec!["nb".into(), nb.clone()]
    } else {
        vec![
            l.provider.clone(),
            text(l.country_code.clone()),
            text(l.country_id.map(|v| v.to_string())),
            text(l.city_id.map(|v| v.to_string())),
            text(l.city.clone()),
            text(l.region.clone()),
            text(l.group.clone()),
            text(l.protocol.clone()),
            text(l.pinned.as_ref().map(|p| p.host.clone())),
        ]
    };
    if let Some(v) = &r.via {
        let first = setup.and_then(|s| s.route(Some(v)));
        // Either hop's pinned server can share its host with others; a route on its own keeps the id it had.
        let pin = |hop: &Route| {
            hop.loc.pinned.as_ref().filter(|_| !hop.imported()).map(|p| link_picker::pin_key(&hop.loc.provider, p))
        };
        what.extend(["via".into(), first.map_or_else(|| v.clone(), |f| id_of(f, None))]);
        what.extend(first.and_then(pin));
        what.push(if r.via_native { "one" } else { "two" }.into());
        what.extend(pin(r));
    }
    let digest = Sha256::digest(what.join("\u{0}").as_bytes());
    format!("{}@{}", r.id, digest[..5].iter().map(|b| format!("{b:02x}")).collect::<String>())
}

/// Recorded before ids carried [`id_of`]'s digest: which provider or server carried it isn't known.
pub fn legacy(id: &str) -> bool {
    !id.contains('@') && id != HOME && id != DIRECT && !id.starts_with(speed_test::NODE)
}

// ---- sessions: protected and paused spans, from the service state ------------------------------------------------

/// The span under way (its start, and whether it is a pause), and those that ended: they keep their end until they are
/// written, also when that fails and the next span begins meanwhile.
#[derive(Default)]
struct Sessions {
    open: Option<(i64, bool)>,
    closed: VecDeque<(i64, i64, bool)>,
}

impl Sessions {
    fn change(&mut self, p: Phase, now: i64) {
        self.closed.extend(self.open.map(|(start, paused)| (start, now, paused)));
        self.open = match p {
            Phase::On => Some((now, false)),
            Phase::Paused => Some((now, true)),
            _ => None,
        };
    }

    fn flush_closed(&mut self, mut write: impl FnMut(i64, i64, bool) -> Result<()>) -> Result<()> {
        while let Some(&(start, end, paused)) = self.closed.front() {
            write(start, end, paused)?;
            self.closed.pop_front();
        }
        Ok(())
    }

    fn reset(&mut self, now: i64) {
        self.closed.clear();
        self.open = self.open.map(|(_, paused)| (now, paused));
    }
}

/// On every phase change (Off when stats are turned off): closes the running span, opens the next while recording.
pub fn phase(p: Phase) {
    post(move |w| w.phase_now(p, recording()));
}

impl Worker {
    fn phase_now(&mut self, p: Phase, recording: bool) -> Result<()> {
        self.sessions.change(if recording { p } else { Phase::Off }, now_ms());
        if let Some(t) = self.pause_tick.take() {
            t.abort();
        }
        if let (Some((_, true)), Some(rt)) = (self.sessions.open, RT.get()) {
            self.pause_tick = Some(rt.spawn(async {
                loop {
                    tokio::time::sleep(SAVE_EVERY).await;
                    post(Worker::checkpoint_now);
                }
            }));
        }
        // The new span is written at once, so a killed process keeps when it began.
        self.save_spans(recording)
    }
}

// ---- lifecycle -------------------------------------------------------------------------------------------------------

pub fn start() {
    post(|w| {
        w.start_now(false);
        w.prune_now()
    });
}

/// Whether websites with a route of their own are recorded; without it their data counts under the app that opened them.
pub fn record_sites(on: bool) {
    post(move |w| {
        w.sites_now(on);
        Ok(())
    });
}

/// Bytes accepted while recording are kept even if recording was just turned off.
pub fn stop() {
    post(|w| {
        w.stop_now();
        w.flush_now(true)
    });
}

static EPOCH: AtomicI32 = AtomicI32::new(0);

/// Bumped by every delete: a speed test started before one must not write its result after it.
pub fn epoch() -> i32 {
    EPOCH.load(Ordering::SeqCst)
}

/// Erases everything: the file and its journal. Recording, if on, carries on from now.
pub fn delete() {
    post(|w| {
        EPOCH.fetch_add(1, Ordering::SeqCst);
        let was_on = w.c.client.is_some();
        w.stop_now();
        w.clear_pending();
        w.sessions.reset(now_ms());
        w.helper = None;
        if let Some(f) = w.file() {
            for suffix in ["", "-journal", "-wal", "-shm"] {
                let mut name = f.clone().into_os_string();
                name.push(suffix);
                let _ = fs::remove_file(name);
            }
        }
        if was_on && recording() {
            w.start_now(false);
        }
        Ok(())
    });
}

/// The tests of one save at the first free time from their own: a combined run is its total and then one row per route,
/// in consecutive milliseconds, so it moves as a whole.
fn place_tests(ts: Vec<Test>, taken: &HashSet<i64>) -> Vec<Test> {
    let n = ts.len() as i64;
    let first = ts.first().map_or(0, |t| t.at);
    let start = (first..).find(|s| (0..n).all(|i| !taken.contains(&(s + i)))).unwrap_or(first);
    (start..).zip(ts).map(|(at, t)| Test { at, grp: if t.grp == 0 { 0 } else { start }, ..t }).collect()
}

/// Saves a test, or a combined run's tests, together, each at its own time or the first free one after it.
pub fn save_tests(ts: Vec<Test>, started_in: i32) {
    post(move |w| {
        if !recording() || started_in != epoch() {
            return Ok(());
        }
        w.db()?.transaction(|d| {
            // Older runs can have a group that isn't the time of their total.
            let mut taken = HashSet::new();
            let mut c = d.raw_query("SELECT at FROM test UNION SELECT grp FROM test WHERE grp != 0", &[])?;
            while c.move_to_next() {
                taken.insert(c.get_long(0)?);
            }
            let ts = place_tests(ts, &taken);
            for t in &ts {
                d.exec_sql(
                    "INSERT INTO test(at, exit, via, server, ip, down, up, idle, busy_down, busy_up, grp, n) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
                    params![t.at, t.exit, t.via, t.server, t.ip, t.down, t.up, t.idle, t.busy_down, t.busy_up, t.grp, t.n],
                )?;
            }
            label_exits(d, ts.iter().map(|t| t.exit.clone()))
        })?;
        w.prune_now()
    });
}

/// The file's size in bytes, 0 without one.
pub fn size() -> u64 {
    DIR.get().and_then(|d| fs::metadata(d.join(FILE)).ok()).map_or(0, |m| m.len())
}

/// Runs a read on the worker after writing pending sums, so it sees the latest and never races a delete. What was saved
/// before still shows when that write fails (a full disk); none when it can't be read either. It blocks: call it off the
/// window's thread, and never from the worker itself.
pub fn read<T: Send + 'static>(f: impl FnOnce(&mut Worker) -> T + Send + 'static) -> Option<T> {
    let (tx, rx) = mpsc::channel();
    let _ = WORKER.send(Box::new(move |w: &mut Worker| {
        let _ = tx.send(w.read_now(f));
    }));
    rx.recv().ok().flatten()
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Exit {
    pub id: String,
    pub code: String,
    pub name: String,
    pub hue: i32,
    pub via: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct Bytes {
    pub up: i64,
    pub down: i64,
}

impl Bytes {
    pub fn total(&self) -> i64 {
        self.up + self.down
    }
}

/// `idle` is the ping in ms; `grp` the combined run it was part of (0 = alone), with `n` exits sharing the line.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Test {
    pub at: i64,
    pub exit: String,
    pub via: String,
    pub server: String,
    pub ip: String,
    pub down: i64,
    pub up: i64,
    pub idle: i32,
    pub busy_down: i32,
    pub busy_up: i32,
    pub grp: i64,
    pub n: i32,
}

// ---- live view -----------------------------------------------------------------------------------------------------

/// The last 60 one-second samples of download per exit (bits/s), plus the current totals; only while watched.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Live {
    pub down: IndexMap<String, Vec<f32>>,
    pub down_now: i64,
    pub up_now: i64,
}

static LIVE: LazyLock<watch::Sender<Live>> = LazyLock::new(|| watch::Sender::new(Live::default()));

pub fn live() -> watch::Receiver<Live> {
    LIVE.subscribe()
}

static WATCHING: AtomicBool = AtomicBool::new(false);

pub fn watching() -> bool {
    WATCHING.load(Ordering::SeqCst)
}

/// Stats is on screen with the app in front: sample every second (live chart), else every 15 s.
pub fn set_watching(v: bool) {
    if WATCHING.swap(v, Ordering::SeqCst) != v {
        post(|w| {
            w.retime_now();
            Ok(())
        });
    }
}

// ---- the engine's status and connection streams, reconciled per connection ------------------------------------------

#[derive(Clone)]
struct Conn {
    app: String,
    exit: String,
    server: Option<String>,
    up: i64,
    down: i64,
}

/// A connection event, copied out of the engine's message.
struct Ev {
    kind: i32,
    id: String,
    total: Option<(i64, i64)>,
    delta: (i64, i64),
    tag: Option<String>,
    closed: bool,
    created: i64,
    /// The probe's user, for the app's own ([`speed_test::exit_on`]).
    probe: Option<String>,
    path: Option<String>,
    /// The user the engine found for it; -1 for none.
    uid: i32,
    /// The rule that carried it, in the engine's words ("ip_cidr=[100.64.0.0/10 192.168.1.0/24]").
    rule: String,
    /// The name it went to, or its address: only compared with the websites, never kept.
    host: String,
}

const NEW: i32 = 0;
const UPDATE: i32 = 1;
const CLOSED: i32 = 2;

/// The worker's side of the engine's streams. Callbacks copy what they need and queue it to the worker.
#[derive(Default)]
struct Collector {
    client: Option<JoinHandle<()>>,
    /// What the engine ran when this subscription began (the connection resubscribes after each engine start): events
    /// still queued from the engine before are labelled by its setup, not the next one's.
    engine: (Setup, IndexMap<String, String>, IndexMap<String, Server>),
    /// That engine's number ([`vpn::VpnState::engine`]): a node test's switch counts only for its own events.
    engine_no: i32,
    interval: i64,
    seen: HashMap<String, Conn>,
    /// The user agreed to websites being recorded ([`record_sites`]).
    sites: bool,
    /// Elapsed-realtime ms, so a clock set back can't stall saving.
    last_flush: i64,
    last_tick: i64,
    window: IndexMap<String, i64>,
    window_up: i64,
    /// Drawn on the live chart but never a peak: bytes reported at a close (they span an unknown time), and our own.
    closing: IndexMap<String, i64>,
    closing_up: i64,
    /// Connections first seen in a replay are counted in full if they began after this (a resubscription gap), else baselined.
    count_from: i64,
    /// When recording last began afresh (also after a delete): no replay counts from before it.
    recording_start: i64,
    /// When this subscription began, and last heard from the engine (wall ms).
    started_at: i64,
    heard: i64,
    retries: u32,
    /// Connections counted up to their close: a replay lists recently closed ones again, and they mustn't count twice.
    done: IndexSet<String>,
}

/// What a resubscription counts from: what began since the last one stopped hearing, with two seconds of overlap, and
/// the earliest such gap (`pending`) across failed attempts until a replay lands.
fn replay_from(recording_start: i64, last_heard: i64, pending: i64) -> i64 {
    pending.min(last_heard - 2_000).max(recording_start)
}

/// Whether an event's bytes flowed just now, for the live window: never a replay's catch-up, and an opening's only when
/// it began while listening, within the last second (it may carry the whole transfer).
fn live_event(kind: i32, created: i64, started: i64, now: i64, reset: bool, exit: &str) -> bool {
    !reset && exit != DIRECT && (kind != NEW || created >= started && (0..=1_000).contains(&(now - created)))
}

fn done_add(done: &mut IndexSet<String>, id: &str) {
    done.insert(id.to_string());
    if done.len() > 4096 {
        done.shift_remove_index(0);
    }
}

impl Worker {
    fn fast(&self) -> bool {
        self.c.interval == 1_000_000_000
    }

    pub(crate) fn start_now(&mut self, retime: bool) {
        let now = now_ms();
        if retime && self.c.client.is_some() {
            let heard = if self.c.heard > 0 { self.c.heard } else { now };
            self.c.count_from = replay_from(self.c.recording_start, heard, self.c.count_from);
        } else {
            self.c.recording_start = now;
            self.c.count_from = i64::MAX; // a fresh start baselines what's open
        }
        self.stop_client();
        let v = vpn::live();
        let state = v.state();
        self.c.engine = (v.running().unwrap_or_else(|| store().current()), v.tags(), state.servers);
        self.c.engine_no = state.engine;
        self.c.started_at = now;
        self.c.interval = if watching() { 1_000_000_000 } else { 15_000_000_000 };
        let (generation, every) = (self.generation, self.c.interval);
        let Some(rt) = RT.get() else {
            log::w("Unbraid", "stats: no engine connection");
            return;
        };
        self.c.client = Some(rt.spawn(async move {
            let engine = crate::engine::get();
            let both = tokio::try_join!(
                async {
                    let mut s = engine.connections(every).await?;
                    while let Some(m) = s.message().await? {
                        write_connection_events(generation, m);
                    }
                    Ok::<_, tonic::Status>(())
                },
                async {
                    let mut s = engine.status(every).await?;
                    while s.message().await?.is_some() {
                        write_status(generation);
                    }
                    Ok::<_, tonic::Status>(())
                },
            );
            if both.is_err() {
                log::w("Unbraid", "stats: no engine connection");
            }
            post(move |w| {
                w.retry(generation);
                Ok(())
            });
        }));
    }

    /// A subscription the engine dropped (not one we stopped) comes back after a growing pause, the ledger kept.
    fn retry(&mut self, generation: i32) {
        let wait = 2_000u64 << self.c.retries.min(5);
        if let Some(rt) = RT.get() {
            rt.spawn(async move {
                tokio::time::sleep(Duration::from_millis(wait)).await;
                post(move |w| {
                    if generation == w.generation && w.c.client.is_some() {
                        w.c.retries += 1;
                        w.start_now(true);
                    }
                    Ok(())
                });
            });
        }
    }

    fn stop_client(&mut self) {
        if let Some(c) = self.c.client.take() {
            c.abort();
        }
        self.generation += 1;
        self.c.last_tick = 0;
        self.c.heard = 0;
        self.c.window.clear();
        self.c.window_up = 0;
        self.c.closing.clear();
        self.c.closing_up = 0;
        LIVE.send_replace(Live::default());
    }

    /// Recording ends: the ledger goes too (a later start baselines whatever is open then).
    pub(crate) fn stop_now(&mut self) {
        self.stop_client();
        self.c.seen.clear();
        self.c.done.clear();
        self.c.retries = 0;
    }

    /// Off, the websites' open connections aren't counted any further.
    fn sites_now(&mut self, on: bool) {
        self.c.sites = on;
        if !on {
            for (id, _) in self.c.seen.extract_if(|_, c| c.app.starts_with(SITE)) {
                done_add(&mut self.c.done, &id);
            }
        }
    }

    /// A new sampling rate needs a new subscription. The ledger stays: its replay reconciles, nothing is lost.
    pub(crate) fn retime_now(&mut self) {
        if self.c.client.is_some() {
            self.start_now(true);
        }
    }

    /// New and Closed carry a connection's totals, Update the change since the last one. A connection's app, exit and
    /// server are fixed when it is first seen, against the configuration the engine actually runs.
    fn apply(&mut self, events: Vec<Ev>, reset: bool) {
        let now = now_ms();
        let engine = std::mem::take(&mut self.c.engine);
        let (setup, tags, servers) = &engine;
        let (engine_no, sites, mut app_labels) = (self.c.engine_no, self.c.sites, std::mem::take(&mut self.app_labels));
        // What a proxy's program sends on for others was counted as theirs already. Its own connections can't be told apart:
        // with `ssh` named, its other sessions on Direct aren't counted either.
        let relays: HashSet<&str> =
            setup.active_routes().into_iter().filter_map(|r| r.socks5.as_ref()?.program.as_deref()).collect();
        let mut ids = HashMap::<String, String>::new(); // the recorded id of each exit, worked out once per batch (a replay lists hundreds)
        let mut open = |e: &Ev, ids: &mut HashMap<String, String>| {
            let tag = e.tag.as_deref();
            // What went home shares its tunnel with a Tailscale or NetBird exit, but belongs to no website on that exit.
            let home = tag.is_some_and(|t| home_rule(&e.rule, setup, t));
            let own_probe = e.probe.as_deref();
            let site = if own_probe.is_some() || home || !sites { None } else { site_of(&e.host, tag, setup, tags) };
            let app = match site {
                _ if own_probe.is_some() => SELF.to_string(),
                Some((name, _)) => format!("{SITE}{name}"),
                None => app_of(e, setup),
            };
            if site.is_none()
                && !app_labels.contains_key(&app)
                && let Some(name) = apps::label(&app)
            {
                app_labels.insert(app.clone(), name);
            }
            let tested = match own_probe {
                Some(user) => speed_test::exit_on(tag, engine_no, user),
                None => speed_test::node_exit_on(tag, engine_no),
            };
            // The running setup's assignment, not one still being edited.
            let own = site.map_or_else(|| setup.route_of(&app), |(_, id)| id.to_string());
            let exit = exit_of(tag, &own, tags, home, tested);
            let id = ids.entry(exit.clone()).or_insert_with(|| note(&exit, setup)).clone();
            Conn { app, exit: id, server: servers.get(&exit).map(|s| s.name.clone()), up: 0, down: 0 }
        };
        let mut replayed = HashSet::new();
        let mut batch = false;
        for e in &events {
            let (c, up, down) = match e.kind {
                NEW => {
                    let Some(t) = e.total else { continue };
                    replayed.insert(e.id.clone());
                    if let Some(known) = self.c.seen.get_mut(&e.id) {
                        // Replayed and already counted: add only what it did while we weren't listening.
                        let counted = (known.clone(), (t.0 - known.up).max(0), (t.1 - known.down).max(0));
                        known.up = t.0;
                        known.down = t.1;
                        if e.closed {
                            self.c.seen.remove(&e.id);
                            done_add(&mut self.c.done, &e.id);
                        }
                        counted
                    } else {
                        if self.c.done.contains(&e.id) {
                            continue;
                        }
                        // Unknown in a replay: born during a resubscription gap → count it; open since before recording → baseline.
                        let fresh = !reset || e.created >= self.c.count_from;
                        if e.closed && !fresh {
                            continue;
                        }
                        let c = Conn { up: t.0, down: t.1, ..open(e, &mut ids) };
                        if e.closed {
                            done_add(&mut self.c.done, &e.id);
                        } else {
                            self.c.seen.insert(e.id.clone(), c.clone());
                        }
                        if !fresh {
                            continue;
                        }
                        (c, t.0, t.1)
                    }
                }
                UPDATE => {
                    batch = true;
                    let Some(c) = self.c.seen.get_mut(&e.id) else { continue };
                    c.up += e.delta.0;
                    c.down += e.delta.1;
                    (c.clone(), e.delta.0, e.delta.1)
                }
                CLOSED => {
                    let known = self.c.seen.remove(&e.id);
                    // The engine's event queue can drop a New: a connection born while listening still counts in full.
                    if known.is_none() && (self.c.done.contains(&e.id) || e.created < self.c.started_at) {
                        continue;
                    }
                    done_add(&mut self.c.done, &e.id);
                    // Without totals too, a close ends the connection.
                    let Some(t) = e.total else { continue };
                    let c = known.unwrap_or_else(|| open(e, &mut ids));
                    let (up, down) = ((t.0 - c.up).max(0), (t.1 - c.down).max(0));
                    (c, up, down)
                }
                _ => continue,
            };
            if c.exit != DIRECT || !relays.contains(c.app.as_str()) {
                self.add(now, &c.app, &c.exit, c.server.as_deref(), up, down);
            }
            // unbraid's own traffic (speed tests, health checks) is drawn but counted apart: the live chart is your apps'.
            if self.fast() && live_event(e.kind, e.created, self.c.started_at, now, reset, &c.exit) {
                if c.app == SELF || e.kind == CLOSED {
                    *self.c.closing.entry(c.exit).or_default() += down;
                    self.c.closing_up += up;
                } else if up > 0 || down > 0 {
                    *self.c.window.entry(c.exit).or_default() += down;
                    self.c.window_up += up;
                }
            }
        }
        // After a reload the old engine's connections never close: a full replay says which ones still exist.
        if reset {
            self.c.seen.retain(|id, _| replayed.contains(id));
            self.c.count_from = i64::MAX;
        }
        self.c.engine = engine;
        self.app_labels = app_labels;
        if self.fast() && batch {
            self.sample(1);
        }
    }

    /// Closes the live window: the series and headline come from it. The engine sends one traffic batch per second with
    /// that second's bytes, so a batch is one sample whenever it arrives (timing it here would turn a late batch and the
    /// one after into a spike and a gap). Quiet seconds send none: status ticks fill them in.
    fn sample(&mut self, seconds: i64) {
        self.c.last_tick = elapsed_realtime();
        let prev = LIVE.borrow().down.clone();
        let n = seconds.min(60) as usize;
        let keys: IndexSet<&String> = prev.keys().chain(self.c.window.keys()).chain(self.c.closing.keys()).collect();
        let down: IndexMap<String, Vec<f32>> = keys
            .into_iter()
            .map(|k| {
                let bps = self.c.window.get(k).copied().unwrap_or(0) * 8 / seconds;
                let shown = bps + self.c.closing.get(k).copied().unwrap_or(0) * 8 / seconds;
                let mut series = prev.get(k).map_or_else(|| vec![0.0; 60 - n], |s| s[n..].to_vec());
                series.extend(std::iter::repeat_n(shown as f32, n));
                (k.clone(), series)
            })
            .collect();
        let down_now = down.values().map(|s| s.last().map_or(0.0, |v| *v as f64)).sum::<f64>() as i64;
        LIVE.send_replace(Live { down, down_now, up_now: (self.c.window_up + self.c.closing_up) * 8 / seconds });
        self.c.window.clear();
        self.c.window_up = 0;
        self.c.closing.clear();
        self.c.closing_up = 0;
    }
}

/// The engine's streams arrive on the runtime: copy the values out and queue them with this subscription's generation.
fn write_connection_events(generation: i32, events: ConnectionEvents) {
    let list: Vec<Ev> = events
        .events
        .iter()
        .map(|e| {
            let c = e.connection.as_ref();
            Ev {
                kind: e.r#type,
                id: e.id.clone(),
                total: c.map(|x| (x.uplink_total, x.downlink_total)),
                delta: (e.uplink_delta, e.downlink_delta),
                tag: c.and_then(|x| first(&x.chain_list)),
                closed: c.is_some_and(|x| x.closed_at > 0),
                created: c.map_or(0, |x| x.created_at),
                probe: c.filter(|x| x.inbound == PROBE).map(|x| x.user.clone()),
                path: c.and_then(|x| x.process_info.as_ref()).map(|p| p.process_path.clone()),
                uid: c.and_then(|x| x.process_info.as_ref()).map_or(-1, |p| p.user_id),
                rule: c.map(|x| x.rule.clone()).unwrap_or_default(),
                host: c.map(host).unwrap_or_default(),
            }
        })
        .collect();
    let reset = events.reset;
    post(move |w| {
        if generation == w.generation {
            w.c.heard = now_ms();
            w.c.retries = 0;
            w.apply(list, reset);
        }
        Ok(())
    });
}

fn write_status(generation: i32) {
    post(move |w| {
        if generation != w.generation {
            return Ok(());
        }
        w.c.heard = now_ms();
        // Quiet seconds bring no traffic batch: the status tick moves the live chart on by the seconds missed.
        if w.c.last_tick == 0 {
            w.c.last_tick = elapsed_realtime();
        }
        let quiet = elapsed_realtime() - w.c.last_tick;
        if w.fast() && quiet > 1_600 {
            w.sample((quiet + 500) / 1000);
        }
        let up = elapsed_realtime();
        if up - w.c.last_flush > SAVE_EVERY.as_millis() as i64 {
            w.c.last_flush = up;
            w.flush_now(false)?;
            w.checkpoint_now()?;
        }
        Ok(())
    });
}

/// The app the engine found the connection's process to be: the routed app it belongs to, else its program.
fn app_of(e: &Ev, setup: &Setup) -> String {
    let routed: Vec<&str> = setup.apps.keys().map(String::as_str).collect();
    match e.path.as_deref().filter(|p| !p.is_empty()) {
        Some(p) => apps::key_of(p, &routed),
        None => if e.uid < 0 { "?" } else { OTHER }.into(),
    }
}

/// The name a connection went to, without its port; its address when the engine knows no name.
fn host(c: &Connection) -> String {
    let to = c.destination.rsplit_once(':').map_or(c.destination.as_str(), |(host, _)| host);
    let name = if c.domain.is_empty() { to } else { &c.domain };
    name.trim_end_matches('.').to_lowercase()
}

/// The website, and its route, that a connection to `host` on tunnel `tag` counts under: the most specific one the name
/// belongs to. None when another route carried it: a route's own domains, or an app that kept its own as its secure DNS
/// hid the lookup. One listed as not applied counts too when its own route carried it anyway, by its domains.
fn site_of<'a>(
    host: &str,
    tag: Option<&str>,
    setup: &'a Setup,
    tags: &IndexMap<String, String>,
) -> Option<(&'a str, &'a str)> {
    let mut covers = std::iter::successors(Some(host), |h| h.split_once('.').map(|(_, rest)| rest));
    let (name, id) = covers.find_map(|h| setup.sites.get_key_value(h))?;
    let own = if id == DIRECT { Some("direct") } else { tags.get(id).map(String::as_str) };
    (own.is_some() && own == tag.or(Some("direct"))).then_some((name, id))
}

/// Whether `rule` (in the engine's words) is the home network's own over `tag`, Tailscale or NetBird, and not the networks
/// and domains of a route on an exit there, which share its tunnel: the tailnet's range leads the home networks' rule,
/// NetBird's are those no such route holds, and a rule for domains holds only the home's, only one route's, or one DNS
/// rule's names ([`crate::dns_rules`]), whose addresses follow after "&&". A long list ends in "...".
/// With both networks on, the tailnet's devices in NetBird's range have a rule for the tailnet's names and that range.
fn home_rule(rule: &str, setup: &Setup, tag: &str) -> bool {
    if tag != TS_TAG && tag != NB_TAG {
        return false;
    }
    let bare = |list: &str| list.trim_start_matches('[').trim_end_matches(']').trim_end_matches("...").to_string();
    if let Some(networks) = rule.strip_prefix("ip_cidr=") {
        let networks = bare(networks);
        if tag == TS_TAG {
            return networks.split(' ').next() == Some(TAILNET);
        }
        let routed =
            |n: &str| setup.routes.iter().any(|r| r.nb_exit.is_some() && r.destinations.iter().any(|d| d == n));
        return !networks.split(' ').all(routed);
    }
    let named = |r: &str| r.strip_prefix("domain_suffix=").or_else(|| r.strip_prefix("domain=")).map(bare);
    let (names, rest) = rule.split_once(" && ").unwrap_or((rule, ""));
    let Some(names) = named(names) else { return false };
    // The names end in the tailnet's own domain, once Tailscale reported it.
    let tailnets = || ts_domains(&setup.home, names.split(' ').next_back()).join(" ") == names;
    let one_range = rest.strip_prefix("ip_cidr=").and_then(ipv4).is_some();
    if tag == TS_TAG && setup.home.tailscale && setup.home.netbird && one_range && tailnets() {
        return true;
    }
    tag == TS_TAG && names.split(' ').all(|d| setup.home.domains.iter().any(|h| h == d))
        || Rules::new(setup, None, &IndexSet::new())
            .list
            .iter()
            .any(|r| r.rule.names.trim_start_matches('*') == names && r.rule.via != dns_rules::VIA_EXIT)
}

/// The tunnel tag says which tunnel; when routes share it, the app's `own` route among them says which route. The home
/// network over Tailscale or NetBird shares its tunnel with an exit there: `home` ([`home_rule`]) tells them apart.
/// `tested`: the exit a speed test puts the tunnel on, but for the home network, which no exit node carries.
fn exit_of(
    tag: Option<&str>,
    own: &str,
    tags: &IndexMap<String, String>,
    home: bool,
    tested: Option<String>,
) -> String {
    let Some(tag) = tag.filter(|t| *t != "direct") else { return DIRECT.into() };
    let mesh = tag == TS_TAG || tag == NB_TAG;
    if tag == "home-wg" || home && mesh {
        return HOME.into();
    }
    if let Some(t) = tested {
        return t;
    }
    let mut candidates = tags.iter().filter(|(_, t)| *t == tag).map(|(id, _)| id.as_str());
    match candidates.clone().find(|id| *id == own).or_else(|| candidates.next()) {
        Some(id) => id.into(),
        None if mesh => HOME.into(),
        None => tag.strip_prefix("r-").unwrap_or(tag).into(),
    }
}

fn first(chain: &[String]) -> Option<String> {
    chain.iter().find(|t| t.starts_with("r-") || t.starts_with("home-") || *t == "direct").cloned()
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{
        DnsRule, Location, OvpnProfile, Socks5Profile, SsProfile, TailnetDns, TsDnsRoute, TsDnsServer, WgPeer,
    };

    /// The id of a route on its own.
    fn direct_id(r: &Route) -> String {
        id_of(r, None)
    }

    fn nl() -> Route {
        Route::new("r1", Location::country("nord", 153, "nl", "Netherlands"))
    }

    fn with_loc(r: &Route, loc: Location) -> Route {
        Route { loc, ..r.clone() }
    }

    #[test]
    fn provider_and_place_make_a_new_history() {
        let nl = nl();
        let id = direct_id(&nl);
        assert!(id.starts_with("r1@"));
        assert_ne!(id, direct_id(&with_loc(&nl, Location { provider: "mullvad".into(), ..nl.loc.clone() })));
        assert_ne!(
            id,
            direct_id(&with_loc(
                &nl,
                Location { country_code: Some("de".into()), country_id: Some(81), ..nl.loc.clone() }
            ))
        );
        assert_ne!(
            id,
            direct_id(&with_loc(&nl, Location { city_id: Some(1), city: Some("Amsterdam".into()), ..nl.loc.clone() }))
        );
        let pinned = Server {
            name: "nl1".into(),
            host: "nl1.example".into(),
            ip: "1.2.3.4".into(),
            public_key: "k".into(),
            load: 0,
            ..Server::default()
        };
        assert_ne!(id, direct_id(&with_loc(&nl, Location { pinned: Some(pinned), ..nl.loc.clone() })));
        assert_ne!(id, direct_id(&Route { id: "r2".into(), ..nl.clone() }));
    }

    #[test]
    fn cosmetics_keep_the_history() {
        let nl = nl();
        assert_eq!(direct_id(&nl), direct_id(&Route { hue: 5, filter: Some(true), ..nl.clone() }));
    }

    #[test]
    fn another_route_first_starts_a_new_history() {
        let via = |first: Option<&str>, native: bool| {
            direct_id(&Route { via: first.map(String::from), via_native: native, ..nl() })
        };
        let all = [via(None, false), via(Some("r2"), false), via(Some("r3"), false), via(Some("r2"), true)];
        assert_eq!(all.len(), all.iter().collect::<HashSet<_>>().len(), "{all:?}");
    }

    #[test]
    fn imported_servers_by_address_not_secret() {
        let bare = Route::new("r1", Location::default());
        let wg = Route {
            wg: Some(WgPeer::new(
                "home",
                "PRIVATE",
                vec!["10.0.0.2/32".into()],
                "PUB",
                "1.2.3.4:51820",
                vec!["0.0.0.0/0".into()],
            )),
            ..bare.clone()
        };
        let peer = wg.wg.clone().unwrap();
        assert_eq!(
            direct_id(&wg),
            direct_id(&Route {
                wg: Some(WgPeer { private_key: "OTHER".into(), name: "renamed".into(), ..peer.clone() }),
                ..wg.clone()
            })
        );
        assert_ne!(
            direct_id(&wg),
            direct_id(&Route { wg: Some(WgPeer { endpoint: "5.6.7.8:51820".into(), ..peer }), ..wg.clone() })
        );
        let profile = OvpnProfile {
            name: "x".into(),
            config: "client\nremote a.example 1194\n<auth-user-pass>\nremote x\nSECRET\n</auth-user-pass>".into(),
            username: "u".into(),
            password: "p".into(),
        };
        let ov = Route { ovpn: Some(profile.clone()), ..bare.clone() };
        let with = |p: OvpnProfile| Route { ovpn: Some(p), ..ov.clone() };
        let config = |c: &str| OvpnProfile { config: c.into(), ..profile.clone() };
        assert_eq!(
            direct_id(&ov),
            direct_id(&with(OvpnProfile {
                name: "renamed".into(),
                config: "client\nremote a.example 1194\n<auth-user-pass>\nremote y\nNEW\n</auth-user-pass>".into(),
                password: "q".into(),
                ..profile.clone()
            }))
        );
        assert_ne!(direct_id(&ov), direct_id(&with(config("client\nremote b.example 1194"))));
        assert_ne!(direct_id(&ov), direct_id(&with(config("client\nremote a.example 443"))));
        assert_ne!(direct_id(&ov), direct_id(&with(config("client\nremote a.example 1194\nproto tcp"))));
        let shadow = SsProfile {
            name: "s".into(),
            server: "9.9.9.9".into(),
            port: 8388,
            method: "aes".into(),
            password: "pw".into(),
            plugin: None,
            plugin_opts: None,
        };
        let ss = Route { ss: Some(shadow.clone()), ..bare.clone() };
        assert_eq!(
            direct_id(&ss),
            direct_id(&Route { ss: Some(SsProfile { password: "other".into(), ..shadow }), ..ss.clone() })
        );
        assert_ne!(direct_id(&ss), direct_id(&Route { ts_exit: Some("100.64.0.1".into()), ..bare.clone() }));
        let proxy = |port, password: &str| Route {
            socks5: Some(Socks5Profile { port, password: password.into(), ..Default::default() }),
            ..bare.clone()
        };
        let s5 = proxy(1080, "pw");
        assert_eq!(direct_id(&s5), direct_id(&proxy(1080, "other")));
        assert_ne!(direct_id(&s5), direct_id(&proxy(1081, "pw")));
        for r in [&wg, &ov, &ss, &s5] {
            for secret in ["PRIVATE", "SECRET", "pw", "PUB"] {
                assert!(!direct_id(r).contains(secret));
            }
        }
    }

    #[test]
    fn older_rows_are_legacy() {
        assert!(legacy("r1"));
        assert!(!legacy(&direct_id(&nl())));
        assert!(!legacy(HOME));
        assert!(!legacy("direct"));
        assert!(!legacy("ts:100.64.0.1"));
    }

    /// Each connection counts once: in full when it opens while listening, then by its changes and the rest at its
    /// close; a replay adds only what happened unheard, and baselines what was open before recording began.
    #[test]
    fn connections_count_once() {
        let ev = |kind, id: &str, total: Option<(i64, i64)>, delta, closed, created| Ev {
            kind,
            id: id.into(),
            total,
            delta,
            tag: Some("r-nl".into()),
            closed,
            created,
            probe: None,
            path: None,
            uid: -1,
            rule: String::new(),
            host: String::new(),
        };
        // Its own route id: labels are the whole process's.
        let r7 = Route { id: "r7".into(), ..nl() };
        let setup = Setup { routes: vec![r7.clone()], default_route: "r7".into(), ..Setup::default() };
        let mut w = Worker::new(None);
        w.c.engine = (setup, [("r7".to_string(), "r-nl".to_string())].into_iter().collect(), IndexMap::new());
        w.c.started_at = 1_000;
        w.apply(
            vec![
                ev(NEW, "a", Some((100, 1000)), (0, 0), false, 2_000),
                ev(UPDATE, "a", None, (10, 20), false, 0),
                ev(CLOSED, "a", Some((150, 1100)), (0, 0), true, 2_000),
            ],
            false,
        );
        // A close whose New the engine dropped: in full if it began while listening, else not at all.
        w.apply(
            vec![ev(CLOSED, "b", Some((1, 2)), (0, 0), true, 3_000), ev(CLOSED, "c", Some((1, 2)), (0, 0), true, 500)],
            false,
        );
        // A replay: "a" was counted to its close, "d" was open before recording began, "e" began unheard.
        w.c.count_from = 2_500;
        w.apply(
            vec![
                ev(NEW, "a", Some((150, 1100)), (0, 0), true, 2_000),
                ev(NEW, "d", Some((7, 7)), (0, 0), false, 0),
                ev(NEW, "e", Some((3, 3)), (0, 0), false, 2_600),
            ],
            true,
        );
        w.apply(vec![ev(UPDATE, "d", None, (5, 5), false, 0)], false);
        let sums: Vec<(i64, i64)> = w
            .daily
            .iter()
            .map(|((_, app, exit), s)| {
                assert_eq!(("?", direct_id(&r7)), (app.as_str(), exit.clone()));
                (s.up, s.down)
            })
            .collect();
        assert_eq!(vec![(100 + 10 + 40 + 1 + 3 + 5, 1000 + 20 + 80 + 2 + 3 + 5)], sums);
        assert_eq!(i64::MAX, w.c.count_from);
        assert_eq!(vec!["d", "e"], {
            let mut seen: Vec<&str> = w.c.seen.keys().map(String::as_str).collect();
            seen.sort();
            seen
        });
    }

    /// What goes through a proxy counts once, for the app that sent it: not again as its program sends it on.
    #[test]
    fn what_a_proxy_sends_on_is_not_counted_again() {
        let ssh = "/usr/bin/ssh";
        let p = Socks5Profile { port: 1080, program: Some(ssh.into()), ..Default::default() };
        let proxy = Route { socks5: Some(p), ..Route::new("r8", Location::default()) };
        // Its own route id: labels are the whole process's.
        let other = Route { id: "r6".into(), ..nl() };
        let mut setup =
            Setup { routes: vec![other.clone(), proxy.clone()], default_route: "r6".into(), ..Setup::default() };
        setup.apps = [("/usr/bin/curl", "r8"), ("/usr/bin/wget", DIRECT), (ssh, DIRECT)]
            .map(|(app, to)| (app.to_string(), to.to_string()))
            .into();
        let tags: IndexMap<String, String> = [("r6", "r-nl"), ("r8", "r-s5")].map(|(k, v)| (k.into(), v.into())).into();
        let sent = |id: &str, app: &str, tag: &str| Ev {
            kind: NEW,
            id: id.into(),
            total: Some((1, 10)),
            delta: (0, 0),
            tag: Some(tag.into()),
            closed: false,
            created: 2_000,
            probe: None,
            path: Some(app.into()),
            uid: 1000,
            rule: String::new(),
            host: String::new(),
        };
        let counted = |setup: &Setup| {
            let mut w = Worker::new(None);
            w.c.engine = (setup.clone(), tags.clone(), IndexMap::new());
            w.c.started_at = 1_000;
            let on = [
                sent("a", "/usr/bin/curl", "r-s5"),
                sent("b", ssh, "direct"),
                sent("c", "/usr/bin/wget", "direct"),
                sent("d", ssh, "r-nl"),
            ];
            w.apply(on.into(), false);
            let mut rows: Vec<_> = w.daily.keys().map(|(_, app, exit)| (app.clone(), exit.clone())).collect();
            rows.sort();
            rows
        };
        let row = |app: &str, exit: &str| (app.to_string(), exit.to_string());
        let once =
            vec![row("/usr/bin/curl", &direct_id(&proxy)), row(ssh, &direct_id(&other)), row("/usr/bin/wget", DIRECT)];
        assert_eq!(once, counted(&setup));
        // No route in use goes through it: its program is an app like any other.
        setup.apps.shift_remove("/usr/bin/curl");
        assert!(counted(&setup).contains(&row(ssh, DIRECT)));
    }

    /// A history the earlier app kept opens unchanged: its ids, its database (made at an older version and upgraded in
    /// place) and the rows it wrote, which the app reads and adds to as before.
    #[test]
    fn the_earlier_apps_history_reads_on() {
        // The earlier app's ids: the same digest of the same fields.
        assert_eq!("r1@ac9778c8bc", direct_id(&nl()));
        let wg = WgPeer::new(
            "home",
            "PRIVATE",
            vec!["10.0.0.2/32".into()],
            "PUB",
            "1.2.3.4:51820",
            vec!["0.0.0.0/0".into()],
        );
        assert_eq!("r1@87f9bc57d1", direct_id(&Route { wg: Some(wg), ..Route::new("r1", Location::default()) }));

        // A version 1 database, as the earlier app first made it (no upload peaks, no combined runs), and its rows.
        let tmp = tempfile::tempdir().unwrap();
        let earlier = rusqlite::Connection::open(tmp.path().join("stats.db")).unwrap();
        let (now, nl) = (now_ms(), "r1@ac9778c8bc");
        let (h, d) = (hour_of(now), day_of(now));
        earlier
            .execute_batch(
                "CREATE TABLE hourly(h INTEGER, exit TEXT, up INTEGER, down INTEGER, PRIMARY KEY(h, exit)) WITHOUT ROWID;
                 CREATE TABLE daily(d INTEGER, app TEXT, exit TEXT, up INTEGER, down INTEGER, PRIMARY KEY(d, app, exit)) WITHOUT ROWID;
                 CREATE TABLE server(d INTEGER, exit TEXT, name TEXT, bytes INTEGER, PRIMARY KEY(d, exit, name)) WITHOUT ROWID;
                 CREATE TABLE peak(d INTEGER, exit TEXT, bps INTEGER, at INTEGER, PRIMARY KEY(d, exit)) WITHOUT ROWID;
                 CREATE TABLE span(start INTEGER PRIMARY KEY, end INTEGER, paused INTEGER);
                 CREATE TABLE exit(id TEXT PRIMARY KEY, code TEXT, name TEXT, hue INTEGER, via TEXT);
                 CREATE TABLE test(at INTEGER PRIMARY KEY, exit TEXT, via TEXT, server TEXT, ip TEXT, down INTEGER, up INTEGER, idle INTEGER, busy_down INTEGER, busy_up INTEGER);
                 PRAGMA user_version = 1;",
            )
            .unwrap();
        let upsert = |sql: &str, p: &[&dyn rusqlite::ToSql]| earlier.execute(sql, p).unwrap();
        for _ in 0..2 {
            upsert(
                "INSERT INTO hourly VALUES(?,?,?,?) ON CONFLICT(h, exit) DO UPDATE SET up=up+excluded.up, down=down+excluded.down",
                &[&h, &nl, &10i64, &100i64],
            );
            upsert(
                "INSERT INTO daily VALUES(?,?,?,?,?) ON CONFLICT(d, app, exit) DO UPDATE SET up=up+excluded.up, down=down+excluded.down",
                &[&d, &"firefox", &nl, &10i64, &100i64],
            );
            upsert(
                "INSERT INTO server VALUES(?,?,?,?) ON CONFLICT(d, exit, name) DO UPDATE SET bytes=bytes+excluded.bytes",
                &[&d, &nl, &"nl812.nordvpn.com", &110i64],
            );
        }
        upsert(
            "INSERT INTO daily VALUES(?,?,?,?,?) ON CONFLICT(d, app, exit) DO UPDATE SET up=up+excluded.up, down=down+excluded.down",
            &[&d, &"?", &"direct", &1i64, &2i64],
        );
        upsert("INSERT OR REPLACE INTO exit VALUES(?,?,?,?,?)", &[&nl, &"NL", &"Netherlands", &2, &"NordVPN"]);
        upsert("INSERT INTO peak VALUES(?,?,?,?)", &[&d, &nl, &5_000_000i64, &now]);
        upsert("INSERT OR REPLACE INTO span VALUES(?,?,?)", &[&(now - 60_000), &(now - 30_000), &0]);
        upsert("INSERT OR REPLACE INTO span VALUES(?,?,?)", &[&(now - 30_000), &(now - 10_000), &1]);
        upsert(
            "INSERT INTO test(at, exit, via, server, ip, down, up, idle, busy_down, busy_up) VALUES((SELECT MAX(?, IFNULL(MAX(at), 0) + 1) FROM test),?,?,?,?,?,?,?,?,?)",
            &[&(now - 5_000), &nl, &"NordVPN", &"nl812", &"203.0.113.7", &90_000_000i64, &20_000_000i64, &14, &0, &0],
        );
        drop(earlier);

        // Read by this app: upgraded in place to version 4, everything where it was.
        let mut w = Worker::new(Some(tmp.path().to_path_buf()));
        let exit = Exit { id: nl.into(), code: "NL".into(), name: "Netherlands".into(), hue: 2, via: "NordVPN".into() };
        assert_eq!(Some(&exit), w.exits().get(nl));
        let per_day = w.per_day(d - 1, d);
        assert_eq!(Some(&Bytes { up: 20, down: 200 }), per_day[&d].get(nl));
        assert_eq!(Some(&Bytes { up: 1, down: 2 }), per_day[&d].get("direct"));
        assert_eq!(Some(&Bytes { up: 20, down: 200 }), w.per_hour(d)[&(h - d * 24)].get(nl));
        assert_eq!(
            vec![("firefox".to_string(), nl.to_string(), 220), ("?".to_string(), "direct".to_string(), 3)],
            w.apps(d, d)
        );
        assert_eq!(vec![("nl812.nordvpn.com".to_string(), 220)], w.servers(nl, d, d));
        assert_eq!(
            vec![(now - 60_000, now - 30_000, false), (now - 30_000, now - 10_000, true)],
            w.spans(now - 3_600_000, now)
        );
        let test = Test {
            at: now - 5_000,
            exit: nl.into(),
            via: "NordVPN".into(),
            server: "nl812".into(),
            ip: "203.0.113.7".into(),
            down: 90_000_000,
            up: 20_000_000,
            idle: 14,
            busy_down: 0,
            busy_up: 0,
            grp: 0,
            n: 1,
        };
        assert_eq!(vec![test], w.tests());
        assert_eq!(4, w.db().unwrap().version().unwrap());
        assert!(w.app_names().is_empty(), "no names were kept then");

        // Added to as the earlier app did: the same rows grow. Its app's name is kept, as first seen.
        for name in ["Firefox", "Renamed"] {
            w.app_labels.insert("firefox".into(), name.into());
            w.add(now, "firefox", nl, Some("nl812.nordvpn.com"), 5, 50);
            w.flush_now(true).unwrap();
        }
        assert_eq!(Some(&Bytes { up: 30, down: 300 }), w.per_day(d, d)[&d].get(nl));
        assert_eq!(vec![("nl812.nordvpn.com".to_string(), 330)], w.servers(nl, d, d));
        let names: IndexMap<String, String> = [("firefox".to_string(), "Firefox".to_string())].into_iter().collect();
        assert_eq!(names, w.app_names());
        w.prune_now().unwrap();
        assert_eq!(1, w.tests().len());
        assert_eq!(Some(&exit), w.exits().get(nl));
        assert_eq!(names, w.app_names());

        // Back from 2.8.2, which marked the file as its own version and left the names in it.
        w.db().unwrap().exec_sql("PRAGMA user_version = 3", []).unwrap();
        drop(w);
        let mut w = Worker::new(Some(tmp.path().to_path_buf()));
        assert_eq!((names.clone(), 1), (w.app_names(), w.tests().len()));

        // The version before this one (3, without the names) opens the same way.
        let (apps, spans) = (w.apps(d, d), w.spans(now - 3_600_000, now));
        w.db().unwrap().exec_sql("DROP TABLE appname", []).unwrap();
        w.db().unwrap().exec_sql("PRAGMA user_version = 3", []).unwrap();
        drop(w);
        let mut w = Worker::new(Some(tmp.path().to_path_buf()));
        assert_eq!((apps, spans, 1), (w.apps(d, d), w.spans(now - 3_600_000, now), w.tests().len()));
        assert_eq!(4, w.db().unwrap().version().unwrap());
        // A name goes with the last row that needs it.
        w.app_labels.insert("firefox".into(), "Firefox".into());
        w.add(now, "firefox", nl, None, 1, 1);
        w.flush_now(true).unwrap();
        assert_eq!(names, w.app_names());
        w.db().unwrap().exec_sql("DELETE FROM daily", []).unwrap();
        w.prune_now().unwrap();
        assert!(w.app_names().is_empty());
    }

    /// A write that fails (a full disk) leaves what was saved on show. A file that can't be read is no empty one.
    #[test]
    fn a_failed_write_still_shows_what_was_saved_and_a_failed_read_is_said() {
        let tmp = tempfile::tempdir().unwrap();
        let open = || Worker { recording: || true, ..Worker::new(Some(tmp.path().to_path_buf())) };
        let mut w = open();
        let (now, d) = (now_ms(), day_of(now_ms()));
        assert_eq!(Some(vec![]), w.read_now(|w| w.apps(d, d)), "nothing recorded yet");
        w.add(now, "firefox", "nl", None, 5, 50);
        w.flush_now(true).unwrap();
        let saved = Some(vec![("firefox".to_string(), "nl".to_string(), 55)]);

        w.db().unwrap().exec_sql("PRAGMA query_only = 1", []).unwrap();
        w.pruned_day = -1;
        w.add(now, "firefox", "nl", None, 1, 1);
        assert!(w.flush_now(true).is_err() && w.maybe_prune().is_err(), "nothing can be written");
        assert_eq!(saved, w.read_now(|w| w.apps(d, d)));

        // Damaged in one place, then as a whole.
        w.db().unwrap().exec_sql("PRAGMA query_only = 0", []).unwrap();
        w.db().unwrap().exec_sql("DROP TABLE test", []).unwrap();
        assert_eq!(None, w.read_now(|w| (w.apps(d, d), w.tests())));
        assert!(w.read_now(|w| w.apps(d, d)).is_some(), "the failure is that read's alone");
        fs::write(tmp.path().join(FILE), "not a database ".repeat(100)).unwrap();
        let mut w = open();
        assert_eq!(None, w.read_now(|w| w.apps(d, d)));
    }

    /// A pause is in the file from its start, so a process killed before it ends leaves it; what can't be saved still
    /// opens the span, and nothing is kept while recording is off.
    #[test]
    fn a_pause_is_saved_as_it_starts() {
        let tmp = tempfile::tempdir().unwrap();
        let saved = || {
            let mut w = Worker::new(Some(tmp.path().to_path_buf()));
            w.rows("SELECT start, paused FROM span ORDER BY start", &[], |c| Ok((c.get_long(0)?, c.get_int(1)? == 1)))
        };
        let before = now_ms();
        let mut w = Worker::new(Some(tmp.path().to_path_buf()));
        w.phase_now(Phase::On, true).unwrap();
        w.sessions.open = Some((before - 60_000, false)); // connected a minute ago
        w.phase_now(Phase::Paused, true).unwrap();
        let (start, paused) = w.sessions.open.expect("the pause is open");
        assert!(paused && start >= before);
        assert!(saved().contains(&(start, true)), "{:?}", saved());
        assert!(saved().contains(&(before - 60_000, false)), "the connected span is closed: {:?}", saved());

        w.phase_now(Phase::Paused, false).unwrap();
        assert_eq!(None, w.sessions.open);

        // The end of a connection that couldn't be saved is saved when Stats is read, also while disconnected.
        w.sessions.closed.push_back((before - 120_000, before - 90_000, false));
        assert!(w.read_now(|_| ()).is_some() && w.sessions.closed.is_empty());
        assert!(saved().contains(&(before - 120_000, false)), "{:?}", saved());

        let mut nowhere = Worker::new(None);
        assert!(nowhere.phase_now(Phase::Paused, true).is_err());
        assert!(nowhere.sessions.open.is_some_and(|o| o.1));
    }

    /// Home traffic over Tailscale is the home network's, also when a route leaves by a Tailscale exit through the same
    /// tunnel: the rule that carried it tells them apart, in the engine's own words.
    #[test]
    fn home_traffic_over_tailscale_counts_as_home() {
        let mut setup = Setup {
            routes: vec![nl(), Route { ts_exit: Some("100.64.0.5".into()), ..Route::new("ts", Location::default()) }],
            default_route: "r1".into(),
            ..Setup::default()
        };
        setup.home.tailscale = true;
        setup.home.domains = vec!["home.example".into(), "nas.example".into()];
        setup.prefs.dns_rules = vec![DnsRule { names: "lan".into(), server: "100.64.0.9".into(), via: "ts".into() }];
        let route = |names: &str, addr: &str, tailnet| TsDnsRoute {
            names: names.into(),
            servers: vec![TsDnsServer { addr: addr.into(), tailnet }],
            applies: true,
        };
        setup.home.ts_dns = Some(TailnetDns {
            control_url: "https://controlplane.tailscale.com".into(),
            tailnet: String::new(),
            user: String::new(),
            routes: vec![route("corp.test", "100.64.0.53", true), route("public.test", "9.9.9.9", false)],
            confirmed: true,
        });
        for home in [
            "ip_cidr=100.64.0.0/10",
            "ip_cidr=[100.64.0.0/10 192.168.1.0/24]",
            "ip_cidr=[100.64.0.0/10 192.168.1.0/24 192.168.2.0/24...]",
            "domain_suffix=home.example",
            "domain_suffix=[home.example nas.example]",
            "domain_suffix=lan && ip_cidr=[10.0.0.0/8 172.16.0.0/12 192.168.0.0/16...]",
            "domain_suffix=corp.test && !domain_suffix=net.corp.test",
        ] {
            assert!(home_rule(home, &setup, TS_TAG), "{home}");
        }
        for route in [
            "",
            "ip_cidr=10.0.0.0/8",
            "ip_cidr=[10.0.0.0/8 100.64.0.0/10]",
            "domain_suffix=work.example",
            "domain_suffix=[home.example work.example]",
            "domain_suffix=public.test", // a server on the internet, through the default route
            "domain_suffix=other && ip_cidr=10.0.0.0/8",
            "process_path=/usr/bin/ssh",
            "domain_suffix=",
        ] {
            assert!(!home_rule(route, &setup, TS_TAG), "{route}");
        }

        let tags = [("r1".to_string(), "r-r1".to_string()), ("ts".into(), TS_TAG.into())].into_iter().collect();
        let exit = |tag, own, home, tested: Option<&str>| exit_of(tag, own, &tags, home, tested.map(String::from));
        assert_eq!(HOME, exit(Some(TS_TAG), "r1", true, None));
        assert_eq!(HOME, exit(Some(TS_TAG), "ts", true, None), "also from an app on that route");
        assert_eq!("ts", exit(Some(TS_TAG), "ts", false, None));
        assert_eq!("ts", exit(Some(TS_TAG), "r1", false, None), "the route's own networks and domains");
        assert_eq!(HOME, exit(Some("home-wg"), "r1", false, None));
        // Through its switch with Pause on trusted Wi-Fi: by where it went, in whichever order the engine names them.
        for (chain, want) in
            [("home-wg wg-home", HOME), ("wg-home home-wg", HOME), ("direct lan-40000 wg-home", DIRECT)]
        {
            let chain: Vec<String> = chain.split(' ').map(String::from).collect();
            assert_eq!(want, exit_of(first(&chain).as_deref(), "r1", &tags, false, None));
        }
        // A proxy on this computer, through its own switch.
        let open = [crate::compiler::proxy_open("r-r1", None), "r-r1".into()];
        assert_eq!("r1", exit_of(first(&open).as_deref(), "", &tags, false, None));
        // The engine's tag says which tunnel: the rule only tells the home network from a Tailscale exit on one tag.
        assert_eq!("r1", exit(Some("r-r1"), "r1", true, None));
        assert_eq!(DIRECT, exit(None, "r1", true, None));
        assert_eq!(DIRECT, exit(Some("direct"), "r1", true, None));
        // A node under test carries everything on the tunnel but the home network.
        assert_eq!("ts:100.64.0.6", exit(Some(TS_TAG), "ts", false, Some("ts:100.64.0.6")));
        assert_eq!(HOME, exit(Some(TS_TAG), "ts", true, Some("ts:100.64.0.6")));
        // With no route on a Tailscale exit the tunnel is the home network's alone.
        assert_eq!(HOME, exit_of(Some(TS_TAG), "r1", &IndexMap::new(), false, None));
        assert_eq!("gone", exit_of(Some("r-gone"), "r1", &tags, false, None));
    }

    /// The networks behind NetBird count as home too, and what a route on one of its exits carries under that route.
    #[test]
    fn home_traffic_over_netbird_counts_as_home() {
        let exit = Route {
            nb_exit: Some("exit-home".into()),
            destinations: vec!["10.9.0.0/16".into(), "10.8.0.0/16".into(), "work.example".into()],
            ..Route::new("nb", Location::default())
        };
        let mut setup = Setup { routes: vec![nl(), exit], default_route: "r1".into(), ..Setup::default() };
        setup.home.netbird = true;
        let lab = DnsRule { names: "lab".into(), server: "192.168.50.55".into(), via: dns_rules::VIA_NB.into() };
        setup.prefs.dns_rules = vec![lab];
        for home in [
            "ip_cidr=100.101.0.0/16",
            "ip_cidr=[192.168.50.0/24 10.9.0.0/16]",
            "domain_suffix=lab && ip_cidr=10.0.0.0/8",
        ] {
            assert!(home_rule(home, &setup, NB_TAG), "{home}");
        }
        for route in
            ["", "ip_cidr=[10.9.0.0/16 10.8.0.0/16]", "domain_suffix=work.example", "process_path=/usr/bin/ssh"]
        {
            assert!(!home_rule(route, &setup, NB_TAG), "{route}");
        }
        assert!(!home_rule("ip_cidr=100.101.0.0/16", &setup, "r-r1"));
        let tags = [("r1".to_string(), "r-r1".to_string()), ("nb".into(), NB_TAG.into())].into_iter().collect();
        assert_eq!(HOME, exit_of(Some(NB_TAG), "nb", &tags, true, None));
        assert_eq!("nb", exit_of(Some(NB_TAG), "r1", &tags, false, None));
        assert_eq!(HOME, exit_of(Some(NB_TAG), "r1", &IndexMap::new(), false, None), "no route on an exit");
    }

    /// A tailnet device whose address lies in NetBird's range is reached by the tailnet's names and that range: home too,
    /// though a route goes out through a Tailscale exit.
    #[test]
    fn a_tailnet_device_in_netbirds_range_counts_as_home() {
        let exit = Route { ts_exit: Some("100.64.0.5".into()), ..Route::new("ts", Location::default()) };
        let mut setup = Setup { routes: vec![nl(), exit], default_route: "r1".into(), ..Setup::default() };
        (setup.home.tailscale, setup.home.netbird) = (true, true);
        let range = "ip_cidr=100.101.0.0/16";
        let named = |names: &str| format!("domain_suffix={names} && {range}");
        for names in ["ts.net", "[ts.net tail1234.ts.net]"] {
            assert!(home_rule(&named(names), &setup, TS_TAG), "{names}");
            assert!(!home_rule(&named(names), &setup, NB_TAG), "{names}");
        }
        for route in [
            "domain_suffix=ts.net",
            "domain_suffix=[ts.net tail1234.ts.net]",
            "domain_suffix=ts.net && ip_cidr=[100.101.0.0/16 10.0.0.0/8]",
            "domain_suffix=ts.net && domain=login.example.org",
            &named("other.example"),
            &named("[ts.net other.example]"),
            &named("tail1234.ts.net"),
        ] {
            assert!(!home_rule(route, &setup, TS_TAG), "{route}");
        }
        // On a server of the user's own, only the domain they allowed.
        let mut own = setup.clone();
        own.home.ts_control_url = Some("https://hs.example.org".into());
        own.home.ts_suffix_allowed = Some("corp.example".into());
        assert!(home_rule(&named("corp.example"), &own, TS_TAG));
        assert!(!home_rule(&named("ts.net"), &own, TS_TAG) && !home_rule(&named("other.example"), &own, TS_TAG));
        // The engine has no such rule without NetBird.
        setup.home.netbird = false;
        assert!(!home_rule(&named("ts.net"), &setup, TS_TAG));
    }

    /// What goes to a website with a route of its own counts under the website, the most specific that covers the name,
    /// as long as its own route carried it; everything else counts under its app.
    #[test]
    fn a_websites_data_counts_under_it() {
        let on = |pairs: &[(&str, &str)]| pairs.iter().map(|(n, r)| (n.to_string(), r.to_string())).collect();
        let setup = Setup {
            // Their own route ids: labels are the whole process's.
            routes: vec![Route { id: "r8".into(), ..nl() }, Route { id: "r9".into(), ..nl() }],
            default_route: "r8".into(),
            sites: on(&[
                ("example.com", "r9"),
                ("shop.example.com", "r8"),
                ("bank.example", DIRECT),
                ("ads.example", crate::model::BLOCK),
            ]),
            ..Setup::default()
        };
        let tags = on(&[("r8", "r-r8"), ("r9", "r-r9")]);
        let site = |host: &str, tag| site_of(host, tag, &setup, &tags).map(|(name, _)| name);
        assert_eq!(Some("example.com"), site("example.com", Some("r-r9")));
        assert_eq!(Some("example.com"), site("www.example.com", Some("r-r9")));
        assert_eq!(Some("shop.example.com"), site("a.shop.example.com", Some("r-r8")));
        assert_eq!(None, site("a.shop.example.com", Some("r-r9")), "carried by another route's own domains");
        assert_eq!(None, site("example.com", Some("r-r8")), "the app's own route: a browser with its own DNS");
        assert_eq!(None, site("notexample.com", Some("r-r9")));
        assert_eq!(None, site("203.0.113.7", Some("r-r9")));
        assert_eq!(Some("bank.example"), site("bank.example", Some("direct")));
        assert_eq!(Some("bank.example"), site("bank.example", None));
        assert_eq!(None, site("ads.example", None), "refused: it carried nothing");

        let to = |domain: &str, destination: &str| {
            host(&Connection { domain: domain.into(), destination: destination.into(), ..Default::default() })
        };
        assert_eq!("www.example.com", to("WWW.example.com.", "203.0.113.7:443"));
        assert_eq!("example.com", to("", "example.com:443"));
        assert_eq!("203.0.113.7", to("", "203.0.113.7:443"));

        // Recorded as the website on its route; the app that opened it isn't noted for it.
        let ev = |id: &str, host: &str, tag: &str| Ev {
            kind: NEW,
            id: id.into(),
            total: Some((1, 10)),
            delta: (0, 0),
            tag: Some(tag.into()),
            closed: false,
            created: 2_000,
            probe: None,
            path: Some("/opt/none/such".into()),
            uid: 1000,
            rule: String::new(),
            host: host.into(),
        };
        let mut w = Worker::new(None);
        w.c.engine = (setup.clone(), tags.clone(), IndexMap::new());
        let (r8, r9) = (direct_id(&setup.routes[0]), direct_id(&setup.routes[1]));
        // Not until the user agreed to it: until then it counts under the app, on the route that carried it.
        w.apply(vec![ev("a", "www.example.com", "r-r9")], false);
        assert_eq!(vec![("/opt/none/such", r9.as_str())], w.daily.keys().map(|k| (&*k.1, &*k.2)).collect::<Vec<_>>());
        w.clear_pending();
        w.sites_now(true);
        w.apply(vec![ev("c", "www.example.com", "r-r9"), ev("b", "other.example", "r-r8")], false);
        let seen: HashSet<(&str, &str)> = w.daily.keys().map(|(_, app, exit)| (app.as_str(), exit.as_str())).collect();
        assert_eq!(HashSet::from([("site:example.com", r9.as_str()), ("/opt/none/such", r8.as_str())]), seen);
        // No longer agreed to: what its open connections still carry isn't recorded, the app's are.
        w.clear_pending();
        w.sites_now(false);
        let more = |id: &str| Ev { kind: UPDATE, total: None, delta: (1, 10), ..ev(id, "", "") };
        w.apply(vec![more("a"), more("b"), more("c")], false);
        w.apply(vec![Ev { kind: CLOSED, total: Some((9, 90)), ..ev("c", "www.example.com", "r-r9") }], false);
        assert!(w.daily.keys().all(|k| k.1 == "/opt/none/such"));
        assert_eq!(22, w.daily.values().map(|s| s.up + s.down).sum::<i64>());

        // A name of the home network's under the website, whose Tailscale exit shares the home network's tunnel.
        let home =
            crate::model::Home { tailscale: true, domains: vec!["git.example.com".into()], ..setup.home.clone() };
        let mut w = Worker::new(None);
        w.sites_now(true);
        w.c.engine = (Setup { home, ..setup.clone() }, on(&[("r9", TS_TAG)]), IndexMap::new());
        let by = |rule: &str, e: Ev| Ev { rule: format!("domain_suffix={rule}"), ..e };
        w.apply(
            vec![
                by("git.example.com", ev("a", "git.example.com", TS_TAG)),
                by("example.com", ev("b", "www.example.com", TS_TAG)),
            ],
            false,
        );
        let seen: HashSet<(&str, &str)> = w.daily.keys().map(|(_, app, exit)| (app.as_str(), exit.as_str())).collect();
        assert_eq!(HashSet::from([("/opt/none/such", HOME), ("site:example.com", r9.as_str())]), seen);
    }

    /// Traffic of a known user but no known program is one row, apart from traffic nothing is known of.
    #[test]
    fn traffic_without_a_program_is_other_system_traffic() {
        let ev = |uid, path: Option<&str>| Ev {
            kind: NEW,
            id: "a".into(),
            total: None,
            delta: (0, 0),
            tag: None,
            closed: false,
            created: 0,
            probe: None,
            path: path.map(String::from),
            uid,
            rule: String::new(),
            host: String::new(),
        };
        let setup = Setup::default();
        assert_eq!(OTHER, app_of(&ev(0, Some("")), &setup));
        assert_eq!(OTHER, app_of(&ev(1000, None), &setup));
        assert_eq!("?", app_of(&ev(-1, None), &setup));
        assert_eq!("/opt/none/such", app_of(&ev(1000, Some("/opt/none/such")), &setup));
    }

    /// One route's histories by protocol read apart: the protocol joins the provider in the label.
    #[test]
    fn protocol_in_the_label() {
        let with = |p: &str| with_loc(&nl(), Location { protocol: Some(p.into()), ..nl().loc });
        assert_eq!("Nord", via(&nl()));
        assert_eq!("Nord · OpenVPN TCP", via(&with("openvpn_tcp")));
        assert_eq!("Nord · OpenVPN", via(&with("openvpn_udp")));
        assert_eq!("Nord · Automatic", via(&with("auto")));
        assert_ne!(direct_id(&nl()), direct_id(&with("openvpn_tcp")));
    }

    fn setup(routes: Vec<Route>) -> Setup {
        Setup { default_route: "exit".into(), routes, ..Setup::default() }
    }

    fn peer(name: &str, endpoint: &str, key: &str) -> WgPeer {
        WgPeer::new(name, "private", vec!["10.0.0.2/32".into()], key, endpoint, vec!["0.0.0.0/0".into()])
    }

    /// Through "entry", whose server is `first`.
    fn through(first: WgPeer) -> Setup {
        let exit = peer("Exit", "192.0.2.3:51820", "X");
        setup(vec![
            Route { wg: Some(first), ..Route::new("entry", Location::default()) },
            Route { wg: Some(exit), via: Some("entry".into()), ..Route::new("exit", Location::default()) },
        ])
    }

    #[test]
    fn changing_the_entry_server_in_place_starts_a_new_via_history() {
        let entry = || peer("Entry", "192.0.2.1:51820", "A");
        let first = through(entry());
        let id = note("exit", &first);
        assert_eq!(id, id_in("exit", &first));
        assert_ne!(id, id_in("exit", &through(peer("Entry", "192.0.2.2:51820", "A"))));
        assert_ne!(id, id_in("exit", &through(peer("Entry", "192.0.2.1:51820", "B"))));
        assert_eq!(
            id,
            note("exit", &through(WgPeer { name: "Renamed".into(), private_key: "another".into(), ..entry() }))
        );
        assert_eq!("entry@e7eaaca6b2", id_in("entry", &first), "a route on its own keeps its history");
        assert_eq!("exit@54247ea22a", direct_id(&first.routes[1]), "recorded before the entry's server counted");
    }

    #[test]
    fn pins_sharing_a_host_have_separate_via_histories_but_keep_their_direct_id() {
        let pin = |name: &str| Location {
            provider: "airvpn".into(),
            country_code: Some("US".into()),
            pinned: Some(Server { name: name.into(), host: "us.vpn.airdns.org".into(), ..Server::default() }),
            ..Location::default()
        };
        let via = |name: &str| {
            let mut s = through(peer("Entry", "192.0.2.1:51820", "A"));
            s.routes[0] = Route::new("entry", pin(name));
            s
        };
        assert_eq!("entry@b6526e5b1e", id_in("entry", &via("Aladfar")));
        assert_eq!("entry@b6526e5b1e", id_in("entry", &via("Aquila")));
        assert_ne!(id_in("exit", &via("Aladfar")), id_in("exit", &via("Aquila")));
        let exit = |name: &str| {
            let mut s = through(peer("Entry", "192.0.2.1:51820", "A"));
            s.routes[1] = Route { via: Some("entry".into()), ..Route::new("exit", pin(name)) };
            s
        };
        assert_ne!(id_in("exit", &exit("Aladfar")), id_in("exit", &exit("Aquila")));
    }

    #[test]
    fn a_failed_close_keeps_the_end_at_disconnect_or_pause() {
        let mut s = Sessions::default();
        let failed = |_: i64, _: i64, _: bool| Err(Error::State("write failed".into()));
        let mut saved = vec![];
        s.change(Phase::On, 0);
        s.change(Phase::Off, 20);
        assert!(s.flush_closed(failed).is_err());
        assert_eq!(None, s.open);
        s.change(Phase::On, 80);
        let mut save = |s: &mut Sessions| {
            s.flush_closed(|start, end, paused| {
                saved.push((start, end, paused));
                Ok(())
            })
            .unwrap();
            saved.clone()
        };
        assert_eq!(vec![(0, 20, false)], save(&mut s));
        assert_eq!(Some((80, false)), s.open);
        s.change(Phase::Paused, 90);
        assert!(s.flush_closed(failed).is_err());
        assert_eq!(Some((90, true)), s.open);
        s.change(Phase::Off, 100);
        assert_eq!(vec![(0, 20, false), (80, 90, false), (90, 100, true)], save(&mut s));

        // A delete drops what was still to be written and starts the current span again.
        s.change(Phase::On, 110);
        s.change(Phase::Paused, 120);
        s.reset(130);
        assert_eq!((3, Some((130, true))), (save(&mut s).len(), s.open));
    }

    #[test]
    fn daily_maintenance_follows_local_midnight() {
        let zone = crate::clock::tests::NewYork;
        let start = |y, m, d| zone.with_ymd_and_hms(y, m, d, 0, 0, 0).unwrap();
        let hours = |h: u64| Duration::from_secs(h * 3600);
        assert_eq!(hours(23), until_midnight(&start(2026, 3, 8)));
        assert_eq!(hours(25), until_midnight(&start(2026, 11, 1)));
        let before = start(2026, 3, 8) - chrono::TimeDelta::milliseconds(1);
        assert_eq!(Duration::from_millis(1), until_midnight(&before));
    }

    fn test_at(at: i64, exit: &str, grp: i64) -> Test {
        Test {
            at,
            exit: exit.into(),
            via: String::new(),
            server: String::new(),
            ip: String::new(),
            down: 1,
            up: 1,
            idle: 0,
            busy_down: 0,
            busy_up: 0,
            grp,
            n: if grp == 0 { 1 } else { 2 },
        }
    }

    /// After a clock was set back, a test keeps its own time instead of following the latest one.
    #[test]
    fn a_test_keeps_its_time_and_a_combined_run_moves_together() {
        let solo = |at: i64, taken: &[i64]| place_tests(vec![test_at(at, "r", 0)], &taken.iter().copied().collect());
        assert_eq!(vec![test_at(50, "r", 0)], solo(50, &[1000]));
        assert_eq!(vec![test_at(52, "r", 0)], solo(50, &[1000, 50, 51]));
        let run = ["all", "one", "two"].iter().zip(100..).map(|(e, at)| test_at(at, e, 100)).collect();
        let placed = place_tests(run, &HashSet::from([101, 104, 108, 1000]));
        assert_eq!(vec![test_at(105, "all", 105), test_at(106, "one", 105), test_at(107, "two", 105)], placed);
        assert!(place_tests(vec![], &HashSet::new()).is_empty());
    }

    #[test]
    fn recording_intervals_follow_the_current_session() {
        let first = replay_from(10_000, 10_400, i64::MAX);
        assert_eq!(10_000, first);
        assert_eq!(10_000, replay_from(10_000, 15_000, first));
        assert_eq!(20_000, replay_from(20_000, 20_100, i64::MAX));
        // A later gap keeps its overlap through retries.
        let gap = replay_from(10_000, 25_000, i64::MAX);
        assert_eq!((23_000, 23_000), (gap, replay_from(10_000, 32_000, gap)));
    }

    #[test]
    fn live_takes_fresh_opening_bytes_once_and_skips_backlog() {
        let live = |created, reset, exit| live_event(NEW, created, 10_000, 10_500, reset, exit);
        assert!(live(10_400, false, "route"));
        assert!(!live(10_400, true, "route"));
        assert!(!live(10_400, false, DIRECT));
        assert!(!live(9_999, false, "route"));
        assert!(!live_event(NEW, 10_400, 10_000, 11_401, false, "route"));
        assert!(live_event(UPDATE, 0, 10_000, 11_401, false, "route"));
        assert!(live_event(CLOSED, 10_400, 10_000, 11_401, false, "route"));
    }

    #[test]
    fn a_close_without_totals_ends_a_known_connection() {
        let mut w = Worker::new(None);
        let mut send = |kind, total: Option<(i64, i64)>, reset| {
            let e = Ev {
                kind,
                id: "peer".into(),
                total,
                delta: (0, 0),
                tag: None,
                closed: false,
                created: if total.is_some() { 1 } else { 0 },
                probe: None,
                path: None,
                uid: -1,
                rule: String::new(),
                host: String::new(),
            };
            w.apply(vec![e], reset);
            (w.c.seen.contains_key("peer"), w.c.done.contains("peer"))
        };
        assert_eq!((true, false), send(NEW, Some((100, 200)), true));
        assert_eq!((false, true), send(CLOSED, None, false));
        assert_eq!((false, true), send(CLOSED, Some((110, 230)), false), "it stays closed");
    }
}
