//! Backup and restore: the page, and the dialog that makes a backup file or puts one's setup in place of the one here.
//! What it holds is in memory only: the passphrase, the file and what it opens to never reach the disk or the log.

use super::*;
use crate::backup::{self, Contents, Reason, Review, Unwritten, count};
use crate::ui::importer;
use crate::ui::{Ui, country_opts};
use std::path::PathBuf;
use std::sync::Arc;

const HOLDS: &str = "Your routes, app and website choices, favourites, profiles, own servers and your settings. Keys and passwords of your own \
     servers and home WireGuard only if you choose.";
/// What a backup leaves out.
pub const LEAVES: &str = "Provider sign-ins are never saved in a backup: after restoring, sign in to each provider again. Your \
     Tailscale and NetBird sign-ins and trusted Wi-Fi are left out too. Statistics stay on this computer.";
const KEYS_OFF: &str = "Off: own servers are saved without keys or passwords, and home WireGuard is left out. After restoring, \
     add each WireGuard server's config again, even on this computer. Other own servers need their config on a new \
     computer. Until then, traffic on those routes is blocked.";
const KEYS_ON: &str = "The file holds your own servers' keys and passwords, so it needs a strong passphrase.";
const KEYS_NONE: &str = "You have no own servers or home WireGuard, so there are no keys or passwords to include.";
/// Said when what is here can't be kept beside a backup.
pub const KEEP_TOO_MUCH: &str = "Your current setup can't be kept beside this backup: together they hold more profiles, routes or \
     own servers than unbraid keeps, or more than one backup file can hold.";
/// Said of a name that is taken.
pub const TAKEN: &str =
    "unbraid saves a backup only to a new file, so that one was left as it was. Save again and choose a new name.";
/// Said when nothing could be written there.
pub const UNWRITTEN: &str = "Couldn't save the backup there. Try another place.";
/// Said when the setup changed while it was being replaced.
const BUSY: &str = "Couldn't restore: your settings changed meanwhile. Try again.";
/// Said before a restore while connected.
pub const RECONNECTS: &str =
    "unbraid is connected. It reconnects with the restored setup, and apps may be offline for a few seconds.";
const PICK: &str = "Restore a backup";
const SAVE: &str = "Save the backup";

pub(super) fn backup_page() -> Vec<Group> {
    vec![
        group(
            "",
            vec![
                row("Back up settings", "Save a file locked with a passphrase you choose")
                    .act(Act::BackUp, "")
                    .icon(Glyph::File)
                    .end(End::Chevron),
                row("Restore settings", "Replace this setup with one from a backup file")
                    .act(Act::Restore, "")
                    .icon(Glyph::Layers)
                    .end(End::Chevron),
            ],
        ),
        caption(format!("A backup holds: {}", HOLDS.replacen('Y', "y", 1))),
        caption(LEAVES),
        caption(
            "Restore works on this computer or another one with this version of unbraid or a newer one. Backups made by \
             the Android and Mac apps can't be restored here.",
        ),
    ]
}

// ---- what a restore says -----------------------------------------------------------------------------------------------

/// What setup `s` holds, counted: the choices of every profile, and of the setup in use when no profile holds it.
fn held(s: &Setup) -> String {
    let apps: usize = s.saved().iter().map(|p| p.apps.len()).sum();
    let apps = apps + if s.loose() { s.apps.len() } else { 0 };
    let sites: HashSet<&String> = s.sites.keys().chain(s.profiles.iter().flat_map(|p| p.sites.keys())).collect();
    let sites = if sites.is_empty() { String::new() } else { format!("{}, ", count(sites.len(), "website")) };
    format!(
        "{}, {}, {sites}{}, {}",
        count(s.routes.len(), "route"),
        count(apps, "app choice"),
        count(s.profiles.len(), "profile"),
        count(s.servers.len(), "own server")
    )
}

/// Website rules left out of the backup because they cover shared endings: at most three named, and how many more.
fn shared_sites(names: &[String]) -> Option<String> {
    match names {
        [] => None,
        [one] => Some(format!("The website rule for {one} was left out because it covers a shared ending.")),
        _ => {
            let more = if names.len() > 3 { format!(" and {} more", names.len() - 3) } else { String::new() };
            let named = names[..names.len().min(3)].join(", ");
            let n = count(names.len(), "website rule");
            Some(format!("{n} were left out because they cover shared endings: {named}{more}."))
        }
    }
}

/// What this computer is signed in to: the providers' accounts, and Tailscale.
#[derive(Default)]
pub struct SignIns {
    pub accounts: IndexMap<String, String>,
    pub tailscale: bool,
}

/// What `s`'s routes and DNS rules go through that nobody is signed in to here, `home` being this computer's; none when
/// that is all of them.
fn sign_ins(s: &Setup, home: &Home, to: &SignIns) -> Option<String> {
    let used: indexmap::IndexSet<&str> =
        s.routes.iter().filter(|r| !r.imported()).map(|r| r.loc.provider.as_str()).collect();
    let out = used.into_iter().filter(|p| !to.accounts.contains_key(*p));
    let mut names: Vec<&str> = out.map(|p| crate::providers::get(p).map_or(p, |x| x.name())).collect();
    let through = |exit: fn(&Route) -> bool, via: &str| {
        s.routes.iter().any(exit) || s.prefs.dns_rules.iter().any(|r| r.via == via)
    };
    names.extend((!to.tailscale && through(|r| r.ts_exit.is_some(), "ts")).then_some("Tailscale"));
    let out = !home.netbird_ready() || home.nb_refused;
    names.extend((out && through(|r| r.nb_exit.is_some(), "nb")).then_some("NetBird"));
    (!names.is_empty()).then(|| names.join(", "))
}

/// A line of the dialog, or of the command's answer: small print unless it is a sentence of its own, in the bad ink when
/// something is lost or open to others.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Line {
    pub text: String,
    pub small: bool,
    pub bad: bool,
}

/// A backup saved with keys can still have servers that wait for their config from an earlier restore.
fn missing_config_note(keys: bool, missing: usize) -> Option<String> {
    let saved = if keys { "Keys and passwords included where available." } else { "No server keys or passwords." };
    let add = count(missing, "server config");
    (missing > 0)
        .then(|| format!("{saved} Add {add}. Those routes stay blocked. Website, home and local rules still apply."))
}

fn say(text: impl Into<String>) -> Line {
    Line { text: text.into(), ..Line::default() }
}

fn small(text: impl Into<String>, bad: bool) -> Line {
    Line { text: text.into(), small: true, bad }
}

/// What restoring backup `c` over `here` does, `keep`ing the setup here or not, as review `r` found it.
pub fn summary(c: &Contents, here: &Setup, r: &Review, keep: bool, to: &SignIns) -> Vec<Line> {
    let b = &c.setup;
    let day = chrono::DateTime::from_timestamp_millis(c.created).map(|t| t.with_timezone(&chrono::Local));
    let day = day.map(|t| format!(" on {}", t.format("%-d %B %Y"))).unwrap_or_default();
    let by = if c.app.is_empty() { String::new() } else { format!(" by unbraid {}", c.app) };
    let mut out = vec![say(format!("Saved{day}{by}: {}.", held(b)))];
    if !here.untouched() {
        out.push(say(if keep && r.keep_as.is_some() {
            "It replaces your profiles, favourites and settings on this computer.".into()
        } else {
            format!("It replaces what is on this computer now: {}, your favourites and settings.", held(here))
        }));
    }
    let blocked =
        sign_ins(b, &r.target.home, to).map(|p| format!(" What goes through {p} stays blocked until you sign in."));
    let stay = "Your sign-ins to providers, Tailscale and NetBird stay as they are.";
    out.push(small(format!("{stay}{}", blocked.unwrap_or_default()), false));
    out.extend(shared_sites(&c.dropped_sites).map(|t| small(t, true)));
    out.extend(missing_config_note(c.keys, r.missing).map(|t| small(t, true)));
    if here.home.wg.is_some() && !(c.keys && b.home.wg == here.home.wg) {
        out.push(match (c.keys, b.home.wg.is_some()) {
            (false, _) => small("Your home WireGuard stays as it is on this computer.", false),
            (true, true) => small("Your home WireGuard is replaced by the one in this backup.", false),
            (true, false) => small("Your home WireGuard on this computer is removed: this backup has none.", true),
        });
    }
    out.extend(r.notes.iter().map(|n| small(n.as_str(), true)));
    out
}

/// What the user accepts with `weak` servers.
pub fn weak_caption(weak: &[String]) -> String {
    let these = if weak.len() == 1 { "this server" } else { "these servers" };
    format!(
        "{}\nSomeone between you and {these} may be able to read or change the traffic. Restore waits until you accept it.",
        weak.join("\n")
    )
}

/// What was restored, in sentences.
fn restored(r: &Review, saved: bool, connected: bool, to: &SignIns) -> String {
    let s = &r.target;
    let mut out = vec![if saved {
        "Settings restored.".to_string()
    } else {
        "Settings restored, but they couldn't be saved yet. Keep unbraid open and try again from the notice.".into()
    }];
    let kept = r.keep_as.as_ref().filter(|n| s.profiles.last().is_some_and(|p| p.name == **n));
    out.extend(kept.map(|n| format!("Your current setup is kept as the profile {n}.")));
    let bare: Vec<String> =
        s.servers.iter().filter(|v| v.keyless).map(|v| backup::label(&v.name(), "an own server")).collect();
    if !bare.is_empty() {
        out.push(format!(
            "Add the config again for {} in Settings, Providers & servers. Until then, traffic on those routes is blocked.",
            bare.join(", ")
        ));
    }
    out.extend(
        sign_ins(s, &s.home, to).map(|p| format!("Sign in to {p}: what goes through there is blocked until then.")),
    );
    if connected {
        out.push("unbraid is reconnecting with them.".into());
    }
    out.join(" ")
}

/// What was saved, in a sentence. `left_out`: own servers' keys and passwords.
pub fn saved(left_out: bool) -> String {
    let without = if left_out { " without server keys and passwords" } else { "" };
    format!(
        "Backup saved{without}. Keep the file and your passphrase: without the passphrase nobody can open it, not even \
         you."
    )
}

// ---- when Restore may be clicked ---------------------------------------------------------------------------------------

/// One review asked for: of `backup` over `here`, keeping what is here or not.
#[derive(Clone)]
pub struct Ask {
    pub here: Setup,
    pub backup: Arc<Contents>,
    pub keep: bool,
}

impl Ask {
    fn same(&self, other: &Ask) -> bool {
        Arc::ptr_eq(&self.backup, &other.backup) && self.keep == other.keep && self.here == other.here
    }
}

/// When Restore may be clicked: a review counts only for the very backup it was made for, the setup here and the keep
/// choice, and weak servers are accepted for one backup only.
#[derive(Clone, Default)]
pub struct Gate {
    backup: Option<Arc<Contents>>,
    asked: Option<Ask>,
    result: Option<Arc<Review>>,
    pub accept_weak: bool,
}

impl Gate {
    /// Backup `c` opened: nothing reviewed or accepted for another one carries over.
    pub fn open(&mut self, c: Arc<Contents>) {
        *self = Gate { backup: Some(c), ..Gate::default() };
    }

    /// The review to start for `here` and `keep`; none while one for them is under way or in.
    pub fn ask(&mut self, here: &Setup, keep: bool) -> Option<Ask> {
        let a = Ask { here: here.clone(), backup: self.backup.clone()?, keep };
        if self.asked.as_ref().is_some_and(|o| o.same(&a)) {
            return None;
        }
        (self.asked, self.result) = (Some(a.clone()), None);
        Some(a)
    }

    /// `r` for `a`: dropped unless `a` is still the one asked.
    pub fn answer(&mut self, a: &Ask, r: Review) {
        if self.asked.as_ref().is_some_and(|o| o.same(a)) {
            self.result = Some(Arc::new(r));
        }
    }

    /// The review to restore, if it may go over `here` with `keep`.
    pub fn ready(&self, here: &Setup, keep: bool) -> Option<Arc<Review>> {
        let r = self.result.clone()?;
        let fits = r.here == *here && self.asked.as_ref().is_some_and(|a| a.keep == keep);
        (fits && (r.weak.is_empty() || self.accept_weak)).then_some(r)
    }
}

// ---- the dialog --------------------------------------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Step {
    #[default]
    Closed,
    /// Asks the passphrase of a new backup.
    Save,
    /// Asks the file's.
    Open,
    Confirm,
    Done,
}

/// The dialog as it stands. A step's work carries [`Flow::number`]: it is dropped once the dialog is another one.
#[derive(Clone)]
pub struct Flow {
    pub step: Step,
    number: u64,
    pass: String,
    again: String,
    /// Own servers' keys and passwords too; off unless the user turns it on.
    keys: bool,
    keep: bool,
    busy: bool,
    /// The backup is made and waits for its file: what it was made with can't change.
    choosing: bool,
    /// Why the last try failed, or in the last step what happened.
    message: String,
    ok: bool,
    file: Arc<Vec<u8>>,
    gate: Gate,
}

impl Default for Flow {
    fn default() -> Flow {
        Flow {
            step: Step::Closed,
            number: 0,
            pass: String::new(),
            again: String::new(),
            keys: false,
            keep: true,
            busy: false,
            choosing: false,
            message: String::new(),
            ok: false,
            file: Arc::default(),
            gate: Gate::default(),
        }
    }
}

impl Flow {
    /// The dialog at `step`, everything of the one before forgotten.
    fn go(&mut self, step: Step) {
        *self = Flow { step, number: self.number + 1, ..Flow::default() };
    }

    fn finish(&mut self, ok: bool, text: impl Into<String>) {
        self.go(Step::Done);
        (self.ok, self.message) = (ok, text.into());
    }
}

/// A switch of the dialog.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Choice {
    /// "keys", "weak" or "keep".
    pub key: String,
    pub title: String,
    pub sub: String,
    pub on: bool,
    pub enabled: bool,
}

/// The dialog in words: lines, switches, the passphrase fields it has (0 to 2), and lines under them.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct FlowView {
    pub open: bool,
    /// Another number, another dialog: its fields start empty.
    pub number: i32,
    pub title: String,
    pub lines: Vec<Line>,
    pub choices: Vec<Choice>,
    pub fields: i32,
    pub under: Vec<Line>,
    /// The button; "" when there is only Close.
    pub confirm: String,
    pub ready: bool,
    pub busy: bool,
    /// The fields and switches can change.
    pub editable: bool,
}

pub fn flow_view(f: &Flow, here: &Setup, to: &SignIns, connected: bool) -> FlowView {
    let mut v = FlowView {
        open: f.step != Step::Closed,
        number: f.number as i32,
        busy: f.busy,
        editable: !f.busy && !f.choosing,
        ..FlowView::default()
    };
    let error = |v: &mut FlowView| v.under.extend((!f.message.is_empty()).then(|| small(&f.message, true)));
    match f.step {
        Step::Closed => {}
        Step::Save => {
            let secrets = backup::has_secrets(here);
            v.title = "Back up settings".into();
            v.lines.push(say(HOLDS));
            if !here.on_wifi.is_empty() {
                let n = count(here.on_wifi.len(), "Wi-Fi network");
                v.lines.push(small(format!("Includes the profiles of {n}, by name."), false));
            }
            v.lines.push(small(LEAVES, false));
            v.choices.push(Choice {
                key: "keys".into(),
                title: "Include server keys and passwords".into(),
                sub: if !secrets {
                    KEYS_NONE
                } else if f.keys {
                    KEYS_ON
                } else {
                    KEYS_OFF
                }
                .into(),
                on: f.keys && secrets,
                enabled: secrets && v.editable,
            });
            v.fields = 2;
            let problem = backup::pass_problem(&f.pass, &f.again, f.keys && secrets);
            if !f.pass.is_empty() {
                let (n, text) = backup::strength(&f.pass);
                v.under.push(small(text, n == 0));
            }
            v.under.extend(problem.iter().filter(|p| !p.is_empty()).map(|p| small(p, true)));
            v.under.push(small("You need this passphrase to restore. unbraid can't recover it.", false));
            if f.busy {
                v.under.push(small("Saving the backup. This takes a few seconds.", false));
            }
            error(&mut v);
            v.confirm = "Save backup".into();
            v.ready = problem.is_none() && v.editable;
        }
        Step::Open => {
            v.title = "Restore settings".into();
            v.lines.push(say("Type the passphrase this backup was saved with. Nothing changes until you confirm."));
            v.fields = 1;
            if f.busy {
                v.under.push(small("Opening the backup. This takes a few seconds.", false));
            }
            error(&mut v);
            v.confirm = "Open".into();
            v.ready = !f.pass.is_empty() && v.editable;
        }
        Step::Confirm => {
            v.title = "Restore this backup?".into();
            v.confirm = "Restore".into();
            let (Some(c), Some(r)) = (&f.gate.backup, &f.gate.result) else {
                v.lines.push(small("Checking what the restore changes…", false));
                return v;
            };
            v.lines = summary(c, here, r, f.keep, to);
            if connected {
                v.lines.push(small(RECONNECTS, false));
            }
            if !r.weak.is_empty() {
                v.choices.push(Choice {
                    key: "weak".into(),
                    title: "Accept weak security to restore".into(),
                    sub: weak_caption(&r.weak),
                    on: f.gate.accept_weak,
                    enabled: v.editable,
                });
            }
            match &r.keep_as {
                Some(name) => v.choices.push(Choice {
                    key: "keep".into(),
                    title: "Keep my current setup".into(),
                    sub: format!(
                        "Saved as the profile {name}, to switch back later. Your other profiles here are replaced."
                    ),
                    on: f.keep,
                    enabled: v.editable,
                }),
                None if !here.untouched() => v.under.push(small(KEEP_TOO_MUCH, false)),
                None => {}
            }
            v.ready = v.editable && f.gate.ready(here, f.keep).is_some();
        }
        Step::Done => {
            v.title = if f.ok { "Done" } else { "Not done" }.into();
            v.lines.push(Line { bad: !f.ok, ..say(&f.message) });
        }
    }
    v
}

impl Ui {
    /// Runs slow `work` off the window's thread for the dialog as it is now, busy meanwhile, then `then` with what it
    /// gave: dropped when the dialog is another one by then.
    async fn step<T: Send + 'static>(
        &self,
        work: impl FnOnce() -> T + Send + 'static,
        then: impl FnOnce(&mut Flow, T),
    ) {
        let mut number = 0;
        self.backup.send_modify(|f| {
            (f.busy, f.message) = (true, String::new());
            number = f.number;
        });
        let done = self.rt().spawn_blocking(work).await.ok();
        self.backup.send_if_modified(|f| {
            if f.number != number {
                return false;
            }
            f.busy = false;
            match done {
                Some(t) => then(f, t),
                None => f.finish(false, "Something went wrong. Try again."),
            }
            true
        });
    }

    /// The dialog that makes a backup.
    pub fn start_backup(&self) {
        self.backup.send_modify(|f| f.go(Step::Save));
    }

    /// Cancel, Close, Esc: not while something is under way, as it may be the restore itself.
    pub fn close_backup(&self) {
        self.backup.send_modify(|f| {
            if !f.busy {
                f.go(Step::Closed);
            }
        });
    }

    /// The passphrase fields as typed.
    pub fn type_backup(&self, pass: &str, again: &str) {
        self.backup.send_modify(|f| {
            if !f.busy && !f.choosing {
                (f.pass, f.again, f.message) = (pass.into(), again.into(), String::new());
            }
        });
    }

    /// Switch `key` of the dialog ([`Choice::key`]).
    pub fn set_backup(&self, key: &str, on: bool) {
        self.backup.send_modify(|f| match key {
            _ if f.busy || f.choosing => {}
            "keys" => f.keys = on,
            "weak" => f.gate.accept_weak = on,
            "keep" => f.keep = on,
            _ => {}
        });
    }

    /// The dialog's button.
    pub async fn confirm_backup(self: Arc<Self>) {
        let f = self.backup.borrow().clone();
        let here = self.store().current();
        if !flow_view(&f, &here, &SignIns::default(), false).ready {
            return;
        }
        match f.step {
            Step::Save => self.save_backup(f, here).await,
            Step::Open => {
                let (file, pass) = (f.file.clone(), f.pass.clone());
                self.step(
                    move || backup::open(&file, &pass),
                    |f, opened| match opened {
                        Ok(c) => {
                            f.go(Step::Confirm);
                            f.gate.open(Arc::new(c));
                        }
                        // Only another passphrase is worth another try.
                        Err(e) if e.reason == Reason::Passphrase => f.message = e.to_string(),
                        Err(e) => f.finish(false, e.to_string()),
                    },
                )
                .await;
            }
            Step::Confirm => {
                let Some(r) = f.gate.ready(&here, f.keep) else { return };
                let ui = self.clone();
                self.step(
                    move || ui.restore(&r),
                    |f, done| match done {
                        Ok(text) => f.finish(true, text),
                        Err(text) => f.finish(false, text),
                    },
                )
                .await;
            }
            Step::Closed | Step::Done => {}
        }
    }

    /// The backup is made and sealed first, then the file it goes to is chosen.
    async fn save_backup(&self, f: Flow, here: Setup) {
        let secrets = backup::has_secrets(&here);
        let (keys, pass) = (f.keys && secrets, f.pass);
        let mut made = None;
        self.step(
            move || backup::make(&here, keys, &pass),
            |f, r| match r {
                Ok(b) => (made, f.choosing) = (Some(b), true),
                Err(e) => f.finish(false, e.to_string()),
            },
        )
        .await;
        let Some(sealed) = made else { return };
        let path = crate::desktop::save_file(SAVE, &backup::file_name()).await;
        self.write_backup(f.number, path, sealed, secrets && !keys).await;
    }

    /// Writes `sealed` to the file chosen in dialog `number`; closed meanwhile, nothing is written.
    async fn write_backup(&self, number: u64, path: Option<PathBuf>, sealed: Vec<u8>, left_out: bool) {
        let ours = self.backup.send_if_modified(|f| {
            f.choosing &= f.number != number;
            f.number == number
        });
        let Some(path) = path.filter(|_| ours) else { return };
        self.step(
            move || backup::write(&path, &sealed),
            |f, r| match r {
                Ok(()) => f.finish(true, saved(left_out)),
                Err(Unwritten::Taken) => f.message = TAKEN.into(),
                Err(Unwritten::Failed) => f.message = UNWRITTEN.into(),
            },
        )
        .await;
    }

    /// Asks for a backup file, then its passphrase.
    pub async fn pick_backup(self: Arc<Self>) {
        if let Some(file) = crate::desktop::pick_file(PICK, false).await {
            self.open_backup(file).await;
        }
    }

    /// `file` picked to restore, from here or as an import: what can be said without its passphrase is said now.
    pub async fn open_backup(&self, file: PathBuf) {
        let read = move || importer::read_bytes(&file, backup::MAX);
        let read = self.rt().spawn_blocking(read).await.ok().flatten();
        self.backup.send_modify(|f| match read.map(|b| (backup::precheck(&b), b)) {
            _ if f.busy => {}
            None => f.finish(false, "Couldn't read that file."),
            Some((Err(e), _)) => f.finish(false, e.to_string()),
            Some((Ok(()), b)) => {
                f.go(Step::Open);
                f.file = Arc::new(b);
            }
        });
    }

    /// Works out, off the window's thread, what the backup open would change, whenever the setup here or the keep choice
    /// is another than the last time.
    pub fn review_backup(self: &Arc<Self>) {
        if self.backup.borrow().step != Step::Confirm {
            return;
        }
        let here = self.store().current();
        let mut ask = None;
        self.backup.send_if_modified(|f| {
            ask = f.gate.ask(&here, f.keep);
            ask.is_some()
        });
        let Some(a) = ask else { return };
        let ui = self.clone();
        self.rt().spawn_blocking(move || {
            let nets = ui.store().nb_nets(&a.here);
            let r = backup::review(&a.here, &a.backup, a.keep, chrono::Utc::now().timestamp_millis(), &nets);
            ui.backup.send_modify(|f| f.gate.answer(&a, r));
        });
    }

    /// Replaces the setup with the one reviewed, all at once; the VPN, if on, reconnects with it. What to say.
    pub fn restore(self: &Arc<Self>, r: &Review) -> Result<String, String> {
        let saved = self.store().restore(&r.here, r.target.clone()).ok_or(BUSY)?;
        if country_opts(&r.here, "mullvad") != country_opts(&r.target, "mullvad") {
            self.refresh_countries("mullvad");
        }
        self.viewing.send_replace(None);
        let s = &r.target;
        if s.routes.iter().any(Route::imported) || !s.servers.is_empty() || s.home.wg.is_some() {
            self.signed_in.send_replace(true);
        }
        self.live().auto.replaced();
        self.refresh_apps(); // the apps it found here wait no longer
        let connected = self.live().state().phase == Phase::On;
        Ok(restored(r, saved, connected, &self.sign_ins()))
    }

    pub fn sign_ins(&self) -> SignIns {
        let tailscale = crate::ts_login::signed_in(*self.store().ts_node.borrow()).is_some();
        SignIns { accounts: self.store().current_accounts(), tailscale }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backup::tests::{full, through_file};
    use crate::compiler::NbNets;
    use crate::model::{BLOCK, DIRECT, Location, OwnServer, Profile};
    use crate::ui::tests::{World, base, until, world};

    fn check(a: &Ask) -> Review {
        backup::review(&a.here, &a.backup, a.keep, 0, &NbNets::default())
    }

    /// A review counts for the backup, setup and choice it was asked for, and for no other.
    #[test]
    fn a_restore_waits_for_the_review_of_this_backup_setup_and_choice() {
        let here = base();
        let to = Setup { default_route: DIRECT.into(), ..here.clone() };
        let first = Arc::new(through_file(&to, true));
        let mut g = Gate::default();
        assert!(g.ask(&here, true).is_none() && g.ready(&here, true).is_none(), "nothing opened");
        g.open(first.clone());
        assert!(g.ready(&here, true).is_none());
        let a = g.ask(&here, true).unwrap();
        assert!(g.ask(&here, true).is_none(), "asked already");
        assert!(g.ready(&here, true).is_none());
        g.answer(&a, check(&a));
        assert!(g.ready(&here, true).is_some());
        // Another choice waits for its own review; the first one's late answer isn't it.
        assert!(g.ready(&here, false).is_none());
        let b = g.ask(&here, false).unwrap();
        assert!(g.ready(&here, true).is_none());
        g.answer(&a, check(&a));
        assert!(g.ready(&here, false).is_none());
        g.answer(&b, check(&b));
        assert!(g.ready(&here, false).is_some());
        // The setup here changed meanwhile.
        let changed = Setup { apps: IndexMap::from([("mail".into(), "us".into())]), ..here.clone() };
        assert!(g.ready(&changed, false).is_none());
        // Another file, even with the same contents.
        g.open(Arc::new((*first).clone()));
        g.answer(&b, check(&b));
        assert!(g.ready(&here, false).is_none());
        let c = g.ask(&here, false).unwrap();
        g.answer(&c, check(&c));
        assert!(g.ready(&here, false).is_some());
    }

    /// Weak servers are accepted for the backup open, not for the next one.
    #[test]
    fn weak_servers_are_accepted_for_one_backup() {
        let ss = crate::manual::parse_ss("ss://YWVzLTI1Ni1jZmI6cHc@198.51.100.4:8388#Old", "").unwrap();
        let v =
            OwnServer { id: "x".into(), wg: None, ovpn: None, ss: Some(ss), forti: None, socks5: None, keyless: false };
        let mut s = base();
        s.routes.push(v.on(Route::new("x1", Location::default())));
        s.servers.push(v);
        let (here, mut g) = (base(), Gate::default());
        for _ in 0..2 {
            g.open(Arc::new(through_file(&s, true)));
            let a = g.ask(&here, false).unwrap();
            g.answer(&a, check(&a));
            assert!(!g.accept_weak && g.ready(&here, false).is_none());
            g.accept_weak = true;
            assert!(g.ready(&here, false).is_some());
        }
    }

    fn step(w: &World) -> Step {
        w.ui.backup.borrow().step
    }

    fn view(w: &World) -> FlowView {
        flow_view(&w.ui.backup.borrow(), &w.setup(), &w.ui.sign_ins(), false)
    }

    fn all(v: &FlowView) -> String {
        v.lines.iter().chain(&v.under).map(|l| l.text.as_str()).collect::<Vec<_>>().join("\n")
    }

    /// Through the dialog and back: saved to a new file only, opened with its passphrase only, reviewed, restored over
    /// what is here, which is kept as a profile.
    #[test]
    fn saved_and_restored_in_the_dialog() {
        let w = world(full(), &[("nord", "{}")]);
        let go = || w.ui.rt().block_on(w.ui.clone().confirm_backup());
        let pass = "correct horse battery staple";
        w.ui.start_backup();
        assert!(!view(&w).ready && view(&w).choices[0].enabled);
        w.ui.type_backup("12345678", "12345678");
        assert!(view(&w).ready, "enough without keys");
        w.ui.set_backup("keys", true);
        assert!(!view(&w).ready && all(&view(&w)).contains("harder to guess"));
        w.ui.type_backup(pass, "other");
        assert!(!view(&w).ready);
        w.ui.type_backup(pass, pass);
        assert!(view(&w).ready);

        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("a.unbraid");
        std::fs::write(&file, "mine").unwrap();
        let number = w.ui.backup.borrow().number;
        let sealed = backup::make(&w.setup(), true, pass).unwrap();
        let write = |n| w.ui.rt().block_on(w.ui.write_backup(n, Some(file.clone()), sealed.clone(), false));
        write(number);
        assert_eq!((Step::Save, "mine"), (step(&w), &*std::fs::read_to_string(&file).unwrap()));
        assert!(all(&view(&w)).contains(TAKEN) && view(&w).ready, "the form stays");
        std::fs::remove_file(&file).unwrap();
        write(number + 1);
        assert!(!file.exists(), "another dialog's file is not written");
        write(number);
        assert_eq!((Step::Done, "Done"), (step(&w), &*view(&w).title));
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(0o600, std::fs::metadata(&file).unwrap().permissions().mode() & 0o777);

        // Another setup here by now.
        let here = Setup {
            apps: IndexMap::from([("mail".into(), "us".into())]),
            sites: IndexMap::from([("ads.example".into(), BLOCK.into())]),
            ..base()
        };
        w.ui.store().update(|_| here.clone());
        w.ui.rt().block_on(w.ui.open_backup(file));
        assert_eq!(Step::Open, step(&w));
        w.ui.type_backup("wrong", "");
        go();
        assert_eq!(Step::Open, step(&w));
        assert!(all(&view(&w)).contains(Reason::Passphrase.text()));
        w.ui.type_backup(pass, "");
        go();
        assert_eq!(Step::Confirm, step(&w));
        assert_eq!(here, w.setup(), "nothing changes before Restore");
        assert!(!view(&w).ready);
        w.ui.review_backup();
        until("reviewed", || view(&w).ready);
        let v = view(&w);
        assert!(all(&v).contains("7 routes, 8 app choices, 2 websites, 2 profiles, 5 own servers"), "{}", all(&v));
        assert!(all(&v).contains("What goes through Mullvad stays blocked until you sign in."), "{}", all(&v));
        let lost = "1 website that is blocked now goes Direct.";
        assert!(v.lines.iter().any(|l| l.text == lost && l.small && l.bad), "{}", all(&v));
        assert_eq!(vec!["keep"], v.choices.iter().map(|c| c.key.as_str()).collect::<Vec<_>>());
        w.ui.viewing.send_replace(Some("gone".into()));
        go();
        let said = all(&view(&w));
        assert!(said.starts_with("Settings restored. Your current setup is kept as the profile Old setup."), "{said}");
        assert_eq!(None, *w.ui.viewing.borrow());
        let s = w.setup();
        assert_eq!(full().servers.len(), s.servers.len());
        assert_eq!(Some("Old setup"), s.profiles.last().map(|p| p.name.as_str()));
        assert!(!format!("{said}{:?}", view(&w)).contains(pass));
    }

    /// A home WireGuard tunnel is a setup too, with nothing else beside it: no welcome after restoring one.
    #[test]
    fn a_restored_home_tunnel_alone_is_a_setup() {
        let source = Setup { routes: vec![], default_route: DIRECT.into(), home: full().home, ..Setup::default() };
        for keys in [true, false] {
            let w = world(Setup::default(), &[]);
            w.ui.signed_in.send_replace(false);
            let r = backup::review(&w.setup(), &through_file(&source, keys), false, 0, &NbNets::default());
            w.ui.restore(&r).unwrap();
            assert_eq!((keys, keys), (w.setup().home.wg.is_some(), *w.ui.signed_in.borrow()));
            w.ui.signed_in.send_replace(false);
            w.ui.opened();
            assert_eq!(keys, *w.ui.signed_in.borrow(), "at the next start");
        }
    }

    /// Every profile's app choices count, the one in use as it stands now, and those of a setup in no profile.
    #[test]
    fn app_choices_of_every_profile_count() {
        let pick =
            |n: usize| (0..n).map(|k| (format!("org.example.a{k}"), DIRECT.to_string())).collect::<IndexMap<_, _>>();
        let profile = |name: &str, n| Profile { apps: pick(n), ..Profile::new(name, "nl") };
        let s = Setup { apps: pick(5), profiles: vec![profile("A", 1), profile("B", 2)], ..base() };
        assert!(held(&s).contains("8 app choices"), "{}", held(&s));
        assert!(held(&Setup { profile: Some("A".into()), ..s.clone() }).contains("7 app choices"));
        assert!(held(&Setup { profiles: vec![], ..s }).contains("5 app choices"));
    }

    /// What waits for a sign-in is named: providers, and Tailscale and NetBird when an exit or a DNS rule goes through them.
    #[test]
    fn the_sign_ins_a_restore_needs_are_named() {
        let to = |tailscale| SignIns { accounts: IndexMap::from([("nord".to_string(), "{}".to_string())]), tailscale };
        let mut s = base();
        s.routes.retain(|r| r.loc.provider == "nord");
        assert_eq!(None, sign_ins(&s, &s.home, &to(false)));
        let rule =
            |via: &str| crate::model::DnsRule { names: "lan".into(), server: "10.0.0.1".into(), via: via.into() };
        for (via, exit) in [
            ("ts", Route { ts_exit: Some("100.64.1.9".into()), ..Route::new("m", Location::default()) }),
            ("nb", Route { nb_exit: Some("exit-1".into()), ..Route::new("m", Location::default()) }),
        ] {
            let name = if via == "ts" { "Tailscale" } else { "NetBird" };
            let mut routed = s.clone();
            routed.routes.push(exit);
            let mut ruled = s.clone();
            ruled.prefs.dns_rules.push(rule(via));
            for x in [&routed, &ruled] {
                assert_eq!(Some(name), sign_ins(x, &x.home, &to(false)).as_deref());
            }
            let ready = crate::model::Home {
                nb_management_url: Some("https://api.netbird.io".into()),
                nb_private_key: Some("k".into()),
                ..s.home.clone()
            };
            assert_eq!(None, sign_ins(&routed, &ready, &to(true)));
            let refused = crate::model::Home { nb_refused: true, ..ready };
            assert_eq!((via == "nb").then_some("NetBird"), sign_ins(&routed, &refused, &to(true)).as_deref());
        }
    }

    #[test]
    fn missing_configs_are_counted() {
        assert_eq!(None, missing_config_note(true, 0));
        let rest = "Those routes stay blocked. Website, home and local rules still apply.";
        assert_eq!(
            Some(format!("No server keys or passwords. Add 1 server config. {rest}")),
            missing_config_note(false, 1)
        );
        assert_eq!(
            Some(format!("Keys and passwords included where available. Add 2 server configs. {rest}")),
            missing_config_note(true, 2)
        );
    }

    /// The setup changed since the review: nothing is replaced. A file that isn't a backup says so before a passphrase.
    #[test]
    fn a_restore_never_overwrites_a_later_change() {
        let w = world(base(), &[]);
        let c = through_file(&full(), true);
        let r = backup::review(&w.setup(), &c, false, 0, &NbNets::default());
        w.ui.store().update(|s| Setup { default_route: "us".into(), ..s.clone() });
        assert_eq!(Err(BUSY.to_string()), w.ui.restore(&r));
        assert_eq!(Setup { default_route: "us".into(), ..base() }, w.setup());

        let file = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(file.path(), "[Interface]").unwrap();
        w.ui.rt().block_on(w.ui.open_backup(file.path().into()));
        assert_eq!((Step::Done, "Not done"), (step(&w), &*view(&w).title));
        assert!(all(&view(&w)).contains(Reason::NotBackup.text()));
    }

    /// Apps of the backup that aren't here keep their route until their time is over, in every profile; what is here
    /// already waits for nothing.
    #[test]
    fn apps_not_installed_yet_are_kept() {
        let w = world(base(), &[]);
        let pick = IndexMap::from([("org.example.later".to_string(), "us".to_string())]);
        let from = Setup {
            apps: pick.clone(),
            profiles: vec![Profile { apps: pick.clone(), ..Profile::new("Trip", "nl") }],
            ..base()
        };
        let now = chrono::Utc::now().timestamp_millis();
        let r = backup::review(&w.setup(), &through_file(&from, true), false, now, &NbNets::default());
        w.ui.disclosed.send_replace(true);
        w.ui.restore(&r).unwrap();
        let reads = || {
            let before = *crate::ui::held(&w.ui.apps_asked);
            w.ui.apps.send_replace(vec![crate::ui::apps::AppInfo::new("mark", "mark")]);
            w.ui.refresh_apps();
            assert!(*crate::ui::held(&w.ui.apps_asked) > before);
            until("the apps are read", || w.ui.apps.borrow().iter().all(|a| a.pkg != "mark"));
            // The change is made before the next read may start.
            drop(crate::ui::held(&w.ui.apps_asked));
        };
        reads();
        assert_eq!((&pick, &pick), (&w.setup().apps, &w.setup().profiles[0].apps));
        assert_eq!(1, w.setup().waiting.len());
        w.ui.store().update(|s| {
            let mut s = s.clone();
            s.waiting.values_mut().for_each(|t| *t = now - 1);
            s
        });
        reads();
        let s = w.setup();
        assert!(s.apps.is_empty() && s.profiles[0].apps.is_empty() && s.waiting.is_empty(), "{s:?}");
    }
}
