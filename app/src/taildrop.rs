//! Taildrop: files sent between this computer and the user's other devices on their tailnet, through the engine's
//! Tailscale node. A file a device sends waits in the engine's own folder, which only root can read; while the
//! connection runs, the app moves each one to the user's Downloads folder as it arrives, and the engine forgets it. One
//! that Downloads can't take waits there for a day.

use crate::compiler::TS_TAG;
use crate::engine::Engine;
use crate::engine_api::daemon::{
    DownloadTaildropFileChunk, TaildropFile, TaildropFileChunk, TaildropFileDone, TaildropOutgoingFile,
    TaildropSendClientMessage, TaildropSendStart, taildrop_send_client_message::Message as Out,
    taildrop_send_server_message::Message as In,
};
use crate::prefs::SharedPreferences;
use crate::vpn::{self, Phase, VpnState};
use crate::{desktop, log, paths, redact, ts_devices};
use regex::Regex;
use std::collections::{HashMap, HashSet};
use std::ffi::CString;
use std::io::ErrorKind;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, LazyLock, Mutex};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::{mpsc, watch};
use tokio::task::JoinHandle;
use tokio_stream::{Stream, StreamExt};
use tonic::Status;

const TAG: &str = "Taildrop";

/// The longest file name there is, in bytes.
const NAME_MAX: usize = 255;

/// How long a send waits for Tailscale to run again.
const RELOAD: Duration = Duration::from_secs(20);

/// A chunk of a file sent: the engine's own size, which keeps each one inside a single gRPC frame.
const CHUNK: usize = 16 * 1024 - 64;

/// Free space a received file leaves in Downloads, as the engine does in its own folder.
const FLOOR: u64 = 1 << 30;

/// Free space left while a file is copied on the disk that has the engine's copy too, which goes right after.
const MARGIN: u64 = 256 << 20;

/// How long a file that Downloads can't take waits, and how long until it is tried again (ms).
const HOLD: i64 = 24 * 3600 * 1000;
const RETRY: i64 = 10 * 60 * 1000;

/// A send, as Settings shows it: to which device, how far it got, and how it ended.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Sending {
    /// The device's Tailscale ID, and its name.
    pub peer: String,
    pub to: String,
    pub files: usize,
    /// Bytes the device has, of `total`.
    pub sent: u64,
    pub total: u64,
    pub done: bool,
    pub error: Option<String>,
}

impl Sending {
    pub fn running(&self) -> bool {
        !self.done && self.error.is_none()
    }
}

/// The last send, while the app runs.
pub fn sending() -> &'static watch::Sender<Option<Sending>> {
    static SENDING: LazyLock<watch::Sender<Option<Sending>>> = LazyLock::new(watch::Sender::default);
    &SENDING
}

static TASK: Mutex<Option<JoinHandle<()>>> = Mutex::new(None);

/// Whether the engine takes `name` for a file: one name, not a path, as Tailscale checks it.
pub fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name != "."
        && name != ".."
        && name.len() <= NAME_MAX
        && !name.contains(['/', '\0'])
        && !name.ends_with(".partial")
        && !name.ends_with(".deleted")
}

/// Sends `files` to the device with Tailscale ID `to` (`name` as people know it), on the app's runtime; [`sending`]
/// follows it. One send at a time: a new one while another runs is ignored.
pub fn send(engine: &'static Engine, to: String, name: String, files: Vec<PathBuf>) {
    let mut task = TASK.lock().unwrap();
    if files.is_empty() || task.as_ref().is_some_and(|t| !t.is_finished()) {
        return;
    }
    sending().send_replace(Some(Sending { peer: to.clone(), to: name, files: files.len(), ..Sending::default() }));
    *task = Some(crate::app::runtime().spawn(async move {
        let r = send_files(engine, &to, files).await;
        sending().send_modify(|s| {
            if let Some(s) = s {
                match r {
                    Ok(()) => (s.done, s.sent) = (true, s.total),
                    Err(e) => s.error = Some(e),
                }
            }
        });
    }));
}

/// Stops the send that runs: the engine gives up on the device as the call ends.
pub fn cancel() {
    if let Some(t) = TASK.lock().unwrap().take() {
        t.abort();
    }
    sending().send_modify(|s| {
        if let Some(s) = s.as_mut().filter(|s| s.running()) {
            s.error = Some("Cancelled".into());
        }
    });
}

/// This computer's Tailscale ID, once Tailscale runs: a reload starts it again, which the send waits out.
async fn own_id(state: &watch::Sender<VpnState>, limit: Duration) -> Option<String> {
    let mut state = state.subscribe();
    let id = |v: &VpnState| v.ts_devices.as_ref().filter(|_| v.ts_files)?.me.as_ref().map(|m| m.id.clone());
    // An error is the time over, or one of the channel's: neither has an ID.
    let ready = tokio::time::timeout(limit, state.wait_for(|v| id(v).is_some() || v.phase != Phase::On)).await;
    ready.ok()?.ok().and_then(|v| id(&v))
}

async fn send_files(engine: &Engine, to: &str, paths: Vec<PathBuf>) -> Result<(), String> {
    let mut files = vec![];
    for p in &paths {
        let name = p.file_name().and_then(|n| n.to_str()).filter(|n| valid_name(n));
        let size = tokio::fs::metadata(p).await.ok().filter(|m| m.is_file()).map(|m| m.len());
        let (Some(name), Some(size)) = (name, size) else {
            return Err(format!("{} can't be sent", p.file_name().unwrap_or_default().to_string_lossy()));
        };
        files.push(TaildropOutgoingFile { name: name.into(), size: size as i64 });
    }
    let Some(me) = own_id(&vpn::live().state, RELOAD).await else {
        return Err("Tailscale isn't running, or your tailnet doesn't let devices send files".into());
    };
    unique(&mut files, &me);
    let sizes: Vec<u64> = files.iter().map(|f| f.size as u64).collect();
    sending().send_modify(|s| {
        if let Some(s) = s {
            s.total = sizes.iter().sum();
        }
    });
    let failed = Arc::new(Mutex::new(None));
    let start = TaildropSendStart { endpoint_tag: TS_TAG.into(), peer_stable_id: to.into(), files };
    let mut replies = engine.send_taildrop(messages(start, paths, failed.clone())).await.map_err(|e| told(&e))?;
    loop {
        match replies.message().await {
            Ok(Some(m)) => {
                if let Some(In::Progress(p)) = m.message {
                    let sent = sent(&sizes, p.file_index, p.sent_bytes);
                    sending().send_modify(|s| {
                        if let Some(s) = s {
                            s.sent = sent;
                        }
                    });
                }
            }
            Ok(None) => return Ok(()),
            // A file that couldn't be read ends what the app sends: that is the reason, not what the engine made of it.
            Err(e) => return Err(failed.lock().unwrap().take().unwrap_or_else(|| told(&e))),
        }
    }
}

/// Files of one send with the same name, whatever its case, are numbered: "a.txt", "a (2).txt". The device might keep
/// only the last one. A long name is shortened: while a file arrives, the device adds this computer's ID (`me`) to it.
fn unique(files: &mut [TaildropOutgoingFile], me: &str) {
    let limit = NAME_MAX - format!(".{me}.partial").len().min(NAME_MAX / 2);
    let mut taken = HashSet::new();
    for f in files {
        let mut names = std::iter::once(0).chain(2..).map(|n| shortened(&f.name, n, limit));
        let name = names.find(|n| taken.insert(n.to_lowercase())).expect("a free number");
        f.name = name;
    }
}

/// Bytes the device has: the files before `index` whole, and `of_file` of that one.
fn sent(sizes: &[u64], index: i32, of_file: i64) -> u64 {
    sizes.iter().take(index.max(0) as usize).sum::<u64>() + of_file.max(0) as u64
}

/// What the engine reads for a send: the start, then each file's content in chunks and its end. A file that can't be
/// read ends it early, its reason in `failed`.
fn messages(
    start: TaildropSendStart,
    paths: Vec<PathBuf>,
    failed: Arc<Mutex<Option<String>>>,
) -> impl Stream<Item = TaildropSendClientMessage> + Send + 'static {
    let (tx, rx) = mpsc::channel(8);
    tokio::spawn(async move {
        let out = |m| TaildropSendClientMessage { message: Some(m) };
        if tx.send(out(Out::Start(start))).await.is_err() {
            return;
        }
        let mut buf = vec![0; CHUNK];
        for p in paths {
            let unread = || format!("{} couldn't be read", p.file_name().unwrap_or_default().to_string_lossy());
            let Ok(mut f) = tokio::fs::File::open(&p).await else {
                *failed.lock().unwrap() = Some(unread());
                return;
            };
            loop {
                match f.read(&mut buf).await {
                    Ok(0) => break,
                    Ok(n) => {
                        if tx.send(out(Out::Chunk(TaildropFileChunk { data: buf[..n].to_vec() }))).await.is_err() {
                            return;
                        }
                    }
                    Err(_) => {
                        *failed.lock().unwrap() = Some(unread());
                        return;
                    }
                }
            }
            if tx.send(out(Out::FileDone(TaildropFileDone {}))).await.is_err() {
                return;
            }
        }
    });
    tokio_stream::wrappers::ReceiverStream::new(rx)
}

/// The engine's reason, as a sentence: "taildrop: peer not found" → "Peer not found".
fn told(e: &Status) -> String {
    let m = redact::clean(e.message());
    let m = m.strip_prefix("taildrop: ").unwrap_or(&m);
    let mut c = m.chars();
    match c.next() {
        Some(f) => f.to_uppercase().chain(c).collect(),
        None => "The engine couldn't send it".into(),
    }
}

/// The user's Downloads folder: XDG_DOWNLOAD_DIR from user-dirs.dirs, else ~/Downloads.
pub fn downloads() -> PathBuf {
    let config = paths::env("XDG_CONFIG_HOME").map_or_else(|| paths::home().join(".config"), PathBuf::from);
    std::fs::read_to_string(config.join("user-dirs.dirs"))
        .ok()
        .and_then(|t| download_dir(&t, paths::home()))
        .unwrap_or_else(|| paths::home().join("Downloads"))
}

/// XDG_DOWNLOAD_DIR as user-dirs.dirs writes it: "$HOME/Downloads" or an absolute path, in double quotes.
fn download_dir(text: &str, home: &Path) -> Option<PathBuf> {
    let value = text.lines().find_map(|l| l.trim().strip_prefix("XDG_DOWNLOAD_DIR="))?;
    let value = value.trim().strip_prefix('"')?.strip_suffix('"')?;
    let path = match value.strip_prefix("$HOME") {
        Some(rest) => home.join(rest.trim_start_matches('/')),
        None => PathBuf::from(value),
    };
    path.is_absolute().then_some(path)
}

/// `name`, or with " (n)" before its extension as Tailscale numbers a name that is taken: "a.tar.gz" → "a (1).tar.gz".
fn numbered(name: &str, n: u32) -> String {
    shortened(name, n, NAME_MAX)
}

/// [`numbered`], in `limit` bytes at most.
fn shortened(name: &str, n: u32, limit: usize) -> String {
    static EXTENSION: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"(\.[a-zA-Z0-9]{0,3}[a-zA-Z][a-zA-Z0-9]{0,3})*$").unwrap());
    if n == 0 && name.len() <= limit {
        return name.into();
    }
    // A leading dot is part of the name, never an extension.
    let skip = usize::from(name.starts_with('.'));
    let mut at = EXTENSION.find(&name[skip..]).map_or(name.len(), |m| m.start() + skip);
    let number = if n == 0 { String::new() } else { format!(" ({n})") };
    // The number takes its room from the end of the stem (the whole name's, when the extension is too long to keep).
    if name.len() - at + number.len() >= limit {
        at = name.len();
    }
    let mut end = at.min(limit - number.len() - (name.len() - at));
    while !name.is_char_boundary(end) {
        end -= 1;
    }
    // No device takes a name that ends in a space, as a cut could leave it.
    let stem = if end < at { name[..end].trim_end() } else { &name[..end] };
    format!("{stem}{number}{}", &name[at..])
}

/// The name a received file gets here: the sender's, without the control and direction characters that make one read as
/// another ("exe.txt" for "txt.exe"). Joiners stay, which real names have.
fn saved_name(name: &str) -> String {
    static HIDDEN: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"[[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]--[\x{200C}\x{200D}]]").unwrap());
    match HIDDEN.replace_all(name, "").trim() {
        "" | "." | ".." => "file".into(),
        n => n.into(),
    }
}

/// Why a received file isn't in Downloads: the engine broke off (it restarted with a reload, say), which its next
/// update tries again, or this computer can't take it now, which the user is told.
#[derive(Debug, PartialEq)]
pub enum Unsaved {
    Engine(String),
    Here(String),
}

fn here(e: std::io::Error) -> Unsaved {
    Unsaved::Here(e.to_string())
}

/// A received file's hidden copy while it is written, removed however the save ends: also when the connection's watcher
/// is aborted mid-file (a disconnect, a pause, a reload). Once linked to its own name, only the hidden name goes.
struct Temp(PathBuf);

impl Drop for Temp {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

/// Writes a file the engine received into `dir`, under `name` or, if that is taken, the first free "name (n)": never
/// over a file the user has. The engine's first chunk says the size; the rest is the content. A file that doesn't
/// arrive whole, or a save cut off, leaves nothing behind.
pub async fn save<S>(chunks: S, dir: &Path, name: &str) -> Result<PathBuf, Unsaved>
where
    S: Stream<Item = Result<DownloadTaildropFileChunk, Status>> + Unpin,
{
    if !valid_name(name) {
        return Err(Unsaved::Here("Its name isn't a file name".into()));
    }
    tokio::fs::create_dir_all(dir).await.map_err(here)?;
    // Written under a hidden name of its own, then linked to the free name at once: no half file ever shows. Made and
    // guarded with no await in between, so no abort comes between the two.
    let path = dir.join(format!(".unbraid-{:08x}.part", rand::random::<u32>()));
    let f = std::fs::OpenOptions::new().write(true).create_new(true).open(&path).map_err(here)?;
    let temp = Temp(path);
    write(chunks, tokio::fs::File::from_std(f)).await?;
    place(&temp.0, dir, &saved_name(name))
}

/// Whether Downloads can take `size` bytes more. It can when the system doesn't say what is free.
fn has_room(dir: &Path, size: u64) -> bool {
    free(dir).is_none_or(|free| free >= needed(size, one_disk(dir, Path::new(paths::ENGINE_DIR))))
}

/// What must be free for a copy of `size` bytes. On the disk that has the engine's copy (`shared`) it takes nothing more
/// once that one goes, and the engine left the floor free there.
fn needed(size: u64, shared: bool) -> u64 {
    if shared { FLOOR.max(size.saturating_add(MARGIN)) } else { FLOOR.saturating_add(size) }
}

/// Whether `dir` is, or will be, on the disk of the folder `other`: the same device, or exactly as much free, since
/// btrfs gives each subvolume a device of its own.
fn one_disk(dir: &Path, other: &Path) -> bool {
    let device = |p: &Path| std::fs::metadata(p).ok().map(|m| m.dev());
    let there = dir.ancestors().find(|d| d.exists());
    device(other).is_some_and(|d| there.and_then(device) == Some(d) || free(dir) == free(other))
}

/// Free space for this user where `dir` is, or will be; none when the system doesn't say.
fn free(dir: &Path) -> Option<u64> {
    let there = dir.ancestors().find(|d| d.exists())?;
    let path = CString::new(there.as_os_str().as_bytes()).ok()?;
    // SAFETY: a zeroed statvfs is a valid one, and the call only reads the path and writes the struct, which both
    // outlive it.
    let (known, fs) = unsafe {
        let mut fs: libc::statvfs = std::mem::zeroed();
        (libc::statvfs(path.as_ptr(), &mut fs) == 0, fs)
    };
    known.then(|| fs.f_bavail.saturating_mul(fs.f_frsize))
}

async fn write<S>(mut chunks: S, mut f: tokio::fs::File) -> Result<(), Unsaved>
where
    S: Stream<Item = Result<DownloadTaildropFileChunk, Status>> + Unpin,
{
    let (mut size, mut written) = (None, 0u64);
    while let Some(c) = chunks.next().await {
        let c = c.map_err(|e| Unsaved::Engine(told(&e)))?;
        size.get_or_insert(c.size);
        f.write_all(&c.data).await.map_err(here)?;
        written += c.data.len() as u64;
    }
    f.sync_all().await.map_err(here)?;
    if size != Some(written as i64) {
        return Err(Unsaved::Engine("It didn't arrive whole".into()));
    }
    Ok(())
}

/// Links `temp` to the first free name in `dir`.
fn place(temp: &Path, dir: &Path, name: &str) -> Result<PathBuf, Unsaved> {
    for n in 0..1000 {
        let to = dir.join(numbered(name, n));
        match std::fs::hard_link(temp, &to) {
            Ok(()) => return Ok(to),
            Err(e) if e.kind() == ErrorKind::AlreadyExists => continue,
            // shortcut: a folder without hard links (FAT, some network shares) gets a rename, which could replace a file
            // made in between; upgrade to renameat2(RENAME_NOREPLACE) if that matters.
            Err(_) if !to.exists() => return std::fs::rename(temp, &to).map(|()| to).map_err(here),
            Err(e) => return Err(here(e)),
        }
    }
    Err(Unsaved::Here("Downloads has too many files of that name".into()))
}

/// The engine's side of the files received; the tests have one of their own.
trait Inbox: Sync {
    type Chunks: Stream<Item = Result<DownloadTaildropFileChunk, Status>> + Unpin + Send;
    fn file(&self, name: &str) -> impl Future<Output = Result<Self::Chunks, Status>> + Send;
    fn delete(&self, name: &str) -> impl Future<Output = Result<(), Status>> + Send;
}

impl Inbox for Engine {
    type Chunks = tonic::Streaming<DownloadTaildropFileChunk>;
    async fn file(&self, name: &str) -> Result<Self::Chunks, Status> {
        self.taildrop_file(TS_TAG, name).await
    }
    async fn delete(&self, name: &str) -> Result<(), Status> {
        self.delete_taildrop_file(TS_TAG, name).await
    }
}

/// While the connection runs (beside its Tailscale status): every file the tailnet sends is saved in Downloads, then
/// deleted from the engine, and the desktop is told. One that Downloads can't take waits, tried again every [`RETRY`].
pub async fn watch_inbox(engine: &'static Engine) {
    let waiting = SharedPreferences::named("taildrop").ok();
    let mut later = HashMap::new();
    loop {
        match engine.taildrop_inbox(TS_TAG).await {
            Ok(mut updates) => {
                let mut files = vec![];
                loop {
                    match tokio::time::timeout(Duration::from_secs(60), updates.message()).await {
                        Ok(Ok(Some(inbox))) => {
                            files = inbox.files;
                            forget_gone(&files, waiting);
                        }
                        Ok(Ok(None)) => break,
                        Ok(Err(e)) => {
                            log::w(TAG, &format!("inbox: {}", redact::log(&e)));
                            break;
                        }
                        Err(_) => {} // nothing new; one that waits may be due
                    }
                    for f in &files {
                        let now = chrono::Utc::now().timestamp_millis();
                        if let Some((title, text)) =
                            receive(engine, f, &downloads(), has_room, waiting, &mut later, now).await
                        {
                            notify(title, &text);
                        }
                    }
                }
            }
            Err(e) => log::w(TAG, &format!("inbox: {}", redact::log(&e))),
        }
        tokio::time::sleep(Duration::from_secs(2)).await;
    }
}

/// What a waiting file is noted by: its name and when it arrived, so a later file of that name has a day of its own.
fn arrival(f: &TaildropFile) -> String {
    format!("{}/{}", f.modified_at, f.name)
}

/// Drops the notes of files that wait no more. An engine that stops lists none, which says nothing of those that do.
fn forget_gone(files: &[TaildropFile], waiting: Option<&SharedPreferences>) {
    if let Some(w) = waiting.filter(|_| !files.is_empty()) {
        w.retain(|k| files.iter().any(|f| arrival(f) == k));
    }
}

/// Drops every note: the engine's folder was deleted with the node, and the files with it.
pub fn forget_waiting() {
    if let Ok(w) = SharedPreferences::named("taildrop") {
        w.retain(|_| false);
    }
}

/// Moves `f` from the engine's folder to `dir`, or lets it wait there: what the desktop is told, if anything. `waiting`
/// has when each file that waits was first refused, also by the app's last run; `later` when a file is due again.
async fn receive(
    engine: &impl Inbox,
    f: &TaildropFile,
    dir: &Path,
    has_room: fn(&Path, u64) -> bool,
    waiting: Option<&SharedPreferences>,
    later: &mut HashMap<String, i64>,
    now: i64,
) -> Option<(&'static str, String)> {
    let key = arrival(f);
    // Due later than one retry from now: the clock was set back, and the file is due.
    if later.get(&key).is_some_and(|due| *due == i64::MAX || (now + 1..=now + RETRY).contains(due)) {
        return None;
    }
    let from = match ts_devices::label(&f.sender_name) {
        s if s.is_empty() => s,
        s => format!(" from {s}"),
    };
    let got = if !has_room(dir, f.size.max(0) as u64) {
        Err(Unsaved::Here("Downloads has no room for it".into()))
    } else {
        match engine.file(&f.name).await {
            Ok(chunks) => save(chunks, dir, &f.name).await,
            Err(e) => Err(Unsaved::Engine(told(&e))),
        }
    };
    let why = match got {
        Ok(path) => {
            if let Some(w) = waiting {
                w.retain(|k| k != key);
            }
            if let Err(e) = engine.delete(&f.name).await {
                log::w(TAG, &format!("delete: {}", redact::log(&e)));
                later.insert(key, i64::MAX); // or it would be saved again with the next update
            }
            let shown = path.file_name().unwrap_or_default().to_string_lossy();
            return Some(("File received", format!("{shown}{from} is in Downloads")));
        }
        Err(Unsaved::Engine(e)) => {
            log::w(TAG, &format!("save, tried again with the next update: {}", redact::engine_text(&e)));
            return None;
        }
        Err(Unsaved::Here(e)) => e,
    };
    log::w(TAG, &format!("save: {why}"));
    let shown = saved_name(&f.name);
    // Nowhere to note its day: it stays in the engine, and is tried again with the next connection.
    let Some(waiting) = waiting else {
        later.insert(key, i64::MAX);
        return Some(("A file couldn't be saved", format!("{shown}{from}: {why}")));
    };
    later.insert(key.clone(), now + RETRY);
    let since = waiting.get_long(&key, 0);
    if since == 0 {
        waiting.edit(|e| e.put_long(&key, now));
        return Some((
            "A file is waiting",
            format!("{shown}{from}: {why}. It is tried again for 24 hours, then deleted"),
        ));
    }
    if now - since <= HOLD {
        return None;
    }
    match engine.delete(&f.name).await {
        Ok(()) => {
            waiting.retain(|k| k != key);
            Some(("A file was deleted", format!("{shown}{from} couldn't be saved for 24 hours: {why}")))
        }
        Err(e) => {
            log::w(TAG, &format!("delete: {}", redact::log(&e)));
            None
        }
    }
}

fn notify(title: &str, text: &str) {
    // Unit tests never reach the desktop.
    if !cfg!(test) {
        desktop::notify(title, text);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Names are one file's, as the engine takes them: no path, no folder of its own, none of its working names.
    #[test]
    fn file_names() {
        let (longest, over) = ("x".repeat(255), "x".repeat(256));
        for ok in ["photo.jpg", ".bashrc", "a b (1).tar.gz", "ñandú.png", longest.as_str()] {
            assert!(valid_name(ok), "{ok}");
        }
        for bad in ["", ".", "..", "a/b", "../x", "/etc/passwd", "nul\0", "x.partial", "x.deleted", over.as_str()] {
            assert!(!valid_name(bad), "{bad:?}");
        }
    }

    /// A taken name is numbered before its extension, as Tailscale does; a leading dot stays the name's.
    #[test]
    fn numbering() {
        assert_eq!("photo.jpg", numbered("photo.jpg", 0));
        assert_eq!("photo (1).jpg", numbered("photo.jpg", 1));
        assert_eq!("backup (2).tar.gz", numbered("backup.tar.gz", 2));
        assert_eq!("README (1)", numbered("README", 1));
        assert_eq!(".bashrc (1)", numbered(".bashrc", 1));
        assert_eq!("report v2 (3).pdf", numbered("report v2.pdf", 3));
        assert_eq!("ñandú (1).png", numbered("ñandú.png", 1));
        // A name already as long as a file name can be gives the end of its stem to the number, at a character's edge.
        assert_eq!(format!("{} (1).txt", "x".repeat(247)), numbered(&format!("{}.txt", "x".repeat(251)), 1));
        assert_eq!(format!("{} (12).txt", "ñ".repeat(123)), numbered(&format!("{}.txt", "ñ".repeat(125)), 12));
        assert!(numbered(&".a".repeat(127), 999).len() <= 255);
    }

    /// Files of one name in one send get different ones, their extension kept, however long it is.
    #[test]
    fn names_of_one_send_differ() {
        let sent = |names: &[&str]| {
            let mut files: Vec<_> =
                names.iter().map(|n| TaildropOutgoingFile { name: n.to_string(), size: 0 }).collect();
            unique(&mut files, "node1");
            files.into_iter().map(|f| f.name).collect::<Vec<_>>()
        };
        assert_eq!(vec!["a.txt", "A (2).TXT", "a (3).txt", "B"], sent(&["a.txt", "A.TXT", "a.txt", "B"]));
        assert_eq!(vec!["x", "x (2)", "x (2) (2)"], sent(&["x", "x", "x (2)"]));
        let long = format!("{}.txt", "y".repeat(251));
        let got = sent(&[&long, &long, &long]);
        assert_eq!(3, got.iter().collect::<HashSet<_>>().len());
        assert!(got.iter().all(|n| n.len() <= 241 && n.ends_with(".txt") && valid_name(n)));
    }

    /// The device writes a file as "name.ID.partial" until it has it all: the name leaves that room, in bytes, and is
    /// shortened by whole characters.
    #[test]
    fn long_names_leave_the_receiver_room() {
        let sent = |name: &str, n: usize, me: &str| {
            let mut files = vec![TaildropOutgoingFile { name: name.into(), size: 0 }; n];
            unique(&mut files, me);
            files.into_iter().map(|f| f.name).collect::<Vec<_>>()
        };
        assert_eq!(vec!["я".repeat(120), format!("{} (2)", "я".repeat(118))], sent(&"я".repeat(127), 2, "ab文"));
        assert_eq!(vec!["x".repeat(241)], sent(&"x".repeat(241), 1, "node1"));
        for (stem, ext) in [("я".repeat(127), ""), ("文".repeat(83), ".txt"), ("😀".repeat(62), ".tar.gz")] {
            let got = sent(&format!("{stem}{ext}"), 3, "node1");
            for (n, name) in got.iter().enumerate() {
                let end = if n == 0 { ext.to_string() } else { format!(" ({}){ext}", n + 1) };
                assert!(name.strip_suffix(&end).is_some_and(|s| !s.is_empty() && stem.starts_with(s)), "{name}");
                assert!(format!("{name}.node1.partial").len() <= NAME_MAX && valid_name(name), "{name}");
            }
        }
        assert_eq!(
            vec![format!("{}.txt", "x".repeat(200))],
            sent(&format!("{}{}.txt", "x".repeat(200), " ".repeat(50)), 1, "node1")
        );
    }

    /// A send waits for Tailscale to run again after a reload, but not for one that is off or never comes.
    #[tokio::test(start_paused = true)]
    async fn a_send_waits_for_a_reload() {
        let me = ts_devices::TsDevice { id: "me".into(), ..Default::default() };
        let listed = Some(Arc::new(ts_devices::TsDirectory { me: Some(me), owners: vec![] }));
        let state = watch::Sender::new(VpnState { phase: Phase::On, ts_files: true, ..VpnState::default() });
        assert_eq!(None, own_id(&state, RELOAD).await, "Tailscale never came back");
        let (id, ()) = tokio::join!(own_id(&state, RELOAD), async {
            tokio::time::sleep(RELOAD / 2).await;
            state.send_modify(|v| v.ts_devices = listed.clone());
        });
        assert_eq!(Some("me".into()), id);
        state.send_modify(|v| v.ts_files = false);
        assert_eq!(None, own_id(&state, RELOAD).await, "the tailnet doesn't let it");
        state.send_replace(VpnState::default());
        let from = tokio::time::Instant::now();
        assert_eq!((None, Duration::ZERO), (own_id(&state, RELOAD).await, from.elapsed()));
    }

    /// A received name loses what makes it read as another, and nothing else.
    #[test]
    fn received_names_are_plain() {
        for (raw, want) in [
            ("report v2.pdf", "report v2.pdf"),
            (".bashrc", ".bashrc"),
            ("a\u{202E}txt.exe", "atxt.exe"),
            ("a\nb\u{FEFF}", "ab"),
            ("trail.txt ", "trail.txt"),
            ("back\\slash.txt", "back\\slash.txt"),
            ("می\u{200C}خواهم.pdf", "می\u{200C}خواهم.pdf"),
            ("👩\u{200D}🚀.png", "👩\u{200D}🚀.png"),
            (" \t", "file"),
            (".\u{200E}.", "file"),
        ] {
            assert_eq!(want, saved_name(raw), "{raw:?}");
        }
    }

    /// The engine's folder: each file's name and content.
    #[derive(Default)]
    struct Folder {
        files: Mutex<HashMap<String, Vec<u8>>>,
        keeps: bool,
    }

    impl Inbox for Folder {
        type Chunks = tokio_stream::Iter<std::vec::IntoIter<Result<DownloadTaildropFileChunk, Status>>>;
        async fn file(&self, name: &str) -> Result<Self::Chunks, Status> {
            let files = self.files.lock().unwrap();
            let data = files.get(name).ok_or_else(|| Status::not_found("gone"))?;
            Ok(tokio_stream::iter(vec![chunk(data.len() as i64, data)]))
        }
        async fn delete(&self, name: &str) -> Result<(), Status> {
            if self.keeps {
                return Err(Status::internal("in use"));
            }
            self.files.lock().unwrap().remove(name);
            Ok(())
        }
    }

    /// Downloads and the note of what waits, as one run of the app after another finds them.
    struct Here {
        tmp: tempfile::TempDir,
        engine: Folder,
        later: HashMap<String, i64>,
    }

    impl Here {
        fn new(files: &[(&str, &str)]) -> Here {
            let files = files.iter().map(|(n, c)| (n.to_string(), c.as_bytes().to_vec())).collect();
            let engine = Folder { files: Mutex::new(files), keeps: false };
            Here { tmp: tempfile::tempdir().unwrap(), engine, later: HashMap::new() }
        }
        fn dir(&self) -> PathBuf {
            self.tmp.path().join("Downloads")
        }
        fn waiting(&self) -> SharedPreferences {
            SharedPreferences::new(self.tmp.path().join("waiting"))
        }
        async fn offer(&mut self, name: &str, has_room: fn(&Path, u64) -> bool, now: i64) -> Option<String> {
            self.offer_file(&arrived(name, 1), has_room, now).await
        }
        async fn offer_file(&mut self, f: &TaildropFile, has_room: fn(&Path, u64) -> bool, now: i64) -> Option<String> {
            let (dir, waiting) = (self.dir(), self.waiting());
            let r = receive(&self.engine, f, &dir, has_room, Some(&waiting), &mut self.later, now).await;
            r.map(|(title, text)| format!("{title}: {text}"))
        }
        fn kept(&self, name: &str) -> bool {
            self.engine.files.lock().unwrap().contains_key(name)
        }
    }

    fn arrived(name: &str, modified_at: i64) -> TaildropFile {
        TaildropFile { name: name.into(), size: 5, sender_name: "pix\u{202E}el".into(), modified_at }
    }

    const FULL: fn(&Path, u64) -> bool = |_, size| size <= 4;
    const ROOM: fn(&Path, u64) -> bool = |_, size| size <= 5;

    /// A file that would take Downloads' last gigabyte waits in the engine, said once, and moves when there is room: also
    /// after a day, if there is by then. After a day without, it goes, which is said; a restart gives it no new day.
    #[tokio::test]
    async fn a_file_waits_a_day_for_room() {
        let mut h = Here::new(&[("big", "12345"), ("late", "12345"), ("lost", "12345")]);
        let day = 1_000_000;
        for f in ["big", "late", "lost"] {
            let said = h.offer(f, FULL, day).await;
            let want = "from pixel: Downloads has no room for it. It is tried again for 24 hours, then deleted";
            assert_eq!(Some(format!("A file is waiting: {f} {want}")), said);
        }
        assert_eq!(None, h.offer("big", ROOM, day + RETRY - 1).await, "not due yet");
        let moved = |f: &str| Some(format!("File received: {f} from pixel is in Downloads"));
        assert_eq!(moved("big"), h.offer("big", ROOM, day + RETRY).await);
        assert_eq!((false, vec!["big".to_string()]), (h.kept("big"), files(&h.dir())));
        assert_eq!(None, h.offer("lost", FULL, day + HOLD).await);
        h.later.clear(); // the app starts again
        assert!(h.kept("lost"));
        assert_eq!(moved("late"), h.offer("late", ROOM, day + HOLD + 1).await);
        let gone = "A file was deleted: lost from pixel couldn't be saved for 24 hours: Downloads has no room for it";
        assert_eq!(Some(gone.to_string()), h.offer("lost", FULL, day + HOLD + 1).await);
        assert!(!h.kept("lost"));
        // Saved or deleted, a file leaves no trace of its name.
        assert_eq!([0; 3], ["big", "late", "lost"].map(|f| h.waiting().get_long(&arrival(&arrived(f, 1)), 0)));
    }

    /// A clock set back doesn't keep a file from its next try, nor another file's try from its own time.
    #[tokio::test]
    async fn a_clock_set_back_keeps_no_file_waiting() {
        let mut h = Here::new(&[("a", "1"), ("b", "2")]);
        let day = 10 * HOLD;
        assert!(h.offer("a", FULL, day).await.is_some());
        assert!(h.offer("b", FULL, day + RETRY - 5).await.is_some());
        assert!(h.offer("a", ROOM, day + RETRY).await.is_some_and(|s| s.starts_with("File received")));
        assert_eq!(None, h.offer("b", ROOM, day + RETRY).await, "its own time");
        assert!(h.offer("b", ROOM, day - HOLD).await.is_some_and(|s| s.starts_with("File received")));
    }

    /// A file on the disk that has the engine's copy already only passes through: what the engine took there, this takes
    /// too, if the copy fits at all.
    #[test]
    fn one_disk_needs_no_room_twice() {
        let (mb, gb) = (1 << 20, 1 << 30);
        assert_eq!([gb + 5, gb], [needed(5, false), needed(5, true)]);
        // 6 GB free when it came, 3.4 left: enough for a copy of 2.6 there, and too little to keep it for good elsewhere.
        let (size, left) = (2600 * mb, 3400 * mb);
        assert!((needed(size, true)..needed(size, false)).contains(&left));
        assert!(needed(3200 * mb, true) > left);
        assert_eq!([u64::MAX; 2], [needed(u64::MAX, true), needed(u64::MAX, false)]);

        let tmp = tempfile::tempdir().unwrap();
        let (downloads, engine) = (tmp.path().join("not/there/yet"), tmp.path().join("engine"));
        assert!(!one_disk(&downloads, &engine), "no engine folder to compare with");
        std::fs::create_dir(&engine).unwrap();
        std::fs::set_permissions(&engine, std::os::unix::fs::PermissionsExt::from_mode(0o000)).unwrap();
        assert!(one_disk(&downloads, &engine), "whoever may open it");
        assert!(!one_disk(&downloads, Path::new("/proc")));
        assert!(one_disk(Path::new("/sys"), Path::new("/proc")), "two devices with as much free, as btrfs subvolumes");
        // A system that doesn't say how much is free is no reason to wait.
        assert!(has_room(Path::new(""), u64::MAX));
    }

    /// The day is that of one arrival: an engine that restarts, listing nothing meanwhile, starts no new one, and a later
    /// file of the same name isn't deleted, or left alone, on the first one's account.
    #[tokio::test]
    async fn a_waiting_day_is_one_files_own() {
        let mut h = Here::new(&[("a", "12345")]);
        let (first, second, other) = (arrived("a", 1), arrived("a", 2), arrived("b", 1));
        assert!(h.offer_file(&first, FULL, 5).await.is_some());
        let noted = |h: &Here| [&first, &second].map(|f| h.waiting().get_long(&arrival(f), 0));
        forget_gone(&[], Some(&h.waiting()));
        forget_gone(&[first.clone(), other.clone()], Some(&h.waiting()));
        assert_eq!([5, 0], noted(&h));
        let said = h.offer_file(&second, FULL, 6 + HOLD).await;
        assert!(said.is_some_and(|s| s.starts_with("A file is waiting: a ")) && h.kept("a"));
        assert_eq!([5, 6 + HOLD], noted(&h));
        forget_gone(&[second.clone(), other], Some(&h.waiting()));
        assert_eq!([0, 6 + HOLD], noted(&h));
    }

    /// Anything else that keeps a file out of Downloads is waited out too; an engine that breaks off is no such thing. One
    /// the engine can't delete is saved once.
    #[tokio::test]
    async fn a_file_that_cant_be_saved_waits_too() {
        let mut h = Here::new(&[("a", "12345")]);
        std::fs::write(h.dir(), b"").unwrap(); // no folder can be there
        assert!(h.offer("a", ROOM, 1).await.unwrap().starts_with("A file is waiting: a from pixel: "));
        std::fs::remove_file(h.dir()).unwrap();
        h.engine.keeps = true;
        assert!(h.offer("a", ROOM, 1 + RETRY).await.unwrap().starts_with("File received"));
        assert_eq!(None, h.offer("a", ROOM, 1 + 2 * RETRY).await);
        assert_eq!((true, vec!["a".to_string()]), (h.kept("a"), files(&h.dir())));
        assert_eq!((None, None), (h.offer("gone", ROOM, 1).await, h.later.get("1/gone")));
    }

    #[test]
    fn free_space_is_that_of_the_nearest_folder() {
        let tmp = tempfile::tempdir().unwrap();
        assert!(free(&tmp.path().join("not/there/yet")).is_some_and(|b| b > 0));
        assert_eq!(None, free(Path::new("")));
    }

    /// Downloads as user-dirs.dirs names it: under the home folder or absolute; anything else is no answer.
    #[test]
    fn downloads_folder() {
        let home = Path::new("/home/u");
        let dirs = "# written by xdg-user-dirs-update\nXDG_DESKTOP_DIR=\"$HOME/Desktop\"\nXDG_DOWNLOAD_DIR=\"$HOME/Descargas\"\n";
        assert_eq!(Some(PathBuf::from("/home/u/Descargas")), download_dir(dirs, home));
        assert_eq!(Some(PathBuf::from("/data/dl")), download_dir("XDG_DOWNLOAD_DIR=\"/data/dl\"", home));
        assert_eq!(None, download_dir("XDG_DOWNLOAD_DIR=\"relative\"", home));
        assert_eq!(None, download_dir("XDG_DOWNLOAD_DIR=$HOME/x", home));
        assert_eq!(None, download_dir("XDG_DESKTOP_DIR=\"$HOME/Desktop\"", home));
    }

    fn chunk(size: i64, data: &[u8]) -> Result<DownloadTaildropFileChunk, Status> {
        Ok(DownloadTaildropFileChunk { size, data: data.to_vec() })
    }

    fn files(dir: &Path) -> Vec<String> {
        let mut v: Vec<String> =
            std::fs::read_dir(dir).unwrap().map(|e| e.unwrap().file_name().to_string_lossy().into_owned()).collect();
        v.sort();
        v
    }

    /// A received file is saved whole under a free name, never over the user's own; a short or failed one leaves
    /// nothing, and a name that is a path is refused before anything is written.
    #[tokio::test]
    async fn saving() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("Downloads");
        let got = save(tokio_stream::iter(vec![chunk(5, b""), chunk(0, b"hel"), chunk(0, b"lo")]), &dir, "a.txt").await;
        assert_eq!(Ok(dir.join("a.txt")), got);
        assert_eq!("hello", std::fs::read_to_string(dir.join("a.txt")).unwrap());
        let again = save(tokio_stream::iter(vec![chunk(2, b""), chunk(0, b"hi")]), &dir, "a.txt").await;
        assert_eq!(Ok(dir.join("a (1).txt")), again);
        assert_eq!("hello", std::fs::read_to_string(dir.join("a.txt")).unwrap());

        // The engine breaking off is tried again; what this computer can't take is said.
        let short = save(tokio_stream::iter(vec![chunk(9, b""), chunk(0, b"abc")]), &dir, "b.txt").await;
        assert_eq!(Err(Unsaved::Engine("It didn't arrive whole".into())), short);
        let cut =
            save(tokio_stream::iter(vec![chunk(9, b"abc"), Err(Status::unavailable("gone"))]), &dir, "c.txt").await;
        assert_eq!(Err(Unsaved::Engine("Gone".into())), cut);
        let bad = save(tokio_stream::iter(vec![]), &dir, "../x").await;
        assert_eq!(Err(Unsaved::Here("Its name isn't a file name".into())), bad);
        std::fs::write(tmp.path().join("file"), b"").unwrap();
        let blocked = save(tokio_stream::iter(vec![chunk(1, b"x")]), &tmp.path().join("file"), "d.txt").await;
        assert!(matches!(blocked, Err(Unsaved::Here(_))), "{blocked:?}");
        assert_eq!(vec!["a (1).txt", "a.txt"], files(&dir));
        assert!(!tmp.path().join("x").exists());
    }

    /// A save cut off mid-file, as the connection's watcher is when it disconnects, pauses or reloads, leaves nothing in
    /// Downloads.
    #[tokio::test]
    async fn aborted_save_leaves_nothing() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("Downloads");
        let chunks = tokio_stream::iter(vec![chunk(10, b"abc")]).chain(tokio_stream::pending());
        let d = dir.clone();
        let saving = tokio::spawn(async move { save(chunks, &d, "a.txt").await });
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert_eq!(1, files(&dir).len(), "the hidden file is being written");
        saving.abort();
        assert!(saving.await.unwrap_err().is_cancelled());
        assert!(files(&dir).is_empty(), "{:?}", files(&dir));
    }

    /// A name as long as a file name can be, taken already, is saved under a shorter numbered one.
    #[tokio::test]
    async fn longest_name_taken() {
        let tmp = tempfile::tempdir().unwrap();
        let name = format!("{}.txt", "x".repeat(251));
        for _ in 0..2 {
            assert!(save(tokio_stream::iter(vec![chunk(1, b"x")]), tmp.path(), &name).await.is_ok());
        }
        assert_eq!(vec![format!("{} (1).txt", "x".repeat(247)), name], files(tmp.path()));
    }

    /// What a send streams: the start with every file's name and size, then each file in chunks and its end.
    #[tokio::test]
    async fn send_stream() {
        let tmp = tempfile::tempdir().unwrap();
        let (a, b) = (tmp.path().join("a.bin"), tmp.path().join("b.txt"));
        std::fs::write(&a, vec![7u8; CHUNK + 10]).unwrap();
        std::fs::write(&b, b"hi").unwrap();
        let start = TaildropSendStart { endpoint_tag: TS_TAG.into(), peer_stable_id: "n1".into(), files: vec![] };
        let failed = Arc::new(Mutex::new(None));
        let sent: Vec<_> = messages(start.clone(), vec![a, b], failed.clone()).collect().await;
        let kinds: Vec<String> = sent
            .iter()
            .map(|m| match m.message.as_ref().unwrap() {
                Out::Start(s) => format!("start {}", s.peer_stable_id),
                Out::Chunk(c) => format!("chunk {}", c.data.len()),
                Out::FileDone(_) => "done".into(),
            })
            .collect();
        assert_eq!(vec!["start n1", &format!("chunk {CHUNK}"), "chunk 10", "done", "chunk 2", "done"], kinds);
        assert_eq!(None, *failed.lock().unwrap());

        // A file gone before it is read ends the stream, with the reason kept.
        let gone: Vec<_> = messages(start, vec![tmp.path().join("gone.txt")], failed.clone()).collect().await;
        assert_eq!(1, gone.len());
        assert_eq!(Some("gone.txt couldn't be read".into()), *failed.lock().unwrap());
    }

    /// Progress counts the files the device has whole, and what it has of the one being sent.
    #[test]
    fn progress() {
        assert_eq!(0, sent(&[10, 20], 0, 0));
        assert_eq!(7, sent(&[10, 20], 0, 7));
        assert_eq!(15, sent(&[10, 20], 1, 5));
        assert_eq!(30, sent(&[10, 20], 1, 20));
        assert_eq!(
            "Peer is not a permitted file target",
            told(&Status::unknown("taildrop: peer is not a permitted file target"))
        );
    }
}
