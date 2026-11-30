//! One unbraid at a time: a second start, the launcher's actions and the command line ask the running one over a local
//! socket in the user's runtime folder (it alone drives the engine). A line in, a line out: a word, or the command
//! line's JSON request ([`crate::cli`]).

use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

/// How a start runs: its line for a running unbraid ("" = start for the background), and its options.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Args {
    pub command: String,
    pub background: bool,
    pub connect: bool,
    /// No window at all, even without a tray: a start the command line asked for.
    pub hidden: bool,
}

/// The running app's socket, in the user's runtime folder.
pub fn socket(runtime: &Path) -> PathBuf {
    runtime.join("app.sock")
}

/// `line`'s answer from the running app, or none when none runs.
pub fn send(path: &Path, line: &str) -> Option<String> {
    let mut ch = UnixStream::connect(path).ok()?;
    ch.write_all(format!("{line}\n").as_bytes()).ok()?;
    ch.shutdown(std::net::Shutdown::Write).ok()?;
    let mut answer = String::new();
    ch.read_to_string(&mut answer).ok()?;
    Some(answer.trim().to_string())
}

/// The longest word a later start sends, the longest request the command line sends (a config file, a login), and how
/// long either may take to send.
const MAX_LINE: u64 = 4096;
const MAX_REQUEST: u64 = 1 << 20;
const READ_TIMEOUT: Duration = Duration::from_secs(2);

/// Lines being answered. An unbraid that quits writes their answers first: a `connect --wait` hears why it failed.
static ANSWERING: AtomicUsize = AtomicUsize::new(0);

/// Some line is still being answered.
pub fn answering() -> bool {
    ANSWERING.load(Ordering::SeqCst) > 0
}

/// Serves later starts; false if another instance already does. The instance holds a lock beside the socket for as
/// long as it runs: of two starts at once, only one serves.
pub fn serve(path: &Path, handle: Arc<dyn Fn(&str) -> String + Send + Sync>) -> bool {
    let Ok(lock) = std::fs::File::create(path.with_extension("lock")) else { return false };
    if lock.try_lock().is_err() {
        return false;
    }
    let _ = std::fs::remove_file(path); // left by one that was killed
    let Ok(server) = UnixListener::bind(path) else { return false };
    std::thread::Builder::new()
        .name("instance".into())
        .spawn(move || {
            let _lock = lock;
            for ch in server.incoming() {
                let Ok(mut ch) = ch else { continue };
                // One at a time: a client that never ends its line, or sends one longer than any command, is turned
                // away rather than holding up every later one.
                let _ = ch.set_read_timeout(Some(READ_TIMEOUT));
                let mut line = String::new();
                let read = BufReader::new((&ch).take(MAX_REQUEST)).read_line(&mut line);
                let request = line.starts_with('{');
                let cap = if request { MAX_REQUEST } else { MAX_LINE };
                if !matches!(read, Ok(n) if (n as u64) < cap || (n as u64) == cap && line.ends_with('\n')) {
                    let _ = ch.write_all(b"error\n");
                    continue;
                }
                let h = handle.clone();
                ANSWERING.fetch_add(1, Ordering::SeqCst);
                let answer = move |mut ch: UnixStream| {
                    let a = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| h(line.trim_end_matches('\n'))))
                        .unwrap_or_else(|_| "error".into());
                    let _ = ch.write_all(format!("{a}\n").as_bytes());
                    ANSWERING.fetch_sub(1, Ordering::SeqCst);
                };
                // A request may take a while (a sign-in, a speed test): it doesn't hold up the launcher or the next one.
                if request {
                    if std::thread::Builder::new().name("request".into()).spawn(move || answer(ch)).is_err() {
                        ANSWERING.fetch_sub(1, Ordering::SeqCst);
                    }
                } else {
                    answer(ch);
                }
            }
        })
        .is_ok()
}

/// A pause's minutes as `pause [minutes]` gives them: 15 when left out, 0 (until resumed) or 5 to 60; anything else is
/// refused, as `unbraid pause --help` says.
pub fn pause_minutes(arg: &str) -> Option<i32> {
    match arg.trim() {
        "" => Some(15),
        m => m.parse().ok().filter(|m| *m == 0 || (5..=60).contains(m)),
    }
}

/// The answer to a pause outside that range.
pub const PAUSE_REFUSED: &str = "error: pause takes 0 (until resumed) or 5 to 60 minutes";

#[cfg(test)]
mod tests {
    use super::*;

    /// Only what `--help` offers is taken: no negative, oversized or partial pauses reach the connection.
    #[test]
    fn pause_takes_only_the_minutes_usage_offers() {
        assert_eq!(Some(15), pause_minutes(""));
        assert_eq!(Some(0), pause_minutes("0"));
        assert_eq!(Some(5), pause_minutes("5"));
        assert_eq!(Some(60), pause_minutes(" 60 "));
        for bad in ["1", "4", "61", "-1", "-15", "99999999999999999999", "15m", "x", "1.5"] {
            assert_eq!(None, pause_minutes(bad), "{bad}");
        }
    }

    /// Of starts at once, one serves; a client that never ends its line, or sends too long a one, doesn't hold up the
    /// next.
    #[test]
    fn one_serves_and_no_client_holds_it_up() {
        let dir = tempfile::tempdir().unwrap();
        let path = socket(dir.path());
        let starts: Vec<_> = (0..8)
            .map(|_| {
                let path = path.clone();
                std::thread::spawn(move || serve(&path, Arc::new(|line: &str| format!("got {line}"))))
            })
            .collect();
        assert_eq!(1, starts.into_iter().map(|s| s.join().unwrap()).filter(|served| *served).count());
        let _silent = UnixStream::connect(&path).unwrap();
        let start = std::time::Instant::now();
        assert_eq!(Some("got status".into()), send(&path, "status"));
        assert!(start.elapsed() < READ_TIMEOUT * 2, "took {:?}", start.elapsed());
        // Turned away (whether the client still reads the answer depends on what it left unread), never handled.
        assert!(!send(&path, &"x".repeat(MAX_LINE as usize)).is_some_and(|a| a.starts_with("got")));
        assert_eq!(Some("got ping".into()), send(&path, "ping"));
    }

    /// The command line's requests may be long (a config file) and slow (a sign-in): they're taken up to their own
    /// cap, and a slow one doesn't hold up the next start. A word that long is still turned away.
    #[test]
    fn requests_are_long_and_slow_words_are_not() {
        let dir = tempfile::tempdir().unwrap();
        let path = socket(dir.path());
        assert!(serve(
            &path,
            Arc::new(|line: &str| {
                if line.starts_with("{\"slow") {
                    std::thread::sleep(Duration::from_secs(3));
                }
                format!("got {}", line.len())
            })
        ));
        let big = format!("{{\"x\":\"{}\"}}", "a".repeat(100_000));
        assert_eq!(Some(format!("got {}", big.len())), send(&path, &big));
        let slow = std::thread::spawn({
            let path = path.clone();
            move || send(&path, "{\"slow\":1}")
        });
        std::thread::sleep(Duration::from_millis(200));
        assert!(answering(), "a quitting unbraid waits for it");
        let start = std::time::Instant::now();
        assert_eq!(Some("got 4".into()), send(&path, "ping"));
        assert!(start.elapsed() < Duration::from_secs(2), "took {:?}", start.elapsed());
        assert_eq!(Some("got 10".into()), slow.join().unwrap());
        assert!(!send(&path, &"x".repeat(10_000)).is_some_and(|a| a.starts_with("got")));
    }

    /// A later start reaches the running one; a socket left by one that was killed doesn't stop a new one serving.
    #[test]
    fn a_later_start_asks_the_running_one() {
        let dir = tempfile::tempdir().unwrap();
        let path = socket(dir.path());
        assert_eq!(None, send(&path, "ping"));
        std::fs::write(&path, "").unwrap(); // a stale socket file
        assert!(serve(&path, Arc::new(|line: &str| if line == "ping" { "ok".into() } else { format!("got {line}") })));
        assert_eq!(Some("ok".into()), send(&path, "ping"));
        assert_eq!(Some("got status".into()), send(&path, "status"));
        assert!(!serve(&path, Arc::new(|_: &str| String::new()))); // one at a time
    }
}
