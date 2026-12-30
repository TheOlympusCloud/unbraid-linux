//! A ping through Tailscale or NetBird to one of their devices: five replies, or ten seconds, whichever comes first, and
//! how each reply travelled, which NetBird doesn't say.

use crate::compiler::TS_TAG;
use crate::engine::Engine;
use crate::engine_api::daemon::TailscalePingResponse;
use crate::{log, redact};
use std::sync::{LazyLock, Mutex};
use std::time::Duration;
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tokio_stream::{Stream, StreamExt};
use tonic::{Code, Status};

const REPLIES: usize = 5;
const LIMIT: Duration = Duration::from_secs(10);

/// One answer: how long it took, and how it travelled when Tailscale says.
#[derive(Clone, Debug, PartialEq)]
pub struct Reply {
    pub ms: f64,
    pub path: Option<String>,
}

/// One attempt at one device.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Ping {
    /// The device's Tailscale ID, or its key in NetBird.
    pub peer: String,
    /// The replies so far, or the error that came instead of one.
    pub replies: Vec<Result<Reply, String>>,
    pub done: bool,
    /// The time ran out before the last reply.
    pub timed_out: bool,
}

impl Ping {
    pub fn answered(&self) -> bool {
        self.replies.iter().any(Result::is_ok)
    }

    /// What an attempt that ended adds to its replies: nothing once any came, and never that the device is offline.
    pub fn summary(&self) -> Option<&'static str> {
        (self.timed_out && self.replies.is_empty())
            .then_some("No answer in 10 s. The device may be asleep or blocking pings.")
    }
}

/// How a reply travelled: "direct", or through which relay.
fn path(r: &TailscalePingResponse) -> Option<String> {
    if r.is_direct {
        Some("direct".into())
    } else if !r.peer_relay.trim().is_empty() {
        Some(format!("peer relay {}", r.peer_relay))
    } else if !r.derp_region_code.trim().is_empty() {
        Some(format!("relay {}", r.derp_region_code.to_uppercase()))
    } else {
        None
    }
}

/// A reply as one line: "23 ms · direct", or "No reply: i/o timeout".
pub fn line(r: &Result<Reply, String>) -> String {
    match r {
        Ok(Reply { ms, path: Some(path) }) => format!("{} ms · {path}", ms.round()),
        Ok(Reply { ms, path: None }) => format!("{} ms", ms.round()),
        Err(e) => format!("No reply: {e}"),
    }
}

/// Follows what `open` answers until the last reply, an error of the engine's own or the deadline; `shown` hears of every
/// change. The engine stops pinging as its answer is dropped, here or by ending this work.
async fn follow<S>(peer: String, open: impl Future<Output = Result<S, Status>>, mut shown: impl FnMut(&Ping)) -> Ping
where
    S: Stream<Item = Result<TailscalePingResponse, Status>> + Unpin,
{
    let mut ping = Ping { peer, ..Ping::default() };
    let all = async {
        let mut answers = match open.await {
            Ok(a) => a,
            Err(e) => {
                log::w("Ping", &format!("not started: {}", redact::log(&e)));
                return ping.replies.push(Err("the ping didn't start".into()));
            }
        };
        while ping.replies.len() < REPLIES {
            match answers.next().await {
                Some(Ok(r)) if r.error.is_empty() => ping.replies.push(Ok(Reply { ms: r.latency_ms, path: path(&r) })),
                Some(Ok(r)) => ping.replies.push(Err(redact::clean(&r.error))),
                Some(Err(e)) => return ping.replies.push(Err(redact::clean(e.message()))),
                None => return ping.replies.push(Err("the engine ended it".into())),
            }
            shown(&ping);
        }
    };
    let timed_out = tokio::time::timeout(LIMIT, all).await.is_err();
    (ping.done, ping.timed_out) = (true, timed_out);
    shown(&ping);
    ping
}

/// Pings the device `peer` at `ip` and waits for the end; `shown` hears of every change.
pub async fn ping(engine: &Engine, peer: String, ip: &str, shown: impl FnMut(&Ping)) -> Ping {
    follow(peer, engine.start_tailscale_ping(TS_TAG, ip), shown).await
}

/// [`ping`] through NetBird, which answers one echo at a time.
pub async fn ping_netbird(engine: &Engine, peer: String, ip: &str, shown: impl FnMut(&Ping)) -> Ping {
    let path = || {
        let nb = crate::vpn::live().state.borrow().nb.clone()?;
        let p = nb.peers.iter().find(|p| p.ip == ip && p.connected)?;
        Some(if p.relayed { "relay" } else { "direct" }.to_string())
    };
    echoes(peer, || engine.netbird_ping(ip), path, shown).await
}

async fn echoes<F: Future<Output = Result<f64, Status>>>(
    peer: String,
    mut echo: impl FnMut() -> F,
    path: impl Fn() -> Option<String>,
    mut shown: impl FnMut(&Ping),
) -> Ping {
    let mut ping = Ping { peer, ..Ping::default() };
    let all = async {
        loop {
            match echo().await {
                Ok(ms) => ping.replies.push(Ok(Reply { ms, path: path() })),
                // No echo in time is no answer yet: the attempt's own end says so.
                Err(e) if ["timeout", "timed out", "deadline"].iter().any(|t| e.message().contains(t)) => {}
                Err(e) if matches!(e.code(), Code::DeadlineExceeded | Code::Cancelled) => {}
                Err(e) => return ping.replies.push(Err(redact::clean(e.message()))),
            }
            shown(&ping);
            if ping.replies.len() >= REPLIES {
                return;
            }
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
    };
    let timed_out = tokio::time::timeout(LIMIT, all).await.is_err();
    (ping.done, ping.timed_out) = (true, timed_out);
    shown(&ping);
    ping
}

/// The last ping the window asked for.
pub fn pinging() -> &'static watch::Sender<Option<Ping>> {
    static PINGING: LazyLock<watch::Sender<Option<Ping>>> = LazyLock::new(watch::Sender::default);
    &PINGING
}

/// The attempt that runs, and its number: one that was replaced or stopped, but not ended yet, changes nothing.
static ATTEMPT: Mutex<(u32, Option<JoinHandle<()>>)> = Mutex::new((0, None));

/// Pings a device, NetBird's or the tailnet's, on the app's runtime, in place of any other; [`pinging`] follows it.
pub fn start(engine: &'static Engine, peer: String, ip: String, netbird: bool) {
    begin(crate::app::runtime(), peer, async move |peer, shown| {
        if netbird {
            ping_netbird(engine, peer, &ip, shown).await;
        } else {
            ping(engine, peer, &ip, shown).await;
        }
    });
}

fn begin<F>(rt: &tokio::runtime::Handle, peer: String, run: impl FnOnce(String, Box<dyn FnMut(&Ping) + Send>) -> F)
where
    F: Future<Output = ()> + Send + 'static,
{
    let mut attempt = ATTEMPT.lock().unwrap();
    if let Some(old) = attempt.1.take() {
        old.abort();
    }
    attempt.0 += 1;
    let n = attempt.0;
    pinging().send_replace(Some(Ping { peer: peer.clone(), ..Ping::default() }));
    let shown = Box::new(move |p: &Ping| {
        let attempt = ATTEMPT.lock().unwrap();
        if attempt.0 == n {
            pinging().send_replace(Some(p.clone()));
        }
    });
    attempt.1 = Some(rt.spawn(run(peer, shown)));
}

/// Ends the ping that runs, keeping its replies.
pub fn stop() {
    let mut attempt = ATTEMPT.lock().unwrap();
    attempt.0 += 1;
    if let Some(t) = attempt.1.take() {
        t.abort();
    }
    pinging().send_if_modified(|p| p.as_mut().is_some_and(|p| !std::mem::replace(&mut p.done, true)));
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::sync::mpsc;
    use tokio_stream::wrappers::UnboundedReceiverStream;

    type Answers = Vec<Result<TailscalePingResponse, Status>>;

    fn answer(ms: f64) -> Result<TailscalePingResponse, Status> {
        Ok(TailscalePingResponse { latency_ms: ms, is_direct: true, ..Default::default() })
    }

    fn direct(ms: f64) -> Result<Reply, String> {
        Ok(Reply { ms, path: Some("direct".into()) })
    }

    /// NetBird answers one echo at a time: five end it, one that never came is no reply, and an error of its own ends it.
    #[tokio::test(start_paused = true)]
    async fn netbird_echoes_are_replies() {
        let run = async |answers: Vec<Result<f64, Status>>| {
            let mut answers = answers.into_iter();
            let echo = || std::future::ready(answers.next().unwrap_or_else(|| Err(Status::deadline_exceeded(""))));
            echoes("N".into(), echo, || Some("direct".into()), |_| ()).await
        };
        let p =
            run(vec![Ok(1.0), Err(Status::unknown("i/o timeout")), Ok(3.0), Ok(4.0), Ok(5.0), Ok(6.0), Ok(7.0)]).await;
        assert_eq!(
            (vec![direct(1.0), direct(3.0), direct(4.0), direct(5.0), direct(6.0)], false),
            (p.replies, p.timed_out)
        );
        let p = run(vec![Err(Status::unknown("no such peer")), Ok(1.0)]).await;
        assert_eq!((vec![Err("no such peer".into())], true, false), (p.replies, p.done, p.timed_out));
        let p = run(vec![]).await;
        assert!(p.timed_out && p.summary().is_some());
    }

    /// An attempt the engine gives `answers`, then ends if `ends`: its end, and how often it was shown.
    async fn attempt(answers: Answers, ends: bool) -> (Ping, usize) {
        let mut shown = 0;
        let rest = tokio_stream::pending().take(if ends { 0 } else { 1 });
        let open = async { Ok(tokio_stream::iter(answers).chain(rest)) };
        let p = follow("pc".into(), open, |_| shown += 1).await;
        (p, shown)
    }

    /// The fifth reply ends it, an error counting as one; the engine's session goes with it.
    #[tokio::test(start_paused = true)]
    async fn five_replies_end_it() {
        let mut answers: Answers = (1..=9).map(|n| answer(n.into())).collect();
        answers[1] = Ok(TailscalePingResponse { error: "i/o timeout".into(), ..Default::default() });
        let (p, shown) = attempt(answers, false).await;
        let want = vec![direct(1.0), Err("i/o timeout".into()), direct(3.0), direct(4.0), direct(5.0)];
        assert_eq!(Ping { peer: "pc".into(), replies: want, done: true, timed_out: false }, p);
        assert_eq!((6, None, true), (shown, p.summary(), p.answered()));

        let (tx, rx) = mpsc::unbounded_channel();
        (0..5).for_each(|_| tx.send(answer(1.0)).unwrap());
        follow("pc".into(), async { Ok(UnboundedReceiverStream::new(rx)) }, |_| ()).await;
        assert!(tx.is_closed());
    }

    /// Ten seconds end it too, with what came until then. No answer at all says so, never that the device is offline.
    #[tokio::test(start_paused = true)]
    async fn the_deadline_ends_it() {
        let begun = tokio::time::Instant::now();
        let (p, _) = attempt(vec![], false).await;
        assert_eq!((LIMIT, true, true), (begun.elapsed(), p.done, p.timed_out));
        let said = p.summary().unwrap();
        assert!(said.contains("No answer in 10 s") && !said.contains("offline"));
        let (p, _) = attempt(vec![answer(7.0)], false).await;
        assert_eq!((vec![direct(7.0)], true, None), (p.replies.clone(), p.timed_out, p.summary()));
        // An engine that never answers the call either.
        let open = std::future::pending::<Result<tokio_stream::Pending<_>, _>>();
        assert!(follow("pc".into(), open, |_| ()).await.timed_out);
    }

    /// What the engine says instead of answering ends it at once, as an error and not as silence.
    #[tokio::test(start_paused = true)]
    async fn an_engine_error_ends_it_at_once() {
        let begun = tokio::time::Instant::now();
        let (p, _) = attempt(vec![answer(2.0), Err(Status::unknown("boom"))], false).await;
        assert_eq!((vec![direct(2.0), Err("boom".into())], false), (p.replies, p.timed_out));
        let (p, _) = attempt(vec![], true).await;
        assert_eq!(
            (vec![Err("the engine ended it".into())], false, None),
            (p.replies.clone(), p.answered(), p.summary())
        );
        let open = async { Err::<tokio_stream::Pending<_>, _>(Status::unavailable("no socket")) };
        let p = follow("pc".into(), open, |_| ()).await;
        assert_eq!((vec![Err("the ping didn't start".into())], true, None), (p.replies.clone(), p.done, p.summary()));
        assert_eq!(Duration::ZERO, begun.elapsed());
    }

    #[test]
    fn replies_read_plainly() {
        let r = |is_direct, relay: &str, derp: &str| TailscalePingResponse {
            is_direct,
            peer_relay: relay.into(),
            derp_region_code: derp.into(),
            ..Default::default()
        };
        assert_eq!(Some("direct".into()), path(&r(true, "", "ams")));
        assert_eq!(Some("peer relay mac-mini".into()), path(&r(false, "mac-mini", "ams")));
        assert_eq!(Some("relay AMS".into()), path(&r(false, " ", "ams")));
        assert_eq!(None, path(&r(false, "", "")));
        assert_eq!("23 ms · direct", line(&direct(23.4)));
        assert_eq!("23 ms", line(&Ok(Reply { ms: 22.6, path: None })));
        assert_eq!("No reply: i/o timeout", line(&Err("i/o timeout".into())));
    }

    /// One ping at a time: a new one ends the one before, whose late replies change nothing, and so does stopping.
    #[tokio::test]
    async fn an_old_attempt_never_updates_a_new_one() {
        let rt = tokio::runtime::Handle::current();
        let shown = || pinging().borrow().clone().unwrap();
        let (tx, mut late) = mpsc::unbounded_channel();
        let running = |tx: mpsc::UnboundedSender<_>| {
            async move |peer: String, shown: Box<dyn FnMut(&Ping) + Send>| {
                let _ = tx.send((peer, shown));
                std::future::pending().await
            }
        };
        let of = |peer: &str, ms: f64| Ping { peer: peer.into(), replies: vec![direct(ms)], ..Ping::default() };
        begin(&rt, "pc".into(), running(tx.clone()));
        let mut pc = late.recv().await.unwrap().1;
        pc(&of("pc", 1.0));
        assert_eq!(of("pc", 1.0), shown());
        begin(&rt, "nas".into(), running(tx.clone()));
        assert_eq!(Ping { peer: "nas".into(), ..Ping::default() }, shown());
        let mut nas = late.recv().await.unwrap().1;
        pc(&of("pc", 2.0));
        assert_eq!("nas", shown().peer);
        nas(&of("nas", 3.0));
        stop();
        let ended = Ping { done: true, ..of("nas", 3.0) };
        assert_eq!((&ended, None), (&shown(), ended.summary()));
        nas(&of("nas", 4.0));
        stop();
        assert_eq!(ended, shown());
    }
}
