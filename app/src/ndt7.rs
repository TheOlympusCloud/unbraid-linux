//! M-Lab's ndt7 speed test (measurementlab.net; protocol: github.com/m-lab/ndt-server, spec/ndt7-protocol.md) through
//! one exit: locate a server, measure [`ping`], then ten seconds of download and ten of upload over a WebSocket.

use crate::clock::elapsed_realtime;
use crate::error::{Error, Result};
use crate::probe::{self, Conn, Raw};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use rand::RngCore;
use regex::Regex;
use serde_json::{Map, Value};
use sha1::{Digest, Sha1};
use std::cell::Cell;
use std::io::{self, Read, Write};
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Arc, LazyLock, Mutex, MutexGuard, mpsc};
use std::thread;
use std::time::Duration;
use url::Url;

/// `others`: Locate's other candidates, tried in turn when this one turns the test away.
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct Server {
    pub machine: String,
    pub city: String,
    pub country: String,
    pub download: String,
    pub upload: String,
    pub others: Vec<Server>,
}

/// Why the test server turned the WebSocket away ([`refused`]); another of Locate's candidates may not.
pub const REFUSED: &str = "The test server refused the test";

/// Locate answered 204 or 429 (as [`locate`]'s error): M-Lab limits tests per address, and this exit's (often a VPN
/// server's, shared) is used up.
pub fn limited(e: &Error) -> bool {
    matches!(e, Error::Status { code: 204 | 429 })
}

/// The test server turned the test away: another of Locate's candidates may not.
pub fn refused(e: &Error) -> bool {
    matches!(e, Error::Io(m) if m == REFUSED)
}

/// One test's own cancel and its own sockets: a cancel ends the run it was given for, so a newer test's start never lets
/// a cancelled run dial again. Clones are the same run.
#[derive(Clone, Default)]
pub struct Run(Arc<Mutex<(bool, Vec<Raw>)>>);

impl Run {
    /// Ends what this run is doing on the network now, and nothing of it dials after.
    pub fn abort(&self) {
        let mut s = lock(&self.0);
        s.0 = true;
        s.1.iter().for_each(Raw::close);
    }

    pub fn cancelled(&self) -> bool {
        lock(&self.0).0
    }

    /// A socket for this run to dial on, known here before it connects: a cancel either closes it or refuses it.
    fn socket(&self) -> Result<Raw> {
        let mut s = lock(&self.0);
        if s.0 {
            return Err(Error::State("Cancelled".into()));
        }
        let raw = Raw::default();
        s.1.push(raw.clone());
        Ok(raw)
    }

    fn done(&self, raw: &Raw) {
        raw.close();
        lock(&self.0).1.retain(|r| r != raw);
    }

    /// `f` on a socket of its own, closed after it.
    fn dial<T>(&self, f: impl FnOnce(&Raw) -> Result<T>) -> Result<T> {
        let raw = self.socket()?;
        let r = f(&raw);
        self.done(&raw);
        r
    }
}

const SECONDS: i64 = 10;
const LOCATE: &str = "locate.measurementlab.net";

/// The status code in an "HTTP 500 ..." failure message.
fn status(message: &str) -> Option<u16> {
    message.strip_prefix("HTTP ")?.split(' ').next()?.parse().ok()
}

/// `c` as the request may carry it: a two-letter country code in upper case, else none (a saved code is never put in an
/// address unchecked).
fn code(c: Option<&str>) -> Option<String> {
    c.map(str::to_uppercase).filter(|c| c.len() == 2 && c.bytes().all(|b| b.is_ascii_uppercase()))
}

/// The M-Lab server nearest the exit's own address, inside `wanted`'s country when given ([`code`]); none if M-Lab has
/// none there (it answers HTTP 500 for a country without servers). Not `strict`: the one nearest that country, also
/// outside it (an exit's address alone can place it far away: a Vienna address got Doha). Fails [`limited`] when M-Lab is
/// rate-limiting the exit's address.
pub fn locate(run: &Run, tag: &str, wanted: Option<&str>, strict: bool) -> Result<Option<Server>> {
    let country = code(wanted);
    let near = country.as_ref().map(|c| format!("&country={c}{}", if strict { "&strict=true" } else { "" }));
    let path = format!("/v2/nearest/ndt/ndt7?{}{}", client(), near.unwrap_or_default());
    let body = match run.dial(|raw| probe::get(tag, LOCATE, &path, 256 * 1024, "application/json", raw)) {
        Err(Error::State(m)) => match status(&m) {
            Some(code @ (204 | 429)) => return Err(Error::Status { code }),
            Some(500) if country.is_some() && strict => return Ok(None),
            _ => return Err(Error::State(m)),
        },
        r => r?,
    };
    let bad = || Error::Fail("Unexpected reply from M-Lab. Try again later".into());
    let reply: Value = serde_json::from_str(&body).map_err(|_| bad())?;
    let results = match reply.as_object().ok_or_else(bad)?.get("results") {
        None => vec![],
        Some(Value::Array(a)) => a.clone(),
        Some(_) => return Err(bad()),
    };
    let mut all = Vec::new();
    for r in &results {
        let r = r.as_object().ok_or_else(bad)?;
        let loc = match r.get("location") {
            None => None,
            Some(Value::Object(l)) => Some(l),
            Some(_) => return Err(bad()),
        };
        let urls = r.get("urls").and_then(Value::as_object).ok_or_else(bad)?;
        let field =
            |o: Option<&Map<String, Value>>, k: &str| o.map_or(Ok(String::new()), |o| str(o, k)).map_err(|_| bad());
        all.push(Server {
            machine: field(Some(r), "machine")?,
            city: field(loc, "city")?,
            country: field(loc, "country")?,
            download: field(Some(urls), "wss:///ndt/v7/download")?,
            upload: field(Some(urls), "wss:///ndt/v7/upload")?,
            others: vec![],
        });
    }
    if all.is_empty() {
        return Ok(None);
    }
    let mut first = all.remove(0);
    first.others = all;
    Ok(Some(first))
}

/// A field as text, numbers and `null` as written; empty when missing.
fn str(o: &Map<String, Value>, k: &str) -> std::result::Result<String, ()> {
    match o.get(k) {
        None => Ok(String::new()),
        Some(Value::String(s)) => Ok(s.clone()),
        Some(Value::Array(_) | Value::Object(_)) => Err(()),
        Some(v) => Ok(v.to_string()),
    }
}

/// Who is testing, kept by the server with the result; a combined run adds how many exits shared the line.
fn client() -> String {
    format!("client_name=unbraid&client_version={}", crate::VERSION_NAME)
}

/// Ping in ms: the median of five, and the lowest and highest.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ping {
    pub median: i32,
    pub low: i32,
    pub high: i32,
}

/// Ookla-style ping: five TCP handshakes with the test server through the exit, after one untimed connection that
/// resolves its name. Measured by the app: many M-Lab sites sit behind a cloud proxy, so the server's own round-trip
/// figure only sees the proxy next to it. The median shrugs off one slow handshake, unlike the mean.
pub fn ping(run: &Run, tag: &str, server: &Server) -> Result<Ping> {
    let host = Url::parse(&server.download)
        .ok()
        .and_then(|u| u.host_str().map(String::from))
        .ok_or_else(|| Error::Invalid("No test server address".into()))?;
    let handshake = || run.dial(|raw| probe::handshake_ms(tag, &host, 443, raw));
    handshake()?;
    let mut ms = (0..5).map(|_| handshake().map(|m| (m as i32).max(1))).collect::<Result<Vec<_>>>()?;
    ms.sort();
    Ok(Ping { median: ms[2], low: ms[0], high: ms[4] })
}

/// Receives until the server ends the test; `rate` gets bits/s every quarter second. `sample` gets the time
/// (elapsed-realtime ms) and running count at most every 20 ms and at the end (`extra` URL parameters tag a combined run).
/// `first_data` runs once, when the first data arrives from the server; its error ends the test.
#[allow(clippy::too_many_arguments)]
pub fn download(
    run: &Run,
    tag: &str,
    url: &str,
    stop: impl Fn() -> bool,
    extra: &str,
    sample: impl Fn(i64, i64),
    first_data: impl Fn() -> Result<()>,
    rate: impl Fn(i64),
) -> Result<i64> {
    let mut c = socket(run, tag, url, extra)?;
    let start = elapsed_realtime();
    let (got, noted) = (Cell::new(0i64), Cell::new(start));
    let count = |n: i64| {
        if got.get() == 0 && n > 0 {
            first_data()?;
        }
        got.set(got.get() + n);
        let now = elapsed_realtime();
        if now - noted.get() >= 20 {
            noted.set(now);
            sample(now, got.get());
        }
        Ok(())
    };
    sample(start, 0);
    let bps = (|| {
        let mut scratch = vec![0u8; 1 << 16];
        let mut told = start;
        let (mut data, mut close) = (false, 0);
        while !stop() && elapsed_realtime() - start < (SECONDS + 3) * 1000 {
            let Some((op, len)) = header(&mut c.input)? else { break };
            match op {
                8 => {
                    close = len;
                    break;
                }
                // The server's own reports: the app counts what it receives.
                1 => text_report(&mut c.input, len, count)?,
                9 => {
                    let p = payload(&mut c.input, len)?;
                    frame(&mut c.output, 10, &p, p.len())?;
                }
                _ => {
                    download_body(&mut c.input, len, &mut scratch, &stop, count)?;
                    data |= len > 0 && matches!(op, 0 | 2);
                }
            }
            let now = elapsed_realtime();
            if now - told >= 250 {
                told = now;
                rate(got.get() * 8000 / (now - start).max(1));
            }
        }
        if !stop() {
            download_end(&mut c.input, close, data)?;
        }
        sample(elapsed_realtime(), got.get());
        Ok(got.get() * 8000 / (elapsed_realtime() - start).max(1))
    })();
    run.done(&c.raw);
    bps
}

/// Reads a data frame of `len` bytes, counting them as they arrive, even when the frame ends early and the test fails.
fn download_body(
    i: &mut impl Read,
    len: i64,
    scratch: &mut [u8],
    stop: impl Fn() -> bool,
    count: impl Fn(i64) -> Result<()>,
) -> Result<()> {
    let mut left = len;
    while left > 0 && !stop() {
        let room = left.min(scratch.len() as i64) as usize;
        let n = i.read(&mut scratch[..room])?;
        if n == 0 {
            return Err(io::Error::from(io::ErrorKind::UnexpectedEof).into());
        }
        left -= n as i64;
        count(n as i64)?;
    }
    Ok(())
}

/// The server's reports alone aren't a download, and a close frame of `close` bytes must say it ended normally.
fn download_end(i: &mut impl Read, close: i64, data: bool) -> Result<()> {
    if !data {
        return Err(Error::Io("No download data from the test server".into()));
    }
    if close == 0 {
        return Ok(());
    }
    if !(2..=125).contains(&close) || payload(i, 2)? != [3, 232] {
        return Err(Error::Io("The test server stopped the download".into()));
    }
    payload(i, close - 2)?;
    Ok(())
}

/// One text report from the test server and its body: the body is the measurement, so it counts once it is here. A
/// connection that ends between the two has measured nothing, and must not use up one of the day's tests.
fn text_report(i: &mut impl Read, len: i64, count: impl Fn(i64) -> Result<()>) -> Result<()> {
    payload(i, len)?;
    count(len)
}

/// Sends for ten seconds; the rate is what the server says it received (its TCPInfo), not what left the app's
/// buffers. The live figure falls back to bytes sent until the server's first report. `sample` gets the server's
/// received count as each report arrives, timed by the server's own clock from the connection's start.
pub fn upload(
    run: &Run,
    tag: &str,
    url: &str,
    stop: impl Fn() -> bool,
    extra: &str,
    sample: impl Fn(i64, i64) + Sync,
    rate: impl Fn(i64),
) -> Result<i64> {
    let mut c = socket(run, tag, url, extra)?;
    let opened = elapsed_realtime();
    sample(opened, 0);
    let server = AtomicI64::new(-1);
    // Only the sending loop writes: the reader leaves the server's pings here for it, so neither ever waits on the other.
    let pong = Mutex::new(None::<Vec<u8>>);
    let (input, output, raw) = (&mut c.input, &mut c.output, &c.raw);
    let bps = thread::scope(|scope| {
        let (ended, reader_ended) = mpsc::channel::<()>();
        // The server reports what it has received a few times a second, as text messages; read them alongside.
        scope.spawn(|| {
            let _ended = ended;
            let _ = (|| -> Option<()> {
                loop {
                    let (op, len) = header(input).ok()??;
                    // Data isn't expected while uploading: never buffered.
                    if op == 0 || op == 2 {
                        skip(input, len).ok()?;
                        continue;
                    }
                    let p = payload(input, len).ok()?;
                    match op {
                        8 => return Some(()),
                        9 => *lock(&pong) = Some(p),
                        1 => {
                            let text = String::from_utf8_lossy(&p);
                            let t = text.split_once("\"TCPInfo\"").map_or("", |(_, t)| t);
                            let got = BYTES_RECEIVED.captures(t).map(|g| g[1].parse::<i64>()).transpose().ok()?;
                            let us = ELAPSED.captures(t).map(|g| g[1].parse::<i64>()).transpose().ok()?;
                            if let (Some(got), Some(us)) = (got, us)
                                && us > 0
                            {
                                server.store(got.wrapping_mul(8_000_000) / us, Ordering::SeqCst);
                                sample(opened + us / 1000, got);
                            }
                        }
                        _ => {}
                    }
                }
            })();
        });
        let sending = (|| {
            // Random bytes need no masking work: masking random data with any key leaves it just as random.
            let mut data = vec![0u8; 1 << 20];
            rand::rng().fill_bytes(&mut data);
            let start = elapsed_realtime();
            let (mut size, mut sent, mut told) = (1usize << 13, 0i64, start);
            while !stop() && elapsed_realtime() - start < SECONDS * 1000 {
                if let Some(p) = lock(&pong).take() {
                    frame(output, 10, &p, p.len())?;
                }
                frame(output, 2, &data, size)?;
                sent += size as i64;
                // The spec's message scaling.
                if size < data.len() && (size as i64) < sent / 16 {
                    size *= 2;
                }
                let now = elapsed_realtime();
                if now - told >= 250 {
                    told = now;
                    let s = server.load(Ordering::SeqCst);
                    rate(if s > 0 { s } else { sent * 8000 / (now - start).max(1) });
                }
            }
            let _ = frame(output, 8, &data, 0);
            let _ = reader_ended.recv_timeout(Duration::from_millis(1500));
            // What left the app may still sit in buffers: without the server's own count there is no honest result.
            match server.load(Ordering::SeqCst) {
                s if s > 0 => Ok(s),
                _ => Err(Error::Io("The test server didn't report the upload".into())),
            }
        })();
        raw.close();
        sending
    });
    run.done(&c.raw);
    bps
}

static BYTES_RECEIVED: LazyLock<Regex> = LazyLock::new(|| Regex::new(r#""BytesReceived":([0-9]+)"#).unwrap());
static ELAPSED: LazyLock<Regex> = LazyLock::new(|| Regex::new(r#""ElapsedTime":([0-9]+)"#).unwrap());

/// The most the connection takes to come up, and then the server's answer to the upgrade.
const OPENING: Duration = Duration::from_secs(15);

/// Opens the test's WebSocket (RFC 6455) through the exit and checks the server accepted it.
fn socket(run: &Run, tag: &str, url: &str, extra: &str) -> Result<Conn> {
    let u = Url::parse(url).map_err(|e| Error::Invalid(e.to_string()))?;
    let host = u.host_str().ok_or_else(|| Error::Invalid("No test server address".into()))?.to_string();
    let raw = run.socket()?;
    let upgraded = (|| {
        let mut c = probe::open(tag, &host, u.port().unwrap_or(443), OPENING.as_millis() as u64, &raw, None)?;
        let mut nonce = [0u8; 16];
        rand::rng().fill_bytes(&mut nonce);
        let key = BASE64.encode(nonce);
        let client = client();
        let query = [u.query(), Some(client.as_str()), Some(extra).filter(|e| !e.is_empty())]
            .into_iter()
            .flatten()
            .collect::<Vec<_>>()
            .join("&");
        c.output.write_all(
            format!(
                "GET {}?{query} HTTP/1.1\r\nHost: {host}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Protocol: net.measurementlab.ndt.v7\r\nUser-Agent: unbraid/{}\r\n\r\n",
                u.path(),
                crate::VERSION_NAME
            )
            .as_bytes(),
        )?;
        let head = c.head(OPENING)?;
        let accept = BASE64.encode(Sha1::digest(format!("{key}258EAFA5-E914-47DA-95CA-C5AB0DC85B11")));
        let accepted = |l: &String| {
            l.get(..21).is_some_and(|p| p.eq_ignore_ascii_case("Sec-WebSocket-Accept:"))
                && l.split_once(':').map_or(l.as_str(), |(_, v)| v).trim() == accept
        };
        if head.first().and_then(|s| s.split(' ').nth(1)) != Some("101") || !head.iter().any(accepted) {
            return Err(Error::Io(REFUSED.into()));
        }
        Ok(c)
    })();
    if upgraded.is_err() {
        run.done(&raw);
    }
    upgraded
}

const MAX_MESSAGE: i64 = 1 << 20; // measurement messages are a few hundred bytes
const MAX_DATA: i64 = 1 << 25; // ndt7 data frames are at most 16 MiB

/// A frame's opcode and length (servers never mask theirs); none at the end of the stream. The length comes from the
/// server, so it is bounded: data frames are streamed past, but text and control frames are read into memory.
pub(crate) fn header(i: &mut impl Read) -> io::Result<Option<(u8, i64)>> {
    let mut b = [0u8; 2];
    match i.read_exact(&mut b[..1]) {
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        r => r?,
    }
    i.read_exact(&mut b[1..])?;
    let len = match b[1] & 0x7f {
        126 => {
            let mut l = [0u8; 2];
            i.read_exact(&mut l)?;
            u16::from_be_bytes(l) as i64
        }
        127 => {
            let mut l = [0u8; 8];
            i.read_exact(&mut l)?;
            i64::from_be_bytes(l)
        }
        l => l as i64,
    };
    if b[1] & 0x80 != 0 {
        skip(i, 4)?;
    }
    let op = b[0] & 0x0f;
    if len < 0 || len > if op == 2 || op == 0 { MAX_DATA } else { MAX_MESSAGE } {
        return Err(io::Error::other("Bad frame from the test server"));
    }
    Ok(Some((op, len)))
}

fn skip(i: &mut impl Read, n: i64) -> io::Result<()> {
    io::copy(&mut i.take(n as u64), &mut io::sink()).map(drop)
}

fn payload(i: &mut impl Read, n: i64) -> io::Result<Vec<u8>> {
    let mut p = vec![0u8; n as usize];
    i.read_exact(&mut p)?;
    Ok(p)
}

/// One final client frame, masked as the spec requires; the key is random, the payload sent as it is (see upload).
pub(crate) fn frame(o: &mut impl Write, op: u8, payload: &[u8], len: usize) -> io::Result<()> {
    let mut h = Vec::with_capacity(14);
    h.push(0x80 | op);
    if len < 126 {
        h.push(0x80 | len as u8);
    } else if len < 65536 {
        h.push(0x80 | 126);
        h.extend_from_slice(&(len as u16).to_be_bytes());
    } else {
        h.push(0x80 | 127);
        h.extend_from_slice(&(len as u64).to_be_bytes());
    }
    let mask: [u8; 4] = rand::random();
    h.extend_from_slice(&mask);
    o.write_all(&h)?;
    if op == 2 {
        o.write_all(&payload[..len])?;
    } else {
        // Pongs echo real bytes.
        o.write_all(&payload[..len].iter().enumerate().map(|(i, b)| b ^ mask[i % 4]).collect::<Vec<_>>())?;
    }
    o.flush()
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_status_code_decides_what_an_http_failure_means() {
        assert_eq!(Some(500), status("HTTP 500 Internal Server Error"));
        assert_eq!(Some(204), status("HTTP 204 No Content"));
        assert_eq!(Some(429), status("HTTP 429 Too Many Requests"));
        assert_eq!(Some(502), status("HTTP 502"));
        assert_eq!(None, status("HTTP"));
        assert_eq!(None, status("connect failed"));
        assert!(
            [204, 429].iter().all(|c| limited(&Error::Status { code: *c })) && !limited(&Error::Status { code: 500 })
        );
    }

    /// A saved country goes into the lookup's address only as two letters.
    #[test]
    fn only_a_country_code_is_asked_for() {
        assert_eq!(Some("NL".to_string()), code(Some("nl")));
        for bad in ["", "NLD", "N", "N&", "é"] {
            assert_eq!(None, code(Some(bad)), "{bad}");
        }
        assert_eq!(None, code(None));
    }

    fn server() -> Server {
        Server {
            download: "wss://ndt.example/v7/download".into(),
            upload: "wss://ndt.example/v7/upload".into(),
            ..Server::default()
        }
    }

    #[test]
    fn a_short_download_frame_counts_its_bytes_but_fails_the_test() {
        let (mut scratch, got) = (vec![0u8; 4096], Cell::new(0));
        let mut read = |bytes: usize, len: i64, stop: bool| {
            got.set(0);
            let count = |n: i64| {
                got.set(got.get() + n);
                Ok(())
            };
            let r = download_body(&mut vec![7u8; bytes].as_slice(), len, &mut scratch, || stop, count);
            (r.is_ok(), got.get())
        };
        assert_eq!((false, 8192), read(8192, 16384, false), "a partial frame");
        assert_eq!((true, 0), read(8192, 1, true), "read after a cancel");
        assert_eq!((true, 16384), read(16384, 16384, false));
    }

    #[test]
    fn a_download_needs_data_and_a_normal_end() {
        let end = |data: bool, len: i64, mut bytes: &[u8]| download_end(&mut bytes, len, data).is_ok();
        assert!(!end(false, 0, &[]));
        assert!(!end(false, 2, &[3, 232]), "1000, no data");
        assert!(!end(true, 2, &[3, 243]), "1011");
        assert!(!end(true, 1, &[3]));
        assert!(!end(true, 3, &[3, 232]), "a missing reason byte");
        assert!(end(true, 0, &[]));
        assert!(end(true, 2, &[3, 232]));
        assert!(end(true, 4, &[3, 232, b'o', b'k']));
    }

    fn cancelled<T>(r: Result<T>) -> bool {
        matches!(r, Err(Error::State(m)) if m == "Cancelled")
    }

    /// A cancel reaches every step before it dials, belongs to the run it ended, and stays when a newer test begins.
    #[test]
    fn a_cancelled_run_stays_cancelled_when_a_newer_one_begins() {
        let (first, second) = (Run::default(), Run::default());
        first.abort();
        assert!(second.socket().is_ok(), "the newer run is not the cancelled one");
        assert!(cancelled(locate(&first, "probe", None, true)));
        assert!(cancelled(ping(&first, "probe", &server())));
        assert!(cancelled(download(&first, "probe", &server().download, || false, "", |_, _| {}, || Ok(()), |_| {})));
        assert!(cancelled(upload(&first, "probe", &server().upload, || false, "", |_, _| {}, |_| {})));
    }

    /// A socket is known to the run before it connects: a cancel meanwhile closes it, so it never does.
    #[test]
    fn a_cancel_closes_a_socket_registered_before_it_connects() {
        let run = Run::default();
        let r = run.dial(|raw| {
            run.abort();
            probe::handshake_ms("probe", "ndt.example", 443, raw)
        });
        assert!(r.is_err());
        assert!(cancelled(run.socket()));
    }

    /// A text report is the server's measurement, so it counts once its body is here: a connection that ends between the
    /// two has measured nothing and must not use up one of the day's tests.
    #[test]
    fn a_text_report_counts_only_once_its_body_has_arrived() {
        let counted = Cell::new(0);
        let count = |n| {
            counted.set(counted.get() + n);
            Ok(())
        };
        assert!(text_report(&mut &[0u8; 10][..], 100, count).is_err());
        assert_eq!(0, counted.get());
        text_report(&mut &[0u8; 100][..], 100, count).unwrap();
        assert_eq!(100, counted.get());
    }

    fn h(b: &[u8]) -> io::Result<Option<(u8, i64)>> {
        header(&mut &b[..])
    }

    /// The opcode and the 7, 16 or 64-bit length of a server frame; a masked frame's key is skipped; the end of the stream is none.
    #[test]
    fn headers_carry_opcode_and_length() {
        assert_eq!(Some((2, 5)), h(&[0x82, 5]).unwrap());
        assert_eq!(Some((1, 300)), h(&[0x81, 126, 0x01, 0x2c]).unwrap());
        assert_eq!(Some((2, 70_000)), h(&[0x82, 127, 0, 0, 0, 0, 0, 1, 0x11, 0x70]).unwrap());
        assert_eq!(Some((1, 3)), h(&[0x81, 0x83, 9, 9, 9, 9]).unwrap());
        assert_eq!(None, h(&[]).unwrap());
    }

    /// The length comes from the server: text and control frames are held in memory, so they are capped far below data frames.
    #[test]
    fn oversized_frames_are_refused() {
        assert_eq!(Some((2, 1 << 25)), h(&[0x82, 127, 0, 0, 0, 0, 2, 0, 0, 0]).unwrap());
        assert_eq!(Some((1, 1 << 20)), h(&[0x81, 127, 0, 0, 0, 0, 0, 0x10, 0, 0]).unwrap());
        for b in [
            [0x82, 127, 0, 0, 0, 0, 2, 0, 0, 1],    // data over 32 MiB
            [0x81, 127, 0, 0, 0, 0, 0, 0x10, 0, 1], // text over 1 MiB
            [0x89, 127, 0, 0, 0, 0, 0, 0x10, 0, 1], // ping over 1 MiB
            [0x82, 127, 0x80, 0, 0, 0, 0, 0, 0, 0], // a negative 64-bit length
        ] {
            let e = h(&b).expect_err(&format!("accepted {b:?}"));
            assert_eq!("Bad frame from the test server", e.to_string());
        }
    }

    fn sent(op: u8, payload: &[u8], len: usize) -> Vec<u8> {
        let mut o = Vec::new();
        frame(&mut o, op, payload, len).unwrap();
        o
    }

    /// Client frames are final and masked, with the length in the shortest form; control frames carry their payload under the mask.
    #[test]
    fn frames_are_masked_and_sized() {
        let ping = b"hello";
        let f = sent(10, ping, 5);
        assert_eq!(0x8a, f[0]);
        assert_eq!(0x80 | 5, f[1]);
        let mask = &f[2..6];
        assert_eq!(ping.to_vec(), (0..5).map(|i| f[6 + i] ^ mask[i % 4]).collect::<Vec<_>>());
        assert_eq!(6 + 5, f.len());

        let close = sent(8, &[], 0);
        assert_eq!([0x88, 0x80], close[..2]);
        assert_eq!(6, close.len());

        let mid = sent(2, &[0; 300], 300);
        assert_eq!([0x82, 0x80 | 126, 1, 0x2c], mid[..4]);
        assert_eq!(4 + 4 + 300, mid.len());

        let big = sent(2, &vec![0; 70_000], 70_000);
        assert_eq!([0x82, 0x80 | 127, 0, 0, 0, 0, 0, 1, 0x11, 0x70], big[..10]);
        assert_eq!(10 + 4 + 70_000, big.len());
    }

    /// Only the first `len` bytes of a buffer are sent: the upload reuses one buffer for growing messages.
    #[test]
    fn only_len_bytes_are_sent() {
        assert_eq!(2 + 4 + 16, sent(2, &vec![0; 1 << 20], 16).len());
    }
}
