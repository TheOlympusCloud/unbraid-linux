//! The real engine (engine/build.sh) checks every config the compiler's tests compiled, made Linux configs: what the
//! app would run must be what the engine accepts. Run after `cargo test --lib`, which keeps those configs under
//! `target/compiled*`; skipped while the engine isn't built (`UNBRAID_ENGINE_BIN`).

use base64::{Engine as _, prelude::BASE64_STANDARD};
use serde_json::{Value, json};
use std::collections::HashSet;
use std::fs::File;
use std::io::{ErrorKind, Read, Write};
use std::net::{TcpListener, TcpStream, UdpSocket};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tonic::transport::Channel;
use unbraid::apps::Matchers;
use unbraid::compiler::{CLOSED, HOME_SWITCH, HOME_WG, Input, compile, home_lan, proxy_open};
use unbraid::engine::{Engine, channel};
use unbraid::engine_api::daemon::managed_service_client::ManagedServiceClient;
use unbraid::engine_api::daemon::started_service_client::StartedServiceClient;
use unbraid::engine_api::desktop::StartServiceRequest;
use unbraid::engine_api::desktop::desktop_service_client::DesktopServiceClient;
use unbraid::link_picker::ported;
use unbraid::linux_pass;
use unbraid::model::{
    BLOCK, DIRECT, DnsRule, Filter, FortiProfile, Link, Location, OWN, Prefs, Route, Server, Setup, Socks5Profile,
    SsHop, SsProfile, TailnetDns, TsDnsRoute, TsDnsServer, Vmess, WgPeer,
};
use unbraid::socks5::{Held, Ports};

#[path = "common/port.rs"]
mod ports;
use ports::port;

/// A WireGuard key, for tunnels never brought up.
const KEY: &str = "5p4RkybdRU5uaDi90eu4KZPTFif0lKCg4Qp6t1c4F30=";
const OUT: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/target");

/// The engine to run, if it is built: $UNBRAID_ENGINE_BIN, else the one engine/build.sh built.
fn engine() -> Option<PathBuf> {
    let built = PathBuf::from(concat!(env!("CARGO_MANIFEST_DIR"), "/../engine/out/unbraid-engine"));
    let p = std::env::var_os("UNBRAID_ENGINE_BIN").map_or(built, PathBuf::from);
    std::fs::metadata(&p).is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0).then_some(p)
}

fn apps(k: &str) -> Matchers {
    if k.starts_with('/') {
        Matchers { paths: vec![k.into()], ..Matchers::default() }
    } else {
        Matchers {
            dirs: vec![format!("/opt/{k}/")],
            names: vec![k.rsplit('.').next().unwrap_or(k).into()],
            ..Matchers::default()
        }
    }
}

/// The user this runs as: the engine tells this computer's own connections by it.
fn user() -> u32 {
    // SAFETY: getuid has no preconditions and always succeeds.
    unsafe { libc::getuid() }
}

/// The JSON files in `dir`, by name.
fn configs(dir: &Path) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = std::fs::read_dir(dir)
        .into_iter()
        .flatten()
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.extension().is_some_and(|x| x == "json"))
        .map(|p| (p.file_name().unwrap().to_string_lossy().into_owned(), std::fs::read_to_string(&p).unwrap()))
        .collect();
    out.sort();
    out
}

#[tokio::test]
async fn engine_accepts_every_linux_config() {
    let Some(bin) = engine() else {
        eprintln!("skipped: the engine isn't built (UNBRAID_ENGINE_BIN)");
        return;
    };
    let golden = configs(Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/compiler")));
    let golden = golden.into_iter().filter(|(n, _)| n.starts_with("golden-") && n != "golden-cache-keys.json");
    let (raw_golden, linux_golden): (Vec<_>, Vec<_>) = golden.partition(|(n, _)| n.starts_with("golden-raw-"));
    let android: Vec<(String, String)> = configs(&Path::new(OUT).join("compiled"))
        .into_iter()
        .chain(raw_golden)
        .map(|(n, c)| (n, linux_pass::config(&c, apps, Some("/usr/lib/unbraid/bin/unbraid"), user())))
        .collect();
    let linux: Vec<(String, String)> =
        configs(&Path::new(OUT).join("compiled-linux")).into_iter().chain(linux_golden).collect();
    assert!(android.len() > 50 && !linux.is_empty(), "run the other tests first (cargo test --lib)");
    let tmp = tempfile::tempdir().unwrap();
    let e = Engine::new(&tmp.path().join("none.sock"), &bin, tmp.path());
    let mut refused = vec![];
    for (name, c) in android.iter().chain(&linux) {
        if let Err(s) = e.check(c).await {
            refused.push(format!("{name}: {}", s.message()));
        }
    }
    assert_eq!(Vec::<String>::new(), refused);
    eprintln!("the engine accepted {} configs", android.len() + linux.len());
    // And it really checks: an unknown option is refused.
    assert!(e.check(&linux[0].1.replace("\"find_process\"", "\"find_processes\"")).await.is_err());
}

/// A web server that answers with the address it saw.
fn echo() -> u16 {
    echo_at("127.0.0.1")
}

fn echo_at(ip: &str) -> u16 {
    let l = TcpListener::bind((ip, 0)).unwrap();
    let port = l.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for mut s in l.incoming().flatten() {
            let _ = s.read(&mut [0; 4096]);
            let ip = s.peer_addr().map(|a| a.ip().to_string()).unwrap_or_default();
            let _ = write!(s, "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{ip}", ip.len());
        }
    });
    port
}

/// A DNS server that answers every question with 127.0.0.1: its port.
fn resolver() -> u16 {
    answering([127, 0, 0, 1]).0
}

/// A DNS server that answers every question with `ip`: its port, and the addresses it was asked from.
fn answering(ip: [u8; 4]) -> (u16, Arc<Mutex<Vec<String>>>) {
    answering_at("127.0.0.1", ip)
}

fn answering_at(at: &str, ip: [u8; 4]) -> (u16, Arc<Mutex<Vec<String>>>) {
    let socket = UdpSocket::bind((at, 0)).unwrap();
    let port = socket.local_addr().unwrap().port();
    let asked = Arc::new(Mutex::new(vec![]));
    let by = asked.clone();
    std::thread::spawn(move || {
        let mut b = [0; 512];
        while let Ok((n, from)) = socket.recv_from(&mut b) {
            by.lock().unwrap().push(from.ip().to_string());
            let _ = socket.send_to(&reply(&b[..n], ip), from);
        }
    });
    (port, asked)
}

/// The DNS question `q` answered with `ip`.
fn reply(q: &[u8], ip: [u8; 4]) -> Vec<u8> {
    // The question again: its type and class end 4 bytes after the name's 0.
    let end = 12 + q[12..].iter().position(|x| *x == 0).unwrap() + 5;
    let mut r = [&q[..2], &[0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0], &q[12..end]].concat();
    r.extend([0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4]);
    r.extend(ip);
    r
}

/// A DNS server asked over TCP, which answers every question with 127.0.0.1: its port.
fn tcp_resolver() -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for mut s in l.incoming().flatten() {
            std::thread::spawn(move || {
                let mut n = [0; 2];
                while s.read_exact(&mut n).is_ok() {
                    let mut q = vec![0; u16::from_be_bytes(n).into()];
                    if s.read_exact(&mut q).is_err() {
                        return;
                    }
                    let r = reply(&q, [127, 0, 0, 1]);
                    let _ = s.write_all(&[&(r.len() as u16).to_be_bytes()[..], &r].concat());
                }
            });
        }
    });
    port
}

/// The engine, run as this user: without a TUN it needs no root, and it then looks up processes as the system service
/// does, from the computer's own user namespace (a sandboxed one may not read other namespaces' processes).
struct Daemon {
    child: Child,
    channel: Channel,
}

impl Drop for Daemon {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn daemon(bin: &Path, dir: &Path, name: &str) -> Daemon {
    let (work, socket) = (dir.join(format!("{name}-work")), dir.join(format!("{name}.sock")));
    std::fs::create_dir_all(&work).unwrap();
    let log = File::create(Path::new(OUT).join(format!("engine-{name}.log"))).unwrap();
    let child = Command::new(bin)
        .args(["run", "--working-directory"])
        .arg(&work)
        .arg("--socket")
        .arg(&socket)
        .stdout(log.try_clone().unwrap())
        .stderr(log)
        .spawn()
        .unwrap();
    for _ in 0..100 {
        if socket.exists() {
            break;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    assert!(
        socket.exists(),
        "{name} engine didn't start: {}",
        std::fs::read_to_string(Path::new(OUT).join(format!("engine-{name}.log"))).unwrap_or_default()
    );
    Daemon { child, channel: channel(&socket) }
}

async fn start(d: &Daemon, config: String) {
    DesktopServiceClient::new(d.channel.clone())
        .start_service(StartServiceRequest { config_content: config, options: None })
        .await
        .unwrap();
}

/// Two Shadowsocks exits, run by an engine of their own: route "a" leaves from 127.0.0.2, route "b" from 127.0.0.3. A
/// third one, `home`, stands in for a home tunnel: any address behind it is this computer, reached from 127.0.0.4.
struct Exits {
    routes: Vec<Route>,
    home: Value,
    _engine: Daemon,
}

impl Exits {
    async fn start(bin: &Path, dir: &Path, name: &str) -> Exits {
        let (a, b, home) = (port(), port(), port());
        let engine = daemon(bin, dir, name);
        let routing = json!({
            "log": {"level": "warn"},
            "inbounds": [{"type": "shadowsocks", "tag": "ss1", "listen": "127.0.0.1", "listen_port": a, "method": "aes-128-gcm", "password": "one"},
                         {"type": "shadowsocks", "tag": "ss2", "listen": "127.0.0.1", "listen_port": b, "method": "aes-128-gcm", "password": "two"},
                         {"type": "shadowsocks", "tag": "ss3", "listen": "127.0.0.1", "listen_port": home, "method": "aes-128-gcm", "password": "three"}],
            "outbounds": [{"type": "direct", "tag": "from2", "inet4_bind_address": "127.0.0.2"}, {"type": "direct", "tag": "from3", "inet4_bind_address": "127.0.0.3"},
                          {"type": "direct", "tag": "from4", "inet4_bind_address": "127.0.0.4"}],
            "route": {"rules": [{"inbound": ["ss1"], "outbound": "from2"}, {"inbound": ["ss2"], "outbound": "from3"},
                                {"inbound": ["ss3"], "outbound": "from4", "override_address": "127.0.0.1"}]},
        });
        start(&engine, routing.to_string()).await;
        let ss = |name: &str, port: u16, password: &str| {
            Some(SsProfile {
                name: name.into(),
                server: "127.0.0.1".into(),
                port: port.into(),
                method: "aes-128-gcm".into(),
                password: password.into(),
                plugin: None,
                plugin_opts: None,
            })
        };
        let routes = vec![
            Route { ss: ss("Exit A", a, "one"), ..Route::new("a", Location::default()) },
            Route { ss: ss("Exit B", b, "two"), hue: 1, ..Route::new("b", Location::default()) },
        ];
        let home = json!({"type": "shadowsocks", "tag": "home-wg", "server": "127.0.0.1", "server_port": home, "method": "aes-128-gcm", "password": "three"});
        Exits { routes, home, _engine: engine }
    }

    /// The Linux config for `default` and the programs in `apps`, as the app compiles it.
    fn config(&self, default: &str, apps: &[(&PathBuf, &str)]) -> Value {
        compiled(Setup { default_route: default.into(), ..self.setup(apps) })
    }

    fn setup(&self, apps: &[(&PathBuf, &str)]) -> Setup {
        let apps = apps.iter().map(|(p, r)| (p.to_string_lossy().into_owned(), r.to_string())).collect();
        Setup { routes: self.routes.clone(), default_route: "a".into(), apps, ..Setup::default() }
    }
}

/// The Linux config for `setup`, whose routes go through own servers, as the app compiles it.
fn compiled(setup: Setup) -> Value {
    let link = |r: &Route| {
        let server = Server { name: r.name(), host: "127.0.0.1".into(), ip: "127.0.0.1".into(), ..Server::default() };
        if let Some(profile) = r.socks5.clone() {
            return Link::Socks5 { server, profile };
        }
        match (&r.wg, &r.ss, &r.forti) {
            (Some(peer), ..) => Link::Wg {
                server,
                peer: peer.clone(),
                ports: vec![],
                entries: vec![],
                port_entry: Default::default(),
                ways: Default::default(),
            },
            (_, Some(profile), _) => Link::Ss { server, profile: profile.clone() },
            (.., profile) => Link::Forti { server, profile: profile.clone().unwrap() },
        }
    };
    let links = setup.active_routes().iter().map(|r| (r.id.clone(), link(r))).collect();
    let links = ported(&setup, &links, &Default::default());
    let input = Input::new(setup, links, "app.unbraid", true, "tailscale", "cache.db");
    let apps = |k: &str| Matchers { paths: vec![k.into()], ..Matchers::default() };
    serde_json::from_str(&linux_pass::config(&compile(&input).unwrap(), apps, None, user())).unwrap()
}

/// Every exit's DNS server in `config` one that answers here ([`resolver`]).
fn answered_here(config: &mut Value) {
    let answers = resolver();
    for s in config["dns"]["servers"].as_array_mut().unwrap() {
        let Some(exit) = s["detour"].as_str().or_else(|| s["endpoint"].as_str()).map(String::from) else { continue };
        *s = json!({"type": "udp", "tag": s["tag"], "server": "127.0.0.1", "server_port": answers, "detour": exit});
    }
}

fn copy_of_curl(to: &Path) -> PathBuf {
    std::fs::copy("/usr/bin/curl", to).unwrap();
    to.into()
}

/// The address the echo server on port `echo` sees `curl` come from, through the engine's inbound on `proxy`; "" when
/// it is refused.
fn seen(curl: &Path, proxy: u16, echo: u16) -> String {
    seen_at(curl, proxy, "127.0.0.1", echo)
}

/// As [`seen`], but asking for `host`: a name reaches the engine as a stand-in address gives it, for it to look up.
fn seen_at(curl: &Path, proxy: u16, host: &str, echo: u16) -> String {
    let out = Command::new(curl)
        .args(["-s", "--max-time", "10", "--proxy", &format!("socks5h://127.0.0.1:{proxy}")])
        .arg(format!("http://{host}:{echo}/"))
        .stdin(Stdio::null())
        .output()
        .unwrap();
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn find(dir: &Path, name: &str) -> Option<PathBuf> {
    std::fs::read_dir(dir).unwrap().map(|e| e.unwrap().path()).find_map(|p| match p.is_dir() {
        true => find(&p, name),
        false => p.ends_with(name).then_some(p),
    })
}

/// Tailscale keys the engine can't read stop its start with an error the app tells from others, and stay as they are:
/// signing out is the user's to choose, never a side effect of a damaged file.
#[tokio::test]
async fn unreadable_tailscale_keys_are_kept_and_reported() {
    let Some(bin) = engine() else { return };
    let dir = tempfile::tempdir().unwrap();
    let d = daemon(&bin, dir.path(), "tailscale-keys");
    let config = json!({
        "endpoints": [{"type": "tailscale", "tag": "ts", "state_directory": "tailscale", "control_url": "https://127.0.0.1:9"}],
        "outbounds": [{"type": "direct", "tag": "direct"}],
    })
    .to_string();
    let mut desktop = DesktopServiceClient::new(d.channel.clone());
    // A node of its own first: the engine keeps it in this user's folder.
    start(&d, config.clone()).await;
    ManagedServiceClient::new(d.channel.clone()).stop_service(()).await.unwrap();
    let state = find(&dir.path().join("tailscale-keys-work"), "tailscaled.state").expect("the node's keys");
    assert!(std::fs::read_to_string(&state).unwrap().contains("_machinekey"));
    for keys in [r#"{"_machinekey":"cHJpdmtl"#, r#"{"_machinekey":"Z2FyYmFnZQ=="}"#] {
        std::fs::write(&state, keys).unwrap();
        let request = StartServiceRequest { config_content: config.clone(), options: None };
        let refused = desktop.start_service(request).await.expect_err(keys);
        assert!(unbraid::ts_login::unreadable(&refused.to_string()), "{refused}");
        assert_eq!(keys, std::fs::read_to_string(&state).unwrap());
    }
}

/// Per-app routing through the real engine: three programs (copies of curl, told apart by their paths, as the engine
/// tells apps apart) reach one echo server, which answers with the address it saw. The default route and route B are
/// Shadowsocks exits leaving from 127.0.0.2 and 127.0.0.3; Direct leaves from 127.0.0.1. A local proxy inbound stands in
/// for the TUN, which needs a real machine; everything behind it is the Linux config as the app compiles it.
#[tokio::test]
async fn each_program_leaves_through_its_own_exit() {
    let Some(bin) = engine() else {
        eprintln!("skipped: the engine isn't built (UNBRAID_ENGINE_BIN)");
        return;
    };
    if !Path::new("/usr/bin/curl").exists() {
        eprintln!("skipped: needs curl");
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let (echo, proxy) = (echo(), port());
    let exits = Exits::start(&bin, tmp.path(), "exits").await;

    let bin_dir = tmp.path().join("bin");
    std::fs::create_dir_all(&bin_dir).unwrap();
    let curls = ["curl-default", "curl-b", "curl-direct"].map(|n| copy_of_curl(&bin_dir.join(n)));
    let mut config = exits.config("a", &[(&curls[1], "b"), (&curls[2], DIRECT)]);
    // At debug level the engine logs each connection's process and the rule it matched: kept for a failure, below.
    config["log"] = json!({"level": "debug"});
    for i in config["inbounds"].as_array_mut().unwrap() {
        if i["type"] == "tun" {
            *i = json!({"type": "mixed", "tag": "tun", "listen": "127.0.0.1", "listen_port": proxy});
        }
    }
    let app = daemon(&bin, tmp.path(), "app");
    start(&app, config.to_string()).await;

    let got = curls.each_ref().map(|curl| seen(curl, proxy, echo));
    let mut lines = vec![];
    if let Ok(mut logs) = StartedServiceClient::new(app.channel.clone()).subscribe_log(()).await.map(|r| r.into_inner())
    {
        let _ = tokio::time::timeout(Duration::from_secs(3), async {
            while let Ok(Some(l)) = logs.message().await
                && lines.len() < 400
            {
                lines.extend(l.messages.into_iter().map(|m| m.message));
            }
        })
        .await;
    }
    std::fs::write(Path::new(OUT).join("engine-routing.log"), lines.join("\n")).unwrap();
    assert_eq!(["127.0.0.2", "127.0.0.3", "127.0.0.1"], got);
}

/// While an app has a VPN route of its own, a connection of this user's whose program the engine can't find is refused,
/// whether the default is a VPN or Direct; one with no program on this computer, as a container's or a virtual
/// machine's, still leaves by the default.
#[tokio::test]
async fn an_unknown_program_is_refused_and_a_forwarded_connection_is_not() {
    let Some(bin) = engine().filter(|_| Path::new("/usr/bin/curl").exists()) else {
        eprintln!("skipped: the engine isn't built (UNBRAID_ENGINE_BIN), or no curl");
        return;
    };
    let tmp = tempfile::tempdir().unwrap();
    let echo = echo();
    let exits = Exits::start(&bin, tmp.path(), "exits-unknown").await;
    let [known, routed, unknown] = ["known", "routed", "unknown"].map(|n| copy_of_curl(&tmp.path().join(n)));
    // A program its user may run but not read is closed to the engine too, which runs as that user here: it learns whose
    // connection it is, but not which program's.
    std::fs::set_permissions(&unknown, std::fs::Permissions::from_mode(0o111)).unwrap();
    let far = UdpSocket::bind("127.0.0.1:0").unwrap();
    far.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    for (default, from) in [("a", "127.0.0.2"), (DIRECT, "127.0.0.1")] {
        let (proxy, udp) = (port(), port());
        let mut config = exits.config(default, &[(&routed, "b")]);
        config["inbounds"] = json!([
            {"type": "mixed", "tag": "tun", "listen": "127.0.0.1", "listen_port": proxy},
            {"type": "direct", "tag": "forwarded", "listen": "127.0.0.1", "listen_port": udp, "network": "udp",
             "override_address": "127.0.0.1", "override_port": far.local_addr().unwrap().port()},
        ]);
        let app = daemon(&bin, tmp.path(), &format!("unknown-{default}"));
        start(&app, config.to_string()).await;
        let got = [&known, &routed, &unknown].map(|curl| seen(curl, proxy, echo));
        assert_eq!([from, "127.0.0.3", ""], got, "default {default}");
        // A datagram whose socket is gone by the time the engine reads it: like a forwarded one, no socket here sent it.
        // SAFETY: signals to the child this test started and still holds.
        let signal = |s| assert_eq!(0, unsafe { libc::kill(app.child.id() as i32, s) });
        signal(libc::SIGSTOP);
        // It stops a moment after the signal. Still running, it could find the socket but no program, and rightly refuse.
        let threads = format!("/proc/{}/task", app.child.id());
        let stopped = || {
            std::fs::read_dir(&threads).unwrap().flatten().all(|t| {
                let stat = std::fs::read_to_string(t.path().join("stat")).unwrap_or_default();
                // The state follows the name, which is in brackets.
                stat.rsplit_once(") ").is_none_or(|(_, rest)| rest.starts_with('T'))
            })
        };
        let end = Instant::now() + Duration::from_secs(10);
        while !stopped() {
            assert!(Instant::now() < end, "the engine doesn't stop");
            std::thread::sleep(Duration::from_millis(1));
        }
        // From a program that has ended: a program another test starts at this moment holds a copy of every socket open
        // here, so one closed here can still be found for a moment, as nobody's, and be refused.
        let send = format!("printf hello >/dev/udp/127.0.0.1/{udp}");
        assert!(Command::new("bash").arg("-c").arg(send).status().unwrap().success());
        signal(libc::SIGCONT);
        let mut b = [0; 16];
        let (n, seen) = loop {
            match far.recv_from(&mut b) {
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                got => break got.expect("the forwarded datagram"),
            }
        };
        assert_eq!((&b"hello"[..], from), (&b[..n], seen.ip().to_string().as_str()), "default {default}");
    }
}

/// Two DNS servers of the user's own, the first silent: the second answers, in the real engine. As above, a local proxy
/// stands in for the TUN; the servers' ports are the test's, as the app's are always 53.
#[tokio::test]
async fn the_next_dns_server_answers_for_a_silent_one() {
    let Some(bin) = engine().filter(|_| Path::new("/usr/bin/curl").exists()) else {
        eprintln!("skipped: the engine isn't built (UNBRAID_ENGINE_BIN), or no curl");
        return;
    };
    let tmp = tempfile::tempdir().unwrap();
    let (echo, proxy) = (echo(), port());
    let silent = UdpSocket::bind("127.0.0.1:0").unwrap();
    let ports = [silent.local_addr().unwrap().port(), resolver()];
    let filter =
        Filter { id: Some(OWN.into()), value: "127.0.0.1, 127.0.0.2".into(), direct: true, ..Filter::default() };
    let setup = Setup { default_route: DIRECT.into(), prefs: Prefs { filter, ..Prefs::default() }, ..Setup::default() };
    let input = Input::new(setup, Default::default(), "app.unbraid", true, "tailscale", "cache.db");
    let mut config: Value =
        serde_json::from_str(&linux_pass::config(&compile(&input).unwrap(), apps, None, user())).unwrap();
    for (tag, port) in ["1-dns-filter", "2-dns-filter"].iter().zip(ports) {
        let server = config["dns"]["servers"].as_array_mut().unwrap().iter_mut().find(|s| s["tag"] == *tag).unwrap();
        server["server"] = json!("127.0.0.1");
        server["server_port"] = json!(port);
    }
    config["inbounds"] = json!([{"type": "mixed", "tag": "tun", "listen": "127.0.0.1", "listen_port": proxy}]);
    let app = daemon(&bin, tmp.path(), "dns");
    start(&app, config.to_string()).await;
    let get = |name: &str| seen_at(Path::new("/usr/bin/curl"), proxy, name, echo);
    assert_eq!("127.0.0.1", get("one.example.org"));
    // The silent one was asked first, and is left alone for the next name.
    let mut b = [0; 512];
    silent.set_nonblocking(true).unwrap();
    let mut asked = || std::iter::from_fn(|| silent.recv(&mut b).ok()).count();
    assert!(asked() > 0);
    assert_eq!("127.0.0.1", get("two.example.org"));
    assert_eq!(0, asked());
}

/// Lookups as they come in from the TUN, on `port`.
fn lookups_at(port: u16) -> Value {
    json!({"type": "direct", "tag": "tun", "listen": "127.0.0.1", "listen_port": port, "network": "udp",
           "override_address": "9.9.9.9", "override_port": 53})
}

/// The answer to a lookup of `name`'s records of type `kind` at `dns`: its code in byte 3, how many records in byte 7.
/// None when there is none once the engine has given up on the server asked (after 5 seconds).
fn ask(dns: u16, name: &str, kind: u8) -> Option<Vec<u8>> {
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    socket.set_read_timeout(Some(Duration::from_secs(9))).unwrap();
    let labels = name.split('.').flat_map(|l| [&[l.len() as u8], l.as_bytes()].concat());
    let question = labels.chain([0, 0, kind, 0, 1]);
    let query: Vec<u8> = [7, kind, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0].into_iter().chain(question).collect();
    socket.send_to(&query, ("127.0.0.1", dns)).unwrap();
    let mut b = [0; 512];
    let n = socket.recv(&mut b).ok()?;
    assert!(n > 12 && b[..2] == query[..2]);
    Some(b[..n].to_vec())
}

/// Websites and Block through the real engine: a website leaves by its own route for two programs on different ones, a
/// blocked program and a blocked website get nothing, and a FortiGate's domains are carried by it, under a blocked
/// website and against the same website on another route. The FortiGate's tunnel is exit B's here, as no gateway is.
#[tokio::test]
async fn websites_and_blocks_hold_in_the_real_engine() {
    let Some(bin) = engine().filter(|_| Path::new("/usr/bin/curl").exists()) else {
        eprintln!("skipped: the engine isn't built (UNBRAID_ENGINE_BIN), or no curl");
        return;
    };
    let tmp = tempfile::tempdir().unwrap();
    let (echo, proxy, dns) = (echo(), port(), port());
    let exits = Exits::start(&bin, tmp.path(), "exits-websites").await;
    let [by_default, direct, blocked] = ["default", "direct", "blocked"].map(|n| copy_of_curl(&tmp.path().join(n)));
    let forti = FortiProfile {
        name: "Work".into(),
        gateway: "vpn.example.com:10443".into(),
        username: "ana".into(),
        password: "secret".into(),
        realm: String::new(),
        trusted_cert: vec![],
    };
    let names = ["git.corp.example", "both.example"];
    let mut setup = exits.setup(&[(&direct, DIRECT), (&blocked, BLOCK)]);
    setup.routes.push(Route {
        forti: Some(forti),
        destinations: names.map(String::from).to_vec(),
        ..Route::new("fg", Location::default())
    });
    setup.added = vec!["fg".into()];
    let sites = [("site.example", "b"), ("corp.example", BLOCK), ("both.example", "a")];
    setup.sites = sites.map(|(name, id)| (name.to_string(), id.to_string())).into();
    let mut config = compiled(setup);
    // Exit B under the FortiGate's name, and every exit's DNS server one that answers here.
    config["endpoints"] = json!([]);
    let outbounds = config["outbounds"].as_array_mut().unwrap();
    let mut tunnel = outbounds.iter().find(|o| o["tag"] == "r-b").unwrap().clone();
    tunnel["tag"] = json!("r-fg");
    outbounds.push(tunnel);
    answered_here(&mut config);
    let with = |inbound: Value| {
        let mut c = config.clone();
        c["inbounds"] = json!([inbound]);
        c.to_string()
    };
    let app = daemon(&bin, tmp.path(), "websites");
    start(&app, with(json!({"type": "mixed", "tag": "tun", "listen": "127.0.0.1", "listen_port": proxy}))).await;
    let get = |curl: &PathBuf, host: &str| seen_at(curl, proxy, host, echo);
    for (host, by_default_from, direct_from) in [
        ("127.0.0.1", "127.0.0.2", "127.0.0.1"),
        ("site.example", "127.0.0.3", "127.0.0.3"),
        ("www.site.example", "127.0.0.3", "127.0.0.3"),
        ("corp.example", "", ""),
        ("git.corp.example", "127.0.0.3", "127.0.0.3"),
        ("both.example", "127.0.0.3", "127.0.0.3"),
    ] {
        assert_eq!(
            [by_default_from, direct_from, ""],
            [&by_default, &direct, &blocked].map(|c| get(c, host)),
            "{host}"
        );
    }

    // The lookups, as they come in from the TUN: a stand-in address, an empty HTTPS answer, a refusal.
    let app = daemon(&bin, tmp.path(), "websites-dns");
    start(&app, with(lookups_at(dns))).await;
    let ask = |name: &str, kind: u8| {
        let r = ask(dns, name, kind).unwrap_or_else(|| panic!("no answer for {name}"));
        (r[3] & 15, r[7])
    };
    let (a, https, noerror, refused) = (1, 65, 0, 5);
    for name in ["site.example", "www.site.example", "git.corp.example", "both.example"] {
        assert_eq!([(noerror, 1), (noerror, 0)], [a, https].map(|kind| ask(name, kind)), "{name}");
    }
    assert_eq!([(refused, 0); 2], [a, https].map(|kind| ask("www.corp.example", kind)));
    assert_eq!((noerror, 1), ask("example.org", https), "any other name is asked as before");
}

/// As many websites as a profile holds, half of them blocked as an imported list is: unbraid works out their rules, and
/// the engine starts on them and answers. How long each took is printed (`--nocapture`).
#[tokio::test]
async fn the_engine_runs_five_thousand_websites() {
    let Some(bin) = engine().filter(|_| Path::new("/usr/bin/curl").exists()) else {
        eprintln!("skipped: the engine isn't built (UNBRAID_ENGINE_BIN), or no curl");
        return;
    };
    let tmp = tempfile::tempdir().unwrap();
    let (echo, proxy) = (echo(), port());
    let exits = Exits::start(&bin, tmp.path(), "exits-many").await;
    let curl = copy_of_curl(&tmp.path().join("curl"));
    let mut setup = exits.setup(&[]);
    let route = |n: usize| if n.is_multiple_of(2) { BLOCK } else { "b" };
    setup.sites = (0..5_000).map(|n| (format!("site{n}.example"), route(n).to_string())).collect();
    let since = Instant::now();
    let mut config = compiled(setup);
    let compiled = since.elapsed();
    answered_here(&mut config);
    config["inbounds"] = json!([{"type": "mixed", "tag": "tun", "listen": "127.0.0.1", "listen_port": proxy}]);
    let app = daemon(&bin, tmp.path(), "many");
    let since = Instant::now();
    start(&app, config.to_string()).await;
    let started = since.elapsed();
    let since = Instant::now();
    let seen = ["site4999.example", "www.site1.example", "site4998.example", "other.example"]
        .map(|host| seen_at(&curl, proxy, host, echo));
    let answered = since.elapsed();
    assert_eq!(["127.0.0.3", "127.0.0.3", "", "127.0.0.2"], seen.each_ref().map(String::as_str));
    println!("5,000 websites: compiled in {compiled:?}, started in {started:?}, four requests in {answered:?}");
}

/// Local names in the real engine: the user's rule beats the name a work VPN gives, the tailnet's doesn't; a rule's names
/// go only into its tunnel, and are refused when that is down or doesn't reach the server, never asked elsewhere; and of
/// the user's own servers the one at home is asked first, through the home tunnel, a public one after it. The home tunnel
/// is a stand-in ([`Exits`]), Tailscale one that never answers, and the work VPN's names are listed rather than read
/// from the system.
#[tokio::test]
async fn local_names_hold_in_the_real_engine() {
    let Some(bin) = engine().filter(|_| Path::new("/usr/bin/curl").exists()) else {
        eprintln!("skipped: the engine isn't built (UNBRAID_ENGINE_BIN), or no curl");
        return;
    };
    let tmp = tempfile::tempdir().unwrap();
    let (echo, proxy, dns, closed) = (echo(), port(), port(), port());
    let exits = Exits::start(&bin, tmp.path(), "exits-names").await;
    let rule =
        |names: &str, server: &str, via: &str| DnsRule { names: names.into(), server: server.into(), via: via.into() };
    let mut setup = exits.setup(&[]);
    let home = vec!["192.168.1.0/24".to_string()];
    setup.home.wg = Some(WgPeer::new("Home", KEY, home.clone(), KEY, "127.0.0.1:51820", home));
    setup.home.tailscale = true;
    let theirs = |names: &str| TsDnsRoute {
        names: names.into(),
        servers: vec![TsDnsServer { addr: "8.8.8.8".into(), tailnet: false }],
        applies: true,
    };
    setup.home.ts_dns = Some(TailnetDns {
        control_url: "https://controlplane.tailscale.com".into(),
        tailnet: String::new(),
        user: String::new(),
        routes: vec![theirs("admin.example"), theirs("tail.example")],
        confirmed: true,
    });
    setup.prefs.dns_rules = vec![
        rule("corp.example", "192.168.1.1", "wg"),
        rule("stopped.example", "100.64.0.1", "ts"),
        rule("far.example", "10.9.9.9", "wg"),
    ];
    setup.prefs.filter =
        Filter { id: Some(OWN.into()), value: "192.168.1.53, 9.9.9.9".into(), routes: true, ..Filter::default() };
    let mut config = compiled(setup);
    // The stand-ins: the home tunnel, a Tailscale that is down, and per server one that answers here.
    let mut down = exits.home.clone();
    (down["tag"], down["server_port"]) = (json!("home-ts"), json!(closed));
    config["endpoints"] = json!([]);
    config["outbounds"].as_array_mut().unwrap().extend([exits.home.clone(), down]);
    let (at_home, by_home) = answering([192, 168, 1, 20]);
    let (public, by_public) = answering([203, 0, 113, 9]);
    let (work, by_work) = answering([10, 0, 0, 9]);
    let (first, by_first) = answering([127, 0, 0, 1]);
    let (second, by_second) = answering([127, 0, 0, 1]);
    let servers = config["dns"]["servers"].as_array_mut().unwrap();
    for s in servers.iter_mut() {
        let Some(exit) = s["detour"].as_str().or_else(|| s["endpoint"].as_str()).map(String::from) else { continue };
        let port = match s["server"].as_str().unwrap_or_default() {
            "192.168.1.53" => first,
            "9.9.9.9" => second,
            "8.8.8.8" => public,
            _ => at_home,
        };
        *s = json!({"type": "udp", "tag": s["tag"], "server": "127.0.0.1", "server_port": port, "detour": exit});
    }
    servers.push(json!({"type": "udp", "tag": "work", "server": "127.0.0.1", "server_port": work}));
    // The network's own names, as if a work VPN gave both.
    let rules = config["dns"]["rules"].as_array_mut().unwrap();
    let given = rules.iter_mut().find(|r| r.to_string().contains("preferred_by")).unwrap();
    *given = json!({"domain_suffix": ["corp.example", "admin.example"], "server": "work"});
    let with = |inbound: Value| {
        let mut c = config.clone();
        c["inbounds"] = json!([inbound]);
        c.to_string()
    };
    let count = |by: &Mutex<Vec<String>>| by.lock().unwrap().len();

    let app = daemon(&bin, tmp.path(), "names-dns");
    start(&app, with(lookups_at(dns))).await;
    // The code, and the address answered.
    let address = |name: &str| {
        let r = ask(dns, name, 1).unwrap_or_else(|| panic!("no answer for {name}"));
        (r[3] & 15, if r[7] == 1 { r[r.len() - 4..].to_vec() } else { vec![] })
    };
    let (code, ip) = address("printer.corp.example");
    assert_eq!((0, true), (code, [198, 18] == ip[..2] || [198, 19] == ip[..2]), "a stand-in: {ip:?}");
    assert_eq!(
        (vec!["127.0.0.4".to_string()], 0),
        (by_home.lock().unwrap().clone(), count(&by_work)),
        "asked at home only"
    );
    assert_eq!((0, vec![10, 0, 0, 9]), address("wiki.admin.example"), "the work network's own answer");
    assert_eq!((1, 0), (count(&by_work), count(&by_public)));
    assert_eq!(
        (0, 198),
        {
            let (code, ip) = address("db.tail.example");
            (code, ip[0])
        },
        "no network gives this one"
    );
    assert_eq!(vec!["127.0.0.2".to_string()], *by_public.lock().unwrap(), "through the default route");
    let before = [&by_home, &by_public, &by_work, &by_first, &by_second].map(|b| count(b));
    // Refused, and its other records too; those behind a tunnel that is down stay unanswered, as on any route.
    let refused = |name: &'static str, kind| {
        std::thread::spawn(move || (name, kind, ask(dns, name, kind).map(|r| (r[3] & 15, r[7]))))
    };
    let (stopped, far, no) = ("nas.stopped.example", "nas.far.example", Some((5, 0)));
    let asked = [refused(stopped, 1), refused(stopped, 16), refused(far, 1), refused(far, 16)];
    assert_eq!([(stopped, 1, no), (stopped, 16, None), (far, 1, no), (far, 16, no)], asked.map(|a| a.join().unwrap()));
    assert_eq!(before, [&by_home, &by_public, &by_work, &by_first, &by_second].map(|b| count(b)), "and asked nowhere");
    drop(app);

    let app = daemon(&bin, tmp.path(), "names");
    start(&app, with(json!({"type": "mixed", "tag": "tun", "listen": "127.0.0.1", "listen_port": proxy}))).await;
    let get = |host: &str| seen_at(Path::new("/usr/bin/curl"), proxy, host, echo);
    assert_eq!("127.0.0.4", get("printer.corp.example"), "into the home tunnel");
    for host in ["nas.stopped.example", "nas.far.example"] {
        assert_eq!("", get(host), "{host}");
    }
    assert_eq!("127.0.0.2", get("example.org"), "any other name takes the default route");
    assert_eq!((vec!["127.0.0.4".to_string()], 0), (by_first.lock().unwrap().clone(), count(&by_second)), "home first");
}

/// A WireGuard key pair: the private key, then the public one.
fn keys(seed: u8) -> (String, String) {
    let secret = x25519_dalek::StaticSecret::from([seed; 32]);
    let public = x25519_dalek::PublicKey::from(&secret);
    (BASE64_STANDARD.encode(secret.to_bytes()), BASE64_STANDARD.encode(public.as_bytes()))
}

/// Stands before a UDP server of this computer, for one client and on every address: it counts what the client sends,
/// and drops both ways while it is `off`.
struct Relay {
    port: u16,
    sent: Arc<AtomicUsize>,
    off: Arc<AtomicBool>,
}

impl Relay {
    fn new(to: u16) -> Relay {
        let front = Arc::new(UdpSocket::bind("0.0.0.0:0").unwrap());
        let back = Arc::new(UdpSocket::bind("127.0.0.1:0").unwrap());
        back.connect(("127.0.0.1", to)).unwrap();
        let relay = Relay { port: front.local_addr().unwrap().port(), sent: Arc::default(), off: Arc::default() };
        let client = Arc::new(Mutex::new(None));
        let (f, b, c, sent, off) = (front.clone(), back.clone(), client.clone(), relay.sent.clone(), relay.off.clone());
        std::thread::spawn(move || {
            let mut p = [0; 2048];
            while let Ok((n, from)) = f.recv_from(&mut p) {
                sent.fetch_add(1, Ordering::SeqCst);
                *c.lock().unwrap() = Some(from);
                if !off.load(Ordering::SeqCst) {
                    let _ = b.send(&p[..n]);
                }
            }
        });
        let off = relay.off.clone();
        std::thread::spawn(move || {
            let mut p = [0; 2048];
            loop {
                // Refused while nothing listens there yet: asked again.
                let Ok(n) = back.recv(&mut p) else { continue };
                let to = *client.lock().unwrap();
                if let Some(to) = to.filter(|_| !off.load(Ordering::SeqCst)) {
                    let _ = front.send_to(&p[..n], to);
                }
            }
        });
        relay
    }

    fn turn(&self, off: bool) {
        self.off.store(off, Ordering::SeqCst);
    }

    fn sent(&self) -> usize {
        self.sent.load(Ordering::SeqCst)
    }
}

/// Two WireGuard servers, run by an engine of their own, with a route to each: what goes through the first (route "a")
/// leaves from 127.0.0.2, through the second ("b") from 127.0.0.3, and any website behind them is this computer. They
/// also take a disguised tunnel: the first as V2Ray on `v2ray`, the second as Shadowsocks on `hop`.
struct Servers {
    routes: Vec<Route>,
    ports: [u16; 2],
    v2ray: u16,
    hop: u16,
    _engine: Daemon,
}

const V2RAY_ID: &str = "27848739-7e62-4138-9fd3-098a63964b6b";
const HOP_METHOD: &str = "aes-256-gcm";

impl Servers {
    async fn start(bin: &Path, dir: &Path, name: &str) -> Servers {
        let (ports, v2ray, hop) = ([port(), port()], port(), port());
        let (private, public) = keys(1);
        let (one, two) = (keys(2), keys(3));
        let server = |tag: &str, key: &str, port: u16, ip: &str| {
            json!({"type": "wireguard", "tag": tag, "system": false, "address": [format!("{ip}.1/32")], "private_key": key,
                   "listen_port": port, "peers": [{"public_key": public, "allowed_ips": [format!("{ip}.2/32")]}]})
        };
        let engine = daemon(bin, dir, name);
        let config = json!({
            "log": {"level": "warn"},
            "endpoints": [server("one", &one.0, ports[0], "10.5.0"), server("two", &two.0, ports[1], "10.6.0")],
            "inbounds": [{"type": "vmess", "tag": "v2ray", "listen": "127.0.0.1", "listen_port": v2ray, "users": [{"uuid": V2RAY_ID, "alterId": 0}],
                          "transport": {"type": "http", "method": "GET", "path": "/", "host": ["www.inet-telecom.com"]}},
                         {"type": "shadowsocks", "tag": "hop", "listen": "127.0.0.1", "listen_port": hop, "network": "udp", "method": HOP_METHOD, "password": "hop"}],
            "outbounds": [{"type": "direct", "tag": "out"}, {"type": "direct", "tag": "from2", "inet4_bind_address": "127.0.0.2"},
                          {"type": "direct", "tag": "from3", "inet4_bind_address": "127.0.0.3"}],
            "route": {"rules": [{"inbound": ["one"], "network": "tcp", "outbound": "from2", "override_address": "127.0.0.1"},
                                {"inbound": ["two"], "network": "tcp", "outbound": "from3", "override_address": "127.0.0.1"},
                                {"inbound": ["two"], "outbound": "from3"},
                                {"inbound": ["v2ray"], "outbound": "out", "override_address": "127.0.0.1", "override_port": ports[0]},
                                {"inbound": ["hop"], "outbound": "out", "override_address": "127.0.0.1", "override_port": ports[1]}],
                      "final": "out"},
        });
        start(&engine, config.to_string()).await;
        let route = |id: &str, key: &str, ip: &str, at: &str| {
            let all = vec!["0.0.0.0/0".to_string()];
            let peer = WgPeer::new(id, &private, vec![format!("{ip}.2/32")], key, at, all);
            Route { wg: Some(peer), ..Route::new(id, Location::default()) }
        };
        let routes =
            vec![route("a", &one.1, "10.5.0", "203.0.113.1:51820"), route("b", &two.1, "10.6.0", "203.0.113.2:51820")];
        Servers { routes, ports, v2ray, hop, _engine: engine }
    }

    fn setup(&self, default: &str) -> Setup {
        Setup { routes: self.routes.clone(), default_route: default.into(), ..Setup::default() }
    }
}

/// `config` with an inbound a program of this computer can ask on `proxy`, in place of the TUN. Its servers are on this
/// computer too, which a socket bound to the network's interface doesn't reach.
fn asked_on(config: &mut Value, proxy: u16) {
    config["route"]["auto_detect_interface"] = json!(false);
    config["inbounds"] = json!([{"type": "mixed", "tag": "tun", "listen": "127.0.0.1", "listen_port": proxy}]);
}

/// A filter given by a private name, in the real engine: its name is asked only where the DNS rule for it says, through
/// the home tunnel, and so is the filter; with a rule that can't run, nowhere. The home tunnel is a stand-in ([`Exits`]).
#[tokio::test]
async fn a_filters_private_name_is_never_asked_outside() {
    let Some(bin) = engine() else {
        eprintln!("skipped: the engine isn't built (UNBRAID_ENGINE_BIN)");
        return;
    };
    let tmp = tempfile::tempdir().unwrap();
    let exits = Exits::start(&bin, tmp.path(), "exits-filter").await;
    // Who asked at home, who asked anywhere else, and who came to the filter.
    let ask_with = async |rule: Option<&str>, name: &str| {
        let mut setup = exits.setup(&[]);
        let home = vec!["192.168.1.0/24".to_string()];
        setup.home.wg = Some(WgPeer::new("Home", KEY, home.clone(), KEY, "127.0.0.1:51820", home));
        let rule =
            rule.map(|via| DnsRule { names: "corp.example".into(), server: "192.168.1.1".into(), via: via.into() });
        setup.prefs.dns_rules = rule.into_iter().collect();
        setup.prefs.filter =
            Filter { id: Some(OWN.into()), value: "tls://dns.corp.example".into(), routes: true, ..Filter::default() };
        let mut config = compiled(setup);
        config["endpoints"] = json!([]);
        config["outbounds"].as_array_mut().unwrap().push(exits.home.clone());
        let ((at_home, by_home), (outside, by_outside)) = (answering([192, 168, 1, 53]), answering([192, 168, 1, 53]));
        let filter = TcpListener::bind("127.0.0.1:0").unwrap();
        filter.set_nonblocking(true).unwrap();
        // The computer's own resolver is one that answers here too, which has no networks to ask about their names.
        config["dns"]["rules"].as_array_mut().unwrap().retain(|r| !r.to_string().contains("preferred_by"));
        for s in config["dns"]["servers"].as_array_mut().unwrap() {
            if s["type"] == "tls" {
                s["server_port"] = json!(filter.local_addr().unwrap().port());
            } else if s["server"] == "192.168.1.1" {
                *s = json!({"type": "udp", "tag": s["tag"], "server": "127.0.0.1", "server_port": at_home, "detour": s["detour"]});
            } else if s["type"] == "local" || s["server"].is_string() {
                *s = json!({"type": "udp", "tag": s["tag"], "server": "127.0.0.1", "server_port": outside});
            }
        }
        let dns = port();
        config["route"]["auto_detect_interface"] = json!(false);
        config["inbounds"] = json!([lookups_at(dns)]);
        let app = daemon(&bin, tmp.path(), name);
        start(&app, config.to_string()).await;
        // Not a stand-in address: its other records are asked of the filter, which hangs up here.
        ask(dns, "example.org", 16);
        let came: Vec<String> =
            std::iter::from_fn(|| filter.accept().ok()).map(|(_, from)| from.ip().to_string()).collect();
        let seen = |by: &Mutex<Vec<String>>| by.lock().unwrap().iter().cloned().collect::<HashSet<_>>();
        (seen(&by_home), seen(&by_outside), came.into_iter().collect::<HashSet<_>>())
    };
    let home = HashSet::from(["127.0.0.4".to_string()]);
    let none = HashSet::new();
    assert_eq!((home.clone(), none.clone(), home), ask_with(Some("wg"), "filter-home").await);
    assert_eq!(
        (none.clone(), none.clone(), none.clone()),
        ask_with(Some("ts"), "filter-off").await,
        "Tailscale is off"
    );
    let (at_home, outside, _) = ask_with(None, "filter-any").await;
    assert!(at_home.is_empty() && !outside.is_empty(), "with no rule it is any other name");
}

/// A server given by a name that has an IPv6 address only is reached there: a Shadowsocks proxy, a WireGuard tunnel and
/// a FortiGate.
#[tokio::test]
async fn servers_by_name_are_reached_over_ipv6() {
    const NAME: &str = "ip6-localhost";
    let only_v6 = std::net::ToSocketAddrs::to_socket_addrs(&(NAME, 1)).is_ok_and(|mut a| a.all(|a| a.is_ipv6()));
    let Some(bin) = engine().filter(|_| only_v6 && Path::new("/usr/bin/curl").exists()) else {
        eprintln!("skipped: needs the engine (UNBRAID_ENGINE_BIN), curl and {NAME} in /etc/hosts");
        return;
    };
    let tmp = tempfile::tempdir().unwrap();
    let ss = TcpListener::bind("[::1]:0").unwrap();
    let forti = TcpListener::bind("[::1]:0").unwrap();
    let wg = UdpSocket::bind("[::1]:0").unwrap();
    let at = |a: std::io::Result<std::net::SocketAddr>| format!("{NAME}:{}", a.unwrap().port());
    let all = vec!["0.0.0.0/0".to_string()];
    let peer = WgPeer::new("w", KEY, vec!["10.9.0.2/32".into()], KEY, &at(wg.local_addr()), all);
    let ss_profile = SsProfile {
        name: "s".into(),
        server: NAME.into(),
        port: ss.local_addr().unwrap().port().into(),
        method: "aes-128-gcm".into(),
        password: "one".into(),
        plugin: None,
        plugin_opts: None,
    };
    let forti_profile = FortiProfile {
        name: "Work".into(),
        gateway: at(forti.local_addr()),
        username: "ana".into(),
        password: "secret".into(),
        realm: String::new(),
        trusted_cert: vec![],
    };
    let routes = vec![
        Route { ss: Some(ss_profile), ..Route::new("s", Location::default()) },
        Route { wg: Some(peer), ..Route::new("w", Location::default()) },
        Route { forti: Some(forti_profile), ..Route::new("f", Location::default()) },
    ];
    let sites = [("wg.example", "w"), ("work.example", "f")].map(|(n, r)| (n.to_string(), r.to_string())).into();
    let mut config = compiled(Setup { routes, default_route: "s".into(), sites, ..Setup::default() });
    let proxy = port();
    asked_on(&mut config, proxy);
    let app = daemon(&bin, tmp.path(), "by-name");
    start(&app, config.to_string()).await;
    let asked = ["203.0.113.80", "wg.example", "work.example"]
        .map(|host| std::thread::spawn(move || seen_at(Path::new("/usr/bin/curl"), proxy, host, 80)));
    wg.set_read_timeout(Some(Duration::from_secs(9))).unwrap();
    assert!(wg.recv(&mut [0; 2048]).is_ok_and(|n| n > 0), "WireGuard");
    for (name, l) in [("Shadowsocks", ss), ("FortiGate", forti)] {
        l.set_nonblocking(true).unwrap();
        let until = Instant::now() + Duration::from_secs(9);
        while l.accept().is_err() {
            assert!(Instant::now() < until, "{name}");
            std::thread::sleep(Duration::from_millis(20));
        }
    }
    drop(app);
    asked.into_iter().for_each(|a| drop(a.join()));
}

/// This computer's address on its network, none without one. Nothing is sent.
fn own_address() -> Option<std::net::Ipv4Addr> {
    let to = |s: UdpSocket| s.connect("192.0.2.1:9").and_then(|()| s.local_addr());
    match UdpSocket::bind("0.0.0.0:0").and_then(to).ok()?.ip() {
        std::net::IpAddr::V4(ip) => Some(ip),
        _ => None,
    }
}

/// A connection to `ip`:`port` through the engine's inbound on `proxy`, kept open: what is written comes back.
fn held(proxy: u16, ip: [u8; 4], port: u16) -> TcpStream {
    let mut s = TcpStream::connect(("127.0.0.1", proxy)).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    s.write_all(&[5, 1, 0]).unwrap();
    s.read_exact(&mut [0; 2]).unwrap();
    s.write_all(&[&[5, 1, 0, 1], &ip[..], &port.to_be_bytes()[..]].concat()).unwrap();
    s.read_exact(&mut [0; 10]).unwrap();
    s
}

fn alive(s: &mut TcpStream) -> bool {
    s.write_all(b"x").is_ok() && s.read_exact(&mut [0; 1]).is_ok()
}

/// Sends back what each connection writes: its port.
fn mirror(ip: &str) -> u16 {
    let l = TcpListener::bind((ip, 0)).unwrap();
    let port = l.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for s in l.incoming().flatten() {
            std::thread::spawn(move || std::io::copy(&mut s.try_clone().unwrap(), &mut &s));
        }
    });
    port
}

/// Pause on trusted Wi-Fi, in the engine that runs: what goes home, by address or by a name of a rule of its own, leaves
/// the home tunnel for the network and comes back to it. What was open through it closes; a connection on another tunnel
/// stays open throughout. An engine that starts again is on the tunnel.
#[tokio::test]
async fn pausing_the_home_tunnel_leaves_the_others_up() {
    let (Some(bin), Some(own)) = (engine().filter(|_| Path::new("/usr/bin/curl").exists()), own_address()) else {
        eprintln!("skipped: needs the engine (UNBRAID_ENGINE_BIN), curl and a network");
        return;
    };
    if !own.is_private() {
        eprintln!("skipped: this computer's address isn't a home network's");
        return;
    }
    let (ip, own) = (own.octets(), own.to_string());
    let tmp = tempfile::tempdir().unwrap();
    // The tunnels' servers answer as this computer's loopback; its own network answers at its own address.
    let web = echo_at(&own);
    let port_of_both = |f: fn(&str) -> u16| (f("127.0.0.1"), f(&own));
    let (mirrored, mirrored_home) = port_of_both(mirror);
    let proxy = port();
    let servers = Servers::start(&bin, tmp.path(), "servers-pause").await;
    let mut setup = servers.setup("a");
    let home = setup.routes.pop().unwrap().wg.unwrap();
    // Tailscale's range is no Wi-Fi's: its addresses stay in the tunnel throughout.
    setup.home.wg = Some(WgPeer { allowed_ips: vec![format!("{own}/32"), "100.80.0.0/16".into()], ..home });
    setup.home.pause_on_wifi = true;
    setup.prefs.dns_rules = vec![DnsRule { names: "lan".into(), server: own.clone(), via: "wg".into() }];
    let mut config = compiled(setup);
    asked_on(&mut config, proxy);
    for e in config["endpoints"].as_array_mut().unwrap() {
        let port = if e["tag"] == HOME_WG { servers.ports[1] } else { servers.ports[0] };
        (e["peers"][0]["address"], e["peers"][0]["port"]) = (json!("127.0.0.1"), json!(port));
    }
    let (dns, asked) = answering_at(&own, ip);
    let rule = config["dns"]["servers"].as_array_mut().unwrap().iter_mut().find(|s| s["server"] == own.as_str());
    rule.unwrap()["server_port"] = json!(dns);
    // The home tunnel's server is this computer too: its loopback, for a connection.
    let loopback = echo();
    let app = daemon(&bin, tmp.path(), "pause");
    start(&app, config.to_string()).await;
    let engine = Engine::new(&tmp.path().join("pause.sock"), &bin, tmp.path());
    let get = |host: &str, port: u16| seen_at(Path::new("/usr/bin/curl"), proxy, host, port);
    let first = |host: &str, port: u16| (0..4).map(|_| get(host, port)).find(|a| !a.is_empty()).unwrap_or_default();

    assert_eq!("127.0.0.2", first("203.0.113.80", loopback), "the default route's tunnel");
    assert_eq!("127.0.0.3", first(&own, loopback), "home, through its tunnel");
    assert_eq!("127.0.0.3", first("printer.lan", loopback), "and by a name of its own");
    assert_eq!(Some("127.0.0.3"), asked.lock().unwrap().last().map(String::as_str), "asked through it");
    assert_eq!("127.0.0.3", first("100.80.0.5", loopback));
    let mut other = held(proxy, [203, 0, 113, 80], mirrored);
    let mut kept = held(proxy, [100, 80, 0, 5], mirrored);
    let mut at_home = held(proxy, ip, mirrored);
    assert!(alive(&mut other) && alive(&mut kept) && alive(&mut at_home));

    let lan = home_lan(None);
    engine.select_outbound(HOME_SWITCH, &lan).await.unwrap();
    assert!(!alive(&mut at_home), "what was open through the tunnel closes");
    assert!(alive(&mut kept), "but not what stays in it");
    assert_eq!("127.0.0.3", get("100.80.0.5", loopback), "never outside the tunnel");
    // A name not asked for before: its server is asked straight on the network too.
    assert_eq!([own.as_str(); 2], [get(&own, web), get("scanner.lan", web)], "straight on the network");
    assert_eq!(Some(&own), asked.lock().unwrap().last());
    assert!(alive(&mut held(proxy, ip, mirrored_home)));

    engine.select_outbound(HOME_SWITCH, HOME_WG).await.unwrap();
    assert_eq!(["127.0.0.3"; 2], [get(&own, loopback), get("printer.lan", loopback)], "back in the tunnel");
    assert!(alive(&mut other), "the other tunnel's connection was never closed");

    // The engine starts a switch where it was left, unless that side has another name now, as in each start of the app's.
    engine.select_outbound(HOME_SWITCH, &lan).await.unwrap();
    start(&app, config.to_string()).await;
    assert_eq!(own, first(&own, web));
    let next = config.to_string().replace(&lan, &home_lan(Some(&(40_000, String::new()))));
    start(&app, next).await;
    assert_eq!("127.0.0.3", first(&own, loopback), "a new start is on the tunnel");
    let missing = engine.select_outbound("nothing", "direct").await.unwrap_err();
    assert_eq!(tonic::Code::NotFound, missing.code(), "a config without the pause has no such switch");
}

/// A SOCKS5 proxy on this computer, which this very program runs, for the user "ana". It fetches what it is asked for
/// through the engine's inbound on `through`, as a program's own connections go into the TUN. It takes [`LocalProxy::MOST`]
/// connections: one that came back to it would never end.
struct LocalProxy {
    port: u16,
    /// The port each connection asked for.
    took: Arc<Mutex<Vec<u16>>>,
    stop: Arc<AtomicBool>,
    open: Arc<Mutex<Vec<TcpStream>>>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl LocalProxy {
    const MOST: usize = 20;

    fn start(through: u16) -> LocalProxy {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        l.set_nonblocking(true).unwrap();
        let port = l.local_addr().unwrap().port();
        let (took, stop, open) =
            (Arc::<Mutex<Vec<u16>>>::default(), Arc::<AtomicBool>::default(), Arc::<Mutex<Vec<_>>>::default());
        let (ports, stopped, streams) = (took.clone(), stop.clone(), open.clone());
        let thread = std::thread::spawn(move || {
            while !stopped.load(Ordering::Relaxed) {
                let Ok((s, _)) = l.accept() else {
                    std::thread::sleep(Duration::from_millis(5));
                    continue;
                };
                s.set_nonblocking(false).unwrap();
                streams.lock().unwrap().push(s.try_clone().unwrap());
                let ports = ports.clone();
                std::thread::spawn(move || Self::serve(s, through, &ports));
            }
        });
        LocalProxy { port, took, stop, open, thread: Some(thread) }
    }

    fn serve(mut s: TcpStream, through: u16, ports: &Mutex<Vec<u16>>) -> std::io::Result<()> {
        let take = |s: &mut TcpStream, n: usize| -> std::io::Result<Vec<u8>> {
            let mut b = vec![0; n];
            s.read_exact(&mut b).map(|()| b)
        };
        // The login, then what to connect to: its kind, the address or name, the port.
        let methods = take(&mut s, 2)?[1];
        take(&mut s, methods.into())?;
        s.write_all(&[5, 2])?;
        let n = take(&mut s, 2)?[1];
        let user = take(&mut s, n.into())?;
        let n = take(&mut s, 1)?[0];
        let right = user == b"ana" && take(&mut s, n.into())? == b"s5pw";
        s.write_all(&[1, u8::from(!right)])?;
        let mut asked = take(&mut s, 5)?;
        let more = if asked[3] == 3 { usize::from(asked[4]) + 2 } else { 5 };
        asked.extend(take(&mut s, more)?);
        let port = u16::from_be_bytes([asked[asked.len() - 2], asked[asked.len() - 1]]);
        ports.lock().unwrap().push(port);
        if ports.lock().unwrap().len() > Self::MOST {
            return s.shutdown(std::net::Shutdown::Both);
        }
        let mut out = TcpStream::connect(("127.0.0.1", through))?;
        out.write_all(&[5, 1, 0])?;
        take(&mut out, 2)?;
        out.write_all(&asked)?;
        let (mut back, mut to) = (s.try_clone()?, out.try_clone()?);
        std::thread::spawn(move || {
            let _ = std::io::copy(&mut back, &mut to);
            let _ = to.shutdown(std::net::Shutdown::Write);
        });
        std::io::copy(&mut out, &mut s)?;
        s.shutdown(std::net::Shutdown::Both)
    }

    /// The ports it was asked for since this was last called.
    fn took(&self) -> Vec<u16> {
        std::mem::take(&mut *self.took.lock().unwrap())
    }

    fn stop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        self.thread.take().unwrap().join().unwrap();
        self.open.lock().unwrap().drain(..).for_each(|s| drop(s.shutdown(std::net::Shutdown::Both)));
    }
}

/// A web server whose answer never ends, a byte at a time: its port.
fn dripping() -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for mut s in l.incoming().flatten() {
            std::thread::spawn(move || {
                let _ = s.read(&mut [0; 4096]);
                let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 100000\r\n\r\n");
                while s.write_all(b".").is_ok() {
                    std::thread::sleep(Duration::from_millis(50));
                }
            });
        }
    });
    port
}

/// A proxy on this computer, in the engine that runs. Nothing goes there until its switch opens; then other programs'
/// traffic, and their lookups, arrive at the proxy once: what its own program sends leaves on Direct and never comes back.
/// Once the proxy stops its port is nobody's, and with the switch closed what was open through it ends and nothing leaves
/// another way, while another tunnel's connection stays open. So for a website on the proxy, with another default.
#[tokio::test]
async fn a_proxy_carries_traffic_while_it_runs_and_never_loops() {
    let curl = Path::new("/usr/bin/curl");
    let Some(bin) = engine().filter(|_| curl.exists()) else {
        eprintln!("skipped: the engine isn't built (UNBRAID_ENGINE_BIN), or no curl");
        return;
    };
    let tmp = tempfile::tempdir().unwrap();
    let (echo, drip, inbound, answers) = (echo(), dripping(), port(), tcp_resolver());
    let exits = Exits::start(&bin, tmp.path(), "exits-proxy").await;
    let me = std::env::current_exe().unwrap().canonicalize().unwrap();
    let on_a = copy_of_curl(&tmp.path().join("curl-a"));
    let mut proxy = LocalProxy::start(inbound);
    assert_eq!(Held::Ours(Some(me.to_string_lossy().into_owned())), Ports::default().held(proxy.port.into()));

    // The proxy as the default, or with only a website on it.
    let config = |program: &Path, default: &str| {
        let mut s = exits.setup(&[(&on_a, "a"), (&program.into(), DIRECT)]);
        let profile = Socks5Profile {
            name: "Tunnel".into(),
            port: proxy.port.into(),
            username: "ana".into(),
            password: "s5pw".into(),
            allow_udp: false,
            program: Some(program.to_string_lossy().into_owned()),
        };
        s.routes.push(Route { socks5: Some(profile), ..Route::new("s", Location::default()) });
        s.default_route = default.into();
        s.sites = [("site.example".to_string(), "s".to_string())].into();
        let mut c = compiled(s);
        asked_on(&mut c, inbound);
        // As the app has it: the proxy must be reached though the engine picks an interface for each connection.
        c["route"]["auto_detect_interface"] = json!(true);
        for s in c["dns"]["servers"].as_array_mut().unwrap() {
            if s["detour"] == "r-s" {
                assert_eq!("tcp", s["type"]);
                (s["server"], s["server_port"]) = (json!("127.0.0.1"), json!(answers));
            }
        }
        // What this computer's own DNS would answer. One rule needs the real one's kind.
        let own = json!({"type": "tcp", "tag": "own", "server": "127.0.0.1", "server_port": answers});
        c["dns"]["servers"].as_array_mut().unwrap().push(own);
        for part in ["dns", "route"] {
            let rules = c[part]["rules"].as_array_mut().unwrap();
            for r in rules.iter_mut().filter(|r| r["server"] == "local" && r.get("preferred_by").is_none()) {
                r["server"] = json!("own");
            }
        }
        c.to_string()
    };
    let app = daemon(&bin, tmp.path(), "proxy");
    start(&app, config(&me, "s")).await;
    let engine = Engine::new(&tmp.path().join("proxy.sock"), &bin, tmp.path());
    let open = proxy_open("r-s", None);
    let slow = |curl: &Path| {
        Command::new(curl)
            .args(["-sN", "--max-time", "30", "--proxy", &format!("socks5h://127.0.0.1:{inbound}")])
            .arg(format!("http://127.0.0.1:{drip}/"))
            .stdout(Stdio::null())
            .spawn()
            .unwrap()
    };
    let ended = |c: &mut Child, within: Duration| {
        let end = Instant::now() + within;
        while Instant::now() < end {
            if c.try_wait().unwrap().is_some() {
                return true;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        false
    };

    let none = Vec::<u16>::new();
    assert_eq!(("", &none), (seen(curl, inbound, echo).as_str(), &proxy.took()), "closed at first");
    assert_eq!("127.0.0.2", seen(&on_a, inbound, echo), "the other tunnel");
    engine.select_outbound("r-s", &open).await.unwrap();
    assert_eq!(("127.0.0.1", vec![echo]), (seen(curl, inbound, echo).as_str(), proxy.took()), "arrives, and only once");
    assert_eq!("127.0.0.1", seen_at(curl, inbound, "site.example", echo));
    let took = proxy.took();
    let (lookups, rest): (Vec<u16>, Vec<u16>) = took.iter().partition(|p| **p == answers);
    assert!(!lookups.is_empty() && rest == [echo], "its lookups and one connection: {took:?}");
    let (mut through, mut other) = (slow(curl), slow(&on_a));
    assert!(!ended(&mut through, Duration::from_millis(500)) && !ended(&mut other, Duration::ZERO));
    assert_eq!(vec![drip], proxy.took());

    // Closed while the proxy still runs, as when another program takes its port: nothing more is sent there.
    engine.select_outbound("r-s", CLOSED).await.unwrap();
    assert!(ended(&mut through, Duration::from_secs(5)), "what was open through it ends");
    assert_eq!(("", &none), (seen(curl, inbound, echo).as_str(), &proxy.took()));
    engine.select_outbound("r-s", &open).await.unwrap();
    assert_eq!(("127.0.0.1", vec![echo]), (seen(curl, inbound, echo).as_str(), proxy.took()), "open again");
    assert!(!ended(&mut other, Duration::ZERO), "the other tunnel's connection was never closed");

    // Without its program on Direct what the proxy sends would come back to it, again and again.
    start(&app, config(Path::new("/opt/another/program"), "s")).await;
    engine.select_outbound("r-s", &open).await.unwrap();
    assert_eq!("", seen(curl, inbound, echo));
    assert!(proxy.took().len() > 5, "it loops");

    // A website on it, and everything else on the other tunnel. The proxy's own program gets there without the proxy.
    start(&app, config(&me, "a")).await;
    engine.select_outbound("r-s", &open).await.unwrap();
    assert_eq!(("127.0.0.2", &none), (seen(curl, inbound, echo).as_str(), &proxy.took()));
    assert_eq!("127.0.0.1", seen_at(curl, inbound, "site.example", echo));
    assert_eq!(1, proxy.took().iter().filter(|p| **p == echo).count());
    let mut own = TcpStream::connect(("127.0.0.1", inbound)).unwrap();
    own.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    own.write_all(&[5, 1, 0]).unwrap();
    own.read_exact(&mut [0; 2]).unwrap();
    own.write_all(&[&[5, 1, 0, 3, 12], &b"site.example"[..], &echo.to_be_bytes()[..]].concat()).unwrap();
    own.read_exact(&mut [0; 10]).unwrap();
    own.write_all(b"GET / HTTP/1.0\r\n\r\n").unwrap();
    let mut answer = String::new();
    own.read_to_string(&mut answer).unwrap();
    assert!(answer.ends_with("127.0.0.1"), "{answer}");
    assert_eq!(none, proxy.took(), "what its own program asks for never comes to it");

    start(&app, config(&me, "s")).await;
    engine.select_outbound("r-s", &open).await.unwrap();
    proxy.stop();
    assert_eq!(Held::Nobody, Ports::default().held(proxy.port.into()));
    assert_eq!("", seen(curl, inbound, echo), "it stops with the proxy, and leaves no other way");
    let _ = other.kill();
    let _ = other.wait();
}

/// A route that goes through another one first: its tunnel's packets reach its server only out of the first tunnel. While
/// the first carries nothing the second sends nothing by any other way, though its server could be reached without it.
#[tokio::test]
async fn a_second_tunnel_runs_only_inside_the_first() {
    let Some(bin) = engine().filter(|_| Path::new("/usr/bin/curl").exists()) else {
        eprintln!("skipped: the engine isn't built (UNBRAID_ENGINE_BIN), or no curl");
        return;
    };
    // The engine reaches it with or without the first tunnel.
    let Some(own) = own_address().map(|a| a.to_string()) else {
        eprintln!("skipped: needs a network");
        return;
    };
    let tmp = tempfile::tempdir().unwrap();
    let (echo, proxy) = (echo(), port());
    let servers = Servers::start(&bin, tmp.path(), "servers-via").await;
    let mut setup = servers.setup("b");
    setup.routes[1].via = Some("a".into());
    let mut config = compiled(setup);
    asked_on(&mut config, proxy);
    let [first, second] = servers.ports.map(Relay::new);
    for e in config["endpoints"].as_array_mut().unwrap() {
        let (at, port) = if e["tag"] == "r-a" { ("127.0.0.1", first.port) } else { (own.as_str(), second.port) };
        (e["peers"][0]["address"], e["peers"][0]["port"]) = (json!(at), json!(port));
    }
    first.turn(true);
    let app = daemon(&bin, tmp.path(), "via");
    start(&app, config.to_string()).await;
    let get = || seen_at(Path::new("/usr/bin/curl"), proxy, "203.0.113.80", echo);

    assert_eq!("", get(), "the first tunnel isn't up");
    assert!(first.sent() > 0, "it was tried");
    assert_eq!(0, second.sent(), "the second sent nothing past it");
    first.turn(false);
    let answer = (0..4).map(|_| get()).find(|a| !a.is_empty());
    assert_eq!(Some("127.0.0.3"), answer.as_deref(), "out of the second server");
    assert!(second.sent() > 0);

    first.turn(true);
    tokio::time::sleep(Duration::from_millis(500)).await;
    let before = second.sent();
    assert_eq!("", get(), "it stops with the first");
    assert_eq!(before, second.sent());
}

/// A disguised tunnel's packets reach its server through its V2Ray or Shadowsocks hop: the server itself answers at no
/// address the engine could reach.
#[tokio::test]
async fn disguised_tunnels_run_over_their_hop() {
    let Some(bin) = engine().filter(|_| Path::new("/usr/bin/curl").exists()) else {
        eprintln!("skipped: the engine isn't built (UNBRAID_ENGINE_BIN), or no curl");
        return;
    };
    let tmp = tempfile::tempdir().unwrap();
    let echo = echo();
    let mut servers = Servers::start(&bin, tmp.path(), "servers-disguise").await;
    let wg = |r: &mut Route, f: &dyn Fn(&mut WgPeer)| f(r.wg.as_mut().unwrap());
    wg(&mut servers.routes[0], &|p| {
        p.vmess = Some(Vmess { server: "198.51.100.1".into(), port: 80, uuid: V2RAY_ID.into() });
    });
    wg(&mut servers.routes[1], &|p| {
        p.ss = Some(SsHop {
            server: "198.51.100.2".into(),
            port: 8388,
            method: HOP_METHOD.into(),
            password: "hop".into(),
        });
    });
    for (route, hop, port_of, from) in
        [("a", "v2-r-a", servers.v2ray, "127.0.0.2"), ("b", "ss-r-b", servers.hop, "127.0.0.3")]
    {
        let proxy = port();
        let mut config = compiled(servers.setup(route));
        asked_on(&mut config, proxy);
        let o = config["outbounds"].as_array_mut().unwrap().iter_mut().find(|o| o["tag"] == hop).unwrap();
        (o["server"], o["server_port"]) = (json!("127.0.0.1"), json!(port_of));
        let app = daemon(&bin, tmp.path(), &format!("disguise-{route}"));
        start(&app, config.to_string()).await;
        assert_eq!(from, seen_at(Path::new("/usr/bin/curl"), proxy, "203.0.113.80", echo), "{hop}");
    }
}
