//! The real engine (engine/build.sh) checks every config the compiler's tests compiled, made Linux configs: what the
//! app would run must be what the engine accepts. Run after `cargo test --lib`, which keeps those configs under
//! `target/compiled*`; skipped while the engine isn't built (`UNBRAID_ENGINE_BIN`).

use serde_json::{Value, json};
use std::fs::File;
use std::io::{Read, Write};
use std::net::{TcpListener, UdpSocket};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tonic::transport::Channel;
use unbraid::apps::Matchers;
use unbraid::compiler::{Input, compile};
use unbraid::engine::{Engine, channel};
use unbraid::engine_api::daemon::managed_service_client::ManagedServiceClient;
use unbraid::engine_api::daemon::started_service_client::StartedServiceClient;
use unbraid::engine_api::desktop::StartServiceRequest;
use unbraid::engine_api::desktop::desktop_service_client::DesktopServiceClient;
use unbraid::linux_pass;
use unbraid::model::{
    BLOCK, DIRECT, DnsRule, Filter, FortiProfile, Link, Location, OWN, Prefs, Route, Server, Setup, SsProfile,
    TailnetDns, TsDnsRoute, TsDnsServer, WgPeer,
};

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

fn port() -> u16 {
    TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port()
}

/// A web server that answers with the address it saw.
fn echo() -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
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
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    let port = socket.local_addr().unwrap().port();
    let asked = Arc::new(Mutex::new(vec![]));
    let by = asked.clone();
    std::thread::spawn(move || {
        let mut b = [0; 512];
        while let Ok((n, from)) = socket.recv_from(&mut b) {
            by.lock().unwrap().push(from.ip().to_string());
            // The question again (its type and class end 4 bytes after the name's 0), answered with 127.0.0.1.
            let end = 12 + b[12..n].iter().position(|x| *x == 0).unwrap() + 5;
            let mut r = [&b[..2], &[0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0], &b[12..end]].concat();
            r.extend([0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4]);
            r.extend(ip);
            let _ = socket.send_to(&r, from);
        }
    });
    (port, asked)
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
        self.compiled(Setup { default_route: default.into(), ..self.setup(apps) })
    }

    fn setup(&self, apps: &[(&PathBuf, &str)]) -> Setup {
        let apps = apps.iter().map(|(p, r)| (p.to_string_lossy().into_owned(), r.to_string())).collect();
        Setup { routes: self.routes.clone(), default_route: "a".into(), apps, ..Setup::default() }
    }

    fn compiled(&self, setup: Setup) -> Value {
        let link = |r: &Route| {
            let server =
                Server { name: r.name(), host: "127.0.0.1".into(), ip: "127.0.0.1".into(), ..Server::default() };
            match (&r.ss, &r.forti) {
                (Some(profile), _) => Link::Ss { server, profile: profile.clone() },
                (_, profile) => Link::Forti { server, profile: profile.clone().unwrap() },
            }
        };
        let links = setup.active_routes().iter().map(|r| (r.id.clone(), link(r))).collect();
        let input = Input::new(setup, links, "app.unbraid", true, "tailscale", "cache.db");
        let apps = |k: &str| Matchers { paths: vec![k.into()], ..Matchers::default() };
        serde_json::from_str(&linux_pass::config(&compile(&input).unwrap(), apps, None, user())).unwrap()
    }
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
        UdpSocket::bind("127.0.0.1:0").unwrap().send_to(b"hello", ("127.0.0.1", udp)).unwrap();
        signal(libc::SIGCONT);
        let mut b = [0; 16];
        let (n, seen) = far.recv_from(&mut b).expect("the forwarded datagram");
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
    let mut config = exits.compiled(setup);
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
    let mut config = exits.compiled(setup);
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
    let mut config = exits.compiled(setup);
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
