//! The calls unbraid adds to the engine, against the real one (engine/build.sh): skipped while it isn't built
//! (`UNBRAID_ENGINE_BIN`).

use base64::prelude::{BASE64_STANDARD, Engine as _};
use std::collections::HashMap;
use std::fs::File;
use std::net::{Ipv4Addr, UdpSocket};
use std::path::{Path, PathBuf};
use std::process::{Child, Command};
use std::sync::OnceLock;
use std::time::Duration;
use tonic::Code;
use unbraid::compiler::fake_ranges;
use unbraid::engine::Engine;
use unbraid::engine_api::unbraid::{NetbirdAccount, NetbirdSignInRequest, ProtonSignIn, TailnetInbound};
use unbraid::fake_pool::{CAPACITY, Step, step};
use unbraid::prefs::SharedPreferences;
use unbraid::providers::ivpn::kyber;
use unbraid::store::Store;
use unbraid::vpn;

#[path = "common/port.rs"]
mod ports;

/// Where the app of this process keeps its data and finds the engine, instead of the user's own.
fn folder() -> &'static Path {
    static DIR: OnceLock<PathBuf> = OnceLock::new();
    DIR.get_or_init(|| {
        let dir = std::env::temp_dir().join("unbraid-engine-calls");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let socket = dir.join("engine.sock");
        let built = PathBuf::from(concat!(env!("CARGO_MANIFEST_DIR"), "/../engine/out/unbraid-engine"));
        let bin = std::env::var_os("UNBRAID_ENGINE_BIN").map_or(built, PathBuf::from);
        for (var, value) in [
            ("XDG_DATA_HOME", &dir),
            ("XDG_RUNTIME_DIR", &dir),
            ("UNBRAID_ENGINE_SOCKET", &socket),
            ("UNBRAID_ENGINE_BIN", &bin),
        ] {
            // SAFETY: set before anything reads them: each test asks for the engine first, and waits for this.
            unsafe { std::env::set_var(var, value) };
        }
        dir
    })
}

/// The engine to run, if it is built: $UNBRAID_ENGINE_BIN, else the one engine/build.sh built.
fn engine() -> Option<PathBuf> {
    folder();
    let bin = PathBuf::from(std::env::var_os("UNBRAID_ENGINE_BIN")?);
    if !bin.is_file() {
        eprintln!("skipped: the engine isn't built (UNBRAID_ENGINE_BIN)");
        return None;
    }
    Some(bin)
}

/// The engine's service, run as this user, ended with the test.
struct Daemon(Child);

impl Drop for Daemon {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn daemon(bin: &Path, dir: &Path) -> (Daemon, Engine) {
    let (socket, log) = (dir.join("engine.sock"), dir.join("engine.log"));
    let output = File::create(&log).unwrap();
    let child = Command::new(bin)
        .args(["run", "--working-directory"])
        .arg(dir)
        .arg("--socket")
        .arg(&socket)
        .stdout(output.try_clone().unwrap())
        .stderr(output)
        .spawn()
        .unwrap();
    let daemon = Daemon(child);
    for _ in 0..200 {
        if socket.exists() {
            return (daemon, Engine::new(&socket, bin, dir));
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    panic!("the engine didn't start: {}", std::fs::read_to_string(&log).unwrap_or_default());
}

#[tokio::test]
async fn calls_of_the_running_engine() {
    let Some(bin) = engine() else { return };
    let tmp = tempfile::tempdir().unwrap();
    let (_daemon, e) = daemon(&bin, tmp.path());
    // Nobody owns the engine yet: none of them is answered.
    let refused = [
        e.fake_ip_remaining().await.map(|_| ()),
        e.tailscale_dns_config("ts").await.map(|_| ()),
        e.set_taildrop_receive_allowed(false).await,
        e.netbird_status().await.map(|_| ()),
        e.netbird_ping("100.90.0.1").await.map(|_| ()),
        e.network_changed().await,
        e.next_tailnet_inbound_arm().await.map(|_| ()),
        e.open_tailnet_inbound(TailnetInbound::default()).await.map(|_| ()),
        e.close_tailnet_inbound().await,
    ];
    assert_eq!([Some(Code::PermissionDenied); 9], refused.map(|r| r.err().map(|s| s.code())));

    e.start(r#"{"log": {"level": "error"}}"#).await.unwrap();
    assert_eq!(-1, e.fake_ip_remaining().await.unwrap());
    let fake = r#"{"type": "fakeip", "tag": "fake", "inet4_range": "198.18.0.0/28"}"#;
    e.start(&format!(r#"{{"dns": {{"servers": [{{"type": "local", "tag": "local"}}, {fake}]}}}}"#)).await.unwrap();
    assert_eq!(13, e.fake_ip_remaining().await.unwrap());
    assert_eq!(r#"{"available":false}"#, e.tailscale_dns_config("ts").await.unwrap());
    e.set_taildrop_receive_allowed(false).await.unwrap();
    e.set_taildrop_receive_allowed(true).await.unwrap();

    assert!(e.netbird_status().await.unwrap().starts_with(r#"{"state":"off","#));
    let refused = e.netbird_ping("100.90.0.1").await.unwrap_err();
    assert_eq!((Code::Unknown, "NetBird is not running"), (refused.code(), refused.message()));
    e.network_changed().await.unwrap();
    // This engine has no tunnel: there is nothing to open, whatever the arm.
    let arm = e.next_tailnet_inbound_arm().await.unwrap();
    assert_eq!((0, true), (arm.instance, arm.arm > 0));
    let inbound = TailnetInbound { arm: arm.arm, stable_id: "n".into(), user_id: 1, ..TailnetInbound::default() };
    assert!(!e.open_tailnet_inbound(inbound).await.unwrap());
    e.close_tailnet_inbound().await.unwrap();
    assert!(e.next_tailnet_inbound_arm().await.unwrap().arm > arm.arm);
    e.stop().await.unwrap();
}

/// A modulus Proton signed, from go-srp's own tests.
const SIGNED_MODULUS: &str = "-----BEGIN PGP SIGNED MESSAGE-----
Hash: SHA256

W2z5HBi8RvsfYzZTS7qBaUxxPhsfHJFZpu3Kd6s1JafNrCCH9rfvPLrfuqocxWPgWDH2R8neK7PkNvjxto9TStuY5z7jAzWRvFWN9cQhAKkdWgy0JY6ywVn22+HFpF4cYesHrqFIKUPDMSSIlWjBVmEJZ/MusD44ZT29xcPrOqeZvwtCffKtGAIjLYPZIEbZKnDM1Dm3q2K/xS5h+xdhjnndhsrkwm9U9oyA2wxzSXFL+pdfj2fOdRwuR5nW0J2NFrq3kJjkRmpO/Genq1UW+TEknIWAb6VzJJJA244K/H8cnSx2+nSNZO3bbo6Ys228ruV9A8m6DhxmS+bihN3ttQ==
-----BEGIN PGP SIGNATURE-----
Version: ProtonMail
Comment: https://protonmail.com

wl4EARYIABAFAlwB1j0JEDUFhcTpUY8mAAD8CgEAnsFnF4cF0uSHKkXa1GIa
GO86yMV4zDZEZcDSJo0fgr8A/AlupGN9EdHlsrZLmTA1vhIx+rOgxdEff28N
kvNM7qIK
=q6vu
-----END PGP SIGNATURE-----";

/// IVPN's sign-in asks the app's engine for its key pair and for the key in the reply, on a thread that may block.
#[tokio::test]
async fn ivpns_keys_come_from_the_engine() {
    if engine().is_none() {
        return;
    }
    let asked = tokio::task::spawn_blocking(|| {
        let (public, private) = kyber::key_pair().unwrap();
        let psk = kyber::psk(&private, &BASE64_STANDARD.encode([7; 1568])).unwrap();
        (public, psk, kyber::psk(&private, "").unwrap_err().to_string())
    });
    let (public, psk, refused) = asked.await.unwrap();
    let size = |s: &str| BASE64_STANDARD.decode(s).unwrap().len();
    assert_eq!((1568, 32), (size(&public), size(&psk)));
    assert_eq!("Couldn't make a quantum-safe key (bad Kyber-1024 ciphertext)", refused);
}

/// Signing in needs no engine service, only the worker: there is none on this socket.
#[tokio::test]
async fn sign_in_calls_need_no_service() {
    let Some(bin) = engine() else { return };
    let tmp = tempfile::tempdir().unwrap();
    let e = Engine::new(&tmp.path().join("none.sock"), &bin, tmp.path());
    let size = |s: &str| BASE64_STANDARD.decode(s).unwrap().len();

    let (one, two) = (e.kyber1024_key_pair().await.unwrap(), e.kyber1024_key_pair().await.unwrap());
    assert_eq!((1568, 3168), (size(&one.public_key), size(&one.private_key)));
    assert_ne!(one, two);
    // Any 1568 bytes are a ciphertext to Kyber: each key makes its own secret of them, the same one every time. The
    // round trip, with a provider's side that encapsulates, is in the engine's tests.
    let reply = BASE64_STANDARD.encode([7; 1568]);
    let psk = e.kyber1024_psk(&one.private_key, &reply).await.unwrap();
    assert_eq!(32, size(&psk));
    assert_eq!(psk, e.kyber1024_psk(&one.private_key, &reply).await.unwrap());
    assert_ne!(psk, e.kyber1024_psk(&two.private_key, &reply).await.unwrap());
    let refused = e.kyber1024_psk(&one.private_key, "").await.unwrap_err();
    assert_eq!((Code::InvalidArgument, "bad Kyber-1024 ciphertext"), (refused.code(), refused.message()));

    let sign_in = ProtonSignIn {
        version: 4,
        username: "someone".into(),
        password: b"a password".to_vec(),
        salt: BASE64_STANDARD.encode("0123456789"),
        modulus: SIGNED_MODULUS.into(),
        server_ephemeral: BASE64_STANDARD.encode([7; 256]),
    };
    let proof = e.proton_sign_in_proof(sign_in.clone()).await.unwrap();
    assert_eq!([256; 3], [&proof.client_ephemeral, &proof.client_proof, &proof.expected_server_proof].map(|p| size(p)));
    let unsigned = ProtonSignIn { modulus: "unsigned modulus".into(), ..sign_in };
    assert_eq!(Code::InvalidArgument, e.proton_sign_in_proof(unsigned).await.unwrap_err().code());

    // A whole sign-in, with a server, is in the engine's tests.
    let account = |url: String| NetbirdAccount { management_url: url, private_key: BASE64_STANDARD.encode([7; 32]) };
    let start = async |url: String| {
        let r = NetbirdSignInRequest { account: Some(account(url)), hostname: "computer".into(), new_key: true };
        let mut pages = e.netbird_sign_in(r).await?;
        pages.message().await
    };
    assert_eq!(Code::InvalidArgument, start("http://127.0.0.1:1".into()).await.unwrap_err().code());
    assert_eq!(Code::InvalidArgument, e.netbird_sign_out(account(String::new())).await.unwrap_err().code());
    // A server that isn't there is never taken for a missing engine.
    let gone = start(format!("https://127.0.0.1:{}", ports::port())).await.unwrap_err();
    assert!(gone.code() == Code::Unknown && gone.message().contains("management server"), "{gone:?}");
}

/// Signing out deletes the node with the files that wait in its folder, and what was noted of them here.
#[tokio::test]
async fn signing_out_forgets_the_files_that_waited() {
    let Some(bin) = engine() else { return };
    let store = Store::new(folder(), Box::new(|_| Ok([5; 32])));
    let waiting = SharedPreferences::named("taildrop").unwrap();
    waiting.edit(|e| e.put_long("1/cv.pdf", 1));
    vpn::forget_tailscale(&store).await.unwrap_err();
    assert!(waiting.contains("1/cv.pdf"), "nothing was deleted: there is no engine");
    let _daemon = daemon(&bin, folder());
    vpn::forget_tailscale(&store).await.unwrap();
    assert!(!waiting.contains("1/cv.pdf"));
}

/// Every address of a block given out: each name gets its own and keeps it, then new names are refused rather than given
/// one an app may still hold. The app's count sees that coming in time to move, and knows it when it is there. On the
/// next block, new names are answered again, never with an address of the one before.
#[tokio::test]
async fn a_used_up_block_gives_no_address_twice() {
    let Some(bin) = engine() else { return };
    let tmp = tempfile::tempdir().unwrap();
    let (_daemon, e) = daemon(&bin, tmp.path());
    let port = ports::port();
    // Lookups as the TUN hands them over, answered from `range` as the app's are.
    let config = |range: &str| {
        format!(
            r#"{{"dns": {{"servers": [{{"type": "local", "tag": "local"}}, {{"type": "fakeip", "tag": "fake", "inet4_range": "{range}"}}],
                "rules": [{{"query_type": ["A", "AAAA"], "server": "fake", "rewrite_ttl": 1}}], "strategy": "ipv4_only"}},
                "inbounds": [{{"type": "direct", "tag": "tun", "listen": "127.0.0.1", "listen_port": {port}, "network": "udp"}}],
                "route": {{"rules": [{{"inbound": ["tun"], "action": "hijack-dns"}}]}}}}"#
        )
    };
    let s = UdpSocket::bind("127.0.0.1:0").unwrap();
    s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    s.connect(("127.0.0.1", port)).unwrap();
    let ask = |i: i32| -> Option<Ipv4Addr> {
        let name = format!("n{i}");
        let mut q = vec![(i >> 8) as u8, i as u8, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, name.len() as u8];
        q.extend(name.as_bytes());
        q.extend(b"\x07example\0\0\x01\0\x01");
        s.send(&q).unwrap();
        let mut b = [0; 512];
        let n = s.recv(&mut b).unwrap();
        assert_eq!(q[..2], b[..2]);
        (b[3] & 15 == 0 && b[7] == 1).then(|| Ipv4Addr::new(b[n - 4], b[n - 3], b[n - 2], b[n - 1]))
    };
    let ranges = fake_ranges();
    e.start(&config(&ranges[0])).await.unwrap();
    assert_eq!(CAPACITY, e.fake_ip_remaining().await.unwrap());
    let mut given = HashMap::new();
    let mut due = None;
    let used_up = loop {
        let i = given.len() as i32;
        assert!(i <= CAPACITY, "the engine gave more than a block holds");
        let Some(ip) = ask(i) else { break i };
        assert!(given.insert(ip, i).is_none(), "{ip} was given twice");
        // As often as a busy computer's would be counted.
        if i % 500 == 0 && due.is_none() && step(e.fake_ip_remaining().await.unwrap(), 0) != Step::Nothing {
            due = Some(i);
        }
    };
    assert!(due.is_some_and(|d| d + 2_500 < used_up), "due at {due:?}, used up at {used_up}");
    assert_eq!(Step::Exhausted, step(e.fake_ip_remaining().await.unwrap(), 0));
    assert_eq!(None, ask(used_up + 1));
    let first = *given.iter().find(|(_, i)| **i == 0).unwrap().0;
    assert_eq!(Some(first), ask(0));
    e.start(&config(&ranges[1])).await.unwrap();
    let fresh = ask(used_up + 1).unwrap();
    assert!(!given.contains_key(&fresh) && fresh.octets()[2] >= 64, "{fresh}");
    e.stop().await.unwrap();
}
