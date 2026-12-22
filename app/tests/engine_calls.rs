//! The calls unbraid adds to the engine, against the real one (engine/build.sh): skipped while it isn't built
//! (`UNBRAID_ENGINE_BIN`).

use base64::prelude::{BASE64_STANDARD, Engine as _};
use std::fs::File;
use std::path::{Path, PathBuf};
use std::process::{Child, Command};
use std::time::Duration;
use tonic::Code;
use unbraid::engine::Engine;
use unbraid::engine_api::unbraid::ProtonSignIn;

/// The engine to run, if it is built: $UNBRAID_ENGINE_BIN, else the one engine/build.sh built.
fn engine() -> Option<PathBuf> {
    let built = PathBuf::from(concat!(env!("CARGO_MANIFEST_DIR"), "/../engine/out/unbraid-engine"));
    let bin = std::env::var_os("UNBRAID_ENGINE_BIN").map_or(built, PathBuf::from);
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
    ];
    assert_eq!([Some(Code::PermissionDenied); 3], refused.map(|r| r.err().map(|s| s.code())));

    e.start(r#"{"log": {"level": "error"}}"#).await.unwrap();
    assert_eq!(-1, e.fake_ip_remaining().await.unwrap());
    let fake = r#"{"type": "fakeip", "tag": "fake", "inet4_range": "198.18.0.0/28"}"#;
    e.start(&format!(r#"{{"dns": {{"servers": [{{"type": "local", "tag": "local"}}, {fake}]}}}}"#)).await.unwrap();
    assert_eq!(13, e.fake_ip_remaining().await.unwrap());
    assert_eq!(r#"{"available":false}"#, e.tailscale_dns_config("ts").await.unwrap());
    e.set_taildrop_receive_allowed(false).await.unwrap();
    e.set_taildrop_receive_allowed(true).await.unwrap();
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
}
