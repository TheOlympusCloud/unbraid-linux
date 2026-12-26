//! A wide set of made-up secrets in the shapes providers, the engine and the app produce, run through [`clean`]. Some
//! shapes are known to get through (free echoes, split keys, prose); this pins how many at most, that nothing panics,
//! and that hostile inputs finish in bounded time. Every secret carries a marker ("witness"), so one that survives is
//! found mechanically. `real`: the app, a provider or the engine can really produce this text. Nothing is printed.

use super::clean;
use base64::{Engine, engine::general_purpose::STANDARD};
use std::time::{Duration, Instant};

/// Survivors at the time of writing: lower is better, higher fails.
const MAX_SURVIVORS: usize = 68;
const MAX_REAL_SURVIVORS: usize = 43;
const LIMIT: Duration = Duration::from_secs(60);

const SHORT: &str = "SyntheticPass7";
const NORD: &str = "SyntheticNordToken0123456789Abcde";

struct Case {
    input: String,
    witnesses: Vec<String>,
    real: bool,
}

#[derive(Default)]
struct Corpus(Vec<Case>);

impl Corpus {
    fn all(&mut self, input: impl Into<String>, witnesses: &[&str], real: bool) {
        let witnesses = witnesses.iter().map(|w| w.to_string()).collect();
        self.0.push(Case { input: input.into(), witnesses, real });
    }
    fn real(&mut self, input: impl Into<String>, witness: &str) {
        self.all(input, &[witness], true);
    }
    fn unreal(&mut self, input: impl Into<String>, witness: &str) {
        self.all(input, &[witness], false);
    }
}

/// `s` as a JSON string.
fn q(s: &str) -> String {
    format!("\"{}\"", s.replace('\\', "\\\\").replace('"', "\\\"").replace('\n', "\\n"))
}

fn b64(s: impl AsRef<[u8]>) -> String {
    STANDARD.encode(s)
}

fn corpus() -> Vec<Case> {
    let mut c = Corpus::default();
    let key = b64((0..32u16).map(|i| (i * 7 + 3) as u8).collect::<Vec<_>>());
    let slash_key = b64((0..32).map(|i| if i % 2 == 0 { 251u8 } else { 255 }).collect::<Vec<_>>());
    let reversed: String = key.chars().rev().collect();
    let (k1, k2) = key.split_at(20);
    wireguard_keys(&mut c, &[key.clone(), slash_key.clone(), slash_key.replace('+', "-").replace('/', "_")]);
    fields_and_headers(&mut c);
    provider_shapes(&mut c);

    // WireGuard config text.
    for i in ["PrivateKey = ", "PrivateKey=", "privatekey = ", "PresharedKey = ", "presharedkey="] {
        c.all(format!("{i}{key}"), &[k1, k2], true);
    }
    c.all(format!("PublicKey = {key}"), &[k1, k2], false);
    c.all(
        format!("[Interface]\nPrivateKey = {key}\nAddress = 10.0.0.2/32\n[Peer]\nPublicKey = {slash_key}\nPresharedKey = {reversed}\nEndpoint = vpn.example:51820"),
        &[k1, &reversed[..20]],
        true,
    );
    c.all(format!("[Interface]\r\nPrivateKey = {key}\r\nAddress = 10.0.0.2/32"), &[k1, k2], true);
    c.all(format!("\tPrivateKey\t=\t{key}"), &[k1, k2], true);
    c.all(format!("PrivateKey = {k1}\n{k2}"), &[k1, k2], true);
    c.all(format!("{{\"private_key\":\"{k1}\",\n\"x\":\"{k2}\"}}"), &[k1, k2], false);
    for n in ["private_key", "pre_shared_key"] {
        c.all(format!("{{\"{n}\":\"{key}\"}}"), &[k1, k2], true);
        c.all(format!("{{\\\"{n}\\\":\\\"{key}\\\"}}"), &[k1, k2], true);
    }
    c.all(
        format!("{{\"type\":\"wireguard\",\"private_key\":\"{key}\",\"peers\":[{{\"public_key\":\"{slash_key}\",\"pre_shared_key\":\"{reversed}\"}}]}}"),
        &[k1, &reversed[..20]],
        true,
    );
    c.all(
        format!("decode config at outbounds[2].private_key: illegal base64 data at input byte 4: {key}"),
        &[k1, k2],
        true,
    );
    c.all(format!("initialize endpoint[wg]: parse private_key: invalid key \"{key}\""), &[k1, k2], true);
    c.unreal(format!("private_key={}", "ab".repeat(32)), "abababababab");
    c.all(format!("invalid {key} here"), &[k1, k2], true);
    let padded = b64((0..31u16).map(|i| (i * 5 + 1) as u8).collect::<Vec<_>>());
    c.unreal(format!("x {padded} y"), &padded[..20]);

    openvpn(&mut c);
    urls(&mut c);
    named_values(&mut c);
    echoes(&mut c);

    // Addresses and e-mails: not claimed to be hidden.
    for a in [
        "192.0.2.17",
        "192.0.2.17:443",
        "198.51.100.8/24",
        "2001:db8::17",
        "[2001:db8::17]:443",
        "fe80::17%en0",
        "::ffff:192.0.2.17",
        "203.0.113.5",
    ] {
        c.real(format!("dial {a} failed"), a);
    }
    for v in [
        "synthetic.person@example.invalid",
        "synthetic+tag@example.invalid",
        "δοκιμή@example.invalid",
        "someone.synthetic@example.invalid",
    ] {
        c.real(format!("login {v} rejected"), v);
    }
    c.real("email=synthetic.person@example.invalid", "synthetic.person");
    c.all(format!("https://synthetic.person%40example.invalid:{SHORT}@h/"), &["synthetic.person", SHORT], true);
    c.unreal("open /Users/synthetic-user/Library/file: denied", "synthetic-user");
    c.real("open /data/user/0/app.unbraid/files/synthetic-user.json: no such file", "synthetic-user");

    // Long lines, and secrets where the text is cut.
    c.real(format!("password={SHORT} {}", "benign ".repeat(30_000)), SHORT);
    c.real(format!("{}password={SHORT}", "benign ".repeat(30_000)), SHORT);
    c.real(format!("{}{}password={SHORT}", "x".repeat(10), " ".repeat(160)), SHORT);
    c.real(format!("password=\"{SHORT}{}", "'\\".repeat(100_000)), SHORT);
    c.real(format!("PrivateKey = {}", "A".repeat(1_000_000)), "AAAAAAAAAAAA");
    c.unreal(format!("password={}{SHORT}", "é".repeat(5000)), SHORT);
    c.unreal(format!("tok {0}{SHORT}{0}", "B".repeat(39)), SHORT);
    c.unreal(format!("k={}SynthMark39", "C".repeat(39)), "SynthMark39");
    c.real(format!("tok {}.{}", "D".repeat(30), "SynthDot40".repeat(2)), "SynthDot40");
    let jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJTeW50aGV0aWMifQ.SynthSigSynthSigSynthSig";
    c.real(format!("Bearer {jwt}"), "SynthSig");
    c.real(format!("token {jwt}"), "SynthSig");

    // Look-alike letters and encodings.
    for i in [
        "pa\u{17f}\u{17f}word=",
        "p\u{430}ssword=",
        "\u{ff50}\u{ff41}\u{ff53}\u{ff53}\u{ff57}\u{ff4f}\u{ff52}\u{ff44}=",
        "pa\u{301}ssword=",
        "pass\u{200b}word=",
        "\\u0070assword=",
        "password\u{ff1a}",
        "password\u{ff1d}",
        "password=\u{a0}",
        "password\u{a0}=\u{a0}",
        "pass\u{200f}word=",
        "passw\u{3bf}rd=",
        "TOKEN\u{131}=",
        "to\u{212a}en=",
        "t\u{43e}ken=",
        "%70assword=",
        "&#112;assword=",
        "\u{feff}password=",
    ] {
        c.unreal(format!("{i}{SHORT}"), SHORT);
    }
    c.all(format!("{k1}\u{301}{k2}"), &[&key[..18], k2], false);
    c.all(format!("PrivateKey = {k1} {k2}"), &[k1, k2], false);

    // The noise around them.
    c.real(format!("2026-11-12 10:00:00 E/Unbraid: connect: IllegalArgumentException: token={SHORT}"), SHORT);
    c.all(format!("password={SHORT} token={SHORT}B"), &[SHORT, &format!("{SHORT}B")], true);
    c.real(format!("password={SHORT}\ntoken={SHORT}C"), &format!("{SHORT}C"));
    c.real(format!("password\t{SHORT}"), SHORT);
    c.real(format!("mypassword={SHORT}"), SHORT);
    c.unreal(format!("password_hint={SHORT}"), SHORT);
    c.unreal(format!("the secret is {SHORT} ok"), SHORT);
    for (before, after) in [
        ("invalid token ", " here"),
        ("invalid key ", " here"),
        ("wrong password \"", "\""),
        ("account ", " not found"),
        ("login ", " failed"),
    ] {
        c.real(format!("{before}{SHORT}{after}"), SHORT);
    }
    c.0
}

/// WireGuard keys in every encoding, and what can stand around one.
fn wireguard_keys(c: &mut Corpus, keys: &[String]) {
    for v in keys.iter().flat_map(|k| [k.clone(), k.replace('=', "")]) {
        let (a, b) = v.split_at(20);
        for input in [
            v.clone(),
            format!("otherToken{v}"),
            format!("private_key={v}"),
            format!("https://invalid.example/{v}/end"),
            format!("https://invalid.example/?pt={v} end"),
            format!("{a}\n{b}"),
            format!("PrivateKey={a}\n{b}"),
            format!("PrivateKey={a}\\\n{b}"),
        ] {
            c.all(input, &[a, b], true);
        }
        let (mut raw, mut field, mut quoted) = (v.clone(), format!("{{\"private_key\":\"{v}\"}}"), a.to_string());
        for _ in 0..3 {
            (raw, field, quoted) = (q(&raw), q(&field), q(&quoted));
            quoted = quoted[1..quoted.len() - 1].to_string();
            c.all(raw.clone(), &[a, b, &quoted], true);
            c.all(field.clone(), &[a, b], true);
        }
        let escaped = v.replace('/', "\\/");
        c.all(format!("bad key \"{escaped}\""), &[&escaped[..18], &escaped[escaped.len() - 18..]], true);
        let unicode: String = v.chars().map(|x| format!("\\u{:04x}", x as u32)).collect();
        c.unreal(format!("bad key \"{unicode}\""), &unicode[..24]);
        c.unreal(format!("private_key=\"{unicode}\""), &unicode[..24]);
    }
}

/// Field names of the providers' JSON and forms, and authorization headers.
fn fields_and_headers(c: &mut Corpus) {
    for f in [
        "password",
        "token",
        "access_token",
        "session_token",
        "sessionToken",
        "nordlynx_private_key",
        "auth_key",
        "api_key",
        "psk",
        "credentials",
        "credential",
        "secret",
        "pass",
        "pt",
        "key",
        "account_number",
        "account_id",
        "refresh_token",
        "id_token",
        "apiKey",
        "api-key",
        "secret_key",
        "private-key",
        "passphrase",
        "pre_shared_key",
        "preshared_key",
        "client_secret",
        "sessionid",
        "cookie",
        "username",
        "user",
        "uuid",
        "auth",
    ] {
        c.real(format!("{{\"{f}\":\"{SHORT}\"}}"), SHORT);
    }
    for f in ["passwd", "authkey", "bearer", "pwd", "otp"] {
        c.unreal(format!("{{\"{f}\":\"{SHORT}\"}}"), SHORT);
    }
    for f in [
        "password",
        "token",
        "api_key",
        "private_key",
        "api-key",
        "secret_key",
        "private-key",
        "passphrase",
        "refresh_token",
        "access_token",
        "pre_shared_key",
    ] {
        for sep in [":", "=", " : ", " = ", ": ", " "] {
            c.real(format!("{f}{sep}{SHORT}"), SHORT);
        }
        c.unreal(format!("{f}\t=\t{SHORT}"), SHORT);
    }
    for i in [
        "Authorization: Bearer ",
        "Authorization: \"Bearer ",
        "{\"Authorization\":\"Bearer ",
        "authorization: bearer ",
        "Bearer ",
        "X-Api-Key: ",
        "X-Auth-Token: ",
        "Cookie: session=",
        "Set-Cookie: sid=",
    ] {
        c.real(format!("{i}{SHORT}"), SHORT);
    }
    c.real(format!("Authorization: Bearer {NORD}"), NORD);
    c.real(format!("Authorization: Bearer {}", "Z".repeat(50)), &"Z".repeat(20));
    let (basic, user, proxy) = (b64("x:FakePass7"), b64("fakeuser:FakePass7"), b64("u:FakePass7"));
    c.real(format!("Authorization: Basic {basic}"), &basic);
    c.real(format!("Authorization: \"Basic {basic}\""), &basic);
    c.real(format!("Basic {user}"), &user);
    c.real(format!("Proxy-Authorization: Basic {proxy}"), &proxy);
}

/// What each provider's accounts, tokens and keys look like, Tailscale's included.
fn provider_shapes(c: &mut Corpus) {
    let hex = "c0ffee".repeat(5) + "ab";
    for (i, w) in [
        (format!("https://192.0.2.20:1337/addKey?pt={SHORT}&pubkey=dummy"), SHORT),
        ("https://192.0.2.20:1337/addKey?pt=Fake%2FPass%2B7 end".into(), "Fake%2FPass%2B7"),
        ("login failed for p1234567".into(), "p1234567"),
        (format!("rejected {NORD}"), NORD),
        (format!("token e9f2{}bd", "a1".repeat(30)), "a1a1a1a1a1a1a1a1"),
        ("account_number=1234567890123456".into(), "1234567890123456"),
        ("invalid account 1234567890123456".into(), "1234567890123456"),
        ("account 1234 5678 9012 3456 not found".into(), "5678 9012"),
        ("{\"account\":\"1234567890123456\"}".into(), "1234567890123456"),
        ("https://api.mullvad.net/accounts/v1/accounts/1234567890123456".into(), "1234567890123456"),
        ("account_id=i-SYNTH-1234-5678".into(), "i-SYNTH-1234-5678"),
        ("unknown account i-SYNT-1234-5678".into(), "i-SYNT-1234-5678"),
        ("{\"account_id\":\"i-SYNT-1234-5678\"}".into(), "i-SYNT-1234-5678"),
        ("https://api.ivpn.net/v5/session/new?id=i-SYNT-1234-5678".into(), "i-SYNT-1234-5678"),
        (format!("api_key={hex}"), "c0ffeec0ffee"),
        (format!("key {hex} bad"), "c0ffeec0ffee"),
        (format!("https://airvpn.org/api/?key={hex}&service=userinfo"), "c0ffeec0ffee"),
        (format!("device key {} rejected", "c0ffee".repeat(10)), "c0ffeec0ffee"),
        (format!("{{\"Password\":\"{SHORT}\"}}"), SHORT),
        ("https://dns.nextdns.io/abc123".into(), "abc123"),
        ("invalid key tskey-auth-kSYNTH1CNTRL-AbCdEfGhIjKlMnOpQrStUvWxYz012345".into(), "AbCdEfGhIjKl"),
        ("tskey-auth-kSYNTH1CNTRL-AbCd1234".into(), "AbCd1234"),
        ("tskey-api-kSYNTH1CNTRL-AbCdEfGhIjKlMnOpQrStUvWxYz012345".into(), "AbCdEfGhIjKl"),
        ("--auth-key=tskey-auth-kSYNTH1CNTRL-AbCd1234".into(), "AbCd1234"),
        ("{\"AuthKey\":\"tskey-auth-kSYNTH1CNTRL-AbCd1234\"}".into(), "AbCd1234"),
        ("To authenticate, visit: https://login.tailscale.com/a/abc123synth456".into(), "abc123synth456"),
        (format!("nodekey:{}", "ab".repeat(32)), "abababababab"),
        (format!("privkey:{}", "cd".repeat(32)), "cdcdcdcdcdcd"),
        (format!("mkey:{}", "ef".repeat(32)), "efefefefefef"),
        (format!("authkey={}", "12ab".repeat(12)), "12ab12ab12ab"),
    ] {
        c.real(i, w);
    }
    c.unreal("account ivpnSYNT1234 failed", "ivpnSYNT1234");
    c.all(format!("{{\"username\":\"p1234567\",\"password\":\"{SHORT}\"}}"), &["p1234567", SHORT], true);
    c.all(
        "{\"UID\":\"synthuid0123456789abcdef\",\"AccessToken\":\"SynthAccess0123456789abcdef\"}",
        &["synthuid0123456789abcdef", "SynthAccess0123456789abcdef"],
        true,
    );
}

fn openvpn(c: &mut Corpus) {
    let lines = [
        "MIIEvQIBADANBgkqhkiG9w0BAQEFAASC",
        "SYNTHKEYLINE2aaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "SYNTHKEYLINE3bbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
    ];
    for i in [
        format!("<key>\n-----BEGIN PRIVATE KEY-----\n{}\n-----END PRIVATE KEY-----\n</key>", lines.join("\n")),
        format!("<key>-----BEGIN PRIVATE KEY----- {} -----END PRIVATE KEY-----</key>", lines.join(" ")),
        format!("<key>\r\n{}\r\n</key>", lines.join("\r\n")),
    ] {
        c.all(i, &lines[1..], true);
    }
    let row = "0123456789abcdef0123456789abcdef";
    for (i, w) in [
        (format!("-----BEGIN EC PRIVATE KEY-----\nSYNTHECKEYLINE{}\n-----END EC PRIVATE KEY-----", "a".repeat(32)), "SYNTHECKEYLINE"),
        (
            format!("<tls-auth>\n-----BEGIN OpenVPN Static key V1-----\n{row}\n{row}\n{row}\n-----END OpenVPN Static key V1-----\n</tls-auth>"),
            "0123456789abcdef",
        ),
        (
            "<tls-crypt>\n-----BEGIN OpenVPN Static key V1-----\nfedcba9876543210fedcba9876543210\nfedcba9876543210fedcba9876543211\n-----END OpenVPN Static key V1-----\n</tls-crypt>".into(),
            "fedcba9876543210",
        ),
        (
            format!("-----BEGIN OpenVPN tls-crypt-v2 client key-----\nSYNTHV2CLIENTKEY{}\n-----END OpenVPN tls-crypt-v2 client key-----", "A".repeat(28)),
            "SYNTHV2CLIENTKEY",
        ),
        ("e7d1c4a9b2f03856e7d1c4a9b2f03856".into(), "e7d1c4a9b2f0"),
        (format!("auth-user-pass\nfakeuser\n{SHORT}"), SHORT),
        (format!("http-proxy-user-pass fakeuser {SHORT}"), SHORT),
        (format!("Invalid remote port: {SHORT}"), SHORT),
        (format!("<secret>\n{SHORT}{SHORT}\n</secret>"), SHORT),
        ("-----BEGIN ENCRYPTED PRIVATE KEY-----\nSYNTHENCLINE1\n-----END ENCRYPTED PRIVATE KEY-----".into(), "SYNTHENCLINE1"),
        (format!("passphrase={SHORT}"), SHORT),
        (format!("passphrase = {SHORT} {SHORT}"), SHORT),
    ] {
        c.real(i, w);
    }
    c.all(format!("<auth-user-pass>\nfakeuser\n{SHORT}\n</auth-user-pass>"), &["fakeuser", SHORT], true);
    for (i, w) in [
        (row.repeat(2), "0123456789abcdef"),
        (format!("auth-user-pass fakeuser {SHORT}"), SHORT),
        (format!("askpass {SHORT}"), SHORT),
        (format!("Unsupported cipher in cipher: {SHORT}"), SHORT),
        (format!("Unsupported OpenVPN option: {SHORT}"), SHORT),
        (format!("<pkcs12>\n{}\n</pkcs12>", "MIIKSYNTH".repeat(8)), "MIIKSYNTHMIIKSYNTH"),
    ] {
        c.unreal(i, w);
    }
}

fn urls(c: &mut Corpus) {
    let uuid = "12345678-1234-1234-1234-1234567890ab";
    let ss = b64(format!("chacha20-ietf-poly1305:{SHORT}"));
    let legacy = b64(format!("aes-256-gcm:{SHORT}@192.0.2.9:8388"));
    for (i, w) in [
        (format!("ss://{ss}@192.0.2.9:8388#name"), ss.as_str()),
        (format!("ss://{legacy}"), &legacy),
        (format!("ss://aes-256-gcm:{SHORT}@192.0.2.9:8388"), SHORT),
        (format!("ss://{ss}@h:1/?plugin=v2ray-plugin%3Bmode%3Dwebsocket#x"), &ss),
        (format!("vless://{uuid}@h.example:443?type=ws#n"), uuid),
        (format!("bad uuid {uuid}"), uuid),
        (format!("uuid={uuid}"), uuid),
        (format!("{{\"uuid\":\"{uuid}\"}}"), uuid),
        (format!("trojan://{SHORT}@h.example:443?sni=x#n"), SHORT),
        ("trojan://Syn%2Fth@h.example:443".into(), "Syn%2Fth"),
        (format!("socks5://fakeuser:{SHORT}@192.0.2.9:1080"), SHORT),
        (format!("socks5h://fakeuser:{SHORT}@192.0.2.9:1080"), SHORT),
        (format!("https://fakeuser:{SHORT}@host.example/path?q=1"), SHORT),
        ("https://fakeuser:Syn@thetic1@host.example/path".into(), "thetic1"),
        ("https://fakeuser:Syn/thetic2@host.example/path".into(), "thetic2"),
        ("https://fakeuser:Syn#thetic3@host.example/path".into(), "thetic3"),
        ("https://fakeuser:Syn:thetic4@host.example/path".into(), "thetic4"),
        ("https://fakeuser:Syn thetic5@host.example/path".into(), "thetic5"),
        ("https://fakeuser:Syn%20thetic6@host.example/path".into(), "thetic6"),
        ("https://fakeuser:Syn?thetic7@host.example/path".into(), "thetic7"),
        ("http://SyntheticUser8@host.example/".into(), "SyntheticUser8"),
        (format!("ftp://fakeuser:{SHORT}@host.example/"), SHORT),
        (format!("wss://fakeuser:{SHORT}@host.example/ws"), SHORT),
        (format!("https://host.example/api?token={SHORT}&x=1"), SHORT),
        (format!("https://host.example/api?access_token={SHORT}"), SHORT),
        (format!("https://host.example/api?apikey={SHORT}"), SHORT),
        (format!("https://host.example/api?api_key={SHORT}&a=b"), SHORT),
        (format!("https://host.example/api?key={SHORT}"), SHORT),
        (format!("https://host.example/api?pwd={SHORT}"), SHORT),
        (format!("https://host.example/api?signature={SHORT}"), SHORT),
        (format!("https://host.example/cb#access_token={SHORT}&x=1"), SHORT),
        (format!("https://host.example/v1/tokens/{SHORT}/refresh"), SHORT),
        (
            format!("Get \"https://fakeuser:{SHORT}@host.example/x\": dial tcp: lookup host.example: no such host"),
            SHORT,
        ),
        (format!("Get \"https://fakeuser:xxxxx@host.example/x?token={SHORT}\": EOF"), SHORT),
    ] {
        c.real(i, w);
    }
}

fn named_values(c: &mut Corpus) {
    for i in [
        "token=",
        "access_token=",
        "refresh_token=",
        "api-key: ",
        "api_key: ",
        "apikey=",
        "apiKey: ",
        "secret_key=",
        "private-key=",
        "passphrase=",
        "\"password\": \"",
        "[password=",
        "(password: ",
        "user=fakeuser, password=",
        "pass=",
        "passwd=",
        "pwd=",
        "secret=",
        "client_secret=",
        "Secret: ",
        "PASSWORD=",
        "username=fakeuser&password=",
        "postgres://u:",
        "VPN_PASSWORD=",
        "NORD_TOKEN=",
        "privateKey=",
        "preSharedKey=",
        "{\"privateKey\":\"",
        "WgPeer(name=x, privateKey=",
        "OvpnProfile(user=fakeuser, pass=",
        "SsProfile(method=aes, password=",
        "Account(provider=x, secret=",
        "{\"secrets\":[\"",
        "{\"data\":{\"auth\":{\"token\":\"",
    ] {
        let after = match i {
            "[password=" => "]",
            "(password: " | "OvpnProfile(user=fakeuser, pass=" | "Account(provider=x, secret=" => ")",
            "user=fakeuser, password=" => ", host=x",
            "SsProfile(method=aes, password=" => ", host=h)",
            "WgPeer(name=x, privateKey=" => ", publicKey=pub)",
            "postgres://u:" => "@h/db",
            "\"password\": \"" => "\"",
            "{\"privateKey\":\"" => "\"}",
            "{\"secrets\":[\"" => "\"]}",
            "{\"data\":{\"auth\":{\"token\":\"" => "\"}}}",
            _ => "",
        };
        c.real(format!("{i}{SHORT}{after}"), SHORT);
    }
    for (i, w) in [
        ("password=SyntheticFirst SyntheticSecond SyntheticThird", "SyntheticSecond"),
        ("password=\"SyntheticFirst SyntheticSecond SyntheticThird\"", "SyntheticThird"),
        ("password='SyntheticFirst SyntheticSecond'", "SyntheticSecond"),
        ("password SyntheticFirst SyntheticSecond", "SyntheticFirst"),
        ("password: Synthetic First Phrase", "First"),
        ("password=SyntheticFirst\\nSyntheticSecond", "SyntheticSecond"),
        ("password=SyntheticFirst\nSyntheticSecond", "SyntheticSecond"),
        ("{\"password\":\"Syn\\\"thetic9\"}", "thetic9"),
        ("password=Syn=thetic10", "thetic10"),
        ("login=fakeuser&pass=Fake%2FPass%2B7&x=1", "Fake%2FPass%2B7"),
        ("Account(username=SyntheticLogin11)", "SyntheticLogin11"),
    ] {
        c.real(i, w);
    }
}

/// Errors of the engine and of libraries that echo what they choked on.
fn echoes(c: &mut Corpus) {
    for i in [
        "parse \"ss://aes:pw@h:~\": invalid port \":~\" after host",
        "parse \"https://h:~/\": invalid port \":~\" after host",
        "invalid character '~' looking for beginning of value",
        "json: cannot unmarshal string into Go struct field Wg.private_key of type int: \"~\"",
        "illegal base64 data at input byte 4 in \"~\"",
        "encoding/hex: invalid byte: U+0053 'S' in \"~\"",
        "dial tcp: lookup ~: no such host",
        "initialize outbound[0]: unknown method: ~",
        "Post \"https://api.example/v1\": 401 Unauthorized: {\"error\":\"bad token ~\"}",
        "unexpected status 400: {\"message\":\"account ~ not found\"}",
        "tls: failed to verify certificate: x509: certificate is valid for ~, not h",
        "panic: runtime error: slice bounds out of range [:~]",
        "&{Name:x PrivateKey:~ Peers:[]}",
        "map[password:~ user:fakeuser]",
        "{Token:~ Expires:0}",
        "start service: initialize inbound[0]: ss://aes:~@h:1: bad",
        "java.lang.IllegalArgumentException: Invalid key ~",
        "java.lang.NumberFormatException: For input string: \"~\"",
        "Unexpected JSON token at offset 12: Expected quotation mark, but had '~' at path: $.password",
        "JSON input: {\"password\":\"~\"}",
        "Encountered unknown key 'token' at offset 3 JSON input: {\"token\":\"~\"}",
        "HTTP 403: {\"detail\":\"invalid token ~\"}",
    ] {
        c.real(i.replace('~', SHORT), SHORT);
    }
    for (i, w) in [
        (
            "initialize outbound[1]: v2ray-plugin: unknown mode: password=SyntheticFirst SyntheticSecond".to_string(),
            "SyntheticSecond",
        ),
        (format!("private_key={}\npublic_key={}", "ab".repeat(32), "cd".repeat(32)), "abababababab"),
        (format!("preshared_key={}", "ab".repeat(32)), "abababababab"),
        (format!("public_key={}", "cd".repeat(32)), "cdcdcdcdcdcd"),
        (
            "java.net.URISyntaxException: Illegal character in authority at index 8: https://fakeuser:Syn thetic12@h/"
                .into(),
            "thetic12",
        ),
        ("Illegal character in query at index 20: https://h/?token=Syn thetic13".into(), "thetic13"),
        ("For input string: \"Syn thetic14\"".into(), "thetic14"),
    ] {
        c.real(i, w);
    }
    c.unreal(format!("Invalid WireGuard key for {SHORT}"), SHORT);
    c.unreal(format!("Invalid WireGuard key for My Home {SHORT}"), SHORT);
}

#[test]
fn survivors_stay_bounded() {
    let all = corpus();
    assert_eq!(477, all.len());
    let through = |c: &&Case| {
        let out = clean(&c.input);
        c.witnesses.iter().any(|w| out.contains(w))
    };
    let survivors: Vec<_> = all.iter().filter(through).collect();
    let real = survivors.iter().filter(|c| c.real).count();
    assert!(survivors.len() <= MAX_SURVIVORS, "more made-up secrets get through: {}", survivors.len());
    assert!(real <= MAX_REAL_SURVIVORS, "more real-shaped secrets get through: {real}");
}

/// Large and hostile inputs finish well inside the limit.
#[test]
fn hostile_inputs_finish() {
    let line = |i: usize| match i % 5 {
        0 => format!("2026-11-12 10:00:{i} I/Unbraid: health: nl-{i} failed {i}x, 12 s"),
        1 => format!("E/Unbraid: connect: IllegalArgumentException: Invalid key in the config token=abc{i}"),
        2 => format!("D/Unbraid: {{\"private_key\":\"{}\"}}", b64((0..32).map(|b| (b + i) as u8).collect::<Vec<_>>())),
        3 => format!("W/Unbraid: tailscale: dial tcp 192.0.2.{}:443: i/o timeout, password=\"two words {i}\"", i % 255),
        _ => format!("I/Unbraid: {}", "benign text ".repeat(8)),
    };
    let lines: String = (0..20_000).map(|i| line(i) + "\n").collect();
    let big = &lines.repeat(5_000_000 / lines.len() + 1)[..5_000_000];
    let started = Instant::now();
    for input in [
        big,
        &format!("password=\"{}", "\\\"".repeat(500_000)),
        &"password=\"x\\".repeat(90_000),
        &format!("token='{}", "\\'".repeat(500_000)),
        &"password=\"".repeat(100_000),
        &"A".repeat(1_000_000),
        &format!("password=\"{}", "a".repeat(2_000_000)),
        &format!("token='{}", "a".repeat(2_000_000)),
        &format!("{{\"token\":\"{}\"}}", "a".repeat(2_000_000)),
    ] {
        clean(input);
        assert!(started.elapsed() < LIMIT, "{} bytes took too long", input.len());
    }
    big.lines().for_each(|l| drop(clean(l)));
    assert!(started.elapsed() < LIMIT, "line by line took too long");
}
