//! Failures with messages meant for people, and keys and passwords kept out of them.
//!
//! Engine and library errors can quote the configuration they choked on, private keys included. Nothing from them
//! reaches the log or the screen without passing through here.
//!
//! Every pass is linear in the text (no scan reads the same stretch again for each name in it), so a text of any
//! length is safe to clean.

use crate::error::Error;
use regex::{NoExpand, Regex};
use std::collections::HashMap;
use std::sync::LazyLock;

const HIDDEN: &str = "[hidden]";
/// The longest a cleaned text gets, in UTF-16 units.
const MAX: usize = 160;
/// How far the end of a value in escaped quotes is looked for, in bytes.
const ESCAPED_MAX: usize = 4096;

macro_rules! patterns {
    ($($(#[$doc:meta])* $name:ident = $pattern:expr;)+) => {
        $($(#[$doc])* static $name: LazyLock<Regex> = LazyLock::new(|| Regex::new($pattern).unwrap());)+
    };
}

patterns! {
    /// Where OpenVPN inline key material or a PEM body starts.
    OPEN = r"(?i)<(tls-auth|tls-crypt|tls-crypt-v2|secret|key|auth-user-pass|pkcs12)>|-----BEGIN [^\n-]{1,60}-----";
    PEM_END = r"-----END [^\n-]{1,60}-----";
    /// The app's own messages that name OpenVPN blocks, each whole and exact ([`own`]).
    OWN = concat!(
        r"^(?:The profile needs both <cert> and <key>, or neither",
        r"|PKCS#12 bundles aren't supported; use a \.ovpn with inline <ca>, <cert> and <key> blocks",
        r"|The <[a-z0-9-]+> block is empty or malformed",
        r"|([a-z0-9-]+) must be inline \(<([a-z0-9-]+)> block\), not a file path)$",
    );
    /// A name that a secret follows, after up to three prefix words (`nordlynx_private_key`, `X-Api-Key`), and the
    /// separator after it: an optional closing quote, then `:`, `=` or blanks. Or, wherever it stands (`SVPNCOOKIE`),
    /// one of the plainest names with a `:` or `=`.
    NAME = concat!(
        r"(?i)(?-u:\b)(?:[a-z0-9]{1,20}[_-]){0,3}?(authorization|cookie|auth-user-pass|http-proxy-user-pass|passphrase",
        r"|passw(?:or)?d|pwd|(?:private|pre_?shared|auth|api|secret)[_-]?key|apikey|secrets?|psk|[a-z]*token|bearer|basic",
        r"|uuid|key|pass|pt|user(?:name)?|login|account(?:_?(?:number|id))?|auth|credentials?|session_?id|uid",
        r#"|sig(?:nature)?)(\\*["']?\s*[:=]\s*|\s+)"#,
        r#"|(private_?key|pre_?shared_?key|auth_?key|password|secret|token|cookie)(\\*["']?\s*[:=]\s*)"#,
    );
    /// Names too common in plain text to hide what follows them without a `:` or `=`.
    WEAK = concat!(
        r"(?i)^(?:authorization|cookie|key|pass|pt|user(name)?|login|account.*|auth|credentials?|session_?id|uid",
        r"|sig(nature)?)$",
    );
    /// Names whose unquoted value is the rest of the line: headers, OpenVPN login lines, passwords with spaces.
    LINE = r"(?i)^(?:authorization|cookie|auth-user-pass|http-proxy-user-pass|passphrase|passw(or)?d|pwd)$";
    JWT = r"(^|[^A-Za-z0-9_-])eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]*)?";
    /// Credential shapes that need no name: ids, Tailscale keys, account numbers, hex key rows and key-like runs.
    SHAPES = concat!(
        r"(?i-u:\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b)|tskey-[A-Za-z0-9-]+",
        r"|(?-u:\bi-[A-Za-z0-9]{4}-[A-Za-z0-9]{4}-[A-Za-z0-9]{4}\b|\bp[0-9]{7}\b|\b[0-9]{4}(?: ?[0-9]{4}){3}\b)",
        r"|(?-u:\b[0-9a-fA-F]{32,}\b)",
    );
    BLOB = r"[A-Za-z0-9+/_-]{40,}={0,2}";
    FRAGMENT = r"[A-Za-z0-9+/_=-]{20,}";
}

pub fn clean(s: &str) -> String {
    let s = named(&userinfo(&blocks(s)));
    let s = JWT.replace_all(&s, "${1}[hidden]");
    // The hint about IVPN's account ids shows their shape, not one of them.
    let shape = |c: &regex::Captures| if &c[0] == "i-XXXX-XXXX-XXXX" { c[0].to_string() } else { HIDDEN.into() };
    let s = SHAPES.replace_all(&s, shape);
    let s = BLOB.replace_all(&s, NoExpand(HIDDEN));
    let s =
        FRAGMENT.replace_all(&s, |c: &regex::Captures| if fragment(&c[0]) { HIDDEN.into() } else { c[0].to_string() });
    let mut units = 0;
    s.chars()
        .map(|c| if c == '\n' { ' ' } else { c })
        .take_while(|c| {
            units += c.len_utf16();
            units <= MAX
        })
        .collect()
}

/// A run of key characters is part of a key when it mixes upper case, lower case and digits, or digits and + or /.
fn fragment(s: &str) -> bool {
    let has = |p: fn(&u8) -> bool| s.as_bytes().iter().any(p);
    has(u8::is_ascii_digit) && (s.contains(['+', '/']) || has(u8::is_ascii_uppercase) && has(u8::is_ascii_lowercase))
}

/// Only a text that is one of the app's own messages in full keeps its tags. Anywhere else an unclosed tag hides the rest.
fn own(s: &str) -> bool {
    s.len() <= MAX && OWN.captures(s).is_some_and(|c| c.get(1).map(|m| m.as_str()) == c.get(2).map(|m| m.as_str()))
}

/// Hides OpenVPN inline blocks and PEM bodies, each up to its closing tag (the first after it), or to the end of the
/// text when it has none.
fn blocks(s: &str) -> String {
    let mut out = String::new();
    let mut i = 0;
    if !own(s) {
        let lower = s.to_ascii_lowercase();
        // Closing tags are looked up once per name and position: from where, and where the first one starts and ends.
        let mut found: HashMap<String, (usize, Option<(usize, usize)>)> = HashMap::new();
        while let Some(m) = OPEN.captures_at(s, i) {
            let (all, tag) = (m.get(0).unwrap(), m.get(1).map_or("", |t| t.as_str()));
            let (body, name) = (all.end(), tag.to_ascii_lowercase());
            let known =
                found.get(&name).copied().filter(|&(from, end)| body >= from && end.is_none_or(|(at, _)| body <= at));
            let (_, end) = known.unwrap_or_else(|| {
                let end = if name.is_empty() {
                    PEM_END.find_at(s, body).map(|e| (e.start(), e.end()))
                } else {
                    let close = format!("</{name}>");
                    lower[body..].find(&close).map(|at| (body + at, body + at + close.len()))
                };
                found.insert(name, (body, end));
                (body, end)
            });
            let tag = if tag.is_empty() { "pem" } else { tag };
            out += &format!("{}<{tag}>{HIDDEN}", &s[i..all.start()]);
            i = end.map_or(s.len(), |(_, end)| end);
        }
    }
    out + &s[i..]
}

/// The first position at or after another where `is` holds, remembered so that the rising positions of one scan cost
/// one pass over the text in all, however many names point into the same long line.
struct Next<'a> {
    text: &'a [u8],
    is: fn(u8) -> bool,
    from: usize,
    at: Option<usize>,
}

impl<'a> Next<'a> {
    fn new(s: &'a str, is: fn(u8) -> bool) -> Self {
        Next { text: s.as_bytes(), is, from: 0, at: None }
    }
    fn after(&mut self, i: usize) -> usize {
        match self.at {
            Some(at) if self.from <= i && i <= at => at,
            _ => {
                let at = self.text[i..].iter().position(|&b| (self.is)(b)).map_or(self.text.len(), |n| i + n);
                (self.from, self.at) = (i, Some(at));
                at
            }
        }
    }
}

/// Hides the login part of each URL (`scheme://user:password@`): up to the last `@` within 512 bytes of the scheme,
/// before any blank, quote or angle bracket.
fn userinfo(s: &str) -> String {
    let mut stop = Next::new(s, |b| b.is_ascii_whitespace() || b"\"'<>".contains(&b));
    let mut out = String::new();
    let (mut copied, mut from) = (0, 0);
    // Every `@` before `read` has been seen; the last one is `last`.
    let (mut read, mut last) = (0, None);
    while let Some(at) = s[from..].find("://") {
        let start = from + at + 3;
        let limit = stop.after(start).min(start + 513);
        while read < limit {
            if s.as_bytes()[read] == b'@' {
                last = Some(read);
            }
            read += 1;
        }
        from = start;
        if let Some(at) = last.filter(|&at| at >= start) {
            out += &format!("{}{HIDDEN}@", &s[copied..start]);
            (copied, from) = (at + 1, at + 1);
        }
    }
    out + &s[copied..]
}

/// Hides the value after each [`NAME`], found by hand so a long or oddly quoted value costs one pass.
fn named(s: &str) -> String {
    let mut digit = Next::new(s, |b| b.is_ascii_digit());
    let mut upper = Next::new(s, |b| b.is_ascii_uppercase());
    let mut lower = Next::new(s, |b| b.is_ascii_lowercase());
    let mut newline = Next::new(s, |b| b == b'\n');
    let mut bracket = Next::new(s, |b| b == b']');
    let mut out = String::new();
    let (mut copied, mut from) = (0, 0);
    while let Some(m) = NAME.captures_at(s, from) {
        let (all, name) = (m.get(0).unwrap(), m.get(1).or(m.get(3)).unwrap().as_str());
        let spaced = !m.get(2).or(m.get(4)).unwrap().as_str().contains([':', '=']);
        let start = all.end();
        let end = value_end(s, start, LINE.is_match(name), &mut newline, &mut bracket);
        let has_digit = end > start && digit.after(start) < end;
        let mixed = has_digit && upper.after(start) < end && lower.after(start) < end;
        // After a blank only (plain text), a common name hides only what looks like a credential.
        let hide = !spaced
            || name.to_ascii_lowercase().ends_with("-pass")
            || if WEAK.is_match(name) { mixed } else { has_digit || s[start..].starts_with(['"', '\'', '\\']) };
        if end > start && hide {
            out += &s[copied..start];
            out += HIDDEN;
            (copied, from) = (end, end);
        } else {
            from = s.ceil_char_boundary(all.start() + 1);
        }
    }
    out + &s[copied..]
}

/// Where the value starting at `i` ends: its closing quote (escapes skipped), the end of the line, or the next blank.
/// Blanks are the ASCII ones only, so a value runs on through any other space character.
fn value_end(s: &str, i: usize, to_line_end: bool, newline: &mut Next, bracket: &mut Next) -> usize {
    let text = s.as_bytes();
    let len = text.len();
    let j = i + text[i..].iter().take_while(|&&b| b == b'\\').count();
    match text.get(j) {
        Some(&quote @ (b'"' | b'\'')) if j == i => {
            let mut k = i + 1;
            while k < len && text[k] != quote {
                k += if text[k] == b'\\' { 2 } else { 1 };
            }
            (k + 1).min(len)
        }
        // A JSON-escaped value (\" ... \"): it ends at the same quote sequence, looked for in a bounded window, as a
        // text of many different escape depths must not be read once per depth. Past it the value runs to the end of
        // the text, which hides more, never less.
        Some(b'"' | b'\'') => {
            let quote = &s[i..=j];
            let window = &s[j + 1..s.floor_char_boundary(j + 1 + ESCAPED_MAX + quote.len())];
            window.find(quote).map_or(len, |k| j + 1 + k + quote.len())
        }
        _ if text.get(i) == Some(&b'[') => (bracket.after(i) + 1).min(len),
        _ if to_line_end => newline.after(i),
        _ => text[j..].iter().position(|b| b.is_ascii_whitespace() || b",;&)}]\"'".contains(b)).map_or(len, |n| j + n),
    }
}

/// Whether the app wrote this error's text itself, so none of it can be an echo of a key.
fn is_own(e: &Error) -> bool {
    match e {
        Error::Auth { .. }
        | Error::SlotsFull(_)
        | Error::Fail(_)
        | Error::Via(_)
        | Error::DeviceLeft(_)
        | Error::NoLongerOffered(_)
        | Error::EntryGone { .. }
        | Error::BadAddress(_)
        | Error::Unsupported(_) => true,
        Error::Challenge(_) | Error::Status { .. } | Error::Io(_) | Error::Invalid(_) | Error::State(_) => false,
    }
}

/// What to tell the user: our own messages (cleaned), else a fixed text for the failure class.
pub fn message(e: &(dyn std::error::Error + 'static), fallback: &str) -> String {
    let own = || {
        let m = clean(&e.to_string());
        if m.trim().is_empty() { fallback.into() } else { m }
    };
    match e.downcast_ref::<Error>() {
        Some(e) if is_own(e) => own(),
        Some(Error::Invalid(_) | Error::State(_)) => own(),
        Some(_) => "Couldn't reach the server. Check the connection.".into(),
        None if e.is::<std::io::Error>() => "Couldn't reach the server. Check the connection.".into(),
        None => fallback.into(),
    }
}

/// One safe line for the log. A release keeps only the kind of an error whose text the app didn't write, as an engine's or
/// a library's can echo a key with no name.
pub fn log(e: &(dyn std::error::Error + 'static)) -> String {
    line(e, cfg!(debug_assertions))
}

/// The engine's own words for the log: cleaned in a debug build, left out of a release's ([`log`]).
pub fn engine_text(text: &str) -> String {
    if cfg!(debug_assertions) { clean(text) } else { "(not logged)".into() }
}

fn line(e: &(dyn std::error::Error + 'static), debug: bool) -> String {
    let own = e.downcast_ref::<Error>();
    let kind = match own {
        Some(Error::Auth { .. }) => "Auth",
        Some(Error::Challenge(_)) => "Challenge",
        Some(Error::SlotsFull(_)) => "SlotsFull",
        Some(Error::NoLongerOffered(_)) => "NoLongerOffered",
        Some(Error::EntryGone { .. }) => "EntryGone",
        Some(Error::BadAddress(_)) => "BadAddress",
        Some(Error::Unsupported(_)) => "Unsupported",
        Some(Error::Fail(_)) => "Fail",
        Some(Error::Via(_)) => "Via",
        Some(Error::DeviceLeft(_)) => "DeviceLeft",
        Some(Error::Status { .. }) => "Status",
        Some(Error::Io(_)) => "Io",
        Some(Error::Invalid(_)) => "Invalid",
        Some(Error::State(_)) => "State",
        None => "Error",
    };
    if debug || own.is_some_and(|e| is_own(e) || matches!(e, Error::Status { .. })) {
        return format!("{kind}: {}", clean(&e.to_string()));
    }
    match e.downcast_ref::<tonic::Status>() {
        Some(s) => format!("Engine ({:?})", s.code()),
        None => kind.into(),
    }
}

#[cfg(test)]
mod corpus;

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Instant;

    const KEY: &str = "aGVsbG8taGVsbG8taGVsbG8taGVsbG8taGVsbG8tMTI=";

    #[test]
    fn keys_and_config_fragments_are_removed() {
        let raw = format!(
            "decode config: {{\"type\":\"wireguard\",\"private_key\":\"{KEY}\",\"peers\":[{{\"public_key\":\"{KEY}\"}}]}} password=hunter2"
        );
        let out = clean(&raw);
        assert!(!out.contains(KEY));
        assert!(!out.contains("hunter2"));
        assert!(!out.contains("private_key\":\"a"));
        assert!(out.starts_with("decode config"));
    }

    #[test]
    fn quoted_secrets_go_whole() {
        let out = clean("auth failed: password=\"alpha beta gamma\" for user x");
        assert!(!out.contains("beta"));
        assert!(!out.contains("gamma"));
        assert!(out.ends_with("for user x"));
    }

    #[test]
    fn escaped_quotes_dont_end_the_secret() {
        let out = clean("bad: password=\"alpha\\\"bravo\\\\charlie\" ok");
        assert!(!out.contains("bravo"));
        assert!(!out.contains("charlie"));
        assert!(out.ends_with(" ok"));
    }

    #[test]
    fn long_blobs_go_but_ordinary_words_stay() {
        assert_eq!("[hidden]", clean(&"a".repeat(40)));
        assert_eq!("Sign in to Mullvad for Sweden", clean("Sign in to Mullvad for Sweden"));
    }

    #[test]
    fn output_is_short_and_single_line() {
        let out = clean(&format!("line one\nline two {}", "word ".repeat(100)));
        assert!(out.encode_utf16().count() <= 160);
        assert!(!out.contains('\n'));
    }

    #[test]
    fn message_chooses_a_fixed_text_for_unknown_classes() {
        assert_eq!("Sign in to Nord", message(&Error::Auth { message: "Sign in to Nord".into(), url: None }, "x"));
        assert_eq!(
            "Netherlands: de1 is unreachable",
            message(&Error::Fail("Netherlands: de1 is unreachable".into()), "x")
        );
        assert_eq!(
            "Invalid WireGuard key for Sweden",
            message(&Error::Invalid("Invalid WireGuard key for Sweden".into()), "x")
        );
        let parse = <serde_json::Error as serde::de::Error>::custom(format!(
            "Unexpected JSON token near \"private_key\":\"{KEY}\""
        ));
        assert_eq!("fallback", message(&parse, "fallback"));
        let other: Box<dyn std::error::Error + Send + Sync> = format!("private_key={KEY}").into();
        assert_eq!("fallback", message(&*other, "fallback"));
        assert_eq!(
            "Couldn't reach the server. Check the connection.",
            message(&Error::Io(format!("GET https://x/?token={KEY}")), "fallback")
        );
    }

    /// Credential shapes that engine, library and provider texts carry; each marker must be gone after cleaning.
    #[test]
    fn credential_shapes_are_hidden() {
        const P: &str = "SyntheticPass7";
        for c in [
            "Authorization: Bearer ~",
            "{\"Authorization\":\"Bearer ~\"}",
            "Bearer ~",
            "Proxy-Authorization: Basic ~",
            "X-Api-Key: ~",
            "Cookie: session=~; path=/",
            "Set-Cookie: sid=~; HttpOnly",
            "Set-Cookie: SVPNCOOKIE=~; path=/",
            "bad SVPNCOOKIE=~",
            "api_key=~",
            "api-key: ~",
            "apiKey: ~",
            "secret_key=~",
            "private-key=~",
            "passphrase = ~",
            "pass=~",
            "passwd=~",
            "pwd=~",
            "refresh_token ~",
            "access_token ~",
            "pre_shared_key ~",
            "{\"psk\":\"~\"}",
            "{\"credentials\":\"~\"}",
            "{\"secrets\":[\"~\"]}",
            "login=fakeuser&pass=~&x=1",
            "OvpnProfile(user=fakeuser, pass=~)",
            "wrong password \"~\"",
            "invalid token ~ here",
            "Invalid key ~",
            "ss://aes-256-gcm:~@192.0.2.9:8388",
            "socks5://fakeuser:~@192.0.2.9:1080",
            "https://fakeuser:Syn@~@host.example/path",
            "trojan://~@h.example:443",
            "Get \"https://fakeuser:~@host.example/x\": dial tcp",
            "https://host.example/api?key=~",
            "https://192.0.2.20:1337/addKey?pt=~&pubkey=x",
            "mypassword=~",
            "one_two_three_four_password=~",
            "<tls-crypt>\n-----BEGIN OpenVPN Static key V1-----\n~\n-----END OpenVPN Static key V1-----\n</tls-crypt>",
            "<secret>\n~",
            "-----BEGIN ENCRYPTED PRIVATE KEY-----\n~",
            "<auth-user-pass>\nfakeuser\n~\n</auth-user-pass>",
            "auth-user-pass fakeuser ~",
        ] {
            assert!(!clean(&c.replace('~', P)).contains(P), "{c}");
        }
        let (start, end) = KEY.split_at(KEY.len() - 24);
        for (c, mark) in [
            ("vless://12345678-1234-1234-1234-1234567890ab@h.example:443", "1234567890ab"),
            ("invalid account 1234567890123456", "1234567890123456"),
            ("account 1234 5678 9012 3456 not found", "9012"),
            ("unknown account i-SYNT-1234-5678", "i-SYNT"),
            ("login failed for p1234567", "p1234567"),
            ("key c0ffeec0ffeec0ffeec0ffeec0ffeeab bad", "c0ffeec0ffee"),
            ("--auth-key=tskey-auth-kSYNTH1CNTRL-AbCd1234", "AbCd1234"),
            ("token eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJTeW50aGV0aWMifQ.SynthSig", "SynthSig"),
            ("rejected SyntheticNordToken0123456789Abcde", "0123456789"),
            (&format!("PrivateKey={start}\n{end}"), end),
        ] {
            assert!(!clean(c).contains(mark), "{c}");
        }
    }

    /// Texts that would make a scan read the same stretch again for every name, quote or tag in it: in a debug build one
    /// pass takes under a second, a cost that grows with the square of the length 9 s or more.
    #[test]
    fn a_text_of_any_shape_costs_one_pass() {
        const N: usize = 100_000;
        let mut depths = String::new();
        for d in 1.. {
            depths += &format!("key {}\" ", "\\".repeat(d));
            if depths.len() > N {
                break;
            }
        }
        for (what, s) in [
            ("a value of escaped quotes", format!("password=\"{}", "\\\"".repeat(N))),
            ("a long quoted value", format!("token='{}", "a".repeat(N))),
            ("a long JSON value", format!("{{\"token\":\"{}\"}}", "a".repeat(N))),
            ("unclosed quotes", "password=\"".repeat(N / 10)),
            ("unhidden password names", "password word ".repeat(N / 14)),
            ("common names before unclosed brackets", "key [".repeat(N / 5)),
            ("common names before unclosed quotes", "key \"".repeat(N / 5)),
            ("every escape depth once", depths),
            ("tags named in prose", "both <cert> and <key>, or neither ".repeat(N / 34)),
            ("unclosed tags", "<tls-auth> block ".repeat(N / 17)),
            ("unclosed PEM headers", "-----BEGIN X----- ".repeat(N / 18)),
            ("token starts in one run", "eyJ".repeat(N / 3)),
            ("words before a name", "a-".repeat(N / 2)),
            ("blanks after names", format!("key{}", " ".repeat(20)).repeat(N / 23)),
            ("URL schemes with no login", "=x://".repeat(N / 5)),
        ] {
            let started = Instant::now();
            assert!(!clean(&s).contains("aaaa"), "{what}");
            assert!(started.elapsed().as_secs() < 5, "{what} took {:?}", started.elapsed());
        }
    }

    /// The app's own messages about blocks, keys and logins come out whole: they carry no key, only the instruction.
    #[test]
    fn own_messages_stay() {
        for s in [
            "The profile needs both <cert> and <key>, or neither",
            "The CA must be inline (<ca> block), not a file path",
            "tls-auth must be inline (<tls-auth> block), not a file path",
            "tls-crypt-v2 must be inline (<tls-crypt-v2> block), not a file path",
            "key must be inline (<key> block), not a file path",
            "PKCS#12 bundles aren't supported; use a .ovpn with inline <ca>, <cert> and <key> blocks",
            "capath isn't supported; embed the CA in a <ca> block",
            "The profile has no <ca> block",
            "The <key> block is empty or malformed",
            "The <tls-crypt-v2> block is empty or malformed",
            "The <auth-user-pass> block is empty or malformed",
            "<connection> blocks aren't supported",
            "<extra-certs> needs a <cert> block",
            "That username or password has characters ExpressVPN's manual-configuration login doesn't use",
            "NordVPN didn't accept this token. Create a new one in your Nord Account under NordVPN, manual setup, and paste it here.",
            "Account ID must look like i-XXXX-XXXX-XXXX or ivpnXXXXXXXX",
            "Couldn't make a quantum-safe key (bad Kyber-1024 ciphertext)",
        ] {
            assert_eq!(s, clean(s));
        }
        for (hidden, s) in [
            // Key material after a tag is still hidden, closed or not, on one line or several.
            ("<key>[hidden] tail", "<key>\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASC\n</key> tail"),
            ("<KEY>[hidden] tail", "<KEY>\nabc\n</Key> tail"),
            ("<tls-auth>[hidden]", "<tls-auth> 6acef03f62675b4b1bbd03e53b187727"),
            ("<key>[hidden]", "<key>\nabc"),
            // Only a whole message of the app's own keeps its tags: its words and anything else are no exemption.
            ("both <key>[hidden]", "both <key>, or neither; <key> -----BEGIN PRIVATE KEY----- abc"),
            ("<key>[hidden]", "<key> blocks\nrosebud"),
            ("The <key>[hidden]", "The <key> block is empty or malformed\nrosebud"),
            ("x <key>[hidden]", "x <key> block), not a file path rosebud"),
            ("tls-auth must be inline (<key>[hidden]", "tls-auth must be inline (<key> block), not a file path"),
            // Unclosed blocks hide the rest whatever follows: a CRLF line break, or a one-line login or static key.
            ("<key>[hidden]", "<key>\r\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASC"),
            ("<tls-crypt>[hidden]", "<tls-crypt>\r\n6acef03f"),
            ("<auth-user-pass>[hidden]", "<auth-user-pass> bob rosebud"),
            ("<auth-user-pass>[hidden]", "<auth-user-pass> blocks"),
            ("<secret>[hidden]", "<secret> ab12"),
            ("x <key>[hidden]", "x <key>, rosebud violet"),
        ] {
            assert_eq!(hidden, clean(s));
        }
    }

    #[test]
    fn url_logins_and_tokens_are_hidden() {
        for (hidden, s) in [
            ("proxy https://[hidden]@host.invalid/x", "proxy https://user:p@ss@host.invalid/x"),
            ("a://[hidden]@h b://[hidden]@h", "a://u:p1@h b://u:p2@h"),
            ("https://host.invalid/x y@z", "https://host.invalid/x y@z"),
            ("Bearer [hidden]", "Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.c2ln"),
            ("[hidden] tail", "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.c2ln tail"),
        ] {
            assert_eq!(hidden, clean(s));
        }
    }

    #[test]
    fn ordinary_text_after_names_stays() {
        for s in [
            "Invalid WireGuard key for Sweden",
            "Your token has expired. Sign in again",
            "account number has 16 digits",
            "login failed",
            "login 2 of 3 failed",
            "the account 5 devices are signed in to",
            "auth-user-pass",
        ] {
            assert_eq!(s, clean(s));
        }
    }

    /// A release logs only the kind of an error with foreign text, which can echo a key with no name; the app's own
    /// text stays.
    #[test]
    fn a_release_logs_no_foreign_text() {
        const ECHO: &str = "aGVsbG8gd29ybGQgdGhpcyBpcyBhIGtleQ";
        let foreign = Error::State(format!("bad value {ECHO}"));
        assert_eq!("State", line(&foreign, false));
        assert!(line(&foreign, true).starts_with("State: bad value"));
        assert_eq!("Io", line(&Error::Io(format!("GET {ECHO}")), false));
        assert_eq!("Error", line(&std::io::Error::other(ECHO), false));
        assert_eq!("Status: HTTP 503", line(&Error::Status { code: 503 }, false));
        assert_eq!("Engine (Unavailable)", line(&tonic::Status::unavailable(ECHO), false));
        assert_eq!(
            "Fail: The connection engine couldn't start.",
            line(&Error::Fail("The connection engine couldn't start.".into()), false)
        );
    }
}
