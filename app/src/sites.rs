//! Websites with a route of their own: how an address is written, and which names can have a rule.

use crate::compiler::is_domain;
use regex::Regex;
use std::collections::HashSet;
use std::net::Ipv6Addr;
use std::sync::LazyLock;
use url::{Host, ParseError, Url, quirks};

/// How many websites a profile holds.
pub const MAX: usize = 5000;
/// The longest text read as an address: longer is refused whole, never cut into another one.
const PASTE: usize = 2000;
const NOT_A_NAME: &str = "That isn't a website address. Try one like example.com";
const ADDRESS: &str = "An IP address can't have a rule. Add the website's name";

static SCHEME: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^[A-Za-z][A-Za-z0-9+.-]*:[/\\]+").unwrap());

/// The Public Suffix List's ICANN rules of two labels or more: endings registries hand out to unrelated owners
/// ("co.uk"). "*.x" makes every name one label under x such an ending, "!y" takes y back out.
static SHARED: LazyLock<HashSet<&str>> =
    LazyLock::new(|| include_str!("../assets/shared_suffixes.txt").lines().filter(|l| !l.starts_with("//")).collect());

/// `name` is an ending many websites share, or holds a whole level of them ("*.kawasaki.jp" for kawasaki.jp).
fn shared(name: &str) -> bool {
    let has = |rule: String| SHARED.contains(rule.as_str());
    let above = name.split_once('.').map_or("", |(_, above)| above);
    has(name.into()) || has(format!("*.{name}")) || has(format!("*.{above}")) && !has(format!("!{name}"))
}

/// Whether `name` is `suffix` or a name under it.
pub fn under(name: &str, suffix: &str) -> bool {
    name.strip_suffix(suffix).is_some_and(|rest| rest.is_empty() || rest.ends_with('.'))
}

/// The name of the website in `raw`, a typed address or a pasted link, as a browser reads it: the host alone, lower case,
/// international names in their ASCII form, without a leading "www.". Its rule covers the names under it too. Else why
/// it names no website.
pub fn clean(raw: &str) -> Result<String, String> {
    if raw.chars().count() > PASTE {
        return Err("That is too long for an address. Paste the link alone".into());
    }
    let text = raw.trim().trim_matches(|c| c <= ' ').replace(['\t', '\n', '\r'], "");
    let text = SCHEME.replace(&text, "");
    let link = Url::parse(&format!("http://{text}"));
    let mut name = match link.as_ref().map(Url::host) {
        Ok(Some(Host::Domain(host))) => host.strip_suffix('.').unwrap_or(host),
        Ok(Some(_)) | Err(ParseError::InvalidIpv4Address | ParseError::InvalidIpv6Address) => {
            return Err(ADDRESS.into());
        }
        _ if text.parse::<Ipv6Addr>().is_ok() => return Err(ADDRESS.into()),
        _ => return Err(NOT_A_NAME.into()),
    };
    // Not when what is left is an ending many websites share: "www.gob.mx" is a website, "gob.mx" all of them.
    while let Some(rest) = name.strip_prefix("www.").filter(|rest| rest.contains('.') && !shared(rest)) {
        name = rest;
    }
    if is_domain(name) {
        Ok(name.into())
    } else if !name.contains('.') && is_domain(&format!("{name}.com")) {
        Err(never(name).unwrap_or_else(|| format!("Add the whole name, such as {name}.com")))
    } else {
        Err(NOT_A_NAME.into())
    }
}

/// Why no rule can ever work for `name`: no connection is made to it by name.
fn never(name: &str) -> Option<String> {
    let what = if under(name, "localhost") {
        "this computer itself"
    } else if under(name, "arpa") && !under(name, "home.arpa") {
        "a lookup of an address, not a website"
    } else {
        return None;
    };
    Some(format!("{name} is {what}, so unbraid can't give it a rule"))
}

/// Why website `name` (as [`clean`] writes it) can't be added; none when it can.
pub fn refusal(name: &str) -> Option<String> {
    never(name).or_else(|| {
        shared(name).then(|| {
            format!(
                "{name} is a shared ending: many unrelated websites end in it, so one rule would cover them all. Add one \
                 website under it instead"
            )
        })
    })
}

/// `name` as people read it. An international name shows both its own letters and the ASCII form it is saved as, as
/// letters of one script can pass for another's: "münchen.de (xn--mnchen-3ya.de)".
pub fn shown(name: &str) -> String {
    let own = quirks::domain_to_unicode(name);
    if own != name && quirks::domain_to_ascii(&own) == name { format!("{own} ({name})") } else { name.into() }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::prelude::*;
    use std::io::Read;

    const ENDING: &str = "is a shared ending: many unrelated websites end in it, so one rule would cover them all. Add one website under it instead";

    /// What a pasted text opens in a browser (the WHATWG URL parser, as run in Node 26; "" = it refuses the text).
    #[rustfmt::skip]
    const BROWSER: &[(&str, &str)] = &[
        ("https://example.com\\@evil.com", "example.com"),
        ("example.com\\@evil.com", "example.com"),
        ("https://example.com\\x@evil.com/", "example.com"),
        ("https://user:p@ss@example.com/", "example.com"),
        ("https://example.com?@evil.com", "example.com"),
        ("https://example.com#@evil.com", "example.com"),
        ("https://example.com/@evil.com", "example.com"),
        ("https://evil.com@example.com", "example.com"),
        ("https://evil.com:pw@example.com:8443/x", "example.com"),
        ("example.com:443", "example.com"),
        ("Example.com:", "example.com"),
        ("EXAMPLE.COM", "example.com"),
        ("  example.com  ", ""),
        ("example.com\n", "example.com"),
        ("exa\tmple.com", "example.com"),
        ("exa\nmple.com", "example.com"),
        ("ex ample.com", ""),
        ("example.com.", "example.com."),
        ("example.com..", "example.com.."),
        (".example.com", ".example.com"),
        ("http://[::1]:80/", "[::1]"),
        ("[2001:db8::1]", "[2001:db8::1]"),
        ("2001:db8::1", ""),
        ("::1", ""),
        ("straße.de", "xn--strae-oqa.de"),
        ("faß.de", "xn--fa-hia.de"),
        ("ΣΑΣ.gr", "xn--mxa9ab.gr"),
        ("ὈΔΥΣΣΕΎΣ.gr", "xn--pxac5babi3d8526a.gr"),
        ("bücher.de", "xn--bcher-kva.de"),
        ("BÜCHER.de", "xn--bcher-kva.de"),
        ("XN--BCHER-KVA.DE", "xn--bcher-kva.de"),
        ("xn--mw767205604493046e.com", "xn--mw767205604493046e.com"),
        ("xn--", "xn--"),
        ("xn--a.com", "xn--a.com"),
        ("xn--zz-.com", "xn--zz-.com"),
        ("😀.com", "xn--e28h.com"),
        ("a\u{200b}b.com", "ab.com"),
        ("a\u{200d}b.com", ""),
        ("a\u{200c}b.com", ""),
        ("example\u{3002}com", "example.com"),
        ("example\u{ff0e}com", "example.com"),
        ("example\u{ff61}com", "example.com"),
        ("\u{ff45}\u{ff58}\u{ff41}\u{ff4d}\u{ff50}\u{ff4c}\u{ff45}.\u{ff43}\u{ff4f}\u{ff4d}", "example.com"),
        ("0x7f.1", "127.0.0.1"),
        ("2130706433", "127.0.0.1"),
        ("017700000001", "127.0.0.1"),
        ("example.0x1f", ""),
        ("example.0X1F", ""),
        ("example.\u{ff11}\u{ff12}\u{ff13}", ""),
        ("1.2.3.4.", "1.2.3.4"),
        ("192.168.1.10", "192.168.1.10"),
        ("10.1", "10.0.0.1"),
        ("localhost", "localhost"),
        ("nas", "nas"),
        ("co.uk", "co.uk"),
        ("github.io", "github.io"),
        ("www.co.uk", "www.co.uk"),
        ("ex%61mple.com", "example.com"),
        ("ex%2Ecom", "ex.com"),
        ("%65xample.com", "example.com"),
        ("_dmarc.example.com", "_dmarc.example.com"),
        ("a_b.com", "a_b.com"),
        ("*.example.com", "*.example.com"),
        ("-bad.com", "-bad.com"),
        ("bad-.com", "bad-.com"),
        ("a--b.com", "a--b.com"),
        ("example..com", "example..com"),
        ("https://www.www.example.com", "www.www.example.com"),
        ("ftp://example.com", "example.com"),
        ("mailto:a@example.com", "example.com"),
        ("//example.com", "example.com"),
        ("https:example.com", ""),
        ("https:/example.com", "example.com"),
        ("https:\\\\example.com\\path", "example.com"),
        ("javascript:alert(1)", ""),
        ("example.com/a://b@evil.com", "example.com"),
        ("http://a.com/b/@c.com", "a.com"),
        ("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.com", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.com"),
        ("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.com", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.com"),
        ("İstanbul.tr", "xn--istanbul-o0e.tr"),
        ("ǅ.com", "xn--d-toa.com"),
        ("ﬁ.com", "fi.com"),
        ("\u{216b}.com", "xii.com"),
        ("e\u{301}.com", "xn--9ca.com"),
        ("a\u{202e}b.com", ""),
        ("\u{feff}example.com", "example.com"),
        ("a\0b.com", ""),
        ("example.com%00", ""),
        ("example.com:abc", ""),
        ("example.com:99999", ""),
        ("http://example.com:80:80", ""),
        ("https:/example.com:99999/path", ""),
        ("https:/example.com:443/path", "example.com"),
        ("http://example.com:065535/", "example.com"),
        ("http://example.com:0000000000443/", "example.com"),
        ("http://example.com:1x", ""),
        ("example.com\\evil.com", "example.com"),
        ("@example.com", "example.com"),
        ("https://@example.com", "example.com"),
        ("https://example.com@", ""),
        ("http://:@example.com", "example.com"),
        ("https://xn--bcher-kva.de.", "xn--bcher-kva.de."),
        ("Bücher.DE.", "xn--bcher-kva.de."),
        ("ex ample", ""),
        ("\u{a0}example.com", ""),
        ("https://example.com:443\0", "example.com"),
        ("\u{1} https://example.com/\u{1f}", "example.com"),
        ("https://example.com\u{a0}\0", ""),
    ];

    /// A browser's host as a rule keeps it: no dot at either end, no leading "www." while a website is left.
    fn kept(host: &str) -> &str {
        let mut n = host.trim_matches('.');
        while let Some(rest) = n.strip_prefix("www.").filter(|r| r.contains('.') && !shared(r)) {
            n = rest;
        }
        n
    }

    fn taken(raw: &str) -> Option<String> {
        clean(raw).ok().filter(|n| refusal(n).is_none())
    }

    fn unpacked(file: &str) -> String {
        let packed =
            std::fs::File::open(format!("{}/tests/fixtures/sites/{file}", env!("CARGO_MANIFEST_DIR"))).unwrap();
        let mut text = String::new();
        flate2::read::GzDecoder::new(packed).read_to_string(&mut text).unwrap();
        text
    }

    #[test]
    fn an_address_is_kept_as_its_name() {
        for (raw, want) in [
            ("netflix.com", "netflix.com"),
            (" https://www.Netflix.com/browse?x=1#top ", "netflix.com"),
            ("http://user:pw@Example.org:8080/a", "example.org"),
            ("sub.example.co.uk.", "sub.example.co.uk"),
            ("www.www.example.com", "example.com"),
            ("WWW.www.com", "www.com"),
            ("www.com", "www.com"),
            ("münchen.de", "xn--mnchen-3ya.de"),
            ("straße.de", "xn--strae-oqa.de"),
            ("  example.com  ", "example.com"),
            ("\u{1} https://example.com/\u{1f}", "example.com"),
            ("example.com\\@evil.com", "example.com"),
            // An ending many websites share is no website, but the one at its "www." is.
            ("https://www.gob.mx/", "www.gob.mx"),
            ("www.www.gob.mx", "www.gob.mx"),
            ("www.googleapis.com", "googleapis.com"),
        ] {
            assert_eq!(Ok(want.to_string()), clean(raw), "{raw}");
            assert_eq!(Ok(want.to_string()), clean(want), "what is kept reads back as itself");
        }
        // The longest name there is: 253 characters.
        let longest = format!("{}.{}.{}.{}", "a".repeat(63), "b".repeat(63), "c".repeat(63), "d".repeat(61));
        assert_eq!((253, Ok(longest.clone())), (longest.len(), clean(&longest)));
        assert_eq!(Err(NOT_A_NAME.to_string()), clean(&(longest + "e")));
    }

    /// Whatever is saved is the website the browser opens. Refusing is always allowed, another website never.
    #[test]
    fn never_another_website_than_the_browser_opens() {
        let mut saved = 0;
        for (raw, host) in BROWSER {
            // Kept on purpose: an address bar trims spaces.
            let Some(name) = clean(raw).ok().filter(|_| !host.is_empty() || raw.trim() == *raw) else { continue };
            assert_eq!(kept(host), name, "{raw:?}");
            saved += 1;
        }
        assert!(saved > 60, "only {saved} saved: refusing everything would pass the rest");
    }

    /// Each refusal says why, in its own sentence.
    #[test]
    fn every_refusal_has_its_own_reason() {
        let whole = |n: &str| format!("Add the whole name, such as {n}.com");
        let never = |n: &str, what: &str| format!("{n} is {what}, so unbraid can't give it a rule");
        for raw in [
            "192.168.1.10",
            "10.1",
            "0x7f.1",
            "2130706433",
            "example.0x1f",
            "1.2.3.4.",
            "http://[::1]:80/",
            "::1",
            "2001:db8::1",
        ] {
            assert_eq!(Err(ADDRESS.to_string()), clean(raw), "{raw}");
        }
        for raw in [
            "",
            " ",
            "a_b.com",
            "*.example.com",
            "-bad.com",
            "bad-.com",
            "example..com",
            "ex ample.com",
            "a\0b.com",
            "a\u{202e}b.com",
            "https://example.com@",
            "example.com:99999",
            "javascript:alert(1)",
        ] {
            assert_eq!(Err(NOT_A_NAME.to_string()), clean(raw), "{raw:?}");
        }
        assert_eq!(Err(whole("nas")), clean("nas"));
        assert_eq!(Err(never("localhost", "this computer itself")), clean("localhost"));
        assert_eq!(Some(never("a.localhost", "this computer itself")), refusal("a.localhost"));
        let zone = "1.0.0.10.in-addr.arpa";
        assert_eq!(Some(never(zone, "a lookup of an address, not a website")), refusal(zone));
        // A paste is read whole or refused whole: a long one is never cut into another address.
        let long = |n: usize| format!("https://{}@example.com.au", "u".repeat(n));
        assert_eq!(Ok("example.com.au".to_string()), clean(&long(280)));
        assert_eq!(Err("That is too long for an address. Paste the link alone".to_string()), clean(&long(PASTE)));
        // Names a rule can work for in some setup are taken: local and tailnet names, a company's internal ones.
        for ok in [
            "printer.lan",
            "router.home.arpa",
            "x.fritz.box",
            "a.internal",
            "nas.tail1234.ts.net",
            "lan.example",
            "arpa.example",
            "localbank.com",
        ] {
            assert_eq!(None, refusal(ok), "{ok}");
        }
    }

    /// The list of shared endings is whole (its last line counts its rules), and its "*." and "!" rules work.
    #[test]
    fn a_shared_ending_is_refused() {
        let count = include_str!("../assets/shared_suffixes.txt").trim_end().rsplit_once("// RULES: ").unwrap().1;
        assert_eq!(count, SHARED.len().to_string());
        for s in ["co.uk", "gob.mx", "k12.ca.us", "kawasaki.jp", "x.kawasaki.jp", "sch.uk", "x.sch.uk", "x.ck"] {
            assert_eq!(Some(format!("{s} {ENDING}")), refusal(s));
        }
        for own in
            ["city.kawasaki.jp", "www.ck", "y.x.kawasaki.jp", "kawasaki-city.jp", "bbc.co.uk", "github.io", "ts.net"]
        {
            assert_eq!(None, refusal(own), "{own}");
        }
    }

    /// Every character after ASCII a browser takes, inside "a<c>x.com": saved as the browser keeps (K) or maps (M) it,
    /// else refused. The ones it refused (F) are left out: a newer Unicode may take them, as no other website.
    #[test]
    fn every_character_saves_as_the_browser_opens_it() {
        let list = unpacked("idn_every_character.txt.gz");
        let code = |hex: &str| u32::from_str_radix(hex, 16).unwrap();
        // Each character, with the name it is mapped to if it isn't kept.
        let all: Vec<(char, Option<&str>)> = list
            .lines()
            .filter_map(|l| match l.split(' ').collect::<Vec<_>>()[..] {
                ["K", from, to] => Some((code(from)..=code(to), None)),
                ["M", c, name] => Some((code(c)..=code(c), Some(name))),
                _ => None,
            })
            .flat_map(|(range, name)| range.filter_map(char::from_u32).map(move |c| (c, name)))
            .collect();
        let saves = |&(c, mapped): &(char, Option<&str>)| {
            let Ok(name) = clean(&format!("a{c}x.com")) else { return false };
            match mapped {
                None => assert_eq!(format!("a{c}x.com"), quirks::domain_to_unicode(&name), "U+{:04X}", c as u32),
                Some(mapped) => assert_eq!(mapped, name, "U+{:04X}", c as u32),
            }
            true
        };
        // On eight threads: half a minute on one.
        let saved: usize = std::thread::scope(|s| {
            let parts = all.chunks(all.len() / 8 + 1).map(|part| s.spawn(|| part.iter().filter(|c| saves(c)).count()));
            parts.collect::<Vec<_>>().into_iter().map(|t| t.join().unwrap()).sum()
        });
        assert!(saved > 80_000, "only {saved} saved");
    }

    /// Names mixing scripts, directions, marks, digits of three kinds, mapped letters, invisible characters and dots.
    #[test]
    fn mixed_names_save_as_the_browser_opens_them() {
        let escape = Regex::new(r"\\u\{([0-9a-f]+)\}").unwrap();
        let mut saved = 0;
        for line in unpacked("idn_mixes.txt.gz").lines().filter(|l| !l.starts_with('#')) {
            let (text, host) = line.split_once('\t').unwrap();
            let raw = escape.replace_all(text, |c: &regex::Captures| {
                char::from_u32(u32::from_str_radix(&c[1], 16).unwrap()).unwrap().to_string()
            });
            let Ok(name) = clean(&raw) else { continue };
            // Node left two marks in the order they were typed, a host its own standard refuses.
            if host != "!" && quirks::domain_to_ascii(host).is_empty() {
                continue;
            }
            assert_eq!(kept(host), name, "{text}");
            saved += 1;
        }
        assert!(saved > 600, "only {saved} saved");
    }

    /// Seeded mixes of odd pieces: whatever is saved is stable, reads back and names a website; nothing panics.
    #[test]
    fn generated_hostile_addresses() {
        let (a63, b64, u30) = ("a".repeat(63), "b".repeat(64), "ü".repeat(30));
        #[rustfmt::skip]
        let pieces = ["example", "WWW", "www", "Ab", "a", "z9", "0x7f", "0x", "0X1F", "0177", "2130706433", "1", "123", "a-b", "-ab", "ab-", "a--b", "a_b", "☃", "bücher", "BÜCHER",
            "xn--bcher-kva", "XN--BCHER-KVA", "münchen", "a\u{200b}b", "a\u{200d}b", "a\u{202e}b", "\u{feff}a", "a\0b", "a b", "a\tb", "%61", "ex%2Ecom", "😀", "ß", "İstanbul", "ǅ",
            "１２３", "localhost", "local", "lan", "com", "co", "uk", "ﬁ", "a\\b", "\"", "*", "Ⅻ", "e\u{301}", &a63, &b64, &u30, "xn--", "xn--a", "xn--zz-", "xn--9999999999"];
        let dots = [".", ".", ".", "\u{3002}", "\u{ff0e}", "\u{ff61}", "..", ""];
        #[rustfmt::skip]
        let before = ["", "", "", "https://", "HTTP://", "ftp://", "http://user:pass@", "http://u@v@", "*.", ".", " ", "\u{a0}", "\t", "//", "www.", "[", "mailto:", "a://b@", "https:\\\\", "https:/"];
        #[rustfmt::skip]
        let after = ["", "", "", ".", "..", ":443", ":443/path?q=x#y", "/path", "?x=@evil.com", "#x", "\\evil.com", ":", " ", "\n", "\u{3002}", "/@evil.com", "@evil.com", "]:80", "%00", ":0443"];
        let refused = [":abc", ":99999/path", ":65536", ":1x"];
        let rng = &mut StdRng::seed_from_u64(0x10ca);
        let mut saved = 0;
        for i in 0..40_000 {
            let mut raw = before.choose(rng).unwrap().to_string();
            for n in 0..rng.random_range(1..6) {
                raw += if n > 0 { dots.choose(rng).unwrap() } else { "" };
                raw += pieces.choose(rng).unwrap();
            }
            // A port browsers refuse, once in a while: no address at all, unless a backslash ends the host before it.
            let port = refused.choose(rng).filter(|_| i % 6 == 0);
            raw += port.unwrap_or_else(|| after.choose(rng).unwrap());
            let Ok(name) = clean(&raw) else { continue };
            assert!(port.is_none() || raw.contains('\\'), "{raw:?}");
            assert_eq!(Ok(name.clone()), clean(&name), "{raw:?}");
            assert!(is_domain(&name) && kept(&name) == name, "{raw:?} saved as {name}");
            let shown = shown(&name);
            let own = shown.strip_suffix(&format!(" ({name})"));
            assert!(shown == name || clean(own.unwrap()).as_ref() == Ok(&name), "{name} shown as {shown}");
            saved += 1;
        }
        assert!(saved > 5_000, "only {saved} saved");
    }

    /// Names in many scripts are taken in both forms and shown with both: a look-alike never shows alone.
    #[test]
    fn an_international_name_shows_both_forms() {
        #[rustfmt::skip]
        let names = [
            ("カタカナ\u{30fb}テスト.jp", "xn--lcka6bwa0bnl60b.jp"),
            ("ひらがな\u{30fb}カタカナ.jp", "xn--v8j0cwa6gzha3lrdrv.jp"),
            ("漢字\u{30fb}かな.jp", "xn--u8j2c8vg31l3xu.jp"),
            ("コーヒー.jp", "xn--tck2c4fb.jp"),
            ("日本語.jp", "xn--wgv71a119e.jp"),
            ("東京大学.jp", "xn--1lq68wkwbj6u.jp"),
            ("中文.网", "xn--fiq228c.xn--ur0a"),
            ("北京大学.中国", "xn--1lq90ic7fzpc.xn--fiqs8s"),
            ("도메인.한국", "xn--hq1bm8jm9l.xn--3e0b707e"),
            ("한국인터넷진흥원.한국", "xn--3e0bx5e6xzftae3gxzpskhile.xn--3e0b707e"),
            ("موقع.وزارة-الاتصالات.مصر", "xn--4gbrim.xn----ymcbaaajlc6dj7bxne2c.xn--wgbh1c"),
            ("مثال.السعودية", "xn--mgbh0fb.xn--mgberp4a5d4ar"),
            ("דוגמה.ישראל", "xn--6dbbec0c.xn--4dbrk0ce"),
            ("תשפ\u{5f4}ב.co.il", "xn--5db1bod6c.co.il"),
            ("उद\u{93e}हरण.भ\u{93e}रत", "xn--p1b6ci4b4b3a.xn--h2brj9c"),
            ("ต\u{e31}วอย\u{e48}าง.ไทย", "xn--72c1a1bt4awk9o.xn--o3cw4h"),
            ("col\u{b7}legi.cat", "xn--collegi-xma.cat"),
            ("ελ\u{375}λάδα.gr", "xn--wva4ipalc0bb.gr"),
            ("пример.рф", "xn--e1afmkfd.xn--p1ai"),
        ];
        for (own, ascii) in names {
            assert_eq!(Some(ascii.to_string()), taken(own));
            assert_eq!(Some(ascii.to_string()), taken(ascii));
            assert_eq!(format!("{own} ({ascii})"), shown(ascii));
        }
        assert_eq!("аpple.example (xn--pple-43d.example)", shown("xn--pple-43d.example"));
        // Labels that decode to nothing stay as they are.
        for n in ["example.com", "xn--a.com", "xn--zz-.com", "xn--9999999999.com"] {
            assert_eq!(n, shown(n));
        }
    }
}
