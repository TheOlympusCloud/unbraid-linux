//! Websites with a route of their own ([`Setup::sites`]): how an address is written, which names can have a rule, and
//! whether a website's rule applies now.

use crate::compiler::{LOCAL_NAMES, NbNames, ipv4, is_domain, official_ts, ts_domains};
use crate::dns_rules::{Rules, ending, record};
use crate::model::{BLOCK, Setup};
use indexmap::{IndexMap, IndexSet};
use regex::Regex;
use std::collections::{HashMap, HashSet};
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

/// The last label of every ending on that list ("com", "bank"), on one line of its own.
static ONE_LABEL: LazyLock<HashSet<&str>> = LazyLock::new(|| {
    let list = include_str!("../assets/shared_suffixes.txt").lines();
    list.filter_map(|l| l.strip_prefix("// ONE LABEL: ")).flat_map(|l| l.split(' ')).collect()
});

/// Whether `name` is an ending of the internet's own, one label or more ("com", "co.uk").
pub(crate) fn shares(name: &str) -> bool {
    if name.contains('.') { shared(name) } else { ONE_LABEL.contains(name) }
}

/// `name` is an ending many websites share, or holds a whole level of them ("*.kawasaki.jp" for kawasaki.jp).
pub(crate) fn shared(name: &str) -> bool {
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

/// The domains `s` sends through the tailnet or a route of their own, and who carries each.
pub fn carried(s: &Setup) -> HashMap<&str, String> {
    let mut carried = HashMap::new();
    for d in s.home.domains.iter().filter(|_| s.home.tailscale) {
        carried.insert(d.as_str(), "Tailscale carries this name (Home subnets and domains)".to_string());
    }
    for r in s.with_destinations() {
        for d in r.destinations.iter().filter(|d| ipv4(d).is_none()) {
            carried.entry(d).or_insert_with(|| format!("{} carries this name (Domains and networks)", r.name()));
        }
    }
    carried
}

/// What answers or carries names before any website's rule does, in one setup.
pub struct Answered<'a> {
    s: &'a Setup,
    carried: HashMap<&'a str, String>,
    tailnet: Vec<String>,
    netbird: NbNames,
    rules: Rules,
}

impl<'a> Answered<'a> {
    /// `reported`: the tailnet's domain as Tailscale gave it, which a Headscale tailnet's own names need.
    pub fn new(s: &'a Setup, reported: Option<&str>) -> Self {
        let tailnet = if s.home.tailscale { ts_domains(&s.home, reported) } else { vec![] };
        Answered {
            s,
            carried: carried(s),
            tailnet,
            netbird: NbNames::new(s),
            rules: Rules::new(s, reported, &IndexSet::new()),
        }
    }

    /// Why the rule of website `name`, set to route `id`, doesn't apply now: something else carries that very name or
    /// answers its lookup first, so that no connection carries it. None when it applies.
    pub fn why(&self, name: &str, id: &str) -> Option<String> {
        if let Some(why) = self.carried.get(name) {
            return Some(why.clone());
        }
        // A block refuses the lookup before anyone answers it.
        if id == BLOCK {
            return None;
        }
        if self.tailnet.iter().any(|d| under(name, d)) {
            let who = if official_ts(&self.s.home) {
                "Tailscale answers ts.net names"
            } else {
                "your tailnet answers this name"
            };
            return Some(format!("{who} while Reach your tailnet is on"));
        }
        if self.netbird.answers(name) {
            return Some("NetBird answers this name while Reach your NetBird network is on".into());
        }
        // One of NetBird's records answers that name alone: the names under it keep the website's rule.
        if let Some(r) = self.rules.answer(name).filter(|r| !record(&r.rule) || r.rule.names.starts_with("*.")) {
            return Some(format!("a DNS rule answers this name (names ending in {})", ending(&r.rule.names)));
        }
        (self.s.prefs.lan && LOCAL_NAMES.iter().any(|d| under(name, d)))
            .then(|| "your network answers this name while Local network bypasses the VPN is on".into())
    }

    /// What a person reads of the rule of `name`, set to route `id`: why it doesn't apply ([`Answered::why`]), or that it
    /// applies only to the names under it, as one of NetBird's records answers that very name.
    pub fn off(&self, name: &str, id: &str) -> Option<String> {
        self.why(name, id).or_else(|| {
            let r = self.rules.answer(name).filter(|r| id != BLOCK && record(&r.rule))?;
            Some(if r.placed {
                "NetBird answers this name itself while Reach your NetBird network is on, so only the names under it \
                 take the route"
                    .into()
            } else {
                "this name is refused until you sign in to NetBird again. Only the names under it take the route".into()
            })
        })
    }
}

/// The websites of `s` whose rule applies now ([`Answered`]), and their routes.
pub fn applied<'a>(s: &'a Setup, reported: Option<&str>) -> IndexMap<&'a str, &'a str> {
    if s.sites.is_empty() {
        return IndexMap::new();
    }
    let answered = Answered::new(s, reported);
    let sites = s.sites.iter().map(|(name, id)| (name.as_str(), id.as_str()));
    sites.filter(|(name, id)| answered.why(name, id).is_none()).collect()
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::compiler::Input;
    use crate::compiler::tests::{forti, has, input, pairs, raw, strings, strs};
    use crate::model::{DIRECT, DnsRule, Filter, Home, Location, Prefs, Route};
    use rand::prelude::*;
    use serde_json::Value;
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

    // ---- where the compiled config sends things ----------------------------------------------------------------------

    /// One lookup or connection, as the engine's rules see it.
    #[derive(Clone, Copy)]
    pub(crate) struct Asked<'a> {
        /// The program behind it; "" = the engine knows none.
        pub app: &'a str,
        pub name: Option<&'a str>,
        /// The record type looked up, or the network of a connection.
        pub kind: &'a str,
        pub ip: &'a str,
    }

    /// What a DNS rule's own server says to a lookup of an address.
    #[derive(Clone, Copy, PartialEq)]
    pub(crate) enum Says {
        Address,
        /// This address.
        At(&'static str),
        /// No such name, no address, or an error.
        NoAddress,
        /// Nothing: its tunnel is down, or it can't be reached.
        Nothing,
    }

    /// Whether rule `r` matches `a`: all its fields do. One this doesn't know fails the test. `said`: the answer an
    /// earlier rule got.
    fn matches(r: &Value, a: Asked, said: Says) -> bool {
        // Beside `match_response` a rule reads the answer's address, not the connection's.
        let address = match said {
            Says::At(ip) if r["match_response"] == true => Some(ip),
            _ if r["match_response"] == true => None,
            _ => Some(a.ip),
        };
        let list = |v: &Value| v.as_array().map_or_else(|| vec![v.as_str().unwrap().into()], |_| strings(v));
        let hit = r.as_object().unwrap().iter().all(|(k, v)| match k.as_str() {
            "rules" => {
                let mut parts = v.as_array().unwrap().iter().map(|p| matches(p, a, said));
                if r["mode"] == "and" { parts.all(|m| m) } else { parts.any(|m| m) }
            }
            // One that starts with a dot leaves its own name out.
            "domain_suffix" => a
                .name
                .is_some_and(|n| list(v).iter().any(|s| if s.starts_with('.') { n.ends_with(s) } else { under(n, s) })),
            "package_name" => has(v, a.app),
            "package_name_regex" => !a.app.is_empty(),
            "query_type" => has(v, a.kind),
            "network" => *v == a.kind,
            "inbound" => list(v).iter().any(|i| i == "tun"),
            "domain" => a.name.is_some_and(|n| list(v).iter().any(|d| d == n)),
            "ip_cidr" => address.is_some_and(|ip| {
                list(v).iter().any(|c| {
                    let ((net, len), (ip, _)) = (ipv4(c).unwrap(), ipv4(ip).unwrap());
                    (net ^ ip) >> (32 - len) == 0
                })
            }),
            "match_response" => said != Says::Nothing,
            "ip_accept_any" => matches!(said, Says::Address | Says::At(_)),
            // The names a network of this computer gives: none here (see linux_pass.rs).
            "auth_user" | "protocol" | "port" | "preferred_by" => false,
            "type"
            | "mode"
            | "invert"
            | "action"
            | "server"
            | "outbound"
            | "no_drop"
            | "rcode"
            | "rewrite_ttl"
            | "strategy"
            | "disable_cache"
            | "disable_optimistic_cache" => true,
            other => panic!("a field this can't read: {other}"),
        });
        hit != (r["invert"] == true)
    }

    /// A setup compiled for Linux's way (no app left out), read as the engine reads it: the first rule that matches.
    pub(crate) struct Compiled(pub Value);

    impl Compiled {
        pub fn of(s: &Setup, reported: Option<&str>, blocked: &[&str]) -> Compiled {
            let mut i = input(s);
            (i.lockdown, i.ts_suffix) = (true, reported.map(String::from));
            i.blocked = blocked.iter().map(|b| b.to_string()).collect();
            Compiled(serde_json::from_str(&raw(&i)).unwrap())
        }

        pub fn new(s: &Setup) -> Compiled {
            Compiled::of(s, None, &[])
        }

        /// Who answers `app`'s lookup of `name`: a server's tag, "reject", or "empty". A DNS rule's server that says
        /// something first comes before it: "dns-rule-0 > fake".
        pub fn lookup(&self, app: &str, name: &str, kind: &str) -> String {
            self.asked(app, name, kind, Says::Address)
        }

        /// [`Compiled::lookup`] with what a DNS rule's server says.
        pub fn asked(&self, app: &str, name: &str, kind: &str, says: Says) -> String {
            let asked = Asked { app, name: Some(name), kind, ip: "0.0.0.0" };
            let (mut said, mut trail) = (Says::Nothing, String::new());
            for r in self.0["dns"]["rules"].as_array().unwrap() {
                let to = match r["action"].as_str() {
                    _ if !matches(r, asked, said) => continue,
                    Some("evaluate") => {
                        trail += &format!("{} > ", r["server"].as_str().unwrap());
                        said = says;
                        continue;
                    }
                    None => r["server"].as_str().unwrap(),
                    Some("predefined") => "empty",
                    Some(action) => action,
                };
                return trail + to;
            }
            trail + self.0["dns"]["final"].as_str().unwrap()
        }

        /// Where a connection goes: an outbound's tag, or "reject". `real`: what the engine finds for a stand-in's name.
        pub fn dial(&self, mut a: Asked, real: &'static str) -> String {
            for r in self.0["route"]["rules"].as_array().unwrap() {
                match r["action"].as_str() {
                    _ if !matches(r, a, Says::Nothing) => {}
                    None => return r["outbound"].as_str().unwrap().into(),
                    Some("resolve") if a.name.is_some() => a.ip = real,
                    Some("resolve") => {}
                    Some(action) => return action.into(),
                }
            }
            self.0["route"]["final"].as_str().unwrap().into()
        }

        /// Where `app`'s connection to `name` goes; "none": its lookup was refused, so there is none.
        pub fn go(&self, app: &str, name: &str) -> String {
            self.go_to(app, name, "93.184.215.14")
        }

        /// [`Compiled::go`] to a name whose address is `real`.
        pub fn go_to(&self, app: &str, name: &str, real: &'static str) -> String {
            let asked = Asked { app, name: Some(name), kind: "tcp", ip: "198.18.0.5" };
            match self.lookup(app, name, "A").as_str() {
                "reject" => "none".into(),
                // Only a stand-in address carries the name.
                by if by.ends_with("fake") => self.dial(asked, real),
                "dns-tailnet" => self.dial(Asked { name: None, ip: "100.100.1.1", ..asked }, ""),
                _ => self.dial(Asked { name: None, ip: "192.168.1.20", ..asked }, ""),
            }
        }
    }

    fn italy() -> Route {
        Route::new("it", Location::country("nord", 106, "IT", "Italy"))
    }

    fn us() -> Route {
        Route::new("us", Location::country("nord", 228, "US", "United States"))
    }

    /// A work FortiGate that carries `domains`.
    fn work(domains: &[&str]) -> Route {
        Route { forti: Some(forti()), destinations: strs(domains), ..Route::new("fg", Location::default()) }
    }

    /// Direct by default, no local network rule, Italy, the US and a FortiGate that carries `domains` listed.
    fn base(domains: &[&str], sites: &[(&str, &str)]) -> Setup {
        Setup {
            routes: vec![italy(), us(), work(domains)],
            default_route: DIRECT.into(),
            added: strs(&["fg"]),
            sites: pairs(sites),
            prefs: Prefs { lan: false, ..Prefs::default() },
            ..Setup::default()
        }
    }

    fn why(s: &Setup, name: &str, reported: Option<&str>) -> Option<String> {
        Answered::new(s, reported).why(name, &s.sites[name])
    }

    const TAILNET: Option<&str> = Some("Tailscale answers ts.net names while Reach your tailnet is on");
    const OWN_TAILNET: Option<&str> = Some("your tailnet answers this name while Reach your tailnet is on");
    const LAN: Option<&str> = Some("your network answers this name while Local network bypasses the VPN is on");

    /// A website goes its own way whichever app opens it, one on a route of its own included; its other lookups go to its
    /// exit, and those that can carry a real address are answered empty.
    #[test]
    fn a_websites_route_beats_its_apps() {
        let sites = [("example.com", "it"), ("api.example.com", "us"), ("bank.example", DIRECT)];
        let s =
            Setup { default_route: "us".into(), apps: pairs(&[("mail", "it"), ("chat", DIRECT)]), ..base(&[], &sites) };
        assert_eq!(vec!["it", "us"], s.active_routes().iter().map(|r| r.id.as_str()).collect::<Vec<_>>());
        let c = Compiled::new(&s);
        for app in ["mail", "chat", "other", ""] {
            assert_eq!("r-it", c.go(app, "example.com"));
            assert_eq!("r-it", c.go(app, "www.example.com"));
            assert_eq!("r-us", c.go(app, "v2.api.example.com"), "the name under it has its own");
            assert_eq!("direct", c.go(app, "bank.example"));
            for (name, dns) in [("example.com", "dns-r-it"), ("api.example.com", "dns-r-us"), ("bank.example", "local")]
            {
                assert_eq!(["empty", "empty", dns], ["HTTPS", "SVCB", "TXT"].map(|kind| c.lookup(app, name, kind)));
            }
        }
        // Not a name that only ends the same: that one goes with its app.
        assert_eq!(["r-it", "direct", "r-us"], ["mail", "chat", "other"].map(|app| c.go(app, "notexample.com")));
        assert_eq!("dns-r-it", c.lookup("mail", "example.org", "HTTPS"));
        // A website that turns out to be on the local network or at home is reached there, as with an app's route.
        let home = Home { tailscale: true, subnets: strs(&["192.168.7.0/24"]), ..Home::default() };
        let c = Compiled::new(&Setup { prefs: Prefs::default(), home, ..s });
        let site = Asked { app: "mail", name: Some("example.com"), kind: "tcp", ip: "198.18.0.5" };
        assert_eq!(["direct", "home-ts"], ["192.168.1.9", "192.168.7.9"].map(|ip| c.dial(site, ip)));
    }

    /// Without a tunnel, or on a route that is gone, a website is refused: never sent on with its app or the default.
    #[test]
    fn a_website_without_a_tunnel_is_refused() {
        let s = base(&[], &[("example.com", "it")]);
        let gone = Setup { routes: vec![us()], ..s.clone() };
        assert_eq!(vec!["example.com"], gone.sites_on_missing());
        for c in [Compiled::of(&s, None, &["it"]), Compiled::new(&gone)] {
            assert_eq!("reject", c.go("mail", "www.example.com"));
            assert_eq!(["reject", "reject"], ["HTTPS", "TXT"].map(|kind| c.lookup("mail", "example.com", kind)));
        }
    }

    /// A website on a Tailscale exit that is itself a sign-in page goes Direct while Tailscale waits for the sign-in.
    #[test]
    fn a_website_on_a_tailscale_exit_leaves_the_sign_in_pages_out() {
        let ts = Route { ts_exit: Some("100.64.0.9".into()), ..Route::new("ts", Location::default()) };
        let s = Setup { routes: vec![ts], ..base(&[], &[("tailscale.com", "ts"), ("example.com", "ts")]) };
        let go = |login: bool, name: &str| {
            let i = Input { lockdown: true, ts_login_pending: login, ..input(&s) };
            Compiled(serde_json::from_str(&raw(&i)).unwrap()).go("mail", name)
        };
        assert_eq!(["direct", "home-ts"], ["login.tailscale.com", "example.com"].map(|name| go(true, name)));
        assert_eq!("home-ts", go(false, "login.tailscale.com"));
    }

    /// A blocked website resolves for no one, on any name under it but one with a route or Direct of its own: the most
    /// specific rule wins, Block included.
    #[test]
    fn the_most_specific_website_wins() {
        let c = Compiled::new(&base(
            &[],
            &[
                ("example.com", BLOCK),
                ("api.example.com", "it"),
                ("ads.api.example.com", BLOCK),
                ("cdn.example.com", DIRECT),
            ],
        ));
        for (name, goes) in [
            ("example.com", "none"),
            ("www.example.com", "none"),
            ("api.example.com", "r-it"),
            ("v2.api.example.com", "r-it"),
            ("ads.api.example.com", "none"),
            ("x.ads.api.example.com", "none"),
            ("cdn.example.com", "direct"),
            ("notexample.com", "direct"),
        ] {
            assert_eq!(goes, c.go("mail", name), "{name}");
            // Nor by an address handed out for the name before.
            let kept = c.dial(Asked { app: "mail", name: Some(name), kind: "tcp", ip: "198.18.0.5" }, "93.184.215.14");
            assert_eq!(if goes == "none" { "reject" } else { goes }, kept, "{name}");
        }
        assert_eq!("reject", c.lookup("mail", "www.example.com", "HTTPS"));
    }

    /// A blocked website stays blocked whatever would answer its name: the local network or the tailnet.
    #[test]
    fn a_block_comes_before_everyone_who_answers_names() {
        let names = ["x.fritz.box", "nas.tail1.ts.net", "box.corp.example"];
        let headscale = Home {
            tailscale: true,
            ts_control_url: Some("https://hs.example.org".into()),
            ts_suffix_allowed: Some("corp.example".into()),
            ..Home::default()
        };
        let tailnet = Home { tailscale: true, ..Home::default() };
        for (home, reported) in [(tailnet, Some("tail1.ts.net")), (headscale, Some("corp.example"))] {
            let s = Setup { home, prefs: Prefs::default(), ..base(&[], &names.map(|n| (n, BLOCK))) };
            let c = Compiled::of(&s, reported, &[]);
            for n in names {
                assert_eq!(["none", "none"], [n.to_string(), format!("a.{n}")].map(|n| c.go("mail", &n)));
                assert_eq!(None, why(&s, n, reported));
            }
        }
    }

    /// A website that a DNS rule answers under a blocked one can itself have a blocked website under it.
    #[test]
    fn nested_website_rules_keep_their_order() {
        let sites = [("example.org", BLOCK), ("home.example.org", DIRECT), ("ads.home.example.org", BLOCK)];
        let rule = DnsRule { names: "home.example.org".into(), server: "100.64.0.1".into(), via: "ts".into() };
        let s = Setup {
            home: Home { tailscale: true, ..Home::default() },
            prefs: Prefs { dns_rules: vec![rule], ..Prefs::default() },
            ..base(&[], &sites)
        };
        let c = Compiled::of(&s, None, &[]);
        for (name, goes) in [
            ("example.org", "none"),
            ("www.example.org", "none"),
            ("box.home.example.org", "home-ts"),
            ("ads.home.example.org", "none"),
            ("x.ads.home.example.org", "none"),
        ] {
            assert_eq!(goes, c.go_to("mail", name, "100.64.0.9"), "{name}");
        }
    }

    /// A route for a name the local network or the tailnet answers first doesn't apply, exactly while it does, and the
    /// reason says so; its route stays connected. The website above such a name leaves it to them.
    #[test]
    fn a_name_answered_earlier_does_not_apply() {
        let headscale = Home {
            tailscale: true,
            ts_control_url: Some("https://hs.example.org".into()),
            ts_suffix_allowed: Some("corp.example".into()),
            ..Home::default()
        };
        let tailnet = Home { tailscale: true, ..Home::default() };
        let lan = |on: bool| Prefs { lan: on, ..Prefs::default() };
        let hs = Some("corp.example");
        for (name, home, lan, reported, reason, goes) in [
            ("x.fritz.box", Home::default(), lan(true), None, LAN, "direct"),
            ("x.fritz.box", Home::default(), lan(false), None, None, "r-it"),
            ("nas.tail1.ts.net", tailnet.clone(), lan(false), None, TAILNET, "home-ts"),
            ("nas.tail1.ts.net", Home::default(), lan(false), None, None, "r-it"),
            ("nas.tail1.ts.net", headscale.clone(), lan(false), hs, None, "r-it"),
            ("box.corp.example", headscale.clone(), lan(false), hs, OWN_TAILNET, "home-ts"),
            ("box.corp.example", headscale.clone(), lan(false), None, None, "r-it"),
            ("box.corp.example", headscale.clone(), lan(false), Some("other.example"), None, "r-it"),
        ] {
            let s = Setup { home, prefs: lan, ..base(&[], &[(name, "it")]) };
            assert_eq!(reason.map(String::from), why(&s, name, reported), "{name}");
            assert_eq!(reason.is_none(), applied(&s, reported).contains_key(name), "{name}");
            assert_eq!(goes, Compiled::of(&s, reported, &[]).go("mail", name), "{name}");
            assert!(s.active_routes().iter().any(|r| r.id == "it"));
        }
        // Under a blocked website they still answer it, and a block under it again still holds.
        for (parent, name, home, lan, goes) in [
            ("fritz.box", "nas.fritz.box", Home::default(), lan(true), "direct"),
            ("corp.example", "box.corp.example", headscale.clone(), lan(false), "home-ts"),
        ] {
            let ads = format!("ads.{name}");
            for to in ["it", DIRECT] {
                let sites = [(parent, BLOCK), (name, to), (ads.as_str(), BLOCK)];
                let s = Setup { home: home.clone(), prefs: lan.clone(), ..base(&[], &sites) };
                let c = Compiled::of(&s, hs, &[]);
                assert!(why(&s, name, hs).is_some());
                assert_eq!([goes, "none", "none"], [name, &ads, parent].map(|n| c.go("mail", n)), "{name} on {to}");
            }
        }
        let above = Setup { home: headscale, ..base(&[], &[("example", "it")]) };
        let c = Compiled::of(&above, hs, &[]);
        assert_eq!(["home-ts", "r-it"], ["box.corp.example", "www.example"].map(|n| c.go("mail", n)));
    }

    /// The same name in both lists: Domains and networks wins, Block included, and the website says which route carries
    /// it. Where neither applies the other does.
    #[test]
    fn a_routes_own_domain_beats_the_same_website() {
        for id in ["it", DIRECT, BLOCK] {
            let s = base(&["corp.example.com"], &[("corp.example.com", id)]);
            assert_eq!(Some("Work carries this name (Domains and networks)".into()), why(&s, "corp.example.com", None));
            assert!(applied(&s, None).is_empty());
            assert_eq!("r-fg", Compiled::new(&s).go("mail", "git.corp.example.com"), "{id}");
            // The FortiGate has no tunnel: refused, never sent the website's way.
            let down = Compiled::of(&s, None, &["fg"]);
            assert_eq!("reject", down.go("mail", "corp.example.com"), "{id}");
            // A profile that doesn't list the FortiGate: the website applies.
            let unlisted = Setup { added: vec![], ..s };
            assert_eq!(None, why(&unlisted, "corp.example.com", None));
            assert_ne!("r-fg", Compiled::new(&unlisted).go("mail", "corp.example.com"), "{id}");
        }
        let home = Home { tailscale: true, domains: strs(&["corp.example.com"]), ..Home::default() };
        let s = Setup { home, ..base(&[], &[("corp.example.com", "it")]) };
        assert_eq!(
            Some("Tailscale carries this name (Home subnets and domains)".into()),
            why(&s, "corp.example.com", None)
        );
        assert_eq!("home-ts", Compiled::new(&s).go("mail", "corp.example.com"));
    }

    /// A more specific name wins either way round, on a FortiGate and on the tailnet, over Block and under it; the
    /// networks of a route are untouched by any website.
    #[test]
    fn the_more_specific_of_a_domain_and_a_website_wins() {
        let home = Home { tailscale: true, domains: strs(&["lab.example.org"]), ..Home::default() };
        let s = Setup {
            home,
            ..base(
                &["git.corp.example.com", "example.net", "10.20.0.0/16"],
                &[
                    ("corp.example.com", BLOCK),
                    ("example.com", "it"),
                    ("www.example.net", "it"),
                    ("ads.example.net", BLOCK),
                    ("example.org", BLOCK),
                    ("wiki.lab.example.org", DIRECT),
                ],
            )
        };
        let c = Compiled::new(&s);
        for (name, goes) in [
            ("git.corp.example.com", "r-fg"), // a route's domain under a blocked website still works
            ("ci.git.corp.example.com", "r-fg"),
            ("corp.example.com", "none"),
            ("www.corp.example.com", "none"),
            ("www.example.com", "r-it"),
            ("example.net", "r-fg"),
            ("www.example.net", "r-it"), // a website under a route's domain goes its own way
            ("ads.example.net", "none"),
            ("lab.example.org", "home-ts"),
            ("wiki.lab.example.org", "direct"),
            ("example.org", "none"),
        ] {
            assert_eq!(goes, c.go("mail", name), "{name}");
        }
        for name in ["git.corp.example.com", "example.net", "www.example.net", "lab.example.org"] {
            assert_eq!(["empty", "empty"], ["HTTPS", "SVCB"].map(|kind| c.lookup("mail", name, kind)), "{name}");
        }
        assert_eq!("dns-oc-r-fg", c.lookup("mail", "git.corp.example.com", "TXT"));
        let network = |app| c.dial(Asked { app, name: None, kind: "tcp", ip: "10.20.1.1" }, "");
        assert_eq!(["r-fg", "r-fg"], ["mail", ""].map(network));
        // A website whose address turns out to be in a route's network goes through that route, as an app's does.
        let site = Asked { app: "mail", name: Some("www.example.com"), kind: "tcp", ip: "198.18.0.5" };
        assert_eq!("r-fg", c.dial(site, "10.20.1.1"));
    }

    /// A blocked app gets nothing: no name of its own, no route, website, home or local network. Nor does what can't be
    /// told apart from it, pings and connections without a known program, while everyone else goes on as before.
    #[test]
    fn a_blocked_app_goes_nowhere() {
        let home = Home { tailscale: true, ..Home::default() };
        let apps = pairs(&[("mail", BLOCK), ("chat", "us")]);
        let s = Setup {
            home,
            apps,
            prefs: Prefs::default(),
            ..base(&["corp.example.com", "10.20.0.0/16"], &[("example.com", "it")])
        };
        let c = Compiled::new(&s);
        for name in ["example.com", "corp.example.com", "example.org", "nas.lan", "nas.tail1.ts.net"] {
            assert_eq!(
                ["reject", "none"].map(String::from),
                [c.lookup("mail", name, "TXT"), c.go("mail", name)],
                "{name}"
            );
            // systemd-resolved asked for it, so it has an address all the same: refused when it is used.
            assert_eq!(
                "reject",
                c.dial(Asked { app: "mail", name: Some(name), kind: "tcp", ip: "198.18.0.5" }, "9.9.9.9")
            );
        }
        let to = |app, kind, ip| c.dial(Asked { app, name: None, kind, ip }, "");
        for ip in ["93.184.215.14", "192.168.1.20", "100.100.1.1", "10.20.1.1"] {
            assert_eq!(["reject"; 3], ["tcp", "udp", "icmp"].map(|kind| to("mail", kind, ip)), "{ip}");
            assert_eq!(["reject"; 3], ["tcp", "udp", "icmp"].map(|kind| to("", kind, ip)), "{ip}");
        }
        assert_eq!(["r-us", "direct"], ["chat", "other"].map(|app| to(app, "tcp", "93.184.215.14")));
        assert_eq!(["r-it", "r-fg"], ["example.com", "corp.example.com"].map(|name| c.go("chat", name)));
        assert_eq!(["direct", "direct"], ["nas.lan", "printer.local"].map(|name| c.go("other", name)));
        // With only Direct and Block there is still something to run.
        assert!(
            !Setup { home: Home::default(), sites: pairs(&[]), apps: pairs(&[("mail", BLOCK)]), ..s }
                .direct_only(false, false)
        );
    }

    /// Block is a choice, not a route: it needs no tunnel, isn't a route that is gone, and can't be a default.
    #[test]
    fn block_is_a_choice_not_a_route() {
        let s = Setup { apps: pairs(&[("mail", BLOCK)]), ..base(&[], &[("example.com", BLOCK)]) };
        assert!(s.apps_on_missing().is_empty() && s.sites_on_missing().is_empty() && s.active_routes().is_empty());
        assert_eq!("Block", s.route_name(BLOCK));
        assert!(Setup { default_route: BLOCK.into(), ..s }.default_missing());
    }

    /// A name that asks for the filter: a Direct website asks it when any Direct app does, a routed one when routes do.
    #[test]
    fn a_website_asks_the_filter_as_its_exit_does() {
        let filter = |direct_apps: bool, routes: bool| Filter {
            id: Some("quad9".into()),
            direct_apps,
            routes,
            ..Filter::default()
        };
        let lookup = |f: Filter, name: &str| {
            let s = base(&[], &[("bank.example", DIRECT), ("example.com", "it")]);
            let s = Setup { apps: pairs(&[("mail", DIRECT)]), prefs: Prefs { filter: f, ..s.prefs.clone() }, ..s };
            Compiled::new(&s).lookup("other", name, "TXT")
        };
        assert_eq!(["dns-filter", "local"], [true, false].map(|on| lookup(filter(on, false), "bank.example")));
        assert_eq!("dns-r-it", lookup(filter(false, true), "example.com"));
    }

    /// 5,000 websites with every other one blocked, each with one under it that isn't.
    #[test]
    fn a_full_profile_compiles() {
        let names: Vec<String> =
            (0..MAX / 2).flat_map(|i| [format!("s{i}.example"), format!("a.s{i}.example")]).collect();
        let sites =
            names.iter().enumerate().map(|(i, n)| (n.clone(), if i % 2 == 0 { BLOCK } else { "it" }.to_string()));
        let s = Setup { sites: sites.collect(), ..base(&[], &[]) };
        let c = Compiled::new(&s);
        assert_eq!(["none", "r-it"], ["www.s7.example", "x.a.s7.example"].map(|n| c.go("mail", n)));
    }
}
