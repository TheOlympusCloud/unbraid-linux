//! About & support, Legal and the licences: what the app is, what it is built with, and every notice in full.

use super::*;
use crate::TITLE;
use std::sync::LazyLock;

/// This port's own source: the code this build is made from, as the GPL asks.
const SOURCE: &str = "https://github.com/TheOlympusCloud/unbraid-linux";
/// This port's privacy policy, beside its source.
pub const PRIVACY: &str = "https://github.com/TheOlympusCloud/unbraid-linux/blob/main/PRIVACY.md";
const GPL: &str = "https://www.gnu.org/licenses/gpl-3.0.html";

/// What the app re-uses, by name, licence and holder; the full texts are `notices.txt`.
const CREDITS: [(&str, &str); 18] = [
    ("sing-box 1.14.7", "GPL-3.0-or-later · nekohasekai (SagerNet). The engine (its Linux daemon), with patches"),
    ("Tailscale", "BSD-3-Clause · Tailscale Inc. and contributors"),
    ("NetBird", "BSD-3-Clause · NetBird GmbH & AUTHORS"),
    ("wireguard-go", "MIT · WireGuard LLC"),
    ("gVisor", "Apache-2.0 · The gVisor Authors"),
    ("Go and about 180 more modules", "BSD, MIT, Apache-2.0, ISC and MPL-2.0, each listed in the full texts"),
    ("Rust standard library", "Apache-2.0 or MIT · The Rust Project Developers"),
    ("About 350 more Rust crates", "MIT, Apache-2.0, Unicode-3.0, Zlib, BSD and ISC, each listed in the full texts"),
    ("Slint", "GPL-3.0 · SixtyFPS GmbH. Draws the app"),
    (
        "tokio, tonic, prost",
        "MIT and Apache-2.0 · Tokio Contributors, gRPC authors, Dan Burkert and others. The app's line to its engine",
    ),
    (
        "rustls, ring",
        "Apache-2.0, ISC and MIT · Joseph Birr-Pixton, Brian Smith and the BoringSSL authors. Secures the app's connections",
    ),
    ("rusqlite", "MIT · The rusqlite developers. Keeps the local statistics (SQLite is public domain)"),
    ("rqrr", "MIT and ISC · Moritz Wanzenböck, Daniel Beer. Reads QR codes at sign-in"),
    ("Material Symbols", "Apache-2.0 · Google"),
    ("Big Shoulders Display, Onest, Martian Mono", "SIL Open Font License 1.1 · their project authors"),
    ("Public Suffix List", "MPL-2.0 · Mozilla and contributors. Says which name endings many websites share"),
    ("gluetun", "MIT · Quentin McGaw. Server lists, and the ExpressVPN profile"),
    ("PIA manual-connections", "MIT · Private Internet Access, Inc."),
];
const MLAB: (&str, &str) = ("Measurement Lab (M-Lab)", "Speed-test servers, used under M-Lab's acceptable use policy");

fn trademarks() -> String {
    format!(
        "NordVPN, Mullvad, Proton VPN, Surfshark, ExpressVPN, Private Internet Access, IVPN, Windscribe, AirVPN, Tailscale, NetBird, WireGuard, \
         Fortinet, FortiGate, FortiClient, \
         sing-box and M-Lab are names or trademarks of their owners, used only to say what {APP} works with. {APP} is independent: none \
         of them made, endorse or support it. Your provider accounts stay under their own terms. \"WireGuard\" and the \"WireGuard\" \
         logo are registered trademarks of Jason A. Donenfeld."
    )
}

/// Every licence in full, as the licences require.
const NOTICES: &str = include_str!("../../../notices.txt");

fn link(title: &str, url: &str) -> Row {
    row(title, url.trim_start_matches("https://")).act(Act::Url, url).end(End::External)
}

pub(super) fn legal_page() -> Vec<Group> {
    let credits = CREDITS.iter().chain([&MLAB]).map(|(name, sub)| row(*name, *sub));
    vec![
        group(
            "",
            vec![
                row("Licence", "GNU GPL v3.0 or later: free to use, share and change. No warranty.")
                    .act(Act::Open, "notices")
                    .icon(Glyph::File)
                    .end(End::Chevron),
                link("Source code", SOURCE),
                link("GNU GPL v3.0", GPL),
                link("Privacy policy", PRIVACY),
            ],
        ),
        Group {
            caption: trademarks(),
            ..group(
                "Built with",
                credits
                    .chain([row("All licence texts", "In full, as the licences require")
                        .act(Act::Open, "notices")
                        .end(End::Chevron)])
                    .collect(),
            )
        },
    ]
}

pub(super) fn about_page(i: &Inputs) -> Vec<Group> {
    // Without a desktop keyring the key is only as safe as the folder it seals: say so, where backups are thought of.
    let key = i.key_file.map(|dir| {
        row(
            "Your logins' key is in a file",
            format!("There was no desktop keyring, so the key that seals your setup is kept beside it, in {dir}. A backup of that folder holds both: keep it private."),
        )
        .icon(Glyph::VpnKey)
    });
    let first = [
        Some(
            row("Take the tour", format!("How {APP} works, in eight stops"))
                .act(Act::Tour, "")
                .icon(Glyph::Routes)
                .end(End::Chevron),
        ),
        Some(row(format!("{TITLE} {VERSION_NAME}"), "sing-box 1.14 · GPL-3.0").icon(Glyph::Info)),
        Some(
            row("Privacy policy", "No analytics, no ads, no account with us").act(Act::Url, PRIVACY).end(End::External),
        ),
        key,
    ];
    vec![
        group("", first.into_iter().flatten().collect()),
        updates_group(i.updates),
        group(
            "Credits",
            vec![
                Row { wordmark: true, ..row(" by Quiet Crafts", "Its design, its features and most of this code are theirs: this Linux version is based on their Android app").act(Act::Url, "https://unbraid.app").end(End::External) },
                row("The Android app's source", "github.com/Quiet-Crafts/unbraid").act(Act::Url, "https://github.com/Quiet-Crafts/unbraid").end(End::External),
            ],
        ),
        Group {
            caption: "A report lists your Linux distribution and desktop, the providers and countries you use, and app counts.".into(),
            ..group(
                "Support",
                vec![
                    row("Free and open source", "Made by one person. A donation helps keep it going.").act(Act::Url, "https://unbraid.app/donate/").end(End::External),
                    row(
                        "Copy a report",
                        match i.copied {
                            None => "For bug reports. No keys, accounts, addresses or app names.",
                            Some(true) => "Copied. Paste it into your bug report.",
                            Some(false) => "Couldn't copy it. Run unbraid report in a terminal instead.",
                        },
                    )
                    .act(Act::Report, ""),
                ],
            )
        },
    ]
}

/// Checking for a newer version: off until the user turns it on.
fn updates_group(u: &UpdateState) -> Group {
    // Only a release GitHub really named says what is newest; otherwise just the installed version.
    let known = match u.newer() {
        Some(r) => row("Updates", format!("Version {r} is out")).act(Act::Url, updates::DOWNLOAD).end(End::External),
        None if u.answered() => row("Updates", "You have the latest version"),
        None => row("Updates", format!("Version {}", updates::INSTALLED)),
    };
    let check = row(
        "Check for updates",
        "About once a day, asks GitHub for the newest version number, and again an hour after a check that failed",
    )
    .act(Act::Updates, "")
    .switch(u.enabled);
    Group {
        caption: format!(
            "The check sends only {APP}'s name and version. It uses your normal connection, not your VPN, so GitHub sees your own IP address."
        ),
        ..group("", u.enabled.then_some(known).into_iter().chain([check]).collect())
    }
}

/// Every notice in `notices.txt`, its title then its paragraphs, reflowed to the page.
pub(super) fn notices() -> Vec<Licence> {
    static ALL: LazyLock<Vec<Licence>> = LazyLock::new(|| {
        let line = |title: &str, text: &str| Licence { title: title.into(), text: text.into() };
        NOTICES
            .split("\n=== ")
            .flat_map(|n| {
                let n = n.strip_prefix("=== ").unwrap_or(n);
                let (title, text) = n.split_once('\n').unwrap_or((n, ""));
                let paragraphs: Vec<Licence> = reflow(text.trim())
                    .split("\n\n")
                    .map(str::trim_end)
                    .filter(|p| !p.trim().is_empty())
                    .map(|p| line("", p))
                    .collect();
                std::iter::once(line(title, "")).chain(paragraphs)
            })
            .collect()
    });
    ALL.clone()
}

/// Licence files are hard-wrapped near 80 columns: a single line break inside a paragraph becomes a space, with the
/// spaces around it; a blank line stays, and so does a break before a list item ("* ", "- ", "• ", "1. ", "2) ", "(a) ").
pub fn reflow(text: &str) -> String {
    let c: Vec<char> = text.chars().collect();
    let mut out = String::with_capacity(text.len());
    let (mut from, mut j) = (0, 0);
    while j < c.len() {
        if c[j] == '\n' && (j == 0 || c[j - 1] != '\n') && !keeps_break(&c[j + 1..]) {
            let mut start = j;
            while start > from && matches!(c[start - 1], ' ' | '\t') {
                start -= 1;
            }
            out.extend(&c[from..start]);
            out.push(' ');
            j += 1;
            while j < c.len() && matches!(c[j], ' ' | '\t') {
                j += 1;
            }
            from = j;
        } else {
            j += 1;
        }
    }
    out.extend(&c[from..]);
    out
}

/// What follows a line break keeps it: a blank line, or a list item's mark and a space.
fn keeps_break(rest: &[char]) -> bool {
    if rest.first() == Some(&'\n') {
        return true;
    }
    let r = &rest[rest.iter().take_while(|ch| matches!(ch, ' ' | '\t')).count()..];
    let run = |from: usize, f: fn(&char) -> bool| r.iter().skip(from).take_while(|ch| f(ch)).count();
    let mark = match r.first() {
        Some('*' | '•' | '-') => 1,
        Some(d) if d.is_ascii_digit() => {
            let n = run(0, char::is_ascii_digit);
            if matches!(r.get(n), Some('.' | ')')) { n + 1 } else { 0 }
        }
        Some('(') => {
            let n = run(1, |ch| ch.is_ascii_lowercase() || ch.is_ascii_digit());
            if n > 0 && r.get(n + 1) == Some(&')') { n + 2 } else { 0 }
        }
        _ => 0,
    };
    mark > 0 && r.get(mark).is_some_and(|ch| matches!(ch, ' ' | '\t' | '\n' | '\r' | '\x0B' | '\x0C'))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ui::settings::tests::{World, titles};

    /// About names the app as Unbraid by TheOlympus and keeps the Quiet Crafts credit; Legal credits what this app is
    /// built with, and Licences has every notice.
    #[test]
    fn about_and_licences() {
        let v = World::new().at(&["about"]).view();
        assert_eq!(format!("Unbraid by TheOlympus {}", crate::VERSION_NAME), v.groups[0].rows[1].title);
        assert!(v.groups[2].rows[0].wordmark && v.groups[2].rows[0].title == " by Quiet Crafts");
        let legal = World::new().at(&["legal"]).view();
        let built = titles(&legal.groups[1]);
        assert!(
            built.contains(&"Slint")
                && built.contains(&"rqrr")
                && built.contains(&"sing-box 1.14.7")
                && !built.iter().any(|t| t.contains("Compose"))
        );
        assert_eq!(Some(&"All licence texts"), built.last());
        let notices = World::new().at(&["legal", "notices"]).view();
        assert_eq!(("Legal", "Licences", true), (notices.over.as_str(), notices.title.as_str(), notices.back));
        assert_eq!(("unbraid", ""), (notices.licences[0].title.as_str(), notices.licences[0].text.as_str()));
        assert!(
            notices.licences.iter().filter(|l| !l.title.is_empty()).count() > 400
                && notices.licences.iter().any(|l| l.title.starts_with("slint "))
        );
        assert!(
            notices.licences[1].text.contains("GNU GENERAL PUBLIC LICENSE Version 3, 29 June 2007"),
            "the GPL's head is one line"
        );
        assert!(
            notices.licences.iter().all(|l| l.title.is_empty() != l.text.is_empty()),
            "each line is a title or a paragraph"
        );
    }

    /// Legal leads to this port's own source and privacy policy, and to the GPL; the only links to Quiet Crafts are
    /// About's credits and their donation page.
    #[test]
    fn links_lead_to_this_port() {
        let legal = World::new().at(&["legal"]).view();
        let links: Vec<_> = legal.groups[0].rows[1..].iter().map(|r| (r.title.as_str(), r.arg.as_str())).collect();
        assert_eq!(vec![("Source code", SOURCE), ("GNU GPL v3.0", GPL), ("Privacy policy", PRIVACY)], links);
        assert!(PRIVACY.starts_with(SOURCE));
        let about = World::new().at(&["about"]).view();
        assert!(about.groups[0].rows.iter().any(|r| r.title == "Privacy policy" && r.arg == PRIVACY));
        let theirs: Vec<_> = [&legal, &about]
            .iter()
            .flat_map(|v| v.groups.iter().flat_map(|g| &g.rows))
            .filter(|r| r.arg.contains("unbraid.app") || r.arg.contains("Quiet-Crafts"))
            .map(|r| r.title.as_str())
            .collect();
        assert_eq!(vec![" by Quiet Crafts", "The Android app's source", "Free and open source"], theirs);
    }

    /// Checking is off until turned on; while on, the page says what it knows: a newer version, with its page, that this is
    /// the latest, or only which one this is.
    #[test]
    fn checking_for_updates() {
        let page = |updates| World { updates, ..World::new() }.at(&["about"]).view().groups[1].clone();
        let off = page(UpdateState::default());
        assert_eq!(vec!["Check for updates"], titles(&off));
        assert_eq!((Act::Updates, End::Toggle, false), (off.rows[0].act, off.rows[0].end, off.rows[0].checked));
        assert!(off.caption.contains("GitHub sees your own IP address"));
        let row = |u: UpdateState| {
            let g = page(u);
            assert_eq!(vec!["Updates", "Check for updates"], titles(&g));
            assert!(g.rows[1].checked);
            (g.rows[0].sub.clone(), g.rows[0].arg.clone())
        };
        let on = |latest| row(UpdateState::known(latest));
        // A check that got no answer: what is newest is no longer known, unless a newer version already was.
        let failing = |latest| {
            let mut u = UpdateState::known(Some(latest));
            u.failed = true;
            row(u)
        };
        assert_eq!((format!("Version {}", updates::INSTALLED), String::new()), on(None));
        assert_eq!(("You have the latest version".into(), String::new()), on(Some(updates::INSTALLED)));
        assert_eq!((format!("Version {}", updates::INSTALLED), String::new()), failing(updates::INSTALLED));
        for newer in [on(Some("999.0.0-1")), failing("999.0.0-1")] {
            assert_eq!(("Version 999.0.0-1 is out".into(), updates::DOWNLOAD.into()), newer);
        }
        assert!(updates::DOWNLOAD.starts_with(SOURCE));
    }

    #[test]
    fn copying_a_report_says_so() {
        let row = |copied| World { copied, ..World::new() }.at(&["about"]).view().groups[3].rows[1].clone();
        assert_eq!(("Copy a report", Act::Report), (row(None).title.as_str(), row(None).act));
        assert!(row(None).sub.contains("No keys, accounts, addresses or app names"));
        assert!(row(Some(true)).sub.starts_with("Copied."));
        // Without a clipboard there is nothing to paste: the command prints the same report.
        assert_eq!("Couldn't copy it. Run unbraid report in a terminal instead.", row(Some(false)).sub);
    }

    /// Single line breaks inside a paragraph become a space; blank lines and list items keep theirs.
    #[test]
    fn reflows_licence_paragraphs() {
        assert_eq!("a b", reflow("a\nb"));
        assert_eq!("a b", reflow("a  \n   b"));
        assert_eq!("a\n\nb", reflow("a\n\nb"));
        assert_eq!("a\n* b\n  - c\n2) d\n(iv) e\n• f", reflow("a\n* b\n  - c\n2) d\n(iv) e\n• f"));
        assert_eq!("terms of 1.5 times", reflow("terms of\n1.5 times"));
        assert_eq!("x (ab)c", reflow("x\n(ab)c"));
    }
}
