//! A list of websites to block, pasted or read from a file: one name a line, or a hosts file's lines.

use crate::model::{BLOCK, Profile, Setup};
use crate::sites::{self, Answered};
use indexmap::IndexSet;

/// The largest list read, in bytes: [`sites::MAX`] names in hosts format, with comments.
pub const CAP: usize = 512 * 1024;

/// The addresses a hosts file gives the names it blocks.
const BLOCKING: [&str; 4] = ["0.0.0.0", "127.0.0.1", "::1", "::"];

/// What a list would add to a profile.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Preview {
    /// The websites to block, each once, as [`sites::clean`] writes them.
    pub names: IndexSet<String>,
    /// Those the profile already has: they keep their route.
    pub listed: IndexSet<String>,
    pub skipped: Vec<Skipped>,
}

/// A name or a line that adds nothing: its line, counted from 1, and why.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Skipped {
    pub line: usize,
    pub text: String,
    pub reason: String,
}

/// What `text` would add to the profile `s` shows; none when it is larger than [`CAP`], as a part of a list is never
/// taken for all of it.
pub fn parse(text: &str, s: &Setup) -> Option<Preview> {
    if text.len() > CAP {
        return None;
    }
    let answered = Answered::new(s, None);
    let mut list = Preview::default();
    let text = text.strip_prefix('\u{feff}').unwrap_or(text).replace("\r\n", "\n");
    for (i, raw) in text.split(['\n', '\r']).enumerate() {
        let line = without_comment(raw).trim();
        if line.is_empty() || line.starts_with('!') {
            continue;
        }
        let parts: Vec<&str> = line.split_whitespace().collect();
        let names = match parts[..] {
            [_] => &parts[..],
            [first, ..] if BLOCKING.contains(&first) => &parts[1..],
            _ => &[line][..],
        };
        // A trailing comment after a cosmetic filter.
        for name in names.iter().take_while(|n| !n.starts_with('#')) {
            match named(name, &answered) {
                Err(reason) => list.skipped.push(Skipped { line: i + 1, text: name.to_string(), reason }),
                Ok(name) if s.sites.contains_key(&name) => drop(list.listed.insert(name)),
                Ok(name) => drop(list.names.insert(name)),
            }
        }
    }
    Some(list)
}

/// `line` up to its comment. An ad blocker's cosmetic filter ("example.com##.ad", "example.com#@$#x") has no comment
/// there: cut, it would read as the whole website.
fn without_comment(line: &str) -> &str {
    let Some(at) = line.find('#') else { return line };
    let rest = &line[at + 1..];
    let cosmetic = rest.trim_start_matches(['@', '?', '$', '%']).starts_with('#');
    let apart = line[..at].chars().next_back().is_none_or(char::is_whitespace);
    if cosmetic && !apart { line } else { &line[..at] }
}

/// The website `raw` names, or why it can't be blocked from a list.
fn named(raw: &str, answered: &Answered) -> Result<String, String> {
    if raw.contains(['*', '^', '$', '#']) || raw.contains("||") || raw.contains("@@") {
        return Err("Unsupported filter".into());
    }
    if raw.contains(char::is_whitespace) {
        return Err("Expected a name or a blocking address".into());
    }
    let name = sites::clean(raw).and_then(|n| sites::refusal(&n).map_or(Ok(n), Err)).map_err(|why| {
        // What is wrong, without what to do about it: the list says it line by line.
        why.split(": ").next().and_then(|w| w.split(". ").next()).unwrap_or_default().to_string()
    })?;
    // A name a route carries would stay on that route.
    answered.why(&name, BLOCK).map_or(Ok(name), Err)
}

/// The websites one preview blocks in profile `target` (none = a setup in no profile), to add and to undo at once.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Batch {
    pub target: Option<String>,
    pub names: IndexSet<String>,
}

impl Batch {
    /// `p` with the names blocked: all of them or none, and none in another profile than the one previewed.
    pub fn add(&self, mut p: Profile) -> Profile {
        let fits = !self.names.is_empty() && self.names.len() <= sites::MAX.saturating_sub(p.sites.len());
        if self.is_for(&p) && fits && !self.names.iter().any(|n| p.sites.contains_key(n)) {
            p.sites.extend(self.names.iter().map(|n| (n.clone(), BLOCK.to_string())));
        }
        p
    }

    /// `s` without what [`Batch::add`] added, but for the websites given a route since.
    pub fn undo(&self, s: &Setup) -> Setup {
        s.editing(self.target.as_deref(), |mut p| {
            if self.is_for(&p) {
                p.sites.retain(|n, id| id != BLOCK || !self.names.contains(n));
            }
            p
        })
    }

    /// [`Setup::editing`] falls back to the setup in use once the profile is gone.
    fn is_for(&self, p: &Profile) -> bool {
        p.name == self.target.as_deref().unwrap_or_default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{DIRECT, Location, Route};
    use indexmap::IndexMap;

    fn sites(pairs: &[(&str, &str)]) -> IndexMap<String, String> {
        pairs.iter().map(|(n, r)| (n.to_string(), r.to_string())).collect()
    }

    fn existing() -> IndexMap<String, String> {
        sites(&[("vpn.example", "nl"), ("direct.example", DIRECT), ("old.example", BLOCK)])
    }

    fn read(text: &str) -> Preview {
        parse(text, &Setup::default()).unwrap()
    }

    fn names(p: &Preview) -> Vec<&str> {
        p.names.iter().map(String::as_str).collect()
    }

    fn skipped(p: &Preview) -> Vec<(usize, &str)> {
        p.skipped.iter().map(|s| (s.line, s.text.as_str())).collect()
    }

    #[test]
    fn plain_names_and_hosts_lines_are_written_as_the_add_dialog_writes_them() {
        let list = read(
            "\u{feff}# comment\r\n ! comment\r\n \t\r\nExample.com # home\r\n0.0.0.0\twww.example.com\n\
             127.0.0.1  news.example\n::1\tmünchen.de\n:: xn--mnchen-3ya.de\n0.0.0.0 ads.example\n:: more.example\n\
             https://WWW.shop.example/items#here",
        );
        assert_eq!(
            vec!["example.com", "news.example", "xn--mnchen-3ya.de", "ads.example", "more.example", "shop.example"],
            names(&list)
        );
        assert_eq!((0, 0), (list.skipped.len(), list.listed.len()));
    }

    #[test]
    fn bad_lines_are_said_and_no_filter_becomes_a_website() {
        let bad = [
            "192.0.2.1 ads.example",
            "2001:db8::1 news.example",
            "*.bad.example",
            "||bad.example",
            "bad.example^",
            "bad.example$all",
            "@@bad.example",
            "192.0.2.1",
            "co.uk",
            "single",
            "one.example\ttwo.example",
            "https://bad.example/*",
        ];
        let list = read(&format!("# heading\n{}\nok.example", bad.join("\n")));
        assert_eq!(vec!["ok.example"], names(&list));
        let lines: Vec<(usize, &str)> = bad.iter().enumerate().map(|(i, b)| (i + 2, *b)).collect();
        assert_eq!(lines, skipped(&list));
        let why = |text: &str| list.skipped.iter().find(|s| s.text == text).unwrap().reason.as_str();
        assert_eq!("Expected a name or a blocking address", why("192.0.2.1 ads.example"));
        assert_eq!("Unsupported filter", why("||bad.example"));
        // The Add dialog's reason, without what to do about it.
        assert_eq!("An IP address can't have a rule", why("192.0.2.1"));
        assert_eq!("co.uk is a shared ending", why("co.uk"));
        assert_eq!("Add the whole name, such as single.com", why("single"));
    }

    #[test]
    fn cosmetic_filters_are_skipped_and_comments_are_not() {
        let kinds = ["##", "#@#", "#?#", "#@?#", "#$#", "#@$#", "#$?#", "#@$?#", "#%#", "#@%#"];
        let filters = kinds.map(|kind| format!("example.com{kind}x"));
        let list = read(&format!("{}\nother.example # note\n0.0.0.0 a.com #x", filters.join("\n")));
        assert_eq!(vec!["other.example", "a.com"], names(&list));
        assert_eq!(filters.to_vec(), list.skipped.iter().map(|s| s.text.as_str()).collect::<Vec<_>>());
        assert!(list.skipped.iter().all(|s| s.reason == "Unsupported filter"));
    }

    #[test]
    fn a_hosts_line_holds_many_names_and_a_plain_line_one() {
        let s = Setup { sites: existing(), ..Setup::default() };
        let list = parse(
            "0.0.0.0 a.example b.example c.example\n\
             ::1 www.A.example\tsingle vpn.example bad.example##.ad d.example # ignore.example\ne.example f.example",
            &s,
        )
        .unwrap();
        assert_eq!(vec!["a.example", "b.example", "c.example", "d.example"], names(&list));
        assert_eq!(IndexSet::from(["vpn.example".to_string()]), list.listed);
        assert_eq!(vec![(2, "single"), (2, "bad.example##.ad"), (3, "e.example f.example")], skipped(&list));
    }

    /// A name in a route's own domains goes with that route, blocked or not, so the list skips it and says whose it is.
    #[test]
    fn a_name_a_route_carries_is_skipped() {
        let us = Route {
            destinations: vec!["corp.example".into(), "10.0.0.0/8".into()],
            ..Route::new("us", Location::country("nord", 228, "US", "United States"))
        };
        let s = Setup { routes: vec![us], default_route: DIRECT.into(), added: vec!["us".into()], ..Setup::default() };
        let list = parse("corp.example\nwww.corp.example\ngit.corp.example", &s).unwrap();
        assert_eq!(vec!["git.corp.example"], names(&list));
        assert_eq!(vec![(1, "corp.example"), (2, "www.corp.example")], skipped(&list));
        assert_eq!("United States carries this name (Domains and networks)", list.skipped[0].reason);
    }

    #[test]
    fn a_list_too_large_is_refused_whole() {
        let start = "ok.example\n#";
        let full = format!("{start}{}", "x".repeat(CAP - start.len()));
        assert_eq!(vec!["ok.example"], names(&read(&full)));
        assert_eq!(None, parse(&format!("{full}x"), &Setup::default()));
        assert_eq!(None, parse(&format!("{}é", &full[..CAP - 1]), &Setup::default()), "bytes, not characters");
    }

    fn saved() -> Setup {
        let profile = |name: &str, sites| Profile { sites, ..Profile::with_apps(name, DIRECT, &[]) };
        Setup {
            profile: Some("Home".into()),
            default_route: DIRECT.into(),
            profiles: vec![profile("Home", IndexMap::new()), profile("Trip", existing())],
            ..Setup::default()
        }
    }

    fn batch(target: Option<&str>, names: &[&str]) -> Batch {
        Batch { target: target.map(String::from), names: names.iter().map(|n| n.to_string()).collect() }
    }

    fn with(s: &Setup, profile: &str, site: &str, id: &str) -> Setup {
        s.editing(Some(profile), |mut p| {
            p.sites.insert(site.into(), id.into());
            p
        })
    }

    #[test]
    fn a_batch_keeps_every_route_the_profile_has() {
        let s = saved();
        let list = parse(
            "www.vpn.example\nvpn.example\ndirect.example\nold.example\na.example\nb.example",
            &s.view_as(Some("Trip")),
        )
        .unwrap();
        assert_eq!(existing().keys().collect::<Vec<_>>(), list.listed.iter().collect::<Vec<_>>());
        assert_eq!(vec!["a.example", "b.example"], names(&list));
        let trip = Batch { target: Some("Trip".into()), names: list.names };
        let done = s.editing(Some("Trip"), |p| trip.add(p));
        assert_eq!(s.sites, done.sites);
        let mut all = existing();
        all.extend(sites(&[("a.example", BLOCK), ("b.example", BLOCK)]));
        assert_eq!(all, done.view_as(Some("Trip")).sites);
        // Another profile than the one previewed, one since deleted, or one that has a name by now: nothing changes.
        assert_eq!(s, s.editing(Some("Home"), |p| trip.add(p)));
        let removed = Setup { profiles: s.profiles[..1].to_vec(), ..s.clone() };
        assert_eq!(removed, removed.editing(Some("Trip"), |p| trip.add(p)));
        assert_eq!(removed, trip.undo(&removed));
        let changed = with(&s, "Trip", "a.example", "nl");
        assert_eq!(changed, changed.editing(Some("Trip"), |p| trip.add(p)));
    }

    #[test]
    fn undo_takes_out_what_the_batch_added_and_is_still_blocked() {
        let trip = batch(Some("Trip"), &["a.example", "b.example"]);
        let done = saved().editing(Some("Trip"), |p| trip.add(p));
        let undone = trip.undo(&with(&with(&done, "Trip", "a.example", "nl"), "Home", "b.example", BLOCK));
        let mut kept = existing();
        kept.insert("a.example".into(), "nl".into());
        assert_eq!(kept, undone.view_as(Some("Trip")).sites);
        assert_eq!(sites(&[("b.example", BLOCK)]), undone.sites);
    }

    #[test]
    fn a_batch_fits_whole_or_adds_nothing() {
        let almost = Setup {
            sites: (1..sites::MAX).map(|n| (format!("s{n}.example"), DIRECT.to_string())).collect(),
            ..Setup::default()
        };
        assert_eq!(sites::MAX, almost.editing(None, |p| batch(None, &["last.example"]).add(p)).sites.len());
        let two = batch(None, &["a.example", "b.example"]);
        assert_eq!(almost, almost.editing(None, |p| two.add(p)));
    }
}
