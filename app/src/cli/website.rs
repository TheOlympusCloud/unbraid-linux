//! `unbraid website`: websites with a route of their own, whichever app opens them.

use super::route::exit_id;
use super::serve::{as_shown, change, table};
use super::*;
use crate::model::Setup;
use crate::site_import;
use crate::sites::{self, Answered};
use crate::ui::{Ui, websites};
use serde_json::json;
use std::sync::Arc;

#[derive(Subcommand, Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(rename_all = "kebab-case")]
pub enum WebsiteCmd {
    /// The websites with a route of their own, and where each goes
    List,
    /// Give a website its own route, whichever app opens it, or change the one it has
    Set {
        /// The website or a link to it: example.com covers www.example.com and every other name under it
        website: String,
        /// The route: its id or name, "direct" to skip the VPN, or "block" to refuse it
        route: String,
    },
    /// Let a website go with the app that opens it again
    Remove { website: String },
    /// Block every website in a list: one a line, or a hosts file. Those that have a route already keep it
    Import {
        file: PathBuf,
        #[arg(skip)]
        text: String,
    },
}

/// How many of a list's skipped lines are said; --json has them all.
const SKIPPED: usize = 20;

fn site_json(name: &str, id: &str, why: Option<&String>) -> Value {
    json!({ "website": name, "shown": sites::shown(name), "route": id, "applied": why.is_none(), "why": why })
}

pub(super) fn website(ui: &Arc<Ui>, c: &WebsiteCmd, req: &Request) -> Reply {
    let s = match as_shown(ui, req.profile.as_deref()) {
        Ok(s) => s,
        Err(e) => return e,
    };
    let suffix = ui.store().ts_suffix();
    let why = |s: &Setup, name: &str, id: &str| Answered::new(s, suffix.as_deref()).why(name, id);
    match c {
        WebsiteCmd::List => {
            let answered = Answered::new(&s, suffix.as_deref());
            let (rows, data): (Vec<Vec<String>>, Vec<Value>) = s
                .sites
                .iter()
                .map(|(name, id)| {
                    let why = answered.why(name, id);
                    let note = why.as_ref().map(|w| format!("Not applied: {w}")).unwrap_or_default();
                    (vec![sites::shown(name), s.route_name(id), note], site_json(name, id, why.as_ref()))
                })
                .unzip();
            let text = if rows.is_empty() {
                "No website has a route of its own".into()
            } else {
                table(&["WEBSITE", "ROUTE", ""], &rows)
            };
            Reply::ok(text).with(json!(data))
        }
        WebsiteCmd::Set { website, route } => {
            let (name, id) = match websites::named(&s, website) {
                Err(e) => return Reply::fail(FAILED, e),
                Ok(name) => match exit_id(&s, route) {
                    Err(e) => return e,
                    Ok(id) => (name, id),
                },
            };
            if let Some(why) = s.needs_program(&id) {
                return Reply::fail(FAILED, why);
            }
            change(ui, req, || {
                ui.set_site(&name, Some(&id));
                let why = why(&ui.shown(), &name, &id);
                let text = why.as_ref().map(|w| format!("Not applied now: {w}")).unwrap_or_default();
                Reply::ok(text).with(site_json(&name, &id, why.as_ref()))
            })
        }
        WebsiteCmd::Remove { website } => {
            let named = sites::clean(website).unwrap_or_default();
            let Some(name) = [website, &named].into_iter().find(|n| s.sites.contains_key(*n)) else {
                return Reply::fail(NOT_FOUND, format!("No website {website} (unbraid website list)"));
            };
            change(ui, req, || {
                ui.set_site(name, None);
                Reply::ok("")
            })
        }
        WebsiteCmd::Import { text, .. } => {
            let Some(list) = site_import::parse(text, &s) else {
                return Reply::fail(FAILED, websites::TOO_LARGE);
            };
            let mut skipped: Vec<String> = list.skipped.iter().take(SKIPPED).map(websites::skipped).collect();
            if list.skipped.len() > SKIPPED {
                skipped.push(format!("{} more skipped (--json lists them all)", list.skipped.len() - SKIPPED));
            }
            let said = |what: &str| [&[what.to_string()][..], &skipped].concat().join("\n");
            // Refused or not, --json lists every line skipped.
            let data = |blocked: usize| {
                let lines = list.skipped.iter().map(|l| json!({ "line": l.line, "text": l.text, "why": l.reason }));
                json!({ "blocked": blocked, "listed": list.listed.len(), "skipped": lines.collect::<Vec<_>>() })
            };
            let room = sites::MAX.saturating_sub(s.sites.len());
            if list.names.len() > room {
                return Reply::fail(FAILED, websites::no_room(room)).with(data(0));
            }
            if list.names.is_empty() && list.listed.is_empty() {
                return Reply::fail(FAILED, said("No website to block in this list")).with(data(0));
            }
            change(ui, req, || {
                if !list.names.is_empty() && !ui.block_sites(list.names.clone(), ui.list_target()) {
                    return Reply::fail(FAILED, "Couldn't add these websites. Try again").with(data(0));
                }
                Reply::ok(said(&websites::summary(&list, "blocked"))).with(data(list.names.len()))
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cli::serve::answer;
    use crate::cli::serve::tests::{ask, ask_as, nord};
    use crate::limits::LIMIT_OPT;
    use crate::model::{BLOCK, DIRECT};
    use crate::ui::tests::{World, base};
    use indexmap::IndexMap;

    fn set(website: &str, route: &str) -> Cmd {
        Cmd::Website(WebsiteCmd::Set { website: website.into(), route: route.into() })
    }

    fn list(w: &World) -> Reply {
        ask(w, Cmd::Website(WebsiteCmd::List))
    }

    fn remove(website: &str) -> Cmd {
        Cmd::Website(WebsiteCmd::Remove { website: website.into() })
    }

    /// A website is read from what was typed or pasted, set again to change its route, and removed by any spelling.
    #[test]
    fn websites_are_set_listed_and_removed() {
        let w = nord(base());
        assert_eq!("No website has a route of its own", list(&w).text);
        for (typed, to) in [
            ("https://User@www.Example.com:8443/a?b#c", "United States"),
            ("bücher.example", "Direct"),
            ("ads.example", "BLOCK"),
            ("www.example.com", "nl"),
        ] {
            let r = ask(&w, set(typed, to));
            assert_eq!((OK, ""), (r.code, r.text.as_str()), "{typed}");
        }
        let sites = [("example.com", "nl"), ("xn--bcher-kva.example", DIRECT), ("ads.example", BLOCK)];
        assert_eq!(IndexMap::from(sites.map(|(n, r)| (n.to_string(), r.to_string()))), w.setup().sites);
        let l = list(&w);
        let shown: Vec<Vec<&str>> = l.text.lines().skip(1).map(|l| l.split_whitespace().collect()).collect();
        assert_eq!(
            vec![
                vec!["example.com", "Netherlands"],
                vec!["bücher.example", "(xn--bcher-kva.example)", "Direct"],
                vec!["ads.example", "Block"]
            ],
            shown
        );
        assert_eq!(
            json!({"website": "xn--bcher-kva.example", "shown": "bücher.example (xn--bcher-kva.example)", "route": "direct", "applied": true,
                   "why": null}),
            l.data[1]
        );
        let routes = ask(&w, Cmd::Route(RouteCmd::List));
        assert_eq!(json!(1), routes.data["routes"][0]["websites"], "{}", routes.data);

        for gone in ["http://BÜCHER.example/", "WWW.example.com", "ads.example"] {
            assert_eq!(OK, ask(&w, remove(gone)).code, "{gone}");
        }
        assert!(w.setup().sites.is_empty());
        assert_eq!(NOT_FOUND, ask(&w, remove("ads.example")).code);
    }

    /// What can't be a website is refused with the reason, and so is a route that isn't there.
    #[test]
    fn what_cannot_be_routed_is_refused() {
        let mut s = base();
        s.routes[1].destinations = vec!["example.com".into()];
        s.added = vec!["us".into()];
        let w = nord(s);
        for (typed, why) in [
            ("10.0.0.1", "address"),
            ("co.uk", "co.uk"),
            ("localhost", "localhost"),
            ("not a name", "isn't a website"),
            ("example.com", "United States"),
        ] {
            let r = ask(&w, set(typed, "nl"));
            assert!(r.code == FAILED && r.text.contains(why), "{typed}: {} {}", r.code, r.text);
        }
        assert_eq!(NOT_FOUND, ask(&w, set("example.org", "nowhere")).code);
        assert!(w.setup().sites.is_empty());
    }

    /// A full profile takes no more websites; those it has can still change.
    #[test]
    fn a_full_profile_takes_no_more() {
        let mut s = base();
        s.sites = (0..sites::MAX).map(|n| (format!("w{n}.example"), "nl".to_string())).collect();
        let w = nord(s);
        let r = ask(&w, set("one-more.example", "nl"));
        assert_eq!((FAILED, "A profile holds up to 5,000 websites"), (r.code, r.text.as_str()));
        assert_eq!(OK, ask(&w, set("w7.example", "direct")).code);
        assert_eq!(sites::MAX, w.setup().sites.len());
    }

    /// A list is blocked at once, in the profile named; websites already listed keep their route, and what is skipped is
    /// said with its line.
    #[test]
    fn a_list_is_blocked_at_once() {
        let import = |text: &str| Cmd::Website(WebsiteCmd::Import { file: "list.txt".into(), text: text.into() });
        let mut s = base();
        s.sites.insert("bank.example".into(), DIRECT.into());
        let w = nord(s.save_as("Home").add("Trip", false));
        let r = ask(&w, import("# mine\n0.0.0.0 ads.example www.ads.example\nbank.example\n||x.example^\nco.uk"));
        assert_eq!(
            (
                OK,
                "1 website blocked · 1 already listed · 2 skipped\nLine 4: ||x.example^ · Unsupported filter\nLine 5: \
                 co.uk · co.uk is a shared ending"
            ),
            (r.code, r.text.as_str())
        );
        assert_eq!(json!({"line": 4, "text": "||x.example^", "why": "Unsupported filter"}), r.data["skipped"][0]);
        assert_eq!((json!(1), json!(1)), (r.data["blocked"].clone(), r.data["listed"].clone()));
        let both = [("bank.example", DIRECT), ("ads.example", BLOCK)];
        assert_eq!(IndexMap::from(both.map(|(n, r)| (n.to_string(), r.to_string()))), w.setup().sites);

        assert_eq!(OK, ask_as(&w, "Trip", import("trip.example")).code);
        assert_eq!(2, w.setup().sites.len(), "the profile in use is left alone");
        assert_eq!(Some(BLOCK), w.setup().profiles[1].sites.get("trip.example").map(String::as_str));

        assert_eq!(OK, ask(&w, import("ads.example")).code, "listed already: nothing to do");
        let long = (0..25).map(|n| format!("bad{n}\n")).collect::<String>();
        let r = ask(&w, import(&long));
        assert_eq!(FAILED, r.code);
        assert!(r.text.starts_with("No website to block in this list\nLine 1: bad0 · "), "{}", r.text);
        assert!(r.text.ends_with("\n5 more skipped (--json lists them all)"), "{}", r.text);
        assert_eq!((json!(0), Some(25)), (r.data["blocked"].clone(), r.data["skipped"].as_array().map(Vec::len)));
        let many = (0..sites::MAX).map(|n| format!("w{n}.example\n")).collect::<String>();
        let r = ask(&w, import(&(many + "co.uk")));
        assert_eq!((json!(0), json!("co.uk")), (r.data["blocked"].clone(), r.data["skipped"][0]["text"].clone()));
        assert_eq!(
            (FAILED, "You can add 4,998 websites. Shorten the list or remove websites first."),
            (r.code, r.text.as_str())
        );
        let r = ask(&w, import(&"x".repeat(site_import::CAP + 1)));
        assert_eq!((FAILED, websites::TOO_LARGE), (r.code, r.text.as_str()));
        assert_eq!(2, w.setup().sites.len());
    }

    /// The same name added later to a route's domains wins: the website stays, listed as not applied and whose it is.
    #[test]
    fn a_website_a_route_carries_is_not_applied() {
        let w = nord(base());
        assert_eq!(OK, ask(&w, set("example.com", "nl")).code);
        let domains =
            RouteCmd::Destinations { route: "us".into(), set: Some("example.com".into()), clear: false, vpn_dns: None };
        assert_eq!(OK, ask(&w, Cmd::Route(domains)).code);
        let l = list(&w);
        assert!(l.text.contains("Not applied: ") && l.text.contains("United States"), "{}", l.text);
        assert_eq!(json!(false), l.data[0]["applied"]);
        let r = ask(&w, set("example.com", BLOCK));
        assert!(r.code == OK && r.text.starts_with("Not applied now: "), "{}", r.text);
    }

    /// --profile changes that profile alone; a provider's connection limit asks before a website opens one more.
    #[test]
    fn a_website_keeps_to_its_profile_and_the_limit() {
        let mut s = base();
        s.opts.insert("nord".into(), IndexMap::from([(LIMIT_OPT.to_string(), "1".to_string())]));
        let w = nord(s.save_as("Home").add("Trip", false));
        assert_eq!(OK, ask_as(&w, "Trip", set("example.com", "direct")).code);
        assert!(w.setup().sites.is_empty());
        assert_eq!(Some(DIRECT), w.setup().profiles[1].sites.get("example.com").map(String::as_str));
        assert_eq!(NOT_FOUND, ask_as(&w, "Nowhere", set("example.com", "direct")).code);

        assert_eq!(ASK, ask(&w, set("example.com", "us")).code);
        assert!(w.setup().sites.is_empty());
        let over = Request { cmd: set("example.com", "us"), profile: None, over_limit: Some(OverLimit::Apply) };
        let r = answer(&w.ui, over);
        assert_eq!(OK, r.code, "{}", r.text);
        assert_eq!(Some("us"), w.setup().sites.get("example.com").map(String::as_str));
    }

    /// A website whose route no longer exists is blocked, and the lists say so.
    #[test]
    fn a_website_on_a_missing_route_is_said() {
        let mut s = base();
        s.sites.insert("example.com".into(), "gone".into());
        let r = ask(&nord(s), Cmd::Route(RouteCmd::List));
        assert_eq!(json!(["example.com"]), r.data["websites_on_missing"]);
        assert!(r.text.contains("Websites on a route that no longer exists") && r.text.contains("(example.com)"));
    }
}
