//! *Local names*: the user's own DNS rules, one per name ending, the tailnet's ("From your tailnet") and NetBird's ("From
//! your NetBird network"): what each row, the page's dialogs and its entrances say. [`crate::dns_rules`] decides what a
//! setup may hold and what runs.

use super::*;
use crate::compiler::{nb_covers_group, nb_first, ts_domains, ts_suffix, within};
use crate::dns_rules::{
    MAX, Refused, Rules, TAILNET_DNS, VIA_NB, VIA_TAILNET, VIA_TS, VIA_WG, canonical, ending, netbird, placeable,
    public_ending, record, refusal, server, tailnet,
};
use crate::model::{BLOCK, DIRECT, DnsRule, TailnetDns, TsDnsRoute};
use crate::sites::{carried, under};
use crate::ts_dns::is_reverse;
use crate::ts_login::same_server;
use crate::ui::routes::{nb_exit_gone, nb_login_refused};
use indexmap::IndexSet;

/// A rule's state when nothing stands in its way.
const APPLIED: &str = "Applied";
/// While unbraid isn't on the names wait for it: nothing about them is broken.
const WAITING: &str = "Applied when unbraid is on";
/// How a row says its names are answered; [`tailnet_summary`] counts a route as used by exactly this.
const ANSWERED: &str = "Answered by ";
const TS_ALREADY: &str = "Not applied: your tailnet's names are answered through Tailscale already";
const NB_ALREADY: &str = "Not applied: NetBird answers these names itself";
const NB_UNREACHED: &str = "NetBird can't reach its server yet";
const LAN_ANSWERS: &str = "Not applied: your network answers these names while Local network bypasses the VPN is on";
/// A row, and the line under them, while whose rules these are is in doubt.
const SIGN_IN_ROW: &str = "Refused until Tailscale signs in again";
const SIGN_IN: &str = "Waiting for Tailscale to sign in again. Until then these names are refused.";
const REVERSE: &str = "Not supported: reverse lookups for these addresses are refused";
const NOTE: &str = "Tailscale and NetBird answer their own domains first. For other names your rules come before theirs. When a tunnel is off, its \
                    names don't resolve: unbraid asks no other server. A network you are on that has these names under its \
                    own domain, such as a Wi-Fi that announces lan, can be asked before unbraid sees the lookup. These names skip \
                    unbraid's filter; blocked websites stay blocked. Apps set to Direct get these names too.";

/// How a tunnel is named in a row and in the dialogs.
pub fn via_name(via: &str) -> &'static str {
    match via {
        VIA_WG => "Home WireGuard",
        VIA_NB => "NetBird",
        _ => "Tailscale",
    }
}

/// The tunnels this computer has to answer local names with, in the order the dialogs offer them.
pub fn home_tunnels(s: &Setup) -> Vec<&'static str> {
    let netbird = s.home.netbird && s.home.netbird_ready();
    [(s.home.tailscale, VIA_TS), (netbird, VIA_NB), (s.home.wg.is_some(), VIA_WG)]
        .into_iter()
        .filter_map(|(has, via)| has.then_some(via))
        .collect()
}

/// Routes that have no tunnel now, as far as the window can see: those of providers that gave none, those that can't use
/// the route they go through first (a Disguise on either end too), and those that go through one of these.
fn unusable(s: &Setup, v: &VpnState) -> IndexSet<String> {
    let stuck = |r: &Route| v.phase == Phase::On && !r.imported() && v.stuck.contains_key(&r.loc.provider);
    let none = s.routes.iter().filter(|r| stuck(r) || s.via_problem(r).is_some() || s.disguised_via(r).is_some());
    let mut out: IndexSet<String> = none.map(|r| r.id.clone()).collect();
    let through = s.routes.iter().filter(|r| r.via.as_ref().is_some_and(|e| out.contains(e)));
    let through: Vec<String> = through.map(|r| r.id.clone()).collect();
    out.extend(through);
    out
}

/// `via`'s tunnel comes up: Tailscale or NetBird hasn't reported Running yet, as for the seconds after every engine
/// start. The home tunnel has no state of its own, so it never is.
fn starting(via: &str, s: &Setup, v: &VpnState) -> bool {
    v.phase == Phase::On
        && match via {
            VIA_WG => false,
            VIA_NB => {
                s.home.netbird
                    && !s.home.nb_refused
                    && v.nb.as_ref().is_none_or(|n| n.state == "starting" && !n.needs_login && !n.retrying())
            }
            _ => s.home.tailscale && matches!(v.ts_state.as_deref(), None | Some("" | "Starting" | "NoState")),
        }
}

fn nb_unreached(v: &VpnState) -> bool {
    v.nb.as_ref().is_some_and(NbStatus::retrying)
}

/// NetBird runs, and none of its networks has `rule`'s server. Private addresses never go to an exit node.
fn outside_netbird(rule: &DnsRule, v: &VpnState) -> bool {
    let running = v.nb.as_ref().filter(|n| rule.via == VIA_NB && n.running());
    running.is_some_and(|n| n.networks().all().iter().all(|net| !within(&rule.server, net)))
}

/// A rule that can run, as it stands now: waiting for unbraid, its tunnel coming up or off, or [`APPLIED`].
fn live_state(via: &str, s: &Setup, v: &VpnState) -> String {
    let on = match via {
        VIA_WG => true,
        VIA_NB => v.nb.as_ref().is_some_and(|n| n.running()),
        _ => v.ts_state.as_deref() == Some("Running"),
    };
    if v.phase != Phase::On {
        WAITING.into()
    } else if starting(via, s, v) {
        format!("{} is starting", via_name(via))
    } else if via == VIA_NB && nb_unreached(v) {
        format!("{NB_UNREACHED}, these names won't resolve")
    } else if !on {
        format!("{} is off, these names won't resolve", via_name(via))
    } else {
        APPLIED.into()
    }
}

/// Why `rule` doesn't answer now, or [`APPLIED`].
pub fn rule_state(rule: &DnsRule, s: &Setup, v: &VpnState) -> String {
    let via = via_name(&rule.via);
    if let Some(why) = carried(s).get(rule.names.as_str()) {
        format!("Not applied: {why}")
    } else if nb_first(s, &rule.names, v.ts_suffix.as_deref()) {
        NB_ALREADY.into()
    } else if s.home.tailscale && ts_domains(&s.home, v.ts_suffix.as_deref()).iter().any(|d| under(&rule.names, d)) {
        TS_ALREADY.into()
    } else if !home_tunnels(s).contains(&rule.via.as_str()) {
        format!("{via} isn't set up, these names won't resolve")
    } else if !placeable(rule, s, &IndexSet::new()) || outside_netbird(rule, v) {
        format!("Not applied: {} isn't reached through {via}", rule.server)
    } else {
        live_state(&rule.via, s, v)
    }
}

/// A rule's line: what answers those names, through what, then whether it applies.
fn rule_line(rule: &DnsRule, s: &Setup, v: &VpnState) -> String {
    format!("{ANSWERED}{} through {} · {}", rule.server, via_name(&rule.via), rule_state(rule, s, v))
}

/// The Edit dialog's warning: why names ending in `names` won't resolve through `via`, the tunnel picked there; none
/// when they will, or once unbraid or the tunnel has come up.
fn tunnel_note(via: &str, names: &str, s: &Setup, v: &VpnState) -> Option<String> {
    let tunnel = via_name(via);
    if !home_tunnels(s).contains(&via) {
        Some(format!("{tunnel} isn't set up. Names ending in {names} won't resolve."))
    } else if v.phase != Phase::On || starting(via, s, v) || live_state(via, s, v) == APPLIED {
        None
    } else if via == VIA_NB && nb_unreached(v) {
        Some(format!("{NB_UNREACHED}. Names ending in {names} won't resolve until it does."))
    } else {
        Some(format!("{tunnel} is off. Names ending in {names} won't resolve until it is on again."))
    }
}

/// The tailnet's rules as last read, while they are of the server this computer signs in to.
fn tailnet_copy(s: &Setup) -> Option<&TailnetDns> {
    s.home.ts_dns.as_ref().filter(|c| same_server(s.home.ts_control_url.as_deref(), Some(&c.control_url)))
}

/// The tailnet's rules the page lists: all but the reverse lookups Tailscale makes itself.
fn tailnet_routes(s: &Setup) -> Vec<&TsDnsRoute> {
    let listed = |r: &&TsDnsRoute| !(is_reverse(&r.names) && r.servers.is_empty());
    tailnet_copy(s).map_or_else(Vec::new, |c| c.routes.iter().filter(listed).collect())
}

/// One tailnet rule's line: what [`Rules::new`] does with it, and why.
fn tailnet_line(r: &TsDnsRoute, s: &Setup, v: &VpnState, unusable: &IndexSet<String>) -> String {
    let reported = v.ts_suffix.as_deref();
    let own = s.prefs.dns_rules.iter().filter(|o| under(&r.names, &o.names)).max_by_key(|o| o.names.len());
    let carried = carried(s);
    let kept = carried.iter().find(|(n, _)| under(&r.names, n));
    if !s.home.tailscale {
        "Not used while Reach your tailnet is off".into()
    } else if !s.prefs.tailnet_dns {
        "Not used: the switch is off".into()
    } else if r.names == "." {
        format!("Not applied: {APP} doesn't override all DNS")
    } else if is_reverse(&r.names) && !r.servers.is_empty() {
        REVERSE.into()
    } else if !r.applies {
        refusal(&r.names).map_or(TS_ALREADY.into(), |why| format!("Not applied: {}", lower_first(why)))
    } else if nb_covers_group(s, &r.names, reported) {
        NB_ALREADY.into()
    } else if ts_domains(&s.home, reported).iter().any(|d| under(&r.names, d)) {
        if r.servers.is_empty() {
            format!("{ANSWERED}Tailscale · {}", live_state(VIA_TS, s, v))
        } else {
            TS_ALREADY.into()
        }
    } else if let Some(own) = own {
        format!("Your rule for {} is used instead", own.names)
    } else if let Some((_, why)) = kept {
        format!("Not applied: {why}")
    } else if s.prefs.lan && crate::compiler::LOCAL_NAMES.iter().any(|d| under(&r.names, d)) {
        LAN_ANSWERS.into()
    } else if under(&r.names, "ts.net") {
        TS_ALREADY.into()
    } else if let Some(magic) = ts_suffix(reported).filter(|m| under(&r.names, m)) {
        format!("Not applied: device names under {magic} are off in Tailscale › Advanced settings")
    } else {
        running_line(r, s, v, unusable, false)
    }
}

/// One of NetBird's rules' line, as [`tailnet_line`]. `runs`: the rules the setup runs.
fn netbird_line(r: &TsDnsRoute, s: &Setup, v: &VpnState, unusable: &IndexSet<String>, runs: &Rules) -> String {
    let reported = v.ts_suffix.as_deref();
    let own = s.prefs.dns_rules.iter().filter(|o| under(&r.names, &o.names)).max_by_key(|o| o.names.len());
    let carried = carried(s);
    let kept = carried.iter().find(|(n, _)| under(&r.names, n));
    // The tailnet's rule for these names, unless it leaves some of them alone.
    let theirs = runs.list.iter().find(|t| {
        let cut = |n: &String| under(&r.names, n) || under(n, ending(&r.names));
        t.tailnets && !t.netbird && under(&r.names, &t.rule.names) && !t.except.iter().any(cut)
    });
    if !s.home.netbird {
        "Not used while Reach your NetBird network is off".into()
    } else if !s.prefs.netbird_dns {
        "Not used: the switch is off".into()
    } else if is_reverse(&r.names) {
        REVERSE.into()
    } else if !r.applies {
        let shared = "many unrelated websites share this ending".to_string();
        format!("Not applied: {}", refusal(ending(&r.names)).map_or(shared, lower_first))
    } else if !r.servers.is_empty() && nb_covers_group(s, &r.names, reported) {
        NB_ALREADY.into()
    } else if s.home.tailscale && ts_domains(&s.home, reported).iter().any(|d| under(&r.names, d)) {
        TS_ALREADY.into()
    } else if let Some(own) = own {
        format!("Your rule for {} is used instead", own.names)
    } else if let Some((_, why)) = kept {
        format!("Not applied: {why}")
    } else if s.prefs.lan && crate::compiler::LOCAL_NAMES.iter().any(|d| under(&r.names, d)) {
        LAN_ANSWERS.into()
    } else if let Some(t) = theirs {
        format!("Your tailnet's rule for {} is used instead", t.rule.names)
    } else if let Some(magic) = ts_suffix(reported).filter(|m| under(&r.names, m)) {
        format!("Not applied: these names are under your tailnet's own domain, {magic}")
    } else if s.home.nb_refused && !nb_login_refused(&s.home, v.nb.as_ref()) {
        "Refused until NetBird connects".into()
    } else {
        running_line(r, s, v, unusable, true)
    }
}

/// Each of NetBird's rules, with its line.
pub fn netbird_lines(s: &Setup, v: &VpnState) -> Vec<(String, String)> {
    let unusable = unusable(s, v);
    let runs = Rules::new(s, v.ts_suffix.as_deref(), &unusable);
    s.home.nb_dns.iter().map(|r| (r.names.clone(), netbird_line(r, s, v, &unusable, &runs))).collect()
}

/// [`tailnet_summary`] for NetBird's `lines`.
fn netbird_summary(s: &Setup, lines: &[(String, String)]) -> Option<String> {
    let on = s.home.netbird && s.prefs.netbird_dns && !lines.is_empty();
    on.then(|| used_of("your NetBird network", lines.iter().map(|l| l.1.as_str())))
}

/// Each of the tailnet's rules the page lists, with its line.
pub fn tailnet_lines(s: &Setup, v: &VpnState) -> Vec<(String, String)> {
    let unusable = unusable(s, v);
    tailnet_routes(s).into_iter().map(|r| (r.names.clone(), tailnet_line(r, s, v, &unusable))).collect()
}

fn lower_first(text: &str) -> String {
    let mut c = text.chars();
    c.next().map_or_else(String::new, |first| first.to_lowercase().chain(c).collect())
}

/// A tailnet rule that runs, or NetBird's (`nb`): who answers it and how, or why its names are refused.
fn running_line(r: &TsDnsRoute, s: &Setup, v: &VpnState, unusable: &IndexSet<String>, nb: bool) -> String {
    let network = if nb { VIA_NB } else { VIA_TS };
    let default = s.route(Some(&s.default_route));
    let confirmed = tailnet_copy(s).is_none_or(|c| c.confirmed);
    let rule = match if nb { netbird(r, s, unusable) } else { tailnet(r, s, unusable, confirmed) } {
        Ok(rule) => rule,
        Err(Refused::SignIn) if nb => return "Refused until you sign in to NetBird again".into(),
        Err(Refused::SignIn) => return SIGN_IN_ROW.into(),
        Err(why) => {
            let why = match why {
                Refused::Outside(ip) => format!("{ip} isn't reached through {}", via_name(network)),
                Refused::NoExit if s.default_route == DIRECT => "your default route is Direct".into(),
                Refused::NoExit if s.default_route == BLOCK => "your default route is Block".into(),
                Refused::NoExit => {
                    let name = default.map_or("your default route".into(), Route::name);
                    format!("{name} has no tunnel right now")
                }
                Refused::NoServer | Refused::SignIn => format!("{APP} can't use this kind of server"),
            };
            return format!("These names won't resolve: {why}");
        }
    };
    let by = format!(
        "{ANSWERED}{}",
        match rule.server.as_str() {
            TAILNET_DNS | "" => via_name(network),
            server => server,
        }
    );
    let through = default.map(Route::name).unwrap_or_default();
    if rule.via == VIA_TAILNET || rule.via == VIA_NB {
        format!("{by} · {}", live_state(network, s, v))
    } else if v.phase != Phase::On {
        format!("{by} · asked through {through} · {WAITING}")
    } else if applies(&rule, s, v) {
        format!("{by} · asked through {through}")
    } else if default.is_some_and(|d| nb_exit_gone(v, d)) {
        format!("{by} · {through}'s exit node is gone, these names won't resolve")
    } else {
        // The default route's exit is in a network whose client is down.
        let exit = if default.is_some_and(|d| d.nb_exit.is_some()) { VIA_NB } else { VIA_TS };
        format!("{by} · {}", live_state(exit, s, v))
    }
}

/// Whether a tailnet or NetBird rule that runs is answered right now.
fn applies(rule: &DnsRule, s: &Setup, v: &VpnState) -> bool {
    let ts = v.ts_state.as_deref() == Some("Running");
    let nb = v.nb.as_ref().is_some_and(NbStatus::running);
    v.phase == Phase::On
        && match rule.via.as_str() {
            VIA_TAILNET => s.home.tailscale && ts,
            VIA_NB => s.home.netbird && !s.home.nb_refused && nb,
            "" => false,
            _ => s
                .route(Some(&s.default_route))
                .is_none_or(|r| (ts || r.ts_exit.is_none()) && (nb || r.nb_exit.is_none()) && !nb_exit_gone(v, r)),
        }
}

/// "3 rules from your tailnet, 1 not used"; none while they are off, or without any.
fn tailnet_summary(s: &Setup, v: &VpnState, unusable: &IndexSet<String>) -> Option<String> {
    let routes = tailnet_routes(s);
    if !s.home.tailscale || !s.prefs.tailnet_dns || routes.is_empty() {
        return None;
    }
    let lines: Vec<String> = routes.iter().map(|r| tailnet_line(r, s, v, unusable)).collect();
    Some(used_of("your tailnet", lines.iter().map(String::as_str)))
}

fn used_of<'a>(whose: &str, lines: impl ExactSizeIterator<Item = &'a str>) -> String {
    let count = format!("{} {}", lines.len(), if lines.len() == 1 { "rule" } else { "rules" });
    let idle = lines.filter(|l| !l.starts_with(ANSWERED)).count();
    let used = if idle == 0 { "all used".into() } else { format!("{idle} not used") };
    format!("{count} from {whose}, {used}")
}

/// Whether deleting `rule` hands its names to the tailnet's or NetBird's rules: the sentence that says so, none when
/// it doesn't.
fn takeover(rule: &DnsRule, s: &Setup, reported: Option<&str>, unusable: &IndexSet<String>) -> Option<String> {
    let after = remove_names(s, &rule.names);
    if after.home.tailscale && ts_domains(&after.home, reported).iter().any(|d| under(&rule.names, d)) {
        return None;
    }
    let runs = Rules::new(&after, reported, unusable);
    let who = |r: &DnsRule| match r.server.as_str() {
        TAILNET_DNS => "Tailscale".to_string(),
        "" => "NetBird".into(),
        _ => r.server.clone(),
    };
    let whose = |r: &crate::dns_rules::Running| if r.netbird { "Your NetBird network's" } else { "Your tailnet's" };
    if let Some(next) = runs.answer(&rule.names) {
        return (next.tailnets && next.placed)
            .then(|| format!("{} rule ({}) will be used instead.", whose(next), who(&next.rule)));
    }
    let narrower: Vec<&crate::dns_rules::Running> =
        runs.list.iter().filter(|r| r.tailnets && r.placed && under(&r.rule.names, &rule.names)).collect();
    match narrower[..] {
        [] => None,
        [r] => Some(format!("{} rule for {} ({}) will be used instead.", whose(r), r.rule.names, who(&r.rule))),
        [first, ..] => {
            let one = narrower.iter().all(|r| r.netbird == first.netbird);
            let names: Vec<&str> = narrower.iter().map(|r| r.rule.names.as_str()).collect();
            let whose = if one { whose(first) } else { "Your networks'" };
            Some(format!("{whose} rules ({}) will be used instead.", names.join(", ")))
        }
    }
}

/// The entrances' line: how many rules are the user's, how many of the tailnet's and NetBird's run, and how many don't work
/// while unbraid is on. Rules through Tailscale or NetBird aren't counted as failing while it comes up.
fn local_names_summary(s: &Setup, v: &VpnState) -> String {
    let own = &s.prefs.dns_rules;
    let runs = Rules::new(s, v.ts_suffix.as_deref(), &unusable(s, v));
    // NetBird's records are its own answers; a group of servers under a domain it answers itself is never asked.
    let covered = |r: &DnsRule| nb_covers_group(s, &r.names, v.ts_suffix.as_deref());
    let of = |nb: bool| -> Vec<&DnsRule> {
        let theirs = runs.list.iter().filter(|r| r.tailnets && r.netbird == nb).map(|r| &r.rule);
        theirs.filter(|r| nb && record(r) || !covered(r)).collect()
    };
    let (theirs, netbirds) = (of(false), of(true));
    let (coming, nb_coming) = (starting(VIA_TS, s, v), starting(VIA_NB, s, v));
    let failing = if v.phase == Phase::On {
        own.iter().filter(|r| rule_state(r, s, v) != APPLIED && !starting(&r.via, s, v)).count()
            + theirs.iter().filter(|r| !coming && !applies(r, s, v)).count()
            + netbirds.iter().filter(|r| !nb_coming && !applies(r, s, v)).count()
    } else {
        0
    };
    let counts = [
        (own.len(), "of yours"),
        (netbirds.len(), "from NetBird"),
        (theirs.len(), "from your tailnet"),
        (failing, "not working"),
    ];
    let said: Vec<String> = counts.iter().filter(|(n, _)| *n > 0).map(|(n, what)| format!("{n} {what}")).collect();
    if said.is_empty() { "None yet".into() } else { said.join(" · ") }
}

/// The row that opens the page, on Protection, Tailscale and NetBird.
pub(super) fn local_names_row(i: &Inputs) -> Row {
    row("Local names", local_names_summary(i.setup, i.vpn)).act(Act::Open, "names").icon(Glyph::Lan).end(End::Chevron)
}

fn duplicate(names: &str) -> String {
    format!("You already have a rule for {names}. Edit that one instead.")
}

/// Why the names typed can't have a rule yet; none when they can, or while nothing is typed. `editing`: the names of the
/// rule being changed, "" for a new one.
fn names_error(s: &Setup, raw: &str, editing: &str) -> Option<String> {
    if raw.trim().is_empty() {
        return None;
    }
    let Some(names) = canonical(raw) else { return Some("Use a name ending like lan or home.arpa".into()) };
    if let Some(why) = refusal(&names) {
        return Some(why.into());
    }
    if names == editing {
        return None;
    }
    if s.prefs.dns_rules.iter().any(|r| r.names == names) {
        return Some(duplicate(&names));
    }
    // A route's domain and one Tailscale carries are asked where they go: a rule for the same name would do nothing.
    carried(s).remove(names.as_str())
}

/// Why the address typed can't answer yet; none when it can. A rule whose tunnel or address stopped working can still be
/// renamed: its reach is checked only once the address or the tunnel changes.
fn server_error(s: &Setup, names: &str, raw: &str, via: &str, editing: &str) -> Option<String> {
    if raw.trim().is_empty() {
        return None;
    }
    let Some(server) = server(raw) else { return Some("Use an address like 192.168.1.1".into()) };
    let names = canonical(names)?;
    let same = |r: &DnsRule| r.names == editing && r.server == server && r.via == via;
    let rule = DnsRule { names, server: server.clone(), via: via.into() };
    if s.prefs.dns_rules.iter().any(same) || placeable(&rule, s, &IndexSet::new()) {
        None
    } else if via == VIA_WG || via == VIA_NB {
        Some(format!("Can't be reached through {}. Use a server on your home network.", via_name(via)))
    } else {
        Some("Can't be reached through Tailscale. Use a server on your home network, or pick Home WireGuard.".into())
    }
}

/// What the Add and Edit dialogs say of what's typed: each field's error, what to know before saving, and whether it can
/// be saved.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Typed {
    pub names: String,
    pub server: String,
    pub note: String,
    pub ready: bool,
}

pub fn check_names(s: &Setup, v: &VpnState, editing: &str, names: &str, server: &str, via: &str) -> Typed {
    let (names_bad, server_bad) = (names_error(s, names, editing), server_error(s, names, server, via, editing));
    let tunnel = (!editing.is_empty()).then(|| tunnel_note(via, editing, s, v)).flatten();
    let public = canonical(names).and_then(|n| public_ending(&n));
    Typed {
        ready: names_bad.is_none() && server_bad.is_none() && !names.trim().is_empty() && !server.trim().is_empty(),
        names: names_bad.unwrap_or_default(),
        server: server_bad.unwrap_or_default(),
        note: [tunnel, public].into_iter().flatten().collect::<Vec<_>>().join(" "),
    }
}

/// `s` with the rule typed, in place of the one for `editing` ("" adds it); else why it can't be saved.
pub fn save_names(s: &Setup, editing: &str, names: &str, server: &str, via: &str) -> Result<Setup, String> {
    if let Some(why) = names_error(s, names, editing).or_else(|| server_error(s, names, server, via, editing)) {
        return Err(why);
    }
    let (Some(names), Some(server)) = (canonical(names), crate::dns_rules::server(server)) else {
        return Err("Use a name ending like lan, and an address like 192.168.1.1".into());
    };
    let rule = DnsRule { names, server, via: via.into() };
    let mut s = s.clone();
    let rules = &mut s.prefs.dns_rules;
    match rules.iter().position(|r| r.names == editing) {
        Some(at) => rules[at] = rule,
        None if rules.len() >= MAX => return Err(format!("You can keep up to {MAX} rules.")),
        None => rules.push(rule),
    }
    Ok(s)
}

pub fn remove_names(s: &Setup, names: &str) -> Setup {
    let mut s = s.clone();
    s.prefs.dns_rules.retain(|r| r.names != names);
    s
}

/// The tailnet's own rules answer their names (`on`), or are left alone.
pub fn set_tailnet_rules(s: &Setup, on: bool) -> Setup {
    let mut s = s.clone();
    s.prefs.tailnet_dns = on;
    s
}

/// NetBird's own rules answer their names (`on`), or are left alone.
pub fn set_netbird_rules(s: &Setup, on: bool) -> Setup {
    let mut s = s.clone();
    s.prefs.netbird_dns = on;
    s
}

pub(super) fn local_names_page(i: &Inputs) -> (Vec<Group>, Vec<Dialog>) {
    let (s, v) = (i.setup, i.vpn);
    let own = &s.prefs.dns_rules;
    let tunnels = home_tunnels(s);
    let unusable = unusable(s, v);
    let mut rows: Vec<Row> = own
        .iter()
        .map(|r| row(&r.names, rule_line(r, s, v)).act(Act::Dialog, format!("names:{}", r.names)).end(End::Chevron))
        .collect();
    let mut note = "";
    if tunnels.is_empty() {
        rows.push(
            row("Set up Tailscale, NetBird or a home WireGuard tunnel first", "")
                .act(Act::Open, "local")
                .end(End::Chevron),
        );
    } else if own.len() < MAX {
        rows.push(Row { cta: true, ..row("Add names", "").act(Act::Dialog, "names:") });
        if own.is_empty() {
            note = "No names yet. Add one so names like printer.lan are answered at home.";
        }
    }
    let full = format!("You can keep up to {MAX}.");
    if own.len() >= MAX {
        note = &full;
    }
    let mut groups = vec![Group { caption: note.into(), ..group("Your rules", rows) }];
    if s.home.netbird_ready() {
        let reach = s.home.netbird;
        let sub =
            if reach { "Change them in the NetBird dashboard" } else { "Off while Reach your NetBird network is off" };
        let switch = row("Use your NetBird network's rules", sub).act(Act::NetbirdRules, "");
        let switch = switch.switch(reach && s.prefs.netbird_dns);
        let lines = netbird_lines(s, v);
        let caption = netbird_summary(s, &lines).unwrap_or_else(|| match () {
            _ if !lines.is_empty() => String::new(),
            _ if v.nb.as_ref().is_some_and(NbStatus::running) => {
                format!("Your NetBird network hasn't set any for particular domains. {APP} doesn't override all DNS.")
            }
            _ => "None known. They are read while NetBird is connected.".into(),
        });
        let switch = if reach { switch } else { switch.fixed() };
        let rows = std::iter::once(switch).chain(lines.into_iter().map(|(names, line)| row(names, line))).collect();
        groups.push(Group { caption, ..group("From your NetBird network", rows) });
    }
    if s.tailscale() || i.ts_node.is_some() || tailnet_copy(s).is_some() {
        let on = s.home.tailscale && s.prefs.tailnet_dns;
        let sub = if s.home.tailscale {
            "Set by your tailnet's admin. Read here, changed in Tailscale"
        } else {
            "Off while Reach your tailnet is off"
        };
        let switch = row("Use your tailnet's rules", sub).act(Act::TailnetRules, "").switch(on);
        let lines: Vec<Row> = tailnet_lines(s, v).into_iter().map(|(names, line)| row(names, line)).collect();
        let caption = if lines.iter().any(|r| r.sub == SIGN_IN_ROW) {
            SIGN_IN.into()
        } else if !lines.is_empty() {
            tailnet_summary(s, v, &unusable).unwrap_or_default()
        } else if tailnet_copy(s).is_some() {
            "Your tailnet hasn't set any.".into()
        } else {
            "Not read from Tailscale yet.".into()
        };
        let switch = if s.home.tailscale { switch } else { switch.fixed() };
        let rows = std::iter::once(switch).chain(lines).collect();
        groups.push(Group { caption, ..group("From your tailnet", rows) });
    }
    groups.push(caption(NOTE));

    let form = |editing: Option<&DnsRule>| {
        let names = editing.map_or("", |r| &r.names);
        // A rule whose tunnel is gone still shows it, so it can be renamed or moved to another.
        let mut offered = tunnels.clone();
        if let Some(gone) = editing.map(|r| [VIA_WG, VIA_NB].into_iter().find(|v| *v == r.via).unwrap_or(VIA_TS))
            && !offered.contains(&gone)
        {
            offered.push(gone);
        }
        let picked = editing.map_or_else(|| offered.first().copied().unwrap_or_default(), |r| &r.via);
        let choice = |via: &&str| row(via_name(via), "").value(*via);
        Dialog {
            inputs: vec![
                Input {
                    hint: "Covers every name under it, as lan does printer.lan".into(),
                    ..input("Names ending in", "lan", names)
                },
                Input {
                    hint: "A server on your home network".into(),
                    ..input("Answered by", "192.168.1.1", editing.map_or("", |r| &r.server))
                },
            ],
            rows: offered.iter().map(choice).collect(),
            other: if editing.is_some() {
                row("Delete", "").act(Act::Dialog, format!("unname:{names}")).danger()
            } else {
                Row::default()
            },
            ..prompt(
                format!("names:{names}"),
                if editing.is_some() { "Edit names" } else { "Add names" },
                if editing.is_some() {
                    "What answers those names, and through which tunnel"
                } else {
                    "Answered by your home network, through a home tunnel"
                },
                row(if editing.is_some() { "Save" } else { "Add" }, "").act(Act::SaveNames, names).value(picked),
            )
        }
    };
    let mut dialogs = vec![form(None)];
    for r in own {
        dialogs.push(form(Some(r)));
        dialogs.push(prompt(
            format!("unname:{}", r.names),
            format!("Delete your rule for {}?", r.names),
            takeover(r, s, v.ts_suffix.as_deref(), &unusable).unwrap_or_default(),
            row("Delete", "").act(Act::RemoveNames, &r.names).danger(),
        ));
    }
    (groups, dialogs)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::compiler::tests::strs;
    use crate::model::{Location, Prefs, TsDnsServer, WgPeer};
    use crate::ui::settings::tests::{World, titles};
    use std::slice::from_ref;

    const OFFICIAL: &str = "https://controlplane.tailscale.com";
    const HEADSCALE: &str = "https://hs.example.org";
    const FAR: &str = "Can't be reached through Tailscale. Use a server on your home network, or pick Home WireGuard.";
    const FAR_WG: &str = "Can't be reached through Home WireGuard. Use a server on your home network.";
    const TWICE: &str = "You already have a rule for lan. Edit that one instead.";
    const TS_OFF: &str = "Tailscale is off, these names won't resolve";

    /// unbraid on, Tailscale in `state` ("" for none yet).
    fn ts(state: &str) -> VpnState {
        VpnState {
            phase: Phase::On,
            ts_state: Some(state.to_string()).filter(|s| !s.is_empty()),
            ..VpnState::default()
        }
    }
    fn on() -> VpnState {
        ts("Running")
    }
    fn off() -> VpnState {
        VpnState::default()
    }

    /// A home WireGuard tunnel to a router that answers its own network.
    fn router(allowed: &str) -> WgPeer {
        WgPeer::new("Home", "k", strs(&["192.168.1.201/24"]), "k", "203.0.113.7:51820", strs(&[allowed]))
    }
    /// A setup with these tunnels to home, and these rules.
    fn home(tailscale: bool, wg: bool, rules: &[DnsRule]) -> Setup {
        let subnets = if tailscale { strs(&["192.168.1.0/24"]) } else { vec![] };
        Setup {
            home: Home { tailscale, subnets, wg: wg.then(|| router("192.168.1.0/24")), ..Home::default() },
            prefs: Prefs { dns_rules: rules.to_vec(), ..Prefs::default() },
            ..Setup::default()
        }
    }
    fn ts_home() -> Setup {
        home(true, false, &[])
    }
    fn wg_home() -> Setup {
        home(false, true, &[])
    }
    fn rule(names: &str, server: &str, via: &str) -> DnsRule {
        DnsRule { names: names.into(), server: server.into(), via: via.into() }
    }
    fn lan() -> DnsRule {
        rule("lan", "192.168.1.1", VIA_TS)
    }
    fn office() -> DnsRule {
        rule("office", "192.168.1.2", VIA_TS)
    }

    fn inside(addr: &str) -> TsDnsServer {
        TsDnsServer { addr: addr.into(), tailnet: true }
    }
    fn outside(addr: &str) -> TsDnsServer {
        TsDnsServer { tailnet: false, ..inside(addr) }
    }
    fn route(names: &str, servers: &[TsDnsServer]) -> TsDnsRoute {
        TsDnsRoute { names: names.into(), servers: servers.to_vec(), applies: true }
    }
    /// A rule Tailscale lists without applying it.
    fn listed(names: &str, servers: &[TsDnsServer]) -> TsDnsRoute {
        TsDnsRoute { applies: false, ..route(names, servers) }
    }
    /// The Netherlands by default, Tailscale on, with the tailnet's `routes` and the user's `own` rules.
    fn tailnet_setup(routes: &[TsDnsRoute], own: &[DnsRule]) -> Setup {
        let mut s = home(true, false, own);
        s.routes = vec![Route::new("nl", Location::country("nord", 153, "NL", "Netherlands"))];
        s.default_route = "nl".into();
        s.home.ts_dns = Some(TailnetDns {
            control_url: OFFICIAL.into(),
            tailnet: "example.com".into(),
            user: "userid:1".into(),
            routes: routes.to_vec(),
            confirmed: true,
        });
        s
    }
    fn change(s: &Setup, f: impl FnOnce(&mut Setup)) -> Setup {
        let mut s = s.clone();
        f(&mut s);
        s
    }
    fn doubt(s: &Setup) -> Setup {
        change(s, |s| s.home.ts_dns.as_mut().unwrap().confirmed = false)
    }
    fn none() -> IndexSet<String> {
        IndexSet::new()
    }
    fn line(r: &TsDnsRoute, s: &Setup, v: &VpnState) -> String {
        tailnet_line(r, s, v, &unusable(s, v))
    }

    #[test]
    fn a_rule_says_what_answers_it_and_whether_it_applies() {
        assert_eq!("Applied", rule_state(&lan(), &ts_home(), &on()));
        assert_eq!("Answered by 192.168.1.1 through Tailscale · Applied", rule_line(&lan(), &ts_home(), &on()));
        let wg = rule("lan", "192.168.1.1", VIA_WG);
        assert_eq!("Answered by 192.168.1.1 through Home WireGuard · Applied", rule_line(&wg, &wg_home(), &on()));
        for state in ["Stopped", "NeedsLogin", "NeedsMachineAuth", "InUseOtherUser"] {
            assert_eq!(TS_OFF, rule_state(&lan(), &ts_home(), &ts(state)), "{state}");
        }
        for v in
            [off(), VpnState { phase: Phase::Connecting, ..off() }, VpnState { phase: Phase::Off, ..ts("Starting") }]
        {
            assert_eq!(WAITING, rule_state(&lan(), &ts_home(), &v));
            assert_eq!(WAITING, rule_state(&wg, &wg_home(), &v));
        }
        assert_eq!("Tailscale isn't set up, these names won't resolve", rule_state(&lan(), &wg_home(), &on()));
        assert_eq!("Tailscale isn't set up, these names won't resolve", rule_state(&lan(), &wg_home(), &off()));
        assert_eq!("Home WireGuard isn't set up, these names won't resolve", rule_state(&wg, &ts_home(), &on()));
    }

    #[test]
    fn an_address_its_tunnel_does_not_reach_says_so() {
        let far = rule("lan", "10.0.0.53", VIA_WG);
        assert_eq!(
            "Not applied: 192.168.50.1 isn't reached through Tailscale",
            rule_state(&rule("lan", "192.168.50.1", VIA_TS), &ts_home(), &on())
        );
        assert_eq!("Not applied: 10.0.0.53 isn't reached through Home WireGuard", rule_state(&far, &wg_home(), &on()));
        let all = change(&wg_home(), |s| s.home.wg = Some(router("0.0.0.0/0")));
        assert_eq!("Applied", rule_state(&far, &all, &on()));
    }

    /// A route's domain, one Tailscale carries and the tailnet's own name are answered there, not by a rule; a rule for
    /// such a name is refused, and one saved before says which it is.
    #[test]
    fn a_name_something_else_answers_says_what() {
        let routed =
            change(&tailnet_setup(&[], &[lan()]), |s| s.routes[0].destinations = strs(&["lan", "example.com"]));
        let why = "Netherlands carries this name (Domains and networks)";
        assert_eq!(format!("Not applied: {why}"), rule_state(&lan(), &routed, &on()));
        assert_eq!(why, names_error(&routed, "example.com", "").unwrap());
        assert_eq!(None, names_error(&routed, "corp.example.com", ""), "a narrower name can have its own");
        assert_eq!("1 of yours · 1 not working", local_names_summary(&routed, &on()));
        let carried = change(&ts_home(), |s| s.home.domains = strs(&["corp.example"]));
        assert_eq!(
            "Tailscale carries this name (Home subnets and domains)",
            names_error(&carried, "corp.example", "").unwrap()
        );
        let own = change(&home(true, false, &[rule("hs.example", "192.168.1.1", VIA_TS)]), |s| {
            s.home.ts_control_url = Some(HEADSCALE.into());
            s.home.ts_suffix_allowed = Some("hs.example".into());
        });
        let v = VpnState { ts_suffix: Some("hs.example".into()), ..on() };
        assert_eq!(TS_ALREADY, rule_state(&own.prefs.dns_rules[0], &own, &v));
    }

    #[test]
    fn the_edit_dialog_warns_about_the_tunnel_picked() {
        let both = home(true, true, &[]);
        let off_now = "Tailscale is off. Names ending in office won't resolve until it is on again.";
        assert_eq!(None, tunnel_note(VIA_TS, "office", &ts_home(), &on()));
        for state in ["Stopped", "NeedsLogin", "NeedsMachineAuth", "InUseOtherUser"] {
            assert_eq!(off_now, tunnel_note(VIA_TS, "office", &ts_home(), &ts(state)).unwrap(), "{state}");
        }
        assert_eq!(
            "Tailscale isn't set up. Names ending in office won't resolve.",
            tunnel_note(VIA_TS, "office", &wg_home(), &on()).unwrap()
        );
        assert_eq!(
            "Home WireGuard isn't set up. Names ending in office won't resolve.",
            tunnel_note(VIA_WG, "office", &ts_home(), &on()).unwrap()
        );
        assert_eq!(None, tunnel_note(VIA_WG, "office", &both, &ts("Stopped")));
        assert_eq!(None, tunnel_note(VIA_TS, "office", &ts_home(), &off()));
        let s = home(true, true, &[rule("attic", "192.168.1.2", VIA_WG)]);
        let off_now = "Tailscale is off. Names ending in attic won't resolve until it is on again.";
        let note = |editing, via| check_names(&s, &ts("Stopped"), editing, "attic", "192.168.1.2", via).note;
        assert_eq!((off_now, ""), (note("attic", VIA_TS).as_str(), note("attic", VIA_WG).as_str()));
        assert_eq!("", note("", VIA_TS), "a new rule isn't warned");
    }

    /// Every engine start leaves Tailscale without a state for some seconds: starting, not off, and nothing fails yet.
    #[test]
    fn a_tunnel_still_coming_up_says_starting() {
        let stray = home(true, true, &[rule("nas", "10.9.9.9", VIA_WG)]);
        for state in ["", "NoState", "Starting"] {
            let v = ts(state);
            assert_eq!("Tailscale is starting", rule_state(&lan(), &ts_home(), &v), "{state}");
            assert_eq!(None, tunnel_note(VIA_TS, "office", &ts_home(), &v), "{state}");
            assert_eq!("1 of yours", local_names_summary(&home(true, false, &[lan()]), &v), "{state}");
            assert_eq!("1 of yours · 1 not working", local_names_summary(&stray, &v), "{state}");
        }
        assert_eq!("Applied", rule_state(&rule("lan", "192.168.1.1", VIA_WG), &wg_home(), &ts("")));
    }

    #[test]
    fn a_public_ending_warns_but_still_saves() {
        for (typed, name) in [("com", "com"), ("NL", "nl"), ("io", "io")] {
            let t = check_names(&ts_home(), &on(), "", typed, "192.168.1.1", VIA_TS);
            assert!(t.ready && t.names.is_empty(), "{typed}");
            assert_eq!(public_ending(name).unwrap(), t.note);
        }
        for name in ["lan", "home", "internal", "corp.example", "home.arpa"] {
            assert_eq!("", check_names(&ts_home(), &on(), "", name, "192.168.1.1", VIA_TS).note, "{name}");
        }
    }

    #[test]
    fn a_name_no_rule_can_have_says_why() {
        let error = |s: &Setup, raw: &str, editing: &str| names_error(s, raw, editing).unwrap_or_default();
        let (one, two) = (home(true, false, &[lan()]), home(true, false, &[lan(), office()]));
        assert_eq!("", error(&one, "  ", ""));
        for bad in ["la n".to_string(), "a".repeat(64)] {
            assert_eq!("Use a name ending like lan or home.arpa", error(&one, &bad, ""));
        }
        assert_eq!("Your tailnet's names are answered through Tailscale already", error(&one, "box.ts.net", ""));
        assert_eq!(TWICE, error(&one, "LAN", ""));
        assert_eq!("", error(&one, "lan", "lan"), "not a duplicate of itself");
        assert_eq!(TWICE, error(&two, "lan", "office"));
    }

    #[test]
    fn an_address_that_cannot_answer_says_why() {
        let error = |s: &Setup, names: &str, server: &str, via: &str| server_error(s, names, server, via, "");
        for bad in ["1.1.1", "100.100.100.100", "192.168.1.1000", "192.168.1.1 192.168.1.1", &"1".repeat(40)] {
            assert_eq!("Use an address like 192.168.1.1", error(&ts_home(), "lan", bad, VIA_TS).unwrap(), "{bad}");
        }
        for good in ["", "192.168.1.1", "100.64.0.5"] {
            assert_eq!(None, error(&ts_home(), "lan", good, VIA_TS), "{good}");
        }
        assert_eq!(FAR, error(&ts_home(), "lan", "8.8.8.8", VIA_TS).unwrap());
        assert_eq!(FAR_WG, error(&wg_home(), "lan", "10.0.0.53", VIA_WG).unwrap());
        assert_eq!(None, error(&ts_home(), "", "8.8.8.8", VIA_TS), "the names come first");
    }

    /// A rule whose tunnel is gone can be renamed, not moved to a server or a tunnel that doesn't reach it.
    #[test]
    fn a_dead_rule_can_still_be_renamed() {
        let gone = home(false, true, &[lan()]);
        let saved = save_names(&gone, "lan", "printer", "192.168.1.1", VIA_TS).unwrap();
        assert_eq!([rule("printer", "192.168.1.1", VIA_TS)], saved.prefs.dns_rules[..]);
        assert_eq!(FAR, save_names(&gone, "lan", "lan", "8.8.8.8", VIA_TS).unwrap_err());
        let here = home(true, false, &[lan()]);
        assert_eq!(FAR_WG, save_names(&here, "lan", "lan", "192.168.1.1", VIA_WG).unwrap_err());
    }

    #[test]
    fn a_rule_saves_only_whole_and_checked_again() {
        let ready = |names: &str, server: &str| check_names(&ts_home(), &on(), "", names, server, VIA_TS).ready;
        assert!(
            ready("lan", "192.168.1.1") && !ready("", "192.168.1.1") && !ready("lan", "") && !ready("lan", "8.8.8.8")
        );
        assert!(save_names(&ts_home(), "", "", "", VIA_TS).is_err());
        let s = save_names(&ts_home(), "", " LAN. ", " 192.168.1.1 ", VIA_TS).unwrap();
        assert_eq!([lan()], s.prefs.dns_rules[..]);
        assert_eq!(TWICE, save_names(&s, "", "lan", "192.168.1.2", VIA_TS).unwrap_err());
        // A full list takes no more, but the rules there can still be changed.
        let many: Vec<DnsRule> = (0..MAX).map(|n| rule(&format!("name{n}"), "192.168.1.1", VIA_TS)).collect();
        let full = home(true, false, &many);
        assert_eq!("You can keep up to 32 rules.", save_names(&full, "", "extra", "192.168.1.1", VIA_TS).unwrap_err());
        let moved = save_names(&full, "name0", "name0", "192.168.1.9", VIA_TS).unwrap();
        assert_eq!((MAX, "192.168.1.9"), (moved.prefs.dns_rules.len(), moved.prefs.dns_rules[0].server.as_str()));
        assert_eq!(MAX - 1, remove_names(&full, "name0").prefs.dns_rules.len());
    }

    #[test]
    fn a_tailnet_rule_says_who_answers_it() {
        let server = route("internal.example.net", &[inside("10.1.0.53")]);
        let port = route("port.example.net", &[inside("100.64.0.53:53")]);
        let itself = route("corp.example", &[]);
        let public = route("dual.example", &[outside("2001:db8::53"), outside("9.9.9.9")]);
        let s = tailnet_setup(&[server.clone(), port.clone(), itself.clone(), public.clone()], &[]);
        for (r, by) in [(&server, "10.1.0.53"), (&port, "100.64.0.53"), (&itself, "Tailscale")] {
            assert_eq!(format!("Answered by {by} · Applied"), line(r, &s, &on()));
            assert_eq!(format!("Answered by {by} · {WAITING}"), line(r, &s, &off()));
            assert_eq!(format!("Answered by {by} · Tailscale is starting"), line(r, &s, &ts("")));
            assert_eq!(format!("Answered by {by} · {TS_OFF}"), line(r, &s, &ts("Stopped")));
        }
        // A public server is asked through the default route, by the route's name.
        let nl = "Answered by 9.9.9.9 · asked through Netherlands";
        assert_eq!((nl.to_string(), nl.to_string()), (line(&public, &s, &on()), line(&public, &s, &ts("Stopped"))));
        assert_eq!(format!("{nl} · {WAITING}"), line(&public, &s, &off()));
        let exit = change(&s, |s| {
            let r = &mut s.routes[0];
            (r.ts_exit, r.ts_name) = (Some("100.64.0.9".into()), Some("office-exit".into()));
        });
        assert_eq!("Answered by 9.9.9.9 · asked through office-exit", line(&public, &exit, &on()));
        assert_eq!(format!("Answered by 9.9.9.9 · {TS_OFF}"), line(&public, &exit, &ts("Stopped")));
    }

    #[test]
    fn a_refused_tailnet_rule_says_why() {
        let no = |why: &str| format!("These names won't resolve: {why}");
        let public = route("corp.example", &[outside("8.8.8.8")]);
        let s = tailnet_setup(from_ref(&public), &[]);
        let by_default = |id: &str| change(&s, |s| s.default_route = id.into());
        assert_eq!(no("your default route is Direct"), line(&public, &by_default(DIRECT), &on()));
        assert_eq!(no("your default route is Block"), line(&public, &by_default(BLOCK), &on()));
        assert_eq!(no("your default route has no tunnel right now"), line(&public, &by_default("gone"), &on()));
        // A provider that gave no server leaves its routes without a tunnel, while unbraid is on.
        let stuck = VpnState { stuck: [("nord".to_string(), true)].into_iter().collect(), ..on() };
        assert_eq!(no("Netherlands has no tunnel right now"), line(&public, &s, &stuck));
        assert_eq!(none(), unusable(&s, &VpnState { phase: Phase::Off, ..stuck }));
        // So does going first through a route that is gone, or through one without a tunnel of its own.
        let via = |to: &str| change(&s, |s| s.routes[0].via = Some(to.into()));
        assert_eq!(no("Netherlands has no tunnel right now"), line(&public, &via("gone"), &on()));
        let mut chain = via("first");
        chain.routes.push(Route::new("first", Location::country("pia", 1, "SE", "Sweden")));
        assert_eq!(none(), unusable(&chain, &on()));
        let stuck = VpnState { stuck: [("pia".to_string(), true)].into_iter().collect(), ..on() };
        assert_eq!(IndexSet::from(["first".to_string(), chain.routes[0].id.clone()]), unusable(&chain, &stuck));
        // A Disguise on either end keeps the second route from starting; the first one runs.
        for provider in ["pia", "nord"] {
            let disguise = IndexMap::from([(crate::providers::DISGUISE_OPT.to_string(), "v2ray".to_string())]);
            let on_page = Setup { opts: [(provider.to_string(), disguise)].into_iter().collect(), ..chain.clone() };
            assert_eq!(IndexSet::from([chain.routes[0].id.clone()]), unusable(&on_page, &on()), "{provider}");
            assert_eq!(None, on_page.via_problem(&on_page.routes[0]));
        }
        let kind = no("unbraid can't use this kind of server");
        for servers in [
            vec![outside("https://dns.example.com/dns-query")],
            vec![inside("fd7a:115c:a1e0::53"), outside("8.8.8.8")],
            vec![inside("10.1.0.53:5353"), outside("10.0.0.9")],
            vec![outside(""), inside("100.64.0.53")],
        ] {
            let r = route("odd.example", &servers);
            assert_eq!(kind, line(&r, &tailnet_setup(from_ref(&r), &[]), &on()), "{servers:?}");
        }
        let private = route("priv.example", &[outside("10.0.0.53")]);
        assert_eq!(no("10.0.0.53 isn't reached through Tailscale"), line(&private, &s, &on()));
    }

    #[test]
    fn a_tailnet_rule_not_used_says_why() {
        let r = |names: &str| route(names, &[inside("10.1.0.53")]);
        let s = tailnet_setup(&[r("corp.example")], &[lan(), rule("office.lan", "192.168.1.2", VIA_TS)]);
        for (names, own) in [("lan", "lan"), ("printer.lan", "lan"), ("nas.office.lan", "office.lan")] {
            assert_eq!(format!("Your rule for {own} is used instead"), line(&r(names), &s, &on()));
        }
        assert_eq!("Not used: the switch is off", line(&r("corp.example"), &set_tailnet_rules(&s, false), &on()));
        let unreached = change(&s, |s| s.home.tailscale = false);
        assert_eq!("Not used while Reach your tailnet is off", line(&r("corp.example"), &unreached, &on()));
        assert_eq!(
            "Not applied: unbraid doesn't override all DNS",
            line(&listed(".", &[outside("8.8.8.8")]), &s, &on())
        );
        assert_eq!(
            "Not applied: this computer's own names are never looked up, so no rule can answer them",
            line(&listed("localhost", &[inside("10.1.0.53")]), &s, &on())
        );
        assert_eq!(TS_ALREADY, line(&listed("other.ts.net", &[inside("10.1.0.53")]), &s, &on()));
        assert_eq!(REVERSE, line(&listed("10.in-addr.arpa", &[inside("10.1.0.53")]), &doubt(&s), &on()));
        // Ours: a route's domain, and the local network's names while it answers them.
        let routed = change(&s, |s| s.routes[0].destinations = strs(&["corp.example"]));
        assert_eq!(
            "Not applied: Netherlands carries this name (Domains and networks)",
            line(&r("git.corp.example"), &routed, &on())
        );
        let theirs = r("home.arpa");
        assert!(line(&theirs, &s, &on()).starts_with("Not applied: your network answers these names"));
        assert_eq!("Answered by 10.1.0.53 · Applied", line(&theirs, &change(&s, |s| s.prefs.lan = false), &on()));
    }

    /// The tailnet's own domain: Tailscale's is answered, a Headscale one only once allowed.
    #[test]
    fn the_tailnets_own_domain() {
        let named = |d: &str| VpnState { ts_suffix: Some(d.into()), ..on() };
        let magic = route("tail1234.ts.net", &[]);
        let s = tailnet_setup(from_ref(&magic), &[]);
        assert_eq!("Answered by Tailscale · Applied", line(&magic, &s, &named("tail1234.ts.net")));
        let domain = route("corp.example", &[]);
        let headscale = change(&tailnet_setup(from_ref(&domain), &[]), |s| {
            s.home.ts_control_url = Some(HEADSCALE.into());
            s.home.ts_dns.as_mut().unwrap().control_url = HEADSCALE.into();
        });
        let v = named("corp.example");
        assert_eq!(
            "Not applied: device names under corp.example are off in Tailscale › Advanced settings",
            line(&domain, &headscale, &v)
        );
        assert_eq!("1 rule from your tailnet, 1 not used", tailnet_summary(&headscale, &v, &none()).unwrap());
        let allowed = change(&headscale, |s| s.home.ts_suffix_allowed = Some("corp.example".into()));
        assert_eq!("Answered by Tailscale · Applied", line(&domain, &allowed, &v));
        assert_eq!(TS_ALREADY, line(&route("corp.example", &[inside("10.1.0.53")]), &allowed, &v));
    }

    #[test]
    fn the_entrances_count_what_runs() {
        assert_eq!("None yet", local_names_summary(&ts_home(), &on()));
        let broken = rule("printer", "192.168.50.1", VIA_TS);
        let mine = home(true, false, &[lan(), broken]);
        assert_eq!("2 of yours · 1 not working", local_names_summary(&mine, &on()));
        assert_eq!("2 of yours", local_names_summary(&mine, &off()));
        let (a, b) = (route("a.example", &[inside("10.1.0.53")]), route("b.example", &[outside("8.8.8.8")]));
        let covered = route("lan", &[inside("10.1.0.53")]);
        let bad = route("bad.example", &[outside("https://dns.example/dns-query")]);
        let full = tailnet_setup(
            &[a.clone(), b.clone(), covered.clone(), listed(".", &[outside("8.8.8.8")])],
            &[lan(), office()],
        );
        assert_eq!("2 of yours · 2 from your tailnet", local_names_summary(&full, &on()));
        assert_eq!("2 of yours", local_names_summary(&set_tailnet_rules(&full, false), &on()));
        let failing = tailnet_setup(&[a.clone(), bad.clone()], &[lan()]);
        assert_eq!("1 of yours · 2 from your tailnet · 1 not working", local_names_summary(&failing, &on()));
        assert_eq!("1 of yours · 2 from your tailnet", local_names_summary(&failing, &off()));

        let summary = |s: &Setup| tailnet_summary(s, &on(), &none());
        let both = tailnet_setup(&[a.clone(), b.clone()], &[]);
        assert_eq!("2 rules from your tailnet, all used", summary(&both).unwrap());
        assert_eq!(
            "4 rules from your tailnet, 2 not used",
            summary(&tailnet_setup(&[a, b, covered, bad], &[lan()])).unwrap()
        );
        assert_eq!("2 rules from your tailnet, 2 not used", summary(&doubt(&both)).unwrap());
        assert_eq!(None, summary(&set_tailnet_rules(&both, false)));
        assert_eq!(None, summary(&tailnet_setup(&[], &[])));
    }

    /// Deleting a rule says which of the tailnet's takes over, and only when one does.
    #[test]
    fn deleting_a_rule_says_what_takes_over() {
        let narrow = route("office.lan", &[inside("10.1.0.54")]);
        let theirs = route("lan", &[inside("10.1.0.53")]);
        let after = |names: &str, own: &[DnsRule], routes: &[TsDnsRoute]| {
            // The local network's own names out of the way, as they answer before the tailnet's rules.
            let s = change(&tailnet_setup(routes, own), |s| s.prefs.lan = false);
            takeover(own.iter().find(|r| r.names == names).unwrap(), &s, None, &none())
        };
        let printer = rule("printer.lan", "192.168.1.2", VIA_TS);
        let by = |who: &str| Some(format!("Your tailnet's rule ({who}) will be used instead."));
        assert_eq!(by("10.1.0.53"), after("lan", &[lan()], from_ref(&theirs)));
        assert_eq!(by("10.1.0.53"), after("printer.lan", from_ref(&printer), from_ref(&theirs)));
        assert_eq!(None, after("printer.lan", &[lan(), printer], from_ref(&theirs)), "another of yours covers it");
        let own = rule("example", "192.168.1.1", VIA_TS);
        let (itself, public) = (route("self.example", &[]), route("pub.example", &[outside("8.8.8.8")]));
        let bad = route("bad.example", &[outside("https://dns.example/dns-query")]);
        assert_eq!(None, after("example", from_ref(&own), from_ref(&bad)), "refused names go to nobody");
        assert_eq!(
            Some("Your tailnet's rule for self.example (Tailscale) will be used instead.".into()),
            after("example", from_ref(&own), &[bad, itself.clone()])
        );
        assert_eq!(
            Some("Your tailnet's rules (self.example, pub.example) will be used instead.".into()),
            after("example", from_ref(&own), &[itself, public.clone()])
        );
        assert_eq!(None, after("lan", &[lan()], &[public]));
        assert_eq!(
            Some("Your tailnet's rule for office.lan (10.1.0.54) will be used instead.".into()),
            after("lan", &[lan()], &[narrow])
        );
        let s = change(&tailnet_setup(&[theirs], &[lan()]), |s| s.prefs.lan = false);
        assert_eq!(None, takeover(&lan(), &set_tailnet_rules(&s, false), None, &none()));
        assert_eq!(None, takeover(&lan(), &doubt(&s), None, &none()));
    }

    fn mesh(dns: &[TsDnsRoute]) -> Home {
        Home {
            netbird: true,
            nb_management_url: Some("https://nb.example.org".into()),
            nb_private_key: Some("k".into()),
            nb_dns: dns.to_vec(),
            ..Home::default()
        }
    }
    /// The Netherlands by default, NetBird on with its `routes`.
    fn netbird_setup(routes: &[TsDnsRoute]) -> Setup {
        Setup { home: mesh(routes), ..change(&tailnet_setup(&[], &[]), |s| s.home = Home::default()) }
    }
    fn nb(state: &str) -> NbStatus {
        NbStatus { state: state.into(), ..NbStatus::default() }
    }
    fn nb_on() -> VpnState {
        VpnState { nb: Some(nb("running")), ..on() }
    }
    fn nb_line(r: &TsDnsRoute, s: &Setup, v: &VpnState) -> String {
        let none = unusable(s, v);
        netbird_line(r, s, v, &none, &Rules::new(s, v.ts_suffix.as_deref(), &none))
    }

    /// NetBird's rows say who answers and through what, or why the names don't resolve, as the tailnet's do.
    #[test]
    fn netbirds_rules_say_how_they_run() {
        let a = route("a.example", &[inside("100.101.0.53:53")]);
        let itself = route("b.example", &[]);
        let lost = route("c.example", &[outside("10.0.0.53:53")]);
        let s = netbird_setup(&[a.clone(), itself.clone(), lost.clone()]);
        let with = |n: NbStatus| VpnState { nb: Some(n), ..on() };
        assert_eq!("Answered by 100.101.0.53 · Applied", nb_line(&a, &s, &nb_on()));
        assert_eq!("Answered by NetBird · Applied", nb_line(&itself, &s, &nb_on()));
        assert_eq!("Answered by NetBird · Applied when unbraid is on", nb_line(&itself, &s, &off()));
        assert_eq!("Answered by NetBird · NetBird is starting", nb_line(&itself, &s, &on()));
        assert_eq!(
            "Answered by NetBird · NetBird is off, these names won't resolve",
            nb_line(&itself, &s, &with(nb("failed")))
        );
        let retrying = NbStatus { error: Some("x".into()), ..nb("starting") };
        assert_eq!(
            "Answered by NetBird · NetBird can't reach its server yet, these names won't resolve",
            nb_line(&itself, &s, &with(retrying))
        );
        let refused = change(&s, |s| s.home.nb_refused = true);
        assert_eq!("Refused until you sign in to NetBird again", nb_line(&itself, &refused, &nb_on()));
        let accepted = NbStatus { registered: true, ..nb("starting") };
        assert_eq!("Refused until NetBird connects", nb_line(&itself, &refused, &with(accepted)));
        assert_eq!("These names won't resolve: 10.0.0.53 isn't reached through NetBird", nb_line(&lost, &s, &nb_on()));
        let lines = netbird_lines(&s, &nb_on());
        assert_eq!("3 rules from your NetBird network, 1 not used", netbird_summary(&s, &lines).unwrap());
        let reverse = listed("10.in-addr.arpa", &[inside("100.101.0.53:53")]);
        assert_eq!(REVERSE, nb_line(&reverse, &s, &nb_on()));
        for shared in ["co.uk", "*.bank"] {
            let said = nb_line(&listed(shared, &[]), &s, &nb_on());
            assert!(said.starts_with("Not applied: "), "{shared}: {said}");
        }
        let off_rules = set_netbird_rules(&s, false);
        assert_eq!("Not used: the switch is off", nb_line(&a, &off_rules, &nb_on()));
        assert_eq!(None, netbird_summary(&off_rules, &netbird_lines(&off_rules, &nb_on())));
        let no_reach = change(&s, |s| s.home.netbird = false);
        assert_eq!("Not used while Reach your NetBird network is off", nb_line(&a, &no_reach, &nb_on()));

        assert_eq!("3 from NetBird · 1 not working", local_names_summary(&s, &nb_on()));
        assert_eq!("3 from NetBird", local_names_summary(&s, &off()));
        let mine = rule("a.example", "192.168.1.1", VIA_NB);
        let own = change(&s, |s| s.prefs.dns_rules = vec![mine.clone()]);
        assert_eq!("Your rule for a.example is used instead", nb_line(&a, &own, &nb_on()));
        assert_eq!(
            Some("Your NetBird network's rule (100.101.0.53) will be used instead.".into()),
            takeover(&mine, &own, None, &none())
        );
        // The same names from both networks: the tailnet's rule is the one used.
        let both = change(&tailnet_setup(from_ref(&a), &[]), |s| {
            s.home = Home { tailscale: true, ts_dns: s.home.ts_dns.clone(), ..mesh(from_ref(&a)) }
        });
        assert_eq!("Your tailnet's rule for a.example is used instead", nb_line(&a, &both, &nb_on()));
        assert!(line(&a, &both, &nb_on()).starts_with(ANSWERED));
        assert_eq!("1 from your tailnet", local_names_summary(&both, &nb_on()));
    }

    /// Under a domain NetBird answers itself no group of servers is asked, the tailnet's or its own, but for NetBird's own
    /// server and the sign-in page.
    #[test]
    fn a_domain_netbird_answers_whole() {
        let theirs = route("apps.mesh.example", &[inside("100.100.0.53")]);
        let base = tailnet_setup(from_ref(&theirs), &[]);
        let nb_home = |f: &dyn Fn(&mut Home)| {
            change(&base, |s| {
                s.home = Home { tailscale: true, ts_dns: s.home.ts_dns.clone(), ..mesh(&[]) };
                s.home.nb_suffix_allowed = Some("mesh.example".into());
                f(&mut s.home);
            })
        };
        let whole = nb_home(&|_| {});
        assert_eq!(NB_ALREADY, line(&theirs, &whole, &nb_on()));
        assert_eq!("None yet", local_names_summary(&whole, &nb_on()));
        let server = nb_home(&|h| h.nb_management_url = Some("https://nb.apps.mesh.example".into()));
        let page = nb_home(&|h| h.nb_sign_in_host = Some("login.apps.mesh.example".into()));
        for split in [server, page] {
            assert_eq!("Answered by 100.100.0.53 · Applied", line(&theirs, &split, &nb_on()));
            assert_eq!("1 from your tailnet", local_names_summary(&split, &nb_on()));
        }
        let taken_back = nb_home(&|h| h.nb_suffix_allowed = None);
        assert_eq!("Answered by 100.100.0.53 · Applied", line(&theirs, &taken_back, &nb_on()));

        let group = route("apps.mesh.example", &[inside("100.101.0.53")]);
        let record = route("apps.mesh.example", &[]);
        let mut s = netbird_setup(&[record.clone(), group.clone()]);
        s.home.nb_suffix_allowed = Some("mesh.example".into());
        assert_eq!("Answered by NetBird · Applied", nb_line(&record, &s, &nb_on()));
        assert_eq!(NB_ALREADY, nb_line(&group, &s, &nb_on()));
        assert_eq!("1 from NetBird", local_names_summary(&s, &nb_on()));
        let mine = rule("printer.mesh.example", "192.168.1.1", VIA_NB);
        assert_eq!(NB_ALREADY, rule_state(&mine, &s, &nb_on()));
    }

    /// The user's own rule through NetBird: starting, out of reach, off, and for a server none of its networks has.
    #[test]
    fn a_rule_of_yours_through_netbird() {
        let s = netbird_setup(&[]);
        let mine = rule("lan", "192.168.77.1", VIA_NB);
        let with = |n: NbStatus| VpnState { nb: Some(n), ..on() };
        let there = NbStatus { routes: strs(&["192.168.77.0/24"]), ..nb("running") };
        assert_eq!(APPLIED, rule_state(&mine, &s, &with(there)));
        assert_eq!("Not applied: 192.168.77.1 isn't reached through NetBird", rule_state(&mine, &s, &nb_on()));
        assert_eq!("NetBird is starting", rule_state(&mine, &s, &on()));
        // A route through its exit node carries the internet, not a private server outside its networks.
        let exit = change(&s, |s| {
            s.routes.push(Route { nb_exit: Some("exit".into()), ..Route::new("nbx", Location::default()) });
            s.apps.insert("firefox".into(), "nbx".into());
        });
        assert_eq!("Not applied: 192.168.77.1 isn't reached through NetBird", rule_state(&mine, &exit, &nb_on()));
        assert_eq!([VIA_NB], home_tunnels(&s)[..]);
        assert!(home_tunnels(&set_netbird_reach(&exit, false)).is_empty(), "an exit node alone isn't enough");
        let retrying = NbStatus { error: Some("x".into()), ..nb("starting") };
        assert_eq!(
            Some("NetBird can't reach its server yet. Names ending in lan won't resolve until it does.".into()),
            tunnel_note(VIA_NB, "lan", &s, &with(retrying))
        );
        assert_eq!(
            Some("NetBird is off. Names ending in lan won't resolve until it is on again.".into()),
            tunnel_note(VIA_NB, "lan", &s, &with(nb("failed")))
        );
        assert_eq!(
            Some("Can't be reached through NetBird. Use a server on your home network.".into()),
            server_error(&s, "lan", "9.9.9.9", VIA_NB, "")
        );
        let v = world(s, nb_on(), "netbird").view();
        assert_eq!(("NetBird", "From your NetBird network"), (v.over.as_str(), v.groups[1].label.as_str()));
        assert_eq!((Act::NetbirdRules, true), (v.groups[1].rows[0].act, v.groups[1].rows[0].checked));
        assert!(v.groups[1].caption.starts_with("Your NetBird network hasn't set any"));
    }

    fn world(s: Setup, v: VpnState, over: &str) -> World {
        World { setup: s, vpn: v, ..World::new() }.at(&[over, "names"])
    }

    /// The page: a row per rule, Add names, the tailnet's rules under their switch, and the dialogs each row opens.
    #[test]
    fn the_page() {
        let r = route("corp.example", &[inside("10.1.0.53")]);
        let auto = route("64.100.in-addr.arpa", &[]);
        let v = world(tailnet_setup(&[r.clone(), auto], &[lan()]), on(), "dns").view();
        assert_eq!(("Protection", "Local names", true), (v.over.as_str(), v.title.as_str(), v.back));
        assert_eq!(["lan", "Add names"], titles(&v.groups[0])[..]);
        assert_eq!((Act::Dialog, "names:lan"), (v.groups[0].rows[0].act, v.groups[0].rows[0].arg.as_str()));
        assert_eq!(["Use your tailnet's rules", "corp.example"], titles(&v.groups[1])[..]);
        assert!(v.groups[1].rows[0].checked && v.groups[1].rows[0].act == Act::TailnetRules);
        assert_eq!("1 rule from your tailnet, all used", v.groups[1].caption);
        assert_eq!(NOTE, v.groups[2].caption);
        let keys: Vec<&str> = v.dialogs.iter().map(|d| d.key.as_str()).collect();
        assert_eq!(["names:", "names:lan", "unname:lan"], keys[..]);
        let edit = &v.dialogs[1];
        assert_eq!(["lan", "192.168.1.1"], [&edit.inputs[0].value, &edit.inputs[1].value].map(String::as_str));
        assert_eq!(
            (Act::SaveNames, "lan", VIA_TS),
            (edit.confirm.act, edit.confirm.arg.as_str(), edit.confirm.value.as_str())
        );
        assert_eq!((Act::Dialog, "unname:lan"), (edit.other.act, edit.other.arg.as_str()));

        let from_ts = world(ts_home(), on(), "tailscale").view();
        assert_eq!("Tailscale", from_ts.over);
        assert_eq!("Not read from Tailscale yet.", from_ts.groups[1].caption);
        assert!(from_ts.groups[0].caption.starts_with("No names yet."));
        let empty = world(tailnet_setup(&[], &[]), on(), "dns").view();
        assert_eq!("Your tailnet hasn't set any.", empty.groups[1].caption);
        let waits = world(doubt(&tailnet_setup(from_ref(&r), &[])), on(), "dns").view();
        assert_eq!((SIGN_IN_ROW, SIGN_IN), (waits.groups[1].rows[1].sub.as_str(), waits.groups[1].caption.as_str()));
        // Another server's copy is never shown.
        let moved = change(&tailnet_setup(&[r], &[]), |s| s.home.ts_control_url = Some(HEADSCALE.into()));
        assert_eq!(1, world(moved, on(), "dns").view().groups[1].rows.len());
    }

    /// Without a tunnel the page leads to setting one up; a rule whose tunnel is gone stays, and its dialog offers both.
    #[test]
    fn the_page_without_a_tunnel() {
        let v = world(home(false, false, &[]), on(), "dns").view();
        let first = &v.groups[0].rows[0];
        assert_eq!(
            ("Set up Tailscale, NetBird or a home WireGuard tunnel first", Act::Open, "local"),
            (first.title.as_str(), first.act, first.arg.as_str())
        );
        assert_eq!(2, v.groups.len(), "nothing from a tailnet");
        let gone = world(home(false, true, &[lan()]), on(), "dns").view();
        let edit = gone.dialogs.iter().find(|d| d.key == "names:lan").unwrap();
        assert_eq!(["Home WireGuard", "Tailscale"], [&edit.rows[0].title, &edit.rows[1].title].map(String::as_str));
        // Tailscale kept signed in, but off: its rules stay listed, their switch greyed.
        let mut w = world(change(&tailnet_setup(&[], &[]), |s| s.home.tailscale = false), on(), "dns");
        w.ts_node = Some(SignIn::Browser);
        let switch = &w.view().groups[1].rows[0];
        assert_eq!((Act::None, false), (switch.act, switch.checked));
        assert_eq!("Off while Reach your tailnet is off", switch.sub);
    }
}
