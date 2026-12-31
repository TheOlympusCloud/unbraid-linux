//! Switches to the profile set for the network the computer is on ([`Setup::on_wifi`], [`Setup::on_net`]), as the tray
//! does. Only while connected, and never while a dialog is open: what one edits doesn't change under it.
//!
//! What it knows is one [`State`], changed by one function per thing that happens. A decision is made once a network
//! lasted [`SETTLE`], and waits for its save: leaving that network, a profile picked by hand, or an edit of its rule makes
//! it void. One that couldn't be saved is made again. Only a save, a pick, or a network without a rule is [`State::acted`]
//! on, so a profile picked by hand stays until the computer leaves the network or that network's rule changes.

use crate::limits;
use crate::model::{MAX_WIFI_RULES, PREVIOUS, Setup, WIFI, eq_ignore_case, wifi_name};
use crate::networks::Net;
use crate::providers;
use crate::store::Store;
use crate::vpn::{self, Live, Phase, profiles};
use indexmap::IndexMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::watch;
use tokio::time::Instant;

/// How long a network must last before a switch, so a short drop passes without one.
pub const SETTLE: Duration = Duration::from_secs(5);
/// While a provider's limit holds a switch back, it is asked this often whether the account's other apps left room.
const RECOUNT: Duration = Duration::from_secs(60);

/// What the key of a Wi-Fi network's own rule starts with, before its name: it never meets a kind of network's key,
/// whatever the network is called.
const NAMED: &str = "wifi:";

/// Rule key → profile.
pub type Rules = IndexMap<String, String>;

/// The key of the rule for the Wi-Fi called `name`.
pub fn named(name: &str) -> String {
    format!("{NAMED}{name}")
}

/// The rules `s` holds, by key: each kind of network's, and each Wi-Fi's of its own ([`named`]).
pub fn rules(s: &Setup) -> Rules {
    let own = s.on_wifi.iter().map(|(name, p)| (named(name), p.clone()));
    s.on_net.iter().map(|(k, p)| (k.clone(), p.clone())).chain(own).collect()
}

/// `s` with the rule `key` for `profile`, none to have no such rule. What is wrong when it can't be.
pub fn with_rule(s: &Setup, key: &str, profile: Option<&str>) -> Result<Setup, String> {
    let mut s = s.clone();
    let wifi = key.strip_prefix(NAMED);
    let Some(p) = profile else {
        match wifi {
            Some(name) => s.on_wifi.shift_remove(name),
            None => s.on_net.shift_remove(key),
        };
        return Ok(s);
    };
    match s.profiles.iter().find(|x| x.name == p) {
        None => return Err(format!("There is no profile {p}.")),
        Some(x) if !x.ready() => return Err(format!("{p} needs a default route first.")),
        Some(_) if eq_ignore_case(p, PREVIOUS) => return Err(format!("{p} can't be chosen: a switch may replace it.")),
        Some(_) => {}
    }
    match wifi {
        Some(name) if !wifi_name(name) => return Err(WIFI_NAME.into()),
        Some(name) if !s.on_wifi.contains_key(name) && s.on_wifi.len() >= MAX_WIFI_RULES => return Err(wifi_full()),
        Some(name) => s.on_wifi.insert(name.into(), p.into()),
        None => s.on_net.insert(key.into(), p.into()),
    };
    Ok(s)
}

/// The profiles a rule can name ([`with_rule`]).
pub fn choices(s: &Setup) -> Vec<String> {
    s.profiles.iter().map(|p| p.name.clone()).filter(|p| with_rule(s, WIFI, Some(p)).is_ok()).collect()
}

/// What a Wi-Fi's name can be, said of one that can't.
pub const WIFI_NAME: &str = "A Wi-Fi name is 1 to 32 bytes, with no control characters.";

/// Said of a list of Wi-Fi names that takes no more.
pub fn wifi_full() -> String {
    format!("{} keeps up to {MAX_WIFI_RULES} Wi-Fi names.", crate::APP)
}

/// A network by the key of the rule that applies on it: a secured Wi-Fi's own when it has one, else its kind's. An open
/// Wi-Fi takes the rule for any Wi-Fi whatever it is called: a copied name must not pick that profile.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Here {
    pub id: String,
    pub key: Option<String>,
}

impl Here {
    pub fn new(n: &Net, rules: &Rules) -> Here {
        let own = n.name.as_deref().filter(|_| n.kind == Some(WIFI) && n.secure).map(named);
        let key = own.filter(|k| rules.contains_key(k)).or(n.kind.map(str::to_string));
        Here { id: n.id.clone(), key }
    }
}

/// Switch to `profile` on network `net`, by the rule `key`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Decision {
    pub net: String,
    pub key: String,
    pub profile: String,
}

/// What was last done about a network.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Acted {
    /// Its rule was applied, or it has none.
    ByRule,
    /// A profile was picked by hand: it holds when another key applies too.
    ByHand,
    /// The switch by its rule couldn't be carried out, for lack of room or connections.
    Blocked,
}

/// What the switch by network knows. In memory only: after a restart the rules apply again.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct State {
    pub here: Option<Here>,
    /// What was done about the network now, with the rules then: it is decided again only once its own differs from them.
    acted: Option<(Acted, Rules)>,
    /// The decision that waits for its save.
    pending: Option<Decision>,
    /// Numbers what a network has to last from: each arrival, and each time it is to be decided afresh.
    stay: u32,
}

impl State {
    /// The network now, none offline. The same one under another key (its name read, a rule set or removed) is decided
    /// afresh, unless a pick holds there.
    fn seen(&mut self, here: Option<Here>) {
        if self.here == here {
            return;
        }
        let same = matches!((&self.here, &here), (Some(a), Some(b)) if a.id == b.id);
        self.acted = self.acted.take().filter(|(how, _)| same && *how == Acted::ByHand);
        (self.here, self.pending) = (here, None);
        self.stay += 1;
    }

    /// A profile was picked by hand under `rules`: it holds on the network now. Offline it is for none.
    fn picked(&mut self, rules: Rules) {
        (self.acted, self.pending) = (self.here.as_ref().map(|_| (Acted::ByHand, rules)), None);
    }

    /// Profile `old` is called `new` now: no change to what was acted on.
    fn renamed(&mut self, old: &str, new: &str) {
        let rules = self.acted.iter_mut().flat_map(|(_, r)| r.values_mut());
        rules.filter(|p| *p == old).for_each(|p| *p = new.into());
    }

    /// The user set, changed or removed the rule `key`: it is decided afresh, also when it reads as before.
    fn rule_edited(&mut self, key: &str) {
        self.acted.iter_mut().for_each(|(_, r)| r.retain(|k, _| k != key));
        self.stay += 1;
    }

    /// Another setup is in place: its rules are decided afresh, whatever was done under the old ones.
    fn replaced(&mut self) {
        (self.acted, self.pending) = (None, None);
        self.stay += 1;
    }

    /// Profile `name` was deleted: what was acted on doesn't carry over to another made under that name.
    fn deleted(&mut self, name: &str) {
        self.acted.iter_mut().for_each(|(_, r)| r.retain(|_, p| p != name));
    }

    /// The network lasted long enough, counted from `stay`: what to switch to, if anything.
    fn settled(&mut self, stay: u32, rules: &Rules) -> Option<Decision> {
        let here = self.here.clone().filter(|_| stay == self.stay)?;
        let (net, key) = (here.id, here.key?);
        let rule = rules.get(&key);
        if self.acted.as_ref().is_some_and(|(_, r)| r.get(&key) == rule) {
            return None;
        }
        let Some(profile) = rule.cloned() else {
            self.acted = Some((Acted::ByRule, rules.clone()));
            return None;
        };
        self.pending = Some(Decision { net, key, profile });
        self.pending.clone()
    }

    /// About to save `d` under `rules`, or to note it `blocked`: whether to. Not once it is void, nor in a `dialog`.
    fn commit(&mut self, d: &Decision, rules: &Rules, dialog: bool, blocked: bool) -> bool {
        let ok = self.pending.take().as_ref() == Some(d) && !dialog && rules.get(&d.key) == Some(&d.profile);
        if ok {
            self.acted = Some((if blocked { Acted::Blocked } else { Acted::ByRule }, rules.clone()));
        }
        ok
    }

    /// What blocked the switch is gone: it is decided afresh, unless a pick replaced it since.
    fn unblocked(&mut self) {
        if matches!(self.acted, Some((Acted::Blocked, _))) {
            self.acted = None;
            self.stay += 1;
        }
    }
}

/// A switch by network that didn't happen, and why: Routes keeps saying it, as a notification may be off or replaced.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NotSwitched {
    pub profile: String,
    key: String,
    net: String,
    pub why: String,
}

impl NotSwitched {
    /// Still true of setup `s` with the switch at `m`: the computer is still on that network, and its rule still names
    /// this profile, which exists and isn't in use. One made under the name of a deleted or renamed one has no such rule.
    pub fn holds(&self, s: &Setup, m: &State) -> bool {
        m.here.as_ref().is_some_and(|h| h.id == self.net && h.key.as_ref() == Some(&self.key))
            && rules(s).get(&self.key) == Some(&self.profile)
            && s.profile.as_ref() != Some(&self.profile)
            && s.profiles.iter().any(|p| p.name == self.profile)
    }
}

/// What to do about a profile a rule names.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Step {
    /// It is in use, is gone, or has no default route yet: the Profiles page says so.
    Nothing,
    Switch,
    Blocked(String),
}

/// Whether setup `s` can switch to `name` by itself. `over`: whether the switch takes a provider over its connection
/// limit (the window would ask first, which nothing here can).
pub fn decide(s: &Setup, name: &str, over: impl Fn(&Setup, &Setup) -> bool) -> Step {
    if s.profile.as_deref() == Some(name) || !s.profiles.iter().any(|p| p.name == name && p.ready()) {
        return Step::Nothing;
    }
    let next = s.use_keeping(name, PREVIOUS);
    if next.profile.as_deref() != Some(name) {
        return Step::Blocked(format!(
            "Not switched to {name}: there is no room to keep your current setup as a profile. Delete a profile, or \
             choose a profile yourself."
        ));
    }
    if over(s, &next) {
        return Step::Blocked(format!(
            "Not switched to {name}: it needs more connections than a provider allows. Choose it yourself to decide what \
             to do."
        ));
    }
    Step::Switch
}

/// The switch as the app runs it ([`Live::auto`]).
#[derive(Default)]
pub struct Auto {
    pub model: watch::Sender<State>,
    pub not_switched: watch::Sender<Option<NotSwitched>>,
    /// When an open dialog last said so.
    dialog: Mutex<Option<Instant>>,
}

impl Auto {
    fn step<T>(&self, f: impl FnOnce(&mut State) -> T) -> T {
        let mut out = None;
        self.model.send_if_modified(|s| {
            let before = s.clone();
            out = Some(f(s));
            *s != before
        });
        out.expect("ran at once")
    }

    /// The one place a profile picked by hand is noted, the one in use too: it holds on the network the computer is on.
    pub fn picked(&self, s: &Setup) {
        self.not_switched.send_replace(None);
        self.step(|m| m.picked(rules(s)));
    }

    /// Profile `old` is called `new` now.
    pub fn renamed(&self, old: &str, new: &str) {
        self.step(|m| m.renamed(old, new));
    }

    /// Profile `name` was deleted.
    pub fn deleted(&self, name: &str) {
        self.step(|m| m.deleted(name));
    }

    /// The user set, changed or removed the rule `key`.
    pub fn rule_edited(&self, key: &str) {
        self.step(|m| m.rule_edited(key));
    }

    /// A backup was restored: what wasn't switched, and what was picked, belong to the setup that is gone.
    pub fn replaced(&self) {
        self.not_switched.send_replace(None);
        self.step(State::replaced);
    }

    /// A dialog shows: each says so every second while it is open.
    pub fn dialog_shows(&self) {
        *self.dialog.lock().unwrap() = Some(Instant::now());
    }

    fn dialog_open(&self) -> bool {
        self.dialog.lock().unwrap().is_some_and(|t| t.elapsed() < Duration::from_secs(2))
    }

    /// The switch that didn't happen, while it still holds.
    pub fn card(&self, s: &Setup) -> Option<NotSwitched> {
        self.not_switched.borrow().clone().filter(|c| c.holds(s, &self.model.borrow()))
    }
}

/// The network now under the key that `rules` give it.
fn refresh(live: &Live, rules: &Rules) {
    let here = live.network.borrow().net.as_ref().map(|n| Here::new(n, rules));
    live.auto.step(|m| m.seen(here));
}

fn over(live: &Live, store: &Store) -> impl Fn(&Setup, &Setup) -> bool {
    let accounts = store.current_accounts();
    move |old, new| live.over(old, new, &accounts).is_some()
}

/// The accounts to ask what is in use before `s` switches to `name`: those it opens more tunnels to, whose provider can
/// say. None without room for the switch, as nothing changes then.
fn counted(s: &Setup, name: &str, mut accounts: IndexMap<String, String>) -> IndexMap<String, String> {
    let next = s.use_keeping(name, PREVIOUS);
    accounts.retain(|id, account| {
        limits::tunnels(&next, id) > limits::tunnels(s, id)
            && providers::get(id).is_some_and(|p| p.counts_in_use(account))
    });
    accounts
}

/// Counts them again: the last count can be old, as it is only kept up while the window is open. Without an answer it
/// stays, until it runs out. Blocks.
fn recount(live: &Live, store: &Store, name: &str) {
    let accounts = counted(&store.current(), name, store.current_accounts());
    live.counts.ask_all(&accounts, |id| live.tunnels(id));
}

/// Follows the network for as long as the app runs. Call it inside the async runtime.
pub fn watch(live: &'static Live, store: Arc<Store>) {
    let (mut state, mut setup, mut accounts) = (live.state.subscribe(), store.setup(), store.accounts());
    let (mut nets, mut model) = (live.network.subscribe(), live.auto.model.subscribe());
    let mut card = live.auto.not_switched.subscribe();
    tokio::spawn(async move {
        // The stay and the rules to decide on, and when: none once decided.
        let mut armed: (Option<(u32, Rules)>, Option<Instant>) = (None, None);
        // When to count again for a switch that a limit holds back.
        let mut again: Option<Instant> = None;
        loop {
            let on = state.borrow_and_update().phase == Phase::On;
            nets.borrow_and_update();
            let signed_in = accounts.borrow_and_update().clone();
            let s = setup.borrow_and_update().clone();
            let rules = rules(&s);
            refresh(live, &rules);
            let m = model.borrow_and_update().clone();
            card.borrow_and_update();
            keep_card(live, &store, &s, &m);
            let visit = (on && !rules.is_empty() && m.here.is_some_and(|h| h.key.is_some())).then_some((m.stay, rules));
            if armed.0 != visit {
                armed = (visit.clone(), visit.map(|_| Instant::now() + SETTLE));
            }
            let due = armed.1;
            let held = live.auto.not_switched.borrow().as_ref().map(|c| c.profile.clone());
            let held = held.filter(|name| on && !counted(&s, name, signed_in).is_empty());
            again = held.as_ref().map(|_| again.unwrap_or_else(|| Instant::now() + RECOUNT));
            tokio::select! {
                _ = state.changed() => {}
                _ = nets.changed() => {}
                _ = accounts.changed() => {}
                _ = setup.changed() => {}
                _ = model.changed() => {}
                _ = card.changed() => {}
                _ = tokio::time::sleep_until(due.unwrap_or_else(Instant::now)), if due.is_some() => {
                    let stay = armed.0.as_ref().map_or(0, |v| v.0);
                    // In a dialog, or not saved after all: decided again once the network lasted from here.
                    let done = !live.auto.dialog_open() && act(live, &store, stay).await;
                    armed.1 = (!done).then(|| Instant::now() + SETTLE);
                }
                _ = tokio::time::sleep_until(again.unwrap_or_else(Instant::now)), if again.is_some() => {
                    again = None;
                    let (st, name) = (store.clone(), held.unwrap_or_default());
                    let _ = tokio::task::spawn_blocking(move || recount(live, &st, &name)).await;
                }
            }
        }
    });
}

/// The card goes for good once it no longer holds. Its words follow the reason; with none left, the switch is made after
/// all, decided afresh.
fn keep_card(live: &Live, store: &Store, s: &Setup, m: &State) {
    let Some(card) = live.auto.not_switched.borrow().clone() else { return };
    // A provider that no longer answers doesn't make room.
    live.counts.hold(&counted(s, &card.profile, store.current_accounts()));
    let now = card.holds(s, m).then(|| decide(s, &card.profile, over(live, store)));
    let next = match &now {
        Some(Step::Blocked(why)) => Some(NotSwitched { why: why.clone(), ..card.clone() }),
        _ => None,
    };
    live.auto.not_switched.send_if_modified(|c| {
        let ours = c.as_ref() == Some(&card) && *c != next;
        if ours {
            *c = next;
        }
        ours
    });
    if now == Some(Step::Switch) {
        live.auto.step(State::unblocked);
    }
}

/// Decides on the network that lasted since `stay`, and switches. False when a decision wasn't saved.
async fn act(live: &'static Live, store: &Arc<Store>, stay: u32) -> bool {
    // Settings that won't open are not changed, and nothing is decided on them.
    if store.unreadable.borrow().is_some() {
        return true;
    }
    let now = rules(&store.current());
    let Some(d) = live.auto.step(|m| m.settled(stay, &now)) else { return true };
    let (st, to) = (store.clone(), d.clone());
    let done = tokio::task::spawn_blocking(move || {
        recount(live, &st, &to.profile);
        switch(live, &st, &to)
    });
    let done = done.await;
    match done.unwrap_or(None) {
        None => return false,
        Some(Step::Nothing) => {}
        Some(Step::Blocked(why)) => {
            vpn::alert(crate::APP, &why);
            live.auto.not_switched.send_replace(Some(NotSwitched { profile: d.profile, key: d.key, net: d.net, why }));
        }
        Some(Step::Switch) => {
            live.auto.not_switched.send_replace(None);
            profiles::started(&d.profile);
            tokio::spawn(followed(d.profile));
        }
    }
    true
}

/// Saves `d`, checked inside the store's own change: a move to another network, a pick, an edit of the rule or a dialog
/// meanwhile wins, and room taken since blocks it. What was done of it; none when it is void.
fn switch(live: &Live, store: &Store, d: &Decision) -> Option<Step> {
    let over = over(live, store);
    let mut done = None;
    store.update(|s| {
        let rules = rules(s);
        refresh(live, &rules);
        let to = decide(s, &d.profile, &over);
        let blocked = matches!(to, Step::Blocked(_));
        let saved = live.auto.step(|m| m.commit(d, &rules, live.auto.dialog_open(), blocked));
        done = saved.then_some(to);
        if done == Some(Step::Switch) { s.use_keeping(&d.profile, PREVIOUS) } else { s.clone() }
    });
    done
}

/// A switch the engine refused is undone ([`profiles::watch`]): said here too, as nobody may be at the window.
async fn followed(to: String) {
    let mut switching = profiles::switching().subscribe();
    let _ = switching.wait_for(|s| s.as_ref() != Some(&to)).await;
    // The refusal is noted right after.
    let mut refused = profiles::refused().subscribe();
    let no = tokio::time::timeout(Duration::from_secs(5), refused.wait_for(|r| r.as_ref().is_some_and(|r| r.to == to)));
    if let Ok(Ok(r)) = no.await {
        let kept = r.as_ref().and_then(|r| r.kept.clone()).unwrap_or_else(|| "Your setup".into());
        drop(r);
        vpn::alert(crate::APP, &format!("Couldn't switch to {to}. {kept} is still in use."));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{CABLE, Location, MAX_PROFILES, Profile, Route};
    use crate::networks::Status;
    use crate::providers::airvpn;
    use rand::prelude::*;
    use serde_json::json;
    use std::sync::atomic::{AtomicUsize, Ordering};

    fn map(pairs: &[(&str, &str)]) -> Rules {
        pairs.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect()
    }

    /// Home in use; any Wi-Fi takes Home, a cable Trip, the Wi-Fi called Office takes Work; Empty has no default route.
    fn base() -> Setup {
        let profiles = [("Home", "nl"), ("Trip", "us"), ("Work", "us"), ("Empty", "")];
        Setup {
            routes: vec![
                Route::new("nl", Location::country("nord", 153, "NL", "Netherlands")),
                Route::new("us", Location::country("nord", 228, "US", "United States")),
            ],
            default_route: "nl".into(),
            profiles: profiles.map(|(n, r)| Profile::new(n, r)).to_vec(),
            profile: Some("Home".into()),
            on_net: map(&[(WIFI, "Home"), (CABLE, "Trip")]),
            on_wifi: map(&[("Office", "Work")]),
            ..Setup::default()
        }
    }

    /// A setup no profile holds, and no room to keep it as one.
    fn full() -> Setup {
        let mut s = Setup { profile: None, default_route: "us".into(), apps: map(&[("org.a", "nl")]), ..base() };
        s.profiles.extend((s.profiles.len()..MAX_PROFILES).map(|n| Profile::new(&format!("P{n}"), "nl")));
        s
    }

    fn wifi(id: &str, name: Option<&str>, secure: bool) -> Net {
        let name = name.map(str::to_string);
        Net { id: id.into(), kind: Some(WIFI), name, secure, interface: "wlan0".into() }
    }

    fn cable(id: &str) -> Net {
        Net { id: id.into(), kind: Some(CABLE), interface: "eth0".into(), ..Net::default() }
    }

    /// A computer that moves between networks, with the setup its user edits, driven as the app drives the switch.
    struct Pc {
        setup: Setup,
        net: Option<Net>,
        m: State,
    }

    impl Pc {
        fn new(setup: Setup) -> Pc {
            Pc { setup, net: None, m: State::default() }
        }
        fn rules(&self) -> Rules {
            rules(&self.setup)
        }
        fn refresh(&mut self) {
            let rules = self.rules();
            self.m.seen(self.net.as_ref().map(|n| Here::new(n, &rules)));
        }
        fn on(&mut self, net: impl Into<Option<Net>>) {
            self.net = net.into();
            self.refresh();
        }
        fn key(&self) -> Option<&str> {
            self.m.here.as_ref()?.key.as_deref()
        }
        fn pick(&mut self, profile: &str) {
            self.setup = self.setup.use_profile(profile);
            let rules = self.rules();
            self.m.picked(rules);
        }
        fn rule(&mut self, key: &str, profile: Option<&str>) {
            self.setup = with_rule(&self.setup, key, profile).unwrap();
            self.m.rule_edited(key);
            self.refresh();
        }
        fn delete(&mut self, profile: &str) {
            self.setup = self.setup.forget(profile);
            self.m.deleted(profile);
            self.refresh();
        }
        fn restore(&mut self, setup: Setup) {
            self.setup = setup;
            self.m.replaced();
            self.refresh();
        }
        fn rename(&mut self, old: &str, new: &str) {
            self.setup = self.setup.rename(old, new);
            self.m.renamed(old, new);
            self.refresh();
        }
        fn settled(&mut self) -> Option<Decision> {
            let (stay, rules) = (self.m.stay, self.rules());
            self.m.settled(stay, &rules)
        }
        /// The network lasted: decided and saved. The profile switched to, or the reason it wasn't.
        fn settle(&mut self) -> Option<Result<String, NotSwitched>> {
            let d = self.settled()?;
            let (to, rules) = (decide(&self.setup, &d.profile, |_, _| false), self.rules());
            let blocked = matches!(to, Step::Blocked(_));
            assert!(self.m.commit(&d, &rules, false, blocked), "nothing came in between");
            match to {
                Step::Nothing => None,
                Step::Switch => {
                    self.setup = self.setup.use_keeping(&d.profile, PREVIOUS);
                    Some(Ok(d.profile))
                }
                Step::Blocked(why) => Some(Err(NotSwitched { profile: d.profile, key: d.key, net: d.net, why })),
            }
        }
        fn switches_to(&mut self) -> Option<String> {
            self.settle().map(|r| r.expect("room for it"))
        }
    }

    fn step(s: &Setup, key: &str, over: bool) -> Step {
        rules(s).get(key).map_or(Step::Nothing, |p| decide(s, p, |_, _| over))
    }

    #[test]
    fn a_new_kind_of_network_takes_its_profile() {
        let s = base();
        assert_eq!(Step::Switch, step(&s, CABLE, false));
        // In use already, no rule, or one naming a profile that can't be used yet or is gone: nothing, and nothing said.
        assert_eq!(Step::Nothing, step(&s, WIFI, false));
        for on in [&[][..], &[(CABLE, "Empty")], &[(CABLE, "Gone")]] {
            assert_eq!(Step::Nothing, step(&Setup { on_net: map(on), ..s.clone() }, CABLE, false), "{on:?}");
        }
    }

    #[test]
    fn a_switch_that_cannot_happen_says_why() {
        let blocked = |s: &Setup, over| match step(s, CABLE, over) {
            Step::Blocked(why) => why,
            other => panic!("{other:?}"),
        };
        let why = blocked(&base(), true);
        assert!(why.starts_with("Not switched to Trip: it needs more connections than a provider allows."), "{why}");
        // A setup in no profile is kept as Previous first; with no room for it, nothing switches.
        let loose = Setup { profiles: base().profiles, ..full() };
        assert_eq!(Step::Switch, step(&loose, CABLE, false));
        assert_eq!(PREVIOUS, loose.use_keeping("Trip", PREVIOUS).profiles.last().unwrap().name);
        assert!(
            blocked(&full(), false).starts_with("Not switched to Trip: there is no room to keep your current setup")
        );
        // Kept over an older one under the name that one has, so a rule that names it still does.
        let mut named = loose;
        named.profiles.push(Profile::new("previous", "nl"));
        named.on_net = map(&[(WIFI, "previous")]);
        assert_eq!("previous", named.use_keeping("Trip", PREVIOUS).profiles.last().unwrap().name);
    }

    /// Decided once per network and the profile its rule names: a pick there stays until the computer leaves it.
    #[test]
    fn a_profile_picked_by_hand_stays() {
        let mut pc = Pc::new(base());
        pc.on(cable("1"));
        assert_eq!(Some("Trip".into()), pc.switches_to());
        pc.pick("Work");
        assert_eq!(None, pc.settle());
        pc.rule(WIFI, Some("Trip")); // another network's rule: nothing here
        assert_eq!(None, pc.settle());
        pc.rule(CABLE, Some("Home")); // a new rule for this one applies over it
        assert_eq!(Some("Home".into()), pc.switches_to());
        pc.pick("Work");
        pc.on(None);
        assert_eq!(None, pc.settle());
        pc.on(cable("2")); // plugged in again
        assert_eq!(Some("Home".into()), pc.switches_to());
        // Picking the profile in use holds it as well, and a pick made offline is for no network.
        pc.on(cable("3"));
        pc.pick("Home");
        pc.rule(WIFI, None);
        assert_eq!(None, pc.settle());
        pc.on(None);
        pc.pick("Work");
        pc.on(cable("4"));
        assert_eq!(Some("Home".into()), pc.switches_to());
    }

    /// A restored setup's rules apply on the network the computer is on, whatever was picked before.
    #[test]
    fn a_restored_setup_is_decided_afresh() {
        let mut pc = Pc::new(base());
        pc.on(cable("1"));
        pc.pick("Work");
        assert_eq!(None, pc.settle());
        pc.restore(Setup { profile: Some("Home".into()), ..base() });
        assert_eq!(Some("Trip".into()), pc.switches_to());
    }

    /// The rule for the network the computer is on, removed and set again as it was: decided afresh.
    #[test]
    fn an_edited_rule_forgets_the_pick() {
        let mut pc = Pc::new(base());
        pc.on(cable("1"));
        pc.pick("Work");
        pc.rule(CABLE, None);
        assert_eq!(None, pc.settle());
        pc.rule(CABLE, Some("Trip"));
        assert_eq!(Some("Trip".into()), pc.switches_to());
        pc.pick("Work");
        pc.rule(CABLE, Some("Trip")); // the same rule set again
        assert_eq!(Some("Trip".into()), pc.switches_to());
    }

    /// A secured Wi-Fi takes the rule for its name, over the one for any Wi-Fi. An open one, one whose name isn't known
    /// and any other network never do, whatever they are called.
    #[test]
    fn a_wifi_takes_the_rule_for_its_name() {
        let mut s = base();
        s.on_wifi = map(&[("Office", "Work"), ("wifi:Office", "Trip"), (CABLE, "Trip"), ("office", "Home")]);
        let r = rules(&s);
        let key = |n: &Net| Here::new(n, &r).key.unwrap();
        assert_eq!("Work", r[&key(&wifi("1", Some("Office"), true))]);
        assert_eq!("Trip", r[&key(&wifi("1", Some("wifi:Office"), true))]);
        assert_eq!("Home", r[&key(&wifi("1", Some("office"), true))]);
        assert_eq!("wifi:ethernet", key(&wifi("1", Some(CABLE), true)), "a name that is a kind's word");
        for other in [wifi("1", Some("Office"), false), wifi("1", None, true), wifi("1", Some("Office "), true)] {
            assert_eq!(WIFI, key(&other), "{other:?}");
        }
        let named_cable = Net { name: Some("Office".into()), secure: true, ..cable("1") };
        assert_eq!(CABLE, key(&named_cable));
        assert_eq!(None, Here::new(&Net { kind: None, ..named_cable }, &r).key);
    }

    /// Joined before its name was read: the rule for any Wi-Fi first, then its own once the name is known. A pick made in
    /// between holds, as its rules named Work for Office already.
    #[test]
    fn a_name_read_late_applies_unless_a_pick_holds() {
        let away = base().use_profile("Trip");
        let mut pc = Pc::new(away.clone());
        pc.on(wifi("5", None, false));
        assert_eq!(Some("Home".into()), pc.switches_to());
        pc.on(wifi("5", Some("Office"), true));
        assert_eq!(Some("Work".into()), pc.switches_to());
        assert_eq!(None, pc.settle(), "once per visit");

        let mut pc = Pc::new(base());
        pc.on(wifi("5", None, false));
        pc.pick("Trip");
        pc.on(wifi("5", Some("Office"), true));
        assert_eq!((None, Some("Trip")), (pc.settle(), pc.setup.profile.as_deref()));

        // An open network called Office takes the rule for any Wi-Fi.
        let mut pc = Pc::new(away);
        pc.on(wifi("6", Some("Office"), false));
        assert_eq!(Some("Home".into()), pc.switches_to());
    }

    #[test]
    fn rules_edited_on_a_named_wifi() {
        let mut pc = Pc::new(base());
        pc.on(wifi("5", Some("Office"), true));
        assert_eq!(Some("Work".into()), pc.switches_to());
        pc.pick("Trip");
        for to in [Some("Home"), None] {
            pc.rule("wifi:Cafe", to);
            assert_eq!(None, pc.settle(), "another name's rule");
        }
        pc.rule("wifi:Office", Some("Home"));
        assert_eq!(Some("Home".into()), pc.switches_to());
        // Its rule removed: the one for any Wi-Fi. Set for the first time while on it: its own.
        pc.rule("wifi:Office", None);
        assert_eq!(Some(WIFI), pc.key());
        assert_eq!(None, pc.settle(), "Home already");
        pc.pick("Trip");
        pc.rule("wifi:Office", Some("Work"));
        assert_eq!(Some("Work".into()), pc.switches_to());
        // Renamed, nothing changes; deleted, its rule goes with it and the one for any Wi-Fi applies.
        pc.rename("Work", "Desk");
        assert_eq!(Some("wifi:Office"), pc.key());
        assert_eq!(None, pc.settle());
        pc.delete("Desk");
        assert_eq!(Some("Home".into()), pc.switches_to());
    }

    /// What happens between a decision and its save wins over it.
    #[test]
    fn a_decision_overtaken_is_not_saved() {
        let decided = || {
            let mut pc = Pc::new(base());
            pc.on(cable("1"));
            let d = pc.settled().unwrap();
            assert_eq!("Trip", d.profile);
            (pc, d)
        };
        type Way = fn(&mut Pc);
        let ways: [(&str, Way); 6] = [
            ("left", |pc| pc.on(wifi("2", None, false))),
            ("back", |pc| {
                pc.on(None);
                pc.on(cable("1"));
            }),
            ("picked", |pc| pc.pick("Work")),
            ("edited", |pc| pc.rule(CABLE, Some("Work"))),
            ("deleted", |pc| pc.delete("Trip")),
            ("renamed", |pc| pc.rename("Trip", "Away")),
        ];
        for (what, happen) in ways {
            let (mut pc, d) = decided();
            happen(&mut pc);
            let rules = pc.rules();
            assert!(!pc.m.commit(&d, &rules, false, false), "{what}");
        }
        // In a dialog it isn't saved, and is decided again after.
        let (mut pc, d) = decided();
        let rules = pc.rules();
        assert!(!pc.m.commit(&d, &rules, true, false));
        assert_eq!(Some("Trip".into()), pc.switches_to());
        // The timer of an earlier stay decides nothing.
        let mut pc = Pc::new(base());
        pc.on(cable("1"));
        let (stay, rules) = (pc.m.stay, pc.rules());
        pc.on(cable("2"));
        assert_eq!(None, pc.m.settled(stay, &rules));
        // A name lost before the save: the pick made under the name's rule still holds.
        let mut pc = Pc::new(base());
        pc.on(wifi("5", Some("Office"), true));
        pc.switches_to();
        pc.pick("Trip");
        pc.rule("wifi:Office", Some("Home"));
        let d = pc.settled().unwrap();
        pc.on(wifi("5", None, false));
        let rules = pc.rules();
        assert!(!pc.m.commit(&d, &rules, false, false));
        assert_eq!((None, Some("Trip")), (pc.settle(), pc.setup.profile.as_deref()));
    }

    /// The card names its profile by the rule that chose it: renamed, deleted, switched to or left, it goes.
    #[test]
    fn the_card_holds_only_for_its_own_profile() {
        let mut pc = Pc::new(full());
        pc.on(cable("1"));
        let card = pc.settle().unwrap().unwrap_err();
        assert_eq!("Trip", card.profile);
        assert!(card.holds(&pc.setup, &pc.m));
        for (what, s) in [
            ("in use", Setup { profile: Some("Trip".into()), ..full() }),
            ("deleted", full().forget("Trip")),
            ("another rule", with_rule(&full(), CABLE, Some("Home")).unwrap()),
        ] {
            assert!(!card.holds(&s, &pc.m), "{what}");
        }
        // Renamed, then another profile made under the old name: the card doesn't act on that one.
        let mut renamed = full().rename("Trip", "Away");
        renamed.profiles.push(Profile::new("Trip", "nl"));
        assert!(!card.holds(&renamed, &pc.m));
        pc.on(None);
        assert!(!card.holds(&pc.setup, &pc.m), "offline");
        pc.on(cable("2"));
        assert!(!card.holds(&pc.setup, &pc.m), "plugged in again");

        // On a Wi-Fi it never says the network's name, and goes when another rule applies there.
        let name = "Zebra-5G-Attic";
        let mut pc = Pc::new(with_rule(&full(), &named(name), Some("Work")).unwrap());
        pc.on(wifi("5", Some(name), true));
        let card = pc.settle().unwrap().unwrap_err();
        assert!(card.holds(&pc.setup, &pc.m) && !card.why.contains(name));
        pc.on(wifi("5", None, false));
        assert!(!card.holds(&pc.setup, &pc.m));
    }

    /// Blocked for lack of room: nothing again while it stays so. Room made, it is decided afresh; not over a pick.
    #[test]
    fn a_blocked_switch_is_made_once_there_is_room() {
        let blocked = || {
            let mut pc = Pc::new(full());
            pc.on(cable("1"));
            assert!(pc.settle().unwrap().is_err());
            assert_eq!(None, pc.settle());
            pc
        };
        // Deleting any profile frees it, whatever else was edited or renamed.
        for free in [
            (|pc| pc.delete("P5")) as fn(&mut Pc),
            |pc| {
                pc.rename("Work", "Desk");
                pc.delete("Desk");
            },
            |pc| {
                pc.rule(WIFI, None);
                pc.delete("Home");
            },
        ] {
            let mut pc = blocked();
            free(&mut pc);
            pc.m.unblocked();
            assert_eq!(Some("Trip".into()), pc.switches_to());
        }
        let mut pc = blocked();
        let rules = pc.rules();
        pc.m.picked(rules);
        pc.m.unblocked();
        assert_eq!(None, pc.settle());
    }

    /// What a rule can be set to, and what is said when it can't.
    #[test]
    fn rules_that_cannot_be_set() {
        let mut s = base();
        s.profiles.push(Profile::new("previous", "nl"));
        assert_eq!(vec!["Home", "Trip", "Work"], choices(&s));
        let why = |key: &str, p: &str| with_rule(&s, key, Some(p)).unwrap_err();
        assert_eq!("There is no profile Gone.", why(WIFI, "Gone"));
        assert_eq!("Empty needs a default route first.", why(WIFI, "Empty"));
        assert_eq!("previous can't be chosen: a switch may replace it.", why("wifi:Office", "previous"));
        for name in ["", "  ", "Home\t5G", &"é".repeat(17)] {
            assert_eq!(WIFI_NAME, why(&named(name), "Home"), "{name:?}");
        }
        s.on_wifi = (0..MAX_WIFI_RULES).map(|n| (format!("Wi-Fi {n}"), "Home".into())).collect();
        assert!(with_rule(&s, "wifi:One more", Some("Home")).unwrap_err().contains("64 Wi-Fi names"));
        assert_eq!("Trip", with_rule(&s, "wifi:Wi-Fi 3", Some("Trip")).unwrap().on_wifi["Wi-Fi 3"], "one it has");
        let fewer = with_rule(&s, "wifi:Wi-Fi 3", None).unwrap();
        assert_eq!((MAX_WIFI_RULES - 1, s.on_net.clone()), (fewer.on_wifi.len(), fewer.on_net));
        assert_eq!(map(&[(CABLE, "Trip")]), with_rule(&s, WIFI, None).unwrap().on_net);
    }

    /// Random days, seeded so a failure can be replayed: a pick holds until the network is left or its rule changes, a
    /// network not decided on gets its rule, and nothing is decided twice.
    #[test]
    fn a_hand_pick_holds_until_the_network_is_left() {
        const NAMES: [&str; 3] = ["Office", "Cafe", "Attic"];
        for seed in 0..2_000 {
            let r = &mut StdRng::seed_from_u64(seed);
            let mut pc = Pc::new(base());
            let (mut visits, mut names, mut log) = (0, 0, format!("seed {seed}:"));
            // The rules when this network was last decided or picked on, none since it was joined; and whether that was a pick.
            let (mut seen, mut held): (Option<Rules>, bool) = (None, false);
            for _ in 0..60 {
                let was = pc.key().map(str::to_string);
                let e = r.random_range(0..12);
                log += &format!(" {e}");
                match e {
                    0..3 => {
                        let Some(key) = was.clone() else {
                            assert_eq!(None, pc.settled(), "{log}");
                            continue;
                        };
                        let rules = pc.rules();
                        let due = seen.as_ref().is_none_or(|s| s.get(&key) != rules.get(&key));
                        let got = pc.settled();
                        assert!(got.as_ref().is_none_or(|d| pc.m.commit(d, &rules, false, false)), "{log}");
                        assert_eq!(rules.get(&key).filter(|_| due), got.as_ref().map(|d| &d.profile), "{log}");
                        if due {
                            (seen, held) = (Some(rules), false);
                        }
                    }
                    3 | 4 => {
                        visits += 1;
                        let id = visits.to_string();
                        let name = NAMES.choose(r).copied().filter(|_| r.random_range(0..4) > 0);
                        pc.on(if r.random_range(0..3) == 0 { cable(&id) } else { wifi(&id, name, r.random()) });
                        (seen, held) = (None, false);
                    }
                    5 => {
                        pc.on(None);
                        (seen, held) = (None, false);
                    }
                    6 | 7 => {
                        let to = pc.setup.profiles.choose(r).map(|p| p.name.clone()).unwrap_or_default();
                        pc.pick(&to);
                        held = pc.net.is_some();
                        seen = held.then(|| pc.rules());
                    }
                    8 | 9 => {
                        let key = match r.random_range(0..4) {
                            0 => WIFI.to_string(),
                            1 => CABLE.into(),
                            _ => named(NAMES.choose(r).unwrap()),
                        };
                        let to = choices(&pc.setup).choose(r).cloned().filter(|_| r.random_range(0..4) > 0);
                        pc.rule(&key, to.as_deref());
                        seen.iter_mut().for_each(|s| s.retain(|k, _| *k != key));
                    }
                    10 => {
                        let old = pc.setup.profiles.choose(r).map(|p| p.name.clone()).unwrap_or_default();
                        names += 1;
                        let new = format!("R{names}");
                        pc.rename(&old, &new);
                        seen.iter_mut()
                            .flat_map(|s| s.values_mut())
                            .filter(|p| **p == old)
                            .for_each(|p| *p = new.clone());
                    }
                    _ if pc.setup.profiles.len() > 2 => {
                        let gone = pc.setup.profiles.choose(r).unwrap().name.clone();
                        pc.delete(&gone);
                        seen.iter_mut().for_each(|s| s.retain(|_, p| *p != gone));
                    }
                    _ => {}
                }
                // Another rule applies on the same network now: decided afresh, but for a pick.
                if (8..12).contains(&e) && !held && pc.key().map(str::to_string) != was {
                    seen = None;
                }
            }
        }
    }

    /// What the user does in the window, the tray or a command reaches the switch: a profile picked, the one in use too,
    /// or once a question before it is answered; and a profile renamed or deleted, or a rule changed.
    #[test]
    fn what_the_user_does_is_noted() {
        let mut s = base();
        s.profiles.push(Profile::with_apps("Both", "nl", &[("firefox", "us")]));
        s.opts.insert("nord".into(), map(&[(crate::limits::LIMIT_OPT, "1")]));
        let w = crate::ui::tests::world(s, &[("nord", "{}")]);
        let auto = &w.live.auto;
        let join = |id: &str| auto.step(|m| m.seen(Some(Here { id: id.into(), key: Some(CABLE.into()) })));
        let holds = || matches!(auto.model.borrow().acted, Some((Acted::ByHand, _)));
        join("1");
        w.ui.use_profile("Home", None);
        assert!(holds(), "the one in use");
        join("2");
        assert!(!holds());
        w.ui.use_profile("Trip", None);
        assert!(holds());
        join("3");
        w.ui.use_profile("Both", None);
        assert!(!holds(), "NordVPN's limit is asked about first");
        let ask = w.ui.limit_ask.borrow().clone().expect("asked");
        (ask.apply)();
        assert!(holds());
        let rule = || auto.model.borrow().acted.as_ref().and_then(|a| a.1.get(CABLE).cloned());
        w.ui.rename_profile("Trip", "Home");
        assert_eq!(Some("Trip".into()), rule(), "that name is taken");
        w.ui.rename_profile("Trip", " Tour ");
        assert_eq!(Some("Tour".into()), rule());
        w.ui.forget_profile("Tour");
        assert_eq!(None, rule());
        let stay = || auto.model.borrow().stay;
        let before = stay();
        assert_eq!(Err("Empty needs a default route first.".into()), w.ui.set_rule(CABLE, Some("Empty")));
        assert_eq!(before, stay());
        assert_eq!(Ok(()), w.ui.set_rule(CABLE, Some("Work")));
        assert_eq!((before + 1, Some("Work")), (stay(), w.setup().on_net.get(CABLE).map(String::as_str)));
    }

    // ---- the app's own task ----

    struct App {
        live: &'static Live,
        store: Arc<Store>,
        _dir: tempfile::TempDir,
    }

    impl App {
        /// Connected on `setup`, with the task running.
        fn new(setup: Setup) -> App {
            let dir = tempfile::tempdir().unwrap();
            let store = Store::new(dir.path(), Box::new(|_| Ok([5; 32])));
            store.update(|_| setup.clone());
            let live: &'static Live = Box::leak(Box::default());
            live.state.send_modify(|v| v.phase = Phase::On);
            watch(live, store.clone());
            App { live, store, _dir: dir }
        }
        fn on(&self, net: impl Into<Option<Net>>) {
            self.live.network.send_replace(Status { missing: false, net: net.into() });
        }
        fn profile(&self) -> Option<String> {
            self.store.current().profile
        }
        /// The profile in use `secs` from now.
        async fn after(&self, secs: u64) -> Option<String> {
            tokio::time::sleep(Duration::from_secs(secs)).await;
            // The save itself runs beside the clock.
            for _ in 0..50 {
                tokio::task::yield_now().await;
                std::thread::sleep(Duration::from_millis(1));
            }
            self.profile()
        }
        fn held_back(&self) -> bool {
            self.live.auto.card(&self.store.current()).is_some()
        }
    }

    /// Only once a network lasted, only while connected, and never while a dialog is open.
    #[tokio::test(start_paused = true)]
    async fn the_app_switches_once_a_network_lasted() {
        let is = |p: &str| Some(p.to_string());
        let app = App::new(base());
        app.on(cable("1"));
        assert_eq!(is("Home"), app.after(4).await);
        assert_eq!(is("Trip"), app.after(2).await);
        // A short drop to another network passes without a switch.
        app.on(wifi("2", Some("Office"), true));
        app.after(3).await;
        app.on(wifi("3", None, false));
        assert_eq!(is("Trip"), app.after(4).await);
        assert_eq!(is("Home"), app.after(2).await);
        // Not connected: nothing, until it is.
        app.live.state.send_modify(|v| v.phase = Phase::Paused);
        app.on(wifi("4", Some("Office"), true));
        assert_eq!(is("Home"), app.after(20).await);
        app.live.state.send_modify(|v| v.phase = Phase::On);
        assert_eq!(is("Work"), app.after(6).await);
        // In a dialog: held back while it says it shows, made a little after it closed.
        app.on(cable("5"));
        for _ in 0..12 {
            app.live.auto.dialog_shows();
            assert_eq!(is("Work"), app.after(1).await);
        }
        assert_eq!(is("Trip"), app.after(12).await);
        // Settings that couldn't be saved are not switched away from, and the connection's drop isn't another visit.
        app.live.auto.picked(&app.store.current());
        app.store.update(|s| s.use_profile("Work"));
        app.live.state.send_modify(|v| v.phase = Phase::Connecting);
        app.after(1).await;
        app.live.state.send_modify(|v| v.phase = Phase::On);
        assert_eq!(is("Work"), app.after(20).await);
    }

    /// AirVPN is asked what the account's other apps use before a switch that opens more tunnels to it, as the last count
    /// may be old; and while they hold the switch back, every minute until they leave room. Never for another switch.
    #[test]
    fn other_apps_are_counted_before_a_switch() {
        let _held = crate::providers::tests::offline();
        let (asked, open) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(1)));
        let (n, sessions) = (asked.clone(), open.clone());
        *airvpn::API_CALL.write().unwrap() = Arc::new(move |_, _, _| {
            n.fetch_add(1, Ordering::SeqCst);
            let sessions = match sessions.load(Ordering::SeqCst) {
                usize::MAX => return Err(crate::error::Error::Io("no answer".into())),
                n => vec![json!({}); n],
            };
            Ok(json!({ "user": { "login": "x" }, "sessions": sessions }).to_string())
        });
        let account = json!({ "privateKey": "k", "address": ["10.0.0.2/32"], "dns": ["10.0.0.1"], "port": 1637,
            "mtu": 1320, "apiKey": "a".repeat(32) })
        .to_string();
        let asked = || asked.swap(0, Ordering::SeqCst);
        let is = |p: &str| Some(p.to_string());
        let on_air = |s: Setup| {
            let mut s = s.editing(Some("Trip"), |p| Profile { default_route: "ch".into(), ..p });
            s.routes.push(Route::new("ch", Location::country("airvpn", 1, "CH", "Switzerland")));
            s
        };
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().start_paused(true).build().unwrap();
        rt.block_on(async {
            let app = App::new(on_air(base()));
            app.store.account("airvpn", Some(&account));
            let count = || app.live.counts.others("airvpn", Some(&account));
            app.live.counts.ask(providers::get("airvpn").unwrap(), &account, || 0);
            app.live.counts.age(31 * 60_000);
            assert_eq!((0, 1), (count(), asked()), "one of its five in use, but that count ran out");
            open.store(5, Ordering::SeqCst);
            app.on(cable("1"));
            assert_eq!(is("Home"), app.after(6).await);
            assert_eq!((5, 1, true), (count(), asked(), app.held_back()));
            // Not connected, nothing would switch: not asked. Connected, once a minute.
            app.live.state.send_modify(|v| v.phase = Phase::Paused);
            app.after(300).await;
            assert_eq!(0, asked());
            app.live.state.send_modify(|v| v.phase = Phase::On);
            for _ in 0..3 {
                assert_eq!(is("Home"), app.after(45).await);
            }
            assert_eq!((2, true), (asked(), app.held_back()));
            // No answer for longer than a count lasts: still held back.
            open.store(usize::MAX, Ordering::SeqCst);
            app.live.counts.age(31 * 60_000);
            assert_eq!((is("Home"), true), (app.after(130).await, app.held_back()));
            // One signs out, and nothing else changes: seen within a minute, and made once the network lasted from there.
            open.store(4, Ordering::SeqCst);
            assert_eq!(is("Trip"), app.after(66).await);
            assert!(!app.held_back());
            // To a profile without a tunnel to AirVPN, and with no switch held back: not asked.
            asked();
            app.on(wifi("2", None, false));
            assert_eq!(is("Home"), app.after(300).await);
            assert_eq!(0, asked());

            // Held back for lack of room: no count helps.
            let app = App::new(on_air(full()));
            app.store.account("airvpn", Some(&account));
            app.on(cable("1"));
            assert_eq!(None, app.after(300).await);
            assert_eq!((0, true), (asked(), app.held_back()));
        });
    }

    /// No room: the card says so; a profile deleted, the switch is made and the card goes.
    #[tokio::test(start_paused = true)]
    async fn the_app_says_why_and_tries_again() {
        let app = App::new(full());
        app.on(cable("1"));
        assert_eq!(None, app.after(6).await);
        let card = app.live.auto.card(&app.store.current()).expect("a card");
        assert!(card.why.starts_with("Not switched to Trip: there is no room"));
        assert_eq!(None, app.after(20).await);
        app.store.update(|s| s.forget("P7"));
        app.live.auto.deleted("P7");
        assert_eq!(Some("Trip".into()), app.after(8).await);
        assert_eq!(None, *app.live.auto.not_switched.borrow());
        // Left while the card shows: it goes for good, also when the computer comes back.
        let app = App::new(full());
        app.on(cable("1"));
        app.after(6).await;
        assert!(app.live.auto.not_switched.borrow().is_some());
        app.on(None);
        app.after(1).await;
        assert_eq!(None, *app.live.auto.not_switched.borrow());
    }
}
