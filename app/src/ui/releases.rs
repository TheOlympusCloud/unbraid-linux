//! Letting go of this computer's device slots at the providers signed out of: one that couldn't be released is tried
//! again later ([`crate::releases`]), and the notice names its device.

use super::*;
use crate::releases::{PendingRelease, Releases};
use tokio::sync::Notify;

const UNREADABLE: &str = "Couldn't open the list of device slots unbraid still has to release. If your VPN accounts list old devices for this computer, remove them there.";

/// The list, and what the user was told of it.
pub(super) struct Slots {
    pub(super) list: Arc<Releases>,
    /// Rung when there may be one to release now, before the next one's time.
    asked: Arc<Notify>,
    /// By provider: a release never runs beside a sign-in, which may adopt the very device it would remove.
    turns: Mutex<HashMap<String, Arc<Mutex<()>>>>,
    told: Mutex<Told>,
}

#[derive(Default)]
struct Told {
    /// Releases the notice was told of: dismissing their lines stops trying them, as the user knows to remove those
    /// slots by hand.
    failed: Vec<PendingRelease>,
    unreadable: bool,
    /// Providers whose old device may still be listed.
    stale: HashSet<String>,
}

impl Slots {
    pub(super) fn new(store: Arc<Store>) -> Slots {
        Slots {
            list: Arc::new(Releases::new(store)),
            asked: Arc::default(),
            turns: Mutex::default(),
            told: Mutex::default(),
        }
    }

    pub(super) fn turn(&self, provider: &str) -> Arc<Mutex<()>> {
        held(&self.turns).entry(provider.into()).or_default().clone()
    }

    /// Has the slots looked at now.
    pub(super) fn ask(&self) {
        self.asked.notify_one();
    }
}

fn stale_notice(name: &str) -> String {
    format!("An old device of this computer may still be listed at {name}. You can remove it on the {name} website.")
}

/// The notice's line for `r`'s slot: still to be tried `again`, or given up.
fn unreleased(r: &PendingRelease, again: bool) -> String {
    let name = provider_name(&r.provider);
    let device = providers::get(&r.provider).and_then(|p| p.device_name(&r.blob));
    let device = device.map(|n| format!(" ({n})")).unwrap_or_default();
    let then = if again {
        " yet. unbraid keeps trying until you dismiss this notice, or you can remove it"
    } else {
        ". Remove it"
    };
    format!("Couldn't release this computer's device slot at {name}{device}{then} in your {name} account.")
}

/// True if the provider released this computer's slot (or has nothing to release).
fn release(r: &PendingRelease) -> bool {
    providers::get(&r.provider).is_none_or(|p| p.sign_out(&r.blob))
}

impl Ui {
    /// Releases the slots whose time has come, now and as each next one's comes, for as long as unbraid runs.
    pub(super) fn follow_releases(self: &Arc<Self>) {
        let (me, asked) = (Arc::downgrade(self), self.slots.asked.clone());
        self.rt.spawn(async move {
            while let Some(ui) = me.upgrade() {
                let next = tokio::task::spawn_blocking(move || ui.release_due(now_ms())).await.ok().flatten();
                match next {
                    Some(wait) => drop(tokio::time::timeout(wait, asked.notified()).await),
                    None => asked.notified().await,
                }
            }
        });
    }

    /// Asks each provider with a release due to let go of its slot, all at the same time, and names those that failed
    /// in the notice. How long until the next look: an hour at most, as the wait stands still while the computer sleeps.
    fn release_due(&self, now: i64) -> Option<Duration> {
        let list = &self.slots.list;
        if list.unreadable() && !std::mem::replace(&mut held(&self.slots.told).unreadable, true) {
            self.warn(UNREADABLE);
        }
        let again = |r: &PendingRelease| self.store.accounts().borrow().contains_key(&r.provider);
        let due: Vec<_> = list.pending().into_iter().filter(|r| r.next <= now || again(r)).collect();
        let failed: Vec<PendingRelease> = std::thread::scope(|s| {
            let asked: Vec<_> = due.into_iter().map(|r| (r.clone(), s.spawn(move || self.let_go(&r, now)))).collect();
            asked.into_iter().filter_map(|(r, done)| (!done.join().unwrap_or(false)).then_some(r)).collect()
        });
        // One no longer due was dismissed meanwhile.
        for r in failed.iter().filter(|r| list.due(r, now)) {
            let again = list.failed(r, now);
            if again {
                held(&self.slots.told).failed.push(r.clone());
            } else {
                self.settled(r);
            }
            self.warn(&unreleased(r, again));
        }
        let next = list.pending().iter().map(|r| r.next).min()?;
        Some(Duration::from_millis((next - now_ms()).clamp(1_000, 3_600_000) as u64))
    }

    /// False when `r` is to be tried again.
    fn let_go(&self, r: &PendingRelease, now: i64) -> bool {
        let turn = self.slots.turn(&r.provider);
        let _turn = held(&turn);
        // Signed in there again: this release could remove the device now in use, unless the provider shows it is another.
        let current = self.store.current_accounts().get(&r.provider).cloned();
        if current.is_some_and(|c| !providers::get(&r.provider).is_some_and(|p| p.other_device(&r.blob, &c))) {
            if held(&self.slots.told).stale.insert(r.provider.clone()) {
                self.warn(&stale_notice(&provider_name(&r.provider)));
            }
            self.settled(r);
            return true;
        }
        if self.slots.list.due(r, now) {
            if !release(r) {
                return false;
            }
            self.settled(r);
        }
        true
    }

    /// `r` is no longer tried: its line leaves the notice, unless another slot's reads the same.
    fn settled(&self, r: &PendingRelease) {
        self.slots.list.released(r);
        let line = unreleased(r, true);
        let mut told = held(&self.slots.told);
        told.failed.retain(|x| !x.same(r));
        if !told.failed.iter().any(|x| unreleased(x, true) == line) {
            self.unwarn(&line);
        }
    }

    /// What the notice says of the slots at `providers` that are still to be released.
    pub fn unreleased(&self, providers: &[String]) -> Vec<String> {
        let pending = self.slots.list.pending();
        let tried = pending.iter().filter(|r| r.tries > 0 && providers.contains(&r.provider));
        tried.map(|r| unreleased(r, true)).collect()
    }

    /// Every slot signed out of was asked for at least once: released, or named in the notice.
    pub fn slots_tried(&self) -> bool {
        self.slots.list.pending().iter().all(|r| r.tries > 0)
    }

    /// Clears the notice. The releases it named are no longer tried, and their accounts erased; one whose line another
    /// message replaced is still tried.
    pub fn dismiss_notice(self: &Arc<Self>) {
        let old = self.notice.send_replace(None).unwrap_or_default();
        let ui = self.clone();
        self.rt.spawn_blocking(move || {
            let named = |line: &str| old.lines().any(|l| l == line);
            let mut failed = held(&ui.slots.told).failed.clone();
            failed.retain(|r| named(&unreleased(r, true)));
            failed.iter().for_each(|r| ui.settled(r));
            if named(UNREADABLE) {
                ui.slots.list.forget_unreadable();
                held(&ui.slots.told).unreadable = false;
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::providers::{airvpn, tests::offline};
    use crate::ui::tests::{World, base, ctl, signing_out, until, world};
    use serde_json::json;
    use std::sync::atomic::Ordering;

    fn air(id: Option<&str>, own: bool) -> String {
        json!({ "privateKey": "k", "address": ["10.0.0.2/32"], "dns": ["10.0.0.1"], "port": 1637, "mtu": 1320, "ownDevice": own,
            "apiKey": "a".repeat(32), "device": "unbraid", "deviceKey": "dk", "deviceId": id }).to_string()
    }

    fn mullvad(id: &str) -> String {
        json!({ "account": "1234", "privateKey": "k", "ipv4Address": "10.64.0.2", "deviceId": id, "device": "Tidy Falcon" })
            .to_string()
    }

    fn ivpn(token: &str) -> String {
        json!({ "accountId": "i-1", "sessionToken": token, "privateKey": "k", "ipAddress": "172.16.0.2" }).to_string()
    }

    /// Dismisses the notice, which another message has replaced since.
    fn dismiss_another(w: &World) {
        let said = w.ui.notice.borrow().clone().unwrap_or_default();
        assert!(!said.is_empty() && !said.contains("device slot"), "{said}");
        w.ui.dismiss_notice();
        std::thread::sleep(Duration::from_millis(300));
        assert_eq!(None, *w.ui.notice.borrow());
    }

    #[test]
    fn an_old_device_is_another_one_only_when_its_provider_shows_it() {
        let other = |p: &str, old: &str, now: &str| providers::get(p).unwrap().other_device(old, now);
        assert!(other("airvpn", &air(Some("d-old"), true), &air(Some("d-new"), true)));
        // Signed in again with the same device, a device of the user's that unbraid never removes, or a pasted config
        // that doesn't name its device.
        assert!(!other("airvpn", &air(Some("d-old"), true), &air(Some("d-old"), false)));
        assert!(!other("airvpn", &air(Some("d-old"), false), &air(Some("d-new"), true)));
        assert!(!other("airvpn", &air(Some("d-old"), true), &air(None, false)));
        assert!(other("mullvad", &mullvad("m-old"), &mullvad("m-new")));
        assert!(!other("mullvad", &mullvad("m-old"), &mullvad("m-old")));
        assert!(other("ivpn", &ivpn("s-old"), &ivpn("s-new")));
        assert!(!other("ivpn", &ivpn("s-old"), &ivpn("s-old")));
        // A provider that can't tell its devices apart, or an account that won't read.
        assert!(!other("nord", "old", "new"));
        assert!(!other("airvpn", "not json", &air(Some("d-new"), true)));
    }

    /// Signed in again before an earlier sign-out's slot was released: its release runs only for another device than
    /// the one now in use; else it is dropped, and the user told once.
    #[test]
    fn a_release_never_takes_the_device_now_in_use() {
        let _held = offline();
        let asked = Arc::new(Mutex::new(vec![]));
        let log = asked.clone();
        *airvpn::API_CALL.write().unwrap() = Arc::new(move |service, _, q| {
            if service != "devices" {
                return Err(Error::Io("down".into()));
            }
            held(&log).push(q.iter().find(|(k, _)| *k == "id").map(|(_, v)| v.to_string()));
            Ok(r#"{"devices":[]}"#.into())
        });
        let w = world(Setup::default(), &[("airvpn", &air(Some("d-1"), true))]);
        let list = &w.ui.slots.list;
        // As a sign-in does: no release runs between the two.
        let again = |blob: String| {
            let turn = w.ui.slots.turn("airvpn");
            let _turn = held(&turn);
            list.sign_out("airvpn", 0);
            w.ui.store.account("airvpn", Some(&blob));
            w.ui.slots.ask();
        };
        again(air(Some("d-1"), false));
        until("dropped", || list.pending().is_empty());
        let said = w.ui.notice.borrow().clone();
        assert_eq!(
            Some(
                "An old device of this computer may still be listed at AirVPN. You can remove it on the AirVPN website."
            ),
            said.as_deref()
        );
        assert!(held(&asked).is_empty());
        w.ui.notice.send_replace(None);

        w.ui.store.account("airvpn", Some(&air(Some("d-2"), true)));
        again(air(Some("d-3"), true));
        until("released", || list.pending().is_empty());
        assert!(!held(&asked).is_empty());
        assert_eq!(None, *w.ui.notice.borrow());
        assert!(w.ui.store.current_accounts().contains_key("airvpn"));
    }

    /// Each slot has a line of its own: a later try that works takes it out of the notice, unless another device of that
    /// name still waits, and the last one that doesn't leaves it to the user.
    #[test]
    fn the_notice_follows_every_try() {
        let _held = offline();
        let mut w = world(Setup::default(), &[]);
        // Reads the list now: the first run's own loop, late, would else use up a try of the one sealed below.
        assert!(w.ui.slots.list.pending().is_empty());
        let left = json!([{ "provider": "airvpn", "blob": air(Some("d-1"), true), "since": now_ms() },
            { "provider": "airvpn", "blob": air(Some("d-2"), true), "since": now_ms() },
            { "provider": "mullvad", "blob": "not an account", "since": now_ms() }]);
        assert!(w.ui.store.seal("releases.bin", &left.to_string()));
        w.restart();
        let lines = || w.ui.notice.borrow().iter().flat_map(|n| n.lines()).map(String::from).collect::<Vec<_>>();
        until("told", || lines().len() == 2);
        let mullvad = "Couldn't release this computer's device slot at Mullvad yet. unbraid keeps trying until you dismiss this notice, or you can remove it in your Mullvad account.";
        assert!(lines()[0].contains("AirVPN (unbraid)") && lines()[1] == mullvad, "{:?}", lines());

        let day = 1_440 * 60_000;
        // The second device is still listed, and its removal refused; then neither is listed.
        for (listed, days, said) in [(r#"{"id":"d-2","name":"unbraid","status":"ok"}"#, 1, 2), ("", 3, 1)] {
            *airvpn::API_CALL.write().unwrap() = Arc::new(move |_, _, q| {
                if q.iter().any(|(k, _)| *k == "id") {
                    return Err(Error::Io("down".into()));
                }
                Ok(format!(r#"{{"devices":[{listed}]}}"#))
            });
            // Looked at again within the hour, however far the next try is.
            assert!(w.ui.release_due(now_ms() + days * day) <= Some(Duration::from_secs(3_600)));
            assert_eq!((said, said), (lines().len(), w.ui.slots.list.pending().len()), "{:?}", lines());
        }
        assert_eq!(vec![mullvad], lines());

        w.ui.release_due(now_ms() + 20 * day);
        assert!(w.ui.slots.list.pending().is_empty());
        assert_eq!(
            vec!["Couldn't release this computer's device slot at Mullvad. Remove it in your Mullvad account."],
            lines()
        );
    }

    /// One left from an earlier run is tried at the start; the notice names its device, and dismissing it ends the
    /// tries.
    #[test]
    fn a_failed_release_names_the_device_until_dismissed() {
        let _held = offline();
        let mut w = world(Setup::default(), &[]);
        // Reads the list now: the first run's own loop, late, would else use up a try of the one sealed below.
        assert!(w.ui.slots.list.pending().is_empty());
        let left = air(Some("d-1"), true);
        assert!(
            w.ui.store
                .seal("releases.bin", &json!([{ "provider": "airvpn", "blob": left, "since": now_ms() }]).to_string())
        );
        w.restart();
        until("told", || w.ui.slots_tried() && w.ui.notice.borrow().is_some());
        assert_eq!(
            Some(
                "Couldn't release this computer's device slot at AirVPN (unbraid) yet. unbraid keeps trying until you dismiss this notice, or you can remove it in your AirVPN account."
            ),
            w.ui.notice.borrow().as_deref()
        );
        assert_eq!(1, w.ui.slots.list.pending().len());
        w.ui.dismiss_notice();
        until("given up", || w.ui.slots.list.pending().is_empty());
        assert_eq!(None, *w.ui.notice.borrow());
        // A list that won't open is said, and deleted once dismissed.
        std::fs::write(w.ui.store.dir().join("releases.bin"), "garbage, and long enough").unwrap();
        w.restart();
        until("told of the list", || w.ui.notice.borrow().as_deref() == Some(UNREADABLE));
        w.ui.dismiss_notice();
        until("deleted", || !w.ui.slots.list.unreadable());
    }

    /// Dismissing a message that took the notice's place gives up nothing the user no longer saw there.
    #[test]
    fn dismissing_another_message_keeps_the_tries() {
        let (_held, _turn) = (offline(), signing_out());
        let mut w = world(base(), &[("airvpn", &air(Some("d-1"), true)), ("nord", "{}")]);
        w.ui.sign_out("airvpn");
        until("told", || w.ui.slots_tried() && w.ui.notice.borrow().is_some());
        let line = w.ui.notice.borrow().clone().unwrap();
        // A program unbraid can't route.
        assert_eq!(None, w.ui.rt().block_on(w.ui.add_program("/usr/bin/python3".into())));
        dismiss_another(&w);
        assert_eq!(1, w.ui.slots.list.pending().len());
        // A VPN that won't stop.
        w.ui.warn(&line);
        ctl::REFUSES.store(true, Ordering::SeqCst);
        w.ui.sign_out_all();
        until("asked to try again", || w.ui.notice.borrow().as_deref() != Some(line.as_str()));
        ctl::REFUSES.store(false, Ordering::SeqCst);
        dismiss_another(&w);
        assert_eq!(1, w.ui.slots.list.pending().len());
        // Shown again, and dismissed itself.
        w.ui.warn(&line);
        w.ui.dismiss_notice();
        until("given up", || w.ui.slots.list.pending().is_empty());

        std::fs::write(w.ui.store.dir().join("releases.bin"), "garbage, and long enough").unwrap();
        w.restart();
        until("told of the list", || w.ui.notice.borrow().as_deref() == Some(UNREADABLE));
        w.ui.notice.send_replace(Some("Another message".into()));
        dismiss_another(&w);
        assert!(w.ui.slots.list.unreadable());
    }
}
