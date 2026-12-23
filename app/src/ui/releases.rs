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
    /// Releases the notice names: dismissing it stops trying them, as the user knows to remove those slots by hand.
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
                let next = tokio::task::spawn_blocking(move || ui.release_due()).await.ok().flatten();
                match next {
                    Some(wait) => drop(tokio::time::timeout(wait, asked.notified()).await),
                    None => asked.notified().await,
                }
            }
        });
    }

    /// Asks each provider with a release due to let go of its slot, all at the same time, and names those that failed
    /// in the notice. How long until the next one is due.
    fn release_due(&self) -> Option<Duration> {
        let list = &self.slots.list;
        if list.unreadable() && !std::mem::replace(&mut held(&self.slots.told).unreadable, true) {
            self.warn(UNREADABLE);
        }
        let now = now_ms();
        let again = |r: &PendingRelease| self.store.accounts().borrow().contains_key(&r.provider);
        let due: Vec<_> = list.pending().into_iter().filter(|r| r.next <= now || again(r)).collect();
        let failed: Vec<PendingRelease> = std::thread::scope(|s| {
            let asked: Vec<_> = due.into_iter().map(|r| (r.clone(), s.spawn(move || self.let_go(&r, now)))).collect();
            asked.into_iter().filter_map(|(r, done)| (!done.join().unwrap_or(false)).then_some(r)).collect()
        });
        if !failed.is_empty() {
            held(&self.slots.told).failed.extend(failed.iter().cloned());
            self.unreleased(&failed);
            failed.iter().for_each(|r| list.failed(r, now));
        }
        let next = list.pending().iter().map(|r| r.next).min()?;
        Some(Duration::from_millis((next - now_ms()).max(1_000) as u64))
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
            self.slots.list.released(r);
            return true;
        }
        if self.slots.list.due(r, now) {
            if !release(r) {
                return false;
            }
            self.slots.list.released(r);
        }
        true
    }

    fn unreleased(&self, failed: &[PendingRelease]) {
        let device = |r: &PendingRelease| {
            let name = providers::get(&r.provider).and_then(|p| p.device_name(&r.blob));
            provider_name(&r.provider) + &name.map(|n| format!(" ({n})")).unwrap_or_default()
        };
        let joined = |all: IndexSet<String>| (all.len(), all.into_iter().collect::<Vec<_>>().join(", "));
        let (_, at) = joined(failed.iter().map(device).collect());
        let (n, accounts) = joined(failed.iter().map(|r| provider_name(&r.provider)).collect());
        self.warn(&format!(
            "Couldn't release this computer's device slot at {at}. Remove it in your {accounts} account{}.",
            if n > 1 { "s" } else { "" }
        ));
    }

    /// Every slot signed out of was asked for at least once: released, or named in the notice.
    pub fn slots_tried(&self) -> bool {
        self.slots.list.pending().iter().all(|r| r.tries > 0)
    }

    /// Clears the notice. The releases it named are no longer tried, and their accounts erased.
    pub fn dismiss_notice(self: &Arc<Self>) {
        self.notice.send_replace(None);
        let ui = self.clone();
        self.rt.spawn_blocking(move || {
            let (failed, unreadable) = {
                let mut told = held(&ui.slots.told);
                (std::mem::take(&mut told.failed), std::mem::take(&mut told.unreadable))
            };
            failed.iter().for_each(|r| ui.slots.list.released(r));
            if unreadable {
                ui.slots.list.forget_unreadable();
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::providers::{airvpn, tests::offline};
    use crate::ui::tests::{until, world};
    use serde_json::json;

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
        *airvpn::API_CALL.write().unwrap() = Arc::new(move |_, _, q| {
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

    /// One left from an earlier run is tried at the start; the notice names its device, and dismissing it ends the
    /// tries.
    #[test]
    fn a_failed_release_names_the_device_until_dismissed() {
        let _held = offline();
        let mut w = world(Setup::default(), &[]);
        let left = air(Some("d-1"), true);
        assert!(
            w.ui.store
                .seal("releases.bin", &json!([{ "provider": "airvpn", "blob": left, "since": now_ms() }]).to_string())
        );
        w.restart();
        until("told", || w.ui.slots_tried() && w.ui.notice.borrow().is_some());
        assert_eq!(
            Some("Couldn't release this computer's device slot at AirVPN (unbraid). Remove it in your AirVPN account."),
            w.ui.notice.borrow().as_deref()
        );
        assert_eq!(1, w.ui.slots.list.pending().len());
        w.ui.dismiss_notice();
        until("given up", || w.ui.slots.list.pending().is_empty());
        assert_eq!(None, *w.ui.notice.borrow());
        // A list that won't open is said, and deleted once dismissed.
        std::fs::write(w.ui.store.dir().join("releases.bin"), "garbage, and long enough").unwrap();
        w.restart();
        until("told", || w.ui.notice.borrow().as_deref() == Some(UNREADABLE));
        w.ui.dismiss_notice();
        until("deleted", || !w.ui.slots.list.unreadable());
    }
}
