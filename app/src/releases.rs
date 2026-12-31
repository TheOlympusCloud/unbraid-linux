//! Sign-outs whose device slot the provider hasn't let go of yet, in a sealed file of their own: each is tried again,
//! waiting longer every time, until its slot is released or it is given up.

use crate::log;
use crate::store::Store;
use serde::{Deserialize, Serialize};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

const FILE: &str = "releases.bin";
/// A list that wouldn't open, kept aside: never written over, and joined again once it opens.
const ASIDE: &str = "releases.bin.bad";
const MINUTE: i64 = 60_000;
/// The wait after each failed try; the one after the last of them gives up.
const WAITS: [i64; 5] = [5 * MINUTE, 60 * MINUTE, 360 * MINUTE, 1_440 * MINUTE, 4_320 * MINUTE];
/// However few tries: given up this long after the sign-out.
const GIVE_UP: i64 = 14 * 1_440 * MINUTE;

/// A provider account signed out of, whose device slot isn't released yet. `blob` holds its keys: only ever sealed.
#[derive(Serialize, Deserialize, Clone, Default, PartialEq, Eq)]
#[serde(default)]
pub struct PendingRelease {
    pub provider: String,
    pub blob: String,
    /// When it was signed out, and the earliest time for the next try (epoch ms).
    since: i64,
    pub next: i64,
    /// Failed so far.
    pub tries: usize,
    /// Released, or given up: kept only until the account's removal is on disk.
    done: bool,
}

impl std::fmt::Debug for PendingRelease {
    // Never the account itself.
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        write!(f, "PendingRelease({}, {} tries)", self.provider, self.tries)
    }
}

impl PendingRelease {
    /// The same sign-out, whatever its tries.
    pub fn same(&self, o: &PendingRelease) -> bool {
        self.provider == o.provider && self.blob == o.blob
    }
}

#[derive(Default)]
struct List {
    /// The files were read; until then `all` says nothing.
    read: bool,
    all: Vec<PendingRelease>,
    /// The list kept aside didn't open.
    unreadable: bool,
    /// Neither did the one after it: nothing is written until the user was told ([`Releases::forget_unreadable`]).
    read_only: bool,
}

/// The list. What a failed write leaves out of the file stays here and is tried all the same while unbraid runs.
pub struct Releases {
    store: Arc<Store>,
    list: Mutex<List>,
}

impl Releases {
    pub fn new(store: Arc<Store>) -> Releases {
        Releases { store, list: Mutex::default() }
    }

    /// The list, read on its first use once the saved settings are open.
    fn list(&self) -> MutexGuard<'_, List> {
        let mut l = self.list.lock().unwrap_or_else(PoisonError::into_inner);
        if !l.read && self.store.unreadable.borrow().is_none() {
            l.read = true;
            self.read(&mut l);
        }
        l
    }

    fn read(&self, l: &mut List) {
        let load = |name| match self.store.unseal(name) {
            Ok(None) => Some(vec![]),
            Ok(Some(text)) => serde_json::from_str::<Vec<PendingRelease>>(&text).ok(),
            Err(_) => None,
        };
        let path = |name| self.store.dir().join(name);
        let (saved, aside) = (load(FILE), load(ASIDE));
        let joined = path(ASIDE).exists() && aside.is_some();
        l.unreadable = aside.is_none();
        l.all = aside.unwrap_or_default();
        match saved {
            Some(saved) => {
                l.all.retain(|a| !saved.iter().any(|r| r.same(a)));
                l.all.extend(saved);
            }
            None => {
                log::e("Unbraid", "releases: the list of pending releases won't open, kept aside");
                l.read_only = l.unreadable || std::fs::rename(path(FILE), path(ASIDE)).is_err();
                l.unreadable = true;
            }
        }
        // A sign-out cut short before the account went: the user asked for it, so it is finished now.
        let accounts = self.store.current_accounts();
        for r in l.all.iter().filter(|r| accounts.get(&r.provider) == Some(&r.blob)) {
            self.store.account(&r.provider, None);
        }
        if (joined || l.all.iter().any(|r| r.done)) && self.write(l) && !l.unreadable {
            let _ = std::fs::remove_file(path(ASIDE));
        }
    }

    /// Writes the list; false when it couldn't be, or was never read.
    fn write(&self, l: &mut List) -> bool {
        if !l.read {
            return false;
        }
        // Done with, once a restart can't bring its account back.
        if !*self.store.unsaved.borrow() {
            l.all.retain(|r| !r.done);
        }
        let file = self.store.dir().join(FILE);
        let ok = !l.read_only
            && if l.all.is_empty() {
                std::fs::remove_file(&file).is_ok() || !file.exists()
            } else {
                serde_json::to_string(&l.all).is_ok_and(|t| self.store.seal(FILE, &t))
            };
        if !ok {
            log::w("Unbraid", "releases: the list of pending releases wasn't saved");
        }
        ok
    }

    /// The slots still to release.
    pub fn pending(&self) -> Vec<PendingRelease> {
        self.list().all.iter().filter(|r| !r.done).cloned().collect()
    }

    /// A list, or one kept aside, won't open: the user is told to check their accounts' devices.
    pub fn unreadable(&self) -> bool {
        self.list().unreadable
    }

    /// Signs in to `provider`. A sign-out of this very account kept only until its removal is on disk goes first: the
    /// next start would sign this one out for it.
    pub fn sign_in(&self, provider: &str, blob: &str) -> bool {
        let mut l = self.list();
        let kept = l.all.len();
        l.all.retain(|r| !(r.done && r.provider == provider && r.blob == blob));
        if l.all.len() < kept {
            self.write(&mut l);
        }
        self.store.account(provider, Some(blob))
    }

    /// Signs out of `provider`. Its account is first kept here, then forgotten: a sign-out cut short still releases the
    /// slot later, and never leaves the account signed in.
    pub fn sign_out(&self, provider: &str, now: i64) {
        let mut l = self.list();
        if self.keep(&mut l, provider, now) {
            self.write(&mut l);
            self.store.account(provider, None);
        }
    }

    /// Signs out of every account, as [`Releases::sign_out`] does of one, and of the rest ([`Store::sign_out_all`]).
    pub fn sign_out_all(&self, now: i64) {
        let mut l = self.list();
        for provider in self.store.current_accounts().keys() {
            self.keep(&mut l, provider, now);
        }
        self.write(&mut l);
        self.store.sign_out_all();
    }

    fn keep(&self, l: &mut List, provider: &str, now: i64) -> bool {
        let Some(blob) = self.store.current_accounts().get(provider).cloned() else { return false };
        let r = PendingRelease { provider: provider.into(), blob, since: now, next: now, tries: 0, done: false };
        l.all.retain(|x| !x.same(&r));
        l.all.push(r);
        true
    }

    /// `r` still waits, and its time has come.
    pub fn due(&self, r: &PendingRelease, now: i64) -> bool {
        self.pending().iter().any(|x| x.same(r) && x.next <= now)
    }

    /// The provider let go of `r`'s slot, or the user was told to remove it by hand: no longer tried.
    pub fn released(&self, r: &PendingRelease) {
        self.change(r, |x| x.done = true);
    }

    /// `r`'s release failed at `now`: tried later (true), or given up after the last try, its account erased.
    pub fn failed(&self, r: &PendingRelease, now: i64) -> bool {
        self.change(r, |x| {
            match WAITS.get(x.tries).filter(|_| now - x.since < GIVE_UP) {
                Some(wait) => x.next = now + wait,
                None => x.done = true,
            }
            x.tries += 1;
        });
        self.pending().iter().any(|x| x.same(r))
    }

    fn change(&self, r: &PendingRelease, f: impl Fn(&mut PendingRelease)) {
        let mut l = self.list();
        l.all.iter_mut().filter(|x| x.same(r) && !x.done).for_each(f);
        self.write(&mut l);
    }

    /// The user was told about a list that won't open: it is deleted, its accounts with it.
    pub fn forget_unreadable(&self) {
        let mut l = self.list();
        let _ = std::fs::remove_file(self.store.dir().join(ASIDE));
        (l.unreadable, l.read_only) = (false, false);
        self.write(&mut l);
    }

    /// Everything here goes, with the settings of a reset ([`Store::start_fresh`]).
    pub fn clear(&self) {
        let mut l = self.list();
        l.all.clear();
        drop(l);
        self.forget_unreadable();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::path::Path;

    /// Nothing sealed: too short, and not of this key.
    const JUNK: [u8; 17] = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17];

    fn open(dir: &Path) -> Releases {
        Releases::new(Store::new(dir, Box::new(|_| Ok([5; 32]))))
    }

    fn signed_in(dir: &Path, accounts: &[(&str, &str)]) -> Releases {
        let r = open(dir);
        accounts.iter().for_each(|(p, blob)| assert!(r.store.account(p, Some(blob))));
        r
    }

    fn accounts(r: &Releases) -> Vec<String> {
        r.store.current_accounts().into_values().collect()
    }

    fn blobs(r: &Releases) -> Vec<String> {
        r.pending().into_iter().map(|r| r.blob).collect()
    }

    /// A sign-out keeps the account as a pending release until the provider lets go; a later success clears it.
    #[test]
    fn sign_out_keeps_a_pending_release_until_released() {
        let dir = tempfile::tempdir().unwrap();
        let s = signed_in(dir.path(), &[("mullvad", "blob-m"), ("ivpn", "blob-i")]);
        s.sign_out("mullvad", 1_000);
        assert_eq!(vec!["blob-i"], accounts(&s), "signed out at once");
        s.sign_out("mullvad", 2_000);
        assert_eq!(vec!["blob-m"], blobs(&s), "nothing left to sign out");
        // The release failed (or unbraid quit): it survives a restart, sealed, and the account stays out.
        let again = open(dir.path());
        let r = again.pending();
        assert_eq!((1, "mullvad", "blob-m", 1_000), (r.len(), &*r[0].provider, &*r[0].blob, r[0].since));
        assert_eq!(vec!["blob-i"], accounts(&again));
        let raw = fs::read(dir.path().join(FILE)).unwrap();
        assert!(!raw.windows(6).any(|w| w == b"blob-m") && !format!("{r:?}").contains("blob-m"));
        // Two providers' slots wait side by side.
        again.sign_out("ivpn", 3_000);
        assert_eq!(vec!["blob-m", "blob-i"], blobs(&again));
        again.released(&again.pending()[0]);
        assert_eq!(vec!["blob-i"], blobs(&open(dir.path())));
        again.released(&again.pending()[0]);
        assert!(!dir.path().join(FILE).exists());
    }

    /// Signing out of everything keeps every account as a pending release, as signing out of one does.
    #[test]
    fn sign_out_all_keeps_every_account_as_a_pending_release() {
        let dir = tempfile::tempdir().unwrap();
        signed_in(dir.path(), &[("nord", "blob-n"), ("airvpn", "blob-a")]).sign_out_all(1_000);
        let again = open(dir.path());
        assert_eq!(vec!["blob-n", "blob-a"], blobs(&again));
        assert!(again.pending().iter().all(|r| r.tries == 0));
        assert!(accounts(&again).is_empty(), "and the removal is on disk");
    }

    /// A sign-out cut short after its release was kept but before the account went is finished at the next start.
    #[test]
    fn an_interrupted_sign_out_is_finished() {
        let dir = tempfile::tempdir().unwrap();
        let s = signed_in(dir.path(), &[("airvpn", "blob-a"), ("nord", "blob-n")]);
        let kept = r#"[{"provider":"airvpn","blob":"blob-a"},{"provider":"nord","blob":"an older one"}]"#;
        assert!(s.store.seal(FILE, kept));
        let s = open(dir.path());
        assert_eq!(2, s.pending().len());
        assert_eq!(vec!["blob-n"], accounts(&s), "NordVPN was signed in again since: its newer account stays");
        assert_eq!(vec!["blob-n"], accounts(&open(dir.path())));
    }

    /// A release that can't be written still signs out, and stays in memory: tried all the same while unbraid runs.
    #[test]
    fn a_release_that_cant_be_kept_is_still_tried() {
        let dir = tempfile::tempdir().unwrap();
        let s = signed_in(dir.path(), &[("airvpn", "blob-a")]);
        assert!(s.pending().is_empty());
        fs::create_dir_all(dir.path().join(FILE).join("in the way")).unwrap();
        s.sign_out("airvpn", 1_000);
        assert_eq!(vec!["blob-a"], blobs(&s));
        assert!(s.due(&s.pending()[0], 1_000));
        assert!(accounts(&open(dir.path())).is_empty(), "signed out all the same, on disk");
    }

    /// Released while the account's removal couldn't be written, then unbraid quit: a record stays until the removal is
    /// on disk, so the old file never brings the account back.
    #[test]
    fn a_release_is_forgotten_only_once_the_sign_out_is_on_disk() {
        let dir = tempfile::tempdir().unwrap();
        let s = signed_in(dir.path(), &[("mullvad", "blob-m")]);
        let (file, away) = (dir.path().join("accounts.bin"), dir.path().join("away"));
        fs::rename(&file, &away).unwrap();
        fs::create_dir_all(file.join("in the way")).unwrap(); // the accounts can't be written
        s.sign_out("mullvad", 1_000);
        assert!(*s.store.unsaved.borrow());
        s.released(&s.pending()[0]);
        assert!(s.pending().is_empty(), "not tried again");
        assert!(dir.path().join(FILE).exists(), "but its record stays");
        fs::remove_dir_all(&file).unwrap();
        fs::rename(&away, &file).unwrap();
        let next = open(dir.path());
        assert!(next.pending().is_empty() && accounts(&next).is_empty());
        assert!(accounts(&open(dir.path())).is_empty());
        assert!(!dir.path().join(FILE).exists(), "the sign-out is on disk now: nothing left to keep");
    }

    /// Signed in again with the same account while such a record stays: the next start leaves it signed in.
    #[test]
    fn a_later_sign_in_outlives_the_record_of_the_sign_out() {
        let dir = tempfile::tempdir().unwrap();
        let s = signed_in(dir.path(), &[("nord", "blob-n")]);
        let (file, away) = (dir.path().join("accounts.bin"), dir.path().join("away"));
        fs::rename(&file, &away).unwrap();
        fs::create_dir_all(file.join("in the way")).unwrap(); // the accounts can't be written
        s.sign_out("nord", 1_000);
        s.released(&s.pending()[0]);
        fs::remove_dir_all(&file).unwrap();
        fs::rename(&away, &file).unwrap();
        assert!(s.sign_in("nord", "blob-n"));
        let next = open(dir.path());
        assert!(next.pending().is_empty());
        assert_eq!(vec!["blob-n"], accounts(&next));
    }

    /// A list that won't open is kept aside unchanged, reported, and joined again once it opens.
    #[test]
    fn an_unreadable_list_is_kept_aside() {
        let dir = tempfile::tempdir().unwrap();
        signed_in(dir.path(), &[("ivpn", "blob-i")]);
        let (file, aside) = (dir.path().join(FILE), dir.path().join(ASIDE));
        fs::write(&file, JUNK).unwrap();
        let s = open(dir.path());
        assert!(s.unreadable() && s.pending().is_empty());
        s.sign_out("ivpn", 1_000); // a new list starts beside it
        assert_eq!(JUNK.to_vec(), fs::read(&aside).unwrap(), "never written over");
        assert_eq!(vec!["blob-i"], blobs(&open(dir.path())));
        // It opens again (a passing failure): its releases join the list.
        assert!(s.store.seal(ASIDE, r#"[{"provider":"mullvad","blob":"blob-m"}]"#));
        let back = open(dir.path());
        assert_eq!((vec!["blob-m".to_string(), "blob-i".to_string()], false), (blobs(&back), back.unreadable()));
        assert!(!aside.exists());
        // Told and dismissed: an unreadable one is deleted.
        fs::write(&aside, JUNK).unwrap();
        let told = open(dir.path());
        assert!(told.unreadable());
        told.forget_unreadable();
        assert!(!told.unreadable() && !aside.exists());
        assert_eq!(2, told.pending().len());
        // Neither opens: both stay as they are until the user was told.
        fs::write(&file, JUNK).unwrap();
        fs::write(&aside, JUNK).unwrap();
        let both = signed_in(dir.path(), &[("ivpn", "blob-2")]);
        both.sign_out("ivpn", 1_000);
        assert_eq!((JUNK.to_vec(), JUNK.to_vec()), (fs::read(&file).unwrap(), fs::read(&aside).unwrap()));
        both.forget_unreadable();
        assert_eq!(vec!["blob-2"], blobs(&open(dir.path())));
    }

    /// While the saved settings won't open nothing is read or written; a reset takes the list with them.
    #[test]
    fn a_reset_clears_the_list() {
        let dir = tempfile::tempdir().unwrap();
        signed_in(dir.path(), &[("ivpn", "blob-i"), ("nord", "blob-n")]).sign_out("ivpn", 1_000);
        fs::write(dir.path().join(ASIDE), JUNK).unwrap();
        fs::write(dir.path().join("accounts.bin"), "garbage, and long enough").unwrap();
        let s = open(dir.path());
        assert!(s.store.unreadable.borrow().is_some());
        assert!(s.pending().is_empty() && !s.unreadable());
        assert!(dir.path().join(FILE).exists());
        assert!(s.store.start_fresh());
        s.clear();
        assert!(s.pending().is_empty() && !s.unreadable());
        assert!(!dir.path().join(FILE).exists() && !dir.path().join(ASIDE).exists());
    }

    /// A failing release waits longer each time and is given up after its last try or two weeks: its account erased.
    #[test]
    fn failing_releases_back_off_and_stop() {
        let dir = tempfile::tempdir().unwrap();
        let s = signed_in(dir.path(), &[("airvpn", "blob-a"), ("ivpn", "blob-i")]);
        s.sign_out("airvpn", 1_000);
        let mut now = 1_000;
        for (n, wait) in WAITS.iter().enumerate() {
            let r = s.pending().remove(0);
            assert!(s.due(&r, now));
            s.failed(&r, now);
            let next = s.pending().remove(0);
            assert_eq!((n + 1, now + wait), (next.tries, next.next));
            assert!(!s.due(&next, now + 1), "not before its time");
            now = next.next;
        }
        assert_eq!(WAITS.len(), open(dir.path()).pending()[0].tries, "kept across restarts");
        s.failed(&s.pending()[0], now);
        assert!(s.pending().is_empty() && !dir.path().join(FILE).exists());
        // Two weeks after the sign-out, however few tries.
        s.sign_out("ivpn", 1_000);
        s.failed(&s.pending()[0], 1_000 + GIVE_UP);
        assert!(s.pending().is_empty());
    }
}
