//! A SOCKS5 proxy on this computer as an exit: `ssh -D`, a proxy client. The engine connects to it at 127.0.0.1, where
//! any user's program can listen, so each proxy stands behind a switch in the engine ([`compiler::proxy_open`]) that
//! starts closed. [`watch`] opens it only while a program of this user holds the port, and closes it as soon as it sees
//! that none does. Nothing else restarts as a proxy comes and goes.
//!
//! shortcut: the port is checked every few seconds, not at each connection as on Android. Another user of the computer
//! could take it in between; closing that needs a check in the engine, as it dials.

use crate::error::Result;
use crate::manual::{clean_name, require};
use crate::model::{Route, Setup, Socks5Profile};
use crate::store::Store;
use crate::ui::importer::NAME;
use crate::vpn::{Live, Phase, TAG, live};
use crate::{apps, compiler, engine, log, redact};
use indexmap::IndexMap;
use std::collections::HashMap;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// `p` as it can be saved: a clean name, a port, and a login that is whole or none.
pub fn checked(p: Socks5Profile) -> Result<Socks5Profile> {
    let name = clean_name(&p.name, NAME);
    let name = if name.is_empty() { "SOCKS5 proxy".into() } else { name };
    require!((1..=65535).contains(&p.port), "Choose a port from 1 to 65535.");
    require!(
        p.username.is_empty() == p.password.is_empty() && p.username.len() <= 255 && p.password.len() <= 255,
        "Enter both a username and a password of up to 255 bytes each, or leave both empty."
    );
    Ok(Socks5Profile { name, ..p })
}

/// Who listens where 127.0.0.1 leads at a port.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Held {
    Nobody,
    /// A program of another user.
    Other,
    /// A program of this user: its file, none when it can't be told.
    Ours(Option<String>),
}

/// The inode of `user`'s socket that takes connections to 127.0.0.1:`port`, as `/proc/net/tcp` and `/proc/net/tcp6` say:
/// an error when another user's does, none when nothing listens there.
fn listener(port: u16, user: u32, tcp: &str, tcp6: &str) -> std::result::Result<Option<u64>, ()> {
    // The address as the kernel prints it: 32 bits at a time, in this computer's byte order.
    let bytes = |hex: &str| -> Option<Vec<u8>> {
        let word = |i: usize| u32::from_str_radix(hex.get(i..i + 8)?, 16).ok();
        let words: Option<Vec<u32>> = (0..hex.len()).step_by(8).map(word).collect();
        Some(words?.into_iter().flat_map(u32::to_ne_bytes).collect())
    };
    let sockets: Vec<(Vec<u8>, u32, u64)> = (tcp.lines().chain(tcp6.lines()))
        .filter_map(|line| {
            let f: Vec<&str> = line.split_whitespace().collect();
            let (address, at) = f.get(1)?.split_once(':')?;
            let listens = *f.get(3)? == "0A" && u16::from_str_radix(at, 16).ok()? == port;
            Some((bytes(address).filter(|_| listens)?, f.get(7)?.parse().ok()?, f.get(9)?.parse().ok()?))
        })
        .collect();
    // The kernel's own order: this very address, every IPv4 one, every address.
    let mapped = |v4: [u8; 4]| [&[0; 10][..], &[0xff, 0xff], &v4].concat();
    let (this, every) = (mapped([127, 0, 0, 1]), mapped([0; 4]));
    let tiers: [&[&[u8]]; 3] = [&[&[127, 0, 0, 1], &this], &[&[0; 4], &every], &[&[0; 16]]];
    for tier in tiers {
        let mut there = sockets.iter().filter(|(at, ..)| tier.contains(&at.as_slice())).peekable();
        if let Some((_, _, inode)) = there.peek().copied() {
            return if there.all(|(_, uid, _)| *uid == user) { Ok(Some(*inode)) } else { Err(()) };
        }
    }
    Ok(None)
}

/// The file of this user's program that has socket `inode` open, as the engine names it; none when it can't be told.
fn program(inode: u64) -> Option<String> {
    let link = format!("socket:[{inode}]");
    let has = |pid: &std::path::PathBuf| {
        let files = std::fs::read_dir(pid.join("fd")).into_iter().flatten().flatten();
        files.into_iter().any(|f| std::fs::read_link(f.path()).is_ok_and(|to| to == Path::new(&link)))
    };
    let pid = std::fs::read_dir("/proc").ok()?.flatten().map(|d| d.path()).find(has)?;
    let file = std::fs::read_link(pid.join("exe")).ok()?.to_string_lossy().into_owned();
    // Replaced by an update while it runs.
    Some(file.strip_suffix(" (deleted)").map(String::from).unwrap_or(file))
}

/// Looks up who holds a port. A socket's program is looked for once.
#[derive(Default)]
pub struct Ports(HashMap<u64, Option<String>>);

impl Ports {
    pub fn held(&mut self, port: i32) -> Held {
        let read = |f| std::fs::read_to_string(f).unwrap_or_default();
        // SAFETY: getuid has no preconditions and always succeeds.
        let user = unsafe { libc::getuid() };
        match listener(port as u16, user, &read("/proc/net/tcp"), &read("/proc/net/tcp6")) {
            Err(()) => Held::Other,
            Ok(None) => Held::Nobody,
            Ok(Some(inode)) => Held::Ours(self.0.entry(inode).or_insert_with(|| program(inode)).clone()),
        }
    }
}

/// App `key` in words: its name in the launcher, or its program's.
pub fn app_name(key: &str) -> String {
    let file = || Path::new(key).file_name().map(|n| n.to_string_lossy().into_owned());
    apps::label(key).or_else(file).unwrap_or_else(|| key.into())
}

/// The app to keep on Direct as the program of a proxy on `port`, which is `held` so: the one that listens there, else
/// `was`, the one named before. And what the user has to know before it is saved; none when nothing about it is new.
pub fn runner(held: Held, port: i32, was: Option<&str>) -> (Option<String>, Option<String>) {
    let kept = was.map(String::from);
    let only = "Only the apps you choose will use this proxy";
    match held {
        Held::Ours(Some(file)) => match apps::unroutable(Path::new(&file)) {
            Some(why) => (None, Some(format!("{why} {only}, and unbraid can't keep that program on Direct for you."))),
            None => {
                let key = apps::key_of(&file, &[]);
                let new = was != Some(&key);
                let says = format!(
                    "{} runs this proxy. unbraid will keep it on Direct, in every profile, so its own traffic never goes \
                     back into the proxy.",
                    app_name(&key)
                );
                (Some(key), new.then_some(says))
            }
        },
        Held::Other => {
            (kept, Some(format!("Another user of this computer listens on port {port}: unbraid sends nothing there.")))
        }
        _ if was.is_some() => (kept, None),
        Held::Nobody => (
            None,
            Some(format!(
                "No program listens on port {port} now. Start the proxy first and unbraid sees which one runs it. {only} \
                 until then."
            )),
        ),
        Held::Ours(None) => (None, Some(format!("unbraid can't tell which program listens on port {port}. {only}."))),
    }
}

/// Why nothing may go through `r`, a proxy, while its port is `held` so, in the setup that runs; none when all is well.
fn problem(s: &Setup, r: &Route, held: &Held) -> Option<String> {
    let p = r.socks5.as_ref()?;
    let port = p.port;
    let file = match held {
        Held::Nobody => return Some(format!("Its proxy isn't running: no program listens on port {port}.")),
        Held::Other => {
            return Some(format!("Another user of this computer listens on port {port}, so nothing is sent there."));
        }
        Held::Ours(None) => return None,
        Held::Ours(Some(file)) => file,
    };
    let routed: Vec<&str> = s.apps.keys().map(String::as_str).collect();
    let key = apps::key_of(file, &routed);
    match &p.program {
        Some(named) if key != *named && !apps::matches(&apps::matchers(named, &routed), file) => {
            let (is, not) = (app_name(&key), app_name(named));
            Some(format!("{is} listens on port {port}, not {not}, so nothing is sent there."))
        }
        // On a proxy itself, what it sends would come back to it.
        _ if s.route(Some(&s.route_of(&key))).is_some_and(|to| to.socks5.is_some()) => Some(format!(
            "{} runs this proxy, so it can't go through a proxy itself. Choose Direct for it.",
            app_name(&key)
        )),
        _ => None,
    }
}

/// The active proxies of the setup that runs that nothing may go through now, by route, and why.
fn problems(s: &Setup, ports: &mut Ports) -> IndexMap<String, String> {
    let proxies = s.active_routes().into_iter().filter_map(|r| Some((r, r.socks5.as_ref()?.port)));
    proxies.filter_map(|(r, port)| Some((r.id.clone(), problem(s, r, &ports.held(port))?))).collect()
}

/// Every active proxy of the setup that runs, as [`problems`] when who holds the ports couldn't be found out.
fn unchecked(s: &Setup) -> IndexMap<String, String> {
    let says = |port: i32| format!("unbraid couldn't check who listens on port {port}, so nothing is sent there.");
    s.active_routes().into_iter().filter_map(|r| Some((r.id.clone(), says(r.socks5.as_ref()?.port)))).collect()
}

/// Shown while the engine doesn't take the call that opens a proxy's switch.
const NOT_OPENED: &str = "unbraid couldn't open the way to this proxy, so nothing is sent there. It keeps trying.";

/// Follows the proxies' ports for as long as the app runs. Call it inside the async runtime.
pub(crate) fn watch(store: &Store) {
    let ports = Mutex::<Ports>::default();
    let check = move |s: &Setup| problems(s, &mut ports.lock().unwrap_or_else(|e| e.into_inner()));
    let turn = async |tag: String, to: String| engine::get().select_outbound(&tag, &to).await;
    let edits = store.setup();
    tokio::spawn(async move { follow(edits, live(), Arc::new(check), turn).await });
}

/// Turns each running proxy's switch with `turn`, open only while `check` has nothing against its routes, and in each
/// engine that starts: there it is closed, but the last call may have been meant for the one before. Looked at every few
/// seconds, and whenever the connection or the settings change (`edits`).
async fn follow(
    mut edits: tokio::sync::watch::Receiver<Setup>,
    live: &Live,
    check: Arc<impl Fn(&Setup) -> IndexMap<String, String> + Send + Sync + 'static>,
    turn: impl AsyncFn(String, String) -> std::result::Result<(), tonic::Status>,
) {
    let mut state = live.state.subscribe();
    // What the engine of that number was told last of each switch: open, or not.
    let mut told: (i32, HashMap<String, bool>) = Default::default();
    // The check, or a switch, failed last time: logged once until it works again.
    let (mut broken, mut failing) = (false, false);
    loop {
        let (on, engine) = {
            let v = state.borrow_and_update();
            (v.phase == Phase::On, v.engine)
        };
        edits.borrow_and_update();
        if told.0 != engine {
            told = (engine, HashMap::new());
        }
        let (tags, running) = (live.tags(), live.running().filter(|_| on));
        let proxy = |r: &&Route| r.socks5.is_some() && tags.contains_key(&r.id);
        let any = running.as_ref().is_some_and(|s| s.active_routes().iter().any(proxy));
        let (mut why, mut failed) = (IndexMap::new(), false);
        if let Some(s) = running.filter(|_| any) {
            let (check, now) = (check.clone(), s.clone());
            let checked = tokio::task::spawn_blocking(move || check(&now)).await;
            if let Err(e) = &checked
                && !broken
            {
                log::w(TAG, &format!("proxies not checked: {}", redact::log(e)));
            }
            broken = checked.is_err();
            why = checked.unwrap_or_else(|_| unchecked(&s));
            let mut open: IndexMap<&String, bool> = IndexMap::new();
            for r in s.active_routes().into_iter().filter(proxy) {
                *open.entry(&tags[&r.id]).or_insert(true) &= !why.contains_key(&r.id);
            }
            for (tag, open) in open {
                if told.1.get(tag) == Some(&open) {
                    continue;
                }
                let to = if open { compiler::proxy_open(tag, live.probe().as_ref()) } else { compiler::CLOSED.into() };
                match turn(tag.clone(), to).await {
                    Ok(()) => {
                        told.1.insert(tag.clone(), open);
                    }
                    Err(e) => {
                        told.1.remove(tag);
                        if !failing && !failed {
                            log::w(TAG, &format!("proxy not switched: {}", redact::log(&e)));
                        }
                        failed = true;
                        if open {
                            let shut = s.active_routes().into_iter().filter(|r| tags.get(&r.id) == Some(tag));
                            why.extend(shut.map(|r| (r.id.clone(), NOT_OPENED.to_string())));
                        }
                    }
                }
            }
        }
        failing = failed;
        live.state.send_if_modified(|v| {
            let same = v.proxies == why;
            if !same {
                // An earlier check says nothing of a port that has changed hands.
                v.not_answering.retain(|id| !why.contains_key(id));
                v.proxies = why;
            }
            !same
        });
        let wait = Duration::from_secs(if failing { 1 } else { 3 });
        tokio::select! {
            r = state.changed() => if r.is_err() { return },
            r = edits.changed() => if r.is_err() { return },
            _ = tokio::time::sleep(wait), if any => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{DIRECT, Location, Prefs};
    use std::sync::atomic::{AtomicBool, Ordering};

    fn proxy() -> Socks5Profile {
        Socks5Profile {
            name: "Tunnel".into(),
            port: 1080,
            username: "user".into(),
            password: "pass".into(),
            ..Socks5Profile::default()
        }
    }

    /// A login is whole or none, in bytes the protocol can carry, and the port one a program can listen on.
    #[test]
    fn a_proxy_that_can_be_used() {
        assert_eq!(proxy(), checked(proxy()).unwrap());
        let anonymous = Socks5Profile { username: String::new(), password: String::new(), ..proxy() };
        assert_eq!(anonymous, checked(anonymous.clone()).unwrap());
        assert_eq!("Tunnel", checked(Socks5Profile { name: " Tun\u{202E}nel ".into(), ..proxy() }).unwrap().name);
        assert_eq!("SOCKS5 proxy", checked(Socks5Profile { name: " \u{200F}".into(), ..proxy() }).unwrap().name);
        let longest = Socks5Profile { password: "é".repeat(127), ..proxy() };
        assert_eq!(longest, checked(longest.clone()).unwrap());
        let refused = |p| checked(p).unwrap_err().to_string();
        for port in [0, -1, 65536] {
            assert_eq!("Choose a port from 1 to 65535.", refused(Socks5Profile { port, ..proxy() }));
        }
        let login = "Enter both a username and a password of up to 255 bytes each, or leave both empty.";
        for p in [
            Socks5Profile { password: String::new(), ..proxy() },
            Socks5Profile { username: String::new(), ..proxy() },
            Socks5Profile { username: "u".repeat(256), ..proxy() },
            Socks5Profile { password: "é".repeat(128), ..proxy() },
        ] {
            assert_eq!(login, refused(p));
        }
    }

    const HEAD: &str =
        "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n";

    /// A line of the kernel's table: `at` as it prints an address on this computer.
    fn line(at: &str, port: u16, st: &str, uid: u32, inode: u64) -> String {
        let peer = at.replace(|c: char| c != ':', "0");
        format!(
            "   0: {at}:{port:04X} {peer}:0000 {st} 00000000:00000000 00:00000000 00000000  {uid}        0 {inode} 1 0 100 0 0 10 0\n"
        )
    }

    fn v4(ip: [u8; 4]) -> String {
        format!("{:08X}", u32::from_ne_bytes(ip))
    }

    /// Only a listening socket of this user where 127.0.0.1 leads counts: the address itself first, then every address,
    /// then IPv6's, which takes IPv4 too.
    #[test]
    fn who_holds_the_port() {
        let me = 1000;
        let (lo, any) = (v4([127, 0, 0, 1]), v4([0; 4]));
        let zero = "0".repeat(32);
        let mapped = format!("{}{}{}", "0".repeat(16), v4([0, 0, 0xff, 0xff]), lo);
        let ask = |tcp: &str, tcp6: &str| listener(1080, me, &format!("{HEAD}{tcp}"), &format!("{HEAD}{tcp6}"));
        assert_eq!(Ok(None), ask("", ""));
        assert_eq!(Ok(Some(7)), ask(&line(&lo, 1080, "0A", me, 7), ""));
        assert_eq!(Ok(Some(7)), ask(&line(&any, 1080, "0A", me, 7), ""));
        assert_eq!(Ok(Some(7)), ask("", &line(&zero, 1080, "0A", me, 7)));
        assert_eq!(Ok(Some(7)), ask("", &line(&mapped, 1080, "0A", me, 7)));
        assert_eq!(Err(()), ask(&line(&lo, 1080, "0A", 1001, 7), ""));
        assert_eq!(Err(()), ask(&line(&any, 1080, "0A", 0, 7), ""));
        assert_eq!(Err(()), ask("", &line(&zero, 1080, "0A", 1001, 7)));
        // Another port, a connection rather than a listener, another address of this computer.
        assert_eq!(Ok(None), ask(&line(&lo, 1081, "0A", me, 7), ""));
        assert_eq!(Ok(None), ask(&line(&lo, 1080, "01", me, 7), ""));
        assert_eq!(Ok(None), ask(&line(&v4([192, 168, 1, 2]), 1080, "0A", me, 7), ""));
        // The one the kernel would pick decides, and every one of several there must be this user's.
        let both = line(&any, 1080, "0A", 1001, 8) + &line(&lo, 1080, "0A", me, 7);
        assert_eq!(Ok(Some(7)), ask(&both, ""));
        let two = line(&lo, 1080, "0A", me, 7) + &line(&lo, 1080, "0A", 1001, 8);
        assert_eq!(Err(()), ask(&two, ""));
        assert_eq!(Ok(Some(7)), ask(&line(&any, 1080, "0A", me, 7), &line(&zero, 1080, "0A", 1001, 8)));
        // Every IPv4 address, held through IPv6: with that taken, `ssh -D '*:1080'` still gets IPv6's, and runs on.
        let every = format!("{}{}{}", "0".repeat(16), v4([0, 0, 0xff, 0xff]), any);
        assert_eq!(Ok(Some(7)), ask("", &line(&every, 1080, "0A", me, 7)));
        assert_eq!(Err(()), ask("", &(line(&zero, 1080, "0A", me, 7) + &line(&every, 1080, "0A", 1001, 8))));
        assert_eq!(Ok(None), ask("nonsense\n   0: zz:0438 x 0A\n", "short"));
    }

    /// The real tables: a port this program listens on is its own, by its file, and nobody's once it is closed.
    #[test]
    fn this_programs_own_port() {
        let mine = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = mine.local_addr().unwrap().port().into();
        let mut ports = Ports::default();
        let me = std::env::current_exe().unwrap().to_string_lossy().into_owned();
        assert_eq!(Held::Ours(Some(me)), ports.held(port));
        drop(mine);
        assert_eq!(Held::Nobody, ports.held(port));
        let every = std::net::TcpListener::bind("[::]:0").unwrap();
        assert!(matches!(ports.held(every.local_addr().unwrap().port().into()), Held::Ours(Some(_))));
    }

    fn on(p: Socks5Profile, apps: &[(&str, &str)]) -> Setup {
        Setup {
            routes: vec![
                Route::new("nl", Location::country("nord", 153, "NL", "Netherlands")),
                Route { socks5: Some(p), ..Route::new("s", Location::default()) },
            ],
            default_route: "nl".into(),
            apps: apps.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect(),
            ..Setup::default()
        }
    }

    /// Nothing goes to a port nobody, another user, or another program than the one named listens on; nor to a program
    /// that goes through a proxy itself, as its traffic would come back.
    #[test]
    fn why_a_proxy_is_not_used() {
        let named = || Socks5Profile { program: Some("/opt/t/tunneld".into()), ..proxy() };
        let ours = |f: &str| Held::Ours(Some(f.into()));
        let said = |s: &Setup, held: Held| problem(s, &s.routes[1], &held);
        let s = on(named(), &[("mail", "s"), ("/opt/t/tunneld", DIRECT)]);
        assert_eq!(None, said(&s, ours("/opt/t/tunneld")));
        assert_eq!(None, said(&s, Held::Ours(None)), "this user's, whichever program");
        assert_eq!(Some("Its proxy isn't running: no program listens on port 1080.".into()), said(&s, Held::Nobody));
        assert_eq!(
            Some("Another user of this computer listens on port 1080, so nothing is sent there.".into()),
            said(&s, Held::Other)
        );
        assert_eq!(
            Some("other listens on port 1080, not tunneld, so nothing is sent there.".into()),
            said(&s, ours("/opt/t/other"))
        );
        // Not named: any program of this user's, unless it is on a proxy.
        let s = |apps| on(proxy(), apps);
        assert_eq!(None, said(&s(&[("mail", "s")]), ours("/opt/t/tunneld")));
        assert_eq!(None, said(&s(&[("mail", "s"), ("/opt/t/tunneld", "nl")]), ours("/opt/t/tunneld")));
        let looped = "tunneld runs this proxy, so it can't go through a proxy itself. Choose Direct for it.";
        assert_eq!(Some(looped.into()), said(&s(&[("/opt/t/tunneld", "s")]), ours("/opt/t/tunneld")));
        assert_eq!(None, problem(&s(&[]), &s(&[]).routes[0], &Held::Nobody), "no proxy");
    }

    /// The program that listens is named, to stay on Direct, and the user told once; one that runs others can't be.
    #[test]
    fn which_program_runs_it() {
        let me = std::env::current_exe().unwrap().canonicalize().unwrap().to_string_lossy().into_owned();
        let name = Path::new(&me).file_name().unwrap().to_string_lossy().into_owned();
        let ours = |f: &str| Held::Ours(Some(f.into()));
        let (program, says) = runner(ours(&me), 1080, None);
        assert_eq!(Some(me.clone()), program);
        assert!(
            says.is_some_and(|w| w.starts_with(&format!("{name} runs this proxy. unbraid will keep it on Direct")))
        );
        assert_eq!((Some(me.clone()), None), runner(ours(&me), 1080, Some(&me)), "known already");
        assert!(runner(ours(&me), 1080, Some("/opt/other")).1.is_some(), "another one than before");
        let dir = tempfile::tempdir().unwrap();
        let script = dir.path().join("proxy");
        std::fs::write(&script, "#!/bin/sh\n").unwrap();
        std::fs::set_permissions(&script, std::os::unix::fs::PermissionsExt::from_mode(0o755)).unwrap();
        let (program, says) = runner(ours(&script.to_string_lossy()), 1080, Some(&me));
        assert!(program.is_none() && says.is_some_and(|w| w.contains("Only the apps you choose will use this proxy")));
        // Nothing to see: what was named stays, and a new one is saved without.
        for held in [Held::Nobody, Held::Ours(None)] {
            assert_eq!((Some(me.clone()), None), runner(held.clone(), 1080, Some(&me)));
            let (program, says) = runner(held, 1080, None);
            assert!(program.is_none() && says.is_some_and(|w| w.contains("port 1080")));
        }
        assert!(matches!(runner(Held::Other, 1080, Some(&me)), (Some(_), Some(w)) if w.starts_with("Another user")));
    }

    /// A running proxy with stand-ins for its port and the engine.
    struct Following {
        live: &'static Live,
        edits: tokio::sync::watch::Sender<Setup>,
        why: Arc<Mutex<IndexMap<String, String>>>,
        told: Arc<Mutex<Vec<(String, String)>>>,
        refuses: Arc<AtomicBool>,
        breaks: Arc<AtomicBool>,
    }

    impl Following {
        fn new(running: Setup, tags: &[(&str, &str)]) -> Following {
            let f = Following {
                live: Box::leak(Box::default()),
                edits: tokio::sync::watch::channel(running.clone()).0,
                why: Arc::default(),
                told: Arc::default(),
                refuses: Arc::default(),
                breaks: Arc::default(),
            };
            *f.live.tags.write().unwrap() = tags.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect();
            *f.live.running.write().unwrap() = Some(running);
            f.live.state.send_modify(|v| v.phase = Phase::On);
            f.starts(1);
            let (live, edits, why, told) = (f.live, f.edits.subscribe(), f.why.clone(), f.told.clone());
            let (refuses, breaks) = (f.refuses.clone(), f.breaks.clone());
            tokio::spawn(async move {
                let turn = move |tag: String, to: String| {
                    told.lock().unwrap().push((tag, to));
                    let no = refuses.load(Ordering::Relaxed);
                    std::future::ready(if no { Err(tonic::Status::unavailable("no engine")) } else { Ok(()) })
                };
                let check = move |_: &Setup| {
                    assert!(!breaks.load(Ordering::Relaxed), "the check fails");
                    why.lock().unwrap().clone()
                };
                follow(edits, live, Arc::new(check), turn).await
            });
            f
        }

        /// Engine `n` runs, with a probe port of its own.
        fn starts(&self, n: i32) {
            self.live.set_probe(Some((40_000 + n as u16, "pw".into())));
            self.live.state.send_modify(|v| v.engine = n);
        }

        fn held(&self, why: &[(&str, &str)]) {
            *self.why.lock().unwrap() = why.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect();
        }

        /// What the engine is told within `secs`.
        async fn within(&self, secs: u64) -> Vec<(String, String)> {
            tokio::time::sleep(Duration::from_secs(secs)).await;
            std::mem::take(&mut *self.told.lock().unwrap())
        }
    }

    fn told(tag: &str, to: &str) -> (String, String) {
        (tag.into(), to.into())
    }

    /// Open while the port is this user's, closed while it isn't, told once each time and again in an engine that starts.
    #[tokio::test(start_paused = true)]
    async fn the_switch_follows_the_port() {
        let f = Following::new(on(proxy(), &[("mail", "s")]), &[("nl", "r-nl"), ("s", "r-s")]);
        assert_eq!(vec![told("r-s", "s5-40001-r-s")], f.within(1).await, "as soon as the engine runs");
        assert_eq!(Vec::<(String, String)>::new(), f.within(60).await);
        f.live.state.send_modify(|v| v.not_answering = ["nl".to_string(), "s".to_string()].into());
        f.held(&[("s", "gone")]);
        assert_eq!(vec![told("r-s", compiler::CLOSED)], f.within(4).await);
        let v = f.live.state();
        assert_eq!(Some("gone"), v.proxies.get("s").map(String::as_str));
        assert_eq!(vec!["nl"], v.not_answering.iter().collect::<Vec<_>>(), "said once, by the port");
        f.held(&[]);
        assert_eq!(vec![told("r-s", "s5-40001-r-s")], f.within(4).await);
        assert!(f.live.state().proxies.is_empty());
        f.starts(2);
        assert_eq!(vec![told("r-s", "s5-40002-r-s")], f.within(1).await);
        f.held(&[("s", "gone")]);
        f.edits.send_modify(|s| s.prefs = Prefs { stats: true, ..Prefs::default() });
        assert_eq!(vec![told("r-s", compiler::CLOSED)], f.within(1).await, "looked at after any change");
        f.live.state.send_modify(|v| v.phase = Phase::Off);
        assert_eq!(Vec::<(String, String)>::new(), f.within(10).await);
        assert!(f.live.state().proxies.is_empty(), "nothing runs");
    }

    /// A check that fails says nothing for the proxy: its switch closes, or never opens, until one works.
    #[tokio::test(start_paused = true)]
    async fn a_check_that_fails_closes_the_switch() {
        let f = Following::new(on(proxy(), &[("mail", "s")]), &[("nl", "r-nl"), ("s", "r-s")]);
        assert_eq!(vec![told("r-s", "s5-40001-r-s")], f.within(1).await);
        f.breaks.store(true, Ordering::Relaxed);
        assert_eq!(vec![told("r-s", compiler::CLOSED)], f.within(4).await);
        let why = "unbraid couldn't check who listens on port 1080, so nothing is sent there.";
        assert_eq!(IndexMap::from([("s".to_string(), why.to_string())]), f.live.state().proxies);
        f.starts(2);
        assert_eq!(vec![told("r-s", compiler::CLOSED)], f.within(10).await, "never open in a new engine");
        f.breaks.store(false, Ordering::Relaxed);
        assert_eq!(vec![told("r-s", "s5-40002-r-s")], f.within(4).await);
        assert!(f.live.state().proxies.is_empty());
    }

    /// A switch the engine doesn't open, from the first call on: its routes say so until it does.
    #[tokio::test(start_paused = true)]
    async fn a_switch_that_never_opened_is_said() {
        let f = Following::new(on(proxy(), &[("mail", "s")]), &[("nl", "r-nl"), ("s", "r-s")]);
        f.refuses.store(true, Ordering::Relaxed);
        assert!(f.within(5).await.len() >= 4);
        assert_eq!(IndexMap::from([("s".to_string(), NOT_OPENED.to_string())]), f.live.state().proxies);
        f.refuses.store(false, Ordering::Relaxed);
        assert_eq!(vec![told("r-s", "s5-40001-r-s")], f.within(2).await);
        assert!(f.live.state().proxies.is_empty());
    }

    /// An engine that can't be told is told again every second; no other route is touched, and routes that share a proxy
    /// close with the first that may not use it.
    #[tokio::test(start_paused = true)]
    async fn a_switch_is_told_until_it_turns() {
        let mut s = on(proxy(), &[("mail", "s"), ("chat", "t")]);
        s.routes.push(Route { id: "t".into(), ..s.routes[1].clone() });
        let f = Following::new(s, &[("nl", "r-nl"), ("s", "r-s"), ("t", "r-s")]);
        assert_eq!(1, f.within(1).await.len());
        f.refuses.store(true, Ordering::Relaxed);
        f.held(&[("t", "another program")]);
        let tries = f.within(8).await;
        assert!(tries.len() >= 4 && tries.iter().all(|t| *t == told("r-s", compiler::CLOSED)), "{tries:?}");
        f.refuses.store(false, Ordering::Relaxed);
        assert_eq!(vec![told("r-s", compiler::CLOSED)], f.within(2).await);
        assert_eq!(vec!["t"], f.live.state().proxies.keys().collect::<Vec<_>>());
        // No proxy runs: nothing to look at.
        let f = Following::new(on(proxy(), &[]), &[("nl", "r-nl")]);
        assert_eq!(Vec::<(String, String)>::new(), f.within(60).await);
    }
}
