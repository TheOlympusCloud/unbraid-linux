//! Incoming connections: the tailnet's devices reaching programs on this computer, while the user lets them
//! ([`crate::store::Store::incoming`]). The engine looks up which program listens and goes by the lists it was opened
//! with ([`allowed`]), so whatever could change them closes first ([`watch`]), and only the connection opens again, once
//! the engine runs what is saved.

use crate::apps::Matchers;
use crate::compiler::{Input, TAILNET, home_cidrs, nb_home, within};
use crate::engine::{self, Engine};
use crate::engine_api::daemon::TailscaleEndpointStatus;
use crate::engine_api::unbraid::{Programs, TailnetInbound};
use crate::model::{BLOCK, DIRECT, Setup};
use crate::store::Store;
use crate::vpn::Live;
use crate::{log, redact};
use indexmap::IndexMap;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;
use tokio::sync::watch::Receiver;

/// The engine lets devices in: [`TailscaleEndpointStatus::inbound`].
pub const OPEN: i32 = 2;

/// This computer in its tailnet: whom the choice was made for, and the addresses devices reach it at. Without an ID, not
/// known yet.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Node {
    pub id: String,
    pub user: i64,
    pub ips: Vec<String>,
}

impl Node {
    /// What a running Tailscale says of this computer.
    pub fn of(ep: &TailscaleEndpointStatus) -> Option<Node> {
        let me = ep.self_.as_ref().filter(|p| ep.backend_state == "Running" && !p.stable_id.trim().is_empty())?;
        Some(Node { id: me.stable_id.clone(), user: ep.self_user_id, ips: me.tailscale_i_ps.clone() })
    }

    /// Where devices connect: over IPv4 only, as the engine carries nothing else into this computer.
    pub fn ipv4(&self) -> Option<&str> {
        self.ips.iter().map(String::as_str).find(|ip| !ip.contains('/') && within(ip, TAILNET))
    }
}

/// Which programs the tailnet's devices may reach, for the engine's own look at who listens. `ran` is what it runs, `saved`
/// the setup as saved, `own` this program, and `apps` gives the processes of an app in a setup that routes these.
///
/// Refused: this app, the program of every saved proxy, apps set to Block or Direct, and those whose route has no tunnel or
/// isn't in use. An app that only follows Direct as the default can be reached, as can a system service such as SSH; none
/// of them while the default itself carries nothing.
pub fn allowed(
    ran: &Input,
    saved: &Setup,
    own: Option<String>,
    apps: impl Fn(&str, &[&str]) -> Matchers,
) -> TailnetInbound {
    let other = ran.setup.other_nodes();
    let used: HashSet<&str> = ran.setup.active_routes().into_iter().map(|r| r.id.as_str()).collect();
    let up = |id: &str| used.contains(id) && !ran.blocked.contains(id) && !other.contains_key(id);
    let routed: Vec<&str> = saved.apps.keys().map(String::as_str).collect();
    let (mut refused, mut reached) = (Programs::default(), Programs::default());
    refused.paths.extend(own);
    let add = |to: &mut Programs, key: &str, routed: &[&str]| {
        let m = apps(key, routed);
        to.paths.extend(m.paths);
        to.folders.extend(m.dirs);
        to.names.extend(m.names);
    };
    let proxies = saved.routes.iter().map(|r| &r.socks5).chain(saved.servers.iter().map(|v| &v.socks5));
    // As if it were the only one routed: another app that runs as the same program would stand for both.
    proxies.flatten().filter_map(|p| p.program.as_ref()).for_each(|p| add(&mut refused, p, &[p]));
    for (app, route) in &saved.apps {
        // Direct too, unlike an app that follows a Direct default: chosen, it is out of the tunnel these arrive by.
        add(if up(route) { &mut reached } else { &mut refused }, app, &routed);
    }
    let default = saved.default_route.as_str();
    let home = saved.home.wg.as_ref().map(home_cidrs).unwrap_or_default();
    TailnetInbound {
        refused: Some(refused),
        allowed: Some(reached),
        others_refused: default == BLOCK || default != DIRECT && !up(default),
        // In the engine's rules these addresses are the other network's: its answers would go there.
        refused_udp_sources: home.into_iter().chain(nb_home(saved, &ran.nb_nets).own).collect(),
        ..TailnetInbound::default()
    }
}

/// Closes incoming connections as soon as anything that let them in changes: the setup, a sign-in, the choice itself, or a
/// stop or pause that was asked for. It doesn't wait for the connection's task, which can be busy with a provider or the
/// engine; `closed` then tells that one to look again.
pub fn watch(
    store: Arc<Store>,
    live: &'static Live,
    engine: &'static Engine,
    closed: impl Fn() + Send,
) -> impl Future<Output = ()> + Send {
    // What an earlier run of the app opened outlives it.
    live.let_in.fetch_or(store.incoming.borrow().is_some(), Ordering::SeqCst);
    // From the call on, not from when its task first runs: nothing changes unseen.
    let (mut setup, mut accounts) = (store.setup(), store.accounts());
    let (mut choice, mut asked) = (store.incoming.subscribe(), live.asked.subscribe());
    let mut was = seen(&mut setup, &mut accounts, &mut choice);
    async move {
        loop {
            tokio::select! {
                _ = setup.changed() => {}
                _ = accounts.changed() => {}
                _ = choice.changed() => {}
                _ = asked.changed() => {}
            }
            let now = seen(&mut setup, &mut accounts, &mut choice);
            let ends = asked.borrow_and_update().is_some_and(|a| !a.on);
            if now == was && !ends {
                continue;
            }
            was = now;
            if live.let_in.load(Ordering::SeqCst) {
                close(engine).await;
                live.state.send_if_modified(|v| std::mem::take(&mut v.incoming) != Incoming::Shut);
            }
            closed();
        }
    }
}

/// What decides who is let in. One lock at a time: [`Store::set_incoming`] reads the setup while it holds the choice's.
fn seen(
    setup: &mut Receiver<Setup>,
    accounts: &mut Receiver<IndexMap<String, String>>,
    choice: &mut Receiver<Option<Node>>,
) -> (Setup, IndexMap<String, String>, bool) {
    let setup = setup.borrow_and_update().clone();
    let accounts = accounts.borrow_and_update().clone();
    (setup, accounts, choice.borrow_and_update().is_some())
}

/// Until it is done, or there is no engine of this user's to have them open.
async fn close(engine: &Engine) {
    while let Err(e) = engine.close_tailnet_inbound().await {
        log::w("Unbraid", &format!("incoming connections not closed: {}", redact::log(&e)));
        if engine::missing(&e) || e.code() == tonic::Code::PermissionDenied {
            return;
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
}

/// What the engine says of incoming connections.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum Incoming {
    #[default]
    Shut,
    /// Devices reach this computer at this address.
    Open(String),
    /// This computer has no IPv4 address in its tailnet.
    NoIpv4,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::compiler::NbNets;
    use crate::compiler::tests::input;
    use crate::engine_api::daemon::TailscalePeer;
    use crate::model::{Home, Location, OwnServer, Route, Socks5Profile, WgPeer};
    use indexmap::IndexSet;
    use std::sync::mpsc;
    use tokio::sync::watch;

    fn setup(apps: &[(&str, &str)], default: &str) -> Setup {
        let route = |id: &str| Route::new(id, Location::country("nord", 1, "NL", id));
        Setup {
            routes: ["nl", "us", "down"].map(route).into(),
            default_route: default.into(),
            apps: apps.iter().map(|(a, r)| (a.to_string(), r.to_string())).collect(),
            home: Home { tailscale: true, ..Home::default() },
            ..Setup::default()
        }
    }

    fn lists(s: &Setup, blocked: &[&str]) -> TailnetInbound {
        let ran = Input { blocked: blocked.iter().map(|id| id.to_string()).collect::<IndexSet<_>>(), ..input(s) };
        allowed(&ran, s, Some("/usr/bin/unbraid".into()), |key, _| Matchers {
            names: vec![key.into()],
            ..Matchers::default()
        })
    }

    /// As the engine goes by the lists.
    fn reached(l: &TailnetInbound, app: &str) -> bool {
        let named = |p: &Option<Programs>| {
            let p = p.as_ref().unwrap();
            p.names.iter().chain(&p.paths).any(|n| n == app)
        };
        !named(&l.refused) && (named(&l.allowed) || !l.others_refused)
    }

    /// [`Store::set_incoming`] reads the setup with the choice locked. If [`seen`] kept the setup locked while it waits for
    /// the choice, an edit at that moment would leave all three waiting for ever.
    #[test]
    fn nothing_stays_locked_while_the_choice_is_read() {
        let (setup, mut setup_seen) = watch::channel(Setup::default());
        let (accounts, mut accounts_seen) = watch::channel(IndexMap::new());
        let (choice, mut choice_seen) = watch::channel(None);
        let (done, changed) = mpsc::channel();
        std::thread::scope(|threads| {
            choice.send_if_modified(|_| {
                threads.spawn(|| seen(&mut setup_seen, &mut accounts_seen, &mut choice_seen));
                std::thread::sleep(Duration::from_millis(200)); // it waits for the choice by now
                threads.spawn(move || {
                    setup.send_replace(Setup::default());
                    accounts.send_replace(IndexMap::new());
                    done.send(())
                });
                assert_eq!(Ok(()), changed.recv_timeout(Duration::from_secs(5)));
                false
            });
        });
    }

    #[test]
    fn what_a_program_is_set_to_decides() {
        type Apps = &'static [(&'static str, &'static str)];
        let cases: [(Apps, &str, &str, bool); 14] = [
            (&[], "nl", "down", true),
            (&[("mpv", "us")], "nl", "down", true),
            (&[("a", BLOCK), ("b", DIRECT), ("c", "down")], "nl", "down", true), // other apps' choices are theirs
            (&[], DIRECT, "down", true),                                         // only follows Direct
            (&[("mpv", "us")], DIRECT, "down", true),
            (&[("mpv", "us")], "nl", "nl", true), // its own route works, the default doesn't
            (&[("mpv", "us")], BLOCK, "down", true),
            (&[("mpv", BLOCK)], "nl", "down", false),
            (&[("mpv", DIRECT)], "nl", "down", false),
            (&[("mpv", DIRECT)], DIRECT, "down", false), // chosen, not followed
            (&[("mpv", "down")], "nl", "down", false),
            (&[("mpv", "gone")], "nl", "down", false),
            (&[], "nl", "nl", false),
            (&[], BLOCK, "down", false),
        ];
        for (apps, default, down, reach) in cases {
            let l = lists(&setup(apps, default), &[down]);
            assert_eq!(reach, reached(&l, "mpv"), "{apps:?} {default}, {down} is down");
            assert!(!reached(&l, "/usr/bin/unbraid"), "{apps:?} {default}");
        }
    }

    /// Whatever its own route, and whether it is saved as a server or only on a route.
    #[test]
    fn the_program_of_a_proxy_is_never_reached() {
        let proxy = Socks5Profile { name: "P".into(), port: 1080, program: Some("ssh".into()), ..Default::default() };
        let server = OwnServer {
            id: "p".into(),
            wg: None,
            ovpn: None,
            ss: None,
            forti: None,
            socks5: Some(proxy.clone()),
            keyless: false,
        };
        for s in [setup(&[], "nl"), setup(&[], DIRECT), setup(&[("ssh", "us")], "nl")] {
            assert!(reached(&lists(&s, &[]), "ssh"), "without the proxy, a program like any other");
            let saved = Setup { servers: vec![server.clone()], ..s.clone() };
            let mut routed = s.clone();
            routed.routes.push(Route { socks5: Some(proxy.clone()), ..Route::new("p", Location::default()) });
            for s in [saved, routed] {
                let l = lists(&s, &[]);
                assert_eq!((false, true), (reached(&l, "ssh"), reached(&l, "mpv")), "{:?}", s.apps);
            }
        }
        // Two apps that run as one program, which only the first one routed stands for.
        let s = Setup { servers: vec![server], ..setup(&[("mosh", "us"), ("ssh", DIRECT)], "nl") };
        let l = allowed(&input(&s), &s, None, |key, routed| Matchers {
            names: routed.first().filter(|k| **k == key).map(|_| "ssh-client".to_string()).into_iter().collect(),
            ..Matchers::default()
        });
        assert!(!reached(&l, "ssh-client"));
    }

    /// A home tunnel's networks and NetBird's own may lie in the tailnet's range, and the engine's rules send answers there.
    #[test]
    fn udp_from_another_networks_addresses_is_refused() {
        let home = |nets: &[&str], address: &str| {
            let nets = nets.iter().map(|n| n.to_string()).collect();
            let wg = WgPeer::new("home", "k", vec![address.into()], "p", "home.example.net:51820", nets);
            let s = setup(&[], "nl");
            Setup { home: Home { wg: Some(wg), ..s.home.clone() }, ..s }
        };
        let refused = |s: &Setup| lists(s, &[]).refused_udp_sources;
        assert!(refused(&setup(&[], "nl")).is_empty());
        assert_eq!(
            ["192.168.1.0/24", "100.64.8.0/24"],
            refused(&home(&["192.168.1.0/24", "100.64.8.0/24"], "10.7.0.2/32"))[..]
        );
        // Without private networks, the tunnel's own.
        assert_eq!(["100.70.0.0/24"], refused(&home(&["0.0.0.0/0"], "100.70.0.2/24"))[..]);

        let mut s = setup(&[], "nl");
        s.home.nb_management_url = Some("https://nb.example.net".into());
        s.home.nb_private_key = Some("k".into());
        for (netbird, nets) in [(true, vec!["100.101.0.0/16".to_string()]), (false, vec![])] {
            s.home.netbird = netbird;
            let nb_nets = NbNets { own: Some("100.101.0.0/16".into()), routed: vec![] };
            let ran = Input { nb_nets, ..input(&s) };
            assert_eq!(nets, allowed(&ran, &s, None, |_, _| Matchers::default()).refused_udp_sources);
        }
    }

    #[test]
    fn devices_connect_over_ipv4() {
        let of = |state: &str, id: &str, ips: &[&str]| {
            let me = TailscalePeer {
                stable_id: id.into(),
                tailscale_i_ps: ips.iter().map(|i| i.to_string()).collect(),
                ..Default::default()
            };
            Node::of(&TailscaleEndpointStatus { backend_state: state.into(), self_: Some(me), ..Default::default() })
        };
        let both = ["fd7a:115c:a1e0::5", "100.64.0.5"];
        assert_eq!(Some("100.64.0.5"), of("Running", "n1", &both).unwrap().ipv4());
        assert_eq!(None, of("Running", "n1", &both[..1]).unwrap().ipv4());
        for bad in ["100.64.0.5/32", "192.168.1.5", "", "100.64.0.5.1"] {
            assert_eq!(None, of("Running", "n1", &[bad]).unwrap().ipv4(), "{bad}");
        }
        assert_eq!((None, None), (of("Stopped", "n1", &both), of("Running", " ", &both)));
        assert_eq!(None, Node::of(&TailscaleEndpointStatus::default()));
    }
}
