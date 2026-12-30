//! Which network the computer is on: the default route's interface, watched for changes.

use std::path::PathBuf;
use std::sync::mpsc::{self, RecvTimeoutError};
use std::sync::{Arc, LazyLock, Mutex, MutexGuard};
use std::thread;
use std::time::{Duration, Instant};

/// Tracks the network the engine leaves through, the main routing table's IPv4 default route (which the engine's routes
/// leave alone), as "interface gateway": a VPN that carries all traffic, whatever its interface, counts like any other.
/// Two networks whose routers have the same address (192.168.1.1, say) are told apart by the router's hardware address:
/// the name counts the moves from one network to another, so no two of them ever have the same one.
/// The engine follows the interface by itself; the app only needs to know when the network changed, to retry blocked
/// routes and to stop judging servers by checks made on another network.
// shortcut: IPv4 default route only, polled every 3 s; follow netlink or NetworkManager events if IPv6-only networks matter.
pub struct NetMonitor {
    routes: PathBuf,
    /// The computer's neighbours, by address: their hardware addresses.
    arp: PathBuf,
    network: Mutex<Option<String>>,
    /// Kept between starts: the computer may have moved while nobody watched.
    seen: Mutex<Seen>,
    /// Called when the computer moves to another network (not on the first one), or signs in to the one it is on.
    on_change: Mutex<Option<Arc<dyn Fn() + Send + Sync>>>,
    /// Called when that network is behind the same interface (another Wi-Fi), which the engine doesn't notice by itself.
    on_same_interface: Mutex<Option<Arc<dyn Fn() + Send + Sync>>>,
    /// Dropping it ends the running poll at once.
    job: Mutex<Option<mpsc::Sender<()>>>,
}

/// The connection's own monitor, for the whole app: networks have the same names wherever they are asked about.
static SHARED: LazyLock<Arc<NetMonitor>> = LazyLock::new(Arc::default);

pub fn shared() -> Arc<NetMonitor> {
    SHARED.clone()
}

/// The network the computer is on now, also while nothing is connected; none without one.
pub fn current() -> Option<String> {
    SHARED.look()
}

impl Default for NetMonitor {
    fn default() -> Self {
        NetMonitor::new("/proc/net/route", "/proc/net/arp")
    }
}

/// The network as last seen: its default route, its router's hardware address once known, and how many networks came
/// before it: another default route, or another router behind the same one.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct Seen {
    route: String,
    router: Option<String>,
    moves: u32,
}

impl Seen {
    /// The network after a look that found `route` and, if the computer knows it now, `router`.
    fn next(&self, route: &str, router: Option<String>) -> Seen {
        let same = self.route == route || self.route.is_empty(); // empty: the first look
        // Not known for a moment (the entry expired, or the computer just joined) says nothing.
        let other = same && matches!((&self.router, &router), (Some(a), Some(b)) if a != b);
        Seen {
            route: route.into(),
            router: router.or_else(|| self.router.clone().filter(|_| same)),
            moves: self.moves + u32::from(!same || other),
        }
    }

    fn name(&self) -> String {
        if self.moves == 0 { self.route.clone() } else { format!("{} #{}", self.route, self.moves) }
    }
}

impl NetMonitor {
    pub fn new(routes: impl Into<PathBuf>, arp: impl Into<PathBuf>) -> Self {
        NetMonitor {
            routes: routes.into(),
            arp: arp.into(),
            network: Mutex::new(None),
            seen: Mutex::default(),
            on_change: Mutex::new(None),
            on_same_interface: Mutex::new(None),
            job: Mutex::new(None),
        }
    }

    pub fn network(&self) -> Option<String> {
        lock(&self.network).clone()
    }

    /// One that stays on `network`.
    #[cfg(test)]
    pub(crate) fn on(network: &str) -> NetMonitor {
        NetMonitor { network: Mutex::new(Some(network.into())), ..NetMonitor::default() }
    }

    pub fn set_on_change(&self, f: Option<Arc<dyn Fn() + Send + Sync>>) {
        *lock(&self.on_change) = f;
    }

    pub fn set_on_same_interface(&self, f: Option<Arc<dyn Fn() + Send + Sync>>) {
        *lock(&self.on_same_interface) = f;
    }

    /// Says that what failed on the network may work now.
    pub fn changed(&self) {
        let f = lock(&self.on_change).clone();
        if let Some(f) = f {
            f();
        }
    }

    pub fn start(self: &Arc<Self>) {
        let mut job = lock(&self.job);
        *lock(&self.network) = self.look();
        let (stop, stopped) = mpsc::channel::<()>();
        *job = Some(stop);
        let me = Arc::clone(self);
        thread::spawn(move || {
            let mut lost_at: Option<Instant> = None;
            while let Err(RecvTimeoutError::Timeout) = stopped.recv_timeout(Duration::from_secs(3)) {
                let now = me.look();
                let mut network = lock(&me.network);
                if now == *network {
                    lost_at = None;
                } else if now.is_none() {
                    // A loss waits briefly for the network to come back, as Android's monitor does.
                    match lost_at {
                        None => lost_at = Some(Instant::now()),
                        Some(t) if t.elapsed() > Duration::from_secs(3) => *network = None,
                        Some(_) => {}
                    }
                } else {
                    let had = std::mem::replace(&mut *network, now.clone());
                    lost_at = None;
                    drop(network);
                    let same = |a: &str, b: &str| a.split(' ').next() == b.split(' ').next();
                    if had.as_deref().zip(now.as_deref()).is_some_and(|(a, b)| same(a, b)) {
                        let f = lock(&me.on_same_interface).clone();
                        if let Some(f) = f {
                            f();
                        }
                    }
                    if had.is_some() {
                        me.changed();
                    }
                }
            }
        });
    }

    pub fn stop(&self) {
        *lock(&self.job) = None;
    }

    /// The network now, after the ones seen before.
    fn look(&self) -> Option<String> {
        let route = self.read()?;
        let mut seen = lock(&self.seen);
        *seen = seen.next(&route, self.router(&route));
        Some(seen.name())
    }

    /// The hardware address of `route`'s gateway, while the computer knows it: none on a link without one (a VPN).
    fn router(&self, route: &str) -> Option<String> {
        let (interface, gateway) = route.split_once(' ')?;
        let text = std::fs::read_to_string(&self.arp).ok()?;
        // IP address, HW type, flags, HW address, mask, device.
        let known = text
            .lines()
            .skip(1)
            .map(|l| l.split_whitespace().collect::<Vec<_>>())
            .find(|f| f.len() >= 6 && f[0] == gateway && f[5] == interface && f[3] != "00:00:00:00:00:00")?;
        Some(known[3].into())
    }

    /// The default route with the lowest metric, as the engine picks it: "interface gateway", or none without one.
    pub fn read(&self) -> Option<String> {
        let text = std::fs::read_to_string(&self.routes).ok()?;
        let best = text
            .lines()
            .skip(1)
            .map(|l| l.split_whitespace().collect::<Vec<_>>())
            .filter(|f| f.len() >= 8 && f[1] == "00000000" && f[7] == "00000000")
            .min_by_key(|f| f[6].parse::<i32>().unwrap_or(i32::MAX))?;
        Some(format!("{} {}", best[0], gateway(best[2])?))
    }
}

/// /proc/net/route's gateway: an IPv4 address in little-endian hex.
fn gateway(hex: &str) -> Option<String> {
    let v = i64::from_str_radix(hex, 16).ok()?;
    Some((0..4).map(|i| (v >> (i * 8) & 255).to_string()).collect::<Vec<_>>().join("."))
}

/// The lock, even if a thread panicked while holding it: what it guards stays usable.
fn lock<T: ?Sized>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

#[cfg(test)]
mod tests {
    use super::*;

    const HEADER: &str = "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT";

    /// The main routing table's default route with the lowest metric, the one the engine leaves through.
    #[test]
    fn default_network() {
        let dir = tempfile::tempdir().unwrap();
        let f = dir.path().join("route");
        std::fs::write(&f, format!("{HEADER}\nwlp2s0\t00000000\t0101A8C0\t0003\t0\t0\t600\t00000000\t0\t0\t0\nenp3s0\t00000000\t0100000A\t0003\t0\t0\t100\t00000000\t0\t0\t0\nenp3s0\t0000000A\t00000000\t0001\t0\t0\t100\t00FFFFFF\t0\t0\t0\n")).unwrap();
        assert_eq!(Some("enp3s0 10.0.0.1".to_string()), NetMonitor::new(&f, "").read());
        // A VPN that carries all traffic (FortiClient and openfortivpn on ppp0, OpenVPN on tun0) takes the default route:
        // the engine's tunnels now leave through it, whatever its interface is called.
        for vpn in ["ppp0", "tun0"] {
            std::fs::write(&f, format!("{HEADER}\n{vpn}\t00000000\t00000000\t0001\t0\t0\t50\t00000000\t0\t0\t0\nwlp2s0\t00000000\t0101A8C0\t0003\t0\t0\t600\t00000000\t0\t0\t0\n")).unwrap();
            assert_eq!(Some(format!("{vpn} 0.0.0.0")), NetMonitor::new(&f, "").read());
        }
        std::fs::write(&f, format!("{HEADER}\nwlp2s0\t0001A8C0\t00000000\t0001\t0\t0\t600\t00FFFFFF\t0\t0\t0\n"))
            .unwrap();
        assert_eq!(None, NetMonitor::new(&f, "").read());
        assert_eq!(None, NetMonitor::new(dir.path().join("missing"), "").read());
    }

    /// Another Wi-Fi is told apart from another interface, which the engine sees by itself. The first look takes 3 s.
    #[test]
    fn another_network_on_the_same_interface_is_said() {
        let dir = tempfile::tempdir().unwrap();
        let routes = dir.path().join("route");
        let on = |interface: &str, gateway: &str| {
            let line = format!("{interface}\t00000000\t{gateway}\t0003\t0\t0\t600\t00000000\t0\t0\t0");
            std::fs::write(&routes, format!("{HEADER}\n{line}\n")).unwrap();
        };
        let (said, hears) = mpsc::channel();
        let net = Arc::new(NetMonitor::new(&routes, ""));
        let (same, any) = (said.clone(), said);
        net.set_on_same_interface(Some(Arc::new(move || same.send("same").unwrap())));
        net.set_on_change(Some(Arc::new(move || any.send("changed").unwrap())));
        on("wlp2s0", "0101A8C0");
        net.start();
        let next = || hears.recv_timeout(Duration::from_secs(10)).unwrap();
        on("wlp2s0", "0100000A");
        assert_eq!(["same", "changed"], [next(), next()]);
        on("enp3s0", "0100000A");
        assert_eq!("changed", next());
        net.stop();
    }

    /// Another Wi-Fi whose router has the same address is another network, and going back is one more; a router not known
    /// for a moment changes nothing.
    #[test]
    fn networks_behind_the_same_gateway_address_are_told_apart() {
        let dir = tempfile::tempdir().unwrap();
        let (routes, arp) = (dir.path().join("route"), dir.path().join("arp"));
        let wifi = |gateway: &str| {
            let line = format!("wlp2s0\t00000000\t{gateway}\t0003\t0\t0\t600\t00000000\t0\t0\t0");
            std::fs::write(&routes, format!("{HEADER}\n{line}\n")).unwrap();
        };
        let router = |mac: Option<&str>| {
            let entry = |ip: &str, mac: &str, device: &str| {
                format!("{ip}      0x1         0x2         {mac}     *        {device}\n")
            };
            let mut text =
                "IP address       HW type     Flags       HW address            Mask     Device\n".to_string();
            text += &entry("192.168.1.1", "02:00:00:00:00:99", "enp3s0"); // on another interface
            text += &entry("192.168.1.7", "02:00:00:00:00:07", "wlp2s0"); // a neighbour, not the router
            if let Some(mac) = mac {
                text += &entry("192.168.1.1", mac, "wlp2s0");
            }
            std::fs::write(&arp, text).unwrap();
        };
        let (home, cafe) = (Some("a4:2b:b0:00:00:01"), Some("e8:de:27:00:00:02"));
        let net = Arc::new(NetMonitor::new(&routes, &arp));
        let name = |mac: Option<&str>| {
            router(mac);
            net.look().unwrap()
        };
        wifi("0101A8C0");
        let first = name(None);
        assert_eq!("wlp2s0 192.168.1.1", first);
        for mac in [home, None, Some("00:00:00:00:00:00"), home] {
            assert_eq!(first, name(mac), "{mac:?}");
        }
        let second = name(cafe);
        assert_eq!((second.clone(), second.clone()), (name(None), name(cafe)));
        let back = name(home);
        assert!(first != second && second != back && back != first, "{first}, {second}, {back}");
        // Another gateway address, then the first one again on a network whose router isn't known yet.
        wifi("0100000A");
        let hotspot = name(None);
        wifi("0101A8C0");
        let last = name(None);
        // Then at home again, and to the café while nobody watches, as between two connections.
        let start = |mac: Option<&str>| {
            router(mac);
            net.start();
            net.stop();
            net.network().unwrap()
        };
        assert_eq!(last, start(home));
        let found = start(cafe);
        assert_eq!(found, start(cafe));
        assert_eq!(6, std::collections::HashSet::from([first, second, back, hotspot, last, found]).len());
    }
}
