//! The network the computer is on, as NetworkManager knows it: its kind, and a Wi-Fi's name and security. What switches
//! profiles by itself ([`crate::auto_switch`]) and pauses the home tunnel ([`crate::vpn::home_pause`]) goes by it, and
//! blocked routes are tried again once a network's sign-in page is done. Names stay in the app and its settings: never
//! in the engine's config, the log or a notification.

use crate::model::{CABLE, Home, Setup, WIFI, wifi_name};
use crate::{net, speed_test, vpn};
use std::collections::HashMap;
use std::sync::atomic::Ordering;
use std::time::Duration;
use tokio::sync::watch;
use tokio_stream::StreamExt;
use zbus::{Connection, MatchRule, Message, MessageStream, OwnedObjectPath, OwnedVariant, message};

const NM: &str = "org.freedesktop.NetworkManager";
const ROOT: &str = "/org/freedesktop/NetworkManager";
const PROPERTIES: &str = "org.freedesktop.DBus.Properties";
/// NetworkManager's word for "none" where it names an object.
const NOTHING: &str = "/";

/// One stay on a network. Another network, or the same one joined again, has another `id`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Net {
    pub id: String,
    /// [`WIFI`] or [`CABLE`]; none for any other (a phone's modem, a VPN without a network of its own under it).
    pub kind: Option<&'static str>,
    /// The Wi-Fi's name; none when a rule couldn't hold it ([`wifi_name`]) or it isn't text.
    pub name: Option<String>,
    /// WPA2 or newer protects it ([`secured`]).
    pub secure: bool,
    /// Its interface, as the default route names it.
    pub interface: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Status {
    /// NetworkManager doesn't run here: the network's kind and name aren't known.
    pub missing: bool,
    /// The network now; none offline.
    pub net: Option<Net>,
}

impl Status {
    /// The name of the Wi-Fi in use, for a rule or the trusted list; or why it can't be one there.
    pub fn wifi(&self) -> Result<&str, &'static str> {
        if self.missing {
            return Err("NetworkManager isn't running here");
        }
        let wifi = self.net.as_ref().filter(|n| n.kind == Some(WIFI)).ok_or("Not on Wi-Fi now")?;
        let name = wifi.name.as_deref().ok_or("Can't read the Wi-Fi's name")?;
        if wifi.secure { Ok(name) } else { Err("This Wi-Fi isn't protected by WPA2 or newer") }
    }
}

/// The Wi-Fi in use whose name `home` trusts, where its tunnel may pause: secured, so that an open network with a copied
/// name changes nothing. `running` is what the engine runs: the pause has to be in it, with the home peer saved now.
/// `route` is the interface of the default route: where another program's VPN replaced it, the home network isn't next
/// door. One that keeps to a routing table of its own (wg-quick) doesn't show there.
pub fn trusted(home: &Home, running: Option<&Setup>, net: Option<&Net>, route: Option<&str>) -> Option<String> {
    let ran = &running?.home;
    let peer = |h: &Home| h.wg.as_ref().map(|w| w.public_key.clone());
    let net = net.filter(|n| n.kind == Some(WIFI) && n.secure && route == Some(&n.interface))?;
    let pauses = home.pause_on_wifi && ran.pause_on_wifi && peer(home).is_some() && peer(home) == peer(ran);
    net.name.clone().filter(|n| pauses && home.trusted_wifi.contains(n))
}

/// Whether an access point's `RsnFlags`, which are WPA2's and WPA3's, say that joining takes a password or an account
/// (802.1X). Not Enhanced Open, which is encrypted but lets anyone in. WEP has no flags like these, and the first WPA,
/// weaker than what followed, has its own (`WpaFlags`).
fn secured(rsn: u32) -> bool {
    const PSK: u32 = 0x100;
    const ACCOUNT: u32 = 0x200;
    const SAE: u32 = 0x400;
    const ACCOUNT_192: u32 = 0x2000;
    rsn & (PSK | ACCOUNT | SAE | ACCOUNT_192) != 0
}

fn kind(of: &str) -> Option<&'static str> {
    match of {
        "802-11-wireless" => Some(WIFI),
        "802-3-ethernet" | "bridge" | "bond" | "team" | "vlan" => Some(CABLE),
        _ => None,
    }
}

/// Follows NetworkManager on the system bus for as long as the app runs. Call it inside the async runtime.
pub fn start() {
    tokio::spawn(async {
        loop {
            if let Ok(bus) = Connection::system().await {
                let _ = follow(&bus, &vpn::live().network).await;
            }
            vpn::live().network.send_replace(Status { missing: true, net: None });
            vpn::live().metered.store(false, Ordering::Relaxed);
            tokio::time::sleep(Duration::from_secs(30)).await;
        }
    });
}

/// Keeps `now` at what NetworkManager says on `bus`, whether it runs yet or not, until the bus goes.
async fn follow(bus: &Connection, now: &watch::Sender<Status>) -> zbus::Result<()> {
    let signal = || MatchRule::builder().msg_type(message::Type::Signal);
    // Asked for before the first look, so that nothing changes unseen in between.
    let changed = signal().sender(NM).interface(PROPERTIES).member("PropertiesChanged").path_namespace(ROOT);
    let mut changed = MessageStream::for_match_rule(changed.build()?, bus, None).await?;
    let owner = signal().sender("org.freedesktop.DBus").member("NameOwnerChanged").arg(0, NM);
    let mut owner = MessageStream::for_match_rule(owner.build()?, bus, None).await?;
    // The stay last seen and whether it had internet, once known.
    let mut before: (Option<String>, Option<bool>) = (None, None);
    loop {
        let limited = metered(bus).await;
        vpn::live().metered.store(limited, Ordering::Relaxed);
        if limited {
            speed_test::on_metered();
        }
        let full = connectivity(bus).await;
        let look = look(bus).await;
        // Changed under the look (an access point gone, a restart): the same network, no longer known by name, until the
        // next look, soon.
        let again = look.is_err();
        let unsure =
            || Status { net: now.borrow().net.clone().map(|n| Net { name: None, secure: false, ..n }), missing: false };
        let status = look.unwrap_or_else(|_| unsure());
        let stay = status.net.as_ref().map(|n| n.id.clone());
        now.send_if_modified(|s| std::mem::replace(s, status.clone()) != status);
        if gained_validation(before.0.as_deref(), stay.as_deref(), before.1, full) {
            net::shared().changed();
        }
        let known = full.or(before.1.filter(|_| before.0 == stay));
        before = (stay, known);
        loop {
            tokio::select! {
                m = changed.next() => match m {
                    Some(Ok(m)) if matters(&m) => break,
                    Some(_) => {}
                    None => return Ok(()),
                },
                m = owner.next() => match m {
                    Some(_) => break,
                    None => return Ok(()),
                },
                _ = tokio::time::sleep(Duration::from_secs(1)), if again => break,
            }
        }
    }
}

/// Whether a change is one [`look`] reads. A Wi-Fi's strength and speed change every few seconds.
fn matters(m: &Message) -> bool {
    const READ: [&str; 9] = [
        "PrimaryConnection",
        "Connectivity",
        "Metered",
        "Type",
        "Devices",
        "Interface",
        "ActiveAccessPoint",
        "Ssid",
        "RsnFlags",
    ];
    let body = m.body();
    let Ok((_, now, gone)) = body.deserialize::<(String, HashMap<String, OwnedVariant>, Vec<String>)>() else {
        return false;
    };
    now.keys().chain(&gone).any(|k| READ.contains(&k.as_str()))
}

/// Whether the network in use is metered: set so by the person (1), or guessed, as for a phone's hotspot (3).
async fn metered(bus: &Connection) -> bool {
    let says = get(bus, ROOT, "", "Metered").await.ok().and_then(|v| u32::try_from(v).ok());
    matches!(says, Some(1 | 3))
}

/// Whether the network in use reaches the internet, as far as NetworkManager checked: not behind a sign-in page (2) or
/// cut off from it (1, 3). None while it doesn't know, or where its check is off.
async fn connectivity(bus: &Connection) -> Option<bool> {
    let says = get(bus, ROOT, "", "Connectivity").await.ok().and_then(|v| u32::try_from(v).ok())?;
    (says != 0).then_some(says == 4)
}

/// Whether the network got internet during one stay on it, as after a Wi-Fi's sign-in page: routes blocked there can be
/// tried again. A move to another network has its own retry.
fn gained_validation(was: Option<&str>, now: Option<&str>, before: Option<bool>, after: Option<bool>) -> bool {
    now.is_some() && was == now && before == Some(false) && after == Some(true)
}

async fn look(bus: &Connection) -> zbus::Result<Status> {
    let dbus = "org.freedesktop.DBus";
    let owner = match bus.call_method(Some(dbus), "/org/freedesktop/DBus", Some(dbus), "GetNameOwner", &NM).await {
        Ok(m) => m.body().deserialize::<String>()?,
        Err(zbus::Error::FDO(e)) if matches!(*e, zbus::fdo::Error::NameHasNoOwner(_)) => {
            return Ok(Status { missing: true, net: None });
        }
        Err(e) => return Err(e),
    };
    let path = |v: OwnedVariant| OwnedObjectPath::try_from(v).map(|p| p.to_string());
    let active = path(get(bus, ROOT, "", "PrimaryConnection").await?)?;
    if active == NOTHING {
        return Ok(Status::default());
    }
    let kind = kind(&String::try_from(get(bus, &active, ".Connection.Active", "Type").await?)?);
    let devices = Vec::<OwnedObjectPath>::try_from(get(bus, &active, ".Connection.Active", "Devices").await?)?;
    // NetworkManager never uses a connection's path twice, and the bus never a name twice: a restart is another stay.
    let mut net = Net { id: format!("{owner}{active}"), kind, ..Net::default() };
    if let Some(device) = devices.first() {
        net.interface = String::try_from(get(bus, device, ".Device", "Interface").await?)?;
        if kind == Some(WIFI) {
            let point = path(get(bus, device, ".Device.Wireless", "ActiveAccessPoint").await?)?;
            if point != NOTHING {
                let of = async |name| get(bus, &point, ".AccessPoint", name).await;
                net.secure = secured(u32::try_from(of("RsnFlags").await?)?);
                net.name = String::from_utf8(Vec::try_from(of("Ssid").await?)?).ok().filter(|n| wifi_name(n));
            }
        }
    }
    Ok(Status { missing: false, net: Some(net) })
}

/// Property `name` of the object at `path`, on NetworkManager's interface ending in `of`.
async fn get(bus: &Connection, path: &str, of: &str, name: &str) -> zbus::Result<OwnedVariant> {
    let reply = bus.call_method(Some(NM), path, Some(PROPERTIES), "Get", &(format!("{NM}{of}"), name)).await?;
    reply.body().deserialize()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::WgPeer;
    use std::sync::{Arc, Mutex};
    use zbus::Variant;

    const PSK: u32 = 0x100;
    const SAE: u32 = 0x400;

    /// Object path, the interface's last part and the property's name → its value.
    type Properties = Arc<Mutex<HashMap<(String, String, String), OwnedVariant>>>;

    /// A stand-in for NetworkManager: answers Get, and says what changes.
    struct Nm {
        bus: Connection,
        properties: Properties,
    }

    impl Nm {
        /// On the bus, offline.
        async fn start() -> Nm {
            let bus = Connection::session().await.unwrap();
            let properties = Properties::default();
            let (mut calls, conn, of) = (MessageStream::from(&bus), bus.clone(), properties.clone());
            tokio::spawn(async move {
                while let Some(Ok(m)) = calls.next().await {
                    let h = m.header();
                    if h.member().is_none_or(|n| n.as_str() != "Get") {
                        continue;
                    }
                    let (iface, name): (String, String) = m.body().deserialize().unwrap();
                    let path = h.path().unwrap().to_string();
                    let value = of.lock().unwrap().get(&(path, iface, name)).map(|v| v.try_clone().unwrap());
                    let _ = match value {
                        Some(v) => conn.reply(&h, &v).await,
                        None => conn.reply_error(&h, "org.freedesktop.DBus.Error.UnknownObject", &"gone").await,
                    };
                }
            });
            let nm = Nm { bus, properties };
            nm.put(ROOT, "", "PrimaryConnection", path(NOTHING));
            nm.bus.request_name(NM).await.unwrap();
            nm
        }

        fn put(&self, at: &str, of: &str, name: &str, value: Variant<'static>) {
            let key = (at.to_string(), format!("{NM}{of}"), name.to_string());
            self.properties.lock().unwrap().insert(key, value.try_into().unwrap());
        }

        /// Sets a property and says so.
        async fn set(&self, at: &str, of: &str, name: &str, value: Variant<'static>) {
            let now = HashMap::from([(name, value.try_clone().unwrap())]);
            self.put(at, of, name, value);
            let body = (format!("{NM}{of}"), now, Vec::<&str>::new());
            self.bus.emit_signal(None::<&str>, at, PROPERTIES, "PropertiesChanged", &body).await.unwrap();
        }

        fn connection(&self, n: u32, kind: &'static str, interface: &'static str) -> (String, String) {
            let (active, device) = (format!("{ROOT}/ActiveConnection/{n}"), format!("{ROOT}/Devices/{n}"));
            self.put(&active, ".Connection.Active", "Type", kind.into());
            let devices = vec![OwnedObjectPath::try_from(device.clone()).unwrap()];
            self.put(&active, ".Connection.Active", "Devices", devices.into());
            self.put(&device, ".Device", "Interface", interface.into());
            (active, device)
        }

        fn point(&self, n: u32, ssid: &[u8], wpa: u32, rsn: u32) -> String {
            let at = format!("{ROOT}/AccessPoint/{n}");
            self.put(&at, ".AccessPoint", "Ssid", ssid.to_vec().into());
            self.put(&at, ".AccessPoint", "WpaFlags", wpa.into());
            self.put(&at, ".AccessPoint", "RsnFlags", rsn.into());
            at
        }

        /// Joins Wi-Fi `ssid` as connection `n`.
        async fn join(&self, n: u32, ssid: &[u8], rsn: u32) -> String {
            let (active, device) = self.connection(n, "802-11-wireless", "wlan0");
            let point = self.point(n, ssid, 0, rsn);
            self.put(&device, ".Device.Wireless", "ActiveAccessPoint", path(&point));
            self.set(ROOT, "", "PrimaryConnection", path(&active)).await;
            device
        }
    }

    fn path(p: &str) -> Variant<'static> {
        OwnedObjectPath::try_from(p.to_string()).unwrap().into()
    }

    /// Signing in to a Wi-Fi's page retries what is blocked, once; no other change of a network's state does, nor a move
    /// to another network, which the default route tells.
    #[test]
    fn signing_in_on_the_same_network_retries_once() {
        crate::tray::tests::on_own_bus("networks::tests::signing_in_on_the_same_network_retries_once", async {
            use std::sync::atomic::AtomicI32;
            static RETRIES: AtomicI32 = AtomicI32::new(0);
            net::shared().set_on_change(Some(Arc::new(|| _ = RETRIES.fetch_add(1, Ordering::SeqCst))));
            let now: &'static watch::Sender<Status> = Box::leak(Box::default());
            let nm = Nm::start().await;
            nm.put(ROOT, "", "Connectivity", 2u32.into());
            let bus = Connection::session().await.unwrap();
            tokio::spawn(async move { follow(&bus, now).await.unwrap() });
            // Changes are read in order: once both of these were, so was the state set before them. The wait is for the
            // rest of the last look.
            let settled = async |nm: &Nm| {
                for (says, limited) in [(1u32, true), (2, false)] {
                    nm.set(ROOT, "", "Metered", says.into()).await;
                    while vpn::live().metered() != limited {
                        tokio::time::sleep(Duration::from_millis(5)).await;
                    }
                }
                tokio::time::sleep(Duration::from_millis(250)).await;
                RETRIES.load(Ordering::SeqCst)
            };
            nm.join(1, b"Hotel", 0).await;
            assert_eq!(0, settled(&nm).await);
            // Behind the page, a check under way, then signed in; then checked again, and cut off for a while.
            for (says, retries) in [(2u32, 0), (0, 0), (4, 1), (4, 1), (0, 1), (4, 1), (3, 1), (4, 2), (2, 2)] {
                nm.set(ROOT, "", "Connectivity", says.into()).await;
                assert_eq!(retries, settled(&nm).await, "{says}");
            }
            // Another Wi-Fi, with internet from the start; then offline.
            nm.put(ROOT, "", "Connectivity", 4u32.into());
            nm.join(2, b"Cafe", 0).await;
            assert_eq!(2, settled(&nm).await);
            nm.set(ROOT, "", "Connectivity", 1u32.into()).await;
            nm.set(ROOT, "", "PrimaryConnection", path(NOTHING)).await;
            nm.set(ROOT, "", "Connectivity", 4u32.into()).await;
            assert_eq!(2, settled(&nm).await);
        });
        assert!(!gained_validation(None, Some("a"), None, Some(true)));
        assert!(!gained_validation(Some("a"), Some("b"), Some(false), Some(true)));
        assert!(!gained_validation(None, None, Some(false), Some(true)));
    }

    /// NetworkManager as it comes, moves between networks, restarts and goes.
    #[test]
    fn follows_network_manager() {
        crate::tray::tests::on_own_bus("networks::tests::follows_network_manager", async {
            let now: &'static watch::Sender<Status> = Box::leak(Box::default());
            let bus = Connection::session().await.unwrap();
            tokio::spawn(async move { follow(&bus, now).await.unwrap() });
            let mut seen = now.subscribe();
            let mut until = async |what: &str, f: &dyn Fn(&Status) -> bool| -> Status {
                let s = tokio::time::timeout(Duration::from_secs(10), seen.wait_for(|s| f(s))).await;
                s.unwrap_or_else(|_| panic!("never: {what}, but {:?}", now.borrow())).unwrap().clone()
            };
            let named = |s: &Status, name: &str| s.net.as_ref().is_some_and(|n| n.name.as_deref() == Some(name));
            until("missing", &|s| s.missing).await;

            let nm = Nm::start().await;
            assert_eq!(None, until("there, offline", &|s| !s.missing).await.net);
            let wlan = nm.join(1, b"Home 5G", PSK).await;
            let home = until("home", &|s| named(s, "Home 5G")).await.net.unwrap();
            assert_eq!((Some(WIFI), true, "wlan0"), (home.kind, home.secure, home.interface.as_str()));

            // Metered, or guessed to be, and back.
            for (says, metered) in [(3u32, true), (4, false), (1, true), (2, false)] {
                nm.set(ROOT, "", "Metered", says.into()).await;
                let known = async {
                    while vpn::live().metered() != metered {
                        tokio::time::sleep(Duration::from_millis(5)).await;
                    }
                };
                assert!(tokio::time::timeout(Duration::from_secs(10), known).await.is_ok(), "{says}");
            }

            // Another access point of the same network: the same stay. An open one of that name isn't secured, nor is one
            // that has only the first WPA; one with WPA2 beside it is.
            for (n, what, wpa) in [(20, "open", 0), (21, "the first WPA", PSK | 0x8)] {
                let point = nm.point(n, b"Home 5G", wpa, 0);
                nm.set(&wlan, ".Device.Wireless", "ActiveAccessPoint", path(&point)).await;
                let s = until(what, &|s| s.net.as_ref().is_some_and(|n| !n.secure)).await.net.unwrap();
                assert_eq!(Net { secure: false, ..home.clone() }, s, "{what}");
                let both = nm.point(n + 10, b"Home 5G", wpa, PSK);
                nm.set(&wlan, ".Device.Wireless", "ActiveAccessPoint", path(&both)).await;
                assert_eq!(home, until("WPA2", &|s| s.net.as_ref().is_some_and(|n| n.secure)).await.net.unwrap());
            }
            // The access point gone under the look: the stay goes on without a name, and is looked at again.
            nm.set(&wlan, ".Device.Wireless", "ActiveAccessPoint", path(&format!("{ROOT}/AccessPoint/99"))).await;
            let s = until("no name", &|s| s.net.as_ref().is_some_and(|n| n.name.is_none())).await.net.unwrap();
            assert_eq!((home.id.clone(), false), (s.id, s.secure));
            nm.point(99, b"Home 5G", 0, SAE);
            assert_eq!(home, until("home again", &|s| named(s, "Home 5G")).await.net.unwrap());

            // A cable, whatever its name; then offline; then the same Wi-Fi joined again, another stay.
            let (active, _) = nm.connection(2, "802-3-ethernet", "eth0");
            nm.set(ROOT, "", "PrimaryConnection", path(&active)).await;
            let s = until("cable", &|s| s.net.as_ref().is_some_and(|n| n.kind == Some(CABLE))).await.net.unwrap();
            assert_eq!((None, "eth0"), (s.name, s.interface.as_str()));
            nm.set(ROOT, "", "PrimaryConnection", path(NOTHING)).await;
            until("offline", &|s| !s.missing && s.net.is_none()).await;
            nm.join(3, b"Home 5G", PSK).await;
            let again = until("joined again", &|s| named(s, "Home 5G")).await.net.unwrap();
            assert_ne!(home.id, again.id);

            // Names no rule could hold, and networks of another kind.
            for (n, ssid) in [(4, &b"Caf\xe9"[..]), (5, b""), (6, b"Home\t5G")] {
                nm.join(n, ssid, PSK).await;
                let id = format!("ActiveConnection/{n}");
                let s = until("unusable name", &|s| s.net.as_ref().is_some_and(|x| x.id.ends_with(&id))).await;
                assert_eq!(None, s.net.unwrap().name, "{ssid:?}");
            }
            let (active, _) = nm.connection(7, "gsm", "wwan0");
            nm.set(ROOT, "", "PrimaryConnection", path(&active)).await;
            until("a modem", &|s| s.net.as_ref().is_some_and(|n| n.kind.is_none())).await;

            // Gone, then back: the same connection path is another stay.
            let (active, _) = nm.connection(3, "802-11-wireless", "wlan0");
            nm.set(ROOT, "", "PrimaryConnection", path(&active)).await;
            until("home", &|s| named(s, "Home 5G")).await;
            nm.bus.close().await.unwrap();
            assert_eq!(None, until("gone", &|s| s.missing).await.net);
            let nm = Nm::start().await;
            nm.join(3, b"Home 5G", PSK).await;
            assert_ne!(again.id, until("back", &|s| named(s, "Home 5G")).await.net.unwrap().id);
        });
    }

    /// Protected by WPA2 or WPA3, with a password or an account; never open or Enhanced Open.
    #[test]
    fn which_wifi_is_secured() {
        const CIPHERS: u32 = 0x8 | 0x80;
        for rsn in [PSK | CIPHERS, SAE, PSK | SAE, 0x200, 0x2000] {
            assert!(secured(rsn), "{rsn:#x}");
        }
        for rsn in [0, CIPHERS, 0x800 | CIPHERS, 0x1000] {
            assert!(!secured(rsn), "{rsn:#x}");
        }
    }

    /// The Wi-Fi in use by name, or the first thing in the way of a rule for it.
    #[test]
    fn the_wifi_in_use() {
        let on = |kind, name: Option<&str>, secure| {
            let net = Net { kind: Some(kind), name: name.map(String::from), secure, ..Net::default() };
            Status { missing: false, net: Some(net) }
        };
        assert_eq!(Ok("Loft"), on(WIFI, Some("Loft"), true).wifi());
        for (now, why) in [
            (Status { missing: true, net: None }, "NetworkManager isn't running here"),
            (Status::default(), "Not on Wi-Fi now"),
            (on(CABLE, Some("Loft"), true), "Not on Wi-Fi now"),
            (on(WIFI, None, false), "Can't read the Wi-Fi's name"),
            (on(WIFI, Some("Loft"), false), "This Wi-Fi isn't protected by WPA2 or newer"),
        ] {
            assert_eq!(Err(why), now.wifi());
        }
    }

    /// Trusted only while every part of it holds.
    #[test]
    fn a_trusted_wifi() {
        let peer = |key: &str| {
            WgPeer::new(
                "Home",
                "k",
                vec!["10.0.0.2/32".into()],
                key,
                "203.0.113.7:51820",
                vec!["192.168.1.0/24".into()],
            )
        };
        let home = Home {
            wg: Some(peer("router")),
            pause_on_wifi: true,
            trusted_wifi: vec!["Home 5G".into(), "Flat".into()],
            ..Home::default()
        };
        let ran = |home: Home| Setup { home, ..Setup::default() };
        let net = Net {
            id: "1".into(),
            kind: Some(WIFI),
            name: Some("Home 5G".into()),
            secure: true,
            interface: "wlan0".into(),
        };
        let on = |home: &Home, ran: Option<Setup>, net: Net, route: Option<&str>| {
            trusted(home, ran.as_ref(), Some(&net), route)
        };
        assert_eq!(Some("Home 5G".into()), on(&home, Some(ran(home.clone())), net.clone(), Some("wlan0")));
        // A name added since the engine started counts at once: the running config doesn't hold the names.
        let before = Home { trusted_wifi: vec![], ..home.clone() };
        assert_eq!(Some("Home 5G".into()), on(&home, Some(ran(before)), net.clone(), Some("wlan0")));

        for (what, n) in [
            ("open, with the name copied", Net { secure: false, ..net.clone() }),
            ("not on the list", Net { name: Some("home 5g".into()), ..net.clone() }),
            ("no name", Net { name: None, ..net.clone() }),
            ("a cable", Net { kind: Some(CABLE), ..net.clone() }),
        ] {
            assert_eq!(None, on(&home, Some(ran(home.clone())), n, Some("wlan0")), "{what}");
        }
        for (what, saved, ran) in [
            ("off", Home { pause_on_wifi: false, ..home.clone() }, Some(ran(home.clone()))),
            ("not in what runs", home.clone(), Some(ran(Home { pause_on_wifi: false, ..home.clone() }))),
            ("another router runs", home.clone(), Some(ran(Home { wg: Some(peer("other")), ..home.clone() }))),
            ("no tunnel", Home { wg: None, ..home.clone() }, Some(ran(Home { wg: None, ..home.clone() }))),
            ("nothing runs", home.clone(), None),
        ] {
            assert_eq!(None, on(&saved, ran, net.clone(), Some("wlan0")), "{what}");
        }
        // The default route is another program's VPN, or there is none.
        assert_eq!(None, on(&home, Some(ran(home.clone())), net.clone(), Some("tun0")));
        assert_eq!(None, on(&home, Some(ran(home.clone())), net.clone(), None));
        assert_eq!(None, trusted(&home, Some(&ran(home.clone())), None, Some("wlan0")));
    }
}
