//! The built-in NetBird client as the engine reports it, what is kept of it, and when a change of its networks is worth
//! a reload.

use crate::compiler::{NbNets, is_private, nb_used, within};
use crate::dns_rules::{canonical, ending, refusal};
use crate::model::{Home, Setup, TsDnsRoute, TsDnsServer};
use crate::sites::shares;
use crate::store::Store;
use crate::ts_devices::{TsDevice, TsDirectory, TsOwner, label};
use crate::ts_dns::is_reverse;
use indexmap::{IndexMap, IndexSet};
use serde::Deserialize;
use serde_json::Value;

/// What NetBird last said to the account signed in, for while it doesn't run.
#[derive(Default)]
pub struct Saved {
    /// The account it was read for, and whether NetBird ran then.
    of: Option<(Option<String>, bool)>,
    pub status: Option<NbStatus>,
}

impl Saved {
    /// Reads it again once the sign-in changed, or NetBird stopped or started: another server's domain is never offered.
    pub fn read(&mut self, store: &Store, h: &Home, runs: bool) {
        let of = (h.nb_account(), runs);
        if self.of.as_ref() != Some(&of) {
            self.status = of.0.as_ref().and_then(|a| store.nb_map(a)).map(|text| NbStatus::parse(&text));
            self.of = Some(of);
        }
    }
}

/// `s` once the server has taken `account` by the setup key `key`: the key goes. An edit made meanwhile may already name
/// another one, which stays.
pub fn after_registration(s: &Setup, account: &str, key: &str) -> Option<Setup> {
    let h = &s.home;
    (h.nb_setup_key.as_deref() == Some(key) && h.nb_account().as_deref() == Some(account))
        .then(|| Setup { home: Home { nb_setup_key: None, nb_new: false, ..h.clone() }, ..s.clone() })
}

/// When the engine is reloaded for NetBird's networks, as each reload restarts every tunnel: the first removal at once
/// and later ones spaced out, so a peer that returns in time needs no restart. Additions and changed DNS answers go at
/// once too, but only three in a minute: then they are spaced out as well, a minute apart at most. Times are in ms.
#[derive(Default)]
pub struct Reloads {
    at: i64,
    wait: i64,
    /// The last additions applied at once, and the wait once there were too many.
    news: Vec<i64>,
    news_wait: i64,
}

impl Reloads {
    /// `dns`: its DNS answers changed too.
    pub fn due(&mut self, running: &NbNets, reported: &NbNets, now: i64, dns: bool) -> bool {
        if now - self.at >= 600_000 {
            (self.wait, self.news_wait) = (0, 0);
        }
        let (before, after) = (nb_used(running).all(), nb_used(reported).all());
        if !dns && after.iter().all(|n| before.contains(n)) {
            if now - self.at < self.wait {
                return false;
            }
            self.wait = (self.wait * 2).clamp(10_000, 300_000);
        } else if self.news_wait > 0 || self.news.iter().filter(|t| now - **t < 60_000).count() >= 3 {
            let next = self.news_wait.max(10_000);
            if now - self.at < next {
                return false;
            }
            self.news_wait = (next * 2).min(60_000);
        } else {
            self.news.push(now);
            self.news.drain(..self.news.len().saturating_sub(3));
        }
        self.at = now;
        true
    }
}

const NOT_CONNECTED: &str = "Not connected";

/// What `netbirdStatus` says.
#[derive(Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(default)]
pub struct NbStatus {
    /// "off", "starting", "running" or "failed".
    pub state: String,
    pub error: Option<String>,
    /// The server doesn't accept this computer any more: its sign-in expired, or it was removed there.
    pub needs_login: bool,
    pub ip: Option<String>,
    pub ipv6: Option<String>,
    pub fqdn: Option<String>,
    /// NetBird's own network, e.g. 100.101.0.0/16.
    pub network: Option<String>,
    /// Connected to the management server.
    pub management: bool,
    pub peers: Vec<NbPeer>,
    pub exit_nodes: Vec<NbExitNode>,
    /// Networks behind routing peers that this computer reaches.
    pub routes: Vec<String>,
    pub dns: Vec<NbDns>,
    /// The server accepted this computer.
    pub registered: bool,
}

impl Default for NbStatus {
    fn default() -> Self {
        NbStatus {
            state: "off".into(),
            error: None,
            needs_login: false,
            ip: None,
            ipv6: None,
            fqdn: None,
            network: None,
            management: false,
            peers: vec![],
            exit_nodes: vec![],
            routes: vec![],
            dns: vec![],
            registered: false,
        }
    }
}

#[derive(Deserialize, Clone, Debug, Default, PartialEq, Eq)]
#[serde(default)]
pub struct NbPeer {
    pub fqdn: String,
    pub ip: String,
    pub connected: bool,
    pub relayed: bool,
    pub key: String,
    pub ipv6: String,
    /// Last heard from (epoch seconds); 0 = never.
    pub handshake: i64,
    /// It serves an exit node.
    pub exit: bool,
}

/// Names ending in `names` are answered by `servers` ("ip:port"), or by NetBird itself when there are none.
#[derive(Deserialize, Clone, Debug, Default, PartialEq, Eq)]
#[serde(default)]
pub struct NbDns {
    pub names: String,
    pub servers: Vec<String>,
}

/// An exit node by its network ID ([`crate::model::Route::nb_exit`]) and its routing peer's name.
#[derive(Deserialize, Clone, Debug, Default, PartialEq, Eq)]
#[serde(default)]
pub struct NbExitNode {
    pub id: String,
    pub name: String,
    pub selected: bool,
    /// A routing peer that serves it is connected now (an idle one, with lazy connections, is not).
    pub online: bool,
}

impl NbExitNode {
    pub fn label(&self) -> &str {
        Some(self.name.split('.').next().unwrap_or("")).filter(|n| !n.is_empty()).unwrap_or(&self.id)
    }
}

/// `v` without its nulls: the engine writes one for an empty list, which reads as the default.
fn without_nulls(v: &mut Value) {
    match v {
        Value::Object(o) => {
            o.retain(|_, v| !v.is_null());
            o.values_mut().for_each(without_nulls);
        }
        Value::Array(a) => a.iter_mut().for_each(without_nulls),
        _ => {}
    }
}

impl NbStatus {
    /// A status the engine gave; anything unreadable counts as off.
    pub fn parse(text: &str) -> NbStatus {
        let mut v: Value = serde_json::from_str(text).unwrap_or_default();
        without_nulls(&mut v);
        serde_json::from_value(v).unwrap_or_default()
    }

    pub fn running(&self) -> bool {
        self.state == "running"
    }

    /// It runs with exit node `id` in use.
    pub fn exits(&self, id: &str) -> bool {
        self.running() && self.exit_nodes.iter().any(|n| n.id == id && n.selected)
    }

    /// Its server couldn't be reached; the engine keeps trying.
    pub fn retrying(&self) -> bool {
        self.state == "starting" && self.error.as_ref().is_some_and(|e| !e.is_empty())
    }

    /// [`NbStatus::retrying`], and it won't help: the server's certificate isn't trusted.
    pub fn untrusted(&self) -> bool {
        self.retrying() && self.error.as_ref().is_some_and(|e| e.contains("certificate not trusted"))
    }

    /// NetBird's network and its routed networks, for the engine's rules ([`crate::compiler::Input::nb_nets`]).
    pub fn networks(&self) -> NbNets {
        let mut routed = self.routes.clone();
        routed.sort();
        NbNets { own: self.network.clone(), routed }
    }

    /// The DNS domain NetBird's names are under, as this computer's own name shows it.
    pub fn domain(&self) -> Option<&str> {
        let (_, domain) = self.fqdn.as_deref()?.trim_matches('.').split_once('.')?;
        domain.contains('.').then_some(domain)
    }

    /// The Devices page's list while NetBird runs. NetBird only says which peers this computer is connected to: one that
    /// isn't may be asleep, off, or simply not used yet, so none is ever called offline.
    pub fn directory(&self) -> Option<TsDirectory> {
        if !self.running() {
            return None;
        }
        let name = |fqdn: &str, ip: &str| {
            Some(label(fqdn.split('.').next().unwrap_or_default())).filter(|n| !n.is_empty()).unwrap_or(ip.into())
        };
        let (fqdn, ip) = (self.fqdn.as_deref().unwrap_or_default(), self.ip.as_deref().unwrap_or_default());
        let me = TsDevice {
            id: "self".into(),
            name: name(fqdn, ip),
            me: true,
            dns: fqdn.trim_matches('.').into(),
            ipv4: ip.into(),
            ipv6: self.ipv6.clone().unwrap_or_default(),
            online: true,
            status: Some(if self.management { "Connected" } else { "Connected · management server unreachable" }),
            ..TsDevice::default()
        };
        let mut seen = IndexSet::new();
        let mut devices: Vec<TsDevice> = self
            .peers
            .iter()
            .filter(|p| !p.ip.trim().is_empty() && seen.insert(&p.ip))
            .map(|p| TsDevice {
                id: if p.key.is_empty() { p.ip.clone() } else { p.key.clone() },
                name: name(&p.fqdn, &p.ip),
                dns: p.fqdn.trim_matches('.').into(),
                ipv4: p.ip.clone(),
                ipv6: p.ipv6.clone(),
                online: p.connected,
                exit_option: p.exit,
                last_seen: p.handshake,
                status: Some(match (p.connected, p.relayed) {
                    (true, true) => "Connected · relayed",
                    (true, false) => "Connected · direct",
                    _ => NOT_CONNECTED,
                }),
                ..TsDevice::default()
            })
            .collect();
        devices.sort_by_cached_key(|d| (!d.online, d.name.to_lowercase()));
        let owners = if devices.is_empty() { vec![] } else { vec![TsOwner { label: "Devices".into(), devices }] };
        Some(TsDirectory { me: Some(me), owners })
    }

    /// Its DNS rules as [`Home::nb_dns`] keeps them: every name once (a record of its own beside a group's servers for that
    /// very name), and which servers NetBird itself reaches, on any port. A name a rule can never have is listed, never
    /// applied; so is one for a whole ending of the internet ("com", "co.uk"). A record may stand for every name under one
    /// ("*.dev.lan").
    pub fn dns_routes(&self) -> Vec<TsDnsRoute> {
        let inside: Vec<String> = self.networks().all().into_iter().filter(|n| is_private(n)).collect();
        let mut routes: IndexMap<(String, bool), TsDnsRoute> = IndexMap::new();
        for d in &self.dns {
            let any = if d.servers.is_empty() && d.names.starts_with("*.") { "*." } else { "" };
            let Some(name) = canonical(&d.names[any.len()..]) else { continue };
            if d.servers.is_empty() && is_reverse(&name) {
                continue;
            }
            let names = format!("{any}{name}");
            let server = |addr: &String| {
                let host = addr.split(':').next().unwrap_or("");
                TsDnsServer { addr: addr.clone(), tailnet: inside.iter().any(|n| within(host, n)) }
            };
            let servers: Vec<TsDnsServer> = d.servers.iter().map(server).collect();
            let applies = refusal(ending(&names)).is_none() && !shares(ending(&names));
            routes.entry((names.clone(), servers.is_empty())).or_insert(TsDnsRoute { names, servers, applies });
        }
        let mut routes: Vec<TsDnsRoute> = routes.into_values().collect();
        routes.sort_by(|a, b| (&a.names, a.servers.len()).cmp(&(&b.names, b.servers.len())));
        routes
    }
}

#[cfg(test)]
mod tests;
