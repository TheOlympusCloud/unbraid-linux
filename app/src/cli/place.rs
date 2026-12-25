//! Where a route can exit, as the commands name it: a provider's place, one of the user's own servers or a Tailscale
//! exit node.

use super::provider::{find_provider, no_provider};
use super::serve::{WAIT, until};
use super::server::find_server;
use super::tailscale::find_node;
use super::*;
use crate::model::{Country, Location, OwnServer};
use crate::providers::{Protocol, Provider};
use crate::ui::picker::{self, NORD_GROUPS};
use crate::ui::{Fetch, Ui};
use std::sync::Arc;

/// Where a route exits: a provider's place, one of your own servers, or a Tailscale exit node.
#[derive(Args, Serialize, Deserialize, Clone, Debug, PartialEq, Default)]
pub struct Place {
    /// A provider (unbraid provider list): its fastest server, or the place the options below name
    #[arg(long, value_name = "PROVIDER", conflicts_with_all = ["own", "tailscale_exit"])]
    pub provider: Option<String>,
    /// The provider's country, by code or name (unbraid locations PROVIDER)
    #[arg(long, requires = "provider")]
    pub country: Option<String>,
    /// A city in that country
    #[arg(long, requires = "country")]
    pub city: Option<String>,
    /// One server there, by name (unbraid locations PROVIDER --country C --servers)
    #[arg(long, requires = "country")]
    pub server: Option<String>,
    /// NordVPN's server type: p2p, dedicated-ip, double-vpn or onion
    #[arg(long, requires = "provider")]
    pub group: Option<String>,
    /// The protocol, for NordVPN: nordlynx (the default), openvpn-udp or openvpn-tcp; for AirVPN: wireguard (the
    /// default), openvpn-udp, openvpn-tcp or auto (WireGuard, then OpenVPN TCP when a network blocks it)
    #[arg(long, requires = "provider")]
    pub protocol: Option<String>,
    /// One of your own servers, by id or name (unbraid server list)
    #[arg(long, value_name = "SERVER", conflicts_with = "tailscale_exit")]
    pub own: Option<String>,
    /// A Tailscale exit node, by name or tailnet address (unbraid tailscale exit-nodes)
    #[arg(long, value_name = "NODE")]
    pub tailscale_exit: Option<String>,
}

impl Place {
    pub fn given(&self) -> bool {
        self.provider.is_some() || self.own.is_some() || self.tailscale_exit.is_some()
    }
}

/// Where a route can exit, as the picker hands it on. Made once per request: its size doesn't matter.
#[allow(clippy::large_enum_variant)]
pub(super) enum Target {
    Loc(Location),
    Own(OwnServer),
    Node { ip: String, name: Option<String> },
}

/// A provider signed in, with its account.
pub(super) fn signed_in(ui: &Arc<Ui>, id: &str) -> Result<(&'static dyn Provider, String), Reply> {
    let p = find_provider(id).ok_or_else(|| no_provider(id))?;
    let account = ui.store().current_accounts().get(p.id()).cloned();
    account.map(|a| (p, a)).ok_or_else(|| {
        Reply::fail(FAILED, format!("Sign in to {} first: unbraid provider sign-in {}", p.name(), p.id()))
    })
}

/// A provider's countries, as the picker reads them: the saved list, else read now. Why that failed, as the picker says.
pub(super) fn countries(ui: &Arc<Ui>, id: &str, refresh: bool) -> Result<Vec<Country>, Reply> {
    until(Duration::from_secs(10), || *ui.catalogs_read.borrow());
    let have = || ui.countries.borrow().get(id).cloned().unwrap_or_default();
    if refresh || have().is_empty() {
        ui.refresh_countries(id);
        let fetch = || ui.fetches.borrow().get(id).cloned();
        until(WAIT, || fetch() != Some(Fetch::Loading));
        match fetch() {
            Some(Fetch::Failed(why)) => return Err(Reply::fail(FAILED, why)),
            Some(Fetch::Loading) => return Err(Reply::fail(FAILED, "The server list is taking long. Try again")),
            None => {}
        }
    }
    Ok(have())
}

pub(super) fn same(a: &str, b: &str) -> bool {
    crate::model::eq_ignore_case(a.trim(), b.trim())
}

/// A word as a Nord key: "Double VPN", "double-vpn" and "legacy_double_vpn" are the same.
fn key_of(word: &str) -> String {
    word.trim().to_lowercase().replace([' ', '-'], "_")
}

pub(super) fn nord_group(word: &str) -> Result<Option<String>, Reply> {
    let w = key_of(word);
    NORD_GROUPS
        .iter()
        .find(|(k, label)| k.is_some_and(|k| k == w || k == format!("legacy_{w}")) || key_of(label) == w)
        .map(|(k, _)| k.map(str::to_string))
        .ok_or_else(|| Reply::fail(USAGE, format!("No server type {word}: p2p, dedicated-ip, double-vpn or onion")))
}

/// `word` as one of `p`'s protocols, by key or label; its default is "wireguard" too.
fn protocol(p: &dyn Provider, word: &str) -> Result<Option<String>, Reply> {
    let (w, all) = (key_of(word), p.protocols());
    let is = |(k, label, _): &&Protocol| *k == Some(&*w) || key_of(label) == w || k.is_none() && w == "wireguard";
    all.iter().find(is).map(|(k, _, _)| k.map(str::to_string)).ok_or_else(|| {
        let names: Vec<String> =
            all.iter().map(|(k, label, _)| k.unwrap_or(label).to_lowercase().replace('_', "-")).collect();
        let text = match names.split_last() {
            Some((last, rest)) => format!("No protocol {word}: {} or {last}", rest.join(", ")),
            None => format!("{} has one protocol, {}: --protocol is for NordVPN and AirVPN", p.name(), p.protocol()),
        };
        Reply::fail(USAGE, text)
    })
}

/// The place `p` names, read as the picker shows it: the provider's catalogue, a server it lists, a saved server or a
/// tailnet node.
pub(super) fn place(ui: &Arc<Ui>, p: &Place) -> Result<Target, Reply> {
    if let Some(key) = &p.own {
        return Ok(Target::Own(find_server(&ui.store().current(), key)?.clone()));
    }
    if let Some(key) = &p.tailscale_exit {
        let nodes = ui.vpn().borrow().ts_exit_nodes.clone();
        return match find_node(&nodes, key)? {
            Some(n) => Ok(Target::Node { ip: n.ip.clone(), name: Some(n.name.clone()) }),
            None if picker::valid_node(key) && key.parse::<std::net::Ipv4Addr>().is_ok() => {
                Ok(Target::Node { ip: key.clone(), name: None })
            }
            None => Err(Reply::fail(
                NOT_FOUND,
                format!("No exit node {key} (unbraid tailscale exit-nodes; Tailscale lists them while connected)"),
            )),
        };
    }
    let Some(id) = &p.provider else {
        return Err(Reply::fail(USAGE, "Name a place: --provider, --own or --tailscale-exit"));
    };
    let (pr, account) = signed_in(ui, id)?;
    let nord = pr.id() == "nord";
    if !nord && p.group.is_some() {
        return Err(Reply::fail(USAGE, "--group is NordVPN's"));
    }
    let group = p.group.as_deref().map(nord_group).transpose()?.flatten();
    let protocol = p.protocol.as_deref().map(|w| self::protocol(pr, w)).transpose()?.flatten();
    let at = |l: Location| Location { group: group.clone(), protocol: protocol.clone(), ..l };
    let Some(cw) = &p.country else { return Ok(Target::Loc(at(Location::of(pr.id())))) };
    let list = countries(ui, pr.id(), false)?;
    let Some(c) = list.iter().find(|c| same(&c.code, cw) || same(&c.name, cw)) else {
        return Err(Reply::fail(
            NOT_FOUND,
            format!("{} has no country {cw} (unbraid locations {})", pr.name(), pr.id()),
        ));
    };
    let mut l = at(Location::country(pr.id(), c.id, &c.code, &c.name));
    if let Some(cw) = &p.city {
        let Some(t) = c.cities.iter().find(|t| same(&t.name, cw)) else {
            return Err(Reply::fail(NOT_FOUND, format!("{} has no city {cw} in {}", pr.name(), c.name)));
        };
        l = Location { city_id: Some(t.id), city: Some(t.name.clone()), region: t.key.clone(), ..l };
    }
    if let Some(name) = &p.server {
        let list = picker::servers(&l, Some(&account)).map_err(|why| Reply::fail(FAILED, why))?;
        let Some(v) = list.into_iter().find(|v| same(&v.name, name)) else {
            return Err(Reply::fail(
                NOT_FOUND,
                format!(
                    "{} lists no server {name} there (unbraid locations {} --country {} --servers)",
                    pr.name(),
                    pr.id(),
                    c.code
                ),
            ));
        };
        l = Location { pinned: Some(v), ..l };
    }
    Ok(Target::Loc(picker::picked(&l)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::providers;

    /// By key or label, as each provider offers them; the default is "wireguard" everywhere.
    #[test]
    fn protocols_as_words() {
        let read = |p: &str, word: &str| protocol(providers::get(p).unwrap(), word).map_err(|r| r.text);
        for word in ["nordlynx", "WireGuard", "NordLynx"] {
            assert_eq!(Ok(None), read("nord", word));
        }
        for p in ["nord", "airvpn"] {
            assert_eq!(Ok(None), read(p, "wireguard"));
            assert_eq!(Ok(Some("openvpn_udp".into())), read(p, "openvpn-udp"));
            assert_eq!(Ok(Some("openvpn_tcp".into())), read(p, "OpenVPN TCP"));
        }
        assert_eq!(
            [Ok(Some("auto".into())), Ok(Some("auto".into()))],
            ["auto", "Automatic"].map(|w| read("airvpn", w))
        );
        assert_eq!(Err("No protocol ikev2: nordlynx, openvpn-udp or openvpn-tcp".into()), read("nord", "ikev2"));
        assert_eq!(
            Err("No protocol nordlynx: wireguard, openvpn-udp, openvpn-tcp or auto".into()),
            read("airvpn", "nordlynx")
        );
        let one = "Mullvad has one protocol, WireGuard: --protocol is for NordVPN and AirVPN";
        assert_eq!(Err(one.into()), read("mullvad", "wireguard"));
    }
}
