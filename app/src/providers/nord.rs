//! NordVPN: NordLynx (WireGuard), or OpenVPN UDP/TCP, which Double VPN and Onion over VPN need.

use super::nord_api::{self, GroupPlaces, Place};
use super::{Field, Limit, Opt, PROTECT, Protocol, Provider, encode};
use crate::error::{Error, Result};
use crate::manual::{self, require};
use crate::model::{Country, Link, Location, Server, WgPeer, eq_ignore_case};
use crate::{addr, compiler, http};
use indexmap::IndexMap;
use rand::seq::IndexedRandom;
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::sync::LazyLock;

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct Account {
    pub token: String,
    pub key: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub user: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub pass: String,
}

/// The server type of a place that names none.
pub const STANDARD: &str = "legacy_standard";
/// Groups only served over OpenVPN.
pub const OPEN_VPN_ONLY: [&str; 2] = ["legacy_double_vpn", "legacy_onion_over_vpn"];
pub const DEDICATED_IP: &str = "legacy_dedicated_ip";
pub(crate) const TOKEN_REFUSED: &str = "NordVPN didn't accept this token. Create a new one in your Nord Account under NordVPN, manual setup, and paste it here.";

static TOKEN: LazyLock<Regex> = LazyLock::new(|| Regex::new("^[A-Za-z0-9]{32,128}$").unwrap());
static HOST: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^[a-z0-9-]+\.nordvpn\.com$").unwrap());

/// Nord's profiles rely on `cipher AES-256-CBC`, which OpenVPN 2.6 (and the engine) ignore for negotiation; Nord's
/// servers still need CBC offered, so the 2.6-style equivalent is spelled out (verified live: without it the tunnel
/// never comes up).
const LEGACY_CIPHERS: &str =
    "\ndata-ciphers AES-256-GCM:AES-128-GCM:CHACHA20-POLY1305:AES-256-CBC\ndata-ciphers-fallback AES-256-CBC\n";

pub struct Nord;

impl Provider for Nord {
    fn id(&self) -> &'static str {
        "nord"
    }

    fn name(&self) -> &'static str {
        "NordVPN"
    }

    fn fields(&self) -> Vec<Field> {
        vec![Field { hint: "Paste token".into(), ..Field::new("token", "Access token") }]
    }

    fn help(&self) -> String {
        "Nord Account → NordVPN → Manual setup → Generate new token.".into()
    }

    fn protocols(&self) -> &'static [Protocol] {
        &[
            (None, "NordLynx", "Fastest. Built on WireGuard"),
            (Some("openvpn_udp"), "OpenVPN UDP", "Wider compatibility"),
            (Some("openvpn_tcp"), "OpenVPN TCP", "For networks that block VPNs. Much slower than the others"),
        ]
    }

    fn protection(&self) -> Option<Opt> {
        Some(Opt::new(PROTECT, "Threat Protection Lite", "Ads and malicious domains"))
    }

    fn defaults(&self) -> IndexMap<String, String> {
        IndexMap::from([(PROTECT.to_string(), "on".to_string())])
    }

    fn limit(&self, _account: &str) -> Limit {
        Limit { unit: "connection".into(), per_tunnel: true, value: Some(10), no_fixed_cap: false }
    }

    fn blocking_dns(&self, _opts: &dyn Fn(&str) -> Option<String>) -> Option<String> {
        Some(compiler::NORD_TP.into())
    }

    fn sign_in(&self, input: &IndexMap<String, String>) -> Result<String> {
        let t: String = input.get("token").map_or("", String::as_str).chars().filter(|c| !c.is_whitespace()).collect();
        require!(TOKEN.is_match(&t), "That doesn't look like a NordVPN token");
        let (key, user, pass) = http::signing_in(TOKEN_REFUSED, None, || nord_api::credentials(&t))?;
        encode(&Account { token: t, key, user, pass })
    }

    fn countries(&self, _account: &str) -> Result<Vec<Country>> {
        let mut all = nord_api::countries()?;
        all.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(all)
    }

    /// Every NordVPN server carries its load, and the recommendations come lowest load first.
    fn has_load(&self) -> bool {
        true
    }

    fn one_key(&self) -> bool {
        true
    }

    fn connect(&self, loc: &Location, blob: &str) -> Result<Link> {
        let a = account(blob)?;
        let tech = tech(loc);
        let group = loc.group.as_deref().unwrap_or(STANDARD);
        let dedicated_ip = group == DEDICATED_IP;
        let sv = match &loc.pinned {
            // A pinned server as Nord lists it now (address and key can change); as saved when the list can't be read.
            Some(p) => {
                // A Dedicated IP server comes from the account's own list, which a refused login must not hide.
                let list = if dedicated_ip {
                    nord_api::dedicated(&a.token, &tech).map(Option::unwrap_or_default)
                } else {
                    // One saved without its server type can be of any.
                    let group = loc.group.as_deref();
                    nord_api::in_place(loc.country_id.or_else(|| country_of(p)), loc.city_id, &tech, group)
                };
                match list {
                    Err(e @ Error::Auth { .. }) => return Err(e),
                    Err(_) if needs_group_check(loc) => {
                        let why = format!("Can't check {} in this server group. Try again later", p.name);
                        return Err(Error::Fail(why));
                    }
                    Err(_) => p.clone(),
                    Ok(place) => refreshed(p, place)?,
                }
            }
            None if dedicated_ip => {
                dedicated(&a, loc, &tech)?.into_iter().next().ok_or_else(|| dedicated_unavailable(loc))?
            }
            // One of the three least loaded, not always the first: Nord gives an account one WireGuard key for every
            // device, and two devices with one key on one server knock each other off. Every device at the same place
            // (and Nord's own apps) is told the same first choice.
            None => {
                nord_api::recommend(loc, 3, &tech)?.choose(&mut rand::rng()).cloned().ok_or_else(|| match group {
                    STANDARD => Error::Io(format!("No NordVPN server for {}", loc.label())),
                    _ => Error::Unsupported(format!(
                        "No NordVPN server for {} in this group. Choose another location",
                        loc.label()
                    )),
                })?
            }
        };
        if dedicated_ip && !matches_dedicated(loc, &sv) {
            return Err(dedicated_unavailable(loc));
        }
        addr::usable(&sv)?;
        if tech == "wireguard_udp" {
            return Ok(Link::Wg {
                peer: peer(&sv, &a.key),
                server: sv,
                ports: vec![],
                entries: vec![],
                port_entry: Default::default(),
                ways: Default::default(),
            });
        }
        // OpenVPN: Nord publishes one profile per server; the login is the account's service credentials.
        let (user, pass) = if !a.user.is_empty() {
            (a.user, a.pass)
        } else {
            let (_, user, pass) = nord_api::credentials(&a.token)?;
            (user, pass)
        };
        let proto = tech.strip_prefix("openvpn_").unwrap_or(&tech);
        require!(HOST.is_match(&sv.host), "Unexpected server name");
        let text = http::get(
            &format!("https://downloads.nordcdn.com/configs/files/ovpn_{proto}/servers/{}.{proto}.ovpn", sv.host),
            &[],
        )?;
        let profile = manual::parse_ovpn(&with_legacy_ciphers(&text), &sv.name, &user, &pass)?;
        Ok(Link::Ovpn { server: sv, profile })
    }

    fn servers(&self, loc: &Location, blob: &str, limit: usize) -> Result<Vec<Server>> {
        if loc.group.as_deref() == Some(DEDICATED_IP) {
            return Ok(dedicated(&account(blob)?, loc, &tech(loc))?.into_iter().take(limit).collect());
        }
        nord_api::recommend(&Location { pinned: None, ..loc.clone() }, limit, &tech(loc))
    }
}

pub fn account(blob: &str) -> Result<Account> {
    http::parsed("the account store", || serde_json::from_str(blob))
}

/// The technology asked of the API; a saved one counts only as an identifier, since it goes into the request.
pub fn tech(loc: &Location) -> String {
    let identifier =
        |p: &&str| !p.is_empty() && p.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_');
    let saved = loc.protocol.as_deref().filter(identifier);
    if loc.group.as_deref().is_some_and(|g| OPEN_VPN_ONLY.contains(&g)) {
        saved.filter(|p| p.starts_with("openvpn")).unwrap_or("openvpn_udp").into()
    } else {
        saved.unwrap_or("wireguard_udp").into()
    }
}

/// A pin made from Fastest anywhere has no country of its own: its server's country code finds the list, else the whole
/// list has it by its exact host name ([`refreshed`]).
fn country_of(p: &Server) -> Option<i32> {
    if p.country.is_empty() {
        return None;
    }
    // Only narrows the list: when the countries can't be read, the whole list still has it.
    nord_api::countries().ok()?.into_iter().find(|c| eq_ignore_case(&c.code, &p.country)).map(|c| c.id)
}

/// The pinned server as Nord lists it now. One the list no longer names is gone for good; one it names, but whose key or
/// address can't be used now, may be fine on the next attempt.
fn refreshed(p: &Server, place: Place) -> Result<Server> {
    match place.servers.into_iter().find(|s| s.host == p.host) {
        Some(s) => Ok(s),
        None if place.named.contains(&p.host) => {
            Err(Error::Fail(format!("NordVPN sent details for {} this computer can't use. Try again later.", p.name)))
        }
        None => Err(Error::NoLongerOffered(p.name.clone())),
    }
}

/// Whether `loc`'s pinned server runs only once Nord's list confirms it in its server type. Standard and P2P ones can
/// fall back on what was saved.
pub fn needs_group_check(loc: &Location) -> bool {
    let special = |g: &str| g != STANDARD && g != "legacy_p2p";
    loc.provider == "nord" && loc.pinned.is_some() && loc.group.as_deref().is_some_and(special)
}

/// Where a specialty `group` (P2P, Double VPN, Onion…) has servers for `protocol`; the account's own Dedicated IP is
/// where its servers are.
pub fn group_places(group: &str, protocol: Option<&str>, blob: &str) -> Result<GroupPlaces> {
    let at = Location { group: Some(group.into()), protocol: protocol.map(String::from), ..Location::of("nord") };
    if group != DEDICATED_IP {
        return nord_api::group_places(group, &tech(&at));
    }
    let mine = nord_api::dedicated(&account(blob)?.token, &tech(&at))?.unwrap_or_default().servers;
    let mut places = GroupPlaces::default();
    for s in mine {
        places.cities.entry(s.country).or_default().insert(s.city);
        places.hosts.insert(s.host);
    }
    Ok(places)
}

/// Whether the account's Dedicated IP server `s` is at `loc`.
pub fn matches_dedicated(loc: &Location, s: &Server) -> bool {
    let is = |want: &Option<String>, has: &str| want.as_ref().is_none_or(|w| eq_ignore_case(w, has));
    is(&loc.country_code, &s.country) && is(&loc.city, &s.city)
}

fn dedicated_unavailable(loc: &Location) -> Error {
    let place = Location { pinned: None, ..loc.clone() }.label();
    Error::Unsupported(format!("No Dedicated IP for {place} on this account. Choose another location"))
}

/// The servers of the account's own Dedicated IP, narrowed to `loc`'s country and city. An account without one is told
/// so; one whose servers this computer can't use is told that instead, never to add what it already owns.
fn dedicated(a: &Account, loc: &Location, tech: &str) -> Result<Vec<Server>> {
    let Some(Place { servers: mine, .. }) = nord_api::dedicated(&a.token, tech)? else {
        return Err(Error::Unsupported(
            "This NordVPN account has no Dedicated IP. Add one in your Nord Account, or pick another server group."
                .into(),
        ));
    };
    if mine.is_empty() {
        return Err(Error::Fail("NordVPN sent details for your Dedicated IP this computer can't use. Try again later, or pick another server group.".into()));
    }
    Ok(mine.into_iter().filter(|s| matches_dedicated(loc, s)).collect())
}

pub(crate) fn with_legacy_ciphers(profile: &str) -> String {
    format!("{profile}{LEGACY_CIPHERS}")
}

pub fn peer(sv: &Server, key: &str) -> WgPeer {
    WgPeer::new(
        &sv.name,
        key,
        vec!["10.5.0.2/32".into()],
        &sv.public_key,
        &format!("{}:51820", sv.ip),
        vec!["0.0.0.0/0".into()],
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::providers::tests::fixture;
    use serde_json::Value;
    use std::path::Path;

    fn ovpn(name: &str) -> String {
        fixture(&format!("providers/ovpn/{name}"))
    }

    #[test]
    fn nord_double_vpn_profiles_parse_and_validate() {
        for n in ["nord-double.udp.ovpn", "nord-double.tcp.ovpn"] {
            let p = manual::parse_ovpn(&ovpn(n), "UK-NL #19", "user", "pass").unwrap();
            let ep = manual::ovpn_endpoint("r-nord", &p).unwrap();
            assert_eq!(Some("openvpn-client"), ep["type"].as_str());
            assert_eq!(Some(true), ep["ping_restart_disabled"].as_bool());
            assert!(!ep.contains_key("ping_restart"));
            assert_eq!(Some("15s"), ep["ping_interval"].as_str());
            let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("target/manual");
            std::fs::create_dir_all(&dir).unwrap();
            let cfg = format!(
                r#"{{"log":{{"level":"warn"}},"endpoints":[{}],"route":{{"final":"r-nord"}}}}"#,
                Value::Object(ep)
            );
            std::fs::write(dir.join(format!("nord-{n}.json")), cfg).unwrap();
        }
    }

    #[test]
    fn nord_profiles_still_offer_the_cbc_cipher_nord_servers_need() {
        let p = manual::parse_ovpn(&with_legacy_ciphers(&ovpn("nord-double.udp.ovpn")), "dv", "user", "pass").unwrap();
        let ep = manual::ovpn_endpoint("r", &p).unwrap();
        let ciphers: Vec<String> =
            ep["data_ciphers"].as_array().unwrap().iter().map(|c| c.as_str().unwrap().to_uppercase()).collect();
        assert!(
            ciphers.contains(&"AES-256-CBC".to_string()) && ciphers.contains(&"AES-256-GCM".to_string()),
            "{ciphers:?}"
        );
        assert_eq!("AES-256-CBC", ep["data_ciphers_fallback"].as_str().unwrap().to_uppercase());
    }
}
