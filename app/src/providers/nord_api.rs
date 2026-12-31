//! The handful of NordVPN endpoints unbraid needs. Every call blocks; run them off the window's thread.

use crate::error::{Error, Result};
use crate::model::{Country, Location, Server};
use crate::wg_conf::valid_wg_key;
use crate::{addr, http};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use chrono::NaiveDateTime;
use indexmap::IndexMap;
use serde::Deserialize;
use std::collections::HashSet;

const BASE: &str = "https://api.nordvpn.com/v1";
const DEDICATED_IP_SERVICE: i64 = 11;

fn get(path: &str, token: Option<&str>) -> Result<String> {
    let auth = token.map(|t| format!("Basic {}", STANDARD.encode(format!("token:{t}"))));
    let headers: Vec<(&str, &str)> = auth.iter().map(|a| ("Authorization", a.as_str())).collect();
    // Only a request that carried the token can have it refused ([`http::get`]).
    http::get(&format!("{BASE}{path}"), &headers).map_err(|e| match e {
        Error::Auth { .. } => Error::Auth { message: "NordVPN rejected the token. Sign in again.".into(), url: None },
        e => e,
    })
}

#[derive(Deserialize)]
struct Credentials {
    nordlynx_private_key: Option<String>,
    username: Option<String>,
    password: Option<String>,
}

/// NordLynx private key plus the service username and password OpenVPN needs.
pub fn credentials(token: &str) -> Result<(String, String, String)> {
    let body = get("/users/services/credentials", Some(token))?;
    let c: Credentials = http::parsed("NordVPN", || serde_json::from_str(&body))?;
    match (c.nordlynx_private_key, c.username, c.password) {
        (Some(key), Some(user), Some(pass)) if valid_wg_key(&key) => Ok((key, user, pass)),
        _ => Err(addr::unexpected("NordVPN")),
    }
}

pub fn countries() -> Result<Vec<Country>> {
    let body = get("/servers/countries", None)?;
    http::parsed("NordVPN", || serde_json::from_str(&body))
}

/// Lowest-load servers for a location, best first. `tech`: wireguard_udp, openvpn_udp or openvpn_tcp.
pub fn recommend(loc: &Location, limit: usize, tech: &str) -> Result<Vec<Server>> {
    let mut q = vec![("filters[servers_technologies][identifier]", tech.to_string())];
    q.extend(loc.country_id.map(|id| ("filters[country_id]", id.to_string())));
    q.extend(loc.city_id.map(|id| ("filters[country_city_id]", id.to_string())));
    q.extend(loc.group.clone().map(|g| ("filters[servers_groups][identifier]", g)));
    q.push(("limit", limit.to_string()));
    let q = q.iter().map(|(k, v)| http::enc(k) + "=" + v).collect::<Vec<_>>().join("&");
    let found = parse_servers(&get(&format!("/servers/recommendations?{q}"), None)?, tech == "wireguard_udp")?;
    // Only an empty reply says there is no server here.
    if found.servers.is_empty() && !found.named.is_empty() {
        return Err(addr::unexpected("NordVPN"));
    }
    Ok(found.servers)
}

fn query(pairs: &[(&str, Option<&str>)]) -> String {
    pairs
        .iter()
        .map(|(k, v)| http::enc(k) + &v.map(|v| format!("={v}")).unwrap_or_default())
        .collect::<Vec<_>>()
        .join("&")
}

/// The `/servers` list of `place` (all of it without one) in server `group` (any without one) for `tech`, cut down to
/// the given response `fields`.
fn servers(place: Option<(&str, &str)>, group: Option<&str>, tech: &str, fields: &[&str]) -> Result<String> {
    let fields: Vec<String> = fields.iter().map(|f| format!("fields[servers.{f}]")).collect();
    let mut pairs: Vec<(&str, Option<&str>)> = place.iter().map(|(k, v)| (*k, Some(*v))).collect();
    pairs.extend(group.map(|g| ("filters[servers_groups][identifier]", Some(g))));
    pairs.extend([("filters[servers_technologies][identifier]", Some(tech)), ("limit", Some("20000"))]);
    pairs.extend(fields.iter().map(|f| (f.as_str(), None)));
    get(&format!("/servers?{}", query(&pairs)), None)
}

/// The servers of a reply this computer can use, and every host name the reply carried: a pin must tell a server left
/// out for its key or address from one the list no longer has.
#[derive(Default)]
pub struct Place {
    pub servers: Vec<Server>,
    pub named: HashSet<String>,
}

/// A city's servers in server `group` (any without one) for `tech`, or a country's without a city (the API can't look
/// one up by host name), cut down to what a [`Server`] needs: a few hundred at most per city, some thousands for a whole
/// large country. Without either, every server: only for a pinned server whose country isn't known.
pub fn in_place(country_id: Option<i32>, city_id: Option<i32>, tech: &str, group: Option<&str>) -> Result<Place> {
    let place = match (city_id, country_id) {
        (Some(city), _) => Some(("filters[country_city_id]", city.to_string())),
        (None, Some(country)) => Some(("filters[country_id]", country.to_string())),
        (None, None) => None,
    };
    let fields = [
        "name",
        "hostname",
        "station",
        "load",
        "locations.country.code",
        "locations.country.city.name",
        "technologies.identifier",
        "technologies.metadata",
    ];
    let place = place.as_ref().map(|(k, v)| (*k, v.as_str()));
    parse_servers(&servers(place, group, tech, &fields)?, tech == "wireguard_udp")
}

/// Where a server group has servers: country codes with their cities' names, and every host name.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct GroupPlaces {
    pub cities: IndexMap<String, HashSet<String>>,
    pub hosts: HashSet<String>,
}

impl GroupPlaces {
    /// Of `all`, the countries it has servers in, each with only its cities.
    pub fn countries(&self, all: &[Country]) -> Vec<Country> {
        let mine = |c: &Country| {
            let names = self.cities.get(&c.code)?;
            let cities = c.cities.iter().filter(|t| names.contains(&t.name)).cloned().collect();
            Some(Country { cities, ..c.clone() })
        };
        all.iter().filter_map(mine).collect()
    }
}

/// Where a specialty `group` has servers. `/servers/recommendations` is distance-sorted and cuts a long list short (P2P
/// came back as 4 countries); the full `/servers` list with three fields is complete and small. Its host names also
/// tell the server type of a favourite saved without it.
pub fn group_places(group: &str, tech: &str) -> Result<GroupPlaces> {
    parse_group(&servers(
        None,
        Some(group),
        tech,
        &["locations.country.code", "locations.country.city.name", "hostname"],
    )?)
}

#[derive(Deserialize)]
struct Located {
    #[serde(default)]
    hostname: Option<String>,
    #[serde(default)]
    locations: Vec<Site>,
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct Site {
    country: Option<Where>,
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct Where {
    code: Option<String>,
    city: Option<Named>,
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct Named {
    name: Option<String>,
}

pub(crate) fn parse_group(body: &str) -> Result<GroupPlaces> {
    let all: Vec<Located> = http::parsed("NordVPN", || serde_json::from_str(body))?;
    let mut places = GroupPlaces::default();
    for s in all {
        places.hosts.extend(s.hostname);
        for w in s.locations.into_iter().filter_map(|p| p.country) {
            let Some(code) = w.code else { continue };
            places.cities.entry(code).or_default().extend(w.city.and_then(|c| c.name));
        }
    }
    Ok(places)
}

/// The servers of the account's active Dedicated IP services, as nordvpn-linux does it (daemon/serverpicker/dip.go):
/// `/users/services` lists them (service id 11, `details.servers[].id`), and the ids are looked up in the Dedicated IP group.
/// None for an account without one; an account that has one can still be left no server this computer can use.
pub fn dedicated(token: &str, tech: &str) -> Result<Option<Place>> {
    let ids = dedicated_ids(&get("/users/services", Some(token))?, chrono::Utc::now().naive_utc())?;
    if ids.is_empty() {
        return Ok(None);
    }
    let fields = [
        "id",
        "name",
        "hostname",
        "station",
        "load",
        "locations.country.code",
        "locations.country.city.name",
        "technologies.identifier",
        "technologies.metadata",
    ];
    with_ids(&servers(None, Some("legacy_dedicated_ip"), tech, &fields)?, &ids, tech == "wireguard_udp").map(Some)
}

pub(crate) fn with_ids(body: &str, ids: &HashSet<i64>, need_key: bool) -> Result<Place> {
    let mut all: Vec<Listed> = http::parsed("NordVPN", || serde_json::from_str(body))?;
    all.retain(|s| s.id.is_some_and(|id| ids.contains(&id)));
    Ok(place(all, need_key))
}

#[derive(Deserialize)]
struct Service {
    #[serde(default)]
    service: Option<Id>,
    #[serde(default)]
    expires_at: Option<String>,
    #[serde(default)]
    details: Option<Details>,
}

#[derive(Deserialize)]
struct Id {
    #[serde(default)]
    id: Option<i64>,
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct Details {
    servers: Vec<Id>,
}

pub(crate) fn dedicated_ids(body: &str, now: NaiveDateTime) -> Result<HashSet<i64>> {
    let all: Vec<Service> = http::parsed("NordVPN", || serde_json::from_str(body))?;
    Ok(all
        .into_iter()
        .filter(|s| {
            // A service whose end date can't be read is kept.
            let ends = s.expires_at.as_ref().and_then(|e| e.replace(' ', "T").parse::<NaiveDateTime>().ok());
            s.service.as_ref().and_then(|x| x.id) == Some(DEDICATED_IP_SERVICE) && ends.is_none_or(|t| t >= now)
        })
        .flat_map(|s| s.details.unwrap_or_default().servers)
        .filter_map(|x| x.id)
        .collect())
}

/// A server as `/servers` lists it, with the fields asked for.
#[derive(Deserialize)]
struct Listed {
    #[serde(default)]
    id: Option<i64>,
    name: String,
    hostname: String,
    station: String,
    #[serde(default)]
    load: Option<i32>,
    #[serde(default)]
    locations: Vec<Site>,
    #[serde(default)]
    technologies: Vec<Tech>,
}

#[derive(Deserialize)]
struct Tech {
    #[serde(default)]
    identifier: Option<String>,
    #[serde(default)]
    metadata: Vec<Meta>,
}

#[derive(Deserialize)]
struct Meta {
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    value: Option<String>,
}

impl Listed {
    /// As a [`Server`]; none at an address no server can have, or without a usable WireGuard key when `need_key`: the
    /// compiler requires a valid key for the whole config, so one bad server would stop every route from starting.
    fn server(self, need_key: bool) -> Option<Server> {
        let key = self
            .technologies
            .iter()
            .find(|t| t.identifier.as_deref() == Some("wireguard_udp"))
            .and_then(|t| t.metadata.iter().find(|m| m.name.as_deref() == Some("public_key")))
            .and_then(|m| m.value.clone());
        let key = key.unwrap_or_default();
        if !addr::server(&self.station) || need_key && !valid_wg_key(&key) {
            return None;
        }
        let place = self.locations.into_iter().next().and_then(|p| p.country);
        Some(Server {
            name: self.name,
            host: self.hostname,
            ip: self.station,
            public_key: key,
            load: self.load.unwrap_or(0),
            city: place.as_ref().and_then(|p| p.city.as_ref()?.name.clone()).unwrap_or_default(),
            country: place.and_then(|p| p.code).unwrap_or_default(),
            ..Server::default()
        })
    }
}

pub(crate) fn parse_servers(body: &str, need_key: bool) -> Result<Place> {
    Ok(place(http::parsed("NordVPN", || serde_json::from_str(body))?, need_key))
}

fn place(all: Vec<Listed>, need_key: bool) -> Place {
    Place {
        named: all.iter().map(|s| s.hostname.clone()).collect(),
        servers: all.into_iter().filter_map(|s| s.server(need_key)).collect(),
    }
}
