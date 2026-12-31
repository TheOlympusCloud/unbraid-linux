//! Proton VPN over WireGuard, with the private key of a config downloaded at account.protonvpn.com → Downloads →
//! WireGuard configuration. gluetun's wiki confirms that one key works on every server. Which server a route may use comes
//! from one of three places ([`Location::group`]): the file itself, which names one server; Proton's own list, which needs a
//! sign-in to Proton ([`proton_auth`], [`proton_directory`]); and gluetun's list, which the user must allow, since a wrong
//! entry in it could send the traffic through a server Proton doesn't operate. An account saved before that was asked goes
//! on using gluetun's list as it did.
//!
//! Port 51820 is gluetun's WireGuard port for Proton; address 10.2.0.2/32 and DNS 10.2.0.1 are the defaults of Proton's
//! generated config (their multi-tunnel guide lists 10.3.0.2 / 10.3.0.1 as the *second* config,
//! https://protonvpn.com/support/wireguard-configurations/). Secure Core (`CH-US#1`) and Tor (`FR#13-TOR`) servers are left
//! out of both lists: they need a plan feature and a different route. A Free plan's key works only on Proton's free servers
//! (https://protonvpn.com/free-vpn/server; gluetun marks them `"free": true`), so [`PROTON_FREE`] lists just those while
//! [`PROTON`] lists everything else plus them.

use super::key_provider::{self, Account, KeyProvider};
use super::proton_auth::{self, Session, Step};
use super::{Field, Limit, Provider, encode, is_io, proton_directory};
use crate::APP;
use crate::catalog::{self, Entry};
use crate::error::{Challenge, Error, Result};
use crate::manual::require;
use crate::model::{Country, Link, Location, Server, stable_id};
use crate::wg_conf::{self, valid_wg_key};
use crate::{addr, http};
use indexmap::IndexMap;
use regex::Regex;
use std::sync::{Arc, LazyLock};

/// The [`Location::group`] of a place on the third-party list, of one on Proton's own list, and of the server in the
/// account's own config.
pub const CATALOGUE: &str = "protonCatalogue";
pub const DIRECT: &str = "protonDirect";
pub const CONFIGURED: &str = "protonConfigured";
/// What a config that doesn't name its server is called, and a route to a config's server.
pub const CONFIGURED_NAME: &str = "Configured server";

/// The switch for the third-party list, in the sign-in form and as a setting.
pub const SWITCH: &str = "third-party-list";
pub const SWITCH_NAME: &str = "Use third-party server list";
/// What turning it on means.
pub const TRUST: &str = "unbraid will trust Gluetun for Proton server addresses and public keys. A wrong entry could send your traffic through a VPN server that Proton doesn't operate.";

/// Under the form that adds Proton's own list to an account.
pub const LIST_HELP: &str = "Signs in to Proton for its own server list. Proton gets a proof of the password, never the password, and unbraid saves only the session, encrypted on this computer. Your WireGuard config stays as it is.";

const USERNAME: &str = "username";
const PASSWORD: &str = "password";
const CODE: &str = "code";
/// Hidden in the form while Proton waits for the code: the sign-in it is for.
const PENDING: &str = "pending";

const SIGN_IN: &str = "Sign in to Proton in Settings to use this server list.";
/// Signed in to Proton, a route it saved before that list existed has to take a location from it.
const OLDER_ROUTE: &str =
    "This route was made by an older version. Open it, choose Change location and pick a location from Proton's list.";

static SECURE_CORE: LazyLock<Regex> = LazyLock::new(|| Regex::new("^(CH|IS|SE)-[A-Z]{2}#").unwrap());
/// The comment Proton names the server with, under the config's [Peer].
static PEER_NAME: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^#\s*([A-Z]{2}(?:-[A-Z0-9]+)*#[0-9]+(?:-TOR)?)$").unwrap());

pub struct ProtonVpn {
    pub(super) free: bool,
}

/// Proton VPN with a paid plan: every normal server, free ones included.
pub static PROTON: ProtonVpn = ProtonVpn { free: false };
/// Proton VPN with a Free plan: only the servers that plan can use.
pub static PROTON_FREE: ProtonVpn = ProtonVpn { free: true };

/// Proton's provider `id`, if that is one of its two.
pub fn of(id: &str) -> Option<&'static ProtonVpn> {
    [&PROTON, &PROTON_FREE].into_iter().find(|p| p.id() == id)
}

/// Whether `loc` is a place on `list` ([`CATALOGUE`], [`DIRECT`] or [`CONFIGURED`]).
pub fn on(loc: &Location, list: &str) -> bool {
    loc.group.as_deref() == Some(list)
}

/// Whether `a` was saved before the third-party list was asked about: it goes on using it as that version did.
fn older(a: &Account) -> bool {
    a.proton_catalogue.is_none()
}

/// Whether `a` may use the third-party list.
pub fn uses_catalogue(a: &Account) -> bool {
    a.proton_catalogue != Some(false)
}

fn standard(name: &str) -> bool {
    !SECURE_CORE.is_match(name) && !name.ends_with("-TOR")
}

/// Whether `loc` names a place of its own.
fn names_place(loc: &Location) -> bool {
    loc.country.is_some()
        || loc.country_code.is_some()
        || loc.country_id.is_some()
        || loc.city.is_some()
        || loc.city_id.is_some()
        || loc.region.is_some()
}

/// Whether `loc` is what the version before this one called Fastest: any server of the third-party list.
fn anywhere(loc: &Location) -> bool {
    loc.group.is_none() && loc.pinned.is_none() && !names_place(loc)
}

/// Whether the server `s` of the config, none when the file didn't say, is at `loc`. Only the file can tell, and Proton's
/// name a country, not a city.
fn matches(loc: &Location, s: Option<&Server>) -> bool {
    let code = s.map(|s| s.country.as_str()).filter(|c| !c.is_empty());
    let place = code.and_then(catalog::name);
    let country = |c: &String| place == Some(c) || code == Some(catalog::code(c).as_str());
    let id = |id: i32| place.is_some_and(|p| id == stable_id(loc.country.as_deref().unwrap_or(p)));
    loc.country_code.as_deref().is_none_or(|c| code == Some(c))
        && loc.country.as_ref().is_none_or(country)
        && loc.country_id.is_none_or(id)
        && loc.city.is_none()
        && loc.city_id.is_none()
        && loc.region.is_none()
        && (loc.group.is_none() || on(loc, CONFIGURED))
}

/// Whether `pin` is `server`, the config's own. A pin restored from an export keeps only its host and its name: the name in
/// the file can identify it again.
fn same_pin(pin: &Server, server: &Server) -> bool {
    pin.name == server.name
        && (pin.ip.is_empty() || pin.ip == server.ip)
        && (pin.public_key.is_empty() || pin.public_key == server.public_key)
        && (pin.host == server.host || server.host == server.ip && server.name != CONFIGURED_NAME)
}

fn same_listed_pin(pin: &Server, server: &Server) -> bool {
    pin.host == server.host && pin.name == server.name && pin.public_key == server.public_key
}

/// Whether `s`, a server from a list, is at `loc`.
fn listed_at(loc: &Location, s: &Server) -> bool {
    let place = loc.country.as_deref().or_else(|| catalog::name(&s.country));
    !on(loc, CONFIGURED)
        && loc.country_code.as_ref().is_none_or(|c| *c == s.country)
        && loc.country.as_ref().is_none_or(|c| catalog::code(c) == s.country)
        && loc.country_id.is_none_or(|id| place.map(stable_id) == Some(id))
        && loc.city.as_ref().is_none_or(|c| *c == s.city)
        && loc.region.as_ref().is_none_or(|r| *r == s.city)
        && loc.city_id.is_none_or(|id| id == stable_id(&s.city))
}

/// The servers of `all`, a list's rows ([`ProtonVpn::listed`]), at `loc`, best first.
fn candidates(loc: &Location, all: &[Entry]) -> Result<Vec<Server>> {
    let picked: Result<Vec<Server>> = catalog::pick(all, loc).iter().map(|e| catalog::server(e, None)).collect();
    Ok(picked?.into_iter().filter(|s| listed_at(loc, s)).collect())
}

/// Proton's own list for `a`.
fn directory(a: &Account) -> Result<Arc<Vec<Entry>>> {
    let session = a.proton_session.as_ref().ok_or_else(|| Error::Unsupported(SIGN_IN.into()))?;
    proton_directory::entries(&session.uid)
        .ok_or_else(|| Error::Fail("Proton's server list isn't here yet. Trying again.".into()))
}

/// `blob` as its WireGuard account alone, whatever lists it may use; none when that is all it is.
pub fn without_lists(blob: &str) -> Option<String> {
    let a = key_provider::account(blob).ok()?;
    if a.proton_session.is_none() && a.proton_catalogue.is_none() {
        return None;
    }
    encode(&Account { proton_session: None, proton_catalogue: None, ..a }).ok()
}

/// `blob` with the third-party list on or off.
pub fn with_catalogue(blob: &str, on: bool) -> Option<String> {
    encode(&Account { proton_catalogue: Some(on), ..key_provider::account(blob).ok()? }).ok()
}

/// Whether the account `blob` may use the third-party list.
pub fn third_party(blob: &str) -> bool {
    key_provider::account(blob).is_ok_and(|a| uses_catalogue(&a))
}

/// The list that `loc`, a place of Proton's, is on, in words; none for one of an older account, or of another provider.
pub fn list_name(loc: &Location) -> Option<&'static str> {
    match loc.group.as_deref()? {
        CATALOGUE => Some("Gluetun's server list"),
        DIRECT => Some("Proton's server list"),
        CONFIGURED => Some(CONFIGURED_NAME),
        _ => None,
    }
}

/// `blob` signed in to Proton with `session`, or no longer.
pub fn with_session(blob: &str, session: Option<Session>) -> Option<String> {
    encode(&Account { proton_session: session, ..key_provider::account(blob).ok()? }).ok()
}

/// The sign-in to Proton that `blob` keeps.
pub fn session(blob: &str) -> Option<Session> {
    key_provider::account(blob).ok()?.proton_session
}

/// Whether provider `id`'s account `blob` can still be signed in to Proton, for Proton's own list.
pub fn lacks_list(id: &str, blob: &str) -> bool {
    of(id).is_some() && session(blob).is_none()
}

/// The next question of a sign-in that needs the account's two-factor code.
fn asks_code(pending: &Session, message: &str) -> Error {
    let field = Field { secret: false, hint: "6 digits".into(), ..Field::new(CODE, "Two-factor code") };
    match encode(pending) {
        Ok(kept) => Error::Challenge(Box::new(Challenge {
            message: message.into(),
            field,
            image: None,
            keep: IndexMap::from([(PENDING.to_string(), kept)]),
        })),
        Err(e) => e,
    }
}

/// The sign-in to Proton that a question held in `keep` is for.
fn pending(keep: &IndexMap<String, String>) -> Option<Session> {
    serde_json::from_str(keep.get(PENDING)?).ok()
}

/// Gives back the sign-in to Proton that a question still held in `keep` was for: nobody will answer it any more.
pub fn abandon(keep: &IndexMap<String, String>) {
    if let Some(pending) = pending(keep) {
        std::thread::spawn(move || proton_auth::revoke(&pending));
    }
}

impl ProtonVpn {
    pub(crate) fn filtered(&self, all: Vec<Entry>) -> Vec<Entry> {
        all.into_iter()
            .filter(|e| (e.free || !self.free) && standard(e.server_name.as_deref().unwrap_or_default()))
            .collect()
    }

    /// The rows of `all` that name a whole server this plan can use: the only ones either list may have.
    pub(super) fn listed(&self, all: Vec<Entry>) -> Vec<Entry> {
        let whole = |e: &Entry| {
            let name = e.server_name.as_deref().unwrap_or_default();
            !name.trim().is_empty()
                && !e.hostname.trim().is_empty()
                && e.ipv4().is_some_and(addr::server)
                && e.wgpubkey.as_deref().is_some_and(valid_wg_key)
                && (!self.free || name.contains("-FREE#"))
        };
        self.filtered(all).into_iter().filter(whole).collect()
    }

    fn reimport(&self) -> Error {
        let name = self.name();
        Error::Unsupported(format!(
            "Sign out of {name} in Settings, then sign in with the whole WireGuard .conf downloaded from Proton for this server"
        ))
    }

    fn key<'a>(&self, a: &'a Account) -> Result<&'a str> {
        a.public_key.as_deref().filter(|k| valid_wg_key(k)).ok_or_else(|| self.reimport())
    }

    /// The server of `a`'s own config; none when the version that saved it kept no address.
    fn configured(&self, a: &Account) -> Option<Server> {
        let ip = a.config_ip.clone()?;
        let label = a.config_name.as_deref();
        // CH-NL#1 goes in at Switzerland and out in the Netherlands.
        let country = label.map_or("", |l| match l.split_once('#') {
            Some((place, _)) if SECURE_CORE.is_match(l) => place.rsplit('-').next().unwrap_or_default(),
            _ => l.get(..2).unwrap_or_default(),
        });
        Some(Server {
            name: label.unwrap_or(CONFIGURED_NAME).into(),
            host: ip.clone(),
            ip,
            public_key: a.public_key.clone()?,
            load: -1,
            country: if country == "UK" { "GB" } else { country }.into(),
            ..Server::default()
        })
    }

    /// The country of `a`'s own config, when the file names it.
    pub fn configured_countries(&self, a: &Account) -> Vec<Country> {
        let code = self.configured(a).map(|s| s.country).unwrap_or_default();
        let country = |name: &str| Country {
            id: stable_id(name),
            name: name.into(),
            code: code.clone(),
            server_count: 1,
            cities: vec![],
        };
        catalog::name(&code).map(country).into_iter().collect()
    }

    /// The countries of Proton's own list; none until it is here.
    pub fn direct_countries(&self, a: &Account) -> Option<Arc<Vec<Country>>> {
        proton_directory::countries(&a.proton_session.as_ref()?.uid)
    }

    /// The list the picker shows for `a` and what its places are saved under: `choice`, else Proton's own once signed in to
    /// Proton, else the third-party one. None without a list: only the config's server. A list that has to be signed in to
    /// again stays `choice`.
    pub fn browsing(&self, a: &Account, choice: Option<&str>) -> Option<&'static str> {
        match choice {
            Some(DIRECT) => Some(DIRECT),
            Some(CATALOGUE) if uses_catalogue(a) => Some(CATALOGUE),
            _ if a.proton_session.is_some() => Some(DIRECT),
            _ => uses_catalogue(a).then_some(CATALOGUE),
        }
    }

    /// The [`Location::group`] of a place picked while the locations of `browsing` are shown. An older account's places on
    /// the third-party list stay as it saved them.
    pub fn group(&self, a: &Account, browsing: Option<&str>) -> Option<String> {
        let group = browsing.unwrap_or(CONFIGURED);
        Some(group.to_string()).filter(|g| g != CATALOGUE || !older(a))
    }

    /// The favourite `loc` as picked while the locations of `browsing` are shown: one saved before there were several lists
    /// is on the third-party one, when that is allowed.
    pub fn picked_favourite(&self, loc: &Location, a: &Account, browsing: Option<&str>) -> Location {
        let group = loc.group.clone().or_else(|| self.group(a, browsing).filter(|g| g == CATALOGUE));
        Location { group, ..loc.clone() }
    }

    /// Whether the version before this one's rules still decide where `a`'s routes to `loc` go.
    fn as_before(&self, loc: &Location, a: &Account) -> bool {
        older(a) && !on(loc, DIRECT) && !on(loc, CONFIGURED)
    }

    /// Whether a route to `loc` takes its server from the third-party list.
    fn needs_catalogue(&self, loc: &Location, a: &Account) -> bool {
        if !uses_catalogue(a) || on(loc, DIRECT) || on(loc, CONFIGURED) {
            return false;
        }
        let own = self.configured(a);
        on(loc, CATALOGUE)
            || anywhere(loc)
            || a.public_key.is_none()
            || !matches(loc, own.as_ref())
            || loc.pinned.as_ref().is_some_and(|pin| !own.is_some_and(|own| same_pin(pin, &own)))
    }

    /// The tunnel to a server of `all`, a list `loc` may use. A pinned server must still have the key it was picked with.
    fn listed_link(&self, loc: &Location, a: &Account, all: &[Entry]) -> Result<Link> {
        let name = self.name();
        let mut servers = candidates(loc, all)?;
        if let Some(pin) = &loc.pinned {
            servers.retain(|s| s.name == pin.name && s.host == pin.host);
            if servers.is_empty() {
                return Err(Error::NoLongerOffered(pin.name.clone()));
            }
            if !servers.iter().all(|s| same_listed_pin(pin, s)) {
                return Err(Error::Unsupported(format!(
                    "This {name} server's key changed. Pick the server again to accept its new key."
                )));
            }
        }
        let list = if on(loc, DIRECT) { "Proton's list" } else { "the third-party list" };
        let none = || Error::Unsupported(format!("No {name} server for {} in {list}.", loc.label()));
        key_provider::tunnel(self, servers.into_iter().next().ok_or_else(none)?, None, a)
    }

    /// Fails unless `loc`'s pinned server, if any, still says which key it had.
    fn check_pin(&self, loc: &Location) -> Result<()> {
        match &loc.pinned {
            Some(pin) if !valid_wg_key(&pin.public_key) => {
                Err(Error::Unsupported(format!("Pick this {} server again to check its identity.", self.name())))
            }
            _ => Ok(()),
        }
    }

    /// `loc` as Proton's list has it now, its pinned server refreshed; none when the list no longer has it as it was picked.
    pub fn current_direct(&self, loc: &Location, a: &Account) -> Option<Location> {
        if !on(loc, DIRECT) {
            return None;
        }
        if loc.pinned.is_none() {
            // The picker asks this of each favourite it draws: one server there is enough, without ordering them all.
            let here = |e: &Entry| catalog::at(e, loc) && catalog::server(e, None).is_ok_and(|s| listed_at(loc, &s));
            return directory(a).ok()?.iter().any(here).then(|| loc.clone());
        }
        let link = self.link(loc, a, || Ok(vec![])).ok()?;
        Some(Location { pinned: Some(link.server().clone()), ..loc.clone() })
    }

    /// Whether a favourite can be picked while the locations of `browsing` are shown, without asking for a list.
    pub fn favourite_available(&self, loc: &Location, a: &Account, browsing: Option<&str>) -> bool {
        if (browsing == Some(DIRECT)) != on(loc, DIRECT) {
            return false;
        }
        if on(loc, DIRECT) {
            return self.current_direct(loc, a).is_some();
        }
        if uses_catalogue(a) && !on(loc, CONFIGURED) {
            return true;
        }
        let own = self.configured(a);
        let pinned = |pin: &Server| match &own {
            Some(own) => same_pin(pin, own),
            None => a.public_key.as_ref() == Some(&pin.public_key) && addr::server(&pin.ip),
        };
        self.key(a).is_ok() && matches(loc, own.as_ref()) && loc.pinned.as_ref().is_none_or(pinned)
    }

    /// The tunnel to `s`, only if it is the server of `a`'s own config.
    fn verified(&self, s: Server, a: &Account) -> Result<Link> {
        if s.public_key != self.key(a)? || self.configured(a).is_some_and(|own| own != s) {
            return Err(self.reimport());
        }
        key_provider::tunnel(self, s, None, a)
    }

    pub(crate) fn link(&self, loc: &Location, a: &Account, entries: impl Fn() -> Result<Vec<Entry>>) -> Result<Link> {
        let name = self.name();
        let refused = |why: String| Err(Error::Unsupported(why));
        if on(loc, DIRECT) {
            let all = directory(a)?;
            self.check_pin(loc)?;
            return self.listed_link(loc, a, &all);
        }
        if self.as_before(loc, a) {
            return key_provider::link(self, loc, a, entries);
        }
        if self.needs_catalogue(loc, a) {
            self.check_pin(loc)?;
            return self.listed_link(loc, a, &self.listed(entries()?));
        }
        let signed_in = a.proton_session.is_some();
        if on(loc, CATALOGUE) || anywhere(loc) {
            let instead = if signed_in {
                "Choose Change location and pick a location from Proton's list, or turn the list back on."
            } else {
                "Choose Configured server or turn the list back on."
            };
            return refused(format!("The third-party {name} list is off. {instead}"));
        }
        // Signed in to Proton, a route to a place saved before that isn't on Proton's list: picking the location again there
        // puts it on it. An account that kept no address has no server of its own to check, so this comes before its key is
        // asked for.
        if signed_in && a.config_ip.is_none() && names_place(loc) {
            return refused(OLDER_ROUTE.into());
        }
        let trusted = self.key(a)?;
        let own = self.configured(a);
        if matches(loc, own.as_ref()) {
            match (&own, &loc.pinned) {
                (Some(own), None) => return self.verified(own.clone(), a),
                (Some(own), Some(pin)) if same_pin(pin, own) => return self.verified(own.clone(), a),
                (None, Some(pin)) if pin.public_key == trusted && addr::server(&pin.ip) => {
                    return self.verified(pin.clone(), a);
                }
                (None, None) => {
                    let all = entries().map_err(|e| match is_io(&e) {
                        true => Error::Fail(format!(
                            "This older {name} config's server address can't be read now. Try again later, or sign in again with its whole .conf."
                        )),
                        false => e,
                    })?;
                    let ours = |e: &Entry| Some(e.ipv4().filter(|ip| addr::server(ip))?.to_string());
                    let row = all.iter().filter(|e| e.wgpubkey.as_deref() == Some(trusted)).find_map(ours);
                    if let Some(ip) = row {
                        let s = Server {
                            name: CONFIGURED_NAME.into(),
                            host: ip.clone(),
                            ip,
                            public_key: trusted.into(),
                            load: -1,
                            ..Server::default()
                        };
                        return self.verified(s, a);
                    }
                }
                _ => {}
            }
        }
        // The same place in an account that does know its server: only Proton's list can name it for this route.
        if signed_in && names_place(loc) {
            return refused(OLDER_ROUTE.into());
        }
        // An account saved before its config's address was kept has no place to check against: say how to give it one. The file
        // names a country at best, so a route to a city or a region must change its place as well. Both texts fit the 160
        // characters a message is cut at.
        if own.is_none() && !matches(loc, None) {
            let how = if loc.city.is_some() || loc.city_id.is_some() || loc.region.is_some() || loc.group.is_some() {
                "Re-import the .conf, then change this route to the country it names, or to Configured server."
            } else {
                "Re-import the .conf in Settings: it must name this route's country, or choose Configured server."
            };
            return refused(format!("This older {name} config has no saved location. {how}"));
        }
        refused(format!(
            "This {name} config cannot verify {}. Choose Configured server, or sign in again with a .conf that names the country.",
            loc.label()
        ))
    }

    /// What the form asks an account that is only to be signed in to Proton, for its own server list ([`Self::signs_in`]).
    pub fn list_fields(&self) -> Vec<Field> {
        let asked = self.fields().into_iter().filter(|f| [USERNAME, PASSWORD].contains(&f.key.as_str()));
        asked.map(|f| Field { optional: false, ..f }).collect()
    }

    /// Signs in to Proton with the form's username and password, or with the code Proton asked for; none when the form has
    /// neither. The account's server list is asked for at once: one Proton refuses ends the sign-in, as does one
    /// too large to read; one that can't be reached now is tried again later.
    pub fn signs_in(&self, input: &IndexMap<String, String>) -> Result<Option<Session>> {
        let get = |k: &str| input.get(k).map_or("", |v| v.as_str());
        let session = if let Some(kept) = input.get(PENDING) {
            let pending: Session = http::parsed("the sign-in form", || serde_json::from_str(kept))?;
            proton_auth::verify_code(&pending, get(CODE)).map_err(|e| match proton_auth::asks_again(&e) {
                Some(why) => asks_code(&pending, why),
                None => {
                    proton_auth::revoke(&pending);
                    e
                }
            })?
        } else if get(USERNAME).trim().is_empty() && get(PASSWORD).is_empty() {
            return Ok(None);
        } else {
            match proton_auth::sign_in(get(USERNAME), get(PASSWORD))? {
                Step::NeedCode(pending) => {
                    return Err(asks_code(&pending, "Enter the 6-digit code from your authenticator app."));
                }
                Step::Authorized(session) => session,
            }
        };
        let refused = match proton_directory::load(self, &session) {
            Ok(0) => Error::Fail("Proton returned no WireGuard servers for this plan.".into()),
            Err(e @ Error::Auth { .. }) => e,
            Err(Error::Fail(m)) if m == http::TOO_LARGE => Error::Fail(m),
            _ => return Ok(Some(session)),
        };
        proton_directory::forget(&session.uid);
        proton_auth::revoke(&session);
        Err(refused)
    }

    /// The account in the .conf, or behind the bare private key, `text`.
    fn read(&self, text: &str) -> Result<Account> {
        let mut a = key_provider::read(self, text)?;
        if !text.contains('[') {
            return Ok(a);
        }
        let endpoint = wg_conf::parse(text, self.name())?.endpoint;
        let ip = endpoint.rsplit_once(':').map_or("", |(host, _)| host);
        require!(
            addr::server(ip),
            "This Proton account needs a public IPv4 endpoint. For a hostname or IPv6 endpoint, import the config under Your own servers."
        );
        a.config_ip = Some(ip.into());
        let peer = |l: &&str| l.split('#').next().unwrap_or_default().trim().eq_ignore_ascii_case("[peer]");
        let mut names: Vec<&str> = text
            .lines()
            .skip_while(|l| !peer(l))
            .skip(1)
            .take_while(|l| !l.trim_start().starts_with('['))
            .filter_map(|l| Some(PEER_NAME.captures(l.trim())?.get(1)?.as_str()))
            .collect();
        names.dedup();
        a.config_name = <[&str; 1]>::try_from(names).ok().map(|[name]| name.into());
        Ok(a)
    }
}

impl Provider for ProtonVpn {
    fn id(&self) -> &'static str {
        if self.free { "proton-free" } else { "proton" }
    }

    fn name(&self) -> &'static str {
        if self.free { "Proton VPN Free" } else { "Proton VPN" }
    }

    fn fields(&self) -> Vec<Field> {
        let optional = |key, label| Field { optional: true, ..Field::new(key, label) };
        vec![
            Field {
                hint: "Paste the whole downloaded .conf file".into(),
                file: true,
                ..Field::new("key", "WireGuard config")
            },
            Field {
                secret: false,
                hint: "For Proton's own server list".into(),
                ..optional(USERNAME, "Proton username")
            },
            optional(PASSWORD, "Proton password"),
            Field {
                secret: false,
                switch: true,
                hint: "Pick Proton servers with one WireGuard key".into(),
                ..optional(SWITCH, SWITCH_NAME)
            },
        ]
    }

    fn help(&self) -> String {
        let plan = if self.free {
            " A Free plan's key works only on Proton's free servers (see protonvpn.com/free-vpn/server)."
        } else {
            ""
        };
        format!(
            "At account.protonvpn.com, open Downloads, WireGuard configuration. Select the server you want and download its .conf file. Paste or open the whole file. This account uses the server in that file. To pick other servers with the same key, also sign in to Proton for its own list (the password is never saved), or turn on the third-party list.{plan}"
        )
    }

    fn blocking_note(&self) -> String {
        if self.free {
            format!("None on the Free plan. Use {APP}'s Protection filter instead")
        } else {
            format!("NetShield is chosen when you make a config at Proton. Or use {APP}'s Protection filter instead")
        }
    }

    /// Proton's plans: Free one connection at a time, Plus and Unlimited ten; a manual key counts per tunnel (tested live).
    fn limit(&self, _account: &str) -> Limit {
        Limit {
            unit: "connection".into(),
            per_tunnel: true,
            value: Some(if self.free { 1 } else { 10 }),
            no_fixed_cap: false,
        }
    }

    fn config_help(&self) -> Option<(String, String)> {
        Some((
            "Proton configs expire. Extend yours at account.protonvpn.com, Downloads".into(),
            "https://account.protonvpn.com/downloads".into(),
        ))
    }

    fn list_source(&self, account: &str) -> Option<String> {
        third_party(account).then(|| "protonvpn".into())
    }

    fn facts(&self, account: &str) -> Option<String> {
        key_provider::facts(self, account)
    }

    fn trusts(&self, link: &Link, account: &str) -> bool {
        key_provider::trusts(self, link, account)
    }

    fn allows(&self, link: &Link, account: &str, loc: &Location) -> bool {
        let Ok(a) = key_provider::account(account) else { return false };
        if self.as_before(loc, &a) {
            return true;
        }
        let s = link.server();
        let listed = |loc: &Location| {
            standard(&s.name)
                && (!self.free || s.name.contains("-FREE#"))
                && valid_wg_key(&s.public_key)
                && key_provider::tunnel(self, s.clone(), None, &a).is_ok_and(|l| l == *link)
                && listed_at(loc, s)
                && loc.pinned.as_ref().is_none_or(|pin| same_listed_pin(pin, s))
        };
        if on(loc, DIRECT) {
            let row = |r: Server| r.ip == s.ip && same_listed_pin(&r, s) && listed_at(loc, &r);
            return listed(loc)
                && directory(&a).is_ok_and(|all| all.iter().filter_map(|e| catalog::server(e, None).ok()).any(row));
        }
        if self.needs_catalogue(loc, &a) {
            return listed(loc);
        }
        let own = self.configured(&a);
        let pinned = |pin: &Server| match &own {
            Some(own) => same_pin(pin, own),
            None => same_pin(pin, s) && Some(&pin.public_key) == a.public_key.as_ref() && pin.ip == s.ip,
        };
        !anywhere(loc)
            && matches(loc, own.as_ref())
            && loc.pinned.as_ref().is_none_or(pinned)
            && self.verified(s.clone(), &a).is_ok_and(|l| l == *link)
    }

    fn sign_in(&self, input: &IndexMap<String, String>) -> Result<String> {
        let get = |k: &str| input.get(k).map_or("", |v| v.trim());
        let lists = get(SWITCH) == "on" || !get(USERNAME).is_empty();
        let read = || {
            let a = self.read(get("key"))?;
            require!(
                lists || a.config_ip.is_some(),
                "Choose the whole WireGuard .conf from Proton. It contains the server's public key and endpoint."
            );
            Ok(a)
        };
        // Signed out while Proton waited for the code, whose answer brings no config.
        let mut a = read().inspect_err(|_| {
            if let Some(pending) = pending(input) {
                proton_auth::revoke(&pending);
            }
        })?;
        a.proton_catalogue = Some(get(SWITCH) == "on");
        a.proton_session = self.signs_in(input)?;
        encode(&a)
    }

    /// Ends the sign-in to Proton. One that can't be reached now is left to expire: it holds no device slot.
    fn sign_out(&self, account: &str) -> bool {
        if let Some(session) = session(account) {
            proton_directory::forget(&session.uid);
            proton_auth::revoke(&session);
        }
        true
    }

    fn other_device(&self, old: &str, current: &str) -> bool {
        session(old).is_none_or(|old| session(current).is_none_or(|now| now.uid != old.uid))
    }

    fn countries(&self, account: &str) -> Result<Vec<Country>> {
        let a = key_provider::account(account)?;
        if older(&a) {
            return key_provider::countries(self, account);
        }
        if uses_catalogue(&a) {
            return Ok(catalog::countries(&self.listed(self.entries(&a)?)));
        }
        let own = self.configured_countries(&a);
        if own.is_empty() {
            let name = self.name();
            return Err(Error::Unsupported(format!(
                "This {name} config doesn't name its country. Choose Configured server."
            )));
        }
        Ok(own)
    }

    fn first(&self, account: &str) -> Location {
        let group = key_provider::account(account).ok().and_then(|a| match a {
            _ if a.proton_session.is_some() => Some(DIRECT),
            _ if older(&a) => None,
            _ if a.public_key.is_none() => Some(CATALOGUE),
            _ => Some(CONFIGURED),
        });
        Location { group: group.map(String::from), ..Location::of(self.id()) }
    }

    fn connect(&self, loc: &Location, account: &str) -> Result<Link> {
        let a = key_provider::account(account)?;
        if on(loc, DIRECT) && directory(&a).is_err() {
            proton_directory::ask();
        }
        self.link(loc, &a, || self.entries(&a))
    }

    fn servers(&self, loc: &Location, account: &str, limit: usize) -> Result<Vec<Server>> {
        let a = key_provider::account(account)?;
        if self.as_before(loc, &a) {
            return key_provider::servers(self, loc, account, limit);
        }
        let mut all = if on(loc, DIRECT) {
            candidates(loc, &directory(&a)?)?
        } else if self.needs_catalogue(loc, &a) {
            candidates(loc, &self.listed(self.entries(&a)?))?
        } else {
            self.configured(&a).filter(|own| !anywhere(loc) && matches(loc, Some(own))).into_iter().collect()
        };
        all.truncate(limit);
        Ok(all)
    }
}

impl KeyProvider for ProtonVpn {
    /// The options Proton writes into each config it makes, as comments; changing one takes a new config.
    fn config_facts(&self) -> &'static [&'static str] {
        &["VPN Accelerator", "NetShield", "Moderate NAT", "NAT-PMP (Port Forwarding)"]
    }

    fn fact(&self, key: &str, value: &str) -> String {
        match key {
            "NetShield" => format!(
                "NetShield {}",
                match value {
                    "0" => "off",
                    "1" => "malware",
                    "2" => "malware, ads and trackers",
                    other => other,
                }
            ),
            "NAT-PMP (Port Forwarding)" => format!("Port forwarding {value}"),
            _ => format!("{key} {value}"),
        }
    }

    fn default_address(&self) -> Option<Vec<String>> {
        Some(vec!["10.2.0.2/32".into()])
    }

    fn default_dns(&self) -> Vec<String> {
        vec!["10.2.0.1".into()]
    }

    fn default_port(&self) -> i32 {
        51820
    }

    fn entries(&self, _a: &Account) -> Result<Vec<Entry>> {
        Ok(self.filtered(catalog::proton_servers()?))
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::link_picker::{self, Picked, cache_key};
    use crate::model::{Route, Setup, WgPeer};
    use crate::providers::proton_auth::tests::{self as fake, KEY_A, KEY_B, Proton};
    use crate::providers::tests::{by_code, by_country, input, peer, pinned_to};
    use std::cell::Cell;

    const PRIV: &str = "dW5icmFpZC10ZXN0LXByaXZhdGUta2V5LTAwMDAwMDE=";
    const SERVER_KEY: &str = "vOgsnvam/Xc6w8zfQeGcynOr8RMxYzpki3b0EaOkEoI=";
    /// A key that is not this account's: a row of the list that never matches it.
    const OTHER_KEY: &str = "RY8jot0tZvug/zGd4SDBa5yFlMvhzYEto55QfMPSTG0=";
    const PICK_AGAIN: &str = "This route was made by an older version. Open it, choose Change location and pick a location from Proton's list.";

    /// What the version before this one saved for a whole .conf: the peer key, no address and no name.
    pub(crate) fn legacy() -> String {
        format!(
            r#"{{"privateKey":"{PRIV}","address":["10.2.0.2/32"],"dns":["10.2.0.1"],"port":51820,"mtu":1420,"publicKey":"{SERVER_KEY}"}}"#
        )
    }

    /// What it saved for a bare key.
    pub(crate) fn bare() -> String {
        format!(r#"{{"privateKey":"{PRIV}","address":["10.2.0.2/32"],"dns":["10.2.0.1"],"port":51820,"mtu":1420}}"#)
    }

    /// That account once its third-party list was turned off.
    fn off(blob: &str) -> String {
        with_catalogue(blob, false).unwrap()
    }

    fn account(blob: &str) -> Account {
        key_provider::account(blob).unwrap()
    }

    pub(crate) fn conf(endpoint: &str, label: &str) -> String {
        format!(
            "[Interface]\nPrivateKey = {PRIV}\nAddress = 10.2.0.2/32\nDNS = 10.2.0.1\n\n[Peer]\n# {label}\nPublicKey = {SERVER_KEY}\nAllowedIPs = 0.0.0.0/0\nEndpoint = {endpoint}"
        )
    }

    /// The same downloaded file without its [Peer] name: its address is kept, its country is not.
    fn unlabeled(endpoint: &str) -> String {
        conf(endpoint, "").replace("# \n", "")
    }

    pub(crate) fn signed(p: &ProtonVpn, key: &str, list: bool) -> String {
        p.sign_in(&input(&[("key", key), (SWITCH, if list { "on" } else { "off" })])).unwrap()
    }

    fn both() -> [&'static ProtonVpn; 2] {
        [&PROTON, &PROTON_FREE]
    }

    /// The server of the config.
    pub(crate) fn own(p: &ProtonVpn) -> Location {
        Location { group: Some(CONFIGURED.into()), ..Location::of(p.id()) }
    }

    pub(crate) fn on_list(loc: Location, list: &str) -> Location {
        Location { group: Some(list.into()), ..loc }
    }

    fn place(p: &ProtonVpn, code: &str, country: &str) -> Location {
        Location { country: Some(country.into()), ..by_code(p.id(), code) }
    }

    pub(crate) fn row(country: &str, name: &str, ip: &str) -> Entry {
        Entry {
            vpn: "wireguard".into(),
            country: Some(country.into()),
            server_name: Some(name.into()),
            hostname: "vpn.example.com".into(),
            wgpubkey: Some(SERVER_KEY.into()),
            ips: vec![ip.into()],
            free: name.contains("FREE"),
            ..Entry::default()
        }
    }

    /// A list that may not be asked for.
    fn unread() -> Result<Vec<Entry>> {
        panic!("a list was asked for")
    }

    fn offline() -> Result<Vec<Entry>> {
        Err(Error::Io("offline".into()))
    }

    /// Why there is no tunnel, which must be final: a reason that may pass would be tried again.
    fn refusal(r: Result<Link>) -> String {
        match r {
            Err(Error::Unsupported(m)) => m,
            other => panic!("{other:?}"),
        }
    }

    /// What an older account on a route to a country reads: the file must identify that country.
    fn older_text(p: &ProtonVpn) -> String {
        format!(
            "This older {} config has no saved location. Re-import the .conf in Settings: it must name this route's country, or choose Configured server.",
            p.name()
        )
    }

    /// The same on a city, region or group route: the file names a country only, so the place must change too.
    fn older_place(p: &ProtonVpn) -> String {
        format!(
            "This older {} config has no saved location. Re-import the .conf, then change this route to the country it names, or to Configured server.",
            p.name()
        )
    }

    /// The ordinary refusal: what any config that cannot verify the route's place reads.
    fn cannot_verify(p: &ProtonVpn, loc: &Location) -> String {
        format!(
            "This {} config cannot verify {}. Choose Configured server, or sign in again with a .conf that names the country.",
            p.name(),
            loc.label()
        )
    }

    /// `blob` signed in to Proton, its list not here yet.
    pub(crate) fn with_uid(blob: &str, uid: &str) -> String {
        with_session(blob, Some(fake::session(uid))).unwrap()
    }

    pub(crate) fn accounts(p: &ProtonVpn, blob: &str) -> IndexMap<String, String> {
        IndexMap::from([(p.id().to_string(), blob.to_string())])
    }

    fn setup(routes: Vec<Route>) -> Setup {
        let apps = routes.iter().map(|r| (format!("app.{}", r.id), r.id.clone())).collect();
        Setup { default_route: routes[0].id.clone(), routes, apps, ..Setup::default() }
    }

    /// The tunnels of `setup` with `kept` running, made by `before` and now for `now`, on the port each is started with.
    fn pick(
        p: &ProtonVpn,
        setup: &Setup,
        kept: &[(&str, Link)],
        before: &str,
        now: Option<&str>,
        offline: bool,
    ) -> Picked {
        let kept: IndexMap<String, Link> = kept.iter().map(|(id, l)| (id.to_string(), l.clone())).collect();
        let last = kept.iter().map(|(id, l)| (cache_key(setup.route(Some(id)).unwrap()), l.clone())).collect();
        let now = now.map(|b| accounts(p, b)).unwrap_or_default();
        let (none, steps) = (Default::default(), Default::default());
        let of = |id: &str| of(id).map(|p| p as &dyn Provider);
        link_picker::pick(
            setup,
            &kept,
            Some(setup),
            &accounts(p, before),
            &now,
            &last,
            &none,
            &Default::default(),
            offline,
            &steps,
            &of,
        )
    }

    // ---- An account saved by the version before

    /// It keeps every place it had, whether it was signed in with a whole .conf or a bare key: a country, a city, any
    /// server, a pinned server and one the list no longer reaches. Its tunnels stay its own, and signing in to Proton for
    /// the second list, or not, changes none of that.
    #[test]
    fn an_account_saved_before_keeps_all_its_places() {
        for p in both() {
            let all = [
                Entry { city: Some("Berlin".into()), ..row("Germany", "DE-FREE#1", "1.1.1.1") },
                Entry { city: Some("Oslo".into()), ..row("Norway", "NO-FREE#1", "1.1.1.2") },
            ];
            let list = || Ok(all.to_vec());
            let de =
                Location { region: Some("Berlin".into()), city: Some("Berlin".into()), ..place(p, "DE", "Germany") };
            let pinned = Location { pinned: Some(catalog::server(&all[1], None).unwrap()), ..by_code(p.id(), "NO") };
            for saved in [legacy(), bare()] {
                for blob in [saved.clone(), with_uid(&saved, "before")] {
                    let a = account(&blob);
                    assert!(uses_catalogue(&a));
                    for (loc, ip) in [
                        (&de, Some("1.1.1.1")),
                        (&by_country(p.id(), "Norway"), Some("1.1.1.2")),
                        (&Location::of(p.id()), None),
                        (&pinned, Some("1.1.1.2")),
                    ] {
                        let l = p.link(loc, &a, list).unwrap();
                        assert!(ip.is_none_or(|ip| ip == l.server().ip), "{loc:?}");
                        assert!(p.allows(&l, &blob, loc));
                        assert_eq!(key_provider::link(p, &pinned_to(p.id(), l.server().clone()), &a, list).unwrap(), l);
                        assert!(p.favourite_available(loc, &a, None));
                    }
                    let l = p.link(&pinned, &a, offline).unwrap();
                    assert_eq!("1.1.1.2:51820", peer(&l).endpoint);
                    assert!(is_io(&p.link(&de, &a, offline).unwrap_err()));
                }
                let now = Some(with_uid(&saved, "before"));
                assert!(crate::store::same_account(p.id(), Some(&saved), now.as_ref()));
                assert!(!crate::store::same_account(p.id(), Some(&saved), Some(&bare().replace("1420", "1400"))));
            }
        }
    }

    /// Turning its list off takes those places away and says so; turned on again they are all back.
    #[test]
    fn an_older_accounts_list_can_be_turned_off_and_on_again() {
        for p in both() {
            let (all, anywhere) = (|| Ok(vec![row("Norway", "NO-FREE#1", "1.1.1.2")]), Location::of(p.id()));
            let before = p.link(&anywhere, &account(&bare()), all).unwrap();
            let gone = off(&bare());
            let text =
                format!("The third-party {} list is off. Choose Configured server or turn the list back on.", p.name());
            assert_eq!(text, refusal(p.link(&anywhere, &account(&gone), unread)));
            assert!(!p.allows(&before, &gone, &anywhere));
            let again = with_catalogue(&gone, true).unwrap();
            assert_eq!(before, p.link(&anywhere, &account(&again), all).unwrap());
            assert_eq!("1.1.1.2", p.link(&by_code(p.id(), "NO"), &account(&again), all).unwrap().server().ip);
            assert!(p.allows(&before, &again, &anywhere));
        }
    }

    // ---- The config's own server

    #[test]
    fn proton_config_authenticates_its_country_and_rejects_other_locations() {
        for p in both() {
            let refused = p.sign_in(&input(&[("key", PRIV)])).unwrap_err().to_string();
            assert!(refused.starts_with("Choose the whole WireGuard .conf"), "{refused}");
            let blob = signed(p, &conf("1.1.1.1:51820", "DE-FREE#1"), false);
            let countries = p.countries(&blob).unwrap();
            assert_eq!(vec!["DE"], countries.iter().map(|c| c.code.as_str()).collect::<Vec<_>>());
            let l = p.connect(&Location::country(p.id(), countries[0].id, "DE", "Germany"), &blob).unwrap();
            assert_eq!("DE-FREE#1", l.server().name);
            let made = peer(&l);
            assert_eq!((SERVER_KEY, PRIV), (made.public_key.as_str(), made.private_key.as_str()));
            assert_eq!(
                (vec!["10.2.0.2/32".to_string()], vec!["10.2.0.1".to_string()]),
                (made.address.clone(), made.dns.clone())
            );
            assert_eq!((vec!["0.0.0.0/0".to_string()], None), (made.allowed_ips.clone(), made.preshared_key.clone()));
            for loc in [by_code(p.id(), "AT"), Location { region: Some("Berlin".into()), ..by_code(p.id(), "DE") }] {
                assert!(p.servers(&loc, &blob, 10).unwrap().is_empty());
                refusal(p.connect(&loc, &blob));
            }
            assert_eq!(1, p.servers(&own(p), &blob, 10).unwrap().len());
        }
    }

    #[test]
    fn proton_import_uses_its_offline_endpoint() {
        for p in both() {
            let a = account(&signed(p, &unlabeled("9.9.9.9:443"), false));
            let l = p.link(&own(p), &a, unread).unwrap();
            assert_eq!(("9.9.9.9:443", SERVER_KEY), (peer(&l).endpoint.as_str(), peer(&l).public_key.as_str()));
            assert_eq!(CONFIGURED_NAME, l.server().name);
            let again = p.link(&Location { pinned: Some(l.server().clone()), ..own(p) }, &a, unread).unwrap();
            assert_eq!(l, again);
        }
    }

    /// A name or an IPv6 address can't be checked against a list, nor can an address of this network.
    #[test]
    fn a_config_needs_a_public_ipv4_endpoint() {
        for endpoint in ["de.protonvpn.net:51820", "[2001:db8::1]:51820", "10.0.0.1:51820"] {
            let e = PROTON.sign_in(&input(&[("key", &conf(endpoint, "DE#1"))])).unwrap_err();
            assert!(e.to_string().starts_with("This Proton account needs a public IPv4 endpoint"), "{e}");
        }
    }

    /// The name the file gives its server is Proton's comment under [Peer], if there is just one.
    #[test]
    fn a_config_names_its_server_and_country() {
        for (label, name, country) in [
            ("DE#1", Some("DE#1"), "DE"),
            ("UK#665", Some("UK#665"), "GB"),
            ("US-NY#12", Some("US-NY#12"), "US"),
            ("CH-NL#1", Some("CH-NL#1"), "NL"),
            ("FR#13-TOR", Some("FR#13-TOR"), "FR"),
            ("DE#1\n# DE#1", Some("DE#1"), "DE"),
            ("DE#1\n# NL#1", None, ""),
            ("my server", None, ""),
            ("ZZ#1", Some("ZZ#1"), "ZZ"),
        ] {
            let a = account(&signed(&PROTON, &conf("1.1.1.1:443", label), false));
            assert_eq!(name, a.config_name.as_deref());
            assert_eq!(country, PROTON.configured(&a).unwrap().country);
            assert_eq!(usize::from(!["", "ZZ"].contains(&country)), PROTON.configured_countries(&a).len(), "{label}");
        }
        let above = conf("1.1.1.1:443", "x").replace("[Interface]", "[Interface]\n# DE#1");
        assert_eq!(None, account(&signed(&PROTON, &above, false)).config_name);
    }

    #[test]
    fn proton_rejects_unverified_pins_and_cache() {
        let pin = Server {
            name: "DE#1".into(),
            host: "node-de-01.protonvpn.net".into(),
            ip: "1.1.1.1".into(),
            public_key: OTHER_KEY.into(),
            city: "Berlin".into(),
            country: "DE".into(),
            ..Server::default()
        };
        for p in both() {
            let blob = off(&legacy());
            let prior = key_provider::tunnel(p, pin.clone(), None, &account(&blob)).unwrap();
            let loc = pinned_to(p.id(), pin.clone());
            assert!(!p.allows(&prior, &blob, &loc));
            refusal(p.link(&loc, &account(&blob), offline));
        }
    }

    #[test]
    fn proton_legacy_pin_keeps_its_config_key_and_endpoint() {
        let fresh = Entry { wgpubkey: Some(OTHER_KEY.into()), ..row("Germany", "DE#1", "2.2.2.2") };
        let pinned = pinned_to("proton", catalog::server(&row("Germany", "DE#1", "1.1.1.1"), None).unwrap());
        let l = PROTON.link(&pinned, &account(&off(&legacy())), || Ok(vec![fresh.clone()])).unwrap();
        assert_eq!(("1.1.1.1:51820", SERVER_KEY), (peer(&l).endpoint.as_str(), peer(&l).public_key.as_str()));
        assert_eq!("DE#1", l.server().name);
        // A bare key has no server of its own to check, even with a pin saved before.
        assert!(refusal(PROTON.link(&pinned, &account(&off(&bare())), || Ok(vec![fresh.clone()]))).contains(".conf"));
    }

    #[test]
    fn proton_picker_honours_the_config_after_restart_and_account_changes() {
        for p in both() {
            let blob = signed(p, &conf("1.1.1.1:443", "UK#665"), false);
            let loc = place(p, "GB", "United Kingdom");
            let link = p.connect(&loc, &blob).unwrap();
            assert_eq!("GB", p.countries(&blob).unwrap()[0].code);
            assert_eq!("UK#665", link.server().name);
            let changed = |f: &dyn Fn(&mut Server, &mut WgPeer)| {
                let mut l = link.clone();
                if let Link::Wg { server, peer, .. } = &mut l {
                    f(server, peer);
                }
                l
            };
            let wrong_city = Location { region: Some("London".into()), city: Some("London".into()), ..loc.clone() };
            let old_metadata = changed(&|s, _| (s.city, s.country) = ("London".into(), "US".into()));
            let opts = [("port", "9999"), ("entry", "2")].map(|(k, v)| (k.to_string(), v.to_string()));
            let setting = |loc: &Location| Setup {
                opts: IndexMap::from([(p.id().to_string(), opts.clone().into_iter().collect())]),
                ..setup(vec![Route::new("chosen", loc.clone())])
            };
            let picked = |loc: &Location, stored: &Link, now: Option<&str>, offline: bool| {
                pick(p, &setting(loc), &[("chosen", stored.clone())], now.unwrap_or(&blob), now, offline)
            };
            let saved = picked(&loc, &link, Some(&blob), false).links;
            let started = link_picker::ported(&setting(&loc), &saved, &Default::default());
            assert_eq!("1.1.1.1:443", peer(&started["chosen"]).endpoint);
            for offline in [false, true] {
                for (loc, stored, now) in [
                    (&wrong_city, &old_metadata, Some(blob.as_str())),
                    (&Location { country_code: Some("US".into()), ..loc.clone() }, &old_metadata, Some(&blob)),
                    (&loc, &link, None),
                    (&loc, &link, Some(&off(&bare()))),
                ] {
                    assert!(picked(loc, stored, now, offline).blocked.contains_key("chosen"), "{loc:?} {offline}");
                }
            }
            for other in [
                changed(&|_, peer| peer.endpoint = "2.2.2.2:443".into()),
                changed(&|_, peer| peer.preshared_key = Some(KEY_B.into())),
                match link.clone() {
                    Link::Wg { server, peer, ports, port_entry, ways, .. } => {
                        Link::Wg { server, peer, ports, entries: vec!["2.2.2.2".into()], port_entry, ways }
                    }
                    other => other,
                },
            ] {
                assert!(p.allows(&link, &blob, &loc) && !p.allows(&other, &blob, &loc));
            }
            let pin = |f: &dyn Fn(&mut Server)| {
                let mut s = link.server().clone();
                f(&mut s);
                Location { pinned: Some(s), ..loc.clone() }
            };
            let restored = pin(&|s| (s.ip, s.public_key) = Default::default());
            assert_eq!(link, p.connect(&restored, &blob).unwrap());
            let wrong_pin = pin(&|s| s.name = "UK#666".into());
            assert!(picked(&wrong_pin, &link, Some(&blob), false).blocked.contains_key("chosen"));
            let legacy = off(&legacy());
            assert!(picked(&wrong_city, &old_metadata, Some(&legacy), true).blocked.contains_key("chosen"));
        }
    }

    // ---- The third-party list

    #[test]
    fn opt_in_accepts_a_bare_key_and_finds_a_second_server() {
        for p in both() {
            assert!(p.sign_in(&input(&[("key", PRIV)])).is_err());
            let blob = signed(p, PRIV, true);
            let a = account(&blob);
            let rows = [
                Entry { city: Some("Berlin".into()), ..row("Germany", "DE-FREE#1", "1.1.1.1") },
                Entry { city: Some("Oslo".into()), ..row("Norway", "NO-FREE#1", "1.1.1.2") },
            ];
            let list = || Ok(rows.to_vec());
            let de = Location { city: Some("Berlin".into()), ..by_code(p.id(), "DE") };
            let no = by_code(p.id(), "NO");
            assert_eq!("1.1.1.1:51820", peer(&p.link(&de, &a, list).unwrap()).endpoint);
            let l = p.link(&no, &a, list).unwrap();
            assert_eq!("1.1.1.2:51820", peer(&l).endpoint);
            assert!(p.allows(&l, &blob, &no) && !p.allows(&l, &blob, &de));
            let paid = Entry { free: false, server_name: Some("NO#1".into()), ..rows[1].clone() };
            assert_eq!(!p.free, p.link(&no, &a, || Ok(vec![paid.clone()])).is_ok());
        }
    }

    /// A list's rows are used only when they name a whole server: a wrong one could send the traffic anywhere.
    #[test]
    fn an_incomplete_row_is_no_server() {
        let a = account(&signed(&PROTON, PRIV, true));
        let good = row("Norway", "NO#1", "1.1.1.2");
        for bad in [
            Entry { server_name: None, ..good.clone() },
            Entry { hostname: " ".into(), ..good.clone() },
            Entry { ips: vec!["10.0.0.1".into()], ..good.clone() },
            Entry { wgpubkey: Some("key".into()), ..good.clone() },
            Entry { server_name: Some("CH-NO#1".into()), ..good.clone() },
            Entry { server_name: Some("NO#1-TOR".into()), ..good.clone() },
        ] {
            let why = refusal(PROTON.link(&by_country("proton", "Norway"), &a, || Ok(vec![bad.clone()])));
            assert_eq!("No Proton VPN server for Norway in the third-party list.", why);
        }
    }

    #[test]
    fn catalogue_pin_refuses_a_changed_peer_key() {
        let a = account(&signed(&PROTON, &conf("1.1.1.1:51999", "DE#1"), true));
        let listed = row("Norway", "NO#1", "1.1.1.2");
        let pin = catalog::server(&listed, None).unwrap();
        let at = |pin: Server| Location { pinned: Some(pin), ..by_code("proton", "NO") };
        let link = |loc: &Location, e: &Entry| PROTON.link(loc, &a, || Ok(vec![e.clone()]));
        assert_eq!(SERVER_KEY, peer(&link(&at(pin.clone()), &listed).unwrap()).public_key);
        let other = Entry { wgpubkey: Some(OTHER_KEY.into()), ..listed.clone() };
        assert!(refusal(link(&at(pin.clone()), &other)).contains("key changed"));
        let restored = Server { public_key: String::new(), ip: String::new(), ..pin.clone() };
        assert!(refusal(link(&at(restored), &listed)).starts_with("Pick this Proton VPN server again"));
        let gone = link(&at(pin), &row("Norway", "NO#2", "1.1.1.2"));
        assert!(matches!(gone, Err(Error::NoLongerOffered(name)) if name == "NO#1"));
    }

    #[test]
    fn turning_off_the_catalogue_drops_the_running_link_before_network_work() {
        let p = &PROTON;
        let on = signed(p, &conf("1.1.1.1:51999", "DE#1"), true);
        let off = off(&on);
        assert_eq!(signed(p, &conf("1.1.1.1:51999", "DE#1"), false), off);
        let (norway, configured) = (Route::new("1", by_code(p.id(), "NO")), Route::new("2", own(p)));
        let running = p.link(&norway.loc, &account(&on), || Ok(vec![row("Norway", "NO#1", "1.1.1.2")])).unwrap();
        let file = p.connect(&configured.loc, &on).unwrap();
        assert!(p.allows(&running, &on, &norway.loc) && !p.allows(&running, &off, &norway.loc));
        let setup = setup(vec![norway, configured]);
        let kept = [("1", running), ("2", file.clone())];
        let still = pick(p, &setup, &kept, &on, Some(&on), true);
        assert_eq!(2, still.links.len());
        let result = pick(p, &setup, &kept, &on, Some(&off), true);
        assert!(result.blocked.contains_key("1"));
        assert_eq!(IndexMap::from([("2".to_string(), file)]), result.links);
    }

    /// A pinned route, and one on the third-party list, says what it is on; the same place on the two lists isn't one.
    #[test]
    fn signing_out_of_the_direct_list_does_not_fall_back_to_gluetun() {
        let p = &PROTON;
        let before = signed(p, &conf("1.1.1.1:51820", "DE#1"), true);
        let listed = row("Germany", "DE#2", "1.1.1.2");
        let pin = catalog::server(&listed, None).unwrap();
        let third_party = on_list(Location { pinned: Some(pin), ..by_code(p.id(), "DE") }, CATALOGUE);
        let direct = on_list(third_party.clone(), DIRECT);
        let link = p.link(&third_party, &account(&before), || Ok(vec![listed.clone()])).unwrap();
        let file = p.connect(&own(p), &before).unwrap();
        assert_ne!(link_picker::gone_key(&third_party), link_picker::gone_key(&direct));
        assert!(!p.favourite_available(&direct, &account(&before), Some(DIRECT)));
        assert!(p.allows(&link, &before, &third_party) && !p.allows(&link, &before, &direct));
        assert_eq!(SIGN_IN, refusal(p.link(&direct, &account(&before), unread)));
        let setup = setup(vec![
            Route::new("direct", direct),
            Route::new("configured", own(p)),
            Route::new("listed", third_party),
        ]);
        let kept = [("configured", file), ("listed", link.clone())];
        let mut running = kept.to_vec();
        running.push(("direct", link));
        let picked = pick(p, &setup, &running, &before, Some(&before), false);
        assert_eq!(kept.map(|(id, l)| (id.to_string(), l)).into_iter().collect::<IndexMap<_, _>>(), picked.links);
        assert!(matches!(picked.blocked["direct"], Error::Unsupported(_)));
    }

    /// The third-party list off, on one of its own routes: what the route reads without a Proton sign-in, and with one.
    #[test]
    fn a_catalogue_route_with_the_list_off_sends_a_signed_in_account_to_protons_list() {
        for p in both() {
            let blob = signed(p, &conf("1.1.1.1:51820", "IT#12"), false);
            let loc = on_list(place(p, "IT", "Italy"), CATALOGUE);
            let text = |how: &str| format!("The third-party {} list is off. {how}", p.name());
            for (blob, how) in [
                (blob.clone(), "Choose Configured server or turn the list back on."),
                (
                    with_uid(&blob, "session"),
                    "Choose Change location and pick a location from Proton's list, or turn the list back on.",
                ),
            ] {
                let why = refusal(p.link(&loc, &account(&blob), unread));
                assert_eq!(text(how), why);
                assert_fits(p, &loc, &why);
            }
        }
    }

    // ---- An older account whose list was turned off

    /// What Routes shows for a route keeps the reason whole: only 160 characters of a message are kept.
    fn assert_fits(p: &ProtonVpn, loc: &Location, why: &str) {
        let shown = crate::redact::message(&Error::Unsupported(why.into()), "");
        assert_eq!(why, shown, "{} {}", p.name(), loc.label());
    }

    #[test]
    fn older_config_on_its_own_country_asks_for_its_whole_conf() {
        for p in both() {
            let a = account(&off(&legacy()));
            let germany = place(p, "DE", "Germany");
            for loc in [&germany, &by_country(p.id(), "Germany")] {
                assert_eq!(older_text(p), refusal(p.link(loc, &a, unread)));
            }
            // Importing the whole config again gives the route its own country back, and only that one, at its own address.
            let blob = signed(p, &conf("1.1.1.1:51999", "DE-FREE#1"), false);
            let l = p.connect(&germany, &blob).unwrap();
            assert_eq!(("1.1.1.1:51999", SERVER_KEY), (peer(&l).endpoint.as_str(), peer(&l).public_key.as_str()));
            // An account that does know its server keeps the ordinary refusal for another country: never "re-import".
            for other in [
                place(p, "AT", "Austria"),
                Location { city: Some("Berlin".into()), city_id: Some(1), ..germany.clone() },
            ] {
                assert_eq!(cannot_verify(p, &other), refusal(p.connect(&other, &blob)));
            }
        }
    }

    /// A city, region or group route never comes back after a re-import alone: the route's own place must change too.
    #[test]
    fn older_config_on_a_city_region_or_group_route_is_told_to_change_the_route() {
        for p in both() {
            let a = account(&off(&legacy()));
            assert_eq!(older_text(p), refusal(p.link(&place(p, "AT", "Austria"), &a, unread)));
            for loc in [
                Location { city: Some("Berlin".into()), city_id: Some(1), ..place(p, "DE", "Germany") },
                Location { region: Some("de-frankfurt".into()), ..Location::of(p.id()) },
                on_list(Location::of(p.id()), "eu"),
            ] {
                assert_eq!(older_place(p), refusal(p.link(&loc, &a, unread)));
            }
        }
    }

    #[test]
    fn older_config_on_a_country_route_with_its_pin_asks_for_its_whole_conf() {
        for p in both() {
            let a = account(&off(&legacy()));
            let pin = Server {
                name: "DE-FREE#1".into(),
                host: "de.protonvpn.net".into(),
                ip: "1.1.1.1".into(),
                public_key: SERVER_KEY.into(),
                load: -1,
                ..Server::default()
            };
            let pinned = |loc: Location| Location { pinned: Some(pin.clone()), ..loc };
            assert_eq!(older_text(p), refusal(p.link(&pinned(place(p, "DE", "Germany")), &a, unread)));
            // The same pin with no place on the route is still this config's own server: no list, no re-import.
            for loc in [pinned(Location::of(p.id())), pinned(own(p))] {
                assert_eq!("1.1.1.1:51820", peer(&p.link(&loc, &a, unread).unwrap()).endpoint);
            }
            // Unpinned Configured server, the list read and no row of this key: the ordinary refusal, not the older one.
            let looked = Cell::new(0);
            let row = Entry { wgpubkey: Some(OTHER_KEY.into()), ..row("Germany", "DE-FREE#9", "1.1.1.9") };
            let list = || {
                looked.set(looked.get() + 1);
                Ok(vec![row.clone()])
            };
            assert_eq!(cannot_verify(p, &own(p)), refusal(p.link(&own(p), &a, list)));
            assert_eq!(1, looked.get());
            // With one, the server is found.
            let mine = Entry { wgpubkey: Some(SERVER_KEY.into()), ..row.clone() };
            let l = p.link(&own(p), &a, || Ok(vec![mine.clone()])).unwrap();
            assert_eq!(("1.1.1.9:51820", CONFIGURED_NAME), (peer(&l).endpoint.as_str(), l.server().name.as_str()));
            assert!(p.allows(&l, &off(&legacy()), &own(p)));
            let e = p.link(&own(p), &a, offline).unwrap_err();
            assert!(matches!(&e, Error::Fail(m) if m.contains("can't be read now")), "{e:?}");
            assert_eq!(e.to_string(), crate::redact::message(&e, ""));
        }
    }

    /// On a restart a tunnel that was working is considered before the provider is asked. An older account's Germany route
    /// takes neither it nor the saved copy: the route has no tunnel, and says why.
    #[test]
    fn older_config_on_a_germany_route_is_not_kept_by_its_old_tunnel() {
        for p in both() {
            let blob = off(&legacy());
            let setup = setup(vec![Route::new("1", place(p, "DE", "Germany"))]);
            let s = Server {
                name: "DE-FREE#1".into(),
                host: "de.protonvpn.net".into(),
                ip: "1.1.1.1".into(),
                public_key: SERVER_KEY.into(),
                load: -1,
                ..Server::default()
            };
            let tunnel = key_provider::tunnel(p, s, None, &account(&blob)).unwrap();
            assert!(p.allows(&tunnel, &blob, &own(p)));
            let out = pick(p, &setup, &[("1", tunnel)], &blob, Some(&blob), false);
            assert!(out.links.is_empty());
            // Final, the only kind that isn't tried again and again, and it reads whole.
            assert!(matches!(&out.blocked["1"], Error::Unsupported(m) if *m == older_text(p)));
        }
    }

    /// A route to a place saved before Proton's own list existed isn't on it after signing in. Its refusal says to pick the
    /// location again from that list, not to import a file, whether the account's key came from a whole .conf, from an older
    /// version that kept no address, or from a bare key with no server of its own at all.
    #[test]
    fn an_old_place_route_after_proton_sign_in_is_told_to_pick_it_again_from_protons_list() {
        for p in both() {
            let milan = Location {
                city: Some("Milan".into()),
                city_id: Some(3),
                region: Some("it-milan".into()),
                ..place(p, "IT", "Italy")
            };
            let far = Location { city: Some("Sarajevo".into()), ..place(p, "BA", "Bosnia and Herzegovina") };
            for key in [signed(p, &conf("1.1.1.1:51820", "IT#12"), false), off(&legacy()), off(&bare())] {
                let a = account(&with_uid(&key, "session"));
                for loc in [&milan, &place(p, "DE", "Germany"), &far] {
                    let why = refusal(p.link(loc, &a, || Ok(vec![])));
                    assert_eq!(PICK_AGAIN, why);
                    assert_fits(p, loc, &why);
                }
            }
        }
    }

    /// Signed in to Proton, the file's own server still connects, and without sign-in the old words stay.
    #[test]
    fn after_proton_sign_in_the_configured_server_still_connects_and_unsigned_refusals_keep_their_words() {
        for p in both() {
            let blob = signed(p, &conf("1.1.1.1:51820", "IT#12"), false);
            let signed_in = account(&with_uid(&blob, "session"));
            for loc in [own(p), place(p, "IT", "Italy")] {
                assert_eq!("1.1.1.1:51820", peer(&p.link(&loc, &signed_in, unread).unwrap()).endpoint);
            }
            let milan = Location { city: Some("Milan".into()), ..place(p, "IT", "Italy") };
            assert_eq!(cannot_verify(p, &milan), refusal(p.link(&milan, &account(&blob), unread)));
            let legacy = off(&legacy());
            assert_eq!(older_place(p), refusal(p.link(&milan, &account(&legacy), unread)));
            // A route that names no place is not an older place route: even a signed-in account keeps the ordinary refusal.
            let other = Entry { wgpubkey: Some(OTHER_KEY.into()), ..row("Italy", "IT#12", "1.1.1.9") };
            let legacy = account(&with_uid(&legacy, "session"));
            let why = refusal(p.link(&own(p), &legacy, || Ok(vec![other.clone()])));
            assert_eq!(cannot_verify(p, &own(p)), why);
            assert_fits(p, &own(p), &why);
            let mine = row("Italy", "IT#12", "1.1.1.10");
            let l = p.link(&own(p), &legacy, || Ok(vec![mine.clone()])).unwrap();
            assert_eq!("1.1.1.10:51820", peer(&l).endpoint);
        }
    }

    /// Only 160 characters of a refusal are shown: every one of them must fit, or an action the user needs is cut off.
    #[test]
    fn every_refusal_fits_the_line_routes_shows() {
        for p in both() {
            let a = account(&off(&legacy()));
            for loc in [
                place(p, "DE", "Germany"),
                Location { city: Some("New York".into()), city_id: Some(7), ..place(p, "US", "United States") },
                Location { region: Some("de-frankfurt".into()), ..Location::of(p.id()) },
                on_list(Location::of(p.id()), "eu"),
                Location::of(p.id()),
            ] {
                assert_fits(p, &loc, &refusal(p.link(&loc, &a, unread)));
            }
            // A config that does know its server, refusing the longest place a route can name.
            let blob = signed(p, &conf("1.1.1.1:51999", "DE-FREE#1"), false);
            let far = Location { city: Some("Sarajevo".into()), ..place(p, "BA", "Bosnia and Herzegovina") };
            assert_fits(p, &far, &refusal(p.connect(&far, &blob)));
            assert_fits(p, &far, &p.reimport().to_string());
        }
    }

    /// The whole .conf imported again may name no server: its address is then saved but no country is, so the Germany route
    /// still refuses. The refusal names what the file must do, and Configured server as the other way.
    #[test]
    fn older_config_reimported_without_its_label_is_told_what_the_file_must_name() {
        for p in both() {
            let germany = place(p, "DE", "Germany");
            assert!(
                refusal(p.link(&germany, &account(&off(&legacy())), offline))
                    .contains("must name this route's country")
            );
            let blob = signed(p, &unlabeled("1.1.1.1:51999"), false);
            assert!(p.countries(&blob).unwrap_err().to_string().ends_with("Choose Configured server."));
            assert_eq!(cannot_verify(p, &germany), refusal(p.link(&germany, &account(&blob), offline)));
            assert_eq!("1.1.1.1:51999", peer(&p.link(&own(p), &account(&blob), offline).unwrap()).endpoint);
        }
    }

    #[test]
    fn enabling_the_list_does_not_change_the_configured_favourite() {
        let config = conf("1.1.1.1:51999", "DE#1");
        let on = account(&signed(&PROTON, &config, true));
        let off = account(&signed(&PROTON, &config, false));
        let configured = on_list(place(&PROTON, "DE", "Germany"), CONFIGURED);
        let listed = on_list(configured.clone(), CATALOGUE);
        let server = PROTON.link(&configured, &off, unread).unwrap().server().clone();
        for favourite in [configured.clone(), Location { pinned: Some(server), ..configured.clone() }] {
            assert_eq!("1.1.1.1:51999", peer(&PROTON.link(&favourite, &on, unread).unwrap()).endpoint);
            for a in [&on, &off] {
                assert!(PROTON.favourite_available(&favourite, a, None));
                assert!(!PROTON.favourite_available(&favourite, a, Some(DIRECT)));
            }
        }
        assert!(!PROTON.favourite_available(&listed, &off, None) && PROTON.favourite_available(&listed, &on, None));
        let norway = on_list(place(&PROTON, "NO", "Norway"), CONFIGURED);
        assert!(!PROTON.favourite_available(&norway, &off, None) && !PROTON.favourite_available(&norway, &on, None));
    }

    // ---- Signed in to Proton

    fn proton(key: &str) -> Proton {
        let one = fake::logical("NL#1", 0, &[fake::peer("one", "8.8.8.8", key, "nl-1.proton.invalid")]);
        let p =
            Proton::new(&[("/vpn/v2", fake::PLAN), (fake::LOGICALS, &fake::listed(&[one])), ("/auth/v4", fake::DONE)]);
        p.answer("/auth/info", 200, fake::INFO);
        p
    }

    fn form(answers: &[(&str, &str)]) -> IndexMap<String, String> {
        let mut all = input(&[(USERNAME, "someone@example.com"), (PASSWORD, "hunter2")]);
        all.extend(input(answers));
        all
    }

    /// Two routes of one start read the list once; one that failed isn't kept.
    #[test]
    fn proton_routes_share_one_successful_list_read() {
        let body = format!(
            r#"{{"servers":[{{"vpn":"wireguard","country":"Germany","server_name":"DE#1","hostname":"one.example","wgpubkey":"{SERVER_KEY}","ips":["203.0.113.1"]}}]}}"#
        );
        let reads = std::rc::Rc::new(std::cell::Cell::new(0));
        let count = reads.clone();
        let answer = move |_: &str| {
            count.set(count.get() + 1);
            if count.get() == 1 { (503, String::new()) } else { (200, body.clone()) }
        };
        crate::http::fake::answering(answer, || {
            assert!(catalog::proton_servers().is_err());
            assert_eq!(1, catalog::proton_servers().unwrap().len());
            assert_eq!(1, catalog::proton_servers().unwrap().len());
            assert_eq!(2, reads.get(), "a failed read is asked for again, a list isn't");
            let mut recent = catalog::recent().lock().unwrap();
            let long_ago = std::time::Instant::now().checked_sub(std::time::Duration::from_secs(31)).unwrap();
            recent.as_mut().unwrap().0 = long_ago;
            drop(recent);
            catalog::proton_servers().unwrap();
            assert_eq!(3, reads.get());
        });
    }

    #[test]
    fn configured_and_catalogue_favourites_keep_separate_identities() {
        for p in both() {
            let (own, listed) = (place(p, "DE", "Germany"), on_list(place(p, "DE", "Germany"), CATALOGUE));
            assert_ne!(own.fav_key(), listed.fav_key());
        }
        let p2p = Location { group: Some("legacy_p2p".into()), ..by_code("nord", "DE") };
        assert_eq!(by_code("nord", "DE").fav_key(), p2p.fav_key(), "a country is one of every server type");
        let pin = |group: Option<&str>| Location {
            group: group.map(String::from),
            ..crate::providers::tests::pinned_to("nord", Server { name: "DE #1".into(), ..Server::default() })
        };
        assert_ne!(pin(None).fav_key(), pin(Some("legacy_p2p")).fav_key(), "a server isn't");
        assert_eq!(pin(None).fav_key(), pin(None).favorite().fav_key(), "as one saved before");
    }

    #[test]
    fn direct_picker_keeps_its_source_while_the_authenticated_list_is_missing() {
        for p in both() {
            let blob = with_uid(&with_catalogue(&legacy(), true).unwrap(), "cold-session");
            let list = |blob: &str, choice| p.browsing(&account(blob), choice);
            assert_eq!(None, p.direct_countries(&account(&blob)));
            assert_eq!(
                [Some(DIRECT), Some(DIRECT), Some(CATALOGUE)],
                [Some(DIRECT), None, Some(CATALOGUE)].map(|choice| list(&blob, choice))
            );
            let signed_out = with_session(&blob, None).unwrap();
            assert_eq!([Some(DIRECT), Some(CATALOGUE)], [Some(DIRECT), None].map(|choice| list(&signed_out, choice)));
            assert_eq!([None, None], [None, Some(CATALOGUE)].map(|choice| list(&off(&signed_out), choice)));
        }
    }

    /// Each favourite stays on the list it was starred on, in the saved setup too.
    #[test]
    fn restored_direct_route_and_favourites_keep_their_source_without_a_live_session() {
        let own = place(&PROTON, "DE", "Germany");
        let [direct, third_party, configured] = [DIRECT, CATALOGUE, CONFIGURED].map(|l| on_list(own.clone(), l));
        let saved = Setup {
            favorites: [&direct, &third_party, &configured].map(Location::favorite).to_vec(),
            ..setup(vec![Route::new("nl", direct.clone())])
        };
        let restored: Setup = serde_json::from_str(&serde_json::to_string(&saved).unwrap()).unwrap();
        let a = account(&with_catalogue(&legacy(), true).unwrap());
        let list = PROTON.browsing(&a, restored.routes[0].loc.group.as_deref());
        assert_eq!(Some(DIRECT), list);
        assert_eq!(vec![direct, third_party.clone(), configured], restored.favorites);
        assert!(!restored.favorites.iter().any(|f| PROTON.favourite_available(f, &a, list)));
        assert!(PROTON.favourite_available(&third_party, &a, Some(CATALOGUE)));
    }

    #[test]
    fn an_untagged_favourite_uses_the_open_gluetun_list_even_in_the_files_country() {
        let enabled = account(&signed(&PROTON, &conf("1.1.1.1:51820", "DE#1"), true));
        let old = place(&PROTON, "DE", "Germany");
        let picked = PROTON.picked_favourite(&old, &enabled, Some(CATALOGUE));
        assert!(on(&picked, CATALOGUE));
        let all = || Ok(vec![row("Germany", "DE#2", "1.1.1.2")]);
        assert_eq!("DE#2", PROTON.link(&picked, &enabled, all).unwrap().server().name);
        assert!(!PROTON.favourite_available(&old, &enabled, Some(DIRECT)));
        let configured = on_list(old.clone(), CONFIGURED);
        assert_ne!(old.fav_key(), configured.fav_key());
        let from_file = PROTON.picked_favourite(&configured, &enabled, Some(CATALOGUE));
        assert_eq!("DE#1", PROTON.link(&from_file, &enabled, unread).unwrap().server().name);
        // With the list off it is the config's own country.
        let gone = Account { proton_catalogue: Some(false), ..enabled };
        assert!(PROTON.favourite_available(&old, &gone, None));
        let before_consent = PROTON.picked_favourite(&old, &gone, None);
        assert_eq!("DE#1", PROTON.link(&before_consent, &gone, unread).unwrap().server().name);
        // An older account's stay as they were, so nothing about them changes.
        assert_eq!(old, PROTON.picked_favourite(&old, &account(&legacy()), Some(CATALOGUE)));
    }

    /// The first route goes where the sign-in allows: the config's own server, or any on a list.
    #[test]
    fn fresh_bare_key_sign_in_gets_an_automatic_route() {
        for p in both() {
            let bare = signed(p, PRIV, true);
            let file = signed(p, &conf("1.1.1.1:51820", "DE-FREE#1"), true);
            let first = |blob: &str| Setup::fresh().signed_in(&p.first(blob), &[]).routes.remove(0).loc;
            assert_eq!(("Automatic".into(), true), (first(&bare).label(), on(&first(&bare), CATALOGUE)));
            assert_eq!(("Configured server".into(), true), (first(&file).label(), on(&first(&file), CONFIGURED)));
            assert!(on(&first(&with_uid(&file, "first")), DIRECT));
            let existing = Setup { pristine: false, ..Setup::fresh() };
            assert_eq!(existing, existing.signed_in(&p.first(&bare), &[]));
            for (blob, group) in [(&bare, Some(CATALOGUE)), (&legacy(), None)] {
                assert_eq!(
                    group,
                    p.group(&account(blob), Some(CATALOGUE)).as_deref(),
                    "an older one's picks stay as they were"
                );
            }
        }
    }

    /// A route without a place of its own says which servers it can use. One saved before there were several lists still
    /// reads as it did: it can use any on the third-party one.
    #[test]
    fn unrestricted_proton_labels_name_the_configured_server() {
        for p in both() {
            for (loc, says) in [
                (own(p), "Configured server"),
                (on_list(Location::of(p.id()), DIRECT), "Automatic"),
                (on_list(Location::of(p.id()), CATALOGUE), "Automatic"),
                (Location::of(p.id()), "Fastest"),
            ] {
                assert_eq!((says.to_string(), says.to_string()), (loc.label(), Route::new("chosen", loc).name()));
            }
            let country = on_list(place(p, "DE", "Germany"), CONFIGURED);
            assert_eq!("Germany", country.label());
            let pin = catalog::server(&row("Germany", "DE#1", "1.1.1.1"), None).unwrap();
            assert_eq!("DE#1", Location { pinned: Some(pin), ..country }.label());
        }
    }

    /// The form's sign-in to Proton, its code asked for and turned down once, gives a bare key its servers without the
    /// third-party list. A server of that list is used only as it is there now.
    #[test]
    fn verified_setup_imports_an_existing_bare_key_without_third_party_consent() {
        let uid = "uid-setup";
        let p = proton(KEY_A);
        p.answer("/auth", 200, &fake::needs_code(1).replace("uid-2", uid));
        p.answer("/auth/2fa", 200, r#"{"Code":8002}"#);
        p.answer("/auth/2fa", 200, &fake::CODE_ACCEPTED.replace("uid-2", uid));
        p.serve(|| {
            assert!(PROTON.sign_in(&form(&[("key", "bad key")])).is_err());
            assert!(p.seen().is_empty(), "a key that can't be used comes first");
            let mut answers = form(&[("key", KEY_B)]);
            for code in ["123456", "654321"] {
                let Err(Error::Challenge(c)) = PROTON.sign_in(&answers) else { panic!() };
                assert_eq!((CODE, false), (c.field.key.as_str(), c.field.secret));
                assert_eq!(answers.contains_key(CODE), c.message.starts_with("That code didn't work"), "{}", c.message);
                answers.extend(c.keep);
                answers.insert(CODE.into(), code.into());
            }
            let saved = PROTON.sign_in(&answers).unwrap();
            let paths = ["/auth/info", "/auth", "/auth/2fa", "/auth/2fa", "/vpn/v2", fake::LOGICALS];
            assert_eq!(paths.map(String::from).to_vec(), p.seen());
            assert!(!saved.contains("hunter2") && !saved.contains("someone"));
            let a = account(&saved);
            assert_eq!((KEY_B, Some(false)), (a.private_key.as_str(), a.proton_catalogue));
            let anywhere = on_list(Location::of("proton"), DIRECT);
            assert_eq!(
                vec!["Netherlands"],
                PROTON.direct_countries(&a).unwrap().iter().map(|c| &c.name).collect::<Vec<_>>()
            );
            let l = PROTON.connect(&anywhere, &saved).unwrap();
            assert!(PROTON.allows(&l, &saved, &anywhere));
            let pin = l.server().clone();
            assert_eq!("nl-1.proton.invalid", pin.host);
            let at = |pin: Server| Location { pinned: Some(pin), ..anywhere.clone() };
            let moved = at(Server { ip: "8.8.4.4".into(), ..pin.clone() });
            assert_eq!(Some(at(pin.clone())), PROTON.current_direct(&moved, &a));
            for old in [
                Server { public_key: KEY_B.into(), ..pin.clone() },
                Server { host: "old.proton.invalid".into(), ..pin.clone() },
            ] {
                assert_eq!(None, PROTON.current_direct(&at(old.clone()), &a));
                assert!(!PROTON.favourite_available(&at(old), &a, Some(DIRECT)));
            }
            assert_eq!(vec![pin.clone()], PROTON.servers(&anywhere, &saved, 5).unwrap());
            assert!(PROTON.sign_out(&saved));
            assert_eq!(vec!["/auth/v4"], p.seen());
            // Without its list there is no telling whether the server is still Proton's.
            assert!(!PROTON.allows(&l, &saved, &anywhere));
            assert!(matches!(PROTON.connect(&anywhere, &saved), Err(Error::Fail(_))));
            let out = with_session(&saved, None).unwrap();
            assert_eq!(SIGN_IN, refusal(PROTON.connect(&anywhere, &out)));
        });
    }

    /// A tunnel to a server of Proton's own list goes when the list names another key or address for it, or no longer has it.
    #[test]
    fn a_direct_tunnel_lasts_as_long_as_its_row() {
        let blob = with_uid(&signed(&PROTON, KEY_B, true), "row");
        let loc = on_list(place(&PROTON, "NL", "Netherlands"), DIRECT);
        let load = |p: Proton| p.serve(|| proton_directory::load(&PROTON, &session(&blob).unwrap())).unwrap();
        assert_eq!(1, load(proton(KEY_A)));
        let l = PROTON.connect(&loc, &blob).unwrap();
        let elsewhere = on_list(place(&PROTON, "DE", "Germany"), DIRECT);
        assert!(PROTON.allows(&l, &blob, &loc) && !PROTON.allows(&l, &blob, &elsewhere));
        assert!(!PROTON.allows(&l, &blob, &own(&PROTON)));
        load(proton(KEY_B));
        assert!(!PROTON.allows(&l, &blob, &loc));
        assert!(!PROTON.allows(&l, &with_uid(&legacy(), "row"), &loc), "an older account's too");
        let newer = PROTON.connect(&loc, &blob).unwrap();
        assert_eq!(KEY_B, peer(&newer).public_key);
        // A saved tunnel with the new key doesn't stand in for the server that was pinned with the old one.
        let pinned = setup(vec![Route::new("1", Location { pinned: Some(l.server().clone()), ..loc.clone() })]);
        let picked = pick(&PROTON, &pinned, &[("1", newer)], &blob, Some(&blob), false);
        assert!(picked.blocked["1"].to_string().contains("key changed"), "{}", picked.blocked["1"]);
        load(proton(KEY_A));
        assert!(PROTON.allows(&l, &blob, &loc));
        load(Proton::new(&[("/vpn/v2", fake::PLAN), (fake::LOGICALS, &fake::listed(&[]))]));
        assert!(!PROTON.allows(&l, &blob, &loc));
    }

    /// A plan without WireGuard servers, or a session Proton takes back at once, is no sign-in, and is given back. A list
    /// that can't be had right now doesn't lose the sign-in: it is asked for again.
    #[test]
    fn a_sign_in_ends_only_when_proton_refuses_its_list() {
        let answers = form(&[("key", KEY_B)]);
        let served = |list: (u16, &str)| {
            let p = Proton::new(&[("/auth/info", fake::INFO), ("/vpn/v2", fake::PLAN), ("/auth/v4", fake::DONE)]);
            p.answer("/auth", 200, &fake::accepted().replace("uid-1", "uid-list"));
            p.answer(fake::LOGICALS, list.0, list.1);
            let r = p.serve(|| PROTON.sign_in(&answers));
            (r, p.seen().last().unwrap() == "/auth/v4")
        };
        let (empty, returned) = served((200, &fake::listed(&[])));
        assert_eq!("Proton returned no WireGuard servers for this plan.", empty.unwrap_err().to_string());
        assert!(returned && proton_directory::entries("uid-list").is_none());
        let (refused, returned) = served((401, r#"{"Code":401}"#));
        assert!(matches!(refused, Err(Error::Auth { .. })) && returned);
        let (large, returned) = served((200, &" ".repeat(proton_auth::MAX_BODY + 1)));
        assert!(large.unwrap_err().to_string() == http::TOO_LARGE && returned);
        let (later, returned) = served((503, ""));
        assert!(session(&later.unwrap()).is_some() && !returned);
    }

    /// A pending sign-in whose code can no longer be answered is given back.
    #[test]
    fn a_code_that_cannot_be_asked_again_gives_the_session_back() {
        let p = proton(KEY_A);
        p.answer("/auth", 200, &fake::needs_code(1));
        p.answer("/auth/2fa", 200, r#"{"Code":9001}"#);
        p.serve(|| {
            let mut answers = form(&[("key", KEY_B)]);
            let Err(Error::Challenge(c)) = PROTON.sign_in(&answers) else { panic!() };
            answers.extend(c.keep);
            answers.insert(CODE.into(), "123456".into());
            assert!(matches!(PROTON.sign_in(&answers), Err(Error::Fail(m)) if m.contains("human check")));
        });
        assert_eq!(Some("/auth/v4"), p.seen().last().map(String::as_str));
        // The account it was to be added to is gone, and with it the config.
        let mut answers = form(&[(CODE, "123456")]);
        answers.insert(PENDING.into(), encode(&fake::session("orphan")).unwrap());
        assert!(p.serve(|| PROTON.sign_in(&answers)).is_err());
        assert_eq!(vec!["/auth/v4"], p.seen());
    }

    /// Signing out of an account waits for nothing when it ends a sign-in to Proton that the account now doesn't use.
    #[test]
    fn an_old_sign_in_to_proton_is_no_part_of_the_next_account() {
        let (a, b) = (with_uid(&bare(), "a"), with_uid(&legacy(), "b"));
        assert!(PROTON.other_device(&a, &b) && PROTON.other_device(&a, &bare()) && PROTON.other_device(&bare(), &a));
        assert!(!PROTON.other_device(&a, &with_uid(&legacy(), "a")));
    }
}
