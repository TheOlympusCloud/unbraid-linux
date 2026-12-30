//! Where a route can exit, as the commands name it: a provider's place, one of the user's own servers, or a Tailscale
//! or NetBird exit node.

use super::provider::{find_provider, no_provider};
use super::serve::{WAIT, until};
use super::server::find_server;
use super::tailscale::find_node;
use super::*;
use crate::model::{Country, Location, OwnServer};
use crate::providers::key_provider::{self, Account};
use crate::providers::nord;
use crate::providers::proton::{self, ProtonVpn};
use crate::providers::{Protocol, Provider, proton_directory};
use crate::ui::picker::{self, NORD_GROUPS};
use crate::ui::routes::nb_login_refused;
use crate::ui::{Fetch, Ui};
use std::sync::Arc;

/// Where a route exits: a provider's place, one of your own servers, or a Tailscale or NetBird exit node.
#[derive(Args, Serialize, Deserialize, Clone, Debug, PartialEq, Default)]
pub struct Place {
    /// A provider (unbraid provider list): its fastest server, or the place the options below name
    #[arg(long, value_name = "PROVIDER", conflicts_with_all = ["own", "tailscale_exit", "netbird_exit"])]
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
    /// For Proton VPN, where the place comes from: proton (its own list, after a sign-in to Proton), third-party
    /// (gluetun's, while that is on) or config (the server in your WireGuard config). The default is the first of them
    /// this account can use
    #[arg(long, requires = "provider")]
    #[serde(default)]
    pub list: Option<String>,
    /// One of your own servers, by id or name (unbraid server list)
    #[arg(long, value_name = "SERVER", conflicts_with_all = ["tailscale_exit", "netbird_exit"])]
    pub own: Option<String>,
    /// A Tailscale exit node, by name or tailnet address (unbraid tailscale exit-nodes)
    #[arg(long, value_name = "NODE", conflicts_with = "netbird_exit")]
    pub tailscale_exit: Option<String>,
    /// A NetBird exit node, by name or network ID (unbraid netbird status). NetBird uses one at a time: the profile's
    /// other NetBird routes move to it
    #[arg(long, value_name = "NODE")]
    #[serde(default)]
    pub netbird_exit: Option<String>,
}

impl Place {
    pub fn given(&self) -> bool {
        self.provider.is_some() || self.own.is_some() || self.tailscale_exit.is_some() || self.netbird_exit.is_some()
    }
}

/// Where a route can exit, as the picker hands it on. Made once per request: its size doesn't matter.
#[allow(clippy::large_enum_variant)]
pub(super) enum Target {
    Loc(Location),
    Own(OwnServer),
    Node { ip: String, name: Option<String> },
    NbNode { id: String, name: String },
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

/// Which list a provider's places are read from, and the group they are saved under: Proton's alone has a choice.
#[derive(Default)]
pub(super) struct Source {
    proton: Option<(&'static ProtonVpn, Account)>,
    list: Option<&'static str>,
    pub(super) group: Option<String>,
}

impl Source {
    /// The one `word` names, else the one the picker opens on.
    pub(super) fn of(p: &dyn Provider, account: &str, word: Option<&str>) -> Result<Source, Reply> {
        let Some(proton) = proton::of(p.id()) else {
            let refused = Reply::fail(USAGE, "--list is Proton VPN's");
            return if word.is_some() { Err(refused) } else { Ok(Source::default()) };
        };
        let id = p.id();
        let a = key_provider::account(account).map_err(|_| Reply::fail(FAILED, "The saved account can't be read"))?;
        let list = match word {
            None => proton.browsing(&a, None),
            Some("proton") if a.proton_session.is_some() => Some(proton::DIRECT),
            Some("proton") => {
                let text = format!("Sign in to Proton for its own server list first: {}", list_sign_in(id));
                return Err(Reply::fail(FAILED, text));
            }
            Some("third-party") if proton::uses_catalogue(&a) => Some(proton::CATALOGUE),
            Some("third-party") => {
                let how = format!("unbraid provider set {id} {} on", proton::SWITCH);
                return Err(Reply::fail(FAILED, format!("The third-party list is off: {how}")));
            }
            Some("config") => None,
            Some(w) => return Err(Reply::fail(USAGE, format!("No list {w}: proton, third-party or config"))),
        };
        Ok(Source { group: proton.group(&a, list), list, proton: Some((proton, a)) })
    }

    /// Its countries: the ones here, else read now, or again with `refresh`.
    pub(super) fn countries(&self, ui: &Arc<Ui>, id: &str, refresh: bool) -> Result<Vec<Country>, Reply> {
        let Some((p, a)) = self.proton.as_ref().filter(|_| self.list != Some(proton::CATALOGUE)) else {
            return countries(ui, id, refresh);
        };
        let Some(session) = a.proton_session.as_ref().filter(|_| self.list.is_some()) else {
            let own = p.configured_countries(a);
            let none = || {
                let text =
                    format!("This {} config doesn't name its country. Leave --country out for its server", p.name());
                Reply::fail(FAILED, text)
            };
            return if own.is_empty() { Err(none()) } else { Ok(own) };
        };
        if refresh {
            let read = proton_directory::read_again(ui.store(), p);
            if !ui.store().current_accounts().get(p.id()).is_some_and(|a| proton::session(a).is_some()) {
                let text = format!("Proton ended the sign-in for its server list. Sign in again: {}", list_sign_in(id));
                return Err(Reply::fail(FAILED, text));
            }
            if read.is_err() {
                let old = if p.direct_countries(a).is_some() { " The one from before is still used." } else { "" };
                return Err(Reply::fail(FAILED, format!("Proton's server list couldn't be read again.{old}")));
            }
        }
        until(WAIT, || p.direct_countries(a).is_some() || proton_directory::failed(&session.uid));
        let here = p.direct_countries(a).map(|all| all.to_vec());
        here.ok_or_else(|| {
            let how = format!("Read it again: unbraid provider refresh {id}");
            Reply::fail(FAILED, format!("Proton's server list isn't available right now. {how}"))
        })
    }
}

/// The command that signs provider `id`'s account in to Proton, for its own server list.
fn list_sign_in(id: &str) -> String {
    format!("unbraid provider sign-in {id} --field username=NAME --stdin password")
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
        .find(|(k, label)| {
            let k = k.unwrap_or(nord::STANDARD);
            k == w || k == format!("legacy_{w}") || key_of(label) == w
        })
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

/// The NetBird exit node `key` names. A running NetBird lists every one there is; before that, a network ID is taken as
/// typed.
fn nb_node(ui: &Arc<Ui>, key: &str) -> Result<Target, Reply> {
    let (s, v) = (ui.store().current(), ui.vpn().borrow().clone());
    if !s.home.netbird_ready() {
        return Err(Reply::fail(FAILED, "Sign in to NetBird first: unbraid netbird sign-in"));
    }
    if nb_login_refused(&s.home, v.nb.as_ref()) {
        let text = "NetBird's server refused this computer. Sign in again: unbraid netbird sign-in";
        return Err(Reply::fail(FAILED, text));
    }
    let nodes = netbird::known(ui).map(|n| n.exit_nodes).unwrap_or_default();
    match netbird::find_exit(&nodes, key)? {
        Some(n) => Ok(Target::NbNode { id: n.id.clone(), name: n.label().into() }),
        None if !v.nb.as_ref().is_some_and(|n| n.running()) && picker::valid_nb_exit(key) => {
            Ok(Target::NbNode { id: key.into(), name: key.into() })
        }
        None => Err(Reply::fail(NOT_FOUND, format!("No exit node {key} (unbraid netbird status)"))),
    }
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
    if let Some(key) = &p.netbird_exit {
        return nb_node(ui, key);
    }
    let Some(id) = &p.provider else {
        return Err(Reply::fail(USAGE, "Name a place: --provider, --own, --tailscale-exit or --netbird-exit"));
    };
    let (pr, account) = signed_in(ui, id)?;
    let nord = pr.id() == "nord";
    if !nord && p.group.is_some() {
        return Err(Reply::fail(USAGE, "--group is NordVPN's"));
    }
    let source = Source::of(pr, &account, p.list.as_deref())?;
    let group = p.group.as_deref().map(nord_group).transpose()?.flatten().or_else(|| source.group.clone());
    let protocol = p.protocol.as_deref().map(|w| self::protocol(pr, w)).transpose()?.flatten();
    let at = |l: Location| Location { group: group.clone(), protocol: protocol.clone(), ..l };
    let Some(cw) = &p.country else { return Ok(Target::Loc(at(Location::of(pr.id())))) };
    let list = source.countries(ui, pr.id(), false)?;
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

    /// A server type goes by its label or by the key the JSON has, the standard one's too.
    #[test]
    fn server_types_by_label_or_key() {
        let is = |word: &str| nord_group(word).ok().unwrap();
        assert_eq!([None, None], ["standard", "legacy_standard"].map(is));
        assert_eq!(
            ["Double VPN", "double-vpn", "legacy_double_vpn"].map(is),
            [(); 3].map(|_| Some("legacy_double_vpn".into()))
        );
        assert_eq!(USAGE, nord_group("other").unwrap_err().code);
    }

    /// Proton's places name the list they come from: the config's server, gluetun's list once it is on, or Proton's own.
    /// Without --list it is the one the picker opens on, and an account saved before there was a choice goes on as it did.
    #[test]
    fn protons_places_come_from_a_list() {
        use crate::cli::serve::tests::ask;
        use crate::providers::proton::tests::{conf, legacy, row, signed, with_uid};
        use crate::providers::proton_auth::tests::{self as fake, Proton};
        use crate::ui::tests::{base, world};
        use proton::{CATALOGUE, CONFIGURED, DIRECT, PROTON};
        let file = conf("1.1.1.1:51820", "DE#1");
        let nl = fake::logical("NL#1", 0, &[fake::peer("one", "8.8.8.8", fake::KEY_A, "nl-1.invalid")]);
        let answers = Proton::new(&[("/vpn/v2", fake::PLAN), (fake::LOGICALS, &fake::listed(&[nl]))]);
        answers.serve(|| proton_directory::load(&PROTON, &fake::session("place"))).unwrap();
        let at = |blob: &str, country: Option<&str>, list: Option<&str>| {
            let w = world(base(), &[("proton", blob)]);
            until(Duration::from_secs(5), || *w.ui.catalogs_read.borrow());
            let norway = crate::catalog::countries(&[row("Norway", "NO#1", "1.1.1.2")]);
            w.ui.countries.send_modify(|c| {
                c.insert("proton".into(), norway);
            });
            let p = Place {
                provider: Some("proton".into()),
                country: country.map(String::from),
                list: list.map(String::from),
                ..Place::default()
            };
            match place(&w.ui, &p) {
                Ok(Target::Loc(l)) => Ok((l.group.clone().unwrap_or_default(), l.country_code.unwrap_or_default())),
                Ok(_) => panic!("not a provider's place"),
                Err(r) => Err((r.code, r.text)),
            }
        };
        let is = |list: &str, code: &str| Ok((list.to_string(), code.to_string()));
        let config = signed(&PROTON, &file, false);
        assert_eq!(is(CONFIGURED, ""), at(&config, None, None));
        assert_eq!(is(CONFIGURED, "DE"), at(&config, Some("de"), Some("config")));
        assert_eq!(NOT_FOUND, at(&config, Some("NO"), None).unwrap_err().0);
        for (list, how) in
            [("proton", "provider sign-in proton --field username="), ("third-party", "set proton third-party-list on")]
        {
            let (code, text) = at(&config, None, Some(list)).unwrap_err();
            assert!(code == FAILED && text.contains(how), "{text}");
        }
        let both = with_uid(&signed(&PROTON, &file, true), "place");
        assert_eq!(is(DIRECT, "NL"), at(&both, Some("Netherlands"), None));
        assert_eq!(is(CATALOGUE, "NO"), at(&both, Some("NO"), Some("third-party")));
        assert_eq!(is(CONFIGURED, ""), at(&both, None, Some("config")));
        assert_eq!(
            (USAGE, "No list mine: proton, third-party or config".into()),
            at(&both, None, Some("mine")).unwrap_err()
        );
        assert_eq!([is("", ""), is("", "NO")], [None, Some("NO")].map(|c| at(&legacy(), c, None)));

        let w = world(base(), &[("nord", "{}"), ("proton", &both)]);
        let locations = |provider: &str, list: &str| {
            ask(
                &w,
                Cmd::Locations(LocationsArgs {
                    provider: provider.into(),
                    country: None,
                    servers: false,
                    group: None,
                    list: Some(list.into()),
                    refresh: false,
                }),
            )
        };
        let refused = locations("nord", "proton");
        assert_eq!((USAGE, "--list is Proton VPN's"), (refused.code, refused.text.as_str()));
        assert_eq!("NL", locations("proton", "proton").data[0]["code"]);
        assert_eq!("DE", locations("proton", "config").data[0]["code"]);
    }

    /// A list that couldn't be read again is a failure that says so, also while the one from before is still used, and so
    /// is a sign-in to Proton that ended.
    #[test]
    fn protons_list_that_cannot_be_read_again_is_told() {
        use crate::providers::proton::tests::{conf, signed, with_uid};
        use crate::providers::proton_auth::tests::{self as fake, Proton};
        use crate::ui::tests::{base, world};
        use proton::PROTON;
        let blob = with_uid(&signed(&PROTON, &conf("1.1.1.1:51820", "DE#1"), false), "again");
        let w = world(base(), &[("proton", &blob)]);
        let nl = fake::logical("NL#1", 0, &[fake::peer("one", "8.8.8.8", fake::KEY_A, "nl-1.invalid")]);
        let read = |status: u16| {
            let p = Proton::new(&[(fake::LOGICALS, &fake::listed(std::slice::from_ref(&nl)))]);
            p.answer("/vpn/v2", status, fake::PLAN);
            p.answer("/auth/v4/refresh", 422, r#"{"Code":10013}"#);
            let source = Source::of(&PROTON, &blob, None).ok().unwrap();
            p.serve(|| source.countries(&w.ui, "proton", true)).map(|all| all.len()).map_err(|r| (r.code, r.text))
        };
        let failed = |text: &str| Err((FAILED, text.to_string()));
        assert_eq!(failed("Proton's server list couldn't be read again."), read(503));
        let source = Source::of(&PROTON, &blob, None).ok().unwrap();
        let told = source.countries(&w.ui, "proton", false).unwrap_err().text;
        assert!(told.ends_with("isn't available right now. Read it again: unbraid provider refresh proton"), "{told}");
        assert_eq!(Ok(1), read(200));
        assert_eq!(
            failed("Proton's server list couldn't be read again. The one from before is still used."),
            read(503)
        );
        let ended = read(401).unwrap_err().1;
        assert!(ended.starts_with("Proton ended the sign-in for its server list. Sign in again: unbraid"), "{ended}");
    }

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
