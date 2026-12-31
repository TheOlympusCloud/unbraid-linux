//! `unbraid locations`: a provider's countries, cities and servers.

use super::place::{Source, nord_group, same, signed_in};
use super::serve::table;
use super::*;
use crate::model::Location;
use crate::providers::nord::DEDICATED_IP;
use crate::ui::{Ui, picker};
use serde_json::json;
use std::sync::Arc;

#[derive(Args, Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct LocationsArgs {
    /// The provider (unbraid provider list)
    pub provider: String,
    /// Only this country, with its cities
    #[arg(long)]
    pub country: Option<String>,
    /// The country's servers too, least loaded first and those with a problem last (asks the provider)
    #[arg(long, requires = "country")]
    pub servers: bool,
    /// NordVPN: only places with this server type (p2p, dedicated-ip, double-vpn, onion)
    #[arg(long)]
    pub group: Option<String>,
    /// Proton VPN: which list: proton (its own), third-party (gluetun's) or config (the country your config names)
    #[arg(long)]
    #[serde(default)]
    pub list: Option<String>,
    /// Read the provider's list again first
    #[arg(long)]
    pub refresh: bool,
}

pub(super) fn locations(ui: &Arc<Ui>, a: &LocationsArgs) -> Reply {
    let (p, account) = match signed_in(ui, &a.provider) {
        Ok(x) => x,
        Err(e) => return e,
    };
    let source = Source::of(p, &account, a.list.as_deref());
    let read = source.and_then(|s| s.countries(ui, p.id(), a.refresh).map(|list| (list, s.group)));
    let (mut list, mut group) = match read {
        Ok(x) => x,
        Err(e) => return e,
    };
    if let Some(g) = &a.group {
        let nord = match nord_group(g) {
            Ok(Some(g)) if p.id() == "nord" => g,
            Ok(_) => return Reply::fail(USAGE, "--group is NordVPN's: p2p, dedicated-ip, double-vpn or onion"),
            Err(e) => return e,
        };
        let Some(places) = ui.rt().block_on(ui.nord_group_places(&nord, None)) else {
            return Reply::fail(FAILED, "Couldn't read which countries have that server type");
        };
        if nord == DEDICATED_IP && places.hosts.is_empty() {
            return Reply::fail(FAILED, "No Dedicated IP is available for this account");
        }
        list = places.countries(&list);
        if list.is_empty() {
            return Reply::fail(FAILED, format!("No country offers {} right now", picker::group_label(Some(&nord))));
        }
        group = Some(nord);
    }
    if list.is_empty() {
        return Reply::fail(FAILED, format!("{} lists no countries: unbraid provider refresh {}", p.name(), p.id()));
    }
    let Some(cw) = &a.country else {
        let rows: Vec<Vec<String>> = list
            .iter()
            .map(|c| {
                vec![
                    c.code.clone(),
                    c.name.clone(),
                    c.cities.iter().map(|t| t.name.as_str()).collect::<Vec<_>>().join(", "),
                ]
            })
            .collect();
        let data: Vec<Value> = list
            .iter()
            .map(|c| json!({ "code": c.code, "name": c.name, "servers": c.server_count, "cities": c.cities.iter().map(|t| &t.name).collect::<Vec<_>>() }))
            .collect();
        return Reply::ok(table(&["CODE", "COUNTRY", "CITIES"], &rows)).with(json!(data));
    };
    let Some(c) = list.iter().find(|c| same(&c.code, cw) || same(&c.name, cw)) else {
        return Reply::fail(NOT_FOUND, format!("{} has no country {cw}", p.name()));
    };
    let mut text = format!(
        "{} {}\nCities: {}",
        c.code,
        c.name,
        c.cities.iter().map(|t| t.name.as_str()).collect::<Vec<_>>().join(", ")
    );
    let mut data =
        json!({ "code": c.code, "name": c.name, "cities": c.cities.iter().map(|t| &t.name).collect::<Vec<_>>() });
    if a.servers {
        let at = Location { group, ..Location::country(p.id(), c.id, &c.code, &c.name) };
        let list = match picker::servers(&at, Some(&account)) {
            Ok(list) => list,
            Err(why) => return Reply::fail(FAILED, why),
        };
        let rows: Vec<Vec<String>> = list
            .iter()
            .map(|v| {
                let load = if v.load >= 0 { format!("{}%", v.load) } else { String::new() };
                vec![v.name.clone(), v.city.clone(), load, v.note.text.clone()]
            })
            .collect();
        text = format!("{text}\n{}", table(&["SERVER", "CITY", "LOAD", "NOTE"], &rows));
        data["servers"] = json!(
            list.iter()
                .map(|v| json!({ "name": v.name, "city": v.city, "load": (v.load >= 0).then_some(v.load), "note": v.note.text }))
                .collect::<Vec<_>>()
        );
    }
    Reply::ok(text).with(data)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cli::serve::tests::{ask, nord};
    use crate::http::fake;
    use crate::ui::tests::base;

    /// --servers asks for the server type of --group, not for standard ones.
    #[test]
    fn a_countrys_servers_are_of_the_type_asked_for() {
        let w = nord(base());
        let answer = |url: &str, _: &str| {
            let ok = url.contains("/servers/recommendations") && url.contains("legacy_double_vpn");
            let name = if ok { "Double" } else { "Standard" };
            let at = r#""locations":[{"country":{"code":"DE","city":{"name":"Berlin"}}}]"#;
            (200, format!(r#"[{{"name":"{name}","hostname":"de1.nordvpn.com","station":"203.0.113.1",{at}}}]"#))
        };
        let r = fake::elsewhere("https://api.nordvpn.com", answer, || {
            ask(
                &w,
                Cmd::Locations(LocationsArgs {
                    provider: "nord".into(),
                    country: Some("DE".into()),
                    servers: true,
                    group: Some("double-vpn".into()),
                    list: None,
                    refresh: false,
                }),
            )
        });
        assert_eq!("Double", r.data["servers"][0]["name"], "{}", r.text);
    }
}
