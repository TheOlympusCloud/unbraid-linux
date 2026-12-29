//! `unbraid favorite`: the places listed first in the picker.

use super::place::{Target, place};
use super::serve::table;
use super::*;
use crate::model::Location;
use crate::providers::proton;
use crate::ui::{Ui, picker};
use serde_json::json;
use std::sync::Arc;

#[derive(Subcommand, Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(rename_all = "kebab-case")]
pub enum FavoriteCmd {
    List,
    Add {
        #[command(flatten)]
        place: Place,
    },
    Remove {
        #[command(flatten)]
        place: Place,
    },
}

pub(super) fn favorite(ui: &Arc<Ui>, c: &FavoriteCmd) -> Reply {
    let s = ui.store().current();
    let (p, add) = match c {
        FavoriteCmd::List => {
            let list = |f: &Location| proton::list_name(f).unwrap_or_default().to_string();
            // A NordVPN server's type: --group finds it again. One saved without it says nothing.
            let kind = |f: &Location| {
                let nord = f.provider == "nord" && f.pinned.is_some() && f.group.is_some();
                nord.then(|| picker::group_label(picker::opening(Some(f)).0.as_deref()))
            };
            let row = |f: &Location| {
                vec![
                    providers::short(&f.provider),
                    f.code(),
                    f.label(),
                    kind(f).unwrap_or_default().to_string(),
                    list(f),
                ]
            };
            let rows: Vec<Vec<String>> = s.favorites.iter().map(row).collect();
            let data: Vec<Value> = s
                .favorites
                .iter()
                .map(|f| json!({ "provider": f.provider, "country_code": f.country_code, "label": f.label(), "group": kind(f).and(f.group.as_ref()), "list": proton::list_name(f) }))
                .collect();
            return Reply::ok(table(&["PROVIDER", "CODE", "PLACE", "TYPE", "LIST"], &rows)).with(json!(data));
        }
        FavoriteCmd::Add { place } => (place, true),
        FavoriteCmd::Remove { place } => (place, false),
    };
    if p.provider.is_none() {
        return Reply::fail(USAGE, "A favourite is a provider's place: --provider");
    }
    let l = match place(ui, p) {
        Ok(Target::Loc(l)) => l,
        Ok(_) => return Reply::fail(USAGE, "A favourite is a provider's place: --provider"),
        Err(e) => return e,
    };
    let starred = s.favorites.iter().any(|f| f.is_favorite(&l));
    if !starred && !add {
        return Reply::fail(
            NOT_FOUND,
            "No such favourite (unbraid favorite list; a NordVPN server's type goes in --group)",
        );
    }
    if starred != add {
        ui.toggle_favorite(&l);
    }
    Reply::ok("")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cli::serve::tests::{ask, at, nord};
    use crate::http::fake;
    use crate::model::{Server, Setup};
    use crate::ui::tests::base;

    /// A NordVPN server's favourite is of one type: the list says which, and removing it under another says it isn't
    /// there. One saved without its type is found under any.
    #[test]
    fn a_nord_servers_type_is_part_of_its_favourite() {
        let saved = |group: Option<&str>| Location {
            pinned: Some(Server { name: "DE #1".into(), host: "de1.nordvpn.com".into(), ..Server::default() }),
            group: group.map(String::from),
            ..Location::country("nord", 81, "DE", "Germany")
        };
        let remove = |w: &_, group: Option<&str>| {
            let place = Place { server: Some("DE #1".into()), group: group.map(String::from), ..at("DE") };
            let answer = |_: &str| {
                let key = r#"[{"identifier":"wireguard_udp","metadata":[{"name":"public_key","value":"5p4RkybdRU5uaDi90eu4KZPTFif0lKCg4Qp6t1c4F30="}]}]"#;
                (
                    200,
                    format!(
                        r#"[{{"name":"DE #1","hostname":"de1.nordvpn.com","station":"203.0.113.1","technologies":{key}}}]"#
                    ),
                )
            };
            fake::answering(answer, || ask(w, Cmd::Favorite(FavoriteCmd::Remove { place })))
        };
        for (group, found, word) in
            [("legacy_p2p", Some("p2p"), "P2P"), ("legacy_double_vpn", Some("double-vpn"), "Double VPN")]
        {
            let w = nord(Setup { favorites: vec![saved(Some(group))], ..base() });
            let list = ask(&w, Cmd::Favorite(FavoriteCmd::List));
            assert!(list.text.contains(word) && list.data[0]["group"] == group, "{}", list.text);
            let r = remove(&w, None);
            assert!(r.code == NOT_FOUND && r.text.contains("--group"), "{}", r.text);
            assert_eq!(OK, remove(&w, found).code);
            assert!(w.setup().favorites.is_empty());
        }
        let w = nord(Setup { favorites: vec![saved(None)], ..base() });
        assert_eq!(OK, remove(&w, Some("p2p")).code);
        assert!(w.setup().favorites.is_empty());
    }
}
