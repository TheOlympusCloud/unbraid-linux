//! `unbraid favorite`: the places listed first in the picker.

use super::place::{Target, place};
use super::serve::table;
use super::*;
use crate::model::Location;
use crate::providers::proton;
use crate::ui::Ui;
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
            let rows: Vec<Vec<String>> =
                s.favorites.iter().map(|f| vec![providers::short(&f.provider), f.code(), f.label(), list(f)]).collect();
            let data: Vec<Value> = s
                .favorites
                .iter()
                .map(|f| json!({ "provider": f.provider, "country_code": f.country_code, "label": f.label(), "list": proton::list_name(f) }))
                .collect();
            return Reply::ok(table(&["PROVIDER", "CODE", "PLACE", "LIST"], &rows)).with(json!(data));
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
    let starred = s.favorites.iter().any(|f| f.fav_key() == l.fav_key());
    if starred != add {
        ui.toggle_favorite(&l);
    }
    Reply::ok("")
}
