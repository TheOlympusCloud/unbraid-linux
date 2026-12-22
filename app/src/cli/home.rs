//! `unbraid home`: the home network through the router's own WireGuard.

use super::*;
use crate::ui::{Ui, settings as logic};
use std::sync::Arc;

#[derive(Subcommand, Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(rename_all = "kebab-case")]
pub enum HomeCmd {
    /// Reach your home network through your router's WireGuard: its .conf file
    Import {
        file: PathBuf,
        #[arg(skip)]
        text: String,
    },
    /// Stop using the home WireGuard tunnel
    Remove,
}

pub(super) fn home(ui: &Arc<Ui>, c: &HomeCmd) -> Reply {
    match c {
        HomeCmd::Import { text, .. } => match ui.import_home_wire_guard(text) {
            None => Reply::ok(""),
            Some(e) => Reply::fail(FAILED, e),
        },
        HomeCmd::Remove => {
            ui.store().edit(logic::remove_home_wg);
            Reply::ok("")
        }
    }
}
