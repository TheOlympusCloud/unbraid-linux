//! `unbraid sign-out-all`: back to the first run.

use super::serve::signed_out;
use super::*;
use crate::ui::Ui;
use std::sync::Arc;

pub(super) fn sign_out_all(ui: &Arc<Ui>, yes: bool) -> Reply {
    if !yes {
        return Reply::fail(ASK, "This signs out of every provider and Tailscale: again with --yes");
    }
    ui.sign_out_all();
    let store = ui.store().clone();
    signed_out(ui, move || store.current_accounts().is_empty() && !store.current().tailscale())
}
