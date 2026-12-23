//! `unbraid sign-out-all`: back to the first run.

use super::serve::signed_out;
use super::*;
use crate::ui::Ui;
use std::sync::Arc;

pub(super) fn sign_out_all(ui: &Arc<Ui>, yes: bool) -> Reply {
    if !yes {
        return Reply::fail(ASK, "This signs out of every provider and Tailscale: again with --yes");
    }
    let store = ui.store().clone();
    let providers: Vec<String> = store.current_accounts().into_keys().collect();
    ui.sign_out_all();
    signed_out(ui, &providers, move || store.current_accounts().is_empty() && !store.current().tailscale())
}
