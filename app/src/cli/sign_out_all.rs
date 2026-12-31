//! `unbraid sign-out-all`: back to the first run.

use super::serve::signed_out;
use super::*;
use crate::ts_login;
use crate::ui::{TAILSCALE_LEFT, Ui, not_stopped};
use std::sync::Arc;

pub(super) fn sign_out_all(ui: &Arc<Ui>, yes: bool) -> Reply {
    if !yes {
        return Reply::fail(ASK, "This signs out of every provider, Tailscale and NetBird: again with --yes");
    }
    let store = ui.store().clone();
    let providers: Vec<String> = store.current_accounts().into_keys().collect();
    // What the last try left in the notice: said anew if this one fails too. With no tailnet left to leave, what it says of
    // the last one stands.
    if ts_login::joined(*store.ts_node.borrow()) {
        ui.unwarn(TAILSCALE_LEFT);
    }
    ui.unwarn(&not_stopped("sign out"));
    let work = ui.sign_out_all();
    // Tailscale's setting stays, so it says nothing of how far this is.
    signed_out(ui, &providers, || work.is_finished() && store.current_accounts().is_empty())
}
