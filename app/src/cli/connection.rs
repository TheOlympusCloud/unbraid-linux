//! `unbraid connect` and `unbraid status`: starting the connection, and what runs.

use super::serve::{WAIT, until};
use super::*;
use crate::model::Route;
use crate::store::Store;
use crate::ui::{Ui, tour};
use crate::vpn::{Phase, VpnState};
use serde_json::json;
use std::sync::Arc;

/// What a connect still needs, with the command that gives it; none when it can connect.
pub fn unready(store: &Store) -> Option<String> {
    let (s, accounts) = (store.current(), store.current_accounts());
    if let Some(why) = recovery::shut(store) {
        Some(why)
    } else if !tour::welcomed() {
        Some("Go through the welcome first: in the window, or unbraid consent welcome".into())
    } else if !tour::vpn_ok() {
        Some("Agree to how the VPN works first: in the window, or unbraid consent vpn".into())
    } else if accounts.is_empty()
        && !s.routes.iter().any(Route::imported)
        && s.servers.is_empty()
        && !s.home.tailscale
        && !s.home.netbird
    {
        Some("Sign in to a provider or add a server of your own first: unbraid provider sign-in, unbraid server".into())
    } else {
        None
    }
}

pub(super) fn connect(ui: &Arc<Ui>, wait: bool) -> Reply {
    if let Some(why) = unready(ui.store()) {
        return Reply::fail(ASK, why);
    }
    ui.connect();
    if !wait {
        return Reply::ok("");
    }
    let vpn = ui.vpn();
    let done = || {
        let v = vpn.borrow();
        // Connecting with an error: the connection was lost, and this try, once taken up, didn't bring it back.
        v.phase == Phase::On
            || v.error.is_some() && (v.phase != Phase::Connecting || ui.live().asked.borrow().is_none())
    };
    until(Duration::from_secs(1), || vpn.borrow().phase != Phase::Off);
    if !until(WAIT, done) {
        return Reply::fail(FAILED, "Still connecting after a minute");
    }
    let v = vpn.borrow().clone();
    match v.error {
        Some(e) if v.phase != Phase::On => Reply::fail(FAILED, e),
        _ => status(ui),
    }
}

fn phase_name(p: Phase) -> &'static str {
    match p {
        Phase::Off => "off",
        Phase::Connecting => "connecting",
        Phase::On => "on",
        Phase::Paused => "paused",
    }
}

/// The plain `status` line: the phase, what runs, and the error on a line of its own.
pub fn status_line(v: &VpnState, summary: &str) -> String {
    let summary = if summary.is_empty() { String::new() } else { format!(" · {summary}") };
    format!("{}{summary}{}", phase_name(v.phase), v.error.as_ref().map(|e| format!("\n{e}")).unwrap_or_default())
}

/// `status` while unbraid isn't running.
pub fn off() -> Reply {
    Reply::ok("off").with(json!({ "phase": "off", "running": false }))
}

pub(super) fn status(ui: &Arc<Ui>) -> Reply {
    let v = ui.vpn().borrow().clone();
    let summary = ui.live().summary.borrow().clone();
    let s = ui.store().current();
    let routes: Vec<Value> = s
        .active_routes()
        .iter()
        .map(|r| json!({ "id": r.id, "name": r.name(), "via": r.source(), "server": v.servers.get(&r.id).map(|x| &x.name) }))
        .collect();
    let mut line = status_line(&v, &summary);
    // Proxies nothing goes through now, and why.
    for (id, why) in &v.proxies {
        line += &format!("\n{}: {why}", s.route_name(id));
    }
    Reply::ok(recovery::shut(ui.store()).map_or(line.clone(), |why| format!("{line}\n{why}"))).with(json!({
        "running": true,
        "phase": phase_name(v.phase),
        "summary": summary,
        "error": v.error,
        "since": v.since,
        "paused_until": (v.phase == Phase::Paused).then_some(v.paused_until),
        "profile": s.profile,
        "routes": routes,
        "stuck": v.stuck,
        "dropping": v.dropping,
        "stalled": v.stalled,
        "not_answering": v.not_answering,
        "proxies": v.proxies,
        "on_tcp": v.on_tcp,
        "offline": v.offline,
        "tailscale": { "state": v.ts_state, "login_url": v.ts_login_url },
        "netbird": v.nb.as_ref().map(|n| json!({ "state": n.state, "needs_login": n.needs_login })),
        "unreadable": recovery::reason(ui.store()),
        "unsaved": *ui.store().unsaved.borrow(),
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cli::serve::tests::ask;
    use crate::ui::tests::{base, world};

    /// `route list` shows Automatic as it was chosen, so `status` says which of those routes went over to OpenVPN TCP.
    #[test]
    fn status_names_the_routes_on_openvpn_tcp() {
        let w = world(base(), &[]);
        assert_eq!(json!([]), ask(&w, Cmd::Status).data["on_tcp"]);
        w.live.state.send_modify(|v| v.on_tcp = ["nl".to_string()].into());
        assert_eq!(json!(["nl"]), ask(&w, Cmd::Status).data["on_tcp"]);
    }
}
