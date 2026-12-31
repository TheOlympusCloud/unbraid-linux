//! `unbraid report`: what to paste into a bug report ([`crate::report`]).

use super::Reply;
use crate::ui::Ui;
use serde_json::json;
use std::sync::Arc;

pub(super) fn report(ui: &Arc<Ui>) -> Reply {
    let text = crate::report::text(ui);
    Reply::ok(&text).with(json!({ "report": text }))
}

#[cfg(test)]
mod tests {
    use crate::cli::serve::tests::{ask, nord};
    use crate::cli::{Cmd, OK};
    use crate::model::{FortiProfile, Location, OwnServer, Route};
    use crate::ui::tests::base;

    /// The report of the running unbraid: its routes in order, and nothing the user typed.
    #[test]
    fn the_running_unbraids_report() {
        let w = nord(base());
        let forti = FortiProfile {
            name: "Secret office".into(),
            gateway: "vpn.secret.example:10443".into(),
            username: "secret-user".into(),
            password: "secret-pass".into(),
            ..FortiProfile::default()
        };
        w.ui.store().edit(|s| {
            let mut s = s.clone();
            s.servers.push(OwnServer {
                id: "s9".into(),
                wg: None,
                ovpn: None,
                ss: None,
                forti: Some(forti.clone()),
                socks5: None,
                keyless: false,
            });
            s.routes.push(Route { forti: Some(forti.clone()), ..Route::new("office", Location::of("nord")) });
            s
        });
        let r = ask(&w, Cmd::Report);
        assert_eq!((OK, r.text.as_str()), (r.code, r.data["report"].as_str().unwrap()));
        let n = w.setup().routes.len();
        let app = format!("unbraid report\nApp: {}\n", crate::updates::INSTALLED);
        assert!(r.text.starts_with(&app) && r.text.contains("VPN: off"), "{}", r.text);
        assert!(r.text.contains(&format!("\n{n}. Own FortiGate, n/a, unused, 0 apps")), "{}", r.text);
        assert!(!r.text.to_lowercase().contains("secret"), "{}", r.text);
    }
}
