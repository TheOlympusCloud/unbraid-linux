//! `unbraid consent`: what unbraid asks you to agree to.

use super::*;
use crate::ui::{Ui, settings as logic, tour};
use serde_json::json;
use std::sync::Arc;

#[derive(Subcommand, Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(rename_all = "kebab-case")]
pub enum ConsentCmd {
    /// What each asks, and whether you agreed
    Show,
    /// The welcome is done
    Welcome,
    /// Agree to how the VPN works: needed before connecting
    Vpn,
    /// Agree to unbraid reading your installed apps: needed to route them
    Apps,
}

/// The window's disclosures, word for word (`ui/disclosures.slint`).
pub const VPN_DISCLOSURE: [&str; 5] = [
    "unbraid creates a VPN on this computer to route each app through the route you chose.",
    "Traffic goes through the routes you chose: VPN providers, your own servers, Tailscale or NetBird.",
    "Apps set to Direct and your local network use your normal connection.",
    "unbraid has no servers and collects nothing.",
    "Apps use your normal connection whenever unbraid is off: before you log in, while paused and if it stops.",
];
pub const APPS_DISCLOSURE: [&str; 3] = [
    "unbraid reads the list of installed apps, only on this computer.",
    "It needs the list to let you give each app its own route.",
    "The list never leaves this computer and is not uploaded.",
];

pub(super) fn consent(ui: &Arc<Ui>, c: &ConsentCmd) -> Reply {
    match c {
        ConsentCmd::Show => {
            let (w, v, a) = (tour::welcomed(), tour::vpn_ok(), *ui.disclosed.borrow());
            let mark = |on: bool| if on { "agreed" } else { "not yet" };
            let text = format!(
                "Welcome: {}\nHow the VPN works: {}\n  {}\nYour installed apps: {}\n  {}\nPrivacy policy: {}",
                if w { "done" } else { "not yet" },
                mark(v),
                VPN_DISCLOSURE.join("\n  "),
                mark(a),
                APPS_DISCLOSURE.join("\n  "),
                logic::PRIVACY
            );
            Reply::ok(text).with(json!({ "welcome": w, "vpn": v, "apps": a }))
        }
        ConsentCmd::Welcome => {
            if !tour::welcomed() {
                tour::welcome_seen(true);
            }
            Reply::ok("")
        }
        ConsentCmd::Vpn => {
            tour::accept_vpn();
            Reply::ok(VPN_DISCLOSURE.join("\n"))
        }
        ConsentCmd::Apps => {
            ui.accept_disclosure();
            Reply::ok(APPS_DISCLOSURE.join("\n"))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The command line shows the disclosures the window shows, word for word.
    #[test]
    fn disclosures_are_the_windows() {
        let slint = include_str!("../../ui/disclosures.slint");
        for line in VPN_DISCLOSURE.iter().chain(&APPS_DISCLOSURE) {
            assert!(slint.contains(&format!("\"{line}\"")), "{line}");
        }
    }
}
