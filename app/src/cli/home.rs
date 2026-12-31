//! `unbraid home`: the home network through the router's own WireGuard.

use super::*;
use crate::ui::{Ui, settings as logic};
use serde_json::json;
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
    /// Pause the home tunnel on Wi-Fi you trust: home devices are reached directly there
    #[command(subcommand)]
    TrustedWifi(TrustedCmd),
}

#[derive(Subcommand, Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(rename_all = "kebab-case")]
pub enum TrustedCmd {
    /// Whether it is on, whether the tunnel is paused now, and the Wi-Fi you trust
    List,
    /// Pause on trusted Wi-Fi
    On,
    /// Never pause; the list is kept
    Off,
    /// Trust a Wi-Fi: this name, exactly, or the one you're on. WPA2 or newer must protect it
    Add { name: Option<String> },
    /// Stop trusting a Wi-Fi
    Remove { name: String },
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
        HomeCmd::TrustedWifi(c) => trusted(ui, c),
    }
}

fn trusted(ui: &Arc<Ui>, c: &TrustedCmd) -> Reply {
    let home = ui.store().current().home;
    let now = ui.live().network.borrow().clone();
    match c {
        TrustedCmd::List => {
            let paused = ui.live().home_paused.borrow().clone();
            let (state, _) = logic::trusted_wifi(&home, ui.vpn().borrow().phase, &now, paused.as_deref());
            let text = std::iter::once(&state).chain(&home.trusted_wifi).cloned().collect::<Vec<_>>().join("\n");
            Reply::ok(text).with(json!({ "on": home.pause_on_wifi, "paused_on": paused, "trusted": home.trusted_wifi }))
        }
        _ if home.wg.is_none() => {
            Reply::fail(FAILED, "Set up the home WireGuard tunnel first (unbraid home import FILE)")
        }
        TrustedCmd::On | TrustedCmd::Off => {
            ui.store().edit(|s| logic::set_pause_on_wifi(s, *c == TrustedCmd::On));
            Reply::ok("")
        }
        TrustedCmd::Add { name } => {
            let name = match name.as_deref().map_or_else(|| now.wifi(), Ok) {
                Ok(name) => name,
                Err(why) => return Reply::fail(FAILED, format!("{why}: give the name of the Wi-Fi to trust")),
            };
            let mut said = Ok(());
            ui.store().edit(|s| {
                logic::trust_wifi(s, name).unwrap_or_else(|why| {
                    said = Err(why);
                    s.clone()
                })
            });
            if let Err(why) = said {
                return Reply::fail(FAILED, why);
            }
            Reply::ok(if home.pause_on_wifi {
                ""
            } else {
                "Not used until you turn it on: unbraid home trusted-wifi on"
            })
        }
        TrustedCmd::Remove { name } if !home.trusted_wifi.contains(name) => {
            Reply::fail(NOT_FOUND, format!("{name} isn't a trusted Wi-Fi (unbraid home trusted-wifi list)"))
        }
        TrustedCmd::Remove { name } => {
            ui.store().edit(|s| logic::distrust_wifi(s, name));
            Reply::ok("")
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cli::serve::tests::{ask, nord};
    use crate::model::{MAX_WIFI_RULES, Setup, WIFI};
    use crate::networks::{Net, Status};
    use crate::ui::tests::base;

    /// The trusted Wi-Fi as Settings has it: only with a home tunnel, the network in use by itself when it can be.
    #[test]
    fn trusted_wifi() {
        let w = nord(base());
        let run = |args: &str| {
            let words = ["unbraid", "home", "trusted-wifi"].into_iter().chain(args.split('|'));
            let r = ask(&w, Cli::try_parse_from(words).unwrap().cmd.unwrap());
            (r.code, r.text)
        };
        let on = |name: Option<&str>, secure| {
            let net = Net { kind: Some(WIFI), name: name.map(String::from), secure, ..Net::default() };
            w.ui.live().network.send_replace(Status { missing: false, net: Some(net) });
        };
        assert_eq!((OK, "Off".into()), run("list"));
        assert!(run("on").1.starts_with("Set up the home WireGuard tunnel first"));
        w.ui.store().edit(|s| {
            let mut s = s.clone();
            s.home.wg = Some(crate::compiler::tests::home_peer());
            s
        });
        assert_eq!((FAILED, "Not on Wi-Fi now: give the name of the Wi-Fi to trust".into()), run("add"));
        assert_eq!((OK, "Not used until you turn it on: unbraid home trusted-wifi on".into()), run("add|Office"));
        assert_eq!((OK, String::new()), run("on"));
        on(Some("Cafe"), false);
        assert!(run("add").1.starts_with("This Wi-Fi isn't protected by WPA2 or newer: give"));
        on(Some("My house"), true);
        assert_eq!((OK, String::new()), run("add"));
        assert_eq!((OK, String::new()), run("add"), "already there");
        assert_eq!((FAILED, crate::auto_switch::WIFI_NAME.into()), run(&format!("add|{}", "x".repeat(33))));
        assert_eq!(vec!["Office", "My house"], w.setup().home.trusted_wifi);
        let trust = |all: Vec<String>| {
            w.ui.store()
                .edit(|s| Setup { home: crate::model::Home { trusted_wifi: all, ..s.home.clone() }, ..s.clone() });
        };
        let two = w.setup().home.trusted_wifi;
        trust((0..MAX_WIFI_RULES).map(|n| format!("n{n}")).collect());
        assert_eq!((FAILED, "unbraid keeps up to 64 Wi-Fi names.".into()), run("add|One more"));
        trust(two);
        assert_eq!(NOT_FOUND, run("remove|Cafe").0);
        assert_eq!((OK, String::new()), run("remove|Office"));
        assert!(run("list").1.ends_with("\nMy house"), "{}", run("list").1);
        assert_eq!((OK, String::new()), run("off"));
        assert_eq!((false, 1), (w.setup().home.pause_on_wifi, w.setup().home.trusted_wifi.len()));
    }
}
