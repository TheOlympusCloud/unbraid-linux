//! `unbraid settings`: the local network, starting at login, the tray, the window, the theme and checking for updates.

use super::serve::{on_off, table};
use super::*;
use crate::autostart::Autostart;
use crate::desktop_settings as ds;
use crate::ui::{Ui, settings as logic};
use serde_json::json;
use std::sync::Arc;

#[derive(ValueEnum, Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum Theme {
    System,
    Dark,
    Light,
}

#[derive(Subcommand, Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(rename_all = "kebab-case")]
pub enum SettingsCmd {
    /// Every setting below
    Show,
    /// Printers, casting and NAS on the local network stay reachable outside the VPN
    Lan { switch: Switch },
    /// While Direct is the default, ping goes out over your normal connection even with an app on a VPN (off: refused)
    DirectPing { switch: Switch },
    /// Start unbraid when you log in
    StartAtLogin { switch: Switch },
    /// Connect when started at login
    ConnectAtLogin { switch: Switch },
    /// Start in the tray (or hidden) at login
    StartMinimised { switch: Switch },
    /// Closing the window keeps unbraid in the tray
    CloseToTray { switch: Switch },
    /// Reopen the window where it was
    RememberWindow { switch: Switch },
    /// The window's theme
    Theme { theme: Theme },
    /// Ask GitHub about once a day whether a newer unbraid is out, and tell you when one is
    Updates { switch: Switch },
}

pub(super) fn settings(ui: &Arc<Ui>, c: &SettingsCmd) -> Reply {
    let login = |on: bool, connect: Option<bool>, minimised: Option<bool>| match Autostart::user()
        .set(on, connect, minimised)
    {
        Ok(()) => Reply::ok(""),
        Err(e) => Reply::fail(FAILED, format!("Couldn't change starting at login: {e}")),
    };
    match c {
        SettingsCmd::Show => {
            let s = ui.store().current();
            let a = Autostart::user();
            let theme = match *ds::theme().borrow() {
                ds::Theme::System => "system",
                ds::Theme::Dark => "dark",
                ds::Theme::Light => "light",
            };
            let (close, remember) = (*ds::close_to_tray().borrow(), *ds::remember_window().borrow());
            let updates = ui.store().updates.state().enabled;
            let rows = vec![
                vec!["lan".into(), on_off(s.prefs.lan).into()],
                vec!["direct-ping".into(), on_off(s.prefs.direct_ping).into()],
                vec!["start-at-login".into(), on_off(a.enabled()).into()],
                vec!["connect-at-login".into(), on_off(a.connects()).into()],
                vec!["start-minimised".into(), on_off(a.minimised()).into()],
                vec!["close-to-tray".into(), on_off(close).into()],
                vec!["remember-window".into(), on_off(remember).into()],
                vec!["theme".into(), theme.into()],
                vec!["updates".into(), on_off(updates).into()],
                vec!["statistics".into(), on_off(s.prefs.stats).into()],
            ];
            Reply::ok(table(&["SETTING", "VALUE"], &rows)).with(json!({
                "lan": s.prefs.lan, "direct_ping": s.prefs.direct_ping, "start_at_login": a.enabled(), "connect_at_login": a.connects(), "start_minimised": a.minimised(),
                "close_to_tray": close, "remember_window": remember, "theme": theme, "updates": updates, "statistics": s.prefs.stats,
            }))
        }
        SettingsCmd::Lan { switch } => {
            ui.store().edit(|x| logic::set_lan(x, switch.on()));
            Reply::ok("")
        }
        SettingsCmd::DirectPing { switch } => {
            ui.store().edit(|x| logic::set_direct_ping(x, switch.on()));
            Reply::ok("")
        }
        SettingsCmd::StartAtLogin { switch } => login(switch.on(), None, None),
        SettingsCmd::ConnectAtLogin { switch } => login(true, Some(switch.on()), None),
        SettingsCmd::StartMinimised { switch } => login(true, None, Some(switch.on())),
        SettingsCmd::CloseToTray { switch } => {
            ds::set_close_to_tray(switch.on());
            Reply::ok("")
        }
        SettingsCmd::RememberWindow { switch } => {
            ds::set_remember_window(switch.on());
            Reply::ok("")
        }
        SettingsCmd::Theme { theme } => {
            ds::set_theme(match theme {
                Theme::System => ds::Theme::System,
                Theme::Dark => ds::Theme::Dark,
                Theme::Light => ds::Theme::Light,
            });
            crate::window::poke();
            Reply::ok("")
        }
        SettingsCmd::Updates { switch } => {
            ui.store().updates.edit(|u| u.answer(switch.on()));
            Reply::ok("")
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cli::serve::tests::{ask, nord};
    use crate::ui::tests::base;

    /// Ping over the normal connection is off until switched on, and settings show says which.
    #[test]
    fn direct_ping() {
        let w = nord(base());
        assert!(!w.setup().prefs.direct_ping);
        assert_eq!(OK, ask(&w, Cmd::Settings(SettingsCmd::DirectPing { switch: Switch::On })).code);
        assert!(w.setup().prefs.direct_ping);
        assert_eq!(json!(true), ask(&w, Cmd::Settings(SettingsCmd::Show)).data["direct_ping"]);
        assert_eq!(OK, ask(&w, Cmd::Settings(SettingsCmd::DirectPing { switch: Switch::Off })).code);
        assert!(!w.setup().prefs.direct_ping);
    }

    /// Checking for updates is off until switched on, and either answer counts as having been asked.
    #[test]
    fn updates() {
        let w = nord(base());
        let state = || w.ui.store().updates.state();
        let show = || ask(&w, Cmd::Settings(SettingsCmd::Show)).data["updates"].clone();
        assert_eq!((json!(false), false), (show(), state().asked));
        assert_eq!(OK, ask(&w, Cmd::Settings(SettingsCmd::Updates { switch: Switch::On })).code);
        assert_eq!((json!(true), true), (show(), state().asked));
        assert_eq!(OK, ask(&w, Cmd::Settings(SettingsCmd::Updates { switch: Switch::Off })).code);
        assert_eq!((json!(false), true), (show(), state().asked));
    }
}
