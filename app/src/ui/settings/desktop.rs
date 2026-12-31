//! Desktop: starting at login, the window and the theme.

use super::*;

pub(super) fn desktop_page(i: &Inputs) -> Vec<Group> {
    let (on, connects, minimised) = i.login;
    let unless_off = |r: Row| if on { r } else { r.fixed() };
    let minimised_sub = if minimised {
        "Only the tray icon at login; the window opens when you ask"
    } else {
        "The window opens at login too"
    };
    let tray_sub = if i.close_to_tray {
        "The connection stays up; the tray or the launcher brings the window back"
    } else {
        "Closing quits, and the connection ends"
    };
    let theme = |t: Theme, name: &str, sub: String| row(name, sub).act(Act::Theme, name).choice(i.theme == t);
    vec![
        group(
            "At login",
            vec![
                row(format!("Start {APP} when I log in"), "In the background, before your apps go online")
                    .act(Act::Login, "")
                    .switch(on),
                unless_off(
                    row("Connect when it starts", "The routes of the profile in use")
                        .act(Act::Connect, "")
                        .switch(connects),
                ),
                unless_off(row("Start minimised to the tray", minimised_sub).act(Act::Minimised, "").switch(minimised)),
            ],
        ),
        group(
            "Window",
            vec![
                row(format!("Closing the window keeps {APP} in the tray"), tray_sub)
                    .act(Act::CloseToTray, "")
                    .switch(i.close_to_tray),
                row("Remember the window's size and place", "It opens where you left it")
                    .act(Act::RememberWindow, "")
                    .switch(i.remember_window),
            ],
        ),
        Group {
            caption: format!(
                "The tray needs a desktop with a system tray. On GNOME, that's the AppIndicator extension; without one, the launcher's menu and \"{APP} connect\" do its job."
            ),
            ..group(
                "Theme",
                vec![
                    theme(Theme::System, "System", "Follows your desktop's light or dark setting".into()),
                    theme(Theme::Dark, "Dark", format!("{APP}'s own look")),
                    theme(Theme::Light, "Light", "A light ground, the same colours a shade deeper".into()),
                ],
            )
        },
    ]
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ui::settings::tests::{World, titles};

    /// Desktop: login's two choices grey out while it doesn't start at login, and the theme is one of three.
    #[test]
    fn desktop_choices() {
        let v = World::new().at(&["desktop"]).view();
        assert_eq!(("Desktop", "", false), (v.title.as_str(), v.notice.as_str(), v.back));
        let login = &v.groups[0].rows;
        assert_eq!(
            ("Start unbraid when I log in", Act::Login, false),
            (login[0].title.as_str(), login[0].act, login[0].checked)
        );
        assert_eq!(
            (Act::None, End::Toggle, true),
            (login[1].act, login[1].end, login[1].checked),
            "connecting can't change while it doesn't start"
        );
        assert_eq!(["System", "Dark", "Light"], titles(&v.groups[2])[..]);
        assert!(v.groups[2].rows[0].checked && !v.groups[2].rows[2].checked);
        assert_eq!("unbraid's own look", v.groups[2].rows[1].sub);
        let mut w = World::new().at(&["desktop"]);
        w.login = (true, false, false);
        let v = w.view();
        assert_eq!(
            (Act::Connect, "The window opens at login too"),
            (v.groups[0].rows[1].act, v.groups[0].rows[2].sub.as_str())
        );
    }
}
