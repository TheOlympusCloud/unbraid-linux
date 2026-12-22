//! VPN behaviour: what happens at login and while unbraid is off.

use super::*;

pub(super) fn behaviour_page(i: &Inputs) -> (Vec<Group>, Vec<Dialog>) {
    let (on, connects, _) = i.login;
    let title = if on {
        format!("Starts at login{}", if connects { " and connects" } else { "" })
    } else {
        "Doesn't start at login".into()
    };
    let at_login = Group {
        caption: format!(
            "Linux has no switch that keeps apps offline whenever {APP} isn't running: before you log in, while paused and if {APP} stops, apps use \
             your normal connection. While {APP} is on, nothing goes around it, and Direct apps use your normal connection."
        ),
        ..group(
            "At login",
            vec![
                row(title, "Set in Desktop, with the tray and the window")
                    .act(Act::Pick, "desktop")
                    .icon(Glyph::Power)
                    .end(End::Chevron),
            ],
        )
    };
    (vec![at_login], vec![])
}
