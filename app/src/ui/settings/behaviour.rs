//! VPN behaviour: what happens at login and while unbraid is off.

use super::*;

const DIRECT_PING: &str = "Ping over your normal connection";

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
    let ping = i.setup.prefs.direct_ping;
    let (sub, caption) = if ping {
        (
            "When Direct is the default, ping goes out on your normal connection",
            "If an app on a VPN pings (some games do), the server sees your real address, and a name it pings is looked up \
             outside the VPN.",
        )
    } else {
        (
            "Off · when Direct is the default and an app is on a VPN, ping to the internet is refused",
            "Your router and home devices still answer.",
        )
    };
    let ping = Group {
        caption: caption.into(),
        ..group("Ping", vec![row(DIRECT_PING, sub).act(Act::DirectPing, "").icon(Glyph::Routes).switch(ping)])
    };
    (vec![at_login, ping], vec![])
}

pub fn set_direct_ping(s: &Setup, on: bool) -> Setup {
    let mut s = s.clone();
    s.prefs.direct_ping = on;
    s
}

#[cfg(test)]
mod tests {
    use crate::ui::settings::tests::World;
    use crate::ui::settings::{Act, End};

    /// Ping over the normal connection: off by default, and either way the row says what it means.
    #[test]
    fn ping_says_what_it_does() {
        let mut w = World::new().at(&["behaviour"]);
        let row = w.view().groups[1].rows[0].clone();
        assert_eq!(
            ("Ping over your normal connection", Act::DirectPing, End::Toggle, false),
            (row.title.as_str(), row.act, row.end, row.checked)
        );
        assert!(row.sub.starts_with("Off · when Direct is the default"), "{}", row.sub);
        w.setup.prefs.direct_ping = true;
        let ping = w.view().groups[1].clone();
        assert!(ping.rows[0].checked && ping.caption.contains("the server sees your real address"), "{}", ping.caption);
    }
}
