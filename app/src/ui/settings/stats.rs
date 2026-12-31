//! Statistics: recording them, their size and deleting them.

use super::*;

pub(super) fn stats_page(i: &Inputs) -> (Vec<Group>, Vec<Dialog>) {
    let on = i.setup.prefs.stats;
    let mut rows = vec![
        row("Record usage statistics", "Only on this computer, never uploaded. Turning it off keeps what's saved.")
            .act(Act::Stats, "")
            .icon(Glyph::Stats)
            .switch(on),
    ];
    if on {
        rows.push(
            row(
                "Websites",
                "How much data goes to each website you gave a route of its own. Off, it counts under the app that opened it.",
            )
            .act(Act::StatsSites, "")
            .icon(Glyph::Dns)
            .switch(i.setup.prefs.stats_sites == Some(true)),
        );
    }
    if i.stats_size > 0 {
        rows.push(row(
            "Saved history",
            format!("{:.1} MB · hourly for 9 days, daily for 400 days", i.stats_size as f64 / 1e6),
        ));
        rows.push(
            row("Delete saved history", "Erase everything recorded so far")
                .act(Act::Dialog, "statsDelete")
                .end(End::Delete)
                .danger(),
        );
    }
    let text = format!(
        "All recorded data, sessions and speed tests are erased from this computer. This can't be undone.{}",
        if on { " Recording stays on." } else { "" }
    );
    (
        vec![group("", rows)],
        vec![prompt(
            "statsDelete",
            "Delete statistics?",
            text,
            row("Delete statistics", "").act(Act::DeleteStats, "").danger(),
        )],
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ui::settings::tests::World;

    /// Saved statistics show their size and can be deleted; the stats page says nothing of them before there are any.
    #[test]
    fn stats_history() {
        let mut w = World::new().at(&["stats"]);
        assert_eq!(1, w.view().groups[0].rows.len());
        w.size = 2_345_678;
        let v = w.view();
        assert_eq!("2.3 MB · hourly for 9 days, daily for 400 days", v.groups[0].rows[1].sub);
        assert_eq!(
            (Act::Dialog, "statsDelete", End::Delete),
            (v.groups[0].rows[2].act, v.groups[0].rows[2].arg.as_str(), v.groups[0].rows[2].end)
        );
    }
}
