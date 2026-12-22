//! `unbraid stats`: the statistics recorded on this computer.

use super::serve::table;
use super::*;
use crate::stats;
use crate::ui::Ui;
use indexmap::IndexMap;
use serde_json::json;
use std::sync::Arc;

#[derive(Subcommand, Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(rename_all = "kebab-case")]
pub enum StatsCmd {
    /// Data per app and route, from DAYS ago to today
    Show {
        #[arg(long, default_value_t = 0)]
        days: u32,
    },
    /// Record statistics
    On,
    /// Stop recording (what's recorded stays)
    Off,
    /// Erase every statistic and the record of looked-up domains
    Delete {
        #[arg(long)]
        yes: bool,
    },
}

pub(super) fn statistics(ui: &Arc<Ui>, c: &StatsCmd) -> Reply {
    match c {
        StatsCmd::On | StatsCmd::Off => {
            ui.set_stats(matches!(c, StatsCmd::On));
            Reply::ok("")
        }
        StatsCmd::Delete { yes: false } => Reply::fail(ASK, "This erases every statistic: again with --yes"),
        StatsCmd::Delete { yes: true } => {
            ui.delete_stats();
            Reply::ok("")
        }
        StatsCmd::Show { days } => {
            let today = stats::day_of(chrono::Utc::now().timestamp_millis());
            let from = today - i64::from(*days);
            let s = ui.store().current();
            let Some((apps, exits, saved)) = stats::read(move |w| (w.apps(from, today), w.exits(), w.app_names()))
            else {
                let why =
                    if s.prefs.stats { "Couldn't read the statistics" } else { "No statistics: unbraid stats on" };
                return Reply::fail(FAILED, why);
            };
            let names: IndexMap<String, String> =
                ui.apps.borrow().iter().map(|a| (a.pkg.clone(), a.label.clone())).collect();
            let exit_name = |id: &str| exits.get(id).map_or_else(|| id.to_string(), |e| e.name.clone());
            let rows: Vec<Vec<String>> = apps
                .iter()
                .map(|(app, exit, bytes)| {
                    vec![
                        crate::ui::stats::app_label(app, &names, &saved),
                        exit_name(exit),
                        crate::ui::stats::bytes_text(*bytes),
                    ]
                })
                .collect();
            let note = if s.prefs.stats { "" } else { "\nStatistics are off: unbraid stats on" };
            let data: Vec<Value> = apps.iter().map(|(app, exit, bytes)| json!({ "app": app, "exit": exit, "exit_name": exit_name(exit), "bytes": bytes })).collect();
            Reply::ok(format!("{}{note}", table(&["APP", "ROUTE", "DATA"], &rows)))
                .with(json!({ "from_day": from, "to_day": today, "recording": s.prefs.stats, "apps": data }))
        }
    }
}
