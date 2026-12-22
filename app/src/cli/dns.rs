//! `unbraid dns`: unbraid's filter and where it applies.

use super::serve::{on_off, table};
use super::*;
use crate::model::{OWN, Setup, filters};
use crate::ui::{Ui, settings as logic};
use serde_json::json;
use std::sync::Arc;

#[derive(Subcommand, Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(rename_all = "kebab-case")]
pub enum DnsCmd {
    /// The filters, the one in use marked, and where it applies
    List,
    /// Use a filter, or "none" for each provider's own blocking. NextDNS takes your profile ID, "own" your
    /// servers: up to three, commas between them, each asked when the one before it doesn't answer
    Set {
        filter: String,
        #[arg(long)]
        value: Option<String>,
    },
    /// The filter on VPN routes
    Routes { switch: Switch },
    /// The filter on Direct traffic
    Direct { switch: Switch },
    /// Apps set to Direct pass through unbraid for the filter (on), or stay outside it (off)
    DirectApps { switch: Switch },
}

pub(super) fn dns(ui: &Arc<Ui>, c: &DnsCmd) -> Reply {
    let s = ui.store().current();
    let f = &s.prefs.filter;
    let edit = |g: fn(&Setup, bool) -> Setup, on: bool| {
        ui.store().edit(|x| g(x, on));
        Reply::ok("")
    };
    match c {
        DnsCmd::List => {
            let mut rows: Vec<Vec<String>> = filters()
                .iter()
                .map(|d| {
                    vec![
                        if f.id.as_deref() == Some(d.id.as_str()) { "*".into() } else { String::new() },
                        d.id.clone(),
                        d.name.clone(),
                        d.blocks.clone(),
                    ]
                })
                .collect();
            rows.push(vec![
                if f.id.as_deref() == Some(OWN) { "*".into() } else { String::new() },
                OWN.into(),
                "Your own servers".into(),
                "As it's set up".into(),
            ]);
            let text = format!(
                "{}\nOn VPN routes: {}  On Direct: {}  Direct apps through it: {}",
                table(&["", "ID", "FILTER", "BLOCKS"], &rows),
                on_off(f.routes),
                on_off(f.direct),
                on_off(f.direct_apps)
            );
            Reply::ok(text).with(json!({ "filter": f.id, "value": f.value, "routes": f.routes, "direct": f.direct, "direct_apps": f.direct_apps,
                "filters": filters().iter().map(|d| json!({ "id": d.id, "name": d.name, "blocks": d.blocks })).collect::<Vec<_>>() }))
        }
        DnsCmd::Set { filter, value } => {
            let id = filter.trim().to_lowercase();
            match (id.as_str(), value) {
                ("none", _) => ui.store().edit(|x| logic::set_filter(x, None)),
                (i @ (OWN | "nextdns"), Some(v)) => {
                    let key = format!("filter:{i}");
                    let v = logic::clean(&key, v);
                    if !logic::valid(&key, &v) {
                        return Reply::fail(
                            USAGE,
                            if i == OWN {
                                "Your servers, up to three with commas between them: https://host/path, tls://host or an IPv4 address each"
                            } else {
                                "Your NextDNS profile ID, as its setup page shows it"
                            },
                        );
                    }
                    ui.store().edit(|x| logic::save_filter(x, i, &v));
                }
                (OWN | "nextdns", None) => {
                    return Reply::fail(
                        USAGE,
                        "It needs --value: your NextDNS profile ID, or your own servers' addresses",
                    );
                }
                (i, _) if filters().iter().any(|d| d.id == i) => ui.store().edit(|x| logic::set_filter(x, Some(i))),
                (i, _) => return Reply::fail(NOT_FOUND, format!("No filter {i} (unbraid dns list)")),
            }
            Reply::ok("")
        }
        DnsCmd::Routes { switch } => edit(logic::set_filter_routes, switch.on()),
        DnsCmd::Direct { switch } => edit(logic::set_filter_direct, switch.on()),
        DnsCmd::DirectApps { switch } => edit(logic::set_filter_direct_apps, switch.on()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cli::serve::tests::{ask, nord};
    use crate::ui::tests::base;

    #[test]
    fn dns_filters() {
        let w = nord(base());
        let set = |f: &str, v: Option<&str>| {
            ask(&w, Cmd::Dns(DnsCmd::Set { filter: f.into(), value: v.map(str::to_string) }))
        };
        assert_eq!(USAGE, set("nextdns", None).code);
        assert_eq!(USAGE, set("own", Some("ftp://x")).code);
        assert_eq!(OK, set("own", Some("10.0.0.53, tls://dns.example.org")).code);
        assert_eq!(2, w.setup().prefs.filter.servers().len());
        assert_eq!(NOT_FOUND, set("nope", None).code);
        assert_eq!(OK, set("adguard", None).code);
        assert_eq!(Some("adguard"), w.setup().prefs.filter.id.as_deref());
        assert_eq!(OK, ask(&w, Cmd::Dns(DnsCmd::Routes { switch: Switch::On })).code);
        assert!(w.setup().prefs.filter.routes);
        assert_eq!(OK, set("none", None).code);
        assert_eq!(None, w.setup().prefs.filter.id);
    }
}
