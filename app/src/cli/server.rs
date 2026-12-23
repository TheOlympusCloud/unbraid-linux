//! `unbraid server`: the user's own servers.

use super::place::same;
use super::serve::table;
use super::*;
use crate::model::{OwnServer, Setup};
use crate::ui::importer::Draft;
use crate::ui::{Ui, server_text, settings as logic};
use serde_json::json;
use std::sync::Arc;

#[derive(Subcommand, Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(rename_all = "kebab-case")]
pub enum ServerCmd {
    /// Your own servers
    List,
    /// Save a server from a WireGuard, OpenVPN or openfortivpn config file
    Import {
        file: PathBuf,
        /// What to call it (the file's name by default)
        #[arg(long)]
        name: Option<String>,
        /// The login, for an OpenVPN config that asks for one, or to replace an openfortivpn config's
        #[arg(long)]
        username: Option<String>,
        #[command(flatten)]
        secret: Secret,
        /// Import it although its cipher is weak
        #[arg(long)]
        accept_weak: bool,
        #[arg(skip)]
        text: String,
        #[arg(skip)]
        file_name: String,
    },
    /// Save a Shadowsocks server from its ss:// key, read from stdin or a file
    Shadowsocks {
        /// Read the key from this file (else from stdin)
        #[arg(long, value_name = "FILE")]
        #[serde(skip)]
        key_file: Option<PathBuf>,
        #[arg(long)]
        name: Option<String>,
        /// Import it although its cipher is weak
        #[arg(long)]
        accept_weak: bool,
        #[arg(skip)]
        key: String,
    },
    /// Save a FortiGate SSL VPN gateway (the work VPN FortiClient and openfortivpn connect to)
    Fortigate {
        /// The gateway: host, host:port or https:// address
        #[arg(long)]
        gateway: String,
        #[arg(long)]
        username: String,
        #[command(flatten)]
        secret: Secret,
        #[arg(long)]
        realm: Option<String>,
        /// The SHA-256 of a certificate to trust, as openfortivpn's trusted-cert takes it (repeatable)
        #[arg(long = "trusted-cert", value_name = "SHA256")]
        trusted_certs: Vec<String>,
        #[arg(long)]
        name: Option<String>,
    },
    /// Rename a server and every route on it
    Rename { server: String, name: String },
    /// Remove a server and the routes on it: their apps follow the default
    Remove { server: String },
}

pub(super) fn find_server<'a>(s: &'a Setup, key: &str) -> Result<&'a OwnServer, Reply> {
    let hits: Vec<&OwnServer> = s.servers.iter().filter(|v| v.id == key || same(&v.name(), key)).collect();
    match hits.as_slice() {
        [one] => Ok(one),
        [] => Err(Reply::fail(NOT_FOUND, format!("No server {key} (unbraid server list)"))),
        _ => {
            Err(Reply::fail(FAILED, format!("More than one server is called {key}: give its id (unbraid server list)")))
        }
    }
}

fn server_json(s: &Setup, v: &OwnServer) -> Value {
    let endpoint =
        v.wg.as_ref()
            .map(|w| w.endpoint.clone())
            .or_else(|| v.ss.as_ref().map(|x| format!("{}:{}", x.server, x.port)))
            .or_else(|| v.forti.as_ref().map(|f| f.gateway.clone()))
            .or_else(|| v.ovpn.as_ref().map(|o| crate::manual::ovpn_servers(o).join(", ")));
    json!({ "id": v.id, "name": v.name(), "kind": v.kind(), "endpoint": endpoint,
        "routes": s.routes.iter().filter(|r| r.own.as_deref() == Some(v.id.as_str())).map(|r| &r.id).collect::<Vec<_>>() })
}

/// Imports what the importer's prompt `d` holds, as its Import button does: a weak cipher stops it once, unless
/// `accept_weak`.
fn import(ui: &Arc<Ui>, mut d: Draft, accept_weak: bool) -> Reply {
    let mut made = d.import();
    if made.is_none() && d.error.is_none() && d.warning.is_some() && accept_weak {
        made = d.import();
    }
    let Some(server) = made else {
        return match (d.error, d.warning) {
            (Some(e), _) => Reply::fail(FAILED, e),
            (None, Some(w)) => Reply::fail(ASK, format!("{w}\nImport it anyway with --accept-weak")),
            (None, None) => Reply::fail(FAILED, "Nothing to import"),
        };
    };
    let before: Vec<String> = ui.store().current().servers.iter().map(|v| v.id.clone()).collect();
    if !ui.rt().block_on(ui.import_server(None, server)) {
        return Reply::fail(FAILED, "Couldn't save the server");
    }
    let s = ui.store().current();
    match s.servers.iter().find(|v| !before.contains(&v.id)) {
        Some(v) => Reply::ok(format!("{}  {}", v.id, v.name())).with(server_json(&s, v)),
        None => Reply::fail(FAILED, "Couldn't save the server"),
    }
}

pub(super) fn server(ui: &Arc<Ui>, c: &ServerCmd) -> Reply {
    let s = ui.store().current();
    match c {
        ServerCmd::List => {
            let rows: Vec<Vec<String>> = s
                .servers
                .iter()
                .map(|v| {
                    let j = server_json(&s, v);
                    vec![v.id.clone(), v.name(), v.kind().into(), j["endpoint"].as_str().unwrap_or_default().into()]
                })
                .collect();
            Reply::ok(table(&["ID", "NAME", "KIND", "ADDRESS"], &rows))
                .with(json!(s.servers.iter().map(|v| server_json(&s, v)).collect::<Vec<_>>()))
        }
        ServerCmd::Import { text, file_name, name, username, secret, accept_weak, .. } => {
            let mut d = Draft::default();
            d.file("any", None);
            if let Some(e) = d.picked(Some(text), file_name) {
                return Reply::fail(FAILED, e);
            }
            let forti = d.forti.clone().unwrap_or_default();
            let user = username.clone().unwrap_or_else(|| d.user.clone());
            let pass = secret.password.clone().unwrap_or_else(|| d.pass.clone());
            let name = name.clone().unwrap_or_else(|| d.name.clone());
            let link = if d.forti.is_some() { forti.gateway.clone() } else { String::new() };
            d.edited(&name, &user, &pass, &link, &forti.realm, &forti.certs);
            import(ui, d, *accept_weak)
        }
        ServerCmd::Shadowsocks { key, name, accept_weak, .. } => {
            let mut d = Draft::default();
            d.shadowsocks();
            d.edited(name.as_deref().unwrap_or(""), "", "", key, "", "");
            import(ui, d, *accept_weak)
        }
        ServerCmd::Fortigate { gateway, username, secret, realm, trusted_certs, name } => {
            let mut d = Draft::default();
            d.fortinet();
            let pass = secret.password.clone().unwrap_or_default();
            d.edited(
                name.as_deref().unwrap_or(""),
                username,
                &pass,
                gateway,
                realm.as_deref().unwrap_or(""),
                &trusted_certs.join(", "),
            );
            import(ui, d, false)
        }
        ServerCmd::Rename { server: key, name } => match find_server(&s, key) {
            Err(e) => e,
            Ok(_) if !logic::valid("server:", name) => Reply::fail(USAGE, "The name is empty"),
            Ok(v) => {
                ui.rename_server(&v.id, &logic::clean("server:", name));
                Reply::ok("")
            }
        },
        ServerCmd::Remove { server: key } => match find_server(&s, key) {
            Err(e) => e,
            Ok(v) => {
                let text = server_text(&s, &v.id);
                match ui.remove_server(&v.id) {
                    Some(refused) => Reply::fail(FAILED, refused.text()),
                    None => Reply::ok(text.unwrap_or_default()),
                }
            }
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cli::serve::tests::{ask, nord};
    use crate::ui::tests::base;

    const PRIVATE: &str = "yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=";

    /// Keys and passwords go in, never out: not in a server's listing, nor in a route's.
    #[test]
    fn secrets_never_come_back() {
        let w = nord(base());
        let conf = format!(
            "[Interface]\nPrivateKey = {PRIVATE}\nAddress = 10.2.0.2/32\n\n[Peer]\nPublicKey = xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg=\nEndpoint = 192.0.2.1:51820\nAllowedIPs = 0.0.0.0/0\n"
        );
        let import = Cmd::Server(ServerCmd::Import {
            file: "home.conf".into(),
            name: Some("Home".into()),
            username: None,
            secret: Secret::default(),
            accept_weak: false,
            text: conf,
            file_name: "home".into(),
        });
        let r = ask(&w, import);
        assert_eq!(OK, r.code, "{}", r.text);
        let id = r.data["id"].as_str().unwrap().to_string();
        let r = ask(
            &w,
            Cmd::Route(RouteCmd::Add { place: Place { own: Some("Home".into()), ..Place::default() }, default: false }),
        );
        assert_eq!(OK, r.code, "{}", r.text);
        for c in [Cmd::Server(ServerCmd::List), Cmd::Route(RouteCmd::List)] {
            let r = ask(&w, c);
            let all = format!("{} {}", r.text, r.data);
            assert!(all.contains("Home") && !all.contains(PRIVATE), "{all}");
        }
        let r = ask(&w, Cmd::Server(ServerCmd::Remove { server: id }));
        assert_eq!((OK, "The route through it is removed. No app chose it."), (r.code, r.text.as_str()));
        assert!(w.setup().servers.is_empty() && !w.setup().routes.iter().any(|r| r.wg.is_some()));
    }
}
