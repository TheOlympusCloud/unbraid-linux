//! `unbraid server`: the user's own servers.

use super::place::same;
use super::serve::table;
use super::*;
use crate::apps;
use crate::model::{DIRECT, OwnServer, Setup, Socks5Profile};
use crate::socks5::{self, Ports};
use crate::ui::importer::Draft;
use crate::ui::{Ui, left_direct, server_text, settings as logic};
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
        /// With --for: import it although it isn't at the address, or hasn't the key, that the backup kept
        #[arg(long)]
        accept_changes: bool,
        /// Give this saved server, restored from a backup without its keys, its config again
        #[arg(long = "for", value_name = "SERVER")]
        server: Option<String>,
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
        /// With --for: import it although it isn't at the address, or hasn't the key, that the backup kept
        #[arg(long)]
        accept_changes: bool,
        /// Give this saved server, restored from a backup without its keys, its config again
        #[arg(long = "for", value_name = "SERVER")]
        server: Option<String>,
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
        /// Give this saved server, restored from a backup without its keys, its config again
        #[arg(long = "for", value_name = "SERVER")]
        server: Option<String>,
        /// With --for: save it although its gateway, realm or certificates aren't those that the backup kept
        #[arg(long)]
        accept_changes: bool,
    },
    /// Save a SOCKS5 proxy that a program of yours runs on this computer (ssh -D, a proxy client)
    ///
    /// unbraid connects to it at 127.0.0.1, and only while a program of yours listens on its port. The program that runs
    /// it stays on Direct, so its own traffic never goes back into the proxy.
    AddProxy {
        #[arg(long)]
        port: u16,
        #[arg(long)]
        name: Option<String>,
        /// The login, if the proxy asks for one: give its password with --password-stdin or --password-file
        #[arg(long)]
        username: Option<String>,
        #[command(flatten)]
        secret: Secret,
        /// The program that runs it, kept on Direct: its file or an app's key, or "none". The one that listens on the port
        /// now by default. Without one, only the apps you choose can use the proxy
        #[arg(long, value_name = "APP")]
        program: Option<String>,
        /// Calls, video and other UDP go through it too. Another program could take over the proxy's UDP port, read that
        /// traffic or fake replies: unbraid can't check who holds it
        #[arg(long)]
        udp: bool,
    },
    /// Change a SOCKS5 proxy: another port, login or program turns its UDP off
    SetProxy {
        server: String,
        #[arg(long)]
        port: Option<u16>,
        /// Another login ("" for none)
        #[arg(long)]
        username: Option<String>,
        #[command(flatten)]
        secret: Secret,
        /// The program that runs it, kept on Direct: its file or an app's key, or "none"
        #[arg(long, value_name = "APP")]
        program: Option<String>,
        /// Whether calls, video and other UDP go through it (see add-proxy)
        #[arg(long)]
        udp: Option<Switch>,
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
            .or_else(|| v.socks5.as_ref().map(|p| format!("127.0.0.1:{}", p.port)))
            .or_else(|| v.ovpn.as_ref().map(|o| crate::manual::ovpn_servers(o).join(", ")));
    let mut j = json!({ "id": v.id, "name": v.name(), "kind": v.kind(), "endpoint": endpoint,
        "routes": s.routes.iter().filter(|r| r.own.as_deref() == Some(v.id.as_str())).map(|r| &r.id).collect::<Vec<_>>() });
    if let Some(note) = v.ovpn.as_ref().and_then(crate::manual::ovpn_note) {
        j["note"] = json!(note);
    }
    if v.keyless {
        j["needs_config"] = json!(true);
    }
    if let Some(p) = &v.socks5 {
        (j["program"], j["udp"]) = (json!(p.program), json!(p.allow_udp));
    }
    j
}

/// The program `--program` names, as the key the setup has for it: none for "none", or why it can't be.
fn program(key: &str) -> Result<Option<String>, Reply> {
    if same(key, "none") {
        return Ok(None);
    }
    if apps::label(key).is_some() {
        return Ok(Some(key.into()));
    }
    let path: Vec<PathBuf> = std::env::split_paths(&std::env::var_os("PATH").unwrap_or_default()).collect();
    let file = Some(key).filter(|k| !k.contains('/')).and_then(|k| apps::which(k, &path)).unwrap_or(key.into());
    if let Some(why) = apps::unroutable(&file) {
        return Err(Reply::fail(FAILED, why));
    }
    let file = std::fs::canonicalize(&file).unwrap_or(file);
    Ok(Some(apps::key_of(&file.to_string_lossy(), &[])))
}

/// The program to name for a new proxy on `port` when none was given, and what to say of it. One the user gave a route is
/// not taken off it without asking.
fn found(s: &Setup, port: u16) -> Result<(Option<String>, String), Reply> {
    let held = Ports::default().held(port.into());
    let (key, says) = socks5::runner(held, port.into(), None);
    let routed = |k: &String| {
        let own = [&s.apps].into_iter().chain(s.profiles.iter().map(|p| &p.apps)).filter_map(|a| a.get(k));
        own.into_iter().any(|to| to != DIRECT)
    };
    match &key {
        Some(k) if routed(k) => {
            let name = socks5::app_name(k);
            let why = format!(
                "{name} runs this proxy, and you gave it a route. Name it to keep it on Direct, or let only the apps you \
                 choose use this proxy:\n--program {k}, or --program none"
            );
            Err(Reply::fail(ASK, why))
        }
        _ => Ok((key, says.unwrap_or_default())),
    }
}

/// `v` changed to `to`, UDP allowed again only when `udp` says so.
fn change_proxy(ui: &Arc<Ui>, v: &OwnServer, to: Socks5Profile, udp: Option<bool>) -> Reply {
    let to = match socks5::checked(to) {
        Ok(p) => Socks5Profile { allow_udp: p.allow_udp || udp == Some(true), ..p },
        Err(e) => return Reply::fail(USAGE, e.to_string()),
    };
    let before = v.socks5.as_ref().is_some_and(|p| p.allow_udp);
    let now = |id: &str| ui.store().current().servers.iter().find(|x| x.id == id).cloned();
    let done = ui.change_proxy(v, to).and_then(|()| match (udp, now(&v.id)) {
        (Some(on), Some(v)) => {
            let to = v.socks5.clone().map(|p| Socks5Profile { allow_udp: on, ..p }).unwrap_or_default();
            ui.change_proxy(&v, to)
        }
        _ => Ok(()),
    });
    if let Err(why) = done {
        return Reply::fail(FAILED, why);
    }
    let Some(v) = now(&v.id) else { return Reply::fail(FAILED, "That server is gone") };
    let off = before && udp.is_none() && v.socks5.as_ref().is_some_and(|p| !p.allow_udp);
    let text = match () {
        _ if v.keyless => "It still needs its login: --username with --password-stdin or --password-file",
        _ if off => "UDP is off now: it was allowed for the proxy as it was",
        _ => "",
    };
    Reply::ok(text).with(server_json(&ui.store().current(), &v))
}

/// The saved server `--for` names, which waits for its config.
fn waiting(s: &Setup, key: Option<&str>) -> Result<Option<OwnServer>, Reply> {
    let Some(key) = key else { return Ok(None) };
    let v = find_server(s, key)?;
    if v.keyless { Ok(Some(v.clone())) } else { Err(Reply::fail(FAILED, format!("{} has its config", v.name()))) }
}

/// Saves `server`, as the importer's prompt does: a new one, or the config of `target`.
fn save(ui: &Arc<Ui>, server: OwnServer, target: Option<OwnServer>) -> Reply {
    if let Some(was) = target {
        let written = match ui.refill_server(&was.id, &server) {
            Ok(saving) => ui.rt().block_on(saving),
            Err(why) => return Reply::fail(FAILED, why),
        };
        let s = ui.store().current();
        return match s.servers.iter().find(|v| v.id == was.id).filter(|_| written) {
            Some(v) => Reply::ok(format!("{}  {}", v.id, v.name())).with(server_json(&s, v)),
            None => Reply::fail(FAILED, "Couldn't save the server"),
        };
    }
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

/// Imports what the importer's prompt `d` holds, as its Import button does: a weak cipher stops it, unless `accept_weak`,
/// and so does a server that isn't as the backup kept it, unless `accept_changes`.
fn import(ui: &Arc<Ui>, mut d: Draft, accept_weak: bool, accept_changes: bool) -> Reply {
    let mut made = d.import();
    let mut again = vec![];
    if let Some(n) = d.warning.as_ref().filter(|_| made.is_none() && d.error.is_none()) {
        again.extend((n.changed.is_some() && !accept_changes).then_some("--accept-changes"));
        again.extend((n.other.is_some() && !accept_weak).then_some("--accept-weak"));
        if again.is_empty() {
            made = d.import();
        }
    }
    let Some(server) = made else {
        return match (d.error, d.warning) {
            (Some(e), _) => Reply::fail(FAILED, e),
            (None, Some(w)) => Reply::fail(ASK, format!("{}\nImport it anyway with {}", w.text(), again.join(" "))),
            (None, None) => Reply::fail(FAILED, "Nothing to import"),
        };
    };
    let target = d.target.take();
    save(ui, server, target)
}

pub(super) fn server(ui: &Arc<Ui>, c: &ServerCmd) -> Reply {
    let s = ui.store().current();
    let key = match c {
        ServerCmd::Import { server, .. }
        | ServerCmd::Shadowsocks { server, .. }
        | ServerCmd::Fortigate { server, .. } => server.as_deref(),
        _ => None,
    };
    let was = match waiting(&s, key) {
        Ok(w) => w,
        Err(e) => return e,
    };
    match c {
        ServerCmd::List => {
            let rows: Vec<Vec<String>> = s
                .servers
                .iter()
                .map(|v| {
                    let j = server_json(&s, v);
                    let at = j["endpoint"].as_str().unwrap_or_default();
                    let at = match j["note"].as_str() {
                        _ if v.keyless => format!("{at} (needs its config again)"),
                        Some(note) => format!("{at} ({note})"),
                        None => at.into(),
                    };
                    vec![v.id.clone(), v.name(), v.kind().into(), at.trim().into()]
                })
                .collect();
            Reply::ok(table(&["ID", "NAME", "KIND", "ADDRESS"], &rows))
                .with(json!(s.servers.iter().map(|v| server_json(&s, v)).collect::<Vec<_>>()))
        }
        ServerCmd::Import { text, file_name, name, username, secret, accept_weak, accept_changes, .. } => {
            let mut d = Draft::default();
            d.file("any", None);
            if let Some(e) = d.picked(Some(text), file_name) {
                return Reply::fail(FAILED, e);
            }
            if let Some(was) = &was {
                d.renews(was);
            }
            let forti = d.forti.clone().unwrap_or_default();
            let user = username.clone().unwrap_or_else(|| d.user.clone());
            let pass = secret.password.clone().unwrap_or_else(|| d.pass.clone());
            let name = name.clone().unwrap_or_else(|| d.name.clone());
            let link = if d.forti.is_some() { forti.gateway.clone() } else { String::new() };
            d.edited(&name, &user, &pass, &link, &forti.realm, &forti.certs);
            import(ui, d, *accept_weak, *accept_changes)
        }
        ServerCmd::Shadowsocks { key, name, accept_weak, accept_changes, .. } => {
            let mut d = Draft::default();
            d.shadowsocks();
            if let Some(was) = &was {
                d.renews(was);
            }
            let name = name.clone().unwrap_or_else(|| d.name.clone());
            d.edited(&name, "", "", key, "", "");
            import(ui, d, *accept_weak, *accept_changes)
        }
        ServerCmd::Fortigate { gateway, username, secret, realm, trusted_certs, name, accept_changes, .. } => {
            let mut d = Draft::default();
            d.fortinet();
            if let Some(was) = &was {
                d.renews(was);
            }
            let name = name.clone().unwrap_or_else(|| d.name.clone());
            let pass = secret.password.clone().unwrap_or_default();
            d.edited(&name, username, &pass, gateway, realm.as_deref().unwrap_or(""), &trusted_certs.join(", "));
            import(ui, d, false, *accept_changes)
        }
        ServerCmd::AddProxy { port, name, username, secret, program: named, udp } => {
            let (program, says) = match named.as_deref().map(program) {
                Some(Err(e)) => return e,
                Some(Ok(p)) => (p, String::new()),
                None => match found(&s, *port) {
                    Ok(f) => f,
                    Err(e) => return e,
                },
            };
            let p = Socks5Profile {
                name: name.clone().unwrap_or_default(),
                port: (*port).into(),
                username: username.clone().unwrap_or_default(),
                password: secret.password.clone().unwrap_or_default(),
                allow_udp: *udp,
                program,
            };
            let p = match socks5::checked(p) {
                Ok(p) => p,
                Err(e) => return Reply::fail(USAGE, e.to_string()),
            };
            let server = OwnServer {
                id: String::new(),
                wg: None,
                ovpn: None,
                ss: None,
                forti: None,
                socks5: Some(p),
                keyless: false,
            };
            let mut r = save(ui, server, None);
            if r.code == OK && !says.is_empty() {
                r.text += &format!("\n{says}");
            }
            r
        }
        ServerCmd::SetProxy { server: key, port, username, secret, program: named, udp } => {
            let v = match find_server(&s, key) {
                Ok(v) => v,
                Err(e) => return e,
            };
            let Some(old) = v.socks5.clone() else {
                return Reply::fail(FAILED, format!("{} isn't a SOCKS5 proxy", v.name()));
            };
            let program = match named.as_deref().map(program) {
                Some(Err(e)) => return e,
                Some(Ok(p)) => p,
                None => old.program.clone(),
            };
            let (username, password) = match (username, &secret.password) {
                (Some(u), p) => (u.clone(), p.clone().unwrap_or_default()),
                (None, Some(p)) => (old.username.clone(), p.clone()),
                (None, None) => (old.username.clone(), old.password.clone()),
            };
            let port = port.map_or(old.port, i32::from);
            let to = Socks5Profile { port, username, password, program, ..old };
            change_proxy(ui, v, to, udp.map(Switch::on))
        }
        ServerCmd::Rename { server: key, name } => match find_server(&s, key) {
            Err(e) => e,
            Ok(_) if !logic::valid("server:", name) => Reply::fail(USAGE, "The name is empty"),
            Ok(v) => {
                ui.rename_server(&v.id, name);
                Reply::ok("")
            }
        },
        ServerCmd::Remove { server: key } => match find_server(&s, key) {
            Err(e) => e,
            Ok(v) => {
                let text: Vec<String> =
                    [server_text(&s, &v.id), left_direct(&s, &v.id)].into_iter().flatten().collect();
                match ui.remove_server(&v.id) {
                    Some(refused) => Reply::fail(FAILED, refused.text()),
                    None => Reply::ok(text.join(" ")),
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
            accept_changes: false,
            server: None,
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

    /// `--for` gives a server restored without its keys its config again, under the name it has; its routes with it. Any
    /// other server is refused, and another kind of config.
    #[test]
    fn a_servers_config_comes_back() {
        let bare = crate::backup::tests::keyless();
        let w = nord(bare);
        let link = format!("ss://{}@[2001:db8::1]:8388", "Y2hhY2hhMjAtaWV0Zi1wb2x5MTMwNTpwdw");
        let give = |server: &str| {
            let (key, server) = (link.clone(), Some(server.to_string()));
            ask(
                &w,
                Cmd::Server(ServerCmd::Shadowsocks {
                    key_file: None,
                    name: None,
                    accept_weak: false,
                    accept_changes: false,
                    server,
                    key,
                }),
            )
        };
        assert!(ask(&w, Cmd::Server(ServerCmd::List)).text.contains("(needs its config again)"));
        let r = give("Office");
        assert!(r.code == FAILED && r.text.contains("needs its OpenVPN config"), "{r:?}");
        assert_eq!(NOT_FOUND, give("Nowhere").code);
        let n = w.setup().servers.len();
        let r = give("Outline é");
        assert_eq!((OK, "s3  Outline é", None), (r.code, r.text.as_str(), r.data.get("needs_config")));
        let s = w.setup();
        assert_eq!(n, s.servers.len());
        let route = s.route(Some("x1")).unwrap();
        assert_eq!((None, Some("pw")), (s.needs_config(route), route.ss.as_ref().map(|x| x.password.as_str())));
        assert!(give("Outline é").text.contains("has its config"));

        // A proxy waits for its login, whatever else changes.
        let id = "s5";
        let set = |port, username: Option<&str>, udp| {
            let password = username.map(|_| "pw".to_string());
            let secret = Secret { password, ..Secret::default() };
            let (server, username) = (id.to_string(), username.map(String::from));
            ask(&w, Cmd::Server(ServerCmd::SetProxy { server, port, username, secret, program: None, udp }))
        };
        let proxy = || w.setup().servers.iter().find(|v| v.id == id).cloned().unwrap();
        let r = set(Some(1081), None, None);
        assert!(r.code == OK && r.text.contains("still needs its login") && proxy().keyless, "{r:?}");
        let r = set(Some(1082), None, Some(Switch::On));
        assert!(r.code == FAILED && r.text.contains("login first"), "{r:?}");
        assert_eq!((1081, true), (proxy().socks5.unwrap().port, proxy().keyless), "nothing changed");
        let r = set(None, Some("ana"), Some(Switch::On));
        assert_eq!((OK, false, true), (r.code, proxy().keyless, proxy().socks5.unwrap().allow_udp), "{r:?}");
    }

    /// A config that leads elsewhere than the backup says needs its own yes, beside the one for a weak cipher.
    #[test]
    fn a_changed_server_needs_a_yes() {
        let w = nord(crate::backup::tests::keyless());
        let give = |accept_weak, accept_changes| {
            // aes-256-cfb at another address
            let key = "ss://YWVzLTI1Ni1jZmI6cHc@198.51.100.9:8388".to_string();
            let server = Some("Outline é".to_string());
            let c = ServerCmd::Shadowsocks { key_file: None, name: None, accept_weak, accept_changes, server, key };
            ask(&w, Cmd::Server(c))
        };
        let before = w.setup();
        for (weak, changes, flags) in [
            (false, false, "--accept-changes --accept-weak"),
            (true, false, "--accept-changes"),
            (false, true, "--accept-weak"),
        ] {
            let r = give(weak, changes);
            assert_eq!(ASK, r.code, "{}", r.text);
            assert!(r.text.contains("New: 198.51.100.9:8388") && r.text.contains("aes-256-cfb"), "{}", r.text);
            assert!(r.text.ends_with(&format!("\nImport it anyway with {flags}")), "{}", r.text);
        }
        assert_eq!(before, w.setup());
        let r = give(true, true);
        assert_eq!(OK, r.code, "{}", r.text);
    }

    /// A proxy on this computer: saved with the program that listens on its port kept on Direct, or without one, when it
    /// only takes the apps chosen for it. Its password never comes back; another port, login or program turns UDP off.
    #[test]
    fn a_proxy_is_added_and_changed() {
        let w = nord(base());
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let me = std::env::current_exe().unwrap().to_string_lossy().into_owned();
        let secret = |p: &str| Secret { password: Some(p.into()), ..Secret::default() };
        let add = |port, username: Option<&str>, program: Option<&str>, name: &str| {
            Cmd::Server(ServerCmd::AddProxy {
                port,
                name: Some(name.into()),
                username: username.map(String::from),
                secret: if username.is_some() { secret("s5SECRET") } else { Secret::default() },
                program: program.map(String::from),
                udp: true,
            })
        };
        let r = ask(&w, add(port, Some("ana"), None, "Tunnel"));
        assert_eq!(OK, r.code, "{}", r.text);
        assert!(r.text.contains("runs this proxy. unbraid will keep it on Direct"), "{}", r.text);
        assert_eq!(
            (json!(format!("127.0.0.1:{port}")), json!(me), json!(true)),
            (r.data["endpoint"].clone(), r.data["program"].clone(), r.data["udp"].clone())
        );
        assert_eq!(Some(&DIRECT.to_string()), w.setup().apps.get(&me));
        let saved = |w: &crate::ui::tests::World| w.setup().servers[0].socks5.clone().unwrap();
        assert_eq!(("ana", "s5SECRET"), (saved(&w).username.as_str(), saved(&w).password.as_str()));
        let all = ask(&w, Cmd::Server(ServerCmd::List));
        assert!(!format!("{} {}", all.text, all.data).contains("s5SECRET"));

        // It stays on Direct, whatever is asked.
        let set = |username: Option<&str>, password: Option<&str>, port, program: Option<&str>, udp| {
            Cmd::Server(ServerCmd::SetProxy {
                server: "Tunnel".into(),
                port,
                username: username.map(String::from),
                secret: password.map(secret).unwrap_or_default(),
                program: program.map(String::from),
                udp,
            })
        };
        let r = ask(&w, set(None, None, Some(1081), None, None));
        assert_eq!((OK, false), (r.code, saved(&w).allow_udp), "{}", r.text);
        assert!(r.text.starts_with("UDP is off now"));
        assert_eq!((1081, "s5SECRET"), (saved(&w).port, saved(&w).password.as_str()));
        let r = ask(&w, set(Some(""), None, Some(1082), None, Some(Switch::On)));
        assert_eq!((OK, "", true, ""), (r.code, r.text.as_str(), saved(&w).allow_udp, saved(&w).username.as_str()));
        assert_eq!(USAGE, ask(&w, set(Some("ana"), None, None, None, None)).code, "a login is whole");
        let r = ask(&w, set(None, None, None, Some("/etc/hostname"), None));
        assert_eq!((FAILED, "hostname isn't a program this computer can run."), (r.code, r.text.as_str()));
        let sleep = std::fs::canonicalize("/usr/bin/sleep").unwrap().to_string_lossy().into_owned();
        assert_eq!(OK, ask(&w, set(None, None, None, Some("sleep"), None)).code, "found on the PATH");
        assert_eq!(Some(sleep), saved(&w).program);

        // Without its program it can't be the default, take a website, or domains and networks.
        assert_eq!(OK, ask(&w, set(None, None, None, Some("none"), None)).code);
        assert_eq!(None, saved(&w).program);
        let to = Place { own: Some("Tunnel".into()), ..Place::default() };
        let name_first = |r: Reply| assert!(r.code == FAILED && r.text.starts_with("Name the program"), "{}", r.text);
        name_first(ask(&w, Cmd::Route(RouteCmd::Add { place: to.clone(), default: true })));
        name_first(ask(&w, Cmd::Route(RouteCmd::Set { route: "nl".into(), place: to.clone() })));
        assert_eq!(2, w.setup().routes.len(), "nothing changed");
        let id =
            ask(&w, Cmd::Route(RouteCmd::Add { place: to, default: false })).data["id"].as_str().unwrap().to_string();
        name_first(ask(&w, Cmd::Route(RouteCmd::Default { route: id.clone() })));
        name_first(ask(&w, Cmd::Website(WebsiteCmd::Set { website: "a.example".into(), route: id.clone() })));
        name_first(ask(
            &w,
            Cmd::Route(RouteCmd::Destinations {
                route: id.clone(),
                set: Some("corp.example".into()),
                clear: false,
                vpn_dns: None,
            }),
        ));
        assert_eq!(OK, ask(&w, set(None, None, None, Some(&me), None)).code);
        assert_eq!(OK, ask(&w, Cmd::Route(RouteCmd::Default { route: id })).code);
        let r = ask(&w, set(None, None, None, Some("none"), None));
        assert!(r.code == FAILED && r.text.contains("has to stay on Direct"), "{}", r.text);

        // A program the user gave a route isn't taken off it unasked; a port nobody listens on is said.
        let w = nord(base());
        w.ui.assign(&me, Some("us"));
        let r = ask(&w, add(port, None, None, "Tunnel"));
        assert_eq!((ASK, 0), (r.code, w.setup().servers.len()), "{}", r.text);
        assert_eq!(OK, ask(&w, add(port, None, Some("none"), "Tunnel")).code);
        assert_eq!(Some(&"us".to_string()), w.setup().apps.get(&me));
        assert_eq!(OK, ask(&w, set(None, None, None, Some("sleep"), None)).code);
        let r = ask(&w, Cmd::Server(ServerCmd::Remove { server: "Tunnel".into() }));
        assert_eq!((OK, "sleep stays on Direct until you give it another route in Apps."), (r.code, r.text.as_str()));
        drop(listener);
        let r = ask(&w, add(port, None, None, "Later"));
        assert!(r.code == OK && r.text.contains("No program listens on port"), "{}", r.text);
    }
}
