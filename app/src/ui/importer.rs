//! Importing a WireGuard, OpenVPN, Shadowsocks or FortiGate server of your own, or a SOCKS5 proxy on this computer, from
//! a file, a pasted link or typed in: what's checked before a prompt asks for a name or a login, what each prompt says,
//! and the server it saves.

use crate::error::Error;
use crate::fortinet;
use crate::manual::{clean_name, ovpn_weakness, parse_ovpn, parse_ss, ss_weakness};
use crate::model::{OwnServer, Socks5Profile};
use crate::socks5::{self, Ports};
use crate::{redact, wg_conf};
use std::io::Read;
use std::path::Path;

/// Config files are read up to this size.
pub const CAP: usize = 64 * 1024;
pub const UNREADABLE: &str = "Couldn't read that file. Config files can be up to 64 KiB.";
/// The file chooser's title.
pub const PICK_TITLE: &str = "Import a WireGuard or OpenVPN config";

/// The config in `path`, or none when it can't be read or is over 64 KB.
pub fn read_capped(path: &Path) -> Option<String> {
    read_up_to(path, CAP)
}

/// The text in `path`, or none when it can't be read or is over `cap` bytes; never reads more than that and one byte.
pub fn read_up_to(path: &Path, cap: usize) -> Option<String> {
    let bytes = read_bytes(path, cap).filter(|b| b.len() <= cap)?;
    Some(String::from_utf8_lossy(&bytes).into_owned())
}

/// The start of file `path`, one byte more than `cap` at most, so a longer one shows; none when it can't be read.
pub fn read_bytes(path: &Path, cap: usize) -> Option<Vec<u8>> {
    let mut bytes = Vec::new();
    std::fs::File::open(path).ok()?.take(cap as u64 + 1).read_to_end(&mut bytes).ok()?;
    Some(bytes)
}

/// A server's name as typed, or taken from a file's name, is at most this many characters. A Shadowsocks link's own
/// name may be longer ([`crate::manual`]).
pub const NAME: usize = 40;

/// What a server from `path` is called at first: the file's name without its extension.
pub fn file_name(path: &Path) -> String {
    let name = path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    let short = clean_name(name.rsplit_once('.').map_or(name.as_str(), |(stem, _)| stem), NAME);
    if short.is_empty() { "Imported".into() } else { short }
}

fn message(e: Error) -> String {
    redact::message(&e, "Couldn't read that config")
}

/// Import prompts waiting for input. In memory only, since they hold passwords and keys.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Draft {
    /// OpenVPN config text and name awaiting a login.
    pub ovpn: Option<(String, String)>,
    pub user: String,
    pub pass: String,
    /// The Shadowsocks link being typed.
    pub link: Option<String>,
    /// A valid WireGuard config waiting for its name.
    pub wg: Option<String>,
    /// A FortiGate server being typed (or read from an openfortivpn config): its gateway, realm and trusted
    /// certificates as typed; the login is `user` and `pass`.
    pub forti: Option<Forti>,
    /// A proxy on this computer being typed; its login is `user` and `pass`.
    pub proxy: Option<Proxy>,
    /// What the user calls this server, prefilled from the file name.
    pub name: String,
    /// Why the open prompt's last import failed.
    pub error: Option<String>,
    /// The weak encryption the user was warned about, or what they have to know about a proxy's program; Import again
    /// with the same warning imports anyway.
    pub warning: Option<String>,
    /// What the file chooser was opened for ("wg", "ovpn" or "any"), and the name's prefix, so a file picked later is
    /// read the same way.
    pub kind: String,
    pub prefix: Option<String>,
    /// The saved server this gives its config again ([`Draft::refill`]); none for a new one.
    pub target: Option<OwnServer>,
}

/// The FortiGate prompt's own fields, as typed.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Forti {
    pub gateway: String,
    pub realm: String,
    pub certs: String,
}

/// The proxy prompt's own: its port as typed, and the saved proxy being changed (none: a new one).
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Proxy {
    pub port: String,
    pub was: Option<OwnServer>,
}

impl Draft {
    /// Closes the prompt and forgets what was typed.
    pub fn clear(&mut self) {
        *self = Draft { kind: std::mem::take(&mut self.kind), prefix: self.prefix.take(), ..Draft::default() };
    }

    /// Before the file chooser opens: `kind` is "wg", "ovpn" or "any"; `prefix` names the server "<prefix> · <file>".
    pub fn file(&mut self, kind: &str, prefix: Option<&str>) {
        self.kind = kind.into();
        self.prefix = prefix.map(str::to_string);
    }

    /// The Shadowsocks prompt, empty.
    pub fn shadowsocks(&mut self) {
        self.clear();
        self.link = Some(String::new());
    }

    /// The FortiGate prompt, empty.
    pub fn fortinet(&mut self) {
        self.clear();
        self.forti = Some(Forti::default());
    }

    /// The import is for saved server `was`, restored without its keys: the prompt for a link or a gateway opens with
    /// what the backup kept; a file's is open already ([`Draft::picked`]).
    pub fn refill(&mut self, was: &OwnServer) {
        if was.ss.is_some() {
            self.shadowsocks();
        } else if let Some(f) = &was.forti {
            self.fortinet();
            let certs = f.trusted_cert.join(", ");
            self.forti = Some(Forti { gateway: f.gateway.clone(), realm: f.realm.clone(), certs });
        }
        self.renews(was);
    }

    /// What the open prompt holds is the config of saved server `was`, under its name.
    pub fn renews(&mut self, was: &OwnServer) {
        (self.name, self.target) = (was.name(), Some(was.clone()));
    }

    /// The proxy prompt, empty or, for a saved one (`was`), with what it has.
    pub fn socks5(&mut self, was: Option<&OwnServer>) {
        self.clear();
        let old = was.and_then(|v| v.socks5.clone()).unwrap_or_default();
        (self.name, self.user, self.pass) = (old.name, old.username, old.password);
        let port = was.map(|_| old.port.to_string()).unwrap_or_default();
        self.proxy = Some(Proxy { port, was: was.cloned() });
    }

    /// A file was picked and read (`text`, none if it couldn't be), `file` its [`file_name`]. A broken config fails
    /// here, before the user is asked to name it: the importer's error. Otherwise its prompt opens.
    pub fn picked(&mut self, text: Option<&str>, file: &str) -> Option<String> {
        let Some(text) = text else { return Some(UNREADABLE.into()) };
        let name = self.prefix.as_ref().map_or_else(|| file.to_string(), |p| format!("{p} · {file}"));
        self.clear();
        self.name = name.clone();
        if self.kind == "wg" || (self.kind == "any" && text.to_lowercase().contains("[interface]")) {
            let checked = wg_conf::parse(text, &name).and_then(|p| wg_conf::require_full_tunnel(&p));
            checked.map(|()| self.wg = Some(text.into())).err().map(message)
        } else if self.kind == "any" && fortinet::looks_like(text) {
            // An openfortivpn config: its prompt opens filled in, the login asked for where the file has none.
            fortinet::read(text, &name)
                .map(|p| {
                    (self.user, self.pass) = (p.username, p.password);
                    let certs = p.trusted_cert.join(", ");
                    self.forti = Some(Forti { gateway: p.gateway, realm: p.realm, certs });
                })
                .err()
                .map(message)
        } else {
            // A placeholder login: everything but the login is checked before the prompt asks for a name and login.
            parse_ovpn(text, &name, "check", "check").map(|_| self.ovpn = Some((text.into(), name))).err().map(message)
        }
    }

    /// The name typed, or `fallback` when it was left empty.
    fn named(&self, fallback: &str) -> String {
        let n = clean_name(&self.name, NAME);
        if n.is_empty() { fallback.into() } else { n }
    }

    /// False the first time `weakness` is seen: the prompt shows it and the next click goes ahead.
    fn accepted(&mut self, weakness: Option<String>) -> bool {
        if weakness.is_none() || weakness == self.warning {
            return true;
        }
        self.warning = weakness;
        false
    }

    /// Import, in the prompt open: the server to save, none while a weakness is shown first, or why it can't (kept in
    /// `error`, the prompt staying open with what was typed). The window saves the server, also on the route the
    /// import is for, then clears the clipboard of [`Draft::secrets`] once it's written, and closes the prompt.
    pub fn import(&mut self) -> Option<OwnServer> {
        let server =
            |wg, ovpn, ss| OwnServer { id: String::new(), wg, ovpn, ss, forti: None, socks5: None, keyless: false };
        let made = if let Some(text) = self.wg.clone() {
            wg_conf::parse(&text, &self.named("WireGuard")).map(|p| Some(server(Some(p), None, None)))
        } else if let Some((text, name)) = self.ovpn.clone() {
            parse_ovpn(&text, &self.named(&name), self.user.trim(), &self.pass)
                .and_then(|p| Ok(self.accepted(ovpn_weakness(&p)?).then(|| server(None, Some(p), None))))
        } else if let Some(link) = self.link.clone() {
            // Read under the link's own name, which is shortened to fit; the one typed replaces it.
            parse_ss(link.trim(), "").map(|mut p| {
                p.name = self.named(&p.name);
                self.accepted(ss_weakness(&p)).then(|| server(None, None, Some(p)))
            })
        } else if let Some(f) = self.forti.clone() {
            let host = fortinet::gateway(&f.gateway).map(|(h, _)| h).unwrap_or_default();
            fortinet::typed(&self.named(&host), &f.gateway, &self.user, &self.pass, &f.realm, &f.certs)
                .map(|p| Some(OwnServer { forti: Some(p), ..server(None, None, None) }))
        } else if let Some(Proxy { port, was }) = self.proxy.clone() {
            let old = was.as_ref().and_then(|v| v.socks5.clone()).unwrap_or_default();
            let typed = Socks5Profile {
                name: self.name.clone(),
                port: port.trim().parse().unwrap_or(0),
                username: self.user.trim().into(),
                password: self.pass.clone(),
                ..old
            };
            socks5::checked(typed).map(|p| {
                let held = Ports::default().held(p.port);
                let (program, says) = socks5::runner(held, p.port, p.program.as_deref());
                let missing = was.as_ref().is_some_and(|v| v.keyless) && p.username.is_empty();
                let missing = missing.then(|| "Its login is missing: its apps stay offline until you type it.".into());
                let says = missing.into_iter().chain(says).reduce(|a: String, b| format!("{a} {b}"));
                let id = was.map(|v| v.id).unwrap_or_default();
                let p = Socks5Profile { program, ..p };
                self.accepted(says).then(|| OwnServer { id, socks5: Some(p), ..server(None, None, None) })
            })
        } else {
            Ok(None)
        };
        made.unwrap_or_else(|e| {
            self.error = Some(message(e));
            None
        })
    }

    /// What may sit on the clipboard from this import: cleared once it's saved, never before, since if the write failed
    /// the clipboard may be the user's only copy.
    pub fn secrets(&self) -> Vec<String> {
        let ovpn = self.ovpn.iter().flat_map(|(text, _)| [text.clone(), self.pass.clone()]);
        let forti = self.forti.iter().map(|_| ()).chain(self.proxy.iter().map(|_| ())).map(|_| self.pass.clone());
        let mut out: Vec<String> =
            self.wg.iter().cloned().chain(ovpn).chain(forti).chain(self.link.iter().cloned()).collect();
        out.retain(|s| !s.is_empty());
        out.dedup();
        out
    }

    /// A field of the open prompt was edited: its error goes, and a changed link drops the warning too. The FortiGate
    /// prompt's gateway and the proxy prompt's port come in `link`.
    pub fn edited(&mut self, name: &str, user: &str, pass: &str, link: &str, realm: &str, certs: &str) {
        if let Some(f) = &mut self.forti {
            *f = Forti { gateway: link.into(), realm: realm.into(), certs: certs.into() };
        } else if let Some(p) = &mut self.proxy {
            p.port = link.into();
            self.warning = None;
        } else if self.link.as_deref().is_some_and(|l| l != link) {
            self.warning = None;
            self.link = Some(link.into());
        }
        (self.name, self.user, self.pass) = (name.into(), user.into(), pass.into());
        self.error = None;
    }
}

/// The prompt open: `kind` "wg" (a name), "ovpn" (a name and a login), "ss" (a link and a name), "forti" (a gateway,
/// a name, a login, a realm and certificates) or "socks5" (a port, a name and a login), "" none.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct PromptView {
    pub kind: String,
    pub title: String,
    /// Under the title: what the name is for.
    pub text: String,
    pub confirm: String,
    pub danger: bool,
    /// Import can be clicked.
    pub ready: bool,
    /// The name it starts with, and the other fields of the FortiGate prompt (`link` its gateway), filled in from a file,
    /// and of a saved proxy's (`link` its port).
    pub name: String,
    pub user: String,
    pub pass: String,
    pub link: String,
    pub realm: String,
    pub certs: String,
    /// "Weak security: …" or what to know about a proxy's program, and why the last import failed; "" none.
    pub warning: String,
    pub error: String,
}

/// Both prompts stay open on a bad input and say why, keeping what was typed.
pub fn prompt(d: &Draft) -> PromptView {
    let (kind, title, text) = match () {
        _ if d.wg.is_some() => ("wg", "Name this server", "Shown on your routes and in Apps. You can rename it later."),
        _ if d.ovpn.is_some() => ("ovpn", "OpenVPN server", ""),
        _ if d.link.is_some() => ("ss", "Shadowsocks link", ""),
        _ if d.forti.is_some() => {
            ("forti", "FortiGate SSL VPN", "The gateway FortiClient or openfortivpn connects to, and your login there.")
        }
        _ if d.proxy.is_some() => (
            "socks5",
            "SOCKS5 proxy",
            "A proxy that a program of yours runs on this computer, such as ssh -D. Start it first, so unbraid can see \
             which program that is.",
        ),
        _ => return PromptView::default(),
    };
    let forti = d.forti.clone().unwrap_or_default();
    let proxy = d.proxy.as_ref();
    let warned = kind != "wg" && d.warning.is_some();
    let filled = |s: &String| if ["forti", "socks5"].contains(&kind) { s.clone() } else { String::new() };
    PromptView {
        kind: kind.into(),
        title: title.into(),
        text: text.into(),
        confirm: match proxy {
            Some(_) if !warned => "Continue",
            Some(p) if p.was.is_some() => "Save",
            Some(_) => "Add",
            None if warned => "Import anyway",
            None => "Import",
        }
        .into(),
        danger: warned && proxy.is_none(),
        ready: d.link.as_deref().is_none_or(|l| !l.trim().is_empty())
            && proxy.is_none_or(|p| !p.port.trim().is_empty())
            && d.forti.as_ref().is_none_or(|f| !f.gateway.trim().is_empty()),
        name: d.name.clone(),
        user: filled(&d.user),
        pass: filled(&d.pass),
        link: proxy.map_or(forti.gateway, |p| p.port.clone()),
        realm: forti.realm,
        certs: forti.certs,
        warning: match d.warning.clone() {
            Some(w) if warned && proxy.is_none() => format!("Weak security: {w}"),
            w => w.filter(|_| warned).unwrap_or_default(),
        },
        error: d.error.clone().unwrap_or_default(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: &str = "5p4RkybdRU5uaDi90eu4KZPTFif0lKCg4Qp6t1c4F30=";

    fn wg(allowed: &str) -> String {
        format!(
            "[Interface]\nPrivateKey = {KEY}\nAddress = 10.8.0.2/32\n\n[Peer]\nPublicKey = {KEY}\nEndpoint = 203.0.113.7:51820\nAllowedIPs = {allowed}\n"
        )
    }

    /// FortiGate: typed in from Add connection, or an openfortivpn config file opening the same prompt filled in (its
    /// password asked for when the file has none). A bad gateway keeps the prompt open with why; the password is what
    /// may sit on the clipboard.
    #[test]
    fn fortigate_server() {
        let mut d = Draft::default();
        d.fortinet();
        let p = prompt(&d);
        assert_eq!(("forti", false), (p.kind.as_str(), p.ready), "no gateway yet");
        d.edited("", "ana", "pw", "vpn example", "", "");
        assert!(prompt(&d).ready);
        assert_eq!(None, d.import());
        assert!(d.error.as_deref().is_some_and(|e| e.contains("gateway")), "{:?}", d.error);
        d.edited("", "ana", "pw", "vpn.example.com:10443", "staff", "");
        assert_eq!(None, d.error);
        let f = d.import().expect("saved").forti.expect("a FortiGate server");
        assert_eq!(
            ("vpn.example.com", "vpn.example.com:10443", "staff"),
            (f.name.as_str(), f.gateway.as_str(), f.realm.as_str())
        );
        assert_eq!(vec!["pw".to_string()], d.secrets());

        let cert = "e46d4aff08ba6914e64daa85bc6112a422fa7ce16631bff0b592a28556f993db";
        d.file("any", None);
        let config =
            format!("host = vpn.example.com\nport = 8443\nusername = ana\ntrusted-cert = {cert}\nset-dns = 0\n");
        assert_eq!(None, d.picked(Some(&config), "config"));
        let p = prompt(&d);
        assert_eq!(
            ("forti", "vpn.example.com:8443", "ana", "", cert, "config"),
            (p.kind.as_str(), p.link.as_str(), p.user.as_str(), p.pass.as_str(), p.certs.as_str(), p.name.as_str())
        );
        d.edited("Work", &p.user, "pw", &p.link, &p.realm, &p.certs);
        let f = d.import().unwrap().forti.unwrap();
        assert_eq!(("Work", vec![cert.to_string()]), (f.name.as_str(), f.trusted_cert));
        d.file("any", None);
        let refused = d.picked(Some("host = vpn.example.com\nuser-cert = /etc/me.pem\n"), "config");
        assert!(refused.is_some_and(|e| e.contains("certificate")));
    }

    /// A proxy on this computer: the program that listens on its port is named, said once before it is saved, and again
    /// when the port changes; a port that can't be, or half a login, stays in the prompt with why.
    #[test]
    fn proxy_on_this_computer() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port().to_string();
        let me = std::env::current_exe().unwrap().to_string_lossy().into_owned();
        let mut d = Draft::default();
        d.socks5(None);
        let p = prompt(&d);
        assert_eq!(("socks5", false, "Continue"), (p.kind.as_str(), p.ready, p.confirm.as_str()));
        d.edited("", "", "", "10a80", "", "");
        assert_eq!((None, Some("Choose a port from 1 to 65535.")), (d.import(), d.error.as_deref()));
        d.edited("", "ana", "", &port, "", "");
        assert!(
            d.import().is_none() && d.error.as_deref().is_some_and(|e| e.contains("both a username and a password"))
        );
        d.edited("", "ana", "pw", &port, "", "");
        assert_eq!((None, None), (d.import(), d.error.clone()));
        let p = prompt(&d);
        assert_eq!(("Add", false), (p.confirm.as_str(), p.danger));
        assert!(p.warning.contains("runs this proxy. unbraid will keep it on Direct"), "{}", p.warning);
        let v = d.import().expect("saved");
        let made = v.socks5.clone().unwrap();
        assert_eq!(
            ("SOCKS5 proxy", port.as_str(), "ana"),
            (made.name.as_str(), &*made.port.to_string(), &*made.username)
        );
        assert_eq!((Some(&me), false), (made.program.as_ref(), made.allow_udp));
        assert_eq!(vec!["pw".to_string()], d.secrets());

        // Changing it: filled in, and nothing to say while the same program runs it.
        let v = OwnServer { id: "p".into(), socks5: Some(Socks5Profile { allow_udp: true, ..made }), ..v };
        d.socks5(Some(&v));
        let p = prompt(&d);
        assert_eq!((port.as_str(), "ana", "pw"), (p.link.as_str(), p.user.as_str(), p.pass.as_str()));
        d.edited("Tunnel", "", "", &port, "", "");
        // Restored without its login: that is said while none is typed.
        let mut bare = d.clone();
        bare.proxy.as_mut().unwrap().was.as_mut().unwrap().keyless = true;
        assert!(bare.import().is_none() && prompt(&bare).warning.starts_with("Its login is missing"));
        assert!(bare.import().is_some(), "said once");
        bare.edited("Tunnel", "ana", "pw", &port, "", "");
        assert!(bare.import().is_some(), "nothing to say");
        let to = d.import().expect("saved at once");
        let p = to.socks5.unwrap();
        assert_eq!(("p", "Tunnel", true, Some(&me)), (&*to.id, &*p.name, p.username.is_empty(), p.program.as_ref()));
        // A port nobody listens on: the one named stays, and a new proxy is saved without, once that was said.
        drop(listener);
        assert_eq!(Some(me), d.import().unwrap().socks5.unwrap().program);
        d.socks5(None);
        d.edited("", "", "", &port, "", "");
        assert!(d.import().is_none() && prompt(&d).warning.starts_with("No program listens on port"));
        d.edited("Later", "", "", &port, "", "");
        assert!(d.import().is_none(), "said again after an edit");
        assert_eq!(None, d.import().unwrap().socks5.unwrap().program);
    }

    /// Files over 64 KB aren't read at all; a file's name, without its extension, names the server.
    #[test]
    fn reads_small_files_only() {
        let dir = tempfile::tempdir().unwrap();
        let small = dir.path().join("Home lab.conf");
        std::fs::write(&small, wg("0.0.0.0/0")).unwrap();
        assert_eq!(Some(wg("0.0.0.0/0")), read_capped(&small));
        let big = dir.path().join("big.ovpn");
        std::fs::write(&big, vec![b'#'; CAP + 1]).unwrap();
        assert_eq!(None, read_capped(&big));
        std::fs::write(&big, vec![b'#'; CAP]).unwrap();
        assert!(read_capped(&big).is_some());
        assert_eq!(None, read_capped(&dir.path().join("missing")));
        assert_eq!(
            ("Home lab", "a.b", "Imported", "noext"),
            (
                file_name(&small).as_str(),
                file_name(Path::new("a.b.conf")).as_str(),
                file_name(Path::new(".conf")).as_str(),
                file_name(Path::new("noext")).as_str()
            )
        );
        assert_eq!(40, file_name(Path::new(&format!("{}.conf", "x".repeat(60)))).len());
        assert_eq!("ab", file_name(Path::new("\u{202E}a\nb\u{200F} .conf")));
    }

    /// A WireGuard file opens the name prompt, prefixed from a provider's guide; one that only reaches some addresses
    /// fails before it, and so does a file that couldn't be read.
    #[test]
    fn wireguard_file() {
        let mut d = Draft::default();
        d.file("any", None);
        assert_eq!(None, d.picked(Some(&wg("0.0.0.0/0")), "lab"));
        let p = prompt(&d);
        assert_eq!(
            ("wg", "Name this server", "lab", "Import", true),
            (p.kind.as_str(), p.title.as_str(), p.name.as_str(), p.confirm.as_str(), p.ready)
        );
        d.edited("  My VPS  ", "", "", "", "", "");
        let s = d.import().expect("saved");
        assert_eq!(("My VPS", "WireGuard"), (s.name().as_str(), s.kind()));
        assert_eq!(vec![wg("0.0.0.0/0")], d.secrets());
        d.file("wg", Some("PureVPN"));
        assert_eq!(None, d.picked(Some(&wg("0.0.0.0/0")), "nl1"));
        assert_eq!("PureVPN · nl1", d.name);
        assert_eq!(
            Some("This config only reaches 10.0.0.0/8; import it under Settings → Local & home access → Home WireGuard tunnel instead".to_string()),
            d.picked(Some(&wg("10.0.0.0/8")), "lan"),
            "a split tunnel is no route"
        );
        assert_eq!(Some(UNREADABLE.to_string()), d.picked(None, "x"));
    }

    /// Shadowsocks: a weak cipher is said once, and the next Import goes ahead; editing the link asks again.
    #[test]
    fn shadowsocks_weak_cipher() {
        use base64::Engine;
        let link = format!(
            "ss://{}@198.51.100.4:8388#Outline",
            base64::engine::general_purpose::STANDARD.encode("aes-256-cfb:pw")
        );
        let mut d = Draft::default();
        d.shadowsocks();
        assert!(!prompt(&d).ready, "nothing to import yet");
        d.edited("", "", "", &link, "", "");
        assert_eq!(None, d.import());
        let p = prompt(&d);
        assert_eq!(("Import anyway", true), (p.confirm.as_str(), p.danger));
        assert!(p.warning.starts_with("Weak security: ") && p.warning.contains("aes-256-cfb"), "{}", p.warning);
        let s = d.import().expect("imported anyway");
        assert_eq!("Outline", s.name());
        // A long name in the link is shortened, and the one typed replaces it.
        let long = format!("{link}{}", "x".repeat(200));
        d.edited("", "", "", &long, "", "");
        assert_eq!(128, d.import().or_else(|| d.import()).expect("shortened").name().len());
        d.edited(" Work\u{202E} ", "", "", &long, "", "");
        assert_eq!("Work", d.import().or_else(|| d.import()).expect("typed").name());
        d.edited("", "", "", &format!("{link} "), "", "");
        assert_eq!(None, d.warning);
        d.edited("", "", "", "ss://nonsense", "", "");
        assert_eq!(None, d.import());
        assert!(prompt(&d).error.len() > 5, "the reason stays in the prompt");
    }
}
