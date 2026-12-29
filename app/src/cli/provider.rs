//! `unbraid provider`: signing in and out, and each provider's settings.

use super::place::{Source, signed_in};
use super::serve::{signed_out, table, until};
use super::*;
use crate::limits::LIMIT_OPT;
use crate::providers::{Field, Opt, PORT_OPT, Provider, proton, proton_directory};
use crate::ui::{Ui, settings as logic};
use indexmap::IndexMap;
use serde_json::json;
use std::ops::RangeInclusive;
use std::sync::Arc;

#[derive(Subcommand, Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(rename_all = "kebab-case")]
pub enum ProviderCmd {
    /// Every provider, the ones signed in marked, and what each sign-in asks for
    List,
    /// A provider's sign-in fields, settings, device slot, plan and connection limit
    Show { provider: String },
    /// Sign in. Fields that aren't secret: --field KEY=VALUE; secret ones from --stdin KEY or --field-file KEY=FILE.
    /// Proton VPN signed in with its config alone takes username and password later too, for Proton's own server list
    SignIn {
        provider: String,
        /// A field that isn't secret, as KEY=VALUE (unbraid provider show PROVIDER lists the keys)
        #[arg(long = "field", value_name = "KEY=VALUE")]
        fields: Vec<String>,
        /// A field read from this file: a secret, or a whole config file
        #[arg(long = "field-file", value_name = "KEY=FILE")]
        files: Vec<String>,
        /// The field read from stdin (all of it, a final line break dropped)
        #[arg(long = "stdin", value_name = "KEY")]
        stdin: Option<String>,
        /// A field read from a QR code in this picture
        #[arg(long = "field-qr", value_name = "KEY=PICTURE")]
        qr: Vec<String>,
        /// When every device slot is taken: sign out all the account's other devices, on every computer and phone (IVPN)
        #[arg(long)]
        #[serde(default)]
        sign_out_others: bool,
        #[arg(skip)]
        input: Vec<(String, String)>,
    },
    /// Sign out of a provider: its routes' apps wait until you sign in again or move them
    SignOut { provider: String },
    /// End the sign-in to Proton that gives Proton VPN's own server list. The account stays, and so does its config
    Disconnect { provider: String },
    /// Change one of a provider's settings (unbraid provider show PROVIDER lists them), or its connection limit ("limit")
    Set { provider: String, key: String, value: String },
    /// Read a provider's countries and servers again
    Refresh { provider: String },
    /// How a provider measured one of its servers lately: delay and packet loss (AirVPN). It learns the server's name
    Server { provider: String, server: String },
}

/// A sign-in's fields as typed: a secret one only from a file or stdin, a QR code's picture by its full path (the
/// running unbraid reads it).
pub(super) fn sign_in_input(
    provider: &str,
    fields: &[String],
    files: &[String],
    stdin: Option<&str>,
    qr: &[String],
) -> Result<Vec<(String, String)>, String> {
    let secret = |key: &str| {
        providers::all()
            .into_iter()
            .find(|p| p.id() == provider || p.name().eq_ignore_ascii_case(provider))
            .and_then(|p| p.fields().into_iter().find(|f| f.key == key))
            .is_some_and(|f| f.secret)
    };
    let mut input = vec![];
    for f in fields {
        let (k, v) = pair(f)?;
        if secret(&k) {
            return Err(format!("{k} is secret: give it with --stdin {k} or --field-file {k}=FILE"));
        }
        input.push((k, v));
    }
    for f in files {
        let (k, path) = pair(f)?;
        let text = file_text(Path::new(&path))?;
        // A one-line secret file ends with a line break that isn't part of it; a config file keeps its own.
        input.push((k, if text.trim_end().contains('\n') { text } else { text.trim_end_matches(['\n', '\r']).into() }));
    }
    if let Some(k) = stdin {
        let text = stdin_text()?;
        input.push((
            k.to_string(),
            text.strip_suffix('\n').map(|t| t.strip_suffix('\r').unwrap_or(t)).unwrap_or(&text).into(),
        ));
    }
    for f in qr {
        let (k, path) = pair(f)?;
        input.push((format!("qr:{k}"), absolute(Path::new(&path))?.to_string_lossy().into_owned()));
    }
    Ok(input)
}

pub(super) fn find_provider(id: &str) -> Option<&'static dyn Provider> {
    providers::all().into_iter().find(|p| p.id() == id || p.name().eq_ignore_ascii_case(id))
}

pub(super) fn no_provider(id: &str) -> Reply {
    Reply::fail(NOT_FOUND, format!("No provider {id} (unbraid provider list)"))
}

fn fields_json(p: &dyn Provider) -> Vec<Value> {
    p.fields().iter().map(|f| json!({ "key": f.key, "label": f.label, "secret": f.secret, "file": f.file, "qr": f.qr, "optional": f.optional, "switch": f.switch, "hint": f.hint })).collect()
}

/// `p`'s settings with `account`, as its page has them; Proton's list switch too, which the page shows apart.
fn settings(p: &dyn Provider, account: &str) -> Vec<Opt> {
    let list = proton::of(p.id()).map(|_| Opt::new(proton::SWITCH, proton::SWITCH_NAME, ""));
    logic::provider_opts(p, account).into_iter().chain(list).collect()
}

/// The port numbers setting `o` of provider `p` takes besides its choices.
fn typed_ports(p: &dyn Provider, o: &Opt) -> &'static [RangeInclusive<i32>] {
    if o.key == PORT_OPT { p.typed_ports() } else { &[] }
}

/// What setting `o` of provider `p` takes: "on" and "off", `or` between them, or its choices, and a port of its own.
fn choices(p: &dyn Provider, o: &Opt, or: &str) -> String {
    if o.choices.is_empty() {
        return ["on", "off"].join(or);
    }
    let mut all: Vec<String> = o.choices.iter().map(|(k, _)| k.clone()).collect();
    if !typed_ports(p, o).is_empty() {
        all.push(format!("any of {}", providers::port_ranges(p)));
    }
    all.join(", ")
}

pub(super) fn provider(ui: &Arc<Ui>, c: &ProviderCmd) -> Reply {
    let accounts = ui.store().current_accounts();
    match c {
        ProviderCmd::List => {
            let all = providers::all();
            let rows: Vec<Vec<String>> = all
                .iter()
                .map(|p| {
                    let fields = p
                        .fields()
                        .iter()
                        .map(|f| if f.secret { format!("{}*", f.key) } else { f.key.clone() } + if f.optional { "?" } else { "" })
                        .collect::<Vec<_>>()
                        .join(", ");
                    vec![
                        if accounts.contains_key(p.id()) { "*".into() } else { String::new() },
                        p.id().into(),
                        p.name().into(),
                        fields,
                    ]
                })
                .collect();
            let data: Vec<Value> = all
                .iter()
                .map(|p| json!({ "id": p.id(), "name": p.name(), "signed_in": accounts.contains_key(p.id()), "fields": fields_json(*p) }))
                .collect();
            Reply::ok(format!(
                "{}\n* signed in; a field marked * is secret: give it on stdin or in a file; one marked ? is optional",
                table(&["", "ID", "NAME", "SIGN-IN FIELDS"], &rows)
            ))
            .with(json!(data))
        }
        ProviderCmd::Show { provider: id } => {
            let Some(p) = find_provider(id) else { return no_provider(id) };
            let s = ui.store().current();
            let mut data = json!({ "id": p.id(), "name": p.name(), "signed_in": accounts.contains_key(p.id()), "fields": fields_json(p), "help": p.help() });
            let mut text = format!(
                "{} ({})\nSign-in fields: {}",
                p.name(),
                p.id(),
                p.fields()
                    .iter()
                    .map(|f| {
                        let all = [(f.secret, "secret"), (f.switch, "on or off"), (f.optional, "optional")];
                        let notes: Vec<_> = all.into_iter().filter_map(|(is, note)| is.then_some(note)).collect();
                        if notes.is_empty() { f.key.clone() } else { format!("{} ({})", f.key, notes.join(", ")) }
                    })
                    .collect::<Vec<_>>()
                    .join(", ")
            );
            if let Some(account) = accounts.get(p.id()) {
                let opts = settings(p, account);
                let value = |k: &str| match k {
                    proton::SWITCH => if proton::third_party(account) { "on" } else { "off" }.into(),
                    _ => s.opt(p.id(), k).or_else(|| providers::default_opt(p.id(), k)).unwrap_or_default(),
                };
                let own = proton::of(p.id()).map(|_| proton::session(account));
                let countries = own.iter().flatten().find_map(|s| proton_directory::countries(&s.uid)).map(|c| c.len());
                let rows: Vec<Vec<String>> = opts
                    .iter()
                    .map(|o| vec![o.key.clone(), value(&o.key), choices(p, o, ", "), o.label.clone()])
                    .collect();
                let limit = p.limit(account);
                let quantum_safe = p.quantum_safe(account);
                let device = p.device(account);
                let plan = p.plan(account);
                let live = ui.live();
                let in_use =
                    live.counts.ask(p, account, || live.tunnels(p.id())).or(device.as_ref().and_then(|d| d.used));
                let set = s.opt(p.id(), LIMIT_OPT);
                let most = match (&set, limit.value) {
                    (None, None) if limit.no_fixed_cap => "no fixed one".to_string(),
                    (Some(n), _) if limit.no_fixed_cap => format!("no fixed one, warning at {n} {}s", limit.unit),
                    _ => {
                        let n = set.clone().or(limit.value.map(|v| v.to_string()));
                        format!("{} {}s", n.as_deref().unwrap_or("unknown"), limit.unit)
                    }
                };
                text = format!(
                    "{text}\nSigned in{}{}{}{}\nConnection limit: {most}{}{}\n{}",
                    plan.as_ref().map_or(String::new(), |v| format!(" · {v}")),
                    quantum_safe.map_or("", |on| if on {
                        "\nQuantum-safe connection: on"
                    } else {
                        "\nQuantum-safe connection: not yet, it comes with the next new key"
                    }),
                    device.as_ref().map_or(String::new(), |d| format!("\n{}", d.line)),
                    match (&own, countries) {
                        (None, _) => String::new(),
                        (Some(None), _) => "\nProton's own server list: not signed in".into(),
                        (Some(_), None) => "\nProton's own server list: signed in, not here yet".into(),
                        (Some(_), Some(n)) => format!("\nProton's own server list: signed in, {n} countries"),
                    },
                    if limit.per_tunnel { ", one per tunnel" } else { "" },
                    in_use.map_or(String::new(), |n| format!("; {n} in use now")),
                    table(&["SETTING", "VALUE", "CHOICES", "WHAT"], &rows),
                );
                data["settings"] = json!(opts.iter().map(|o| json!({ "key": o.key, "label": o.label, "value": value(&o.key),
                    "choices": o.choices.iter().map(|(k, l)| json!({ "value": k, "label": l })).collect::<Vec<_>>(),
                    "ranges": typed_ports(p, o).iter().map(|r| json!([r.start(), r.end()])).collect::<Vec<_>>(), "advanced": o.advanced })).collect::<Vec<_>>());
                data["quantum_safe"] = json!(quantum_safe);
                data["limit"] = json!({ "unit": limit.unit, "per_tunnel": limit.per_tunnel, "provider_says": limit.value, "no_fixed_cap": limit.no_fixed_cap, "set": set });
                data["device"] = json!(device.map(|d| json!({ "line": d.line, "url": d.url, "used": d.used })));
                data["plan"] = json!(plan);
                data["in_use"] = json!(in_use);
                data["proton_list"] = json!(own.map(|s| json!({ "signed_in": s.is_some(), "countries": countries })));
            }
            Reply::ok(text).with(data)
        }
        ProviderCmd::SignIn { provider: id, fields, input, sign_out_others, .. } => {
            sign_in(ui, id, fields, input, *sign_out_others)
        }
        ProviderCmd::SignOut { provider: id } => {
            let Some(p) = find_provider(id) else { return no_provider(id) };
            if !accounts.contains_key(p.id()) {
                return Reply::ok(format!("Not signed in to {}", p.name()));
            }
            ui.sign_out(p.id());
            signed_out(ui, &[p.id().into()], || !ui.store().current_accounts().contains_key(p.id()))
        }
        ProviderCmd::Disconnect { provider: id } => {
            let Some(p) = find_provider(id) else { return no_provider(id) };
            let on = |ui: &Ui| ui.store().current_accounts().get(p.id()).is_some_and(|a| proton::session(a).is_some());
            if proton::of(p.id()).is_none() {
                return Reply::fail(USAGE, format!("{} has one server list: this is for Proton VPN", p.name()));
            }
            if !on(ui) {
                return Reply::ok("Not signed in to Proton for its server list");
            }
            ui.drop_list(p.id());
            Reply::ok("")
        }
        ProviderCmd::Set { provider: id, key, value } => {
            let (p, account) = match signed_in(ui, id) {
                Ok(x) => x,
                Err(e) => return e,
            };
            if key == "limit" || key == LIMIT_OPT {
                let v = logic::clean(&format!("limit:{}", p.id()), value);
                if v != *value || !logic::valid(&format!("limit:{}", p.id()), &v) {
                    return Reply::fail(USAGE, "The limit is 1 to 999, or \"\" for what the provider says");
                }
                ui.set_opt(p.id(), LIMIT_OPT, &v);
                return Reply::ok("");
            }
            let opts = settings(p, &account);
            let Some(o) = opts.iter().find(|o| o.key == *key) else {
                return Reply::fail(
                    NOT_FOUND,
                    format!("{} has no setting {key} (unbraid provider show {})", p.name(), p.id()),
                );
            };
            let ok = if o.choices.is_empty() {
                value == "on" || value == "off"
            } else {
                o.choices.iter().any(|(k, _)| k == value)
                    || !typed_ports(p, o).is_empty() && providers::takes_port(p, value)
            };
            if !ok {
                return Reply::fail(USAGE, format!("{key} takes {}", choices(p, o, " or ")));
            }
            ui.set_opt(p.id(), key, value);
            Reply::ok(if key == proton::SWITCH && value == "on" { proton::TRUST } else { "" })
        }
        ProviderCmd::Refresh { provider: id } => {
            let (p, account) = match signed_in(ui, id) {
                Ok(x) => x,
                Err(e) => return e,
            };
            let n = match Source::of(p, &account, None).and_then(|s| s.countries(ui, p.id(), true)) {
                Ok(list) => list.len(),
                Err(e) => return e,
            };
            Reply::ok(format!("{n} countries")).with(json!({ "countries": n }))
        }
        ProviderCmd::Server { provider: id, server } => {
            let Some(p) = find_provider(id) else { return no_provider(id) };
            if !p.reports_quality() {
                return Reply::fail(FAILED, format!("{} doesn't publish how its servers did", p.name()));
            }
            let Some(q) = p.quality(server) else {
                return Reply::fail(FAILED, format!("{} didn't say how {server} did. Try again later.", p.name()));
            };
            Reply::ok(format!("{server}, last {} days: {}", q.days, q.line())).with(json!({ "provider": p.id(),
                "server": server, "days": q.days, "delay_ms": q.delay, "loss_percent": q.loss, "line": q.line() }))
        }
    }
}

/// Signs in as the window's form does, then answers with how it went: signed in, the provider's question (exit code
/// 4: answer it with the field it names), or why not. `sign_out_others`: the user agrees to that, should the account be
/// full; it is asked for only then, and only for this command.
fn sign_in(ui: &Arc<Ui>, id: &str, typed_in: &[String], input: &[(String, String)], sign_out_others: bool) -> Reply {
    let Some(p) = find_provider(id) else { return no_provider(id) };
    let id = p.id();
    let account = || ui.store().current_accounts().get(id).cloned();
    // Signed in with its config alone, Proton's account still takes a sign-in to Proton, for its own server list.
    let adds = proton::of(id).filter(|_| account().is_some_and(|a| proton::lacks_list(id, &a)));
    if account().is_some() && (adds.is_none() || input.is_empty()) {
        return Reply::ok(format!("Already signed in to {}", p.name()));
    }
    let mut typed = IndexMap::new();
    for (k, v) in input {
        match k.strip_prefix("qr:") {
            Some(k) => match crate::ui::qr::decode(Path::new(v)).filter(|t| !t.trim().is_empty()) {
                Some(t) => typed.insert(k.to_string(), t.trim().chars().take(200).collect()),
                None => return Reply::fail(FAILED, format!("No QR code found in {v}")),
            },
            None => typed.insert(k.clone(), v.clone()),
        };
    }
    let asked = ui.forms.borrow().challenges.get(id).map(|c| c.field.clone());
    let fields = adds.map_or_else(|| p.fields(), |p| p.list_fields());
    let on_or_off = |f: &&Field| f.switch && typed.get(&f.key).is_some_and(|v| v != "on" && v != "off");
    if let Some(f) = fields.iter().find(on_or_off) {
        return Reply::fail(USAGE, format!("{} takes on or off", f.key));
    }
    let known: Vec<String> = fields.into_iter().chain(asked.clone()).map(|f| f.key).collect();
    if let Some(k) = typed.keys().find(|k| !known.contains(k)) {
        return Reply::fail(USAGE, format!("{} asks for {}, not {k}", p.name(), known.join(", ")));
    }
    // The question's field is known only here: a secret answer given on the command line is refused as the form's are.
    if let Some(f) = asked.filter(|f| f.secret && typed_in.iter().any(|t| t.split('=').next() == Some(f.key.as_str())))
    {
        return Reply::fail(
            USAGE,
            format!("{} is secret: give it with --stdin {} or --field-file {}=FILE", f.key, f.key, f.key),
        );
    }
    ui.withdraw_forced(id);
    let offered = || sign_out_others && ui.forms.borrow().full.contains_key(id);
    // Known to be full while it asks a question: the answer goes with the agreement at once, as a code works only once.
    let mut agreed = offered() && ui.forms.borrow().challenges.contains_key(id);
    loop {
        ui.sign_in(id, typed.clone(), agreed);
        ui.withdraw_forced(id);
        until(Duration::from_secs(1), || ui.signing.borrow().contains(id) || account().is_some());
        if !until(Duration::from_secs(120), || !ui.signing.borrow().contains(id)) {
            return Reply::fail(FAILED, "The sign-in is taking long; the window shows how it ends");
        }
        if agreed || !offered() {
            break;
        }
        agreed = true;
    }
    match account() {
        Some(_) if adds.is_none() => return Reply::ok(format!("Signed in to {}", p.name())),
        Some(a) if !proton::lacks_list(id, &a) => return Reply::ok("Signed in to Proton for its server list"),
        _ => {}
    }
    let f = ui.forms.borrow().clone();
    if let Some(c) = f.challenges.get(id) {
        let option = if sign_out_others { "--sign-out-others " } else { "" };
        let mut text = format!(
            "{}\nAnswer with: unbraid provider sign-in {id} {option}{} again",
            c.message,
            if c.field.secret { format!("--stdin {}", c.field.key) } else { format!("--field {}=…", c.field.key) }
        );
        let mut picture = None;
        if let Some(img) = &c.image {
            let file = crate::paths::runtime().map(|d| d.join(format!("captcha-{id}.png")));
            if let Ok(file) = file
                && std::fs::write(&file, img).is_ok()
            {
                text = format!("{text}\nThe picture: {}", file.display());
                picture = Some(file);
            }
        }
        let mut data =
            json!({ "question": c.message, "field": c.field.key, "secret": c.field.secret, "picture": picture });
        if sign_out_others {
            data["option"] = "--sign-out-others".into();
        }
        return Reply::fail(ASK, text).with(data);
    }
    let error = f.errors.get(id).cloned().unwrap_or_else(|| "The sign-in didn't finish".into());
    let link = f.links.get(id).map(|l| format!("\n{l}")).unwrap_or_default();
    if let Some(o) = f.full.get(id) {
        let text = format!("{error}{link}\n{}\nTo agree to that, repeat the command with --sign-out-others", o.confirm);
        return Reply::fail(ASK, text)
            .with(json!({ "question": o.confirm, "option": "--sign-out-others", "link": f.links.get(id) }));
    }
    Reply::fail(FAILED, format!("{error}{link}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cli::serve::tests::{ask, nord};
    use crate::providers::tests::offline;
    use crate::ts_login::SignIn;
    use crate::ui::tests::{base, ctl, signing_out, world};
    use std::sync::atomic::Ordering;

    /// A secret field is never taken from the command line, where every user's `ps` reads it.
    #[test]
    fn secrets_stay_off_the_command_line() {
        let e = sign_in_input("mullvad", &["account=1234".into()], &[], None, &[]).unwrap_err();
        assert!(e.contains("--stdin account"), "{e}");
        let dir = tempfile::tempdir().unwrap();
        let f = dir.path().join("acct");
        std::fs::write(&f, "1234 5678\n").unwrap();
        let input = sign_in_input("mullvad", &[], &[format!("account={}", f.display())], None, &[]).unwrap();
        assert_eq!(vec![("account".to_string(), "1234 5678".to_string())], input);
    }

    /// What the window says of a list that couldn't be read, or a device slot that couldn't be released, is said here
    /// too.
    #[test]
    fn what_failed_is_said_here_too() {
        let (_held, _turn) = (offline(), signing_out());
        let account = json!({ "privateKey": "k", "address": ["10.0.0.2/32"], "dns": ["10.0.0.1"], "port": 1637, "mtu": 1320,
            "apiKey": "a".repeat(32), "device": "unbraid", "deviceId": "d-1", "ownDevice": true });
        let w = world(base(), &[("nord", "{}"), ("airvpn", &account.to_string())]);
        let r = ask(&w, Cmd::Provider(ProviderCmd::Refresh { provider: "airvpn".into() }));
        assert_eq!((FAILED, "Couldn't reach AirVPN. Check the connection."), (r.code, r.text.as_str()));
        let sign_out = |p: &str| {
            let r = ask(&w, Cmd::Provider(ProviderCmd::SignOut { provider: p.into() }));
            assert!(!w.ui.store().current_accounts().contains_key(p));
            (r.code, r.text)
        };
        let kept = "Couldn't release this computer's device slot at AirVPN (unbraid) yet. unbraid keeps trying until you dismiss this notice, or you can remove it in your AirVPN account.";
        assert_eq!((OK, kept.to_string()), sign_out("airvpn"));
        // Again with the notice still up: said again. Another provider's sign-out doesn't repeat it.
        w.ui.store().account("airvpn", Some(&account.to_string()));
        assert_eq!((OK, kept.to_string()), sign_out("airvpn"));
        assert_eq!((OK, String::new()), sign_out("nord"));
    }

    /// How a server did, for a provider that says so; a gap in its samples is null in the JSON.
    #[test]
    fn a_servers_measurements() {
        let _held = offline();
        let w = world(base(), &[]);
        let server =
            |p: &str, s: &str| ask(&w, Cmd::Provider(ProviderCmd::Server { provider: p.into(), server: s.into() }));
        let said = |r: Reply| (r.code, r.text);
        assert_eq!((FAILED, "NordVPN doesn't publish how its servers did".into()), said(server("nord", "nl1")));
        assert_eq!(
            (FAILED, "AirVPN didn't say how Chara did. Try again later.".into()),
            said(server("airvpn", "Chara"))
        );
        *crate::providers::airvpn::HISTORY.write().unwrap() = Arc::new(|_| {
            Ok(r#"{"panels":{"rtt":{"series":{"rtt":[[1,3.1],[2,null]]}},"ploss":{"series":{"ploss":[[1,0]]}}}}"#
                .into())
        });
        let r = server("AirVPN", "Chara");
        assert_eq!((json!([3.1, null]), json!([0.0])), (r.data["delay_ms"].clone(), r.data["loss_percent"].clone()));
        assert_eq!((OK, "Chara, last 7 days: Delay 3.1 ms on average (3.1 to 3.1), packet loss 0%".into()), said(r));
    }

    /// Signing out of everything keeps Tailscale's setting: it is done all the same, and names all that is left behind.
    #[test]
    fn signing_out_of_everything_ends_with_tailscale_on() {
        let _turn = signing_out();
        let mut s = base();
        s.home.tailscale = true;
        let w = world(s, &[("nord", "{}"), ("mullvad", "not an account")]);
        // A VPN that won't stop: said each time.
        for _ in 0..2 {
            ctl::REFUSES.store(true, Ordering::SeqCst);
            let r = ask(&w, Cmd::SignOutAll { yes: true });
            ctl::REFUSES.store(false, Ordering::SeqCst);
            assert_eq!((FAILED, "Couldn't stop the VPN to sign out. Try again."), (r.code, r.text.as_str()));
        }
        w.ui.notice.send_replace(None);
        w.ui.store().set_ts_node(Some(SignIn::Browser));
        ctl::LOGS_OUT.store(false, Ordering::SeqCst);
        let r = ask(&w, Cmd::SignOutAll { yes: true });
        ctl::LOGS_OUT.store(true, Ordering::SeqCst);
        let left = "Couldn't log this computer out of Tailscale. Remove it in your tailnet's admin console.\nCouldn't release this computer's device slot at Mullvad yet. unbraid keeps trying until you dismiss this notice, or you can remove it in your Mullvad account.";
        assert_eq!((OK, left), (r.code, r.text.as_str()));
        assert!(w.setup().tailscale() && w.ui.store().current_accounts().is_empty());
        w.ui.notice.send_replace(None);
        w.ui.store().account("nord", Some("{}"));
        let r = ask(&w, Cmd::SignOutAll { yes: true });
        assert_eq!((OK, ""), (r.code, r.text.as_str()));
        // With only Tailscale left: said each time it fails, and no longer once it works.
        let tailscale = left.lines().next().unwrap();
        for (how, works, said) in [
            (SignIn::Browser, false, tailscale),
            (SignIn::Listed, false, tailscale),
            (SignIn::Listed, true, ""),
            (SignIn::Browser, false, tailscale),
            (SignIn::Browser, true, ""),
        ] {
            w.ui.store().set_ts_node(Some(how));
            ctl::LOGS_OUT.store(works, Ordering::SeqCst);
            let r = ask(&w, Cmd::SignOutAll { yes: true });
            ctl::LOGS_OUT.store(true, Ordering::SeqCst);
            assert_eq!((OK, said), (r.code, r.text.as_str()));
        }
        assert_eq!(None, *w.ui.notice.borrow());
    }

    /// Without a sign-in left to end, with Tailscale off or still on, what the notice says of the last one stands.
    #[test]
    fn signing_out_of_everything_keeps_the_word_of_a_failed_log_out() {
        let _turn = signing_out();
        for tailscale in [false, true] {
            let mut s = base();
            s.home.tailscale = tailscale;
            let w = world(s, &[("nord", "{}")]);
            w.ui.notice.send_replace(Some(crate::ui::TAILSCALE_LEFT.into()));
            let r = ask(&w, Cmd::SignOutAll { yes: true });
            assert_eq!((OK, ""), (r.code, r.text.as_str()));
            assert_eq!(Some(crate::ui::TAILSCALE_LEFT), w.ui.notice.borrow().as_deref());
        }
    }

    /// A full IVPN account: what signing the others out does is said, and done only with the option that agrees to it.
    #[test]
    fn a_full_account_signs_the_others_out_only_when_told_to() {
        let _turn = signing_out();
        let answered = |others: bool, code: &str| {
            let mut input = vec![("account".to_string(), "i-ABCD-EFGH-IJKL".to_string())];
            input.extend((!code.is_empty()).then(|| ("confirmation".to_string(), code.to_string())));
            Cmd::Provider(ProviderCmd::SignIn {
                provider: "ivpn".into(),
                fields: vec![],
                files: vec![],
                stdin: None,
                qr: vec![],
                sign_out_others: others,
                input,
            })
        };
        let sign_in = |others: bool| answered(others, "");
        let asked = Arc::new(std::sync::Mutex::new(Vec::<bool>::new()));
        let forced = asked.clone();
        // Whether IVPN wants a code once it isn't full.
        let two_factor = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let codes = two_factor.clone();
        let answer = move |url: &str, body: &str| {
            if !url.ends_with("/v4/session/new") {
                return (503, String::new());
            }
            let force = body.contains(r#""force":true"#);
            forced.lock().unwrap().push(force);
            if force && codes.load(Ordering::Relaxed) && !body.contains(r#""confirmation":"123456""#) {
                (400, r#"{"status":70011}"#.into())
            } else if force {
                let device = r#"{"ip_address":"172.16.1.2","kem_cipher1":"good"}"#;
                (200, format!(r#"{{"status":200,"token":"t","wireguard":{device}}}"#))
            } else {
                (400, r#"{"status":602,"data":{"limit":5}}"#.into())
            }
        };
        let w = world(base(), &[]);
        let asked = || std::mem::take(&mut *asked.lock().unwrap());
        crate::http::fake::elsewhere("https://api.ivpn.net", answer, || {
            for _ in 0..2 {
                let r = ask(&w, sign_in(false));
                assert_eq!((ASK, vec![false]), (r.code, asked()), "{}", r.text);
                assert!(r.text.starts_with("All 5 IVPN devices are in use.\nhttps://www.ivpn.net/"), "{}", r.text);
                assert!(r.text.contains("signs out every other device") && r.text.ends_with(" --sign-out-others"));
                assert_eq!("--sign-out-others", r.data["option"]);
            }
            // Agreed to, but IVPN wants a code first: only an answer given with the option signs the others out.
            two_factor.store(true, Ordering::Relaxed);
            for code in ["123456", ""] {
                let r = ask(&w, sign_in(true));
                assert_eq!((ASK, vec![false, true]), (r.code, asked()), "{}", r.text);
                let with = "Answer with: unbraid provider sign-in ivpn --sign-out-others --field confirmation=… again";
                assert!(r.text.ends_with(with), "{}", r.text);
                assert_eq!(
                    (&json!("confirmation"), &json!("--sign-out-others")),
                    (&r.data["field"], &r.data["option"])
                );
                let r = ask(&w, answered(false, code));
                assert_eq!((ASK, vec![false]), (r.code, asked()), "{}", r.text);
                assert!(r.text.ends_with(" --sign-out-others"), "{}", r.text);
            }
            // What a command agreed to doesn't count in the window's form, nor the other way round.
            let in_window = |code: &str, agreed: bool| {
                let typed = [("account".into(), "i-ABCD-EFGH-IJKL".into()), ("confirmation".into(), code.into())];
                w.ui.sign_in("ivpn", IndexMap::from(typed), agreed);
                assert!(until(Duration::from_secs(10), || !w.ui.signing.borrow().contains("ivpn")));
                asked()
            };
            assert_eq!((ASK, vec![false, true]), (ask(&w, sign_in(true)).code, asked()));
            assert_eq!(vec![false], in_window("123456", false));
            assert_eq!(vec![true], in_window("", true));
            assert!(w.ui.forms.borrow().challenges.contains_key("ivpn"));
            assert_eq!((ASK, vec![false]), (ask(&w, answered(false, "123456")).code, asked()));
            assert_eq!((ASK, vec![false, true]), (ask(&w, sign_in(true)).code, asked()));
            let r = ask(&w, answered(true, "123456"));
            assert_eq!((OK, "Signed in to IVPN", vec![true]), (r.code, r.text.as_str(), asked()));
            w.ui.sign_out("ivpn");
            // The last provider: that resets the app, which clears the forms last of all.
            assert!(until(Duration::from_secs(10), || !*w.ui.signed_in.borrow()));
            two_factor.store(false, Ordering::Relaxed);
            let r = ask(&w, sign_in(true));
            assert_eq!((OK, "Signed in to IVPN", vec![false, true]), (r.code, r.text.as_str(), asked()));
        });
        assert!(w.ui.store().current_accounts().contains_key("ivpn") && w.ui.forms.borrow().full.is_empty());
    }

    /// IVPN's port takes a number of the user's own, in its ranges; its page's facts are said here too.
    #[test]
    fn ivpns_settings() {
        let account = r#"{"accountId":"i","sessionToken":"t","privateKey":"k","ipAddress":"172.16.0.2","psk":"p"}"#;
        let w = world(base(), &[("ivpn", account)]);
        let run = |c: ProviderCmd| {
            let list = crate::providers::tests::fixture("providers/ivpn_servers.json");
            crate::http::fake::answering(move |_| (200, list.clone()), || ask(&w, Cmd::Provider(c)))
        };
        let set = |v: &str| run(ProviderCmd::Set { provider: "ivpn".into(), key: "port".into(), value: v.into() });
        assert_eq!(OK, set("12345").code);
        assert_eq!(Some("12345"), w.setup().opt("ivpn", PORT_OPT).as_deref());
        let r = set("20000");
        assert_eq!(USAGE, r.code);
        assert!(
            r.text.starts_with("port takes auto, 53, ") && r.text.ends_with(", any of 5500–19999 or 30000–65000"),
            "{}",
            r.text
        );
        assert_eq!(Some("12345"), w.setup().opt("ivpn", PORT_OPT).as_deref());
        let r = run(ProviderCmd::Set { provider: "ivpn".into(), key: "junk".into(), value: "12345".into() });
        assert_eq!((USAGE, "junk takes on or off"), (r.code, r.text.as_str()));
        let r = run(ProviderCmd::Show { provider: "ivpn".into() });
        assert!(r.text.contains("\nQuantum-safe connection: on\n"), "{}", r.text);
        assert_eq!(json!(true), r.data["quantum_safe"]);
        let port = r.data["settings"].as_array().unwrap().iter().find(|o| o["key"] == "port").unwrap();
        assert_eq!(
            (json!("12345"), json!([[5500, 19999], [30000, 65000]])),
            (port["value"].clone(), port["ranges"].clone())
        );
    }

    /// Mullvad's Disguise and its owned servers only are set as in the window.
    #[test]
    fn mullvads_settings() {
        let account = r#"{"account":"1234567890123456","privateKey":"k","ipv4Address":"10.64.0.2/32","deviceId":"d"}"#;
        let w = world(base(), &[("mullvad", account)]);
        let run = |c: ProviderCmd| crate::http::fake::answering(|_| (503, String::new()), || ask(&w, Cmd::Provider(c)));
        let set = |key: &str, value: &str| {
            let r = run(ProviderCmd::Set { provider: "mullvad".into(), key: key.into(), value: value.into() });
            (r.code, r.text)
        };
        for (key, value) in
            [("disguise", "shadowsocks"), ("disguise", "off"), ("owned", "on"), ("disguise", "shadowsocks")]
        {
            assert_eq!((OK, String::new()), set(key, value));
            assert_eq!(Some(value), w.setup().opt("mullvad", key).as_deref());
        }
        assert_eq!((USAGE, "disguise takes off, shadowsocks".to_string()), set("disguise", "v2ray"));
        let r = run(ProviderCmd::Show { provider: "mullvad".into() });
        let settings = r.data["settings"].as_array().unwrap();
        let of = |key: &str| settings.iter().find(|o| o["key"] == key).unwrap()["value"].clone();
        assert_eq!((json!("shadowsocks"), json!("on")), (of("disguise"), of("owned")));
    }

    /// Proton VPN from the command line: the password never on it; the two-factor code asked for; Proton's own list added
    /// to an account signed in with its config alone, and disconnected; and the third-party list a setting like any other.
    #[test]
    fn protons_lists() {
        let _turn = signing_out();
        let e = sign_in_input("proton", &["username=a".into(), "password=b".into()], &[], None, &[]).unwrap_err();
        assert_eq!("password is secret: give it with --stdin password or --field-file password=FILE", e);
        let w = world(base(), &[]);
        let run = |c: ProviderCmd| ask(&w, Cmd::Provider(c));
        let said = |r: Reply| (r.code, r.text);
        let proton = || "proton".to_string();
        let sign_in = |typed: &[(&str, &str)]| {
            let input = typed.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect();
            let (fields, files, qr) = Default::default();
            run(ProviderCmd::SignIn {
                provider: proton(),
                fields,
                files,
                stdin: None,
                qr,
                sign_out_others: false,
                input,
            })
        };
        let show = || run(ProviderCmd::Show { provider: proton() });
        let switches =
            |fields: &Value| -> Vec<Value> { fields.as_array().unwrap().iter().map(|f| f["switch"].clone()).collect() };
        let set =
            |v: &str| run(ProviderCmd::Set { provider: proton(), key: "third-party-list".into(), value: v.into() });
        let switch = || show().data["settings"].as_array().unwrap().last().unwrap()["value"].clone();
        let fields =
            "key (secret), username (optional), password (secret, optional), third-party-list (on or off, optional)";
        assert!(show().text.contains(fields), "{}", show().text);
        assert_eq!(json!([false, false, false, true]), json!(switches(&show().data["fields"])));
        crate::ui::tests::proton(|_| {
            // Everything at once: the config, the Proton account and then its code.
            let conf = proton::tests::conf("1.1.1.1:51820", "NL#1");
            for v in ["yes", "On", ""] {
                let r = said(sign_in(&[("key", &conf), ("third-party-list", v)]));
                assert_eq!((USAGE, "third-party-list takes on or off".into()), r);
            }
            let all = [("key", conf.as_str()), ("username", "someone"), ("password", "hunter2")];
            let r = sign_in(&all);
            assert_eq!(
                (ASK, &json!("code"), &json!(false)),
                (r.code, &r.data["field"], &r.data["secret"]),
                "{}",
                r.text
            );
            assert!(
                r.text.ends_with("Answer with: unbraid provider sign-in proton --field code=… again"),
                "{}",
                r.text
            );
            assert!(!r.text.contains("hunter2") && !r.data.to_string().contains("restricted"), "{}", r.data);
            let signed_in = said(sign_in(&[&all[..], &[("code", "123456")]].concat()));
            assert_eq!((OK, "Signed in to Proton VPN".into()), signed_in);
            let r = show();
            assert!(r.text.contains("\nProton's own server list: signed in, 1 countries\n"), "{}", r.text);
            assert_eq!(json!({ "signed_in": true, "countries": 1 }), r.data["proton_list"]);
            assert_eq!(json!("off"), switch());

            // Its own list alone, taken away and added again.
            assert_eq!((OK, String::new()), said(run(ProviderCmd::Disconnect { provider: proton() })));
            assert!(show().text.contains("\nProton's own server list: not signed in\n"));
            assert_eq!("Already signed in to Proton VPN", sign_in(&[]).text);
            assert_eq!((USAGE, "Proton VPN asks for username, password, not key".into()), said(sign_in(&all)));
            assert_eq!(ASK, sign_in(&all[1..]).code);
            assert_eq!("Signed in to Proton for its server list", sign_in(&[("code", "123456")]).text);
            assert_eq!("Already signed in to Proton VPN", sign_in(&all[1..]).text);
        });
        assert_eq!((OK, proton::TRUST.into()), said(set("on")));
        assert_eq!(json!("on"), switch());
        assert_eq!((OK, json!("off")), (set("off").code, switch()));
        assert_eq!((USAGE, "third-party-list takes on or off".into()), said(set("maybe")));
        assert!(w.setup().opts.get("proton").is_none(), "part of the account, not of the setup");
        let other = said(run(ProviderCmd::Disconnect { provider: "nord".into() }));
        assert_eq!((USAGE, "NordVPN has one server list: this is for Proton VPN".into()), other);
    }

    /// A question's secret field isn't taken from the command line either.
    #[test]
    fn a_secret_answer_stays_off_the_command_line() {
        let w = nord(base());
        let field = crate::providers::Field::new("code", "Code");
        let c = crate::error::Challenge { message: "Type the code".into(), field, image: None, keep: IndexMap::new() };
        w.ui.forms.send_modify(|f| {
            f.challenges.insert("mullvad".into(), c);
        });
        let sign_in = |fields: Vec<String>| {
            Cmd::Provider(ProviderCmd::SignIn {
                provider: "mullvad".into(),
                input: fields.iter().map(|f| f.split_once('=').map(|(k, v)| (k.into(), v.into())).unwrap()).collect(),
                fields,
                files: vec![],
                stdin: None,
                qr: vec![],
                sign_out_others: false,
            })
        };
        let r = ask(&w, sign_in(vec!["code=123456".into()]));
        assert_eq!(USAGE, r.code, "{}", r.text);
        assert!(r.text.contains("--stdin code"), "{}", r.text);
    }
}
