//! Settings in two panes, its dialogs, and the prompts that import a server of the user's own.

use super::{
    AppWindow, ImportPrompt, ImporterPage, SettingsAct, SettingsAddress, SettingsDevice, SettingsDialog, SettingsEnd,
    SettingsGlyph, SettingsGroup, SettingsInput, SettingsLicence, SettingsPage, SettingsRow, SettingsSubject,
    SettingsTone, SettingsTyped, TsWay, Win, list, post, text, with,
};
use crate::autostart::Autostart;
use crate::clock::elapsed_realtime;
use crate::desktop_settings::{self as ds, Theme};
use crate::limits::LIMIT_OPT;
use crate::model::{OwnServer, Setup, Socks5Profile};
use crate::nb_status::Saved;
use crate::providers::{self, Device, Opt};
use crate::ts_devices::TsDevice;
use crate::ui::importer::{self, PromptView};
use crate::ui::settings::{self as logic, Act, End, Glyph};
use crate::ui::status::Tone;
use crate::vpn::VpnState;
use crate::{app, backup, desktop, keyring, paths, stats, taildrop, ts_ping, vpn};
use indexmap::IndexMap;
use slint::Global;
use std::collections::HashSet;
use std::time::{Duration, Instant};

#[derive(Default)]
pub struct Glue {
    /// The pages open, from the subject on the left to the one shown; empty = Providers & servers.
    stack: Vec<String>,
    last: Option<logic::SettingsView>,
    /// The open provider page's settings, device slot and plan, read off the window's thread, and for which provider.
    read_for: Option<String>,
    opts: Vec<Opt>,
    device: Option<Device>,
    in_use: Option<i32>,
    plan: Option<String>,
    /// Starting at login, read when a page shows.
    login: Option<(bool, bool, bool)>,
    login_for: Option<Vec<String>>,
    /// The stats file's size, read when a page shows and again once a delete has had time to finish.
    stats_size: u64,
    nb_saved: Saved,
    /// Why the home tunnel's config couldn't be imported; why the last file picked couldn't be.
    wg_error: Option<String>,
    import_error: Option<String>,
    /// Since when a Tailscale auth key hasn't signed in ([`logic::ts_key_waits`]).
    key_waits: Option<Instant>,
    /// Every 5 s while a provider's new key is being set up.
    tick: Option<slint::Timer>,
    prompt: Option<PromptView>,
    /// The Devices page: what's typed in its search, and the device whose sheet is open, as it was listed then.
    query: String,
    device_open: Option<TsDevice>,
    /// Whether what was last copied on the page shown reached the clipboard: the report, or an address.
    copied: Option<bool>,
}

macro_rules! same {
    ($f:ident: $from:ident => $to:ident [$($v:ident),* $(,)?]) => {
        fn $f(x: $from) -> $to {
            match x {
                $($from::$v => $to::$v),*
            }
        }
    };
}
same!(act: Act => SettingsAct [None, Open, Pick, Url, Dialog, Advanced, Tailscale, TsLogin, Suffix, Lan, DirectPing, HomeConfig, RemoveHome, ChooseDefault, Opt, Filter, FilterRoutes, FilterDirect, Outside, Through, Stats, StatsSites, Login, Connect, Minimised, CloseToTray, RememberWindow, Theme, Tour, AddProvider, ImportFile, Shadowsocks, Fortinet, Socks5, ProxyUdp, ProxyForget, SaveFilter, SignOutTailscale, TsServer, TsKey, SendFiles, CancelSend, EndLetOut, Receive, Incoming, Copy, Device, Subnets, PauseWifi, TrustWifi, DistrustWifi, DeleteStats, Limit, Port, SignOut, ProtonSignIn, ProtonSignOut, RenameServer, RemoveServer, SaveNames, RemoveNames, TailnetRules, Updates, Report, Refill, BackUp, Restore, Netbird, NbLogin, NbOpen, NbCancel, NbSuffix, NbServer, NbKey, NbHost, SignOutNetbird, NetbirdRules]);
same!(end: End => SettingsEnd [None, Chevron, Dot, Toggle, Radio, External, Delete, Mark, Keys, Remove, Expand]);
same!(glyph: Glyph => SettingsGlyph [None, VpnKey, Hub, Home, Tunnel, Shield, Layers, Stats, Bolt, Info, File, Phone, Dns, Lan, Router, Power, Routes, Sliders, Wifi, Lock]);
same!(tone: Tone => SettingsTone [Good, Warn, Bad, Idle]);

fn row(r: &logic::Row) -> SettingsRow {
    SettingsRow {
        act: act(r.act),
        arg: text(&r.arg),
        title: text(&r.title),
        sub: text(&r.sub),
        icon: glyph(r.icon),
        end: end(r.end),
        checked: r.checked,
        cta: r.cta,
        danger: r.danger,
        tone: tone(r.tone),
        value: text(&r.value),
        via: r.via,
        hue: r.hue,
        wordmark: r.wordmark,
    }
}

fn group(g: &logic::Group) -> SettingsGroup {
    SettingsGroup {
        label: text(&g.label),
        rows: list(g.rows.iter().map(row).collect()),
        advanced: g.advanced,
        open_sub: text(&g.open_sub),
        button: text(&g.button),
        error: text(&g.error),
        caption: text(&g.caption),
        code: text(&g.code),
    }
}

fn dialog(d: &logic::Dialog) -> SettingsDialog {
    SettingsDialog {
        key: text(&d.key),
        sheet: d.sheet,
        title: text(&d.title),
        text: text(&d.text),
        inputs: list(
            d.inputs
                .iter()
                .map(|i| SettingsInput {
                    label: text(&i.label),
                    placeholder: text(&i.placeholder),
                    value: text(&i.value),
                    secret: i.secret,
                    hint: text(&i.hint),
                })
                .collect(),
        ),
        hint: text(&d.hint),
        error: text(&d.error),
        rows: list(d.rows.iter().map(row).collect()),
        confirm: row(&d.confirm),
        other: row(&d.other),
        stays: d.stays,
    }
}

fn device(d: &logic::DeviceSheet) -> SettingsDevice {
    SettingsDevice {
        id: text(&d.id),
        name: text(&d.name),
        about: text(&d.about),
        addresses: list(d.addresses.iter().map(|(l, v)| SettingsAddress { label: text(l), value: text(v) }).collect()),
        send: text(&d.send),
        sends: d.sends,
        cancels: d.cancels,
        sending: text(&d.sending),
        ping: text(&d.ping),
        pings: d.pings,
        stops: d.stops,
        replies: list(d.replies.iter().map(|r| text(r)).collect()),
        note: text(&d.note),
    }
}

/// The page's own state changed: Settings shows it at once.
fn page(f: impl FnOnce(&mut Glue)) {
    with(|win| {
        f(&mut win.settings.borrow_mut());
        win.refresh();
    });
}

/// A change to the setup, as the view model saves it.
fn edit(f: impl FnOnce(&Setup) -> Setup) {
    app::store().edit(f);
}

/// Saved proxy `id` changed by `f`: a refusal is said in the notice.
fn change_proxy(id: &str, f: impl FnOnce(&mut Socks5Profile)) {
    with(|win| {
        let Some(v) = win.ui.setup().borrow().servers.iter().find(|v| v.id == id).cloned() else { return };
        let Some(mut to) = v.socks5.clone() else { return };
        f(&mut to);
        if let Err(why) = win.ui.change_proxy(&v, to) {
            win.ui.notice.send_replace(Some(why));
        }
    });
}

/// Starting at login changed: written, then read back as the page shows it.
fn login(on: bool, connect: Option<bool>, minimised: Option<bool>) {
    if let Err(e) = Autostart::user().set(on, connect, minimised) {
        crate::log::w("Unbraid", &format!("autostart: {}", crate::redact::log(&e)));
    }
    page(|g| g.login = None);
}

/// A config file picked for the importer ([`importer::Draft::file`]): read off the window's thread, then its prompt
/// opens, or the importer says why it can't.
/// With a `target`, the file is that saved server's config ([`importer::Draft::refill`]). A backup picked here is
/// restored, not imported.
pub(super) fn import_file(win: &Win, kind: &str, prefix: Option<&str>, target: Option<OwnServer>) {
    win.settings.borrow_mut().import_error = None;
    win.ui.import_draft.send_modify(|d| d.file(kind, prefix));
    let ui = win.ui.clone();
    app::runtime().spawn(async move {
        let Some(file) = desktop::pick_file(importer::PICK_TITLE, false).await else { return };
        let at = file.clone();
        let starts = tokio::task::spawn_blocking(move || importer::read_bytes(&at, 32)).await.ok().flatten();
        if starts.is_some_and(|b| backup::looks_like(&b)) {
            return ui.open_backup(file).await;
        }
        let Ok((read, name)) =
            tokio::task::spawn_blocking(move || (importer::read_capped(&file), importer::file_name(&file))).await
        else {
            return;
        };
        post(move |win| {
            let mut error = None;
            win.ui.import_draft.send_modify(|d| {
                error = d.picked(read.as_deref(), &name);
                if let Some(was) = target.as_ref().filter(|_| error.is_none()) {
                    d.renews(was);
                }
            });
            win.settings.borrow_mut().import_error = error;
        });
    });
}

pub(super) fn wire(w: &AppWindow) {
    let p = SettingsPage::get(w);
    p.on_valid(|key, typed| logic::valid(&key, &typed));
    p.on_clean(|key, typed| logic::clean(&key, &typed).into());
    p.on_pick(|s| page(|g| g.stack = vec![s.into()]));
    p.on_open(|to| {
        with(|win| SettingsPage::get(&win.w).set_device_query("".into()));
        page(|g| {
            g.query.clear();
            g.stack.push(to.into());
        });
    });
    p.on_go_back(|| {
        page(|g| {
            g.stack.pop();
        })
    });
    p.on_open_url(|u| desktop::open(&u));
    p.on_dismiss_notice(|| {
        with(|win| win.ui.dismiss_notice());
    });
    p.on_set_tailscale(|on| edit(|s| logic::set_tailscale(s, on)));
    p.on_ts_login(|| {
        with(Win::ts_browser);
    });
    p.on_allow_suffix(|d, on| edit(|s| logic::allow_suffix(s, &d, on)));
    p.on_set_lan(|on| edit(|s| logic::set_lan(s, on)));
    p.on_pick_home_config(|| {
        app::runtime().spawn(async {
            let Some(file) = desktop::pick_file(logic::PICK_HOME_CONFIG, false).await else { return };
            let Ok(read) = tokio::task::spawn_blocking(move || importer::read_capped(&file)).await else { return };
            post(move |win| {
                let error = match read {
                    None => Some(importer::UNREADABLE.to_string()),
                    Some(text) => win.ui.import_home_wire_guard(&text),
                };
                win.settings.borrow_mut().wg_error = error;
            });
        });
    });
    p.on_remove_home_wg(|| {
        edit(logic::remove_home_wg);
        page(|g| g.wg_error = None);
    });
    p.on_set_pause_on_wifi(|on| edit(|s| logic::set_pause_on_wifi(s, on)));
    p.on_trust_wifi(|name| edit(|s| logic::trust_wifi(s, &name).unwrap_or_else(|_| s.clone())));
    p.on_distrust_wifi(|name| edit(|s| logic::distrust_wifi(s, &name)));
    p.on_set_direct_ping(|on| edit(|s| logic::set_direct_ping(s, on)));
    p.on_choose_default(|name| {
        with(|win| win.choose_default(&name));
    });
    p.on_set_opt(|provider, key, value| {
        with(|win| win.ui.set_opt(&provider, &key, &value));
        page(|g| g.read_for = None);
    });
    p.on_set_limit(|provider, t| {
        with(|win| win.ui.set_opt(&provider, LIMIT_OPT, &t));
    });
    p.on_set_filter(|id| edit(|s| logic::set_filter(s, Some(id.as_str()).filter(|i| !i.is_empty()))));
    p.on_save_filter(|id, value| edit(|s| logic::save_filter(s, &id, &value)));
    p.on_set_filter_routes(|on| edit(|s| logic::set_filter_routes(s, on)));
    p.on_set_filter_direct(|on| edit(|s| logic::set_filter_direct(s, on)));
    p.on_set_filter_direct_apps(|on| edit(|s| logic::set_filter_direct_apps(s, on)));
    p.on_set_stats(|on| {
        with(|win| win.ui.set_stats(on));
    });
    p.on_set_stats_sites(|on| {
        with(|win| win.ui.set_stats_sites(on));
    });
    // Turn on asks first, in the Stats page's own sheet.
    p.on_stats_consent(|| {
        with(|win| {
            win.s.borrow_mut().stats_consent = true;
            win.refresh();
        });
    });
    p.on_delete_stats(|| {
        with(|win| win.ui.delete_stats());
        // Deleting runs on the stats thread: the size is read again once it has had time to finish.
        slint::Timer::single_shot(Duration::from_millis(800), || page(|g| g.stats_size = stats::size()));
    });
    p.on_set_login(|on| login(on, None, None));
    p.on_set_connect(|on| login(true, Some(on), None));
    p.on_set_minimised(|on| login(true, None, Some(on)));
    p.on_set_close_to_tray(ds::set_close_to_tray);
    p.on_set_remember_window(ds::set_remember_window);
    p.on_set_theme(|name| {
        let t = match name.as_str() {
            "Dark" => Theme::Dark,
            "Light" => Theme::Light,
            _ => Theme::System,
        };
        ds::set_theme(t);
        super::poke();
    });
    p.on_tour(|| {
        with(|win| super::start::tour_to(win, 0));
    });
    p.on_set_updates(|on| app::store().updates.edit(|u| u.answer(on)));
    p.on_copy_report(|| {
        let copied = with(|win| desktop::copy(&crate::report::text(&win.ui)));
        page(|g| g.copied = copied);
    });
    p.on_adding(|| page(|g| g.import_error = None));
    p.on_add_provider(|| {
        with(Win::add_provider);
    });
    p.on_import_file(|kind, prefix| {
        with(|win| import_file(win, &kind, Some(prefix.as_str()).filter(|p| !p.is_empty()), None));
    });
    p.on_import_fortinet(|| {
        with(|win| {
            win.settings.borrow_mut().import_error = None;
            win.ui.import_draft.send_modify(importer::Draft::fortinet);
        });
    });
    p.on_refill_server(|id| {
        with(|win| {
            win.settings.borrow_mut().import_error = None;
            let Some(was) = win.ui.setup().borrow().servers.iter().find(|v| v.id == id.as_str()).cloned() else {
                return;
            };
            if was.wg.is_some() || was.ovpn.is_some() {
                import_file(win, if was.wg.is_some() { "wg" } else { "ovpn" }, None, Some(was));
            } else {
                win.ui.import_draft.send_modify(|d| d.refill(&was));
            }
        });
    });
    p.on_back_up(|| {
        with(|win| win.ui.start_backup());
    });
    p.on_restore(|| {
        with(super::backup::restore);
    });
    p.on_import_socks5(|id| {
        with(|win| {
            win.settings.borrow_mut().import_error = None;
            let was = win.ui.setup().borrow().servers.iter().find(|v| v.id == id.as_str()).cloned();
            win.ui.import_draft.send_modify(|d| d.socks5(was.as_ref()));
        });
    });
    p.on_set_proxy_udp(|id, on| change_proxy(&id, |p| p.allow_udp = on));
    p.on_forget_proxy_program(|id| change_proxy(&id, |p| p.program = None));
    p.on_import_shadowsocks(|| {
        with(|win| {
            win.settings.borrow_mut().import_error = None;
            win.ui.import_draft.send_modify(importer::Draft::shadowsocks);
        });
    });
    p.on_sign_out_tailscale(|| {
        // Refused while it carries a default: the dialog said so before, unless that changed meanwhile.
        with(|win| {
            if let Err(r) = win.ui.sign_out_tailscale() {
                win.ui.notice.send_replace(Some(r.text()));
            }
        });
    });
    // Another server is refused as signing out is; what went wrong once asked, the notice says.
    p.on_set_tailscale_server(|url| {
        with(|win| {
            let url = Some(url.trim().to_string()).filter(|u| !u.is_empty());
            if let Err(r) = win.ui.set_tailscale_server(url, None) {
                win.ui.notice.send_replace(Some(r.text()));
            }
        });
    });
    p.on_set_tailscale_key(|key| {
        with(|win| {
            let url = win.ui.setup().borrow().home.ts_control_url.clone();
            let _ = win.ui.set_tailscale_server(url, Some(key.trim().into())); // the same server: never refused
        });
    });
    // The files are picked first, for the device clicked; its name is the one the page shows.
    p.on_send_files(|id| {
        let id = id.to_string();
        let Some(name) = vpn::live().state().ts_targets.into_iter().find(|n| n.id == id).map(|n| n.name) else {
            return;
        };
        app::runtime().spawn(async move {
            let files = desktop::pick_files(&format!("Choose files to send to {name}")).await;
            taildrop::send(crate::engine::get(), id, name, files);
        });
    });
    p.on_cancel_send(taildrop::cancel);
    p.on_end_let_out(vpn::end_let_out);
    p.on_set_receiving(|on| edit(|s| logic::set_receiving(s, on)));
    p.on_set_incoming(|on| {
        if !app::store().set_incoming(on) {
            with(|win| win.ui.notice.send_replace(Some(logic::INCOMING_UNSAVED.into())));
        }
        super::poke();
    });
    p.on_search_devices(|t| page(|g| g.query = t.into()));
    p.on_open_device(|id| {
        let v = vpn::live().state();
        page(|g| {
            let netbird = g.stack.last().is_some_and(|p| p == "nbdevices");
            g.device_open = if netbird {
                v.nb.and_then(|n| n.directory()).and_then(|d| d.device(&id).cloned())
            } else {
                v.ts_devices.and_then(|d| d.device(&id).cloned())
            };
        });
    });
    p.on_close_device(|| {
        ts_ping::stop();
        page(|g| g.device_open = None);
    });
    p.on_ping_device(|| {
        with(|win| {
            if let Some(d) = &win.settings.borrow().device_open {
                ts_ping::start(crate::engine::get(), d.id.clone(), d.ip().into(), d.status.is_some());
            }
        });
    });
    p.on_stop_ping(ts_ping::stop);
    p.on_copy(|t| {
        let copied = desktop::copy(&t);
        page(|g| g.copied = Some(copied));
        copied
    });
    p.on_set_subnets(|t| {
        app::store().edit(|s| logic::set_subnets(s, &t).unwrap_or_else(|| s.clone()));
    });
    p.on_proton_sign_in(|provider| {
        with(|win| win.add(Some(&provider)));
    });
    p.on_proton_sign_out(|provider| {
        with(|win| win.ui.drop_list(&provider));
    });
    p.on_sign_out(|provider| {
        with(|win| win.ui.sign_out(&provider));
    });
    p.on_check_names(|editing, names, server, via| {
        let t = logic::check_names(&app::store().current(), &vpn::live().state(), &editing, &names, &server, &via);
        SettingsTyped { names: text(&t.names), server: text(&t.server), note: text(&t.note), ready: t.ready }
    });
    // Checked again against what is saved now: what is in the way keeps the dialog open.
    p.on_save_names(|editing, names, server, via| {
        let mut failed = String::new();
        app::store().edit(|s| {
            logic::save_names(s, &editing, &names, &server, &via).unwrap_or_else(|why| {
                failed = why;
                s.clone()
            })
        });
        failed.into()
    });
    p.on_remove_names(|names| edit(|s| logic::remove_names(s, &names)));
    p.on_set_tailnet_rules(|on| edit(|s| logic::set_tailnet_rules(s, on)));
    p.on_set_netbird(|on| edit(|s| logic::set_netbird_reach(s, on)));
    p.on_nb_login(|| {
        with(|win| win.ui.sign_in_netbird(false));
    });
    p.on_nb_open(|| {
        with(|win| {
            let url = win.ui.nb_sign_in.state.borrow().as_ref().and_then(|s| s.page.clone());
            if let Some(url) = url {
                win.nb_login(&url);
            }
        });
    });
    p.on_nb_cancel(|| {
        with(|win| win.ui.nb_sign_in.cancel());
    });
    p.on_allow_nb_suffix(|d, on| edit(|s| logic::allow_nb_suffix(s, &d, on)));
    p.on_set_netbird_server(|url| {
        with(|win| {
            let Some(url) = logic::nb_server_typed(&url) else { return };
            if let Err(r) = win.ui.set_netbird_server(url) {
                win.ui.notice.send_replace(Some(r.text()));
            }
        });
    });
    p.on_set_netbird_key(|key| {
        with(|win| {
            if let Err(why) = win.ui.set_netbird(key.trim()) {
                win.ui.notice.send_replace(Some(why.into()));
            }
        });
    });
    p.on_set_nb_host(|name| {
        with(|win| win.ui.set_nb_host(crate::ts_login::computer_name(&name)));
    });
    // Refused while it carries a default, as Tailscale's.
    p.on_sign_out_netbird(|| {
        with(|win| {
            if let Err(r) = win.ui.sign_out_netbird() {
                win.ui.notice.send_replace(Some(r.text()));
            }
        });
    });
    p.on_set_netbird_rules(|on| edit(|s| logic::set_netbird_rules(s, on)));
    p.on_rename_server(|id, name| {
        with(|win| win.ui.rename_server(&id, &name));
    });
    p.on_remove_server(|id| {
        with(|win| {
            if let Some(r) = win.ui.remove_server(&id) {
                win.ui.notice.send_replace(Some(r.text()));
            }
        });
    });

    let imp = ImporterPage::get(w);
    imp.on_import(|| {
        with(|win| {
            let mut made = None;
            let mut secrets = vec![];
            let (mut was, mut target) = (None, None);
            win.ui.import_draft.send_modify(|d| {
                made = d.import();
                secrets = d.secrets();
                was = d.proxy.as_ref().and_then(|p| p.was.clone());
                target = d.target.clone();
            });
            let Some(server) = made else { return };
            // A saved proxy changed: one that can't be stays in its prompt, with why.
            if let (Some(was), Some(to)) = (&was, &server.socks5) {
                let said = win.ui.change_proxy(was, to.clone()).err();
                win.ui.import_draft.send_modify(|d| match said {
                    None => d.clear(),
                    why => d.error = why,
                });
                return;
            }
            let saving: std::pin::Pin<Box<dyn Future<Output = bool> + Send>> =
                match target.map(|t| win.ui.refill_server(&t.id, &server)) {
                    None => Box::pin(win.ui.import_server(None, server)),
                    Some(Ok(saving)) => Box::pin(saving),
                    Some(Err(why)) => return win.ui.import_draft.send_modify(|d| d.error = Some(why)),
                };
            app::runtime().spawn(async move {
                if saving.await {
                    tokio::task::spawn_blocking(move || {
                        for s in secrets {
                            if desktop::clip_text().is_some_and(|c| c.trim() == s.trim()) {
                                desktop::clear_clip();
                            }
                        }
                    });
                }
            });
            win.ui.import_draft.send_modify(importer::Draft::clear);
            SettingsPage::get(&win.w).set_dialog("".into());
            // Imported from Add provider: it closes, as after a sign-in.
            win.s.borrow_mut().adding = false;
            win.refresh();
        });
    });
    imp.on_cancel(|| {
        with(|win| win.ui.import_draft.send_modify(importer::Draft::clear));
    });
    imp.on_edited(|name, user, pass, link, realm, certs| {
        with(|win| {
            win.ui.import_draft.send_modify(|d| d.edited(&name, &user, &pass, &link, &realm, &certs));
            // At once: the prompt's fields are typed in.
            show_importer(win);
        });
    });
}

/// Settings again: back to Providers & servers.
pub(super) fn reselected(win: &Win) {
    win.settings.borrow_mut().stack.clear();
}

pub(super) fn left(win: &Win) {
    let mut g = win.settings.borrow_mut();
    g.last = None;
    g.tick = None;
    g.login_for = None;
}

/// Opens Settings on the page of saved proxy `id`.
pub(super) fn proxy(win: &Win, id: &str) {
    win.settings.borrow_mut().stack = vec!["providers".into(), format!("proxy:{id}")];
}

/// Opens Settings on NetBird's page, or on its devices.
pub(super) fn netbird(win: &Win, devices: bool) {
    let mut g = win.settings.borrow_mut();
    g.query.clear();
    g.stack = vec!["netbird".into()];
    g.stack.extend(devices.then(|| "nbdevices".into()));
    SettingsPage::get(&win.w).set_device_query("".into());
}

/// Opens Settings on its hub (Providers & servers), as the tour does.
pub(super) fn hub(win: &Win) {
    win.settings.borrow_mut().stack.clear();
}

pub(super) fn show(win: &Win, setup: &Setup, vpn: &VpnState) {
    let ui = &win.ui;
    let accounts = ui.accounts().borrow().clone();
    let now = chrono::Utc::now().timestamp_millis();
    let stack = logic::shown(&win.settings.borrow().stack, &accounts, setup);
    let mut g = win.settings.borrow_mut();
    if g.login_for.as_ref() != Some(&stack) || g.login.is_none() {
        let a = Autostart::user();
        g.login = Some((a.enabled(), a.connects(), a.minimised()));
        g.stats_size = stats::size();
        g.login_for = Some(stack.clone());
        g.copied = None;
    }
    g.nb_saved.read(app::store(), &setup.home, vpn.nb.is_some());
    read_provider(&mut g, stack.last().map(String::as_str), &accounts);
    let setting_up = providers::setting_up(elapsed_realtime());
    // A key's setup minute ends while Providers & servers may stay open.
    let ticking = stack.last().is_none_or(|p| p == "providers") && !setting_up.is_empty();
    if ticking != g.tick.is_some() {
        g.tick = ticking.then(|| {
            let t = slint::Timer::default();
            t.start(slint::TimerMode::Repeated, Duration::from_secs(5), super::poke);
            t
        });
    }
    let fresh: HashSet<String> = accounts.keys().filter(|id| app::store().countries_fresh(id)).cloned().collect();
    let list_dates: IndexMap<String, i64> = app::store().catalog_dates.borrow().clone();
    let running = crate::vpn::live().running();
    let tags = crate::vpn::live().tags();
    let notice = ui.notice.borrow().clone();
    let nb_sign_in = ui.nb_sign_in.state.borrow().clone();
    let sending = taildrop::sending().borrow().clone();
    let ping = ts_ping::pinging().borrow().clone();
    let key_file = paths::data().ok().filter(|d| keyring::in_file(d)).map(paths::shown);
    let network = vpn::live().network.borrow().clone();
    let paused_on = vpn::live().home_paused.borrow().clone();
    let waits = logic::ts_key_waits(*vpn::live().ts_try.borrow(), vpn);
    if !waits {
        g.key_waits = None;
    } else if g.key_waits.is_none() {
        g.key_waits = Some(Instant::now());
        super::poke_after(logic::KEY_SLOW);
    }
    let ts_key_slow = g.key_waits.is_some_and(|since| since.elapsed() >= logic::KEY_SLOW);
    // One lock at a time: `Store::set_incoming` reads the sign-in while it holds the choice's.
    let ts_node = *app::store().ts_node.borrow();
    let incoming = app::store().incoming.borrow().is_some();
    let v = logic::view(&logic::Inputs {
        setup,
        vpn,
        accounts: &accounts,
        stack: &stack,
        notice: notice.as_deref(),
        fresh: &fresh,
        list_dates: &list_dates,
        setting_up: &setting_up,
        running: running.as_ref(),
        tags: &tags,
        opts: &g.opts,
        device: g.device.as_ref(),
        in_use: g.in_use,
        plan: g.plan.as_deref(),
        ts_node,
        incoming,
        ts_waiting: win.s.borrow().ts_link.is_some() || win.s.borrow().ts_way == TsWay::Asked,
        ts_let_out: vpn::live().let_out.borrow().is_some(),
        ts_key_slow,
        nb_sign_in: nb_sign_in.as_ref(),
        nb_saved: g.nb_saved.status.as_ref(),
        sending: sending.as_ref(),
        query: &g.query,
        device_open: g.device_open.as_ref(),
        ping: ping.as_ref(),
        login: g.login.unwrap_or_default(),
        theme: *ds::theme().borrow(),
        close_to_tray: *ds::close_to_tray().borrow(),
        remember_window: *ds::remember_window().borrow(),
        updates: &app::store().updates.state(),
        copied: g.copied,
        stats_size: g.stats_size,
        key_file: key_file.as_deref(),
        wg_error: g.wg_error.as_deref(),
        network: &network,
        paused_on: paused_on.as_deref(),
        now,
    });
    if g.last.as_ref() != Some(&v) {
        let p = SettingsPage::get(&win.w);
        let old = g.last.as_ref();
        p.set_version(text(&v.version));
        if old.is_none_or(|o| o.subjects != v.subjects) {
            p.set_subjects(list(
                v.subjects
                    .iter()
                    .map(|s| SettingsSubject {
                        key: text(&s.key),
                        title: text(&s.title),
                        icon: glyph(s.icon),
                        group: text(&s.group),
                    })
                    .collect(),
            ));
        }
        p.set_subject(text(&v.subject));
        p.set_page(text(&v.page));
        p.set_over(text(&v.over));
        p.set_title(text(&v.title));
        p.set_back(v.back);
        p.set_provider(text(&v.provider));
        p.set_notice(text(&v.notice));
        if old.is_none_or(|o| o.groups != v.groups) {
            p.set_groups(list(v.groups.iter().map(group).collect()));
        }
        if old.is_none_or(|o| o.licences != v.licences) {
            p.set_licences(list(
                v.licences.iter().map(|l| SettingsLicence { title: text(&l.title), text: text(&l.text) }).collect(),
            ));
        }
        if old.is_none_or(|o| o.dialogs != v.dialogs) {
            p.set_dialogs(list(v.dialogs.iter().map(dialog).collect()));
        }
        if old.is_none_or(|o| o.device != v.device) {
            p.set_device(v.device.as_ref().map(device).unwrap_or_default());
        }
        g.last = Some(v);
    }
}

/// The open provider page's settings, device slot and plan: some come from the provider's server list, so they are
/// read off the window's thread.
fn read_provider(g: &mut Glue, page: Option<&str>, accounts: &IndexMap<String, String>) {
    let id = page.and_then(|p| p.strip_prefix("provider:")).filter(|id| accounts.contains_key(*id)).map(str::to_string);
    if g.read_for == id {
        return;
    }
    g.read_for = id.clone();
    (g.opts, g.device, g.plan, g.in_use) = (vec![], None, None, None);
    let Some(id) = id else { return };
    let (Some(p), Some(account)) = (providers::get(&id), accounts.get(&id).cloned()) else { return };
    // Asked apart, so a slow provider doesn't hold back the rest; kept for the warning before a change too.
    let (at, acc) = (id.clone(), account.clone());
    app::runtime().spawn_blocking(move || {
        let live = crate::vpn::live();
        let in_use = live.counts.ask(p, &acc, || live.tunnels(&at));
        post(move |win| {
            let mut g = win.settings.borrow_mut();
            if g.read_for.as_deref() == Some(at.as_str()) {
                g.in_use = in_use;
            }
        });
    });
    app::runtime().spawn_blocking(move || {
        let opts = logic::provider_opts(p, &account);
        let (device, plan) = (p.device(&account), p.plan(&account));
        post(move |win| {
            let mut g = win.settings.borrow_mut();
            if g.read_for.as_deref() == Some(id.as_str()) {
                (g.opts, g.device, g.plan) = (opts, device, plan);
            }
        });
    });
}

/// The import prompts and the importer's last error, over whichever page opened them.
pub(super) fn show_importer(win: &Win) {
    let v = importer::prompt(&win.ui.import_draft.borrow());
    let mut g = win.settings.borrow_mut();
    let p = ImporterPage::get(&win.w);
    p.set_error(text(g.import_error.as_deref().unwrap_or("")));
    if g.prompt.as_ref() != Some(&v) {
        p.set_prompt(ImportPrompt {
            kind: text(&v.kind),
            title: text(&v.title),
            text: text(&v.text),
            confirm: text(&v.confirm),
            danger: v.danger,
            ready: v.ready,
            name: text(&v.name),
            user: text(&v.user),
            pass: text(&v.pass),
            link: text(&v.link),
            realm: text(&v.realm),
            certs: text(&v.certs),
            warning: text(&v.warning),
            error: text(&v.error),
        });
        g.prompt = Some(v);
    }
}

/// The importer's last error, for the sign-in's list.
pub(super) fn import_error(win: &Win) -> Option<String> {
    win.settings.borrow().import_error.clone()
}
