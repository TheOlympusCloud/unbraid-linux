//! The location picker: a dialog over the page it was opened from, for a new route, the default route, a route's
//! location or a new route for one app.

use super::{AppWindow, Blocking, Choice, Lead, PickKind, PickRow, PickerPage, SETTINGS, Win, post, sync, text, with};
use crate::app;
use crate::model::Server;
use crate::model::{DIRECT, Location, Setup};
use crate::nb_status::NbStatus;
use crate::providers::nord_api::GroupPlaces;
use crate::ui::picker::{self as logic, Picks, Sheet};
use crate::vpn::VpnState;
use slint::{Global, ModelRc, VecModel};
use std::rc::Rc;

/// A Nord server type and its protocol ([`logic::PickerView::narrow`]).
type ServerType = (String, Option<String>);

#[derive(Default)]
pub struct Glue {
    target: String,
    picks: Picks,
    last: Option<logic::PickerView>,
    /// The provider whose countries were asked for again.
    refreshed: Option<String>,
    /// Where the Nord server type has servers, once fetched (none: that failed), and the one being fetched.
    allowed: Option<(ServerType, Option<GroupPlaces>)>,
    narrowing: Option<ServerType>,
    /// The servers of the place loaded, once loaded, and the one loading.
    servers: Option<(Location, Result<Vec<Server>, String>)>,
    loading: Option<Location>,
    /// What NetBird last said, read as the picker opens.
    nb_saved: Option<NbStatus>,
    rows: Rc<VecModel<PickRow>>,
    panel: Rc<VecModel<PickRow>>,
}

fn row(r: &logic::PickRow) -> PickRow {
    PickRow {
        kind: match r.kind {
            logic::PickKind::Place => PickKind::Place,
            logic::PickKind::Label => PickKind::Label,
            logic::PickKind::Title => PickKind::Title,
            logic::PickKind::All => PickKind::All,
            logic::PickKind::Note => PickKind::Note,
            logic::PickKind::Message => PickKind::Message,
            logic::PickKind::Device => PickKind::Device,
            logic::PickKind::Typed => PickKind::Typed,
            logic::PickKind::Server => PickKind::Server,
            logic::PickKind::Settings => PickKind::Settings,
            logic::PickKind::Source => PickKind::Source,
        },
        key: text(&r.key),
        title: text(&r.title),
        sub: text(&r.sub),
        lead: match r.lead {
            logic::Lead::None => Lead::None,
            logic::Lead::Code => Lead::Code,
            logic::Lead::Fastest => Lead::Fastest,
            logic::Lead::Direct => Lead::Direct,
        },
        code: text(&r.code),
        on: r.on,
        online: r.online,
        star: r.star,
        starred: r.starred,
        more: r.more,
        action: text(&r.action),
        i: r.i,
        n: r.n,
        small: r.small,
        netbird: r.netbird,
    }
}

fn choices(c: &[logic::Choice]) -> ModelRc<Choice> {
    super::list(
        c.iter()
            .map(|c| Choice {
                key: text(&c.key),
                label: text(&c.label),
                sub: text(&c.sub),
                on: c.on,
                enabled: c.enabled,
            })
            .collect(),
    )
}

/// The picker opens for `target`: its own state starts afresh.
pub(super) fn opened(win: &Win, target: &str) {
    let s = win.ui.setup().borrow().clone();
    let accounts = win.ui.accounts().borrow().clone();
    let mut g = win.picker.borrow_mut();
    g.target = target.into();
    g.picks = Picks::open(&s, target, &accounts);
    g.last = None;
    g.nb_saved = super::nb_saved(&s);
    // A list that failed is asked for again.
    g.refreshed = None;
    (g.narrowing, g.allowed) = (None, None);
}

/// The picker's own state changed: it shows it at once.
fn page(f: impl FnOnce(&mut Glue)) {
    with(|win| {
        f(&mut win.picker.borrow_mut());
        win.refresh();
    });
}

/// The place behind a row's key, as the last view listed it.
fn place(win: &Win, key: &str) -> Option<Location> {
    win.picker.borrow().last.as_ref().and_then(|v| v.places.get(key).cloned())
}

/// Whether the picker is open for an app that stays on Direct ([`Setup::stays_direct`]): it then says why.
fn stays_direct(win: &Win) -> bool {
    let why = win.picker.borrow().target.strip_prefix("app:").and_then(|pkg| win.ui.shown().stays_direct(pkg));
    let stays = why.is_some();
    if stays {
        win.picker.borrow_mut().picks.ts_note = why;
        win.refresh();
    }
    stays
}

pub(super) fn wire(w: &AppWindow) {
    let p = PickerPage::get(w);
    p.on_close(|| {
        with(Win::close_picker);
    });
    p.on_add_provider(|| {
        with(Win::add_provider);
    });
    p.on_settings(|| {
        with(|win| {
            win.set_tab(SETTINGS);
            win.refresh();
        });
    });
    p.on_netbird(|| {
        with(|win| win.open_netbird(false));
    });
    p.on_tab(|mine| page(|g| g.picks.tab(mine)));
    p.on_choose_provider(|id| page(|g| g.picks.provider(&id)));
    p.on_choose_protocol(|key| {
        page(|g| {
            let provider = g.last.as_ref().map(|v| v.provider_id.clone()).unwrap_or_default();
            g.picks.protocol(&provider, &key);
        });
    });
    // Saved at once, apart from the location: the picker stays open.
    p.on_choose_via(|key| {
        with(|win| {
            let target = win.picker.borrow().target.clone();
            let (via, one) = logic::via_picked(&key);
            let said = win.ui.set_via(&target, via, one);
            win.picker.borrow_mut().picks.ts_note = said.err();
            win.refresh();
        });
    });
    p.on_search(|t| page(|g| g.picks.query = t.into()));
    p.on_choose(|key| {
        with(|win| {
            let Some(l) = place(win, &key).map(|l| logic::picked(&l)) else { return };
            if stays_direct(win) {
                return;
            }
            // Proton's list may have changed since it was shown: it is shown again, as it is now.
            let Some(l) = logic::still_listed(&l, &win.ui.accounts().borrow()) else {
                {
                    let picks = &mut win.picker.borrow_mut().picks;
                    picks.show(Sheet::None);
                    picks.list_changed = true;
                }
                return win.refresh();
            };
            let (target, pending) = {
                let g = win.picker.borrow();
                (g.target.clone(), g.picks.blocking)
            };
            match target.as_str() {
                "" => {
                    win.ui.add_route(&l);
                }
                "default" => win.ui.choose_default(&l),
                t if t.starts_with("app:") => win.ui.add_route_for(&t["app:".len()..], &l),
                t => {
                    let s = win.ui.setup().borrow().clone();
                    let blocking = s.route(Some(t)).and_then(|r| logic::blocking_for(r, &l, pending, s.protects(r)));
                    win.ui.set_location(t, &l, blocking);
                }
            }
            win.close_picker();
        });
    });
    p.on_star(|key| {
        with(|win| {
            if let Some(l) = place(win, &key) {
                win.ui.toggle_favorite(&l);
            }
        });
    });
    p.on_direct(|| {
        with(|win| {
            win.ui.set_default(DIRECT);
            win.close_picker();
        });
    });
    p.on_choose_list(|list| page(|g| g.picks.list(Some(&list))));
    p.on_toggle_all(|| page(|g| g.picks.all_open = !g.picks.all_open));
    p.on_open_country(|key| {
        with(|win| {
            if let Some(l) = place(win, &key) {
                win.picker.borrow_mut().picks.open_country(&l);
            }
            win.refresh();
        });
    });
    p.on_close_country(|| page(|g| g.picks.show(Sheet::None)));
    p.on_toggle_servers(|| page(|g| g.picks.servers_open = !g.picks.servers_open));
    p.on_retry(|provider| {
        with(|win| {
            let failed = {
                let g = win.picker.borrow();
                matches!(&g.allowed, Some((of, None)) if g.narrowing.as_ref() == Some(of))
            };
            if !failed {
                return win.ui.refresh_countries(&provider);
            }
            {
                let mut g = win.picker.borrow_mut();
                (g.narrowing, g.allowed) = (None, None);
            }
            win.refresh();
        });
    });
    p.on_ts_exit(|ip, name| {
        with(|win| {
            if stays_direct(win) {
                return;
            }
            let target = win.picker.borrow().target.clone();
            if let Some(why) = win.ui.ts_refused(&target, &ip) {
                win.picker.borrow_mut().picks.ts_note = Some(why);
                win.refresh();
                return;
            }
            win.ui.add_ts_exit(&target, &ip, Some(name.as_str()).filter(|n| !n.is_empty()));
            win.close_picker();
        });
    });
    p.on_nb_exit(|id, name| {
        with(|win| {
            if stays_direct(win) {
                return;
            }
            let target = win.picker.borrow().target.clone();
            if let Some(why) = win.ui.nb_refused(&target, &id) {
                win.picker.borrow_mut().picks.ts_note = Some(why);
                win.refresh();
                return;
            }
            win.ui.add_nb_exit(&target, &id, &name);
            win.close_picker();
        });
    });
    p.on_use_server(|id| {
        with(|win| {
            if stays_direct(win) {
                return;
            }
            let s = win.ui.setup().borrow().servers.iter().find(|s| s.id == id.as_str()).cloned();
            let target = win.picker.borrow().target.clone();
            if let Some(s) = s {
                if let Some(why) = win.ui.shown().proxy_refused(&target, &s) {
                    win.picker.borrow_mut().picks.ts_note = Some(why);
                    win.refresh();
                    return;
                }
                let route = win.ui.use_server(&target, &s);
                if target == "default" {
                    win.ui.set_default(&route);
                }
            }
            win.close_picker();
        });
    });
    p.on_open_options(|| page(|g| g.picks.show(Sheet::Options)));
    p.on_close_options(|| page(|g| g.picks.show(Sheet::None)));
    p.on_group(|key| page(|g| g.picks.group = Some(key.to_string()).filter(|k| !k.is_empty())));
    p.on_protection(|on| page(|g| g.picks.blocking = Some(on)));
}

pub(super) fn show(win: &Win, setup: &Setup, vpn: &VpnState) {
    let ui = &win.ui;
    let accounts = ui.accounts().borrow().clone();
    let catalogs = ui.countries.borrow().clone();
    let mut g = win.picker.borrow_mut();
    let v = {
        let allowed = g.allowed.as_ref().filter(|(of, _)| g.narrowing.as_ref() == Some(of)).map(|(_, a)| a);
        let servers = g.servers.as_ref().filter(|(l, _)| g.loading.as_ref() == Some(l)).map(|(_, s)| s);
        logic::view(&logic::Inputs {
            setup,
            target: &g.target,
            picks: &g.picks,
            accounts: &accounts,
            catalogs: &catalogs,
            catalogs_read: *ui.catalogs_read.borrow(),
            fetches: &ui.fetches.borrow(),
            draft: ui.draft().as_deref(),
            vpn,
            nb_saved: g.nb_saved.as_ref(),
            allowed,
            servers,
        })
    };
    // What the view asks the window to fetch: a provider's countries again, a server type's places, a place's
    // servers.
    if v.refresh != g.refreshed {
        g.refreshed = v.refresh.clone();
        if let Some(p) = &v.refresh {
            ui.refresh_countries(p);
        }
    }
    if v.narrow != g.narrowing {
        g.narrowing = v.narrow.clone();
        if let Some(of) = v.narrow.clone() {
            let ui = ui.clone();
            app::runtime().spawn(async move {
                let found = ui.nord_group_places(&of.0, of.1.as_deref()).await;
                post(move |win| win.picker.borrow_mut().allowed = Some((of, found)));
            });
        }
    }
    if v.load != g.loading {
        g.loading = v.load.clone();
        if let Some(l) = v.load.clone() {
            let account = accounts.get(&l.provider).cloned();
            app::runtime().spawn_blocking(move || {
                let list = logic::servers(&l, account.as_deref());
                post(move |win| win.picker.borrow_mut().servers = Some((l, list)));
            });
        }
    }
    if g.last.as_ref() == Some(&v) {
        return;
    }
    let page = PickerPage::get(&win.w);
    let old = g.last.as_ref();
    page.set_overline(text(&v.overline));
    page.set_title(text(&v.title));
    page.set_sub(text(&v.sub));
    page.set_hue(v.hue);
    page.set_mine(v.mine);
    page.set_fields(v.fields);
    page.set_provider_id(text(&v.provider_id));
    page.set_provider(text(&v.provider));
    if old.is_none_or(|o| o.providers != v.providers) {
        page.set_providers(choices(&v.providers));
    }
    page.set_protocol(text(&v.protocol));
    if old.is_none_or(|o| o.protocols != v.protocols) {
        page.set_protocols(choices(&v.protocols));
    }
    page.set_via(text(&v.via));
    if old.is_none_or(|o| o.vias != v.vias) {
        page.set_vias(choices(&v.vias));
    }
    if page.get_query() != v.query.as_str() {
        page.set_query(text(&v.query));
    }
    page.set_placeholder(text(&v.placeholder));
    sync(&g.rows, v.rows.iter().map(row).collect());
    page.set_rows(ModelRc::from(g.rows.clone()));
    page.set_pending(text(&v.pending));
    page.set_options(text(&v.options));
    page.set_country(text(&v.country));
    sync(&g.panel, v.panel.iter().map(row).collect());
    page.set_panel(ModelRc::from(g.panel.clone()));
    page.set_hint(text(&v.hint));
    page.set_options_open(v.options_open);
    if old.is_none_or(|o| o.groups != v.groups) {
        page.set_groups(choices(&v.groups));
    }
    page.set_blocking(
        v.blocking
            .as_ref()
            .map(|b| Blocking { title: text(&b.title), sub: text(&b.sub), on: b.on, enabled: b.enabled })
            .unwrap_or_default(),
    );
    g.last = Some(v);
}
