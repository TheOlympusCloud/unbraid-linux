//! The Websites list, beside the apps, and its dialogs: one adds a website, one a list to block.

use super::apps::{chips, choices};
use super::{AddView, AppWindow, AppsPage, ImportView, SiteDetail, SiteRow, WebsitesPage, Win, list, post, text, with};
use crate::ui::apps::Table;
use crate::ui::importer;
use crate::ui::websites::{self as logic, Adding, Importing, WebsitesView};
use crate::{app, desktop, site_import};
use slint::Global;

#[derive(Default)]
pub struct Glue {
    /// The websites show in place of the apps.
    on: bool,
    table: Table,
    last: Option<WebsitesView>,
    dialog: Option<Dialog>,
    /// Counts the lists read, so an older one's answer is dropped.
    read: u64,
    /// The profile whose websites were last shown: a new one starts the list afresh.
    target: Option<Option<String>>,
}

enum Dialog {
    Add(Adding),
    Import(Importing),
}

fn row(r: &logic::SiteRow) -> SiteRow {
    SiteRow {
        name: text(&r.name),
        shown: text(&r.shown),
        state: text(&r.state),
        bad: r.bad,
        code: text(&r.code),
        via: r.via,
        hue: r.hue,
        direct: r.direct,
        block: r.block,
        applied: r.applied,
    }
}

/// The list's own state changed: the page shows it at once.
fn change(f: impl FnOnce(&mut Glue)) {
    with(|win| {
        f(&mut win.websites.borrow_mut());
        win.refresh();
    });
}

/// The Add dialog changed.
fn adding(f: impl FnOnce(&mut Adding)) {
    change(|g| {
        if let Some(Dialog::Add(a)) = &mut g.dialog {
            f(a);
        }
    });
}

pub(super) fn wire(w: &AppWindow) {
    AppsPage::get(w).on_show_list(|websites| {
        with(|win| {
            show_list(win, websites);
            win.refresh();
        });
    });
    let page = WebsitesPage::get(w);
    page.on_search(|q| change(|g| g.table.query = q.into()));
    page.on_filter(|id| change(|g| g.table.filter = Some(id.into())));
    page.on_filter_all(|| change(|g| g.table.filter = None));
    page.on_select(|name| change(|g| g.table.selected = Some(name.into())));
    page.on_step(|by| {
        change(|g| {
            let rows = g.last.iter().flat_map(|v| &v.rows).map(|r| r.name.as_str()).collect::<Vec<_>>();
            g.table.step(&rows, by);
        });
    });
    page.on_assign(|name, route| {
        with(|win| win.ui.set_site(&name, Some(&route)));
    });
    page.on_remove(|name| {
        with(|win| win.ui.set_site(&name, None));
    });
    page.on_undo_import(|| {
        with(|win| win.ui.undo_sites());
    });
    page.on_keep_import(|| {
        with(|win| win.ui.site_undo.send_replace(None));
    });
    page.on_open(|dialog| {
        with(|win| {
            win.websites.borrow_mut().dialog = match dialog.as_str() {
                "add" => Some(Dialog::Add(Adding::default())),
                "import" => {
                    WebsitesPage::get(&win.w).set_text(text(""));
                    Some(Dialog::Import(Importing { target: win.ui.list_target(), ..Importing::default() }))
                }
                _ => None,
            };
            win.refresh();
        });
    });
    page.on_typed(|address| adding(|a| a.address = address.into()));
    page.on_pick(|route| adding(|a| a.to = Some(route.into())));
    page.on_add_typed(|| {
        with(|win| {
            let v = {
                let mut g = win.websites.borrow_mut();
                let Some(Dialog::Add(a)) = &g.dialog else { return };
                let v = add_view(win, a);
                if !v.ready {
                    return;
                }
                g.dialog = None;
                g.table.added(&v.name);
                v
            };
            win.ui.set_site(&v.name, Some(&v.to));
            win.refresh();
        });
    });
    page.on_listed(|list| {
        with(|win| {
            listed(win, list.into());
            win.refresh();
        });
    });
    page.on_open_file(|| {
        with(|_| {
            app::runtime().spawn(async {
                let Some(file) = desktop::pick_file("Import a list of websites", false).await else { return };
                let read = tokio::task::spawn_blocking(move || importer::read_up_to(&file, site_import::CAP)).await;
                post(move |win| match read.ok().flatten() {
                    Some(list) => listed(win, list),
                    None => failed(win, logic::UNREADABLE),
                });
            });
        });
    });
    page.on_block_listed(|| {
        with(|win| {
            let list = match &win.websites.borrow().dialog {
                Some(Dialog::Import(i)) => i.preview.clone().map(|p| (p.names, i.target.clone())),
                _ => None,
            };
            let Some((names, target)) = list else { return };
            if win.ui.block_sites(names, target) {
                win.websites.borrow_mut().dialog = None;
            } else {
                failed(win, logic::NOT_ADDED);
            }
            win.refresh();
        });
    });
}

/// The websites in place of the apps, or the apps again.
pub(super) fn show_list(win: &Win, websites: bool) {
    win.websites.borrow_mut().on = websites;
}

/// The websites show in place of the apps, and one of their dialogs is open.
pub(super) fn layer(win: &Win) -> (bool, bool) {
    let g = win.websites.borrow();
    (g.on, g.dialog.is_some())
}

/// Closes the dialog open.
pub(super) fn close(win: &Win) {
    win.websites.borrow_mut().dialog = None;
}

/// The Import dialog has a new `list`: what it would add is worked out off the window's thread.
fn listed(win: &Win, list: String) {
    let mut g = win.websites.borrow_mut();
    g.read += 1;
    let read = g.read;
    let Some(Dialog::Import(i)) = &mut g.dialog else { return };
    i.lines = (list.len() > logic::EDITABLE).then(|| list.lines().count());
    i.preview = None;
    i.error = None;
    WebsitesPage::get(&win.w).set_text(text(if i.lines.is_some() { "" } else { &list }));
    if list.trim().is_empty() {
        return;
    }
    let shown = win.ui.shown();
    app::runtime().spawn_blocking(move || {
        let list = site_import::parse(&list, &shown);
        post(move |win| {
            let mut g = win.websites.borrow_mut();
            let newest = g.read == read;
            if let Some(Dialog::Import(i)) = g.dialog.as_mut().filter(|_| newest) {
                i.error = list.is_none().then(|| logic::TOO_LARGE.into());
                i.preview = list;
            }
        });
    });
}

/// The Import dialog's list can't be used, and says why.
fn failed(win: &Win, why: &str) {
    if let Some(Dialog::Import(i)) = &mut win.websites.borrow_mut().dialog {
        i.error = Some(why.into());
    }
}

/// The websites' entry clicked again: the selection and the filter go, or the list goes back to its top.
pub(super) fn reselected(win: &Win) {
    if win.websites.borrow_mut().table.reselected() {
        win.w.set_apps_top(win.w.get_apps_top() + 1);
    }
}

/// The page left the screen: the selection goes with it, and an open dialog; the search and the filter stay.
pub(super) fn left(win: &Win) {
    let mut g = win.websites.borrow_mut();
    g.last = None;
    g.dialog = None;
    g.table.left();
}

fn add_view(win: &Win, a: &Adding) -> logic::AddView {
    let ui = &win.ui;
    logic::add_view(&ui.shown(), ui.viewing.borrow().as_deref(), app::store().ts_suffix().as_deref(), a)
}

pub(super) fn show(win: &Win) {
    let ui = &win.ui;
    let target = ui.list_target();
    let mut g = win.websites.borrow_mut();
    AppsPage::get(&win.w).set_websites(g.on);
    if !g.on {
        return;
    }
    if g.target.as_ref() != Some(&target) {
        if g.target.is_some() {
            g.table.viewed();
            // What was typed was for the profile shown then. An imported list knows whose it is, and says so.
            if matches!(g.dialog, Some(Dialog::Add(_))) {
                g.dialog = None;
            }
        }
        g.target = Some(target.clone());
    }
    let shown = ui.shown();
    let v = logic::view(&shown, ui.viewing.borrow().as_deref(), app::store().ts_suffix().as_deref(), &g.table);
    let page = WebsitesPage::get(&win.w);
    let old = g.last.as_ref();
    page.set_counts(text(&v.counts));
    if page.get_query() != v.query.as_str() {
        page.set_query(text(&v.query));
    }
    page.set_all(v.all);
    if old.is_none_or(|o| o.chips != v.chips) {
        page.set_chips(chips(&v.chips));
    }
    if old.is_none_or(|o| o.rows != v.rows) {
        page.set_rows(list(v.rows.iter().map(row).collect()));
    }
    page.set_empty(text(&v.empty));
    page.set_empty_all(v.empty_all);
    page.set_full(text(&v.full));
    page.set_selected(text(&v.selected));
    page.set_selected_index(v.selected_index);
    if old.is_none_or(|o| o.detail != v.detail) {
        page.set_detail(SiteDetail {
            name: text(&v.detail.name),
            shown: text(&v.detail.shown),
            covers: text(&v.detail.covers),
            why: text(&v.detail.why),
            choices: choices(&v.detail.choices),
            note: text(&v.detail.note),
        });
    }
    g.last = Some(v);
    let undo = ui.site_undo.borrow().as_ref().filter(|b| b.target == target).map(|b| logic::blocked(b.names.len()));
    page.set_undo(text(&undo.unwrap_or_default()));
    match &g.dialog {
        Some(Dialog::Add(a)) => {
            let v = add_view(win, a);
            page.set_add(AddView {
                hint: text(&v.hint),
                bad: v.bad,
                choices: choices(&v.choices),
                note: text(&v.note),
                ready: v.ready,
            });
        }
        Some(Dialog::Import(i)) => {
            let v = logic::import_view(&shown, target.as_deref(), i);
            page.set_import(ImportView {
                profile: text(&v.profile),
                long: text(&v.long),
                counts: text(&v.counts),
                skipped: list(v.skipped.iter().map(|l| text(l)).collect()),
                problem: text(&v.problem),
                note: text(&v.note),
                confirm: text(&v.confirm),
                ready: v.ready,
            });
        }
        None => {}
    }
    page.set_dialog(text(match &g.dialog {
        Some(Dialog::Add(_)) => "add",
        Some(Dialog::Import(_)) => "import",
        None => "",
    }));
}
