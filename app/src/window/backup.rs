//! The backup dialog, over whichever page opened it.

use super::{AppWindow, BackupChoice, BackupLine, BackupPage, Win, app, list, text, with};
use crate::ui::settings::backup::{FlowView, Line, flow_view};
use crate::vpn::Phase;
use slint::Global;

pub(super) fn wire(w: &AppWindow) {
    let p = BackupPage::get(w);
    p.on_typed(|pass, again| {
        with(|win| {
            win.ui.type_backup(&pass, &again);
            // At once: the fields are typed in.
            show(win);
        });
    });
    p.on_set(|key, on| {
        with(|win| win.ui.set_backup(&key, on));
    });
    p.on_confirmed(|| {
        with(|win| {
            // At once: what is typed after the click wouldn't count.
            BackupPage::get(&win.w).set_editable(false);
            win.backup.borrow_mut().iter_mut().for_each(|v| v.editable = false);
            app::runtime().spawn(win.ui.clone().confirm_backup());
        });
    });
    p.on_close(|| {
        with(|win| win.ui.close_backup());
    });
}

/// Picks a backup to restore.
pub(super) fn restore(win: &Win) {
    app::runtime().spawn(win.ui.clone().pick_backup());
}

pub(super) fn show(win: &Win) {
    win.ui.review_backup();
    let connected = win.ui.live().state().phase == Phase::On;
    let (here, accounts) = (app::store().current(), app::store().current_accounts());
    let v = flow_view(&win.ui.backup.borrow(), &here, &accounts, connected);
    let mut last = win.backup.borrow_mut();
    if last.as_ref() == Some(&v) {
        return;
    }
    let lines = |l: &[Line]| {
        list(l.iter().map(|l| BackupLine { text: text(&l.text), small: l.small, bad: l.bad }).collect::<Vec<_>>())
    };
    let old = last.take().unwrap_or_default();
    let p = BackupPage::get(&win.w);
    p.set_number(v.number);
    p.set_title(text(&v.title));
    if old.lines != v.lines {
        p.set_lines(lines(&v.lines));
    }
    if old.choices != v.choices {
        let choice = |c: &crate::ui::settings::backup::Choice| BackupChoice {
            key: text(&c.key),
            title: text(&c.title),
            sub: text(&c.sub),
            on: c.on,
            enabled: c.enabled,
        };
        p.set_choices(list(v.choices.iter().map(choice).collect()));
    }
    p.set_fields(v.fields);
    if old.under != v.under {
        p.set_under(lines(&v.under));
    }
    p.set_confirm(text(&v.confirm));
    p.set_ready(v.ready);
    p.set_busy(v.busy);
    p.set_editable(v.editable);
    p.set_open(v.open);
    *last = Some(v);
}

/// The dialog as last shown.
pub(super) type Glue = Option<FlowView>;
