//! The page in front of everything while the saved settings can't be opened: Try again, Start fresh.

use super::{AppWindow, RecoveryPage, Win, app, text, with};
use crate::store::Trouble;
use crate::ui::recovery;
use slint::Global;

pub(super) fn wire(w: &AppWindow) {
    let p = RecoveryPage::get(w);
    p.set_title(text(recovery::TITLE));
    p.set_removed(text(recovery::REMOVED));
    p.on_try_again(|| {
        with(|win| {
            let ui = win.ui.clone();
            act(win, async move { if ui.try_again().await { Ok(()) } else { Err(recovery::STILL) } });
        });
    });
    p.on_start_fresh(|| {
        with(|win| {
            let ui = win.ui.clone();
            act(win, async move { ui.start_fresh().await });
        });
    });
}

/// Does `f` off the window's thread, the page busy meanwhile, then shows what stopped it.
fn act(win: &Win, f: impl Future<Output = Result<(), &'static str>> + Send + 'static) {
    let p = RecoveryPage::get(&win.w);
    p.set_busy(true);
    p.set_failed(text(""));
    app::runtime().spawn(async move {
        let failed = f.await.err().unwrap_or("");
        super::post(move |win| {
            let p = RecoveryPage::get(&win.w);
            p.set_busy(false);
            p.set_failed(text(failed));
        });
    });
}

/// Until a try has ended, too: the settings open before the rest of the window has taken them up.
pub(super) fn shown(win: &Win) -> bool {
    app::store().unreadable.borrow().is_some() || RecoveryPage::get(&win.w).get_busy()
}

pub(super) fn show(win: &Win) {
    let p = RecoveryPage::get(&win.w);
    if let Some(why) = recovery::why(app::store()) {
        p.set_why(text(&why));
        p.set_newer(*app::store().unreadable.borrow() == Some(Trouble::Newer));
    }
}
