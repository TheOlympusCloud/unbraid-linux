//! The welcome, before anything else; the tour over the pages.

use super::{
    APPS, AppWindow, ProfileChip, ROUTES, SETTINGS, Strand, TourPage, WelcomePage, WelcomeStep, Win, list, text, with,
};
use crate::ui::{settings, tour, welcome};
use crate::{app, desktop};
use slint::Global;

#[derive(Default)]
pub struct Glue {
    /// The sidebar's chips as last shown.
    pub chips: Vec<ProfileChip>,
    /// Notes the window's place once it stops changing.
    pub place_timer: Option<slint::Timer>,
    /// The welcome's pages are set.
    welcome: bool,
    tour: Option<tour::TourView>,
}

pub(super) fn wire(w: &AppWindow) {
    let p = WelcomePage::get(w);
    p.on_done(|updates| {
        with(|win| {
            let fresh = win.s.borrow().fresh.unwrap_or(true);
            tour::welcome_seen(fresh);
            // Only now does a yes count: nothing is asked of GitHub before the welcome is done.
            app::store().updates.edit(|u| u.answer(updates));
            win.refresh();
        });
    });
    p.on_open_privacy(|| desktop::open(settings::PRIVACY));

    let t = TourPage::get(w);
    t.on_back(|| {
        with(|win| {
            let step = win.s.borrow().tour.unwrap_or(0);
            tour_to(win, step.saturating_sub(1));
        });
    });
    t.on_next(|| {
        with(|win| {
            let step = win.s.borrow().tour.unwrap_or(0);
            if step + 1 >= tour::TourStop::ALL.len() { end(win) } else { tour_to(win, step + 1) }
        });
    });
    t.on_close(|| {
        with(end);
    });
}

/// The tour at stop `step`: what was open closes, and its page shows (Settings on its hub).
pub(super) fn tour_to(win: &Win, step: usize) {
    let tab = tour::TourStop::ALL[step.min(tour::TourStop::ALL.len() - 1)].tab();
    win.s.borrow_mut().tour = Some(step);
    if tab == SETTINGS && win.tab() != SETTINGS {
        super::settings::hub(win);
    }
    if tab == APPS {
        super::websites::show_list(win, false);
    }
    win.set_tab(tab);
    win.refresh();
}

/// The tour ends, seen: Routes shows.
fn end(win: &Win) {
    win.s.borrow_mut().tour = None;
    tour::tour_seen();
    win.set_tab(ROUTES);
    win.refresh();
}

pub(super) fn show_welcome(win: &Win) {
    // Read before signing in changes it: only a new install gets the tour afterwards.
    win.s.borrow_mut().fresh.get_or_insert_with(|| !*win.ui.signed_in.borrow() && !*win.ui.disclosed.borrow());
    let mut g = win.start.borrow_mut();
    if g.welcome {
        return;
    }
    g.welcome = true;
    let v = welcome::view();
    let p = WelcomePage::get(&win.w);
    let updates = app::store().updates.state();
    p.set_updates(if updates.asked { updates.enabled.into() } else { -1 });
    p.set_steps(list(
        v.steps
            .iter()
            .map(|s| WelcomeStep { overline: text(&s.overline), title: text(&s.title), lead: text(&s.lead) })
            .collect(),
    ));
    p.set_strands(list(
        v.strands.iter().map(|s| Strand { path: text(&s.path), colour: s.colour, front: s.front }).collect(),
    ));
}

pub(super) fn show_tour(win: &Win) {
    let Some(step) = win.s.borrow().tour else { return };
    let v = tour::view(step, *win.ui.disclosed.borrow());
    let mut g = win.start.borrow_mut();
    if g.tour.as_ref() == Some(&v) {
        return;
    }
    let p = TourPage::get(&win.w);
    p.set_overline(text(&v.overline));
    p.set_title(text(&v.title));
    p.set_body(text(&v.body));
    p.set_next_label(text(&v.next_label));
    p.set_has_back(v.has_back);
    p.set_round(v.round);
    p.set_step(v.step);
    p.set_stops(v.stops);
    g.tour = Some(v);
}
