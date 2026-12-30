//! Renders Stats headless beside the sidebar, as the window shows it, with the data of the approved screenshots: a week
//! of traffic through three Nord exits, seen on Wednesday 11 November at 00:31. The hub in both themes and at the
//! smallest window, then each section. Shots go to `target/screenshots/stats-*.png`.

mod common;

use chrono::{Local, NaiveDate, NaiveDateTime, TimeZone};
use common::{headless, render, shots_dir};
use indexmap::IndexMap;
use slint::platform::WindowEvent;
use slint::{ComponentHandle, ModelRc, Rgb8Pixel, SharedString, VecModel};
use unbraid::model::{Location, Prefs, Route, Server, Setup, WgPeer};
use unbraid::ndt7::{self, Ping};
use unbraid::providers::Quality;
use unbraid::speed_test::{self, All, Leg, Phase as Stage, Run};
use unbraid::stats::{self, Bytes, Live, Test};
use unbraid::ui::stats::{self as logic, Data, Inputs, Period, SpeedInputs};
use unbraid::vpn::{Phase as VpnPhase, VpnState};

slint::slint! {
    import { Sidebar, ProfileChip } from "../ui/shell.slint";
    import { StatsScreen, StatsPage } from "../ui/stats.slint";
    import { Ink } from "../ui/theme.slint";
    import { Motion } from "../ui/motion.slint";
    import { Charts } from "../ui/charts.slint";
    export { StatsPage, Ink, Motion, Charts }
    export { NumPart, Part, Legend, Share, SpeedBar, AppBar, ExitBar, HubView, UsageView, LiveRow, LiveView, Named, Segment, Lane, Pill, FlowRow, FlowsView, Fact, JournalView, TunnelRow, TunnelsView, ServerRow, TunnelView, Member, HistoryRow, HistoryView, OffView, QualityView, ChartPart, ChartSeries, DaySpan, MonthMark } from "../ui/stats.slint";
    export { Choice, SpeedCard, Gauge, GoButton, ServerCard, LegBar, LegResult, LegPick, Decision, Together, SpeedView } from "../ui/stats.slint";

    // The window as it will be: the sidebar, then the page.
    export component Shot inherits Window {
        in property <string> version;
        in property <bool> wide: true;
        in property <[ProfileChip]> chips: [{ name: "Work" }, { name: "Home" }];
        background: Ink.ground;
        HorizontalLayout {
            Sidebar {
                wide: root.wide;
                current: 2;
                version: root.version;
                profiles: root.chips;
            }
            StatsScreen { }
        }
    }
}

const KEY: &str = "5p4RkybdRU5uaDi90eu4KZPTFif0lKCg4Qp6t1c4F30=";
const HOUR: i64 = 3_600_000;

fn s(x: &str) -> SharedString {
    x.into()
}

fn list<T: Clone + 'static>(v: Vec<T>) -> ModelRc<T> {
    ModelRc::new(VecModel::from(v))
}

fn strings(v: &[String]) -> ModelRc<SharedString> {
    list(v.iter().map(|x| s(x)).collect())
}

fn num(p: &logic::NumPart) -> NumPart {
    NumPart { value: s(&p.value), unit: s(&p.unit) }
}

fn nums(v: &[logic::NumPart]) -> ModelRc<NumPart> {
    list(v.iter().map(num).collect())
}

fn share(x: &logic::Share) -> Share {
    Share { name: s(&x.name), value: s(&x.value), pct: s(&x.pct), frac: x.frac }
}

fn part(p: &logic::Part) -> Part {
    Part { value: p.value, hue: p.hue }
}

/// A chart's parts in their colours: the page's ink for each hue, in the theme shown.
fn columns(page: &StatsPage, v: &[Vec<logic::Part>]) -> ModelRc<ModelRc<ChartPart>> {
    list(
        v.iter()
            .map(|c| list(c.iter().map(|p| ChartPart { value: p.value, color: page.invoke_ink(p.hue) }).collect()))
            .collect(),
    )
}

fn go_button(g: &logic::GoButton) -> GoButton {
    GoButton {
        text: s(&g.text),
        size: g.size,
        hue: g.hue,
        label: s(&g.label),
        working: g.working,
        bloom: g.bloom,
        enabled: g.enabled,
    }
}

fn gauge(g: &logic::Gauge) -> Gauge {
    Gauge { mbps: g.mbps, label: s(&g.label), upload: g.upload, progress: g.progress, status: s(&g.status) }
}

fn cards(v: &[logic::SpeedCard]) -> ModelRc<SpeedCard> {
    list(
        v.iter()
            .map(|c| SpeedCard { title: s(&c.title), value: s(&c.value), unit: s(&c.unit), active: c.active })
            .collect(),
    )
}

fn choices(v: &[logic::Choice]) -> ModelRc<Choice> {
    list(v.iter().map(|c| Choice { id: s(&c.id), code: s(&c.code), hue: c.hue, name: s(&c.name), on: c.on }).collect())
}

fn speed_view(v: &logic::SpeedView) -> SpeedView {
    let t = &v.together;
    SpeedView {
        overline: s(&v.overline),
        empty: v.empty,
        why: s(&v.why),
        all_chip: v.all_chip,
        all_on: v.all_on,
        all_hues: list(v.all_hues.clone()),
        all_text: s(&v.all_text),
        choices: choices(&v.choices),
        busy: v.busy,
        exit: s(&v.exit),
        name: s(&v.name),
        hue: v.hue,
        cards: cards(&v.cards),
        measuring: v.measuring,
        gauge: gauge(&v.gauge),
        error: s(&v.error),
        missing: s(&v.missing),
        go: go_button(&v.go),
        preparing: s(&v.preparing),
        server_shown: v.server_shown,
        server: ServerCard { place: s(&v.server.place), line: s(&v.server.line) },
        note: s(&v.note),
        ask: v.ask,
        ask_title: s(&v.ask_title),
        ask_text: s(&v.ask_text),
        terms: s(&v.terms),
        together: Together {
            cards: cards(&t.cards),
            measuring: t.measuring,
            gauge: gauge(&t.gauge),
            exits: t.exits,
            bars: list(
                t.bars
                    .iter()
                    .map(|b| LegBar { code: s(&b.code), hue: b.hue, frac: b.frac, now: s(&b.now), stopped: b.stopped })
                    .collect(),
            ),
            finished: t.finished,
            error: s(&t.error),
            done: t.done,
            window: s(&t.window),
            share: list(t.share.iter().map(part).collect()),
            results: list(
                t.results
                    .iter()
                    .map(|r| LegResult {
                        code: s(&r.code),
                        hue: r.hue,
                        name: s(&r.name),
                        line: s(&r.line),
                        share: s(&r.share),
                        failed: r.failed,
                        down: s(&r.down),
                        up: s(&r.up),
                        ping: s(&r.ping),
                    })
                    .collect(),
            ),
            heading: s(&t.heading),
            working: t.working,
            picks: list(
                t.picks
                    .iter()
                    .map(|k| LegPick {
                        id: s(&k.id),
                        code: s(&k.code),
                        hue: k.hue,
                        name: s(&k.name),
                        sub: s(&k.sub),
                        on: k.on,
                        state: s(&k.state),
                        tone: k.tone,
                    })
                    .collect(),
            ),
            nodes: choices(&t.nodes),
            go: go_button(&t.go),
            start_error: s(&t.start_error),
            note: s(&t.note),
            start: strings(&t.start),
            deciding: t.deciding,
            decisions: list(
                t.decisions
                    .iter()
                    .map(|d| Decision {
                        exit: s(&d.exit),
                        code: s(&d.code),
                        hue: d.hue,
                        title: s(&d.title),
                        text: s(&d.text),
                        choice: d.choice,
                        via: s(&d.via),
                        out: s(&d.out),
                        via_on: d.via_on,
                    })
                    .collect(),
            ),
            cost: s(&t.cost),
            yes: s(&t.yes),
            can_go: t.can_go,
            nearest: strings(&t.nearest),
        },
    }
}

/// The view on the Page global, as the window will set it.
fn show(shot: &Shot, v: &logic::StatsView) {
    let page = StatsPage::get(shot);
    page.set_recording(v.recording);
    page.set_ask_sites(s(&v.ask_sites));
    page.set_off(OffView {
        overline: s(&v.off.overline),
        title: s(&v.off.title),
        text: s(&v.off.text),
        button: s(&v.off.button),
        saved: v.off.saved,
    });
    page.set_loaded(v.loaded);
    page.set_unread(v.unread);
    page.set_period(v.period);
    page.set_section(s(&v.section));
    page.set_from(s(&v.from));
    page.set_back(s(&v.back));
    page.set_range(s(&v.range));
    page.set_labels(strings(&v.labels));
    page.set_cap(v.cap);
    page.set_scale(s(&v.scale));
    page.set_selected(v.selected);
    page.set_empty(v.empty);
    page.set_weekdays(strings(&v.weekdays));
    let h = &v.hub;
    page.set_hub(HubView {
        overline: s(&h.overline),
        usage: num(&h.usage),
        usage_line: s(&h.usage_line),
        providers: list(h.providers.iter().map(share).collect()),
        live: h.live,
        live_now: num(&h.live_now),
        spark: list(h.spark.clone()),
        week: nums(&h.week),
        week_hours: list(h.week_hours.clone()),
        week_summary: s(&h.week_summary),
        today: h.today,
        tested: h.tested,
        best: s(&h.best),
        best_line: s(&h.best_line),
        fastest: list(h.fastest.iter().map(|b| SpeedBar { code: s(&b.code), hue: b.hue, frac: b.frac }).collect()),
        legend: list(h.legend.iter().map(|l| Legend { name: s(&l.name), hue: l.hue }).collect()),
        columns: columns(&page, &h.columns),
        summary: s(&h.summary),
        sites: h.sites,
        apps: list(
            h.apps
                .iter()
                .map(|a| AppBar { name: s(&a.name), code: s(&a.code), hue: a.hue, frac: a.frac, bytes: s(&a.bytes) })
                .collect(),
        ),
        exits: list(
            h.exits
                .iter()
                .map(|e| ExitBar {
                    code: s(&e.code),
                    hue: e.hue,
                    name: s(&e.name),
                    apps: s(&e.apps),
                    bytes: s(&e.bytes),
                })
                .collect(),
        ),
    });
    let u = &v.usage;
    page.set_usage(UsageView {
        over: s(&u.over),
        value: num(&u.value),
        sub: s(&u.sub),
        trailing: s(&u.trailing),
        columns: columns(&page, &u.columns),
        summary: s(&u.summary),
        label: s(&u.label),
        providers: list(u.providers.iter().map(share).collect()),
    });
    let l = &v.live;
    page.set_live(LiveView {
        overline: s(&l.overline),
        empty: s(&l.empty),
        now: num(&l.now),
        sub: s(&l.sub),
        series: list(
            l.series
                .iter()
                .map(|x| ChartSeries { values: list(x.values.clone()), color: page.invoke_ink(x.hue) })
                .collect(),
        ),
        cap: l.cap,
        summary: s(&l.summary),
        rows: list(
            l.rows
                .iter()
                .map(|r| LiveRow {
                    code: s(&r.code),
                    hue: r.hue,
                    name: s(&r.name),
                    via: s(&r.via),
                    spark: list(r.spark.clone()),
                    line: s(&r.line),
                })
                .collect(),
        ),
    });
    let f = &v.flows;
    page.set_flows(FlowsView {
        sub: s(&f.sub),
        sites: f.sites,
        empty: f.empty,
        share: list(f.share.iter().map(part).collect()),
        lanes: list(
            f.lanes
                .iter()
                .map(|l| Lane {
                    id: s(&l.id),
                    code: s(&l.code),
                    hue: l.hue,
                    name: s(&l.name),
                    apps: s(&l.apps),
                    bytes: s(&l.bytes),
                    pct: s(&l.pct),
                    frac: l.frac,
                    segments: list(l.segments.iter().map(|g| Segment { weight: g.weight, alpha: g.alpha }).collect()),
                    names: list(l.names.iter().map(|n| Named { name: s(&n.name), bytes: s(&n.bytes) }).collect()),
                    rest: s(&l.rest),
                    selected: l.selected,
                })
                .collect(),
        ),
        pills: list(
            f.pills
                .iter()
                .map(|p| Pill { id: s(&p.id), code: s(&p.code), hue: p.hue, text: s(&p.text), on: p.on })
                .collect(),
        ),
        rows: list(
            f.rows
                .iter()
                .map(|r| FlowRow {
                    pkg: s(&r.pkg),
                    site: r.site,
                    letter: s(&r.letter),
                    name: s(&r.name),
                    code: s(&r.code),
                    hue: r.hue,
                    bytes: s(&r.bytes),
                    frac: r.frac,
                })
                .collect(),
        ),
        none: s(&f.none),
        more: s(&f.more),
    });
    let j = &v.journal;
    page.set_journal(JournalView {
        week: nums(&j.week),
        sub: s(&j.sub),
        heat: list(j.heat.clone()),
        heat_summary: s(&j.heat_summary),
        months: list(j.months.iter().map(|m| MonthMark { week: m.week, name: s(&m.name) }).collect()),
        index: j.index,
        day: j.day,
        date: s(&j.date),
        has_prev: j.has_prev,
        has_next: j.has_next,
        spans: list(j.spans.iter().map(|x| DaySpan { from: x.from, to: x.to, paused: x.paused }).collect()),
        ticks: list(j.ticks.clone()),
        summary: s(&j.summary),
        facts: list(j.facts.iter().map(|x| Fact { parts: nums(&x.parts), label: s(&x.label) }).collect()),
    });
    let t = &v.tunnels;
    page.set_tunnels(TunnelsView {
        tested: t.tested,
        best: s(&t.best),
        sub: s(&t.sub),
        rows: list(
            t.rows
                .iter()
                .map(|r| TunnelRow {
                    id: s(&r.id),
                    code: s(&r.code),
                    hue: r.hue,
                    name: s(&r.name),
                    via: s(&r.via),
                    tested: r.tested,
                    test: s(&r.test),
                    frac: r.frac,
                })
                .collect(),
        ),
    });
    let t = &v.tunnel;
    page.set_tunnel(TunnelView {
        id: s(&t.id),
        overline: s(&t.overline),
        title: s(&t.title),
        hue: t.hue,
        tested: t.tested,
        best: s(&t.best),
        sub: s(&t.sub),
        servers: list(t.servers.iter().map(|x| ServerRow { name: s(&x.name), pct: s(&x.pct), frac: x.frac }).collect()),
        quality: QualityView {
            ask: s(&t.quality.ask),
            offer: s(&t.quality.offer),
            note: s(&t.quality.note),
            label: s(&t.quality.label),
            delay: list(t.quality.delay.clone()),
            loss: list(t.quality.loss.clone()),
            line: s(&t.quality.line),
        },
    });
    page.set_speed(speed_view(&v.speed));
    page.set_mlab_consent(true);
    let x = &v.history;
    page.set_history(HistoryView {
        overline: s(&x.overline),
        tested: x.tested,
        best: s(&x.best),
        sub: s(&x.sub),
        rows: list(
            x.rows
                .iter()
                .map(|r| HistoryRow {
                    all: r.all,
                    code: s(&r.code),
                    hue: r.hue,
                    when: s(&r.when),
                    down: s(&r.down),
                    up: s(&r.up),
                    ping: s(&r.ping),
                    line: s(&r.line),
                    label: s(&r.label),
                    members: list(
                        r.members
                            .iter()
                            .map(|m| Member {
                                code: s(&m.code),
                                hue: m.hue,
                                name: s(&m.name),
                                down: s(&m.down),
                                up: s(&m.up),
                                ping: s(&m.ping),
                                label: s(&m.label),
                            })
                            .collect(),
                    ),
                })
                .collect(),
        ),
    });
}

/// The set-up app of the approved screenshots, recording statistics.
fn set_up() -> Setup {
    let lab =
        WgPeer::new("Home lab", KEY, vec!["10.8.0.2/32".into()], KEY, "203.0.113.7:51820", vec!["0.0.0.0/0".into()]);
    Setup {
        routes: vec![
            Route::new("nl", Location::country("nord", 153, "NL", "Netherlands")),
            Route { hue: 1, ..Route::new("us", Location::country("nord", 228, "US", "United States")) },
            Route { hue: 2, ..Route::new("it", Location::country("nord", 106, "IT", "Italy")) },
            Route { wg: Some(lab), hue: 3, ..Route::new("lab", Location::default()) },
        ],
        default_route: "nl".into(),
        prefs: Prefs { stats: true, stats_sites: Some(true), ..Prefs::default() },
        ..Setup::default()
    }
}

/// When the approved screenshots were taken: Wednesday 11 November, 00:31.
fn now() -> NaiveDateTime {
    NaiveDate::from_ymd_opt(2026, 11, 11).and_then(|d| d.and_hms_opt(0, 31, 0)).expect("a date")
}

/// What the stats file held for the approved screenshots: each of the last 168 hours, six apps through three exits,
/// lighter at night; as the window reads it for `period`.
fn week_of_traffic(s: &Setup, period: Period) -> Data {
    let now_ms = Local.from_local_datetime(&now()).earliest().expect("a local time").timestamp_millis();
    let exit = |id: &str| stats::id_in(id, s);
    let apps = [
        ("firefox", "us", 3e6, 60e6),
        ("spotify", "it", 1e6, 24e6),
        ("chromium", "nl", 2e6, 38e6),
        ("thunderbird", "us", 1e6, 6e6),
        ("discord", "it", 2e6, 9e6),
        ("signal-desktop", "nl", 1e6, 3e6),
    ];
    let (a, b) = logic::range(period, now().date());
    let (from, to) = (logic::epoch_day(a), logic::epoch_day(b));
    let mut d = Data::default();
    let mut by_app: IndexMap<(String, String), i64> = IndexMap::new();
    for h in 0..24 * 7 {
        let at = now_ms - h * HOUR;
        let night = if (1..=6).contains(&((at / HOUR) % 24)) { 0.1 } else { 1.0 };
        let w = 0.4 + 0.6 * (h as f64 / 4.0).sin().powi(2) * night;
        let day = stats::day_of(at);
        if day < from || day > to {
            continue;
        }
        for (app, route, up, down) in apps {
            let bytes = Bytes { up: (up * w) as i64, down: (down * w) as i64 };
            let e = d.days.entry(day).or_default().entry(exit(route)).or_default();
            e.up += bytes.up;
            e.down += bytes.down;
            if period == Period::Day {
                let e = d.hours.entry(stats::hour_of(at) - day * 24).or_default().entry(exit(route)).or_default();
                e.up += bytes.up;
                e.down += bytes.down;
            }
            *by_app.entry((app.to_string(), exit(route))).or_default() += bytes.total();
        }
    }
    d.apps = by_app.into_iter().map(|((app, exit), b)| (app, exit, b)).collect();
    d.apps.sort_by_key(|a| std::cmp::Reverse(a.2));
    d
}

/// The installed apps' names, as listed.
fn labels() -> IndexMap<String, String> {
    [
        ("firefox", "Firefox"),
        ("spotify", "Spotify"),
        ("chromium", "Chromium"),
        ("thunderbird", "Thunderbird"),
        ("signal-desktop", "Signal"),
        ("discord", "Discord"),
    ]
    .iter()
    .map(|(k, v)| (k.to_string(), v.to_string()))
    .collect()
}

/// The page as the window shows it for `section`, with `data`.
fn stats_view(s: &Setup, data: &Data, period: Period, section: &str) -> logic::StatsView {
    World {
        setup: s.clone(),
        data: data.clone(),
        vpn: VpnState::default(),
        tags: IndexMap::new(),
        live: Live::default(),
        asked: None,
    }
    .view(period, section, None)
}

/// What the page reads besides the stats file, for one picture of the app.
struct World {
    setup: Setup,
    data: Data,
    vpn: VpnState,
    tags: IndexMap<String, String>,
    live: Live,
    asked: Option<logic::Asked>,
}

impl World {
    fn view(&self, period: Period, section: &str, journal_day: Option<i64>) -> logic::StatsView {
        self.view_with(period, section, journal_day, SpeedInputs::default())
    }

    fn view_with(
        &self,
        period: Period,
        section: &str,
        journal_day: Option<i64>,
        speed: SpeedInputs,
    ) -> logic::StatsView {
        let on = self.vpn.phase == VpnPhase::On;
        logic::view(&Inputs {
            data: Some(&self.data),
            period,
            section,
            now: now(),
            setup: &self.setup,
            running: on.then_some(&self.setup),
            vpn: &self.vpn,
            tags: &self.tags,
            live: &self.live,
            labels: &labels(),
            has_data: true,
            flows_exit: Some(logic::opened(section).1).filter(|e| section.starts_with("flows:") && !e.is_empty()),
            flows_all: false,
            asked: self.asked.as_ref(),
            journal_day,
            speed,
        })
    }
}

/// Local time `h:m` on day `d` of November 2026, or `d` days before 1 November when negative, in epoch ms.
fn ms(d: i64, h: u32, m: u32) -> i64 {
    let day = NaiveDate::from_ymd_opt(2026, 11, 1).expect("a date") + chrono::TimeDelta::days(d - 1);
    Local
        .from_local_datetime(&day.and_hms_opt(h, m, 0).expect("a time"))
        .earliest()
        .expect("a local time")
        .timestamp_millis()
}

/// A speed test; `run` is its combined run's start and size ((0, 1) alone).
fn test(at: i64, exit: &str, server: &str, down: f64, up: f64, ping: i32, run: (i64, i32)) -> Test {
    let (grp, n) = run;
    Test {
        at,
        exit: exit.into(),
        via: "Nord".into(),
        server: server.into(),
        ip: String::new(),
        down: (down * 1e6) as i64,
        up: (up * 1e6) as i64,
        idle: ping,
        busy_down: 0,
        busy_up: 0,
        grp,
        n,
    }
}

/// The same week, connected: three tunnels with their servers, a minute of live samples, speed tests (one a combined
/// run), and the connected days of the last weeks.
fn connected() -> World {
    let setup = set_up();
    let mut data = week_of_traffic(&setup, Period::Week);
    let id = |r: &str| stats::id_in(r, &setup);
    let (nl, us, it) = (id("nl"), id("us"), id("it"));
    let together = ms(10, 21, 0);
    data.tests = vec![
        test(together + 30_000, &nl, "nl1256", 301.2, 92.4, 16, (together, 3)),
        test(together + 30_000, &us, "us8412", 188.6, 31.0, 97, (together, 3)),
        test(together + 30_000, &it, "it204", 104.9, 29.7, 41, (together, 3)),
        test(together + 30_000, "all", "", 594.7, 153.1, 0, (together, 3)),
        test(ms(10, 17, 3), &it, "it204", 128.4, 37.9, 38, (0, 1)),
        test(ms(10, 10, 12), &nl, "nl1256", 412.3, 88.1, 14, (0, 1)),
        test(ms(9, 19, 40), &us, "us8412", 236.8, 41.2, 96, (0, 1)),
    ];
    // Most days of the last weeks, and Tuesday in full: a morning, a pause at noon, the afternoon and the evening.
    data.spans = (2..80)
        .filter(|k| k % 7 != 3)
        .map(|k| (ms(11 - k, 8, 30), ms(11 - k, 9 + (k * 5 % 9) as u32, 10), false))
        .collect();
    data.spans.extend([
        (ms(10, 8, 10), ms(10, 12, 0), false),
        (ms(10, 12, 0), ms(10, 12, 25), true),
        (ms(10, 12, 25), ms(10, 18, 40), false),
        (ms(10, 20, 0), ms(10, 23, 15), false),
        (ms(11, 0, 5), ms(11, 0, 31), false),
    ]);
    data.spans.sort();
    data.servers = vec![("nl1256".into(), 820_000_000), ("nl1190".into(), 310_000_000), ("nl977".into(), 95_000_000)];
    let server = |name: &str, city: &str| Server {
        name: name.into(),
        host: format!("{name}.nordvpn.com"),
        load: 9,
        city: city.into(),
        ..Server::default()
    };
    let vpn = VpnState {
        phase: VpnPhase::On,
        since: ms(11, 0, 5),
        servers: [
            ("nl".to_string(), server("nl1256", "Amsterdam")),
            ("us".into(), server("us8412", "New York")),
            ("it".into(), server("it204", "Milan")),
        ]
        .into_iter()
        .collect(),
        ..VpnState::default()
    };
    let wave = |base: f32, swing: f32, phase: f32| {
        (0..60).map(|i| (base + swing * ((i as f32 + phase) / 6.0).sin()).max(0.0) * 1e6).collect::<Vec<f32>>()
    };
    let live = Live {
        down: [
            (nl.clone(), wave(18.0, 7.0, 0.0)),
            (us.clone(), wave(7.5, 3.0, 9.0)),
            (it.clone(), wave(2.4, 1.2, 20.0)),
        ]
        .into_iter()
        .collect(),
        down_now: 0,
        up_now: 1_240_000,
    };
    let live = Live { down_now: live.down.values().map(|s| s[59] as i64).sum(), ..live };
    let tags = ["nl", "us", "it"].iter().map(|r| (r.to_string(), r.to_string())).collect();
    World { setup, data, vpn, tags, live, asked: None }
}

fn shot_of(v: &logic::StatsView, light: bool, wide: bool) -> Shot {
    let shot = Shot::new().expect("create the window");
    shot.set_version(env!("CARGO_PKG_VERSION").into());
    Ink::get(&shot).set_light(light);
    shot.set_wide(wide);
    show(&shot, v);
    shot
}

fn at(pixels: &[Rgb8Pixel], width: u32, x: u32, y: u32) -> [u8; 3] {
    let p = pixels[(y * width + x) as usize];
    [p.r, p.g, p.b]
}

const GROUND: [u8; 3] = [0x0f, 0x12, 0x14];
const SURFACE: [u8; 3] = [0x17, 0x1b, 0x1e];
const SURFACE_TOP: [u8; 3] = [0x23, 0x2a, 0x2e];
const ACCENT_CONTAINER: [u8; 3] = [0x3a, 0x2a, 0x1f];
const ACCENT: [u8; 3] = [0xff, 0xa6, 0x6b];
const GOOD: [u8; 3] = [0x8e, 0xe0, 0xa8];

/// The hub, as approved: dark and light at the default size, and at the smallest window with the sidebar a rail.
#[test]
fn hub_as_approved() {
    headless();
    let dir = shots_dir();
    let s = set_up();
    let data = week_of_traffic(&s, Period::Week);
    let v = stats_view(&s, &data, Period::Week, "");
    assert_eq!("9–15 NOV", v.hub.overline);
    assert_eq!(
        vec!["United States", "Netherlands", "Italy"],
        v.hub.exits.iter().map(|e| e.name.as_str()).collect::<Vec<_>>()
    );
    for (light, file) in [(false, "stats-dark.png"), (true, "stats-light.png")] {
        let shot = shot_of(&v, light, true);
        let px = render(&shot, 1280, 800, &dir.join(file));
        if light {
            assert_eq!([0xf5, 0xf2, 0xee], at(&px, 1280, 640, 296), "{file}: the light ground");
            continue;
        }
        assert_eq!(GROUND, at(&px, 1280, 640, 296), "{file}: the ground between tiles and chart");
        assert_eq!(SURFACE, at(&px, 1280, 640, 260), "{file}: the Live tile");
        assert_eq!(ACCENT_CONTAINER, at(&px, 1280, 980, 60), "{file}: the period on, Week");
        assert_eq!(SURFACE, at(&px, 1280, 1000, 500), "{file}: the chart's card");
    }
    let shot = shot_of(&v, false, false);
    render(&shot, 880, 600, &dir.join("stats-small.png"));
}

/// Usage, from its tile: the week's bars, neutral, and the providers' shares.
#[test]
fn usage_as_approved() {
    headless();
    let s = set_up();
    let data = week_of_traffic(&s, Period::Week);
    let v = stats_view(&s, &data, Period::Week, "usage");
    assert_eq!("By provider · share of the week", v.usage.label);
    let shot = shot_of(&v, false, true);
    let px = render(&shot, 1280, 800, &shots_dir().join("stats-usage.png"));
    assert_eq!(SURFACE_TOP, at(&px, 1280, 700, 300), "the hero card");
    assert_eq!(ACCENT_CONTAINER, at(&px, 1280, 760, 165), "the period on, Week");
}

/// Each section of the connected week, as its tile or link opens it.
#[test]
fn sections() {
    headless();
    let dir = shots_dir();
    let w = connected();
    let nl = stats::id_in("nl", &w.setup);
    let tuesday = logic::epoch_day(NaiveDate::from_ymd_opt(2026, 11, 10).expect("a date"));
    let tunnel = format!("tunnel:{nl}");
    let its_apps = format!("flows:{nl}");
    for (section, file, day) in [
        ("", "stats-connected.png", None),
        ("live", "stats-live.png", None),
        ("flows", "stats-flows.png", None),
        ("journal", "stats-journal.png", Some(tuesday)),
        ("tunnels", "stats-tunnels.png", None),
        (tunnel.as_str(), "stats-tunnel.png", None),
        (its_apps.as_str(), "stats-tunnel-flows.png", None),
        ("history", "stats-history.png", None),
    ] {
        let v = w.view(Period::Week, section, day);
        let shot = shot_of(&v, false, true);
        let px = render(&shot, 1280, 800, &dir.join(file));
        if !section.is_empty() {
            assert_eq!(GROUND, at(&px, 1280, 1200, 400), "{file}: the ground beside the reading width");
        }
        if section == "live" {
            assert_eq!("Now · 3 routes", v.live.overline);
            assert_eq!(SURFACE_TOP, at(&px, 1280, 700, 230), "{file}: the hero card");
        }
        if section == "journal" {
            assert_eq!("Tuesday 10 November", v.journal.date);
            assert_eq!(
                vec!["13 h 20 m", "6 h 15 m"],
                v.journal
                    .facts
                    .iter()
                    .take(2)
                    .map(|f| f.parts.iter().map(|p| format!("{} {}", p.value, p.unit)).collect::<Vec<_>>().join(" "))
                    .collect::<Vec<_>>()
            );
            assert_eq!("pause · 25 m", v.journal.facts[2].label);
            assert_eq!(GOOD, at(&px, 1280, 305, 626), "{file}: connected in the key");
            assert_eq!(ACCENT, at(&px, 1280, 410, 637), "{file}: paused in the key");
            let row = |y: u32, ink: [u8; 3]| (296..1116).filter(|x| at(&px, 1280, *x, y) == ink).count();
            assert!((440..470).contains(&row(574, GOOD)), "{file}: 13 h 20 m of the track: {}", row(574, GOOD));
            assert!((8..18).contains(&row(585, ACCENT)), "{file}: 25 m of the track: {}", row(585, ACCENT));
        }
        if section == "history" {
            assert_eq!("6 tests", v.history.overline);
            assert_eq!(3, v.history.rows[0].members.len(), "the combined run lists its exits");
        }
    }
}

/// Websites with a route of their own stand among the apps in Flows, with their own mark.
#[test]
fn websites_in_flows() {
    headless();
    let mut w = connected();
    let exit = |id: &str| stats::id_in(id, &w.setup);
    w.data.apps.extend([
        ("site:video.example".into(), exit("it"), 900_000_000),
        ("site:xn--bcher-kva.example".into(), exit("us"), 160_000_000),
    ]);
    w.data.apps.sort_by_key(|a| std::cmp::Reverse(a.2));
    let v = w.view(Period::Week, "flows", None);
    assert_eq!("6 apps and 2 websites into 3 routes · Direct traffic not shown", v.flows.sub);
    render(&shot_of(&v, false, true), 1280, 1300, &shots_dir().join("stats-flows-websites.png"));
    render(&shot_of(&v, true, true), 1280, 1300, &shots_dir().join("stats-flows-websites-light.png"));
}

/// A route through AirVPN offers to ask how its main server did, and then shows it.
#[test]
fn a_servers_measurements() {
    headless();
    let mut w = connected();
    w.setup.routes.iter_mut().find(|r| r.id == "nl").expect("a route").loc.provider = "airvpn".into();
    w.data.servers = vec![("Chara".into(), 820_000_000), ("Aladfar".into(), 310_000_000)];
    let id = stats::id_in("nl", &w.setup);
    let section = format!("tunnel:{id}");
    let mut shown = |answer: Option<Option<Quality>>, asked: bool, file: &str| {
        w.asked = asked.then(|| logic::Asked { id: id.clone(), server: "Chara".into(), answer });
        let shot = shot_of(&w.view(Period::Week, &section, None), false, true);
        render(&shot, 1280, 800, &shots_dir().join(file))
    };
    shown(None, false, "stats-server-ask.png");
    shown(Some(None), true, "stats-server-no-answer.png");
    let wave = |base: f64, k: f64| (0..168).map(|i| base + (f64::from(i) / k).sin().abs() * base).collect::<Vec<f64>>();
    let q = Quality { delay: wave(2.0, 9.0), loss: wave(0.2, 23.0), days: 7 };
    let px = shown(Some(Some(q)), true, "stats-server-measured.png");
    let bad = px.iter().filter(|p| [p.r, p.g, p.b] == [0xFF, 0x8A, 0x80]).count();
    assert!(bad > 100, "the packet loss is drawn: {bad} pixels of its colour");
}

/// Every calendar level is told apart, and a day with no time connected is outlined instead.
#[test]
fn calendar_levels_differ() {
    headless();
    let shot = Shot::new().expect("create the window");
    shot.set_version(env!("CARGO_PKG_VERSION").into());
    let alpha = |h: f32| Charts::get(&shot).invoke_heat_alpha(h);
    assert_eq!(0.0, alpha(0.0));
    let levels = [0.5, 2.0, 4.0, 8.0].map(alpha);
    assert!(levels[0] > 0.0 && levels.windows(2).all(|l| l[1] - l[0] >= 0.15), "{levels:?}");
}

/// A file that can't be read is said where its figures would stand, and what needs no file still opens.
#[test]
fn an_unreadable_file_is_no_empty_one() {
    headless();
    let mut w = connected();
    let missing = |w: &World, section: &str, file: &str| {
        let v = w.view(Period::Week, section, None);
        assert!(v.loaded, "{section}: a page, not a blank");
        let shot = shot_of(&v, false, true);
        render(&shot, 1280, 800, &shots_dir().join(file));
        StatsPage::get(&shot).invoke_missing("No data".into()).to_string()
    };
    w.data = Data::default();
    assert_eq!("No data", missing(&w, "", "stats-empty.png"));
    w.data.unread = true;
    for (section, file) in [("", "stats-unread.png"), ("journal", "stats-unread-journal.png")] {
        assert_eq!("Couldn't read the statistics.", missing(&w, section, file));
    }
    assert!(!w.view(Period::Week, "speed", None).speed.empty, "connected: a speed test can still run");
}

/// Recording off with statistics kept: the page that offers them, and its consent sheet over the whole window.
#[test]
fn off_and_consent() {
    headless();
    let dir = shots_dir();
    let mut s = set_up();
    s.prefs.stats = false;
    let data = week_of_traffic(&s, Period::Week);
    let v = stats_view(&s, &data, Period::Week, "");
    assert_eq!("Recording off · saved statistics", v.hub.overline);
    let shot = shot_of(&v, false, true);
    let px = render(&shot, 1280, 800, &dir.join("stats-off.png"));
    assert_eq!(SURFACE_TOP, at(&px, 1280, 300, 190), "the page's mark");
    // Turn back on asks first, in a sheet over the whole window; Esc closes it.
    click(&shot, 357.0, 444.0);
    let px = render(&shot, 1280, 800, &dir.join("stats-consent.png"));
    whole_sheet(&px);
    shot.window().dispatch_event(WindowEvent::KeyPressed { text: slint::platform::Key::Escape.into() });
    shot.window().dispatch_event(WindowEvent::KeyReleased { text: slint::platform::Key::Escape.into() });
    let px = common::shoot(&shot, 1280, 800, std::time::Duration::from_secs(1));
    assert_eq!(GROUND, at(&px, 1280, 640, 780), "Esc closed the sheet");
}

/// Who had statistics on before they held websites is asked about those, once, on the hub; the rest stays as it was.
#[test]
fn websites_are_asked_about() {
    headless();
    let dir = shots_dir();
    let mut s = set_up();
    s.prefs.stats_sites = None;
    let data = week_of_traffic(&s, Period::Week);
    assert_ne!("", stats_view(&s, &data, Period::Week, "").ask_sites);
    let v = stats_view(&s, &data, Period::Week, "");
    render(&shot_of(&v, true, true), 1280, 800, &dir.join("stats-websites-light.png"));
    render(&shot_of(&v, false, false), 880, 600, &dir.join("stats-websites-small.png"));
    let longer = logic::StatsView { ask_sites: v.ask_sites.repeat(2), ..v.clone() };
    let px = render(&shot_of(&longer, false, true), 1280, 800, &dir.join("stats-websites-long.png"));
    assert_eq!((SURFACE, GROUND), (at(&px, 1280, 640, 230), at(&px, 1280, 640, 239)), "five lines");
    let shot = shot_of(&v, false, true);
    let answers = std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
    let heard = answers.clone();
    StatsPage::get(&shot).on_sites_answered(move |yes| heard.borrow_mut().push(yes));
    let px = render(&shot, 1280, 800, &dir.join("stats-websites.png"));
    // The tiles start under the card, however many lines it has.
    assert_eq!(GROUND, at(&px, 1280, 640, 185));
    click(&shot, 1134.0, 151.0);
    click(&shot, 1210.0, 151.0);
    assert_eq!(vec![true, false], *answers.borrow());
    for (on, sites) in [(true, Some(true)), (true, Some(false)), (false, None)] {
        (s.prefs.stats, s.prefs.stats_sites) = (on, sites);
        assert_eq!("", stats_view(&s, &data, Period::Week, "").ask_sites);
    }
}

/// A sheet's last row, its buttons, and the 24 px under them are in the window, however many lines its texts wrap to.
fn whole_sheet(px: &[Rgb8Pixel]) {
    let (yes, under) = (at(px, 1280, 910, 750), at(px, 1280, 640, 788));
    assert!(near(yes, ACCENT) && near(under, SURFACE), "the button {yes:?}, under it {under:?}");
}

fn click(shot: &Shot, x: f32, y: f32) {
    let position = slint::LogicalPosition::new(x, y);
    let button = slint::platform::PointerEventButton::Left;
    shot.window().dispatch_event(WindowEvent::PointerMoved { position });
    shot.window().dispatch_event(WindowEvent::PointerPressed { position, button });
    shot.window().dispatch_event(WindowEvent::PointerReleased { position, button });
}

/// An M-Lab server, as Locate names one.
fn mlab(city: &str, country: &str, machine: &str) -> ndt7::Server {
    ndt7::Server { machine: machine.into(), city: city.into(), country: country.into(), ..ndt7::Server::default() }
}

fn leg(
    exit: &str,
    server: Option<ndt7::Server>,
    missing: bool,
    now: f64,
    down: Option<f64>,
    up: Option<f64>,
    ping: Option<i32>,
) -> Leg {
    let mbits = |m: f64| (m * 1e6) as i64;
    Leg {
        server,
        missing,
        now: mbits(now),
        down: down.map(mbits),
        up: up.map(mbits),
        ping: ping.map(|median| Ping { median, low: median - 2, high: median + 5 }),
        ..Leg::new(exit)
    }
}

fn combined(phase: Stage, legs: Vec<Leg>) -> All {
    let now = legs.iter().map(|l| l.now).sum();
    All {
        id: 1,
        legs,
        metered: true,
        phase,
        now,
        down: None,
        up: None,
        elapsed_ms: 7_200,
        window_ms: 8_000,
        error: None,
        download_bytes: IndexMap::new(),
    }
}

/// The speed test, connected: one exit's finished test and one measuring; then every route together, before, while
/// measuring and once done, and the sheet that asks about an exit without a test server in its country.
#[test]
fn speed() {
    headless();
    let dir = shots_dir();
    let w = connected();
    let ams = mlab("Amsterdam", "NL", "mlab1-ams09.mlab-oti.measurement-lab.org");
    let done = Run {
        phase: Stage::Done,
        down: Some(412_300_000),
        up: Some(88_100_000),
        ping: Some(Ping { median: 12, low: 10, high: 17 }),
        server: Some(ams.clone()),
        ..Run::new("nl")
    };
    let measuring =
        Run { phase: Stage::Download, now: 287_400_000, down: None, up: None, elapsed_ms: 6_400, ..done.clone() };
    let mut s = w.setup.clone();
    s.apps.insert("firefox".into(), "us".into());
    s.apps.insert("spotify".into(), "it".into());
    let w = World { setup: s, ..w };
    let fra = mlab("Frankfurt", "DE", "mlab2-fra05.mlab-oti.measurement-lab.org");
    let all_done = All {
        down: Some(1_284_000_000),
        up: Some(302_000_000),
        download_bytes: [("nl", 611), ("us", 402), ("it", 270)].map(|(id, mb)| (id.to_string(), mb * 1_000_000)).into(),
        ..combined(
            Stage::Done,
            vec![
                leg("nl", Some(ams.clone()), false, 0.0, Some(611.0), Some(140.2), Some(13)),
                leg("us", Some(mlab("New York", "US", "mlab1-lga03")), false, 0.0, Some(402.6), Some(96.1), Some(91)),
                leg("it", Some(mlab("Milan", "IT", "mlab1-mil04")), false, 0.0, Some(270.4), Some(65.7), Some(37)),
                Leg {
                    error: Some("The route didn't connect.".into()),
                    ..leg("lab", None, false, 0.0, None, None, None)
                },
            ],
        )
    };
    let all_measuring = combined(
        Stage::Download,
        vec![
            leg("nl", Some(ams.clone()), false, 402.0, None, None, Some(13)),
            leg("us", Some(mlab("New York", "US", "mlab1-lga03")), false, 233.5, None, None, Some(91)),
            leg("it", Some(mlab("Milan", "IT", "mlab1-mil04")), false, 151.2, None, None, Some(37)),
        ],
    );
    let deciding = combined(
        Stage::Deciding,
        vec![
            leg("nl", Some(ams.clone()), false, 0.0, None, None, Some(13)),
            leg("us", Some(mlab("New York", "US", "mlab1-lga03")), false, 0.0, None, None, Some(91)),
            leg("lab", Some(fra), true, 0.0, None, None, Some(22)),
        ],
    );
    let cases: [(&str, SpeedInputs); 6] = [
        ("stats-speed.png", SpeedInputs { run: Some(&done), chosen: Some("nl"), ..SpeedInputs::default() }),
        (
            "stats-speed-measuring.png",
            SpeedInputs { run: Some(&measuring), chosen: Some("nl"), testing: true, ..SpeedInputs::default() },
        ),
        ("stats-speed-all.png", SpeedInputs { chosen: Some(speed_test::ALL), ..SpeedInputs::default() }),
        (
            "stats-speed-all-measuring.png",
            SpeedInputs { all: Some(&all_measuring), testing: true, ..SpeedInputs::default() },
        ),
        ("stats-speed-all-done.png", SpeedInputs { all: Some(&all_done), ..SpeedInputs::default() }),
        ("stats-speed-deciding.png", SpeedInputs { all: Some(&deciding), tests_today: 4, ..SpeedInputs::default() }),
    ];
    for (file, speed) in cases {
        let v = w.view_with(Period::Week, "speed", None, speed);
        assert!(!v.speed.empty, "{file}: connected, with exits to test");
        let shot = shot_of(&v, false, true);
        let px = render(&shot, 1280, 800, &dir.join(file));
        match file {
            "stats-speed.png" => {
                assert_eq!("Netherlands · nl1256", v.speed.overline);
                assert_eq!(("AGAIN", 150), (v.speed.go.text.as_str(), v.speed.go.size));
                assert_eq!("Amsterdam, Netherlands", v.speed.server.place);
                assert_eq!("mlab1-ams09 · via Nord nl1256", v.speed.server.line);
            }
            "stats-speed-measuring.png" => assert_eq!("1/2 · Download", v.speed.gauge.status),
            "stats-speed-all.png" => {
                assert_eq!("Selected 4 of 4", v.speed.together.heading);
                assert!(
                    v.speed.together.note.ends_with("restarts for a moment before and after."),
                    "the Home lab route has no apps"
                );
                // The first GO asks about M-Lab before anything is sent.
                StatsPage::get(&shot).set_mlab_consent(false);
                click(&shot, 706.0, 660.0);
                whole_sheet(&render(&shot, 1280, 800, &dir.join("stats-mlab.png")));
            }
            "stats-speed-all-done.png" => {
                assert_eq!("Download share · 3 routes together for 8.0 s", v.speed.together.window)
            }
            "stats-speed-deciding.png" => {
                assert_eq!(
                    vec!["lab"],
                    v.speed.together.nearest,
                    "an exit without a server at home goes via the nearest one"
                );
                assert_eq!("Start 3 together", v.speed.together.yes);
                whole_sheet(&px);
            }
            _ => {}
        }
    }
}

/// Close to `want` within a few levels: antialiasing and rounding differ by a step or two.
fn near(got: [u8; 3], want: [u8; 3]) -> bool {
    got.iter().zip(want).all(|(g, w)| g.abs_diff(w) <= 3)
}
