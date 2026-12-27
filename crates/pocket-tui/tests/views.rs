//! Snapshot tests of every dashboard view (the scenes `cargo xtask preview-tui` shows), plus
//! the 50-pocket frame time and the "never blocks on the daemon" property.

use std::sync::mpsc;
use std::time::{Duration, Instant};

use pocket_tui::app::{Cmd, Update};
use pocket_tui::scenes;

fn snap(name: &str, w: u16, h: u16) {
    let mut app = scenes::scene(name).unwrap();
    let buf = scenes::render(&mut app, w, h);
    insta::assert_snapshot!(name, scenes::text(&buf));
}

#[test]
fn every_scene_has_a_snapshot() {
    for name in scenes::SCENES {
        snap(name, 120, 32);
    }
}

#[test]
fn session_preview_keeps_keys_in_the_dashboard() {
    use pocket_tui::app::Outcome;
    use ratatui::crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
    let mut app = scenes::scene("session").unwrap();
    let key = |code| KeyEvent::new(code, KeyModifiers::NONE);
    let (cmds, outcome) = app.key(key(KeyCode::Char('i')));
    assert!(cmds.is_empty() && outcome.is_none());
    app.paste("preview paste");
    assert!(matches!(
        app.key(key(KeyCode::Enter)).1,
        Some(Outcome::Attach { .. })
    ));
}

#[test]
fn narrow_terminal() {
    let mut app = scenes::scene("session").unwrap();
    let buf = scenes::render(&mut app, 80, 24);
    let mut overview = scenes::scene("overview").unwrap();
    insta::assert_snapshot!(
        "overview-80x24",
        scenes::text(&scenes::render(&mut overview, 80, 24))
    );
    insta::assert_snapshot!("narrow-80x24", scenes::text(&buf));
}

#[test]
fn cherry_focus_stays_distinct_from_terminal_red() {
    use ratatui::style::Color;

    for (scene, cherry) in [
        ("session", Color::Rgb(0xff, 0x55, 0x78)),
        ("light", Color::Rgb(0xbb, 0x17, 0x45)),
    ] {
        let mut app = scenes::scene(scene).unwrap();
        let buf = scenes::render(&mut app, 120, 32);
        assert!(buf.content().iter().any(|cell| cell.fg == cherry));
        assert_eq!(app.theme.key().fg, Some(cherry));
        assert_eq!(app.theme.bad().fg, Some(Color::Red));
        assert_eq!(app.theme.removed().fg, Some(Color::Red));
    }
}

/// State is never colour-only: the mono theme still shows every glyph and label.
#[test]
fn mono_keeps_glyphs_and_words() {
    let mut app = scenes::scene("mono").unwrap();
    app.pockets[1].expanded = true;
    app.sel = app.rows().len() - 1;
    let t = scenes::text(&scenes::render(&mut app, 120, 32));
    for s in [
        "● running",
        "‖ paused",
        "◌ hibernated",
        "○ input needed",
        "· idle",
        "✓ exit 0",
        "⚠net",
    ] {
        assert!(t.contains(s), "{s} missing:\n{t}");
    }
    let buf = scenes::render(&mut app, 120, 32);
    for c in buf.content() {
        assert_eq!(
            c.fg,
            ratatui::style::Color::Reset,
            "mono theme used a colour"
        );
    }
}

#[test]
fn fifty_pockets_render_well_within_a_frame() {
    let mut app = scenes::scene("fifty").unwrap();
    let mut times = vec![];
    for i in 0..60 {
        // Scroll through the list like a user holding ↓.
        app.sel = i % 50;
        let t = Instant::now();
        scenes::render(&mut app, 200, 60);
        times.push(t.elapsed());
    }
    times.sort();
    let p50 = times[times.len() / 2];
    let p95 = times[times.len() * 95 / 100];
    eprintln!("50 pockets, 200×60: frame p50 {p50:?}, p95 {p95:?}");
    // 60 fps budget, with room for an unoptimized test build.
    assert!(p95 < Duration::from_millis(16), "p95 {p95:?}");
}

struct Stuck {
    rx: mpsc::Receiver<Update>,
    sent: std::cell::RefCell<Vec<Cmd>>,
}

impl pocket_tui::Source for Stuck {
    fn send(&self, cmd: Cmd) {
        self.sent.borrow_mut().push(cmd);
    }
    fn try_recv(&self) -> Option<Update> {
        self.rx.try_recv().ok()
    }
}

/// With a worker that never answers, keys and frames keep flowing.
#[test]
fn a_stuck_daemon_never_stalls_the_ui() {
    let (_tx, rx) = mpsc::channel();
    let src = Stuck {
        rx,
        sent: Default::default(),
    };
    let mut app = scenes::scene("session").unwrap();
    use ratatui::crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
    let started = Instant::now();
    for i in 0..200 {
        pocket_tui::run::pump(&mut app, &src);
        let code = [
            KeyCode::Down,
            KeyCode::Up,
            KeyCode::Tab,
            KeyCode::Char('2'),
            KeyCode::Char('x'),
            KeyCode::Esc,
        ][i % 6];
        let (cmds, _) = app.key(KeyEvent::new(code, KeyModifiers::NONE));
        for c in cmds {
            pocket_tui::Source::send(&src, c);
        }
        scenes::render(&mut app, 120, 32);
    }
    let took = started.elapsed();
    eprintln!(
        "200 key + frame iterations with an unresponsive daemon: {took:?}; {} requests queued",
        src.sent.borrow().len()
    );
    assert!(took < Duration::from_secs(2));
    assert!(
        !src.sent.borrow().is_empty(),
        "requests were queued, not awaited"
    );
}

#[test]
fn hibernate_and_wizard_flows() {
    use pocket_tui::app::{Action, Overlay};
    use ratatui::crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
    let k = |c| KeyEvent::new(c, KeyModifiers::NONE);
    let mut app = scenes::scene("session").unwrap();
    let (cmds, _) = app.key(k(KeyCode::Char('H')));
    assert_eq!(
        cmds,
        vec![Cmd::Pocket("webapp-1".into(), Action::Hibernate)]
    );

    app.key(k(KeyCode::Char('n')));
    for c in "demo".chars() {
        app.key(k(KeyCode::Char(c)));
    }
    for _ in 0..5 {
        app.key(k(KeyCode::Down));
    }
    // auto → open → dev → strict
    app.key(k(KeyCode::Right));
    app.key(k(KeyCode::Right));
    app.key(k(KeyCode::Right));
    let (cmds, _) = app.key(k(KeyCode::Enter));
    let Some(Cmd::New(spec)) = cmds.last() else {
        panic!("{cmds:?}")
    };
    assert_eq!(spec.name.as_deref(), Some("demo"));
    assert_eq!(spec.net, "strict");
    assert!(app.overlay.is_none());

    // Removing asks first and says what is lost.
    let (cmds, _) = app.key(k(KeyCode::Char('x')));
    assert_eq!(cmds, vec![Cmd::LoadStat("webapp-1".into())]);
    assert!(matches!(app.overlay, Some(Overlay::Confirm { .. })));
    let (cmds, _) = app.key(k(KeyCode::Char('n')));
    assert!(cmds.is_empty() && app.overlay.is_none());
}

/// A size of its own would keep a new VM from following the settings.
#[test]
fn a_new_vm_has_the_size_from_setup_unless_it_was_changed() {
    use pocket_tui::app::{NewSpec, Overlay};
    use pocket_tui::theme::Mode;
    use ratatui::crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
    let mut app = scenes::fleet(Mode::Dark);
    let k = |c| KeyEvent::new(c, KeyModifiers::NONE);
    let made = |cmds: Vec<Cmd>| {
        let mut size = None;
        for c in cmds {
            match c {
                Cmd::New(s) => size = Some((s.cpus, s.memory)),
                Cmd::SavePrefs(p) => assert_eq!((p.cpus, p.memory), (None, None)),
                other => panic!("{other:?}"),
            }
        }
        size.unwrap()
    };
    let shown = |app: &pocket_tui::app::App| match &app.overlay {
        Some(Overlay::Wizard(w)) => (w.fields[3].value.clone(), w.fields[4].value.clone()),
        _ => panic!(),
    };
    // Saved by an earlier pocket.
    app.apply(Update::Prefs(NewSpec {
        preset: "base".into(),
        cpus: Some(2),
        memory: Some("2G".into()),
        ..Default::default()
    }));
    let (cmds, _) = app.key(k(KeyCode::Char('n')));
    assert_eq!(cmds, [Cmd::LoadSize]);
    // The answer comes while the form is open.
    let size = |cpus, memory_mib| Update::Settings {
        cpus,
        memory_mib,
        agents: vec!["mu".into()],
    };
    app.apply(size(4, 7 << 10));
    assert_eq!(shown(&app), ("4".into(), "7G".into()));
    assert_eq!(made(app.key(k(KeyCode::Enter)).0), (None, None));

    // One of the two changed, and a new answer leaves that one alone.
    app.key(k(KeyCode::Char('n')));
    for _ in 0..4 {
        app.key(k(KeyCode::Down));
    }
    app.key(k(KeyCode::Right));
    app.apply(size(6, 6 << 10));
    assert_eq!(shown(&app), ("6".into(), "8G".into()));
    let got = made(app.key(k(KeyCode::Enter)).0);
    assert_eq!(got, (None, Some("8G".into())));

    // Only what is installed can be the first session.
    app.key(k(KeyCode::Char('n')));
    for _ in 0..6 {
        app.key(k(KeyCode::Down));
    }
    app.key(k(KeyCode::Right));
    let Some(Cmd::New(spec)) = app.key(k(KeyCode::Enter)).0.pop() else {
        panic!("no VM asked for");
    };
    assert_eq!(spec.agent.as_deref(), Some("mu"));

    // There and back is no change.
    app.key(k(KeyCode::Char('n')));
    for c in [KeyCode::Down, KeyCode::Down, KeyCode::Down] {
        app.key(k(c));
    }
    app.key(k(KeyCode::Left));
    app.key(k(KeyCode::Right));
    assert_eq!(made(app.key(k(KeyCode::Enter)).0), (None, None));
}

/// The VM can change its files at any time: what is applied is what was on the screen.
#[test]
fn an_apply_carries_the_token_of_what_was_shown() {
    use pocket_tui::app::{Action, Loaded, Shown, Tab};
    use pocket_tui::theme::Mode;
    use ratatui::crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
    let mut app = scenes::fleet(Mode::Dark);
    let k = |c| KeyEvent::new(c, KeyModifiers::NONE);
    app.tab = Tab::Diff;
    let shown = |token: &str, conflicts| Shown {
        lines: vec!["changed  a".into()],
        token: token.into(),
        conflicts,
        ..Shown::default()
    };
    // Left from an earlier question.
    app.stat
        .insert("webapp-1".into(), Loaded::Ready(shown("old", 0)));
    let (cmds, _) = app.key(k(KeyCode::Char('a')));
    assert_eq!(cmds, vec![Cmd::LoadStat("webapp-1".into())]);
    // Nothing on the screen yet: nothing to confirm.
    let (cmds, _) = app.key(k(KeyCode::Char('y')));
    assert!(cmds.is_empty() && app.overlay.is_some());
    app.apply(Update::Stat("webapp-1".into(), Ok(shown("seen", 0))));
    let (cmds, _) = app.key(k(KeyCode::Enter));
    let apply = Action::Apply("seen".into());
    assert_eq!(cmds, vec![Cmd::Pocket("webapp-1".into(), apply)]);
    assert!(app.overlay.is_none());

    app.key(k(KeyCode::Char('a')));
    app.apply(Update::Stat("webapp-1".into(), Ok(shown("asks", 1))));
    let (cmds, _) = app.key(k(KeyCode::Char('y')));
    assert!(cmds.is_empty(), "questions need `pocket apply`");
}

#[test]
fn pockets_start_collapsed_and_only_selected_sessions_stream() {
    use pocket_tui::app::{App, Row, Tab};
    use ratatui::crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
    let fleet = scenes::scene("overview").unwrap();
    let mut app = App::new(fleet.theme);
    let p = fleet.pockets.last().unwrap();
    let name = p.info.name.clone();
    let sessions: Vec<_> = p.sessions.iter().map(|s| s.info.clone()).collect();
    let key = |code| KeyEvent::new(code, KeyModifiers::NONE);
    assert!(app.apply(Update::Pockets(vec![p.info.clone()])).is_empty());
    assert!(
        app.apply(Update::Sessions(name.clone(), sessions.clone()))
            .is_empty()
    );
    assert_eq!(app.rows(), [Row::Pocket(0)]);
    for c in "gz:TidNPI5".chars() {
        let (cmds, out) = app.key(key(KeyCode::Char(c)));
        assert!(cmds.is_empty() && out.is_none() && app.overlay.is_none());
    }
    assert!(
        app.key(KeyEvent::new(KeyCode::Char('p'), KeyModifiers::CONTROL))
            .0
            .is_empty()
    );
    assert_eq!(app.tab, Tab::Overview);
    assert_eq!(app.theme.mode, fleet.theme.mode);
    assert!(app.key(key(KeyCode::Right)).0.is_empty());
    assert_eq!(
        app.key(key(KeyCode::Down)).0,
        [Cmd::Previews(vec![(name.clone(), "claude".into())])]
    );
    assert_eq!(
        app.apply(Update::Sessions(name.clone(), sessions[1..].to_vec())),
        [Cmd::Previews(vec![])]
    );
    assert_eq!(app.current(), Some(Row::Pocket(0)));
    for tab in [Tab::Diff, Tab::Network, Tab::Ports, Tab::Overview] {
        app.key(key(KeyCode::Tab));
        assert_eq!(app.tab, tab);
    }
}

#[test]
fn overview_waits_for_a_running_project_and_caches_its_summary() {
    use pocket_tui::ui::change_summary;
    let mut app = scenes::scene("overview").unwrap();
    app.details.clear();
    let now = Instant::now();
    let later = now + Duration::from_secs(1);
    assert!(app.overview_request(now).is_none());
    for i in 0..3 {
        app.sel = i;
        assert!(app.overview_request(later).is_none());
    }
    app.sel = 3;
    assert_eq!(
        app.overview_request(later),
        Some(Cmd::LoadSummary("webapp-1".into()))
    );
    assert!(app.overview_request(later).is_none());
    let summary =
        change_summary("diff --git a/a b/a\n--- a/a\n+++ b/a\n@@ -1 +1 @@\n---old\n+++new\n");
    assert_eq!((summary.files, summary.added, summary.removed), (1, 1, 1));
    app.apply(Update::Summary("webapp-1".into(), Ok(summary)));
    assert!(app.overview_request(later).is_none());
}
