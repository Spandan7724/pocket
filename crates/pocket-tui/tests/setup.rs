//! The form of `pocket setup`: what it shows and what its keys do.

use pocket_proto::rpc::{
    AgentChoice, HostLogin, LanguageChoice, Settings, SetupInfo, ShellChoice, ShellFileInfo,
};
use pocket_tui::scenes;
use pocket_tui::setup::{Answers, Done, Form, draw};
use pocket_tui::theme::{Mode, Theme};
use ratatui::crossterm::event::{KeyCode, KeyEvent, KeyModifiers};

fn login(agent: &str, provider: &str, kind: &str, problem: Option<&str>) -> HostLogin {
    HostLogin {
        agent: agent.into(),
        provider: provider.into(),
        kind: kind.into(),
        problem: problem.map(String::from),
        copyable: problem.is_some(),
    }
}

fn info() -> SetupInfo {
    let agents = [
        ("mu", "mu", true),
        ("claude", "Claude Code", true),
        ("codex", "Codex", false),
        ("opencode", "OpenCode", false),
        ("pi", "Pi", true),
    ];
    SetupInfo {
        configured: false,
        settings: Settings {
            agents: ["mu", "claude", "pi"].map(String::from).to_vec(),
            languages: vec![],
            docker: false,
            logins: vec!["mu".into(), "pi".into()],
            copy_logins: vec![],
            git_name: Some("Sam Doe".into()),
            git_email: Some("sam@example.com".into()),
            shell: "fish".into(),
            shell_settings: true,
            cpus: 4,
            memory_mib: 7 << 10,
            disk_mib: 50 << 10,
            model_port: None,
        },
        agents: agents
            .map(|(name, label, found)| AgentChoice {
                name: name.into(),
                label: label.into(),
                found,
            })
            .to_vec(),
        languages: [
            ("go", "Go"),
            ("rust", "Rust"),
            ("java", "Java"),
            ("ruby", "Ruby"),
            ("bun", "Bun"),
            ("deno", "Deno"),
        ]
        .map(|(name, label)| LanguageChoice {
            name: name.into(),
            label: label.into(),
        })
        .to_vec(),
        shells: ["bash", "zsh", "fish"]
            .map(|n| ShellChoice {
                name: n.into(),
                files: match n {
                    "fish" => vec![
                        ShellFileInfo {
                            path: ".config/fish/conf.d/a.fish".into(),
                            left_out: vec![],
                        },
                        ShellFileInfo {
                            path: ".config/fish/config.fish".into(),
                            left_out: vec!["OPENAI_API_KEY (line 12)".into()],
                        },
                    ],
                    _ => vec![],
                },
            })
            .to_vec(),
        logins: vec![
            login("mu", "openai-codex", "ChatGPT login", None),
            login("mu", "anthropic", "API key", None),
            login("pi", "anthropic", "API key", None),
            login(
                "pi",
                "amazon-bedrock",
                "login",
                Some("its key signs requests, so it has to be in the VM"),
            ),
        ],
        stored: vec![],
        host_cpus: 32,
        host_memory_mib: 31_700,
    }
}

fn form() -> Form {
    Form::new(info(), Theme::new(Mode::Dark))
}

fn screen(f: &Form, w: u16, h: u16) -> String {
    let mut t = ratatui::Terminal::new(ratatui::backend::TestBackend::new(w, h)).unwrap();
    t.draw(|fr| draw(fr, f)).unwrap();
    scenes::text(t.backend().buffer())
}

fn press(f: &mut Form, keys: &[KeyCode]) -> Option<Done> {
    keys.iter()
        .find_map(|k| f.key(KeyEvent::new(*k, KeyModifiers::NONE)))
}

/// Moves to the first row whose line has `text`.
fn go(f: &mut Form, text: &str) {
    press(f, &[KeyCode::Home]);
    for _ in 0..40 {
        let s = screen(f, 120, 60);
        if s.lines().any(|l| l.contains('▸') && l.contains(text)) {
            return;
        }
        press(f, &[KeyCode::Down]);
    }
    panic!("no row with {text}:\n{}", screen(f, 120, 60));
}

fn save(f: &mut Form) -> Answers {
    match press(f, &[KeyCode::Enter]) {
        Some(Done::Save(a)) => *a,
        other => panic!("{other:?}"),
    }
}

const SPACE: KeyCode = KeyCode::Char(' ');

#[test]
fn how_it_looks() {
    let mut f = form();
    insta::assert_snapshot!("setup-120x44", screen(&f, 120, 44));
    insta::assert_snapshot!("setup-80x24", screen(&f, 80, 24));
    go(&mut f, "Copy its settings");
    insta::assert_snapshot!("setup-shell-80x24", screen(&f, 80, 24));
    go(&mut f, "Copy amazon-bedrock");
    press(&mut f, &[SPACE]);
    insta::assert_snapshot!("setup-copy-80x24", screen(&f, 80, 24));
}

#[test]
fn enter_alone_keeps_every_suggestion() {
    let a = save(&mut form());
    assert_eq!(a.settings, info().settings);
    assert!(!a.github && !a.claude_token);
}

#[test]
fn a_login_is_copied_only_after_a_yes_to_the_warning() {
    let mut f = form();
    go(&mut f, "Copy amazon-bedrock");
    for no in [KeyCode::Enter, KeyCode::Esc, SPACE, KeyCode::Char('n')] {
        press(&mut f, &[SPACE]);
        let s = screen(&f, 80, 24);
        assert!(
            s.contains("Anything that runs in the VM can read it"),
            "{s}"
        );
        assert_eq!(press(&mut f, &[no]), None, "it only closes the question");
    }
    assert!(save(&mut f).settings.copy_logins.is_empty());
    press(&mut f, &[SPACE, KeyCode::Char('y')]);
    assert_eq!(save(&mut f).settings.copy_logins, ["pi/amazon-bedrock"]);
    // Taking it back needs no question.
    press(&mut f, &[SPACE]);
    assert!(save(&mut f).settings.copy_logins.is_empty());
    // Without the agent there is nothing to copy.
    press(&mut f, &[SPACE, KeyCode::Char('y')]);
    go(&mut f, "[x] Pi");
    press(&mut f, &[SPACE]);
    let a = save(&mut f).settings;
    assert!(a.copy_logins.is_empty() && a.logins == ["mu"] && a.agents == ["mu", "claude"]);
}

#[test]
fn every_answer_can_be_changed() {
    let mut f = form();
    go(&mut f, "[ ] Codex");
    press(&mut f, &[SPACE]);
    go(&mut f, "GitHub as you");
    press(&mut f, &[SPACE]);
    go(&mut f, "Give Claude Code a token");
    press(&mut f, &[SPACE]);
    go(&mut f, "Sam Doe");
    press(&mut f, &[KeyCode::Backspace, SPACE, KeyCode::Char('j')]);
    go(&mut f, "‹ fish ›");
    press(&mut f, &[KeyCode::Right]);
    go(&mut f, "[ ] Rust");
    press(&mut f, &[SPACE]);
    go(&mut f, "[ ] Docker");
    press(&mut f, &[SPACE]);
    go(&mut f, "CPUs");
    press(&mut f, &[KeyCode::Right, KeyCode::Right]);
    go(&mut f, "Memory");
    press(&mut f, &[KeyCode::Left]);
    go(&mut f, "Disk");
    press(&mut f, &[KeyCode::Right]);
    go(&mut f, "Open a port");
    press(
        &mut f,
        &[
            SPACE,
            KeyCode::Backspace,
            KeyCode::Char('1'),
            KeyCode::Char('x'),
        ],
    );
    let a = save(&mut f);
    let s = &a.settings;
    assert!(a.github && a.claude_token);
    assert_eq!(s.agents, ["mu", "claude", "pi", "codex"]);
    assert_eq!(s.git_name.as_deref(), Some("Sam Do j"));
    assert_eq!(
        (s.shell.as_str(), s.languages.as_slice()),
        ("bash", &["rust".to_string()][..])
    );
    assert_eq!((s.cpus, s.memory_mib, s.disk_mib), (6, 6 << 10, 60 << 10));
    assert_eq!((s.docker, s.model_port), (true, Some(8001)));
}

#[test]
fn numbers_stay_within_the_machine() {
    let mut f = form();
    for (row, n) in [("CPUs", 80), ("Memory", 80), ("Disk", 300)] {
        go(&mut f, row);
        press(&mut f, &vec![KeyCode::Right; n]);
    }
    let s = save(&mut f).settings;
    assert_eq!(
        (s.cpus, s.memory_mib, s.disk_mib),
        (32, 30 << 10, 2000 << 10)
    );
    for row in ["CPUs", "Memory", "Disk"] {
        go(&mut f, row);
        press(&mut f, &vec![KeyCode::Left; 300]);
    }
    let s = save(&mut f).settings;
    assert_eq!((s.cpus, s.memory_mib, s.disk_mib), (1, 1024, 10 << 10));
}

#[test]
fn small_terminals_and_escape() {
    let mut f = form();
    for (w, h) in [(40, 10), (20, 5), (1, 1), (200, 80)] {
        for _ in 0..30 {
            screen(&f, w, h);
            press(&mut f, &[KeyCode::Down]);
        }
        press(&mut f, &[KeyCode::Home]);
    }
    assert_eq!(press(&mut f, &[KeyCode::Esc]), Some(Done::Cancel));
}

#[test]
fn section_keys_show_included_tools_and_separate_runtimes() {
    let mut f = form();
    go(&mut f, "[ ] Go");
    insta::assert_snapshot!("setup-tools-80x24", screen(&f, 80, 24));
    press(&mut f, &[KeyCode::PageDown, SPACE]);
    assert!(screen(&f, 80, 24).contains("JS runtimes   ▸ [x] Bun"));
    assert!(screen(&f, 40, 10).contains("JS runtimes"));
    press(&mut f, &[KeyCode::PageUp]);
    assert!(screen(&f, 80, 24).contains("▸ [ ] Go"));
    go(&mut f, "[x] mu");
    press(&mut f, &[SPACE]);
    go(&mut f, "[x] Bun");
    assert!(!screen(&f, 80, 24).contains("installed by mu"));
    assert_eq!(save(&mut f).settings.languages, ["bun"]);
}

#[test]
fn config_is_compact_even_in_a_large_terminal() {
    let mut f = form();
    f.install = false;
    let text = screen(&f, 160, 50);
    let lines: Vec<_> = text.lines().collect();
    let last = lines
        .iter()
        .position(|l| l.contains("Open a port"))
        .unwrap();
    let footer = lines.iter().position(|l| l.contains("enter save")).unwrap();
    assert!(footer - last <= 6);
    assert!(text.contains("pocket config") && text.contains("enter save"));
}
