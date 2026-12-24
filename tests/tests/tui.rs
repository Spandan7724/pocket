//! Full-screen programs redraw correctly after reattaching on a different terminal size,
//! and agent CLIs start in their presets (M4, M5).

use std::time::Duration;

use pocket_tests::cli::Env;
use pocket_tests::kvm_or_skip;
use pocket_tests::pty::{Pty, is_cooked};

const T: Duration = Duration::from_secs(60);

fn attach(env: &Env, name: &str, rows: u16, cols: u16) -> Pty {
    let mut c = env.cmd("pocket");
    c.args(["attach", name]);
    Pty::spawn(c, rows, cols)
}

/// Starts `cmd` in a session, checks `ok` at 24×80, detaches, reattaches at 30×100 and
/// checks `ok` again against the new size (the program must have repainted).
fn reattach_redraws(
    env: &Env,
    name: &str,
    session: &str,
    cmd: &str,
    quit: &[u8],
    ok: impl Fn(&[String], usize) -> bool,
) {
    let mut p = attach(env, name, 24, 80);
    p.wait_for("$ ", 0, T);
    p.write(format!("{cmd}\r").as_bytes());
    let first = p.wait_rows(|r| ok(r, 24), T);
    eprintln!("{session} at 24x80:\n{}", first.join("\n"));
    p.write(&[0x1d, b'd']);
    assert!(p.wait_exit(T).success());
    assert!(is_cooked(&p.termios()));

    let mut q = attach(env, name, 30, 100);
    let again = q.wait_rows(|r| ok(r, 30), T);
    eprintln!("{session} after reattach at 30x100:\n{}", again.join("\n"));
    std::thread::sleep(Duration::from_millis(400));
    let m = q.mark();
    q.write(quit);
    q.wait_for("$ ", m, T);
    q.write(&[0x1d, b'd']);
    assert!(q.wait_exit(T).success());
}

#[test]
fn vim_and_htop_redraw_after_reattach() {
    let Some(a) = kvm_or_skip() else { return };
    let env = Env::new("tui", a.system.parent().unwrap());
    let n = format!("tui-{}", std::process::id());
    env.ok(&["new", &n, "--no-repo", "--detach", "--", "bash"]);
    env.ok(&[
        "exec",
        &n,
        "--",
        "sh",
        "-c",
        "printf 'pocket-vim-marker\\nsecond line\\n' > /tmp/x.txt",
    ]);
    reattach_redraws(
        &env,
        &n,
        "vim",
        "vim /tmp/x.txt",
        b"\x1b:q!\r",
        |r, rows| {
            r.len() == rows
                && r[0].starts_with("pocket-vim-marker")
                && r[2].starts_with('~')
                && r[rows - 2].starts_with('~')
                && r[rows - 1].contains("All")
        },
    );
    reattach_redraws(&env, &n, "htop", "htop", b"q", |r, rows| {
        r.len() == rows
            && r.iter().take(4).any(|l| l.contains("Mem["))
            && r[rows - 1].contains("Quit")
    });
}

#[test]
fn base_has_the_common_tools_and_the_tools_layer_every_agent() {
    let Some(a) = kvm_or_skip() else { return };
    let env = Env::new("agents", a.system.parent().unwrap())
        .with_agents(&["mu", "claude", "codex", "opencode", "pi"]);
    let n = format!("agents-{}", std::process::id());
    env.ok(&["new", &n, "--no-repo", "--detach"]);
    // Every tool of V30 and agent of V31 runs as the VM's user, through a login shell's PATH.
    let tools = [
        "gcc --version",
        "g++ --version",
        "make --version",
        "cmake --version",
        "pkg-config --version",
        "python3 --version",
        "pip3 --version",
        "uv --version",
        "node --version",
        "npm --version",
        "git --version",
        "gh --version",
        "git-lfs --version",
        "rg --version",
        "fd --version",
        "jq --version",
        "fzf --version",
        "tree --version",
        "vim --version",
        "nano --version",
        "less --version",
        "tmux -V",
        "htop --version",
        "curl --version",
        "wget --version",
        "ssh -V",
        "rsync --version",
        "dig -v",
        "zip --version",
        "unzip -v",
        "sqlite3 --version",
        "bash --version",
        "zsh --version",
        "fish --version",
        "mise --version",
        "mu --version",
        "claude --version",
        "codex --version",
        "opencode --version",
        "pi --version",
    ];
    let mut missing = vec![];
    for t in &tools {
        let o = env.pocket(&[
            "exec",
            &n,
            "--",
            "bash",
            "-lc",
            &format!("set -o pipefail; {t} 2>&1 | sed -n 1p"),
        ]);
        let out = String::from_utf8_lossy(&o.stdout).trim().to_string();
        eprintln!("{t:28} {out}");
        if !o.status.success() || out.is_empty() || out.contains("command not found") {
            missing.push(*t);
        }
    }
    assert!(missing.is_empty(), "not working: {missing:?}");
    // Agents find their commands in every shell offered (V29), login shell or not.
    for shell in ["bash -lc", "zsh -c", "fish -c"] {
        let mut c = vec!["exec", n.as_str(), "--"];
        c.extend(shell.split(' '));
        c.push("command -v mu claude codex opencode pi | wc -l");
        assert_eq!(env.ok(&c).trim(), "5", "{shell}");
    }
    assert!(
        env.ok(&["exec", &n, "--", "node", "--version"])
            .starts_with("v26.")
    );
    // Self-updates need no root: everything agents installed belongs to the user.
    assert_eq!(
        env.ok(&[
            "exec",
            &n,
            "--",
            "sh",
            "-c",
            "find ~ ! -user $(id -un) | wc -l"
        ])
        .trim(),
        "0"
    );

    let o = env.pocket(&["exec", &n, "--", "bash", "-lc", "node -e 'fetch' 2>&1"]);
    assert!(
        !String::from_utf8_lossy(&o.stdout).contains("EnvHttpProxyAgent"),
        "Node's env-proxy warning should be silenced"
    );

    // Agent TUIs render over attach and repaint after reattaching at another size. Each runs
    // in its own new session (`pocket sh`); `attach` then picks the most recent one.
    // The texts are ones only the program draws: the shell also shows what was typed.
    let mu = env.ok(&["exec", &n, "--", "mu", "--version"]);
    let mu = format!("v{}", mu.trim().trim_start_matches("mu "));
    for (bin, needle) in [
        ("mu", mu.as_str()),
        ("claude", "Welcome to Claude Code"),
        ("codex", "Welcome to Codex"),
        ("opencode", "Ask anything"),
        ("pi", "/ commands"),
    ] {
        let mut c = env.cmd("pocket");
        c.args(["sh", &n]);
        let mut p = Pty::spawn(c, 30, 110);
        // The host user's shell, so any of the usual prompts.
        p.wait_screen(|s| s.trim_end().ends_with(['$', '%', '>']), T);
        p.write(format!("{bin}\r").as_bytes());
        let screen = p.wait_screen(
            |s| s.contains(needle) && s.lines().filter(|l| !l.trim().is_empty()).count() > 3,
            T,
        );
        eprintln!("{bin} TUI at 30x110:\n{screen}");
        p.write(&[0x1d, b'd']);
        assert!(p.wait_exit(T).success());
        let q = attach(&env, &n, 40, 140);
        let again = q.wait_screen(|s| s.contains(needle), T);
        eprintln!("{bin} TUI after reattach at 40x140:\n{again}");
    }
    env.ok(&["rm", "-f", &n]);
}

#[test]
fn every_offered_shell_starts_clean_in_a_detached_vm() {
    let Some(a) = kvm_or_skip() else { return };
    let env = Env::new("shells", a.system.parent().unwrap());
    for (shell, prompt) in [("bash", "$ "), ("zsh", "% "), ("fish", "> ")] {
        let n = format!("{shell}-{}", std::process::id());
        env.ok(&["new", &n, "--no-repo", "--detach", "--", shell]);
        // Longer than fish waits for a terminal that never answers.
        std::thread::sleep(Duration::from_millis(2500));
        let mut p = attach(&env, &n, 24, 100);
        let screen = p.wait_screen(|s| s.trim_end().ends_with(prompt.trim_end()), T);
        eprintln!("{shell}:\n{screen}");
        for bad in ["warning", "could not", "not found", "zsh-newuser", "sudo"] {
            assert!(
                !screen.contains(bad),
                "{shell} greets with {bad:?}:\n{screen}"
            );
        }
        p.write(b"echo ready-$(math 6 x 7 2>/dev/null; true)\r");
        p.wait_for("ready-", 0, T);
        p.write(&[0x1d, b'd']);
        assert!(p.wait_exit(T).success());
        env.ok(&["rm", "-f", &n]);
    }
}
