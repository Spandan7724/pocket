//! S6: a project gets the tools its files ask for, on first entry and without questions.

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Output, Stdio};
use std::time::Duration;

use pocket_tests::cli::Env;
use pocket_tests::kvm_or_skip;
use pocket_tests::pty::Pty;

const T: Duration = Duration::from_secs(400);

fn env(tag: &str) -> Option<Env> {
    let a = kvm_or_skip()?;
    let env = Env::new(tag, a.system.parent().unwrap());
    std::fs::write(
        env.config(),
        "[vm]\ncpus = 2\nmemory = \"2G\"\n[shell]\nprogram = \"bash\"\n",
    )
    .unwrap();
    Some(env)
}

fn project(env: &Env, name: &str, files: &[(&str, &str)]) -> PathBuf {
    let dir = env.root.join("home").join(name);
    for (f, text) in files {
        let f = dir.join(f);
        std::fs::create_dir_all(f.parent().unwrap()).unwrap();
        std::fs::write(f, text).unwrap();
    }
    dir
}

fn enter(env: &Env, dir: &Path) -> Pty {
    let mut c = env.cmd("pocket");
    c.current_dir(dir).env("TERM", "xterm-256color");
    Pty::spawn(c, 40, 160)
}

/// Runs `cmd` in the shell of `p` and returns what the terminal showed since pocket began.
fn shell(p: &mut Pty, cmd: &str) -> String {
    p.wait_for("$ ", 0, T);
    let mark = p.mark();
    p.write(format!("{cmd}; echo status=$?=\r").as_bytes());
    p.wait_for("status=0=", mark, T);
    p.write(b"exit\r");
    // A lock file is a change; Enter keeps it in the VM.
    while p.child.try_wait().unwrap().is_none() {
        if p.text_since(mark).contains("[k]eep") {
            p.write(b"\r");
            break;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    p.wait_exit(T);
    p.text_since(0)
}

fn run(env: &Env, dir: &Path, cmd: &str) -> Output {
    let mut c = env.cmd("pocket");
    c.args(["run", cmd]).current_dir(dir).stdin(Stdio::null());
    let o = c.output().unwrap();
    eprintln!("$ pocket run {cmd:?}: {o:?}");
    o
}

/// The files of a project, the command that runs its tests, and what is installed for which file.
type Sample = (
    &'static str,
    &'static [(&'static str, &'static str)],
    &'static str,
    &'static str,
);

const NODE_TEST: &str = "const t = require('node:test'); const a = require('node:assert');
t('version', () => a.match(process.version, /^v22\\./));\n";

const SAMPLES: &[Sample] = &[
    (
        "node",
        &[
            (".nvmrc", "22\n"),
            (
                "package.json",
                "{\"scripts\": {\"test\": \"node --test\"}}\n",
            ),
            ("version.test.js", NODE_TEST),
        ],
        "npm test",
        "installed node 22.",
    ),
    (
        "python",
        &[
            (".python-version", "3.12\n"),
            (
                "test_version.py",
                "import sys, unittest\nclass T(unittest.TestCase):\n    def test(self):\n        \
                 self.assertEqual(sys.version_info[:2], (3, 12))\n",
            ),
        ],
        "python -m unittest && python3 -m unittest",
        "installed python 3.12.",
    ),
    (
        "rust",
        &[
            ("rust-toolchain.toml", "[toolchain]\nchannel = \"1.90.0\"\n"),
            (
                "Cargo.toml",
                "[package]\nname = \"sample\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
            ),
            ("src/lib.rs", "#[test]\nfn works() {}\n"),
        ],
        "cargo test && rustc --version | grep -F 1.90.0",
        "installed rust 1.90.0 for rust-toolchain.toml",
    ),
    (
        "go",
        &[
            ("go.mod", "module sample\n\ngo 1.25.1\n"),
            (
                "a_test.go",
                "package sample\n\nimport \"testing\"\n\nfunc TestIt(t *testing.T) {}\n",
            ),
        ],
        "go test ./... && go version | grep -F go1.25.1",
        "installed go 1.25.1 for go.mod",
    ),
    (
        "ruby",
        &[
            (
                "Gemfile",
                "source \"https://rubygems.org\"\nruby \"3.4.5\"\n",
            ),
            (
                "test_version.rb",
                "require \"test/unit\"\nclass T < Test::Unit::TestCase\n  def test_version\n    \
                 assert_equal \"3.4.5\", RUBY_VERSION\n  end\nend\n",
            ),
        ],
        "ruby test_version.rb",
        "installed ruby 3.4.5 for Gemfile",
    ),
    // Ranges, which mise does not read, and a language without any version.
    (
        "engines",
        &[
            ("package.json", "{\"engines\": {\"node\": \">=18 <23\"}}\n"),
            ("version.test.js", NODE_TEST),
        ],
        "node --test",
        "installed node 22.",
    ),
    (
        "requires",
        &[(
            "pyproject.toml",
            "[project]\nname = \"x\"\nversion = \"1\"\nrequires-python = \">=3.10,<3.13\"\n",
        )],
        "python3 -c 'import sys; assert sys.version_info[:2] == (3, 12)'",
        "installed python 3.12.",
    ),
    (
        "anygo",
        &[("go.mod", "module sample\n"), ("a.go", "package sample\n")],
        "go vet ./...",
        "for go.mod",
    ),
];

fn samples(tag: &str, which: &[&str]) {
    let Some(env) = env(tag) else { return };
    let env = pocket_tests::downloads::cached(env);
    for (name, files, test, installed) in SAMPLES.iter().filter(|s| which.contains(&s.0)) {
        let dir = project(&env, name, files);
        let said = shell(&mut enter(&env, &dir), test);
        assert!(said.contains(installed), "{name}: {said}");
        assert!(!said.contains("[y/N]"), "{name}: {said}");
        let again = shell(&mut enter(&env, &dir), test);
        assert!(!again.contains("install"), "{name}: {again}");
        env.ok(&["rm", name, "--yes"]);
    }
}

#[test]
fn node_python_and_go_projects_run_their_tests_on_first_entry() {
    samples("tools-a", &["node", "python", "go"]);
}

#[test]
fn rust_and_ruby_projects_run_their_tests_on_first_entry() {
    samples("tools-b", &["rust", "ruby"]);
}

#[test]
fn version_ranges_and_languages_without_a_version_are_served() {
    samples("tools-c", &["engines", "requires", "anygo"]);
}

#[test]
fn a_failed_install_gives_a_shell_and_says_why() {
    let Some(env) = env("tools-fail") else { return };
    let env = pocket_tests::downloads::cached(env);
    let dir = project(&env, "app", &[(".nvmrc", "99.1.2\n"), ("a.txt", "here\n")]);
    let said = shell(&mut enter(&env, &dir), "cat a.txt");
    let why = "node 99.1.2, which .nvmrc asks for, could not be installed: ";
    assert!(said.contains(why) && said.contains("404"), "{said}");
    // Repaired on the host: the next entry installs it, for the folder below, too.
    std::fs::write(dir.join(".nvmrc"), "22\n").unwrap();
    std::fs::create_dir(dir.join("web")).unwrap();
    std::fs::write(dir.join("web/.node-version"), "20\n").unwrap();
    let said = shell(
        &mut enter(&env, &dir.join("web")),
        "node --version | grep v20 && cd .. && node --version | grep v22",
    );
    assert!(said.contains("installed node 22."), "{said}");
    assert!(said.contains("installed node 20."), "{said}");
    env.ok(&["rm", "app", "-y"]);

    // In a pipe, too, as what follows may not work.
    std::fs::write(dir.join(".nvmrc"), "99.1.2\n").unwrap();
    let o = run(&env, &dir, "cat a.txt; exit 4");
    assert_eq!(
        (o.status.code(), o.stdout.as_slice()),
        (Some(4), &b"here\n"[..])
    );
    assert!(String::from_utf8_lossy(&o.stderr).contains(why));
}

#[test]
fn throw_away_vms_do_not_download_the_tools_again() {
    let Some(env) = env("tools-kept") else { return };
    let env = pocket_tests::downloads::cached(env.with_templates(0));
    let dir = project(&env, "app", &[(".nvmrc", "22\n")]);
    let ask = "node --version; test -e ~/mark && echo leftover; touch ~/mark";
    let templates = || {
        std::fs::read_dir(env.root.join("data/pocket/templates"))
            .unwrap()
            .count()
    };
    for _ in 0..2 {
        let o = run(&env, &dir, ask);
        let said = String::from_utf8_lossy(&o.stdout).into_owned();
        assert!(
            said.starts_with("v22.") && !said.contains("leftover"),
            "{said}"
        );
    }
    let log = std::fs::read_to_string(env.root.join("state/pocket/pocketd.log")).unwrap();
    assert_eq!(log.matches("installed node").count(), 1, "{log}");
    // Another file of the project makes no difference, another version does.
    let before = templates();
    std::fs::write(dir.join("a.txt"), "x").unwrap();
    assert!(run(&env, &dir, "cat a.txt").stdout == b"x");
    assert_eq!(templates(), before);
    std::fs::write(dir.join(".nvmrc"), "20\n").unwrap();
    assert!(run(&env, &dir, ask).stdout.starts_with(b"v20."));
}

#[test]
fn an_agent_keeps_its_own_node_in_an_old_project() {
    let Some(env) = env("tools-agent") else {
        return;
    };
    let conf = std::fs::read_to_string(env.config()).unwrap();
    std::fs::write(env.config(), conf + "[tools]\nagents = [\"pi\"]\n").unwrap();
    let env = pocket_tests::downloads::cached(env);
    let dir = project(
        &env,
        "old",
        &[
            (".nvmrc", "14\n"),
            ("node.sh", "#!/bin/sh\nnode --version\n"),
        ],
    );
    std::fs::set_permissions(dir.join("node.sh"), PermissionsExt::from_mode(0o755)).unwrap();
    let said = shell(
        &mut enter(&env, &dir),
        "pi --version && ./node.sh | grep v14 && command -v pi",
    );
    assert!(said.contains("/.local/bin/pi"), "{said}");
    // Without a shell in between, too.
    let node = env.ok(&[
        "exec",
        "old",
        "-w",
        dir.to_str().unwrap(),
        "--",
        "node",
        "--version",
    ]);
    assert!(node.starts_with("v14."), "{node}");
}
