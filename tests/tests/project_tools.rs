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

/// Folders below belong to the project only in a repository.
fn repository(dir: &Path) {
    let who = ["-c", "user.name=T", "-c", "user.email=t@example.com"];
    for a in [
        &["init", "-q", "-b", "main"][..],
        &["add", "."],
        &["commit", "-q", "-m", "first"],
    ] {
        let mut c = std::process::Command::new("git");
        let o = c.args(who).args(a).current_dir(dir).status();
        assert!(o.unwrap().success());
    }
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

    // What could be installed is kept, and what could not is not tried by every VM.
    std::fs::write(
        dir.join("package.json"),
        "{\"packageManager\": \"pnpm@9.1.0\"}",
    )
    .unwrap();
    std::fs::write(dir.join(".nvmrc"), "99.1.2\n").unwrap();
    let o = run(&env, &dir, "pnpm --version");
    assert_eq!(o.stdout, b"9.1.0\n");
    assert!(String::from_utf8_lossy(&o.stderr).contains(why));
    let o = run(&env, &dir, "pnpm --version");
    let err = String::from_utf8_lossy(&o.stderr).into_owned();
    assert_eq!(o.stdout, b"9.1.0\n");
    assert!(
        err.contains("is missing: its install failed") && err.contains("404"),
        "{err}"
    );
    let log = || std::fs::read_to_string(env.root.join("state/pocket/pocketd.log")).unwrap();
    assert_eq!(log().matches("installed pnpm").count(), 1);
    // After an hour it is.
    an_hour_later(&env);
    let o = run(&env, &dir, "pnpm --version");
    assert!(String::from_utf8_lossy(&o.stderr).contains(why));
    assert_eq!(log().matches("installed pnpm").count(), 2);
    std::fs::remove_file(dir.join("package.json")).unwrap();

    // Also if it is the only one.
    for said in ["could not be installed", "is missing: its install failed"] {
        let o = run(&env, &dir, "true");
        let err = String::from_utf8_lossy(&o.stderr).into_owned();
        assert!(err.contains(said), "{said}: {err}");
    }
    std::fs::write(dir.join(".nvmrc"), "99.1.3\n").unwrap();

    // In a pipe, too, as what follows may not work.
    let o = run(&env, &dir, "cat a.txt; exit 4");
    assert_eq!(
        (o.status.code(), o.stdout.as_slice()),
        (Some(4), &b"here\n"[..])
    );
    let why = why.replace("99.1.2", "99.1.3");
    assert!(String::from_utf8_lossy(&o.stderr).contains(&why));
}

/// Makes every template look an hour older.
fn an_hour_later(env: &Env) {
    let ago = Duration::from_secs(3700);
    for f in std::fs::read_dir(env.root.join("data/pocket/templates")).unwrap() {
        let f = f.unwrap().path();
        if f.extension().is_some_and(|e| e == "incomplete") {
            let old = std::time::SystemTime::now() - ago;
            std::fs::File::open(&f).unwrap().set_modified(old).unwrap();
        } else if let Ok(text) = std::fs::read_to_string(f.join("meta.json")) {
            let mut v: serde_json::Value = serde_json::from_str(&text).unwrap();
            v["built_at"] = (v["built_at"].as_u64().unwrap() - ago.as_millis() as u64).into();
            std::fs::write(f.join("meta.json"), v.to_string()).unwrap();
        }
    }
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

    repository(&dir);
    // A folder below with a version of its own, in turn with the top; also from further below.
    std::fs::create_dir_all(dir.join("web/src")).unwrap();
    std::fs::write(dir.join("web/.nvmrc"), "22\n").unwrap();
    let log = || std::fs::read_to_string(env.root.join("state/pocket/pocketd.log")).unwrap();
    let mut installed = 0;
    for round in 0..3 {
        assert!(
            run(&env, &dir, "node --version")
                .stdout
                .starts_with(b"v20.")
        );
        assert!(
            run(&env, &dir.join("web/src"), "node --version")
                .stdout
                .starts_with(b"v22.")
        );
        let now = log().matches("installed node").count();
        assert!(
            round == 0 || now == installed,
            "round {round}: {now} after {installed}"
        );
        installed = now;
    }

    // A tool that is missing from a snapshot is tried again after an hour, too.
    std::fs::write(dir.join(".nvmrc"), "99.1.2\n").unwrap();
    for said in ["could not be installed", "is missing: its install"] {
        let o = run(&env, &dir, "true");
        assert!(String::from_utf8_lossy(&o.stderr).contains(said), "{said}");
    }
    an_hour_later(&env);
    let o = run(&env, &dir, "true");
    assert!(String::from_utf8_lossy(&o.stderr).contains("could not be installed"));
}

/// The user's agent and shell settings are for VMs that stay.
#[test]
fn throw_away_vms_do_not_get_settings_through_a_template() {
    let Some(env) = env("tools-settings") else {
        return;
    };
    let conf = std::fs::read_to_string(env.config()).unwrap();
    let conf = conf.replace(
        "program = \"bash\"",
        "program = \"bash\"\ncopy_settings = true",
    );
    std::fs::write(env.config(), conf).unwrap();
    let env = pocket_tests::downloads::cached(env.with_templates(0));
    let home = env.root.join("home");
    std::fs::create_dir_all(home.join(".claude")).unwrap();
    std::fs::write(home.join(".claude/CLAUDE.md"), "my-own-notes\n").unwrap();
    std::fs::write(home.join(".bashrc"), "alias mine='echo my-own-alias'\n").unwrap();
    let dir = project(&env, "app", &[(".nvmrc", "22\n")]);
    let look = "node --version; cat ~/.claude/CLAUDE.md ~/.bashrc 2>/dev/null; true";
    let said = shell(&mut enter(&env, &dir), look);
    assert!(
        said.contains("my-own-notes") && said.contains("my-own-alias"),
        "{said}"
    );
    let o = run(&env, &dir, look);
    let said = String::from_utf8_lossy(&o.stdout).into_owned();
    assert!(
        said.starts_with("v22.") && !said.contains("my-own"),
        "{said}"
    );
    let log = std::fs::read_to_string(env.root.join("state/pocket/pocketd.log")).unwrap();
    assert_eq!(
        log.matches("installed node").count(),
        1,
        "the template was used"
    );
}

#[test]
fn one_version_for_all_folders_and_the_users_choice_stays() {
    let Some(env) = env("tools-ranges") else {
        return;
    };
    let env = pocket_tests::downloads::cached(env);
    let engines = |r: &str| format!("{{\"engines\": {{\"node\": \"{r}\"}}}}\n");
    let dir = project(
        &env,
        "app",
        &[
            ("package.json", &engines(">=20")),
            ("web/package.json", &engines("^22")),
        ],
    );
    repository(&dir);
    let web = dir.join("web");
    let said = shell(
        &mut enter(&env, &web),
        "node --version | grep v22 && cd .. && node --version | grep v22",
    );
    assert!(said.contains("installed node 22."), "{said}");
    // The user takes another one, which pocket leaves alone.
    shell(
        &mut enter(&env, &web),
        "mise use -g node@20 && node --version | grep v20",
    );
    let said = shell(&mut enter(&env, &web), "node --version | grep v20");
    assert!(!said.contains("install"), "{said}");
    // Nothing fits both: the folder the user is in wins, and pocket says so.
    std::fs::write(dir.join("package.json"), engines("^20")).unwrap();
    let said = shell(&mut enter(&env, &web), "node --version | grep v22");
    assert!(said.contains("no node fits all of the project"), "{said}");
    let said = shell(&mut enter(&env, &web), "true");
    assert!(!said.contains("no node fits"), "{said}");
}

#[test]
fn tools_come_through_the_dev_profile_and_a_chosen_java_stays() {
    let Some(env) = env("tools-dev") else { return };
    let env = pocket_tests::downloads::cached(env);
    let dir = project(
        &env,
        "app",
        &[
            ("go.mod", "module sample\n\ngo 1.25.1\n"),
            ("pom.xml", "<project/>\n"),
        ],
    );
    // Stands in for Java 8, which does not know `--version`.
    let java = "mkdir -p ~/.local/bin && printf '#!/bin/sh\\n[ \"$1\" = -version ]\\n' > ~/.local/bin/java \
                && chmod +x ~/.local/bin/java";
    std::fs::write(
        dir.join("pocket.toml"),
        "version = 1\n[network]\nprofile = \"dev\"\n",
    )
    .unwrap();
    std::fs::remove_file(dir.join("pom.xml")).unwrap();
    let said = shell(
        &mut enter(&env, &dir),
        &format!("go version | grep -F go1.25.1 && {java}"),
    );
    assert!(said.contains("installed go 1.25.1 for go.mod"), "{said}");
    std::fs::write(dir.join("pom.xml"), "<project/>\n").unwrap();
    let said = shell(
        &mut enter(&env, &dir),
        "command -v java | grep .local/bin/java",
    );
    assert!(!said.contains("install"), "{said}");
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

    // What the network refuses may work next time, so it is not remembered.
    let strict = "version = 1\n[network]\nprofile = \"strict\"\n";
    let dir = project(
        &env,
        "strict",
        &[(".nvmrc", "22\n"), ("pocket.toml", strict)],
    );
    for _ in 0..2 {
        let said = shell(&mut enter(&env, &dir), "true");
        assert!(said.contains("could not be installed"), "{said}");
    }
}
