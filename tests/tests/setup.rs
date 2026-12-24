//! S4: `pocket setup` from an untouched account, with flags and in a terminal, what it does to
//! new VMs, and `pocket config` for the ones that exist.

use std::path::Path;
use std::time::Duration;

use pocket_tests::cli::Env;
use pocket_tests::kvm_or_skip;
use pocket_tests::pty::Pty;

const T: Duration = Duration::from_secs(300);

fn put(env: &Env, path: &str, text: &str) {
    let p = env.root.join("home").join(path);
    std::fs::create_dir_all(p.parent().unwrap()).unwrap();
    std::fs::write(p, text).unwrap();
}

/// Settings of all three shells: each with an alias, a line with a made-up key, and history.
fn shells(env: &Env) {
    let key = "sk-ant-api03-abcdefghijklmnopqrstuvwxyz0123456789";
    put(
        env,
        ".config/fish/config.fish",
        &format!("alias lamp 'echo fish-lamp'\nset -gx SHOP_API_KEY {key}\nset -gx AFTER here\n"),
    );
    put(
        env,
        ".config/fish/functions/greet.fish",
        "function greet\n  echo greet-$argv\nend\n",
    );
    for (f, name) in [(".zshrc", "zsh"), (".bashrc", "bash")] {
        put(
            env,
            f,
            &format!(
                "alias lamp='echo {name}-lamp'\nexport SHOP_API_KEY={key}\nexport AFTER=here\n"
            ),
        );
    }
    put(env, ".zsh_history", "secret history\n");
    put(env, ".bash_history", "secret history\n");
}

fn untouched(tag: &str, assets: &Path) -> Env {
    let env = Env::new(tag, assets).untouched();
    shells(&env);
    pocket_tests::downloads::cached(env)
}

fn inside(env: &Env, vm: &str, argv: &[&str]) -> String {
    let mut a = vec!["exec", vm, "--"];
    a.extend(argv);
    env.ok(&a).trim().to_string()
}

fn cpus_and_memory(env: &Env, vm: &str) -> (u64, u64) {
    let t = inside(
        env,
        vm,
        &[
            "sh",
            "-c",
            "nproc; awk '/MemTotal/ {print $2}' /proc/meminfo",
        ],
    );
    let n: Vec<u64> = t.split_whitespace().map(|x| x.parse().unwrap()).collect();
    (n[0], n[1] / 1024)
}

/// The alias, the variable after the key and the absent key, in an interactive `shell`.
fn settings_work(env: &Env, vm: &str, shell: &str) {
    let t = inside(
        env,
        vm,
        &[shell, "-ic", "lamp; echo \"[$AFTER][$SHOP_API_KEY]\""],
    );
    assert!(t.contains(&format!("{shell}-lamp")), "{shell}: {t}");
    assert!(t.contains("[here][]"), "{shell}: {t}");
    let user = inside(env, vm, &["sh", "-c", "getent passwd $(id -u)"]);
    assert!(user.ends_with(&format!("/{shell}")), "{user}");
    let left = "grep -rl -e sk-ant-api03 -e 'secret history' ~ 2>/dev/null | wc -l";
    assert_eq!(inside(env, vm, &["sh", "-c", left]), "0");
}

#[test]
fn flags_alone_set_up_an_untouched_account_and_config_changes_it() {
    let Some(a) = kvm_or_skip() else { return };
    let env = untouched("setup", a.system.parent().unwrap());
    // Without a terminal it says what to do instead of waiting for keys.
    let o = env.pocket(&["setup"]);
    let text = String::from_utf8_lossy(&o.stderr).into_owned();
    assert!(
        !o.status.success() && text.contains("pocket setup --yes"),
        "{text}"
    );
    assert!(!env.config().exists());

    env.ok(&[
        "setup",
        "--yes",
        "--agents",
        "mu",
        "--shell",
        "fish",
        "--git-name",
        "Sam Doe",
        "--git-email",
        "sam@example.com",
        "--cpus",
        "2",
        "--memory",
        "2G",
        "--disk",
        "20G",
    ]);
    let pid = std::process::id();
    let vm = &format!("su-fish-{pid}");
    env.ok(&["new", vm, "--no-repo", "--detach"]);
    assert!(!inside(&env, vm, &["bash", "-lc", "mu --version"]).is_empty());
    let who = "git config user.name; git config user.email";
    assert_eq!(
        inside(&env, vm, &["sh", "-c", who]),
        "Sam Doe\nsam@example.com"
    );
    settings_work(&env, vm, "fish");
    assert_eq!(inside(&env, vm, &["fish", "-ic", "greet you"]), "greet-you");
    assert_eq!(cpus_and_memory(&env, vm).0, 2);

    // The existing VM says what waits for a restart, in `config` and in `ls`, and gets it then.
    let said = env.ok(&["config", "--shell", "zsh", "--cpus", "3", "--memory", "3G"]);
    let note = format!(
        "{vm}: 3 CPUs and 3 GB memory and zsh after a restart: pocket stop {vm} && pocket start {vm}"
    );
    assert!(said.contains(&note), "{said}");
    assert!(env.ok(&["ls"]).contains(&note));
    assert_eq!(
        cpus_and_memory(&env, vm).0,
        2,
        "a running VM keeps its size"
    );
    env.ok(&["stop", vm]);
    assert!(env.ok(&["ls"]).contains("from its next start"));
    env.ok(&["start", vm]);
    let (cpus, memory) = cpus_and_memory(&env, vm);
    assert!(
        cpus == 3 && (2700..3072).contains(&memory),
        "{cpus} {memory}"
    );
    assert!(inside(&env, vm, &["sh", "-c", "getent passwd $(id -u)"]).ends_with("/zsh"));
    assert!(!env.ok(&["ls"]).contains("restart"));

    // One VM of its own size, which later changes for all leave alone.
    env.ok(&["config", "--vm", vm, "--cpus", "1"]);
    assert!(!env.ok(&["config", "--cpus", "2"]).contains("2 CPUs"));
    env.ok(&["stop", vm]);
    env.ok(&["start", vm]);
    assert_eq!(cpus_and_memory(&env, vm).0, 1);
    assert!(
        env.ok(&["config", "--vm", vm, "--reset"])
            .contains("2 CPUs")
    );
    let o = env.pocket(&["config", "--vm", vm, "--shell", "bash"]);
    assert!(!o.status.success());
    env.ok(&["rm", vm, "--force"]);

    // New VMs get the shell chosen last, with its own settings.
    for shell in ["zsh", "bash"] {
        env.ok(&["config", "--shell", shell]);
        let vm = &format!("su-{shell}-{pid}");
        env.ok(&["new", vm, "--no-repo", "--detach"]);
        settings_work(&env, vm, shell);
        env.ok(&["rm", vm, "--force"]);
    }

    // Wrong answers change nothing.
    let before = std::fs::read(env.config()).unwrap();
    for bad in [
        ["--agents", "nobody"],
        ["--languages", "cobol"],
        ["--shell", "/bin/evil"],
        ["--cpus", "0"],
        ["--memory", "9000G"],
        ["--model-port", "0"],
        ["--copy-login", "mu/nothing"],
    ] {
        let o = env.pocket(&["config", bad[0], bad[1]]);
        assert!(!o.status.success(), "{bad:?}");
        assert_eq!(std::fs::read(env.config()).unwrap(), before, "{bad:?}");
    }
}

#[test]
fn a_login_is_copied_only_after_a_yes() {
    let Some(a) = kvm_or_skip() else { return };
    let env = untouched("copy", a.system.parent().unwrap());
    let auth = r#"{"version": 1, "providers": {
        "amazon-bedrock": {"type": "apiKey", "apiKey": "bedrock-key-0123456789"}}}"#;
    put(&env, ".mu/auth.json", auth);
    let vm = |n: &str| format!("cp-{n}-{}", std::process::id());
    let key = "grep -c bedrock-key-0123456789 ~/.mu/auth.json 2>/dev/null || true";
    let (without, with) = (vm("no"), vm("yes"));

    let setup = [
        "setup",
        "--agents",
        "mu",
        "--shell",
        "bash",
        "--copy-login",
        "mu/amazon-bedrock",
    ];
    let o = env.pocket(&setup);
    let said = String::from_utf8_lossy(&o.stderr).into_owned();
    assert!(
        !o.status.success() && said.contains("can read it"),
        "{said}"
    );
    assert!(!env.config().exists(), "nothing is saved without the yes");

    env.ok(&["setup", "--yes", "--agents", "mu", "--shell", "bash"]);
    env.ok(&["new", &without, "--no-repo", "--detach"]);
    assert!(["", "0"].contains(&&*inside(&env, &without, &["sh", "-c", key])));
    env.ok(&["rm", &without, "--force"]);

    let mut yes = setup.to_vec();
    yes.push("--yes");
    let o = env.pocket(&yes);
    let said = String::from_utf8_lossy(&o.stderr).into_owned();
    assert!(o.status.success() && said.contains("can read it"), "{said}");
    env.ok(&["new", &with, "--no-repo", "--detach"]);
    assert_eq!(inside(&env, &with, &["sh", "-c", key]), "1");

    // Taking it back names the VMs' copies, which stay.
    let o = env.ok(&["config", "--agents", "pi"]);
    assert!(o.contains("still hold the login"), "{o}");
}

#[test]
fn the_first_pocket_in_a_terminal_asks_and_enter_is_enough() {
    let Some(a) = kvm_or_skip() else { return };
    let env = untouched("first", a.system.parent().unwrap());
    let run = || {
        let mut c = env.cmd("pocket");
        c.env("TERM", "xterm-256color").env("SHELL", "/bin/bash");
        Pty::spawn(c, 40, 110)
    };
    let mut p = run();
    p.wait_screen(|s| s.contains("pocket setup") && s.contains("[x] mu"), T);
    p.write(b"\x1b");
    p.wait_exit(T);
    assert!(!env.config().exists(), "cancelled setup writes nothing");

    let mut p = run();
    p.wait_screen(|s| s.contains("pocket setup"), T);
    p.write(b"\r");
    // Setup installs, then the dashboard opens.
    p.wait_screen(|s| s.contains("No pockets yet"), T);
    p.write(b"q");
    p.wait_exit(T);
    assert!(
        std::fs::read_to_string(env.config())
            .unwrap()
            .contains("mu")
    );
}

/// Older versions of all agents and Go, for every VM; then each agent's own update.
#[test]
fn every_agent_updates_itself_and_languages_are_there() {
    let Some(a) = kvm_or_skip() else { return };
    let env = untouched("update", a.system.parent().unwrap());
    let old = [
        ("mu", "0.5.2", "mu self update"),
        ("claude", "2.1.356", "claude update"),
        ("codex", "0.179.0", "codex update"),
        ("opencode", "2.6.6", "opencode upgrade"),
        ("pi", "1.10.0", "pi update"),
    ];
    let agents = old.map(|(n, v, _)| format!("{n}@{v}")).join(",");
    env.ok(&[
        "setup",
        "--yes",
        "--agents",
        &agents,
        "--languages",
        "go",
        "--shell",
        "bash",
    ]);
    let vm = &format!("upd-{}", std::process::id());
    env.ok(&["new", vm, "--no-repo", "--detach"]);
    assert!(inside(&env, vm, &["bash", "-lc", "go version"]).contains("go version go1."));
    for (name, before, update) in old {
        let version = format!("{name} --version");
        let is = inside(&env, vm, &["bash", "-lc", &version]);
        assert!(is.contains(before), "{name}: {is}");
        let log = format!(
            "{update} > /tmp/update.log 2>&1 || {{ tail -c 2000 /tmp/update.log; false; }}"
        );
        env.ok(&["exec", vm, "--", "bash", "-lc", &log]);
        let now = inside(&env, vm, &["bash", "-lc", &version]);
        assert!(!now.is_empty() && !now.contains(before), "{name}: {now}");
    }
}

/// Neither a copied login nor `--copy-secret` gets into a template, of either kind.
fn copies_stay_out_of_templates(snapshots: bool) {
    let Some(a) = kvm_or_skip() else { return };
    let mut env = Env::new("notpl", a.system.parent().unwrap());
    if snapshots {
        env = env.with_templates(0);
    }
    let env = &env;
    put(
        env,
        ".mu/auth.json",
        r#"{"version": 1, "providers": {
                "amazon-bedrock": {"type": "apiKey", "apiKey": "bedrock-key-0123456789"}}}"#,
    );
    let secret = "custom-secret-0123456789abcdef";
    let add = [
        "secrets",
        "add",
        "svc",
        "--host",
        "api.example.net",
        "--env",
        "SVC",
    ];
    assert!(env.pocket_stdin(&add, secret).status.success());
    let app = env.root.join("app");
    std::fs::create_dir_all(&app).unwrap();
    std::fs::write(
        app.join("pocket.toml"),
        "version = 1\n[sandbox]\nsetup = \"echo done > made; echo $SVC > ~/kept\"\n",
    )
    .unwrap();
    let app = app.to_str().unwrap();
    let ran_setup = |vm: &str, more: &[&str]| {
        let base = [
            "new", vm, "--repo", app, "--detach", "--mem", "512M", "--disk", "2G",
        ];
        let o = env.pocket(&[&base[..], more].concat());
        assert!(o.status.success());
        String::from_utf8_lossy(&o.stderr).contains("running setup")
    };
    // The files of all templates, searched for the real values.
    let leaked = || {
        let o = std::process::Command::new("grep")
            .args(["-r", "-l", "-a", "-F", "-e", "bedrock-key-0123456789"])
            .args(["-e", secret])
            .arg(env.root.join("data/pocket/templates"))
            .output()
            .unwrap();
        String::from_utf8(o.stdout).unwrap()
    };
    let pid = std::process::id();
    let vm = |n: &str| format!("nt-{n}-{pid}");
    let kept = |vm: &str| inside(env, vm, &["sh", "-c", "cat ~/kept"]);

    env.ok(&["config", "--yes", "--copy-login", "mu/amazon-bedrock"]);
    let login = &vm("login");
    assert!(ran_setup(login, &[]));
    let key = "grep -c bedrock-key-0123456789 ~/.mu/auth.json";
    assert_eq!(inside(env, login, &["sh", "-c", key]), "1");
    assert_eq!(leaked(), "", "snapshots: {snapshots}");
    if snapshots {
        let o = env.pocket(&["save", login, "--as", "tpl"]);
        let said = String::from_utf8_lossy(&o.stderr).into_owned();
        assert!(!o.status.success() && said.contains("mu login"), "{said}");
        assert_eq!(leaked(), "");
    }
    env.ok(&["rm", login, "--force"]);

    env.ok(&["config", "--agents", "none"]);
    let copied = &vm("secret");
    assert!(ran_setup(copied, &["--copy-secret", "svc"]));
    assert_eq!(kept(copied), secret);
    assert_eq!(leaked(), "", "snapshots: {snapshots}");
    env.ok(&["rm", copied, "--force"]);

    // Without copies there is a template, and a VM with one may start from it.
    let first = &vm("first");
    assert!(ran_setup(first, &[]));
    env.ok(&["rm", first, "--force"]);
    let next = &vm("next");
    assert!(!ran_setup(next, &["--copy-secret", "svc"]));
    assert_ne!(kept(next), secret);
    assert_eq!(leaked(), "");
}

#[test]
fn copies_stay_out_of_disk_templates() {
    copies_stay_out_of_templates(false);
}

#[test]
fn copies_stay_out_of_snapshots() {
    copies_stay_out_of_templates(true);
}
