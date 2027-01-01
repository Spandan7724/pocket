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
    let dir = env.root.join("first project");
    std::fs::create_dir(&dir).unwrap();
    std::fs::write(dir.join("hello.txt"), "from the host\n").unwrap();
    let run = || {
        let mut c = env.cmd("pocket");
        c.env("TERM", "xterm-256color").env("SHELL", "/bin/bash");
        c.current_dir(&dir);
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
    // Setup installs, then the folder's VM opens.
    p.wait_screen(|s| s.contains("a VM with a copy of"), T);
    let output = p.text_since(0);
    for message in [
        "Saved defaults",
        "Checking virtualization",
        "Ubuntu · Git",
        "Agents   mu",
        "Base system and selected tools",
    ] {
        assert!(output.contains(message), "missing {message}: {output}");
    }
    p.write(b"cat hello.txt; mu --version >/dev/null && printf 'mu is %d\\n' 42\r");
    p.wait_screen(|s| s.contains("from the host") && s.contains("mu is 42"), T);
    p.write(b"exit\r");
    assert!(p.wait_exit(T).success());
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

fn versions(v: &serde_json::Value, name: &str) -> (String, String) {
    let all = v.as_array().unwrap();
    let t = all.iter().find(|t| t["name"] == name);
    let t = t.unwrap_or_else(|| panic!("no {name}: {v}"));
    let of = |k: &str| t[k].as_str().unwrap_or_default().to_string();
    (of("from"), of("to"))
}

/// mu 0.5.5 is the latest, then 0.5.8 comes out.
#[test]
fn update_brings_the_latest_agents_to_new_vms_and_into_old_ones() {
    let Some(a) = kvm_or_skip() else { return };
    let mut env =
        untouched("newer", a.system.parent().unwrap()).set("POCKETD_TEST_LATEST", "mu=0.5.5");
    let o = env.pocket(&["update"]);
    let said = String::from_utf8_lossy(&o.stderr).into_owned();
    assert!(
        !o.status.success() && said.contains("pocket setup"),
        "{said}"
    );
    let agents = ["--agents", "mu,pi@1.10.0", "--languages", "none"];
    env.ok(&[&["setup", "--yes", "--shell", "bash"], &agents[..]].concat());
    let (old, new) = (
        &format!("old-{}", std::process::id()),
        &format!("new-{}", std::process::id()),
    );
    env.ok(&["new", old, "--no-repo", "--detach"]);
    let version = |env: &Env, vm: &str, agent: &str| {
        let v = format!("{agent} --version");
        inside(env, vm, &["bash", "-lc", &v])
    };
    assert!(version(&env, old, "mu").contains("0.5.5"));
    let same = env.ok(&["update"]);
    assert!(same.contains("0.5.5 (up to date)"), "{same}");

    env.ok(&["daemon", "stop"]);
    env = env.set("POCKETD_TEST_LATEST", "mu=0.5.8");
    for _ in 0..2 {
        let now = env.json(&["update", "--check"])["new_vms"].clone();
        assert_eq!(versions(&now, "mu"), ("0.5.5".into(), "0.5.8".into()));
        assert_eq!(versions(&now, "pi"), ("1.10.0".into(), "1.10.0".into()));
    }
    let said = env.ok(&["update"]);
    assert!(said.contains("0.5.5 → 0.5.8"), "{said}");
    assert!(said.contains("1.10.0 (pinned)"), "{said}");
    env.ok(&["new", new, "--no-repo", "--detach"]);
    assert!(version(&env, new, "mu").contains("0.5.8"));
    assert!(version(&env, new, "pi").contains("1.10.0"));
    assert!(version(&env, old, "mu").contains("0.5.5"));
    env.ok(&["rm", new, "--force"]);

    env.ok(&["stop", old]);
    let said = env.ok(&["update", "--vms"]);
    assert!(said.contains(&format!("left alone: {old}")), "{said}");
    let done = env.json(&["update", old])["vms"][old.as_str()].clone();
    let (from, to) = versions(&done, "mu");
    assert!(from == "0.5.5" && !to.is_empty() && to != from, "{done}");
    assert_eq!(done.as_array().unwrap().len(), 1, "pi is pinned: {done}");
    assert!(version(&env, old, "mu").contains(&to));
    assert!(version(&env, old, "pi").contains("1.10.0"));
    let said = env.ok(&["update", "--vms"]);
    assert!(said.contains(old.as_str()), "{said}");
    assert!(said.contains(&format!("{to} (up to date)")), "{said}");
}

/// Asks the real addresses, as every one of them belongs to somebody else.
#[test]
fn the_latest_version_of_everything_can_be_looked_up() {
    let Some(a) = kvm_or_skip() else { return };
    let mut env = Env::new("lookup", a.system.parent().unwrap());
    env.extra.retain(|(k, _)| k != "POCKETD_TEST_LATEST");
    let agents = ["mu", "claude", "codex", "opencode", "pi"];
    let languages = ["go", "rust", "java", "ruby", "bun", "deno"];
    std::fs::write(
        env.config(),
        format!("[tools]\nagents = {agents:?}\nlanguages = {languages:?}\n"),
    )
    .unwrap();
    let all = env.json(&["update", "--check"])["new_vms"].clone();
    for name in agents.iter().chain(&languages) {
        let (from, to) = versions(&all, name);
        assert!(from.is_empty() && to.contains('.'), "{name}: {all}");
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

/// Settings written by hand count before `setup` ever ran, and nothing replaces them.
#[test]
fn settings_written_by_hand_before_setup_stay() {
    let env = Env::new("byhand", &std::env::temp_dir()).untouched();
    let text = "# mine\n[tools]\nagents = [\"pi\"]\n\n[host]\nmodel_port = 8123\n";
    std::fs::create_dir_all(env.config().parent().unwrap()).unwrap();
    std::fs::write(env.config(), text).unwrap();
    let o = env.pocket(&["config", "--cpus", "1"]);
    let said = String::from_utf8_lossy(&o.stderr).into_owned();
    assert!(
        !o.status.success() && said.contains("pocket setup"),
        "{said}"
    );
    assert_eq!(std::fs::read_to_string(env.config()).unwrap(), text);
    let shown = env.json(&["config"]);
    assert_eq!(shown["agents"], serde_json::json!(["pi"]), "{shown}");
    assert_eq!(shown["model_port"], 8123, "{shown}");
    env.ok(&["daemon", "stop"]);
}

fn git(dir: &Path, home: &Path, args: &[&str]) {
    let o = std::process::Command::new("git")
        .args(args)
        .current_dir(dir)
        .env("HOME", home)
        .output()
        .unwrap();
    assert!(o.status.success(), "{args:?}: {o:?}");
}

/// The name from `setup` signs commits in a project, unless the project has its own.
#[test]
fn commits_in_a_project_have_the_name_from_setup() {
    let Some(a) = kvm_or_skip() else { return };
    let env = Env::new("whose", a.system.parent().unwrap());
    let home = env.root.join("home");
    let conf = "[user]\nname = Host Name\nemail = host@example.com\n\
                [includeIf \"gitdir:~/work/\"]\npath = work.inc\n";
    put(&env, ".gitconfig", conf);
    put(&env, "work.inc", "[user]\nemail = sam@work.example.com\n");
    for (dir, own) in [("app", false), ("work/api", false), ("own", true)] {
        put(&env, &format!("{dir}/a.txt"), "a\n");
        let dir = home.join(dir);
        git(&dir, &home, &["init", "-q", "-b", "main"]);
        git(&dir, &home, &["add", "."]);
        git(&dir, &home, &["commit", "-qm", "first"]);
        if own {
            git(&dir, &home, &["config", "user.name", "Project Name"]);
        }
    }
    let set = [
        "config",
        "--git-name",
        "Sam",
        "--git-email",
        "sam@example.com",
    ];
    env.ok(&set);
    let vm = |n: &str| format!("who-{n}-{}", std::process::id());
    // Without a name in the settings it is the host's: git refuses to commit without one.
    let unnamed = |n: &str| {
        env.ok(&["config", "--git-name", "", "--git-email", ""]);
        env.ok(&["stop", &vm(n)]);
        env.ok(&["start", &vm(n)]);
    };
    let who =
        "git -C \"$1\" commit -q --allow-empty -m x && git -C \"$1\" log -1 --format='%an <%ae>'";
    let new = |n: &str, dir: &str| {
        let repo = home.join(dir);
        let repo = repo.to_str().unwrap();
        env.ok(&["new", &vm(n), "--repo", repo, "--detach"]);
    };
    let commits = |n: &str| {
        let dir = inside(&env, &vm(n), &["pwd"]);
        inside(&env, &vm(n), &["sh", "-c", who, "sh", &dir])
    };
    std::thread::scope(|s| {
        for (n, dir) in [("app", "app"), ("work", "work/api"), ("own", "own")] {
            s.spawn(move || new(n, dir));
        }
    });
    assert_eq!(commits("app"), "Sam <sam@example.com>");
    assert_eq!(commits("work"), "Sam <sam@work.example.com>");
    assert_eq!(commits("own"), "Project Name <sam@example.com>");

    // A VM from before has the host's name in its repository.
    let dir = inside(&env, &vm("app"), &["pwd"]);
    let old = "git -C \"$1\" config user.name 'Host Name'; git -C \"$1\" config user.email host@example.com";
    inside(&env, &vm("app"), &["sh", "-c", old, "sh", &dir]);
    assert_eq!(commits("app"), "Host Name <host@example.com>");
    env.ok(&["stop", &vm("app")]);
    env.ok(&["daemon", "stop"]);
    let py = "import json,sqlite3,sys\nc=sqlite3.connect(sys.argv[1])\n\
              for i,m in c.execute('select id,meta_json from pockets').fetchall():\n\
              \x20m=json.loads(m); assert m.pop('repo_identity')\n\
              \x20c.execute('update pockets set meta_json=? where id=?',(json.dumps(m),i))\nc.commit()";
    let db = env.root.join("data/pocket/state.db");
    let o = std::process::Command::new("python3")
        .args(["-c", py, db.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(o.status.success(), "{o:?}");
    env.ok(&["start", &vm("app")]);
    assert_eq!(commits("app"), "Sam <sam@example.com>");
    unnamed("app");
    assert_eq!(commits("app"), "Host Name <host@example.com>");
}

/// What is missing comes before a long download, all of it at once, and the answers stay.
/// Little space is worth a word, but the VM may well fit.
#[test]
fn setup_goes_on_where_vms_can_run() {
    let Some(a) = kvm_or_skip() else { return };
    let env =
        untouched("little", a.system.parent().unwrap()).set("POCKETD_TEST_FREE_DISK", "1900M");
    let o = env.pocket(&["setup", "--yes", "--agents", "none"]);
    let said = String::from_utf8_lossy(&o.stderr).into_owned();
    assert!(o.status.success(), "{said}");
    assert!(said.contains("warning: 1.9 GiB free"), "{said}");
    assert!(!said.contains('\x1b'), "{said}");
    let again = env.pocket(&["setup", "--yes", "--agents", "none"]);
    let log = String::from_utf8_lossy(&again.stderr);
    assert!(
        again.status.success() && log.contains("Base system reused from cache"),
        "{log}"
    );
}

#[test]
fn setup_says_what_the_computer_lacks() {
    let Some(a) = kvm_or_skip() else { return };
    let env = untouched("lacks", a.system.parent().unwrap())
        .set("POCKET_DOCTOR_KVM", "/nonexistent/kvm")
        .set("PATH", "/nonexistent");
    let o = env.pocket(&["setup", "--yes", "--agents", "none", "--cpus", "3"]);
    let said = String::from_utf8_lossy(&o.stderr).into_owned();
    assert_eq!(o.status.code(), Some(7), "{said}");
    for part in ["no VM can run", "usermod -aG kvm", "your answers are saved"] {
        assert!(said.contains(part), "{said}");
    }
    let config = std::fs::read_to_string(env.config()).unwrap();
    assert!(config.contains("cpus = 3"), "{config}");
    // Debian's users have no /usr/sbin in their PATH, where it has this.
    let all: serde_json::Value =
        serde_json::from_slice(&env.pocket(&["doctor", "--json"]).stdout).unwrap();
    let ext4 = all
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["name"] == "mkfs.ext4");
    assert_eq!(ext4.unwrap()["ok"], true, "{all}");
}
