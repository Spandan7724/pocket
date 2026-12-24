//! S4: the agents' own logins on the host work inside a VM while the real values stay outside.
//! Real agents against a stand-in for the providers (`tests/support/provider.rs`).

use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;

use pocket_tests::cli::Env;
use pocket_tests::kvm_or_skip;
use pocket_tests::provider::{Account, HOSTS, Provider, rand_alnum};
use serde_json::{Value, json};

const CODEX_CLIENT: &str = "app_EMoamEEZ73f0CkXaXp7hrann";
const CODEX: &str = "/oauth/token";
const SHARING: &str = "/api/accounts/oauth/token";
const AGENTS: [&str; 5] = ["mu", "claude", "codex", "opencode", "pi"];

struct Host<'a>(&'a Env);

impl Host<'_> {
    fn path(&self, agent: &str) -> PathBuf {
        let r = &self.0.root;
        match agent {
            "mu" => r.join("home/.mu/auth.json"),
            "codex" => r.join("home/.codex/auth.json"),
            "pi" => r.join("home/.pi/agent/auth.json"),
            "opencode" => r.join("data/opencode/opencode.db"),
            _ => panic!(),
        }
    }

    fn put(&self, agent: &str, v: Value) {
        let p = self.path(agent);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, serde_json::to_string_pretty(&v).unwrap()).unwrap();
    }

    fn sql(&self, code: &str) -> String {
        let p = self.path("opencode");
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        let py = "import sqlite3,sys\nc=sqlite3.connect(sys.argv[1])\nc.executescript(sys.argv[2])\n\
                  for r in c.execute('select value from credential'): print(r[0])";
        let o = Command::new("python3")
            .args(["-I", "-c", py])
            .arg(p)
            .arg(code)
            .output()
            .unwrap();
        assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
        String::from_utf8(o.stdout).unwrap()
    }

    fn opencode(&self, integration: &str, method: &str, v: Value) {
        self.sql(&format!(
            "PRAGMA journal_mode=wal; DROP TABLE IF EXISTS credential;
             CREATE TABLE credential (id text PRIMARY KEY, integration_id text, label text NOT NULL,
                value text NOT NULL, connector_id text, method_id text, active integer,
                time_created integer NOT NULL, time_updated integer NOT NULL);
             INSERT INTO credential VALUES ('cred_{integration}','{integration}','default','{v}',NULL,
                {method},1,1,1);"
        ));
    }

    /// What the agent's file holds now, as text.
    fn text(&self, agent: &str) -> String {
        match agent {
            "opencode" => self.sql(""),
            _ => std::fs::read_to_string(self.path(agent)).unwrap(),
        }
    }

    fn accounts(&self, p: &Provider) {
        let ms = (pocket_tests::provider::now_s() + 3600) * 1000;
        let a = p.account("mu");
        self.put(
            "mu",
            json!({"version": 1, "activeProvider": "openai-codex", "providers": {
            "openai-codex": {"type": "oauth", "accessToken": a.access, "refreshToken": a.refresh,
                "idToken": a.id_token, "expiresAt": ms, "accountId": "acct-1"}}}),
        );
        let a = p.account("codex");
        self.put(
            "codex",
            json!({"auth_mode": "chatgpt", "OPENAI_API_KEY": null, "tokens": {
            "id_token": a.id_token, "access_token": a.access, "refresh_token": a.refresh,
            "account_id": "acct-1"}, "last_refresh": "2026-12-20T00:00:00Z"}),
        );
        let a = p.account("pi");
        self.put(
            "pi",
            json!({"openai": {"type": "oauth", "access": a.access, "refresh": a.refresh,
            "expires": ms, "clientId": a.client,
            "scopes": ["openid", "chatgpt.tokens.use.direct"]}}),
        );
        let a = p.account("opencode");
        self.opencode(
            "openai",
            "'chatgpt-token-sharing'",
            json!({"type": "oauth",
            "methodID": "chatgpt-token-sharing", "refresh": a.refresh, "access": a.access,
            "expires": ms, "metadata": {"clientID": a.client}}),
        );
    }

    fn keys(&self, key: &dyn Fn(&str) -> String) {
        self.put(
            "mu",
            json!({"version": 1, "providers": {
            "anthropic": {"type": "apiKey", "apiKey": key("mu")}}}),
        );
        self.put(
            "codex",
            json!({"auth_mode": "apikey", "OPENAI_API_KEY": key("codex")}),
        );
        self.put(
            "pi",
            json!({"anthropic": {"type": "api_key", "key": key("pi")}}),
        );
        self.opencode(
            "anthropic",
            "NULL",
            json!({"type": "key", "key": key("opencode")}),
        );
    }
}

/// Per agent: its settings, its file for instructions, and the model the settings name.
const SETTINGS: [(&str, &str, &str, &str, &str); 5] = [
    (
        "mu",
        ".mu/config.json",
        r#"{"model": "anthropic/claude-sonnet-5", "tuiMode": "inline"}"#,
        ".mu/AGENTS.md",
        "claude-sonnet-5",
    ),
    (
        "claude",
        ".claude/settings.json",
        r#"{"model": "claude-sonnet-5"}"#,
        ".claude/CLAUDE.md",
        "claude-sonnet-5",
    ),
    (
        "codex",
        ".codex/config.toml",
        "model = \"gpt-5.5\"\n",
        ".codex/AGENTS.md",
        "gpt-5.5",
    ),
    (
        "opencode",
        ".config/opencode/opencode.jsonc",
        "{\n  // the usual one\n  \"model\": \"anthropic/claude-sonnet-5\",\n}\n",
        ".config/opencode/AGENTS.md",
        "claude-sonnet-5",
    ),
    (
        "pi",
        ".pi/agent/settings.json",
        r#"{"defaultProvider": "anthropic", "defaultModel": "claude-sonnet-5"}"#,
        ".pi/agent/AGENTS.md",
        "claude-sonnet-5",
    ),
];

fn ask(agent: &str) -> &'static str {
    match agent {
        "mu" => "mu -p 'Say the word.'",
        "claude" => "claude -p 'Say the word.'",
        "codex" => "codex exec --skip-git-repo-check 'Say the word.' < /dev/null",
        // Without a model it takes a free one of its own.
        "opencode" => {
            "m=$(opencode models | grep -E '^(openai|anthropic)/' | head -1); \
             opencode run -m \"$m\" 'Say the word.'"
        }
        "pi" => "pi -p 'Say the word.'",
        _ => panic!(),
    }
}

fn answers(env: &Env, p: &Provider, vm: &str, agent: &str) -> Result<(), String> {
    let o = env.pocket(&[
        "exec",
        vm,
        "--",
        "bash",
        "-lc",
        &format!("cd /tmp; {}", ask(agent)),
    ]);
    let (out, e) = (
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr),
    );
    if o.status.success() && out.contains(&p.reply) {
        return Ok(());
    }
    Err(format!("{agent}: {:?}\n{out}\n{e}", o.status))
}

/// Lines with `needle` in a (possibly huge, sparse) file.
/// Which of `values` occur in the file. One pass for all: a disk takes 10 s to read.
fn found_in(file: &Path, values: &[&str], list: &Path) -> std::collections::BTreeSet<String> {
    assert!(values.iter().all(|v| !v.is_empty() && !v.contains('\n')));
    std::fs::write(list, values.join("\n")).unwrap();
    let o = Command::new("grep")
        .args(["-a", "-o", "-F", "-f"])
        .args([list, file])
        .output()
        .unwrap();
    assert!(
        o.stderr.is_empty(),
        "{}",
        String::from_utf8_lossy(&o.stderr)
    );
    String::from_utf8_lossy(&o.stdout)
        .lines()
        .map(String::from)
        .collect()
}

/// None of `real` is on the VM's disk or in its memory, while `there` is in both.
fn search(env: &Env, vm: &str, real: &[String], there: &str) {
    env.ok(&[
        "exec",
        vm,
        "--",
        "bash",
        "-c",
        &format!("echo '{there}' > ~/control; sync"),
    ]);
    let all = env.json(&["ls"]);
    let id = all
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["name"] == vm)
        .unwrap()["id"]
        .clone();
    let disk = env.root.join(format!(
        "data/pocket/pockets/{}/disk.raw",
        id.as_str().unwrap()
    ));
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("logins-{vm}"));
    let mem = env.memory_dump(vm, &dir);
    // The signature or random part: claims are meant to be readable inside.
    let mut values: Vec<&str> = real.iter().map(|r| &r[r.len() - 32..]).collect();
    values.push(there);
    for (place, file) in [("disk", &disk), ("memory", &mem)] {
        let found = found_in(file, &values, &dir.join("values"));
        assert_eq!(
            found,
            [there.to_string()].into(),
            "on the VM's {place}: only the control value may be there, and has to be"
        );
    }
    std::fs::remove_dir_all(dir).unwrap();
}

fn failed(env: &Env, p: &Provider, vm: &str, agents: &[&str]) -> String {
    let bad: Vec<_> = agents
        .iter()
        .filter_map(|a| answers(env, p, vm, a).err())
        .collect();
    match bad.is_empty() {
        true => String::new(),
        false => format!("{}\nprovider: {:?}", bad.join("\n"), p.wrong()),
    }
}

/// The host's files hold exactly the login the provider would accept next.
fn in_step(host: &Host, p: &Provider, who: &str) {
    let a = p.account(who);
    let text = host.text(who);
    assert!(
        text.contains(&a.refresh),
        "{who}: the host's login is not the current one"
    );
    assert!(
        text.contains(&a.access) && text.contains("acct-1") | (who != "mu"),
        "{who}"
    );
}

const ACCOUNTS: [&str; 4] = ["mu", "codex", "opencode", "pi"];

struct Setup {
    env: Env,
    p: Arc<Provider>,
    claude: String,
}

fn setup(tag: &str, assets: &Path) -> Setup {
    let key = |prefix: &str| format!("{prefix}{}", rand_alnum(80));
    let claude = key("sk-ant-oat01-");
    let p = Provider::new(
        vec![claude.clone()],
        vec![
            Account::new("mu", CODEX_CLIENT, CODEX),
            Account::new("codex", CODEX_CLIENT, CODEX),
            Account::new("pi", "app_pi_client", SHARING),
            Account::new("opencode", "app_opencode_client", SHARING),
        ],
    );
    let env = Env::new(tag, assets)
        .with_agents(&AGENTS)
        .set("POCKETD_TEST_SHARE_EXACT", "1");
    let conf = env.root.join("config/pocket/config.toml");
    let text = std::fs::read_to_string(&conf).unwrap();
    let logins = "[logins]\nagents = [\"mu\", \"codex\", \"opencode\", \"pi\"]\n";
    std::fs::write(&conf, text + logins).unwrap();
    let play = p.clone();
    let (env, _) =
        pocket_tests::downloads::with(env, HOSTS, Arc::new(move |r, w| play.answer(r, w)));
    assert!(
        env.pocket_stdin(&["login", "claude"], &claude)
            .status
            .success()
    );
    Setup { env, p, claude }
}

fn new(env: &Env, vm: &str, more: &[&str]) {
    env.ok(&[&["new", vm, "--no-repo", "--detach", "--mem", "3G"], more].concat());
}

/// A VM that plays the host: the real agents on the host's own login files, without stand-ins.
fn play_host(env: &Env, vm: &str) {
    let home = env.ok(&["exec", vm, "--", "sh", "-c", "echo $HOME"]);
    let home = home.trim();
    let host = format!("host-{}", std::process::id());
    let mut args: Vec<String> = vec!["--no-secrets".into()];
    for d in [".mu", ".codex", ".pi"] {
        let from = env.root.join("home").join(d);
        args.extend([
            "--share-dir".into(),
            format!("{}:{home}/{d}", from.display()),
        ]);
    }
    let ca = env.root.join("downloads");
    args.extend(["--share-dir".into(), format!("{}:/mnt/ca:ro", ca.display())]);
    for v in ["NODE_EXTRA_CA_CERTS", "SSL_CERT_FILE"] {
        args.extend(["--env".into(), format!("{v}=/mnt/ca/fake-ca.pem")]);
    }
    new(
        env,
        &host,
        &args.iter().map(String::as_str).collect::<Vec<_>>(),
    );
}

#[test]
fn chatgpt_logins_work_renew_and_stay_outside() {
    let Some(a) = kvm_or_skip() else { return };
    let Setup { env, p, claude } = setup("chat", a.system.parent().unwrap());
    let (env, p) = (&env, &p);
    let host = Host(env);

    // Logged in long ago: these have to renew before their first answer.
    for who in ["mu", "opencode", "pi"] {
        p.age(who);
    }
    host.accounts(p);
    let vm = &format!("chat-{}", std::process::id());
    new(env, vm, &[]);
    assert_eq!(failed(env, p, vm, &AGENTS), "");
    assert_eq!(p.state.lock().unwrap().renewed, 3, "once per login");
    for who in ACCOUNTS {
        in_step(&host, p, who);
    }

    // The same logins on the host, with the agents themselves.
    play_host(env, vm);
    let hosted = &format!("host-{}", std::process::id());
    let by_file = ["mu", "codex", "pi"];
    assert!(
        !env.ok(&["exec", hosted, "--", "sh", "-c", "cat ~/.mu/auth.json"])
            .is_empty()
    );
    assert_eq!(failed(env, p, hosted, &by_file), "");
    assert_eq!(p.state.lock().unwrap().renewed, 3, "nothing to renew yet");

    // Both renew at the same moment.
    for round in 0..3 {
        for who in ["mu", "pi"] {
            let old = p.account(who).access;
            let new = p.age(who).access;
            let text = host.text(who).replace(&old, &new);
            let mut v: Value = serde_json::from_str(&text).unwrap();
            let e = match who {
                "mu" => &mut v["providers"]["openai-codex"]["expiresAt"],
                _ => &mut v["openai"]["expires"],
            };
            *e = 1000.into();
            host.put(who, v);
        }
        std::thread::scope(|s| {
            let runs: Vec<_> = [vm, hosted]
                .into_iter()
                .flat_map(|m| ["mu", "pi"].map(|a| s.spawn(move || answers(env, p, m, a))))
                .collect();
            for r in runs {
                r.join()
                    .unwrap()
                    .unwrap_or_else(|e| panic!("round {round}: {e}\n{:?}", p.wrong()));
            }
        });
        for who in ["mu", "pi"] {
            in_step(&host, p, who);
        }
        assert_eq!(
            p.state.lock().unwrap().renewed,
            5 + 2 * round,
            "round {round}"
        );
    }

    // The provider ends a token early: Codex asks for a new one and goes on.
    p.end_access("codex");
    assert_eq!(failed(env, p, vm, &["codex"]), "");
    in_step(&host, p, "codex");
    assert_eq!(failed(env, p, hosted, &["codex"]), "");
    assert_eq!(p.state.lock().unwrap().renewed, 10, "one forced renewal");
    // Right after that its token runs out by itself.
    let old = p.account("codex").access;
    let text = host.text("codex").replace(&old, &p.age("codex").access);
    host.put("codex", serde_json::from_str(&text).unwrap());
    assert_eq!(failed(env, p, vm, &["codex"]), "");
    in_step(&host, p, "codex");
    assert_eq!(p.state.lock().unwrap().renewed, 11);
    p.state
        .lock()
        .unwrap()
        .wrong
        .retain(|w| !w.ends_with("not logged in"));

    // Logging out inside: the host stays logged in, and a restart does not log back in.
    let sh = |s: &str| env.pocket(&["exec", vm, "--", "bash", "-lc", s]);
    sh("codex logout; opencode auth logout openai cred_openai; pi auth logout openai");
    let left = String::from_utf8(
        sh("cat ~/.codex/auth.json ~/.pi/agent/auth.json; opencode auth list").stdout,
    )
    .unwrap();
    assert!(!left.contains("rt.") && !left.contains("OpenAI"), "{left}");
    for who in ACCOUNTS {
        in_step(&host, p, who);
    }
    let answered = env.log().matches("logout inside the VM").count();
    assert!(
        answered >= 2,
        "only {answered} logouts were sent to the provider's address"
    );
    env.ok(&["stop", vm]);
    env.ok(&["start", vm]);
    let left = String::from_utf8(sh("cat ~/.codex/auth.json; opencode auth list").stdout).unwrap();
    assert!(
        !left.contains("rt.") && !left.contains("OpenAI"),
        "logged in again: {left}"
    );
    assert_eq!(failed(env, p, vm, &["mu"]), "");
    assert_eq!(failed(env, p, hosted, &["codex"]), "");

    assert_eq!(p.wrong(), Vec::<String>::new());
    let mut ever = p.state.lock().unwrap().ever.clone();
    assert!(ever.len() > 20);
    ever.push(claude);
    search(env, vm, &ever, "control-value-1234567890-abcdefghijklmn");
}

fn api_keys(p: &Provider) -> std::collections::BTreeMap<&'static str, String> {
    let keys: std::collections::BTreeMap<&'static str, String> = ACCOUNTS
        .map(|a| {
            let prefix = if a == "codex" {
                "sk-proj-"
            } else {
                "sk-ant-api03-"
            };
            (a, format!("{prefix}{}", rand_alnum(80)))
        })
        .into();
    p.state.lock().unwrap().keys.extend(keys.values().cloned());
    keys
}

#[test]
fn api_keys_work_and_stay_outside() {
    let Some(a) = kvm_or_skip() else { return };
    let Setup { env, p, claude } = setup("keys", a.system.parent().unwrap());
    let host = Host(&env);
    let keys = api_keys(&p);
    host.keys(&|a| keys[a].clone());
    let home = env.root.join("home");
    for (agent, settings, text, notes, _) in SETTINGS {
        for (f, t) in [(settings, text), (notes, &*format!("LIGHTHOUSE-{agent}\n"))] {
            std::fs::create_dir_all(home.join(f).parent().unwrap()).unwrap();
            std::fs::write(home.join(f), t).unwrap();
        }
    }
    std::fs::write(
        home.join(".config/opencode/service.json"),
        r#"{"password": "of-the-server-on-the-host"}"#,
    )
    .unwrap();
    let vm = &format!("keys-{}", std::process::id());
    new(&env, vm, &[]);
    assert_eq!(failed(&env, &p, vm, &AGENTS), "");
    assert_eq!(p.wrong(), Vec::<String>::new());

    // Each agent used its own settings and instructions from the host.
    let opencode = "cd /tmp; opencode run 'Say the word.'";
    env.ok(&["exec", vm, "--", "bash", "-lc", opencode]);
    let asked = p.state.lock().unwrap().asked.clone();
    for (agent, .., model) in SETTINGS {
        let note = format!("LIGHTHOUSE-{agent}");
        let models: Vec<_> = asked
            .iter()
            .filter(|(_, b)| b.contains(&note))
            .map(|(m, _)| m.as_str())
            .collect();
        assert!(models.contains(&model), "{agent}: {models:?}");
    }
    let service = "cat ~/.config/opencode/service.json";
    let o = env.pocket(&["exec", vm, "--", "bash", "-c", service]);
    assert!(!String::from_utf8_lossy(&o.stdout).contains("of-the-server"));

    // A new key on the host counts at once, the old one is not sent any more.
    let fresh = format!("sk-ant-api03-{}", rand_alnum(80));
    let old = keys["mu"].clone();
    p.state.lock().unwrap().keys.retain(|k| *k != old);
    p.state.lock().unwrap().keys.push(fresh.clone());
    host.put(
        "mu",
        json!({"version": 1, "providers": {
        "anthropic": {"type": "apiKey", "apiKey": fresh}}}),
    );
    assert_eq!(failed(&env, &p, vm, &["mu"]), "");
    assert_eq!(p.wrong(), Vec::<String>::new());

    // Switched off, a login is out of reach at once, also for the VM that runs already.
    env.ok(&["config", "--logins", "codex,opencode,pi"]);
    let before = p.state.lock().unwrap().asked.len();
    assert_ne!(failed(&env, &p, vm, &["mu"]), "");
    assert_eq!(p.state.lock().unwrap().asked.len(), before);
    assert_eq!(failed(&env, &p, vm, &["pi"]), "");
    env.ok(&["config", "--logins", "mu,codex,opencode,pi"]);
    assert_eq!(failed(&env, &p, vm, &["mu"]), "");

    let real: Vec<String> = keys.values().cloned().chain([claude, fresh]).collect();
    search(&env, vm, &real, "control-value-1234567890-abcdefghijklmn");
}

/// VMs made from a project's template or a saved one: every agent has a login of its own, also
/// in the VM the template was made of, and none where it is switched off.
fn templates_and_logins(snapshots: bool) {
    let Some(a) = kvm_or_skip() else { return };
    let Setup { mut env, p, .. } = setup("tpl", a.system.parent().unwrap());
    if snapshots {
        env.ok(&["daemon", "stop"]);
        env = env.with_templates(0);
    }
    let env = &env;
    let keys = api_keys(&p);
    Host(env).keys(&|a| keys[a].clone());
    let app = env.root.join("app");
    std::fs::create_dir_all(&app).unwrap();
    std::fs::write(
        app.join("pocket.toml"),
        "version = 1\n[sandbox]\nsetup = \"echo done > made\"\n",
    )
    .unwrap();
    let app = app.to_str().unwrap();
    let vm = |n: &str| format!("tl-{n}-{}", std::process::id());
    let new = |vm: &str, from: &[&str]| {
        // A saved template brings its size along.
        let size: &[&str] = match from[0] {
            "--repo" => &["--mem", "1536M", "--disk", "4G"],
            _ => &[],
        };
        let o = env.pocket(&[&["new", vm, "--detach"], from, size].concat());
        assert!(o.status.success());
        String::from_utf8_lossy(&o.stderr).contains("running setup")
    };
    let (first, second, third) = (&vm("first"), &vm("second"), &vm("third"));
    assert!(new(first, &["--repo", app]));
    assert_eq!(failed(env, &p, first, &["codex", "mu"]), "");
    assert!(!new(second, &["--repo", app]), "there is no template");
    assert_eq!(failed(env, &p, second, &ACCOUNTS), "");
    // Both go on, each with its own.
    assert_eq!(failed(env, &p, first, &["codex"]), "");
    env.ok(&["rm", first, "--force"]);

    env.ok(&["config", "--logins", "mu,codex"]);
    assert!(!new(third, &["--repo", app]));
    let left = "cat ~/.pi/agent/auth.json; opencode auth list; true";
    let left = env.ok(&["exec", third, "--", "bash", "-lc", left]);
    assert!(
        !left.contains("pocket-") && !left.contains("nthropic"),
        "{left}"
    );
    assert_eq!(failed(env, &p, third, &["mu"]), "");
    if snapshots {
        env.ok(&["save", second, "--as", "tpl"]);
        env.ok(&["rm", second, "--force"]);
        let fourth = &vm("fourth");
        new(fourth, &["--template", "tpl", "--no-repo"]);
        assert_eq!(failed(env, &p, fourth, &["mu", "codex"]), "");
    }
    assert_eq!(p.wrong(), Vec::<String>::new());
}

#[test]
fn vms_from_disk_templates_have_logins_of_their_own() {
    templates_and_logins(false);
}

#[test]
fn vms_from_snapshots_have_logins_of_their_own() {
    templates_and_logins(true);
}
