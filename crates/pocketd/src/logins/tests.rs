use std::sync::atomic::{AtomicU64, Ordering};

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde_json::{Value, json};

use super::Failed;
use super::renew::{Answer, Renewed, TokenService};
use super::*;
use crate::daemon::now_ms;
use crate::inject::PocketHooks;
use pocket_net::mitm::{Action, MitmHooks, ReqHead};

struct Home(PathBuf);

impl Home {
    fn new(name: &str) -> Home {
        let d = std::env::temp_dir().join(format!("pocket-logins-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        Home(d)
    }

    fn put(&self, rel: &str, v: &str) {
        let p = self.0.join(rel);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, v).unwrap();
    }

    fn json(&self, rel: &str) -> Value {
        serde_json::from_str(&std::fs::read_to_string(self.0.join(rel)).unwrap()).unwrap()
    }

    fn opencode(&self, rows: &[(&str, &str, &str, Value)]) {
        let p = self.0.join(".local/share/opencode/opencode.db");
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        let mut sql = String::from(
            "PRAGMA journal_mode=wal; CREATE TABLE credential (id text PRIMARY KEY,
             integration_id text, label text NOT NULL, value text NOT NULL, connector_id text,
             method_id text, active integer, time_created integer NOT NULL,
             time_updated integer NOT NULL);",
        );
        for (id, integration, method, v) in rows {
            let m = if method.is_empty() {
                "NULL".to_string()
            } else {
                format!("'{method}'")
            };
            sql.push_str(&format!(
                "INSERT INTO credential VALUES ('{id}','{integration}','default','{v}',NULL,{m},1,1,1);"
            ));
        }
        let o = std::process::Command::new("python3")
            .args([
                "-I",
                "-c",
                "import sqlite3,sys; sqlite3.connect(sys.argv[1]).executescript(sys.argv[2])",
            ])
            .arg(&p)
            .arg(sql)
            .output()
            .unwrap();
        assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    }
}

impl Drop for Home {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn jwt(tag: &str, in_s: i64) -> String {
    let exp = now_ms() as i64 / 1000 + in_s;
    let b = |v: &str| URL_SAFE_NO_PAD.encode(v);
    format!(
        "{}.{}.{}",
        b(r#"{"alg":"none"}"#),
        b(&json!({"exp": exp}).to_string()),
        b(tag)
    )
}

fn summary(f: &Found) -> Vec<String> {
    let mut v: Vec<String> = f
        .logins
        .iter()
        .map(|l| {
            let kind = match &l.secret {
                Secret::Key(k) => format!("key {k}"),
                Secret::Account(a) => format!("{:?} {} {}", a.endpoint, a.client_id, a.refresh),
            };
            format!("{} {kind} -> {}", l.provider, l.hosts.join(","))
        })
        .collect();
    v.extend(
        f.refused
            .iter()
            .map(|r| format!("{} refused: {} ({})", r.provider, r.why, r.copyable)),
    );
    v
}

#[test]
fn mu_logins() {
    let h = Home::new("mu");
    let l = Logins::at(&h.0);
    assert!(l.of(Agent::Mu).logins.is_empty());
    h.put(
        ".mu/auth.json",
        &json!({"version": 1, "activeProvider": "anthropic", "providers": {
            "anthropic": {"type": "apiKey", "apiKey": "sk-ant-api03-REALREAL"},
            "openai-codex": {"type": "oauth", "accessToken": jwt("a", 60), "refreshToken": "rt_12345678",
                "expiresAt": 5, "accountId": "acc"},
            "amazon-bedrock": {"type": "apiKey", "apiKey": "bedrock-key-123"},
            "llama-cpp": {"type": "apiKey", "apiKey": "local-key-123"},
            "github-copilot": {"type": "oauth", "accessToken": "x", "refreshToken": "y"},
        }})
        .to_string(),
    );
    let f = l.of(Agent::Mu);
    assert_eq!(f.active.as_deref(), Some("anthropic"));
    assert_eq!(
        summary(&f),
        [
            "anthropic key sk-ant-api03-REALREAL -> api.anthropic.com",
            "openai-codex Codex app_EMoamEEZ73f0CkXaXp7hrann rt_12345678 -> chatgpt.com,*.chatgpt.com,api.openai.com",
            "amazon-bedrock refused: its key signs requests, so it has to be in the VM (true)",
            "llama-cpp refused: pocket does not know the address its key belongs to (true)",
            "github-copilot refused: pocket cannot keep account logins of github-copilot outside (true)",
        ]
    );
    // A new login on the host counts at once; a broken file has none and does not stop anything.
    h.put(
        ".mu/auth.json",
        r#"{"version":1,"providers":{"groq":{"type":"apiKey","apiKey":"gsk_12345678"}}}"#,
    );
    assert_eq!(
        summary(&l.of(Agent::Mu)),
        ["groq key gsk_12345678 -> api.groq.com"]
    );
    // A broken file, such as one caught half-written, changes nothing until it can be read again.
    h.put(".mu/auth.json", "{ nope");
    assert_eq!(l.of(Agent::Mu).logins.len(), 1);
    assert!(Logins::at(&h.0).of(Agent::Mu).logins.is_empty());
    h.put(".mu/auth.json", r#"{"version":1,"providers":{}}"#);
    assert!(l.of(Agent::Mu).logins.is_empty());
}

/// The file is fine, only reading it failed once (too many open files, a busy database).
#[test]
fn one_failed_read_is_not_remembered() {
    use std::os::unix::fs::PermissionsExt;
    let h = Home::new("failed-read");
    let l = Logins::at(&h.0);
    h.put(
        ".mu/auth.json",
        r#"{"version":1,"providers":{"groq":{"type":"apiKey","apiKey":"gsk_12345678"}}}"#,
    );
    let mode = |m| {
        let p = h.0.join(".mu/auth.json");
        std::fs::set_permissions(p, std::fs::Permissions::from_mode(m)).unwrap();
    };
    mode(0o000);
    assert!(l.of(Agent::Mu).logins.is_empty());
    mode(0o600);
    assert_eq!(l.of(Agent::Mu).logins.len(), 1);
}

#[test]
fn codex_logins() {
    let h = Home::new("codex");
    let l = Logins::at(&h.0);
    let auth = |v: Value| {
        h.put(".codex/auth.json", &v.to_string());
        summary(&l.of(Agent::Codex))
    };
    assert_eq!(
        auth(json!({"OPENAI_API_KEY": "sk-proj-12345678"})),
        ["openai key sk-proj-12345678 -> api.openai.com"]
    );
    h.put(
        ".codex/config.toml",
        "openai_base_url = \"https://gw.example.com/v1\"\n",
    );
    assert_eq!(
        auth(json!({"auth_mode": "apikey", "OPENAI_API_KEY": "sk-proj-12345678"})),
        ["openai key sk-proj-12345678 -> gw.example.com"]
    );
    let mut t = json!({"auth_mode": "chatgpt", "OPENAI_API_KEY": null, "tokens": {"id_token": "i.d.t",
        "access_token": "a.b.c", "refresh_token": "rt_12345678", "account_id": "acc",
        "oauth_provenance": {"issuer": "https://auth.openai.com", "client_id": "app_other"}}});
    assert_eq!(
        auth(t.clone()),
        ["openai Codex app_other rt_12345678 -> chatgpt.com,*.chatgpt.com,api.openai.com"]
    );
    t["tokens"]["oauth_provenance"]["issuer"] = "https://evil.example".into();
    assert_eq!(
        auth(t),
        ["openai refused: its login service https://evil.example is not OpenAI's (true)"]
    );
}

#[test]
fn pi_logins() {
    let h = Home::new("pi");
    let l = Logins::at(&h.0);
    h.put(
        ".pi/agent/models.json",
        "{ // mine\n \"providers\": {\"work\": {\"baseUrl\": \"https://llm.example.com/v1\", \"models\": [
          {\"id\": \"a//b\", \"baseUrl\": \"https://two.example.com\"},]},
          \"lan\": {\"baseUrl\": \"http://192.168.1.5:8080/v1\"}, }, }",
    );
    h.put(
        ".pi/agent/auth.json",
        &json!({
            "openai": {"type": "oauth", "access": "opaque", "refresh": "rt_12345678", "expires": 1,
                "clientId": "app_mine", "scopes": ["chatgpt.tokens.use.direct"]},
            "openai-codex": {"type": "oauth", "access": "a.b.c", "refresh": "rt_87654321", "expires": 1},
            "work": {"type": "api_key", "key": "work-key-1"},
            "lan": {"type": "api_key", "key": "lan-key-12"},
            "groq": {"type": "api_key", "key": "!pass show groq"},
            "xai": {"type": "api_key", "key": "$XAI"},
            "anthropic": {"type": "oauth", "access": "a", "refresh": "b"},
        })
        .to_string(),
    );
    assert_eq!(
        summary(&l.of(Agent::Pi)),
        [
            "openai Sharing app_mine rt_12345678 -> chatgpt.com,*.chatgpt.com,api.openai.com",
            "openai-codex Codex app_EMoamEEZ73f0CkXaXp7hrann rt_87654321 -> chatgpt.com,*.chatgpt.com,api.openai.com",
            "work key work-key-1 -> llm.example.com,two.example.com",
            "lan refused: its address http://192.168.1.5:8080/v1 is not an https address (true)",
            "groq refused: its key comes from a command, which pocket does not run (false)",
            "xai refused: its key comes from a variable on this machine (false)",
            "anthropic refused: pocket cannot keep account logins of anthropic outside (true)",
        ]
    );
}

#[test]
fn opencode_logins() {
    let h = Home::new("opencode");
    let l = Logins::at(&h.0);
    assert!(l.of(Agent::OpenCode).logins.is_empty());
    h.put(
        ".config/opencode/opencode.jsonc",
        "{\"providers\": {\"mine\": {\"settings\": {\"baseURL\": \"https://m.example.com\"}}}, /* x */}",
    );
    h.opencode(&[
        ("c1", "deepseek", "", json!({"type": "key", "key": "sk-12345678"})),
        ("c2", "mine", "", json!({"type": "key", "key": "mine-1234"})),
        ("c3", "openai", "chatgpt-token-sharing", json!({"type": "oauth",
            "methodID": "chatgpt-token-sharing", "refresh": "rt_12345678", "access": "opaque",
            "expires": 1, "metadata": {"clientID": "app_oc"}})),
        ("c4", "openai", "chatgpt-browser", json!({"type": "oauth", "methodID": "chatgpt-browser",
            "refresh": "rt_87654321", "access": "a.b.c", "expires": 1, "metadata": {"accountID": "x"}})),
        ("c5", "xai", "device", json!({"type": "oauth", "methodID": "device", "refresh": "r", "access": "a",
            "expires": 0})),
    ]);
    let mut got = summary(&l.of(Agent::OpenCode));
    got.sort();
    assert_eq!(
        got,
        [
            "deepseek key sk-12345678 -> api.deepseek.com",
            "mine key mine-1234 -> m.example.com",
            "openai Codex app_EMoamEEZ73f0CkXaXp7hrann rt_87654321 -> chatgpt.com,*.chatgpt.com,api.openai.com",
            "openai Sharing app_oc rt_12345678 -> chatgpt.com,*.chatgpt.com,api.openai.com",
            "xai refused: pocket cannot keep account logins of xai outside (true)",
        ]
    );
}

/// The provider's other models still answer at its usual address.
#[test]
fn a_model_with_its_own_address_leaves_the_others_theirs() {
    let h = Home::new("urls");
    let l = Logins::at(&h.0);
    h.put(
        ".pi/agent/models.json",
        r#"{"providers": {"groq": {"models": [{"id": "a", "baseUrl": "https://one.example.com"}]}}}"#,
    );
    h.put(
        ".pi/agent/auth.json",
        r#"{"groq": {"type": "api_key", "key": "gsk-12345678"}}"#,
    );
    h.put(
        ".config/opencode/opencode.json",
        r#"{"provider": {"deepseek": {"models": {"m": {"options": {"baseURL": "https://two.example.com"}}}}}}"#,
    );
    let key = json!({"type": "key", "key": "sk-12345678"});
    h.opencode(&[("c1", "deepseek", "", key)]);
    assert_eq!(
        summary(&l.of(Agent::Pi)),
        ["groq key gsk-12345678 -> api.groq.com,one.example.com"]
    );
    assert_eq!(
        summary(&l.of(Agent::OpenCode)),
        ["deepseek key sk-12345678 -> api.deepseek.com,two.example.com"]
    );
}

/// Accepts each renewal token once, like the real service.
struct Service {
    current: Mutex<String>,
    n: AtomicU64,
    reused: AtomicU64,
}

impl Service {
    fn new(first: &str) -> Arc<Service> {
        Arc::new(Service {
            current: Mutex::new(first.into()),
            n: AtomicU64::new(0),
            reused: AtomicU64::new(0),
        })
    }

    fn turn(&self, refresh: &str) -> Result<(String, String), String> {
        let mut c = self.current.lock().unwrap();
        if *c != refresh {
            self.reused.fetch_add(1, Ordering::SeqCst);
            return Err("refresh_token_reused".into());
        }
        let n = self.n.fetch_add(1, Ordering::SeqCst) + 1;
        *c = format!("rt_renewed_{n}");
        Ok((jwt(&format!("access{n}"), 3600), c.clone()))
    }
}

impl TokenService for Service {
    fn renew<'a>(&'a self, a: &'a Account) -> Answer<'a> {
        Box::pin(async move {
            let r = self.turn(&a.refresh);
            tokio::time::sleep(std::time::Duration::from_millis(30)).await;
            let (access, refresh) = r.map_err(Failed::Over)?;
            Ok(Renewed {
                access,
                refresh: Some(refresh),
                ..Default::default()
            })
        })
    }
}

/// Gives the answers it was told to, one after the other, and runs `during` in each request.
struct Script {
    answers: Mutex<Vec<Result<Renewed, Failed>>>,
    n: AtomicU64,
    during: Box<dyn Fn() + Send + Sync>,
}

impl Script {
    fn new(
        answers: Vec<Result<Renewed, Failed>>,
        during: impl Fn() + Send + Sync + 'static,
    ) -> Arc<Script> {
        Arc::new(Script {
            answers: Mutex::new(answers),
            n: AtomicU64::new(0),
            during: Box::new(during),
        })
    }

    fn asked(&self) -> u64 {
        self.n.load(Ordering::SeqCst)
    }
}

impl TokenService for Script {
    fn renew<'a>(&'a self, _: &'a Account) -> Answer<'a> {
        self.n.fetch_add(1, Ordering::SeqCst);
        (self.during)();
        let mut all = self.answers.lock().unwrap();
        let r = match all.is_empty() {
            true => Err(Failed::Now("asked too often".into())),
            false => all.remove(0),
        };
        Box::pin(async move { r })
    }
}

fn renewed(access: &str, refresh: &str) -> Renewed {
    Renewed {
        access: access.into(),
        refresh: Some(refresh.into()),
        ..Default::default()
    }
}

fn account(l: &Logins, a: Agent, id: &str) -> Account {
    match l.login(a, id).unwrap().secret {
        Secret::Account(a) => *a,
        Secret::Key(_) => panic!("a key"),
    }
}

fn all_four(h: &Home) -> [(Agent, &'static str, String); 4] {
    let old = jwt("old", 5);
    h.put(
        ".mu/auth.json",
        &format!(
            "{}\n",
            serde_json::to_string_pretty(&json!({"version": 1, "extra": [1], "providers": {
            "zz": {"type": "apiKey", "apiKey": "other-key"},
            "openai-codex": {"type": "oauth", "accessToken": old, "refreshToken": "rt_original_mu",
                "idToken": "i.d.t", "expiresAt": 5, "accountId": "acc"}}}))
            .unwrap()
        ),
    );
    h.put(
        ".codex/auth.json",
        &json!({"auth_mode": "chatgpt", "OPENAI_API_KEY": null, "tokens": {"id_token": "i.d.t",
            "access_token": old, "refresh_token": "rt_original_codex", "account_id": "acc"},
            "last_refresh": "2020-01-01T00:00:00Z"})
        .to_string(),
    );
    h.put(
        ".pi/agent/auth.json",
        &json!({"openai": {"type": "oauth", "access": "opaque-old", "refresh": "rt_original_pi",
            "expires": 1, "clientId": "app_mine", "scopes": ["a"]}, "zz": {"type": "api_key", "key": "other-key"}})
        .to_string(),
    );
    h.opencode(&[("c1", "openai", "chatgpt-browser", json!({"type": "oauth",
        "methodID": "chatgpt-browser", "refresh": "rt_original_opencode", "access": old, "expires": 1,
        "metadata": {"accountID": "x"}}))]);
    [
        (Agent::Mu, "openai-codex", "rt_original_mu".into()),
        (Agent::Codex, "openai", "rt_original_codex".into()),
        (Agent::Pi, "openai", "rt_original_pi".into()),
        (Agent::OpenCode, "c1", "rt_original_opencode".into()),
    ]
}

#[tokio::test(flavor = "multi_thread")]
async fn renewed_once_however_many_ask_and_written_back() {
    let h = Home::new("renew");
    let l = Arc::new(Logins::at(&h.0));
    for (agent, id, first) in all_four(&h) {
        let svc = Service::new(&first);
        let seen = account(&l, agent, id).access;
        let asks: Vec<_> = (0..8)
            .map(|_| {
                tokio::spawn(renew(
                    l.clone(),
                    svc.clone(),
                    agent,
                    id.into(),
                    seen.clone(),
                ))
            })
            .collect();
        for a in asks {
            let got = a.await.unwrap().unwrap();
            assert_eq!(got.refresh, "rt_renewed_1", "{agent:?}");
        }
        assert_eq!(svc.n.load(Ordering::SeqCst), 1, "{agent:?}");
        assert_eq!(svc.reused.load(Ordering::SeqCst), 0, "{agent:?}");
        let now = account(&l, agent, id);
        assert_eq!(now.refresh, "rt_renewed_1", "{agent:?}: not saved");
        assert!(now.valid_for(3_000_000));
        // Forced: the same token is asked to be renewed although it is still good.
        let got = renew(l.clone(), svc.clone(), agent, id.into(), now.access)
            .await
            .unwrap();
        assert_eq!(got.refresh, "rt_renewed_2");
    }
    let mu = h.json(".mu/auth.json");
    assert_eq!(mu["extra"], json!([1]));
    assert_eq!(mu["providers"]["zz"]["apiKey"], "other-key");
    assert_eq!(mu["providers"]["openai-codex"]["accountId"], "acc");
    let text = std::fs::read_to_string(h.0.join(".mu/auth.json")).unwrap();
    assert!(
        text.starts_with("{\n  \"version\": 1,\n  \"extra\"") && text.ends_with("}\n"),
        "{text}"
    );
    assert_ne!(
        h.json(".codex/auth.json")["last_refresh"],
        "2020-01-01T00:00:00Z"
    );
    assert_eq!(h.json(".pi/agent/auth.json")["zz"]["key"], "other-key");
    for d in [".mu", ".codex", ".pi/agent"] {
        for e in std::fs::read_dir(h.0.join(d)).unwrap() {
            let n = e.unwrap().file_name().into_string().unwrap();
            assert!(
                ["auth.json", "auth.lock"].contains(&n.as_str()),
                "left behind: {n}"
            );
        }
        use std::os::unix::fs::PermissionsExt;
        let m = std::fs::metadata(h.0.join(d).join("auth.json")).unwrap();
        assert_eq!(m.permissions().mode() & 0o777, 0o600);
    }
}

/// The agent on the host renews under its own lock at the same time as pocketd.
#[tokio::test(flavor = "multi_thread")]
async fn no_token_is_used_twice_when_the_host_renews_too() {
    let h = Home::new("both");
    let l = Arc::new(Logins::at(&h.0));
    for (agent, id, first) in all_four(&h) {
        let svc = Service::new(&first);
        for _ in 0..12 {
            let seen = account(&l, agent, id).access;
            let ours = tokio::spawn(renew(
                l.clone(),
                svc.clone(),
                agent,
                id.into(),
                seen.clone(),
            ));
            let (l2, s2) = (Logins::at(&h.0), svc.clone());
            // What the agents do: lock, read again, renew only if still needed, write. Codex locks
            // only to write; refused, it reads the file again the next time.
            let host = tokio::task::spawn_blocking(move || {
                let codex = agent == Agent::Codex;
                let mut held = (!codex).then(|| l2.lock(agent, id).unwrap());
                let login = l2
                    .read(agent)
                    .unwrap()
                    .logins
                    .into_iter()
                    .find(|x| x.id == id)
                    .unwrap();
                let Secret::Account(a) = &login.secret else {
                    panic!()
                };
                if a.access != seen {
                    return;
                }
                let (access, refresh) = match s2.turn(&a.refresh) {
                    Err(_) if codex => return,
                    r => r.unwrap(),
                };
                let mut ready = l2.prepare(&login).unwrap();
                let new = Account {
                    access,
                    refresh,
                    ..(**a).clone()
                };
                if codex {
                    std::thread::sleep(std::time::Duration::from_millis(20));
                    held = Some(l2.lock(agent, id).unwrap());
                }
                let saved = l2.store_renewed(&login, &new, &mut ready).unwrap();
                assert!(saved == super::renew::Saved::Ours);
                drop(held);
            });
            ours.await.unwrap().unwrap();
            host.await.unwrap();
        }
        if agent != Agent::Codex {
            assert_eq!(svc.reused.load(Ordering::SeqCst), 0, "{agent:?}");
        }
        assert_eq!(account(&l, agent, id).refresh, *svc.current.lock().unwrap());
        assert_eq!(
            svc.n.load(Ordering::SeqCst),
            12,
            "{agent:?}: renewed more than needed"
        );
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_renewal_that_cannot_be_saved_is_not_started() {
    use std::os::unix::fs::PermissionsExt;
    let h = Home::new("readonly");
    let l = Arc::new(Logins::at(&h.0));
    all_four(&h);
    let svc = Service::new("rt_original_codex");
    // The lock file is there already, so only writing the new login fails.
    h.put(".codex/auth.lock", "");
    let d = h.0.join(".codex");
    std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o500)).unwrap();
    let r = renew(
        l.clone(),
        svc.clone(),
        Agent::Codex,
        "openai".into(),
        "x".into(),
    )
    .await;
    std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o700)).unwrap();
    assert!(r.is_err());
    assert_eq!(svc.n.load(Ordering::SeqCst), 0);
    // Logged out on the host.
    std::fs::remove_file(d.join("auth.json")).unwrap();
    let r = renew(l, svc.clone(), Agent::Codex, "openai".into(), "x".into()).await;
    assert_eq!(
        r.err(),
        Some(Failed::Over("the login is gone from the host".into()))
    );
    assert_eq!(svc.n.load(Ordering::SeqCst), 0);
}

fn codex_file(access: &str, refresh: &str) -> String {
    json!({"auth_mode": "chatgpt", "OPENAI_API_KEY": null, "tokens": {"id_token": "i.d.t",
        "access_token": access, "refresh_token": refresh, "account_id": "acc"}})
    .to_string()
}

/// Codex locks its file only to write it, so it can have used the renewal token already.
#[tokio::test(flavor = "multi_thread")]
async fn codex_on_the_host_was_faster() {
    let h = Home::new("codex-race");
    let l = Arc::new(Logins::at(&h.0));
    h.put(
        ".codex/auth.json",
        &codex_file(&jwt("old", 5), "rt_original"),
    );
    let theirs = jwt("theirs", 3600);
    let (home, text) = (h.0.clone(), codex_file(&theirs, "rt_theirs"));
    let svc = Script::new(
        vec![Err(Failed::Over("refresh_token_reused".into()))],
        move || {
            // Its answer is there first; it needs the lock now, and gives up on it after 5 s.
            let (home, text) = (home.clone(), text.clone());
            let free = lock::file(
                &home.join(".codex/auth.lock"),
                std::time::Duration::from_millis(500),
            );
            let free = free.expect("pocketd keeps Codex from saving its login");
            std::thread::spawn(move || {
                std::thread::sleep(std::time::Duration::from_millis(300));
                std::fs::write(home.join(".codex/auth.json"), text).unwrap();
                drop(free);
            });
        },
    );
    let seen = account(&l, Agent::Codex, "openai").access;
    let got = renew(l.clone(), svc.clone(), Agent::Codex, "openai".into(), seen).await;
    assert!(got.is_ok_and(|a| a.access == theirs && a.refresh == "rt_theirs"));
    assert_eq!(svc.asked(), 1);
    assert_eq!(account(&l, Agent::Codex, "openai").refresh, "rt_theirs");
}

/// The user logged in again while pocketd was asking: their login stays, not ours.
#[tokio::test(flavor = "multi_thread")]
async fn a_login_from_meanwhile_is_not_overwritten() {
    let h = Home::new("meanwhile");
    let l = Arc::new(Logins::at(&h.0));
    all_four(&h);
    let theirs = jwt("theirs", 3600);
    let (home, text) = (h.0.clone(), codex_file(&theirs, "rt_new_login"));
    let svc = Script::new(
        vec![Ok(renewed(&jwt("ours", 3600), "rt_ours"))],
        move || {
            std::fs::write(home.join(".codex/auth.json"), &text).unwrap();
        },
    );
    let seen = account(&l, Agent::Codex, "openai").access;
    let got = renew(l.clone(), svc, Agent::Codex, "openai".into(), seen).await;
    assert!(got.is_ok_and(|a| a.refresh == "rt_new_login"));
    assert_eq!(account(&l, Agent::Codex, "openai").refresh, "rt_new_login");
}

/// Holds a write lock on the database for `s` seconds; returns once it has it.
fn hold_database(db: &Path, s: &str) -> std::process::Child {
    let py = "import sqlite3,sys,time\nc=sqlite3.connect(sys.argv[1],isolation_level=None)\n\
              c.execute('BEGIN IMMEDIATE')\nprint('held',flush=True)\ntime.sleep(float(sys.argv[2]))\n\
              c.execute('ROLLBACK')";
    let mut p = std::process::Command::new("python3")
        .args(["-I", "-c", py])
        .arg(db)
        .arg(s)
        .stdout(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let mut line = String::new();
    let out = p.stdout.as_mut().unwrap();
    std::io::BufRead::read_line(&mut std::io::BufReader::new(out), &mut line).unwrap();
    assert_eq!(line, "held\n");
    p
}

#[tokio::test(flavor = "multi_thread")]
async fn an_opencode_login_is_renewed_only_if_it_can_be_saved() {
    use std::os::unix::fs::PermissionsExt;
    let h = Home::new("oc-save");
    let l = Arc::new(Logins::at(&h.0));
    all_four(&h);
    let db = l.store(Agent::OpenCode);
    let first = account(&l, Agent::OpenCode, "c1");
    let ask = |svc: Arc<Script>| {
        let seen = first.access.clone();
        renew(l.clone(), svc, Agent::OpenCode, "c1".into(), seen)
    };
    let mode = |p: &Path, m| {
        std::fs::set_permissions(p, std::fs::Permissions::from_mode(m)).unwrap();
    };
    // Read-only: the old token must not be used up.
    let svc = Script::new(vec![], || {});
    mode(&db, 0o400);
    assert!(matches!(ask(svc.clone()).await, Err(Failed::Now(_))));
    mode(&db, 0o600);
    // No new files next to it: neither its journal nor anything else could grow.
    let dir = db.parent().unwrap();
    mode(dir, 0o500);
    assert!(matches!(ask(svc.clone()).await, Err(Failed::Now(_))));
    mode(dir, 0o700);
    assert_eq!(svc.asked(), 0);

    // Someone else writes at the wrong moment, for longer than one try waits.
    let holder: Arc<Mutex<Option<std::process::Child>>> = Default::default();
    let (h2, db2) = (holder.clone(), db.clone());
    let svc = Script::new(
        vec![Ok(renewed(&jwt("new", 3600), "rt_new_one"))],
        move || {
            *h2.lock().unwrap() = Some(hold_database(&db2, "1.6"));
        },
    );
    let got = ask(svc.clone()).await;
    holder.lock().unwrap().take().unwrap().wait().unwrap();
    assert!(got.is_ok_and(|a| a.refresh == "rt_new_one"));
    assert_eq!(account(&l, Agent::OpenCode, "c1").refresh, "rt_new_one");
    let left: Vec<_> = std::fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .filter(|n| !n.starts_with("opencode.db") || n.contains("pocket"))
        .collect();
    assert!(left.is_empty(), "left behind: {left:?}");
}

/// Hooks of a VM that has the host's logins of `agent`, with `svc` as the token service.
fn vm(l: &Arc<Logins>, agent: Agent, svc: Arc<dyn TokenService>) -> (PocketHooks, Given) {
    let new = deliver::new_ones(agent, &l.of(agent), true, &[], &[]);
    let given = new[0].0.clone();
    let mut hooks = hooks(vec![given.clone()], l.clone());
    hooks.tokens = svc;
    (hooks, given)
}

/// What the provider gets for a request with the VM's token.
async fn sent(hooks: &PocketHooks, g: &Given) -> String {
    let token = &hooks.logins.read().unwrap()[0]
        .access
        .clone()
        .unwrap()
        .token;
    let mut r = ReqHead {
        method: "GET".into(),
        path: "/".into(),
        headers: vec![("authorization".into(), format!("Bearer {token}"))],
    };
    assert!(!g.copied);
    hooks.request("chatgpt.com", &mut r, b"", true).await;
    r.header("authorization").unwrap().into()
}

/// The answer to a renewal the VM's agent asks for.
async fn renewal(hooks: &PocketHooks, g: &Given) -> (u16, Value) {
    let body = json!({"grant_type": "refresh_token", "refresh_token": g.stand_in}).to_string();
    let mut r = ReqHead {
        method: "POST".into(),
        path: "/oauth/token".into(),
        headers: vec![],
    };
    let a = hooks
        .request("auth.openai.com", &mut r, body.as_bytes(), true)
        .await;
    let Action::Respond(r) = a else {
        panic!("forwarded")
    };
    (r.status, serde_json::from_slice(&r.body).unwrap())
}

/// What an older pocket wrote down about a VM with a ChatGPT login from its own store.
fn made_earlier(n: u32, more: &[Given]) -> crate::daemon::Meta {
    let meta = json!({"secrets": [
        {"name": "gh", "placeholder": "ghp_x"},
        {"name": "openai", "placeholder": format!("rt_stored_{n}"),
         "access_placeholder": jwt(&format!("stored{n}"), 5), "id_placeholder": "i.d.s"}],
        "logins": more})
    .to_string();
    crate::daemon::Daemon::meta(&pocket_store::PocketRecord {
        meta_json: meta,
        ..record()
    })
}

fn record() -> pocket_store::PocketRecord {
    let info = json!({"id": "x", "name": "x", "kind": "named", "state": "Stopped", "preset": "base",
        "image_digest": "", "repo_path": null, "dir": "/work", "base_ref": null, "branch": null,
        "vcpus": 1, "memory_mib": 512, "disk_bytes": 0, "disk_used_bytes": 0, "net_profile": "open",
        "created_at": 0, "last_active_at": 0, "started_from": null, "template": null,
        "net_mode": null});
    pocket_store::PocketRecord {
        info: serde_json::from_value(info).unwrap(),
        vsock_cid: 3,
        vm_json: None,
        meta_json: String::new(),
    }
}

/// Two VMs from before share Codex's login now: one renewal, and what one got the other uses.
#[tokio::test(flavor = "multi_thread")]
async fn vms_with_a_stored_login_go_on_with_the_one_of_codex() {
    let h = Home::new("stored");
    let l = Arc::new(Logins::at(&h.0));
    h.put(
        ".codex/auth.json",
        &codex_file(&jwt("old", 5), "rt_original"),
    );
    let svc = Service::new("rt_original");
    let vm = |n: u32| {
        let m = made_earlier(n, &[]);
        assert_eq!(m.secrets.len(), 1, "the other secret stays");
        let mut hooks = hooks(m.logins.clone(), l.clone());
        hooks.tokens = svc.clone();
        (hooks, m.logins[0].clone())
    };
    let ((a, ga), (b, gb)) = (vm(1), vm(2));
    let (ra, rb) = tokio::join!(renewal(&a, &ga), renewal(&b, &gb));
    assert_eq!((ra.0, rb.0), (200, 200), "{ra:?} {rb:?}");
    assert_eq!(ra.1["refresh_token"], "rt_stored_1");
    assert_eq!(svc.n.load(Ordering::SeqCst), 1);
    assert_eq!(svc.reused.load(Ordering::SeqCst), 0);
    let now = account(&l, Agent::Codex, "openai");
    assert_eq!(now.refresh, "rt_renewed_1");
    assert_eq!(
        h.json(".codex/auth.json")["tokens"]["refresh_token"],
        "rt_renewed_1"
    );
    for (vm, g) in [(&a, &ga), (&b, &gb)] {
        assert_eq!(sent(vm, g).await, format!("Bearer {}", now.access));
    }

    // Nobody is logged out by an outage.
    h.put(
        ".codex/auth.json",
        &codex_file(&jwt("late", -60), "rt_second"),
    );
    let mut c = hooks(made_earlier(3, &[]).logins, l.clone());
    c.tokens = Script::new(vec![Err(super::renew::refusal(503, b""))], || {});
    let g = c.logins.read().unwrap()[0].clone();
    let (status, v) = renewal(&c, &g).await;
    assert_eq!(
        (status, &v["error"]),
        (503, &json!("temporarily_unavailable"))
    );

    // A VM that had both keeps one, which answers to all its stand-ins.
    let own = deliver::new_ones(Agent::Codex, &l.of(Agent::Codex), true, &[], &[])[0]
        .0
        .clone();
    let m = made_earlier(4, std::slice::from_ref(&own));
    assert_eq!(m.logins.len(), 1);
    assert_eq!(m.logins[0].stand_in, own.stand_in);
    assert!(m.logins[0].is_in("rt_stored_4") && m.logins[0].is_in(&own.access.unwrap().token));

    // Gone from the host: said so, and nothing is sent anywhere.
    h.put(".codex/auth.json", "{}");
    let (status, v) = renewal(&a, &ga).await;
    assert_eq!(status, 401);
    let why = v["error_description"].as_str().unwrap();
    assert!(
        why.contains("gone from the host") && why.contains("log in to Codex"),
        "{why}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_login_that_does_not_say_when_it_ends_is_used_until_refused() {
    let h = Home::new("no-expiry");
    let l = Arc::new(Logins::at(&h.0));
    h.put(
        ".codex/auth.json",
        &codex_file("opaque-token-1", "rt_first"),
    );
    let svc = Script::new(vec![Ok(renewed("opaque-token-2", "rt_second"))], || {});
    let (vm, g) = vm(&l, Agent::Codex, svc.clone());
    for _ in 0..3 {
        assert_eq!(sent(&vm, &g).await, "Bearer opaque-token-1");
    }
    assert_eq!(svc.asked(), 0);
    // The provider refused it, so the agent asks for another one.
    let (status, v) = renewal(&vm, &g).await;
    let lasts = v["expires_in"].as_u64().unwrap();
    assert_eq!((status, svc.asked()), (200, 1));
    assert!((3000..=3600).contains(&lasts), "{lasts}");
    assert_eq!(sent(&vm, &g).await, "Bearer opaque-token-2");
    assert_eq!(svc.asked(), 1);
    // Also where the file has a field for it, inside and on the host.
    h.put(
        ".mu/auth.json",
        &json!({"version": 1, "providers": {"openai": {"type": "oauth",
            "accessToken": "opaque-token-1", "refreshToken": "rt_first"}}})
        .to_string(),
    );
    let new = deliver::new_ones(Agent::Mu, &l.of(Agent::Mu), true, &[], &[]);
    let soon = |v: &Value| {
        let ms = v["expiresAt"].as_u64().unwrap().saturating_sub(now_ms());
        assert!((3_000_000..=3_600_000).contains(&ms), "{ms}");
    };
    soon(&new[0].1.value);
    let svc = Script::new(vec![Ok(renewed("opaque-token-2", "rt_second"))], || {});
    let seen = "opaque-token-1".to_string();
    let r = renew(l.clone(), svc, Agent::Mu, "openai".into(), seen).await;
    assert!(r.is_ok());
    soon(&h.json(".mu/auth.json")["providers"]["openai"]);
}

#[tokio::test(flavor = "multi_thread")]
async fn the_service_is_not_asked_again_right_after_a_failure() {
    let h = Home::new("failing");
    let l = Arc::new(Logins::at(&h.0));
    h.put(
        ".codex/auth.json",
        &codex_file(&jwt("old", -60), "rt_first"),
    );
    let svc = Script::new(vec![Err(Failed::Now("down".into()))], || {});
    let (vm, g) = vm(&l, Agent::Codex, svc.clone());
    for _ in 0..4 {
        sent(&vm, &g).await;
        assert_eq!(renewal(&vm, &g).await.0, 503);
    }
    assert_eq!(svc.asked(), 1);
    // The network may be back seconds later.
    tokio::time::sleep(std::time::Duration::from_millis(3100)).await;
    svc.answers
        .lock()
        .unwrap()
        .push(Err(Failed::Now("down".into())));
    sent(&vm, &g).await;
    assert_eq!(svc.asked(), 2);
    // Another login is another matter.
    let good = jwt("good", 3600);
    h.put(
        ".codex/auth.json",
        &codex_file(&jwt("old", -60), "rt_again"),
    );
    svc.answers
        .lock()
        .unwrap()
        .push(Ok(renewed(&good, "rt_next")));
    assert_eq!(sent(&vm, &g).await, format!("Bearer {good}"));
    assert_eq!(svc.asked(), 3);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_refusal_ends_only_a_login_that_is_over() {
    use super::renew::refusal;
    for (status, body) in [
        (400, r#"{"error": "invalid_grant"}"#),
        (400, r#"{"error": {"code": "refresh_token_expired"}}"#),
        (401, r#"{"error": {"code": "refresh_token_reused"}}"#),
        (401, r#"{"error": "Refresh_Token_Invalidated"}"#),
        (401, r#"{"code": "refresh_token_expired"}"#),
    ] {
        assert!(
            matches!(refusal(status, body.as_bytes()), Failed::Over(_)),
            "{status} {body}"
        );
    }
    for (status, body) in [
        (400, r#"{"error": "temporarily_unavailable"}"#),
        (400, ""),
        (401, "<html>captive portal</html>"),
        (403, r#"{"error": "invalid_grant"}"#),
        (408, ""),
        (429, r#"{"error": "invalid_grant"}"#),
        (503, r#"{"error": "invalid_grant"}"#),
    ] {
        assert!(
            matches!(refusal(status, body.as_bytes()), Failed::Now(_)),
            "{status} {body}"
        );
    }

    // Refused although the token is still good for ten minutes: the agent keeps working.
    let h = Home::new("refused");
    let l = Arc::new(Logins::at(&h.0));
    let token = |iat: u64, exp: u64| {
        let claims = json!({"iat": iat, "exp": exp}).to_string();
        format!("e30.{}.sig", URL_SAFE_NO_PAD.encode(claims))
    };
    let now = now_ms() / 1000;
    let put = |access: &str| {
        let e = json!({"type": "oauth", "accessToken": access, "refreshToken": "rt_first"});
        let v = json!({"version": 1, "providers": {"openai": e}});
        h.put(".mu/auth.json", &v.to_string());
    };
    let over = || Err(Failed::Over("invalid_grant".into()));
    let real = token(now - 60, now + 600);
    put(&real);
    let svc = Script::new(vec![over()], || {});
    let (hooks, g) = vm(&l, Agent::Mu, svc.clone());
    assert_eq!(renewal(&hooks, &g).await.0, 200);
    assert_eq!(svc.asked(), 1);
    assert_eq!(sent(&hooks, &g).await, format!("Bearer {real}"));
    // Forced, because the provider does not take the token any more: then it is over.
    let l = Arc::new(Logins::at(&h.0));
    put(&token(now - 4000, now + 3600));
    let (hooks, g) = vm(&l, Agent::Mu, Script::new(vec![over()], || {}));
    assert_eq!(renewal(&hooks, &g).await.0, 401);
}

fn real_values(l: &Logins) -> Vec<String> {
    let mut v = vec![];
    for a in AGENTS {
        for l in &l.of(a).logins {
            match &l.secret {
                Secret::Key(k) => v.push(k.clone()),
                Secret::Account(a) => {
                    v.extend([a.access.clone(), a.refresh.clone()]);
                    v.extend(a.id_token.clone());
                }
            }
        }
    }
    v
}

#[test]
fn a_vm_gets_working_files_without_real_values() {
    let h = Home::new("given");
    let l = Logins::at(&h.0);
    all_four(&h);
    let real = real_values(&l);
    assert!(real.len() >= 10);
    let mut all = vec![];
    for a in AGENTS {
        let found = l.of(a);
        let new = deliver::new_ones(a, &found, true, &[], &[]);
        assert_eq!(new.len(), found.logins.len());
        let (given, adds): (Vec<_>, Vec<_>) = new.into_iter().unzip();
        let text = match a {
            Agent::OpenCode => opencode_sql(&[], &adds, 5),
            _ => merge(a, None, &adds, None).unwrap(),
        };
        let meta = serde_json::to_string(&given).unwrap();
        for r in &real {
            let hexed = crate::daemon::hex(r.as_bytes());
            assert!(
                !text.contains(r.as_str()) && !text.contains(&hexed),
                "{a:?}: {text}"
            );
            assert!(!meta.contains(r.as_str()), "{a:?}: {meta}");
        }
        // The agent's own reader finds the same logins in it.
        if a != Agent::OpenCode {
            let vm = Home::new(&format!("given-{}", a.name()));
            let f = l.store(a);
            vm.put(f.strip_prefix(&h.0).unwrap().to_str().unwrap(), &text);
            let inside = Logins::at(&vm.0);
            let (x, y) = (inside.of(a), &found);
            assert_eq!(x.logins.len(), y.logins.len(), "{a:?}");
            for (x, y) in x.logins.iter().zip(&y.logins) {
                assert_eq!((&x.id, &x.hosts), (&y.id, &y.hosts));
                if let (Secret::Account(x), Secret::Account(y)) = (&x.secret, &y.secret) {
                    assert_eq!((&x.account_id, &x.client_id), (&y.account_id, &y.client_id));
                    assert_eq!(x.expires_ms(), y.expires_ms());
                }
            }
        }
        // Nothing more to give at the next start.
        assert!(deliver::new_ones(a, &found, true, &[], &given).is_empty());
        all.extend(given);
    }
    let mut tokens: Vec<_> = all.iter().map(|g| &g.stand_in).collect();
    tokens.sort();
    tokens.dedup();
    assert_eq!(tokens.len(), all.len(), "stand-ins are not told apart");
}

/// Settings next to a login go along, what could be another secret does not.
#[test]
fn extra_fields_bring_no_other_secret() {
    let h = Home::new("extra");
    let l = Logins::at(&h.0);
    h.put(
        ".pi/agent/auth.json",
        &json!({"groq": {"type": "api_key", "key": "gsk_own-key-12345678", "env": {
            "REGION": "eu-1", "KEYBOARD": "de", "GATEWAY": "https://gw.example.com/v1",
            "CF_AIG_KEY": "HIDDEN1", "DB_PASS": "HIDDEN2", "MY_DSN": "HIDDEN3",
            "OTHER": "sk-ant-api03-HIDDENhidden0123456789",
            "HOOK": "https://x.example.com/?api_key=HIDDEN4",
            "SAME": "gsk_own-key-12345678",
        }}})
        .to_string(),
    );
    h.opencode(&[(
        "c1",
        "deepseek",
        "",
        json!({"type": "key", "key": "sk-12345678", "metadata": {
            "clientID": "app_EMoamEEZ73f0CkXaXp7hrann", "resourceName": "mine",
            "auth": {"user_pw": "HIDDEN5", "note": ["ghp_HIDDENhidden0123456789", "fine"]},
        }}),
    )]);
    let entry = |a: Agent| {
        let new = deliver::new_ones(a, &l.of(a), true, &[], &[]);
        new[0].1.value.clone()
    };
    let (pi, oc) = (entry(Agent::Pi), entry(Agent::OpenCode));
    for v in [&pi, &oc] {
        let t = v.to_string();
        assert!(!t.contains("HIDDEN") && !t.contains("own-key"), "{t}");
    }
    assert_eq!(
        pi["env"],
        json!({"REGION": "eu-1", "KEYBOARD": "de", "GATEWAY": "https://gw.example.com/v1"})
    );
    assert_eq!(
        oc["metadata"],
        json!({"clientID": "app_EMoamEEZ73f0CkXaXp7hrann", "resourceName": "mine",
            "auth": {"note": ["fine"]}})
    );
    // A label that is the key itself.
    let mut found = (*l.of(Agent::OpenCode)).clone();
    found.logins[0].row.as_mut().unwrap().label = "my sk-12345678".into();
    let new = deliver::new_ones(Agent::OpenCode, &found, true, &[], &[]);
    assert_eq!(new[0].1.row.as_ref().unwrap().label, "default");
}

#[test]
fn what_happened_inside_stays() {
    let h = Home::new("inside");
    let l = Logins::at(&h.0);
    let auth = |p: Value| {
        h.put(
            ".mu/auth.json",
            &json!({"version": 1, "providers": p}).to_string(),
        )
    };
    auth(json!({"groq": {"type": "apiKey", "apiKey": "gsk_12345678"}}));
    let first = deliver::new_ones(Agent::Mu, &l.of(Agent::Mu), true, &[], &[]);
    let (given, adds): (Vec<_>, Vec<_>) = first.into_iter().unzip();
    let inside = merge(Agent::Mu, None, &adds, Some("groq")).unwrap();
    assert!(inside.contains("\"activeProvider\": \"groq\""));

    // Logged out inside, and a second login on the host: only the second one is added.
    auth(json!({"groq": {"type": "apiKey", "apiKey": "gsk_12345678"},
                "xai": {"type": "apiKey", "apiKey": "xai-12345678"},
                "mistral": {"type": "apiKey", "apiKey": "mis-12345678"}}));
    let next = deliver::new_ones(Agent::Mu, &l.of(Agent::Mu), true, &[], &given);
    let adds: Vec<_> = next.into_iter().map(|(_, a)| a).collect();
    let own = r#"{"version":1,"providers":{"xai":{"type":"apiKey","apiKey":"my own"}}}"#;
    let v: Value =
        serde_json::from_str(&merge(Agent::Mu, Some(own), &adds, Some("groq")).unwrap()).unwrap();
    let names: Vec<_> = v["providers"].as_object().unwrap().keys().collect();
    assert_eq!(names, ["xai", "mistral"]);
    assert_eq!(v["providers"]["xai"]["apiKey"], "my own");
    assert!(v.get("activeProvider").is_none());
    assert!(merge(Agent::Mu, Some("{ broken"), &adds, None).is_none());

    // A key on the host became an account: replaced while the VM still has the stand-in.
    let g = Given {
        access: None,
        ..given[0].clone()
    };
    auth(json!({"groq": {"type": "apiKey", "apiKey": "gsk_12345678"}}));
    let mut changed = g.clone();
    changed.access = Some(
        serde_json::from_value(json!({"token": "t", "id_token": null, "old": [], "of": ""}))
            .unwrap(),
    );
    let next = deliver::new_ones(Agent::Mu, &l.of(Agent::Mu), true, &[], &[changed]);
    let adds: Vec<_> = next.into_iter().map(|(_, a)| a).collect();
    assert!(merge(Agent::Mu, Some(&inside), &adds, None).is_some());
    let own = r#"{"version":1,"providers":{"groq":{"type":"apiKey","apiKey":"my own"}}}"#;
    assert!(merge(Agent::Mu, Some(own), &adds, None).is_none());
}

/// A VM from a template starts with the files of the VM the template was made of.
#[test]
fn stand_ins_of_another_vm_are_replaced() {
    let h = Home::new("template");
    let l = Logins::at(&h.0);
    all_four(&h);
    let give = |a: Agent| -> (Vec<Given>, Vec<Add>) {
        deliver::new_ones(a, &l.of(a), true, &[], &[])
            .into_iter()
            .unzip()
    };
    for a in [Agent::Mu, Agent::Codex, Agent::Pi] {
        let (theirs, adds) = give(a);
        let active = "openai-codex";
        let File::Write(inside) = update(a, None, &[], &adds, Some(active)) else {
            panic!("{a:?}")
        };
        let has = |t: &str, g: &[Given]| g.iter().filter(|g| g.is_in(t)).count();
        assert_eq!(has(&inside, &theirs), theirs.len());
        let (mine, adds) = give(a);
        let File::Write(t) = update(a, Some(&inside), &theirs, &adds, Some(active)) else {
            panic!("{a:?}")
        };
        assert_eq!((has(&t, &theirs), has(&t, &mine)), (0, mine.len()), "{a:?}");
        assert_eq!(t.contains(r#""activeProvider""#), a == Agent::Mu);
        // Switched off for this VM: nothing is left, and nothing new comes.
        let r = update(a, Some(&inside), &theirs, &[], None);
        assert!(matches!(r, File::Remove), "{a:?}");
        // Logged out in the first VM.
        let r = update(a, None, &theirs, &[], None);
        assert!(matches!(r, File::Keep));
    }
    // What the user logged in to inside the first VM stays, also as the active one.
    let (theirs, adds) = give(Agent::Mu);
    let own = json!({"version": 1, "activeProvider": "xai", "providers": {
        "xai": {"type": "apiKey", "apiKey": "my own"}}});
    let t = merge(Agent::Mu, Some(&own.to_string()), &adds, None).unwrap();
    let File::Write(t) = update(Agent::Mu, Some(&t), &theirs, &[], None) else {
        panic!()
    };
    assert_eq!(serde_json::from_str::<Value>(&t).unwrap(), own);

    // OpenCode, in a database.
    let (theirs, adds) = give(Agent::OpenCode);
    let vm = Home::new("template-vm");
    vm.opencode(&[(
        "own",
        "xai",
        "",
        json!({"type": "key", "key": "of-the-user"}),
    )]);
    let db = vm.0.join(".local/share/opencode/opencode.db");
    run_sql(&db, &opencode_sql(&[], &adds, 5));
    let (mine, adds) = give(Agent::OpenCode);
    run_sql(&db, &opencode_sql(&theirs, &adds, 6));
    let values = || -> Vec<String> {
        let all = pocket_store::opencode::credentials(&db).unwrap();
        all.into_iter().map(|c| c.value).collect()
    };
    let all = values();
    assert_eq!(all.len(), 2);
    assert!(all.iter().any(|v| mine[0].is_in(v)) && !all.iter().any(|v| theirs[0].is_in(v)));
    run_sql(&db, &opencode_sql(&mine, &[], 7));
    assert!(matches!(&values()[..], [v] if v.contains("of-the-user")));
}

fn run_sql(db: &Path, sql: &str) {
    let py = "import sqlite3,sys\nc=sqlite3.connect(sys.argv[1])\nfor s in sys.argv[2].split(';\\n'):\n  s='\\n'.join(l for l in s.split('\\n') if not l.startswith('.'))\n  c.execute(s) if s.strip() not in ('BEGIN IMMEDIATE','COMMIT') else None\nc.commit()";
    let o = std::process::Command::new("python3")
        .args(["-I", "-c", py])
        .arg(db)
        .arg(sql)
        .output()
        .unwrap();
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
}

#[test]
fn copies_only_what_the_user_agreed_to() {
    let h = Home::new("copy");
    let l = Logins::at(&h.0);
    h.put(
        ".mu/auth.json",
        &json!({"version": 1, "providers": {
        "amazon-bedrock": {"type": "apiKey", "apiKey": "bedrock-key-123"},
        "github-copilot": {"type": "oauth", "accessToken": "x", "refreshToken": "y"}}})
        .to_string(),
    );
    let found = l.of(Agent::Mu);
    assert!(deliver::new_ones(Agent::Mu, &found, true, &[], &[]).is_empty());
    assert!(
        deliver::new_ones(Agent::Mu, &found, true, &["pi/amazon-bedrock".into()], &[]).is_empty()
    );
    let new = deliver::new_ones(Agent::Mu, &found, true, &["mu/amazon-bedrock".into()], &[]);
    assert_eq!(new.len(), 1);
    assert!(new[0].0.copied && new[0].1.value["apiKey"] == "bedrock-key-123");
    // Its key can stay outside later on: the VM still has the copy, so it is still named as one.
    let known = Found {
        logins: vec![Login {
            agent: Agent::Mu,
            id: "amazon-bedrock".into(),
            provider: "amazon-bedrock".into(),
            secret: Secret::Key("bedrock-key-123".into()),
            hosts: vec!["bedrock.example.com".into()],
            raw: json!({}),
            row: None,
        }],
        ..Default::default()
    };
    assert!(deliver::new_ones(Agent::Mu, &known, true, &[], &[new[0].0.clone()]).is_empty());
    // An agent with nothing but such a login: no other login of it comes along.
    h.put(
        ".mu/auth.json",
        &json!({"version": 1, "providers": {
        "amazon-bedrock": {"type": "apiKey", "apiKey": "bedrock-key-123"},
        "anthropic": {"type": "apiKey", "apiKey": "sk-ant-api03-other"}}})
        .to_string(),
    );
    let l = Logins::at(&h.0);
    let copy = ["mu/amazon-bedrock".to_string()];
    let new = deliver::new_ones(Agent::Mu, &l.of(Agent::Mu), false, &copy, &[]);
    assert_eq!(new.len(), 1);
    assert!(new[0].0.copied && new[0].1.id == "amazon-bedrock");
}

#[test]
fn opencode_rows_cannot_break_out_of_the_sql() {
    let h = Home::new("sql");
    let l = Logins::at(&h.0);
    h.opencode(&[(
        "c1",
        "deepseek",
        "",
        json!({"type": "key", "key": "sk-12345678"}),
    )]);
    let found = l.of(Agent::OpenCode);
    let mut new = deliver::new_ones(Agent::OpenCode, &found, true, &[], &[]);
    let evil = "x'); DROP TABLE credential; --\n.shell touch /tmp/no";
    let row = new[0].1.row.as_mut().unwrap();
    row.label = evil.into();
    let adds: Vec<_> = new.into_iter().map(|(_, a)| a).collect();
    let sql = opencode_sql(&[], &adds, 5);
    assert!(!sql.contains("DROP") && !sql.contains(".shell"));
    let vm = Home::new("sql-vm");
    vm.opencode(&[]);
    let db = vm.0.join(".local/share/opencode/opencode.db");
    run_sql(&db, &sql);
    run_sql(&db, &sql);
    let rows = pocket_store::opencode::credentials(&vm.0.join(".local/share/opencode/opencode.db"))
        .unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!((rows[0].label.as_str(), rows[0].active), (evil, true));
    assert_eq!(rows[0].integration, "deepseek");
}

fn hooks(given: Vec<Given>, l: Arc<Logins>) -> PocketHooks {
    let (resolver, connector) = crate::net::upstream();
    PocketHooks::new(
        "p".into(),
        vec![],
        given,
        l,
        crate::inject::Net {
            resolver,
            connector,
            tls: Arc::new(
                rustls::ClientConfig::builder_with_provider(Arc::new(
                    rustls::crypto::ring::default_provider(),
                ))
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_root_certificates(rustls::RootCertStore::empty())
                .with_no_client_auth(),
            ),
        },
        std::sync::Weak::new(),
    )
}

/// Every request a VM can make with its stand-ins, against the hook that swaps them.
#[tokio::test(flavor = "multi_thread")]
async fn a_login_goes_to_its_own_provider_and_nowhere_else() {
    let h = Home::new("hosts");
    let l = Arc::new(Logins::at(&h.0));
    let iat = now_ms() / 1000;
    let access = format!(
        "e30.{}.sig-of-the-real-token",
        URL_SAFE_NO_PAD.encode(json!({"iat": iat, "exp": iat + 3600}).to_string())
    );
    h.put(
        ".mu/auth.json",
        &json!({"version": 1, "providers": {
            "anthropic": {"type": "apiKey", "apiKey": "sk-ant-api03-REALREAL"},
            "deepseek": {"type": "apiKey", "apiKey": "sk-deepseekREAL"},
            "openai-codex": {"type": "oauth", "accessToken": access, "refreshToken": "rt.1/2+REALREAL",
                "expiresAt": 5, "accountId": "acc-now"}}})
        .to_string(),
    );
    let given: Vec<Given> = deliver::new_ones(Agent::Mu, &l.of(Agent::Mu), true, &[], &[])
        .into_iter()
        .map(|(g, _)| g)
        .collect();
    let of = |p: &str| given.iter().find(|g| g.provider == p).unwrap().clone();
    let (claude, deepseek, chat) = (of("anthropic"), of("deepseek"), of("openai-codex"));
    let token = chat.access.clone().unwrap().token;
    let hooks = hooks(given.clone(), l.clone());
    let ask =
        async |host: &str, method: &str, path: &str, headers: &[(&str, String)], body: &str| {
            let mut r = ReqHead {
                method: method.into(),
                path: path.into(),
                headers: headers
                    .iter()
                    .map(|(k, v)| (k.to_string(), v.clone()))
                    .collect(),
            };
            let a = hooks.request(host, &mut r, body.as_bytes(), true).await;
            (r, a)
        };
    let mine = [
        ("x-api-key", claude.stand_in.clone()),
        ("authorization", format!("Bearer {}", deepseek.stand_in)),
        ("x-token", token.clone()),
        ("chatgpt-account-id", "acc-old".to_string()),
        ("x-refresh", chat.stand_in.clone()),
    ];
    let real = real_values(&l);
    let has_real = |r: &ReqHead, v: &str| format!("{r:?}").contains(v);
    for (host, expect) in [
        ("api.anthropic.com", vec!["sk-ant-api03-REALREAL"]),
        ("api.deepseek.com", vec!["sk-deepseekREAL"]),
        ("chatgpt.com", vec![access.as_str()]),
        ("us.chatgpt.com", vec![access.as_str()]),
        ("api.openai.com", vec![access.as_str()]),
        ("evilchatgpt.com", vec![]),
        ("chatgpt.com.evil.example", vec![]),
        ("auth.openai.com", vec![]),
        ("evil.example", vec![]),
        ("api.anthropic.com.evil.example", vec![]),
        ("evil-api.anthropic.com", vec![]),
        ("console.anthropic.com", vec![]),
        ("openai.com", vec![]),
    ] {
        let (r, a) = ask(host, "GET", "/v1", &mine, "").await;
        assert_eq!(
            a,
            Action::Forward {
                injected: !expect.is_empty()
            },
            "{host}"
        );
        for v in &real {
            assert_eq!(has_real(&r, v), expect.contains(&v.as_str()), "{host}: {v}");
        }
        let account = if expect == [access.as_str()] {
            "acc-now"
        } else {
            "acc-old"
        };
        assert_eq!(r.header("chatgpt-account-id"), Some(account), "{host}");
        assert_eq!(
            hooks.intercepts(host, 443),
            !expect.is_empty() || host == "auth.openai.com"
        );
        assert!(!hooks.intercepts(host, 80));
    }

    // Logging out inside never reaches the provider, as JSON or as a form.
    let enc = chat.stand_in.replace('/', "%2F").replace('+', "%2B");
    for (path, body) in [
        ("/oauth/revoke", json!({"token": chat.stand_in}).to_string()),
        (
            "/api/accounts/oauth/revoke",
            format!("token={enc}&client_id=x"),
        ),
        ("/oauth/revoke?x=1", json!({"token": token}).to_string()),
    ] {
        let (_, a) = ask("auth.openai.com", "POST", path, &[], &body).await;
        assert!(
            matches!(a, Action::Respond(r) if r.status == 200 && !r.denied),
            "{path}"
        );
    }
    assert!(l.login(Agent::Mu, "openai-codex").is_some());

    // A renewal gets new stand-ins; the token is fresh, so the provider is not asked.
    let body = json!({"grant_type": "refresh_token", "refresh_token": chat.stand_in}).to_string();
    let (_, a) = ask("auth.openai.com", "POST", "/oauth/token", &[], &body).await;
    let Action::Respond(r) = a else {
        panic!("forwarded")
    };
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    let v: Value = serde_json::from_slice(&r.body).unwrap();
    for x in &real {
        assert!(!v.to_string().contains(x.as_str()));
    }
    let next = v["access_token"].as_str().unwrap().to_string();
    assert_ne!(next, token);
    assert_eq!(v["refresh_token"], chat.stand_in);
    assert!(v["expires_in"].as_u64().unwrap() > 3000);
    // Both the new and the earlier one work.
    for t in [next, token.clone()] {
        let (r, _) = ask(
            "chatgpt.com",
            "GET",
            "/",
            &[("authorization", format!("Bearer {t}"))],
            "",
        )
        .await;
        assert_eq!(
            r.header("authorization"),
            Some(format!("Bearer {access}").as_str())
        );
    }
    // Someone else's login inside the VM is none of pocket's business.
    let (_, a) = ask(
        "auth.openai.com",
        "POST",
        "/oauth/token",
        &[],
        "refresh_token=rt_own",
    )
    .await;
    assert_eq!(a, Action::Forward { injected: false });

    // Logged out on the host: nothing to swap in any more.
    h.put(".mu/auth.json", r#"{"version":1,"providers":{}}"#);
    let (r, _) = ask("api.anthropic.com", "GET", "/", &mine, "").await;
    assert_eq!(r.header("x-api-key"), Some(claude.stand_in.as_str()));
    let (_, a) = ask("auth.openai.com", "POST", "/oauth/token", &[], &body).await;
    assert!(matches!(a, Action::Respond(r) if r.status == 401));
}

/// Whoever says to be a container gets no login, so it may go past the interception, except
/// where a real token was copied into the VM and only the guard holds a push back.
#[test]
fn a_container_does_not_get_past_the_guard_with_a_copied_token() {
    let home = Home::new("container-guard");
    let item = |copy_in: bool| crate::inject::Item {
        info: pocket_proto::rpc::SecretInfo {
            name: "gh".into(),
            provider: "github".into(),
            kind: "token".into(),
            hosts: vec!["github.com".into(), "*.github.com".into()],
            env: vec![],
            header: None,
            storage: "file".into(),
            created_at: 0,
        },
        real: "real".into(),
        meta: crate::inject::InjectedSecret {
            name: "gh".into(),
            placeholder: "ph".into(),
            copy_in,
            ..Default::default()
        },
    };
    let h = hooks(vec![], Arc::new(Logins::at(&home.0)));
    let guard = crate::guard::PushGuard {
        hosts: vec!["github.com".into()],
        allow: vec![],
        protected: vec!["main".into()],
        created: Default::default(),
    };
    *h.items.write().unwrap() = vec![item(false)];
    *h.guard.write().unwrap() = Some(guard);
    assert!(h.intercepts("github.com", 443));
    assert!(!h.intercepts_container("github.com", 443));
    *h.items.write().unwrap() = vec![item(true)];
    assert!(h.intercepts_container("github.com", 443));
    assert!(!h.intercepts_container("example.com", 443));
    *h.guard.write().unwrap() = None;
    assert!(!h.intercepts_container("github.com", 443));
}

/// The provider may quote what it is sent, so the answer must be cleaned of it.
#[tokio::test(flavor = "multi_thread")]
async fn what_was_put_into_a_request_is_looked_for_in_its_answer() {
    let home = Home::new("echo");
    let l = Arc::new(Logins::at(&home.0));
    let real = "sk-ant-api03-REALREAL";
    home.put(
        ".mu/auth.json",
        &json!({"version": 1, "providers": {"anthropic": {"type": "apiKey", "apiKey": real}}})
            .to_string(),
    );
    let (g, _) = deliver::new_ones(Agent::Mu, &l.of(Agent::Mu), true, &[], &[])
        .pop()
        .unwrap();
    let h = hooks(vec![g.clone()], l);
    *h.items.write().unwrap() = vec![crate::inject::Item {
        info: pocket_proto::rpc::SecretInfo {
            name: "own".into(),
            provider: "custom".into(),
            kind: "token".into(),
            hosts: vec!["api.own.example".into()],
            env: vec![],
            header: Some("X-Own: {}".into()),
            storage: "file".into(),
            created_at: 0,
        },
        real: "own-real-value".into(),
        meta: crate::inject::InjectedSecret {
            name: "own".into(),
            placeholder: "own-stand-in-1".into(),
            ..Default::default()
        },
    }];
    let ask = async |host: &str, name: &str, value: &str| {
        let mut r = ReqHead {
            method: "GET".into(),
            path: "/".into(),
            headers: vec![
                (name.into(), value.into()),
                ("Accept-Encoding".into(), "gzip, br".into()),
            ],
        };
        let (a, answer) = h.exchange(host, &mut r, b"", true).await;
        let injected = a == Action::Forward { injected: true };
        let accepts = r.header("accept-encoding").unwrap().to_string();
        assert_eq!(injected, accepts == "identity");
        assert_eq!(injected, !answer.replace.is_empty());
        (r, answer.replace)
    };
    let hidden = |all: &[(Vec<u8>, Vec<u8>)], real: &str| {
        let found = all.iter().find(|(r, _)| r == real.as_bytes());
        found.map(|(_, s)| String::from_utf8(s.clone()).unwrap())
    };
    let (r, all) = ask("api.anthropic.com", "x-api-key", &g.stand_in).await;
    assert_eq!(r.header("x-api-key"), Some(real));
    assert_eq!(hidden(&all, real).unwrap(), g.stand_in[..real.len()]);
    for name in ["Access-Control-Request-Headers", "Origin", "X-Request-Id"] {
        let (r, _) = ask("api.anthropic.com", name, &g.stand_in).await;
        assert_eq!(r.header(name), Some(g.stand_in.as_str()));
    }
    // Added by pocket, without a stand-in in the request.
    let (r, all) = ask("api.own.example", "Accept", "*/*").await;
    assert_eq!(r.header("x-own"), Some("own-real-value"));
    assert_eq!(hidden(&all, "own-real-value").unwrap(), "own-stand-in-1");
    let (r, _) = ask("elsewhere.example", "x-own", "own-stand-in-1").await;
    assert_eq!(r.header("x-own"), Some("own-stand-in-1"));
}

#[tokio::test(flavor = "multi_thread")]
async fn pending_renewals_are_saved_without_spending_the_old_token_again() {
    let h = Home::new("pending");
    let l = Arc::new(Logins::at(&h.0));
    for (agent, id, first) in all_four(&h) {
        let svc = Service::new(&first);
        let old = account(&l, agent, id);
        let mut new = old.clone();
        new.access = "access_retry".into();
        new.refresh = "refresh_retry".into();
        let key = (agent, id.to_owned());
        l.pending
            .lock()
            .unwrap()
            .insert(key.clone(), (old.clone(), new));
        let got = renew(l.clone(), svc.clone(), agent, id.into(), old.access)
            .await
            .unwrap();
        assert_eq!(got.access, "access_retry");
        assert_eq!(svc.n.load(Ordering::SeqCst), 0);
        assert!(!l.pending.lock().unwrap().contains_key(&key));
        let disk = Logins::at(&h.0);
        assert_eq!(account(&disk, agent, id).refresh, "refresh_retry");
    }
}
