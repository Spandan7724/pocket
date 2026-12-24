//! The agents' own login files.

use std::path::Path;

use serde_json::Value;

use super::{Account, Agent, Endpoint, Found, Login, Logins, Refused, Row, Secret, hosts};
use crate::inject::CODEX_CLIENT_ID;

const MAX: u64 = 4 << 20;
/// Where the agents use a ChatGPT login; workspaces can live under another name of the same
/// site (Codex has the same rule).
const CHATGPT: [&str; 3] = ["chatgpt.com", "*.chatgpt.com", "api.openai.com"];
const ISSUER: &str = "https://auth.openai.com";

type Res<T> = Result<T, String>;

pub(super) fn text(p: &Path) -> Res<Option<String>> {
    match std::fs::metadata(p) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("{}: {e}", p.display())),
        Ok(m) if !m.is_file() || m.len() > MAX => {
            return Err(format!("{} is not a login file", p.display()));
        }
        Ok(_) => {}
    }
    std::fs::read_to_string(p)
        .map(Some)
        .map_err(|e| format!("{}: {e}", p.display()))
}

fn json(p: &Path) -> Res<Option<Value>> {
    let Some(t) = text(p)? else { return Ok(None) };
    if t.trim().is_empty() {
        return Ok(None);
    }
    // The parser's message can quote the text around the error.
    serde_json::from_str(&t)
        .map(Some)
        .map_err(|_| format!("{} is not valid JSON", p.display()))
}

fn s<'a>(v: &'a Value, k: &str) -> Option<&'a str> {
    v.get(k)?.as_str().filter(|s| !s.is_empty())
}

/// Milliseconds, as the agents write them; 0 where one did not know.
fn time(v: &Value) -> Option<u64> {
    v.as_f64().map(|t| t as u64).filter(|t| *t > 0)
}

/// JSON with comments and trailing commas, as OpenCode's settings may have.
pub fn jsonc(t: &str) -> Option<Value> {
    if let Ok(v) = serde_json::from_str(t) {
        return Some(v);
    }
    let mut out = String::with_capacity(t.len());
    let mut it = t.chars().peekable();
    let mut quoted = false;
    while let Some(c) = it.next() {
        if quoted {
            out.push(c);
            match c {
                '\\' => out.extend(it.next()),
                '"' => quoted = false,
                _ => {}
            }
            continue;
        }
        match (c, it.peek()) {
            ('"', _) => {
                quoted = true;
                out.push(c);
            }
            ('/', Some('/')) => while it.next_if(|c| *c != '\n').is_some() {},
            ('/', Some('*')) => {
                it.next();
                let mut last = ' ';
                for c in it.by_ref() {
                    if last == '*' && c == '/' {
                        break;
                    }
                    last = c;
                }
            }
            (']' | '}', _) => {
                let end = out.trim_end().len();
                if out[..end].ends_with(',') {
                    out.truncate(end - 1);
                }
                out.push(c);
            }
            _ => out.push(c),
        }
    }
    serde_json::from_str(&out).ok()
}

impl Logins {
    pub(super) fn read(&self, a: Agent) -> Res<Found> {
        match a {
            Agent::Mu => self.mu(),
            Agent::Codex => self.codex(),
            Agent::OpenCode => self.opencode(),
            Agent::Pi => self.pi(),
        }
    }

    fn mu(&self) -> Res<Found> {
        let mut f = Found::default();
        let Some(v) = json(&self.store(Agent::Mu))? else {
            return Ok(f);
        };
        f.active = s(&v, "activeProvider").map(String::from);
        for (id, e) in v
            .get("providers")
            .and_then(Value::as_object)
            .into_iter()
            .flatten()
        {
            let mut add = Adder::new(&mut f, Agent::Mu, id, id, e, None);
            match s(e, "type") {
                Some("apiKey") => match s(e, "apiKey") {
                    Some(k) => add.key(k, Urls::instead(s(e, "baseUrl"))),
                    None => add.refuse("it has no key", false),
                },
                Some("oauth") if ["openai-codex", "openai"].contains(&id.as_str()) => {
                    add.account(Account {
                        access: s(e, "accessToken").unwrap_or("").into(),
                        refresh: s(e, "refreshToken").unwrap_or("").into(),
                        id_token: s(e, "idToken").map(String::from),
                        expires_ms: time(&e["expiresAt"]),
                        account_id: s(e, "accountId").map(String::from),
                        client_id: CODEX_CLIENT_ID.into(),
                        endpoint: Endpoint::Codex,
                        scope: None,
                    });
                }
                _ => add.refuse_account(),
            }
        }
        Ok(f)
    }

    fn codex(&self) -> Res<Found> {
        let mut f = Found::default();
        let Some(v) = json(&self.store(Agent::Codex))? else {
            return Ok(f);
        };
        let mut add = Adder::new(&mut f, Agent::Codex, "openai", "openai", &v, None);
        let tokens = v.get("tokens").filter(|t| t.is_object());
        let by_key = s(&v, "auth_mode").is_some_and(|m| m.eq_ignore_ascii_case("apikey"));
        if let Some(t) = tokens.filter(|_| !by_key) {
            let p = t.get("oauth_provenance").filter(|p| p.is_object());
            let issuer = p.and_then(|p| s(p, "issuer")).unwrap_or(ISSUER);
            if issuer.trim_end_matches('/') != ISSUER {
                add.refuse(&format!("its login service {issuer} is not OpenAI's"), true);
                return Ok(f);
            }
            add.account(Account {
                access: s(t, "access_token").unwrap_or("").into(),
                refresh: s(t, "refresh_token").unwrap_or("").into(),
                id_token: s(t, "id_token").map(String::from),
                expires_ms: None,
                account_id: s(t, "account_id").map(String::from),
                client_id: p
                    .and_then(|p| s(p, "client_id"))
                    .unwrap_or(CODEX_CLIENT_ID)
                    .into(),
                endpoint: Endpoint::Codex,
                scope: None,
            });
        } else if let Some(k) = s(&v, "OPENAI_API_KEY") {
            let url = text(&self.settings(Agent::Codex)[0])?
                .and_then(|t| t.parse::<toml_edit::DocumentMut>().ok())
                .and_then(|d| d.get("openai_base_url")?.as_str().map(String::from));
            add.key(k, Urls::instead(url.as_deref()));
        }
        Ok(f)
    }

    fn pi(&self) -> Res<Found> {
        let mut f = Found::default();
        let Some(v) = json(&self.store(Agent::Pi))? else {
            return Ok(f);
        };
        let models = text(&self.settings(Agent::Pi)[0])?.and_then(|t| jsonc(&t));
        for (id, e) in v.as_object().into_iter().flatten() {
            let mut add = Adder::new(&mut f, Agent::Pi, id, id, e, None);
            match s(e, "type") {
                Some("api_key") => match s(e, "key") {
                    Some(k) if k.starts_with('!') => add.refuse(
                        "its key comes from a command, which pocket does not run",
                        false,
                    ),
                    Some(k) if k.contains('$') => {
                        add.refuse("its key comes from a variable on this machine", false)
                    }
                    Some(k) => {
                        let p = models.as_ref().map(|m| &m["providers"][id]);
                        add.key(k, p.map(pi_urls).unwrap_or_default());
                    }
                    None => add.refuse("it is set through variables", true),
                },
                Some("oauth") if ["openai", "openai-codex"].contains(&id.as_str()) => {
                    let sharing = id == "openai";
                    let client = s(e, "clientId");
                    if sharing && client.is_none() {
                        add.refuse("it has no client id; log in to it again in Pi", false);
                        continue;
                    }
                    add.account(Account {
                        access: s(e, "access").unwrap_or("").into(),
                        refresh: s(e, "refresh").unwrap_or("").into(),
                        id_token: None,
                        expires_ms: time(&e["expires"]),
                        account_id: s(e, "accountId").map(String::from),
                        client_id: client.filter(|_| sharing).unwrap_or(CODEX_CLIENT_ID).into(),
                        endpoint: if sharing {
                            Endpoint::Sharing
                        } else {
                            Endpoint::Codex
                        },
                        scope: e["scopes"].as_array().map(|a| {
                            let v: Vec<_> = a.iter().filter_map(Value::as_str).collect();
                            v.join(" ")
                        }),
                    });
                }
                _ => add.refuse_account(),
            }
        }
        Ok(f)
    }

    fn opencode(&self) -> Res<Found> {
        let mut f = Found::default();
        let db = self.store(Agent::OpenCode);
        if !db.exists() {
            return Ok(f);
        }
        let rows = pocket_store::opencode::credentials(&db)
            .map_err(|e| format!("{}: {e}", db.display()))?;
        let mut conf = vec![];
        for p in self.settings(Agent::OpenCode) {
            conf.extend(text(&p)?.and_then(|t| jsonc(&t)));
        }
        for c in rows {
            let Ok(v) = serde_json::from_str::<Value>(&c.value) else {
                continue;
            };
            let row = Row {
                label: c.label,
                connector: c.connector,
                method: c.method.clone(),
                active: c.active,
            };
            let mut add = Adder::new(
                &mut f,
                Agent::OpenCode,
                &c.id,
                &c.integration,
                &v,
                Some(row),
            );
            let method = s(&v, "methodID").or(c.method.as_deref()).unwrap_or("");
            match s(&v, "type") {
                Some("key") => match s(&v, "key") {
                    Some(k) => add.key(k, opencode_urls(&conf, &c.integration)),
                    None => add.refuse("it has no key", false),
                },
                Some("oauth") if c.integration == "openai" && method.starts_with("chatgpt-") => {
                    let sharing = method == "chatgpt-token-sharing";
                    let client = s(&v["metadata"], "clientID");
                    if sharing && client.is_none() {
                        add.refuse("it has no client id; connect again in OpenCode", false);
                        continue;
                    }
                    add.account(Account {
                        access: s(&v, "access").unwrap_or("").into(),
                        refresh: s(&v, "refresh").unwrap_or("").into(),
                        id_token: None,
                        expires_ms: time(&v["expires"]),
                        account_id: s(&v["metadata"], "accountID").map(String::from),
                        client_id: client.filter(|_| sharing).unwrap_or(CODEX_CLIENT_ID).into(),
                        endpoint: if sharing {
                            Endpoint::Sharing
                        } else {
                            Endpoint::Codex
                        },
                        scope: None,
                    });
                }
                _ => add.refuse_account(),
            }
        }
        Ok(f)
    }
}

/// Addresses from the user's own settings.
#[derive(Default)]
struct Urls {
    /// Of the provider: instead of its usual one.
    instead: Vec<String>,
    /// Of single models: the others keep the provider's.
    more: Vec<String>,
}

impl Urls {
    fn instead(url: Option<&str>) -> Urls {
        Urls {
            instead: url.map(String::from).into_iter().collect(),
            more: vec![],
        }
    }
}

fn pi_urls(p: &Value) -> Urls {
    let models = p["models"].as_array().into_iter().flatten();
    Urls {
        more: models
            .filter_map(|v| s(v, "baseUrl").map(String::from))
            .collect(),
        ..Urls::instead(s(p, "baseUrl"))
    }
}

/// `providers.X.settings.baseURL` of OpenCode 2 and `provider.X.options.baseURL` of older files.
fn opencode_urls(conf: &[Value], id: &str) -> Urls {
    let mut out = Urls::default();
    for c in conf {
        for (group, opts) in [("providers", "settings"), ("provider", "options")] {
            let p = &c[group][id];
            out.instead.extend(s(&p[opts], "baseURL").map(String::from));
            for m in p["models"].as_object().into_iter().flatten() {
                out.more.extend(s(&m.1[opts], "baseURL").map(String::from));
            }
        }
    }
    out
}

struct Adder<'a> {
    found: &'a mut Found,
    agent: Agent,
    id: &'a str,
    provider: &'a str,
    raw: &'a Value,
    row: Option<Row>,
}

impl<'a> Adder<'a> {
    fn new(
        found: &'a mut Found,
        agent: Agent,
        id: &'a str,
        provider: &'a str,
        raw: &'a Value,
        row: Option<Row>,
    ) -> Adder<'a> {
        Adder {
            found,
            agent,
            id,
            provider,
            raw,
            row,
        }
    }

    fn push(&mut self, secret: Secret, hosts: Vec<String>) {
        self.found.logins.push(Login {
            agent: self.agent,
            id: self.id.into(),
            provider: self.provider.into(),
            secret,
            hosts,
            raw: self.raw.clone(),
            row: self.row.take(),
        });
    }

    fn refuse(&mut self, why: &str, copyable: bool) {
        self.found.refused.push(Refused {
            agent: self.agent,
            id: self.id.into(),
            provider: self.provider.into(),
            why: why.into(),
            copyable,
            raw: self.raw.clone(),
            row: self.row.take(),
        });
    }

    fn refuse_account(&mut self) {
        let why = format!(
            "pocket cannot keep account logins of {} outside",
            self.provider
        );
        self.refuse(&why, true);
    }

    fn key(&mut self, k: &str, urls: Urls) {
        if ["amazon-bedrock", "google-vertex", "google-vertex-anthropic"].contains(&self.provider) {
            return self.refuse("its key signs requests, so it has to be in the VM", true);
        }
        // Too short to be told apart from other text in a request.
        if k.len() < 8 || k.contains(char::is_whitespace) {
            return self.refuse("its key does not look like one", true);
        }
        let mut to = match urls.instead.is_empty() {
            true => hosts::known(self.provider),
            false => vec![],
        };
        for u in urls.instead.iter().chain(&urls.more) {
            match hosts::of_url(u) {
                Ok(h) if !to.contains(&h) => to.push(h),
                Ok(_) => {}
                Err(why) => return self.refuse(&why, true),
            }
        }
        if to.is_empty() {
            return self.refuse("pocket does not know the address its key belongs to", true);
        }
        self.push(Secret::Key(k.into()), to);
    }

    fn account(&mut self, a: Account) {
        if a.access.is_empty() || a.refresh.len() < 8 {
            return self.refuse("it is incomplete; log in again", false);
        }
        self.push(
            Secret::Account(Box::new(a)),
            CHATGPT.map(String::from).to_vec(),
        );
    }
}
