//! What a VM gets instead of a login: the agent's own file format with stand-ins.

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};

use super::{Account, Agent, Login, Refused, Row, Secret};
use crate::daemon::now_ms;
use crate::inject::{jwt_claims, placeholder_jwt, rfc3339};
use crate::keys::{has_key, in_address, secret_var};
use crate::secrets::placeholder;

/// Access stand-ins a program may still hold from before a renewal.
const KEEP_OLD: usize = 4;

/// A login a VM was given (kept in its meta; no real values).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Given {
    pub agent: Agent,
    pub id: String,
    pub provider: String,
    /// For the key, or for the renewal token of an account.
    pub stand_in: String,
    #[serde(default)]
    pub access: Option<Access>,
    /// The user agreed to have the real login in the VM; pocket does not touch its requests.
    #[serde(default)]
    pub copied: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Access {
    pub token: String,
    pub id_token: Option<String>,
    pub old: Vec<String>,
    /// Hash of the real token this one was made for.
    pub of: String,
}

pub fn hash(s: &str) -> String {
    crate::daemon::hex(&Sha256::digest(s.as_bytes())[..16])
}

fn stand_in_token(real: &str) -> String {
    match jwt_claims(real) {
        Some(_) => placeholder_jwt(real),
        None => placeholder(real),
    }
}

impl Access {
    fn new(a: &Account) -> Access {
        Access {
            token: stand_in_token(&a.access),
            id_token: a.id_token.as_deref().map(stand_in_token),
            old: vec![],
            of: hash(&a.access),
        }
    }

    pub fn renewed(&self, a: &Account) -> Access {
        let mut n = Access::new(a);
        n.old = self.old.clone();
        n.old.push(self.token.clone());
        let extra = n.old.len().saturating_sub(KEEP_OLD);
        n.old.drain(..extra);
        n
    }

    pub fn tokens(&self) -> impl Iterator<Item = &String> {
        std::iter::once(&self.token).chain(&self.old)
    }
}

impl Given {
    pub fn new(l: &Login) -> Given {
        let (stand_in, access) = match &l.secret {
            Secret::Key(k) => (placeholder(k), None),
            Secret::Account(a) => (placeholder(&a.refresh), Some(Access::new(a))),
        };
        Given {
            agent: l.agent,
            id: l.id.clone(),
            provider: l.provider.clone(),
            stand_in,
            access,
            copied: false,
        }
    }

    pub fn copy_of(r: &Refused) -> Given {
        Given {
            agent: r.agent,
            id: r.id.clone(),
            provider: r.provider.clone(),
            stand_in: String::new(),
            access: None,
            copied: true,
        }
    }

    /// The stand-ins of a ChatGPT login that an older pocket stored itself, for Codex.
    pub fn of_stored(s: &crate::inject::InjectedSecret) -> Option<Given> {
        let token = s.access_placeholder.clone().filter(|_| !s.copy_in)?;
        Some(Given {
            agent: Agent::Codex,
            id: "openai".into(),
            provider: "openai".into(),
            stand_in: s.placeholder.clone(),
            access: Some(Access {
                token,
                id_token: s.id_placeholder.clone(),
                old: vec![],
                of: String::new(),
            }),
            copied: false,
        })
    }

    pub fn is_same(&self, other: &Given) -> bool {
        (self.agent, &self.id) == (other.agent, &other.id)
    }

    /// Takes the other's stand-ins for its own, too.
    pub fn answer_to(&mut self, other: &Given) {
        if let (Some(a), Some(b), false) = (&mut self.access, &other.access, self.copied) {
            let more = b.tokens().chain([&other.stand_in]);
            a.old.splice(0..0, more.cloned());
        }
    }

    /// Any stand-in of this login in `text`.
    pub fn is_in(&self, text: &str) -> bool {
        let has = |t: &String| !t.is_empty() && text.contains(t.as_str());
        has(&self.stand_in) || self.access.as_ref().is_some_and(|a| a.tokens().any(has))
    }

    /// The token service's answer to a renewal inside the VM.
    pub fn renewal(&self, a: &Account) -> Value {
        let mut v = json!({
            "access_token": self.access.as_ref().map(|x| &x.token),
            "refresh_token": self.stand_in,
            "token_type": "Bearer",
            "expires_in": a.expires_or_soon_ms().saturating_sub(now_ms()).max(1000) / 1000,
            "scope": a.scope.as_deref().unwrap_or(
                "openid profile email offline_access chatgpt.tokens.use.direct"),
        });
        if let Some(i) = self.access.as_ref().and_then(|x| x.id_token.as_ref()) {
            v["id_token"] = i.clone().into();
        }
        v
    }

    /// The entry in the agent's format.
    pub fn entry(&self, l: &Login) -> Value {
        let raw = &l.raw;
        let mine: Vec<&str> = match &l.secret {
            Secret::Key(k) => vec![k],
            Secret::Account(a) => [&a.access, &a.refresh]
                .into_iter()
                .chain(&a.id_token)
                .map(String::as_str)
                .collect(),
        };
        // Never the values: only which fields the VM goes without.
        let checked = |name: &str, v: &Value| {
            let mut left_out = vec![];
            let kept = harmless(v, name, &mine, &mut left_out);
            if !left_out.is_empty() {
                tracing::info!(
                    "{} login for {}: left out {}, which may hold another secret",
                    l.agent.label(),
                    l.provider,
                    left_out.join(", ")
                );
            }
            kept
        };
        let keep = |out: &mut Value, keys: &[&str]| {
            for k in keys {
                if let Some(v) = raw.get(*k).and_then(|v| checked(k, v)) {
                    out[*k] = v;
                }
            }
        };
        let access = self.access.as_ref();
        let token = access.map(|a| a.token.clone()).unwrap_or_default();
        let expires = match &l.secret {
            Secret::Account(a) => a.expires_or_soon_ms(),
            Secret::Key(_) => 0,
        };
        match (l.agent, &l.secret) {
            (Agent::Mu, Secret::Key(_)) => {
                let mut v = json!({"type": "apiKey", "apiKey": self.stand_in});
                keep(&mut v, &["baseUrl"]);
                v
            }
            (Agent::Mu, Secret::Account(_)) => {
                let mut v = json!({"type": "oauth", "accessToken": token,
                    "refreshToken": self.stand_in, "expiresAt": expires});
                if let Some(i) = access.and_then(|a| a.id_token.as_ref()) {
                    v["idToken"] = i.clone().into();
                }
                keep(&mut v, &["accountId", "baseUrl", "availableModelIds"]);
                v
            }
            (Agent::Pi, Secret::Key(_)) => {
                let mut v = json!({"type": "api_key", "key": self.stand_in});
                keep(&mut v, &["env"]);
                v
            }
            (Agent::Pi, Secret::Account(_)) => {
                let mut v = json!({"type": "oauth", "access": token,
                    "refresh": self.stand_in, "expires": expires});
                keep(&mut v, &["clientId", "scopes", "accountId"]);
                v
            }
            (Agent::Codex, Secret::Key(_)) => {
                json!({"auth_mode": "apikey", "OPENAI_API_KEY": self.stand_in})
            }
            (Agent::Codex, Secret::Account(a)) => {
                let mut v = json!({"auth_mode": "chatgpt", "OPENAI_API_KEY": null, "tokens": {
                    "id_token": access.and_then(|a| a.id_token.clone()),
                    "access_token": token,
                    "refresh_token": self.stand_in,
                    "account_id": a.account_id,
                }, "last_refresh": rfc3339(now_ms() / 1000)});
                const FROM: &str = "oauth_provenance";
                if let Some(p) = raw["tokens"].get(FROM).and_then(|p| checked(FROM, p)) {
                    v["tokens"][FROM] = p;
                }
                v
            }
            (Agent::OpenCode, Secret::Key(_)) => {
                let mut v = json!({"type": "key", "key": self.stand_in});
                keep(&mut v, &["metadata"]);
                v
            }
            (Agent::OpenCode, Secret::Account(_)) => {
                let mut v = json!({"type": "oauth", "refresh": self.stand_in,
                    "access": token, "expires": expires});
                keep(&mut v, &["methodID", "metadata"]);
                v
            }
        }
    }
}

/// `v` without anything that looks like another secret or is one of `mine`; the places of what
/// was dropped go into `left_out`.
fn harmless(v: &Value, at: &str, mine: &[&str], left_out: &mut Vec<String>) -> Option<Value> {
    let secret = |s: &str| {
        has_key(s) || in_address(s) || mine.iter().any(|m| !m.is_empty() && s.contains(m))
    };
    match v {
        Value::Object(m) => {
            let mut out = Map::new();
            for (k, v) in m {
                let at = format!("{at}.{k}");
                if secret_var(k) {
                    left_out.push(at);
                } else if let Some(v) = harmless(v, &at, mine, left_out) {
                    out.insert(k.clone(), v);
                }
            }
            Some(out.into())
        }
        Value::Array(a) => Some(
            a.iter()
                .filter_map(|v| harmless(v, at, mine, left_out))
                .collect(),
        ),
        Value::String(s) if secret(s) => {
            left_out.push(at.into());
            None
        }
        v => Some(v.clone()),
    }
}

/// A new entry for a VM's file.
pub struct Add {
    pub id: String,
    pub provider: String,
    pub value: Value,
    pub row: Option<Row>,
    /// An earlier login this one replaces if the VM still has it: its id and stand-in.
    pub instead_of: Option<(String, String)>,
}

/// The VM's file with `adds` in it, `None` when nothing changes. What is there already, from
/// a login inside or an earlier start, stays.
pub fn merge(
    agent: Agent,
    now: Option<&str>,
    adds: &[Add],
    active: Option<&str>,
) -> Option<String> {
    let there: Option<Value> = now.and_then(|t| serde_json::from_str(t).ok());
    if now.is_some_and(|t| !t.trim().is_empty()) && !there.as_ref().is_some_and(Value::is_object) {
        // Not ours to repair.
        return None;
    }
    let replaces = |old: Option<&Value>, a: &Add| match old {
        None | Some(Value::Null) => true,
        Some(old) => a
            .instead_of
            .as_ref()
            .is_some_and(|(_, s)| old.to_string().contains(s.as_str())),
    };
    let fresh = there.is_none();
    let mut v = there.unwrap_or_else(|| json!({}));
    let mut changed = false;
    if agent == Agent::Codex {
        let a = adds.first()?;
        let old = (!fresh).then_some(&v);
        return replaces(old, a).then(|| serde_json::to_string_pretty(&a.value).unwrap());
    }
    if agent == Agent::Mu {
        if fresh {
            v = json!({"version": 1});
        }
        if !v["providers"].is_object() {
            v["providers"] = json!({});
        }
    }
    for a in adds {
        let group = if agent == Agent::Mu {
            &mut v["providers"]
        } else {
            &mut v
        };
        if replaces(group.get(&a.id), a) {
            group[&a.id] = a.value.clone();
            changed = true;
        }
    }
    if let (true, Agent::Mu, Some(p)) = (fresh, agent, active)
        && v["providers"].get(p).is_some()
    {
        v["activeProvider"] = p.into();
    }
    changed.then(|| serde_json::to_string_pretty(&v).unwrap() + "\n")
}

/// What becomes of an agent's login file in a VM.
#[derive(Debug, PartialEq, Eq)]
pub enum File {
    Keep,
    Write(String),
    Remove,
}

/// [`merge`], after the stand-ins of the VM a template was made of are out of the file: pocket
/// knows them only for that VM, so its agents could not log in with them here.
pub fn update(
    agent: Agent,
    now: Option<&str>,
    stale: &[Given],
    adds: &[Add],
    active: Option<&str>,
) -> File {
    let again = |id: &str| adds.iter().any(|a| a.id == id);
    match now.and_then(|t| without(agent, t, stale, again)) {
        None => merge(agent, now, adds, active).map_or(File::Keep, File::Write),
        Some(None) => merge(agent, None, adds, active).map_or(File::Remove, File::Write),
        Some(Some(rest)) => File::Write(merge(agent, Some(&rest), adds, active).unwrap_or(rest)),
    }
}

/// The file without `stale`: `None` when it has none of them, `Some(None)` when nothing else
/// was in it. `again`: whether a login of this name comes back right away.
fn without(
    agent: Agent,
    text: &str,
    stale: &[Given],
    again: impl Fn(&str) -> bool,
) -> Option<Option<String>> {
    let theirs = |v: &Value| {
        let t = v.to_string();
        stale.iter().any(|g| g.is_in(&t))
    };
    let mut v: Value = serde_json::from_str(text).ok()?;
    if agent == Agent::Codex {
        return theirs(&v).then_some(None);
    }
    let group = match agent {
        Agent::Mu => v.get_mut("providers")?,
        _ => &mut v,
    };
    let group = group.as_object_mut()?;
    let before = group.len();
    group.retain(|_, e| !theirs(e));
    if group.len() == before {
        return None;
    }
    let empty = group.is_empty();
    let left: Vec<String> = group.keys().cloned().collect();
    if agent == Agent::Mu {
        let active = v["activeProvider"].as_str().unwrap_or("").to_string();
        let all = v.as_object_mut()?;
        if !left.contains(&active) && !again(&active) {
            all.remove("activeProvider");
        }
        let only_logins = |k: &String| ["version", "activeProvider", "providers"].contains(&&**k);
        if !empty || !all.keys().all(only_logins) {
            return Some(Some(serde_json::to_string_pretty(&v).unwrap() + "\n"));
        }
        return Some(None);
    }
    Some((!empty).then(|| serde_json::to_string_pretty(&v).unwrap() + "\n"))
}

/// SQL for the `sqlite3` program in the VM. Every value is written in hex: labels and ids come
/// from the user's own database, but nothing in them may end a string.
pub fn opencode_sql(stale: &[Given], adds: &[Add], now_ms: u64) -> String {
    let text = |s: &str| format!("CAST(X'{}' AS TEXT)", crate::daemon::hex(s.as_bytes()));
    let opt = |s: &Option<String>| s.as_deref().map_or("NULL".into(), text);
    let mut sql = String::from(".bail on\n.timeout 10000\nBEGIN IMMEDIATE;\n");
    let mut delete = |id: &str, stand_in: &str| {
        sql.push_str(&format!(
            "DELETE FROM credential WHERE id = {} AND instr(value, {}) > 0;\n",
            text(id),
            text(stand_in)
        ));
    };
    for g in stale.iter().filter(|g| !g.stand_in.is_empty()) {
        delete(&g.id, &g.stand_in);
    }
    for (id, old) in adds.iter().filter_map(|a| a.instead_of.as_ref()) {
        delete(id, old);
    }
    for a in adds {
        let Some(r) = &a.row else { continue };
        let integration = text(&a.provider);
        // At most one login per service is the active one.
        let active = if r.active {
            format!(
                "NOT EXISTS (SELECT 1 FROM credential WHERE integration_id = {integration} AND active = 1)"
            )
        } else {
            "0".into()
        };
        sql.push_str(&format!(
            "INSERT OR IGNORE INTO credential (id, integration_id, label, value, connector_id, \
             method_id, active, time_created, time_updated) SELECT {}, {integration}, {}, {}, {}, \
             {}, {active}, {now_ms}, {now_ms};\n",
            text(&a.id),
            text(&r.label),
            text(&a.value.to_string()),
            opt(&r.connector),
            opt(&r.method),
        ));
    }
    sql.push_str("COMMIT;\n");
    sql
}
