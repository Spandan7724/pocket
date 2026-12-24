//! Renewing a ChatGPT login for its owner on the host.

use std::io::Write as _;
use std::os::unix::fs::OpenOptionsExt as _;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use serde_json::Value;

use super::{Account, Agent, Endpoint, Login, Logins, Secret, lock, with_suffix};
use crate::daemon::{hex, now_ms, random_bytes};
use crate::inject::{CODEX_TOKEN_HOST, Net, rfc3339};

/// How long another program may keep an agent's login file locked, its own renewal included.
const LOCK_WAIT: Duration = Duration::from_secs(45);
/// A login someone else just renewed is used as it is if it lasts at least this long.
const STILL_GOOD_MS: u64 = 60_000;

/// Why a login could not be renewed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Failed {
    /// The user has to log in on the host again.
    Over(String),
    /// Another try may work.
    Now(String),
}

impl std::fmt::Display for Failed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let (Failed::Over(s) | Failed::Now(s)) = self;
        f.write_str(s)
    }
}

fn now(e: impl std::fmt::Display) -> Failed {
    Failed::Now(e.to_string())
}

fn over(e: impl std::fmt::Display) -> Failed {
    Failed::Over(e.to_string())
}

/// What the token service answered.
#[derive(Default)]
pub struct Renewed {
    pub(super) access: String,
    pub(super) refresh: Option<String>,
    pub(super) id_token: Option<String>,
    pub(super) expires_in_s: Option<u64>,
    pub(super) scope: Option<String>,
}

pub type Answer<'a> = Pin<Box<dyn Future<Output = Result<Renewed, Failed>> + Send + 'a>>;

pub trait TokenService: Send + Sync {
    fn renew<'a>(&'a self, a: &'a Account) -> Answer<'a>;
}

impl TokenService for Net {
    fn renew<'a>(&'a self, a: &'a Account) -> Answer<'a> {
        Box::pin(ask(self, a))
    }
}

/// Renews login `id` unless its access token is no longer `seen`, and stores it where the
/// agent keeps it. Finishes also when the caller goes away: a renewal token works once.
pub async fn renew(
    logins: Arc<Logins>,
    net: Arc<dyn TokenService>,
    agent: Agent,
    id: String,
    seen: String,
) -> Result<Account, Failed> {
    tokio::spawn(async move { locked(logins, net, agent, &id, &seen).await })
        .await
        .map_err(now)?
}

async fn blocking<T: Send + 'static>(
    f: impl FnOnce() -> Result<T, Failed> + Send + 'static,
) -> Result<T, Failed> {
    tokio::task::spawn_blocking(f).await.map_err(now)?
}

async fn locked(
    logins: Arc<Logins>,
    net: Arc<dyn TokenService>,
    agent: Agent,
    id: &str,
    seen: &str,
) -> Result<Account, Failed> {
    let (l, i, seen) = (logins.clone(), id.to_string(), seen.to_string());
    let (held, login, ready) = blocking(move || {
        let held = l.lock(agent, &i).map_err(now)?;
        let found = l.read(agent).map_err(now)?;
        let login = found
            .logins
            .into_iter()
            .find(|x| x.id == i)
            .ok_or_else(|| over("the login is gone from the host"))?;
        let Secret::Account(a) = &login.secret else {
            return Err(over("the login on the host is a key now"));
        };
        let done = a.access != seen && a.valid_for(STILL_GOOD_MS);
        // Checked before the old token is used up.
        let ready = if done {
            None
        } else {
            Some(l.prepare(&login).map_err(now)?)
        };
        Ok((held, login, ready))
    })
    .await?;
    let Secret::Account(old) = &login.secret else {
        unreachable!("checked above")
    };
    let Some(ready) = ready else {
        logins.forget(agent);
        return Ok((**old).clone());
    };
    let r = net.renew(old).await?;
    let mut new = (**old).clone();
    new.access = r.access;
    new.refresh = r.refresh.unwrap_or(new.refresh);
    new.id_token = r.id_token.or(new.id_token);
    new.scope = r.scope.or(new.scope);
    if let Some(s) = r.expires_in_s {
        new.expires_ms = now_ms() + s.saturating_mul(1000);
    } else if let Some(s) = crate::inject::jwt_exp(&new.access) {
        new.expires_ms = s * 1000;
    }
    let (l, n) = (logins.clone(), new.clone());
    blocking(move || {
        let r = l.store_renewed(&login, &n, ready).map_err(over);
        l.forget(agent);
        let at = std::time::Instant::now();
        let mut done = l.renewed.lock().unwrap_or_else(|e| e.into_inner());
        done.insert((agent, login.id.clone()), at);
        drop(done);
        drop(held);
        r
    })
    .await
    .map_err(|e| over(format!("renewed, but not saved: {e}")))?;
    tracing::info!("{}: ChatGPT login {id} renewed on the host", agent.label());
    Ok(new)
}

fn form(pairs: &[(&str, &str)]) -> String {
    let enc = |s: &str| {
        s.bytes().fold(String::new(), |mut o, b| {
            if b.is_ascii_alphanumeric() || b"-._~".contains(&b) {
                o.push(b as char);
            } else {
                o.push_str(&format!("%{b:02X}"));
            }
            o
        })
    };
    pairs
        .iter()
        .map(|(k, v)| format!("{k}={}", enc(v)))
        .collect::<Vec<_>>()
        .join("&")
}

async fn ask(net: &Net, a: &Account) -> Result<Renewed, Failed> {
    let (kind, body) = match a.endpoint {
        Endpoint::Codex => (
            "application/json",
            serde_json::json!({
                "client_id": a.client_id,
                "grant_type": "refresh_token",
                "refresh_token": a.refresh,
            })
            .to_string(),
        ),
        Endpoint::Sharing => (
            "application/x-www-form-urlencoded",
            form(&[
                ("grant_type", "refresh_token"),
                ("client_id", &a.client_id),
                ("refresh_token", &a.refresh),
                ("resource", "https://api.openai.com/v1"),
            ]),
        ),
    };
    let r = pocket_net::client::request(
        &*net.resolver,
        &*net.connector,
        net.tls.clone(),
        CODEX_TOKEN_HOST,
        "POST",
        a.endpoint.token_path(),
        &[("Content-Type", kind), ("Accept", "application/json")],
        body.as_bytes(),
    )
    .await
    .map_err(|e| now(format!("{CODEX_TOKEN_HOST}: {e}")))?;
    if r.status != 200 {
        // The body can echo the token.
        let why = format!("{CODEX_TOKEN_HOST} answered {}", r.status);
        return Err(if (400..500).contains(&r.status) && r.status != 429 {
            over(why)
        } else {
            now(why)
        });
    }
    let v: Value = serde_json::from_slice(&r.body).map_err(|_| now("the answer is not JSON"))?;
    let take = |k: &str| v[k].as_str().filter(|s| !s.is_empty()).map(String::from);
    Ok(Renewed {
        access: take("access_token").ok_or_else(|| now("the answer has no access token"))?,
        refresh: take("refresh_token"),
        id_token: take("id_token"),
        expires_in_s: v["expires_in"].as_u64(),
        scope: take("scope"),
    })
}

/// A place for the new login that is known to be writable.
pub(super) enum Ready {
    File {
        path: PathBuf,
        tmp: Tmp,
        text: String,
    },
    Database(PathBuf),
}

/// Removed when it was not put in place.
pub(super) struct Tmp(PathBuf, std::fs::File);

impl Drop for Tmp {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

/// OpenCode names its lock files after a SHA-1 of the lock's name.
fn sha1(s: &str) -> String {
    hex(ring::digest::digest(&ring::digest::SHA1_FOR_LEGACY_USE_ONLY, s.as_bytes()).as_ref())
}

fn at(p: &Path) -> impl Fn(std::io::Error) -> String + '_ {
    move |e| format!("{}: {e}", p.display())
}

impl Logins {
    /// The real file: some keep their settings elsewhere, behind a link.
    fn real(&self, a: Agent) -> std::io::Result<PathBuf> {
        std::fs::canonicalize(self.store(a))
    }

    pub(super) fn lock(&self, a: Agent, id: &str) -> std::io::Result<lock::Lock> {
        let next_to = |p: PathBuf| with_suffix(&p, ".lock");
        match a {
            // mu locks the path as it is written, Pi the file a link leads to.
            Agent::Mu => lock::dir(next_to(self.store(a)), lock::Kind::Mu, LOCK_WAIT),
            Agent::Pi => lock::dir(next_to(self.real(a)?), lock::Kind::Pi, LOCK_WAIT),
            Agent::Codex => lock::file(&self.home.join(".codex/auth.lock"), LOCK_WAIT),
            Agent::OpenCode => {
                let name = format!("{}.lock", sha1(&format!("credential-refresh:{id}")));
                let dir = self.state.join("opencode/locks").join(name);
                lock::dir(dir, lock::Kind::OpenCode, LOCK_WAIT)
            }
        }
    }

    pub(super) fn prepare(&self, l: &Login) -> Result<Ready, String> {
        let store = self.store(l.agent);
        if l.agent == Agent::OpenCode {
            return Ok(Ready::Database(store));
        }
        let path = self.real(l.agent).map_err(at(&store))?;
        let text = std::fs::read_to_string(&path).map_err(at(&path))?;
        let tmp = with_suffix(&path, &format!(".pocket-{}.tmp", hex(&random_bytes(6))));
        let f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp)
            .map_err(at(&tmp))?;
        let mut tmp = Tmp(tmp, f);
        // A full disk shows here, not after the old token is used up.
        let room = vec![b' '; text.len() + 16 * 1024];
        tmp.1
            .write_all(&room)
            .and_then(|()| tmp.1.sync_all())
            .map_err(at(&tmp.0))?;
        Ok(Ready::File { path, tmp, text })
    }

    pub(super) fn store_renewed(
        &self,
        l: &Login,
        new: &Account,
        ready: Ready,
    ) -> Result<(), String> {
        match ready {
            Ready::Database(db) => {
                let old = serde_json::to_string(&l.raw).unwrap();
                let mut v = l.raw.clone();
                put(&mut v, l.agent, &l.id, new);
                let new = serde_json::to_string(&v).unwrap();
                // The stored text may be formatted differently from ours.
                let old = pocket_store::opencode::credentials(&db)
                    .ok()
                    .and_then(|r| r.into_iter().find(|c| c.id == l.id))
                    .filter(|c| {
                        serde_json::from_str::<Value>(&c.value).ok().as_ref() == Some(&l.raw)
                    })
                    .map_or(old, |c| c.value);
                match pocket_store::opencode::replace_credential(&db, &l.id, &old, &new, now_ms()) {
                    Ok(true) => Ok(()),
                    Ok(false) => Err("the login changed meanwhile".into()),
                    Err(e) => Err(e.to_string()),
                }
            }
            Ready::File {
                path,
                mut tmp,
                text,
            } => {
                let mut v: Value =
                    serde_json::from_str(&text).map_err(|_| "the file changed meanwhile")?;
                let entry = match l.agent {
                    Agent::Mu => &mut v["providers"][&l.id],
                    Agent::Pi => &mut v[&l.id],
                    _ => &mut v,
                };
                put(entry, l.agent, &l.id, new);
                let mut out = serde_json::to_string_pretty(&v).unwrap();
                if text.ends_with('\n') {
                    out.push('\n');
                }
                use std::io::Seek as _;
                tmp.1
                    .rewind()
                    .and_then(|()| tmp.1.write_all(out.as_bytes()))
                    .and_then(|()| tmp.1.set_len(out.len() as u64))
                    .and_then(|()| tmp.1.sync_all())
                    .and_then(|()| std::fs::rename(&tmp.0, &path))
                    .map_err(at(&path))
            }
        }
    }
}

/// Pi stores the end of its own kind of ChatGPT login this much early.
const PI_MARGIN_MS: u64 = 3 * 60_000;

fn put(e: &mut Value, a: Agent, id: &str, new: &Account) {
    match a {
        Agent::Mu => {
            e["accessToken"] = new.access.clone().into();
            e["refreshToken"] = new.refresh.clone().into();
            if let Some(t) = &new.id_token {
                e["idToken"] = t.clone().into();
            }
            e["expiresAt"] = new.expires_ms().into();
        }
        Agent::Codex => {
            let t = &mut e["tokens"];
            t["access_token"] = new.access.clone().into();
            t["refresh_token"] = new.refresh.clone().into();
            if let Some(i) = &new.id_token {
                t["id_token"] = i.clone().into();
            }
            e["last_refresh"] = rfc3339(now_ms() / 1000).into();
        }
        Agent::Pi => {
            e["access"] = new.access.clone().into();
            e["refresh"] = new.refresh.clone().into();
            let margin = if id == "openai" { PI_MARGIN_MS } else { 0 };
            e["expires"] = new.expires_ms().saturating_sub(margin).into();
            if let (Some(s), true) = (&new.scope, e["scopes"].is_array()) {
                e["scopes"] = s.split_whitespace().collect::<Vec<_>>().into();
            }
        }
        Agent::OpenCode => {
            e["access"] = new.access.clone().into();
            e["refresh"] = new.refresh.clone().into();
            e["expires"] = new.expires_ms().into();
        }
    }
}
