//! Renewing a ChatGPT login for its owner on the host.

use std::io::Write as _;
use std::os::unix::fs::OpenOptionsExt as _;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use serde_json::Value;

use super::{Account, Agent, Endpoint, Login, Logins, Secret, hash, lock, with_suffix};
use crate::daemon::{hex, now_ms, random_bytes};
use crate::inject::{CODEX_TOKEN_HOST, Net, rfc3339};

/// How long another program may keep an agent's login file locked, its own renewal included.
const LOCK_WAIT: Duration = Duration::from_secs(45);
/// A login someone else just renewed is used as it is if it lasts at least this long.
const STILL_GOOD_MS: u64 = 60_000;

/// After a failure the service is left alone this long, unless the login is another one. A
/// network that was not up yet when a laptop woke must not cost much.
const ASK_AGAIN: Duration = Duration::from_secs(3);
const ASK_AGAIN_OVER: Duration = Duration::from_secs(30);
/// Codex saves a login within this time after the service gave it one.
const CODEX_SAVES: Duration = Duration::from_secs(match cfg!(test) {
    true => 1,
    false => 5,
});
/// How long a renewed login is tried to be saved: the old one is worth nothing any more.
const SAVE_FOR: Duration = Duration::from_secs(60);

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

fn find(logins: &Logins, agent: Agent, id: &str) -> Result<Login, Failed> {
    let found = logins.read(agent).map_err(now)?;
    found
        .logins
        .into_iter()
        .find(|x| x.id == id)
        .ok_or_else(|| over("the login is gone from the host"))
}

async fn locked(
    logins: Arc<Logins>,
    net: Arc<dyn TokenService>,
    agent: Agent,
    id: &str,
    seen: &str,
) -> Result<Account, Failed> {
    let _turn = match agent {
        Agent::Codex => Some(logins.codex.lock().await),
        _ => None,
    };
    let (l, i, seen) = (logins.clone(), id.to_string(), seen.to_string());
    let (held, login, ready) = blocking(move || {
        let held = l.lock(agent, &i).map_err(now)?;
        let login = find(&l, agent, &i)?;
        let Secret::Account(a) = &login.secret else {
            return Err(over("the login on the host is a key now"));
        };
        let key = (agent, i.clone());
        let pending = l.pending.lock().unwrap().get(&key).cloned();
        if let Some((old, new)) = pending {
            if old == **a {
                let ready = l.prepare(&login).map_err(now)?;
                let saved = l.save(&login, &new, ready, true).map_err(now)?;
                l.pending.lock().unwrap().remove(&key);
                l.forget(agent);
                if matches!(saved, Saved::Ours) {
                    return Ok((
                        Some(held),
                        Login {
                            secret: Secret::Account(Box::new(new)),
                            ..login
                        },
                        None,
                    ));
                }
                let current = find(&l, agent, &i)?;
                if !matches!(current.secret, Secret::Account(_)) {
                    return Err(over("the login on the host is a key now"));
                }
                return Ok((Some(held), current, None));
            }
            l.pending.lock().unwrap().remove(&key);
        }
        let done = a.access != seen && a.valid_for(STILL_GOOD_MS);
        // Checked before the old token is used up.
        let ready = if done {
            None
        } else {
            l.failed_lately(agent, &i, a)?;
            Some(l.prepare(&login).map_err(now)?)
        };
        // Codex takes its lock only to write, and gives up on it after 5 s: holding it during
        // the request would not keep Codex from renewing, only from saving what it got.
        let held = (agent != Agent::Codex).then_some(held);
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
    let _held = crate::finish::first().map_err(|e| now(e.message))?;
    let r = match net.renew(old).await {
        Ok(r) => r,
        Err(why) => {
            if let (Agent::Codex, Failed::Over(_)) = (agent, &why)
                && let Some(theirs) = renewed_by_codex(&logins, id, old).await
            {
                logins.forget(agent);
                return Ok(theirs);
            }
            logins.note_failure(agent, id, old, &why);
            return Err(why);
        }
    };
    let mut new = (**old).clone();
    new.expires_ms = r
        .expires_in_s
        .map(|s| now_ms().saturating_add(s.saturating_mul(1000)));
    new.access = r.access;
    new.refresh = r.refresh.unwrap_or(new.refresh);
    new.id_token = r.id_token.or(new.id_token);
    new.scope = r.scope.or(new.scope);
    let previous = (**old).clone();
    let (l, n) = (logins.clone(), new.clone());
    let saved = blocking(move || {
        let r = match l.save(&login, &n, ready, held.is_some()) {
            Ok(r) => r,
            Err(e) => {
                l.pending
                    .lock()
                    .unwrap()
                    .insert((agent, login.id.clone()), (previous, n));
                return Err(now(format!(
                    "renewed login is in memory, will retry saving: {e}"
                )));
            }
        };
        l.forget(agent);
        let at = std::time::Instant::now();
        let mut done = l.renewed.lock().unwrap_or_else(|e| e.into_inner());
        done.insert((agent, login.id.clone()), at);
        drop(done);
        drop(held);
        match r {
            Saved::Ours => Ok(n),
            Saved::Theirs => match find(&l, agent, &login.id)?.secret {
                Secret::Account(a) => Ok(*a),
                Secret::Key(_) => Err(over("the login on the host is a key now")),
            },
        }
    })
    .await?;
    tracing::info!("{}: ChatGPT login {id} renewed on the host", agent.label());
    Ok(saved)
}

/// The login Codex on the host saved after it used the renewal token first.
async fn renewed_by_codex(logins: &Arc<Logins>, id: &str, old: &Account) -> Option<Account> {
    let end = tokio::time::Instant::now() + CODEX_SAVES;
    loop {
        let (l, i) = (logins.clone(), id.to_string());
        // A file that is being written right now cannot be read; the next look will do.
        let login = blocking(move || find(&l, Agent::Codex, &i)).await.ok();
        if let Some(Secret::Account(a)) = login.map(|l| l.secret)
            && a.refresh != old.refresh
            && a.valid_for(STILL_GOOD_MS)
        {
            return Some(*a);
        }
        if tokio::time::Instant::now() >= end {
            return None;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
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
        return Err(refusal(r.status, &r.body));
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

/// What an answer other than 200 means. Only the service's own word ends a login: a proxy, an
/// outage or a request it did not like must not log anyone out.
pub(super) fn refusal(status: u16, body: &[u8]) -> Failed {
    // As Codex reads it (`classify_refresh_token_failure`).
    const ENDED: [&str; 4] = [
        "invalid_grant",
        "refresh_token_expired",
        "refresh_token_reused",
        "refresh_token_invalidated",
    ];
    let v: Value = serde_json::from_slice(body).unwrap_or_default();
    let code = [&v["error"], &v["error"]["code"], &v["code"]]
        .iter()
        .find_map(|c| c.as_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    // Nothing else of the body: it can echo the token.
    match ENDED.iter().find(|c| **c == code) {
        Some(c) if [400, 401].contains(&status) => {
            over(format!("{CODEX_TOKEN_HOST} answered {status}, {c}"))
        }
        _ => now(format!("{CODEX_TOKEN_HOST} answered {status}")),
    }
}

/// A place for the new login that is known to be writable.
pub(super) enum Ready {
    File {
        path: PathBuf,
        tmp: Tmp,
    },
    Database {
        path: PathBuf,
        /// Space on the disk that is given back just before it is needed.
        room: Option<Tmp>,
    },
}

#[derive(Debug, PartialEq, Eq)]
pub(super) enum Saved {
    Ours,
    /// The host has another login by now, which stays.
    Theirs,
}

/// A file next to `path` with `size` bytes that are on the disk.
fn room(path: &Path, size: usize) -> Result<Tmp, String> {
    let tmp = with_suffix(path, &format!(".pocket-{}.tmp", hex(&random_bytes(6))));
    let f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&tmp)
        .map_err(at(&tmp))?;
    let mut tmp = Tmp(tmp, f);
    // A full disk shows here, not after the old token is used up.
    tmp.1
        .write_all(&vec![b' '; size])
        .and_then(|()| tmp.1.sync_all())
        .map_err(at(&tmp.0))?;
    Ok(tmp)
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
            let room = room(&store, 256 * 1024)?;
            return match pocket_store::opencode::check_writable(&store, &l.id) {
                Ok(true) => Ok(Ready::Database {
                    path: store,
                    room: Some(room),
                }),
                Ok(false) => Err("the login is gone from the host".into()),
                Err(e) => Err(format!("{}: {e}", store.display())),
            };
        }
        let path = self.real(l.agent).map_err(at(&store))?;
        let len = std::fs::metadata(&path).map_err(at(&path))?.len();
        let tmp = room(&path, len as usize + 16 * 1024)?;
        Ok(Ready::File { path, tmp })
    }

    /// The failure of a moment ago, if it was about the same renewal token.
    fn failed_lately(&self, agent: Agent, id: &str, a: &Account) -> Result<(), Failed> {
        let all = self.failed.lock().unwrap_or_else(|e| e.into_inner());
        match all.get(&(agent, id.to_string())) {
            Some(f) if f.of == hash(&a.refresh) => {
                let wait = match f.why {
                    Failed::Over(_) => ASK_AGAIN_OVER,
                    Failed::Now(_) => ASK_AGAIN,
                };
                match f.at.elapsed() < wait {
                    true => Err(f.why.clone()),
                    false => Ok(()),
                }
            }
            _ => Ok(()),
        }
    }

    fn note_failure(&self, agent: Agent, id: &str, a: &Account, why: &Failed) {
        let failed = super::LastFailure {
            at: std::time::Instant::now(),
            of: hash(&a.refresh),
            why: why.clone(),
        };
        let mut all = self.failed.lock().unwrap_or_else(|e| e.into_inner());
        all.insert((agent, id.to_string()), failed);
    }

    /// Stores a renewed login, again and again if need be.
    fn save(&self, l: &Login, new: &Account, mut to: Ready, locked: bool) -> Result<Saved, String> {
        let end = std::time::Instant::now() + SAVE_FOR;
        loop {
            let lock = match locked {
                true => Ok(None),
                false => self.lock(l.agent, &l.id).map(Some),
            };
            let r = lock
                .map_err(|e| e.to_string())
                .and_then(|_held| self.store_renewed(l, new, &mut to));
            match r {
                Err(e) if std::time::Instant::now() < end => {
                    tracing::warn!("{}: save the renewed login: {e}", l.agent.label());
                    std::thread::sleep(Duration::from_millis(500));
                }
                r => return r,
            }
        }
    }

    /// One try, with the agent's lock held.
    pub(super) fn store_renewed(
        &self,
        l: &Login,
        new: &Account,
        to: &mut Ready,
    ) -> Result<Saved, String> {
        match to {
            Ready::Database { path, room } => {
                drop(room.take());
                let there = pocket_store::opencode::credentials(path).map_err(|e| e.to_string())?;
                let Some(old) = there.into_iter().find(|c| c.id == l.id) else {
                    return Ok(Saved::Theirs);
                };
                let mut v: Value = serde_json::from_str(&old.value).unwrap_or_default();
                if !same_login(&v, l) {
                    return Ok(Saved::Theirs);
                }
                put(&mut v, l.agent, &l.id, new);
                let v = v.to_string();
                match pocket_store::opencode::replace_credential(
                    path,
                    &l.id,
                    &old.value,
                    &v,
                    now_ms(),
                ) {
                    Ok(true) => Ok(Saved::Ours),
                    Ok(false) => Err("the login changed meanwhile".into()),
                    Err(e) => Err(e.to_string()),
                }
            }
            Ready::File { path, tmp } => {
                // Read again: other entries may have changed since.
                let text = std::fs::read_to_string(&*path).map_err(at(path))?;
                let mut v: Value = serde_json::from_str(&text)
                    .map_err(|_| format!("{} is not valid JSON", path.display()))?;
                let entry = match l.agent {
                    Agent::Mu => v.get_mut("providers").and_then(|p| p.get_mut(&l.id)),
                    Agent::Pi => v.get_mut(&l.id),
                    _ => Some(&mut v),
                };
                let Some(entry) = entry.filter(|e| same_login(e, l)) else {
                    return Ok(Saved::Theirs);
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
                    .and_then(|()| std::fs::rename(&tmp.0, &*path))
                    .map_err(at(path))?;
                Ok(Saved::Ours)
            }
        }
    }
}

/// Whether the host's entry still has the renewal token that was used.
fn same_login(entry: &Value, l: &Login) -> bool {
    let token = |v: &Value| match l.agent {
        Agent::Mu => v["refreshToken"].as_str().map(String::from),
        Agent::Codex => v["tokens"]["refresh_token"].as_str().map(String::from),
        Agent::Pi | Agent::OpenCode => v["refresh"].as_str().map(String::from),
    };
    token(entry).is_some_and(|t| Some(t) == token(&l.raw))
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
            e["expiresAt"] = new.expires_or_soon_ms().into();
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
            e["expires"] = new.expires_or_soon_ms().saturating_sub(margin).into();
            if let (Some(s), true) = (&new.scope, e["scopes"].is_array()) {
                e["scopes"] = s.split_whitespace().collect::<Vec<_>>().into();
            }
        }
        Agent::OpenCode => {
            e["access"] = new.access.clone().into();
            e["refresh"] = new.refresh.clone().into();
            e["expires"] = new.expires_or_soon_ms().into();
        }
    }
}
