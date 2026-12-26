//! Logins the agents keep on the host (V31, V32): read from their own files when needed, so a
//! new login counts at once, and renewed in place under the agent's own lock.

mod deliver;
mod given;
mod hosts;
mod lock;
mod read;
mod renew;

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

pub use deliver::deliver;
#[cfg(test)]
use given::merge;
pub use given::{Add, File, Given, hash, opencode_sql, update};
pub use read::jsonc;
pub use renew::{Failed, TokenService, renew};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Agent {
    Mu,
    Codex,
    OpenCode,
    Pi,
}

pub const AGENTS: [Agent; 4] = [Agent::Mu, Agent::Codex, Agent::OpenCode, Agent::Pi];

impl Agent {
    pub fn name(self) -> &'static str {
        match self {
            Agent::Mu => "mu",
            Agent::Codex => "codex",
            Agent::OpenCode => "opencode",
            Agent::Pi => "pi",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Agent::Mu => "mu",
            Agent::Codex => "Codex",
            Agent::OpenCode => "OpenCode",
            Agent::Pi => "Pi",
        }
    }

    pub fn named(name: &str) -> Option<Agent> {
        AGENTS.into_iter().find(|a| a.name() == name)
    }
}

/// Which of OpenAI's two token services a ChatGPT login belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Endpoint {
    /// Codex's: JSON.
    Codex,
    /// "Sign in with ChatGPT" for other programs: a form, with a client id per sign-in.
    Sharing,
}

impl Endpoint {
    pub fn token_path(self) -> &'static str {
        match self {
            Endpoint::Codex => "/oauth/token",
            Endpoint::Sharing => "/api/accounts/oauth/token",
        }
    }
}

/// An agent that is told this much asks for another token in time.
const UNKNOWN_LASTS_MS: u64 = 3600 * 1000;

#[derive(Clone, PartialEq, Eq)]
pub struct Account {
    pub access: String,
    pub refresh: String,
    pub id_token: Option<String>,
    /// What the file says, if it does.
    pub expires_ms: Option<u64>,
    pub account_id: Option<String>,
    pub client_id: String,
    pub endpoint: Endpoint,
    pub scope: Option<String>,
}

impl Account {
    /// `None`: nothing says when it ends.
    pub fn expires_ms(&self) -> Option<u64> {
        crate::inject::jwt_exp(&self.access)
            .map(|s| s.saturating_mul(1000))
            .or(self.expires_ms)
    }

    /// For files and answers that have to name a time.
    pub fn expires_or_soon_ms(&self) -> u64 {
        self.expires_ms()
            .unwrap_or_else(|| crate::daemon::now_ms() + UNKNOWN_LASTS_MS)
    }

    /// A login that does not say when it ends is good until its provider refuses it.
    pub fn valid_for(&self, ms: u64) -> bool {
        self.expires_ms()
            .is_none_or(|t| t > crate::daemon::now_ms().saturating_add(ms))
    }
}

#[derive(Clone, PartialEq, Eq)]
pub enum Secret {
    Key(String),
    Account(Box<Account>),
}

/// One login. Has no `Debug`: it holds the real values.
#[derive(Clone)]
pub struct Login {
    pub agent: Agent,
    /// The entry's name in the agent's file (a row id for OpenCode).
    pub id: String,
    pub provider: String,
    pub secret: Secret,
    /// Where it may be sent.
    pub hosts: Vec<String>,
    /// The entry as the agent wrote it.
    pub raw: serde_json::Value,
    /// OpenCode's other columns.
    pub row: Option<Row>,
}

#[derive(Clone)]
pub struct Row {
    pub label: String,
    pub connector: Option<String>,
    pub method: Option<String>,
    pub active: bool,
}

/// A login pocket found but cannot keep outside a VM.
#[derive(Clone)]
pub struct Refused {
    pub agent: Agent,
    pub id: String,
    pub provider: String,
    pub why: String,
    /// Whether copying the entry into a VM would make it work there.
    pub copyable: bool,
    pub raw: serde_json::Value,
    pub row: Option<Row>,
}

#[derive(Clone, Default)]
pub struct Found {
    pub logins: Vec<Login>,
    pub refused: Vec<Refused>,
    /// mu's `activeProvider`.
    pub active: Option<String>,
}

/// Changes whenever one of the files does.
type Stamp = Vec<Option<(u128, u64, u64)>>;

struct Cached {
    /// The files `found` was read from.
    of: Stamp,
    found: Arc<Found>,
    /// Files that could not be read, named in the log once.
    failed: Option<Stamp>,
}

/// A renewal that did not work.
struct LastFailure {
    at: Instant,
    /// Hash of the renewal token.
    of: String,
    why: Failed,
}

pub struct Logins {
    pub home: PathBuf,
    data: PathBuf,
    state: PathBuf,
    config: PathBuf,
    /// Whether `pocket config` decides which agents' logins may be used.
    ask_config: bool,
    cache: Mutex<HashMap<Agent, Cached>>,
    /// When pocketd last renewed a login: a VM cannot make it renew all the time.
    renewed: Mutex<HashMap<(Agent, String), Instant>>,
    // A successful rotation can exhaust the old refresh token before the write succeeds.
    pending: Mutex<HashMap<(Agent, String), (Account, Account)>>,
    failed: Mutex<HashMap<(Agent, String), LastFailure>>,
    /// Codex's lock does not cover a renewal, so pocketd's own ones take turns here.
    codex: tokio::sync::Mutex<()>,
}

fn stamp(files: &[PathBuf]) -> Stamp {
    use std::os::unix::fs::MetadataExt;
    files
        .iter()
        .map(|p| {
            let m = std::fs::metadata(p).ok()?;
            let t = m.modified().ok()?.duration_since(UNIX_EPOCH).ok()?;
            Some((t.as_nanos(), m.len(), m.ino()))
        })
        .collect()
}

impl Logins {
    pub fn new() -> Logins {
        let home = crate::provision::home();
        let dir = |var: &str, rel: &str| {
            std::env::var_os(var)
                .filter(|v| !v.is_empty())
                .map(PathBuf::from)
                .unwrap_or_else(|| home.join(rel))
        };
        Logins {
            data: dir("XDG_DATA_HOME", ".local/share"),
            state: dir("XDG_STATE_HOME", ".local/state"),
            config: dir("XDG_CONFIG_HOME", ".config"),
            home,
            ask_config: true,
            cache: Default::default(),
            renewed: Default::default(),
            pending: Default::default(),
            failed: Default::default(),
            codex: Default::default(),
        }
    }

    #[cfg(test)]
    pub fn at(home: &Path) -> Logins {
        Logins {
            data: home.join(".local/share"),
            state: home.join(".local/state"),
            config: home.join(".config"),
            home: home.to_path_buf(),
            ask_config: false,
            cache: Default::default(),
            renewed: Default::default(),
            pending: Default::default(),
            failed: Default::default(),
            codex: Default::default(),
        }
    }

    /// The file or database an agent keeps its logins in.
    fn store(&self, a: Agent) -> PathBuf {
        match a {
            Agent::Mu => self.home.join(".mu/auth.json"),
            Agent::Codex => self.home.join(".codex/auth.json"),
            Agent::OpenCode => self.data.join("opencode/opencode.db"),
            Agent::Pi => self.home.join(".pi/agent/auth.json"),
        }
    }

    /// The agent's settings that can give a provider another address.
    fn settings(&self, a: Agent) -> Vec<PathBuf> {
        match a {
            Agent::Mu => vec![],
            Agent::Codex => vec![self.home.join(".codex/config.toml")],
            Agent::OpenCode => ["opencode.json", "opencode.jsonc", "config.json"]
                .iter()
                .map(|f| self.config.join("opencode").join(f))
                .collect(),
            Agent::Pi => vec![self.home.join(".pi/agent/models.json")],
        }
    }

    fn watched(&self, a: Agent) -> Vec<PathBuf> {
        let store = self.store(a);
        let mut v = self.settings(a);
        if a == Agent::OpenCode {
            v.push(with_suffix(&store, "-wal"));
        }
        v.push(store);
        v
    }

    /// The agent's logins now. While a file cannot be read, those it had when it last could;
    /// the next call tries again.
    pub fn of(&self, a: Agent) -> Arc<Found> {
        let now = stamp(&self.watched(a));
        let mut all = self.cache.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(c) = all.get(&a).filter(|c| c.of == now) {
            return c.found.clone();
        }
        match self.read(a) {
            Ok(found) => {
                let found = Arc::new(found);
                let c = Cached {
                    of: now,
                    found: found.clone(),
                    failed: None,
                };
                all.insert(a, c);
                found
            }
            Err(e) => {
                let c = all.entry(a).or_insert_with(|| Cached {
                    of: vec![],
                    found: Default::default(),
                    failed: None,
                });
                if c.failed.as_ref() != Some(&now) {
                    tracing::warn!("logins of {}: {e}", a.label());
                    c.failed = Some(now);
                }
                c.found.clone()
            }
        }
    }

    /// The login for a request of a VM, looked up each time: a login switched off in
    /// `pocket config` is out of reach at once, also for VMs that run.
    pub fn login(&self, a: Agent, id: &str) -> Option<Login> {
        if self.ask_config && !crate::config::login_choice().is_ok_and(|c| c.agents.contains(&a)) {
            return None;
        }
        self.of(a).logins.iter().find(|l| l.id == id).cloned()
    }

    /// Whether a login was renewed less than `d` ago, by pocketd or (from the token) anyone.
    pub fn renewed_within(&self, a: Agent, id: &str, access: &str, d: Duration) -> bool {
        let issued = crate::inject::jwt_claims(access).and_then(|c| c.get("iat")?.as_u64());
        issued.is_some_and(|t| crate::daemon::now_ms() / 1000 < t.saturating_add(d.as_secs()))
            || self
                .renewed
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .get(&(a, id.to_string()))
                .is_some_and(|t| t.elapsed() < d)
    }

    fn forget(&self, a: Agent) {
        let mut all = self.cache.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(c) = all.get_mut(&a) {
            c.of = vec![];
        }
    }
}

fn with_suffix(p: &Path, s: &str) -> PathBuf {
    let mut o = p.as_os_str().to_os_string();
    o.push(s);
    o.into()
}

#[cfg(test)]
mod tests;
