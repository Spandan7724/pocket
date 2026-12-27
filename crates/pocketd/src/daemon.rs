//! Pocket supervisor: owns the state machine (CONTRACTS.md §4). Every state change goes
//! through here and emits an event.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use pocket_net::policy::DEFAULT_PROFILE;
use pocket_proto::guest::{GuestEvent, HostReq, PtySize, RNG_SEED_LEN, Reply, SessionInfo};
use pocket_proto::rpc::{
    ErrorCode, Event, NewPocket, PocketInfo, PocketKind, PocketState, RpcError,
};
use pocket_store::{PocketRecord, Store};
use pocket_vmm::{CgroupSpec, StopMode, VmHandle, VmSpec, VmmBackend};
use tokio::sync::broadcast;
use tokio::task::JoinHandle;

use crate::enter::Terminal;
use crate::guest::GuestConn;
use crate::inject::{InjectedSecret, PocketHooks};
use crate::paths::Paths;
use crate::presets::Layers;
use crate::{inject, net, presets, provision, secrets, workspace};

pub const BOOT_ARGS: &str = "root=/dev/vda ro rootfstype=erofs init=/pocket-init reboot=k \
    panic=-1 8250.nr_uarts=0 i8042.noaux i8042.nomux i8042.dumbkbd quiet rcupdate.rcu_expedited=1";
pub const GUEST_PROXY_PORT: u16 = 3128;
pub const DEFAULT_CPUS: u8 = 2;
pub const DEFAULT_MEMORY_MIB: u32 = 2048;
pub const DEFAULT_DISK_MIB: u64 = 20 << 10;
/// Allowed on top of guest RAM in the cgroup memory limit: the VMM itself plus base-image
/// pages the guest reads through DAX, which are charged to the scope as file memory (an
/// agent like Claude Code maps a few hundred MiB of it).
const VMM_OVERHEAD: u64 = 1 << 30;

pub type R<T> = Result<T, RpcError>;

pub fn err(code: ErrorCode, msg: impl Into<String>) -> RpcError {
    RpcError::new(code, msg)
}

/// A request that crashes gets an answer, too: its client would wait for ever.
pub async fn answered<T: Send + 'static>(
    work: impl Future<Output = R<T>> + Send + 'static,
) -> R<T> {
    tokio::spawn(work).await.unwrap_or_else(|_| {
        Err(err(
            ErrorCode::Internal,
            "a mistake in pocketd ended this request",
        )
        .hint("details are in $XDG_STATE_HOME/pocket/pocketd.log"))
    })
}

/// Tests end pocketd in here.
pub async fn test_hold(var: &str) {
    if !cfg!(debug_assertions) {
        return;
    }
    let v = std::env::var(var).ok();
    if let Some(ms) = v.and_then(|v| pocket_proto::rpc::parse_duration_ms(&v)) {
        tracing::info!("test: waits");
        tokio::time::sleep(Duration::from_millis(ms)).await;
    }
}

/// Tests let days pass with this.
pub fn test_later_ms() -> Option<u64> {
    if !cfg!(debug_assertions) {
        return None;
    }
    static LATER: std::sync::OnceLock<Option<u64>> = std::sync::OnceLock::new();
    *LATER.get_or_init(|| {
        let v = std::env::var("POCKETD_TEST_LATER").ok()?;
        pocket_proto::rpc::parse_duration_ms(&v)
    })
}

pub fn now_ms() -> u64 {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as u64);
    now + test_later_ms().unwrap_or(0)
}

pub fn random_bytes(n: usize) -> Vec<u8> {
    let mut v = vec![0u8; n];
    std::io::Read::read_exact(
        &mut std::fs::File::open("/dev/urandom").expect("/dev/urandom"),
        &mut v,
    )
    .expect("read /dev/urandom");
    v
}

pub fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// `[a-z0-9][a-z0-9-]{0,39}`: also a valid hostname, cgroup unit and session prefix.
pub fn valid_pocket_name(n: &str) -> bool {
    !n.is_empty()
        && n.len() <= 40
        && n.as_bytes()[0].is_ascii_alphanumeric()
        && !n.ends_with('-')
        && n.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

fn sanitize(s: &str) -> String {
    let mut out: String = s
        .to_ascii_lowercase()
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
        .collect();
    while out.contains("--") {
        out = out.replace("--", "-");
    }
    let out = out.trim_matches('-').to_string();
    let mut out: String = out.chars().take(32).collect();
    while out.ends_with('-') {
        out.pop();
    }
    if out.is_empty() { "pocket".into() } else { out }
}

const ADJECTIVES: &[&str] = &[
    "brave", "calm", "eager", "fancy", "gentle", "happy", "jolly", "keen", "lucky", "merry",
    "nimble", "proud", "quiet", "rapid", "shy", "swift", "tidy", "witty", "zesty", "bold",
];
const ANIMALS: &[&str] = &[
    "heron", "lynx", "otter", "falcon", "badger", "panda", "koala", "gecko", "bison", "crane",
    "dingo", "egret", "ferret", "ibis", "jackal", "lemur", "marten", "newt", "okapi", "puffin",
];

pub struct Live {
    pub id: String,
    pub name: String,
    pub vm: VmHandle,
    pub guest: Arc<GuestConn>,
    pub user: Option<String>,
    /// Where the project is inside, and where commands start.
    pub dir: String,
    pub proxy: Arc<pocket_net::proxy::ProxyCtx>,
    pub hooks: Arc<PocketHooks>,
    pub host: crate::host::HostState,
    pub stopping: AtomicBool,
    pub paused: AtomicBool,
    pub tasks: Mutex<Vec<JoinHandle<()>>>,
}

impl Drop for Live {
    fn drop(&mut self) {
        for t in self.tasks.lock().unwrap().drain(..) {
            t.abort();
        }
    }
}

pub struct Daemon {
    pub paths: Paths,
    pub store: Mutex<Store>,
    pub backend: Arc<dyn VmmBackend>,
    pub(crate) live: Mutex<HashMap<String, Arc<Live>>>,
    op_locks: Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>,
    /// Host-side traffic per pocket id (proxy streams, port forwards): idle detection.
    activity: Mutex<HashMap<String, Arc<Activity>>>,
    /// Images are built one at a time: two commands wanting the same one build it once.
    pub builds: presets::Builds,
    pub holds: Arc<presets::Holds>,
    pub pool: crate::pool::Pool,
    pub room: crate::memory::Room,
    pub tracks: crate::lifecycle::Tracks,
    pub config: crate::config::DaemonConfig,
    pub events: broadcast::Sender<(u64, Event)>,
    seq: AtomicU64,
    pub vault: secrets::Vault,
    pub logins: Arc<crate::logins::Logins>,
    pub approvals: Mutex<Vec<crate::host::Pending>>,
    approval_seq: AtomicU64,
    /// Sessions (VM id, name) given to a terminal, for as long as its connection lasts.
    pub handed: Mutex<Vec<(String, String)>>,
    /// VMs that seem to run but are being looked at (`expiry.rs`) or put to sleep, by id. Their
    /// lock is held meanwhile, and whoever wants one waits for it.
    pub reserved: Mutex<std::collections::HashSet<String>>,
    ca: Mutex<Option<Arc<pocket_net::ca::Ca>>>,
    tls: std::sync::OnceLock<Arc<rustls::ClientConfig>>,
}

#[derive(serde::Serialize, serde::Deserialize, Default, Clone)]
pub struct Meta {
    #[serde(default)]
    pub user: Option<String>,
    /// The account to create inside; `None` keeps the image's own user.
    #[serde(default)]
    pub account: Option<pocket_proto::guest::Account>,
    /// Where the project appears inside; `None` is `/work`, as before v2.
    #[serde(default)]
    pub project_path: Option<String>,
    #[serde(default)]
    pub allow: Vec<String>,
    #[serde(default)]
    pub secrets: Vec<InjectedSecret>,
    /// Whether this VM gets the agent logins chosen in `setup` (V9).
    #[serde(default)]
    pub agent_logins: bool,
    #[serde(default)]
    pub logins: Vec<crate::logins::Given>,
    /// Stand-ins of another VM that are in the files its template came with, until they are out.
    #[serde(default)]
    pub template_logins: Vec<crate::logins::Given>,
    /// Copy host agent config in on first boot.
    #[serde(default)]
    pub sync_config: bool,
    #[serde(default)]
    pub provisioned: bool,
    /// Host branch the pocket started from (PR base, `sync` source).
    #[serde(default)]
    pub base_branch: Option<String>,
    /// Host of the guest's `origin` (HTTPS), push-guarded at the proxy.
    #[serde(default)]
    pub origin_host: Option<String>,
    /// `git.protected` / `git.allow_push` (pocket.toml); empty = defaults.
    #[serde(default)]
    pub git_protected: Vec<String>,
    #[serde(default)]
    pub git_allow_push: Vec<String>,
    #[serde(default)]
    pub deny: Vec<String>,
    #[serde(default)]
    pub ssh_agent: bool,
    #[serde(default = "yes")]
    pub auto_forward: bool,
    #[serde(default)]
    pub forward: Vec<(u16, u16)>,
    #[serde(default)]
    pub env: Vec<(String, String)>,
    /// Project template the pocket disk came from (`sandbox.setup`).
    #[serde(default)]
    pub template: Option<String>,
    #[serde(default)]
    pub shares: Vec<pocket_proto::rpc::ShareDir>,
    /// `/etc/machine-id`, stable for the pocket's life.
    #[serde(default)]
    pub machine_id: Option<String>,
    /// Restore hooks run so far (template clone, pool claim, hibernation, resume).
    #[serde(default)]
    pub restore_generation: u64,
    /// Snapshot template the pocket was restored from.
    #[serde(default)]
    pub snapshot_template: Option<String>,
    /// `cold`, `template`, `pool` or `hibernation`.
    #[serde(default)]
    pub started_from: Option<String>,
    /// Hibernation snapshot directory name inside the pocket dir, with its host.
    #[serde(default)]
    pub hibernation: Option<(String, pocket_vmm::HostFingerprint)>,
    #[serde(default)]
    /// Kernel and system disk at boot. Kept through adoption and hibernation.
    pub sleep_assets: Option<[String; 2]>,
    #[serde(default)]
    pub idle_pause_ms: Option<u64>,
    #[serde(default)]
    pub idle_hibernate_ms: Option<u64>,
    #[serde(default)]
    pub net_mode: Option<String>,
    /// Size asked for at creation or with `pocket config --vm`.
    #[serde(default)]
    pub own_cpus: Option<u8>,
    /// Its `last_active_at` when it was found to hold unapplied work after a long time.
    #[serde(default)]
    pub kept_since: Option<u64>,
    #[serde(default)]
    pub own_disk_mib: Option<u64>,
    #[serde(default)]
    pub own_memory_mib: Option<u32>,
    /// Otherwise its size is that of the settings, at each full start.
    #[serde(default)]
    pub follows_settings: bool,
    /// The repository inside has no copy of the host's identity (any more).
    #[serde(default)]
    pub repo_identity: bool,
    /// The process a throw-away VM belongs to; it goes when that ends.
    #[serde(default)]
    pub owner: Option<crate::lease::Process>,
    /// When it is deleted, whatever it holds (`timeout` of the API).
    #[serde(default)]
    pub ends_at_ms: Option<u64>,
    /// What a first session runs instead of a shell.
    #[serde(default)]
    pub command: Option<Vec<String>>,
}

pub type EventRx = tokio::sync::mpsc::Receiver<GuestEvent>;

/// How `attach_guest` brings a started VM into service.
pub struct GuestSetup {
    /// Send `Configure` and provision (every boot or restore that takes an identity).
    pub configure: bool,
    /// Run the restore hook first.
    pub restore: Option<Restore>,
    /// An already connected control connection (warm pool).
    pub pre: Option<(Arc<GuestConn>, EventRx)>,
}

pub enum Launch<'a> {
    Cold,
    Template(&'a crate::templates::Template),
    /// The pocket's own hibernation snapshot.
    Hibernation(pocket_vmm::SnapshotRef),
    /// Claimed from the warm pool: restored from a template, connected and paused.
    Pool(crate::pool::PoolVm),
}

/// How a VM got its memory: booted, or restored (then the restore hook runs first).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Restore {
    /// From a template or another pocket: takes a new identity.
    Clone,
    /// Its own snapshot or pause (hibernate/resume): keeps its identity and sessions.
    Own,
}

fn yes() -> bool {
    true
}

impl Meta {
    /// What is in the VM although it could act as the user anywhere: named, because no
    /// template may be made of it.
    pub fn copied_in(&self) -> Option<String> {
        let secret = self.secrets.iter().find(|s| s.copy_in);
        let login = self.logins.iter().find(|l| l.copied);
        secret
            .map(|s| format!("the secret {} (--copy-secret)", s.name))
            .or(login
                .map(|l| format!("a copy of the {} login for {}", l.agent.label(), l.provider)))
    }

    /// Every stand-in for a login that may be in its files.
    pub fn stand_ins(&self) -> Vec<crate::logins::Given> {
        let own = self.logins.iter().filter(|g| !g.copied);
        own.chain(&self.template_logins).cloned().collect()
    }

    /// Pocket once kept ChatGPT logins itself. A VM that got one goes on with Codex's own login
    /// and the stand-ins it has.
    fn use_agents_login(&mut self) {
        for s in std::mem::take(&mut self.secrets) {
            let Some(g) = crate::logins::Given::of_stored(&s) else {
                self.secrets.push(s);
                continue;
            };
            match self.logins.iter_mut().find(|x| x.is_same(&g)) {
                Some(x) => x.answer_to(&g),
                None => self.logins.push(g),
            }
        }
    }
}

/// Open host-side streams of a pocket and when the last one started or ended.
#[derive(Default)]
pub struct Activity {
    pub open: std::sync::atomic::AtomicUsize,
    pub last_ms: AtomicU64,
    /// Bytes from the network into the VM.
    pub received: AtomicU64,
}

impl Activity {
    pub fn begin(self: &Arc<Self>) -> ActivityGuard {
        self.open.fetch_add(1, Ordering::SeqCst);
        self.last_ms.store(now_ms(), Ordering::SeqCst);
        ActivityGuard(self.clone())
    }
}

pub struct ActivityGuard(Arc<Activity>);

impl Drop for ActivityGuard {
    fn drop(&mut self) {
        self.0.open.fetch_sub(1, Ordering::SeqCst);
        self.0.last_ms.store(now_ms(), Ordering::SeqCst);
    }
}

impl Daemon {
    pub fn new(paths: Paths, store: Store, backend: Arc<dyn VmmBackend>) -> Arc<Daemon> {
        let paths_data = paths.data.clone();
        Arc::new(Daemon {
            paths,
            store: Mutex::new(store),
            backend,
            live: Mutex::new(HashMap::new()),
            op_locks: Mutex::new(HashMap::new()),
            events: broadcast::channel(4096).0,
            seq: AtomicU64::new(1),
            vault: secrets::Vault::new(secrets::choose_backend(&paths_data)),
            logins: Arc::new(crate::logins::Logins::new()),
            approvals: Mutex::new(vec![]),
            approval_seq: AtomicU64::new(1),
            handed: Mutex::new(vec![]),
            reserved: Default::default(),
            ca: Mutex::new(None),
            tls: std::sync::OnceLock::new(),
            activity: Mutex::new(HashMap::new()),
            builds: Default::default(),
            holds: Default::default(),
            pool: Default::default(),
            room: Default::default(),
            tracks: Default::default(),
            config: crate::config::DaemonConfig::load(),
        })
    }

    pub fn activity(&self, id: &str) -> Arc<Activity> {
        self.activity
            .lock()
            .unwrap()
            .entry(id.to_string())
            .or_default()
            .clone()
    }

    pub fn next_approval(&self) -> u64 {
        self.approval_seq.fetch_add(1, Ordering::Relaxed)
    }

    pub fn ca(&self) -> R<Arc<pocket_net::ca::Ca>> {
        let mut g = self.ca.lock().unwrap();
        if let Some(c) = &*g {
            return Ok(c.clone());
        }
        let dir = self.paths.data.join("ca");
        let ca = Arc::new(pocket_net::ca::Ca::load_or_create(&dir).map_err(|e| {
            err(
                ErrorCode::HostSetup,
                format!("pocket CA in {}: {e}", dir.display()),
            )
        })?);
        *g = Some(ca.clone());
        Ok(ca)
    }

    pub fn upstream_tls(&self) -> Arc<rustls::ClientConfig> {
        self.tls
            .get_or_init(|| pocket_net::tls::client_config(pocket_net::tls::upstream_roots()))
            .clone()
    }

    pub fn meta(rec: &PocketRecord) -> Meta {
        let mut meta: Meta = serde_json::from_str(&rec.meta_json).unwrap_or_default();
        meta.use_agents_login();
        meta
    }

    pub fn save_meta(&self, id: &str, meta: &Meta) -> R<()> {
        let mj = serde_json::to_string(meta).unwrap();
        self.db(|s| s.set_meta(id, &mj))
    }

    pub fn update_logins(&self, pocket_id: &str, logins: Vec<crate::logins::Given>) {
        let rec = self
            .db(|st| st.pockets())
            .ok()
            .and_then(|v| v.into_iter().find(|r| r.info.id == pocket_id));
        if let Some(rec) = rec {
            let mut meta = Self::meta(&rec);
            meta.logins = logins;
            let _ = self.save_meta(pocket_id, &meta);
        }
    }

    pub fn emit(&self, event: Event) {
        let seq = self.seq.fetch_add(1, Ordering::Relaxed);
        let _ = self.events.send((seq, event));
    }

    fn store(&self) -> std::sync::MutexGuard<'_, Store> {
        self.store.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn db<T>(&self, f: impl FnOnce(&Store) -> pocket_store::Result<T>) -> R<T> {
        f(&self.store()).map_err(|e| err(ErrorCode::Internal, e.to_string()))
    }

    pub(crate) fn op_lock(&self, id: &str) -> Arc<tokio::sync::Mutex<()>> {
        self.op_locks
            .lock()
            .unwrap()
            .entry(id.to_string())
            .or_default()
            .clone()
    }

    pub fn all_live(&self) -> Vec<Arc<Live>> {
        self.live.lock().unwrap().values().cloned().collect()
    }

    pub fn live(&self, id: &str) -> Option<Arc<Live>> {
        self.live.lock().unwrap().get(id).cloned()
    }

    pub(crate) fn set_state(&self, rec: &PocketRecord, to: PocketState) -> R<()> {
        let from = self
            .db(|s| s.pocket(&rec.info.name))?
            .map(|r| r.info.state)
            .unwrap_or(PocketState::Creating);
        self.db(|s| s.set_state(&rec.info.id, &to))?;
        tracing::info!("{}: {} → {}", rec.info.name, from.label(), to.label());
        self.emit(Event::PocketState {
            name: rec.info.name.clone(),
            from,
            to,
            at: now_ms(),
        });
        Ok(())
    }

    /// The VM with exactly this name or id. Programs must not reach another one by accident.
    pub fn find_exact(&self, name: &str) -> R<PocketRecord> {
        if let Some(r) = self.db(|s| s.pocket(name))? {
            return Ok(r);
        }
        let all = self.db(|s| s.pockets())?;
        all.into_iter()
            .find(|r| r.info.id == name)
            .ok_or_else(|| err(ErrorCode::NotFound, format!("no VM named {name:?}")))
    }

    /// As people type it: the beginning of a name is enough if no other one has it.
    pub fn find(&self, name: &str) -> R<PocketRecord> {
        if let Ok(r) = self.find_exact(name) {
            return Ok(r);
        }
        let all = self.db(|s| s.pockets())?;
        let m: Vec<_> = all
            .into_iter()
            .filter(|r| !name.is_empty() && r.info.name.starts_with(name))
            .collect();
        match m.len() {
            1 => Ok(m.into_iter().next().unwrap()),
            0 => Err(err(ErrorCode::NotFound, format!("no VM named {name:?}"))
                .hint("`pocket ls` lists VMs")),
            _ => Err(err(
                ErrorCode::BadRequest,
                format!(
                    "{name:?} matches several VMs: {}",
                    m.iter()
                        .map(|r| r.info.name.as_str())
                        .collect::<Vec<_>>()
                        .join(", ")
                ),
            )
            .hint("type more of the name")),
        }
    }

    /// The same VM after waiting, for its lock or for an answer. Its name may belong to another
    /// one by now, or be the beginning of another one's.
    pub fn again(&self, rec: &PocketRecord) -> R<PocketRecord> {
        let all = self.db(|s| s.pockets())?;
        all.into_iter()
            .find(|r| r.info.id == rec.info.id)
            .ok_or_else(|| {
                err(
                    ErrorCode::NotFound,
                    format!("VM {} was removed meanwhile", rec.info.name),
                )
            })
    }

    /// Deleting takes the whole name.
    fn find_whole(&self, name: &str) -> R<PocketRecord> {
        let e = match self.find_exact(name) {
            Err(e) if e.code == ErrorCode::NotFound => e,
            r => return r,
        };
        let all = self.db(|s| s.pockets())?;
        let like: Vec<_> = all
            .iter()
            .map(|r| r.info.name.as_str())
            .filter(|n| !name.is_empty() && n.starts_with(name))
            .collect();
        Err(match like[..] {
            [] => e.hint("`pocket ls` lists VMs"),
            _ => err(
                ErrorCode::NotFound,
                format!(
                    "no VM named {name:?}, only {}; nothing was removed",
                    like.join(", ")
                ),
            )
            .hint("type the whole name to remove a VM"),
        })
    }

    pub(crate) fn info(&self, mut r: PocketRecord) -> PocketInfo {
        r.info.disk_used_bytes = pocket_image::disk::allocated_bytes(
            &self.paths.pocket_dir(&r.info.id).join("disk.raw"),
        );
        let m = Self::meta(&r);
        r.info.after_restart = crate::setup::after_restart(&r, &m);
        r.info.started_from = m.started_from;
        r.info.template = m.snapshot_template;
        r.info.dir = m.project_path.unwrap_or_else(|| "/work".into());
        r.info.net_mode = Some(m.net_mode.unwrap_or_else(|| "proxy".into()));
        r.info
    }

    pub fn list(&self) -> R<Vec<PocketInfo>> {
        Ok(self
            .db(|s| s.pockets())?
            .into_iter()
            .map(|r| self.info(r))
            .collect())
    }

    pub(crate) fn running(&self, rec: &PocketRecord) -> R<Arc<Live>> {
        self.live(&rec.info.id).ok_or_else(|| {
            err(
                ErrorCode::InvalidState,
                format!("VM {} is {}", rec.info.name, rec.info.state.label()),
            )
            .hint(format!("start it with `pocket start {}`", rec.info.name))
        })
    }

    fn pick_name(&self, req: &NewPocket, repo: Option<&Path>) -> R<String> {
        let taken = |n: &str| self.db(|s| s.pocket(n)).map(|r| r.is_some());
        if let Some(n) = &req.name {
            if !valid_pocket_name(n) {
                return Err(err(ErrorCode::BadRequest, format!("invalid VM name {n:?}"))
                    .hint("use 1–40 lowercase letters, digits and dashes, starting with a letter or digit"));
            }
            if taken(n)? {
                return Err(
                    err(ErrorCode::AlreadyExists, format!("a VM named {n} exists"))
                        .hint("pick another name or `pocket rm` the old one"),
                );
            }
            return Ok(n.clone());
        }
        if req.kind.is_leased() {
            loop {
                let n = format!("{}-{}", req.kind.label(), hex(&random_bytes(3)));
                if !taken(&n)? {
                    return Ok(n);
                }
            }
        }
        if let Some(repo) = repo {
            let base = sanitize(&repo.file_name().unwrap_or_default().to_string_lossy());
            if req.kind == PocketKind::Folder && !taken(&base)? {
                return Ok(base);
            }
            for i in 1.. {
                let n = format!("{base}-{i}");
                if !taken(&n)? {
                    return Ok(n);
                }
            }
        }
        loop {
            let r = random_bytes(2);
            let n = format!(
                "{}-{}",
                ADJECTIVES[r[0] as usize % ADJECTIVES.len()],
                ANIMALS[r[1] as usize % ANIMALS.len()]
            );
            if !taken(&n)? {
                return Ok(n);
            }
        }
    }

    pub async fn new_pocket(
        self: &Arc<Self>,
        req: NewPocket,
        owner: Option<crate::lease::Process>,
        progress: &(dyn Fn(&str) + Send + Sync),
    ) -> R<PocketInfo> {
        // People can look at what is left of a VM they named, and start it again.
        let keep_failed = req.kind == PocketKind::Named;
        self.new_pocket_or(req, owner, keep_failed, progress).await
    }

    /// Without `keep_failed` nothing is left of a VM that could not be made.
    pub async fn new_pocket_or(
        self: &Arc<Self>,
        req: NewPocket,
        owner: Option<crate::lease::Process>,
        keep_failed: bool,
        progress: &(dyn Fn(&str) + Send + Sync),
    ) -> R<PocketInfo> {
        let folder = match &req.repo {
            Some(p) => Some(workspace::resolve(p)?),
            None => None,
        };
        let mut included = vec![];
        if let Some(f) = &folder {
            included = crate::project::include(self, &f.path, &req.include, &[])?;
            if !req.large {
                crate::project::check_size(self, f).await?;
            }
        }
        let repo = folder.as_ref().and_then(|f| f.git.clone());
        let project_path = folder
            .as_ref()
            .map(|f| crate::project::path_inside(&f.path));
        let mut req = req;
        let saved = match req.template.as_deref() {
            Some(n) => Some(crate::templates::saved(self, n)?),
            None => None,
        };
        let (saved, saved_memory) = saved.unzip();
        // Without a folder of its own the VM works in the files the template came with.
        let project_path =
            project_path.or_else(|| saved.as_ref().and_then(|t| t.meta.project_path.clone()));
        // Another kernel or pocket version since: start from its files, as a hibernated
        // pocket does.
        let saved_disk = saved
            .as_ref()
            .filter(|_| saved_memory == Some(false))
            .map(|t| (t.disk(), t.meta.logins.clone()));
        if let Some(t) = &saved {
            // A saved template fixes the image and the VM shape; setup is already in it.
            req.preset = Some(t.meta.preset.clone());
            req.setup = None;
        }
        let preset = req.preset.clone().unwrap_or_else(|| presets::BASE.into());
        let layers = match &saved {
            // Its memory refers to the image it was saved on; the version stays while the
            // template exists (images.rs).
            Some(t) => presets::layers(
                self,
                &preset,
                &t.meta.image_digest,
                t.meta.tools_digest.as_deref(),
            )
            .map_err(|e| e.hint("save the template again from a VM on the current image"))?,
            None => presets::current_layers(self, &preset, req.kind, progress).await?,
        };
        let account = (preset == presets::BASE)
            .then(crate::account::host)
            .flatten();
        if req.net_profile.as_deref() == Some("full") {
            // A NIC, not a proxy profile.
            req.net_profile = None;
            req.net_mode = Some("full".into());
        }
        let profile = req.net_profile.clone().unwrap_or_else(|| {
            if req.allow.is_empty() {
                return DEFAULT_PROFILE.into();
            }
            // A list of sites means nothing when every site is allowed.
            progress(
                "note: network: only the `dev` sites and those you allow; `--net open` for all",
            );
            "dev".into()
        });
        net::policy_for(&profile, &req.allow)?;
        for d in &req.deny {
            pocket_net::policy::Rule::parse(d)
                .map_err(|e| err(ErrorCode::BadRequest, e.to_string()))?;
        }
        if profile == DEFAULT_PROFILE && req.deny.iter().any(|d| names_a_site(d)) {
            progress(&format!("note: {DENY_BY_NAME}"));
        }
        let injected = self.select_secrets(&req)?;
        let name = self.pick_name(&req, folder.as_ref().map(|f| f.path.as_path()))?;
        let size = crate::config::vm_size().unwrap_or(crate::config::VM);
        let shape = crate::templates::Shape {
            vcpus: req.cpus.unwrap_or(size.cpus).clamp(1, 64),
            memory_mib: req
                .memory_mib
                .unwrap_or(size.memory_mib)
                .clamp(256, 1 << 20),
            disk_bytes: req
                .disk_mib
                .unwrap_or(size.disk_mib)
                .clamp(1024, crate::config::MAX_DISK_MIB)
                << 20,
        };
        let shape = match &saved {
            Some(t) => t.meta.shape,
            None => shape,
        };
        let net_mode = req.net_mode.clone().unwrap_or_else(|| "transparent".into());
        if !["proxy", "transparent", "full"].contains(&net_mode.as_str()) {
            return Err(err(
                ErrorCode::BadRequest,
                format!("unknown network mode {net_mode:?}"),
            )
            .hint("use proxy, transparent or full"));
        }
        if saved.is_some() && (!req.share.is_empty() || net_mode == "full") {
            return Err(err(
                ErrorCode::BadRequest,
                "--share-dir and --net full cannot start from a saved template",
            ));
        }
        // Shared folders need shared guest memory (no copy-on-write restore); a project
        // setup builds its own template; full networking adds a NIC the template lacks.
        let snapshot_eligible =
            crate::templates::templates_enabled() && req.share.is_empty() && net_mode != "full";
        let base_key = crate::templates::base_key(self, &layers, shape, account.as_ref());
        // Between commits there is no state to come back to in a repository without any.
        let cacheable = req.env.is_empty() && repo.as_ref().is_none_or(|r| r.head.is_some());
        // A template holds the secrets that were included when it was made, and a repository or not.
        let kind = if repo.is_some() { "git" } else { "plain" };
        let at = [
            &[
                project_path.clone().unwrap_or_else(|| "/work".into()),
                kind.into(),
                "isolated-env-v1".into(),
            ][..],
            &included,
        ]
        .concat()
        .join("\0");
        let wishes = match &folder {
            Some(f) if preset == presets::BASE => {
                let start = req.start_in.as_ref().and_then(|a| a.canonicalize().ok());
                crate::project_tools::wishes(&f.path, start.as_deref())
            }
            _ => vec![],
        };
        // What is done once and kept in a template: the project's tools, then its `setup`.
        let work = (req.setup.is_some() || !(wishes.is_empty() || saved.is_some())).then(|| {
            let s = req.setup.clone();
            let (command, mut inputs) = s.map_or_else(Default::default, |s| (s.command, s.inputs));
            inputs.extend(wishes.iter().cloned());
            pocket_proto::rpc::Setup { command, inputs }
        });
        let project_disk = work.as_ref().filter(|_| cacheable).map(|s| {
            let key = template_key(&layers.key(), s, shape.disk_bytes, &at);
            let name = format!("project-{key}.raw");
            (self.paths.templates().join(name), key)
        });
        let project_key = work
            .as_ref()
            .filter(|_| snapshot_eligible && cacheable)
            .map(|s| crate::templates::project_key(&base_key, s, &at));
        if let Some((disk, _)) = &project_disk {
            crate::templates::expire(self, disk, project_key.as_deref());
        }
        let made = project_disk.as_ref().is_some_and(|(p, _)| p.exists())
            || project_key
                .as_deref()
                .is_some_and(|k| crate::templates::find(self, k).is_some());
        let name_lock = self.op_lock(&format!("create:{name}"));
        let reservation = name_lock.lock().await;
        if self.db(|s| s.pocket(&name))?.is_some() {
            return Err(err(
                ErrorCode::AlreadyExists,
                format!("a VM named {name} exists"),
            )
            .hint("pick another name"));
        }
        let shares = crate::share::validate(&req.share)?;
        let pooled = if snapshot_eligible && req.setup.is_none() && !made && saved.is_none() {
            self.pool.take(&base_key)
        } else {
            None
        };
        let id = match &pooled {
            Some(p) => p.id.clone(),
            None => hex(&random_bytes(8)),
        };
        let mib = shape.memory_mib;
        if let Err(e) = crate::memory::make_room(self, &id, &name, mib, progress).await {
            if let Some(p) = pooled {
                crate::pool::discard(self, p).await;
            }
            return Err(e);
        }
        let cid = match self.db(|s| s.free_cid()) {
            Ok(c) => c,
            Err(e) => {
                if let Some(p) = pooled {
                    crate::pool::discard(self, p).await;
                }
                return Err(e);
            }
        };
        let now = now_ms();
        let rec = PocketRecord {
            info: PocketInfo {
                id: id.clone(),
                name: name.clone(),
                kind: req.kind,
                state: PocketState::Creating,
                preset: preset.clone(),
                image_digest: layers.base.digest.clone(),
                tools_digest: layers.tools_digest(),
                repo_path: folder.as_ref().map(|f| f.path.clone()),
                dir: "/work".into(),
                base_ref: repo.as_ref().and_then(|r| r.head.clone()),
                branch: None,
                vcpus: shape.vcpus,
                memory_mib: shape.memory_mib,
                disk_bytes: shape.disk_bytes,
                disk_used_bytes: 0,
                net_profile: profile,
                created_at: now,
                last_active_at: now,
                started_from: None,
                template: None,
                net_mode: None,
                after_restart: vec![],
            },
            vsock_cid: cid,
            vm_json: None,
            meta_json: serde_json::to_string(&Meta {
                account: account.clone(),
                project_path: project_path.clone(),
                allow: req.allow.clone(),
                secrets: injected,
                agent_logins: req
                    .logins
                    .unwrap_or(req.secrets.is_none() && req.kind.is_kept()),
                sync_config: req.sync_config,
                ssh_agent: req.ssh_agent,
                auto_forward: req.auto_forward,
                forward: req.forward.clone(),
                env: req.env.clone(),
                git_protected: req.git_protected.clone(),
                git_allow_push: req.git_allow_push.clone(),
                deny: req.deny.clone(),
                shares,
                idle_pause_ms: req.idle_pause_ms,
                idle_hibernate_ms: req.idle_hibernate_ms,
                net_mode: Some(net_mode.clone()),
                own_cpus: req.cpus.map(|_| shape.vcpus),
                own_memory_mib: req.memory_mib.map(|_| shape.memory_mib),
                // A saved template came with a size of its own.
                follows_settings: req.kind.is_kept() && saved.is_none(),
                base_branch: repo.as_ref().and_then(|r| r.branch.clone()),
                origin_host: repo
                    .as_ref()
                    .and_then(|r| r.origin.as_deref())
                    .and_then(pocket_git::origin_host),
                owner,
                command: req
                    .command
                    .clone()
                    .filter(|_| req.kind == PocketKind::Folder),
                ..Default::default()
            })
            .unwrap(),
        };
        if let Err(e) = self.db(|s| s.insert_pocket(&rec)) {
            if let Some(p) = pooled {
                crate::pool::discard(self, p).await;
            }
            return Err(e);
        }
        drop(reservation);
        self.emit(Event::PocketState {
            name: name.clone(),
            from: PocketState::Creating,
            to: PocketState::Creating,
            at: now,
        });
        let lock = self.op_lock(&id);
        let _g = lock.lock().await;
        let mut restored = false;
        let mut pooled = pooled;
        let result = async {
            let dir = self.paths.pocket_dir(&id);
            std::fs::create_dir_all(&dir).map_err(|e| {
                err(
                    ErrorCode::Internal,
                    format!("create {}: {e}", dir.display()),
                )
            })?;
            let template = &project_disk;
            let project_snap = project_key
                .as_deref()
                .and_then(|k| crate::templates::find(self, k));
            let from_template = project_snap.is_some()
                || saved.is_some()
                || (project_key.is_none() && template.as_ref().is_some_and(|(p, _)| p.exists()));
            let snap = match project_snap.or(saved) {
                _ if saved_disk.is_some() => None,
                Some(t) => Some(t),
                None => snapshot_eligible
                    .then(|| crate::templates::find(self, &base_key))
                    .flatten(),
            };
            if pooled.is_some() && snap.as_ref().is_none_or(|t| t.meta.key != base_key) {
                // Template retired between claim and now: the pooled VM is stale.
                if let Some(stale)=pooled.take(){crate::pool::discard(self,stale).await;std::fs::create_dir_all(&dir).map_err(|e|err(ErrorCode::HostSetup,e.to_string()))?;}
            }
            progress(if pooled.is_some() {
                "claiming a warm VM"
            } else {
                "creating disk"
            });
            if let (Some(t), true) = (&snap, pooled.is_some()) {
                let mut m = Self::meta(&rec);
                m.snapshot_template = Some(t.meta.key.clone());
                self.save_meta(&id, &m)?;
                let _ = self.db(|s| s.touch_template(&t.meta.key, now_ms()));
            } else if let Some(t) = &snap {
                let mode = pocket_image::disk::clone_disk(&t.disk(), &dir.join("disk.raw"))
                    .map_err(|e| err(ErrorCode::HostSetup, e.to_string()))?;
                tracing::info!("{name}: disk from template {} via {mode:?}", t.meta.key);
                let mut m = Self::meta(&rec);
                m.snapshot_template = Some(t.meta.key.clone());
                m.template_logins = t.meta.logins.clone();
                self.save_meta(&id, &m)?;
                let _ = self.db(|s| s.touch_template(&t.meta.key, now_ms()));
            } else if let Some((disk, logins)) = &saved_disk {
                progress("the template's memory is from another version of pocket or of the kernel: starting from its files");
                pocket_image::disk::clone_disk(disk, &dir.join("disk.raw"))
                    .map_err(|e| err(ErrorCode::HostSetup, e.to_string()))?;
                let mut m = Self::meta(&rec);
                m.template_logins = logins.clone();
                self.save_meta(&id, &m)?;
            } else if let (true, Some((tpl, key))) = (from_template, template) {
                // D24 disk template (pockets that cannot use snapshots).
                let mode = pocket_image::disk::clone_disk(tpl, &dir.join("disk.raw"))
                    .map_err(|e| err(ErrorCode::HostSetup, e.to_string()))?;
                tracing::info!("{name}: disk from project template {key} via {mode:?}");
                crate::templates::touch_disk(tpl);
                let mut m = Self::meta(&rec);
                m.template = Some(key.clone());
                m.template_logins = crate::templates::logins_in(tpl)?;
                self.save_meta(&id, &m)?;
            } else {
                let mode = pocket_image::disk::create_pocket_disk(
                    &self.paths.templates(),
                    rec.info.disk_bytes,
                    &dir.join("disk.raw"),
                )
                .map_err(|e| err(ErrorCode::HostSetup, e.to_string()))?;
                tracing::info!("{name}: disk via {mode:?}");
            }
            restored = snap.is_some();
            if pooled.is_none() {
                progress(if restored { "restoring" } else { "booting" });
            }
            let rec = self.again(&rec)?;
            let launch = match (pooled.take(), &snap) {
                (Some(p), _) => {
                    crate::pool::claimed(self, &p.id);
                    Launch::Pool(p)
                }
                (None, Some(t)) => Launch::Template(t),
                (None, None) => Launch::Cold,
            };
            let live = self.boot(&rec, &layers, launch).await?;
            if saved_disk.is_some() {
                // The restore hook does this for clones with memory.
                crate::provision::sh(
                    &live.guest,
                    None,
                    "rm -f /etc/ssh/ssh_host_*",
                    vec![],
                    "remove the template's SSH host keys",
                )
                .await?;
            }
            // A throw-away VM needs the files only, so any image will do.
            let bare = req.kind == PocketKind::Run
                && folder.is_some()
                && preset.starts_with(presets::REGISTRY)
                && !workspace::has_git(&live).await?;
            if bare && repo.is_some() {
                progress("note: this image has no git: the files come without their history");
            }
            if let Some(info) = repo.as_ref().filter(|_| !bare) {
                let branch = if from_template && workspace::has_repo(&live).await? {
                    progress("updating the template's repository");
                    workspace::refresh(&live, info).await?
                } else {
                    progress("cloning repository");
                    workspace::clone_in(&live, info).await?
                };
                self.db(|s| s.set_workspace(&id, info.head.as_deref(), Some(&branch)))?;
            }
            if let Some(f) = &folder {
                progress("copying the project");
                let notes = if bare {
                    crate::project::send_plain(self, &f.path, f.git.is_some(), &live).await?
                } else {
                    crate::project::send(self, &f.path, f.git.is_some(), &live).await?
                };
                if !bare && repo.as_ref().is_some_and(|r| r.head.is_some()) {
                    let missing = workspace::sparse(&f.path).await?;
                    workspace::refresh_index(&live, missing).await?;
                }
                for n in notes {
                    progress(&format!("note: {n}"));
                }
            }
            let mut tools = crate::project_tools::Done::default();
            if !wishes.is_empty() {
                progress("checking the project's tools");
                let at = self.dir_inside(&live, req.start_in.as_deref()).await?;
                let dirs = crate::project_tools::dirs_inside(&live.dir, &at);
                tools = crate::project_tools::ensure(self,&live, &dirs, progress).await;
            }
            let setup = req.setup.as_ref().filter(|_| !from_template);
            if let Some(setup) = setup {
                progress(&format!("running setup: {}", setup.command));
                run_setup(&live, setup).await?;
            }
            if setup.is_some() || (tools.worth_keeping() && !from_template) {
                let copied = Self::meta(&self.again(&rec)?).copied_in();
                if let (Some(what), Some(_), Some(_)) = (&copied, template, setup) {
                    progress(&format!(
                        "note: the next VM of this project runs setup again: this one holds {what}, \
                         so no template is made of it"
                    ));
                }
                if let Some((tpl, key)) = template.as_ref().filter(|_| copied.is_none()) {
                    let snapshot = project_key
                        .as_ref()
                        .map(|k| (k.as_str(), shape, &layers, preset.as_str()));
                    let of = crate::templates::ProjectPart {
                        place: &crate::project_tools::place(&wishes),
                        incomplete: tools.incomplete(),
                    };
                    self.build_template(&live, tpl, key, snapshot, of)
                        .await?;
                }
            }
            for n in crate::provision::settings(self, &live).await? {
                progress(&format!("note: {n}"));
            }
            if req.kind.is_leased() {
                return Ok(());
            }
            progress("starting session");
            self.create_session_with(
                &live,
                Some("shell"),
                req.command.clone(),
                24,
                80,
                req.term.clone(),
                req.terminfo.clone(),
                req.start_in.as_deref(),
            )
            .await?;
            Ok::<_, RpcError>(())
        }
        .await;
        match result {
            Ok(()) => {
                self.set_state(&rec, PocketState::Running)?;
                if snapshot_eligible && !restored {
                    crate::templates::ensure_background(self, &preset, &layers, shape, account);
                }
                self.pool.kick();
                Ok(self.info(self.again(&rec)?))
            }
            Err(e) => {
                if let Some(p) = pooled.take() {
                    crate::pool::discard(self, p).await;
                }
                tracing::warn!("{name}: creation failed: {}", e.message);
                let removed = self.live.lock().unwrap().remove(&id);
                if let Some(l) = removed {
                    l.stopping.store(true, Ordering::SeqCst);
                    let _ = self.backend.stop(&l.vm, StopMode::Kill).await;
                }
                // The next `pocket` in the folder, or `run`, makes a new one.
                if !keep_failed {
                    let log = self.paths.pocket_dir(&id).join("vmm.log");
                    if let Ok(text) = std::fs::read_to_string(&log) {
                        let from = text.len().saturating_sub(4000);
                        let end = text.get(from..).unwrap_or_default();
                        tracing::warn!("{name}: the end of its VM's log:\n{end}");
                    }
                    if let Err(e) = self.remove_locked(&self.again(&rec)?).await {
                        tracing::warn!("{name}: remove what is left of it: {}", e.message);
                    }
                    return Err(e);
                }
                self.set_state(
                    &rec,
                    PocketState::Broken {
                        reason: format!("creation failed: {}", e.message),
                    },
                )?;
                Err(e)
            }
        }
    }

    /// The VM spec of a pocket (shares are added by `boot`).
    pub(crate) fn vm_spec(&self, rec: &PocketRecord, layers: &Layers) -> VmSpec {
        let id = &rec.info.id;
        let disks = crate::templates::template_disks(
            self,
            layers,
            &self.paths.pocket_dir(id).join("disk.raw"),
        );
        VmSpec {
            id: id.clone(),
            vcpus: rec.info.vcpus,
            memory_mib: rec.info.memory_mib,
            kernel: self.paths.kernel(),
            cmdline: format!(
                "{BOOT_ARGS} {} pocket.hostname={}",
                crate::templates::layer_args(&disks),
                rec.info.name
            ),
            disks,
            vsock_cid: rec.vsock_cid,
            cgroup: Some(CgroupSpec {
                // Units are per user, names only per data folder.
                unit: format!("pocket-{}-{id}", rec.info.name),
                slice: "pocket.slice".into(),
                cpu_quota_pct: rec.info.vcpus as u32 * 100,
                memory_max_bytes: ((rec.info.memory_mib as u64) << 20) + VMM_OVERHEAD,
                tasks_max: 4096,
            }),
            runtime_dir: self.paths.pocket_runtime(id),
            log_path: self.paths.pocket_dir(id).join("vmm.log"),
            serial_log: std::env::var_os("POCKET_SERIAL_LOG")
                .map(|_| self.paths.pocket_dir(id).join("serial.log")),
            shared_fs: vec![],
            net_vhost: None,
        }
    }

    /// Starts the pocket's VM from `launch`; returns once the restore hook ran (restores)
    /// and the guest is configured.
    pub(crate) async fn boot(
        self: &Arc<Self>,
        rec: &PocketRecord,
        layers: &Layers,
        launch: Launch<'_>,
    ) -> R<Arc<Live>> {
        if let Err(e) = self.make_room(rec).await {
            if let Launch::Pool(p) = launch {
                crate::pool::discard(self, p).await;
            }
            return Err(e);
        }
        let live = self.boot_now(rec, layers, launch).await;
        crate::memory::booted(self, &rec.info.id);
        live
    }

    pub(crate) async fn make_room(self: &Arc<Self>, rec: &PocketRecord) -> R<()> {
        let (id, name, mib) = (&rec.info.id, &rec.info.name, rec.info.memory_mib);
        crate::memory::make_room(self, id, name, mib, &|_| ()).await
    }

    /// Without asking whether there is memory for it.
    pub(crate) async fn boot_now(
        self: &Arc<Self>,
        rec: &PocketRecord,
        layers: &Layers,
        launch: Launch<'_>,
    ) -> R<Arc<Live>> {
        let id = &rec.info.id;
        let mut spec = self.vm_spec(rec, layers);
        let rt = spec.runtime_dir.clone();
        if !matches!(launch, Launch::Pool(_)) {
            let _ = std::fs::remove_dir_all(&rt);
            if crate::strays::is_builder(&rec.info.id) {
                crate::strays::mark(&self.paths, &rt)
                    .map_err(|e| err(ErrorCode::HostSetup, format!("{}: {e}", rt.display())))?;
            }
            std::fs::create_dir_all(&rt).map_err(|e| {
                err(
                    ErrorCode::HostSetup,
                    format!("create {}: {e}", rt.display()),
                )
            })?;
        }
        let meta = Self::meta(rec);
        let mut fs_tasks = vec![];
        for (i, sh) in meta.shares.iter().enumerate() {
            let host_ids = meta.account.is_some();
            let (sock, task) =
                crate::share::start_virtiofsd(&self.paths, &rt, i, sh, host_ids).await?;
            spec.shared_fs.push((format!("pocketfs{i}"), sock));
            fs_tasks.push(task);
        }
        if meta.net_mode.as_deref() == Some("full") {
            let (sock, task) = crate::fullnet::start(&self.paths, &rt).await?;
            spec.net_vhost = Some(sock);
            fs_tasks.push(task);
        }
        for p in [&spec.kernel, &self.paths.system_image(), &self.paths.vmm()] {
            if !p.exists() {
                return Err(err(ErrorCode::HostSetup, format!("{} is missing", p.display()))
                    .hint("install the pocket assets (`cargo xtask assets` in a source checkout) or set POCKET_ASSETS_DIR"));
            }
        }
        let vsock_uds = rt.join("vsock.sock");
        let (proxy, hooks) = self.egress(rec)?;
        let mut tasks = net::listen(self, rec, &vsock_uds, proxy.clone())?;
        tasks.extend(fs_tasks);
        self.agent_listener(rec, &vsock_uds, &mut tasks)?;
        let (kind, restore, configure) = match &launch {
            Launch::Cold => ("cold", None, true),
            Launch::Template(_) => ("template", Some(Restore::Clone), true),
            Launch::Hibernation(_) => ("hibernation", Some(Restore::Own), false),
            // The restore hook runs right after the resume below.
            Launch::Pool(_) => ("pool", None, true),
        };
        let boot_assets = crate::templates::assets(self);
        let used;
        let mut rec = rec;
        let (vm, pre) = match launch {
            Launch::Hibernation(snap) => {
                let vm = self
                    .backend
                    .restore_paused(&snap, &spec)
                    .await
                    .map_err(|e| {
                        err(ErrorCode::Vmm, e.to_string())
                            .hint(format!("see {}", spec.log_path.display()))
                    })?;
                test_hold("POCKETD_TEST_LOADED").await;
                // On the disk before the VM runs: from then on this memory is older than the files.
                let goes_on = match self.used_up(rec, Some(&vm)) {
                    Ok(rec) => {
                        let resumed = self.backend.resume(&vm).await;
                        resumed
                            .map(|()| rec)
                            .map_err(|e| err(ErrorCode::Vmm, e.to_string()))
                    }
                    Err(e) => Err(e),
                };
                match goes_on {
                    Ok(r) => used = r,
                    Err(e) => {
                        let _ = self.backend.stop(&vm, StopMode::Kill).await;
                        return Err(e);
                    }
                }
                rec = &used;
                test_hold("POCKETD_TEST_WAKING").await;
                (vm, None)
            }
            Launch::Pool(p) => {
                let (vm, guest, rx) = p.into_parts();
                let mut m = Self::meta(rec);
                let mid = m
                    .machine_id
                    .get_or_insert_with(|| hex(&random_bytes(16)))
                    .clone();
                m.restore_generation += 1;
                let claim = std::time::Instant::now();
                let hooked = async {
                    self.backend
                        .resume(&vm)
                        .await
                        .map_err(|e| err(ErrorCode::Vmm, e.to_string()))?;
                    let resumed = claim.elapsed();
                    restore_hook(
                        &guest,
                        &rec.info.name,
                        &mid,
                        m.restore_generation,
                        Restore::Clone,
                    )
                    .await?;
                    Ok::<_, RpcError>(resumed)
                }
                .await;
                let resumed = match hooked {
                    Ok(r) => r,
                    Err(e) => {
                        let _ = self.backend.stop(&vm, StopMode::Kill).await;
                        return Err(e);
                    }
                };
                tracing::info!(
                    "{}: pool claim ready in {:.2} ms (VMM resume {:.2} ms, restore hook {:.2} ms)",
                    rec.info.name,
                    claim.elapsed().as_secs_f64() * 1e3,
                    resumed.as_secs_f64() * 1e3,
                    (claim.elapsed() - resumed).as_secs_f64() * 1e3,
                );
                self.save_meta(id, &m)?;
                (vm, Some((guest, rx)))
            }
            other => {
                if meta.hibernation.is_some() {
                    used = self.used_up(rec, None)?;
                    rec = &used;
                }
                let vm = match &other {
                    Launch::Template(t) => self.backend.restore(&t.snapshot(), &spec).await,
                    _ => self.backend.create(&spec).await,
                }
                .map_err(|e| {
                    if matches!(e, pocket_vmm::VmmError::Spawn { .. }) && meta.hibernation.is_some()
                    {
                        // Nothing ran, so its memory is as good as before.
                        let _ = self.save_meta(id, &meta);
                    }
                    err(ErrorCode::Vmm, e.to_string())
                        .hint(format!("see {}", spec.log_path.display()))
                })?;
                (vm, None)
            }
        };
        let mut booted;
        if configure {
            booted = rec.clone();
            let mut m = Self::meta(rec);
            m.sleep_assets = Some(boot_assets);
            booted.meta_json = serde_json::to_string(&m).unwrap();
            let vm_json = serde_json::to_string(&vm).unwrap();
            if let Err(e) = self.db(|s| s.set_vm_and_meta(id, Some(&vm_json), &booted.meta_json)) {
                let _ = self.backend.stop(&vm, StopMode::Kill).await;
                return Err(e);
            }
            rec = &booted;
        }
        let live = match self
            .attach_guest(
                rec,
                vm.clone(),
                proxy,
                hooks,
                &mut tasks,
                GuestSetup {
                    configure,
                    restore,
                    pre,
                },
            )
            .await
        {
            Ok(l) => l,
            Err(e) => {
                let _ = self.backend.stop(&vm, StopMode::Kill).await;
                for t in tasks {
                    t.abort();
                }
                return Err(e);
            }
        };
        if let Ok(r) = self.again(rec) {
            let mut m = Self::meta(&r);
            if m.started_from.as_deref() != Some(kind) {
                m.started_from = Some(kind.into());
                let _ = self.save_meta(id, &m);
            }
        }
        Ok(live)
    }

    /// The saved memory of this VM must not be loaded again, whatever happens from now on. `vm`:
    /// the process that goes on from it. Returns the record as it is then.
    pub(crate) fn used_up(&self, rec: &PocketRecord, vm: Option<&VmHandle>) -> R<PocketRecord> {
        let mut rec = self.again(rec)?;
        let mut meta = Self::meta(&rec);
        meta.hibernation = None;
        rec.meta_json = serde_json::to_string(&meta).unwrap();
        rec.vm_json = vm.map(|vm| serde_json::to_string(vm).unwrap());
        self.db(|s| s.set_vm_and_meta(&rec.info.id, rec.vm_json.as_deref(), &rec.meta_json))?;
        Ok(rec)
    }

    async fn attach_guest(
        self: &Arc<Self>,
        rec: &PocketRecord,
        vm: VmHandle,
        proxy: Arc<pocket_net::proxy::ProxyCtx>,
        hooks: Arc<PocketHooks>,
        tasks: &mut Vec<JoinHandle<()>>,
        how: GuestSetup,
    ) -> R<Arc<Live>> {
        let GuestSetup {
            configure,
            restore,
            pre,
        } = how;
        let (guest, mut rx) = match pre {
            Some(p) => p,
            None => {
                let (tx, rx) = tokio::sync::mpsc::channel(256);
                let g = GuestConn::connect(&vm.vsock_uds, Duration::from_secs(15), tx)
                    .await
                    .map_err(|e| err(ErrorCode::Guest, format!("guest did not come up: {e}")))?;
                (g, rx)
            }
        };
        tracing::info!(
            "{}: guest ready (pocket-init {}, {:.1} ms after kernel start)",
            rec.info.name,
            guest.init_version,
            guest.boot_ns as f64 / 1e6
        );
        let mut meta = Self::meta(rec);
        let machine_id = meta
            .machine_id
            .get_or_insert_with(|| hex(&random_bytes(16)))
            .clone();
        if let Some(kind) = restore {
            meta.restore_generation += 1;
            restore_hook(
                &guest,
                &rec.info.name,
                &machine_id,
                meta.restore_generation,
                kind,
            )
            .await?;
            if !configure {
                let mj = serde_json::to_string(&meta).unwrap();
                self.db(|s| s.set_meta(&rec.info.id, &mj))?;
            }
        }
        if configure {
            let transparent = meta.net_mode.as_deref() == Some("transparent");
            let mut env = guest_env(transparent && rec.info.net_profile == DEFAULT_PROFILE);
            let info = &rec.info;
            let image_env = if info.preset.starts_with(presets::REGISTRY) {
                let image = presets::resolve_version(self, &info.preset, &info.image_digest)?;
                pocket_image::oci::image_env(&image.path)
            } else {
                vec![]
            };
            let image_path = image_env.iter().find(|(k, _)| k == "PATH");
            let image_path = image_path.map(|(_, v)| v.clone());
            env.splice(0..0, image_env);
            env.extend(provision::guest_env(&hooks));
            if meta.ssh_agent {
                env.push(("SSH_AUTH_SOCK".into(), "/run/pocket/ssh-agent.sock".into()));
            }
            env.push(("BROWSER".into(), "pocket-guest open".into()));
            env.extend(meta.env.iter().cloned());
            let reply = guest
                .request(HostReq::Configure {
                    hostname: rec.info.name.clone(),
                    rng_seed: random_bytes(RNG_SEED_LEN),
                    time_unix_nanos: SystemTime::now()
                        .duration_since(UNIX_EPOCH)
                        .map(|d| d.as_nanos())
                        .unwrap_or(0),
                    env,
                    proxy_port: GUEST_PROXY_PORT,
                    machine_id: machine_id.clone(),
                    net_mode: match meta.net_mode.as_deref() {
                        Some("transparent") => pocket_proto::guest::NetMode::Transparent,
                        Some("full") => pocket_proto::guest::NetMode::Full,
                        _ => pocket_proto::guest::NetMode::Proxy,
                    },
                    account: meta.account.clone(),
                    project: meta.project_path.clone(),
                })
                .await
                .map_err(|e| err(ErrorCode::Guest, format!("configure guest: {e}")))?;
            meta.user = match reply {
                Reply::Configured { user } => user,
                other => {
                    return Err(err(ErrorCode::Guest, format!("unexpected reply {other:?}")));
                }
            };
            crate::share::mount_all(&guest, &meta.shares).await?;
            if let Some(p) = image_path {
                provision::login_path(&guest, &p).await?;
            }
            provision::provision(self, &guest, rec, &mut meta, &hooks).await?;
            let mj = serde_json::to_string(&meta).unwrap();
            self.db(|s| {
                s.set_vm(&rec.info.id, Some(&serde_json::to_string(&vm).unwrap()))?;
                // meta_json is only rewritten here; keep the update local to this column.
                s.set_meta(&rec.info.id, &mj)
            })?;
        }
        let auto_forward = meta.auto_forward;
        let fixed = meta.forward.clone();
        let live = Arc::new(Live {
            id: rec.info.id.clone(),
            name: rec.info.name.clone(),
            vm: vm.clone(),
            guest,
            user: meta.user,
            dir: meta.project_path.unwrap_or_else(|| "/work".into()),
            proxy,
            hooks,
            host: crate::host::HostState::new(auto_forward),
            stopping: AtomicBool::new(false),
            paused: AtomicBool::new(false),
            tasks: Mutex::new(std::mem::take(tasks)),
        });
        // Also after a restore: the snapshot may be from before the port was opened or closed.
        self.send_host_port(&live).await;
        let d = self.clone();
        let pname = rec.info.name.clone();
        let weak = Arc::downgrade(&live);
        live.tasks.lock().unwrap().push(tokio::spawn(async move {
            while let Some(e) = rx.recv().await {
                if let GuestEvent::SessionExited { name, status } = e {
                    d.emit(Event::SessionExited {
                        pocket: pname.clone(),
                        session: name,
                        status,
                    });
                } else if let Some(l) = weak.upgrade() {
                    d.guest_event(&l, e).await;
                }
            }
        }));
        for (g, h) in fixed {
            if let Err(e) = self.forward_port(&live, g, Some(h), None, false).await {
                tracing::warn!("{}: forward {g}:{h}: {}", rec.info.name, e.message);
            }
        }
        self.live
            .lock()
            .unwrap()
            .insert(rec.info.id.clone(), live.clone());
        let d = self.clone();
        let (id, name) = (rec.info.id.clone(), rec.info.name.clone());
        tokio::spawn(async move {
            let _ = d.backend.wait_exit(&vm).await;
            let lock = d.op_lock(&id);
            let _held = lock.lock().await;
            if d.live(&id)
                .is_some_and(|l| l.vm.pid == vm.pid && l.vm.start_time == vm.start_time)
            {
                d.on_vm_exit(&id, &name);
            }
        });
        Ok(live)
    }

    fn on_vm_exit(&self, id: &str, name: &str) {
        let Some(live) = self.live.lock().unwrap().remove(id) else {
            return;
        };
        if let Some(u) = &live.vm.cgroup_unit {
            pocket_vmm::cgroup::stop_scope(u);
        }
        if live.stopping.load(Ordering::SeqCst) {
            return;
        }
        tracing::warn!("{name}: VMM exited unexpectedly");
        if let Ok(Some(rec)) = self.db(|s| s.pocket(name)) {
            let _ = self.db(|s| s.set_vm(id, None));
            let _ = self.set_state(
                &rec,
                PocketState::Broken {
                    reason: format!(
                        "the VM exited unexpectedly (log: {})",
                        self.paths.pocket_dir(id).join("vmm.log").display()
                    ),
                },
            );
        }
    }

    /// Ends the VM of a pocket this daemon could not connect to, mostly one that an older pocket
    /// started. Two VMs on one disk would destroy it. It saves its files first if it still can.
    pub(crate) async fn end_leftover(&self, rec: &PocketRecord) -> R<()> {
        let vm = rec.vm_json.as_deref();
        if let Some(vm) = vm.and_then(|j| serde_json::from_str::<VmHandle>(j).ok()) {
            let mut mode = StopMode::Kill;
            if self.backend.adopt(&vm).await.is_ok() {
                // It may be paused, and answers only when it runs.
                let _ = self.backend.resume(&vm).await;
                match GuestConn::shut_down_any(&vm.vsock_uds).await {
                    Ok(()) => mode = StopMode::Graceful { timeout_ms: 5000 },
                    Err(e) => tracing::warn!(
                        "{}: its VM could not save its last writes: {e}",
                        rec.info.name
                    ),
                }
            }
            self.backend
                .stop(&vm, mode)
                .await
                .map_err(|e| err(ErrorCode::Vmm, format!("end the old VM process: {e}")))?;
        }
        for pid in crate::strays::vm_in(&self.paths.pocket_runtime(&rec.info.id)) {
            crate::strays::end_process(pid).await;
        }
        self.used_up(rec, None).map(drop)
    }

    /// A VM that ended after it began to wake starts from its disk next.
    fn ended_waking(&self, rec: &PocketRecord) {
        tracing::warn!("{}: ended after it began to wake", rec.info.name);
        match self.used_up(rec, None) {
            Ok(_) => crate::lifecycle::remove_hibernations(self, &rec.info.id, None),
            Err(e) => tracing::error!("{}: {}", rec.info.name, e.message),
        }
    }

    /// After a daemon restart: re-adopt VMs that still run, mark the rest broken.
    pub async fn readopt(self: &Arc<Self>) {
        let recs = match self.db(|s| s.pockets()) {
            Ok(r) => r,
            Err(e) => {
                tracing::error!("readopt: {}", e.message);
                return;
            }
        };
        let vms = crate::strays::vms();
        for rec in recs {
            let vm = rec.vm_json.as_deref();
            let vm = vm.and_then(|j| serde_json::from_str::<VmHandle>(j).ok());
            let dir = self.paths.pocket_runtime(&rec.info.id);
            for (pid, _) in vms.iter().filter(|(_, d)| *d == dir) {
                // The last pocketd ended before it could record it.
                if vm.as_ref().is_none_or(|vm| vm.pid != *pid as u32) {
                    tracing::warn!("{}: ended a VM process nobody knew", rec.info.name);
                    crate::strays::end_process(*pid).await;
                }
            }
            let unfinished = rec.info.state == PocketState::Creating
                && matches!(rec.info.kind, PocketKind::Folder);
            if unfinished || crate::lease::is_over(&rec) {
                if let Err(e) = self.remove(&rec.info.id).await {
                    tracing::warn!("{}: remove: {}", rec.info.name, e.message);
                }
                continue;
            }
            // Also while it sleeps.
            crate::lease::watch(self, &rec);
            match rec.info.state {
                PocketState::Running | PocketState::Paused => {}
                // Its process was still there when an earlier try failed.
                PocketState::Broken { .. } if rec.vm_json.is_some() => {}
                PocketState::Creating => {
                    let _ = self.set_state(
                        &rec,
                        PocketState::Broken {
                            reason: "pocketd stopped while the VM was being created".into(),
                        },
                    );
                    continue;
                }
                // It was waking, and may have run since.
                PocketState::Hibernated
                    if vm
                        .as_ref()
                        .is_some_and(|vm| pocket_vmm::process::alive(vm.pid, vm.start_time)) => {}
                PocketState::Hibernated if rec.vm_json.is_some() => {
                    self.ended_waking(&rec);
                    continue;
                }
                PocketState::Hibernated | PocketState::Stopped => {
                    let keep = Self::meta(&rec).hibernation.map(|(dir, _)| dir);
                    crate::lifecycle::remove_hibernations(self, &rec.info.id, keep.as_deref());
                    continue;
                }
                PocketState::Broken { .. } => continue,
            }
            let process = vm.as_ref().map(|vm| (vm.pid, vm.start_time));
            let result = async {
                let vm = vm.ok_or_else(|| err(ErrorCode::Internal, "no VM recorded"))?;
                let end = tokio::time::Instant::now() + pocket_vmm::patience();
                while let Err(e) = self.backend.adopt(&vm).await {
                    if !pocket_vmm::process::alive(vm.pid, vm.start_time)
                        || tokio::time::Instant::now() >= end
                    {
                        return Err(err(ErrorCode::Vmm, e.to_string()));
                    }
                    tokio::time::sleep(Duration::from_millis(250)).await;
                }
                // A paused guest cannot accept the control connection; the idle manager pauses it
                // again if it stays idle. One that is said to run may be paused, too, if the last
                // pocketd ended while it saved the VM's memory.
                pocket_vmm::run_again(&*self.backend, &vm, pocket_vmm::patience())
                    .await
                    .map_err(|e| err(ErrorCode::Vmm, e.to_string()))?;
                let (proxy, hooks) = self.egress(&rec)?;
                let mut tasks = net::listen(self, &rec, &vm.vsock_uds, proxy.clone())?;
                self.agent_listener(&rec, &vm.vsock_uds, &mut tasks)?;
                self.attach_guest(
                    &rec,
                    vm,
                    proxy,
                    hooks,
                    &mut tasks,
                    GuestSetup {
                        configure: false,
                        // It stood still, or is still sealed for a sleep or from one.
                        restore: Some(Restore::Own),
                        pre: None,
                    },
                )
                .await
            }
            .await;
            match result {
                Ok(_) => {
                    if rec.info.state != PocketState::Running {
                        let _ = self.set_state(&rec, PocketState::Running);
                    }
                    tracing::info!("{}: re-adopted running VM", rec.info.name)
                }
                Err(e) => {
                    // A process that is just ending still counts as alive, but does not answer.
                    if let (PocketState::Hibernated, Some((pid, start))) =
                        (&rec.info.state, process)
                    {
                        let end = pocket_vmm::process::wait_exit(pid, start);
                        if let Ok(Ok(())) = tokio::time::timeout(Duration::from_secs(2), end).await
                        {
                            self.ended_waking(&rec);
                            continue;
                        }
                    }
                    let _ = self.set_state(
                        &rec,
                        PocketState::Broken {
                            reason: format!(
                                "could not re-adopt the VM after a daemon restart: {}. Its files \
                                 are kept: `pocket start {}`",
                                e.message, rec.info.name
                            ),
                        },
                    );
                }
            }
        }
    }

    /// Runs `setup` in the project and keeps the resulting disk as the project template.
    async fn build_template(
        self: &Arc<Self>,
        live: &Live,
        tpl: &Path,
        key: &str,
        snapshot: Option<(&str, crate::templates::Shape, &Layers, &str)>,
        of: crate::templates::ProjectPart<'_>,
    ) -> R<()> {
        // The stand-ins of its logins stay, for this VM goes on with them; the template says
        // which ones they are.
        crate::provision::sh(
            &live.guest,
            None,
            "rm -rf /tmp/pocket-paste; sync",
            vec![],
            "clean the template",
        )
        .await?;
        if let Some((pkey, shape, layers, preset)) = snapshot {
            let rec = self.find_exact(&live.id)?;
            match crate::templates::snapshot_pocket(
                self, live, &rec, pkey, shape, layers, preset, "project", None, of,
            )
            .await
            {
                Ok(()) => {
                    let mut m = Self::meta(&self.find_exact(&live.id)?);
                    m.snapshot_template = Some(pkey.to_string());
                    m.template = Some(key.to_string());
                    let _ = self.save_meta(&live.id, &m);
                    return Ok(());
                }
                Err(e) => tracing::warn!(
                    "{}: project snapshot: {}; keeping a disk template",
                    live.name,
                    e.message
                ),
            }
        }
        let disk = self.paths.pocket_dir(&live.id).join("disk.raw");
        let tmp = tpl.with_extension(format!("{}.tmp", live.id));
        let _ = std::fs::remove_file(&tmp);
        self.backend
            .pause(&live.vm)
            .await
            .map_err(|e| err(ErrorCode::Vmm, e.to_string()))?;
        let copied = pocket_image::disk::clone_disk(&disk, &tmp);
        pocket_vmm::run_again(&*self.backend, &live.vm, pocket_vmm::patience())
            .await
            .map_err(|e| err(ErrorCode::Vmm, e.to_string()))?;
        let logins = Self::meta(&self.find_exact(&live.id)?).stand_ins();
        let saved = copied.map_err(|e| e.to_string()).and_then(|m| {
            crate::templates::publish_disk(&tmp, tpl, &logins, of.incomplete)
                .map(|()| m)
                .map_err(|e| e.to_string())
        });
        match saved {
            Ok(mode) => tracing::info!("{}: project template {key} saved via {mode:?}", live.name),
            Err(e) => tracing::warn!("{}: save project template: {e}", live.name),
        }
        if let Ok(Some(rec)) = self.db(|s| s.pocket(&live.name)) {
            let mut m = Self::meta(&rec);
            m.template = Some(key.to_string());
            let _ = self.save_meta(&live.id, &m);
        }
        Ok(())
    }

    /// Injected secrets for a new pocket: placeholders generated now and kept in its meta.
    fn select_secrets(&self, req: &NewPocket) -> R<Vec<InjectedSecret>> {
        let all = self.db(|s| s.secrets())?;
        let names: Vec<String> = match &req.secrets {
            None if req.logins.unwrap_or(req.kind.is_kept()) => {
                let old = |r: &&pocket_store::SecretRecord| !secrets::is_old_chatgpt(r);
                all.iter().filter(old).map(|r| r.name.clone()).collect()
            }
            None => vec![],
            Some(v) => v.clone(),
        };
        let mut out: Vec<InjectedSecret> = vec![];
        for n in names.iter().chain(req.copy_secrets.iter()) {
            if out.iter().any(|o| &o.name == n) {
                continue;
            }
            let rec = all.iter().find(|r| &r.name == n).ok_or_else(|| {
                err(ErrorCode::NotFound, format!("no secret named {n:?}"))
                    .hint("`pocket secrets ls` lists secrets; add one with `pocket login` or `pocket secrets add`")
            })?;
            let info = secrets::info_from_record(rec);
            if secrets::is_old_chatgpt(rec) {
                return Err(err(
                    ErrorCode::BadRequest,
                    format!("{n} is a ChatGPT login of an older pocket, which is not used any more"),
                )
                .hint("run `codex login`, then `pocket login openai --from-codex`: VMs then use Codex's own login"));
            }
            let value = self.vault.get(n)?.ok_or_else(|| {
                err(
                    ErrorCode::HostSetup,
                    format!("secret {n} has no stored value ({})", info.storage),
                )
                .hint(format!(
                    "store it again with `pocket secrets add {n}` or `pocket login`"
                ))
            })?;
            let mut s = InjectedSecret {
                name: n.clone(),
                copy_in: req.copy_secrets.contains(n),
                ..Default::default()
            };
            s.placeholder = secrets::placeholder(&value);
            if s.copy_in {
                tracing::warn!("secret {n}: real value copied into the new VM (--copy-secret)");
            }
            out.push(s);
        }
        Ok(out)
    }

    fn agent_listener(
        self: &Arc<Self>,
        rec: &PocketRecord,
        vsock_uds: &Path,
        tasks: &mut Vec<JoinHandle<()>>,
    ) -> R<()> {
        if !Self::meta(rec).ssh_agent {
            return Ok(());
        }
        let path =
            pocket_vmm::vsock::host_listener_path(vsock_uds, pocket_proto::guest::SSH_AGENT_PORT);
        tasks.push(
            crate::sshagent::listen(self, &rec.info.name, &path).map_err(|e| {
                err(
                    ErrorCode::HostSetup,
                    format!("listen on {}: {e}", path.display()),
                )
            })?,
        );
        Ok(())
    }

    /// The pocket's proxy context with its interception hooks.
    fn egress(
        self: &Arc<Self>,
        rec: &PocketRecord,
    ) -> R<(Arc<pocket_net::proxy::ProxyCtx>, Arc<PocketHooks>)> {
        let meta = Self::meta(rec);
        let all = self.db(|s| s.secrets())?;
        let mut items = vec![];
        for m in &meta.secrets {
            let Some(r) = all.iter().find(|r| r.name == m.name) else {
                tracing::warn!(
                    "{}: secret {} no longer exists; not injected",
                    rec.info.name,
                    m.name
                );
                continue;
            };
            if secrets::is_old_chatgpt(r) {
                continue;
            }
            let info = secrets::info_from_record(r);
            let real = match self.vault.get(&m.name) {
                Ok(Some(v)) => v,
                Ok(None) => {
                    tracing::warn!(
                        "{}: secret {} has no value; not injected",
                        rec.info.name,
                        m.name
                    );
                    continue;
                }
                Err(e) => return Err(e),
            };
            items.push(inject::Item {
                info,
                real,
                meta: m.clone(),
            });
        }
        let (resolver, connector) = net::upstream();
        let hooks = Arc::new(PocketHooks::new(
            rec.info.id.clone(),
            items,
            meta.logins.clone(),
            self.logins.clone(),
            inject::Net {
                resolver,
                connector,
                tls: self.upstream_tls(),
            },
            Arc::downgrade(self),
        ));
        *hooks.guard.write().unwrap() = crate::guard::for_pocket(&meta, &hooks);
        let mitm = Arc::new(pocket_net::mitm::Mitm {
            ca: self.ca()?,
            client: self.upstream_tls(),
            hooks: hooks.clone(),
        });
        let proxy = net::proxy_ctx(self, rec, &meta.allow, Some(mitm))?;
        for d in &meta.deny {
            if let Ok(r) = pocket_net::policy::Rule::parse(d) {
                proxy.policy.write().unwrap().deny.push(r);
            }
        }
        Ok((proxy, hooks))
    }

    pub async fn start(self: &Arc<Self>, name: &str) -> R<PocketInfo> {
        self.start_in(name, None).await
    }

    /// `t`: the terminal the first session is for.
    pub async fn start_in(self: &Arc<Self>, name: &str, t: Option<&Terminal>) -> R<PocketInfo> {
        let id = self.find(name)?.info.id;
        let lock = self.op_lock(&id);
        let _g = lock.lock().await;
        // While waiting it may have been put to sleep.
        let rec = self.find_exact(&id)?;
        if self.live(&id).is_some() || rec.info.state == PocketState::Hibernated {
            drop(_g);
            return self.resume(&id).await;
        }
        self.start_locked(rec, Some(t)).await
    }

    /// `first`: the terminal of its first session, if there is to be one at all.
    pub(crate) async fn start_locked(
        self: &Arc<Self>,
        rec: PocketRecord,
        first: Option<Option<&Terminal>>,
    ) -> R<PocketInfo> {
        let layers = presets::layers_of(self, &rec.info)?;
        self.end_leftover(&rec).await?;
        let rec = self.with_wanted(rec)?;
        let live = self.boot(&rec, &layers, Launch::Cold).await?;
        self.db(|s| s.set_image_digest(&rec.info.id, &layers.base.digest))?;
        self.set_state(&rec, PocketState::Running)?;
        if let Some(t) = first {
            crate::provision::settings(self, &live).await?;
            self.first_session(&rec, &live, t).await?;
        }
        Ok(self.info(self.again(&rec)?))
    }

    pub async fn first_session(
        &self,
        rec: &PocketRecord,
        live: &Live,
        t: Option<&Terminal>,
    ) -> R<()> {
        let command = Self::meta(rec).command;
        let (rows, cols) = t.map_or((24, 80), |t| (t.rows, t.cols));
        let (term, terminfo) = t.map_or((None, None), |t| (t.term.clone(), t.terminfo.clone()));
        let at = t.map(|t| t.at.as_path());
        let name = Some("shell");
        self.create_session_with(live, name, command, rows, cols, term, terminfo, at)
            .await
            .map(drop)
    }

    /// The record with the size and shell it should have now, for a full start.
    fn with_wanted(&self, mut rec: PocketRecord) -> R<PocketRecord> {
        let mut meta = Self::meta(&rec);
        let w = crate::setup::wanted(&rec, &meta);
        if (w.cpus, w.memory_mib) != (rec.info.vcpus, rec.info.memory_mib) {
            self.db(|s| s.set_size(&rec.info.id, w.cpus, w.memory_mib))?;
            rec.info.vcpus = w.cpus;
            rec.info.memory_mib = w.memory_mib;
        }
        if w.disk_mib << 20 > rec.info.disk_bytes {
            let disk = self.paths.pocket_dir(&rec.info.id).join("disk.raw");
            let bytes = w.disk_mib << 20;
            // Only ever longer; pocket-init makes the file system follow.
            let grown = std::fs::OpenOptions::new().write(true).open(&disk);
            grown
                .and_then(|f| match f.metadata()?.len() < bytes {
                    true => f.set_len(bytes),
                    false => Ok(()),
                })
                .map_err(|e| err(ErrorCode::HostSetup, format!("{}: {e}", disk.display())))?;
            self.db(|s| s.set_disk(&rec.info.id, bytes))?;
            rec.info.disk_bytes = bytes;
        }
        if let (Some(a), Some(shell)) = (&mut meta.account, w.shell)
            && a.shell != shell
        {
            a.shell = shell;
            self.save_meta(&rec.info.id, &meta)?;
            rec.meta_json = serde_json::to_string(&meta).unwrap();
        }
        Ok(rec)
    }

    pub async fn resize(
        &self,
        name: &str,
        cpus: Option<u8>,
        memory_mib: Option<u32>,
        disk_mib: Option<u64>,
        reset: bool,
    ) -> R<PocketInfo> {
        crate::setup::check_size(cpus, memory_mib)?;
        let rec = self.find(name)?;
        let lock = self.op_lock(&rec.info.id);
        let _g = lock.lock().await;
        let rec = self.again(&rec)?;
        let mut meta = Self::meta(&rec);
        if reset {
            (meta.own_cpus, meta.own_memory_mib) = (None, None);
            meta.follows_settings = true;
        }
        if let Some(mib) = disk_mib {
            let now = rec.info.disk_bytes >> 20;
            if mib < now {
                return Err(err(
                    ErrorCode::BadRequest,
                    format!(
                        "{} has a disk of {}, and a disk can only grow",
                        rec.info.name,
                        crate::setup::size(now)
                    ),
                )
                .hint(
                    "it takes only the space its files need; a new VM can have a smaller disk: \
                     `pocket config --disk SIZE`",
                ));
            }
            if mib > crate::config::MAX_DISK_MIB {
                return Err(err(
                    ErrorCode::BadRequest,
                    "a disk has to be smaller than 16 TB",
                ));
            }
            meta.own_disk_mib = Some(mib);
        }
        meta.own_cpus = cpus.or(meta.own_cpus);
        meta.own_memory_mib = memory_mib.or(meta.own_memory_mib);
        self.save_meta(&rec.info.id, &meta)?;
        Ok(self.info(self.again(&rec)?))
    }

    /// Tells a VM which host port answers inside (V34). Whether it does is decided on the
    /// host, for each connection.
    pub async fn send_host_port(&self, live: &Live) {
        if live.paused.load(Ordering::SeqCst) {
            return;
        }
        let offline = self
            .db(|s| s.pocket(&live.name))
            .ok()
            .flatten()
            .is_none_or(|r| r.info.net_profile == "offline");
        let port = crate::config::model_port().unwrap_or_else(|e| {
            tracing::warn!("{}: {e}", live.name);
            None
        });
        let req = HostReq::HostPort {
            port: port.filter(|_| !offline),
        };
        if let Err(e) = live.guest.request(req).await {
            tracing::warn!("{}: {e}", live.name);
        }
    }

    /// Real logins and stored secrets, to keep them out of files that go into a VM.
    pub fn known_secrets(&self) -> Vec<String> {
        let mut out = vec![];
        for r in self.db(|s| s.secrets()).unwrap_or_default() {
            out.extend(self.vault.get(&r.name).ok().flatten());
        }
        for a in crate::logins::AGENTS {
            for l in &self.logins.of(a).logins {
                match &l.secret {
                    crate::logins::Secret::Key(k) => out.push(k.clone()),
                    crate::logins::Secret::Account(x) => {
                        out.extend([x.access.clone(), x.refresh.clone()]);
                        out.extend(x.id_token.clone());
                    }
                }
            }
        }
        out.retain(|k| k.len() >= 8);
        out
    }

    async fn shutdown_live(&self, live: &Live) -> R<()> {
        live.stopping.store(true, Ordering::SeqCst);
        if live.paused.load(Ordering::SeqCst) {
            let _ = self.backend.resume(&live.vm).await;
        }
        let most = crate::guest::SHUTDOWN_LIMIT;
        let ask = HostReq::Shutdown { timeout_ms: 3000 };
        let asked = tokio::time::timeout(most, live.guest.request_id(ask, most)).await;
        let mode = if matches!(asked, Ok(Ok(_)))
            || (matches!(asked, Ok(Err(crate::guest::GuestConnError::Closed)))
                && pocket_vmm::process::alive(live.vm.pid, live.vm.start_time)
                && GuestConn::shut_down_any(&live.vm.vsock_uds).await.is_ok())
        {
            StopMode::Graceful { timeout_ms: 5000 }
        } else {
            StopMode::Kill
        };
        self.backend
            .stop(&live.vm, mode)
            .await
            .map_err(|e| err(ErrorCode::Vmm, e.to_string()))
    }

    pub(crate) fn record_sleep(
        &self,
        rec: &PocketRecord,
        snapshot: Option<(String, pocket_vmm::HostFingerprint)>,
    ) -> R<()> {
        self.db(|s| {
            let Some(current) = s.pockets()?.into_iter().find(|r| r.info.id == rec.info.id) else {
                return Ok(());
            };
            let mut m = Self::meta(&current);
            m.hibernation = snapshot;
            s.set_vm_and_meta(&rec.info.id, None, &serde_json::to_string(&m).unwrap())
        })
    }

    pub async fn stop(self: &Arc<Self>, name: &str) -> R<PocketInfo> {
        let rec = self.find(name)?;
        let lock = self.op_lock(&rec.info.id);
        let _g = lock.lock().await;
        self.stop_locked(&self.again(&rec)?).await
    }

    pub(crate) async fn stop_locked(self: &Arc<Self>, rec: &PocketRecord) -> R<PocketInfo> {
        if matches!(
            rec.info.state,
            PocketState::Broken { .. } | PocketState::Hibernated
        ) {
            self.end_leftover(rec).await?;
        } else {
            let live = self.running(rec)?;
            self.shutdown_live(&live).await?;
            self.live.lock().unwrap().remove(&rec.info.id);
        }
        self.record_sleep(rec, None)?;
        crate::lifecycle::remove_hibernations(self, &rec.info.id, None);
        self.set_state(rec, PocketState::Stopped)?;
        crate::images::spawn_auto(self);
        Ok(self.info(self.again(rec)?))
    }

    pub async fn remove(self: &Arc<Self>, name: &str) -> R<()> {
        let rec = self.find_whole(name)?;
        let lock = self.op_lock(&rec.info.id);
        let _g = lock.lock().await;
        self.remove_locked(&self.again(&rec)?).await
    }

    pub(crate) async fn remove_locked(self: &Arc<Self>, rec: &PocketRecord) -> R<()> {
        if let Some(live) = self.live(&rec.info.id) {
            // Its disk goes, so only files in shared folders are worth saving.
            let shares = !Self::meta(rec).shares.is_empty();
            if !shares || self.shutdown_live(&live).await.is_err() {
                live.stopping.store(true, Ordering::SeqCst);
                self.backend
                    .stop(&live.vm, StopMode::Kill)
                    .await
                    .map_err(|e| err(ErrorCode::Vmm, format!("end the VM process: {e}")))?;
            }
            self.live.lock().unwrap().remove(&rec.info.id);
        } else {
            // Before its files go: what still runs could not be found any more.
            self.end_leftover(rec).await?;
        }
        let _ = std::fs::remove_dir_all(self.paths.pocket_runtime(&rec.info.id));
        let dir = self.paths.pocket_dir(&rec.info.id);
        std::fs::remove_dir_all(&dir)
            .or_else(|e| {
                if e.kind() == std::io::ErrorKind::NotFound {
                    Ok(())
                } else {
                    Err(e)
                }
            })
            .map_err(|e| {
                err(
                    ErrorCode::Internal,
                    format!("remove {}: {e}", dir.display()),
                )
            })?;
        self.db(|s| s.delete_pocket(&rec.info.id))?;
        crate::project::forget(self, rec);
        self.drop_approvals(&rec.info.name);
        self.emit(Event::PocketState {
            name: rec.info.name.clone(),
            from: rec.info.state.clone(),
            to: PocketState::Stopped,
            at: now_ms(),
        });
        tracing::info!("{}: removed", rec.info.name);
        crate::images::spawn_auto(self);
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn exec(
        &self,
        name: &str,
        argv: Vec<String>,
        env: Vec<(String, String)>,
        cwd: Option<String>,
        at: Option<&Path>,
        tty: Option<(u16, u16)>,
        root: bool,
    ) -> R<(u64, PathBuf, u32)> {
        let rec = self.find(name)?;
        let live = self.running(&rec)?;
        let cwd = match (cwd, at) {
            (Some(c), _) => c,
            (None, at) => self.dir_inside(&live, at).await?,
        };
        let _ = self.db(|s| s.touch(&rec.info.id, now_ms()));
        let (id, reply) = live
            .guest
            .request_id(
                HostReq::Exec {
                    argv,
                    env,
                    cwd,
                    pty: tty.map(|(rows, cols)| PtySize { rows, cols }),
                    user: if root { None } else { live.user.clone() },
                    by_user: true,
                },
                Duration::from_secs(30),
            )
            .await
            .map_err(guest_err)?;
        match reply {
            Reply::ExecStarted { .. } => Ok((id, live.vm.vsock_uds.clone(), live.vm.pid)),
            other => Err(err(ErrorCode::Guest, format!("unexpected reply {other:?}"))),
        }
    }

    /// Where a folder of the host is inside; the project's top for one outside of it. An empty
    /// folder is not part of the project's files, so it may have to be made.
    pub async fn dir_inside(&self, live: &Live, at: Option<&Path>) -> R<String> {
        let rec = self.find_exact(&live.id)?;
        let below = match (&rec.info.repo_path, at) {
            (Some(top), Some(at)) => at
                .canonicalize()
                .ok()
                .and_then(|p| Some(p.strip_prefix(top).ok()?.to_str()?.to_string())),
            _ => None,
        };
        let Some(below) = below.filter(|b| !b.is_empty()) else {
            return Ok(live.dir.clone());
        };
        let dir = format!("{}/{below}", live.dir);
        let user = live.user.as_deref();
        let args = &[dir.as_str()];
        let made =
            crate::provision::sh_args(&live.guest, user, "mkdir -p \"$1\"", args, vec![], "folder");
        Ok(match made.await {
            Ok(_) => dir,
            Err(_) => live.dir.clone(),
        })
    }

    pub async fn sessions(&self, name: &str) -> R<Vec<SessionInfo>> {
        let rec = self.find(name)?;
        let live = self.running(&rec)?;
        list_sessions(&live).await
    }

    pub async fn create_session(
        &self,
        live: &Live,
        name: Option<&str>,
        argv: Option<Vec<String>>,
        rows: u16,
        cols: u16,
        term: Option<String>,
    ) -> R<String> {
        self.create_session_with(live, name, argv, rows, cols, term, None, None)
            .await
    }

    /// `terminfo`: the client's compiled entry for `term`, used when the image lacks one.
    #[allow(clippy::too_many_arguments)]
    pub async fn create_session_with(
        &self,
        live: &Live,
        name: Option<&str>,
        argv: Option<Vec<String>>,
        rows: u16,
        cols: u16,
        term: Option<String>,
        terminfo: Option<Vec<u8>>,
        at: Option<&Path>,
    ) -> R<String> {
        let existing = list_sessions(live).await?;
        let cwd = self.dir_inside(live, at).await?;
        let name = match name {
            Some(n) => n.to_string(),
            None => (1..)
                .map(|i| {
                    if i == 1 {
                        "shell".to_string()
                    } else {
                        format!("shell-{i}")
                    }
                })
                .find(|n| !existing.iter().any(|s| &s.name == n))
                .unwrap(),
        };
        let argv = argv.unwrap_or_else(|| {
            ["/bin/sh", "-c", "exec \"${SHELL:-/bin/sh}\" -l"]
                .map(String::from)
                .to_vec()
        });
        let term = term.unwrap_or_else(|| "xterm-256color".into());
        ensure_terminfo(live, &term, terminfo).await;
        let env = vec![("TERM".to_string(), term)];
        live.guest
            .request(HostReq::SessionCreate {
                name: name.clone(),
                argv,
                env,
                cwd,
                size: PtySize {
                    rows: rows.max(1),
                    cols: cols.max(1),
                },
                user: live.user.clone(),
            })
            .await
            .map_err(guest_err)?;
        Ok(name)
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn session_create(
        &self,
        pocket: &str,
        name: Option<String>,
        argv: Option<Vec<String>>,
        rows: u16,
        cols: u16,
        term: Option<String>,
        terminfo: Option<Vec<u8>>,
        at: Option<&Path>,
    ) -> R<String> {
        let rec = self.find(pocket)?;
        let live = self.running(&rec)?;
        if let Some(n) = &name
            && !pocket_proto::guest::valid_name(n)
        {
            return Err(err(
                ErrorCode::BadRequest,
                format!("invalid session name {n:?}"),
            ));
        }
        let name = name.as_deref();
        self.create_session_with(&live, name, argv, rows, cols, term, terminfo, at)
            .await
    }

    pub async fn session_kill(&self, pocket: &str, session: &str, signal: i32) -> R<()> {
        let rec = self.find(pocket)?;
        let live = self.running(&rec)?;
        live.guest
            .request(HostReq::SessionKill {
                name: session.into(),
                signal,
            })
            .await
            .map_err(guest_err)?;
        Ok(())
    }

    pub async fn attach_authorize(
        &self,
        pocket: &str,
        session: Option<String>,
    ) -> R<(String, PathBuf, Vec<u8>)> {
        let rec = self.find(pocket)?;
        let live = self.running(&rec)?;
        let session = match session {
            Some(s) => s,
            None => {
                let list = list_sessions(&live).await?;
                match list.iter().rev().find(|s| s.exited.is_none()) {
                    Some(s) => s.name.clone(),
                    None => self.create_session(&live, None, None, 24, 80, None).await?,
                }
            }
        };
        let token = random_bytes(pocket_proto::guest::ATTACH_TOKEN_LEN);
        live.guest
            .request(HostReq::AuthorizeAttach {
                session: session.clone(),
                token: token.clone(),
            })
            .await
            .map_err(guest_err)?;
        let _ = self.db(|s| s.touch(&rec.info.id, now_ms()));
        Ok((session, live.vm.vsock_uds.clone(), token))
    }

    pub async fn boot_builder(
        self: &Arc<Self>,
        rec: &PocketRecord,
        layers: &Layers,
    ) -> R<Arc<Live>> {
        self.boot(rec, layers, Launch::Cold).await
    }

    pub async fn stop_builder(&self, live: &Live) {
        if self.shutdown_live(live).await.is_err() {
            let _ = self.backend.stop(&live.vm, StopMode::Kill).await;
        }
        self.live.lock().unwrap().remove(&live.id);
    }

    /// Stops every live VM's supervision without stopping VMs (daemon shutdown).
    /// Before the computer goes down or the user logs out. systemd gives 90 s.
    pub async fn stop_all(self: &Arc<Self>) {
        let all: Vec<String> = self.live.lock().unwrap().keys().cloned().collect();
        let mut stopping = tokio::task::JoinSet::new();
        for id in all {
            let d = self.clone();
            stopping.spawn(async move {
                if let Err(e) = d.stop(&id).await {
                    tracing::warn!("{id}: not stopped cleanly: {}", e.message);
                }
            });
        }
        let done = async { while stopping.join_next().await.is_some() {} };
        let _ = tokio::time::timeout(Duration::from_secs(60), done).await;
    }

    pub fn detach_all(&self) {
        for (_, l) in self.live.lock().unwrap().drain() {
            l.stopping.store(true, Ordering::SeqCst);
        }
    }
}

/// Project template key: base image, setup command and the content of its inputs, disk size.
pub fn template_key(
    image: &str,
    s: &pocket_proto::rpc::Setup,
    disk_bytes: u64,
    dir: &str,
) -> String {
    use sha2::Digest;
    let mut h = sha2::Sha256::new();
    h.update(b"pocket-project-template-v4\0");
    h.update(dir.as_bytes());
    h.update(b"\0");
    h.update(image.as_bytes());
    h.update(b"\0");
    h.update(s.command.as_bytes());
    for (p, d) in &s.inputs {
        h.update(format!("\0{p}\0{d}").as_bytes());
    }
    h.update(disk_bytes.to_le_bytes());
    hex(&h.finalize()[..8])
}

/// The restore hook (CONTRACTS.md invariant): new RNG seed, clock and identity before the
/// guest serves anything else. A sealed guest refuses sessions and execs until it ran.
pub async fn restore_hook(
    guest: &GuestConn,
    hostname: &str,
    machine_id: &str,
    generation: u64,
    kind: Restore,
) -> R<()> {
    guest
        .request_id(
            HostReq::Restored {
                generation,
                rng_seed: random_bytes(RNG_SEED_LEN),
                time_unix_nanos: SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map(|d| d.as_nanos())
                    .unwrap_or(0),
                hostname: hostname.to_string(),
                machine_id: machine_id.to_string(),
                clone: kind == Restore::Clone,
            },
            Duration::from_secs(10),
        )
        .await
        .map_err(|e| err(ErrorCode::Guest, format!("restore hook: {e}")))?;
    Ok(())
}

pub fn guest_err(e: crate::guest::GuestConnError) -> RpcError {
    use crate::guest::GuestConnError as G;
    use pocket_proto::guest::ErrorKind as K;
    match e {
        G::Guest(g) => {
            let code = match g.kind {
                K::NotFound => ErrorCode::NotFound,
                K::AlreadyExists => ErrorCode::AlreadyExists,
                K::InvalidRequest => ErrorCode::BadRequest,
                _ => ErrorCode::Guest,
            };
            err(code, g.message)
        }
        other => err(ErrorCode::Guest, other.to_string()),
    }
}

pub async fn list_sessions(live: &Live) -> R<Vec<SessionInfo>> {
    match live
        .guest
        .request(HostReq::SessionList)
        .await
        .map_err(guest_err)?
    {
        Reply::Sessions(s) => Ok(s),
        other => Err(err(ErrorCode::Guest, format!("unexpected reply {other:?}"))),
    }
}

/// Sessions get the user's `TERM`; when the image has no terminfo entry for it (a new
/// terminal), the client's compiled entry (else the daemon host's) is copied in. Data only.
async fn ensure_terminfo(live: &Live, term: &str, from_client: Option<Vec<u8>>) {
    if !pocket_proto::rpc::valid_term(term) {
        return;
    }
    let first = term.chars().next().unwrap_or('x');
    for dir in [
        "/usr/share/terminfo",
        "/lib/terminfo",
        "/etc/terminfo",
        "/usr/lib/terminfo",
    ] {
        let probe = HostReq::FileRead {
            path: format!("{dir}/{first}/{term}"),
            max_bytes: 1,
        };
        if live.guest.request(probe).await.is_ok() {
            return;
        }
    }
    let Some(data) = from_client
        .filter(|d| !d.is_empty() && d.len() <= pocket_proto::rpc::MAX_TERMINFO)
        .or_else(|| pocket_proto::rpc::find_terminfo(term))
    else {
        tracing::info!(
            "{}: no terminfo for {term} in the image or on the host",
            live.name
        );
        return;
    };
    let dir = format!("/usr/share/terminfo/{first}");
    let _ = crate::provision::sh_args(
        &live.guest,
        None,
        "mkdir -p \"$1\"",
        &[&dir],
        vec![],
        "terminfo dir",
    )
    .await;
    match live
        .guest
        .request(HostReq::FileWrite {
            path: format!("{dir}/{term}"),
            mode: 0o644,
            data,
        })
        .await
    {
        Ok(_) => tracing::info!("{}: installed the host's terminfo for {term}", live.name),
        Err(e) => tracing::warn!("{}: install terminfo {term}: {e}", live.name),
    }
}

async fn run_setup(live: &Live, setup: &pocket_proto::rpc::Setup) -> R<()> {
    let started = std::time::Instant::now();
    let out = tokio::time::timeout(
        Duration::from_secs(1800),
        live.guest.exec(
            crate::guest::ExecReq {
                argv: &["/bin/sh", "-c", &setup.command],
                env: vec![],
                cwd: &live.dir,
                user: live.user.as_deref(),
                stdin: None,
            },
            1 << 20,
        ),
    )
    .await
    .map_err(|_| err(ErrorCode::Workspace, "setup ran for more than 30 minutes"))?
    .map_err(guest_err)?;
    if !out.ok() {
        let tail: String = {
            let t = format!(
                "{}{}",
                String::from_utf8_lossy(&out.stdout),
                out.stderr_text()
            );
            let lines: Vec<&str> = t.lines().collect();
            lines[lines.len().saturating_sub(20)..].join("\n")
        };
        return Err(err(
            ErrorCode::Workspace,
            format!(
                "setup `{}` failed ({:?}):\n{tail}",
                setup.command, out.status
            ),
        )
        .hint("fix sandbox.setup in pocket.toml"));
    }
    tracing::info!("{}: setup done in {:.1?}", live.name, started.elapsed());
    Ok(())
}

pub const DENY_BY_NAME: &str = "a denied site is blocked by name only: with the open web a program \
    can still reach its address or go through another site; `--net strict` allows only a list";

/// Whether a deny rule is a name, not an address or a range.
pub fn names_a_site(rule: &str) -> bool {
    !rule.contains(['[', '/']) && rule.bytes().any(|b| b.is_ascii_alphabetic()) && {
        rule.parse::<std::net::IpAddr>().is_err()
    }
}

/// Environment for every guest process. Unless everything `direct` works anyway, HTTP(S) goes
/// through the in-guest proxy, which can say why something was blocked.
fn guest_env(direct: bool) -> Vec<(String, String)> {
    let mut v = vec![
        ("POCKET".to_string(), "1".to_string()),
        // The project is a mount of its own: uv cannot link to it, and warns at every install.
        ("UV_LINK_MODE".into(), "copy".into()),
    ];
    if direct {
        return v;
    }
    let url = format!("http://127.0.0.1:{GUEST_PROXY_PORT}");
    for k in ["HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy"] {
        v.push((k.to_string(), url.clone()));
    }
    for k in ["NO_PROXY", "no_proxy"] {
        v.push((k.to_string(), "localhost,127.0.0.1,::1".to_string()));
    }
    v.push(("NODE_USE_ENV_PROXY".into(), "1".into()));
    // Node 22 warns on every start that the env-proxy agent is experimental.
    v.push((
        "NODE_OPTIONS".into(),
        "--disable-warning=UNDICI-EHPA".into(),
    ));
    v
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn a_request_that_crashes_is_answered() {
        let r = answered(async { if true { panic!("made up") } else { Ok(()) } }).await;
        assert_eq!(r.unwrap_err().code, ErrorCode::Internal);
        assert_eq!(answered(async { Ok(1) }).await.unwrap(), 1);
    }

    #[test]
    fn names() {
        assert!(valid_pocket_name("webapp-1") && valid_pocket_name("a"));
        assert!(!valid_pocket_name("-a") && !valid_pocket_name("a-") && !valid_pocket_name("A"));
        assert!(!valid_pocket_name(&"a".repeat(41)) && !valid_pocket_name("a_b"));
        assert_eq!(sanitize("My_Repo.rs"), "my-repo-rs");
        assert_eq!(sanitize("..."), "pocket");
    }
}
