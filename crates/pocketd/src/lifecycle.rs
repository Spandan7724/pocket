//! Pause / hibernate / resume and the idle manager (PERFORMANCE.md §Idle management).
//! Pause freezes the vCPUs; hibernate snapshots the sealed guest to the pocket dir and stops
//! the VMM; resume from either runs the restore hook (clock, RNG) before anything else.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use pocket_proto::guest::HostReq;
use pocket_proto::rpc::{ErrorCode, PocketInfo, PocketState, RpcError};
use pocket_store::PocketRecord;
use pocket_vmm::{SnapshotRef, StopMode};

use crate::daemon::{Daemon, Launch, Live, R, Restore, err, now_ms, restore_hook};

/// CPU use of an idle guest's VMM stays far below this share of one CPU.
const BUSY_CPU_PCT: f64 = 5.0;

fn vmm_err(e: pocket_vmm::VmmError) -> pocket_proto::rpc::RpcError {
    err(ErrorCode::Vmm, e.to_string())
}

impl Daemon {
    pub async fn pause(self: &Arc<Self>, name: &str) -> R<PocketInfo> {
        self.pause_when(name, false).await
    }
    async fn pause_when(self: &Arc<Self>, name: &str, idle_only: bool) -> R<PocketInfo> {
        let rec = self.find(name)?;
        let lock = self.op_lock(&rec.info.id);
        let _g = lock.lock().await;
        let rec = self.again(&rec)?;
        let live = self.running(&rec)?;
        if idle_only {
            let (s, idle) = signals(self, &rec, &live).await;
            let (ms, _) = thresholds(self, &rec);
            if rec.info.state != PocketState::Running
                || self.reserved.lock().unwrap().contains(&rec.info.id)
                || s.active()
                || ms == 0
                || idle < Duration::from_millis(ms)
            {
                return Ok(self.info(rec));
            }
        }
        if !live.paused.load(Ordering::SeqCst) {
            if let Err(e) = self.backend.pause(&live.vm).await {
                // The VMM may still do it later.
                self.go_on(&rec, &live).await?;
                return Err(vmm_err(e));
            }
            live.paused.store(true, Ordering::SeqCst);
            self.set_state(&rec, PocketState::Paused)?;
        }
        Ok(self.info(self.again(&rec)?))
    }

    /// Resumes a paused or hibernated pocket (no-op when running).
    pub async fn resume(self: &Arc<Self>, name: &str) -> R<PocketInfo> {
        let rec = self.find(name)?;
        let lock = self.op_lock(&rec.info.id);
        let _g = lock.lock().await;
        self.resume_locked(&self.again(&rec)?, Some(None)).await?;
        Ok(self.info(self.again(&rec)?))
    }

    /// Makes a pocket runnable for a request that needs its guest (attach, exec, diff…).
    /// Boxed: resuming boots, and booting sets up port forwards that call this.
    pub fn wake<'a>(
        self: &'a Arc<Self>,
        name: &'a str,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = R<bool>> + Send + 'a>> {
        self.wake_in(name, None)
    }

    /// Whether everything in it goes on. If its memory could not be used it was started again,
    /// with a first session for `t`.
    pub fn wake_in<'a>(
        self: &'a Arc<Self>,
        name: &'a str,
        t: Option<&'a crate::enter::Terminal>,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = R<bool>> + Send + 'a>> {
        Box::pin(async move {
            let rec = self.find(name)?;
            let sleeps = matches!(
                rec.info.state,
                PocketState::Paused | PocketState::Hibernated
            );
            if !sleeps && !self.reserved.lock().unwrap().contains(&rec.info.id) {
                return Ok(true);
            }
            let lock = self.op_lock(&rec.info.id);
            let _g = lock.lock().await;
            self.resume_locked(&self.again(&rec)?, Some(t)).await
        })
    }

    /// `first`: see [`Daemon::start_locked`].
    pub(crate) async fn resume_locked(
        self: &Arc<Self>,
        rec: &PocketRecord,
        first: Option<Option<&crate::enter::Terminal>>,
    ) -> R<bool> {
        match rec.info.state {
            PocketState::Paused => {
                let live = self.running(rec)?;
                self.resume_live(rec, &live).await.map(|()| true)
            }
            PocketState::Hibernated => self.resume_hibernated(rec, first).await,
            _ => Ok(true),
        }
    }

    async fn resume_live(&self, rec: &PocketRecord, live: &Live) -> R<()> {
        let started = Instant::now();
        self.backend.resume(&live.vm).await.map_err(vmm_err)?;
        self.unseal(rec, live).await?;
        live.paused.store(false, Ordering::SeqCst);
        self.send_host_port(live).await;
        let _ = self.db(|s| s.touch(&rec.info.id, now_ms()));
        self.set_state(rec, PocketState::Running)?;
        tracing::info!(
            "{}: resumed in {:.1} ms",
            rec.info.name,
            started.elapsed().as_secs_f64() * 1e3
        );
        Ok(())
    }

    /// The guest clock stood still while paused; reseed too, it costs nothing.
    async fn unseal(&self, rec: &PocketRecord, live: &Live) -> R<()> {
        let mut meta = Self::meta(&self.again(rec)?);
        meta.restore_generation += 1;
        let mid = meta
            .machine_id
            .get_or_insert_with(|| crate::daemon::hex(&crate::daemon::random_bytes(16)))
            .clone();
        restore_hook(
            &live.guest,
            &rec.info.name,
            &mid,
            meta.restore_generation,
            Restore::Own,
        )
        .await?;
        self.save_meta(&rec.info.id, &meta)?;
        Ok(())
    }

    /// After a VM stood still for something, or was meant to. It runs when this returns `Ok`;
    /// otherwise it is recorded as paused, and the next use of it tries again.
    pub(crate) async fn go_on(self: &Arc<Self>, rec: &PocketRecord, live: &Live) -> R<()> {
        let went = async {
            pocket_vmm::run_again(&*self.backend, &live.vm, pocket_vmm::patience())
                .await
                .map_err(vmm_err)?;
            self.unseal(rec, live).await
        }
        .await;
        let state = self.again(rec)?.info.state;
        let Err(e) = went else {
            live.paused.store(false, Ordering::SeqCst);
            if state == PocketState::Paused {
                self.set_state(rec, PocketState::Running)?;
            }
            return Ok(());
        };
        if !pocket_vmm::process::alive(live.vm.pid, live.vm.start_time) {
            // That is recorded elsewhere.
            return Err(e);
        }
        live.paused.store(true, Ordering::SeqCst);
        crate::memory::stuck(self, live);
        if state != PocketState::Paused {
            self.set_state(rec, PocketState::Paused)?;
        }
        let name = &rec.info.name;
        Err(err(
            ErrorCode::Vmm,
            format!(
                "VM {name} does not answer, so it is recorded as paused: {}",
                e.message
            ),
        )
        .hint(format!(
            "mostly the disk is very slow. Any use of the VM wakes it once it answers; \
             `pocket stop {name}` ends it and keeps its files"
        )))
    }

    async fn resume_hibernated(
        self: &Arc<Self>,
        rec: &PocketRecord,
        first: Option<Option<&crate::enter::Terminal>>,
    ) -> R<bool> {
        let started = Instant::now();
        // Refused, it sleeps on: that says nothing about whether its memory can be used.
        self.make_room(rec).await?;
        let resumed = self.resume_now(rec, first, started).await;
        crate::memory::booted(self, &rec.info.id);
        resumed
    }

    async fn resume_now(
        self: &Arc<Self>,
        rec: &PocketRecord,
        first: Option<Option<&crate::enter::Terminal>>,
        started: Instant,
    ) -> R<bool> {
        let mut rec = rec.clone();
        if rec.vm_json.is_some() {
            // One began to go on from this memory.
            self.end_leftover(&rec).await?;
            rec = self.again(&rec)?;
        }
        let meta = Self::meta(&rec);
        let snap = meta
            .hibernation
            .filter(|_| {
                meta.sleep_assets
                    .as_ref()
                    .is_some_and(|a| crate::templates::matches_assets(self, a))
            })
            .map(|(dir, host_fingerprint)| SnapshotRef {
                dir: self.paths.pocket_dir(&rec.info.id).join(dir),
                backend: self.backend.name().into(),
                host_fingerprint,
                disks: vec![],
            });
        // The saved memory refers to the exact image it ran on, never a newer build.
        let layers = crate::presets::layers(
            self,
            &rec.info.preset,
            &rec.info.image_digest,
            rec.info.tools_digest.as_deref(),
        );
        let resumed = match (snap, layers) {
            (None, _) => {
                Err("saved memory is unavailable or the kernel or system disk changed".into())
            }
            (Some(snap), Ok(layers)) => self
                .boot_now(&rec, &layers, Launch::Hibernation(snap))
                .await
                .map_err(|e| e.message),
            (_, Err(e)) => Err(e.message),
        };
        let goes_on = resumed.is_ok();
        match resumed {
            Ok(_) => {}
            Err(why) => {
                // Unusable (host kernel / VMM / pocket changed, file damaged): boot the disk
                // instead; running processes are lost, files not.
                tracing::warn!(
                    "{}: resume from hibernation failed ({why}); booting the disk",
                    rec.info.name
                );
                rec = self.again(&rec)?;
                let layers = crate::presets::layers_of(self, &rec.info)?;
                let live = self.boot_now(&rec, &layers, Launch::Cold).await?;
                self.db(|s| s.set_image_digest(&rec.info.id, &layers.base.digest))?;
                if let Some(t) = first {
                    self.set_state(&rec, PocketState::Running)?;
                    self.first_session(&rec, &live, t).await?;
                }
            }
        }
        let _ = self.db(|s| s.touch(&rec.info.id, now_ms()));
        self.set_state(&rec, PocketState::Running)?;
        tracing::info!(
            "{}: resumed from hibernation in {:.1} ms",
            rec.info.name,
            started.elapsed().as_secs_f64() * 1e3
        );
        Ok(goes_on)
    }

    /// One that was paused for being idle, unless someone came back to it meanwhile.
    async fn hibernate_idle(self: &Arc<Self>, rec: &PocketRecord) -> R<()> {
        let turn = crate::memory::saving(self, &rec.info.name, rec.info.memory_mib).await?;
        let lock = self.op_lock(&rec.info.id);
        let Ok(_g) = lock.try_lock() else {
            return Ok(());
        };
        let rec = self.again(rec)?;
        if rec.info.state == PocketState::Paused && can_sleep(self, &rec).await? {
            self.hibernate_now(&rec, turn).await?;
        }
        Ok(())
    }

    pub async fn hibernate(self: &Arc<Self>, name: &str) -> R<PocketInfo> {
        let rec = self.find(name)?;
        let lock = self.op_lock(&rec.info.id);
        let _g = lock.lock().await;
        self.hibernate_locked(&self.again(&rec)?).await
    }

    pub async fn hibernate_locked(self: &Arc<Self>, rec: &PocketRecord) -> R<PocketInfo> {
        if rec.info.state == PocketState::Hibernated {
            return Ok(self.info(rec.clone()));
        }
        let turn = crate::memory::saving(self, &rec.info.name, rec.info.memory_mib).await?;
        self.hibernate_now(rec, turn).await
    }

    /// `_turn`: waiting for it can take long, so whoever hibernates a VM because it is idle has
    /// it before looking whether it is.
    pub async fn hibernate_now(
        self: &Arc<Self>,
        rec: &PocketRecord,
        _turn: tokio::sync::MutexGuard<'_, ()>,
    ) -> R<PocketInfo> {
        let rec = rec.clone();
        if rec.info.state == PocketState::Hibernated {
            return Ok(self.info(rec));
        }
        let live = self.running(&rec)?;
        let m = Self::meta(&rec);
        if !m.shares.is_empty() || m.net_mode.as_deref() == Some("full") {
            return Err(err(
                ErrorCode::InvalidState,
                format!("VM {} has shared folders or a network card", rec.info.name),
            )
            .hint("VMs with --share-dir or --net full can be paused or stopped, not hibernated"));
        }
        let started = Instant::now();
        let dir_name = format!("hibernate-{}", now_ms());
        let dir = self.paths.pocket_dir(&rec.info.id).join(&dir_name);
        let snap: R<SnapshotRef> = async {
            if live.paused.load(Ordering::SeqCst) {
                self.backend.resume(&live.vm).await.map_err(vmm_err)?;
                live.paused.store(false, Ordering::SeqCst);
            }
            slim(self, &live).await;
            live.guest
                .request(HostReq::Seal { account: None })
                .await
                .map_err(|e| err(ErrorCode::Guest, format!("seal for hibernation: {e}")))?;
            self.backend.pause(&live.vm).await.map_err(vmm_err)?;
            let snap = self.backend.snapshot(&live.vm, &dir).await;
            let snap = snap.map_err(vmm_err)?;
            let disk = self.paths.pocket_dir(&rec.info.id).join("disk.raw");
            on_disk(&dir, disk, rec.info.memory_mib).await?;
            Ok(snap)
        }
        .await;
        let snap = match snap {
            Ok(s) => s,
            Err(e) => {
                tracing::warn!("{}: its memory was not saved: {}", rec.info.name, e.message);
                let _ = std::fs::remove_dir_all(&dir);
                self.go_on(&rec, &live).await?;
                return Err(RpcError {
                    message: format!(
                        "VM {} could not be put to sleep and runs on: {}",
                        rec.info.name, e.message
                    ),
                    ..e
                });
            }
        };
        crate::templates::set_private(&dir);
        live.stopping.store(true, Ordering::SeqCst);
        if let Err(e) = self.backend.stop(&live.vm, StopMode::Kill).await {
            // The next start ends it first.
            self.live.lock().unwrap().remove(&rec.info.id);
            let reason = format!("its process could not be ended for sleep: {e}");
            self.set_state(&rec, PocketState::Broken { reason })?;
            return Err(vmm_err(e));
        }
        self.live.lock().unwrap().remove(&rec.info.id);
        self.record_sleep(&rec, Some((dir_name.clone(), snap.host_fingerprint)))?;
        remove_hibernations(self, &rec.info.id, Some(&dir_name));
        self.set_state(&rec, PocketState::Hibernated)?;
        tracing::info!(
            "{}: hibernated in {:.1?} ({} MiB on disk)",
            rec.info.name,
            started.elapsed(),
            crate::templates::du(&dir) >> 20
        );
        Ok(self.info(self.again(&rec)?))
    }
}

/// Memory and disk of a VM belong together also after a power cut.
async fn on_disk(dir: &Path, disk: PathBuf, memory_mib: u32) -> R<()> {
    let dir = dir.to_path_buf();
    let sync = move || -> std::io::Result<()> {
        for f in std::fs::read_dir(&dir)? {
            std::fs::File::open(f?.path())?.sync_all()?;
        }
        std::fs::File::open(&dir)?.sync_all()?;
        std::fs::File::open(dir.parent().unwrap_or(&dir))?.sync_all()?;
        std::fs::File::open(disk)?.sync_data()
    };
    let limit = pocket_vmm::write_limit(u64::from(memory_mib) << 20);
    tokio::time::timeout(limit, tokio::task::spawn_blocking(sync))
        .await
        .map_err(|_| std::io::ErrorKind::TimedOut.into())
        .and_then(|r| r.map_err(std::io::Error::other))
        .and_then(|r| r)
        .map_err(|e| {
            let what = format!("write the VM's memory to the disk: {e}");
            err(ErrorCode::HostSetup, what)
        })
}

/// Below this there is nothing to win.
const WORTH_MIB: u64 = 128;
/// For what programs in the VM take while the balloon is filled.
const LEFT_MIB: u64 = 128;

/// Gives memory back that the VM does not need, before it is written to disk. Files it has read
/// stay in its cache for ever otherwise, and would make up most of a snapshot.
pub async fn slim(d: &Daemon, live: &Live) {
    let drop_cache = "sync; echo 1 > /proc/sys/vm/drop_caches; cat /proc/meminfo";
    let req = crate::guest::ExecReq {
        argv: &["/bin/sh", "-c", drop_cache],
        env: vec![],
        cwd: "/",
        user: None,
        stdin: None,
    };
    let run = live.guest.exec(req, 16 << 10);
    let Ok(Ok(out)) = tokio::time::timeout(Duration::from_secs(20), run).await else {
        return;
    };
    let text = String::from_utf8_lossy(&out.stdout).into_owned();
    let mib = |field: &str| -> Option<u64> {
        let l = text.lines().find_map(|l| l.strip_prefix(field))?;
        Some(l.split_whitespace().next()?.parse::<u64>().ok()? >> 10)
    };
    let (Some(total), Some(free)) = (mib("MemTotal:"), mib("MemFree:")) else {
        return;
    };
    let held = pocket_vmm::process::memory_mib(live.vm.pid);
    let take = free.saturating_sub(LEFT_MIB.max(free / 10));
    if held.saturating_sub(total.saturating_sub(free)) < WORTH_MIB || take < WORTH_MIB {
        return;
    }
    let started = Instant::now();
    if d.backend.set_balloon(&live.vm, take << 20).await.is_ok() {
        // Done when nothing more comes back.
        let mut last = held;
        while started.elapsed() < Duration::from_secs(5) {
            tokio::time::sleep(Duration::from_millis(150)).await;
            let now = pocket_vmm::process::memory_mib(live.vm.pid);
            if now < held && now + 16 > last {
                break;
            }
            last = now;
        }
    }
    if let Err(e) = d.backend.set_balloon(&live.vm, 0).await {
        tracing::warn!("{}: give its memory back: {e}", live.name);
    }
    tracing::info!(
        "{}: {held} MiB of memory, {} MiB needed ({:.0?})",
        live.name,
        pocket_vmm::process::memory_mib(live.vm.pid),
        started.elapsed()
    );
}

/// Removes hibernation images of a pocket except `keep`. Only called when no VM maps them.
pub fn remove_hibernations(d: &Daemon, id: &str, keep: Option<&str>) {
    let dir = d.paths.pocket_dir(id);
    for e in std::fs::read_dir(&dir).into_iter().flatten().flatten() {
        let n = e.file_name().to_string_lossy().into_owned();
        if n.starts_with("hibernate-") && Some(n.as_str()) != keep {
            let _ = std::fs::remove_dir_all(e.path());
        }
    }
}

pub struct Track {
    sessions: HashMap<String, pocket_proto::rpc::SessionState>,
    cpu_ticks: Option<u64>,
    output_ms: u64,
    touched: u64,
    net_ms: u64,
    last_active: Instant,
    checked: Instant,
}

/// What the idle manager saw for a pocket in one tick.
#[derive(Debug, Default, Clone, Copy)]
pub struct Signals {
    pub attached: bool,
    pub output: bool,
    pub cpu_busy: bool,
    pub net: bool,
    pub rpc: bool,
    /// Someone waits for a command or has a connection open, however quiet.
    pub attended: bool,
}

impl Signals {
    pub fn active(&self) -> bool {
        self.attached || self.output || self.cpu_busy || self.net || self.rpc || self.attended
    }
}

fn thresholds(d: &Daemon, rec: &PocketRecord) -> (u64, u64) {
    let m = Daemon::meta(rec);
    (
        m.idle_pause_ms.unwrap_or(d.config.idle_pause_ms),
        m.idle_hibernate_ms.unwrap_or(d.config.idle_hibernate_ms),
    )
}

/// Watched for as long as pocketd runs.
pub type Tracks = tokio::sync::Mutex<HashMap<String, Track>>;

/// VMs with shared folders or a network card have connections that sleep would cut.
fn hibernatable(rec: &PocketRecord) -> bool {
    let m = Daemon::meta(rec);
    m.shares.is_empty() && m.net_mode.as_deref() != Some("full")
}

/// Running VMs that may sleep once they are idle.
pub async fn longest_idle_first(d: &Daemon) -> R<Vec<PocketRecord>> {
    let mut all: Vec<_> = d
        .db(|s| s.pockets())?
        .into_iter()
        .filter(|r| matches!(r.info.state, PocketState::Running | PocketState::Paused))
        .filter(|r| !r.info.kind.is_leased() && hibernatable(r))
        // `hibernate_after = "never"`
        .filter(|r| thresholds(d, r).1 > 0)
        .collect();
    let tracks = d.tracks.lock().await;
    let active = |r: &PocketRecord| tracks.get(&r.info.id).map(|t| t.last_active);
    // One that was not looked at yet has just started.
    all.sort_by_key(|r| (active(r).is_none(), active(r)));
    Ok(all)
}

/// While this lives, whoever wants the VM waits for its lock, although it is running.
pub struct Reserved<'a>(&'a Daemon, String);

impl<'a> Reserved<'a> {
    pub fn new(d: &'a Daemon, id: &str) -> Reserved<'a> {
        d.reserved.lock().unwrap().insert(id.to_string());
        Reserved(d, id.to_string())
    }
}

impl Drop for Reserved<'_> {
    fn drop(&mut self) {
        self.0.reserved.lock().unwrap().remove(&self.1);
    }
}

/// How long nothing may have happened in a VM that is put to sleep for another one.
const QUIET_TICKS: u32 = 5;

pub async fn can_sleep(d: &Daemon, rec: &PocketRecord) -> R<bool> {
    let rec = d.again(rec)?;
    if rec.info.state == PocketState::Paused {
        return Ok(d.activity(&rec.info.id).open.load(Ordering::SeqCst) == 0);
    }
    let Some(live) = d.live(&rec.info.id) else {
        return Ok(false);
    };
    // CPU use needs some time to be measured.
    tokio::time::sleep(Duration::from_millis(300)).await;
    let (s, idle) = signals(d, &rec, &live).await;
    let quiet = Duration::from_millis(d.config.idle_tick_ms) * QUIET_TICKS;
    Ok(!s.active() && idle >= quiet)
}

/// Pauses pockets idle for `pause_after`, hibernates them after `hibernate_after`. A pocket
/// with an attached client, PTY output, CPU use or open network streams is active.
pub fn spawn_idle_manager(d: &Arc<Daemon>) {
    let weak = Arc::downgrade(d);
    let tick = Duration::from_millis(d.config.idle_tick_ms);
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(tick).await;
            let Some(d) = weak.upgrade() else { return };
            let Ok(recs) = d.db(|s| s.pockets()) else {
                continue;
            };
            let known = |id: &String| recs.iter().any(|r| &r.info.id == id);
            d.tracks.lock().await.retain(|id, _| known(id));
            for rec in &recs {
                if d.reserved.lock().unwrap().contains(&rec.info.id) {
                    continue;
                }
                let (pause_ms, hib_ms) = thresholds(&d, rec);
                match rec.info.state {
                    PocketState::Running => {
                        let Some(live) = d.live(&rec.info.id) else {
                            continue;
                        };
                        let (s, idle) = signals(&d, rec, &live).await;
                        if !s.active() && pause_ms > 0 && idle >= Duration::from_millis(pause_ms) {
                            tracing::info!("{}: idle for {:.0?}; pausing", rec.info.name, idle);
                            if let Err(e) = d.pause_when(&rec.info.id, true).await {
                                tracing::warn!("{}: idle pause: {}", rec.info.name, e.message);
                            }
                        }
                    }
                    PocketState::Paused => {
                        // Paused by hand before we saw it: count from now.
                        let idle = {
                            let mut tracks = d.tracks.lock().await;
                            let t = tracks.entry(rec.info.id.clone());
                            t.or_insert_with(|| fresh(None)).last_active.elapsed()
                        };
                        let net = d.activity(&rec.info.id).open.load(Ordering::SeqCst) > 0;
                        if !net
                            && hibernatable(rec)
                            && hib_ms > 0
                            && idle >= Duration::from_millis(hib_ms)
                        {
                            tracing::info!("{}: idle for {idle:.0?}; hibernating", rec.info.name);
                            if let Err(e) = d.hibernate_idle(rec).await {
                                tracing::warn!("{}: idle hibernate: {}", rec.info.name, e.message);
                                // Not at every tick: it may have written gigabytes.
                                if let Some(t) = d.tracks.lock().await.get_mut(&rec.info.id) {
                                    t.last_active = Instant::now();
                                }
                            }
                        }
                    }
                    _ => {
                        d.tracks.lock().await.remove(&rec.info.id);
                    }
                }
            }
        }
    });
}

fn fresh(cpu: Option<u64>) -> Track {
    Track {
        sessions: HashMap::new(),
        cpu_ticks: cpu,
        output_ms: 0,
        touched: 0,
        net_ms: 0,
        last_active: Instant::now(),
        checked: Instant::now(),
    }
}

/// What happens in the VM since the last look, and for how long nothing did.
async fn signals(d: &Daemon, rec: &PocketRecord, live: &Live) -> (Signals, Duration) {
    let cpu = pocket_vmm::process::cpu_ticks(live.vm.pid, live.vm.start_time);
    let act = d.activity(&rec.info.id);
    let net_ms = act.last_ms.load(Ordering::SeqCst);
    let ask = |req| tokio::time::timeout(Duration::from_secs(2), live.guest.request(req));
    let (sessions, attended) = tokio::join!(ask(HostReq::SessionList), ask(HostReq::Attended));
    let nobody = pocket_proto::guest::Reply::Yes(false);
    let attended = !matches!(attended, Ok(Ok(r)) if r == nobody);
    let list = match sessions {
        Ok(Ok(pocket_proto::guest::Reply::Sessions(list))) => Some(list),
        _ => None,
    };
    let (attached, output_ms) = match &list {
        Some(list) => (
            list.iter().any(|s| s.attached > 0 && s.exited.is_none()),
            list.iter()
                .map(|s| s.last_output_unix_ms)
                .max()
                .unwrap_or(0),
        ),
        // An unresponsive guest is not evidence of idleness.
        None => (true, 0),
    };
    let mut tracks = d.tracks.lock().await;
    let t = tracks
        .entry(rec.info.id.clone())
        .or_insert_with(|| fresh(cpu));
    for s in list.iter().flatten() {
        use pocket_proto::rpc::{SessionState, session_state};
        let st = session_state(s, now_ms());
        let before = t.sessions.insert(s.name.clone(), st);
        // Bells and OSC notifications were shown as they arrived; this catches agents that
        // just sit at a prompt.
        let signalled =
            s.last_bell_unix_ms > 0 && s.last_bell_unix_ms + 1500 >= s.last_output_unix_ms;
        if st == SessionState::Waiting
            && before.is_some_and(|b| b != SessionState::Waiting)
            && !signalled
        {
            d.notice(
                live,
                Some(s.name.clone()),
                "waiting",
                &format!("pocket · {}", rec.info.name),
                &format!("{} is waiting for input: {}", s.name, s.tail.trim()),
            );
        }
    }
    let dt = t.checked.elapsed().as_secs_f64().max(0.001);
    let hz = pocket_vmm::process::clock_ticks_per_sec() as f64;
    let cpu_busy = match (cpu, t.cpu_ticks) {
        (Some(now), Some(before)) => {
            (now.saturating_sub(before)) as f64 / hz / dt * 100.0 > BUSY_CPU_PCT
        }
        _ => false,
    };
    let s = Signals {
        attached,
        output: output_ms != t.output_ms,
        cpu_busy,
        net: act.open.load(Ordering::SeqCst) > 0 || net_ms != t.net_ms,
        rpc: rec.info.last_active_at != t.touched,
        attended,
    };
    t.cpu_ticks = cpu;
    t.output_ms = output_ms;
    t.net_ms = net_ms;
    t.touched = rec.info.last_active_at;
    t.checked = Instant::now();
    if s.active() {
        t.last_active = Instant::now();
        // For `unused for 30 days`: a VM that works on its own is used.
        if now_ms().saturating_sub(rec.info.last_active_at) > USED_EVERY_MS {
            t.touched = now_ms();
            let _ = d.db(|s| s.touch(&rec.info.id, t.touched));
        }
    }
    tracing::debug!("{}: idle signals {s:?}", rec.info.name);
    (s, t.last_active.elapsed())
}

const USED_EVERY_MS: u64 = 3_600_000;

#[tokio::test]
async fn sleep_requires_both_the_snapshot_and_the_disk_to_sync() {
    let dir = std::env::temp_dir().join(format!("sleep-sync-{}", std::process::id()));
    std::fs::create_dir(&dir).unwrap();
    let disk = dir.join("disk");
    std::fs::write(&disk, b"ok").unwrap();
    on_disk(&dir, disk.clone(), 1).await.unwrap();
    assert!(on_disk(&dir, "/dev/null".into(), 1).await.is_err());
    std::os::unix::fs::symlink("/dev/null", dir.join("memory")).unwrap();
    assert!(on_disk(&dir, disk, 1).await.is_err());
    std::fs::remove_dir_all(dir).unwrap();
}
