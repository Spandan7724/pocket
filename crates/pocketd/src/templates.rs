//! Snapshot templates (PERFORMANCE.md §Tier 2, CONTRACTS.md §5 Template key): a VM booted
//! once, sealed, paused and snapshotted with its pocket disk. New pockets restore from it
//! with a reflinked copy of the disk and always get the restore hook first.

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use pocket_proto::guest::{Account, HostReq};
use pocket_proto::rpc::ErrorCode;
use pocket_store::TemplateRecord;
use pocket_vmm::{
    CgroupSpec, DiskRole, DiskSpec, DiskTransport, HostFingerprint, SnapshotRef, StopMode, VmSpec,
    guest_devices,
};
use serde::{Deserialize, Serialize};

use crate::daemon::{BOOT_ARGS, Daemon, R, err, now_ms, random_bytes};
use crate::guest::GuestConn;
use crate::presets::Layers;

/// Bump when the template layout or the state a template is taken in changes.
const FORMAT: &str = "pocket-template-v3";
const BUILD_CPU_PCT: u32 = 100;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Shape {
    pub vcpus: u8,
    pub memory_mib: u32,
    pub disk_bytes: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TemplateMeta {
    #[serde(default)]
    pub assets: [String; 2],
    pub key: String,
    pub kind: String,
    pub preset: String,
    pub image_digest: String,
    #[serde(default)]
    pub tools_digest: Option<String>,
    pub shape: Shape,
    /// The guest protocol its running pocket-init speaks; 0 = saved before v2.
    #[serde(default)]
    pub guest_proto: u32,
    pub fingerprint: HostFingerprint,
    pub backend: String,
    pub vsock_cid: u32,
    pub built_at: u64,
    /// Where a saved VM had its project.
    #[serde(default)]
    pub project_path: Option<String>,
    /// The stand-ins for logins in its files. They belong to the VM it was made of.
    #[serde(default)]
    pub logins: Vec<crate::logins::Given>,
    /// A tool that its project asks for could not be installed.
    #[serde(default)]
    pub incomplete: bool,
}

pub struct Template {
    pub dir: PathBuf,
    pub meta: TemplateMeta,
}

impl Template {
    pub fn disk(&self) -> PathBuf {
        self.dir.join("disk.raw")
    }

    pub fn snapshot(&self) -> SnapshotRef {
        SnapshotRef {
            dir: self.dir.clone(),
            backend: self.meta.backend.clone(),
            host_fingerprint: self.meta.fingerprint.clone(),
            disks: vec![],
        }
    }
}

/// Builds in progress, by key (a key is built once at a time).
static BUILDING: Mutex<Option<HashSet<String>>> = Mutex::new(None);
/// sha256 of assets, by (path, size, mtime).
type AssetId = (PathBuf, u64, u64, i64, i64);
static ASSET_HASH: Mutex<Option<HashMap<AssetId, String>>> = Mutex::new(None);

fn hash_file(path: &Path) -> String {
    use sha2::Digest;
    let Ok(md) = std::fs::metadata(path) else {
        return "missing".into();
    };
    use std::os::unix::fs::MetadataExt;
    let k = (
        path.to_path_buf(),
        md.dev(),
        md.ino(),
        md.ctime(),
        md.ctime_nsec(),
    );
    if let Some(h) = ASSET_HASH.lock().unwrap().as_ref().and_then(|m| m.get(&k)) {
        return h.clone();
    }
    let mut h = sha2::Sha256::new();
    let Ok(mut f) = std::fs::File::open(path) else {
        return "missing".into();
    };
    let mut buf = vec![0; 1 << 20];
    loop {
        match std::io::Read::read(&mut f, &mut buf) {
            Ok(0) => break,
            Ok(n) => h.update(&buf[..n]),
            Err(_) => return "missing".into(),
        }
    }
    let out: String = h.finalize()[..16]
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    ASSET_HASH
        .lock()
        .unwrap()
        .get_or_insert_with(HashMap::new)
        .insert(k, out.clone());
    out
}

pub fn fingerprint(d: &Daemon) -> HostFingerprint {
    d.backend.host_fingerprint()
}

/// Every input that makes a snapshot unusable when it changes (CONTRACTS.md §5), plus the
/// VM shape baked into the snapshot.
pub fn base_key(d: &Daemon, layers: &Layers, shape: Shape, account: Option<&Account>) -> String {
    use sha2::Digest;
    let fp = fingerprint(d);
    let mut h = sha2::Sha256::new();
    for part in [
        FORMAT,
        &layers.key(),
        &account.map(|a| format!("{a:?}")).unwrap_or_default(),
        &hash_file(&d.paths.kernel()),
        &hash_file(&d.paths.system_image()),
        d.backend.name(),
        d.backend.version(),
        &fp.cpu_model,
        &fp.cpu_flags_hash,
        &fp.host_kernel,
        &fp.vmm_version,
        BOOT_ARGS,
        &format!("{}:{}:{}", shape.vcpus, shape.memory_mib, shape.disk_bytes),
    ] {
        h.update(part.as_bytes());
        h.update(b"\0");
    }
    h.finalize()[..10]
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

fn family(preset: &str, tools: bool, shape: Shape) -> String {
    format!(
        "base:{preset}{}:{}:{}:{}",
        if tools { "+tools" } else { "" },
        shape.vcpus,
        shape.memory_mib,
        shape.disk_bytes
    )
}

pub fn dir(d: &Daemon, key: &str) -> PathBuf {
    d.paths.templates().join(format!("snap-{key}"))
}

/// The ready template for `key`, if any.
pub fn find(d: &Daemon, key: &str) -> Option<Template> {
    read(d, key).filter(|t| restorable(d, &t.meta))
}

fn read(d: &Daemon, key: &str) -> Option<Template> {
    let dir = dir(d, key);
    let meta: TemplateMeta =
        serde_json::from_slice(&std::fs::read(dir.join("meta.json")).ok()?).ok()?;
    (meta.key == key).then_some(Template { dir, meta })
}

/// Whether its memory can run here: same CPU, kernel and VMM, and a pocket-init this
/// daemon can talk to.
pub(crate) fn assets(d: &Daemon) -> [String; 2] {
    [
        hash_file(&d.paths.kernel()),
        hash_file(&d.paths.system_image()),
    ]
}
pub(crate) fn matches_assets(d: &Daemon, saved: &[String; 2]) -> bool {
    saved.iter().all(|s| s.len() == 32) && *saved == assets(d)
}

fn sync_tree(dir: &Path) -> std::io::Result<()> {
    for entry in std::fs::read_dir(dir)? {
        let entry = entry?;
        let ty = entry.file_type()?;
        if ty.is_dir() {
            sync_tree(&entry.path())?;
        } else if ty.is_file() {
            std::fs::File::open(entry.path())?.sync_all()?;
        }
    }
    std::fs::File::open(dir)?.sync_all()
}
fn publish(staging: &Path, dest: &Path) -> std::io::Result<()> {
    sync_tree(staging)?;
    if dest.exists() {
        std::fs::remove_dir_all(dest)?;
    }
    std::fs::rename(staging, dest)?;
    std::fs::File::open(dest.parent().unwrap())?.sync_all()
}
fn restorable(d: &Daemon, m: &TemplateMeta) -> bool {
    matches_assets(d, &m.assets)
        && m.fingerprint == fingerprint(d)
        && m.guest_proto == pocket_proto::guest::PROTO_VERSION
}

pub fn templates_enabled() -> bool {
    !matches!(
        std::env::var("POCKET_TEMPLATES").as_deref(),
        Ok("off") | Ok("0")
    )
}

/// Starts a background build of `key` unless one runs or it exists.
pub fn ensure_background(
    d: &Arc<Daemon>,
    preset: &str,
    layers: &Layers,
    shape: Shape,
    account: Option<Account>,
) {
    if !templates_enabled() {
        return;
    }
    let key = base_key(d, layers, shape, account.as_ref());
    if find(d, &key).is_some() {
        return;
    }
    {
        let mut b = BUILDING.lock().unwrap();
        if !b.get_or_insert_with(HashSet::new).insert(key.clone()) {
            return;
        }
    }
    let (d, preset, layers) = (d.clone(), preset.to_string(), layers.clone());
    tokio::spawn(async move {
        let started = std::time::Instant::now();
        match build(&d, &preset, &layers, shape, account, &key).await {
            Ok(t) => {
                tracing::info!(
                    "template {key} ({preset}) built in {:.1?}",
                    started.elapsed()
                );
                retire_family(&d, &t.meta);
            }
            Err(e) => tracing::warn!("template {key} ({preset}): build failed: {}", e.message),
        }
        if let Some(b) = BUILDING.lock().unwrap().as_mut() {
            b.remove(&key);
        }
    });
}

/// Waits for a background build of `key` (tests, `pocket pull`, bench).
pub async fn wait_built(d: &Daemon, key: &str, timeout: Duration) -> bool {
    let deadline = std::time::Instant::now() + timeout;
    loop {
        if find(d, key).is_some() {
            return true;
        }
        let building = BUILDING
            .lock()
            .unwrap()
            .as_ref()
            .is_some_and(|b| b.contains(key));
        if !building || std::time::Instant::now() > deadline {
            return find(d, key).is_some();
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// Older templates of the same family are stale once a new key is built. Unlinking is safe
/// even for pockets restored from them: their copy-on-write mapping keeps the file alive.
fn retire_family(d: &Daemon, new: &TemplateMeta) {
    let fam = family(&new.preset, new.tools_digest.is_some(), new.shape);
    let Ok(all) = d.db(|s| s.templates()) else {
        return;
    };
    for t in all
        .iter()
        .filter(|t| t.family == fam && t.key != new.key && t.kind == "base")
    {
        let _ = std::fs::remove_dir_all(dir(d, &t.key));
        let _ = d.db(|s| s.delete_template(&t.key));
        tracing::info!("template {}: replaced by {} (key changed)", t.key, new.key);
    }
}

/// Kernel arguments naming the devices of `disks`.
pub fn layer_args(disks: &[DiskSpec]) -> String {
    let dev = guest_devices(disks);
    let args: Vec<String> = disks
        .iter()
        .zip(&dev)
        .filter_map(|(d, dev)| match d.role {
            DiskRole::Base => Some(format!("pocket.base={dev}")),
            DiskRole::Tools => Some(format!("pocket.tools={dev}")),
            DiskRole::Pocket => Some(format!("pocket.disk={dev}")),
            DiskRole::System | DiskRole::Extra(_) => None,
        })
        .collect();
    args.join(" ")
}

pub fn template_disks(d: &Daemon, layers: &Layers, pocket_disk: &Path) -> Vec<DiskSpec> {
    let mut disks = vec![
        DiskSpec {
            role: DiskRole::System,
            path: d.paths.system_image(),
            read_only: true,
            transport: DiskTransport::Blk,
        },
        DiskSpec {
            role: DiskRole::Base,
            path: layers.base.path.clone(),
            read_only: true,
            transport: DiskTransport::Pmem { dax: true },
        },
        DiskSpec {
            role: DiskRole::Pocket,
            path: pocket_disk.to_path_buf(),
            read_only: false,
            transport: DiskTransport::Blk,
        },
    ];
    disks.extend(layers.tools.as_ref().map(|t| DiskSpec {
        role: DiskRole::Tools,
        path: t.path.clone(),
        read_only: true,
        transport: DiskTransport::Pmem { dax: true },
    }));
    disks
}

async fn build(
    d: &Arc<Daemon>,
    preset: &str,
    layers: &Layers,
    shape: Shape,
    account: Option<Account>,
    key: &str,
) -> R<Template> {
    let boot_assets = assets(d);
    let final_dir = dir(d, key);
    let staging = d.paths.templates().join(format!(
        "snap-{key}.tmp-{}",
        crate::daemon::hex(&random_bytes(4))
    ));
    let rt = d.paths.runtime.join("t").join(&key[..8]);
    let result = async {
        let _turn = crate::memory::saving(d, "a new VM", shape.memory_mib).await?;
        std::fs::create_dir_all(&staging).map_err(|e| {
            err(
                ErrorCode::HostSetup,
                format!("create {}: {e}", staging.display()),
            )
        })?;
        set_private(&staging);
        pocket_image::disk::create_pocket_disk(
            &d.paths.templates(),
            shape.disk_bytes,
            &staging.join("disk.raw"),
        )
        .map_err(|e| err(ErrorCode::HostSetup, e.to_string()))?;
        let _ = std::fs::remove_dir_all(&rt);
        crate::strays::mark(&d.paths, &rt).map_err(|e| {
            err(
                ErrorCode::HostSetup,
                format!("create {}: {e}", rt.display()),
            )
        })?;
        let disks = template_disks(d, layers, &staging.join("disk.raw"));
        let vsock_cid = 3;
        let spec = VmSpec {
            id: format!("tpl-{key}"),
            vcpus: shape.vcpus,
            memory_mib: shape.memory_mib,
            kernel: d.paths.kernel(),
            cmdline: format!("{BOOT_ARGS} {} pocket.hostname=pocket", layer_args(&disks)),
            disks,
            vsock_cid,
            cgroup: Some(CgroupSpec {
                // Unit names are per user, not per daemon: two daemons may build one key.
                unit: format!(
                    "pocket-template-{}-{}",
                    &key[..8],
                    crate::daemon::hex(&random_bytes(3))
                ),
                slice: "pocket.slice".into(),
                cpu_quota_pct: BUILD_CPU_PCT,
                memory_max_bytes: ((shape.memory_mib as u64) << 20) + (1 << 30),
                tasks_max: 4096,
            }),
            runtime_dir: rt.clone(),
            log_path: staging.join("vmm.log"),
            serial_log: None,
            shared_fs: vec![],
            net_vhost: None,
        };
        let vm = d
            .backend
            .create(&spec)
            .await
            .map_err(|e| err(ErrorCode::Vmm, e.to_string()))?;
        let snap = async {
            let (tx, _rx) = tokio::sync::mpsc::channel(256);
            let guest = GuestConn::connect(&vm.vsock_uds, Duration::from_secs(15), tx)
                .await
                .map_err(|e| err(ErrorCode::Guest, format!("template guest: {e}")))?;
            guest
                .request(HostReq::Seal {
                    account: account.clone(),
                })
                .await
                .map_err(|e| err(ErrorCode::Guest, format!("seal template: {e}")))?;
            drop(guest);
            d.backend
                .pause(&vm)
                .await
                .map_err(|e| err(ErrorCode::Vmm, e.to_string()))?;
            d.backend
                .snapshot(&vm, &staging)
                .await
                .map_err(|e| err(ErrorCode::Vmm, e.to_string()))
        }
        .await;
        let _ = d.backend.stop(&vm, StopMode::Kill).await;
        snap?;
        let meta = TemplateMeta {
            assets: boot_assets,
            guest_proto: pocket_proto::guest::PROTO_VERSION,
            key: key.to_string(),
            kind: "base".into(),
            preset: preset.to_string(),
            image_digest: layers.base.digest.clone(),
            tools_digest: layers.tools_digest(),
            shape,
            fingerprint: fingerprint(d),
            backend: d.backend.name().into(),
            vsock_cid,
            built_at: now_ms(),
            project_path: None,
            logins: vec![],
            incomplete: false,
        };
        std::fs::write(
            staging.join("meta.json"),
            serde_json::to_vec_pretty(&meta).unwrap(),
        )
        .map_err(|e| err(ErrorCode::HostSetup, format!("write template meta: {e}")))?;
        publish(&staging, &final_dir)
            .map_err(|e| err(ErrorCode::HostSetup, format!("save template: {e}")))?;
        let size = du(&final_dir);
        d.db(|s| {
            s.put_template(&TemplateRecord {
                key: key.to_string(),
                kind: "base".into(),
                family: family(preset, layers.tools.is_some(), shape),
                name: None,
                image_digest: layers.base.digest.clone(),
                built_at: meta.built_at,
                host_fingerprint: serde_json::to_string(&meta.fingerprint).unwrap(),
                size_bytes: size,
                last_used_at: meta.built_at,
                meta_json: serde_json::to_string(&meta).unwrap(),
            })
        })?;
        Ok(Template {
            dir: final_dir.clone(),
            meta,
        })
    }
    .await;
    let _ = std::fs::remove_dir_all(&rt);
    if result.is_err() {
        let _ = std::fs::remove_dir_all(&staging);
    }
    result
}

/// Snapshots hold guest memory (SECURITY.md §Snapshots): owner-only.
pub fn set_private(dir: &Path) {
    use std::os::unix::fs::PermissionsExt;
    let _ = std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700));
}

/// Allocated bytes under `dir` (sparse files count what they use).
pub fn du(dir: &Path) -> u64 {
    use std::os::unix::fs::MetadataExt;
    std::fs::read_dir(dir)
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|e| e.metadata().ok())
        .filter(|m| m.is_file())
        .map(|m| m.blocks() * 512)
        .sum()
}

fn info(t: &TemplateRecord) -> pocket_proto::rpc::TemplateInfo {
    let meta: Option<TemplateMeta> = serde_json::from_str(&t.meta_json).ok();
    let shape = meta.as_ref().map(|m| m.shape);
    pocket_proto::rpc::TemplateInfo {
        key: t.key.clone(),
        kind: t.kind.clone(),
        name: t.name.clone(),
        preset: meta.as_ref().map(|m| m.preset.clone()).unwrap_or_default(),
        vcpus: shape.map_or(0, |s| s.vcpus),
        memory_mib: shape.map_or(0, |s| s.memory_mib),
        disk_bytes: shape.map_or(0, |s| s.disk_bytes),
        built_at: t.built_at,
        last_used_at: t.last_used_at,
        size_bytes: t.size_bytes,
    }
}

pub fn list(d: &Daemon) -> R<Vec<pocket_proto::rpc::TemplateInfo>> {
    Ok(d.db(|s| s.templates())?.iter().map(info).collect())
}

/// `pocket bench`: the template for a preset and shape, built now if needed.
pub async fn build_now(
    d: &Arc<Daemon>,
    preset: &str,
    cpus: Option<u8>,
    memory_mib: Option<u32>,
    progress: &(dyn Fn(&str) + Send + Sync),
) -> R<pocket_proto::rpc::TemplateInfo> {
    if !templates_enabled() {
        return Err(err(
            ErrorCode::BadRequest,
            "templates are disabled (POCKET_TEMPLATES=off)",
        ));
    }
    let layers = crate::presets::current_layers(d, preset, Default::default(), progress).await?;
    let account = (preset == crate::presets::BASE)
        .then(crate::account::host)
        .flatten();
    let shape = Shape {
        vcpus: cpus.unwrap_or(crate::daemon::DEFAULT_CPUS),
        memory_mib: memory_mib.unwrap_or(crate::daemon::DEFAULT_MEMORY_MIB),
        disk_bytes: crate::daemon::DEFAULT_DISK_MIB << 20,
    };
    let key = base_key(d, &layers, shape, account.as_ref());
    if find(d, &key).is_none() {
        progress("building the snapshot template");
        ensure_background(d, preset, &layers, shape, account);
        wait_built(d, &key, Duration::from_secs(300)).await;
    }
    let all = d.db(|s| s.templates())?;
    all.iter().find(|t| t.key == key).map(info).ok_or_else(|| {
        err(
            ErrorCode::Vmm,
            format!("building the template for {preset} failed"),
        )
        .hint("see pocketd.log (`pocket doctor` shows where it is)")
    })
}

/// A disk template has its [`TemplateMeta::logins`] in a file next to it.
fn logins_file(disk: &Path) -> PathBuf {
    disk.with_extension("logins.json")
}

/// There while the disk template `disk` lacks a tool that could not be installed.
fn incomplete_mark(disk: &Path) -> PathBuf {
    disk.with_extension("incomplete")
}

/// Removes the templates of a project that lack a tool once it is time to try again.
pub fn expire(d: &Daemon, disk: &Path, key: Option<&str>) {
    let limit = crate::project_tools::INCOMPLETE_FOR;
    let mark = incomplete_mark(disk);
    let made = std::fs::metadata(&mark).and_then(|m| m.modified());
    if made.is_ok_and(|t| t.elapsed().is_ok_and(|a| a > limit)) {
        for f in [disk, &logins_file(disk), &mark] {
            let _ = std::fs::remove_file(f);
        }
    }
    if let Some(t) = key.and_then(|k| read(d, k))
        && t.meta.incomplete
        && now_ms().saturating_sub(t.meta.built_at) > limit.as_millis() as u64
    {
        let _ = std::fs::remove_dir_all(&t.dir);
        let _ = d.db(|s| s.delete_template(&t.meta.key));
    }
}

/// Notes that a disk template was used.
pub fn touch_disk(disk: &Path) {
    let now = std::time::SystemTime::now();
    if let Err(e) = std::fs::File::open(disk).and_then(|f| f.set_modified(now)) {
        tracing::warn!("{}: {e}", disk.display());
    }
}

/// Removes what a pocketd that ended in the middle of its work left behind.
pub fn drop_unfinished(d: &Daemon) {
    let images =
        crate::presets::cache_dir().map_or_else(|| d.paths.images(), |p| p.join("registry"));
    pocket_image::oci::ImageStore::drop_unfinished(&images, &d.paths.blobs());
    let records = d.db(|s| s.templates()).ok();
    for f in std::fs::read_dir(d.paths.templates())
        .into_iter()
        .flatten()
        .flatten()
        .map(|f| f.path())
    {
        let name = f.file_name().unwrap_or_default().to_string_lossy();
        if name.contains(".tmp-") && f.is_dir() {
            let _ = std::fs::remove_dir_all(&f);
        } else if let Some(key) = name.strip_prefix("snap-")
            && key.len() == 20
            && key.bytes().all(|b| b.is_ascii_hexdigit())
            && records
                .as_ref()
                .is_some_and(|rows| rows.iter().all(|r| r.key != key))
            && let Some(t) = read(d, key)
            && matches!(t.meta.kind.as_str(), "base" | "project")
        {
            let _ = std::fs::remove_dir_all(&f);
        } else if name.ends_with(".tmp") {
            let _ = std::fs::remove_file(&f);
        }
    }
}

/// Removes templates that no new VM started from for `limit_ms`. The next one makes them again;
/// only what the user saved cannot be.
pub fn drop_unused(d: &Daemon, limit_ms: u64, now: u64) {
    let old = |t: u64| now.saturating_sub(t) > limit_ms;
    for t in d.db(|s| s.templates()).unwrap_or_default() {
        if t.kind != "saved" && old(t.last_used_at) {
            let _ = std::fs::remove_dir_all(dir(d, &t.key));
            let _ = d.db(|s| s.delete_template(&t.key));
            tracing::info!("template {}: unused for long; removed", t.key);
        }
    }
    let files = std::fs::read_dir(d.paths.templates());
    for f in files.into_iter().flatten().flatten().map(|f| f.path()) {
        let name = f.file_name().unwrap_or_default().to_string_lossy();
        let disk = name.starts_with("project-") && name.ends_with(".raw");
        let used = std::fs::metadata(&f)
            .and_then(|m| m.modified())
            .ok()
            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
            .map_or(now, |t| t.as_millis() as u64);
        if disk && old(used) {
            for f in [f.clone(), logins_file(&f), incomplete_mark(&f)] {
                let _ = std::fs::remove_file(f);
            }
            tracing::info!("template {name}: unused for long; removed");
        }
    }
}

/// Makes `tmp` the disk template `disk`. The list goes first and nothing is ever replaced: of two
/// VMs that built the same template, the list of one must not end up with the files of the other.
pub fn publish_disk(
    tmp: &Path,
    disk: &Path,
    logins: &[crate::logins::Given],
    incomplete: bool,
) -> std::io::Result<()> {
    static ONE: std::sync::Mutex<()> = std::sync::Mutex::new(());
    let _one = ONE.lock().unwrap_or_else(|e| e.into_inner());
    if disk.exists() {
        return std::fs::remove_file(tmp);
    }
    crate::provision::write_private(&logins_file(disk), &serde_json::to_vec(logins)?)?;
    let mark = incomplete_mark(disk);
    if incomplete {
        std::fs::write(&mark, "")?;
    } else if mark.exists() {
        std::fs::remove_file(&mark)?;
    }
    for file in [tmp, &logins_file(disk)] {
        std::fs::File::open(file)?.sync_all()?;
    }
    if incomplete {
        std::fs::File::open(mark)?.sync_all()?;
    }
    std::fs::rename(tmp, disk)?;
    std::fs::File::open(disk.parent().unwrap())?.sync_all()
}

pub fn logins_in(disk: &Path) -> R<Vec<crate::logins::Given>> {
    let p = logins_file(disk);
    std::fs::read(&p)
        .and_then(|t| Ok(serde_json::from_slice(&t)?))
        .map_err(|e| {
            err(ErrorCode::HostSetup, format!("{}: {e}", p.display()))
                .hint(format!("remove {} to have it made again", disk.display()))
        })
}

/// Project template key: the base key (image, assets, host, shape) plus the setup command
/// and the content of its inputs.
pub fn project_key(base_key: &str, setup: &pocket_proto::rpc::Setup, dir: &str) -> String {
    use sha2::Digest;
    let mut h = sha2::Sha256::new();
    for part in [FORMAT, "project-3", base_key, dir, &setup.command] {
        h.update(part.as_bytes());
        h.update(b"\0");
    }
    for (p, digest) in &setup.inputs {
        h.update(format!("{p}\0{digest}\0").as_bytes());
    }
    h.finalize()[..10]
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// What of a project a template is for.
#[derive(Clone, Copy, Default)]
pub struct ProjectPart<'a> {
    /// The folder below its top that asks for tools of its own. A new template replaces the
    /// one for the same place only.
    pub place: &'a str,
    /// A tool is missing in it.
    pub incomplete: bool,
}

/// Snapshots a running pocket into a template (`project` after `sandbox.setup`, `saved` for
/// `pocket save`). The pocket is sealed and paused for the snapshot and its disk copy, then
/// resumed through the restore hook (it shares RNG state with every future clone otherwise).
#[allow(clippy::too_many_arguments)]
pub async fn snapshot_pocket(
    d: &Arc<Daemon>,
    live: &crate::daemon::Live,
    rec: &pocket_store::PocketRecord,
    key: &str,
    shape: Shape,
    layers: &Layers,
    preset: &str,
    kind: &str,
    name: Option<&str>,
    of: ProjectPart<'_>,
) -> R<()> {
    let started = std::time::Instant::now();
    let _turn = crate::memory::saving(d, &rec.info.name, rec.info.memory_mib).await?;
    let staging = d.paths.templates().join(format!(
        "snap-{key}.tmp-{}",
        crate::daemon::hex(&random_bytes(4))
    ));
    std::fs::create_dir_all(&staging).map_err(|e| {
        err(
            ErrorCode::HostSetup,
            format!("create {}: {e}", staging.display()),
        )
    })?;
    set_private(&staging);
    crate::lifecycle::slim(d, live).await;
    let taken = async {
        live.guest
            .request(HostReq::Seal { account: None })
            .await
            .map_err(|e| err(ErrorCode::Guest, format!("seal for the snapshot: {e}")))?;
        d.backend
            .pause(&live.vm)
            .await
            .map_err(|e| err(ErrorCode::Vmm, e.to_string()))?;
        let snap = d
            .backend
            .snapshot(&live.vm, &staging)
            .await
            .map_err(|e| err(ErrorCode::Vmm, e.to_string()))?;
        pocket_image::disk::clone_disk(
            &d.paths.pocket_dir(&rec.info.id).join("disk.raw"),
            &staging.join("disk.raw"),
        )
        .map_err(|e| err(ErrorCode::HostSetup, e.to_string()))?;
        Ok::<_, pocket_proto::rpc::RpcError>(snap)
    }
    .await;
    if let Err(e) = &taken {
        tracing::warn!("{}: its memory was not saved: {}", rec.info.name, e.message);
    }
    let goes_on = d.go_on(rec, live).await;
    let snap = match goes_on.and(taken) {
        Ok(s) => s,
        Err(e) => {
            let _ = std::fs::remove_dir_all(&staging);
            return Err(e);
        }
    };
    let m = Daemon::meta(&d.again(rec)?);
    let meta = TemplateMeta {
        assets: m.sleep_assets.clone().unwrap_or_default(),
        guest_proto: pocket_proto::guest::PROTO_VERSION,
        key: key.to_string(),
        kind: kind.to_string(),
        preset: preset.to_string(),
        image_digest: layers.base.digest.clone(),
        tools_digest: layers.tools_digest(),
        shape,
        fingerprint: snap.host_fingerprint,
        backend: d.backend.name().into(),
        vsock_cid: rec.vsock_cid,
        built_at: now_ms(),
        project_path: m.project_path.clone(),
        logins: m.stand_ins(),
        incomplete: of.incomplete,
    };
    let result = (|| {
        std::fs::write(
            staging.join("meta.json"),
            serde_json::to_vec_pretty(&meta).unwrap(),
        )?;
        let final_dir = dir(d, key);
        publish(&staging, &final_dir)
    })();
    if let Err(e) = result {
        let _ = std::fs::remove_dir_all(&staging);
        return Err(err(ErrorCode::HostSetup, format!("save template: {e}")));
    }
    let family = match name {
        Some(n) => format!("saved:{n}"),
        None => format!(
            "{kind}:{}:{}:{}:{}:{}",
            rec.info
                .repo_path
                .as_deref()
                .map(|p| p.display().to_string())
                .unwrap_or_default(),
            of.place,
            shape.vcpus,
            shape.memory_mib,
            shape.disk_bytes
        ),
    };
    let size = du(&dir(d, key));
    d.db(|s| {
        s.put_template(&TemplateRecord {
            key: key.to_string(),
            kind: kind.to_string(),
            family: family.clone(),
            name: name.map(String::from),
            image_digest: layers.base.digest.clone(),
            built_at: meta.built_at,
            host_fingerprint: serde_json::to_string(&meta.fingerprint).unwrap(),
            size_bytes: size,
            last_used_at: meta.built_at,
            meta_json: serde_json::to_string(&meta).unwrap(),
        })
    })?;
    if let Ok(all) = d.db(|s| s.templates()) {
        for t in all.iter().filter(|t| t.family == family && t.key != key) {
            let _ = std::fs::remove_dir_all(dir(d, &t.key));
            let _ = d.db(|s| s.delete_template(&t.key));
            tracing::info!("template {}: replaced by {key}", t.key);
        }
    }
    tracing::info!(
        "{}: {kind} snapshot template {key} saved in {:.1?} ({} MiB)",
        rec.info.name,
        started.elapsed(),
        size >> 20
    );
    Ok(())
}

/// `pocket save P --as NAME`.
pub async fn save(d: &Arc<Daemon>, pocket: &str, name: &str) -> R<pocket_proto::rpc::TemplateInfo> {
    if !crate::daemon::valid_pocket_name(name) {
        return Err(err(
            ErrorCode::BadRequest,
            format!("invalid template name {name:?}"),
        )
        .hint("use 1–40 lowercase letters, digits and dashes"));
    }
    if !templates_enabled() {
        return Err(err(
            ErrorCode::BadRequest,
            "templates are disabled (POCKET_TEMPLATES=off)",
        ));
    }
    let rec = d.find(pocket)?;
    let lock = d.op_lock(&rec.info.id);
    let _held = lock.lock().await;
    let rec = d.again(&rec)?;
    let live = d.running(&rec)?;
    let meta = Daemon::meta(&rec);
    if !meta.shares.is_empty() || meta.net_mode.as_deref() == Some("full") {
        return Err(err(
            ErrorCode::InvalidState,
            format!("{} has shared folders or full networking", rec.info.name),
        )
        .hint("only VMs without --share-dir and --net full can be saved"));
    }
    if let Some(what) = meta.copied_in() {
        return Err(err(
            ErrorCode::InvalidState,
            format!("{} holds {what}", rec.info.name),
        )
        .hint("every VM from the template would get it too; save a VM without copies"));
    }
    let layers = crate::presets::layers_of(d, &rec.info)?;
    let key = {
        use sha2::Digest;
        let mut h = sha2::Sha256::new();
        h.update(format!("{FORMAT}\0saved\0{name}\0{}\0{}", rec.info.id, now_ms()).as_bytes());
        h.finalize()[..10]
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>()
    };
    let shape = Shape {
        vcpus: rec.info.vcpus,
        memory_mib: rec.info.memory_mib,
        disk_bytes: rec.info.disk_bytes,
    };
    snapshot_pocket(
        d,
        &live,
        &rec,
        &key,
        shape,
        &layers,
        &rec.info.preset,
        "saved",
        Some(name),
        ProjectPart::default(),
    )
    .await?;
    let all = d.db(|s| s.templates())?;
    all.iter()
        .find(|t| t.key == key)
        .map(info)
        .ok_or_else(|| err(ErrorCode::Internal, "saved template vanished"))
}

pub fn is_saved(d: &Daemon, name: &str) -> R<bool> {
    let all = d.db(|s| s.templates())?;
    Ok(all
        .iter()
        .any(|t| t.kind == "saved" && t.name.as_deref() == Some(name)))
}

/// A saved template and whether its memory is still usable; its disk always is.
pub fn saved(d: &Daemon, name: &str) -> R<(Template, bool)> {
    let rec = d
        .db(|s| s.templates())?
        .into_iter()
        .filter(|t| t.kind == "saved" && t.name.as_deref() == Some(name))
        .max_by_key(|t| t.built_at)
        .ok_or_else(|| {
            err(
                ErrorCode::NotFound,
                format!("no saved template named {name:?}"),
            )
            .hint("`pocket templates` lists them; `pocket save P --as NAME` makes one")
        })?;
    let mut t = read(d, &rec.key)
        .filter(|t| t.disk().exists())
        .ok_or_else(|| {
            err(
                ErrorCode::InvalidState,
                format!("the files of template {name} are damaged or missing"),
            )
            .hint("save it again from a running VM")
        })?;
    if t.meta.guest_proto == 0 && t.meta.preset == crate::presets::BASE {
        t.meta.preset = crate::presets::V1.into();
    }
    let usable = restorable(d, &t.meta);
    Ok((t, usable))
}

#[cfg(test)]
mod disk_tests {
    use super::*;

    #[test]
    fn a_disk_template_keeps_the_list_it_came_with() {
        let d = std::env::temp_dir().join(format!("pocket-tpl-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        let disk = d.join("project-x.raw");
        let given = |id: &str| -> crate::logins::Given {
            serde_json::from_value(serde_json::json!({
                "agent": "mu", "id": id, "provider": "x", "stand_in": id, "copied": false,
            }))
            .unwrap()
        };
        std::thread::scope(|s| {
            for n in ["a", "b", "c", "d"] {
                let (tmp, disk, g) = (d.join(n), disk.clone(), given(n));
                s.spawn(move || {
                    std::fs::write(&tmp, n).unwrap();
                    publish_disk(&tmp, &disk, &[g], false).unwrap();
                });
            }
        });
        let files = std::fs::read_to_string(&disk).unwrap();
        let list = logins_in(&disk).unwrap();
        assert_eq!(list[0].id, files);
        assert_eq!(
            std::fs::read_dir(&d).unwrap().count(),
            2,
            "nothing is left over"
        );
        std::fs::remove_dir_all(&d).unwrap();
    }
}

#[test]
fn template_directories_are_private() {
    use std::os::unix::fs::PermissionsExt;
    let path = std::env::temp_dir().join(format!("template-private-{}", std::process::id()));
    std::fs::create_dir(&path).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
    set_private(&path);
    assert_eq!(
        std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
        0o700
    );
    std::fs::remove_dir(path).unwrap();
}
