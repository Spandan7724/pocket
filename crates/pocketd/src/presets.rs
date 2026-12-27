//! Preset images (CONTRACTS.md §5 Presets): resolution, and building them in a builder
//! pocket (`guest/presets/*.sh`).

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use std::time::Instant;

use pocket_image::oci::{ImageStore, build_erofs_from_tar, hex};
use pocket_proto::guest::{Account, ExitStatus};
use pocket_proto::rpc::{ErrorCode, PocketInfo, PocketKind, PocketState};
use pocket_store::{ImageRecord, PocketRecord};
use sha2::{Digest, Sha256};

use crate::daemon::{Daemon, Meta, R, err, now_ms, random_bytes};
use crate::guest::ExecReq;

/// Bump to rebuild every preset (e.g. when the export format changes).
const FORMAT: &str = "2";

struct Preset {
    name: &'static str,
    /// OCI image the build script runs on.
    parent: &'static str,
    script: &'static str,
}

pub const BASE: &str = "base";
/// The one big image of pockets made before v2 (D19); never built any more.
pub const V1: &str = "v1";

/// The base layer (V30): Ubuntu with the common tools. Agents and languages are in the
/// tools layer (`tools.rs`).
const PRESETS: &[Preset] = &[Preset {
    name: BASE,
    parent: "docker.io/library/ubuntu:26.04",
    script: include_str!("../../../guest/presets/base.sh"),
}];

/// Minimal Alpine image from the assets dir, for tests (no git, root only).
pub const TEST_PRESET: &str = "test";

/// Presets of this form are images from a registry, used as they are: `image:debian:stable`.
pub const REGISTRY: &str = "image:";

fn reference(preset: &str) -> Option<&str> {
    preset.strip_prefix(REGISTRY)
}

#[derive(Debug, Clone)]
pub struct Image {
    pub path: PathBuf,
    pub digest: String,
    /// Keeps the file while this value lives; a pocket's record does so afterwards.
    _hold: Option<Arc<Hold>>,
}

/// Image versions being used by something that has no record yet (a pocket or a template
/// in the making). Removal holds the lock, so it cannot run between a lookup and its hold.
#[derive(Debug, Default)]
pub struct Holds(std::sync::Mutex<BTreeMap<String, usize>>);

#[derive(Debug)]
struct Hold {
    of: Arc<Holds>,
    version: String,
}

impl Holds {
    fn hold(self: &Arc<Self>, digest: &str) -> Arc<Hold> {
        let version = version(digest).to_string();
        *self.lock().entry(version.clone()).or_default() += 1;
        Arc::new(Hold {
            of: self.clone(),
            version,
        })
    }

    /// Versions in use; nothing can be looked up while the guard is held.
    pub fn lock(&self) -> std::sync::MutexGuard<'_, BTreeMap<String, usize>> {
        self.0.lock().unwrap_or_else(|e| e.into_inner())
    }
}

impl Drop for Hold {
    fn drop(&mut self) {
        let mut m = self.of.lock();
        if let Some(n) = m.get_mut(&self.version) {
            *n -= 1;
            if *n == 0 {
                m.remove(&self.version);
            }
        }
    }
}

/// `path` as version `digest` if it is there, held from before the check.
fn held(d: &Daemon, path: PathBuf, digest: &str) -> Option<Image> {
    let hold = d.holds.hold(digest);
    path.exists().then(|| Image {
        path,
        digest: digest.into(),
        _hold: Some(hold),
    })
}

/// The read-only layers of a VM. It always boots on the ones it was made with (V24).
#[derive(Debug, Clone)]
pub struct Layers {
    pub base: Image,
    pub tools: Option<Image>,
}

impl Layers {
    pub fn tools_digest(&self) -> Option<String> {
        self.tools.as_ref().map(|t| t.digest.clone())
    }

    /// Identifies the content of all layers together.
    pub fn key(&self) -> String {
        match &self.tools {
            Some(t) => format!("{}+{}", self.base.digest, t.digest),
            None => self.base.digest.clone(),
        }
    }
}

fn find(name: &str) -> Option<&'static Preset> {
    PRESETS.iter().find(|p| p.name == name)
}

pub fn names() -> Vec<&'static str> {
    PRESETS.iter().map(|p| p.name).collect()
}

fn key(p: &Preset) -> String {
    // Lets a test play a newer pocket that ships another base.
    #[cfg(debug_assertions)]
    if let Ok(k) = std::env::var("POCKETD_TEST_BASE_KEY")
        && p.name == BASE
        && k.len() == 64
    {
        return k;
    }
    let mut h = Sha256::new();
    h.update(FORMAT);
    h.update(p.name);
    h.update([0]);
    h.update(p.script);
    h.update([0]);
    h.update(p.parent);
    hex(&h.finalize())
}

/// For `cargo xtask release`, which publishes that image.
pub fn key_of_base() -> String {
    find(BASE).map(key).unwrap_or_default()
}

/// The digest new pockets of a built-in preset use (`None` for unknown names).
pub fn current_digest(name: &str) -> Option<String> {
    find(name).map(|p| format!("sha256:{}", key(p)))
}

/// Short version id: the first 16 hex digits of the key, as in file names.
pub fn version(digest: &str) -> &str {
    let k = digest.strip_prefix("sha256:").unwrap_or(digest);
    &k[..k.len().min(16)]
}

/// Optional directory of prebuilt presets (`<name>-<version>.erofs`), shared across data
/// dirs (CI caches it).
pub fn cache_dir() -> Option<PathBuf> {
    std::env::var_os("POCKET_PRESET_CACHE")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
}

fn cache_path(name: &str, key: &str) -> Option<PathBuf> {
    cache_dir().map(|d| d.join(format!("{name}-{}.erofs", version(key))))
}

/// File name of a preset version built into the data dir.
pub fn data_file(name: &str, key: &str) -> String {
    format!("preset-{name}-{}.erofs", version(key))
}

pub fn resolve(d: &Daemon, name: &str) -> R<Image> {
    if name == TEST_PRESET {
        let path = d.paths.assets.join("test-base.erofs");
        if !path.exists() {
            return Err(
                err(ErrorCode::Image, format!("{} is missing", path.display()))
                    .hint("run `cargo xtask test-base`"),
            );
        }
        let stamp = std::fs::read_to_string(path.with_extension("sha256")).unwrap_or_default();
        return Ok(Image {
            path,
            digest: format!("sha256:{}", stamp.trim()),
            _hold: None,
        });
    }
    if let Some(r) = reference(name) {
        let mut all = d.db(|s| s.images())?;
        all.retain(|i| i.name == name);
        let newest = all.into_iter().max_by_key(|i| i.built_at);
        return newest
            .and_then(|i| held(d, i.path, &i.digest))
            .ok_or_else(|| {
                err(
                    ErrorCode::NotFound,
                    format!("the image {r} is not here yet"),
                )
                .hint(format!("run `pocket pull {r}`"))
            });
    }
    let Some(p) = find(name) else {
        return Err(err(
            ErrorCode::BadRequest,
            format!("pocket has no image {name:?}"),
        )
        .hint(format!(
            "available: {}; for an image from a registry use --image NAME",
            names().join(", ")
        )));
    };
    let digest = format!("sha256:{}", key(p));
    if let Some(img) = find_version(d, name, &digest)? {
        return Ok(img);
    }
    Err(err(
        ErrorCode::NotFound,
        format!("the image {name} is not here yet"),
    )
    .hint(format!(
        "run `pocket pull {name}` (builds it from Ubuntu 26.04; takes a few minutes)"
    )))
}

/// The layers a new VM gets, built first where missing. SDK VMs run without the chosen
/// tools, so a program behaves the same on every machine (V33).
pub async fn current_layers(
    d: &Arc<Daemon>,
    preset: &str,
    kind: PocketKind,
    progress: &(dyn Fn(&str) + Send + Sync),
) -> R<Layers> {
    let base = match resolve(d, preset) {
        Ok(i) => i,
        Err(e) if e.code == ErrorCode::NotFound => pull(d, preset, progress).await?,
        Err(e) => return Err(e),
    };
    let tools = if preset == BASE && kind != PocketKind::Sdk {
        crate::tools::ensure(d, &base, progress).await?
    } else {
        None
    };
    Ok(Layers { base, tools })
}

/// The layers with these digests, for a VM or a saved template made on them.
pub fn layers(d: &Daemon, preset: &str, base: &str, tools: Option<&str>) -> R<Layers> {
    Ok(Layers {
        base: resolve_version(d, preset, base)?,
        tools: match tools {
            Some(t) => Some(resolve_version(d, crate::tools::NAME, t)?),
            None => None,
        },
    })
}

/// The layers of an existing pocket. Before v2 a stopped pocket booted whatever version was
/// current, and older ones were removed: such a pocket gets the newest v1 image left.
pub fn layers_of(d: &Daemon, info: &PocketInfo) -> R<Layers> {
    let own = layers(
        d,
        &info.preset,
        &info.image_digest,
        info.tools_digest.as_deref(),
    );
    if own.is_err()
        && info.kind == PocketKind::Legacy
        && let Some(base) = newest_v1(d)?
    {
        return Ok(Layers { base, tools: None });
    }
    own.map_err(|e| {
        e.hint(format!(
            "VM {} cannot start without it; `pocket cp` cannot reach its files either, \
             so remove it with `pocket rm {}` or put the image back",
            info.name, info.name
        ))
    })
}

pub fn newest_v1(d: &Daemon) -> R<Option<Image>> {
    Ok(d.db(|s| s.images())?
        .into_iter()
        .filter(|i| i.name == V1 && i.path.exists())
        .max_by_key(|i| i.built_at)
        .and_then(|i| held(d, i.path, &i.digest)))
}

/// A specific built version of a preset: the one a pocket or a saved template was made
/// with. Memory and package database refer to that exact image, so no other will do.
pub fn resolve_version(d: &Daemon, name: &str, digest: &str) -> R<Image> {
    if name == TEST_PRESET {
        return resolve(d, name);
    }
    find_version(d, name, digest)?.ok_or_else(|| {
        err(
            ErrorCode::NotFound,
            format!("version {} of the {name} image is gone", version(digest)),
        )
    })
}

pub fn find_version(d: &Daemon, name: &str, digest: &str) -> R<Option<Image>> {
    if let Some(rec) = d.db(|s| s.image(digest))?
        && let Some(img) = held(d, rec.path, digest)
    {
        return Ok(Some(img));
    }
    let k = digest.strip_prefix("sha256:").unwrap_or(digest);
    // v1's image kept its file names.
    let name = if name == V1 { BASE } else { name };
    for path in [
        cache_path(name, k),
        Some(d.paths.images().join(data_file(name, k))),
    ]
    .into_iter()
    .flatten()
    {
        if let Some(img) = held(d, path, digest) {
            return Ok(Some(img));
        }
    }
    Ok(None)
}

/// Pulls `r`, or finds what was pulled before if it names a digest.
async fn from_registry(
    d: &Arc<Daemon>,
    r: &str,
    progress: &(dyn Fn(&str) + Send + Sync),
) -> R<Image> {
    progress(&format!("pulling {r}"));
    let dir = cache_dir().map_or_else(|| d.paths.images(), |c| c.join("registry"));
    let store = ImageStore::new(dir, d.paths.blobs(), d.paths.tool("mkfs.erofs"));
    let r = r.to_string();
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<String>();
    let job = tokio::task::spawn_blocking(move || {
        store.pull(&r, &|s| {
            let _ = tx.send(s.to_string());
        })
    });
    while let Some(s) = rx.recv().await {
        progress(&s);
    }
    let img = job
        .await
        .map_err(|e| err(ErrorCode::Internal, e.to_string()))?
        .map_err(|e| err(ErrorCode::Image, e.to_string()))?;
    Ok(Image {
        path: img.path,
        digest: img.digest,
        _hold: None,
    })
}

/// Images are made one at a time: two commands wanting the same one make it once.
pub struct Builds {
    one: tokio::sync::Mutex<()>,
    says: tokio::sync::watch::Sender<String>,
}

impl Default for Builds {
    fn default() -> Builds {
        Builds {
            one: Default::default(),
            says: tokio::sync::watch::Sender::new(String::new()),
        }
    }
}

impl Builds {
    /// Whoever has to wait hears what the other one is told.
    pub async fn turn(&self, progress: &(dyn Fn(&str) + Send + Sync)) -> impl Drop + '_ {
        if let Ok(turn) = self.one.try_lock() {
            self.says.send_replace(String::new());
            return turn;
        }
        let mut says = self.says.subscribe();
        says.mark_changed();
        let mine = self.one.lock();
        tokio::pin!(mine);
        loop {
            tokio::select! {
                biased;
                turn = &mut mine => return turn,
                _ = says.changed() => {
                    let s = says.borrow_and_update().clone();
                    progress(if s.is_empty() { "waiting for another installation" } else { &s });
                }
            }
        }
    }

    pub fn tell(&self, s: &str) {
        self.says.send_replace(s.into());
    }
}

pub async fn pull(
    d: &Arc<Daemon>,
    name: &str,
    progress: &(dyn Fn(&str) + Send + Sync),
) -> R<Image> {
    if let Some(r) = reference(name) {
        let _one = d.builds.turn(progress).await;
        let say = |s: &str| {
            d.builds.tell(s);
            progress(s)
        };
        let progress: &(dyn Fn(&str) + Send + Sync) = &say;
        let img = from_registry(d, r, progress).await?;
        let size_bytes = std::fs::metadata(&img.path).map(|m| m.len()).unwrap_or(0);
        d.db(|s| {
            s.put_image(&ImageRecord {
                name: name.into(),
                digest: img.digest.clone(),
                path: img.path.clone(),
                source: r.into(),
                built_at: now_ms(),
                size_bytes,
            })
        })?;
        return held(d, img.path, &img.digest).ok_or_else(|| {
            err(
                ErrorCode::Image,
                format!("{r} was removed just now; try again"),
            )
        });
    }
    if let Ok(img) = resolve(d, name) {
        progress(&format!("{name} is up to date"));
        return Ok(img);
    }
    let p = find(name).ok_or_else(|| {
        err(
            ErrorCode::BadRequest,
            format!("pocket has no image {name:?}"),
        )
        .hint(format!("available: {}", names().join(", ")))
    })?;
    let _one = d.builds.turn(progress).await;
    let say = |s: &str| {
        d.builds.tell(s);
        progress(s)
    };
    let progress: &(dyn Fn(&str) + Send + Sync) = &say;
    if let Ok(img) = resolve(d, name) {
        return Ok(img);
    }
    let out = place(d, name, &key(p))?;
    if crate::downloads::get(d, name, &key(p), &out, progress).await? {
        return record(d, name, &key(p), out, "downloaded", progress);
    }
    let parent = from_registry(d, p.parent, progress).await?;
    let layers = Layers {
        base: parent,
        tools: None,
    };
    build_into_store(
        d,
        name,
        &key(p),
        Recipe {
            layers: &layers,
            account: None,
            steps: vec![
                Step {
                    what: "installing Ubuntu packages, Git, Python, Node.js and C/C++ tools",
                    script: p.script,
                    env: vec![],
                    as_user: false,
                },
                Step {
                    what: "removing temporary VM settings",
                    script: SCRUB,
                    env: vec![],
                    as_user: false,
                },
            ],
            export: EXPORT,
        },
        progress,
    )
    .await
}

const EXPORT: &str = "tar --numeric-owner --xattrs '--xattrs-include=*' --acls --one-file-system \
    --warning=no-file-changed -C / -cf - . ; [ $? -le 1 ]";

/// The base is shared between people: this machine's pocket CA must not stay trusted in it,
/// nor may identities be shared.
pub const SCRUB: &str = r#"set -e
key=$(sed -n 2p /etc/pocket/ca.crt)
for f in $(grep -rlF "$key" /etc/ssl /etc/pki /usr/lib/python3 /usr/local/lib/python3* /etc/ca-certificates 2>/dev/null || true); do
    [ -L "$f" ] && continue
    awk -v key="$key" '
        /-----BEGIN CERTIFICATE-----/ { held = $0; next }
        held != "" { if ($0 == key) skip = 1; else print held; held = ""; if (skip) next }
        skip { if (/-----END CERTIFICATE-----/) skip = 0; next }
        { print }' "$f" > "$f.scrub"
    cat "$f.scrub" > "$f"
    rm "$f.scrub"
done
rm -rf /usr/local/share/ca-certificates/pocket-ca.crt /etc/pocket
if command -v update-ca-certificates >/dev/null; then update-ca-certificates --fresh >/dev/null 2>&1; fi
rm -f /etc/ssh/ssh_host_* /etc/hostname /root/.bash_history
: > /etc/machine-id
if grep -rlF "$key" /etc /usr/lib/python3 /usr/local 2>/dev/null; then echo "pocket CA left behind" >&2; exit 1; fi
"#;

pub struct Step<'a> {
    pub what: &'a str,
    pub script: &'a str,
    pub env: Vec<(String, String)>,
    pub as_user: bool,
}

/// How to make an image in a builder VM: run `steps` on `layers`, then archive what
/// `export` prints.
pub struct Recipe<'a> {
    pub layers: &'a Layers,
    pub account: Option<Account>,
    pub steps: Vec<Step<'a>>,
    pub export: &'a str,
}

/// Runs `recipe` and records the result as version `key` of `name`.
pub async fn build_into_store(
    d: &Arc<Daemon>,
    name: &str,
    key: &str,
    recipe: Recipe<'_>,
    progress: &(dyn Fn(&str) + Send + Sync),
) -> R<Image> {
    let out = place(d, name, key)?;
    build(d, name, recipe, &out, progress).await?;
    record(d, name, key, out, "built", progress)
}

/// Where version `key` of `name` goes. With a preset cache straight into that: one copy, not two.
fn place(d: &Daemon, name: &str, key: &str) -> R<PathBuf> {
    let out = cache_path(name, key).unwrap_or_else(|| d.paths.images().join(data_file(name, key)));
    if let Some(dir) = out.parent() {
        std::fs::create_dir_all(dir).map_err(|e| {
            err(
                ErrorCode::HostSetup,
                format!("create {}: {e}", dir.display()),
            )
        })?;
    }
    Ok(out)
}

fn record(
    d: &Arc<Daemon>,
    name: &str,
    key: &str,
    out: PathBuf,
    how: &str,
    progress: &(dyn Fn(&str) + Send + Sync),
) -> R<Image> {
    let size = std::fs::metadata(&out).map(|m| m.len()).unwrap_or(0);
    let digest = format!("sha256:{key}");
    let image = held(d, out.clone(), &digest)
        .ok_or_else(|| err(ErrorCode::Image, format!("{} vanished", out.display())))?;
    d.db(|s| {
        s.put_image(&ImageRecord {
            name: name.into(),
            digest: digest.clone(),
            path: out.clone(),
            source: format!("preset:{name}"),
            built_at: now_ms(),
            size_bytes: size,
        })
    })?;
    progress(&format!(
        "{name}: {how} ({:.0} MiB)",
        size as f64 / 1048576.0
    ));
    crate::images::auto(d);
    Ok(image)
}

/// For every curl of an install step, also in installers from elsewhere: a connection that died
/// gives no error, and curl would wait for it for ever. Trying again is up to each step: curl
/// would write what it already had into a pipe twice.
const CURL: &str = r#"CURL_HOME=$(mktemp -d) && export CURL_HOME &&
printf '%s\n' connect-timeout=20 speed-limit=1000 speed-time=30 > "$CURL_HOME/.curlrc"
"#;

async fn build(
    d: &Arc<Daemon>,
    name: &str,
    recipe: Recipe<'_>,
    out: &std::path::Path,
    progress: &(dyn Fn(&str) + Send + Sync),
) -> R<()> {
    let id = format!("b{}", hex(&random_bytes(7)));
    let rec = PocketRecord {
        info: PocketInfo {
            id: id.clone(),
            name: format!("build-{name}-{}", &id[1..7]),
            kind: PocketKind::Run,
            state: PocketState::Creating,
            preset: name.into(),
            image_digest: recipe.layers.base.digest.clone(),
            tools_digest: None,
            repo_path: None,
            dir: "/work".into(),
            base_ref: None,
            branch: None,
            vcpus: 4,
            memory_mib: 4096,
            disk_bytes: 32 << 30,
            disk_used_bytes: 0,
            net_profile: "dev".into(),
            created_at: now_ms(),
            last_active_at: now_ms(),
            started_from: None,
            template: None,
            net_mode: None,
            after_restart: vec![],
        },
        vsock_cid: 3,
        vm_json: None,
        meta_json: serde_json::to_string(&Meta {
            // Installers fetch from anywhere; nothing of the user's is in this VM.
            allow: vec!["*".into()],
            account: recipe.account.clone(),
            ..Default::default()
        })
        .unwrap(),
    };
    let dir = d.paths.pocket_dir(&id);
    std::fs::create_dir_all(&dir).map_err(|e| err(ErrorCode::Internal, e.to_string()))?;
    let result = async {
        pocket_image::disk::create_pocket_disk(
            &d.paths.templates(),
            rec.info.disk_bytes,
            &dir.join("disk.raw"),
        )
        .map_err(|e| err(ErrorCode::HostSetup, e.to_string()))?;
        progress(&format!("starting a temporary VM to build {name}"));
        let live = d.boot_builder(&rec, recipe.layers).await?;
        let received = d.activity(&id);
        let count = recipe.steps.len();
        for (n, step) in recipe.steps.iter().enumerate() {
            let what = format!("[{}/{count}] {}", n + 1, step.what);
            progress(&what);
            let mut meter = crate::install::Meter::new(&what, &received);
            let script = [CURL, step.script].concat();
            let argv = ["/bin/bash", "-c", &script];
            let r = live.guest.exec(
                ExecReq {
                    argv: &argv,
                    env: step.env.clone(),
                    cwd: "/",
                    user: live.user.as_deref().filter(|_| step.as_user),
                    stdin: None,
                },
                1 << 20,
            );
            // Installers say nothing for minutes on a slow connection.
            let mut tick = tokio::time::interval(Duration::from_secs(1));
            tokio::pin!(r);
            let r = loop {
                tokio::select! {
                    r = &mut r => break r,
                    _ = tick.tick() => {
                        if let Some(line) = meter.sample(&received, Instant::now()) {
                            progress(&line);
                        }
                    }
                }
            }
            .map_err(|e| err(ErrorCode::Image, format!("{}: {e}", step.what)))?;
            if r.status != ExitStatus::Code(0) {
                let text = String::from_utf8_lossy(&r.stderr);
                let lines: Vec<&str> = text.lines().collect();
                return Err(err(
                    ErrorCode::Image,
                    format!(
                        "{} failed ({:?}):\n{}",
                        step.what,
                        r.status,
                        lines[lines.len().saturating_sub(30)..].join("\n")
                    ),
                ));
            }
            if let Some(name) = step.what.strip_prefix("installing ") {
                progress(&format!("note: ✓ Installed {name}"));
            }
        }
        progress(&format!("exporting the {name} image from the temporary VM"));
        let tar = dir.join("rootfs.tar");
        let mut f = tokio::io::BufWriter::new(
            tokio::fs::File::create(&tar)
                .await
                .map_err(|e| err(ErrorCode::Internal, e.to_string()))?,
        );
        let r = live
            .guest
            .exec_to(
                ExecReq {
                    // GNU tar exits 1 when mount points change under it; the exports accept that.
                    argv: &["/bin/sh", "-c", recipe.export],
                    env: vec![],
                    cwd: "/",
                    user: None,
                    stdin: None,
                },
                &mut f,
            )
            .await
            .map_err(|e| err(ErrorCode::Image, format!("export: {e}")))?;
        if r.status != ExitStatus::Code(0) {
            return Err(err(
                ErrorCode::Image,
                format!("export failed: {}", r.stderr_text()),
            ));
        }
        d.stop_builder(&live).await;
        progress(&format!("compressing the {name} image for reuse"));
        let (mkfs, tar2, out2) = (d.paths.tool("mkfs.erofs"), tar.clone(), out.to_path_buf());
        tokio::task::spawn_blocking(move || build_erofs_from_tar(&mkfs, &tar2, &out2))
            .await
            .map_err(|e| err(ErrorCode::Internal, e.to_string()))?
            .map_err(|e| err(ErrorCode::Image, e.to_string()))?;
        Ok(())
    }
    .await;
    if let Some(l) = d.live(&id) {
        d.stop_builder(&l).await;
    }
    tokio::time::sleep(Duration::from_millis(50)).await;
    let _ = std::fs::remove_dir_all(&dir);
    let _ = std::fs::remove_dir_all(d.paths.pocket_runtime(&id));
    result
}

#[cfg(test)]
mod hold_tests {
    use super::*;

    /// The key leaves these two out, so a change to them would silently not reach a base that
    /// is already built, here or in CI's cache.
    #[test]
    fn a_change_to_how_bases_are_made_needs_a_new_format() {
        let made = hex(&Sha256::digest([SCRUB, EXPORT].concat()));
        assert_eq!(
            (FORMAT, &made[..16]),
            ("2", "0f1224403fdea930"),
            "bump FORMAT, then put the new values here"
        );
    }

    #[test]
    fn a_download_that_stalls_is_tried_again() {
        use std::io::{Read, Write};
        let server = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/file", server.local_addr().unwrap());
        std::thread::spawn(move || {
            let mut open = vec![];
            for n in 0..9 {
                let mut c = server.accept().unwrap().0;
                let _ = c.read(&mut [0; 1024]);
                let body: &[u8] = if n < 2 { b"wh" } else { b"whole" };
                let head = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\n";
                let _ = c.write_all(&[head, body].concat());
                open.push(c);
            }
        });
        let curl = CURL.replace("speed-time=30", "speed-time=1");
        assert_ne!(curl, CURL);
        let o = std::process::Command::new("timeout")
            .args(["20", "bash", "-c"])
            .arg(format!(
                "{curl}curl -fsSL {url}; echo \" $?\"; f=$CURL_HOME/f; \
                 curl -fsSL --retry 5 -o $f {url}; cat $f; rm -r \"$CURL_HOME\""
            ))
            .output()
            .unwrap();
        assert_eq!(String::from_utf8_lossy(&o.stdout), "wh 28\nwhole", "{o:?}");
    }

    #[tokio::test]
    async fn who_waits_for_an_installation_hears_what_it_does() {
        let b = Arc::new(Builds::default());
        let turn = b.turn(&|s| panic!("{s}")).await;
        let heard = Arc::new(std::sync::Mutex::new(vec![]));
        let (b2, h) = (b.clone(), heard.clone());
        let waits = tokio::spawn(async move {
            let _turn = b2.turn(&|s| h.lock().unwrap().push(s.to_string())).await;
        });
        tokio::time::sleep(Duration::from_millis(50)).await;
        b.tell("installing mu (1 of 2)");
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(!waits.is_finished());
        drop(turn);
        waits.await.unwrap();
        assert_eq!(
            *heard.lock().unwrap(),
            ["waiting for another installation", "installing mu (1 of 2)"]
        );
    }

    #[test]
    fn a_version_is_held_until_the_last_user_is_done() {
        let h = Arc::new(Holds::default());
        let digest = format!("sha256:{}", "ab".repeat(32));
        let v = version(&digest).to_string();
        let a = h.hold(&digest);
        let b = h.hold(&digest);
        let c = b.clone();
        drop(a);
        drop(b);
        assert!(h.lock().contains_key(&v));
        drop(c);
        assert!(h.lock().is_empty());
    }
}
