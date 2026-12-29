//! Project files between the host folder and a VM (docs/v2/ARCHITECTURE.md §3). The host keeps
//! one private store per folder; the VM has its own. Files go in as a pack made for that VM,
//! and come back by a hardened fetch from the VM's store.

use std::collections::BTreeSet;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use pocket_git::commits::{CommitsError, Plan};
use pocket_git::files::{Entry, Files, RelPath};
use pocket_git::merge::{self, Conflict, Why};
use pocket_git::project::{Changed, HeldWhy, Project, Review};
use pocket_git::store::{LeftOut, Skipped, Store};
use pocket_git::write::WriteError;
use pocket_proto::guest::ExitStatus;
use pocket_proto::rpc::{
    ErrorCode, FileChange, FileConflict, FileStatus, FolderReview, Pick, ReviewOf, RpcError,
};
use pocket_store::PocketRecord;

use crate::daemon::{Daemon, Live, R, err};
use crate::guest::{ExecOutput, ExecReq};

const TIMEOUT: Duration = Duration::from_secs(600);
const GUEST_STORE: &str = "/var/lib/pocket/files.git";

fn ws(e: impl std::fmt::Display) -> RpcError {
    err(ErrorCode::Workspace, e.to_string())
}

/// Where a folder of the host appears in the VM: at the same path, or below `/work` if the
/// VM has its own things there.
pub fn path_inside(folder: &Path) -> String {
    match folder.to_str() {
        Some(p) if pocket_proto::guest::valid_project(p) => p.to_string(),
        _ => {
            let name: String = folder
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default()
                .chars()
                .map(|c| if c.is_control() || c == '/' { '_' } else { c })
                .collect();
            let p = format!("/work/{name}");
            if pocket_proto::guest::valid_project(&p) {
                p
            } else {
                "/work/project".into()
            }
        }
    }
}

/// The store of `folder`, which must be a canonical path.
/// What pocket keeps about `folder`, outside of it.
fn kept(d: &Daemon, folder: &Path) -> R<PathBuf> {
    use sha2::Digest;
    use std::os::unix::fs::PermissionsExt;
    let id = &crate::daemon::hex(&sha2::Sha256::digest(folder.as_os_str().as_bytes()))[..16];
    let dir = d.paths.data.join("projects").join(id);
    std::fs::create_dir_all(&dir).map_err(ws)?;
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).map_err(ws)?;
    std::fs::write(dir.join("folder"), folder.as_os_str().as_bytes()).map_err(ws)?;
    Ok(dir)
}

/// Only with the folder's lock: the end of the last VM removes the store.
fn open(d: &Daemon, folder: &Path, is_git: bool) -> R<Project> {
    let dir = kept(d, folder)?;
    let include = included(&dir)?;
    Ok(Project {
        store: Store::open(&dir.join("store.git")).map_err(ws)?,
        folder: folder.to_path_buf(),
        is_git,
        include,
    })
}

const INCLUDE: &str = "include.json";

fn included(dir: &Path) -> R<BTreeSet<RelPath>> {
    match std::fs::read(dir.join(INCLUDE)) {
        Ok(text) => serde_json::from_slice(&text).map_err(ws),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(BTreeSet::new()),
        Err(e) => Err(ws(e)),
    }
}

/// Changes which secret files of `folder` its VMs may have, by absolute path. Kept outside the
/// project, where no VM can change it.
pub fn include(d: &Daemon, folder: &Path, add: &[String], remove: &[String]) -> R<Vec<String>> {
    static ONE: std::sync::Mutex<()> = std::sync::Mutex::new(());
    let _one = ONE.lock().unwrap_or_else(|e| e.into_inner());
    let f = crate::workspace::resolve(folder)?;
    let dir = kept(d, &f.path)?;
    let mut all = included(&dir)?;
    let rel = |s: &String| {
        let below = Path::new(s).strip_prefix(&f.path).ok();
        below
            .and_then(|p| RelPath::new(p.as_os_str().as_bytes()))
            .ok_or_else(|| {
                err(
                    ErrorCode::BadRequest,
                    format!("{s} is not a file in {}", f.path.display()),
                )
            })
    };
    for s in add {
        let path = rel(s)?;
        if !f.path.join(path.as_path()).is_file() {
            return Err(err(
                ErrorCode::NotFound,
                format!("there is no file {path} in {}", f.path.display()),
            ));
        }
        all.insert(path);
    }
    for s in remove {
        all.remove(&rel(s)?);
    }
    if !add.is_empty() || !remove.is_empty() {
        let file = dir.join(INCLUDE);
        let tmp = file.with_extension("tmp");
        let text = serde_json::to_vec(&all).map_err(ws)?;
        std::fs::write(&tmp, text).map_err(ws)?;
        std::fs::rename(&tmp, &file).map_err(ws)?;
    }
    Ok(all.iter().map(RelPath::to_string).collect())
}

const LARGE_FILES: usize = 50_000;
const LARGE_BYTES: u64 = 2 << 30;

/// Asks before a very large folder is copied into a VM.
pub async fn check_size(d: &Arc<Daemon>, f: &crate::workspace::Folder) -> R<()> {
    let lock = folder_lock(d, &f.path).await;
    let (d, f) = (d.clone(), f.clone());
    tokio::task::spawn_blocking(move || {
        let _lock = lock;
        size_is_fine(&d, &f)
    })
    .await
    .map_err(ws)?
}

fn size_is_fine(d: &Daemon, f: &crate::workspace::Folder) -> R<()> {
    let p = open(d, &f.path, f.git.is_some())?;
    let scan = p.store.scan(&f.path, p.is_git, &Files::new(), &p.include);
    let scan = scan.map_err(ws)?;
    let history = match &f.git {
        Some(_) => pocket_git::history_bytes(&f.path).map_err(ws)?,
        None => 0,
    };
    let (n, bytes) = (scan.paths.len(), scan.bytes + history);
    if n <= LARGE_FILES && bytes <= LARGE_BYTES {
        return Ok(());
    }
    Err(err(
        ErrorCode::NeedsYes,
        format!(
            "{} is large: {n} files, {:.1} GB. All of it would be copied into the VM",
            f.path.display(),
            bytes as f64 / 1e9
        ),
    )
    .hint("run it in a smaller folder, or pass --yes"))
}

fn kind(p: &Project) -> &'static str {
    if p.is_git { "git" } else { "plain" }
}

async fn guest(live: &Live, argv: &[&str]) -> R<ExecOutput> {
    let run = live.guest.exec(
        ExecReq {
            argv,
            env: vec![],
            cwd: "/",
            user: live.user.as_deref(),
            stdin: None,
        },
        MAX_TOLD,
    );
    tokio::time::timeout(TIMEOUT, run)
        .await
        .map_err(|_| ws(format!("the VM did not answer within {TIMEOUT:?}")))?
        .map_err(|e| ws(format!("project files: {e}")))
}

/// Puts the folder's files into a new VM. Returns what the user should know.
pub async fn send(d: &Daemon, folder: &Path, is_git: bool, live: &Live) -> R<Vec<String>> {
    let owner = live.user.clone().unwrap_or_else(|| "root".into());
    crate::provision::sh_args(
        &live.guest,
        None,
        "mkdir -p \"$1\" && chown \"$2\" \"$1\"",
        &[GUEST_STORE, &owner],
        vec![],
        "prepare the project store",
    )
    .await?;
    // Not while an apply writes there, and not together with another VM's start.
    let lock = folder_lock(d, folder).await;
    let p = open(d, folder, is_git)?;
    let vm = live.id.clone();
    let pack = PathBuf::from(format!("{}.pack", p.store.dir().join(&vm).display()));
    let file = pack.clone();
    let (p, commit, left, saved) = tokio::task::spawn_blocking(move || -> R<_> {
        let _lock = lock;
        let saved = p.recover().map_err(write_err)?;
        let (files, left) = p.ours(&Files::new(), &Files::new()).map_err(ws)?;
        let commit = p.agree(&vm, &files).map_err(ws)?;
        let out = std::fs::File::create(&file).map_err(ws)?;
        p.store.pack(&commit, None, out).map_err(ws)?;
        Ok((p, commit, left, saved))
    })
    .await
    .map_err(ws)??;
    put(live, kind(&p), "-", &commit, &pack).await?;
    Ok(left_out(&left)
        .into_iter()
        .chain(set_aside(&saved))
        .collect())
}

/// The folder's files for an image without git: they go in as they are, and nothing comes back.
pub async fn send_plain(d: &Daemon, folder: &Path, is_git: bool, live: &Live) -> R<Vec<String>> {
    let lock = folder_lock(d, folder).await;
    let p = open(d, folder, is_git)?;
    let tar = PathBuf::from(format!("{}.tar", p.store.dir().join(&live.id).display()));
    let file = tar.clone();
    let (left, saved) = tokio::task::spawn_blocking(move || -> R<_> {
        let _lock = lock;
        let saved = p.recover().map_err(write_err)?;
        let (files, left) = p.ours(&Files::new(), &Files::new()).map_err(ws)?;
        let tree = p.store.write_tree(&files).map_err(ws)?;
        let out = std::fs::File::create(&file).map_err(ws)?;
        p.store.archive(&tree, out).map_err(ws)?;
        Ok((left, saved))
    })
    .await
    .map_err(ws)??;
    let argv = ["tar", "-x", "-f", "-", "-C", &live.dir];
    let sent = tokio::time::timeout(TIMEOUT, crate::files::stream_stdin(live, &argv, &tar)).await;
    let _ = std::fs::remove_file(&tar);
    let (status, said) =
        sent.map_err(|_| ws(format!("the VM did not take the files within {TIMEOUT:?}")))??;
    if status != Some(ExitStatus::Code(0)) {
        let said = pocket_git::files::printable_text(said.as_bytes());
        return Err(ws(format!("copying files into the VM failed: {said}"))
            .hint("the image needs `git` or `tar`; `--no-files` runs without the project"));
    }
    Ok(left_out(&left)
        .into_iter()
        .chain(set_aside(&saved))
        .collect())
}

pub(crate) async fn folder_lock(d: &Daemon, folder: &Path) -> tokio::sync::OwnedMutexGuard<()> {
    d.op_lock(&format!("folder:{}", folder.display()))
        .lock_owned()
        .await
}

fn set_aside(saved: &[String]) -> Option<String> {
    (!saved.is_empty()).then(|| {
        format!(
            "an apply was cut off earlier and has been taken back; edits you made meanwhile are in {}",
            saved.join(", ")
        )
    })
}

/// Turns the VM's files from commit `from` into `to`, whose objects are in `pack`.
async fn put(live: &Live, kind: &str, from: &str, to: &str, pack: &Path) -> R<()> {
    let argv = ["pocket-guest", "project", "put", kind, &live.dir, from, to];
    let run = crate::files::stream_stdin(live, &argv, pack);
    let sent = tokio::time::timeout(TIMEOUT, run).await;
    let _ = std::fs::remove_file(pack);
    let (status, said) =
        sent.map_err(|_| ws(format!("the VM did not take the files within {TIMEOUT:?}")))??;
    let said = pocket_git::files::printable_text(said.as_bytes());
    match status {
        Some(ExitStatus::Code(0)) => Ok(()),
        Some(ExitStatus::Code(3)) => Err(err(
            ErrorCode::InvalidState,
            format!(
                "changed in the VM in the meantime: {}; nothing was written",
                said.lines().collect::<Vec<_>>().join(", ")
            ),
        )
        .hint("run the command again to see the current state")),
        _ if said.contains("could not run git: No such file") => Err(err(
            ErrorCode::Workspace,
            "this image has no git, which pocket needs to bring a project into the VM",
        )
        .hint("use an image with git in it, or `--no-files` for a VM without the project")),
        _ => Err(ws(format!("copying files into the VM failed: {said}"))),
    }
}

/// One line naming the secrets and other files that stayed on the host.
pub fn left_out(left: &[LeftOut]) -> Option<String> {
    let list = |f: &dyn Fn(Skipped) -> bool| -> Option<String> {
        let names: Vec<String> = left
            .iter()
            .filter(|l| f(l.why))
            .map(LeftOut::name)
            .collect();
        let more = names.len().saturating_sub(5);
        let mut s = names[..names.len() - more].join(", ");
        if more > 0 {
            s.push_str(&format!(" and {more} more"));
        }
        (!names.is_empty()).then_some(s)
    };
    let parts: Vec<String> = [
        list(&|w| w == Skipped::Secret)
            .map(|n| format!("secret files stay here: {n} (`pocket config include` can add them)")),
        list(&|w| w == Skipped::Repository).map(|n| format!("other repositories left out: {n}")),
        list(&|w| w == Skipped::Build).map(|n| {
            format!(
                "build output stays here: {n} (a line such as `!target/` in .gitignore adds it)"
            )
        }),
        list(&|w| !matches!(w, Skipped::Secret | Skipped::Repository | Skipped::Build))
            .map(|n| format!("cannot be copied: {n}")),
    ]
    .into_iter()
    .flatten()
    .collect();
    (!parts.is_empty()).then(|| parts.join("; "))
}

const TOLD: usize = 200;
/// The most one command in the VM may say.
const MAX_TOLD: usize = 1 << 20;
const BUILD: &str = "looks like build output; `!NAME/` in .gitignore takes it over";

/// Enough of each kind: many of one must not hide the other.
fn missing(told: &[u8]) -> Vec<(String, String)> {
    let text = String::from_utf8_lossy(told);
    let of = |what: &str, why: &str| -> Vec<(String, String)> {
        let paths = text
            .lines()
            .filter_map(|l| l.strip_prefix(what)?.strip_prefix(' '));
        let name = |p: &str| pocket_git::files::printable(p.as_bytes());
        paths.take(TOLD).map(|p| (name(p), why.into())).collect()
    };
    let mut all = of("unreadable", "the VM's user cannot read it");
    all.extend(of("build", BUILD));
    if told.len() >= MAX_TOLD {
        all.push(("more files".into(), "there are too many to list".into()));
    }
    all
}

/// Brings the VM's current files into the store. The returned tree is hostile input for
/// [`Project::review`]; with it come files the VM's side could not send, and why.
async fn fetch(p: Project, live: &Live) -> R<(Project, String, Vec<(String, String)>)> {
    let o = guest(
        live,
        &["pocket-guest", "project", "get", kind(&p), &live.dir],
    )
    .await?;
    if o.status != ExitStatus::Code(0) {
        return Err(ws(format!(
            "reading the project in the VM failed: {}",
            pocket_git::files::printable(o.stderr_text().as_bytes())
        )));
    }
    let missing = missing(&o.stdout);
    // Still this program after an update replaced the file.
    let exe = PathBuf::from(format!("/proc/{}/exe", std::process::id()));
    let uds = live.vm.vsock_uds.clone();
    let to = format!("refs/vm/{}/in", live.id);
    let job = tokio::task::spawn_blocking(move || {
        let (exe, uds) = (exe.to_string_lossy(), uds.to_string_lossy());
        let bridge = [&*exe, "git-bridge", &*uds, GUEST_STORE];
        let r = p.store.fetch(&bridge, "refs/pocket/out", &to);
        (p, r)
    });
    let (p, tree) = tokio::time::timeout(TIMEOUT, job)
        .await
        .map_err(|_| ws(format!("the VM did not send its files within {TIMEOUT:?}")))?
        .map_err(ws)?;
    Ok((p, tree.map_err(ws)?, missing))
}

/// The project of a pocket, for as long as the lock is held: applies, undos and syncs of one
/// folder never overlap, whatever pocket they come from.
struct Locked {
    project: Project,
    /// Edits that had to be set aside after a crash.
    saved: Vec<String>,
    _lock: tokio::sync::OwnedMutexGuard<()>,
}

async fn locked(d: &Arc<Daemon>, rec: &PocketRecord) -> R<Locked> {
    let name = &rec.info.name;
    let folder = rec.info.repo_path.clone().ok_or_else(|| {
        err(
            ErrorCode::BadRequest,
            format!("{name} has no project folder"),
        )
        .hint(format!("copy files out with `pocket cp {name}:PATH .`"))
    })?;
    if Daemon::meta(rec).project_path.is_none() {
        return Err(err(
            ErrorCode::BadRequest,
            format!("{name} was made before pocket 2"),
        )
        .hint(format!(
            "use `pocket apply {name} --squash` for its commits"
        )));
    }
    if !folder.is_dir() {
        return Err(ws(format!("{} does not exist any more", folder.display())));
    }
    let lock = folder_lock(d, &folder).await;
    // Set when the pocket was made; a `git init` since does not change what was agreed on.
    let project = open(d, &folder, rec.info.branch.is_some())?;
    tokio::task::spawn_blocking(move || {
        let _held = crate::finish::first()?;
        let saved = project.recover().map_err(write_err)?;
        Ok(Locked {
            project,
            saved,
            _lock: lock,
        })
    })
    .await
    .map_err(ws)?
}

/// `text` with what the user must know about earlier commands.
fn with_note(text: String, saved: &[String]) -> String {
    match set_aside(saved) {
        Some(n) => format!("{text}\nnote: {n}"),
        None => text,
    }
}

/// Removes a VM's copies from its project's store, and the store with the last VM.
pub fn forget(d: &Arc<Daemon>, rec: &PocketRecord) {
    let Some(folder) = rec.info.repo_path.clone() else {
        return;
    };
    if Daemon::meta(rec).project_path.is_none() {
        return;
    }
    let (d, rec) = (d.clone(), rec.clone());
    tokio::spawn(async move {
        let lock = folder_lock(&d, &folder).await;
        let r = tokio::task::spawn_blocking(move || -> R<()> {
            let _lock = lock;
            let used = d
                .db(|s| s.pockets())?
                .iter()
                .any(|r| r.info.repo_path.as_ref() == Some(&folder));
            let p = open(&d, &folder, rec.info.branch.is_some())?;
            p.forget(&rec.info.id, used).map_err(ws)
        })
        .await;
        match r {
            Ok(Ok(())) => {}
            Ok(Err(e)) => tracing::warn!("clean the project's store: {}", e.message),
            Err(e) => tracing::warn!("clean the project's store: {e}"),
        }
    });
}

fn write_err(e: WriteError) -> RpcError {
    match &e {
        WriteError::Changed(_) => err(ErrorCode::InvalidState, format!("{e}; nothing was written"))
            .hint("run the command again to see the current state"),
        WriteError::NotNow(_) => err(ErrorCode::InvalidState, format!("{e}; nothing was changed")),
        _ => ws(e),
    }
}

fn commits_err(e: CommitsError) -> RpcError {
    match &e {
        CommitsError::Git(_) => ws(e),
        CommitsError::Overlap(_) | CommitsError::NotNow(_) => err(
            ErrorCode::InvalidState,
            format!("the commits cannot be taken over: {e}"),
        )
        .hint("without --commits the changes arrive as ordinary edits"),
    }
}

/// Stands for everything a review showed and an answer to it depends on. `commits` is
/// [`newest`] where the VM's commits go.
fn token(r: &Review, tree: &str, want: ReviewOf, plan: Option<&Plan>, commits: &str) -> String {
    use sha2::Digest;
    let mut h = sha2::Sha256::new();
    // With its length and place, so that nothing can stand for something else.
    let mut add = |b: &[u8]| {
        h.update((b.len() as u64).to_le_bytes());
        h.update(b);
    };
    add(match want {
        ReviewOf::Apply | ReviewOf::Diff => b"apply",
        ReviewOf::Commits => b"commits",
        ReviewOf::Sync => b"sync",
        ReviewOf::Discard => b"discard",
    });
    add(tree.as_bytes());
    add(commits.as_bytes());
    let entry = |e: &Option<Entry>| match e {
        Some(e) => format!("{} {}", e.kind.mode(), e.oid),
        None => "-".into(),
    };
    for files in [&r.base, &r.ours, &r.incoming.files, &r.merged.files] {
        add(&files.len().to_le_bytes());
        for (p, e) in files {
            add(p.bytes());
            add(e.kind.mode().as_bytes());
            add(e.oid.as_bytes());
        }
    }
    add(&r.incoming.held.len().to_le_bytes());
    for l in &r.incoming.held {
        add(l.path.as_bytes());
        add(held(l.why).as_bytes());
    }
    add(&r.conflicts().len().to_le_bytes());
    for c in r.conflicts() {
        add(c.path.bytes());
        add(why(c).as_bytes());
        for e in [&c.ours, &c.theirs, &c.both] {
            add(entry(e).as_bytes());
        }
    }
    // `moved.new` differs each time commits are replayed; what is in it does not.
    if let Some(p) = plan {
        for id in [&p.moved.old, &p.moved.vm_base, &Some(p.theirs.clone())] {
            add(id.as_deref().unwrap_or("-").as_bytes());
        }
        for (id, subject) in &p.commits {
            add(id.as_bytes());
            add(subject.as_bytes());
        }
        for (p, e) in &p.files {
            add(p.bytes());
            add(entry(e).as_bytes());
        }
    }
    crate::daemon::hex(&h.finalize()[..16])
}

fn why(c: &Conflict) -> &'static str {
    match c.why {
        Why::Lines => "you and the VM changed the same lines",
        Why::Whole => "you and the VM both changed it",
        Why::TheyDeleted => "you changed it, the VM deleted it",
        Why::WeDeleted => "you deleted it, the VM changed it",
        Why::FileOrFolder => "a file on one side, a folder on the other",
    }
}

const SHOWN_LINES: usize = 40;

/// The parts of a merged file that are between conflict markers.
fn overlaps(marked: &str) -> String {
    let mut out = vec![];
    let mut inside = false;
    for l in marked.lines() {
        inside |= l.starts_with("<<<<<<< ");
        if inside {
            out.push(l);
        }
        inside &= !l.starts_with(">>>>>>> ");
    }
    let more = out.len().saturating_sub(SHOWN_LINES);
    out.truncate(SHOWN_LINES);
    let mut s = out.join("\n");
    if more > 0 {
        s.push_str(&format!("\n… {more} more lines"));
    }
    s
}

fn conflict(p: &Project, r: &Review, c: &Conflict) -> R<FileConflict> {
    let lines = match &c.both {
        Some(e) => {
            let text = p
                .store
                .blobs()
                .and_then(|mut b| b.read(&e.oid))
                .map_err(ws)?;
            Some(overlaps(&pocket_git::files::printable_text(&text)))
        }
        None => None,
    };
    Ok(FileConflict {
        path: c.path.to_string(),
        why: why(c).into(),
        both: c.both.is_some(),
        lines,
        runs: c
            .theirs
            .as_ref()
            .and_then(|e| pocket_git::rules::runs_by_itself(&c.path, e.kind))
            .map(String::from),
        below: r.below(c).iter().map(change).collect(),
    })
}

/// What the commits hold in another version than the folder will have.
fn only_committed(p: &Project, r: &Review, plan: &Plan) -> R<Vec<FileChange>> {
    let asked = |p: &RelPath| r.conflicts().iter().any(|c| c.path == *p);
    let unlike = plan
        .unlike(&p.folder, &p.store, &r.merged.files)
        .map_err(ws)?;
    Ok(plan
        .files
        .iter()
        .filter(|(p, _)| asked(p) || unlike.contains(p))
        .map(|(p, e)| {
            change(&Changed {
                path: p.clone(),
                old: r.ours.get(p).cloned(),
                new: e.clone(),
                runs: e
                    .as_ref()
                    .and_then(|e| pocket_git::rules::runs_by_itself(p, e.kind)),
            })
        })
        .collect())
}

const MAX_DIFF: u64 = 4 << 20;

fn change(c: &Changed) -> FileChange {
    FileChange {
        path: c.path.to_string(),
        status: match (&c.old, &c.new) {
            (None, _) => FileStatus::New,
            (_, None) => FileStatus::Deleted,
            _ => FileStatus::Changed,
        },
        runs: c.runs.map(String::from),
    }
}

fn held(w: HeldWhy) -> &'static str {
    match w {
        HeldWhy::Name => "this name cannot be used here",
        HeldWhy::Link => "a link that leads out of the project",
        HeldWhy::Secret => "secret files are not exchanged",
        HeldWhy::Repository => "git would take this folder for a repository and run its settings",
        HeldWhy::InTheWay => "something here that is not part of the project is in its place",
        HeldWhy::Here => "left out here, so pocket does not change it",
    }
}

/// The VM's commits, already fetched into the user's repository at `head`.
fn plan(p: &Project, base: Option<&str>, head: &str) -> R<Option<Plan>> {
    pocket_git::commits::ready(&p.folder).map_err(commits_err)?;
    pocket_git::commits::plan(&p.folder, &p.include, base, head).map_err(commits_err)
}

fn need_git(p: &Project, name: &str) -> R<()> {
    if p.is_git {
        return Ok(());
    }
    Err(err(
        ErrorCode::BadRequest,
        format!(
            "{} is not a git folder, so {name} has no commits for it",
            p.folder.display()
        ),
    ))
}

pub async fn review(d: &Arc<Daemon>, pocket: &str, want: ReviewOf) -> R<FolderReview> {
    let rec = d.find(pocket)?;
    let live = d.running(&rec)?;
    let l = locked(d, &rec).await?;
    // An apply this waited for can have changed where the VM's commits begin.
    let rec = d.find(&rec.info.id)?;
    let commits = if want == ReviewOf::Commits {
        need_git(&l.project, &rec.info.name)?;
        Some(crate::review::fetch(d, &rec, false).await?)
    } else {
        None
    };
    let Locked {
        project,
        saved,
        _lock,
    } = l;
    let (p, tree, missing) = fetch(project, &live).await?;
    let (newest, lost) = match want {
        ReviewOf::Discard => (newest(&live, &rec).await?, own_commits(&live, &rec).await),
        _ => (String::new(), 0),
    };
    let id = rec.info.id.clone();
    tokio::task::spawn_blocking(move || {
        let _lock = _lock;
        let r = p.review(&id, &tree).map_err(ws)?;
        let plan = match &commits {
            Some(f) => plan(&p, f.base.as_deref(), &f.head)?,
            None => None,
        };
        let diff = if want == ReviewOf::Diff {
            let mut to = r.merged.files.clone();
            // Open questions show the VM's side.
            for c in r.conflicts() {
                if let Some(e) = &c.theirs {
                    to.insert(c.path.clone(), e.clone());
                }
            }
            let (a, b) = (p.store.write_tree(&r.ours), p.store.write_tree(&to));
            let text = p.store.diff(&a.map_err(ws)?, &b.map_err(ws)?, MAX_DIFF);
            let (text, all) = text.map_err(ws)?;
            let mut text = pocket_git::files::printable_text(&text);
            if !all {
                text.push_str(&format!(
                    "\n… cut: the diff is larger than {} MB\n",
                    MAX_DIFF >> 20
                ));
            }
            Some(text)
        } else {
            None
        };
        let changes = match want {
            ReviewOf::Sync => p.changes_in_vm(&r),
            ReviewOf::Discard => p.discarded(&r, &tree).map_err(ws)?.1,
            _ => r.changes(),
        };
        let mut notes: Vec<String> = set_aside(&saved).into_iter().collect();
        if lost > 0 {
            let commits = if lost == 1 { "commit" } else { "commits" };
            notes.push(format!("{lost} {commits} made in the VM would go, too"));
        }
        Ok(FolderReview {
            folder: p.folder.clone(),
            token: token(&r, &tree, want, plan.as_ref(), &newest),
            changes: changes.iter().map(change).collect(),
            conflicts: r
                .conflicts()
                .iter()
                .map(|c| conflict(&p, &r, c))
                .collect::<R<_>>()?,
            held: r
                .incoming
                .held
                .iter()
                .map(|h| (h.path.clone(), held(h.why).into()))
                .chain(missing)
                .collect(),
            only_committed: plan
                .as_ref()
                .map(|plan| only_committed(&p, &r, plan))
                .transpose()?
                .unwrap_or_default(),
            notes,
            commits: plan.map(|p| p.commits).unwrap_or_default(),
            diff,
        })
    })
    .await
    .map_err(ws)?
}

/// What a VM holds that its project never got, or `None`.
pub async fn unapplied(d: &Arc<Daemon>, pocket: &str) -> R<Option<String>> {
    let rec = d.find(pocket)?;
    let live = d.running(&rec)?;
    let folder = rec.info.repo_path.clone().unwrap_or_default();
    if !folder.is_dir() {
        return untouched(d, &rec, &live, &folder).await;
    }
    let r = review(d, pocket, ReviewOf::Apply).await?;
    let held = r.held.iter().filter(|(_, why)| why != BUILD);
    let first = (r.changes.iter().map(|c| &c.path))
        .chain(r.conflicts.iter().map(|c| &c.path))
        .chain(held.map(|(p, _)| p))
        .next();
    if let Some(p) = first {
        return Ok(Some(format!("{p} was never applied")));
    }
    if rec.info.branch.is_none() {
        return Ok(None);
    }
    // Other branches and stashes; what is checked out was compared above.
    let list = commits_besides(&live, "HEAD").await?;
    let unknown = tokio::task::spawn_blocking(move || {
        let hex = |id: &str| id.len() >= 40 && id.bytes().all(|b| b.is_ascii_hexdigit());
        let known = |id: &str| hex(id) && pocket_git::commit(&folder, id).is_some();
        list.iter().any(|id| !known(id))
    });
    let unknown = unknown.await.map_err(ws)?;
    Ok(unknown.then(|| COMMITS.into()))
}

const COMMITS: &str = "it has commits or stashes that are not in the project";

/// Commits and stashes in the VM that are not in `base`; all of them if that is empty or, for
/// `HEAD`, there is no commit yet.
async fn commits_besides(live: &Live, base: &str) -> R<Vec<String>> {
    let script = "cd \"$1\" || exit; b=$2; \
                  git rev-parse -q --verify \"$b^{commit}\" >/dev/null || b=; \
                  h=; git rev-parse -q --verify HEAD >/dev/null && h=HEAD; \
                  git rev-list --max-count=1000 --branches --glob='refs/stash*' $h --not $b --remotes";
    let o = guest(live, &["/bin/sh", "-c", script, "sh", &live.dir, base]).await?;
    if o.status != ExitStatus::Code(0) {
        return Err(ws(format!(
            "its git branches cannot be listed: {}",
            o.stderr_text()
        )));
    }
    let text = String::from_utf8_lossy(&o.stdout);
    Ok(text.lines().map(|l| l.trim().to_string()).collect())
}

/// For a project whose folder is gone: whether the VM still has just what it was given.
async fn untouched(
    d: &Arc<Daemon>,
    rec: &PocketRecord,
    live: &Live,
    folder: &Path,
) -> R<Option<String>> {
    let _lock = folder_lock(d, folder).await;
    let project = open(d, folder, rec.info.branch.is_some())?;
    let (p, tree, missing) = fetch(project, live).await?;
    let gone = |what: &str| Ok(Some(format!("{} is gone, and {what}", folder.display())));
    if !p.is_base(&rec.info.id, &tree).map_err(ws)? {
        return gone("the VM has changes");
    }
    if let Some((path, _)) = missing.iter().find(|(_, why)| why != BUILD) {
        return gone(&format!("{path} in the VM cannot be read"));
    }
    // Without one, the project had no commit when the VM was made: every one is the VM's own.
    let base = rec.info.base_ref.as_deref().unwrap_or_default();
    if rec.info.branch.is_some() && !commits_besides(live, base).await?.is_empty() {
        return gone(COMMITS);
    }
    Ok(None)
}

/// The newest commits of what is checked out in the VM and of its own branch.
async fn newest(live: &Live, rec: &PocketRecord) -> R<String> {
    let Some(branch) = &rec.info.branch else {
        return Ok(String::new());
    };
    let branch = format!("refs/heads/{branch}");
    // Fails, but says the rest, if one of them has no commit yet.
    let argv = ["git", "-C", &live.dir, "rev-parse", "HEAD", &branch];
    let o = guest(live, &argv).await?;
    Ok(String::from_utf8_lossy(&o.stdout).into_owned())
}

/// Commits on the VM's branch that the host does not have.
async fn own_commits(live: &Live, rec: &PocketRecord) -> u32 {
    if rec.info.branch.is_none() {
        return 0;
    }
    // The host may have had no commit yet.
    let range = match &rec.info.base_ref {
        Some(base) => format!("{base}..HEAD"),
        None => "HEAD".into(),
    };
    let argv = ["git", "-C", &live.dir, "rev-list", "--count", &range];
    match guest(live, &argv).await {
        Ok(o) => String::from_utf8_lossy(&o.stdout)
            .trim()
            .parse()
            .unwrap_or(0),
        Err(_) => 0,
    }
}

/// Puts the VM's branch back to the last commit both sides know. The files stay as they are.
async fn forget_commits(live: &Live, rec: &PocketRecord) -> R<()> {
    let Some(branch) = &rec.info.branch else {
        return Ok(());
    };
    let base = rec.info.base_ref.as_deref().unwrap_or_default();
    let script = "cd \"$1\" && { git rebase --quit; git cherry-pick --quit; git revert --quit; } 2>/dev/null; \
                  git symbolic-ref HEAD \"refs/heads/$2\" && \
                  if [ -n \"$3\" ]; then git reset --quiet --mixed \"$3\"; \
                  else git update-ref -d HEAD && git read-tree --empty; fi";
    let argv = ["/bin/sh", "-c", script, "sh", &live.dir, branch, base];
    let o = guest(live, &argv).await?;
    if o.status != ExitStatus::Code(0) {
        return Err(ws(format!(
            "the files are as in your folder again, but the VM's commits are still there: {}",
            pocket_git::files::printable(o.stderr_text().as_bytes())
        )));
    }
    Ok(())
}

fn files(n: usize) -> String {
    format!("{n} {}", if n == 1 { "file" } else { "files" })
}

enum Done {
    /// The host's folder has them.
    Here(String, Option<Plan>),
    /// The VM still has to get them.
    ToVm {
        p: Project,
        from: String,
        to: String,
        pack: PathBuf,
        ours: Files,
        n: usize,
    },
}

pub async fn apply(
    d: &Arc<Daemon>,
    pocket: &str,
    wanted: &str,
    want: ReviewOf,
    picks: Vec<Pick>,
) -> R<String> {
    let rec = d.find(pocket)?;
    let Locked {
        project,
        saved,
        _lock,
    } = locked(d, &rec).await?;
    // An apply this waited for can have changed where the VM's commits begin.
    let rec = d.find(&rec.info.id)?;
    let newest = if want == ReviewOf::Discard {
        let live = d.running(&rec)?;
        newest(&live, &rec).await?
    } else {
        String::new()
    };
    let branch = rec
        .info
        .branch
        .clone()
        .unwrap_or_else(|| format!("pocket/{}", rec.info.name));
    let head = format!("{}{branch}", pocket_git::pocket_ns(&rec.info.name));
    let (info, wanted) = (rec.info.clone(), wanted.to_string());
    let finish = crate::finish::first()?;
    let held = finish.clone();
    let done = tokio::task::spawn_blocking(move || {
        let _held = held;
        let (p, id, name) = (project, &info.id, &info.name);
        let seen = p.store.get_ref(&format!("refs/vm/{id}/in")).map_err(ws)?;
        let tree = seen.ok_or_else(|| err(ErrorCode::InvalidState, "nothing was reviewed yet"))?;
        // Made again from what was fetched then; the token tells whether anything moved.
        let r = p.review(id, &tree).map_err(ws)?;
        let plan = if want == ReviewOf::Commits {
            need_git(&p, name)?;
            plan(&p, info.base_ref.as_deref(), &head)?
        } else {
            None
        };
        if token(&r, &tree, want, plan.as_ref(), &newest) != wanted {
            return Err(err(
                ErrorCode::InvalidState,
                format!(
                    "{} or {name} changed since the review, here or from another terminal; nothing was written",
                    p.folder.display()
                ),
            )
            .hint("run the command again to see the current state"));
        }
        if want == ReviewOf::Discard {
            let (to, changes) = p.discarded(&r, &tree).map_err(ws)?;
            let pack = PathBuf::from(format!("{}.pack", p.store.dir().join(id).display()));
            let out = std::fs::File::create(&pack).map_err(ws)?;
            p.store.pack(&to, Some(&tree), out).map_err(ws)?;
            return Ok(Done::ToVm {
                ours: r.ours,
                from: tree,
                to,
                pack,
                n: changes.len(),
                p,
            });
        }
        if picks.len() != r.conflicts().len() {
            return Err(err(
                ErrorCode::BadRequest,
                format!("{} conflicts need an answer", r.conflicts().len()),
            )
            .hint("answer the questions, or pass --mine, --vm or --both for all of them"));
        }
        crate::finish::test_pause();
        let mut picks = picks.into_iter();
        let mut pick = |_: &Conflict| match picks.next() {
            Some(Pick::Vm) => merge::Pick::Theirs,
            Some(Pick::Both) => merge::Pick::Both,
            _ => merge::Pick::Ours,
        };
        if want == ReviewOf::Sync {
            let (to, changes) = p.for_vm(&r, &tree, &mut pick).map_err(ws)?;
            let pack = PathBuf::from(format!("{}.pack", p.store.dir().join(id).display()));
            let out = std::fs::File::create(&pack).map_err(ws)?;
            p.store.pack(&to, Some(&tree), out).map_err(ws)?;
            return Ok(Done::ToVm {
                ours: r.ours,
                from: tree,
                to,
                pack,
                n: changes.len(),
                p,
            });
        }
        let moved = plan.as_ref().map(|c| &c.moved);
        let done = p.apply(id, &r, moved, &mut pick).map_err(write_err)?;
        let folder = p.folder.display();
        let commits = plan.as_ref().map_or(0, |p| p.commits.len());
        let text = match (done.len(), commits) {
            (0, 0) => format!("nothing to apply: {folder} already has everything from {name}"),
            (n, 0) => format!(
                "applied {} from {name} to {folder}; undo with `pocket apply --undo {name}`",
                files(n)
            ),
            (n, c) => format!(
                "applied {c} {} and {} from {name} to {folder}; undo with `pocket apply --undo {name}`",
                if c == 1 { "commit" } else { "commits" },
                files(n)
            ),
        };
        Ok(Done::Here(text, plan))
    })
    .await
    .map_err(ws)??;
    match done {
        Done::Here(text, plan) => {
            if let Some(c) = plan {
                // The next `--commits` counts from here.
                self::commits_from(d, &rec.info.id, Some(&c.theirs))?;
            }
            Ok(with_note(text, &saved))
        }
        Done::ToVm {
            p,
            from,
            to,
            pack,
            ours,
            n,
        } => {
            let live = d.running(&rec)?;
            let name = &rec.info.name;
            if n > 0 {
                put(&live, kind(&p), &from, &to, &pack).await?;
            }
            let _ = std::fs::remove_file(&pack);
            // What the VM has beyond the host's files is now its own change.
            let id = rec.info.id.clone();
            tokio::task::spawn_blocking(move || p.agree(&id, &ours).map_err(ws))
                .await
                .map_err(ws)??;
            if want == ReviewOf::Discard {
                forget_commits(&live, &rec).await?;
                return Ok(format!(
                    "{name} has your folder's files again; {} taken back",
                    files(n)
                ));
            }
            Ok(match n {
                0 => format!("nothing to bring in: {name} already has your edits"),
                n => format!("brought {} into {name}", files(n)),
            })
        }
    }
}

fn commits_from(d: &Daemon, id: &str, base: Option<&str>) -> R<()> {
    let list = d.db(|s| s.pockets())?;
    if let Some(r) = list.iter().find(|r| r.info.id == id) {
        d.db(|s| s.set_workspace(id, base, r.info.branch.as_deref()))?;
    }
    Ok(())
}

pub async fn undo(d: &Arc<Daemon>, pocket: &str) -> R<String> {
    let rec = d.find(pocket)?;
    let l = locked(d, &rec).await?;
    let finish = crate::finish::first()?;
    let held = finish.clone();
    let (u, folder, saved) = tokio::task::spawn_blocking(move || {
        let _held = held;
        let Locked {
            project: p,
            saved,
            _lock,
        } = l;
        let folder = p.folder.display().to_string();
        match p.undo().map_err(write_err)? {
            None => Err(err(
                ErrorCode::InvalidState,
                format!("no apply to undo in {folder}"),
            )),
            Some(u) => Ok((u, folder, saved)),
        }
    })
    .await
    .map_err(ws)??;
    if let Some(m) = &u.moved {
        commits_from(d, &u.vm, m.vm_base.as_deref())?;
    }
    let list = d.db(|s| s.pockets())?;
    let from = list.iter().find(|r| r.info.id == u.vm);
    let from = from.map_or("a VM that is gone", |r| &r.info.name);
    let commits = if u.moved.is_some() {
        " and its commits"
    } else {
        ""
    };
    let text = format!(
        "took back the last apply{commits}, from {from}: {} in {folder} as before",
        files(u.paths.len())
    );
    Ok(with_note(text, &saved))
}

#[cfg(test)]
mod tests {
    #[test]
    fn only_the_lines_in_question_are_shown() {
        let hunk = "<<<<<<< yours\na\n=======\nb\n>>>>>>> from the VM";
        let text = format!("1\n{hunk}\n2\n3\n{hunk}\n4\n");
        assert_eq!(super::overlaps(&text), format!("{hunk}\n{hunk}"));
        let long = format!("<<<<<<< yours\n{}", "x\n".repeat(100));
        let s = super::overlaps(&long);
        assert_eq!(s.lines().count(), super::SHOWN_LINES + 1);
        assert!(s.ends_with("… 61 more lines"));
    }

    use super::*;

    #[test]
    fn folders_keep_their_path_unless_the_vm_needs_it() {
        for (host, inside) in [
            ("/home/sam/web app", "/home/sam/web app"),
            ("/etc/nginx", "/work/nginx"),
            ("/usr/src/linux", "/work/linux"),
            ("/root/x", "/work/x"),
            ("/home/sam/a\nb", "/work/a_b"),
            ("/var/lib/x", "/work/x"),
        ] {
            assert_eq!(path_inside(Path::new(host)), inside);
        }
    }
}

#[cfg(test)]
mod missing_tests {
    #[test]
    fn many_build_folders_do_not_hide_a_file_that_cannot_be_read() {
        let mut told: String = (0..5000).map(|i| format!("build out{i}\n")).collect();
        told.push_str("unreadable results.db\nnonsense\n");
        let l = super::missing(told.as_bytes());
        assert_eq!(l[0].0, "results.db");
        assert_eq!(l.len(), 1 + super::TOLD);
        // What did not fit may have been anything.
        let cut = vec![b'x'; super::MAX_TOLD];
        assert_eq!(super::missing(&cut)[0].0, "more files");
    }
}

#[cfg(test)]
mod token_tests {
    use super::*;

    struct Lab(PathBuf, Project);

    impl Drop for Lab {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn rel(s: &str) -> RelPath {
        RelPath::new(s.as_bytes()).unwrap()
    }

    impl Lab {
        fn new(tag: &str) -> Lab {
            let top =
                std::env::temp_dir().join(format!("pocket-token-{tag}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&top);
            let folder = top.join("f");
            std::fs::create_dir_all(&folder).unwrap();
            for f in ["a", "b", "c"] {
                std::fs::write(folder.join(f), "old\n").unwrap();
            }
            let p = Project {
                store: Store::open(&top.join("s.git")).unwrap(),
                folder,
                is_git: false,
                include: BTreeSet::new(),
            };
            let (base, _) = p.ours(&Files::new(), &Files::new()).unwrap();
            p.agree("v1", &base).unwrap();
            Lab(top, p)
        }

        /// The agreed files with these contents in the VM.
        fn tree(&self, l: &[(&str, &str)]) -> String {
            let mut files = self.1.base("v1").unwrap();
            for (path, text) in l {
                let oid = self.1.store.put_blob(text.as_bytes()).unwrap();
                let kind = pocket_git::files::Kind::File;
                files.insert(rel(path), pocket_git::files::Entry { kind, oid });
            }
            self.1.store.write_tree(&files).unwrap()
        }

        fn token(&self, tree: &str, want: ReviewOf) -> (Review, String) {
            let r = self.1.review("v1", tree).unwrap();
            let t = token(&r, tree, want, None, "");
            (r, t)
        }
    }

    #[test]
    fn a_sync_after_the_review_makes_it_void() {
        for want in [ReviewOf::Apply, ReviewOf::Sync, ReviewOf::Discard] {
            let l = Lab::new("sync");
            let tree = l.tree(&[("b", "vm\n")]);
            std::fs::write(l.1.folder.join("a"), "my edit\n").unwrap();
            let (r, before) = l.token(&tree, want);
            assert_eq!(l.token(&tree, want).1, before, "nothing changed");
            // Another terminal brings the edit into the VM, whose files are not fetched since.
            l.1.agree("v1", &r.ours).unwrap();
            let (now, after) = l.token(&tree, want);
            assert_eq!(now.changes().len(), 2, "it would take the edit back");
            assert_ne!(before, after, "{want:?}");
        }
    }

    #[test]
    fn whatever_the_result_depends_on_is_part_of_it() {
        let l = Lab::new("parts");
        std::fs::write(l.1.folder.join("a"), "host\n").unwrap();
        let tree = l.tree(&[("a", "vm\n"), (".env", "KEY=1"), ("new", "x\n")]);
        let (mut r, first) = l.token(&tree, ReviewOf::Apply);
        assert_eq!((r.conflicts().len(), r.incoming.held.len()), (1, 1));
        let mut seen = BTreeSet::from([first]);
        let mut other = |r: &Review, what: &str| {
            let t = token(r, &tree, ReviewOf::Apply, None, "");
            assert!(seen.insert(t), "{what}");
        };
        r.incoming.held.clear();
        other(&r, "what is held back");
        r.merged.files.remove(&rel("new"));
        other(&r, "the merged files");
        r.merged.conflicts[0].why = Why::Whole;
        other(&r, "why it asks");
        r.merged.conflicts[0].both = None;
        other(&r, "the merged text of a question");
        r.merged.conflicts[0].theirs = None;
        other(&r, "the VM's side of a question");
        r.merged.conflicts.clear();
        other(&r, "the question");
        r.incoming.files.remove(&rel("c"));
        other(&r, "the VM's files");
        r.base.remove(&rel("c"));
        other(&r, "the agreed files");
        assert_ne!(
            token(&r, &tree, ReviewOf::Discard, None, "1"),
            token(&r, &tree, ReviewOf::Discard, None, "2"),
            "the VM's commits"
        );

        let plan = |base: Option<&str>, entry: Option<pocket_git::files::Entry>| Plan {
            moved: pocket_git::commits::Moved {
                old: Some("1".into()),
                new: "differs each time".into(),
                vm_base: base.map(String::from),
            },
            theirs: "2".into(),
            commits: vec![],
            files: vec![(rel("a"), entry)],
        };
        let of = |p: &Plan| token(&r, &tree, ReviewOf::Commits, Some(p), "");
        let a = plan(None, None);
        assert_ne!(
            of(&a),
            of(&plan(Some("1"), None)),
            "where its commits begin"
        );
        assert_ne!(of(&a), of(&plan(None, r.ours.get(&rel("a")).cloned())));
        let mut again = plan(None, None);
        again.moved.new = "replayed a second later".into();
        assert_eq!(of(&a), of(&again));
    }
}
