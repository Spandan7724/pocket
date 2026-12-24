//! Project files between the host folder and a VM (docs/v2/ARCHITECTURE.md §3). The host keeps
//! one private store per folder; the VM has its own. Files go in as a pack made for that VM,
//! and come back by a hardened fetch from the VM's store.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::time::Duration;

use pocket_git::files::Files;
use pocket_git::project::Project;
use pocket_git::store::{LeftOut, Skipped, Store};
use pocket_proto::guest::ExitStatus;
use pocket_proto::rpc::ErrorCode;

use crate::daemon::{Daemon, Live, R, err};
use crate::guest::{ExecOutput, ExecReq};

const TIMEOUT: Duration = Duration::from_secs(600);
const GUEST_STORE: &str = "/var/lib/pocket/files.git";

fn ws(e: impl std::fmt::Display) -> pocket_proto::rpc::RpcError {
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
pub fn open(d: &Daemon, folder: &Path, is_git: bool) -> R<Project> {
    use sha2::Digest;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::PermissionsExt;
    let id = &crate::daemon::hex(&sha2::Sha256::digest(folder.as_os_str().as_bytes()))[..16];
    let dir = d.paths.data.join("projects").join(id);
    std::fs::create_dir_all(&dir).map_err(ws)?;
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).map_err(ws)?;
    std::fs::write(dir.join("folder"), folder.as_os_str().as_bytes()).map_err(ws)?;
    Ok(Project {
        store: Store::open(&dir.join("store.git")).map_err(ws)?,
        folder: folder.to_path_buf(),
        is_git,
        include: BTreeSet::new(),
    })
}

fn kind(p: &Project) -> &'static str {
    if p.is_git { "git" } else { "plain" }
}

#[allow(dead_code)]
async fn guest(live: &Live, argv: &[&str]) -> R<ExecOutput> {
    let run = live.guest.exec(
        ExecReq {
            argv,
            env: vec![],
            cwd: "/",
            user: live.user.as_deref(),
            stdin: None,
        },
        1 << 20,
    );
    tokio::time::timeout(TIMEOUT, run)
        .await
        .map_err(|_| ws(format!("the VM did not answer within {TIMEOUT:?}")))?
        .map_err(|e| ws(format!("project files: {e}")))
}

/// Puts the folder's files into a new VM. Returns what stayed out.
pub async fn send(p: Project, live: &Live) -> R<(Project, Vec<LeftOut>)> {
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
    let vm = live.id.clone();
    let pack = PathBuf::from(format!("{}.pack", p.store.dir().join(&vm).display()));
    let file = pack.clone();
    let (p, commit, left) = tokio::task::spawn_blocking(move || -> R<_> {
        let (files, left) = p.ours(&Files::new(), &Files::new()).map_err(ws)?;
        let commit = p.agree(&vm, &files).map_err(ws)?;
        let out = std::fs::File::create(&file).map_err(ws)?;
        p.store.pack(&commit, None, out).map_err(ws)?;
        Ok((p, commit, left))
    })
    .await
    .map_err(ws)??;
    let argv = [
        "pocket-guest",
        "project",
        "put",
        kind(&p),
        &live.dir,
        "-",
        &commit,
    ];
    let sent = crate::files::stream_stdin(live, &argv, &pack).await;
    let _ = std::fs::remove_file(&pack);
    let (ok, stderr) = sent?;
    if !ok {
        return Err(ws(format!(
            "copying the project into the VM failed: {stderr}"
        )));
    }
    Ok((p, left))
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
        list(&|w| w == Skipped::Secret).map(|n| format!("secret files stay here: {n}")),
        list(&|w| w == Skipped::Repository).map(|n| format!("other repositories left out: {n}")),
        list(&|w| !matches!(w, Skipped::Secret | Skipped::Repository))
            .map(|n| format!("cannot be copied: {n}")),
    ]
    .into_iter()
    .flatten()
    .collect();
    (!parts.is_empty()).then(|| parts.join("; "))
}

/// Brings the VM's current files into the store. The returned tree is hostile input for
/// [`Project::review`].
#[allow(dead_code)]
pub async fn fetch(p: Project, live: &Live) -> R<(Project, String)> {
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
    let exe = std::env::current_exe().map_err(ws)?;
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
    Ok((p, tree.map_err(ws)?))
}

#[cfg(test)]
mod tests {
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
