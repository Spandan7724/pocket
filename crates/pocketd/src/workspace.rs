//! Clone-in (ARCHITECTURE.md §5): the guest clones the host repo over the vsock git
//! transport (`pocket://host` → host `upload-pack`, read-only). Host git never runs in a
//! directory the guest can write; nothing is written to the host repo. The files as they are
//! now, with edits that are not committed, follow through `project.rs`.

use std::path::{Path, PathBuf};

use pocket_git::RepoInfo;
use pocket_proto::rpc::ErrorCode;

use crate::daemon::{Live, R, err};
use crate::guest::ExecReq;

/// Clone-in steps must never hang pocket creation (the per-pocket lock is held).
const STEP_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(600);

async fn run(live: &Live, argv: &[&str], stdin: Option<Vec<u8>>, what: &str) -> R<String> {
    let exec = live.guest.exec(
        ExecReq {
            argv,
            env: vec![("GIT_TERMINAL_PROMPT".into(), "0".into())],
            cwd: "/",
            user: live.user.as_deref(),
            stdin,
        },
        1 << 20,
    );
    let out = tokio::time::timeout(STEP_TIMEOUT, exec)
        .await
        .map_err(|_| {
            err(
                ErrorCode::Workspace,
                format!("{what} timed out after {STEP_TIMEOUT:?}"),
            )
        })?
        .map_err(|e| err(ErrorCode::Workspace, format!("{what}: {e}")))?;
    if !out.ok() {
        let mut e = err(
            ErrorCode::Workspace,
            format!(
                "{what} failed in the VM ({:?}): {}",
                out.status,
                out.stderr_text()
            ),
        );
        if out.status == pocket_proto::guest::ExitStatus::Code(127)
            || out.stderr_text().contains("not found")
        {
            e = e.hint("the image has no git; use an image with git, or `--no-files`");
        }
        return Err(e);
    }
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
}

/// The host folder of a VM: a git work tree, or any other folder.
#[derive(Clone)]
pub struct Folder {
    pub path: PathBuf,
    pub git: Option<RepoInfo>,
}

/// Folders that are never a project (V33).
fn protected(p: &Path) -> Option<&'static str> {
    let homes = [
        std::env::var_os("HOME").map(PathBuf::from),
        crate::account::home(),
    ];
    protected_by(p, &homes.into_iter().flatten().collect::<Vec<_>>())
}

fn protected_by(p: &Path, homes: &[PathBuf]) -> Option<&'static str> {
    if p.parent().is_none() {
        return Some("the whole system");
    }
    homes
        .iter()
        .map(|h| h.canonicalize().unwrap_or_else(|_| h.clone()))
        .filter(|h| h.parent().is_some())
        .find_map(|h| match h.strip_prefix(p) {
            Ok(r) if r.as_os_str().is_empty() => Some("your home folder"),
            Ok(_) => Some("a folder that holds your home folder"),
            Err(_) => None,
        })
}

pub fn resolve(p: &Path) -> R<Folder> {
    let fail = |e: std::io::Error| {
        err(ErrorCode::Workspace, format!("{}: {e}", p.display()))
            .hint("give an existing folder with --folder, or use --no-files")
    };
    let path = p.canonicalize().map_err(fail)?;
    if !path.is_dir() {
        return Err(fail(std::io::ErrorKind::NotADirectory.into()));
    }
    if let Some(what) = protected(&path) {
        return Err(err(
            ErrorCode::BadRequest,
            format!(
                "{} is {what}; a VM gets a copy of one project folder",
                path.display()
            ),
        )
        .hint("run it in a project's folder; `--no-files` makes a VM without one"));
    }
    // Inside a repository that covers the whole home, such as one for dotfiles, the folder
    // itself is the project.
    let git = match pocket_git::repo_info(&path) {
        Ok(g) => Some(g).filter(|g| {
            // Settings in a repository can name any folder as its top.
            let top = g.toplevel.canonicalize();
            top.is_ok_and(|t| path.starts_with(&t) && protected(&t).is_none())
        }),
        Err(e) => match unusable_repo(&path) {
            None => None,
            Some(at) => {
                return Err(err(
                    ErrorCode::Workspace,
                    format!("git cannot use the repository in {}: {e}", at.display()),
                )
                .hint("see what `git status` says there, or use --no-files"));
            }
        },
    };
    let path = match &git {
        Some(g) => g.toplevel.canonicalize().map_err(fail)?,
        None => path,
    };
    Ok(Folder { path, git })
}

/// The folder whose `.git` git should have been able to use for `path`.
fn unusable_repo(path: &Path) -> Option<&Path> {
    path.ancestors()
        .take_while(|p| protected(p).is_none())
        .find(|p| {
            let git = p.join(".git");
            git.is_file() || git.join("HEAD").exists()
        })
}

/// git-lfs is not in the image; the real contents follow with the project's files.
const NO_LFS: [&str; 6] = [
    "-c",
    "filter.lfs.smudge=",
    "-c",
    "filter.lfs.process=",
    "-c",
    "filter.lfs.required=false",
];

pub async fn has_git(live: &Live) -> R<bool> {
    succeeds(live, &["/bin/sh", "-c", "command -v git"]).await
}

/// A template may have been saved from a VM without one.
pub async fn has_repo(live: &Live) -> R<bool> {
    succeeds(
        live,
        &["/bin/sh", "-c", "test -e \"$1/.git\"", "sh", &live.dir],
    )
    .await
}

async fn succeeds(live: &Live, argv: &[&str]) -> R<bool> {
    let look = live.guest.exec(
        ExecReq {
            argv,
            env: vec![],
            cwd: "/",
            user: live.user.as_deref(),
            stdin: None,
        },
        4096,
    );
    look.await.map(|o| o.ok()).map_err(crate::daemon::guest_err)
}

/// Returns the branch created in the guest.
pub async fn clone_in(live: &Live, info: &RepoInfo) -> R<String> {
    let dir = live.dir.as_str();
    let branch = format!("pocket/{}", live.name);
    // Beside the files that may be there already: agents' settings, if the project is a folder
    // such as `~/.claude`.
    run(
        live,
        &[
            "/bin/sh",
            "-c",
            "set -e; t=\"$1/.pocket-clone\"; rm -rf \"$t\"; \
             git clone --quiet --no-checkout pocket://host \"$t\"; \
             mv \"$t/.git\" \"$1/.git\"; rmdir \"$t\"",
            "sh",
            dir,
        ],
        None,
        "git clone",
    )
    .await?;
    fn g<'a>(dir: &'a str, args: &[&'a str]) -> Vec<&'a str> {
        [&["git", "-C", dir], &NO_LFS[..], args].concat()
    }
    match &info.head {
        Some(head) => {
            run(
                live,
                &g(dir, &["checkout", "--quiet", "-f", "-B", &branch, head]),
                None,
                "git checkout",
            )
            .await?
        }
        None => {
            run(
                live,
                &g(dir, &["checkout", "--quiet", "--orphan", &branch]),
                None,
                "git checkout",
            )
            .await?
        }
    };
    run(
        live,
        &g(dir, &["remote", "rename", "origin", "host"]),
        None,
        "git remote rename",
    )
    .await?;
    if let Some(url) = info.origin.as_deref().and_then(pocket_git::https_url) {
        run(
            live,
            &g(dir, &["remote", "add", "origin", &url]),
            None,
            "git remote add origin",
        )
        .await?;
    }
    finish(live, info).await?;
    Ok(branch)
}

/// A pocket whose disk came from a project template already has the repository (with the setup's
/// untracked output, e.g. `node_modules`): fetch the host's current commit and switch to
/// this pocket's branch instead of cloning.
pub async fn refresh(live: &Live, info: &RepoInfo) -> R<String> {
    let branch = format!("pocket/{}", live.name);
    let head = info.head.as_deref().unwrap_or("HEAD");
    // Never the template's own: a push would take this project there.
    let origin = info.origin.as_deref().and_then(pocket_git::https_url);
    let origin = origin.unwrap_or_default();
    run(
        live,
        &[
            "/bin/sh",
            "-c",
            "set -e; cd \"$3\"; \
             git remote get-url host >/dev/null 2>&1 || git remote add host pocket://host; \
             for r in $(git remote); do [ \"$r\" = host ] || git remote remove \"$r\" 2>/dev/null || true; done; \
             git config --unset-all remote.pushDefault || true; \
             [ -z \"$4\" ] || git remote add origin \"$4\"; \
             git fetch --quiet host; git -c filter.lfs.smudge= -c filter.lfs.process= -c filter.lfs.required=false checkout --quiet -f -B \"$1\" \"$2\"; \
             for b in $(git for-each-ref --format='%(refname:short)' refs/heads/pocket/); do \
               [ \"$b\" = \"$1\" ] || git branch --quiet -D \"$b\"; done",
            "sh",
            &branch,
            head,
            &live.dir,
            &origin,
        ],
        None,
        "update the template's repository",
    )
    .await?;
    finish(live, info).await?;
    Ok(branch)
}

/// Makes git compare contents again after the files were replaced. With the sizes of its own
/// checkout it would call a file modified that differs only in line endings it ignores.
///
/// `missing`: the paths of [`sparse`]. Without the mark git takes them for deleted, and the next
/// `commit -a` in the VM would delete them for good.
pub async fn refresh_index(live: &Live, missing: Vec<u8>) -> R<()> {
    let script = "cd \"$1\" && git read-tree HEAD && git update-index -z --skip-worktree --stdin \
                  && { git update-index -q --refresh || true; }";
    let argv = ["/bin/sh", "-c", script, "sh", &live.dir];
    run(live, &argv, Some(missing), "refresh the git index")
        .await
        .map(drop)
}

/// [`pocket_git::sparse`], off the async threads.
pub async fn sparse(folder: &Path) -> R<Vec<u8>> {
    let folder = folder.to_path_buf();
    tokio::task::spawn_blocking(move || pocket_git::sparse(&folder))
        .await
        .map_err(|e| err(ErrorCode::Internal, e.to_string()))?
        .map_err(|e| err(ErrorCode::Workspace, e.to_string()))
}

/// What a clone does not bring along: the repository's own identity (without one, the one from
/// `setup` holds, which the whole VM has), and how it compares files. The files come with the
/// host's modes and line endings, so git here has to judge them as git there does.
async fn finish(live: &Live, info: &RepoInfo) -> R<()> {
    let c = &info.compare;
    let mut argv = vec![
        "/bin/sh",
        "-c",
        // A template's repository can have the settings of an earlier VM.
        "cd \"$1\" || exit; shift; while [ $# -gt 1 ]; do \
         if [ -n \"$2\" ]; then git config \"$1\" \"$2\" || exit; \
         else git config --local --unset-all \"$1\" || true; fi; shift 2; done",
        "sh",
        &live.dir,
    ];
    for (key, value) in [
        ("user.name", &info.user_name),
        ("user.email", &info.user_email),
        ("core.fileMode", &c.file_mode),
        ("core.autocrlf", &c.autocrlf),
        ("core.eol", &c.eol),
    ] {
        argv.extend([key, value.as_deref().unwrap_or_default()]);
    }
    run(live, &argv, None, "git config").await.map(drop)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn home_and_everything_above_it_are_no_projects() {
        let homes = [PathBuf::from("/nowhere/homes/sam"), PathBuf::from("/")];
        let no = |p: &str| protected_by(Path::new(p), &homes).is_some();
        assert!(no("/") && no("/nowhere") && no("/nowhere/homes") && no("/nowhere/homes/sam"));
        assert!(!no("/nowhere/homes/sam/app") && !no("/nowhere/homes/sa") && !no("/srv/app"));
    }
}
