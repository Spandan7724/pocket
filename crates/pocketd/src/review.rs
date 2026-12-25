//! The review loop (ARCHITECTURE.md §5): `diff`, `apply`, `pr`, `sync`. The host only ever
//! *fetches* from a pocket, with the hardened invocation, into `refs/pocket/<name>/*`; `apply`,
//! for VMs from before pocket 2, and `pr` then work from those refs. Only the push of `pr` uses
//! the user's own git with its hooks.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use pocket_proto::rpc::{ApplyMode, ErrorCode};
use pocket_store::PocketRecord;

use crate::daemon::{Daemon, Live, R, err};
use crate::guest::ExecReq;

const FETCH_TIMEOUT: Duration = Duration::from_secs(600);

/// Snapshot of uncommitted work as a commit at `refs/pocket/uncommitted`, built with a
/// temporary index so the guest's own index and branch stay untouched.
const SNAPSHOT: &str = r#"set -e
cd "$1"
idx=$(mktemp)
trap 'rm -f "$idx"' EXIT
[ -f .git/index ] && cp .git/index "$idx"
export GIT_INDEX_FILE="$idx"
git -c core.fsmonitor=false -c core.untrackedCache=false add -A
tree=$(git write-tree)
parent=$(git rev-parse -q --verify HEAD || true)
commit=$(echo "pocket: uncommitted changes" | git commit-tree "$tree" ${parent:+-p "$parent"})
git update-ref refs/pocket/uncommitted "$commit"
"#;

fn ws_err(e: impl std::fmt::Display) -> pocket_proto::rpc::RpcError {
    err(ErrorCode::Workspace, e.to_string())
}

pub struct Fetched {
    pub repo: PathBuf,
    pub base: Option<String>,
    /// Full ref of the pocket's work (branch, or the uncommitted snapshot).
    pub head: String,
}

fn repo_of(rec: &PocketRecord) -> R<PathBuf> {
    rec.info.repo_path.clone().ok_or_else(|| {
        err(
            ErrorCode::BadRequest,
            format!("VM {} has no repository", rec.info.name),
        )
        .hint("this VM was made without files; copy files out with `pocket exec … cat`")
    })
}

fn running(d: &Daemon, rec: &PocketRecord) -> R<Arc<Live>> {
    d.live(&rec.info.id).ok_or_else(|| {
        err(
            ErrorCode::InvalidState,
            format!("VM {} is {}", rec.info.name, rec.info.state.label()),
        )
        .hint(format!("start it with `pocket start {}`", rec.info.name))
    })
}

pub async fn fetch(d: &Arc<Daemon>, rec: &PocketRecord, uncommitted: bool) -> R<Fetched> {
    let repo = repo_of(rec)?;
    let live = running(d, rec)?;
    if uncommitted {
        let out = live
            .guest
            .exec(
                ExecReq {
                    argv: &["/bin/sh", "-c", SNAPSHOT, "sh", &live.dir],
                    env: vec![],
                    cwd: "/",
                    user: live.user.as_deref(),
                    stdin: None,
                },
                4096,
            )
            .await
            .map_err(|e| ws_err(format!("snapshot uncommitted changes: {e}")))?;
        if !out.ok() {
            return Err(ws_err(format!(
                "snapshot uncommitted changes in the VM: {}",
                out.stderr_text()
            )));
        }
    }
    // Still this program after an update replaced the file.
    let exe = std::path::PathBuf::from(format!("/proc/{}/exe", std::process::id()));
    let uds = live.vm.vsock_uds.clone();
    let name = rec.info.name.clone();
    let inside = format!("{}/.git", live.dir);
    let r2 = repo.clone();
    let job = tokio::task::spawn_blocking(move || {
        let exe = exe.to_string_lossy().into_owned();
        let uds = uds.to_string_lossy().into_owned();
        pocket_git::fetch_from_guest(
            &r2,
            &[&exe, "git-bridge", &uds, &inside],
            &name,
            uncommitted,
        )
    });
    tokio::time::timeout(FETCH_TIMEOUT, job)
        .await
        .map_err(|_| {
            ws_err(format!(
                "fetch from the VM timed out after {FETCH_TIMEOUT:?}"
            ))
        })?
        .map_err(|e| ws_err(format!("fetch task: {e}")))?
        .map_err(|e| {
            ws_err(e).hint("check the VM's repository with `pocket exec VM -- git status`")
        })?;
    let ns = pocket_git::pocket_ns(&rec.info.name);
    let head = if uncommitted {
        format!("{ns}__uncommitted")
    } else {
        let branch = rec
            .info
            .branch
            .clone()
            .unwrap_or_else(|| format!("pocket/{}", rec.info.name));
        let refs = pocket_git::pocket_refs(&repo, &rec.info.name).map_err(ws_err)?;
        if !refs.iter().any(|(r, _)| *r == branch) {
            return Err(ws_err(format!(
                "the VM has no branch {branch} (it has: {})",
                refs.iter()
                    .map(|(r, _)| r.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            ))
            .hint("commit inside the VM, or use --uncommitted"));
        }
        format!("{ns}{branch}")
    };
    Ok(Fetched {
        repo,
        base: rec.info.base_ref.clone(),
        head,
    })
}

pub async fn diff(
    d: &Arc<Daemon>,
    pocket: &str,
    uncommitted: bool,
    stat: bool,
    color: bool,
) -> R<String> {
    let rec = d.find(pocket)?;
    let f = fetch(d, &rec, uncommitted).await?;
    let text = tokio::task::spawn_blocking(move || {
        pocket_git::diff(&f.repo, f.base.as_deref(), &f.head, stat, color)
    })
    .await
    .map_err(|e| ws_err(format!("diff task: {e}")))?
    .map_err(ws_err)?;
    Ok(text)
}

fn clean_or_err(repo: &Path) -> R<()> {
    let st = pocket_git::git_without_programs(repo)
        .and_then(|mut c| {
            c.args(["status", "--porcelain", "--untracked-files=no"])
                .output()
                .map_err(Into::into)
        })
        .map_err(ws_err)?;
    if !st.status.success() {
        return Err(ws_err(String::from_utf8_lossy(&st.stderr).trim()));
    }
    if !st.stdout.is_empty() {
        return Err(err(
            ErrorCode::InvalidState,
            format!("{} has uncommitted changes", repo.display()),
        )
        .hint("commit or stash them first, so applying a VM can't mix with your edits"));
    }
    Ok(())
}

/// These ways show nothing before they write. VMs with the project exchange have better ones.
fn only_before_v2(name: &str, project_path: Option<&str>) -> R<()> {
    if project_path.is_none() {
        return Ok(());
    }
    Err(err(
        ErrorCode::BadRequest,
        "--squash, --merge and --cherry-pick are only for VMs made before pocket 2",
    )
    .hint(format!(
        "`pocket apply {name}` brings the changes as edits, `pocket apply {name} --commits` the commits, too"
    )))
}

pub async fn apply(
    d: &Arc<Daemon>,
    pocket: &str,
    mode: ApplyMode,
    onto: Option<String>,
    uncommitted: bool,
    message: Option<String>,
) -> R<String> {
    let rec = d.find(pocket)?;
    only_before_v2(&rec.info.name, Daemon::meta(&rec).project_path.as_deref())?;
    if let Some(b) = onto {
        return Err(err(
            ErrorCode::BadRequest,
            "pocket does not switch branches any more",
        )
        .hint(format!(
            "switch to {b:?} with git first, then run this without --onto"
        )));
    }
    let f = fetch(d, &rec, uncommitted).await?;
    let name = rec.info.name.clone();
    let held = crate::finish::first()?;
    tokio::task::spawn_blocking(move || {
        let _held = held;
        take_over(&f, &name, mode, message)
    })
    .await
    .map_err(|e| ws_err(format!("apply task: {e}")))?
}

fn take_over(f: &Fetched, name: &str, mode: ApplyMode, message: Option<String>) -> R<String> {
    use pocket_git::commits::{self, CommitsError, Take};
    let refused = |e: CommitsError| match &e {
        CommitsError::Git(_) => ws_err(e),
        _ => err(
            ErrorCode::InvalidState,
            format!("the commits cannot be taken over: {e}; nothing was written"),
        )
        .hint(format!(
            "change them in the VM; `pocket sync {name} --commits` brings yours in there first"
        )),
    };
    clean_or_err(&f.repo)?;
    commits::ready(&f.repo).map_err(refused)?;
    let plan = commits::plan(&f.repo, &BTreeSet::new(), f.base.as_deref(), &f.head);
    let Some(plan) = plan.map_err(refused)? else {
        return Ok(format!(
            "nothing to apply: {name} has no changes on top of its base"
        ));
    };
    let subjects: Vec<String> = plan.commits.iter().map(|(_, s)| format!("- {s}")).collect();
    let (how, done) = match mode {
        ApplyMode::Squash => (
            Take::Squash(&message.unwrap_or_else(|| {
                format!("Changes from pocket {name}\n\n{}", subjects.join("\n"))
            })),
            "squashed",
        ),
        ApplyMode::Merge => (
            Take::Merge(&message.unwrap_or_else(|| format!("Merge pocket {name}"))),
            "merged",
        ),
        ApplyMode::CherryPick => (Take::Each, "cherry-picked"),
    };
    let new = commits::take(&f.repo, &plan, how).map_err(refused)?;
    let branch = pocket_git::repo_info(&f.repo).ok().and_then(|i| i.branch);
    let mut text = format!(
        "applied {} commit(s) from {name} ({done}) onto {}: {}",
        plan.commits.len(),
        branch.as_deref().unwrap_or("HEAD"),
        &new[..10]
    );
    let runs = plan.files.iter().filter_map(|(p, e)| {
        let why = pocket_git::rules::runs_by_itself(p, e.as_ref()?.kind)?;
        Some(format!("\n  ! {p}  {why}"))
    });
    let runs: String = runs.collect();
    if !runs.is_empty() {
        text.push_str("\nLook at these before you go on, they can run by themselves:");
        text.push_str(&runs);
    }
    Ok(text)
}

/// GitHub API base (`POCKET_GITHUB_API` for GitHub Enterprise).
fn github_api() -> (String, String) {
    let base =
        std::env::var("POCKET_GITHUB_API").unwrap_or_else(|_| "https://api.github.com".into());
    let rest = base
        .trim_end_matches('/')
        .strip_prefix("https://")
        .unwrap_or("api.github.com");
    match rest.split_once('/') {
        Some((h, p)) => (h.to_string(), format!("/{p}")),
        None => (rest.to_string(), String::new()),
    }
}

fn github_token(d: &Daemon) -> Option<String> {
    let from_store = d.db(|s| s.secrets()).ok().and_then(|all| {
        all.iter()
            .find(|r| r.provider == "github")
            .and_then(|r| d.vault.get(&r.name).ok().flatten())
    });
    from_store
        .or_else(|| std::env::var("GH_TOKEN").ok())
        .or_else(|| std::env::var("GITHUB_TOKEN").ok())
        .or_else(|| {
            std::process::Command::new("gh")
                .args(["auth", "token"])
                .stdin(std::process::Stdio::null())
                .output()
                .ok()
                .filter(|o| o.status.success())
                .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        })
        .filter(|t| !t.is_empty())
}

pub async fn pr(
    d: &Arc<Daemon>,
    pocket: &str,
    title: Option<String>,
    body: Option<String>,
    draft: bool,
    base: Option<String>,
) -> R<(String, String)> {
    let rec = d.find(pocket)?;
    let f = fetch(d, &rec, false).await?;
    let meta = Daemon::meta(&rec);
    let branch = rec
        .info
        .branch
        .clone()
        .unwrap_or_else(|| format!("pocket/{}", rec.info.name));
    let base = base
        .or(meta.base_branch.clone())
        .unwrap_or_else(|| "main".into());
    let repo = f.repo.clone();
    let (head, origin, first) = {
        let head = f.head.clone();
        let branch = branch.clone();
        let base_ref = f.base.clone();
        tokio::task::spawn_blocking(move || -> R<(String, String, String)> {
            let g = |args: &[&str]| pocket_git::user_git(&repo, args);
            let origin = g(&["config", "--get", "remote.origin.url"]).map_err(|e| {
                ws_err(e).hint("the host repository needs an `origin` remote to open a PR")
            })?;
            let range = match &base_ref {
                Some(b) => format!("{b}..{head}"),
                None => head.clone(),
            };
            let first = g(&["log", "--reverse", "--format=%s", &range]).map_err(ws_err)?;
            g(&["push", "--quiet", "origin", &format!("{head}:refs/heads/{branch}")]).map_err(|e| {
                ws_err(e).hint("the push runs on the host with your git credentials; check `git push` works there")
            })?;
            Ok((head, origin.trim().to_string(), first.lines().next().unwrap_or("").to_string()))
        })
        .await
        .map_err(|e| ws_err(format!("push task: {e}")))??
    };
    let _ = head;
    let (_host, owner, repo_name) = pocket_git::github_repo(&origin).ok_or_else(|| {
        err(
            ErrorCode::BadRequest,
            format!(
                "origin {} is not a GitHub repository",
                pocket_git::https_url(&origin).unwrap_or(origin)
            ),
        )
        .hint(format!(
            "the branch {branch} was pushed; open the pull request on your forge"
        ))
    })?;
    let token = github_token(d).ok_or_else(|| {
        err(
            ErrorCode::HostSetup,
            "no GitHub token for opening the pull request",
        )
        .hint(format!(
            "branch {branch} was pushed; run `pocket login github` (or `gh auth login`) and retry"
        ))
    })?;
    let (api_host, api_path) = github_api();
    let req = serde_json::json!({
        "title": title.unwrap_or_else(|| if first.is_empty() { format!("Changes from pocket {}", rec.info.name) } else { first.clone() }),
        "head": branch,
        "base": base,
        "body": body.unwrap_or_else(|| format!("Created with `pocket pr` from pocket `{}`.", rec.info.name)),
        "draft": draft,
    });
    let (resolver, connector) = crate::net::upstream();
    let auth = format!("Bearer {token}");
    let r = pocket_net::client::request(
        &*resolver,
        &*connector,
        d.upstream_tls(),
        &api_host,
        "POST",
        &format!("{api_path}/repos/{owner}/{repo_name}/pulls"),
        &[
            ("Authorization", auth.as_str()),
            ("Accept", "application/vnd.github+json"),
            ("Content-Type", "application/json"),
            ("User-Agent", "pocket"),
            ("X-GitHub-Api-Version", "2022-11-28"),
        ],
        &serde_json::to_vec(&req).unwrap(),
    )
    .await
    .map_err(|e| ws_err(format!("GitHub API: {e}")))?;
    let v: serde_json::Value = serde_json::from_slice(&r.body).unwrap_or_default();
    if r.status != 201 {
        let msg = v["message"].as_str().unwrap_or("unexpected reply");
        return Err(ws_err(format!(
            "GitHub refused the pull request ({}): {msg}",
            r.status
        ))
        .hint(format!("branch {branch} was pushed; open the PR on GitHub")));
    }
    let url = v["html_url"].as_str().unwrap_or_default().to_string();
    Ok((format!("pushed {branch} and opened {url}"), url))
}

pub async fn sync(d: &Arc<Daemon>, pocket: &str, rebase: bool) -> R<String> {
    let rec = d.find(pocket)?;
    repo_of(&rec)?;
    let live = running(d, &rec)?;
    let base = Daemon::meta(&rec)
        .base_branch
        .unwrap_or_else(|| "HEAD".into());
    if base.starts_with('-') {
        return Err(err(ErrorCode::BadRequest, "invalid base branch"));
    }
    // What the VM has of the host afterwards; its own word for that would not do.
    let folder = rec.info.repo_path.clone().unwrap_or_default();
    let name = base.clone();
    let known = tokio::task::spawn_blocking(move || pocket_git::commit(&folder, &name));
    let known = known.await.ok().flatten();
    let op = if rebase { "rebase" } else { "merge --no-edit" };
    let script = format!(
        "set -e; cd \"$2\"; git fetch --quiet host \"$1\"; git {op} FETCH_HEAD 2>&1; git log -1 --format='%h %s'"
    );
    let out = live
        .guest
        .exec(
            ExecReq {
                argv: &["/bin/sh", "-c", &script, "sh", &base, &live.dir],
                env: vec![("GIT_TERMINAL_PROMPT".into(), "0".into())],
                cwd: "/",
                user: live.user.as_deref(),
                stdin: None,
            },
            1 << 20,
        )
        .await
        .map_err(|e| ws_err(format!("sync: {e}")))?;
    let text = String::from_utf8_lossy(&out.stdout).into_owned();
    if !out.ok() {
        return Err(ws_err(format!(
            "sync failed in the VM: {}{}",
            text,
            out.stderr_text()
        ))
        .hint(format!(
            "resolve it inside the VM (`pocket sh {}`)",
            rec.info.name
        )));
    }
    if known.is_some() {
        let branch = rec.info.branch.as_deref();
        d.db(|s| s.set_workspace(&rec.info.id, known.as_deref(), branch))?;
    }
    Ok(format!(
        "synced {} with the host's {base}:\n{text}",
        rec.info.name
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    const MODES: [ApplyMode; 3] = [ApplyMode::Squash, ApplyMode::Merge, ApplyMode::CherryPick];

    struct Lab(PathBuf);

    impl Drop for Lab {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    impl Lab {
        /// A project whose user has every kind of program set up; each leaves its name in `ran`.
        fn new(tag: &str) -> Lab {
            let top =
                std::env::temp_dir().join(format!("pocket-take-{tag}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&top);
            std::fs::create_dir_all(top.join("repo/.husky")).unwrap();
            std::fs::create_dir(top.join("ran")).unwrap();
            let l = Lab(top);
            l.git(&["init", "-q", "-b", "main"]);
            l.git(&["config", "user.name", "U"]);
            l.git(&["config", "user.email", "u@x"]);
            l.put("a", "1\n2\n3\n4\n5\n6\n7\n8\n");
            l.put(".gitignore", "local.yml\n");
            l.put(".husky/pre-commit", "#!/bin/sh\n");
            l.git(&["add", "-A"]);
            l.git(&["commit", "-qm", "first"]);
            l
        }

        fn programs(&self) {
            let ran = |n: &str, then: &str| format!("touch '{}/ran/{n}'; {then}", self.0.display());
            let sign = self.0.join("sign");
            std::fs::write(&sign, format!("#!/bin/sh\n{}", ran("sign", "exit 1"))).unwrap();
            executable(&sign);
            for (k, v) in [
                ("core.hooksPath", ".husky".to_string()),
                ("core.fsmonitor", ran("fsmonitor", "false")),
                ("core.editor", ran("editor", "true")),
                ("filter.e=v il.clean", ran("clean", "cat")),
                ("filter.e=v il.smudge", ran("smudge", "cat")),
                ("filter.long.process", ran("process", "false")),
                ("filter.long.required", "true".into()),
                ("merge.evil.driver", ran("merge", "true")),
                ("diff.evil.command", ran("diff", "true")),
                ("diff.evil.textconv", ran("textconv", "cat")),
                ("commit.gpgSign", "true".into()),
                ("gpg.program", sign.display().to_string()),
            ] {
                self.git(&["config", k, &v]);
            }
        }

        fn git(&self, args: &[&str]) -> String {
            let o = pocket_git::git(&self.0.join("repo"))
                .args(args)
                .output()
                .unwrap();
            assert!(o.status.success(), "{args:?}: {o:?}");
            String::from_utf8_lossy(&o.stdout).trim().to_string()
        }

        fn put(&self, p: &str, text: &str) {
            let f = self.0.join("repo").join(p);
            std::fs::create_dir_all(f.parent().unwrap()).unwrap();
            std::fs::write(&f, text).unwrap();
            if p.starts_with(".husky/") {
                executable(&f);
            }
        }

        fn read(&self, p: &str) -> String {
            std::fs::read_to_string(self.0.join("repo").join(p)).unwrap()
        }

        /// A commit on top of HEAD as it comes from a VM. The folder is as before.
        fn vm(&self, l: &[(&str, &str)]) -> Fetched {
            let base = self.git(&["rev-parse", "HEAD"]);
            for (p, t) in l {
                match t.strip_prefix("-> ") {
                    Some(to) => {
                        std::os::unix::fs::symlink(to, self.0.join("repo").join(p)).unwrap();
                    }
                    None => self.put(p, t),
                }
            }
            self.git(&["add", "-A", "-f"]);
            let tree = self.git(&["write-tree"]);
            let head = self.git(&["commit-tree", &tree, "-p", &base, "-m", "fix a typo"]);
            self.git(&["reset", "-q", "--hard"]);
            Fetched {
                repo: self.0.join("repo"),
                base: Some(base),
                head,
            }
        }

        fn ran(&self) -> Vec<String> {
            let l = std::fs::read_dir(self.0.join("ran")).unwrap();
            l.map(|e| e.unwrap().file_name().into_string().unwrap())
                .collect()
        }
    }

    fn executable(p: &Path) {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o755)).unwrap();
    }

    #[test]
    fn nothing_of_the_vm_runs_when_its_commits_are_taken() {
        for (i, mode) in MODES.into_iter().enumerate() {
            let l = Lab::new(&format!("run{i}"));
            let hook = format!("#!/bin/sh\ntouch '{}'/ran/hook-${{0##*/}}\n", l.0.display());
            let hooks = [
                "pre-commit",
                "commit-msg",
                "prepare-commit-msg",
                "post-commit",
                "post-merge",
                "post-checkout",
                "post-index-change",
                "reference-transaction",
            ];
            let hooks = hooks.map(|h| format!(".husky/{h}"));
            let mut files: Vec<(&str, &str)> = hooks.iter().map(|h| (&**h, &*hook)).collect();
            let evil =
                "* merge=evil diff=evil\n*.x filter=\"e=v il\"\n*.y filter=long\nb filter=long\n";
            let first = l.vm(&[(".gitattributes", "* merge=evil diff=evil\n")]);
            l.git(&["reset", "-q", "--hard", &first.head]);
            files.extend([
                (".gitattributes", evil),
                ("a", "1\n2\n3\n4\n5\n6\n7\nvm\n"),
                ("b", "b\n"),
                ("c.x", "c\n"),
            ]);
            let f = l.vm(&files);
            // The host changed the same file elsewhere, so it has to be merged.
            l.put("a", "host\n2\n3\n4\n5\n6\n7\n8\n");
            l.git(&["commit", "-qam", "mine"]);
            l.programs();
            let said = take_over(&f, "v", mode, None);
            assert_eq!(l.ran(), [""; 0], "{mode:?}");
            let said = said.unwrap();
            assert_eq!(l.read("a"), "host\n2\n3\n4\n5\n6\n7\nvm\n");
            assert_eq!((l.read("b"), l.read("c.x")), ("b\n".into(), "c\n".into()));
            for p in [".husky/pre-commit", ".gitattributes"] {
                assert!(said.contains(&format!("! {p}  ")), "{said}");
            }
            let parents = l.git(&["log", "-1", "--format=%p"]);
            let n = if matches!(mode, ApplyMode::Merge) {
                2
            } else {
                1
            };
            assert_eq!(parents.split(' ').count(), n);
            assert_eq!(l.git(&["log", "-1", "--format=%an"]), "U");
            let status = pocket_git::git_without_programs(&f.repo);
            let o = status
                .unwrap()
                .args(["status", "--short"])
                .output()
                .unwrap();
            assert_eq!(String::from_utf8_lossy(&o.stdout), "");
        }
    }

    #[test]
    fn what_commits_refuses_is_refused_here() {
        type Files<'a> = &'a [(&'a str, &'a str)];
        let cases: [(&str, Files); 5] = [
            (".env", &[(".env", "KEY=1")]),
            ("link", &[("link", "-> /etc/passwd")]),
            (
                "d/config",
                &[("d/HEAD", "x"), ("d/config", "x"), ("d/objects/x", "x")],
            ),
            ("local.yml", &[("local.yml", "vm\n")]),
            ("a", &[("a", "vm\n")]),
        ];
        for mode in MODES {
            for (i, (name, files)) in cases.iter().enumerate() {
                let l = Lab::new(&format!("no{}{i}", mode as u8));
                let f = l.vm(files);
                l.put("local.yml", "mine\n");
                l.put("a", "mine\n");
                l.git(&["commit", "-qam", "mine"]);
                let was = l.git(&["rev-parse", "HEAD"]);
                let e = take_over(&f, "v", mode, None).unwrap_err();
                assert!(e.message.contains(name), "{}", e.message);
                assert_eq!(l.git(&["rev-parse", "HEAD"]), was);
                assert_eq!(l.git(&["status", "--short"]), "");
                assert_eq!(
                    (l.read("a"), l.read("local.yml")),
                    ("mine\n".into(), "mine\n".into())
                );
            }
        }
        let l = Lab::new("dirty");
        let f = l.vm(&[("b", "b\n")]);
        l.put("a", "not committed\n");
        let e = take_over(&f, "v", ApplyMode::Squash, None).unwrap_err();
        assert!(e.message.contains("uncommitted"), "{}", e.message);
    }

    #[test]
    fn vms_with_a_review_are_sent_there() {
        only_before_v2("v", None).unwrap();
        let e = only_before_v2("v", Some("/home/me/p")).unwrap_err();
        assert!(e.hint.unwrap().contains("`pocket apply v --commits`"));
    }
}
