//! Host-side git (SECURITY.md §Git). Host git only ever runs in the user's own repository,
//! which no guest can write; the guest only gets read-only `upload-pack` on it.

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

#[cfg(feature = "host")]
pub mod commits;
pub mod files;
pub mod merge;
#[cfg(feature = "host")]
pub mod project;
pub mod rules;
pub mod store;
pub mod write;

#[cfg(feature = "host")]
pub(crate) use pocket_spawn::command;

#[cfg(not(feature = "host"))]
pub(crate) fn command(program: &str) -> Command {
    Command::new(program)
}

#[derive(Debug, thiserror::Error)]
pub enum GitError {
    #[error("{path} is not inside a git work tree")]
    NotARepo { path: PathBuf },
    #[error("git {args}: {msg}")]
    Failed { args: String, msg: String },
    #[error("could not run git: {0}")]
    Spawn(#[from] std::io::Error),
}

pub(crate) fn hex(b: &[u8]) -> String {
    use std::fmt::Write;
    b.iter().fold(String::new(), |mut s, b| {
        let _ = write!(s, "{b:02x}");
        s
    })
}

pub(crate) fn unhex(s: &str) -> Option<Vec<u8>> {
    let b = s.as_bytes();
    if !b.len().is_multiple_of(2) {
        return None;
    }
    b.chunks(2)
        .map(|c| {
            let d = |x: u8| (x as char).to_digit(16);
            Some((d(c[0])? * 16 + d(c[1])?) as u8)
        })
        .collect()
}

/// Config forced on every host git invocation: no fsmonitor daemons, no hooks, no
/// optional index writes (so `pocket new` leaves `git status` exactly as it was).
const HARDEN: &[&str] = &[
    "-c",
    "core.fsmonitor=false",
    "-c",
    "log.showSignature=false",
    "-c",
    "core.hooksPath=/dev/null",
    "-c",
    "protocol.allow=never",
    "-c",
    "protocol.file.allow=always",
    // A folder that merely looks like a repository, such as one a VM made up, is none.
    "-c",
    "safe.bareRepository=explicit",
];

pub fn git(repo: &Path) -> Command {
    let mut c = command("git");
    c.args(HARDEN)
        .arg("-C")
        .arg(repo)
        .env("GIT_OPTIONAL_LOCKS", "0")
        .env("GIT_TERMINAL_PROMPT", "0")
        .env_remove("GIT_DIR")
        .env_remove("GIT_WORK_TREE")
        .stdin(Stdio::null());
    c
}

/// As [`git`], for commands that merge or write files. A `.gitattributes` among those files
/// chooses filters and merge drivers from the user's settings: none of them runs.
pub fn git_without_programs(repo: &Path) -> Result<Command, GitError> {
    use std::os::unix::ffi::OsStrExt;
    let names = r"^(filter|merge)\..*\.(clean|smudge|process|required|driver)$";
    let o = git(repo)
        .args(["config", "--name-only", "-z", "--get-regexp", names])
        .output()?;
    // 1: there are none.
    if !matches!(o.status.code(), Some(0 | 1)) {
        return Err(GitError::Failed {
            args: "config".into(),
            msg: String::from_utf8_lossy(&o.stderr).trim().to_string(),
        });
    }
    let mut c = git(repo);
    let mut n = 0;
    for key in o.stdout.split(|b| *b == 0).filter(|k| !k.is_empty()) {
        let value = if key.ends_with(b".driver") {
            // What git does itself; an empty driver would silently take one side.
            "git merge-file %A %O %B || exit 1"
        } else if key.ends_with(b".required") {
            "false"
        } else {
            ""
        };
        c.env(
            format!("GIT_CONFIG_KEY_{n}"),
            std::ffi::OsStr::from_bytes(key),
        )
        .env(format!("GIT_CONFIG_VALUE_{n}"), value);
        n += 1;
    }
    c.env("GIT_CONFIG_COUNT", n.to_string());
    Ok(c)
}

/// The commit a name stands for in `repo`.
pub fn commit(repo: &Path, name: &str) -> Option<String> {
    let name = format!("{name}^{{commit}}");
    let args = [
        "rev-parse",
        "--verify",
        "--quiet",
        "--end-of-options",
        &name,
    ];
    let id = String::from_utf8(run(repo, &args).ok()?).ok()?;
    Some(id.trim().to_string()).filter(|i| !i.is_empty())
}

/// Tracked files that a sparse checkout leaves out of the folder, each with a NUL after it.
pub fn sparse(repo: &Path) -> Result<Vec<u8>, GitError> {
    let all = run(repo, &["ls-files", "-z", "-t", "--cached"])?;
    Ok(all
        .split_inclusive(|b| *b == 0)
        .filter_map(|l| l.strip_prefix(b"S "))
        .flatten()
        .copied()
        .collect())
}

fn run(repo: &Path, args: &[&str]) -> Result<Vec<u8>, GitError> {
    let o = git(repo).args(args).output()?;
    if !o.status.success() {
        return Err(GitError::Failed {
            args: args.join(" "),
            msg: String::from_utf8_lossy(&o.stderr).trim().to_string(),
        });
    }
    Ok(o.stdout)
}

fn text(repo: &Path, args: &[&str]) -> Result<String, GitError> {
    Ok(String::from_utf8_lossy(&run(repo, args)?)
        .trim()
        .to_string())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RepoInfo {
    pub toplevel: PathBuf,
    pub head: Option<String>,
    pub branch: Option<String>,
    pub origin: Option<String>,
    /// Only where this repository has its own, see [`identity`].
    pub user_name: Option<String>,
    pub user_email: Option<String>,
    pub compare: Compare,
}

/// Settings that decide which files git calls changed and what it commits of them. They never
/// travel with a clone. `None`: git's default.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Compare {
    pub file_mode: Option<String>,
    pub autocrlf: Option<String>,
    pub eol: Option<String>,
}

impl Compare {
    pub fn of(repo: &Path) -> Compare {
        let get = |args: &[&str]| {
            text(repo, &[&["config"], args].concat())
                .ok()
                .map(|v| v.to_ascii_lowercase())
        };
        let flag = |key: &str| get(&["--type=bool", "--get", key]);
        Compare {
            file_mode: flag("core.fileMode"),
            autocrlf: flag("core.autocrlf")
                .or_else(|| get(&["--get", "core.autocrlf"]).filter(|v| v == "input")),
            eol: get(&["--get", "core.eol"])
                .filter(|v| matches!(v.as_str(), "lf" | "crlf" | "native")),
        }
    }

    pub fn ignores_modes(&self) -> bool {
        self.file_mode.as_deref() == Some("false")
    }

    pub fn commits_lf(&self) -> bool {
        matches!(self.autocrlf.as_deref(), Some("true" | "input"))
    }
}

/// The user's name and email outside any repository.
pub fn identity() -> (Option<String>, Option<String>) {
    (everywhere("user.name"), everywhere("user.email"))
}

fn everywhere(key: &str) -> Option<String> {
    text(Path::new("/"), &["config", "--get", key])
        .ok()
        .filter(|s| !s.is_empty())
}

pub fn repo_info(path: &Path) -> Result<RepoInfo, GitError> {
    let top = text(path, &["rev-parse", "--show-toplevel"]).map_err(|e| match e {
        GitError::Failed { msg, .. } if !msg.contains("not a git repository") => GitError::Failed {
            args: "rev-parse".into(),
            msg,
        },
        _ => GitError::NotARepo {
            path: path.to_path_buf(),
        },
    })?;
    let toplevel = PathBuf::from(top);
    let opt = |args: &[&str]| text(&toplevel, args).ok().filter(|s| !s.is_empty());
    // Its own is in the repository, or comes with an `includeIf` for its folder.
    let own = |key: &str| {
        let here = opt(&["config", "--get", key])?;
        let local = opt(&["config", "--local", "--get", key]).is_some();
        (local || everywhere(key).as_ref() != Some(&here)).then_some(here)
    };
    Ok(RepoInfo {
        head: opt(&["rev-parse", "--verify", "-q", "HEAD"]),
        branch: opt(&["symbolic-ref", "--short", "-q", "HEAD"]),
        origin: opt(&["config", "--get", "remote.origin.url"]),
        user_name: own("user.name"),
        user_email: own("user.email"),
        compare: Compare::of(&toplevel),
        toplevel,
    })
}

/// Paths in the index of the work tree at `repo`.
pub fn tracked(repo: &Path) -> Result<std::collections::BTreeSet<files::RelPath>, GitError> {
    Ok(run(repo, &["ls-files", "-z", "--cached"])?
        .split(|b| *b == 0)
        .filter_map(files::RelPath::new)
        .collect())
}

/// Size of the repository's objects.
pub fn history_bytes(repo: &Path) -> Result<u64, GitError> {
    let out = text(repo, &["count-objects", "-v"])?;
    let kib = out.lines().filter_map(|l| {
        let (k, v) = l.split_once(": ")?;
        matches!(k, "size" | "size-pack").then(|| v.parse::<u64>().ok())?
    });
    Ok(kib.sum::<u64>() << 10)
}

/// The git directory of `folder` itself, `None` if it has no repository of its own. Only what
/// its `.git` leads to counts: no VM can write that.
pub fn own_git_dir(folder: &Path) -> Option<PathBuf> {
    std::fs::symlink_metadata(folder.join(".git")).ok()?;
    let info = repo_info(folder).ok()?;
    let dir = git_dir(folder).ok()?;
    let same = |a: &Path| a.canonicalize().is_ok_and(|a| a == *folder);
    (same(&info.toplevel) && !same(&dir)).then_some(dir)
}

/// Absolute git directory of the work tree at `repo` (`upload-pack --strict` needs it).
pub fn git_dir(repo: &Path) -> Result<PathBuf, GitError> {
    text(repo, &["rev-parse", "--absolute-git-dir"]).map(PathBuf::from)
}

/// `git upload-pack` serving the git directory `git_dir` read-only on stdin/stdout.
pub fn upload_pack(git_dir: &Path) -> Command {
    let mut c = command("git");
    c.args(HARDEN)
        .args([
            "-c",
            "uploadpack.hideRefs=refs/",
            "-c",
            "uploadpack.hideRefs=!refs/heads/",
            "-c",
            "uploadpack.hideRefs=!refs/tags/",
            "-c",
            "uploadpack.allowReachableSHA1InWant=false",
            "-c",
            "uploadpack.allowTipSHA1InWant=false",
            "-c",
            "uploadpack.allowFilter=true",
            "-c",
            "uploadpack.allowAnySHA1InWant=false",
        ])
        .arg("upload-pack")
        .arg("--strict")
        .arg("--timeout=600")
        .arg(git_dir)
        .env("GIT_OPTIONAL_LOCKS", "0")
        .env_remove("GIT_DIR")
        .env_remove("GIT_PROTOCOL");
    c
}

/// `ext::` URL running `argv` (git-remote-ext escaping: `% ` space, `%%` percent).
pub fn ext_url(argv: &[&str]) -> String {
    let parts: Vec<String> = argv
        .iter()
        .map(|a| a.replace('%', "%%").replace(' ', "% "))
        .collect();
    format!("ext::{}", parts.join(" "))
}

/// Config for fetches from a guest: only our `ext::` bridge may be used as a transport, every
/// object is checked, no hooks, submodules, maintenance or commit-graph writes.
const FETCH_HARDEN: &[&str] = &[
    "-c",
    "protocol.ext.allow=always",
    "-c",
    "fetch.fsckObjects=true",
    "-c",
    "transfer.fsckObjects=true",
    "-c",
    "fetch.recurseSubmodules=false",
    "-c",
    "submodule.recurse=false",
    "-c",
    "gc.auto=0",
    "-c",
    "maintenance.auto=false",
    "-c",
    "fetch.writeCommitGraph=false",
    "-c",
    "fetch.prune=false",
    "-c",
    "core.askPass=",
];

/// `refs/pocket/<name>/` namespace prefix; `name` must already be a valid pocket name.
pub fn pocket_ns(name: &str) -> String {
    format!("refs/pocket/{name}/")
}

/// Fetches a guest's branches (and `refs/pocket/uncommitted` when `uncommitted`) into
/// `refs/pocket/<name>/*` of the host repo through `bridge` (argv of a command speaking
/// git-upload-pack to the guest). Nothing else in the repo is written.
pub fn fetch_from_guest(
    repo: &Path,
    bridge: &[&str],
    name: &str,
    uncommitted: bool,
) -> Result<String, GitError> {
    let ns = pocket_ns(name);
    let mut specs = vec![format!("+refs/heads/*:{ns}*")];
    if uncommitted {
        specs.push(format!("+refs/pocket/uncommitted:{ns}__uncommitted"));
    }
    let url = ext_url(bridge);
    let mut c = git(repo);
    c.args(FETCH_HARDEN)
        .args([
            "fetch",
            "--quiet",
            "--no-tags",
            "--no-write-fetch-head",
            "--no-recurse-submodules",
            "--no-auto-maintenance",
            "--refmap=",
            "--prune",
        ])
        .arg(&url)
        .args(&specs)
        .env("GIT_TERMINAL_PROMPT", "0")
        .env_remove("GIT_ASKPASS")
        .env_remove("SSH_ASKPASS");
    let o = fetch_output(&mut c, FETCH_LIMIT)?;
    if !o.status.success() {
        return Err(GitError::Failed {
            args: "fetch from the VM".into(),
            msg: String::from_utf8_lossy(&o.stderr).trim().to_string(),
        });
    }
    Ok(String::from_utf8_lossy(&o.stderr).into_owned())
}

/// Refs in the pocket's namespace: `(short name under the namespace, commit)`.
pub fn pocket_refs(repo: &Path, name: &str) -> Result<Vec<(String, String)>, GitError> {
    let ns = pocket_ns(name);
    let out = text(
        repo,
        &["for-each-ref", "--format=%(refname) %(objectname)", &ns],
    )?;
    Ok(out
        .lines()
        .filter_map(|l| l.split_once(' '))
        .filter_map(|(r, o)| r.strip_prefix(&ns).map(|s| (s.to_string(), o.to_string())))
        .collect())
}

/// Runs host git in the user's repo with the user's own config and hooks, but no submodule
/// recursion; returns stdout or the error text. Only for what writes no file: a hook can be one
/// of the project's files.
pub fn user_git(repo: &Path, args: &[&str]) -> Result<String, GitError> {
    let o = command("git")
        .args([
            "-c",
            "core.hooksPath=/dev/null",
            "-c",
            "submodule.recurse=false",
            "-c",
            "protocol.allow=user",
        ])
        .arg("-C")
        .arg(repo)
        .args(args)
        .env("GIT_TERMINAL_PROMPT", "0")
        .env_remove("GIT_DIR")
        .env_remove("GIT_WORK_TREE")
        .stdin(Stdio::null())
        .output()?;
    if !o.status.success() {
        let mut msg = String::from_utf8_lossy(&o.stderr).trim().to_string();
        if msg.is_empty() {
            msg = String::from_utf8_lossy(&o.stdout).trim().to_string();
        }
        return Err(GitError::Failed {
            args: args.join(" "),
            msg,
        });
    }
    Ok(String::from_utf8_lossy(&o.stdout).into_owned())
}

/// Diff text between `base` (or the empty tree) and `head`, with external diff drivers and
/// textconv off so content from a pocket never selects a program to run.
pub fn diff(
    repo: &Path,
    base: Option<&str>,
    head: &str,
    stat: bool,
    color: bool,
) -> Result<String, GitError> {
    const EMPTY_TREE: &str = "4b825dc642cb6eb9a060e54bf8d69288fbee4904";
    let range = match base {
        Some(b) => format!("{b}...{head}"),
        None => format!("{EMPTY_TREE}..{head}"),
    };
    let mut args = vec!["diff", "--no-ext-diff", "--no-textconv", "--find-renames"];
    args.push(if color {
        "--color=always"
    } else {
        "--no-color"
    });
    if stat {
        args.push("--stat");
    }
    args.push(&range);
    run(repo, &args).map(|o| String::from_utf8_lossy(&o).into_owned())
}

pub fn origin_host(url: &str) -> Option<String> {
    let https = https_url(url)?;
    let (host, _) = https.strip_prefix("https://")?.split_once('/')?;
    let host = host
        .strip_suffix(":443")
        .unwrap_or(host)
        .trim_end_matches('.');
    (!host.is_empty()).then(|| host.to_ascii_lowercase())
}

#[test]
fn subgroup_origin_has_a_guard_host() {
    assert_eq!(
        origin_host("https://GitLab.com/group/sub/repo.git").as_deref(),
        Some("gitlab.com")
    );
}

/// `owner/repo` of a GitHub remote URL.
pub fn github_repo(url: &str) -> Option<(String, String, String)> {
    let https = https_url(url)?;
    let rest = https.strip_prefix("https://")?;
    let (host, path) = rest.split_once('/')?;
    let path = path.trim_end_matches('/').trim_end_matches(".git");
    let (owner, repo) = path.split_once('/')?;
    if owner.is_empty() || repo.is_empty() || repo.contains('/') {
        return None;
    }
    Some((host.to_string(), owner.to_string(), repo.to_string()))
}

/// HTTPS form of a remote URL, so the guest's `origin` goes through the egress proxy:
/// `git@host:o/r.git` and `ssh://git@host/o/r` become `https://host/o/r.git`. A login in the
/// address is left out: the VM must not see it.
pub fn https_url(url: &str) -> Option<String> {
    let without_login = |rest: &str| {
        let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
        let start = rest[..end].rfind('@').map_or(0, |i| i + 1);
        rest[start..].to_string()
    };
    let url = url.trim();
    let web = url.strip_prefix("https://");
    if let Some(rest) = web.or_else(|| url.strip_prefix("http://")) {
        return Some(format!("https://{}", without_login(rest)));
    }
    let (host, path) = if let Some(rest) = url.strip_prefix("ssh://") {
        let rest = without_login(rest);
        let (h, p) = rest.split_once('/')?;
        (h.split(':').next()?.to_string(), p.to_string())
    } else if !url.contains("://") && url.contains(':') {
        let (userhost, p) = url.split_once(':')?;
        let h = userhost.split_once('@').map_or(userhost, |(_, h)| h);
        (h.to_string(), p.trim_start_matches('/').to_string())
    } else {
        return None;
    };
    let ok_host = !host.is_empty()
        && host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-');
    if !ok_host || path.is_empty() || path.contains("..") {
        return None;
    }
    let path = if path.ends_with(".git") {
        path
    } else {
        format!("{path}.git")
    };
    Some(format!("https://{host}/{path}"))
}

/// Uncommitted host changes: a binary diff of tracked files against HEAD and the
/// untracked, non-ignored files (path, content). Nothing in the repo is written.
pub struct Changes {
    pub patch: Vec<u8>,
    pub untracked: Vec<(String, Vec<u8>, u32)>,
}

pub fn uncommitted(repo: &Path, max_file: u64) -> Result<Changes, GitError> {
    let patch = run(
        repo,
        &["diff", "--binary", "--no-ext-diff", "--no-textconv", "HEAD"],
    )?;
    let list = run(repo, &["ls-files", "--others", "--exclude-standard", "-z"])?;
    let mut untracked = vec![];
    for p in list.split(|b| *b == 0).filter(|p| !p.is_empty()) {
        let rel = String::from_utf8_lossy(p).into_owned();
        let full = repo.join(&rel);
        let Ok(meta) = std::fs::symlink_metadata(&full) else {
            continue;
        };
        if !meta.is_file() || meta.len() > max_file {
            continue;
        }
        use std::os::unix::fs::PermissionsExt;
        let mode = meta.permissions().mode() & 0o777;
        untracked.push((rel, std::fs::read(&full)?, mode));
    }
    Ok(Changes { patch, untracked })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ssh_urls_become_https() {
        assert_eq!(
            https_url("git@github.com:Spandan7724/pocket.git").as_deref(),
            Some("https://github.com/Spandan7724/pocket.git")
        );
        assert_eq!(
            https_url("ssh://git@gitlab.com:2222/a/b").as_deref(),
            Some("https://gitlab.com/a/b.git")
        );
        assert_eq!(
            https_url("https://github.com/a/b").as_deref(),
            Some("https://github.com/a/b")
        );
        assert_eq!(https_url("/local/path"), None);
        assert_eq!(https_url("file:///x"), None);
        assert_eq!(https_url("git@evil host:a"), None);
    }

    /// The result goes into a VM.
    #[test]
    fn logins_in_a_remote_url_are_left_out() {
        for url in [
            "https://me:SECRET@github.com/o/r.git",
            "https://SECRET@github.com/o/r.git",
            "http://me:SEC@RET@github.com/o/r.git",
            "ssh://me:SECRET@github.com/o/r.git",
        ] {
            assert_eq!(
                https_url(url).as_deref(),
                Some("https://github.com/o/r.git"),
                "{url}"
            );
            let (host, owner, repo) = github_repo(url).unwrap();
            assert_eq!([&*host, &*owner, &*repo], ["github.com", "o", "r"]);
        }
        let other = "https://example.com:8443/a@b/c";
        assert_eq!(https_url(other).as_deref(), Some(other));
    }

    #[test]
    fn ext_urls_and_github_repos() {
        assert_eq!(
            ext_url(&["/a b/pocketd", "git-bridge", "50%"]),
            "ext::/a% b/pocketd git-bridge 50%%"
        );
        assert_eq!(
            github_repo("git@github.com:o/r.git"),
            Some(("github.com".into(), "o".into(), "r".into()))
        );
        assert_eq!(github_repo("https://github.com/o/r/x"), None);
    }

    #[test]
    fn repo_info_and_changes() {
        let d = std::env::temp_dir().join(format!("pocket-git-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        let g = |args: &[&str]| {
            assert!(
                Command::new("git")
                    .arg("-C")
                    .arg(&d)
                    .args(args)
                    .status()
                    .unwrap()
                    .success()
            )
        };
        g(&["init", "-q", "-b", "main"]);
        g(&["config", "user.name", "T"]);
        g(&["config", "user.email", "t@x"]);
        std::fs::write(d.join("a.txt"), "one\n").unwrap();
        g(&["add", "a.txt"]);
        g(&["commit", "-qm", "init"]);
        g(&["remote", "add", "origin", "git@github.com:o/r.git"]);
        g(&["update-ref", "refs/stash", "HEAD"]);
        g(&["update-ref", "refs/pocket/other/main", "HEAD"]);
        let offer = upload_pack(&d.join(".git"))
            .arg("--advertise-refs")
            .output()
            .unwrap();
        assert!(offer.status.success(), "{offer:?}");
        let refs = String::from_utf8_lossy(&offer.stdout);
        assert!(
            refs.contains("refs/heads/main")
                && !refs.contains("refs/stash")
                && !refs.contains("refs/pocket/"),
            "{refs}"
        );
        std::fs::write(d.join("a.txt"), "two\n").unwrap();
        std::fs::write(d.join("new.txt"), "new\n").unwrap();
        let info = repo_info(&d.join(".")).unwrap();
        assert_eq!(info.branch.as_deref(), Some("main"));
        assert_eq!(info.origin.as_deref(), Some("git@github.com:o/r.git"));
        assert_eq!(info.head.as_ref().map(|h| h.len()), Some(40));
        g(&["config", "core.filemode", "off"]);
        g(&["config", "core.autocrlf", "Input"]);
        g(&["config", "core.eol", "--odd"]);
        let c = repo_info(&d).unwrap().compare;
        assert!(c.ignores_modes() && c.commits_lf());
        assert_eq!((c.autocrlf.as_deref(), c.eol), (Some("input"), None));
        g(&["config", "core.filemode", "true"]);
        g(&["config", "core.autocrlf", "false"]);
        let c = Compare::of(&d);
        assert!(!c.ignores_modes() && !c.commits_lf());
        let c = uncommitted(&info.toplevel, 1 << 20).unwrap();
        assert!(String::from_utf8_lossy(&c.patch).contains("+two"));
        assert_eq!(c.untracked.len(), 1);
        assert_eq!(c.untracked[0].0, "new.txt");
        assert!(matches!(
            repo_info(Path::new("/")),
            Err(GitError::NotARepo { .. })
        ));
        let _ = std::fs::remove_dir_all(&d);
    }
}

const FETCH_LIMIT: std::time::Duration = std::time::Duration::from_secs(590);

fn fetch_output(
    cmd: &mut Command,
    limit: std::time::Duration,
) -> std::io::Result<std::process::Output> {
    use std::io::Read;
    use std::os::unix::process::CommandExt;
    let mut child = cmd
        .process_group(0)
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()?;
    let stop = |child: &mut std::process::Child| {
        // The unreaped group leader pins its PID. End remote-ext and git-bridge too.
        unsafe {
            libc::kill(-(child.id() as i32), libc::SIGKILL);
        }
        let _ = child.wait();
    };
    let stderr = child.stderr.take().unwrap();
    let reader = std::thread::Builder::new()
        .spawn(move || {
            let mut buf = Vec::new();
            let mut stream = stderr.take(1 << 20);
            stream.read_to_end(&mut buf)?;
            std::io::copy(&mut stream.into_inner(), &mut std::io::sink())?;
            Ok::<_, std::io::Error>(buf)
        })
        .inspect_err(|_| stop(&mut child))?;
    let start = std::time::Instant::now();
    loop {
        if start.elapsed() >= limit {
            stop(&mut child);
            let _ = reader.join();
            return Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "git fetch timed out",
            ));
        }
        if reader.is_finished()
            && let Some(status) = child.try_wait()?
        {
            let stderr = reader
                .join()
                .map_err(|_| std::io::Error::other("git output reader failed"))??;
            return Ok(std::process::Output {
                status,
                stdout: vec![],
                stderr,
            });
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
}
#[test]
fn stalled_fetch_ends_its_helpers() {
    let mut cmd = command("sh");
    cmd.args(["-c", "sleep 20 & wait"]);
    let start = std::time::Instant::now();
    let err = fetch_output(&mut cmd, std::time::Duration::from_millis(50)).unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::TimedOut);
    assert!(start.elapsed().as_secs() < 3);
}

#[test]
fn fetch_checks_objects_and_uses_only_explicit_transports() {
    let d = std::env::temp_dir().join(format!("git-harden-{}", std::process::id()));
    std::fs::create_dir(&d).unwrap();
    for (key, want) in [
        ("core.hooksPath", "/dev/null"),
        ("core.fsmonitor", "false"),
        ("protocol.allow", "never"),
        ("fetch.fsckObjects", "true"),
        ("transfer.fsckObjects", "true"),
        ("fetch.recurseSubmodules", "false"),
    ] {
        let out = git(&d)
            .args(FETCH_HARDEN)
            .args(["config", "--get", key])
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .output()
            .unwrap();
        assert!(out.status.success(), "{key}");
        assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), want, "{key}");
    }
    std::fs::remove_dir(d).unwrap();
}
