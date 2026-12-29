//! `pocket apply --commits`: a VM's commits become the user's history. Only refs, objects and the
//! index change here; the files are written by `write.rs`, so nothing in the folder is lost.

use std::collections::BTreeSet;
use std::io::Write;
use std::path::Path;
use std::process::Stdio;

use crate::files::{Entry, Files, Kind, RelPath, git_dir_parts, parse_ls_tree, printable};
use crate::rules::{Secret, secret_in};
use crate::store::{Blobs, Store};
use crate::write::link_escapes;
use crate::{Compare, GitError, git, text};

/// HEAD moved from `old` (`None`: no commit yet) to `new`.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Moved {
    pub old: Option<String>,
    pub new: String,
    /// Where the VM's commits counted from before.
    pub vm_base: Option<String>,
}

#[derive(Debug, thiserror::Error)]
pub enum CommitsError {
    #[error("{0}")]
    NotNow(String),
    /// These commits and the user's overlap in these files.
    #[error("the VM's commits and yours change the same lines in {0}")]
    Overlap(String),
    #[error(transparent)]
    Git(#[from] GitError),
}

fn head(repo: &Path) -> Option<String> {
    text(repo, &["rev-parse", "--verify", "-q", "HEAD^{commit}"]).ok()
}

/// Whether HEAD can move without touching something the user has under way.
pub fn ready(repo: &Path) -> Result<(), CommitsError> {
    for (file, what) in [
        ("MERGE_HEAD", "merge"),
        ("CHERRY_PICK_HEAD", "cherry-pick"),
        ("REVERT_HEAD", "revert"),
        ("rebase-merge", "rebase"),
        ("rebase-apply", "rebase"),
    ] {
        if repo
            .join(text(repo, &["rev-parse", "--git-path", file])?)
            .exists()
        {
            return Err(CommitsError::NotNow(format!("a {what} is in progress")));
        }
    }
    let staged = match head(repo) {
        Some(_) => text(repo, &["diff", "--cached", "--name-only", "--no-ext-diff"])?,
        None => text(repo, &["ls-files", "--cached"])?,
    };
    if !staged.is_empty() {
        return Err(CommitsError::NotNow("there are staged changes".into()));
    }
    Ok(())
}

/// Checks the paths that the commits in `range` touch. `Err` lists what pocket never takes
/// over: names that cannot be, secrets, links out, made-up repositories.
fn touched(
    repo: &Path,
    include: &BTreeSet<RelPath>,
    range: &[&str],
    newest: &str,
) -> Result<Result<BTreeSet<RelPath>, Vec<String>>, GitError> {
    let args = ["log", "--format=", "--raw", "-z", "-m", "--no-abbrev"];
    let args = [&args[..], &["--no-renames", "--no-ext-diff"], range].concat();
    let out = crate::run(repo, &args)?;
    let mut bad = vec![];
    let mut all = BTreeSet::new();
    let mut written = BTreeSet::new();
    let mut fields = out.split(|b| *b == 0);
    while let Some(f) = fields.next() {
        let f = f.trim_ascii_start();
        if f.is_empty() {
            continue;
        }
        // `:old-mode new-mode old-id new-id status`
        let meta: Vec<&str> = std::str::from_utf8(f)
            .unwrap_or_default()
            .split(' ')
            .collect();
        let (Some(name), [_, mode, _, oid, _]) = (fields.next(), &meta[..]) else {
            return Err(GitError::Failed {
                args: "log --raw".into(),
                msg: "unexpected output".into(),
            });
        };
        let deleted = oid.bytes().all(|b| b == b'0');
        let Some(p) = RelPath::new(name) else {
            bad.push(printable(name));
            continue;
        };
        all.insert(p.clone());
        if *mode == "160000" || meta[0] == ":160000" {
            bad.push(format!("{p} (submodule)"));
            continue;
        }
        if deleted {
            continue;
        }
        written.insert(p.clone());
        let content = || {
            let size = text(repo, &["cat-file", "-s", oid])?;
            if size.parse::<u64>().ok().is_none_or(|n| n > 16 << 20) {
                return Err(GitError::Failed {
                    args: "cat-file".into(),
                    msg: format!("{p} is too large to inspect"),
                });
            }
            crate::run(repo, &["cat-file", "blob", oid])
        };
        let hold = match secret_in(repo, &p) {
            _ if include.contains(&p) => false,
            Secret::Yes => true,
            Secret::IfContains(l) if *mode != Kind::Symlink.mode() => {
                crate::store::contains(&content()?, l)
            }
            _ => *mode == Kind::Symlink.mode() && link_escapes(&p, &content()?),
        };
        if hold {
            bad.push(p.to_string());
        }
    }
    let there = tree(repo, newest)?;
    let made_up = git_dir_parts(written.iter(), there.keys().chain(&written), repo);
    bad.extend(made_up.iter().map(|p| p.to_string()));
    bad.sort();
    bad.dedup();
    Ok(if bad.is_empty() { Ok(all) } else { Err(bad) })
}

fn tree(repo: &Path, commit: &str) -> Result<Files, GitError> {
    let args = ["ls-tree", "-r", "-z", "--full-tree", commit];
    Ok(parse_ls_tree(&crate::run(repo, &args)?)?.files)
}

fn commit(
    repo: &Path,
    tree: &str,
    parents: &[&str],
    msg: &[u8],
    author: [&str; 3],
    committer: Option<[&str; 2]>,
) -> Result<String, GitError> {
    let mut c = git(repo);
    c.args(["commit-tree", tree]);
    for p in parents {
        c.args(["-p", p]);
    }
    c.env("GIT_AUTHOR_NAME", author[0])
        .env("GIT_AUTHOR_EMAIL", author[1])
        .env("GIT_AUTHOR_DATE", author[2]);
    if let Some([name, email]) = committer {
        c.env("GIT_COMMITTER_NAME", name)
            .env("GIT_COMMITTER_EMAIL", email);
    }
    let mut child = c
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    // git reads all of it before it writes.
    child.stdin.take().unwrap().write_all(msg)?;
    let o = child.wait_with_output()?;
    if !o.status.success() {
        return Err(GitError::Failed {
            args: "commit-tree".into(),
            msg: String::from_utf8_lossy(&o.stderr).trim().to_string(),
        });
    }
    Ok(String::from_utf8_lossy(&o.stdout).trim().to_string())
}

/// Puts `commit`'s change on top of `onto`, without a work tree.
fn replay(repo: &Path, commit_id: &str, onto: &str) -> Result<String, CommitsError> {
    const PLAIN: [&str; 3] = ["pocket", "pocket@localhost", "@0 +0000"];
    let who = Some(["pocket", "pocket@localhost"]);
    let tree = |c: &str| text(repo, &["rev-parse", "--verify", &format!("{c}^{{tree}}")]);
    let parent = text(
        repo,
        &["rev-parse", "--verify", "-q", &format!("{commit_id}^")],
    );
    let from = match parent {
        Ok(p) => tree(&p)?,
        Err(_) => text(repo, &["mktree"])?,
    };
    // Two commits on an invented common parent: merging them is a cherry-pick, and git 2.38
    // can do that without a work tree.
    let base = commit(repo, &from, &[], b"base", PLAIN, who)?;
    let ours = commit(repo, &tree(onto)?, &[&base], b"ours", PLAIN, who)?;
    let theirs = commit(repo, &tree(commit_id)?, &[&base], b"theirs", PLAIN, who)?;
    let o = crate::git_without_programs(repo)?
        .args(["merge-tree", "--write-tree", "--name-only", "--no-messages"])
        .args(["-z", &ours, &theirs])
        .output()
        .map_err(GitError::from)?;
    let mut out = o.stdout.split(|b| *b == 0);
    let merged = String::from_utf8_lossy(out.next().unwrap_or_default()).into_owned();
    match o.status.code() {
        Some(0) => {}
        Some(1) => {
            let files: Vec<String> = out.filter(|p| !p.is_empty()).map(printable).collect();
            return Err(CommitsError::Overlap(files.join(", ")));
        }
        _ => {
            return Err(CommitsError::Git(GitError::Failed {
                args: "merge-tree".into(),
                msg: String::from_utf8_lossy(&o.stderr).trim().to_string(),
            }));
        }
    }
    let show = |f: &str| text(repo, &["log", "-1", &format!("--format={f}"), commit_id]);
    let (name, email, date) = (show("%an")?, show("%ae")?, show("%aI")?);
    let msg = crate::run(repo, &["log", "-1", "--format=%B", commit_id])?;
    // The user commits, unless git does not know who that is.
    let known = text(repo, &["config", "user.name"]).is_ok()
        && text(repo, &["config", "user.email"]).is_ok();
    let committer = (!known).then_some([name.as_str(), email.as_str()]);
    let author = [name.as_str(), email.as_str(), date.as_str()];
    Ok(commit(
        repo,
        merged.trim(),
        &[onto],
        &msg,
        author,
        committer,
    )?)
}

pub struct Plan {
    pub moved: Moved,
    /// The VM's newest commit.
    pub theirs: String,
    /// `(short id, subject)`, oldest first.
    pub commits: Vec<(String, String)>,
    /// Every path the commits touch, as HEAD will have it.
    pub files: Vec<(RelPath, Option<Entry>)>,
}

impl Plan {
    /// The paths that the commits hold in another version than `files`, whose contents are in
    /// `store`. What git in `repo` is set to ignore is no difference.
    pub fn unlike(
        &self,
        repo: &Path,
        store: &Store,
        files: &Files,
    ) -> Result<BTreeSet<RelPath>, GitError> {
        let mut out: BTreeSet<RelPath> = self
            .files
            .iter()
            .filter(|(p, e)| files.get(p) != e.as_ref())
            .map(|(p, _)| p.clone())
            .collect();
        let set = Compare::of(repo);
        if out.is_empty() || !(set.ignores_modes() || set.commits_lf()) {
            return Ok(out);
        }
        let before = match &self.moved.old {
            Some(old) => tree(repo, old)?,
            None => Files::new(),
        };
        let mut readers = None;
        for (p, e) in &self.files {
            let (Some(there), Some(here)) = (e, files.get(p)) else {
                continue;
            };
            if there == here || [there.kind, here.kind].contains(&Kind::Symlink) {
                continue;
            }
            // Such a git keeps the mode it has; a new file gets the plain one. Any other mode was
            // put into the commit on purpose.
            let kept = before.get(p).map_or(Kind::File, |b| b.kind);
            let mode = there.kind == here.kind || (set.ignores_modes() && there.kind == kept);
            if !mode {
                continue;
            }
            let same = there.oid == here.oid
                || (set.commits_lf() && {
                    if readers.is_none() {
                        readers = Some((store.blobs()?, Blobs::of(git(repo))?));
                    }
                    let (ours, theirs) = readers.as_mut().unwrap();
                    match (ours.read(&here.oid), theirs.read(&there.oid)) {
                        (Ok(a), Ok(b)) => !a.contains(&0) && lf(&a) == b,
                        // Too large: it stays listed. The reader is no longer at an answer's start.
                        _ => {
                            readers = None;
                            false
                        }
                    }
                });
            if same {
                out.remove(p);
            }
        }
        Ok(out)
    }
}

fn lf(text: &[u8]) -> Vec<u8> {
    let next = text.iter().skip(1).map(Some).chain([None]);
    text.iter()
        .zip(next)
        .filter(|(b, next)| !(**b == b'\r' && *next == Some(&b'\n')))
        .map(|(b, _)| *b)
        .collect()
}

/// Works out where HEAD goes for the VM's commits up to `theirs`. Creates objects only.
/// `None`: there is nothing new.
pub fn plan(
    repo: &Path,
    include: &BTreeSet<RelPath>,
    vm_base: Option<&str>,
    theirs: &str,
) -> Result<Option<Plan>, CommitsError> {
    let old = head(repo);
    let new = text(
        repo,
        &["rev-parse", "--verify", &format!("{theirs}^{{commit}}")],
    )?;
    let mut range = vec![new.clone()];
    range.extend(old.iter().map(|h| format!("^{h}")));
    range.extend(vm_base.map(|b| format!("^{b}")));
    let range: Vec<&str> = range.iter().map(String::as_str).collect();
    let list = |more: &[&str]| -> Result<Vec<String>, GitError> {
        let args = [&["rev-list", "--reverse", "--topo-order"], more, &range[..]].concat();
        Ok(text(repo, &args)?.lines().map(String::from).collect())
    };
    let commits = list(&[])?;
    if commits.is_empty() {
        return Ok(None);
    }
    let touched = touched(repo, include, &range, &new)?.map_err(|bad| {
        CommitsError::NotNow(format!(
            "the VM's commits contain files that pocket does not take over: {}",
            bad.join(", ")
        ))
    })?;
    let subjects = [
        &["log", "--reverse", "--topo-order", "--format=%h%x00%s"],
        &range[..],
    ]
    .concat();
    let subjects: Vec<(String, String)> = text(repo, &subjects)?
        .lines()
        .filter_map(|l| l.split_once('\0'))
        .map(|(id, s)| (id.to_string(), printable(s.as_bytes())))
        .collect();
    let plan = |to: String| -> Result<Plan, GitError> {
        let there = tree(repo, &to)?;
        Ok(Plan {
            moved: Moved {
                old: old.clone(),
                new: to,
                vm_base: vm_base.map(String::from),
            },
            theirs: new.clone(),
            commits: subjects.clone(),
            files: touched
                .iter()
                .map(|p| (p.clone(), there.get(p).cloned()))
                .collect(),
        })
    };
    let ahead = match &old {
        None => true,
        Some(h) => git(repo)
            .args(["merge-base", "--is-ancestor", h, &new])
            .status()
            .map_err(GitError::from)?
            .success(),
    };
    if ahead {
        return Ok(Some(plan(new.clone())?));
    }
    if !list(&["--merges"])?.is_empty() {
        return Err(CommitsError::NotNow(
            "you both have new commits, and the VM's contain a merge".into(),
        ));
    }
    let mut tip = old.clone().unwrap_or_default();
    for c in &commits {
        tip = replay(repo, c, &tip)?;
    }
    Ok(Some(plan(tip)?))
}

/// Moves HEAD and the index, or neither.
fn point(repo: &Path, to: Option<&str>, from: Option<&str>) -> Result<(), GitError> {
    // Fails if HEAD is not at `from`; empty: if there is one.
    let head = |to: Option<&str>, from: Option<&str>| {
        let from = from.unwrap_or_default();
        match to {
            Some(to) => crate::run(
                repo,
                &["update-ref", "-m", "pocket apply", "HEAD", to, from],
            ),
            None => crate::run(repo, &["update-ref", "-d", "HEAD", from]),
        }
    };
    head(to, from)?;
    let index = match to {
        Some(commit) => crate::run(repo, &["read-tree", commit]),
        None => crate::run(repo, &["read-tree", "--empty"]),
    };
    if let Err(e) = index {
        head(from, to)?;
        return Err(e);
    }
    Ok(())
}

/// After a crash leave any subsequent staging alone.
pub(crate) fn finish_index(repo: &Path, m: &Moved, back: bool) -> Result<(), GitError> {
    let (mut from, mut to) = (m.old.as_deref(), Some(m.new.as_str()));
    if back {
        std::mem::swap(&mut from, &mut to);
    }
    if head(repo).as_deref() != to {
        return Ok(());
    }
    let unchanged = match from {
        Some(old) => git(repo)
            .args([
                "diff-index",
                "--cached",
                "--quiet",
                "--no-ext-diff",
                old,
                "--",
            ])
            .status()?
            .success(),
        None => text(repo, &["ls-files", "--cached"])?.is_empty(),
    };
    if unchanged {
        match to {
            Some(target) => crate::run(repo, &["read-tree", target])?,
            None => crate::run(repo, &["read-tree", "--empty"])?,
        };
    }
    Ok(())
}

/// Moves HEAD's branch and the index; files stay as they are.
pub fn forward(repo: &Path, m: &Moved) -> Result<(), GitError> {
    point(repo, Some(&m.new), m.old.as_deref())
}

pub fn back(repo: &Path, m: &Moved) -> Result<(), GitError> {
    point(repo, m.old.as_deref(), Some(&m.new))
}

/// Whether [`back`] is needed and can still be done. Not needed if HEAD never moved or was
/// already set back.
pub fn must_go_back(repo: &Path, m: &Moved) -> Result<bool, CommitsError> {
    if head(repo) == m.old {
        return Ok(false);
    }
    if head(repo).as_deref() != Some(&m.new) {
        return Err(CommitsError::NotNow(
            "there are newer commits, or another branch is checked out".into(),
        ));
    }
    ready(repo).map(|()| true)
}

/// How [`take`] adds commits to the user's history.
pub enum Take<'a> {
    /// As one commit with this message.
    Squash(&'a str),
    /// With a merge commit with this message.
    Merge(&'a str),
    Each,
}

/// For VMs from before pocket 2: makes `plan` the user's history and writes its files. The
/// folder must be as its last commit has it. Runs no hook, filter, editor or signing program.
/// Returns the new commit.
pub fn take(repo: &Path, plan: &Plan, how: Take) -> Result<String, CommitsError> {
    let Some(old) = &plan.moved.old else {
        return Err(CommitsError::NotNow("the project has no commit yet".into()));
    };
    // git would write over ignored files.
    let before = tree(repo, old)?;
    let taken: Vec<String> = plan
        .files
        .iter()
        .filter(|(p, e)| e.is_some() && !before.contains_key(p))
        .filter(|(p, _)| repo.join(p.as_path()).symlink_metadata().is_ok())
        .map(|(p, _)| p.to_string())
        .collect();
    if !taken.is_empty() {
        return Err(CommitsError::NotNow(format!(
            "something that is not in git is in the place of {}",
            taken.join(", ")
        )));
    }
    let files = format!("{}^{{tree}}", plan.moved.new);
    let files = text(repo, &["rev-parse", "--verify", &files])?;
    let one = |msg: &str, parents: &[&str]| {
        let parents = parents.iter().flat_map(|p| ["-p", p]);
        let mut args = vec!["commit-tree", &files, "-m", msg];
        args.extend(parents);
        text(repo, &args)
    };
    let new = match how {
        Take::Squash(msg) => one(msg, &[old])?,
        Take::Merge(msg) => one(msg, &[old, &plan.theirs])?,
        Take::Each => plan.moved.new.clone(),
    };
    let o = crate::git_without_programs(repo)?
        .args([
            "reset",
            "--quiet",
            "--keep",
            "--no-recurse-submodules",
            &new,
        ])
        .output()
        .map_err(GitError::from)?;
    if !o.status.success() {
        return Err(CommitsError::Git(GitError::Failed {
            args: "reset --keep".into(),
            msg: String::from_utf8_lossy(&o.stderr).trim().to_string(),
        }));
    }
    Ok(new)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    struct Repo(PathBuf);

    impl Drop for Repo {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    impl Repo {
        fn new(tag: &str) -> Repo {
            let d =
                std::env::temp_dir().join(format!("pocket-commits-{tag}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&d);
            std::fs::create_dir_all(&d).unwrap();
            let r = Repo(d);
            r.git(&["init", "-q", "-b", "main"]);
            r.git(&["config", "user.name", "Host"]);
            r.git(&["config", "user.email", "host@localhost"]);
            r
        }

        fn git(&self, args: &[&str]) -> String {
            text(&self.0, args).unwrap()
        }

        fn put(&self, p: &str, t: &str) {
            let f = self.0.join(p);
            std::fs::create_dir_all(f.parent().unwrap()).unwrap();
            std::fs::write(f, t).unwrap();
        }

        fn commit(&self, msg: &str) -> String {
            self.git(&["add", "-A"]);
            self.git(&["commit", "-qm", msg, "--author", "Agent <agent@vm>"]);
            head(&self.0).unwrap()
        }

        /// Commits made in the VM from `base`: `(file, text)` each. The folder is as before.
        fn vm(&self, base: &str, l: &[(&str, &str)]) -> String {
            self.git(&["checkout", "-q", "--detach", base]);
            for (p, t) in l {
                self.put(p, t);
                self.commit(&format!("vm: {p}\n\nbody"));
            }
            let c = head(&self.0).unwrap();
            self.git(&["checkout", "-q", "-f", "main"]);
            c
        }

        fn plan(&self, base: &str, c: &str) -> Result<Option<(Moved, usize)>, CommitsError> {
            Ok(plan(&self.0, &BTreeSet::new(), Some(base), c)?.map(|p| (p.moved, p.commits.len())))
        }
    }

    const LINES: &str = "1\n2\n3\n4\n5\n6\n7\n8\n9\n";

    #[test]
    fn a_submodule_change_is_refused_by_name() {
        let r = Repo::new("gitlink");
        r.put("a", LINES);
        let base = r.commit("first");
        r.git(&[
            "update-index",
            "--add",
            "--cacheinfo",
            &format!("160000,{},vendor/lib", "1".repeat(40)),
        ]);
        r.git(&["commit", "-qm", "add dependency"]);
        let head = head(&r.0).unwrap();
        r.git(&["reset", "-q", &base]);
        assert!(
            r.plan(&base, &head)
                .unwrap_err()
                .to_string()
                .contains("vendor/lib")
        );
    }

    #[test]
    fn commits_keep_their_ids_when_the_host_has_none() {
        let r = Repo::new("ahead");
        r.put("a", LINES);
        let base = r.commit("first");
        let c = r.vm(&base, &[("b", "b"), ("c", "c")]);
        let (m, n) = r.plan(&base, &c).unwrap().unwrap();
        assert_eq!((n, &m.new, m.old.as_deref()), (2, &c, Some(&*base)));
        r.put("a", "an edit under way");
        forward(&r.0, &m).unwrap();
        assert_eq!(r.git(&["symbolic-ref", "HEAD"]), "refs/heads/main");
        assert_eq!(head(&r.0).unwrap(), c);
        // Files are not this module's business.
        assert_eq!(r.git(&["status", "--porcelain"]), "M a\n D b\n D c");
        assert!(r.plan(&base, &c).unwrap().is_none());
        assert!(must_go_back(&r.0, &m).unwrap());
        back(&r.0, &m).unwrap();
        assert_eq!(r.git(&["status", "--porcelain"]), "M a");
        assert_eq!(head(&r.0).unwrap(), base);
        assert!(!must_go_back(&r.0, &m).unwrap());
    }

    #[test]
    fn what_git_is_set_to_ignore_is_no_difference() {
        let r = Repo::new("ignored");
        for f in ["a", "tool", "crlf", "real"] {
            r.put(f, "1\n");
        }
        let base = r.commit("first");
        r.git(&["checkout", "-q", "--detach"]);
        for f in ["a", "tool", "crlf", "real", "new"] {
            r.put(f, "1\n2\n");
        }
        r.git(&["add", "-A"]);
        r.git(&["update-index", "--chmod=+x", "tool"]);
        r.git(&["commit", "-qm", "vm"]);
        let c = head(&r.0).unwrap();
        r.git(&["checkout", "-q", "-f", "main"]);
        let plan = plan(&r.0, &BTreeSet::new(), Some(&base), &c)
            .unwrap()
            .unwrap();

        let store = Store::open(&r.0.join(".git/store")).unwrap();
        let entry = |p: &str, kind, text: &str| {
            let oid = store.put_blob(text.as_bytes()).unwrap();
            (RelPath::new(p.as_bytes()).unwrap(), Entry { kind, oid })
        };
        let files = Files::from([
            entry("a", Kind::Exec, "1\n2\n"),
            entry("new", Kind::Exec, "1\n2\n"),
            entry("tool", Kind::File, "1\n2\n"),
            entry("crlf", Kind::File, "1\r\n2\r\n"),
            entry("real", Kind::Exec, "1\r\n3\r\n"),
        ]);
        let unlike = || {
            let l = plan.unlike(&r.0, &store, &files).unwrap();
            l.iter().map(|p| p.to_string()).collect::<Vec<_>>()
        };
        assert_eq!(unlike(), ["a", "crlf", "new", "real", "tool"]);
        r.git(&["config", "core.filemode", "false"]);
        assert_eq!(unlike(), ["crlf", "real", "tool"]);
        r.git(&["config", "core.autocrlf", "true"]);
        assert_eq!(unlike(), ["real", "tool"]);
        assert_eq!(lf(b"a\r\n\r\r\nb\r"), b"a\n\r\nb\r");
    }

    #[test]
    fn commits_on_both_sides_are_replayed_or_refused() {
        let r = Repo::new("both");
        r.put("a", LINES);
        r.put("x", "x\n");
        let base = r.commit("first");
        let c = r.vm(&base, &[("a", &LINES.replace('1', "vm")), ("n/new", "n")]);
        r.put("a", &LINES.replace('9', "host"));
        let mine = r.commit("host");
        let (m, n) = r.plan(&base, &c).unwrap().unwrap();
        assert_eq!((n, m.old.as_deref()), (2, Some(&*mine)));
        assert_eq!(head(&r.0).unwrap(), mine, "planning moves nothing");
        let log = |f: &str| r.git(&["log", "--reverse", &format!("--format={f}"), &m.new]);
        assert_eq!(log("%s"), "first\nhost\nvm: a\nvm: n/new");
        assert_eq!(
            r.git(&["log", "-1", "--format=%an %cn %b", &m.new]),
            "Agent Host body"
        );
        let a = r.git(&["show", &format!("{}:a", m.new)]);
        assert_eq!(a, LINES.replace('1', "vm").replace('9', "host").trim());

        let clash = r.vm(&base, &[("a", &LINES.replace('9', "vm"))]);
        let e = r.plan(&base, &clash).unwrap_err();
        assert!(matches!(&e, CommitsError::Overlap(f) if f == "a"), "{e}");
    }

    #[test]
    fn the_first_commits_of_a_new_repository() {
        let vm = Repo::new("first-vm");
        vm.put("a", "a");
        let c = vm.commit("one");
        let r = Repo::new("first");
        r.git(&["fetch", "-q", vm.0.to_str().unwrap(), "main:refs/pocket/x"]);
        let p = plan(&r.0, &BTreeSet::new(), None, "refs/pocket/x")
            .unwrap()
            .unwrap();
        let (m, n) = (p.moved, p.commits.len());
        assert_eq!((n, &m.old, &m.new), (1, &None, &c));
        ready(&r.0).unwrap();
        forward(&r.0, &m).unwrap();
        assert_eq!(r.git(&["log", "--format=%s", "main"]), "one");
        back(&r.0, &m).unwrap();
        assert_eq!(head(&r.0), None);
        assert_eq!(r.git(&["ls-files"]), "");
    }

    #[test]
    fn nothing_moves_under_the_users_hands() {
        let r = Repo::new("hands");
        r.put("a", LINES);
        let base = r.commit("first");
        let c = r.vm(&base, &[("b", "b")]);
        let (m, _) = r.plan(&base, &c).unwrap().unwrap();
        ready(&r.0).unwrap();
        r.put("s", "staged");
        r.git(&["add", "s"]);
        assert!(matches!(ready(&r.0), Err(CommitsError::NotNow(_))));
        r.git(&["reset", "-q"]);
        std::fs::write(r.0.join(".git/MERGE_HEAD"), &base).unwrap();
        assert!(ready(&r.0).unwrap_err().to_string().contains("merge"));
        std::fs::remove_file(r.0.join(".git/MERGE_HEAD")).unwrap();
        // A commit made since the plan stops it.
        r.commit("meanwhile");
        assert!(forward(&r.0, &m).is_err());
        assert!(must_go_back(&r.0, &m).is_err());
    }

    #[test]
    fn commits_with_secrets_or_links_out_are_refused() {
        let r = Repo::new("refused");
        r.put("a", LINES);
        let base = r.commit("first");
        let c = r.vm(&base, &[(".env", "K=1"), ("k.txt", "fine")]);
        let e = r.plan(&base, &c).unwrap_err().to_string();
        assert!(e.contains(".env") && !e.contains("k.txt"), "{e}");
        let yes = BTreeSet::from([RelPath::new(b".env").unwrap()]);
        assert!(plan(&r.0, &yes, Some(&base), &c).unwrap().is_some());

        // Also when a later commit removes it again.
        r.git(&["checkout", "-q", "--detach", &base]);
        std::os::unix::fs::symlink("/etc/passwd", r.0.join("l")).unwrap();
        r.commit("link");
        std::fs::remove_file(r.0.join("l")).unwrap();
        r.put("ok", "1");
        let c = r.commit("gone");
        r.git(&["checkout", "-q", "main"]);
        let e = r.plan(&base, &c).unwrap_err().to_string();
        assert!(e.ends_with(": l"), "{e}");
    }
}
