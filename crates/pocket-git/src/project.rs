//! One project folder and the VMs that work on it: what a review shows, what an apply writes,
//! and the state both sides last agreed on. Needs no VM; trees that came from one are
//! treated as hostile.

use std::collections::BTreeSet;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

use crate::GitError;
use crate::commits::Moved;
use crate::files::{Entry, Files, Kind, RelPath, git_dir_parts, printable};
use crate::merge::{Conflict, Merged, Pick, merge, resolve};
use crate::rules;
use crate::store::{LeftOut, Store, secrets_in};
use crate::write::{Folder, Journal, WriteError, link_escapes, link_target};

/// Applies that can be undone, newest last.
const KEEP_UNDO: usize = 10;

pub struct Project {
    pub store: Store,
    pub folder: PathBuf,
    pub is_git: bool,
    /// Secret or ignored files the user wants in the VM.
    pub include: BTreeSet<RelPath>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum HeldWhy {
    /// A name that cannot be used here: `..`, `.git`, a file inside a file, a submodule.
    Name,
    /// A symlink that leads out of the project.
    Link,
    /// Part of a folder that git would take for a repository, and run commands from.
    Repository,
    Secret,
    /// Left out here (secret, unreadable, own repository), so it is not touched.
    Here,
    /// Something the project does not contain, such as an ignored file, is in its place.
    InTheWay,
}

/// A change of the VM that is never written.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Held {
    pub path: String,
    pub why: HeldWhy,
}

/// What the VM has, reduced to what may be used.
#[derive(Debug)]
pub struct Incoming {
    pub files: Files,
    pub held: Vec<Held>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Changed {
    pub path: RelPath,
    pub old: Option<Entry>,
    pub new: Option<Entry>,
    /// Why this file deserves a closer look.
    pub runs: Option<&'static str>,
}

#[derive(Debug)]
pub struct Review {
    /// What both sides last agreed on, which the changes are counted from.
    pub base: Files,
    pub merged: Merged,
    pub ours: Files,
    pub incoming: Incoming,
    pub left_out: Vec<LeftOut>,
}

impl Review {
    /// What applying would change in the folder, without the open questions.
    pub fn changes(&self) -> Vec<Changed> {
        self.without_open(differences(&self.ours, &self.merged.files))
    }

    fn without_open(&self, l: Vec<Changed>) -> Vec<Changed> {
        let asked: BTreeSet<&RelPath> = self.merged.conflicts.iter().map(|c| &c.path).collect();
        let open = |p: &RelPath| asked.contains(p) || p.parents().any(|d| asked.contains(&d));
        l.into_iter().filter(|c| !open(&c.path)).collect()
    }

    pub fn conflicts(&self) -> &[Conflict] {
        &self.merged.conflicts
    }
}

impl Review {
    /// What comes along if the VM's side of `c` is taken: it can have a whole folder there.
    pub fn below(&self, c: &Conflict) -> Vec<Changed> {
        let mut l = differences(&self.ours, &self.incoming.files);
        l.retain(|x| x.new.is_some() && x.path.is_below(&c.path));
        l
    }
}

pub fn differences(old: &Files, new: &Files) -> Vec<Changed> {
    let all: BTreeSet<&RelPath> = old.keys().chain(new.keys()).collect();
    all.into_iter()
        .filter(|p| old.get(*p) != new.get(*p))
        .map(|p| Changed {
            path: p.clone(),
            old: old.get(p).cloned(),
            new: new.get(p).cloned(),
            runs: new.get(p).and_then(|e| rules::runs_by_itself(p, e.kind)),
        })
        .collect()
}

#[derive(Debug, serde::Serialize, serde::Deserialize)]
struct Undo {
    vm: String,
    /// The agreed state before the apply.
    base: Option<String>,
    /// Set by `--commits`.
    #[serde(default)]
    moved: Option<Moved>,
    journal: Journal,
}

/// What an undo took back.
#[derive(Debug)]
pub struct Undone {
    pub vm: String,
    pub paths: Vec<RelPath>,
    pub moved: Option<Moved>,
}

fn valid_vm(vm: &str) -> bool {
    !vm.is_empty() && vm.len() <= 64 && vm.bytes().all(|b| b.is_ascii_alphanumeric())
}

impl Project {
    fn base_ref(vm: &str) -> Result<String, GitError> {
        if valid_vm(vm) {
            Ok(format!("refs/vm/{vm}/base"))
        } else {
            Err(GitError::Failed {
                args: "project".into(),
                msg: format!("invalid VM id {vm:?}"),
            })
        }
    }

    /// The files both sides last agreed on.
    pub fn base(&self, vm: &str) -> Result<Files, GitError> {
        match self.store.get_ref(&Self::base_ref(vm)?)? {
            Some(c) => Ok(self.store.list(&c)?.files),
            None => Ok(Files::new()),
        }
    }

    /// Whether a tree fetched from a VM is what both sides last agreed on.
    pub fn is_base(&self, vm: &str, tree: &str) -> Result<bool, GitError> {
        let base = self.base(vm)?;
        let theirs = self.incoming(&base, tree)?;
        Ok(theirs.held.is_empty() && theirs.files == base)
    }

    pub fn agree(&self, vm: &str, files: &Files) -> Result<String, GitError> {
        let c = self.store.commit(&self.store.write_tree(files)?, None)?;
        self.store.set_ref(&Self::base_ref(vm)?, &c)?;
        Ok(c)
    }

    /// The folder as it is. `known` files stay in, whatever the ignore rules say now.
    pub fn ours(&self, base: &Files, known: &Files) -> Result<(Files, Vec<LeftOut>), GitError> {
        let mut all = base.clone();
        all.extend(known.iter().map(|(p, e)| (p.clone(), e.clone())));
        let scan = self
            .store
            .scan(&self.folder, self.is_git, &all, &self.include)?;
        let mut s = self.store.snapshot(&self.folder, scan)?;
        let ignored = self
            .store
            .ignored(&self.folder, self.is_git, &self.include)?;
        s.left_out.extend(
            ignored
                .into_iter()
                .filter(|l| l.path().is_some_and(|p| !base.contains_key(&p))),
        );
        let mut files = s.files;
        // Left out now but agreed on before: unknown here, not deleted.
        for l in &s.left_out {
            if let Some(p) = l.path()
                && let Some(e) = base.get(&p)
            {
                files.insert(p, e.clone());
            }
        }
        Ok((files, s.left_out))
    }

    /// Checks a tree fetched from a VM. What may not be used keeps its agreed state, so it
    /// never looks like a deletion.
    pub fn incoming(&self, base: &Files, tree: &str) -> Result<Incoming, GitError> {
        let l = self.store.list(tree)?;
        let mut files = l.files;
        let mut held: Vec<Held> = l
            .refused
            .iter()
            .map(|p| Held {
                path: printable(p),
                why: HeldWhy::Name,
            })
            .collect();
        let mut blobs = self.store.blobs()?;
        let mut keep = |files: &mut Files, p: RelPath, why| {
            let changed = files.get(&p) != base.get(&p);
            match base.get(&p) {
                Some(e) => files.insert(p.clone(), e.clone()),
                None => files.remove(&p),
            };
            if changed {
                held.push(Held {
                    path: p.to_string(),
                    why,
                });
            }
        };
        for p in secrets_in(&self.folder, &files, &mut blobs)? {
            if !self.include.contains(&p) {
                keep(&mut files, p, HeldWhy::Secret);
            }
        }
        let links: Vec<(RelPath, Entry)> = files
            .iter()
            .filter(|(p, e)| e.kind == Kind::Symlink && base.get(*p) != Some(*e))
            .map(|(p, e)| (p.clone(), e.clone()))
            .collect();
        for (p, e) in links {
            let out = match link_target(&p, &blobs.read(&e.oid)?) {
                None => true,
                // Through a link of the user's that leads out.
                Some(to) => {
                    let to = RelPath::new(&to);
                    let through = to.iter().flat_map(|t| t.parents().chain([t.clone()]));
                    let mut out = false;
                    for q in through {
                        if let Some(e) = base.get(&q)
                            && e.kind == Kind::Symlink
                        {
                            out |= link_escapes(&q, &blobs.read(&e.oid)?);
                        }
                    }
                    out
                }
            };
            if out {
                keep(&mut files, p, HeldWhy::Link);
            }
        }
        let new = files.iter().filter(|(p, e)| base.get(*p) != Some(*e));
        let made_up = git_dir_parts(new.map(|(p, _)| p), files.keys(), &self.folder);
        for p in made_up {
            keep(&mut files, p, HeldWhy::Repository);
        }
        Ok(Incoming { files, held })
    }

    /// Compares the folder with the VM's `tree`. Changes nothing.
    pub fn review(&self, vm: &str, tree: &str) -> Result<Review, GitError> {
        let base = self.base(vm)?;
        let mut incoming = self.incoming(&base, tree)?;
        // A path newly named by the VM must not override the host's ignore rules.
        let (ours, left_out) = self.ours(&base, &Files::new())?;
        for l in &left_out {
            let Some(p) = l.path() else {
                continue;
            };
            let touched: Vec<RelPath> = incoming
                .files
                .iter()
                .filter(|(q, e)| (**q == p || q.is_below(&p)) && base.get(*q) != Some(*e))
                .map(|(q, _)| q.clone())
                .collect();
            for q in touched {
                match base.get(&q) {
                    Some(e) => incoming.files.insert(q.clone(), e.clone()),
                    None => incoming.files.remove(&q),
                };
                incoming.held.push(Held {
                    path: q.to_string(),
                    why: HeldWhy::Here,
                });
            }
        }
        let mut merged = self.merge(&base, &ours, &incoming.files)?;
        let blocked = self.in_the_way(&ours, &merged.files);
        if !blocked.is_empty() {
            for p in blocked {
                // What it replaces stays, too.
                let hit = |q: &RelPath| *q == p || q.is_below(&p);
                incoming.files.retain(|q, _| !hit(q));
                let old = base.iter().filter(|(q, _)| hit(q));
                incoming
                    .files
                    .extend(old.map(|(q, e)| (q.clone(), e.clone())));
                incoming.held.push(Held {
                    path: p.to_string(),
                    why: HeldWhy::InTheWay,
                });
            }
            merged = self.merge(&base, &ours, &incoming.files)?;
        }
        Ok(Review {
            base,
            merged,
            ours,
            incoming,
            left_out,
        })
    }

    /// New files whose place is taken by something that is not part of the project.
    fn in_the_way(&self, ours: &Files, result: &Files) -> Vec<RelPath> {
        let at = |p: &RelPath| std::fs::symlink_metadata(self.folder.join(p.as_path())).ok();
        // Whether `dir` will be empty once the changes are made.
        fn empties(p: &Project, dir: &RelPath, ours: &Files, result: &Files) -> bool {
            let Ok(l) = std::fs::read_dir(p.folder.join(dir.as_path())) else {
                return false;
            };
            let mut l = l.peekable();
            if l.peek().is_none() {
                return false;
            }
            l.all(|e| {
                let Ok(e) = e else { return false };
                let name = [dir.bytes(), b"/", e.file_name().as_bytes()].concat();
                let Some(q) = RelPath::new(&name) else {
                    return false;
                };
                match e.file_type() {
                    Ok(t) if t.is_dir() => empties(p, &q, ours, result),
                    Ok(_) => ours.contains_key(&q) && !result.contains_key(&q),
                    Err(_) => false,
                }
            })
        }
        let mut out = vec![];
        for p in result.keys().filter(|p| !ours.contains_key(*p)) {
            let taken = match at(p) {
                Some(m) if m.is_dir() => !empties(self, p, ours, result),
                Some(_) => true,
                None => p
                    .parents()
                    .any(|d| !ours.contains_key(&d) && at(&d).is_some_and(|m| !m.is_dir())),
            };
            if taken {
                out.push(p.clone());
            }
        }
        out
    }

    pub fn merge(&self, base: &Files, ours: &Files, theirs: &Files) -> Result<Merged, GitError> {
        let (b, o, t) = (
            self.store.write_tree(base)?,
            self.store.write_tree(ours)?,
            self.store.write_tree(theirs)?,
        );
        let renames = (self.store.renames(&b, &o)?, self.store.renames(&b, &t)?);
        merge(base, ours, theirs, (&renames.0, &renames.1), |b, o, t| {
            self.store.merge_text(b, o, t)
        })
    }

    /// Writes the reviewed changes into the folder, all or none, and moves the agreed state
    /// forward. With `moved` the VM's commits come along: HEAD moves once the files are there.
    /// Returns what changed.
    pub fn apply(
        &self,
        vm: &str,
        r: &Review,
        moved: Option<&Moved>,
        pick: impl FnMut(&Conflict) -> Pick,
    ) -> Result<Vec<Changed>, WriteError> {
        self.recover()?;
        let result = resolve(&r.merged, pick);
        let changes = differences(&r.ours, &result);
        let before = self.store.get_ref(&Self::base_ref(vm)?)?;
        if !changes.is_empty() || moved.is_some() {
            let n = self.undo_numbers()?.last().map_or(1, |n| n + 1);
            // Keeps the old and new contents from being collected.
            for (what, files) in [("old", &r.ours), ("new", &result)] {
                let c = self.store.commit(&self.store.write_tree(files)?, None)?;
                self.store.set_ref(&format!("refs/undo/{n}/{what}"), &c)?;
            }
            let folder = self.open()?;
            let id = format!("{n}-{}", std::process::id());
            let mut j = folder.plan(&r.ours, &result, &id)?;
            let written = folder.write(&self.store, &mut j, |j| {
                self.save_undo(
                    n,
                    &Undo {
                        vm: vm.to_string(),
                        base: before.clone(),
                        moved: moved.cloned(),
                        journal: j.clone(),
                    },
                )
            });
            let written = written.and_then(|()| match moved {
                None => Ok(()),
                Some(m) => self.move_commit(m, false).map_err(|e| {
                    let back = folder.plan_undo(&self.store, &j, &format!("b{id}"));
                    match back.and_then(|mut b| self.write_back(&folder, &mut b)) {
                        Ok(()) => WriteError::Git(e),
                        Err(b) => WriteError::Unfinished {
                            cause: e.to_string(),
                            back: b.to_string(),
                        },
                    }
                }),
            });
            if let Err(e) = written {
                // The record is what the rest can be taken back with.
                if !matches!(e, WriteError::Unfinished { .. }) {
                    self.forget_undo(n);
                }
                return Err(e);
            }
            let all = self.undo_numbers()?;
            for old in &all[..all.len().saturating_sub(KEEP_UNDO)] {
                self.forget_undo(*old);
            }
        }
        self.agree(vm, &r.incoming.files)?;
        Ok(changes)
    }

    /// What bringing the host's files into the VM would change there.
    pub fn changes_in_vm(&self, r: &Review) -> Vec<Changed> {
        r.without_open(differences(&r.incoming.files, &r.merged.files))
    }

    /// The files the VM should hold after a sync, as a commit for its store. `tree` is what it
    /// holds now; what the review held back stays there as it is.
    pub fn for_vm(
        &self,
        r: &Review,
        tree: &str,
        pick: impl FnMut(&Conflict) -> Pick,
    ) -> Result<(String, Vec<Changed>), GitError> {
        let now = self.store.list(tree)?.files;
        let mut to = now.clone();
        let mut changes = differences(&r.incoming.files, &resolve(&r.merged, pick));
        changes.retain(|c| now.get(&c.path) == c.old.as_ref());
        for c in &changes {
            match &c.new {
                Some(e) => to.insert(c.path.clone(), e.clone()),
                None => to.remove(&c.path),
            };
        }
        let c = self.store.commit(&self.store.write_tree(&to)?, None)?;
        Ok((c, changes))
    }

    /// What taking all changes of the VM back would do there: its `tree` becomes the folder's
    /// files again. What the review held back is a change, too.
    pub fn discarded(&self, r: &Review, tree: &str) -> Result<(String, Vec<Changed>), GitError> {
        let now = self.store.list(tree)?.files;
        let c = self.store.commit(&self.store.write_tree(&r.ours)?, None)?;
        Ok((c, differences(&now, &r.ours)))
    }

    /// Takes the last apply back and returns the VM it came from and the restored paths.
    /// `None` if there is nothing to undo.
    pub fn undo(&self) -> Result<Option<Undone>, WriteError> {
        self.recover()?;
        let Some(n) = self.undo_numbers()?.pop() else {
            return Ok(None);
        };
        let u = self.load_undo(n)?;
        let back_to = match &u.moved {
            Some(m) => crate::commits::must_go_back(&self.folder, m)
                .map_err(|e| WriteError::NotNow(e.to_string()))?
                .then_some(m),
            None => None,
        };
        let folder = self.open()?;
        let id = format!("u{n}-{}", std::process::id());
        let mut back = folder.plan_undo(&self.store, &u.journal, &id)?;
        // The branch first: with it back and the files not, this can be run again.
        if let Some(m) = back_to {
            self.move_commit(m, true)?;
        }
        if let Err(e) = self.write_back(&folder, &mut back) {
            if let Some(m) = back_to
                && !matches!(e, WriteError::Unfinished { .. })
            {
                self.move_commit(m, false)?;
            }
            return Err(e);
        }
        self.finish_undo(n, &u)?;
        let paths = back.changes.into_iter().map(|c| c.path).collect();
        Ok(Some(Undone {
            vm: u.vm,
            paths,
            moved: u.moved,
        }))
    }

    /// Drops what is kept for a VM that is gone. Without other VMs (`used`) and without an
    /// apply that can be undone nothing of the project's contents stays.
    pub fn forget(&self, vm: &str, used: bool) -> Result<(), GitError> {
        for what in ["base", "in"] {
            let name = Self::base_ref(vm)?.replace("/base", &format!("/{what}"));
            if self.store.get_ref(&name)?.is_some() {
                self.store.delete_ref(&name)?;
            }
        }
        let undo = self.undo_numbers().is_ok_and(|n| n.is_empty());
        if !used && undo && !self.store.dir().join("undoing.json").exists() {
            std::fs::remove_dir_all(self.store.dir())?;
            return Ok(());
        }
        self.store.prune()
    }

    fn finish_undo(&self, n: u64, u: &Undo) -> Result<(), GitError> {
        let name = Self::base_ref(&u.vm)?;
        match &u.base {
            Some(b) => self.store.set_ref(&name, b)?,
            None => self.store.delete_ref(&name)?,
        }
        self.forget_undo(n);
        Ok(())
    }

    /// Writes `j`, which takes an apply back, so that a crash leaves the apply as it was.
    fn write_back(&self, folder: &Folder, j: &mut Journal) -> Result<(), WriteError> {
        let file = self.store.dir().join("undoing.json");
        let r = folder.write(&self.store, j, |j| write_file(&file, j));
        if !matches!(r, Err(WriteError::Unfinished { .. })) {
            let _ = std::fs::remove_file(&file);
        }
        r
    }

    fn move_commit(&self, m: &Moved, back: bool) -> Result<(), GitError> {
        let marker = self.store.dir().join("moving.json");
        write_file(&marker, &(m, back))?;
        let result = if back {
            crate::commits::back(&self.folder, m)
        } else {
            crate::commits::forward(&self.folder, m)
        };
        let _ = std::fs::remove_file(marker);
        result
    }

    /// Takes back a write that was cut off by a crash. Returns names of saved edits.
    pub fn recover(&self) -> Result<Vec<String>, WriteError> {
        let mut saved = vec![];
        let marker = self.store.dir().join("moving.json");
        if marker
            .try_exists()
            .map_err(|e| WriteError::Journal(e.to_string()))?
        {
            let (m, back): (Moved, bool) =
                parse(&std::fs::read(&marker).map_err(|e| WriteError::Journal(e.to_string()))?)?;
            crate::commits::finish_index(&self.folder, &m, back)?;
            std::fs::remove_file(marker).map_err(|e| WriteError::Journal(e.to_string()))?;
        }
        let undoing = self.store.dir().join("undoing.json");
        if let Ok(text) = std::fs::read(&undoing) {
            let j: Journal = parse(&text)?;
            saved.extend(self.open()?.recover(&self.store, &j)?);
            // Cut off after the last file: only the record is left to be put away.
            let n =
                j.id.get(1..)
                    .and_then(|s| s.split('-').next()?.parse().ok());
            if j.done
                && let Some(n) = n
                && let Ok(u) = self.load_undo(n)
            {
                self.finish_undo(n, &u)?;
            }
            let _ = std::fs::remove_file(&undoing);
        }
        for n in self.undo_numbers()? {
            let u = self.load_undo(n)?;
            if !u.journal.done {
                saved.extend(self.open()?.recover(&self.store, &u.journal)?);
                self.forget_undo(n);
            }
        }
        Ok(saved)
    }

    fn open(&self) -> Result<Folder, WriteError> {
        Folder::open(&self.folder).map_err(|source| WriteError::Io {
            path: self.folder.display().to_string(),
            source,
        })
    }

    fn undo_dir(&self) -> PathBuf {
        self.store.dir().join("undo")
    }

    fn undo_numbers(&self) -> Result<Vec<u64>, WriteError> {
        let mut v: Vec<u64> = match std::fs::read_dir(self.undo_dir()) {
            Ok(d) => d
                .filter_map(|e| {
                    e.ok()?
                        .file_name()
                        .to_str()?
                        .strip_suffix(".json")?
                        .parse()
                        .ok()
                })
                .collect(),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => vec![],
            Err(e) => return Err(WriteError::Journal(e.to_string())),
        };
        v.sort_unstable();
        Ok(v)
    }

    fn load_undo(&self, n: u64) -> Result<Undo, WriteError> {
        let text = std::fs::read(self.undo_dir().join(format!("{n}.json")))
            .map_err(|e| WriteError::Journal(e.to_string()))?;
        parse(&text)
    }

    fn save_undo(&self, n: u64, u: &Undo) -> std::io::Result<()> {
        std::fs::create_dir_all(self.undo_dir())?;
        write_file(&self.undo_dir().join(format!("{n}.json")), u)
    }

    fn forget_undo(&self, n: u64) {
        let _ = std::fs::remove_file(self.undo_dir().join(format!("{n}.json")));
        for what in ["old", "new"] {
            let _ = self.store.delete_ref(&format!("refs/undo/{n}/{what}"));
        }
    }
}

fn parse<T: serde::de::DeserializeOwned>(text: &[u8]) -> Result<T, WriteError> {
    serde_json::from_slice(text).map_err(|e| WriteError::Journal(e.to_string()))
}

/// Complete and on the disk, or not there.
fn write_file(p: &Path, v: &impl serde::Serialize) -> std::io::Result<()> {
    use std::io::Write;
    let tmp = p.with_extension("tmp");
    let mut f = std::fs::File::create(&tmp)?;
    f.write_all(&serde_json::to_vec(v)?)?;
    f.sync_all()?;
    std::fs::rename(&tmp, p)?;
    std::fs::File::open(p.parent().unwrap_or(Path::new("/")))?.sync_all()
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::symlink;

    use super::*;
    use crate::files::Kind;

    struct Lab {
        top: PathBuf,
        p: Project,
        vm: PathBuf,
    }

    impl Drop for Lab {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.top);
        }
    }

    fn put(dir: &Path, p: &str, text: &str) {
        let f = dir.join(p);
        std::fs::create_dir_all(f.parent().unwrap()).unwrap();
        std::fs::write(f, text).unwrap();
    }

    fn rel(s: &str) -> RelPath {
        RelPath::new(s.as_bytes()).unwrap()
    }

    /// A folder, and a second one that plays the VM's copy.
    fn lab(name: &str, git: bool) -> Lab {
        let top = std::env::temp_dir().join(format!(
            "pocket-project-{name}-{git}-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&top);
        let (folder, vm) = (top.join("host"), top.join("vm"));
        std::fs::create_dir_all(&folder).unwrap();
        if git {
            let o = std::process::Command::new("git")
                .args(["init", "-q"])
                .arg(&folder)
                .status();
            assert!(o.unwrap().success());
        }
        put(&folder, "a.txt", "1\n2\n3\n4\n5\n6\n7\n8\n");
        put(&folder, "b.txt", "b\n");
        put(&folder, ".env", "KEY=host");
        let p = Project {
            store: Store::open(&top.join("store.git")).unwrap(),
            folder: folder.clone(),
            is_git: git,
            include: BTreeSet::new(),
        };
        let (files, left) = p.ours(&Files::new(), &Files::new()).unwrap();
        assert_eq!(left.len(), 1);
        p.agree("v1", &files).unwrap();
        std::fs::create_dir(&vm).unwrap();
        for f in ["a.txt", "b.txt"] {
            std::fs::copy(folder.join(f), vm.join(f)).unwrap();
        }
        Lab { top, p, vm }
    }

    impl Lab {
        /// The VM's files as a tree, with extra raw entries a hostile VM could add.
        fn tree(&self) -> String {
            let other = Store::open(&self.top.join("vm-store.git")).unwrap();
            let all = BTreeSet::new();
            let mut scan = other.scan(&self.vm, false, &Files::new(), &all).unwrap();
            for l in std::mem::take(&mut scan.left_out) {
                scan.paths.insert(l.path().unwrap());
            }
            let files = other.snapshot(&self.vm, scan).unwrap().files;
            let mut from = other.blobs().unwrap();
            for e in files.values() {
                self.p.store.put_blob(&from.read(&e.oid).unwrap()).unwrap();
            }
            self.p.store.write_tree(&files).unwrap()
        }

        fn review(&self) -> Review {
            self.p.review("v1", &self.tree()).unwrap()
        }

        fn host(&self, p: &str) -> String {
            std::fs::read_to_string(self.p.folder.join(p)).unwrap()
        }
    }

    fn both(name: &str, f: impl Fn(&Lab)) {
        for git in [false, true] {
            f(&lab(name, git));
        }
    }

    #[test]
    fn a_day_with_edits_on_both_sides() {
        both("day", |l| {
            put(&l.vm, "a.txt", "1\n2\n3\n4\n5\n6\n7\nvm\n");
            put(&l.vm, "new/x.txt", "x\n");
            put(&l.p.folder, "a.txt", "host\n2\n3\n4\n5\n6\n7\n8\n");
            let r = l.review();
            let names: Vec<String> = r.changes().iter().map(|c| c.path.to_string()).collect();
            assert_eq!(names, ["a.txt", "new/x.txt"]);
            assert!(r.conflicts().is_empty());
            l.p.apply("v1", &r, None, |_| unreachable!()).unwrap();
            assert_eq!(l.host("a.txt"), "host\n2\n3\n4\n5\n6\n7\nvm\n");
            assert_eq!(l.host(".env"), "KEY=host");

            // Applying again finds nothing, and the host's own line is not undone.
            let r = l.review();
            assert_eq!(r.changes(), []);
            assert_eq!(l.p.apply("v1", &r, None, |_| unreachable!()).unwrap(), []);

            // The same line on both sides is asked about.
            put(&l.vm, "b.txt", "vm\n");
            put(&l.p.folder, "b.txt", "host\n");
            let r = l.review();
            assert_eq!(r.conflicts().len(), 1);
            assert_eq!(r.changes(), []);
            l.p.apply("v1", &r, None, |_| Pick::Ours).unwrap();
            assert_eq!(l.host("b.txt"), "host\n");
            // Answered once, not asked again.
            assert!(l.review().conflicts().is_empty());
        });
    }

    #[test]
    fn undo_takes_back_one_apply_after_another() {
        both("undo", |l| {
            assert!(l.p.undo().unwrap().is_none());
            put(&l.vm, "b.txt", "one\n");
            l.p.apply("v1", &l.review(), None, |_| Pick::Ours).unwrap();
            put(&l.vm, "b.txt", "two\n");
            std::fs::remove_file(l.vm.join("a.txt")).unwrap();
            l.p.apply("v1", &l.review(), None, |_| Pick::Ours).unwrap();
            assert!(!l.p.folder.join("a.txt").exists());

            let u = l.p.undo().unwrap().unwrap();
            assert_eq!((u.vm.as_str(), u.paths.len()), ("v1", 2));
            assert_eq!(l.host("b.txt"), "one\n");
            assert!(l.host("a.txt").starts_with("1\n"));
            // The changes are there to be applied again.
            assert_eq!(l.review().changes().len(), 2);
            l.p.undo().unwrap().unwrap();
            assert_eq!(l.host("b.txt"), "b\n");
            assert!(l.p.undo().unwrap().is_none());

            // Edited since: refused, nothing changed, and still possible after going back.
            l.p.apply("v1", &l.review(), None, |_| Pick::Ours).unwrap();
            put(&l.p.folder, "b.txt", "mine\n");
            assert!(matches!(l.p.undo(), Err(WriteError::Changed(_))));
            assert!(!l.p.folder.join("a.txt").exists());
            put(&l.p.folder, "b.txt", "two\n");
            l.p.undo().unwrap().unwrap();
            assert_eq!(l.host("b.txt"), "b\n");
        });
    }

    #[test]
    fn a_hostile_vm_gets_nothing_past_the_review() {
        both("hostile", |l| {
            put(&l.vm, ".env", "KEY=vm");
            put(&l.vm, "id_rsa", "-----BEGIN OPENSSH PRIVATE KEY-----");
            put(&l.vm, ".envrc.md", "fine");
            put(&l.vm, ".vscode/tasks.json", "{}");
            symlink("/etc/passwd", l.vm.join("abs")).unwrap();
            symlink("../../.ssh/config", l.vm.join("up")).unwrap();
            symlink("a.txt", l.vm.join("ok")).unwrap();
            std::fs::remove_file(l.vm.join("b.txt")).unwrap();
            symlink("/etc", l.vm.join("b.txt")).unwrap();
            // git would refuse to make some of these from files, so the tree is written raw.
            let tree = l.tree();
            let evil = l.p.store.put_blob(b"evil").unwrap();
            let mut raw =
                l.p.store
                    .git()
                    .args(["ls-tree", "-z", &tree])
                    .output()
                    .unwrap()
                    .stdout;
            for (mode, name) in [
                ("100644", ".."),
                ("100644", ".git"),
                ("100644", ".GIT"),
                ("100644", "git~1"),
                ("100644", "ok.txt"),
            ] {
                raw.extend(format!("{mode} blob {evil}\t{name}\0").bytes());
            }
            raw.extend(format!("160000 commit {}\tsub\0", "1".repeat(40)).bytes());
            raw.extend(format!("040000 tree {tree}\tok2\0").bytes());
            raw.extend(format!("040000 tree {tree}\ta.txt\0").bytes());
            let mut c = l.p.store.git();
            c.args(["mktree", "-z", "--missing"])
                .stdin(std::process::Stdio::piped())
                .stdout(std::process::Stdio::piped());
            let mut c = c.spawn().unwrap();
            use std::io::Write;
            c.stdin.take().unwrap().write_all(&raw).unwrap();
            let o = c.wait_with_output().unwrap();
            assert!(o.status.success());
            let tree = String::from_utf8(o.stdout).unwrap().trim().to_string();

            let r = l.p.review("v1", &tree).unwrap();
            let held = |p: &str| r.incoming.held.iter().find(|h| h.path == p).map(|h| h.why);
            for (p, why) in [
                (".env", HeldWhy::Secret),
                ("id_rsa", HeldWhy::Secret),
                ("abs", HeldWhy::Link),
                ("up", HeldWhy::Link),
                ("b.txt", HeldWhy::Link),
                ("..", HeldWhy::Name),
                (".git", HeldWhy::Name),
                (".GIT", HeldWhy::Name),
                ("git~1", HeldWhy::Name),
                ("sub", HeldWhy::Name),
            ] {
                assert_eq!(held(p), Some(why), "{p}: {:?}", r.incoming.held);
            }
            let tasks = r
                .changes()
                .into_iter()
                .find(|c| c.path == rel(".vscode/tasks.json"));
            assert!(tasks.unwrap().runs.is_some());
            let git_before = std::fs::read(l.p.folder.join(".git/config")).ok();
            l.p.apply("v1", &r, None, |_| Pick::Theirs).unwrap();
            assert_eq!(l.host(".env"), "KEY=host");
            assert_eq!(l.host("b.txt"), "b\n");
            assert_eq!(l.host("ok.txt"), "evil");
            assert!(!l.p.folder.join("abs").is_symlink());
            assert_eq!(
                std::fs::read(l.p.folder.join(".git/config")).ok(),
                git_before
            );
            let mut top: Vec<_> = std::fs::read_dir(&l.top)
                .unwrap()
                .map(|e| e.unwrap().file_name().into_string().unwrap())
                .collect();
            top.sort();
            assert_eq!(top, ["host", "store.git", "vm", "vm-store.git"]);
        });
    }

    #[test]
    fn a_vm_cannot_make_up_a_repository() {
        both("madeup", |l| {
            let other = l.top.join("other");
            crate::git(&l.top)
                .args(["init", "-q", "other"])
                .status()
                .unwrap();
            let ran = l.top.join("ran");
            let config = format!(
                "[core]\nrepositoryformatversion = 0\nworktree = {}\nfsmonitor = \"touch {}; false\"\n",
                l.p.folder.join("docs").display(),
                ran.display()
            );
            let fake = |at: &str| {
                put(&l.vm, &format!("{at}HEAD"), "ref: refs/heads/main\n");
                put(&l.vm, &format!("{at}config"), &config);
                put(&l.vm, &format!("{at}objects/x"), "");
                put(&l.vm, &format!("{at}refs/x"), "");
            };
            fake("docs/");
            fake("");
            put(&l.vm, "docs/readme", "fine");
            // Through a link of its own, out of the project: never.
            symlink(".", l.vm.join("s")).unwrap();
            symlink("s/s/../../other/.git", l.vm.join("objects2")).unwrap();
            let r = l.review();
            let held = |w| r.incoming.held.iter().filter(|h| h.why == w).count();
            assert_eq!((held(HeldWhy::Repository), held(HeldWhy::Link)), (8, 1));
            l.p.apply("v1", &r, None, |_| Pick::Theirs).unwrap();
            assert_eq!(l.host("docs/readme"), "fine");
            assert!(!l.p.folder.join("docs/HEAD").exists());
            // Also not in two steps.
            std::fs::remove_file(l.vm.join("docs/HEAD")).unwrap();
            let r = l.review();
            l.p.apply("v1", &r, None, |_| Pick::Theirs).unwrap();
            assert!(l.p.folder.join("docs/objects/x").exists());
            fake("docs/");
            let r = l.review();
            assert!(r.incoming.held.iter().any(|h| h.path == "docs/HEAD"));
            l.p.apply("v1", &r, None, |_| Pick::Theirs).unwrap();
            // As the user's own git would run there, without any of pocket's settings.
            let _ = std::process::Command::new("git")
                .arg("status")
                .current_dir(l.p.folder.join("docs"))
                .output();
            assert!(!ran.exists());
            assert_eq!(crate::own_git_dir(&l.p.folder).is_some(), l.p.is_git);
            drop(other);
        });
    }

    #[test]
    fn a_made_up_repository_already_there_is_not_believed() {
        let l = lab("believed", false);
        let other = l.top.join("other");
        std::fs::create_dir(&other).unwrap();
        crate::git(&other).args(["init", "-q"]).status().unwrap();
        for (f, t) in [
            ("HEAD", "ref: refs/heads/main\n"),
            ("commondir", "../other/.git\n"),
        ] {
            put(&l.p.folder, f, t);
        }
        put(
            &l.p.folder,
            "config",
            &format!("[core]\nworktree = {}\n", l.p.folder.display()),
        );
        assert!(crate::own_git_dir(&l.p.folder).is_none());
        assert!(crate::repo_info(&l.p.folder).is_err());
        // An empty `.git` makes git look at the folder itself.
        std::fs::create_dir(l.p.folder.join(".git")).unwrap();
        assert!(crate::own_git_dir(&l.p.folder).is_none());
    }

    #[test]
    fn ignored_files_empty_folders_and_git_links_stay_on_the_host() {
        both("local-only", |l| {
            put(&l.p.folder, ".gitignore", "local.yml\n");
            put(&l.p.folder, "local.yml", "mine");
            put(&l.vm, "local.yml", "guest");
            std::fs::create_dir(l.p.folder.join("logs")).unwrap();
            put(&l.vm, "logs", "file");
            put(&l.vm, "b.txt", "other change");
            symlink(".git/hooks", l.vm.join("samples")).unwrap();
            let r = l.review();
            l.p.apply("v1", &r, None, |_| Pick::Ours).unwrap();
            assert_eq!(l.host("b.txt"), "other change");
            assert!(l.p.folder.join("logs").is_dir());
            assert!(!l.p.folder.join("samples").is_symlink());
            assert_eq!(l.host("local.yml"), "mine");
            assert!(
                !l.p.changes_in_vm(&l.review())
                    .iter()
                    .any(|c| c.path.to_string() == "local.yml")
            );
        });
    }
    #[test]
    fn something_ignored_in_the_way_holds_up_only_itself() {
        both("way", |l| {
            put(&l.p.folder, ".gitignore", "*.log\nlocal.yml\n");
            put(&l.p.folder, "config/a.yml", "a");
            put(&l.p.folder, "config/local.yml", "mine");
            put(&l.p.folder, "own.log", "mine");
            put(&l.p.folder, "plain/a", "a");
            let (f, _) = l.p.ours(&Files::new(), &Files::new()).unwrap();
            l.p.agree("v1", &f).unwrap();
            put(&l.vm, ".gitignore", "*.log\nlocal.yml\n");
            // Folders become files, a file becomes a folder.
            put(&l.vm, "config", "now a file");
            put(&l.vm, "plain", "now a file");
            put(&l.vm, "own.log.d/x", "x");
            let r = l.review();
            let held: Vec<_> = r
                .incoming
                .held
                .iter()
                .map(|h| (h.path.as_str(), h.why))
                .collect();
            assert_eq!(held, [("config", HeldWhy::InTheWay)]);
            l.p.apply("v1", &r, None, |_| Pick::Theirs).unwrap();
            assert_eq!(l.host("config/a.yml"), "a");
            assert_eq!(l.host("config/local.yml"), "mine");
            assert_eq!(l.host("plain"), "now a file");
            assert_eq!(l.host("own.log.d/x"), "x");
        });
    }

    #[test]
    fn build_output_of_a_plain_folder_is_named_and_can_be_taken_in() {
        let l = lab("build", false);
        put(&l.p.folder, "src/target/arm.c", "int x;");
        put(&l.p.folder, "node_modules/a/b.js", "x");
        put(&l.p.folder, "venv", "a file");
        let ours = || {
            let (f, left) = l.p.ours(&Files::new(), &Files::new()).unwrap();
            let build = left
                .iter()
                .filter(|l| l.why == crate::store::Skipped::Build);
            (f, build.map(LeftOut::name).collect::<BTreeSet<_>>())
        };
        let (f, left) = ours();
        assert_eq!(
            left,
            BTreeSet::from(["node_modules/".into(), "src/target/".into()])
        );
        assert!(f.contains_key(&rel("venv")) && !f.contains_key(&rel("src/target/arm.c")));
        put(&l.p.folder, ".gitignore", "!src/target/\n");
        let (f, left) = ours();
        assert!(f.contains_key(&rel("src/target/arm.c")));
        assert_eq!(left, BTreeSet::from(["node_modules/".into()]));
    }

    #[test]
    fn a_folder_that_cannot_be_entered_is_not_a_deletion() {
        use std::os::unix::fs::PermissionsExt;
        // SAFETY: no arguments.
        if unsafe { libc::geteuid() } == 0 {
            eprintln!("root can read everything");
            return;
        }
        both("locked", |l| {
            put(&l.p.folder, "d/x", "x");
            let (f, _) = l.p.ours(&Files::new(), &Files::new()).unwrap();
            let chmod = |m| {
                let to = std::fs::Permissions::from_mode(m);
                std::fs::set_permissions(l.p.folder.join("d"), to).unwrap();
            };
            chmod(0o000);
            let (g, left) = l.p.ours(&f, &Files::new()).unwrap();
            chmod(0o755);
            assert_eq!(f, g);
            assert!(left.iter().any(|l| l.name() == "d/x"));
        });
    }

    #[test]
    fn interrupted_commit_move_repairs_only_the_original_index() {
        let l = lab("index-recovery", true);
        let g = |args: &[&str]| crate::text(&l.p.folder, args).unwrap();
        g(&["config", "user.name", "Host"]);
        g(&["config", "user.email", "host@localhost"]);
        g(&["add", "a.txt"]);
        g(&["commit", "-qm", "old"]);
        let old = g(&["rev-parse", "HEAD"]);
        g(&["add", "b.txt"]);
        g(&["commit", "-qm", "new"]);
        let m = Moved {
            old: Some(old.clone()),
            new: g(&["rev-parse", "HEAD"]),
            vm_base: None,
        };
        let marker = l.p.store.dir().join("moving.json");
        g(&["read-tree", &old]);
        write_file(&marker, &(&m, false)).unwrap();
        l.p.recover().unwrap();
        assert!(g(&["diff", "--cached", "--name-only"]).is_empty());
        put(&l.p.folder, "a.txt", "later");
        g(&["add", "a.txt"]);
        write_file(&marker, &(&m, false)).unwrap();
        l.p.recover().unwrap();
        assert_eq!(g(&["diff", "--cached", "--name-only"]), "a.txt");
    }

    #[test]
    fn commits_and_files_move_together_or_not_at_all() {
        let l = lab("together", true);
        let g = |args: &[&str]| crate::text(&l.p.folder, args).unwrap();
        g(&["config", "user.name", "Host"]);
        g(&["config", "user.email", "host@localhost"]);
        g(&["add", "a.txt", "b.txt"]);
        g(&["commit", "-qm", "first"]);
        let old = g(&["rev-parse", "HEAD"]);
        g(&["commit", "-q", "--allow-empty", "-m", "vm"]);
        let new = g(&["rev-parse", "HEAD"]);
        g(&["reset", "-q", &old]);
        let m = Moved {
            old: Some(old.clone()),
            new: new.clone(),
            vm_base: None,
        };
        let head = || g(&["rev-parse", "HEAD"]);
        put(&l.vm, "b.txt", "vm\n");
        // Another git program is at work.
        let lock = l.p.folder.join(".git/index.lock");
        std::fs::write(&lock, "").unwrap();
        assert!(
            l.p.apply("v1", &l.review(), Some(&m), |_| Pick::Ours)
                .is_err()
        );
        assert_eq!((head(), l.host("b.txt")), (old.clone(), "b\n".into()));
        assert!(l.p.undo().unwrap().is_none());
        std::fs::remove_file(&lock).unwrap();
        l.p.apply("v1", &l.review(), Some(&m), |_| Pick::Ours)
            .unwrap();
        assert_eq!((head(), l.host("b.txt")), (new.clone(), "vm\n".into()));
        std::fs::write(&lock, "").unwrap();
        assert!(l.p.undo().is_err());
        assert_eq!((head(), l.host("b.txt")), (new, "vm\n".into()));
        std::fs::remove_file(&lock).unwrap();
        l.p.undo().unwrap().unwrap();
        assert_eq!((head(), l.host("b.txt")), (old, "b\n".into()));
    }

    #[test]
    fn files_the_vm_does_not_know_about_are_never_overwritten() {
        both("unknown", |l| {
            put(&l.p.folder, ".gitignore", "*.log\n");
            put(&l.p.folder, "own.log", "host's");
            put(&l.vm, "own.log", "vm's");
            let r = l.review();
            assert!(
                r.incoming
                    .held
                    .iter()
                    .any(|h| h.path == "own.log" && h.why == HeldWhy::InTheWay)
            );
            l.p.apply("v1", &r, None, |_| Pick::Theirs).unwrap();
            assert_eq!(l.host("own.log"), "host's");
            // Also with a name that is not printed as it is.
            let odd = "\x1b[2J.pem";
            put(&l.p.folder, odd, "-----BEGIN PRIVATE KEY-----");
            put(&l.vm, odd, "harmless");
            let r = l.review();
            assert!(r.incoming.held.iter().any(|h| h.path == "\\u{1b}[2J.pem"));
            l.p.apply("v1", &r, None, |_| Pick::Theirs).unwrap();
            assert!(l.host(odd).contains("PRIVATE"));
            // Another repository inside the project is not the VM's to change.
            if l.p.is_git {
                put(&l.p.folder, "inner/f", "1");
                std::fs::create_dir(l.p.folder.join("inner/.git")).unwrap();
                std::process::Command::new("git")
                    .args(["init", "-q"])
                    .arg(l.p.folder.join("inner"))
                    .status()
                    .unwrap();
                put(&l.vm, "inner/f", "2");
                let r = l.review();
                assert!(r.incoming.held.iter().any(|h| h.why == HeldWhy::Here));
                l.p.apply("v1", &r, None, |_| Pick::Theirs).unwrap();
                assert_eq!(l.host("inner/f"), "1");
            }
        });
    }

    #[test]
    fn host_edits_reach_the_vm_and_its_own_work_stays() {
        both("sync", |l| {
            put(&l.p.folder, "a.txt", "host\n2\n3\n4\n5\n6\n7\n8\n");
            put(&l.p.folder, "b.txt", "host\n");
            put(&l.p.folder, "new.txt", "new\n");
            put(&l.vm, "a.txt", "1\n2\n3\n4\n5\n6\n7\nvm\n");
            put(&l.vm, "b.txt", "vm\n");
            put(&l.vm, "own.txt", "own\n");
            put(&l.vm, ".env", "KEY=vm");
            let tree = l.tree();
            let r = l.p.review("v1", &tree).unwrap();
            let paths = |v: &[Changed]| v.iter().map(|c| c.path.to_string()).collect::<Vec<_>>();
            assert_eq!(paths(&l.p.changes_in_vm(&r)), ["a.txt", "new.txt"]);
            assert_eq!(r.conflicts().len(), 1);
            for (pick, b) in [(Pick::Theirs, "vm\n"), (Pick::Ours, "host\n")] {
                let (c, _) = l.p.for_vm(&r, &tree, |_| pick).unwrap();
                let f = l.p.store.list(&c).unwrap().files;
                let text = |p: &str| {
                    let b = l.p.store.blobs().unwrap().read(&f[&rel(p)].oid).unwrap();
                    String::from_utf8(b).unwrap()
                };
                assert_eq!(text("a.txt"), "host\n2\n3\n4\n5\n6\n7\nvm\n");
                assert_eq!(
                    (text("b.txt").as_str(), text("new.txt").as_str()),
                    (b, "new\n")
                );
                assert_eq!(
                    (text("own.txt").as_str(), text(".env").as_str()),
                    ("own\n", "KEY=vm")
                );
            }
        });
    }

    #[test]
    fn an_ignored_secret_is_named_and_can_be_included() {
        both("ignored", |l| {
            put(&l.p.folder, ".gitignore", "*.local\n.env\nlogs/\n");
            put(&l.p.folder, ".env.local", "KEY=2");
            put(&l.p.folder, "note.local", "x");
            put(&l.p.folder, "logs/a.key", "x");
            let ours = |p: &Project| p.ours(&Files::new(), &Files::new()).unwrap();
            let names = |l: &[LeftOut]| l.iter().map(LeftOut::name).collect::<BTreeSet<_>>();
            let (_, left) = ours(&l.p);
            assert_eq!(
                names(&left),
                BTreeSet::from([".env".into(), ".env.local".into()])
            );
            let mut p = Project {
                store: Store::open(l.p.store.dir()).unwrap(),
                folder: l.p.folder.clone(),
                is_git: l.p.is_git,
                include: BTreeSet::new(),
            };
            p.include.insert(rel(".env"));
            let (files, left) = ours(&p);
            assert!(files.contains_key(&rel(".env")));
            assert_eq!(names(&left), BTreeSet::from([".env.local".into()]));
        });
    }

    #[test]
    fn a_secret_comes_along_once_it_is_included() {
        both("include", |l| {
            put(&l.vm, ".env", "KEY=vm");
            assert_eq!(l.review().incoming.held.len(), 1);
            // The way of the command: include it, and what the host has becomes agreed.
            let mut p = Project {
                store: Store::open(l.p.store.dir()).unwrap(),
                folder: l.p.folder.clone(),
                is_git: l.p.is_git,
                include: [rel(".env")].into(),
            };
            let (f, left) = p.ours(&Files::new(), &Files::new()).unwrap();
            assert!(left.is_empty());
            p.agree("v1", &f).unwrap();
            let r = p.review("v1", &l.tree()).unwrap();
            assert_eq!(r.changes()[0].path, rel(".env"));
            assert_eq!(r.changes()[0].new.as_ref().unwrap().kind, Kind::File);
            p.apply("v1", &r, None, |_| Pick::Ours).unwrap();
            assert_eq!(l.host(".env"), "KEY=vm");
            p.include.clear();
        });
    }
}
