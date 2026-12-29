//! The private store of one project folder: a bare git repository in pocket's own data that
//! neither the project nor a VM can write. Contents are kept byte for byte: no filters, no
//! line-ending changes, no hooks and none of the user's git config.

use std::collections::{BTreeMap, BTreeSet};
use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};

use crate::GitError;
use crate::files::{Files, Kind, Listing, RelPath, parse_ls_tree};
use crate::merge::{Renames, Text};
use crate::rules::{self, Secret};

const ATTRIBUTES: &str = "* -text -filter -ident -working-tree-encoding !eol !merge !diff !export-subst !export-ignore\n";
/// Secrets are short; a key further into a file than this is not looked for.
const SECRET_SCAN: u64 = 1 << 20;
/// Repositories inside a plain folder, inside each other.
const MAX_NESTING: usize = 8;

const CONFIG: &[&str] = &[
    "core.hooksPath=/dev/null",
    "core.fsmonitor=false",
    "core.untrackedCache=false",
    "core.excludesFile=/dev/null",
    "core.quotePath=false",
    "core.symlinks=true",
    "core.fileMode=true",
    "core.autocrlf=false",
    "core.safecrlf=false",
    "core.looseCompression=1",
    "core.fsyncMethod=batch",
    "gc.auto=0",
    "maintenance.auto=false",
    "protocol.allow=never",
    "user.name=pocket",
    "user.email=pocket@localhost",
];

pub struct Store {
    dir: PathBuf,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Skipped {
    Secret,
    /// A repository inside a git folder (submodule or not).
    Repository,
    Unreadable,
    /// Socket, pipe or device.
    Special,
    /// A name that is not safe to use on the other side.
    Name,
    /// A folder of a plain project named like build output.
    Build,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LeftOut {
    /// As on the disk; a repository ends in `/`. Print it with [`LeftOut::name`].
    pub raw: Vec<u8>,
    pub why: Skipped,
}

impl LeftOut {
    pub fn name(&self) -> String {
        crate::files::printable(&self.raw)
    }

    pub fn path(&self) -> Option<RelPath> {
        RelPath::new(self.raw.strip_suffix(b"/").unwrap_or(&self.raw))
    }
}

#[derive(Debug, Default)]
pub struct Snapshot {
    pub files: Files,
    pub left_out: Vec<LeftOut>,
}

/// What a folder holds, before anything is copied.
#[derive(Debug, Default)]
pub struct Scan {
    pub paths: BTreeSet<RelPath>,
    pub left_out: Vec<LeftOut>,
    pub bytes: u64,
}

fn failed(what: &str, o: &std::process::Output) -> GitError {
    GitError::Failed {
        args: what.into(),
        msg: String::from_utf8_lossy(&o.stderr).trim().to_string(),
    }
}

fn broken(what: &str, msg: impl Into<String>) -> GitError {
    GitError::Failed {
        args: what.into(),
        msg: msg.into(),
    }
}

fn valid_id(s: &str) -> bool {
    matches!(s.len(), 40 | 64) && s.bytes().all(|b| b.is_ascii_hexdigit())
}

impl Store {
    pub fn open(dir: &Path) -> Result<Store, GitError> {
        let s = Store {
            dir: dir.to_path_buf(),
        };
        if !dir.join("HEAD").exists() {
            std::fs::create_dir_all(dir)?;
            let o = s
                .git()
                .args([
                    "init",
                    "-q",
                    "--bare",
                    "--template=",
                    "--object-format=sha1",
                ])
                .args(["--initial-branch=none"])
                .output()?;
            if !o.status.success() {
                return Err(failed("init", &o));
            }
        }
        std::fs::create_dir_all(dir.join("info"))?;
        std::fs::write(dir.join("info/attributes"), ATTRIBUTES)?;
        // Weaker than any `.gitignore`, so a project can take such a folder in.
        let build: Vec<String> = rules::BUILD_OUTPUT
            .iter()
            .map(|n| format!("{n}/\n"))
            .collect();
        std::fs::write(dir.join("info/exclude"), build.concat())?;
        Ok(s)
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// git on the store. The environment is cleared so that no `GIT_*` of the caller applies.
    pub fn git(&self) -> Command {
        let mut c = crate::command("git");
        c.env_clear()
            .env("PATH", std::env::var_os("PATH").unwrap_or_default())
            .env("HOME", &self.dir)
            .env("LC_ALL", "C")
            .env("GIT_DIR", &self.dir)
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_ATTR_NOSYSTEM", "1")
            .env("GIT_TERMINAL_PROMPT", "0")
            .env("GIT_LITERAL_PATHSPECS", "1")
            .current_dir(&self.dir)
            .stdin(Stdio::null());
        for kv in CONFIG {
            c.args(["-c", kv]);
        }
        c
    }

    fn out(&self, what: &str, c: &mut Command) -> Result<Vec<u8>, GitError> {
        let o = c.output()?;
        if !o.status.success() {
            return Err(failed(what, &o));
        }
        Ok(o.stdout)
    }

    fn id(&self, what: &str, c: &mut Command) -> Result<String, GitError> {
        let out = self.out(what, c)?;
        let id = String::from_utf8_lossy(&out).trim().to_string();
        if !valid_id(&id) {
            return Err(broken(what, "no object id in the answer"));
        }
        Ok(id)
    }

    /// Runs `c` with `input` on stdin.
    fn feed(&self, what: &str, c: &mut Command, input: &[u8]) -> Result<Vec<u8>, GitError> {
        let mut child = c
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;
        let mut stdin = child.stdin.take().unwrap();
        let o = std::thread::scope(|s| {
            s.spawn(move || {
                // A failure shows in the exit status, with git's own message.
                let _ = stdin.write_all(input);
            });
            child.wait_with_output()
        })?;
        if !o.status.success() {
            return Err(failed(what, &o));
        }
        Ok(o.stdout)
    }

    pub fn list(&self, tree: &str) -> Result<Listing, GitError> {
        let mut c = self.git();
        c.args([
            "ls-tree",
            "-r",
            "-z",
            "--full-tree",
            "--end-of-options",
            tree,
        ]);
        const MAX_LIST: u64 = 128 << 20;
        let mut child = c.stdout(Stdio::piped()).stderr(Stdio::null()).spawn()?;
        let mut bytes = Vec::new();
        let result = child
            .stdout
            .take()
            .unwrap()
            .take(MAX_LIST + 1)
            .read_to_end(&mut bytes);
        if result.is_err() || bytes.len() as u64 > MAX_LIST {
            let _ = child.kill();
            let _ = child.wait();
            result?;
            return Err(broken("ls-tree", "project file list exceeds 128 MiB"));
        }
        if !child.wait()?.success() {
            return Err(broken("ls-tree", "cannot read the project tree"));
        }
        parse_ls_tree(&bytes)
    }

    pub fn write_tree(&self, files: &Files) -> Result<String, GitError> {
        let index = Temp::new(&self.dir, "tree-index")?;
        let mut lines = vec![];
        for (p, e) in files {
            write!(lines, "{} {}\t", e.kind.mode(), e.oid)?;
            lines.extend_from_slice(p.bytes());
            lines.push(0);
        }
        let mut c = self.git();
        c.env("GIT_INDEX_FILE", &index.0)
            .args(["update-index", "-z", "--index-info"]);
        self.feed("update-index", &mut c, &lines)?;
        self.id(
            "write-tree",
            self.git().env("GIT_INDEX_FILE", &index.0).arg("write-tree"),
        )
    }

    /// A commit of ours around `tree`; dates are fixed so equal states have equal ids.
    pub fn commit(&self, tree: &str, parent: Option<&str>) -> Result<String, GitError> {
        let mut c = self.git();
        c.env("GIT_AUTHOR_DATE", "@0 +0000")
            .env("GIT_COMMITTER_DATE", "@0 +0000")
            .args(["commit-tree", "-m", "pocket", tree]);
        if let Some(p) = parent {
            c.args(["-p", p]);
        }
        self.id("commit-tree", &mut c)
    }

    pub fn set_ref(&self, name: &str, id: &str) -> Result<(), GitError> {
        let mut c = self.git();
        c.args(["update-ref", "--end-of-options", name, id]);
        self.out("update-ref", &mut c).map(drop)
    }

    pub fn get_ref(&self, name: &str) -> Result<Option<String>, GitError> {
        let o = self
            .git()
            .args(["rev-parse", "--verify", "-q", "--end-of-options", name])
            .output()?;
        let id = String::from_utf8_lossy(&o.stdout).trim().to_string();
        Ok((o.status.success() && valid_id(&id)).then_some(id))
    }

    pub fn delete_ref(&self, name: &str) -> Result<(), GitError> {
        let mut c = self.git();
        c.args(["update-ref", "-d", "--end-of-options", name]);
        self.out("update-ref", &mut c).map(drop)
    }

    /// Removes every object that no ref leads to.
    pub fn prune(&self) -> Result<(), GitError> {
        // It names objects too, but only speeds up the next snapshot.
        let _ = std::fs::remove_file(self.dir.join("folder-index"));
        self.out("repack", self.git().args(["repack", "-a", "-d", "-q"]))?;
        self.out("prune", self.git().args(["prune", "--expire=now"]))?;
        Ok(())
    }

    pub fn put_blob(&self, data: &[u8]) -> Result<String, GitError> {
        let mut c = self.git();
        c.args(["hash-object", "-w", "--no-filters", "--stdin"]);
        let out = self.feed("hash-object", &mut c, data)?;
        let id = String::from_utf8_lossy(&out).trim().to_string();
        if valid_id(&id) {
            Ok(id)
        } else {
            Err(broken("hash-object", "no object id in the answer"))
        }
    }

    /// Writes a pack with everything `commit` needs to `out`, without what `have` holds.
    pub fn pack(
        &self,
        commit: &str,
        have: Option<&str>,
        out: std::fs::File,
    ) -> Result<(), GitError> {
        let mut c = self.git();
        c.args(["pack-objects", "--revs", "--stdout", "-q"])
            .args(["--delta-base-offset", "--window=0"])
            .stdin(Stdio::piped())
            .stdout(out)
            .stderr(Stdio::piped());
        let mut child = c.spawn()?;
        let mut revs = format!("{commit}\n");
        if let Some(h) = have {
            revs.push_str(&format!("^{h}\n"));
        }
        // Short enough for the pipe, so git cannot block on its output first.
        child.stdin.take().unwrap().write_all(revs.as_bytes())?;
        let o = child.wait_with_output()?;
        if !o.status.success() {
            return Err(failed("pack-objects", &o));
        }
        Ok(())
    }

    /// Writes the files of `tree` to `out` as a tar archive.
    pub fn archive(&self, tree: &str, out: std::fs::File) -> Result<(), GitError> {
        let mut c = self.git();
        c.args(["-c", "tar.umask=0022", "archive", "--format=tar", tree])
            .stdout(out)
            .stderr(Stdio::piped());
        let o = c.spawn()?.wait_with_output()?;
        if !o.status.success() {
            return Err(failed("archive", &o));
        }
        Ok(())
    }

    /// Adds the objects of a pack read from `input`.
    pub fn unpack(&self, input: Stdio) -> Result<(), GitError> {
        let mut c = self.git();
        c.args(["index-pack", "--stdin", "--fix-thin"]).stdin(input);
        self.out("index-pack", &mut c).map(drop)
    }

    /// Fetches `from` of a VM's store as `to`, through `bridge`, a command that speaks
    /// git-upload-pack to the VM. Every object is checked.
    pub fn fetch(&self, bridge: &[&str], from: &str, to: &str) -> Result<String, GitError> {
        let mut c = self.git();
        c.args(crate::FETCH_HARDEN)
            .args(["fetch", "--quiet", "--no-tags", "--no-write-fetch-head"])
            .args([
                "--no-recurse-submodules",
                "--no-auto-maintenance",
                "--refmap=",
            ])
            .arg(crate::ext_url(bridge))
            .arg(format!("+{from}:{to}"));
        let o = crate::fetch_output(&mut c, crate::FETCH_LIMIT)?;
        if !o.status.success() {
            return Err(failed("fetch from the VM", &o));
        }
        self.get_ref(to)?
            .ok_or_else(|| broken("fetch from the VM", "nothing arrived"))
    }

    pub fn blobs(&self) -> Result<Blobs, GitError> {
        Blobs::of(self.git())
    }

    /// Merges two versions of a file by lines and stores the result.
    pub fn merge_text(
        &self,
        base: Option<&str>,
        ours: &str,
        theirs: &str,
    ) -> Result<Text, GitError> {
        let mut blobs = self.blobs()?;
        let mut files = vec![];
        for id in [Some(ours), base, Some(theirs)] {
            let t = Temp::new(&self.dir, "merge")?;
            let data = id.map(|i| blobs.read(i)).transpose()?.unwrap_or_default();
            std::fs::write(&t.0, data)?;
            files.push(t);
        }
        let run = |favor: Option<&str>| {
            self.git()
                .args(["merge-file", "-p", "-q"])
                .args(favor)
                .args(["-L", "yours", "-L", "before", "-L", "from the VM"])
                .args(files.iter().map(|t| &t.0))
                .output()
        };
        let one = |favor| -> Result<String, GitError> {
            let o = run(Some(favor))?;
            if !o.status.success() {
                return Err(GitError::Failed {
                    args: format!("merge-file {favor}"),
                    msg: String::from_utf8_lossy(&o.stderr).trim().to_string(),
                });
            }
            self.put_blob(&o.stdout)
        };
        let o = run(None)?;
        // The exit status is the number of conflicts, at most 127; 255 is an error, which
        // for readable files means "binary".
        match o.status.code() {
            Some(0) => Ok(Text::Clean(self.put_blob(&o.stdout)?)),
            Some(1..=127) => Ok(Text::Marked {
                ours: one("--ours")?,
                theirs: one("--theirs")?,
                both: self.put_blob(&o.stdout)?,
            }),
            _ => Ok(Text::Impossible),
        }
    }

    /// Unified diff of two trees. No diff drivers, no colours.
    /// At most `max` bytes of the diff, and whether that is all of it.
    pub fn diff(&self, from: &str, to: &str, max: u64) -> Result<(Vec<u8>, bool), GitError> {
        let mut c = self.git();
        c.args([
            "diff-tree",
            "-r",
            "-p",
            "-M",
            "--no-ext-diff",
            "--no-textconv",
        ])
        .args(["--no-color", "--end-of-options", from, to]);
        let mut child = c.stdout(Stdio::piped()).stderr(Stdio::null()).spawn()?;
        let mut out = vec![];
        let read = child
            .stdout
            .take()
            .map(|s| s.take(max + 1).read_to_end(&mut out));
        let all = out.len() as u64 <= max;
        if !all {
            let _ = child.kill();
            out.truncate(max as usize);
        }
        let status = child.wait()?;
        read.transpose()?;
        if all && !status.success() {
            return Err(broken("diff-tree", status.to_string()));
        }
        Ok((out, all))
    }

    pub fn renames(&self, from: &str, to: &str) -> Result<Renames, GitError> {
        let mut c = self.git();
        c.args(["diff-tree", "-r", "-z", "--name-status", "-M50%", "-l2000"])
            .args([
                "--diff-filter=R",
                "--no-ext-diff",
                "--end-of-options",
                from,
                to,
            ]);
        let out = self.out("diff-tree", &mut c)?;
        let mut it = out.split(|b| *b == 0);
        let mut r = BTreeMap::new();
        while let (Some(status), Some(a), Some(b)) = (it.next(), it.next(), it.next()) {
            if !status.starts_with(b"R") {
                return Err(broken("diff-tree", "unexpected output"));
            }
            if let (Some(a), Some(b)) = (RelPath::new(a), RelPath::new(b)) {
                r.insert(a, b);
            }
        }
        Ok(r)
    }

    /// Lists the project files of `folder`. In a git folder the user's repository says which
    /// (tracked and untracked, not ignored); elsewhere the `.gitignore` files there and
    /// [`rules::BUILD_OUTPUT`] do. `known` paths stay listed while they exist, so that a new
    /// ignore rule does not look like a deletion.
    pub fn scan(
        &self,
        folder: &Path,
        is_git: bool,
        known: &Files,
        include: &BTreeSet<RelPath>,
    ) -> Result<Scan, GitError> {
        let mut found: Vec<Vec<u8>> = vec![];
        if is_git {
            found = crate::run(
                folder,
                &[
                    "ls-files",
                    "-z",
                    "--cached",
                    "--others",
                    "--exclude-standard",
                ],
            )?
            .split(|b| *b == 0)
            .map(<[u8]>::to_vec)
            .collect();
        } else {
            self.list_plain(folder, b"", 0, &mut found)?;
        }
        found.extend(known.keys().chain(include).map(|p| p.bytes().to_vec()));
        found.sort();
        found.dedup();

        let mut s = Scan::default();
        for raw in found.iter().filter(|p| !p.is_empty()) {
            let mut skip = |raw: &[u8], why| {
                s.left_out.push(LeftOut {
                    raw: raw.to_vec(),
                    why,
                });
            };
            if raw.ends_with(b"/") {
                skip(raw, Skipped::Repository);
                continue;
            }
            let Some(path) = RelPath::new(raw) else {
                skip(raw, Skipped::Name);
                continue;
            };
            let full = folder.join(path.as_path());
            let meta = match std::fs::symlink_metadata(&full) {
                Ok(m) => m,
                Err(e) => {
                    // Behind a folder that cannot be entered it is unknown, not gone.
                    if !matches!(
                        e.kind(),
                        std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
                    ) {
                        skip(raw, Skipped::Unreadable);
                    }
                    continue;
                }
            };
            if beyond_symlink(folder, &path) {
                continue;
            }
            let t = meta.file_type();
            if t.is_dir() {
                // A submodule, or a tracked file that became a folder (listed on its own).
                if full.join(".git").exists() {
                    skip(raw, Skipped::Repository);
                }
                continue;
            }
            if !t.is_file() && !t.is_symlink() {
                skip(raw, Skipped::Special);
                continue;
            }
            if t.is_file() {
                if !include.contains(&path) && is_secret(folder, &path) {
                    skip(raw, Skipped::Secret);
                    continue;
                }
                if std::fs::File::open(&full).is_err() {
                    skip(raw, Skipped::Unreadable);
                    continue;
                }
            }
            s.bytes += meta.len();
            s.paths.insert(path);
        }
        Ok(s)
    }

    /// What the ignore rules hide from [`Self::scan`] and the user should know about: secret
    /// files, and in a plain folder what is taken for build output. Folders ignored as a whole
    /// are not searched.
    pub fn ignored(
        &self,
        folder: &Path,
        is_git: bool,
        include: &BTreeSet<RelPath>,
    ) -> Result<Vec<LeftOut>, GitError> {
        const LIST: &[&str] = &[
            "ls-files",
            "-z",
            "--others",
            "--ignored",
            "--exclude-standard",
            "--directory",
        ];
        let out = if is_git {
            crate::run(folder, LIST)?
        } else {
            let mut c = self.git();
            c.env("GIT_WORK_TREE", folder)
                .env("GIT_INDEX_FILE", self.dir.join("no-index"))
                .current_dir(folder)
                .args(LIST);
            self.out("ls-files", &mut c)?
        };
        let why = |raw: &[u8]| {
            if let Some(dir) = raw.strip_suffix(b"/") {
                let name = RelPath::new(dir)?;
                let name = std::str::from_utf8(name.name()).ok()?.to_string();
                return (!is_git && rules::BUILD_OUTPUT.contains(&name.as_str()))
                    .then_some(Skipped::Build);
            }
            let p = RelPath::new(raw)?;
            (!include.contains(&p) && is_secret(folder, &p)).then_some(Skipped::Secret)
        };
        Ok(out
            .split(|b| *b == 0)
            .filter_map(|raw| {
                Some(LeftOut {
                    raw: raw.to_vec(),
                    why: why(raw)?,
                })
            })
            .collect())
    }

    fn list_plain(
        &self,
        folder: &Path,
        below: &[u8],
        depth: usize,
        found: &mut Vec<Vec<u8>>,
    ) -> Result<(), GitError> {
        let none = self.dir.join("no-index");
        let mut c = self.git();
        c.env("GIT_WORK_TREE", folder)
            .env("GIT_INDEX_FILE", &none)
            .current_dir(folder)
            .args(["ls-files", "-z", "--others", "--exclude-standard"]);
        for p in self.out("ls-files", &mut c)?.split(|b| *b == 0) {
            let path = [below, p].concat();
            if !p.ends_with(b"/") {
                found.push(path);
                continue;
            }
            let inner = folder.join(std::ffi::OsStr::from_bytes(&p[..p.len() - 1]));
            let real_dir = std::fs::symlink_metadata(&inner).is_ok_and(|m| m.is_dir());
            if real_dir && depth < MAX_NESTING {
                self.list_plain(&inner, &path, depth + 1, found)?;
            } else {
                found.push(path);
            }
        }
        Ok(())
    }

    /// Stores the contents of `scan`. The index is kept between calls, so unchanged files are
    /// not read again.
    pub fn snapshot(&self, folder: &Path, scan: Scan) -> Result<Snapshot, GitError> {
        let index = self.dir.join("folder-index");
        let base = || {
            let mut c = self.git();
            c.env("GIT_WORK_TREE", folder)
                .env("GIT_INDEX_FILE", &index)
                .current_dir(folder);
            c
        };
        let had = self.out("ls-files", base().args(["ls-files", "-z"]))?;
        let mut gone = vec![];
        for p in had.split(|b| *b == 0).filter(|p| !p.is_empty()) {
            if RelPath::new(p).is_none_or(|p| !scan.paths.contains(&p)) {
                gone.extend_from_slice(b"0 0000000000000000000000000000000000000000\t");
                gone.extend_from_slice(p);
                gone.push(0);
            }
        }
        if !gone.is_empty() {
            let mut c = base();
            c.args(["update-index", "-z", "--index-info"]);
            self.feed("update-index", &mut c, &gone)?;
        }
        let mut add = vec![];
        for p in &scan.paths {
            add.extend_from_slice(p.bytes());
            add.push(0);
        }
        let mut c = base();
        c.args([
            "update-index",
            "-z",
            "--add",
            "--remove",
            "--replace",
            "--stdin",
        ]);
        self.feed("reading the project files", &mut c, &add)?;
        let tree = self.id("write-tree", base().arg("write-tree"))?;
        Ok(Snapshot {
            files: self.list(&tree)?.files,
            left_out: scan.left_out,
        })
    }
}

fn beyond_symlink(folder: &Path, p: &RelPath) -> bool {
    p.parents()
        .any(|d| std::fs::symlink_metadata(folder.join(d.as_path())).is_ok_and(|m| m.is_symlink()))
}

/// Whether the file `path` of the project in `folder` holds a secret. A file that
/// cannot be read counts as one if its name says so.
pub fn is_secret(folder: &Path, path: &RelPath) -> bool {
    let full = folder.join(path.as_path());
    match rules::secret_in(folder, path) {
        Secret::No => false,
        Secret::Yes => true,
        Secret::IfContains(needles) => {
            let mut head = vec![];
            match std::fs::File::open(full) {
                Ok(f) => {
                    let _ = f.take(SECRET_SCAN).read_to_end(&mut head);
                    contains(&head, needles)
                }
                Err(_) => true,
            }
        }
    }
}

pub fn contains(data: &[u8], needles: &[&str]) -> bool {
    needles
        .iter()
        .any(|n| data.windows(n.len()).any(|w| w == n.as_bytes()))
}

/// A file in the store's directory that goes away with the value.
struct Temp(PathBuf);

impl Temp {
    fn new(dir: &Path, what: &str) -> Result<Temp, GitError> {
        use std::sync::atomic::{AtomicU64, Ordering};
        static N: AtomicU64 = AtomicU64::new(0);
        let n = N.fetch_add(1, Ordering::Relaxed);
        let p = dir.join(format!("tmp-{what}-{}-{n}", std::process::id()));
        let _ = std::fs::remove_file(&p);
        Ok(Temp(p))
    }
}

impl Drop for Temp {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
        let mut lock = self.0.clone().into_os_string().into_vec();
        lock.extend_from_slice(b".lock");
        let _ = std::fs::remove_file(PathBuf::from(std::ffi::OsString::from_vec(lock)));
    }
}

/// Reads blobs one after another through a single git process.
pub struct Blobs {
    child: Child,
    stdin: Option<ChildStdin>,
    stdout: BufReader<ChildStdout>,
}

impl Blobs {
    /// `git`: a git command on the repository to read from.
    pub(crate) fn of(mut git: Command) -> Result<Blobs, GitError> {
        let mut child = git
            .args(["cat-file", "--batch"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()?;
        Ok(Blobs {
            stdin: child.stdin.take(),
            stdout: BufReader::new(child.stdout.take().unwrap()),
            child,
        })
    }

    /// Copies the blob into `out` and returns its size.
    pub fn copy(&mut self, oid: &str, out: &mut dyn Write) -> Result<u64, GitError> {
        self.copy_limited(oid, out, u64::MAX)
    }

    fn copy_limited(
        &mut self,
        oid: &str,
        out: &mut dyn Write,
        limit: u64,
    ) -> Result<u64, GitError> {
        if !valid_id(oid) {
            return Err(broken("cat-file", "invalid object id"));
        }
        let stdin = self
            .stdin
            .as_mut()
            .ok_or_else(|| broken("cat-file", "closed"))?;
        stdin.write_all(format!("{oid}\n").as_bytes())?;
        stdin.flush()?;
        let mut head = String::new();
        self.stdout.read_line(&mut head)?;
        let size = head
            .trim_end()
            .strip_prefix(oid)
            .and_then(|r| r.strip_prefix(" blob "))
            .and_then(|n| n.parse::<u64>().ok())
            .ok_or_else(|| broken("cat-file", format!("{oid} is not a stored file")))?;
        if size > limit {
            return Err(broken("cat-file", "file too large to inspect in memory"));
        }
        let n = std::io::copy(&mut (&mut self.stdout).take(size), out)?;
        let mut nl = [0];
        self.stdout.read_exact(&mut nl)?;
        if n != size {
            return Err(broken("cat-file", "ended early"));
        }
        Ok(size)
    }

    pub fn read(&mut self, oid: &str) -> Result<Vec<u8>, GitError> {
        let mut v = vec![];
        self.copy_limited(oid, &mut v, 16 << 20)?;
        Ok(v)
    }
}

impl Drop for Blobs {
    fn drop(&mut self) {
        drop(self.stdin.take());
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// Entries of a VM's tree that hold secrets by the same rules as on the host. A link counts by
/// its name: what the user later writes to it would land in a file that is not one.
pub fn secrets_in(
    folder: &Path,
    files: &Files,
    blobs: &mut Blobs,
) -> Result<Vec<RelPath>, GitError> {
    let mut out = vec![];
    for (p, e) in files {
        let yes = match rules::secret_in(folder, p) {
            Secret::No => false,
            Secret::Yes => true,
            Secret::IfContains(_) if e.kind == Kind::Symlink => false,
            Secret::IfContains(n) => contains(&blobs.read(&e.oid)?, n),
        };
        if yes {
            out.push(p.clone());
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::{PermissionsExt, symlink};

    use super::*;
    use crate::merge::{Pick, merge, resolve};

    #[derive(Debug, Clone, Copy, PartialEq)]
    enum Of {
        Plain,
        Git,
        Worktree,
    }

    struct Lab {
        top: PathBuf,
        folder: PathBuf,
        store: Store,
        of: Of,
    }

    impl Drop for Lab {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.top);
        }
    }

    fn user_git(dir: &Path, args: &[&str]) {
        let o = Command::new("git")
            .args(["-c", "user.name=T", "-c", "user.email=t@x", "-C"])
            .arg(dir)
            .args(args)
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .output()
            .unwrap();
        assert!(o.status.success(), "{args:?}: {o:?}");
    }

    fn lab(name: &str, of: Of) -> Lab {
        let top =
            std::env::temp_dir().join(format!("pocket-store-{name}-{of:?}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&top);
        let mut folder = top.join("project");
        std::fs::create_dir_all(&folder).unwrap();
        if of != Of::Plain {
            user_git(&folder, &["init", "-q", "-b", "main"]);
        }
        if of == Of::Worktree {
            user_git(&folder, &["commit", "-q", "--allow-empty", "-m", "first"]);
            user_git(&folder, &["worktree", "add", "-q", "../tree"]);
            folder = top.join("tree");
        }
        let store = Store::open(&top.join("store.git")).unwrap();
        Lab {
            top,
            folder,
            store,
            of,
        }
    }

    fn each(name: &str, f: impl Fn(&Lab)) {
        for of in [Of::Plain, Of::Git, Of::Worktree] {
            f(&lab(name, of));
        }
    }

    fn rel(s: &str) -> RelPath {
        RelPath::new(s.as_bytes()).unwrap()
    }

    impl Lab {
        fn put(&self, p: &str, text: impl AsRef<[u8]>) {
            let f = self.folder.join(p);
            std::fs::create_dir_all(f.parent().unwrap()).unwrap();
            std::fs::write(f, text).unwrap();
        }

        fn commit(&self) {
            if self.of != Of::Plain {
                user_git(&self.folder, &["add", "-A"]);
                user_git(&self.folder, &["commit", "-q", "--allow-empty", "-m", "x"]);
            }
        }

        fn snap(&self, known: &Files, include: &[&str]) -> Snapshot {
            let inc = include.iter().map(|p| rel(p)).collect();
            let s = self
                .store
                .scan(&self.folder, self.of != Of::Plain, known, &inc)
                .unwrap();
            self.store.snapshot(&self.folder, s).unwrap()
        }

        fn text(&self, files: &Files, p: &str) -> String {
            let b = self.store.blobs().unwrap().read(&files[&rel(p)].oid);
            String::from_utf8(b.unwrap()).unwrap()
        }
    }

    fn names(f: &Files) -> Vec<String> {
        f.keys().map(|p| p.to_string()).collect()
    }

    #[test]
    fn an_empty_folder_and_one_that_fills_up() {
        each("empty", |l| {
            let s = l.snap(&Files::new(), &[]);
            assert_eq!((names(&s.files), s.left_out), (vec![], vec![]));
            l.put("a/b", "1");
            assert_eq!(names(&l.snap(&s.files, &[]).files), ["a/b"]);
            std::fs::remove_dir_all(l.folder.join("a")).unwrap();
            assert_eq!(names(&l.snap(&s.files, &[]).files), Vec::<String>::new());
            assert_eq!(l.folder.join(".git").exists(), l.of != Of::Plain);
        });
    }

    #[test]
    fn contents_are_kept_byte_for_byte() {
        each("bytes", |l| {
            l.put(
                ".gitattributes",
                "* text=auto eol=crlf\n*.x filter=evil ident\n",
            );
            l.put("crlf.txt", "a\r\nb\r\n");
            l.put("lf.txt", "a\nb\n");
            l.put("f.x", "$Id$\n");
            l.put("bin", [0u8, 255, 13, 10, 0]);
            l.put("run", "#!");
            l.put("caf\u{e9} \"q\"\n", "odd name");
            symlink("lf.txt", l.folder.join("link")).unwrap();
            symlink("/nowhere", l.folder.join("dangling")).unwrap();
            let x = std::fs::Permissions::from_mode(0o755);
            std::fs::set_permissions(l.folder.join("run"), x).unwrap();
            let f = l.snap(&Files::new(), &[]).files;
            assert_eq!(l.text(&f, "crlf.txt"), "a\r\nb\r\n");
            assert_eq!(l.text(&f, "lf.txt"), "a\nb\n");
            assert_eq!(l.text(&f, "f.x"), "$Id$\n");
            assert_eq!(l.text(&f, "link"), "lf.txt");
            assert_eq!(l.text(&f, "dangling"), "/nowhere");
            assert_eq!(f[&rel("run")].kind, Kind::Exec);
            assert_eq!(f.len(), 9);
            // The same length and a new content is noticed.
            l.put("lf.txt", "a\nc\n");
            assert_eq!(l.text(&l.snap(&f, &[]).files, "lf.txt"), "a\nc\n");
            assert_eq!(
                l.store
                    .list(&l.store.write_tree(&f).unwrap())
                    .unwrap()
                    .files,
                f
            );
        });
    }

    #[test]
    fn secrets_and_ignored_files_stay_out_and_secrets_are_named() {
        each("secret", |l| {
            l.put(".gitignore", "*.log\nbuild/\n");
            l.put("a.log", "x");
            l.put("build/out", "x");
            l.put("src/main.rs", "fn main() {}");
            l.put(".env", "KEY=1");
            l.put(".env.example", "KEY=");
            l.put("api/.env.local", "KEY=2");
            l.put("tls/server.key", "-----BEGIN PRIVATE KEY-----");
            l.put("tls/public.pem", "-----BEGIN CERTIFICATE-----");
            l.put(".npmrc", "//registry.npmjs.org/:_authToken=abc");
            let s = l.snap(&Files::new(), &[]);
            let want = [
                ".env.example",
                ".gitignore",
                "src/main.rs",
                "tls/public.pem",
            ];
            assert_eq!(names(&s.files), want);
            let mut left: Vec<String> = s.left_out.iter().map(LeftOut::name).collect();
            left.sort_unstable();
            assert_eq!(left, [".env", ".npmrc", "api/.env.local", "tls/server.key"]);
            assert!(s.left_out.iter().all(|x| x.why == Skipped::Secret));

            // Included by the user, also when git ignores it.
            l.put(".gitignore", "*.log\nbuild/\n.env\n");
            let s = l.snap(&Files::new(), &[".env"]);
            assert_eq!(l.text(&s.files, ".env"), "KEY=1");
            assert!(!s.left_out.iter().any(|x| x.name() == ".env"));

            // Committed secrets: still never the working copy.
            l.commit();
            let s = l.snap(&Files::new(), &[]);
            assert!(!s.files.contains_key(&rel("api/.env.local")));
        });
    }

    #[test]
    fn a_new_ignore_rule_does_not_look_like_a_deletion() {
        each("rule", |l| {
            l.put("notes.txt", "1");
            l.put("keep", "1");
            let f = l.snap(&Files::new(), &[]).files;
            l.put(".gitignore", "notes.txt\n");
            l.put("notes.txt", "2");
            let g = l.snap(&f, &[]).files;
            assert_eq!(l.text(&g, "notes.txt"), "2");
            std::fs::remove_file(l.folder.join("notes.txt")).unwrap();
            assert_eq!(names(&l.snap(&g, &[]).files), [".gitignore", "keep"]);
        });
    }

    #[test]
    fn repositories_inside_and_odd_files() {
        each("odd", |l| {
            l.put("a", "1");
            l.put("closed", "1");
            let none = std::fs::Permissions::from_mode(0o0);
            std::fs::set_permissions(l.folder.join("closed"), none).unwrap();
            let fifo = l.folder.join("pipe");
            let ok = Command::new("mkfifo").arg(&fifo).status().unwrap();
            assert!(ok.success());
            l.put("inner/x", "1");
            user_git(&l.folder.join("inner"), &["init", "-q"]);
            std::fs::create_dir(l.folder.join("real")).unwrap();
            l.put("real/f", "1");
            symlink("real", l.folder.join("dirlink")).unwrap();
            let s = l.snap(&Files::new(), &[]);
            let find = |p: &str| s.left_out.iter().find(|x| x.name() == p).map(|x| x.why);
            assert_eq!(find("closed"), Some(Skipped::Unreadable));
            let inner = s.files.contains_key(&rel("inner/x"));
            if l.of == Of::Plain {
                assert!(inner, "{s:?}");
            } else {
                assert!(!inner);
                assert_eq!(find("inner/"), Some(Skipped::Repository));
            }
            assert_eq!(s.files[&rel("dirlink")].kind, Kind::Symlink);
            assert!(names(&s.files).iter().all(|n| !n.contains(".git/")));
        });
        let l = lab("output", Of::Plain);
        for p in [
            "node_modules/x",
            "web/node_modules/y",
            ".venv/z",
            "target/t",
            "src/a",
        ] {
            l.put(p, "1");
        }
        assert_eq!(names(&l.snap(&Files::new(), &[]).files), ["src/a"]);
    }

    /// Lines, renames and choices through real contents, start to end.
    #[test]
    fn both_sides_meet_in_the_store() {
        each("merge", |l| {
            let long = |a: &str, z: &str| format!("{a}\n{}{z}\n", "line\n".repeat(20));
            l.put("both", long("a", "z"));
            l.put("clash", "1\n");
            let part = |a: &str, z: &str| long(&format!("{a}\nx\ny\nz"), z);
            l.put("partly", part("a", "z"));
            l.put("moved", long("m", "m"));
            l.put("pic", [0u8, 1, 2]);
            let base = l.snap(&Files::new(), &[]).files;
            l.put("both", long("host", "z"));
            l.put("clash", "host\n");
            l.put("partly", part("a", "host end"));
            l.put("moved", long("m", "host"));
            l.put("pic", [0u8, 1, 3]);
            let ours = l.snap(&base, &[]).files;
            l.put("both", long("a", "vm"));
            l.put("clash", "vm\n");
            l.put("partly", part("vm start", "vm end"));
            std::fs::remove_file(l.folder.join("moved")).unwrap();
            l.put("dir/moved", long("m", "m"));
            l.put("pic", [0u8, 1, 4]);
            let theirs = l.snap(&base, &[]).files;

            let id = |f: &Files| l.store.write_tree(f).unwrap();
            let (b, o, t) = (id(&base), id(&ours), id(&theirs));
            let r = (
                l.store.renames(&b, &o).unwrap(),
                l.store.renames(&b, &t).unwrap(),
            );
            let m = merge(&base, &ours, &theirs, (&r.0, &r.1), |b, o, t| {
                l.store.merge_text(b, o, t)
            })
            .unwrap();
            let asked: Vec<String> = m.conflicts.iter().map(|c| c.path.to_string()).collect();
            assert_eq!(asked, ["clash", "partly", "pic"]);
            // An answer settles the lines in question; edits elsewhere in the file stay.
            for (pick, end) in [(Pick::Ours, "host end"), (Pick::Theirs, "vm end")] {
                let t = l.text(&resolve(&m, |_| pick), "partly");
                assert_eq!(t, part("vm start", end));
            }
            let f = resolve(&m, |_| Pick::Both);
            assert_eq!(l.text(&f, "both"), long("host", "vm"));
            assert_eq!(l.text(&f, "dir/moved"), long("m", "host"));
            assert!(!f.contains_key(&rel("moved")));
            assert_eq!(
                l.text(&f, "clash"),
                "<<<<<<< yours\nhost\n=======\nvm\n>>>>>>> from the VM\n"
            );
            assert_eq!(f[&rel("pic")], ours[&rel("pic")]);
            let secret = l.store.put_blob(b"-----BEGIN PRIVATE KEY-----").unwrap();
            let mut hostile = theirs.clone();
            for p in [".env", "a.key"] {
                let e = crate::files::Entry {
                    kind: Kind::File,
                    oid: secret.clone(),
                };
                hostile.insert(rel(p), e);
            }
            let found = secrets_in(&l.folder, &hostile, &mut l.store.blobs().unwrap()).unwrap();
            assert_eq!(found, [rel(".env"), rel("a.key")]);
        });
    }
}
