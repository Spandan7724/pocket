//! Writes merged files into the host folder, or nothing at all. Paths come from a VM.
//!
//! - Every path is resolved by the kernel strictly below the folder, never through a symlink.
//! - What a write replaces is taken out first and compared with what the merge started from.
//!   If the user changed it in the meantime, everything is put back.
//! - A journal is complete before the first change, so a crash can be undone too.

use std::collections::BTreeSet;
use std::ffi::CString;
use std::fs::File;
use std::io::{self, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use crate::GitError;
use crate::files::{Entry, Files, Kind, RelPath, TMP_PREFIX, printable};
use crate::store::{Blobs, Store};

#[derive(Debug, thiserror::Error)]
pub enum WriteError {
    /// Nothing was changed: these files are not as they were when the merge was made.
    #[error("changed on your computer in the meantime: {}", names(.0))]
    Changed(Vec<RelPath>),
    #[error("{path}: {source}")]
    Io { path: String, source: io::Error },
    #[error(transparent)]
    Git(#[from] GitError),
    /// Nothing was changed.
    #[error("{0}")]
    NotNow(String),
    #[error("journal: {0}")]
    Journal(String),
    /// The write failed and was taken back, but a file was edited twice during it: the
    /// earlier version lies next to it under these names.
    #[error("{cause}; an edit made meanwhile was saved as {}", .saved.join(", "))]
    Saved { cause: String, saved: Vec<String> },
    /// Neither done nor taken back. The journal must stay, so that [`Folder::recover`] can go on.
    #[error(
        "{cause}; taking the changes back stopped too: {back}. The next pocket command for this folder tries again"
    )]
    Unfinished { cause: String, back: String },
}

fn names(l: &[RelPath]) -> String {
    let mut s: Vec<String> = l.iter().take(5).map(|p| p.to_string()).collect();
    if l.len() > 5 {
        s.push(format!("and {} more", l.len() - 5));
    }
    s.join(", ")
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Before {
    pub entry: Entry,
    /// Permission bits, restored by an undo.
    pub perm: u32,
    pub mtime: (i64, i64),
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Change {
    pub path: RelPath,
    pub old: Option<Before>,
    pub new: Option<Entry>,
    /// Set when undoing, to give a file back exactly as it was.
    #[serde(default)]
    pub restore: Option<(u32, (i64, i64))>,
}

#[derive(Debug, Default, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Journal {
    /// Names the temporary files of this write.
    pub id: String,
    pub changes: Vec<Change>,
    /// Folders this write creates.
    pub new_dirs: BTreeSet<RelPath>,
    /// Folders that lose a file, with their permissions; the emptied ones are removed.
    pub old_dirs: Vec<(RelPath, u32)>,
    /// When undoing: the only folders to remove. Others were there, even if empty.
    #[serde(default)]
    pub undo_of: Option<BTreeSet<RelPath>>,
    pub done: bool,
}

pub struct Folder {
    path: PathBuf,
    root: OwnedFd,
    /// Tests stop a write after this many steps, as a crash would.
    #[cfg(test)]
    crash: std::cell::Cell<Option<u32>>,
}

fn cstr(b: &[u8]) -> io::Result<CString> {
    CString::new(b).map_err(|_| io::ErrorKind::InvalidInput.into())
}

fn cvt(r: libc::c_int) -> io::Result<libc::c_int> {
    if r < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(r)
    }
}

/// Opens `rel` below `root`; no component may be a symlink or lead out of it.
fn open_below(root: &OwnedFd, rel: &[u8], flags: libc::c_int, mode: u32) -> io::Result<OwnedFd> {
    let rel = cstr(if rel.is_empty() { b"." } else { rel })?;
    // SAFETY: open_how is plain data; zero is valid for every field.
    let mut how: libc::open_how = unsafe { std::mem::zeroed() };
    how.flags = (flags | libc::O_CLOEXEC) as u64;
    how.mode = u64::from(mode);
    how.resolve = libc::RESOLVE_BENEATH | libc::RESOLVE_NO_SYMLINKS | libc::RESOLVE_NO_MAGICLINKS;
    loop {
        // SAFETY: valid fd, C string and struct with its exact size.
        let r = unsafe {
            libc::syscall(
                libc::SYS_openat2,
                root.as_raw_fd(),
                rel.as_ptr(),
                &how,
                size_of::<libc::open_how>(),
            )
        };
        if r >= 0 {
            // SAFETY: a new descriptor that nothing else owns.
            return Ok(unsafe { OwnedFd::from_raw_fd(r as i32) });
        }
        let e = io::Error::last_os_error();
        // EAGAIN: a rename elsewhere raced with the lookup.
        if !matches!(e.raw_os_error(), Some(libc::EAGAIN | libc::EINTR)) {
            return Err(e);
        }
    }
}

const DIR: libc::c_int = libc::O_PATH | libc::O_DIRECTORY;

struct Spot {
    dir: OwnedFd,
    name: CString,
}

fn rename(from: &Spot, to: &Spot, flags: u32) -> io::Result<()> {
    // SAFETY: valid fds and C strings.
    let r = unsafe {
        libc::syscall(
            libc::SYS_renameat2,
            from.dir.as_raw_fd(),
            from.name.as_ptr(),
            to.dir.as_raw_fd(),
            to.name.as_ptr(),
            flags,
        )
    };
    cvt(r as libc::c_int).map(drop)
}

/// Moves `from` to the free name `to`; never replaces anything.
fn place(from: &Spot, to: &Spot) -> io::Result<()> {
    match rename(from, to, libc::RENAME_NOREPLACE) {
        Err(e) if unsupported(&e) => {
            // SAFETY: valid fds and C strings. linkat fails if `to` exists.
            cvt(unsafe {
                libc::linkat(
                    from.dir.as_raw_fd(),
                    from.name.as_ptr(),
                    to.dir.as_raw_fd(),
                    to.name.as_ptr(),
                    0,
                )
            })?;
            from.unlink()
        }
        r => r,
    }
}

impl Spot {
    fn stat(&self) -> io::Result<Option<libc::stat>> {
        // SAFETY: plain data, filled by the call.
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        // SAFETY: valid fd, C string and out pointer.
        let r = unsafe {
            libc::fstatat(
                self.dir.as_raw_fd(),
                self.name.as_ptr(),
                &mut st,
                libc::AT_SYMLINK_NOFOLLOW,
            )
        };
        match cvt(r) {
            Ok(_) => Ok(Some(st)),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e),
        }
    }

    fn unlink(&self) -> io::Result<()> {
        // SAFETY: valid fd and C string.
        cvt(unsafe { libc::unlinkat(self.dir.as_raw_fd(), self.name.as_ptr(), 0) }).map(drop)
    }

    fn open(&self) -> io::Result<File> {
        open_below(
            &self.dir,
            self.name.as_bytes(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK,
            0,
        )
        .map(File::from)
    }

    fn read_link(&self) -> io::Result<Vec<u8>> {
        let mut buf = vec![0u8; libc::PATH_MAX as usize];
        // SAFETY: the buffer and its length match.
        let n = unsafe {
            libc::readlinkat(
                self.dir.as_raw_fd(),
                self.name.as_ptr(),
                buf.as_mut_ptr().cast(),
                buf.len(),
            )
        };
        if n < 0 {
            return Err(io::Error::last_os_error());
        }
        buf.truncate(n as usize);
        Ok(buf)
    }

    /// Creates the file with the content of `e`.
    fn create(
        &self,
        e: &Entry,
        perm: u32,
        mtime: Option<(i64, i64)>,
        blobs: &mut Blobs,
    ) -> Result<(), GitError> {
        if e.kind == Kind::Symlink {
            let target = cstr(&blobs.read(&e.oid)?)?;
            // SAFETY: valid fd and C strings.
            cvt(unsafe {
                libc::symlinkat(target.as_ptr(), self.dir.as_raw_fd(), self.name.as_ptr())
            })?;
        } else {
            let flags = libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW;
            let mut f = File::from(open_below(&self.dir, self.name.as_bytes(), flags, 0o600)?);
            blobs.copy(&e.oid, &mut f)?;
            f.flush()?;
            f.set_permissions(std::fs::Permissions::from_mode(perm))?;
        }
        if let Some((s, n)) = mtime {
            let t = [
                libc::timespec {
                    tv_sec: 0,
                    tv_nsec: libc::UTIME_OMIT,
                },
                libc::timespec {
                    tv_sec: s,
                    tv_nsec: n,
                },
            ];
            // SAFETY: valid fd, C string and two timespecs.
            cvt(unsafe {
                libc::utimensat(
                    self.dir.as_raw_fd(),
                    self.name.as_ptr(),
                    t.as_ptr(),
                    libc::AT_SYMLINK_NOFOLLOW,
                )
            })?;
        }
        Ok(())
    }

    /// Whether it is exactly `want` (absent for `None`).
    fn matches(&self, want: Option<&Entry>, blobs: &mut Blobs) -> Result<bool, GitError> {
        let (st, want) = match (self.stat()?, want) {
            (None, None) => return Ok(true),
            (Some(st), Some(w)) => (st, w),
            _ => return Ok(false),
        };
        let kind = match st.st_mode & libc::S_IFMT {
            libc::S_IFLNK => Kind::Symlink,
            libc::S_IFREG if st.st_mode & 0o100 != 0 => Kind::Exec,
            libc::S_IFREG => Kind::File,
            _ => return Ok(false),
        };
        if kind != want.kind {
            return Ok(false);
        }
        if kind == Kind::Symlink {
            return Ok(self.read_link()? == blobs.read(&want.oid)?);
        }
        let mut cmp = Compare {
            file: self.open()?,
            same: true,
            buf: vec![],
        };
        blobs.copy(&want.oid, &mut cmp)?;
        let end = cmp.file.read(&mut [0u8; 1])? == 0;
        Ok(cmp.same && end)
    }

    fn is_dir(&self) -> bool {
        self.stat()
            .is_ok_and(|s| s.is_some_and(|s| s.st_mode & libc::S_IFMT == libc::S_IFDIR))
    }

    fn mkdir(&self, perm: u32) -> io::Result<()> {
        let d = self.dir.as_raw_fd();
        // SAFETY: valid fd and C string.
        cvt(unsafe { libc::mkdirat(d, self.name.as_ptr(), 0o700) })?;
        // Apart from mkdirat, so that the daemon's umask does not matter.
        // SAFETY: valid fd and C string.
        cvt(unsafe { libc::fchmodat(d, self.name.as_ptr(), perm, 0) }).map(drop)
    }

    fn rmdir(&self) -> io::Result<()> {
        // SAFETY: valid fd and C string.
        cvt(unsafe { libc::unlinkat(self.dir.as_raw_fd(), self.name.as_ptr(), libc::AT_REMOVEDIR) })
            .map(drop)
    }
}

/// Compares what is written to it with a file.
struct Compare {
    file: File,
    same: bool,
    buf: Vec<u8>,
}

impl Write for Compare {
    fn write(&mut self, b: &[u8]) -> io::Result<usize> {
        if self.same {
            self.buf.resize(b.len(), 0);
            self.same = match self.file.read_exact(&mut self.buf) {
                Ok(()) => self.buf == b,
                Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => false,
                Err(e) => return Err(e),
            };
        }
        Ok(b.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn unsupported(e: &io::Error) -> bool {
    matches!(
        e.raw_os_error(),
        Some(libc::EINVAL | libc::ENOSYS | libc::EOPNOTSUPP)
    )
}

/// A symlink from a VM that could lead out of the project: absolute, `..` past its root, or
/// `..` after a name. That name can be a link itself, and `..` then starts where it points.
pub fn link_escapes(path: &RelPath, target: &[u8]) -> bool {
    link_target(path, target).is_none()
}

/// Where in the project a link leads, by name; empty for the project folder itself.
pub fn link_target(path: &RelPath, target: &[u8]) -> Option<Vec<u8>> {
    if target.is_empty() || target.starts_with(b"/") || target.contains(&0) {
        return None;
    }
    let mut at: Vec<&[u8]> = path.bytes().split(|b| *b == b'/').collect();
    at.pop();
    let mut named = false;
    for part in target.split(|b| *b == b'/') {
        match part {
            b"" | b"." => {}
            b".." if named => return None,
            b".." => {
                at.pop()?;
            }
            _ => {
                named = true;
                at.push(part);
            }
        }
    }
    let target = at.join(&b'/');
    (target.is_empty() || RelPath::new(&target).is_some()).then_some(target)
}

/// Where a file taken out of its place waits until the write is complete.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Kept {
    /// In the holding folder at the top of the project.
    Held,
    /// Next to its place: right after an exchange, or if that is another file system.
    Beside,
}

enum Step {
    /// The new file is in place, the old one kept.
    Replaced(usize, Kept),
    /// The old file is kept, its place is empty.
    Taken(usize, Kept),
    Added(usize),
    MadeDir(RelPath),
    RemovedDir(RelPath, u32),
}

impl Folder {
    pub fn open(path: &Path) -> io::Result<Folder> {
        let p = cstr(path.as_os_str().as_bytes())?;
        // SAFETY: valid C string.
        let fd = cvt(unsafe { libc::open(p.as_ptr(), DIR | libc::O_CLOEXEC) })?;
        Ok(Folder {
            path: path.to_path_buf(),
            // SAFETY: a new descriptor that nothing else owns.
            root: unsafe { OwnedFd::from_raw_fd(fd) },
            #[cfg(test)]
            crash: std::cell::Cell::new(None),
        })
    }

    #[cfg(not(test))]
    #[inline]
    fn step(&self) -> Result<(), WriteError> {
        Ok(())
    }

    #[cfg(test)]
    fn step(&self) -> Result<(), WriteError> {
        match self.crash.get() {
            Some(0) => Err(WriteError::Journal("crash".into())),
            Some(n) => {
                self.crash.set(Some(n - 1));
                Ok(())
            }
            None => Ok(()),
        }
    }

    fn at(&self, dir: &[u8], name: &[u8]) -> io::Result<Spot> {
        Ok(Spot {
            dir: open_below(&self.root, dir, DIR, 0)?,
            name: cstr(name)?,
        })
    }

    fn spot(&self, p: &RelPath) -> io::Result<Spot> {
        let parent = p.parent();
        self.at(parent.as_ref().map_or(&[][..], RelPath::bytes), p.name())
    }

    fn beside(&self, j: &Journal, i: usize) -> io::Result<Spot> {
        let parent = j.changes[i].path.parent();
        let name = format!("{TMP_PREFIX}{}-{i}", j.id);
        self.at(
            parent.as_ref().map_or(&[][..], RelPath::bytes),
            name.as_bytes(),
        )
    }

    fn holding(&self, j: &Journal) -> io::Result<Spot> {
        self.at(b"", format!("{TMP_PREFIX}{}", j.id).as_bytes())
    }

    fn kept(&self, j: &Journal, i: usize, k: Kept) -> io::Result<Spot> {
        match k {
            Kept::Beside => self.beside(j, i),
            Kept::Held => self.at(
                format!("{TMP_PREFIX}{}", j.id).as_bytes(),
                i.to_string().as_bytes(),
            ),
        }
    }

    /// Whether anything is at `p`, not following symlinks.
    pub fn exists(&self, p: &RelPath) -> bool {
        self.spot(p)
            .and_then(|s| s.stat())
            .is_ok_and(|s| s.is_some())
    }

    /// The changes that turn `ours`, the folder as snapshotted, into `result`.
    pub fn plan(&self, ours: &Files, result: &Files, id: &str) -> Result<Journal, WriteError> {
        let mut j = Journal {
            id: id.to_string(),
            ..Journal::default()
        };
        let all: BTreeSet<&RelPath> = ours.keys().chain(result.keys()).collect();
        let mut changed = vec![];
        for path in all {
            let (old, new) = (ours.get(path), result.get(path));
            if old == new {
                continue;
            }
            let old = match old {
                None => None,
                Some(e) => match self.spot(path).and_then(|s| s.stat()) {
                    Ok(Some(st)) => Some(Before {
                        entry: e.clone(),
                        perm: st.st_mode & 0o7777,
                        mtime: (st.st_mtime, st.st_mtime_nsec),
                    }),
                    _ => {
                        changed.push(path.clone());
                        continue;
                    }
                },
            };
            j.changes.push(Change {
                path: path.clone(),
                old,
                new: new.cloned(),
                restore: None,
            });
        }
        if !changed.is_empty() {
            return Err(WriteError::Changed(changed));
        }
        self.plan_dirs(&mut j);
        Ok(j)
    }

    fn plan_dirs(&self, j: &mut Journal) {
        let mut losing = BTreeSet::new();
        for c in &j.changes {
            if c.new.is_none() {
                losing.extend(c.path.parents());
            } else {
                j.new_dirs.extend(
                    c.path
                        .parents()
                        .filter(|d| !self.spot(d).is_ok_and(|s| s.is_dir())),
                );
            }
        }
        j.old_dirs = losing
            .into_iter()
            .filter_map(|d| {
                let st = self.spot(&d).ok()?.stat().ok()??;
                Some((d, st.st_mode & 0o7777))
            })
            .collect();
    }

    /// The write that takes `j` back. Refused if a file is no longer as `j` left it.
    pub fn plan_undo(&self, store: &Store, j: &Journal, id: &str) -> Result<Journal, WriteError> {
        let mut blobs = store.blobs()?;
        let mut u = Journal {
            id: id.to_string(),
            undo_of: Some(j.new_dirs.clone()),
            ..Journal::default()
        };
        let mut changed = vec![];
        for c in &j.changes {
            // A missing folder is the same as a missing file, and so is a folder of ours.
            let same = match self.spot(&c.path) {
                Ok(s) if c.new.is_none() && s.is_dir() => j.new_dirs.contains(&c.path),
                Ok(s) => s.matches(c.new.as_ref(), &mut blobs)?,
                Err(_) => c.new.is_none(),
            };
            if !same {
                changed.push(c.path.clone());
                continue;
            }
            let old = c.new.as_ref().map(|e| Before {
                entry: e.clone(),
                perm: 0,
                mtime: (0, 0),
            });
            u.changes.push(Change {
                path: c.path.clone(),
                old,
                new: c.old.as_ref().map(|b| b.entry.clone()),
                restore: c.old.as_ref().map(|b| (b.perm, b.mtime)),
            });
        }
        if !changed.is_empty() {
            return Err(WriteError::Changed(changed));
        }
        self.plan_dirs(&mut u);
        // Folders come back with the permissions they had.
        for (d, perm) in &j.old_dirs {
            if u.new_dirs.contains(d) {
                u.old_dirs.push((d.clone(), *perm));
            }
        }
        Ok(u)
    }

    /// Carries out `j`. `save` must put the journal on disk; it is called before the first
    /// change and once at the end.
    pub fn write(
        &self,
        store: &Store,
        j: &mut Journal,
        mut save: impl FnMut(&Journal) -> io::Result<()>,
    ) -> Result<(), WriteError> {
        let journal = |e: io::Error| WriteError::Journal(e.to_string());
        let mut blobs = store.blobs()?;
        save(j).map_err(journal)?;
        let mut steps = vec![];
        let r = self
            .run(j, &mut blobs, &mut steps)
            .and_then(|()| self.sync().map_err(|e| self.io(None, e)))
            .and_then(|()| {
                j.done = true;
                save(j).map_err(journal)
            });
        if let Err(e) = r {
            #[cfg(test)]
            if self.crash.get() == Some(0) {
                return Err(e);
            }
            j.done = false;
            // A git process that failed cannot be asked again.
            let back = store
                .blobs()
                .map_err(WriteError::from)
                .and_then(|mut b| self.roll_back(j, &steps, &mut b));
            let saved = match back {
                Ok(s) => s,
                Err(b) => {
                    // The last `save` may have said that it was done.
                    let _ = save(j);
                    return Err(WriteError::Unfinished {
                        cause: e.to_string(),
                        back: b.to_string(),
                    });
                }
            };
            return Err(if saved.is_empty() {
                e
            } else {
                WriteError::Saved {
                    cause: e.to_string(),
                    saved,
                }
            });
        }
        self.clean(j);
        Ok(())
    }

    /// Takes back a write that a crash cut off, from its journal and what is on the disk.
    /// Returns the names under which edits had to be saved.
    pub fn recover(&self, store: &Store, j: &Journal) -> Result<Vec<String>, WriteError> {
        if j.done {
            self.clean(j);
            return Ok(vec![]);
        }
        let mut blobs = store.blobs()?;
        let mut steps = vec![];
        let there = |s: &io::Result<Spot>| {
            s.as_ref()
                .is_ok_and(|s| s.stat().is_ok_and(|s| s.is_some()))
        };
        // In the order of `run`: files taken away, folders removed and made, files put.
        let (put, taken): (Vec<_>, Vec<_>) =
            (0..j.changes.len()).partition(|i| j.changes[*i].new.is_some());
        let dirs = taken.len();
        for (n, i) in taken.into_iter().chain(put).enumerate() {
            if n == dirs {
                self.dir_steps(j, &mut steps);
            }
            let c = &j.changes[i];
            let place = self.spot(&c.path);
            let beside = self.beside(j, i);
            let kept = if there(&self.kept(j, i, Kept::Held)) {
                Some(Kept::Held)
            } else if there(&beside)
                && let Ok(b) = &beside
            {
                // Before the exchange this is the new file, after it the old one.
                let is_new = c.new.is_some() && b.matches(c.new.as_ref(), &mut blobs)?;
                let still_old = match (&c.old, &place) {
                    (Some(o), Ok(p)) => p.matches(Some(&o.entry), &mut blobs)?,
                    _ => c.old.is_none(),
                };
                if is_new || still_old {
                    b.unlink().map_err(|e| self.io(Some(&c.path), e))?;
                    None
                } else {
                    Some(Kept::Beside)
                }
            } else {
                None
            };
            match kept {
                // For a deletion, what is there now is a folder of ours or the user's file.
                Some(k) if c.new.is_some() && there(&place) => {
                    steps.push(Step::Replaced(i, k));
                }
                Some(k) => steps.push(Step::Taken(i, k)),
                None if c.old.is_none() => {
                    if let Ok(p) = &place
                        && c.new.is_some()
                        && p.matches(c.new.as_ref(), &mut blobs)?
                    {
                        steps.push(Step::Added(i));
                    }
                }
                None => {}
            }
        }
        if dirs == j.changes.len() {
            self.dir_steps(j, &mut steps);
        }
        self.roll_back(j, &steps, &mut blobs)
    }

    fn dir_steps(&self, j: &Journal, steps: &mut Vec<Step>) {
        for (d, perm) in j.old_dirs.iter().rev() {
            if !self.spot(d).is_ok_and(|s| s.is_dir()) {
                steps.push(Step::RemovedDir(d.clone(), *perm));
            }
        }
        steps.extend(j.new_dirs.iter().cloned().map(Step::MadeDir));
    }

    fn io(&self, p: Option<&RelPath>, source: io::Error) -> WriteError {
        WriteError::Io {
            path: p.map_or_else(|| self.path.display().to_string(), |p| p.to_string()),
            source,
        }
    }

    fn sync(&self) -> io::Result<()> {
        let f = open_below(&self.root, b"", libc::O_RDONLY | libc::O_DIRECTORY, 0)?;
        // SAFETY: valid fd.
        cvt(unsafe { libc::syncfs(f.as_raw_fd()) }).map(drop)
    }

    /// Removes what was kept.
    fn clean(&self, j: &Journal) {
        for i in 0..j.changes.len() {
            for k in [Kept::Held, Kept::Beside] {
                if let Ok(s) = self.kept(j, i, k) {
                    let _ = s.unlink();
                }
            }
        }
        if let Ok(h) = self.holding(j) {
            let _ = h.rmdir();
        }
    }

    fn run(&self, j: &Journal, blobs: &mut Blobs, steps: &mut Vec<Step>) -> Result<(), WriteError> {
        self.holding(j)
            .and_then(|h| h.mkdir(0o700))
            .map_err(|e| self.io(None, e))?;
        self.step()?;
        // Deletions first: a file can become a folder and the other way round.
        for (i, c) in j.changes.iter().enumerate() {
            if let (Some(old), None) = (&c.old, &c.new) {
                self.take(j, i, &old.entry, blobs, steps)?;
                self.step()?;
            }
        }
        self.drop_empty(j, steps);
        self.step()?;
        for (i, c) in j.changes.iter().enumerate() {
            if let Some(new) = &c.new {
                self.make_dirs(j, &c.path, steps)?;
                self.step()?;
                self.put(j, i, new, blobs, steps)?;
                self.step()?;
            }
        }
        Ok(())
    }

    fn put(
        &self,
        j: &Journal,
        i: usize,
        new: &Entry,
        blobs: &mut Blobs,
        steps: &mut Vec<Step>,
    ) -> Result<(), WriteError> {
        let c = &j.changes[i];
        let at = |e| self.io(Some(&c.path), e);
        let target = self.spot(&c.path).map_err(|e| self.moved(&c.path, e))?;
        let fresh = self.beside(j, i).map_err(at)?;
        let perm = match (&c.restore, &c.old) {
            (Some((p, _)), _) => *p,
            (None, Some(o)) if o.entry.kind != Kind::Symlink => exec_bits(o.perm, new.kind),
            _ => exec_bits(0o644, new.kind),
        };
        if let Err(e) = fresh.create(new, perm, c.restore.map(|r| r.1), blobs) {
            let _ = fresh.unlink();
            return Err(match e {
                GitError::Spawn(e) => at(e),
                e => e.into(),
            });
        }
        self.step()?;
        if let Some(old) = &c.old {
            match rename(&fresh, &target, libc::RENAME_EXCHANGE) {
                Ok(()) => {
                    // What was in place now has the temporary name.
                    steps.push(Step::Replaced(i, Kept::Beside));
                    return self.verify(c, &fresh, &old.entry, blobs);
                }
                Err(e) if unsupported(&e) => {
                    if let Err(e) = self.take(j, i, &old.entry, blobs, steps) {
                        let _ = fresh.unlink();
                        return Err(e);
                    }
                }
                Err(e) => {
                    let _ = fresh.unlink();
                    return Err(self.moved(&c.path, e));
                }
            }
        }
        if let Err(e) = place(&fresh, &target) {
            let _ = fresh.unlink();
            return Err(match e.kind() {
                io::ErrorKind::AlreadyExists => WriteError::Changed(vec![c.path.clone()]),
                _ => at(e),
            });
        }
        let step = match steps.last() {
            Some(Step::Taken(n, k)) if *n == i => {
                let k = *k;
                steps.pop();
                Step::Replaced(i, k)
            }
            _ => Step::Added(i),
        };
        steps.push(step);
        Ok(())
    }

    fn verify(
        &self,
        c: &Change,
        kept: &Spot,
        old: &Entry,
        blobs: &mut Blobs,
    ) -> Result<(), WriteError> {
        if kept.matches(Some(old), blobs)? {
            Ok(())
        } else {
            Err(WriteError::Changed(vec![c.path.clone()]))
        }
    }

    /// Moves a file aside and checks that it is the one the merge knew.
    fn take(
        &self,
        j: &Journal,
        i: usize,
        old: &Entry,
        blobs: &mut Blobs,
        steps: &mut Vec<Step>,
    ) -> Result<(), WriteError> {
        let c = &j.changes[i];
        let at = |e| self.io(Some(&c.path), e);
        let target = self.spot(&c.path).map_err(|e| self.moved(&c.path, e))?;
        // Moving a folder would take ignored files along.
        if target.is_dir() {
            return Err(WriteError::Changed(vec![c.path.clone()]));
        }
        let mut k = Kept::Held;
        let mut kept = self.kept(j, i, k).map_err(at)?;
        let mut r = place(&target, &kept);
        if r.as_ref()
            .is_err_and(|e| e.raw_os_error() == Some(libc::EXDEV))
        {
            k = Kept::Beside;
            kept = self.beside(j, i).map_err(at)?;
            r = place(&target, &kept);
        }
        r.map_err(|e| self.moved(&c.path, e))?;
        steps.push(Step::Taken(i, k));
        self.verify(c, &kept, old, blobs)
    }

    /// An error at `p`; a missing file or a changed folder means the user was there.
    fn moved(&self, p: &RelPath, e: io::Error) -> WriteError {
        match e.raw_os_error() {
            Some(libc::ENOENT | libc::ENOTDIR | libc::ELOOP | libc::EXDEV) => {
                WriteError::Changed(vec![p.clone()])
            }
            _ => self.io(Some(p), e),
        }
    }

    fn make_dirs(&self, j: &Journal, p: &RelPath, steps: &mut Vec<Step>) -> Result<(), WriteError> {
        let mut dirs: Vec<RelPath> = p.parents().collect();
        dirs.reverse();
        for d in dirs {
            let s = self.spot(&d).map_err(|e| self.moved(p, e))?;
            let perm = j
                .old_dirs
                .iter()
                .find(|(o, _)| *o == d)
                .map_or(0o755, |(_, perm)| *perm);
            match s.mkdir(perm) {
                Ok(()) => steps.push(Step::MadeDir(d)),
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
                Err(e) => return Err(self.io(Some(&d), e)),
            }
        }
        Ok(())
    }

    /// Removes the folders that lost their last file, unless a new file goes there.
    fn drop_empty(&self, j: &Journal, steps: &mut Vec<Step>) {
        let needed: BTreeSet<RelPath> = j
            .changes
            .iter()
            .filter(|c| c.new.is_some())
            .flat_map(|c| c.path.parents())
            .collect();
        // Innermost first.
        for (d, perm) in j.old_dirs.iter().rev() {
            let allowed = j.undo_of.as_ref().is_none_or(|o| o.contains(d));
            if allowed && !needed.contains(d) && self.spot(d).is_ok_and(|s| s.rmdir().is_ok()) {
                steps.push(Step::RemovedDir(d.clone(), *perm));
            }
        }
    }

    /// Undoes `steps`, last first. A file the user edited since is left alone.
    fn roll_back(
        &self,
        j: &Journal,
        steps: &[Step],
        blobs: &mut Blobs,
    ) -> Result<Vec<String>, WriteError> {
        let mut saved = vec![];
        for step in steps.iter().rev() {
            match step {
                Step::Replaced(i, k) | Step::Taken(i, k) => {
                    let c = &j.changes[*i];
                    let at = |e| self.io(Some(&c.path), e);
                    // Gone with the folder it was kept in, or already back.
                    let Ok(kept) = self.kept(j, *i, *k) else {
                        continue;
                    };
                    if kept.stat().map_err(at)?.is_none() {
                        continue;
                    }
                    let Some(target) = self.spot_again(&c.path) else {
                        saved.push(self.save(&kept, &c.path).map_err(at)?);
                        continue;
                    };
                    if matches!(step, Step::Replaced(..)) {
                        if target.matches(c.new.as_ref(), blobs)? {
                            target.unlink().map_err(at)?;
                        } else if c
                            .old
                            .as_ref()
                            .map_or(Ok(false), |o| kept.matches(Some(&o.entry), blobs))?
                        {
                            // Edited after we wrote it; the kept one holds nothing new.
                            kept.unlink().map_err(at)?;
                            continue;
                        }
                    }
                    match place(&kept, &target) {
                        Ok(()) => {}
                        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                            saved.push(self.save(&kept, &c.path).map_err(at)?);
                        }
                        Err(e) => return Err(at(e)),
                    }
                }
                Step::Added(i) => {
                    let c = &j.changes[*i];
                    if let Ok(s) = self.spot(&c.path)
                        && s.matches(c.new.as_ref(), blobs)?
                    {
                        s.unlink().map_err(|e| self.io(Some(&c.path), e))?;
                    }
                }
                Step::MadeDir(d) => {
                    // Not empty: the user put something there.
                    if let Ok(s) = self.spot(d) {
                        let _ = s.rmdir();
                    }
                }
                Step::RemovedDir(d, perm) => {
                    // Something of the user's is in the way: its files are saved elsewhere.
                    let Ok(s) = self.spot(d) else {
                        continue;
                    };
                    if let Err(e) = s.mkdir(*perm)
                        && e.kind() != io::ErrorKind::AlreadyExists
                    {
                        return Err(self.io(Some(d), e));
                    }
                }
            }
        }
        if let Ok(h) = self.holding(j) {
            let _ = h.rmdir();
        }
        Ok(saved)
    }

    /// The place of `p`, whose folder may have been removed meanwhile. `None` if something
    /// else is there now.
    fn spot_again(&self, p: &RelPath) -> Option<Spot> {
        if let Ok(s) = self.spot(p) {
            return Some(s);
        }
        let mut dirs: Vec<RelPath> = p.parents().collect();
        dirs.reverse();
        for d in dirs {
            let _ = self.spot(&d).ok()?.mkdir(0o755);
        }
        self.spot(p).ok()
    }

    /// Next to its place, or at the top of the project if its folder is gone.
    fn save(&self, kept: &Spot, p: &RelPath) -> io::Result<String> {
        let parent = p
            .parent()
            .filter(|d| self.spot(d).is_ok_and(|s| s.is_dir()));
        for n in 1..100 {
            let name = [p.name(), format!(".saved-{n}").as_bytes()].concat();
            let to = self.at(parent.as_ref().map_or(&[][..], RelPath::bytes), &name)?;
            match place(kept, &to) {
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
                r => {
                    let dir = parent.map_or(String::new(), |d| format!("{d}/"));
                    return r.map(|()| format!("{dir}{}", printable(&name)));
                }
            }
        }
        Err(io::ErrorKind::AlreadyExists.into())
    }
}

fn exec_bits(perm: u32, kind: Kind) -> u32 {
    match kind {
        // Executable for whoever can read it, as git does.
        Kind::Exec => perm | ((perm & 0o444) >> 2),
        _ => perm & !0o111,
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::os::unix::fs::{MetadataExt, symlink};

    use super::*;

    struct Lab {
        top: PathBuf,
        folder: PathBuf,
        store: Store,
    }

    impl Drop for Lab {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.top);
        }
    }

    fn lab(name: &str) -> Lab {
        let top = std::env::temp_dir().join(format!("pocket-write-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&top);
        let folder = top.join("project");
        std::fs::create_dir_all(&folder).unwrap();
        let store = Store::open(&top.join("store.git")).unwrap();
        Lab { top, folder, store }
    }

    fn rel(s: &str) -> RelPath {
        RelPath::new(s.as_bytes()).unwrap()
    }

    /// Every path below the folder: kind, permissions, content, and mtime for files.
    fn state(dir: &Path) -> BTreeMap<PathBuf, (u32, Vec<u8>, i64, i64)> {
        fn walk(d: &Path, out: &mut BTreeMap<PathBuf, (u32, Vec<u8>, i64, i64)>) {
            for e in std::fs::read_dir(d).unwrap() {
                let p = e.unwrap().path();
                let m = std::fs::symlink_metadata(&p).unwrap();
                let v = if m.is_symlink() {
                    let t = std::fs::read_link(&p).unwrap();
                    (
                        m.mode(),
                        t.as_os_str().as_bytes().to_vec(),
                        m.mtime(),
                        m.mtime_nsec(),
                    )
                } else if m.is_dir() {
                    walk(&p, out);
                    (m.mode(), vec![], 0, 0)
                } else {
                    (
                        m.mode(),
                        std::fs::read(&p).unwrap(),
                        m.mtime(),
                        m.mtime_nsec(),
                    )
                };
                out.insert(p, v);
            }
        }
        let mut out = BTreeMap::new();
        walk(dir, &mut out);
        out
    }

    impl Lab {
        fn put(&self, p: &str, text: &str) {
            let f = self.folder.join(p);
            std::fs::create_dir_all(f.parent().unwrap()).unwrap();
            std::fs::write(f, text).unwrap();
        }

        fn ours(&self) -> Files {
            let none = BTreeSet::new();
            let scan = self
                .store
                .scan(&self.folder, false, &Files::new(), &none)
                .unwrap();
            self.store.snapshot(&self.folder, scan).unwrap().files
        }

        fn entry(&self, kind: Kind, text: &str) -> Entry {
            let oid = self.store.put_blob(text.as_bytes()).unwrap();
            Entry { kind, oid }
        }

        /// A folder with one of everything, and what a VM made of it.
        fn mixed(&self) -> (Files, Files) {
            for (p, t) in [
                ("keep", "k"),
                ("edit", "old\n"),
                ("gone", "g"),
                ("deep/er/only", "1"),
                ("file-to-dir", "f"),
                ("dir-to-file/x", "x"),
                ("dir-to-file/y/z", "z"),
                ("run", "#!"),
                ("secret-perm", "p"),
            ] {
                self.put(p, t);
            }
            symlink("keep", self.folder.join("link")).unwrap();
            let chmod = |p: &str, m| {
                let perm = std::fs::Permissions::from_mode(m);
                std::fs::set_permissions(self.folder.join(p), perm).unwrap();
            };
            chmod("secret-perm", 0o600);
            chmod("deep", 0o750);
            std::fs::create_dir(self.folder.join("was-empty")).unwrap();
            let ours = self.ours();
            let mut t = ours.clone();
            for p in [
                "gone",
                "deep/er/only",
                "file-to-dir",
                "dir-to-file/x",
                "dir-to-file/y/z",
            ] {
                t.remove(&rel(p)).unwrap();
            }
            for (p, k, text) in [
                ("edit", Kind::File, "new\n"),
                ("run", Kind::Exec, "#!"),
                ("secret-perm", Kind::File, "q"),
                ("link", Kind::Symlink, "edit"),
                ("file-to-dir/a/b", Kind::File, "ab"),
                ("dir-to-file", Kind::File, "now a file"),
                ("new/folder/file", Kind::File, "n"),
                ("was-empty/f", Kind::File, "e"),
            ] {
                t.insert(rel(p), self.entry(k, text));
            }
            (ours, t)
        }

        fn write(&self, ours: &Files, t: &Files) -> Result<Journal, WriteError> {
            let f = Folder::open(&self.folder).unwrap();
            let mut j = f.plan(ours, t, "t")?;
            f.write(&self.store, &mut j, |_| Ok(()))?;
            Ok(j)
        }
    }

    #[test]
    fn a_write_arrives_and_its_undo_restores_everything() {
        let l = lab("undo");
        let (ours, t) = l.mixed();
        let before = state(&l.folder);
        let j = l.write(&ours, &t).unwrap();
        assert_eq!(l.ours(), t);
        assert!(!l.folder.join("deep").exists());
        let perm = |p: &str| {
            let m = std::fs::metadata(l.folder.join(p)).unwrap();
            m.permissions().mode() & 0o777
        };
        assert_eq!(perm("secret-perm"), 0o600);
        assert_eq!(
            (perm("run"), perm("new/folder/file"), perm("new")),
            (0o755, 0o644, 0o755)
        );

        // The journal survives its way through a file.
        let j: Journal = serde_json::from_slice(&serde_json::to_vec(&j).unwrap()).unwrap();
        let f = Folder::open(&l.folder).unwrap();
        let mut u = f.plan_undo(&l.store, &j, "u").unwrap();
        f.write(&l.store, &mut u, |_| Ok(())).unwrap();
        assert_eq!(state(&l.folder), before);

        // After an edit there is nothing safe to restore.
        let j = l.write(&ours, &t).unwrap();
        l.put("edit", "mine");
        let now = state(&l.folder);
        match f.plan_undo(&l.store, &j, "u") {
            Err(WriteError::Changed(p)) => assert_eq!(p, [rel("edit")]),
            r => panic!("{r:?}"),
        }
        assert_eq!(state(&l.folder), now);
    }

    #[test]
    fn an_edit_made_meanwhile_stops_the_write_and_stays() {
        type Edit = fn(&Path);
        let edits: &[(&str, Edit)] = &[
            ("edit", |d| std::fs::write(d.join("edit"), "mine").unwrap()),
            ("edit", |d| std::fs::remove_file(d.join("edit")).unwrap()),
            ("gone", |d| {
                std::fs::write(d.join("gone"), "still needed").unwrap()
            }),
            ("new/folder/file", |d| {
                std::fs::create_dir_all(d.join("new/folder")).unwrap();
                std::fs::write(d.join("new/folder/file"), "mine").unwrap();
            }),
            ("link", |d| {
                std::fs::remove_file(d.join("link")).unwrap();
                symlink("/etc", d.join("link")).unwrap();
            }),
            ("run", |d| std::fs::write(d.join("run"), "#!x").unwrap()),
            ("dir-to-file", |d| {
                std::fs::write(d.join("dir-to-file/ignored"), "i").unwrap()
            }),
            ("was-empty/f", |d| {
                std::fs::remove_dir(d.join("was-empty")).unwrap();
                symlink("/tmp", d.join("was-empty")).unwrap();
            }),
        ];
        for (n, (path, edit)) in edits.iter().enumerate() {
            let l = lab(&format!("race{n}"));
            let (ours, t) = l.mixed();
            let f = Folder::open(&l.folder).unwrap();
            let mut j = f.plan(&ours, &t, "t").unwrap();
            // The journal is saved right before the first change: the last moment possible.
            let mut edited = None;
            let r = f.write(&l.store, &mut j, |_| {
                if edited.is_none() {
                    edit(&l.folder);
                    edited = Some(state(&l.folder));
                }
                Ok(())
            });
            match r {
                Err(WriteError::Changed(p)) => assert_eq!(p, [rel(path)], "case {n}"),
                r => panic!("case {n}: {r:?}"),
            }
            assert_eq!(state(&l.folder), edited.unwrap(), "case {n}: {path}");
        }
    }

    #[test]
    fn a_crash_at_any_step_can_be_taken_back() {
        let l = lab("crash");
        let (ours, t) = l.mixed();
        let before = state(&l.folder);
        let mut n = 0;
        loop {
            let f = Folder::open(&l.folder).unwrap();
            let mut j = f.plan(&ours, &t, "t").unwrap();
            f.crash.set(Some(n));
            let mut disk = vec![];
            let r = f.write(&l.store, &mut j, |j| {
                disk = serde_json::to_vec(j).unwrap();
                Ok(())
            });
            if r.is_ok() {
                break;
            }
            let j: Journal = serde_json::from_slice(&disk).unwrap();
            let f = Folder::open(&l.folder).unwrap();
            assert_eq!(
                f.recover(&l.store, &j).unwrap(),
                Vec::<String>::new(),
                "step {n}"
            );
            assert_eq!(state(&l.folder), before, "step {n}");
            n += 1;
        }
        assert!(n > 25, "only {n} steps");
    }

    #[test]
    fn a_folder_removed_during_a_write_costs_nobody_a_file() {
        let l = lab("vanish");
        for f in ["d/a", "d/sub/b", "z"] {
            l.put(f, f);
        }
        let ours = l.ours();
        let mut t = ours.clone();
        t.remove(&rel("d/a")).unwrap();
        t.remove(&rel("d/sub/b")).unwrap();
        t.insert(rel("z"), l.entry(Kind::File, "new"));
        let f = Folder::open(&l.folder).unwrap();
        // Stopped after both files were taken; the user then puts a file where `d` was.
        let mut j = f.plan(&ours, &t, "t").unwrap();
        f.crash.set(Some(4));
        assert!(f.write(&l.store, &mut j, |_| Ok(())).is_err());
        let _ = std::fs::remove_dir_all(l.folder.join("d"));
        l.put("d", "mine");
        let f = Folder::open(&l.folder).unwrap();
        let mut saved = f.recover(&l.store, &j).unwrap();
        saved.sort();
        assert_eq!(saved, ["a.saved-1", "b.saved-1"]);
        let read = |p: &str| std::fs::read_to_string(l.folder.join(p)).unwrap();
        assert_eq!(
            (read("a.saved-1"), read("b.saved-1")),
            ("d/a".into(), "d/sub/b".into())
        );
        assert_eq!((read("d"), read("z")), ("mine".into(), "z".into()));
        assert_eq!(std::fs::read_dir(&l.folder).unwrap().count(), 4);
    }

    /// The listing parser already refuses these; the writer must not depend on it.
    #[test]
    fn nothing_is_written_through_symlinks_or_outside() {
        let l = lab("out");
        let outside = l.top.join("outside");
        std::fs::create_dir(&outside).unwrap();
        std::fs::write(outside.join("f"), "theirs").unwrap();
        symlink(&outside, l.folder.join("abs")).unwrap();
        symlink("../outside", l.folder.join("rel")).unwrap();
        symlink("../outside/f", l.folder.join("file")).unwrap();
        l.put("inner/f", "1");
        symlink("inner", l.folder.join("within")).unwrap();
        let ours = l.ours();
        for p in [
            "abs/f",
            "abs/new",
            "rel/new",
            "rel/a/b",
            "within/f",
            "within/new",
        ] {
            let mut t = ours.clone();
            t.insert(rel(p), l.entry(Kind::File, "evil"));
            let before = state(&l.top.join("project"));
            assert!(l.write(&ours, &t).is_err(), "{p}");
            assert_eq!(state(&l.folder), before, "{p}");
        }
        // A link itself is replaced, never followed.
        let mut t = ours.clone();
        t.insert(rel("file"), l.entry(Kind::File, "mine"));
        l.write(&ours, &t).unwrap();
        assert!(!l.folder.join("file").is_symlink());
        assert_eq!(std::fs::read_dir(&outside).unwrap().count(), 1);
        assert_eq!(std::fs::read(outside.join("f")).unwrap(), b"theirs");

        let root = Folder::open(&l.folder).unwrap();
        for p in [
            "../outside/f",
            "/etc/passwd",
            "abs/f",
            "within/f",
            "inner/../../outside/f",
        ] {
            assert!(
                open_below(&root.root, p.as_bytes(), libc::O_RDONLY, 0).is_err(),
                "{p}"
            );
        }
    }

    #[test]
    fn links_that_leave_the_project_are_recognised() {
        for (p, t, out) in [
            ("a", "b", false),
            ("d/a", "../b", false),
            ("d/e/a", ".././../x", false),
            // `x` can be a link to anywhere in the project.
            ("d/a", "../d/./x/../y", true),
            ("a", "../b", true),
            ("d/a", "../../b", true),
            ("a", "/etc/passwd", true),
            ("a", "x/../../b", true),
            ("a", "", true),
            ("d/e/a", "../../..", true),
        ] {
            assert_eq!(link_escapes(&rel(p), t.as_bytes()), out, "{p} -> {t}");
        }
    }

    /// Someone saving a file over and over while writes and undos run never loses a save.
    #[test]
    fn a_busy_editor_never_loses_its_last_save() {
        use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
        let l = lab("busy");
        for i in 0..20 {
            l.put(&format!("f{i:02}"), "start");
        }
        let stop = AtomicBool::new(false);
        let last = AtomicU64::new(0);
        let (mut applied, mut stopped) = (0, 0);
        std::thread::scope(|s| {
            s.spawn(|| {
                let mut n = 1u64;
                while !stop.load(Ordering::SeqCst) {
                    // As editors do it: a new file moved over the old one.
                    let t = l.top.join("editor");
                    std::fs::write(&t, format!("save {n}")).unwrap();
                    std::fs::rename(&t, l.folder.join("f10")).unwrap();
                    last.store(n, Ordering::SeqCst);
                    n += 1;
                    let pause = [2, 90, 7, 200, 25][n as usize % 5];
                    std::thread::sleep(std::time::Duration::from_millis(pause));
                }
            });
            let end = std::time::Instant::now() + std::time::Duration::from_secs(4);
            while std::time::Instant::now() < end {
                let ours = l.ours();
                let mut t = ours.clone();
                for i in 0..20 {
                    let text = format!("vm {applied}");
                    t.insert(rel(&format!("f{i:02}")), l.entry(Kind::File, &text));
                }
                match l.write(&ours, &t) {
                    Ok(_) => applied += 1,
                    Err(WriteError::Changed(_)) => {
                        stopped += 1;
                        let now = std::fs::read_to_string(l.folder.join("f10")).unwrap();
                        assert!(now.starts_with("save "), "{now}");
                    }
                    Err(WriteError::Saved { saved, .. }) => {
                        stopped += 1;
                        assert!(!saved.is_empty());
                    }
                    Err(e) => panic!("{e}"),
                }
            }
            stop.store(true, Ordering::SeqCst);
        });
        assert!(
            applied > 0 && stopped > 0,
            "{applied} applied, {stopped} stopped"
        );
        let left: Vec<_> = std::fs::read_dir(&l.folder)
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .filter(|n| n.starts_with(TMP_PREFIX))
            .collect();
        assert_eq!(left, Vec::<String>::new());
    }
}
