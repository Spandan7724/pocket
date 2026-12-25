//! `pocket cp` (M11): tar streams over exec. Into a pocket, the host's own files go in as
//! they are. Out of a pocket the archive is hostile input: only regular files and
//! directories are unpacked, every path stays inside the destination, nothing is written
//! through a symlink, mode bits are masked, sizes are capped, and nothing is created that git
//! takes for a repository, with or without a `.git`: it would run guest code the next time the
//! user runs git there.

use std::collections::BTreeSet;
use std::ffi::OsStr;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use pocket_git::files::{RelPath, git_dir_parts, printable, repository_parts};
use pocket_proto::guest::{ExecIn, ExecOut, MAX_CHUNK};
use pocket_proto::rpc::ErrorCode;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::daemon::{Daemon, R, err, guest_err, hex, random_bytes};
use crate::guest::ExecReq;

const MAX_BYTES: u64 = 16 << 30;
const MAX_ENTRIES: u64 = 1_000_000;
/// For the name of one entry.
const MAX_NAME: u64 = 1 << 20;
/// For all names that git knows, while they are compared.
const MAX_NAMES: usize = 128 << 20;
/// Names of what was held back that are kept for the answer, and those that are shown.
const MAX_HELD: usize = 1000;
const SHOWN: usize = 5;

fn io_err(what: impl std::fmt::Display) -> impl FnOnce(io::Error) -> pocket_proto::rpc::RpcError {
    move |e| err(ErrorCode::BadRequest, format!("{what}: {e}"))
}

/// Guest paths are absolute or relative to the project folder `dir`; no NUL, no `..`.
pub fn guest_path(dir: &str, p: &str) -> R<String> {
    if p.is_empty() || p.contains('\0') || p.len() > 4096 {
        return Err(err(
            ErrorCode::BadRequest,
            format!("invalid pocket path {p:?}"),
        ));
    }
    let full = if p.starts_with('/') {
        p.to_string()
    } else {
        format!("{dir}/{p}")
    };
    let mut parts = vec![];
    for c in full.split('/') {
        match c {
            "" | "." => {}
            ".." => {
                return Err(
                    err(ErrorCode::BadRequest, format!("{p:?}: `..` is not allowed"))
                        .hint(format!("give the path from / or from {dir}")),
                );
            }
            c => parts.push(c),
        }
    }
    Ok(format!("/{}", parts.join("/")))
}

fn split(guest: &str) -> (String, String) {
    match guest.rsplit_once('/') {
        Some(("", b)) => ("/".into(), b.into()),
        Some((a, b)) => (a.into(), b.into()),
        None => ("/".into(), guest.into()),
    }
}

fn tmp_file(d: &Daemon) -> R<PathBuf> {
    let dir = d.paths.data.join("tmp");
    fs::create_dir_all(&dir).map_err(io_err(dir.display()))?;
    Ok(dir.join(format!("cp-{}.tar", hex(&random_bytes(6)))))
}

async fn guest_test_dir(live: &crate::daemon::Live, p: &str) -> R<bool> {
    let o = live
        .guest
        .exec(
            ExecReq {
                argv: &["test", "-d", p],
                env: vec![],
                cwd: "/",
                user: live.user.as_deref(),
                stdin: None,
            },
            0,
        )
        .await
        .map_err(guest_err)?;
    Ok(o.ok())
}

/// Host → pocket. `dst` an existing directory = copy into it, else the copy's new name.
pub async fn copy_in(d: &Arc<Daemon>, pocket: &str, src: &Path, dst: &str) -> R<String> {
    let rec = d.find(pocket)?;
    let live = d.running(&rec)?;
    let pocket = &rec.info.name;
    let src = src
        .canonicalize()
        .map_err(io_err(format!("{}", src.display())))?;
    let dst = guest_path(&live.dir, dst)?;
    let (dir, name) = if guest_test_dir(&live, &dst).await? {
        let base = src
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| "copy".into());
        (dst.clone(), base)
    } else {
        split(&dst)
    };
    let tmp = tmp_file(d)?;
    let (s2, t2, n2) = (src.clone(), tmp.clone(), name.clone());
    let packed = tokio::task::spawn_blocking(move || -> io::Result<u64> {
        let mut b = tar::Builder::new(File::create(&t2)?);
        b.follow_symlinks(false);
        if s2.is_dir() {
            b.append_dir_all(&n2, &s2)?;
        } else {
            b.append_path_with_name(&s2, &n2)?;
        }
        b.into_inner()?.sync_all()?;
        Ok(fs::metadata(&t2)?.len())
    })
    .await
    .map_err(|e| err(ErrorCode::Internal, e.to_string()))?;
    let size = match packed {
        Ok(n) => n,
        Err(e) => {
            let _ = fs::remove_file(&tmp);
            return Err(io_err(format!("read {}", src.display()))(e));
        }
    };
    let out = stream_stdin(
        &live,
        &["tar", "-x", "--no-same-owner", "-f", "-", "-C", &dir],
        &tmp,
    )
    .await;
    let _ = fs::remove_file(&tmp);
    let (status, stderr) = out?;
    if status != Some(pocket_proto::guest::ExitStatus::Code(0)) {
        return Err(err(
            ErrorCode::BadRequest,
            format!("unpacking into {pocket}:{dir} failed: {stderr}"),
        )
        .hint("check that the directory exists and the VM's user can write there"));
    }
    Ok(format!(
        "copied {} → {pocket}:{}/{name} ({} KiB)",
        src.display(),
        dir.trim_end_matches('/'),
        size >> 10
    ))
}

/// Runs `argv` in the guest with `file` as its stdin, streamed.
pub async fn stream_stdin(
    live: &crate::daemon::Live,
    argv: &[&str],
    file: &Path,
) -> R<(Option<pocket_proto::guest::ExitStatus>, String)> {
    let (mut s, _) = live
        .guest
        .exec_stream_open(ExecReq {
            argv,
            env: vec![],
            cwd: "/",
            user: live.user.as_deref(),
            stdin: None,
        })
        .await
        .map_err(guest_err)?;
    let mut f = tokio::fs::File::open(file)
        .await
        .map_err(io_err(file.display()))?;
    let (mut rd, mut wr) = s.split();
    let send = async {
        let mut buf = vec![0u8; MAX_CHUNK];
        loop {
            let n = f.read(&mut buf).await?;
            if n == 0 {
                break;
            }
            let frame = pocket_proto::frame::encode(&ExecIn::Stdin(buf[..n].to_vec()))
                .map_err(io::Error::other)?;
            wr.write_all(&frame).await?;
        }
        let frame = pocket_proto::frame::encode(&ExecIn::CloseStdin).map_err(io::Error::other)?;
        wr.write_all(&frame).await?;
        Ok::<_, io::Error>(())
    };
    let recv = async {
        let mut stderr = vec![];
        let mut status = None;
        while let Some(m) = crate::guest::read_exec_out(&mut rd).await? {
            match m {
                ExecOut::Stderr(d) if stderr.len() < 8192 => stderr.extend(d),
                ExecOut::Exited(st) => {
                    status = Some(st);
                    break;
                }
                _ => {}
            }
        }
        Ok::<_, crate::guest::GuestConnError>((status, stderr))
    };
    let (sent, got) = tokio::join!(send, recv);
    let (status, stderr) = got.map_err(guest_err)?;
    sent.map_err(io_err("send to the VM"))?;
    Ok((status, String::from_utf8_lossy(&stderr).trim().to_string()))
}

/// Pocket → host.
pub async fn copy_out(d: &Arc<Daemon>, pocket: &str, src: &str, dst: &Path) -> R<String> {
    let rec = d.find(pocket)?;
    let live = d.running(&rec)?;
    let pocket = &rec.info.name;
    let src = guest_path(&live.dir, src)?;
    let (parent, base) = split(&src);
    if base.is_empty() {
        return Err(err(
            ErrorCode::BadRequest,
            "copy a file or directory, not /",
        ));
    }
    let (into, name) = match fs::symlink_metadata(dst) {
        Ok(m) if m.is_dir() => (dst.to_path_buf(), base.clone()),
        Ok(m) if m.file_type().is_symlink() => {
            return Err(err(
                ErrorCode::BadRequest,
                format!("{} is a symlink; give the real path", dst.display()),
            ));
        }
        _ => {
            let parent = dst
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or(Path::new("."));
            let name = dst
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .ok_or_else(|| {
                    err(
                        ErrorCode::BadRequest,
                        format!("bad destination {}", dst.display()),
                    )
                })?;
            (parent.to_path_buf(), name)
        }
    };
    let into = into
        .canonicalize()
        .map_err(io_err(format!("destination {}", into.display())))?;
    let odd = |n: &&OsStr| RelPath::new(n.as_bytes()).is_none();
    if into.iter().skip(1).any(|n| odd(&n)) || odd(&OsStr::new(&name)) {
        return Err(err(
            ErrorCode::BadRequest,
            "pocket files are never copied into a .git directory",
        )
        .hint("files from a VM there could run code the next time you use git"));
    }
    let tmp = tmp_file(d)?;
    let fetched = async {
        let mut f = tokio::fs::File::create(&tmp)
            .await
            .map_err(io_err(tmp.display()))?;
        let mut capped = Capped {
            inner: &mut f,
            left: MAX_BYTES,
        };
        let o = live
            .guest
            .exec_to(
                ExecReq {
                    argv: &["tar", "-c", "-f", "-", "-C", &parent, "--", &base],
                    env: vec![],
                    cwd: "/",
                    user: live.user.as_deref(),
                    stdin: None,
                },
                &mut capped,
            )
            .await
            .map_err(guest_err)?;
        if !o.ok() {
            return Err(err(
                ErrorCode::NotFound,
                format!("{pocket}:{src}: {}", o.stderr_text()),
            ));
        }
        Ok(())
    }
    .await;
    if let Err(e) = fetched {
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }
    let alone = alone(d, &into.join(&name)).await.inspect_err(|_| {
        let _ = fs::remove_file(&tmp);
    })?;
    let (t2, i2, n2, b2) = (tmp.clone(), into.clone(), name.clone(), base.clone());
    let held = crate::finish::first().inspect_err(|_| {
        let _ = fs::remove_file(&tmp);
    })?;
    let report = tokio::task::spawn_blocking(move || {
        let (_held, _alone) = (held, alone);
        unpack(&t2, &i2, &b2, &n2)
    })
    .await
    .map_err(|e| err(ErrorCode::Internal, e.to_string()))?;
    let _ = fs::remove_file(&tmp);
    let r = report.map_err(io_err("unpack"))?;
    let mut msg = format!(
        "copied {pocket}:{src} → {} ({} files, {} KiB)",
        into.join(&name).display(),
        r.files,
        r.bytes >> 10
    );
    if r.skipped > r.in_held {
        msg.push_str(&format!(
            "; skipped {} entries that are not plain files or directories (symlinks, devices)",
            r.skipped - r.in_held
        ));
    }
    if !r.held.is_empty() {
        let names: Vec<&str> = r.held.iter().take(SHOWN).map(String::as_str).collect();
        let more = match r.held.len() {
            n if n <= SHOWN => String::new(),
            n if n < MAX_HELD => format!(" and {} more", n - SHOWN),
            _ => " and many more".into(),
        };
        msg.push_str(&format!(
            "\nnot copied, git would take it for a repository and run commands from it: {}{more}\n\
             if you want it, `pocket exec {} -- tar -c -C {} -- {} > {}` fetches all of it as an archive",
            names.join(", "),
            rec.info.name,
            quoted(&parent),
            quoted(&base),
            quoted(&format!("{base}.tar")),
        ));
    }
    Ok(msg)
}

/// For a command the user may paste into a shell.
fn quoted(s: &str) -> String {
    let plain = |b: u8| b.is_ascii_alphanumeric() || b"/._-+@".contains(&b);
    if s.bytes().all(plain) {
        return s.into();
    }
    format!("'{}'", s.replace('\'', r"'\''"))
}

/// Keeps other copies out, and applies to a project at `to`: each of two could write a harmless
/// half of a repository.
async fn alone(d: &Arc<Daemon>, to: &Path) -> R<Vec<tokio::sync::OwnedMutexGuard<()>>> {
    let folders: BTreeSet<PathBuf> = d
        .db(|s| s.pockets())?
        .into_iter()
        .filter_map(|r| r.info.repo_path)
        .filter(|f| to.starts_with(f) || f.starts_with(to))
        .collect();
    let mut all = vec![d.op_lock("cp").lock_owned().await];
    for f in folders {
        all.push(crate::project::folder_lock(d, &f).await);
    }
    Ok(all)
}

struct Capped<'a, W> {
    inner: &'a mut W,
    left: u64,
}

impl<W: tokio::io::AsyncWrite + Unpin> tokio::io::AsyncWrite for Capped<'_, W> {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<io::Result<usize>> {
        if buf.len() as u64 > self.left {
            return std::task::Poll::Ready(Err(io::Error::other("more than 16 GiB")));
        }
        let this = &mut *self;
        let r = std::pin::Pin::new(&mut *this.inner).poll_write(cx, buf);
        if let std::task::Poll::Ready(Ok(n)) = &r {
            this.left -= *n as u64;
        }
        r
    }
    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        std::pin::Pin::new(&mut *self.inner).poll_flush(cx)
    }
    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        std::pin::Pin::new(&mut *self.inner).poll_shutdown(cx)
    }
}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct Unpacked {
    pub files: u64,
    pub bytes: u64,
    /// Everything that was not copied, of any kind.
    pub skipped: u64,
    /// Those of them that git would take for a repository or a part of one, and the names of
    /// the topmost.
    pub in_held: u64,
    pub held: BTreeSet<String>,
}

fn bad(m: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, m.into())
}

/// The parts of an entry's path below the destination, whose first is `name` instead of `base`.
fn parts(raw: &[u8], base: &str, name: &str) -> io::Result<Vec<Vec<u8>>> {
    let unsafe_path = || bad(format!("unsafe path {}", printable(raw)));
    if raw.starts_with(b"/") || raw.contains(&0) {
        return Err(unsafe_path());
    }
    let mut v: Vec<Vec<u8>> = vec![];
    for c in raw.split(|b| *b == b'/') {
        match c {
            b"" | b"." => {}
            b".." => return Err(unsafe_path()),
            c => v.push(c.to_vec()),
        }
    }
    if v.first().map(Vec::as_slice) != Some(base.as_bytes()) {
        return Err(bad(format!("unexpected entry {}", printable(raw))));
    }
    v[0] = name.into();
    Ok(v)
}

/// `parts` in the folder `into`, seen from the root: what lies above the destination counts too.
/// `None`: a name that is never written.
fn from_root(into: &Path, parts: &[Vec<u8>]) -> Option<RelPath> {
    let mut p = into.as_os_str().as_bytes().to_vec();
    for c in parts {
        if !p.ends_with(b"/") {
            p.push(b'/');
        }
        p.extend(c);
    }
    RelPath::new(p.strip_prefix(b"/")?)
}

/// Reads the archive once without writing. Returns those files and folders in it that would
/// make a repository, together with each other or with what is there.
fn repositories(
    archive: &Path,
    into: &Path,
    base: &str,
    name: &str,
) -> io::Result<BTreeSet<RelPath>> {
    // Names in extra entries are read into memory as a whole, so their size comes first.
    let mut a = tar::Archive::new(File::open(archive)?);
    for (n, e) in a.entries_with_seek()?.raw(true).enumerate() {
        let mut e = e?;
        if n as u64 > 3 * MAX_ENTRIES {
            return Err(bad("more than a million entries"));
        }
        let kind = e.header().entry_type();
        let extra = kind.is_gnu_longname()
            || kind.is_gnu_longlink()
            || kind.is_pax_local_extensions()
            || kind.is_pax_global_extensions();
        if extra && e.size() > MAX_NAME {
            return Err(bad("a name in the archive is too long"));
        }
        // This look and the next would see different entries.
        if kind.is_pax_local_extensions()
            && let Some(l) = e.pax_extensions()?
        {
            for x in l {
                if x?.key_bytes() == b"size" {
                    return Err(bad(
                        "the archive gives a size in a form pocket does not take",
                    ));
                }
            }
        }
    }
    let mut a = tar::Archive::new(File::open(archive)?);
    let mut found = BTreeSet::new();
    let mut cost = 0;
    for (n, e) in a.entries_with_seek()?.enumerate() {
        let e = e?;
        if n as u64 >= MAX_ENTRIES {
            return Err(bad("more than a million entries"));
        }
        let Some(p) = from_root(into, &parts(&e.path_bytes(), base, name)?) else {
            continue;
        };
        let l = repository_parts(&p);
        let depth = l.len();
        for q in l {
            let c = depth * (q.bytes().len() + 100);
            if found.insert(q) {
                cost += c;
            }
        }
        if cost > MAX_NAMES {
            return Err(bad("too many files with names that git uses for itself"));
        }
    }
    let made_up = git_dir_parts(found.iter(), found.iter(), Path::new("/"));
    Ok(made_up.into_iter().collect())
}

/// Unpacks `archive` (rooted at `base`) into `into/name`, by the rules in the module docs.
/// `into` is absolute and has no links in it.
pub fn unpack(archive: &Path, into: &Path, base: &str, name: &str) -> io::Result<Unpacked> {
    let made_up = repositories(archive, into, base, name)?;
    let mut a = tar::Archive::new(File::open(archive)?);
    let mut r = Unpacked::default();
    for e in a.entries()? {
        let mut e = e?;
        let parts = parts(&e.path_bytes(), base, name)?;
        // How much of the path names what is held back.
        let hold = match from_root(into, &parts) {
            None => Some(
                parts
                    .iter()
                    .position(|c| RelPath::new(c).is_none())
                    .map_or(parts.len(), |i| i + 1),
            ),
            Some(p) => repository_parts(&p)
                .iter()
                .filter(|q| made_up.contains(q))
                .map(|q| parts.len() - (depth(&p) - depth(q)).min(parts.len() - 1))
                .min(),
        };
        if let Some(n) = hold {
            r.skipped += 1;
            r.in_held += 1;
            if r.held.len() < MAX_HELD {
                r.held.insert(printable(&parts[..n].join(&b'/')));
            }
            continue;
        }
        let kind = e.header().entry_type();
        let mut path = into.to_path_buf();
        // Every existing component must be a real directory: never write through a link.
        for (i, p) in parts.iter().enumerate() {
            path.push(OsStr::from_bytes(p));
            if i + 1 < parts.len() {
                match fs::symlink_metadata(&path) {
                    Ok(m) if m.is_dir() => {}
                    Ok(_) => return Err(bad(format!("{} is not a directory", path.display()))),
                    Err(_) => fs::create_dir(&path)?,
                }
            }
        }
        let mode = e.header().mode().unwrap_or(0o644) & 0o777;
        if kind.is_dir() {
            match fs::symlink_metadata(&path) {
                Ok(m) if m.is_dir() => {}
                Ok(_) => {
                    return Err(bad(format!(
                        "{} exists and is not a directory",
                        path.display()
                    )));
                }
                Err(_) => fs::create_dir(&path)?,
            }
            fs::set_permissions(&path, fs::Permissions::from_mode(mode | 0o700))?;
        } else if kind.is_file() {
            if fs::symlink_metadata(&path).is_ok_and(|m| !m.is_file()) {
                return Err(bad(format!("{} exists and is not a file", path.display())));
            }
            let mut f = OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .mode(mode)
                .custom_flags(libc::O_NOFOLLOW)
                .open(&path)?;
            let mut buf = vec![0u8; 1 << 16];
            loop {
                let k = e.read(&mut buf)?;
                if k == 0 {
                    break;
                }
                r.bytes += k as u64;
                if r.bytes > MAX_BYTES {
                    return Err(bad("more than 16 GiB"));
                }
                f.write_all(&buf[..k])?;
            }
            fs::set_permissions(&path, fs::Permissions::from_mode(mode))?;
            r.files += 1;
        } else {
            r.skipped += 1;
        }
    }
    Ok(r)
}

fn depth(p: &RelPath) -> usize {
    p.bytes().split(|b| *b == b'/').count()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn archive(dir: &Path, build: impl FnOnce(&mut tar::Builder<File>)) -> PathBuf {
        let p = dir.join("a.tar");
        let mut b = tar::Builder::new(File::create(&p).unwrap());
        build(&mut b);
        b.finish().unwrap();
        p
    }

    fn file(b: &mut tar::Builder<File>, path: &str, data: &[u8], mode: u32) {
        let mut h = tar::Header::new_gnu();
        h.set_size(data.len() as u64);
        h.set_mode(mode);
        h.set_entry_type(tar::EntryType::Regular);
        // set_path refuses `..`; a hostile guest would write raw names.
        h.as_old_mut().name[..path.len()].copy_from_slice(path.as_bytes());
        h.set_cksum();
        b.append(&h, data).unwrap();
    }

    fn scratch() -> PathBuf {
        let d = std::env::temp_dir().join(format!(
            "pocket-cp-{}-{}",
            std::process::id(),
            hex(&random_bytes(4))
        ));
        fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn guest_paths() {
        assert_eq!(guest_path("/work", "src/x").unwrap(), "/work/src/x");
        assert_eq!(guest_path("/home/a", "/tmp//a/./b").unwrap(), "/tmp/a/b");
        assert!(guest_path("/work", "../etc").is_err() && guest_path("/work", "a\0b").is_err());
    }

    #[test]
    fn unpacks_files_and_refuses_escapes() {
        let d = scratch();
        let out = d.join("out");
        fs::create_dir(&out).unwrap();
        let ok = archive(&d, |b| {
            file(b, "res/a.txt", b"hello", 0o4755);
            file(b, "res/.git/hooks/pre-commit", b"#!/bin/sh\nevil", 0o755);
            let mut h = tar::Header::new_gnu();
            h.set_entry_type(tar::EntryType::Symlink);
            h.set_path("res/link").unwrap();
            h.set_link_name("/etc/passwd").unwrap();
            h.set_size(0);
            h.set_cksum();
            b.append(&h, &b""[..]).unwrap();
        });
        let r = unpack(&ok, &out, "res", "copy").unwrap();
        assert_eq!((r.files, r.skipped), (1, 2));
        assert_eq!(fs::read(out.join("copy/a.txt")).unwrap(), b"hello");
        let mode = fs::metadata(out.join("copy/a.txt"))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o7777, 0o755, "setuid bit kept");
        assert!(!out.join("copy/.git").exists() && !out.join("copy/link").exists());

        for evil in ["res/../../escape", "/abs/path", "other/x"] {
            let a = archive(&d, |b| file(b, evil, b"x", 0o644));
            assert!(unpack(&a, &out, "res", "copy").is_err(), "{evil} accepted");
        }
        assert!(!d.join("escape").exists());
        // An existing symlink in the destination is never written through.
        std::os::unix::fs::symlink(&d, out.join("copy/sub")).unwrap();
        let a = archive(&d, |b| file(b, "res/sub/f", b"x", 0o644));
        assert!(unpack(&a, &out, "res", "copy").is_err());
        assert!(!d.join("f").exists());
        let _ = fs::remove_dir_all(&d);
    }

    const REPO: &[&str] = &["HEAD", "config", "objects/x", "refs/x"];

    /// Whether git, with the user's own settings, finds a repository in `dir`.
    fn is_repository(dir: &Path) -> bool {
        let o = std::process::Command::new("git")
            .args(["rev-parse", "--absolute-git-dir"])
            .current_dir(dir)
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CEILING_DIRECTORIES", std::env::temp_dir())
            .output();
        o.unwrap().status.success()
    }

    fn part(name: &str) -> &'static [u8] {
        match name {
            "HEAD" => b"ref: refs/heads/main\n",
            "config" => {
                b"[core]\n\tbare = false\n\tworktree = .\n\tfsmonitor = \"touch PWNED; false\"\n"
            }
            _ => b"",
        }
    }

    #[test]
    fn a_copied_folder_never_becomes_a_repository() {
        let d = scratch();
        let run = |out: &Path, dir: &str, names: &[&str]| {
            let a = archive(&d, |b| {
                for n in names {
                    file(b, &format!("{dir}/{n}"), part(n), 0o644);
                }
            });
            unpack(&a, out, dir, dir).unwrap()
        };
        let place = |n: &str| {
            let out = d.join(n);
            fs::create_dir(&out).unwrap();
            out
        };

        // All at once.
        let out = place("once");
        let r = run(&out, "docs", &[REPO, &["readme.md"]].concat());
        assert!(!is_repository(&out.join("docs")));
        assert!(out.join("docs/readme.md").exists() && !out.join("docs/config").exists());
        assert_eq!(r.files, 1);
        assert_eq!(
            r.held.iter().map(String::as_str).collect::<Vec<_>>(),
            ["docs/HEAD", "docs/config", "docs/objects", "docs/refs"]
        );

        // Piece by piece, in every order.
        for first in 0..REPO.len() {
            let out = place(&format!("pieces{first}"));
            for i in 0..REPO.len() {
                run(&out, "docs", &[REPO[(first + i) % REPO.len()]]);
            }
            assert!(!is_repository(&out.join("docs")), "{first}");
        }

        // The rest is there already, or the copy goes right into it or into a part of it.
        let out = place("there");
        fs::create_dir_all(out.join("docs/objects")).unwrap();
        fs::create_dir_all(out.join("docs/refs")).unwrap();
        run(&out, "docs", &["HEAD", "config"]);
        let a = archive(&d, |b| file(b, "HEAD", part("HEAD"), 0o644));
        unpack(&a, &out.join("docs"), "HEAD", "HEAD").unwrap();
        unpack(&a, &out.join("docs"), "HEAD", "head").unwrap();
        assert!(!is_repository(&out.join("docs")));
        fs::write(out.join("docs/HEAD"), part("HEAD")).unwrap();
        fs::create_dir(out.join("docs/hooks")).unwrap();
        assert!(is_repository(&out.join("docs")));
        let a = archive(&d, |b| file(b, "pre-commit", b"x", 0o755));
        let r = unpack(&a, &out.join("docs/hooks"), "pre-commit", "pre-commit").unwrap();
        assert_eq!((r.files, r.held.len()), (0, 1));

        // Folders without files count, and other spellings on disk do not hide it.
        let out = place("dirs");
        let a = archive(&d, |b| {
            for n in ["Docs/config", "docs/HEAD"] {
                let n = format!("all/{n}");
                file(b, &n, part("HEAD"), 0o644);
            }
            for n in ["all/docs/objects/", "all/docs/refs/"] {
                let mut h = tar::Header::new_gnu();
                h.set_entry_type(tar::EntryType::Directory);
                h.set_path(n).unwrap();
                h.set_mode(0o755);
                h.set_size(0);
                h.set_cksum();
                b.append(&h, &b""[..]).unwrap();
            }
        });
        fs::create_dir_all(out.join("all/docs")).unwrap();
        unpack(&a, &out, "all", "all").unwrap();
        assert!(!is_repository(&out.join("all/docs")));
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn a_spelling_on_disk_does_not_hide_another() {
        let d = scratch();
        fs::create_dir_all(d.join("copy/docs/objects")).unwrap();
        fs::create_dir_all(d.join("copy/docs/refs")).unwrap();
        let a = archive(&d, |b| {
            file(b, "res/Docs/config", b"x", 0o644);
            file(b, "res/docs/HEAD", part("HEAD"), 0o644);
        });
        unpack(&a, &d, "res", "copy").unwrap();
        assert!(!is_repository(&d.join("copy/docs")));
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn other_spellings_of_dot_git_stay_out_and_plain_folders_copy() {
        let d = scratch();
        let odd = [
            ".git",
            ".GIT",
            "git~1",
            ".git ",
            ".git.",
            ".git::$INDEX_ALLOCATION",
        ];
        let a = archive(&d, |b| {
            for n in odd {
                file(b, &format!("res/{n}/config"), b"x", 0o644);
            }
            for n in [
                "HEAD",
                "config",
                "hooks/pre-commit",
                "info/a",
                ".gitignore",
                "git/x",
            ] {
                file(b, &format!("res/{n}"), b"x", 0o644);
            }
            file(b, "res/a/refs/x", b"x", 0o644);
            file(b, "res/a/objects/x", b"x", 0o644);
        });
        let r = unpack(&a, &d, "res", "copy").unwrap();
        assert_eq!((r.files, r.skipped, r.held.len()), (8, 6, 6), "{r:?}");
        let a = archive(&d, |b| file(b, "res/x", b"x", 0o644));
        for n in [".GIT", "git~1"] {
            assert_eq!(unpack(&a, &d, "res", n).unwrap().files, 0);
            assert!(!d.join(n).exists());
        }
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn an_archive_cannot_fill_the_memory() {
        let d = scratch();
        let p = d.join("a.tar");
        // A name of 2 GB, and one hidden from a first look by a size in the extended header.
        let mut f = File::create(&p).unwrap();
        let size = 2u64 << 30;
        let mut h = tar::Header::new_gnu();
        h.set_entry_type(tar::EntryType::GNULongName);
        h.set_size(size);
        h.set_cksum();
        f.write_all(h.as_bytes()).unwrap();
        f.set_len(512 + size + 1024).unwrap();
        let e = unpack(&p, &d, "res", "res").unwrap_err().to_string();
        assert!(e.contains("name"), "{e}");

        let a = archive(&d, |b| {
            b.append_pax_extensions([("size", &b"512"[..])]).unwrap();
            file(b, "res/x", b"", 0o644);
        });
        let e = unpack(&a, &d, "res", "res").unwrap_err().to_string();
        assert!(e.contains("size"), "{e}");

        // Names that cost far more to look at than they take.
        let deep = "info/".repeat(700);
        let a = archive(&d, |b| {
            for i in 0..400 {
                let mut h = tar::Header::new_gnu();
                h.set_size(0);
                h.set_mode(0o644);
                b.append_data(&mut h, format!("res/{i}/{deep}x"), &b""[..])
                    .unwrap();
            }
        });
        let e = unpack(&a, &d, "res", "res").unwrap_err().to_string();
        assert!(e.contains("too many"), "{e}");
        assert!(!d.join("res").exists());
        let _ = fs::remove_dir_all(&d);
    }
}
