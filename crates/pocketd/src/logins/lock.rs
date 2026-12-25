//! The locks the agents themselves take around their login files. pocketd renews logins too,
//! and a renewal token works only once: without the same lock one side would log the other out.

use std::io::Write as _;
use std::os::unix::fs::DirBuilderExt as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant, SystemTime};

use crate::daemon::{hex, random_bytes};

const HEARTBEAT: Duration = Duration::from_secs(2);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// mu: `<file>.lock/owner` with process, host and token; stale after 10 s without a touch
    /// or when the process is gone.
    Mu,
    /// Pi (`proper-lockfile`): an empty directory `<file>.lock`, stale after 30 s.
    Pi,
    /// OpenCode: `<name>.lock` with `heartbeat` and `meta.json`, stale after 60 s.
    OpenCode,
}

impl Kind {
    fn stale(self) -> Duration {
        Duration::from_secs(match self {
            Kind::Mu => 10,
            Kind::Pi => 30,
            Kind::OpenCode => 60,
        })
    }

    /// What the holder keeps touching.
    fn beat(self, dir: &Path) -> PathBuf {
        match self {
            Kind::OpenCode => dir.join("heartbeat"),
            _ => dir.to_path_buf(),
        }
    }
}

/// Held until dropped.
pub enum Lock {
    Dir(#[allow(dead_code)] DirLock),
    /// Codex: `flock` on `auth.lock`.
    File(#[allow(dead_code)] std::fs::File),
}

pub struct DirLock {
    dir: PathBuf,
    kind: Kind,
    token: String,
    stop: Arc<AtomicBool>,
    beat: Option<std::thread::JoinHandle<()>>,
}

fn hostname() -> String {
    let mut b = [0u8; 256];
    // SAFETY: gethostname writes at most `len` bytes into `b`.
    if unsafe { libc::gethostname(b.as_mut_ptr().cast(), b.len() - 1) } != 0 {
        return String::new();
    }
    let end = b.iter().position(|c| *c == 0).unwrap_or(0);
    String::from_utf8_lossy(&b[..end]).into_owned()
}

fn holder(dir: &Path, kind: Kind) -> Option<serde_json::Value> {
    let f = match kind {
        Kind::Mu => "owner",
        Kind::OpenCode => "meta.json",
        Kind::Pi => return None,
    };
    serde_json::from_slice(&std::fs::read(dir.join(f)).ok()?).ok()
}

/// Which lock folder it was, and when its holder last touched it.
#[derive(Debug, PartialEq, Eq)]
struct Seen {
    dev: u64,
    ino: u64,
    touched: SystemTime,
}

fn see(dir: &Path, kind: Kind) -> Option<Seen> {
    use std::os::unix::fs::MetadataExt as _;
    let m = std::fs::metadata(dir).ok()?;
    let beat = std::fs::metadata(kind.beat(dir)).and_then(|m| m.modified());
    Some(Seen {
        dev: m.dev(),
        ino: m.ino(),
        touched: beat.or_else(|_| m.modified()).ok()?,
    })
}

/// The lock folder, if its holder left it behind.
fn stale(dir: &Path, kind: Kind) -> Option<Seen> {
    // Before its holder is looked up: a folder that takes its place from here on is told apart.
    let seen = see(dir, kind)?;
    if kind == Kind::Mu
        && let Some(o) = holder(dir, kind)
        && o["host"].as_str() == Some(&hostname())
        && let Some(pid) = o["pid"].as_i64().and_then(|p| i32::try_from(p).ok())
        && pid > 0
    {
        // SAFETY: signal 0 only checks that the process exists.
        let gone = unsafe { libc::kill(pid, 0) } != 0
            && std::io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH);
        if gone {
            return Some(seen);
        }
    }
    SystemTime::now()
        .duration_since(seen.touched)
        .is_ok_and(|d| d > kind.stale())
        .then_some(seen)
}

/// Removes the lock folder if its holder left it behind. pocketd's own ones take turns, so that
/// what is judged is what is removed; against the agents, which know nothing of this turn, the
/// folder is checked once more after it was moved.
fn take_over(dir: &Path, kind: Kind, token: &str) -> bool {
    let Some(turn) = dir.parent().and_then(|p| std::fs::File::open(p).ok()) else {
        return false;
    };
    // Someone else's turn: look again after the usual pause.
    turn.try_lock().is_ok()
        && stale(dir, kind).is_some_and(|judged| take_away(dir, kind, &judged, token))
}

/// Removes the lock folder judged stale; `false` when it is still there or another one is.
fn take_away(dir: &Path, kind: Kind, judged: &Seen, token: &str) -> bool {
    let gone = dir.with_extension(format!("stale-{token}"));
    if see(dir, kind).as_ref() != Some(judged) || std::fs::rename(dir, &gone).is_err() {
        return false;
    }
    let same = see(&gone, kind).as_ref() == Some(judged);
    if !same && put_back(&gone, dir).is_ok() {
        return false;
    }
    let _ = std::fs::remove_dir_all(&gone);
    same
}

/// Not over a lock someone took meanwhile: a plain rename replaces an empty folder.
fn put_back(from: &Path, to: &Path) -> std::io::Result<()> {
    use std::os::unix::ffi::OsStrExt as _;
    let c = |p: &Path| std::ffi::CString::new(p.as_os_str().as_bytes());
    let (from, to) = (c(from)?, c(to)?);
    // SAFETY: both are NUL-terminated paths that live through the call.
    // Not `libc::renameat2`, which musl lacks.
    let r = unsafe {
        libc::syscall(
            libc::SYS_renameat2,
            libc::AT_FDCWD,
            from.as_ptr(),
            libc::AT_FDCWD,
            to.as_ptr(),
            libc::RENAME_NOREPLACE,
        )
    };
    match r {
        0 => Ok(()),
        _ => Err(std::io::Error::last_os_error()),
    }
}

fn touch(p: &Path) {
    if let Ok(f) = std::fs::File::open(p) {
        let _ = f.set_modified(SystemTime::now());
    }
}

fn claim(dir: &Path, kind: Kind, token: &str) -> std::io::Result<()> {
    std::fs::DirBuilder::new().mode(0o700).create(dir)?;
    let put = |name: &str, v: String| {
        std::fs::File::create_new(dir.join(name)).and_then(|mut f| f.write_all(v.as_bytes()))
    };
    let (pid, host) = (std::process::id(), hostname());
    let r = match kind {
        Kind::Mu => put(
            "owner",
            serde_json::json!({"pid": pid, "host": host, "token": token}).to_string(),
        ),
        Kind::Pi => Ok(()),
        Kind::OpenCode => put("heartbeat", String::new()).and_then(|()| {
            let at = crate::inject::rfc3339(crate::daemon::now_ms() / 1000);
            put(
                "meta.json",
                serde_json::json!({"token": token, "pid": pid, "hostname": host, "createdAt": at})
                    .to_string(),
            )
        }),
    };
    if r.is_err() {
        let _ = std::fs::remove_dir_all(dir);
    }
    r
}

/// Takes the lock directory `dir`, waiting up to `wait` for another holder.
pub fn dir(dir: PathBuf, kind: Kind, wait: Duration) -> std::io::Result<Lock> {
    if let Some(p) = dir.parent() {
        std::fs::create_dir_all(p)?;
    }
    let token = hex(&random_bytes(16));
    let end = Instant::now() + wait;
    let mut delay = Duration::from_millis(10);
    loop {
        match claim(&dir, kind, &token) {
            Ok(()) => break,
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                if stale(&dir, kind).is_some() && take_over(&dir, kind, &token) {
                    continue;
                }
                if Instant::now() >= end {
                    return Err(std::io::Error::other(format!(
                        "another program holds {}",
                        dir.display()
                    )));
                }
                std::thread::sleep(delay);
                delay = (delay * 2).min(Duration::from_millis(200));
            }
            Err(e) => return Err(e),
        }
    }
    let stop = Arc::new(AtomicBool::new(false));
    let (s2, beat) = (stop.clone(), kind.beat(&dir));
    let beat = std::thread::spawn(move || {
        while !s2.load(Ordering::Relaxed) {
            std::thread::park_timeout(HEARTBEAT);
            if !s2.load(Ordering::Relaxed) {
                touch(&beat);
            }
        }
    });
    Ok(Lock::Dir(DirLock {
        dir,
        kind,
        token,
        stop,
        beat: Some(beat),
    }))
}

impl Drop for DirLock {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(b) = self.beat.take() {
            b.thread().unpark();
            let _ = b.join();
        }
        // Taken over as stale while this process was stopped: it is someone else's now.
        let ours = self.kind == Kind::Pi
            || holder(&self.dir, self.kind)
                .is_some_and(|h| h["token"].as_str() == Some(&self.token));
        if ours {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }
}

/// An exclusive `flock` on `path`, created when missing.
pub fn file(path: &Path, wait: Duration) -> std::io::Result<Lock> {
    let f = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(path)?;
    let end = Instant::now() + wait;
    loop {
        match f.try_lock() {
            Ok(()) => return Ok(Lock::File(f)),
            Err(std::fs::TryLockError::WouldBlock) if Instant::now() < end => {
                std::thread::sleep(Duration::from_millis(50));
            }
            Err(std::fs::TryLockError::WouldBlock) => {
                return Err(std::io::Error::other(format!(
                    "another program holds {}",
                    path.display()
                )));
            }
            Err(std::fs::TryLockError::Error(e)) => return Err(e),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("pocket-lock-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    const SHORT: Duration = Duration::from_millis(100);

    #[test]
    fn one_holder_at_a_time() {
        let t = tmp("one");
        for kind in [Kind::Mu, Kind::Pi, Kind::OpenCode] {
            let d = t.join(format!("{kind:?}.lock"));
            let a = dir(d.clone(), kind, SHORT).unwrap();
            assert!(dir(d.clone(), kind, SHORT).is_err(), "{kind:?}");
            drop(a);
            assert!(!d.exists());
            drop(dir(d, kind, SHORT).unwrap());
        }
        let f = t.join("auth.lock");
        let a = file(&f, SHORT).unwrap();
        assert!(file(&f, SHORT).is_err());
        drop(a);
        file(&f, SHORT).unwrap();
        std::fs::remove_dir_all(&t).unwrap();
    }

    #[test]
    fn takes_over_only_what_was_left_behind() {
        let t = tmp("stale");
        let old = |d: &Path, s: u64| {
            let f = std::fs::File::open(d).unwrap();
            f.set_modified(SystemTime::now() - Duration::from_secs(s))
                .unwrap();
        };
        for (kind, young, dead) in [
            (Kind::Mu, 8, 11),
            (Kind::Pi, 25, 31),
            (Kind::OpenCode, 55, 61),
        ] {
            let d = t.join(format!("{kind:?}.lock"));
            std::fs::create_dir(&d).unwrap();
            old(&d, young);
            assert!(dir(d.clone(), kind, SHORT).is_err(), "{kind:?}");
            old(&d, dead);
            dir(d, kind, SHORT).unwrap();
        }
        // mu: a holder that is gone counts at once; one on another machine does not.
        let d = t.join("m.lock");
        let mut child = std::process::Command::new("true").spawn().unwrap();
        child.wait().unwrap();
        let own = |host: &str| {
            std::fs::create_dir_all(&d).unwrap();
            let o = serde_json::json!({"pid": child.id(), "host": host, "token": "x"});
            std::fs::write(d.join("owner"), o.to_string()).unwrap();
        };
        own("elsewhere");
        assert!(dir(d.clone(), Kind::Mu, SHORT).is_err());
        own(&hostname());
        let l = dir(d.clone(), Kind::Mu, SHORT).unwrap();
        // Taken from us meanwhile: not ours to remove.
        std::fs::write(d.join("owner"), r#"{"pid":1,"host":"h","token":"other"}"#).unwrap();
        drop(l);
        assert!(d.exists());
        std::fs::remove_dir_all(&t).unwrap();
    }

    /// Between the judgement and the removal another program took the stale lock over.
    #[test]
    fn a_fresh_lock_in_place_of_a_stale_one_stays() {
        let t = tmp("fresh");
        for kind in [Kind::Mu, Kind::Pi, Kind::OpenCode] {
            let d = t.join(format!("{kind:?}.lock"));
            let old = SystemTime::now() - Duration::from_secs(100);
            std::fs::create_dir(&d).unwrap();
            std::fs::File::open(&d).unwrap().set_modified(old).unwrap();
            let judged = stale(&d, kind).unwrap();
            std::fs::remove_dir(&d).unwrap();
            let theirs = dir(d.clone(), kind, SHORT).unwrap();
            assert!(!take_away(&d, kind, &judged, "x"), "{kind:?}");
            assert!(d.exists() && stale(&d, kind).is_none(), "{kind:?}");
            assert!(dir(d.clone(), kind, SHORT).is_err(), "{kind:?}");
            // The same when it comes between the last look and the move.
            let gone = t.join("moved");
            std::fs::rename(&d, &gone).unwrap();
            put_back(&gone, &d).unwrap();
            std::fs::create_dir(&gone).unwrap();
            assert!(put_back(&gone, &d).is_err(), "{kind:?}: replaced a lock");
            std::fs::remove_dir(&gone).unwrap();
            drop(theirs);
            assert!(!d.exists(), "{kind:?}: no longer its holder's");
        }
        assert_eq!(std::fs::read_dir(&t).unwrap().count(), 0, "left behind");
        std::fs::remove_dir_all(&t).unwrap();
    }

    #[test]
    fn a_stale_lock_that_cannot_be_removed_ends_in_an_error() {
        use std::os::unix::fs::PermissionsExt;
        let t = tmp("stuck");
        let d = t.join("a.lock");
        std::fs::create_dir(&d).unwrap();
        let old = SystemTime::now() - Duration::from_secs(100);
        std::fs::File::open(&d).unwrap().set_modified(old).unwrap();
        let mode = |m| std::fs::set_permissions(&t, std::fs::Permissions::from_mode(m)).unwrap();
        mode(0o500);
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || tx.send(dir(d, Kind::Pi, SHORT).is_err()));
        let r = rx.recv_timeout(Duration::from_secs(5));
        mode(0o700);
        assert_eq!(r, Ok(true), "it spins");
        std::fs::remove_dir_all(&t).unwrap();
    }

    /// Many that find the same stale lock at once: never two holders.
    #[test]
    fn one_of_many_takes_a_stale_lock_over() {
        use std::sync::atomic::AtomicUsize;
        let t = tmp("many");
        let d = t.join("a.lock");
        for _ in 0..4 {
            std::fs::create_dir(&d).unwrap();
            let old = SystemTime::now() - Duration::from_secs(100);
            std::fs::File::open(&d).unwrap().set_modified(old).unwrap();
            let (holders, most) = (AtomicUsize::new(0), AtomicUsize::new(0));
            std::thread::scope(|s| {
                for _ in 0..8 {
                    s.spawn(|| {
                        let l = dir(d.clone(), Kind::Mu, Duration::from_secs(20)).unwrap();
                        most.fetch_max(
                            holders.fetch_add(1, Ordering::SeqCst) + 1,
                            Ordering::SeqCst,
                        );
                        std::thread::sleep(Duration::from_millis(2));
                        holders.fetch_sub(1, Ordering::SeqCst);
                        drop(l);
                    });
                }
            });
            assert_eq!(most.into_inner(), 1);
        }
        std::fs::remove_dir_all(&t).unwrap();
    }
}
