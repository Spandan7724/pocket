//! Docker inside a VM (V18), when `setup` put it into the tools layer. It starts with the first
//! program that connects to its socket, so a VM where nobody uses it pays nothing.

use std::fs::{self, File};
use std::io;
use std::os::fd::AsRawFd;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixListener;
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::{Mutex, MutexGuard, OnceLock};
use std::time::{Duration, Instant};

use pocket_proto::guest::ExitStatus;

use crate::boot::DISK;
use crate::process::GLOBAL_ENV;
use crate::{log, reaper, sys, users};

/// From `guest/tools/docker.sh`. Docker that the user installed on their own is theirs to run.
const STARTER: &str = "/usr/local/lib/pocket/dockerd";
const SOCKET: &str = "/run/docker.sock";
const LOG: &str = "/var/log/docker.log";
/// The root folder is an overlay, and an image's layers cannot be stacked on another one, so
/// they lie beside it on the VM's disk.
const FOLDER: &str = "/var/lib/docker";

static STARTED: OnceLock<()> = OnceLock::new();
/// Of dockerd while it runs; `None` after [`stop`], from when on it does not start again.
static RUNNING: Mutex<Option<i32>> = Mutex::new(Some(0));

pub fn start(user: Option<&str>) -> io::Result<()> {
    if !Path::new(STARTER).exists() || STARTED.get().is_some() {
        return Ok(());
    }
    let on_disk = format!("{DISK}/docker");
    fs::create_dir_all(&on_disk)?;
    fs::set_permissions(&on_disk, fs::Permissions::from_mode(0o710))?;
    fs::create_dir_all(FOLDER)?;
    sys::bind_mount(&on_disk, FOLDER)?;
    let _ = fs::remove_file(SOCKET);
    let listener = UnixListener::bind(SOCKET)?;
    // Whoever may use it is root in the VM; the user is that anyway, through sudo.
    fs::set_permissions(SOCKET, fs::Permissions::from_mode(0o600))?;
    if let Some(u) = user.and_then(users::lookup) {
        sys::lchown(Path::new(SOCKET), u.uid, u.gid)?;
    }
    let _ = STARTED.set(());
    std::thread::spawn(move || serve(&listener));
    Ok(())
}

fn serve(listener: &UnixListener) {
    let mut failed = false;
    let mut kills = 0;
    loop {
        // Also after it was killed, as when a copy of the VM starts without its processes.
        if failed || !wants_to_run() {
            wait(listener);
        }
        let since = Instant::now();
        let ended = run(listener);
        let killed = matches!(ended, Ok(Some(ExitStatus::Signal(_))));
        match ended {
            Ok(Some(status)) => log!("dockerd ended: {status:?}; see {LOG}"),
            Ok(None) => return,
            Err(e) => log!("dockerd does not run: {e}"),
        }
        let soon = since.elapsed() < Duration::from_secs(20);
        kills = if killed && soon { kills + 1 } else { 0 };
        // Once is an accident, or a copy of the VM; again and again is too little memory.
        failed = soon && (!killed || kills == 3);
        if failed {
            kills = 0;
            // Whoever waits for an answer gets none; otherwise they would wait forever.
            hang_up(listener);
        }
        if failed || killed {
            std::thread::sleep(Duration::from_secs(1));
        }
    }
}

/// Containers that are to run whenever Docker does need it from the start.
fn wants_to_run() -> bool {
    let all = fs::read_dir(Path::new(FOLDER).join("containers"));
    all.into_iter()
        .flatten()
        .flatten()
        .any(|c| fs::read_to_string(c.path().join("hostconfig.json")).is_ok_and(|t| restarts(&t)))
}

fn restarts(host_config: &str) -> bool {
    let policy = host_config.split_once("\"RestartPolicy\":{\"Name\":\"");
    policy.is_some_and(|(_, p)| p.starts_with("always") || p.starts_with("unless-stopped"))
}

/// Lets every container end as it wants to, for databases: a signal to all processes at once
/// would not be the one they expect, and to Docker they would have crashed.
pub fn stop(limit: Duration) {
    let Some(pid @ 1..) = pid().take() else {
        return;
    };
    let _ = sys::kill(pid, libc::SIGTERM);
    let end = Instant::now() + limit;
    while Instant::now() < end && Path::new(&format!("/proc/{pid}")).exists() {
        reaper::reap_all();
        std::thread::sleep(Duration::from_millis(5));
    }
}

/// In a VM whose only way out is pocket's proxy, `docker pull` needs it like anyone else.
fn proxy() -> Vec<(String, String)> {
    let all = GLOBAL_ENV.lock().unwrap_or_else(|e| e.into_inner());
    all.iter()
        .filter(|(k, _)| k.to_ascii_lowercase().ends_with("_proxy"))
        .cloned()
        .collect()
}

fn pid() -> MutexGuard<'static, Option<i32>> {
    RUNNING.lock().unwrap_or_else(|e| e.into_inner())
}

fn wait(listener: &UnixListener) {
    let mut p = libc::pollfd {
        fd: listener.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    // SAFETY: one pollfd that we own.
    while unsafe { libc::poll(&mut p, 1, -1) } <= 0 {
        std::thread::sleep(Duration::from_millis(50));
    }
}

fn hang_up(listener: &UnixListener) {
    let _ = listener.set_nonblocking(true);
    while listener.accept().is_ok() {}
    let _ = listener.set_nonblocking(false);
}

/// Until it ends; `None` if the VM shuts down.
fn run(listener: &UnixListener) -> io::Result<Option<ExitStatus>> {
    // Left behind when a VM is copied or ends without notice; the numbers belong to others now.
    for pid in ["/run/docker.pid", "/run/docker/containerd/containerd.pid"] {
        let _ = fs::remove_file(pid);
    }
    let out = File::create(LOG)?;
    let mut cmd = Command::new(STARTER);
    cmd.env_clear()
        .env(
            "PATH",
            "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
        )
        .env("HOME", "/root")
        .env("LISTEN_FDS", "1")
        .envs(proxy())
        .current_dir("/")
        .stdin(Stdio::null())
        .stdout(out.try_clone()?)
        .stderr(out);
    let fd = listener.as_raw_fd();
    // SAFETY: only async-signal-safe calls run after fork.
    unsafe {
        cmd.pre_exec(move || {
            sys::unblock_all_signals()?;
            sys::cvt(libc::setsid())?;
            // As Docker's own service has it: containers inherit it, and databases need many.
            let files = libc::rlimit {
                rlim_cur: 1024,
                rlim_max: 524_288,
            };
            sys::cvt(libc::setrlimit(libc::RLIMIT_NOFILE, &files))?;
            // 3 is where a service finds its socket. dup2 onto itself would keep CLOEXEC.
            if fd == 3 {
                sys::cvt(libc::fcntl(3, libc::F_SETFD, 0))?;
            } else {
                sys::cvt(libc::dup2(fd, 3))?;
            }
            Ok(())
        });
    }
    let ended = {
        let mut running = pid();
        if running.is_none() {
            return Ok(None);
        }
        let (child, ended) = reaper::spawn_tracked(&mut cmd)?;
        *running = Some(child.id() as i32);
        ended
    };
    let status = ended.recv().map_err(io::Error::other)?;
    Ok(pid().as_mut().map(|p| {
        *p = 0;
        status
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn containers_that_restart_are_known() {
        let with = |name: &str| {
            format!(r#"{{"Binds":null,"RestartPolicy":{{"Name":"{name}","MaximumRetryCount":0}}}}"#)
        };
        assert!(restarts(&with("always")));
        assert!(restarts(&with("unless-stopped")));
        assert!(!restarts(&with("no")));
        assert!(!restarts(&with("on-failure")));
        assert!(!restarts("{}"));
    }
}
