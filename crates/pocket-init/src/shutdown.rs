//! Clean shutdown: stop every process, then leave the pocket disk consistent (unmounted
//! binds, ext4 remounted read-only so its journal is committed and the fs marked clean).

use std::fs;
use std::time::{Duration, Instant};

use crate::boot::DISK;
use crate::{log, reaper, sys};

const PF_KTHREAD: u64 = 0x0020_0000;

/// Pids of live user-space processes other than ourselves (zombies count as gone).
fn user_processes() -> Vec<i32> {
    let Ok(dir) = fs::read_dir("/proc") else {
        return vec![];
    };
    dir.filter_map(|e| e.ok()?.file_name().to_str()?.parse::<i32>().ok())
        .filter(|&pid| pid != 1)
        .filter(|pid| {
            let Some(f) = stat(*pid) else {
                return false;
            };
            let state = f.first().map_or("Z", String::as_str);
            let flags: u64 = f.get(6).and_then(|v| v.parse().ok()).unwrap_or(PF_KTHREAD);
            state != "Z" && state != "X" && flags & PF_KTHREAD == 0
        })
        .collect()
}

/// Interactive shells do. A process that is gone by now needs no waiting for either.
fn ignores_sigterm(pid: i32) -> bool {
    let Ok(status) = fs::read_to_string(format!("/proc/{pid}/status")) else {
        return true;
    };
    status
        .lines()
        .find_map(|l| l.strip_prefix("SigIgn:"))
        .and_then(|m| u64::from_str_radix(m.trim(), 16).ok())
        .is_some_and(|m| m & (1 << (libc::SIGTERM - 1)) != 0)
}

/// The fields of `/proc/PID/stat` after the name: state, parent, group, session, terminal, the
/// terminal's foreground group, …
fn stat(pid: i32) -> Option<Vec<String>> {
    let all = fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let rest = all.get(all.rfind(')')? + 2..)?;
    Some(rest.split_whitespace().map(String::from).collect())
}

fn runs_one_of(pid: i32, programs: &[&str]) -> bool {
    let Ok(exe) = fs::read_link(format!("/proc/{pid}/exe")) else {
        return false;
    };
    let name = exe.file_name().unwrap_or_default().to_string_lossy();
    // So the kernel names one that an update replaced meanwhile.
    programs.contains(&name.strip_suffix(" (deleted)").unwrap_or(&name))
}

/// Whether it is a shell that its terminal belongs to now.
fn in_front(pid: i32) -> bool {
    stat(pid).is_some_and(|f| f.len() > 5 && f[4] != "0" && f[2] == f[5])
        && runs_one_of(pid, &["bash", "zsh", "fish", "dash", "sh", "ksh"])
}

/// `sudo.ws` and `sudo-rs` are what Ubuntu's `sudo` leads to. They pass SIGTERM on and stay for as long as the shell they started, which ignores it.
fn waits_for_shell(pid: i32, all: &[i32]) -> bool {
    runs_one_of(pid, &["sudo", "sudo.ws", "sudo-rs", "su"]) && has_child(pid, all)
}

fn has_child(pid: i32, all: &[i32]) -> bool {
    let me = pid.to_string();
    all.iter()
        .any(|&p| stat(p).is_some_and(|f| f.get(1) == Some(&me)))
}

fn wait_gone(deadline: Instant) -> bool {
    // When, and to whom the hangup may go once more.
    let mut hung_up = None::<(Instant, Vec<i32>)>;
    loop {
        reaper::reap_all();
        let left = user_processes();
        if left.is_empty() {
            return true;
        }
        // Not before the others are done: a shell passes the hangup on to its jobs, and one
        // still saving its work after SIGTERM would die of it.
        if hung_up.is_none()
            && left
                .iter()
                .all(|&p| ignores_sigterm(p) || waits_for_shell(p, &left))
        {
            // Asked before: a shell inside another loses its terminal when the outer one ends.
            let front = left.iter().copied().filter(|&p| in_front(p)).collect();
            for &p in &left {
                let _ = sys::kill(p, libc::SIGHUP);
            }
            hung_up = Some((Instant::now(), front));
        }
        // bash misses it now and then, when it comes just before the prompt. Only a shell that
        // sits there gets it again: to anyone else it would mean to stop saving, or to begin
        // that anew.
        if let Some((at, front)) = &mut hung_up
            && at.elapsed() > Duration::from_millis(200)
        {
            for p in std::mem::take(front) {
                if left.contains(&p) && !has_child(p, &left) {
                    let _ = sys::kill(p, libc::SIGHUP);
                }
            }
        }
        if Instant::now() >= deadline {
            return false;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
}

/// The host waits for longer than all of this can take.
const FOR_CONTAINERS: Duration = Duration::from_secs(5);

pub fn shutdown(timeout_ms: u32) -> Result<(), String> {
    crate::docker::stop(FOR_CONTAINERS);
    let _ = sys::kill(-1, libc::SIGTERM);
    if !wait_gone(Instant::now() + Duration::from_millis(timeout_ms as u64)) {
        log!(
            "shutdown: {} processes ignored SIGTERM, killing",
            user_processes().len()
        );
        let _ = sys::kill(-1, libc::SIGKILL);
        if !wait_gone(Instant::now() + Duration::from_secs(5)) {
            return Err(format!(
                "processes survived SIGKILL: {:?}",
                user_processes()
            ));
        }
    }
    // SAFETY: plain syscall.
    unsafe { libc::sync() };
    let mut errs = vec![];
    let old_home = std::path::Path::new(DISK).join("home").is_dir();
    // Before `/tmp`: a project can lie in it.
    let project = crate::project::mounted();
    for m in [project.as_deref().unwrap_or("/work"), "/tmp", "/home"] {
        if m == "/home" && !old_home {
            continue;
        }
        if let Err(e) = sys::umount(m) {
            errs.push(e.to_string());
        }
    }
    let ro = libc::MS_REMOUNT | libc::MS_RDONLY;
    if let Err(e) = sys::mount("", DISK, "", ro, None) {
        errs.push(format!("remount {DISK} read-only: {e}"));
    }
    // SAFETY: plain syscall.
    unsafe { libc::sync() };
    if errs.is_empty() {
        log!("shutdown: clean");
        Ok(())
    } else {
        Err(errs.join("; "))
    }
}
