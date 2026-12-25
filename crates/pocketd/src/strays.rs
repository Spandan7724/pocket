//! VMs that build images and templates belong to no VM of the user and are recorded nowhere. They
//! must not outlive the pocketd that started them, however it ends.

use std::collections::BTreeSet;
use std::ffi::OsStr;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::time::Duration;

use crate::daemon::Daemon;

/// The runtime folder of the VM that process `pid` runs, if it is one of this pocketd's.
fn runtime_of(pid: i32, ours: &Path) -> Option<PathBuf> {
    let args = std::fs::read(format!("/proc/{pid}/cmdline")).ok()?;
    let mut args = args
        .split(|b| *b == 0)
        .skip_while(|a| *a != b"--api-socket");
    let sock = Path::new(OsStr::from_bytes(args.nth(1)?));
    let dir = sock.parent()?;
    let kind = dir.parent()?;
    let known = kind == ours.join("p") || kind == ours.join("t");
    known.then(|| dir.to_path_buf())
}

fn find(ours: &Path, keep: &BTreeSet<PathBuf>) -> Vec<(i32, PathBuf)> {
    let all = std::fs::read_dir("/proc").into_iter().flatten().flatten();
    all.filter_map(|e| e.file_name().to_str()?.parse().ok())
        .filter_map(|pid| Some((pid, runtime_of(pid, ours)?)))
        .filter(|(_, dir)| !keep.contains(dir))
        .collect()
}

/// Ends all VMs that are not the user's. Only while nothing is being built: when pocketd starts,
/// and when it ends.
pub async fn end(d: &Daemon) {
    // Without the list anybody's VM could be among them.
    let Ok(all) = d.db(|s| s.pockets()) else {
        return;
    };
    let keep: BTreeSet<PathBuf> = all
        .iter()
        .map(|p| d.paths.pocket_runtime(&p.info.id))
        .collect();
    let found = find(&d.paths.runtime, &keep);
    for (pid, dir) in &found {
        tracing::info!("ending the VM in {}: it belongs to nothing", dir.display());
        // SAFETY: plain kill(2) on a process of this user, looked at just now.
        unsafe { libc::kill(*pid, libc::SIGKILL) };
    }
    for _ in 0..200 {
        if find(&d.paths.runtime, &keep).is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    for (_, dir) in found {
        let _ = std::fs::remove_dir_all(dir);
    }
    let known: BTreeSet<&str> = all.iter().map(|p| p.info.id.as_str()).collect();
    let dirs = std::fs::read_dir(d.paths.pocket_dir(""))
        .into_iter()
        .flatten();
    for dir in dirs.flatten() {
        let name = dir.file_name();
        let name = name.to_string_lossy();
        if is_builder(&name) && !known.contains(&*name) {
            let _ = std::fs::remove_dir_all(dir.path());
        }
    }
}

/// Ids of builders, see `presets::build`; those of VMs have 16 digits.
fn is_builder(id: &str) -> bool {
    id.len() == 15 && id.starts_with('b') && id.bytes().all(|b| b.is_ascii_hexdigit())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_vms_of_this_pocketd_that_nobody_knows_are_found() {
        let vm = |sock: &str| {
            std::process::Command::new("sh")
                .args(["-c", "read -r x; :", "vm", "--api-socket", sock])
                .stdin(std::process::Stdio::piped())
                .spawn()
                .unwrap()
        };
        let ours = Path::new("/run/made-up/pocket");
        let mut all = [
            vm("/run/made-up/pocket/p/b00000000001/api.sock"),
            vm("/run/made-up/pocket/t/00000002/api.sock"),
            vm("/run/made-up/pocket/p/000000000003/api.sock"),
            vm("/run/made-up/pocket2/p/000000000004/api.sock"),
            vm("/run/made-up/pocket/p/../../x/api.sock"),
        ];
        std::thread::sleep(Duration::from_millis(100));
        let keep = BTreeSet::from([ours.join("p/000000000003")]);
        let mut found: Vec<i32> = find(ours, &keep).into_iter().map(|f| f.0).collect();
        found.sort_unstable();
        let mut want = vec![all[0].id() as i32, all[1].id() as i32];
        want.sort_unstable();
        for c in &mut all {
            let _ = c.kill();
            let _ = c.wait();
        }
        assert_eq!(found, want);
        assert!(is_builder("bf360f670e9261e") && !is_builder("bf360f670e9261e0"));
    }
}
