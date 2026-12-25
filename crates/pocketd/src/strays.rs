//! VMs that build images and templates belong to no VM of the user and are recorded nowhere. They
//! must not outlive the pocketd that started them, however it ends.
//!
//! Only what `mark` was called for is ever ended. "Not in the database" would not do: a pocketd
//! with another data folder shares the runtime folder, and does not know the VMs in it.

use std::ffi::OsStr;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::time::Duration;

use crate::paths::Paths;

const MARK: &str = "helper";

/// Before a helper VM starts in the runtime folder `dir`.
pub fn mark(paths: &Paths, dir: &Path) -> std::io::Result<()> {
    std::fs::create_dir_all(dir)?;
    std::fs::write(dir.join(MARK), paths.data.as_os_str().as_bytes())
}

fn marked(paths: &Paths) -> Vec<PathBuf> {
    ["p", "t"]
        .iter()
        .flat_map(|k| std::fs::read_dir(paths.runtime.join(k)))
        .flat_map(|dirs| dirs.flatten())
        .map(|d| d.path())
        .filter(|d| {
            std::fs::read(d.join(MARK)).is_ok_and(|m| m == paths.data.as_os_str().as_bytes())
        })
        .collect()
}

/// Every VM's process, with its runtime folder.
pub fn vms() -> Vec<(i32, PathBuf)> {
    let dir = |pid: i32| {
        let args = std::fs::read(format!("/proc/{pid}/cmdline")).ok()?;
        let mut args = args
            .split(|b| *b == 0)
            .skip_while(|a| *a != b"--api-socket");
        let sock = Path::new(OsStr::from_bytes(args.nth(1)?));
        (sock.file_name()? == "api.sock").then(|| sock.parent().map(Path::to_path_buf))?
    };
    let all = std::fs::read_dir("/proc").into_iter().flatten().flatten();
    all.filter_map(|e| e.file_name().to_str()?.parse().ok())
        .filter_map(|pid| Some((pid, dir(pid)?)))
        .collect()
}

/// Processes of the VM whose runtime folder is `dir`.
pub fn vm_in(dir: &Path) -> Vec<i32> {
    let all = vms().into_iter();
    all.filter_map(|(pid, d)| (d == dir).then_some(pid))
        .collect()
}

/// Ends a VM's process that no record knows.
pub async fn end_process(pid: i32) {
    let pid = pid as u32;
    if let Some(start) = pocket_vmm::process::start_time(pid) {
        pocket_vmm::process::kill(pid, start, libc::SIGKILL);
        let _ = pocket_vmm::process::wait_exit(pid, start).await;
    }
}

/// Ends all helper VMs. Only while nothing is being built: before pocketd begins its work, and
/// after all of it.
pub fn end(paths: &Paths) {
    for dir in marked(paths) {
        for _ in 0..200 {
            let left = vm_in(&dir);
            if left.is_empty() {
                break;
            }
            for pid in left {
                // SAFETY: plain kill(2) on a process of this user, looked at just now.
                unsafe { libc::kill(pid, libc::SIGKILL) };
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        tracing::info!("ended the helper VM in {}", dir.display());
        let _ = std::fs::remove_dir_all(dir);
    }
    let dirs = std::fs::read_dir(paths.pocket_dir(""))
        .into_iter()
        .flatten();
    for dir in dirs.flatten() {
        if is_builder(&dir.file_name().to_string_lossy()) {
            let _ = std::fs::remove_dir_all(dir.path());
        }
    }
}

/// Ids of builders, see `presets::build`; those of VMs have 16 digits.
pub fn is_builder(id: &str) -> bool {
    id.len() == 15 && id.starts_with('b') && id.bytes().all(|b| b.is_ascii_hexdigit())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_marked_vms_of_the_same_data_folder_are_ended() {
        let root = std::env::temp_dir().join(format!("pocket-strays-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let paths = |data: &str| Paths {
            runtime: root.join("run"),
            data: root.join(data),
            ..Paths::from_env()
        };
        let (ours, theirs) = (paths("ours"), paths("theirs"));
        let dir = |d: &str| ours.runtime.join(d);
        mark(&ours, &dir("p/b00000000001")).unwrap();
        mark(&ours, &dir("t/00000002")).unwrap();
        mark(&theirs, &dir("p/b00000000003")).unwrap();
        std::fs::create_dir_all(dir("p/000000000004")).unwrap();
        for id in ["bf360f670e9261e", "bf360f670e9261e0"] {
            std::fs::create_dir_all(ours.pocket_dir(id)).unwrap();
        }
        let vm = |d: &str| {
            std::process::Command::new("sh")
                .args(["-c", "read -r x; :", "vm", "--api-socket"])
                .arg(dir(d).join("api.sock"))
                .stdin(std::process::Stdio::piped())
                .spawn()
                .unwrap()
        };
        let mut all = [
            "p/b00000000001",
            "t/00000002",
            "p/b00000000003",
            "p/000000000004",
        ]
        .map(vm);
        std::thread::scope(|s| {
            // Ended processes stay in /proc until somebody waits for them.
            let [a, b, _, _] = &mut all;
            s.spawn(|| a.wait());
            s.spawn(|| b.wait());
            std::thread::sleep(Duration::from_millis(100));
            end(&ours);
        });
        let lives: Vec<bool> = all
            .iter_mut()
            .map(|c| c.try_wait().unwrap().is_none())
            .collect();
        for c in &mut all {
            let _ = c.kill();
            let _ = c.wait();
        }
        assert_eq!(lives, [false, false, true, true]);
        assert!(!dir("p/b00000000001").exists() && dir("p/000000000004").exists());
        assert!(!ours.pocket_dir("bf360f670e9261e").exists());
        assert!(ours.pocket_dir("bf360f670e9261e0").exists());
        std::fs::remove_dir_all(&root).unwrap();
    }
}
