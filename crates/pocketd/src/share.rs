//! Opt-in shared host directories (`pocket new --share-dir`) over virtio-fs, one virtiofsd
//! per share. Visibly flagged and never allowed to expose a git directory (D5): sharing a
//! repository would let the guest plant hooks that run on the host.

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use pocket_proto::rpc::{ErrorCode, ShareDir};
use tokio::task::JoinHandle;

use crate::daemon::{R, err};
use crate::guest::GuestConn;
use crate::paths::Paths;

const RESERVED: &[&str] = &[
    "/", "/bin", "/boot", "/dev", "/etc", "/lib", "/lib64", "/proc", "/run", "/sbin", "/sys",
    "/usr", "/var", "/work", "/home", "/root", "/tmp",
];

fn check_tree(dir: &Path, remaining: &mut usize) -> std::io::Result<bool> {
    let mut todo = vec![dir.to_owned()];
    while let Some(at) = todo.pop() {
        for e in std::fs::read_dir(at)? {
            let e = e?;
            *remaining = remaining
                .checked_sub(1)
                .ok_or_else(|| std::io::Error::other("too many files to check safely"))?;
            if e.file_name() == ".git" {
                return Ok(true);
            }
            if e.file_type()?.is_dir() {
                todo.push(e.path());
            }
        }
    }
    Ok(false)
}

pub fn validate(shares: &[ShareDir]) -> R<Vec<ShareDir>> {
    let mut out = vec![];
    for s in shares {
        let host = s.host.canonicalize().map_err(|e| {
            err(
                ErrorCode::BadRequest,
                format!("--share-dir {}: {e}", s.host.display()),
            )
        })?;
        if !host.is_dir() {
            return Err(err(
                ErrorCode::BadRequest,
                format!("{} is not a directory", host.display()),
            ));
        }
        let home = std::env::var_os("HOME")
            .map(PathBuf::from)
            .and_then(|p| p.canonicalize().ok());
        if home.as_ref().is_none_or(|p| p.starts_with(&host)) || host == Path::new("/") {
            return Err(err(
                ErrorCode::BadRequest,
                format!("refusing to share {}", host.display()),
            )
            .hint("share a specific directory below your home"));
        }
        if host
            .ancestors()
            .any(|a| a.join(".git").symlink_metadata().is_ok())
            || check_tree(&host, &mut 1_000_000).map_err(|e| {
                err(
                    ErrorCode::BadRequest,
                    format!("cannot check {} for repositories: {e}", host.display()),
                )
                .hint("share a smaller readable directory")
            })?
        {
            return Err(err(
                ErrorCode::BadRequest,
                format!("{} is or contains a git repository", host.display()),
            )
            .hint("repositories are cloned into VMs, never shared (a VM could plant git hooks that run on your machine); share a data directory instead"));
        }
        let guest = s.guest.trim_end_matches('/').to_string();
        let ok = guest.starts_with('/')
            && !guest.split('/').any(|c| c == "..")
            && !RESERVED.contains(&guest.as_str())
            && guest
                .bytes()
                .all(|b| b.is_ascii_graphic() && b != b'\'' && b != b'"');
        if !ok {
            return Err(err(
                ErrorCode::BadRequest,
                format!("invalid guest path {:?}", s.guest),
            )
            .hint("use an absolute path such as /mnt/data (not a system directory or /work)"));
        }
        out.push(ShareDir {
            host,
            guest,
            read_only: s.read_only,
        });
    }
    Ok(out)
}

fn virtiofsd(paths: &Paths) -> Option<PathBuf> {
    let bundled = paths.tool("virtiofsd");
    if bundled.is_absolute() && bundled.exists() {
        return Some(bundled);
    }
    for p in [
        "/usr/lib/virtiofsd",
        "/usr/libexec/virtiofsd",
        "/usr/bin/virtiofsd",
    ] {
        if Path::new(p).exists() {
            return Some(p.into());
        }
    }
    std::env::var_os("PATH").and_then(|path| {
        std::env::split_paths(&path)
            .map(|d| d.join("virtiofsd"))
            .find(|p| p.exists())
    })
}

fn supports(bin: &Path, opt: &str) -> bool {
    pocket_spawn::command(bin)
        .arg("--help")
        .output()
        .is_ok_and(|h| String::from_utf8_lossy(&h.stdout).contains(opt))
}

/// `auto` may show a file the host replaced up to a second late. Tests that share files with
/// the host's programs need it exact.
fn cache_mode() -> &'static str {
    #[cfg(debug_assertions)]
    if std::env::var_os("POCKETD_TEST_SHARE_EXACT").is_some() {
        return "never";
    }
    "auto"
}

/// Whether the virtiofsd behind `sock` answers. It listens before it enters its sandbox, and
/// where that is not allowed it ends right after: a socket alone proves nothing, and a VMM that
/// is given a dead one waits for it for a minute.
async fn answers(sock: &Path) -> bool {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    // VHOST_USER_GET_FEATURES: request, flags (version 1), size of the payload.
    let ask: Vec<u8> = [1u32, 1, 0].iter().flat_map(|n| n.to_le_bytes()).collect();
    let answer = async {
        let mut s = tokio::net::UnixStream::connect(sock).await?;
        s.write_all(&ask).await?;
        s.read_exact(&mut [0u8; 20]).await
    };
    matches!(
        tokio::time::timeout(Duration::from_secs(5), answer).await,
        Ok(Ok(_))
    )
}

/// Until `sock` is there or `child` has ended.
async fn listens(child: &mut tokio::process::Child, sock: &Path) -> bool {
    let deadline = Instant::now() + Duration::from_secs(5);
    while !sock.exists() && Instant::now() < deadline {
        if let Ok(Some(_)) = child.try_wait() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    sock.exists()
}

/// Starts virtiofsd for share `i`; it exits when the VMM disconnects. `host_ids`: the VM's
/// user has the host user's ids (V33).
pub async fn start_virtiofsd(
    paths: &Paths,
    rt: &Path,
    i: usize,
    s: &ShareDir,
    host_ids: bool,
) -> R<(PathBuf, JoinHandle<()>)> {
    let bin = virtiofsd(paths).ok_or_else(|| {
        err(
            ErrorCode::HostSetup,
            "virtiofsd is not installed (needed for --share-dir)",
        )
        .hint("install it (Arch: virtiofsd, Debian/Ubuntu: virtiofsd) or drop --share-dir")
    })?;
    if s.read_only && !supports(&bin, "--readonly") {
        return Err(err(
            ErrorCode::HostSetup,
            format!(
                "{} has no --readonly option, needed for a read-only share",
                bin.display()
            ),
        )
        .hint("upgrade virtiofsd (1.11 or newer), or share the directory writable"));
    }
    let sock = rt.join(format!("fs{i}.sock"));
    let marker = rt.join("unconfined-share");
    if i == 0 {
        let _ = std::fs::remove_file(&marker);
    }
    // An unprivileged user namespace confines virtiofsd to the shared directory; fall back to
    // no sandbox only where namespaces are unavailable.
    let start = |sandbox: &str| {
        let _ = std::fs::remove_file(&sock);
        let mut c = tokio::process::Command::from(pocket_vmm::cgroup::helper(&bin));
        c.arg("--socket-path")
            .arg(&sock)
            .arg("--shared-dir")
            .arg(&s.host)
            .args([
                "--sandbox",
                sandbox,
                "--cache",
                cache_mode(),
                "--log-level",
                "error",
            ])
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .kill_on_drop(false);
        if s.read_only {
            c.arg("--readonly");
        }
        // An image's own `dev` user is uid/gid 1000; map it to the host user so it owns what
        // it sees (older virtiofsd can't, and the share is then writable by guest root only).
        let (uid, gid) = unsafe { (libc::getuid(), libc::getgid()) };
        if !host_ids && (uid != 1000 || gid != 1000) && supports(&bin, "--translate-uid") {
            c.arg("--translate-uid")
                .arg(format!("map:1000:{uid}:1"))
                .arg("--translate-gid")
                .arg(format!("map:1000:{gid}:1"));
        }
        c.spawn().map_err(|e| {
            err(
                ErrorCode::HostSetup,
                format!("start {}: {e}", bin.display()),
            )
        })
    };
    for sandbox in ["namespace", "none"] {
        if sandbox == "namespace" {
            // It serves one connection and ends, so the one that is asked is not the one used.
            let mut child = start(sandbox)?;
            let works = listens(&mut child, &sock).await && answers(&sock).await;
            if !works
                || tokio::time::timeout(Duration::from_secs(2), child.wait())
                    .await
                    .is_err()
            {
                let _ = child.kill().await;
            }
            if !works {
                continue;
            }
        }
        let mut child = start(sandbox)?;
        if listens(&mut child, &sock).await {
            if sandbox == "none" {
                if let Err(e) = std::fs::write(&marker, []) {
                    let _ = child.kill().await;
                    return Err(err(
                        ErrorCode::HostSetup,
                        format!("cannot record the shared folder sandbox status: {e}"),
                    ));
                }
                tracing::warn!(
                    "virtiofsd for {} runs without a namespace sandbox (unprivileged user namespaces unavailable)",
                    s.host.display()
                );
            }
            let task = tokio::spawn(async move {
                let _ = child.wait().await;
            });
            return Ok((sock, task));
        }
        let _ = child.kill().await;
    }
    Err(err(
        ErrorCode::HostSetup,
        format!("virtiofsd for {} did not start", s.host.display()),
    ))
}

pub async fn mount_all(guest: &GuestConn, shares: &[ShareDir]) -> R<()> {
    for (i, s) in shares.iter().enumerate() {
        crate::provision::sh_args(
            guest,
            None,
            "mkdir -p \"$2\" && { mountpoint -q \"$2\" || mount -t virtiofs \"$1\" \"$2\" -o \"$3\"; }",
            &[
                &format!("pocketfs{i}"),
                &s.guest,
                if s.read_only { "ro" } else { "rw" },
            ],
            vec![],
            "mount shared directory",
        )
        .await?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Listens like virtiofsd. With a sandbox it does `$1`: ends at once, or answers once.
    const FAKE: &str = r#"#!/usr/bin/env python3
import socket, sys, time
a = sys.argv
s = socket.socket(socket.AF_UNIX)
s.bind(a[a.index("--socket-path") + 1])
s.listen()
if a[a.index("--sandbox") + 1] == "namespace":
    if "BLOCKED":
        time.sleep(0.05)
        sys.exit(1)
    c, _ = s.accept()
    if c.recv(12):
        c.sendall(bytes(20))
        c.recv(1)
        sys.exit(0)
time.sleep(20)
"#;

    async fn started(tag: &str, blocked: &str) -> (bool, bool) {
        use std::os::unix::fs::PermissionsExt;
        let d = std::env::temp_dir().join(format!("pocket-share-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        for sub in ["bin", "rt", "data"] {
            std::fs::create_dir_all(d.join(sub)).unwrap();
        }
        let bin = d.join("bin/virtiofsd");
        std::fs::write(&bin, FAKE.replace("BLOCKED", blocked)).unwrap();
        std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o755)).unwrap();
        let paths = Paths {
            data: d.clone(),
            state: d.clone(),
            cache: d.clone(),
            runtime: d.clone(),
            assets: d.clone(),
        };
        let share = ShareDir {
            host: d.join("data"),
            guest: "/mnt/data".into(),
            read_only: false,
        };
        let rt = d.join("rt");
        let (sock, task) = start_virtiofsd(&paths, &rt, 0, &share, true).await.unwrap();
        tokio::time::sleep(Duration::from_millis(200)).await;
        let out = (rt.join("unconfined-share").exists(), !task.is_finished());
        // The one in use ends after its first connection, or with the test's 20 seconds.
        drop(tokio::net::UnixStream::connect(&sock).await);
        std::fs::remove_dir_all(&d).unwrap();
        out
    }

    #[tokio::test]
    async fn a_socket_of_a_virtiofsd_without_its_sandbox_is_not_used() {
        assert_eq!(started("blocked", "yes").await, (true, true));
    }

    #[tokio::test]
    async fn a_sandbox_that_works_is_kept() {
        assert_eq!(started("works", "").await, (false, true));
    }
}
