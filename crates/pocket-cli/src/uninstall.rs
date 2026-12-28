//! Remove the active installation only. User state has an independent lifetime.
use std::env;
use std::fs::{self, File};
use std::io;
use std::path::{Path, PathBuf};

use pocket_proto::rpc::{PocketState, Request, Response};

use crate::client::{self, Client};
use crate::error::{CliError, Result};

fn failure(path: &Path, e: io::Error) -> CliError {
    CliError::io(&format!("access {}", path.display()), e)
        .hint("check ownership and permissions, then retry uninstall")
}

fn exists(path: &Path) -> Result<bool> {
    path.try_exists().map_err(|e| failure(path, e))
}

fn release(name: &str) -> bool {
    name.strip_prefix("release-")
        .is_some_and(|hash| hash.len() == 64 && hash.bytes().all(|b| b.is_ascii_hexdigit()))
}

#[derive(Default, PartialEq)]
struct Install {
    links: Vec<PathBuf>,
    releases: Vec<PathBuf>,
    lib: Option<PathBuf>,
}

impl Install {
    fn find(exe: &Path, home: &Path) -> Result<Self> {
        let mut plan = Self::default();
        let bin = exe.parent().unwrap();
        let tree = bin.parent().unwrap_or(bin);
        let lib = tree.parent().unwrap_or(tree);
        // install.sh puts every version in PREFIX/lib/pocket/release-<sha256>.
        if bin.ends_with("bin")
            && lib.ends_with("lib/pocket")
            && tree
                .file_name()
                .and_then(|s| s.to_str())
                .is_some_and(release)
        {
            if fs::read_link(lib.join("current")).ok().as_deref() != tree.file_name().map(Path::new)
            {
                return Err(CliError::usage("this is not the current pocket release")
                    .hint("run uninstall from the current installation"));
            }
            let prefix = lib.parent().unwrap().parent().unwrap();
            for name in ["pocket", "pocketd"] {
                let link = prefix.join("bin").join(name);
                if fs::read_link(&link).ok()
                    == Some(Path::new("../lib/pocket/current/bin").join(name))
                {
                    plan.links.push(link);
                }
            }
            for entry in fs::read_dir(lib).map_err(|e| failure(lib, e))? {
                let entry = entry.map_err(|e| failure(lib, e))?;
                let p = entry.path();
                if entry.file_name().to_str().is_some_and(release)
                    && entry.file_type().map_err(|e| failure(&p, e))?.is_dir()
                    && p.join("bin/pocket").is_file()
                    && p.join("bin/pocketd").is_file()
                {
                    plan.releases.push(p);
                }
            }
            if !plan.releases.contains(&tree.to_owned()) {
                return Err(CliError::usage("incomplete pocket release")
                    .hint("repair the installation first"));
            }
            plan.releases.sort();
            plan.links.push(lib.join("current"));
            plan.lib = Some(lib.to_owned());
        } else {
            // A developer may link the CLI alone. Never delete a checkout or a system binary.
            for name in ["pocket", "pocketd"] {
                let link = home.join(".local/bin").join(name);
                if link.is_symlink() && link.canonicalize().ok() == Some(bin.join(name)) {
                    plan.links.push(link);
                }
            }
        }
        Ok(plan)
    }

    fn remove(self) -> Result<()> {
        for link in self.links {
            fs::remove_file(&link).map_err(|e| failure(&link, e))?;
        }
        for dir in self.releases {
            fs::remove_dir_all(&dir).map_err(|e| failure(&dir, e))?;
        }
        if let Some(lib) = self.lib {
            // Leave unrelated files alone.
            if let Err(e) = fs::remove_dir(&lib)
                && e.kind() != io::ErrorKind::DirectoryNotEmpty
            {
                return Err(failure(&lib, e));
            }
        }
        Ok(())
    }
}

fn state_dirs(home: &Path) -> [PathBuf; 5] {
    let dir = |var, default: &str| {
        env::var_os(var)
            .filter(|s| !s.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| home.join(default))
            .join("pocket")
    };
    [
        dir("XDG_DATA_HOME", ".local/share"),
        dir("XDG_CONFIG_HOME", ".config"),
        dir("XDG_STATE_HOME", ".local/state"),
        dir("XDG_CACHE_HOME", ".cache"),
        client::runtime_dir(),
    ]
}

fn validate_dir(path: &Path, home: &Path, exe: &Path) -> Result<()> {
    let bad = || {
        CliError::usage(format!("refusing to remove {}", path.display())).hint(
            "check HOME and XDG paths; use dedicated, absolute pocket directories without symlinks",
        )
    };
    if !path.is_absolute() || path.is_symlink() {
        return Err(bad());
    }
    if exists(path)? {
        let real = path.canonicalize().map_err(|e| failure(path, e))?;
        if !real.is_dir()
            || home.starts_with(&real)
            || exe.starts_with(&real)
            || exists(&real.join(".git"))?
        {
            return Err(bad());
        }
    }
    Ok(())
}

fn prepare(data: &Path, purge: bool) -> Result<()> {
    if !exists(&data.join("state.db"))? && Client::listener_pid().is_none() {
        return Ok(());
    }
    let mut c = Client::connect()?;
    // A shared runtime socket can belong to a daemon started with another XDG_DATA_HOME.
    // pocketd holds an exclusive lock on its data directory for its entire lifetime.
    let dir = data.canonicalize().map_err(|e| failure(data, e))?;
    let pid = c.peer_pid()?;
    let owns_data = fs::read_dir(format!("/proc/{pid}/fd")).is_ok_and(|mut fds| {
        fds.any(|fd| fd.ok().and_then(|e| fs::read_link(e.path()).ok()).as_ref() == Some(&dir))
    });
    if !owns_data {
        return Err(
            CliError::daemon("cannot verify pocketd owns this data directory")
                .hint("use the same XDG directories as the running daemon"),
        );
    }
    let vms = crate::pockets(&mut c)?;
    if purge {
        let Response::Secrets(secrets) = c.request(Request::SecretList)? else {
            return Err(
                CliError::daemon("unexpected secret list").hint("restart pocketd and retry")
            );
        };
        // The encrypted file goes with the data directory. External entries must be
        // removed first, while pocketd still has their names and storage metadata.
        for s in secrets.into_iter().filter(|s| s.storage != "file") {
            c.request(Request::SecretRemove { name: s.name })?;
        }
        for vm in vms {
            c.request(Request::Remove { pocket: vm.id })?;
        }
    } else if let Some(vm) = vms.iter().find(|vm| {
        matches!(
            vm.state,
            PocketState::Creating | PocketState::Running | PocketState::Paused
        )
    }) {
        return Err(
            CliError::usage(format!("VM {} is {}", vm.name, vm.state.label()))
                .hint("save your work and stop active VMs with `pocket stop NAME`, then retry"),
        );
    }
    c.request(Request::DaemonStop)?;
    if !Client::wait_daemon_gone(Some(pid), std::time::Duration::from_secs(10)) {
        return Err(CliError::daemon("pocketd is still shutting down")
            .hint("wait for `pocket daemon status` to report that it stopped, then retry"));
    }
    Ok(())
}

pub fn run(purge: bool, yes: bool, json: bool) -> Result<u8> {
    let home = env::var_os("HOME")
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .ok_or_else(|| {
            CliError::usage("missing or relative HOME").hint("set HOME to your home directory")
        })?;
    let exe = env::current_exe().map_err(|e| CliError::io("locate pocket", e))?;
    let install = Install::find(&exe, &home)?;
    let managed = !install.links.is_empty();
    let manual = "For a source build, remove the build directory from PATH. For a system package, use your package manager.";
    if !managed && !purge {
        return Err(CliError::usage("no user installation found for this executable").hint(manual));
    }
    let dirs = state_dirs(&home);
    let data = &dirs[0];
    if purge {
        for dir in &dirs {
            validate_dir(dir, &home, &exe)?;
        }
    }
    if !yes {
        let question = if purge && !managed {
            "Permanently delete all VMs, unapplied work, stored credentials, settings, logs and caches? The executable will remain."
        } else if purge {
            "Permanently delete all VMs, unapplied work, stored credentials, settings, logs and caches and remove the user installation?"
        } else {
            "Remove the user installation? VM disks, stored credentials and settings will be kept."
        };
        if !crate::confirm(question) {
            return Err(CliError::usage("uninstall cancelled")
                .hint("confirm interactively or pass --yes to skip confirmation"));
        }
    }
    prepare(data, purge)?;
    let _lock = if exists(data)? {
        let f = File::open(data).map_err(|e| failure(data, e))?;
        f.try_lock().map_err(|_| {
            CliError::daemon("pocket data directory is busy")
                .hint("close other pocket clients and retry")
        })?;
        Some(f)
    } else {
        None
    };
    if purge {
        let disks = data.join("pockets");
        if exists(&disks)?
            && fs::read_dir(&disks)
                .map_err(|e| failure(&disks, e))?
                .next()
                .is_some()
        {
            return Err(CliError::usage("VM disks remain after cleanup")
                .hint("check `pocket ls` and the pockets directory before retrying"));
        }
        for dir in &dirs {
            if exists(dir)? {
                fs::remove_dir_all(dir).map_err(|e| failure(dir, e))?;
            }
        }
    }
    if Install::find(&exe, &home)? != install {
        return Err(
            CliError::usage("the pocket installation changed during uninstall")
                .hint("check the active version and run uninstall again"),
        );
    }
    install.remove()?;
    if json {
        crate::json(&serde_json::json!({"uninstalled": managed, "purged": purge}));
    } else {
        if managed {
            println!("Removed the pocket user installation.");
        } else {
            println!("{manual}");
        }
        if purge {
            println!("Removed pocket data, stored credentials and settings.");
        } else {
            println!("Kept VM disks, stored credentials and settings.");
        }
    }
    Ok(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    #[test]
    fn removes_only_installer_releases_and_matching_links() {
        let prefix = env::temp_dir().join(format!("pocket-install-{}", std::process::id()));
        fs::create_dir(&prefix).unwrap();
        let lib = prefix.join("lib/pocket");
        let bin = prefix.join("bin");
        fs::create_dir_all(&bin).unwrap();
        let current = format!("release-{}", "a".repeat(64));
        let old = format!("release-{}", "b".repeat(64));
        for version in [&current, &old] {
            let programs = lib.join(version).join("bin");
            fs::create_dir_all(&programs).unwrap();
            for name in ["pocket", "pocketd"] {
                fs::write(programs.join(name), "").unwrap();
            }
        }
        fs::create_dir(lib.join("release-personal")).unwrap();
        symlink(&current, lib.join("current")).unwrap();
        symlink("../lib/pocket/current/bin/pocket", bin.join("pocket")).unwrap();
        symlink("/unrelated", bin.join("pocketd")).unwrap();
        let exe = bin.join("pocket").canonicalize().unwrap();
        Install::find(&exe, &prefix).unwrap().remove().unwrap();
        assert!(!bin.join("pocket").is_symlink());
        assert!(!lib.join("current").is_symlink());
        assert!(!lib.join(old).exists() && !lib.join(current).exists());
        assert!(bin.join("pocketd").is_symlink() && lib.join("release-personal").exists());
        assert!(validate_dir(&bin.join("pocketd"), &prefix, &exe).is_err());
        fs::remove_dir_all(prefix).unwrap();
    }
}
