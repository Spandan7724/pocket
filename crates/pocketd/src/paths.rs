//! On-disk layout (ARCHITECTURE.md §8).

use std::path::PathBuf;

#[derive(Debug, Clone)]
pub struct Paths {
    pub data: PathBuf,
    pub state: PathBuf,
    pub cache: PathBuf,
    pub runtime: PathBuf,
    /// Kernel, system image, VMM and bundled presets (`POCKET_ASSETS_DIR`, else `data`).
    pub assets: PathBuf,
}

fn xdg(var: &str, home_rel: &str) -> PathBuf {
    std::env::var_os(var)
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            PathBuf::from(std::env::var_os("HOME").unwrap_or_else(|| "/".into())).join(home_rel)
        })
}

/// Next to the binary (`<prefix>/bin/pocketd` → `<prefix>/lib/pocket`), for they belong
/// together; else the data dir. Not `share`: below `~/.local` that is the data dir, and whoever
/// removed the program would remove all VMs.
fn default_assets(data: &std::path::Path) -> PathBuf {
    let beside = std::env::current_exe()
        .ok()
        .and_then(|e| e.parent()?.parent().map(|p| p.join("lib/pocket")));
    beside
        .into_iter()
        .chain([data.to_path_buf(), PathBuf::from("/usr/lib/pocket")])
        .find(|d| d.join("kernel/vmlinux").exists())
        .unwrap_or_else(|| data.to_path_buf())
}

pub fn runtime_dir() -> PathBuf {
    match std::env::var_os("XDG_RUNTIME_DIR").filter(|v| !v.is_empty()) {
        Some(d) => PathBuf::from(d).join("pocket"),
        None => std::env::temp_dir().join(format!("pocket-{}", unsafe { libc::getuid() })),
    }
}

impl Paths {
    pub fn from_env() -> Paths {
        let data = xdg("XDG_DATA_HOME", ".local/share").join("pocket");
        let assets = std::env::var_os("POCKET_ASSETS_DIR")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| default_assets(&data));
        Paths {
            state: xdg("XDG_STATE_HOME", ".local/state").join("pocket"),
            cache: xdg("XDG_CACHE_HOME", ".cache").join("pocket"),
            runtime: runtime_dir(),
            assets,
            data,
        }
    }

    pub fn socket(&self) -> PathBuf {
        self.runtime.join("pocketd.sock")
    }

    /// For programs (`api.rs`).
    pub fn api_socket(&self) -> PathBuf {
        self.runtime.join("api.sock")
    }

    pub fn db(&self) -> PathBuf {
        self.data.join("state.db")
    }

    pub fn pocket_dir(&self, id: &str) -> PathBuf {
        self.data.join("pockets").join(id)
    }

    /// Short on purpose: UDS paths are limited to 108 bytes.
    pub fn pocket_runtime(&self, id: &str) -> PathBuf {
        self.runtime.join("p").join(&id[..12.min(id.len())])
    }

    pub fn kernel(&self) -> PathBuf {
        self.assets.join("kernel/vmlinux")
    }

    pub fn system_image(&self) -> PathBuf {
        self.assets.join("system.erofs")
    }

    pub fn vmm(&self) -> PathBuf {
        pocket_vmm::default_binary(&self.assets)
    }

    pub fn images(&self) -> PathBuf {
        self.data.join("images")
    }

    pub fn templates(&self) -> PathBuf {
        self.data.join("templates")
    }

    pub fn blobs(&self) -> PathBuf {
        self.cache.join("blobs")
    }

    /// Bundled tool if present, else from `PATH`.
    pub fn tool(&self, name: &str) -> PathBuf {
        let bundled = self.assets.join("bin").join(name);
        if bundled.exists() {
            bundled
        } else {
            PathBuf::from(name)
        }
    }

    pub fn ensure(&self) -> std::io::Result<()> {
        use std::os::unix::fs::PermissionsExt;
        for d in [&self.data, &self.state, &self.cache, &self.runtime] {
            std::fs::create_dir_all(d)?;
        }
        for d in [&self.data, &self.runtime] {
            std::fs::set_permissions(d, std::fs::Permissions::from_mode(0o700))?;
        }
        Ok(())
    }
}

#[test]
fn existing_data_and_runtime_become_private() {
    use std::os::unix::fs::PermissionsExt;
    let dir = std::env::temp_dir().join(format!("pocket-modes-{}", std::process::id()));
    let paths = Paths {
        data: dir.join("data"),
        runtime: dir.join("run"),
        state: dir.join("state"),
        cache: dir.join("cache"),
        assets: dir.join("assets"),
    };
    for d in [&paths.data, &paths.runtime] {
        std::fs::create_dir_all(d).unwrap();
        std::fs::set_permissions(d, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    paths.ensure().unwrap();
    for d in [&paths.data, &paths.runtime] {
        assert_eq!(
            std::fs::metadata(d).unwrap().permissions().mode() & 0o777,
            0o700
        );
    }
    std::fs::remove_dir_all(dir).unwrap();
}
