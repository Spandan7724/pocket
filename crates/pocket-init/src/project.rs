//! The project's folder at the path it has on the host (V11). It lies in `work` on the VM's
//! disk and is mounted at that path.

use std::fs;
use std::io;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use crate::boot::DISK;
use crate::sys;

static MOUNTED: Mutex<Option<String>> = Mutex::new(None);

pub fn mounted() -> Option<String> {
    MOUNTED.lock().unwrap_or_else(|e| e.into_inner()).clone()
}

pub fn mount(path: &str, user: Option<&str>) -> io::Result<()> {
    let mut now = MOUNTED.lock().unwrap_or_else(|e| e.into_inner());
    if now.as_deref() == Some(path) {
        return Ok(());
    }
    let user = user.and_then(crate::users::lookup);
    let target = Path::new(path);
    if let Some(u) = &user
        && Path::new(&u.home).starts_with(target)
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("{path} contains the home folder {}", u.home),
        ));
    }
    // First of all: a project in `/work/<name>` would else get its folder made inside itself.
    // A clone of a project template has the project at the path of the VM it was made from.
    let old = now.take().unwrap_or_else(|| "/work".into());
    sys::umount(&old)?;
    let missing: Vec<PathBuf> = target
        .ancestors()
        .take_while(|p| !p.exists())
        .map(Path::to_path_buf)
        .collect();
    for d in missing.iter().rev() {
        fs::create_dir(d).map_err(|e| io::Error::new(e.kind(), format!("{}: {e}", d.display())))?;
        fs::set_permissions(d, fs::Permissions::from_mode(0o755))?;
        if let Some(u) = &user
            && d.starts_with(&u.home)
        {
            sys::lchown(d, u.uid, u.gid)?;
        }
    }
    sys::bind_mount(&format!("{DISK}/work"), path)?;
    *now = Some(path.to_string());
    Ok(())
}
