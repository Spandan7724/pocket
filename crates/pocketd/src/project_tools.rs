//! Tools a project asks for (V7, V16). What its files mean is found out in the VM, by mise and
//! `guest/tools/project.js`; the host only hashes the lines that matter, to know which disk
//! template fits.

use std::io::Read;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::time::Duration;

use crate::daemon::{Daemon, Live, R};
use crate::guest::ExecReq;

const SCRIPT: &str = include_str!("../../../guest/tools/project.js");
/// Ruby or a JDK over a slow line takes minutes.
const LIMIT: Duration = Duration::from_secs(1800);

/// What of a file decides about tools.
enum Part {
    All,
    /// Lines that start with one of these.
    Lines(&'static [&'static str]),
    Keys(&'static [&'static str]),
    /// That it is there.
    Name,
}

const FILES: &[(&str, Part)] = &[
    (".nvmrc", Part::All),
    (".node-version", Part::All),
    (".python-version", Part::All),
    (".python-versions", Part::All),
    (".ruby-version", Part::All),
    (".go-version", Part::All),
    (".java-version", Part::All),
    (".sdkmanrc", Part::All),
    (".bun-version", Part::All),
    (".deno-version", Part::All),
    (".tool-versions", Part::All),
    ("rust-toolchain", Part::All),
    ("rust-toolchain.toml", Part::All),
    ("mise.toml", Part::All),
    (".mise.toml", Part::All),
    ("mise.local.toml", Part::All),
    ("mise/config.toml", Part::All),
    (".mise/config.toml", Part::All),
    (".config/mise.toml", Part::All),
    (".config/mise/config.toml", Part::All),
    (
        "package.json",
        Part::Keys(&["engines", "packageManager", "devEngines"]),
    ),
    ("pyproject.toml", Part::Lines(&["requires-python"])),
    ("Gemfile", Part::Lines(&["ruby"])),
    ("go.mod", Part::Lines(&["go ", "toolchain "])),
    ("go.work", Part::Lines(&["go ", "toolchain "])),
    ("Cargo.toml", Part::Name),
    ("deno.json", Part::Name),
    ("deno.jsonc", Part::Name),
    ("deno.lock", Part::Name),
    ("bun.lock", Part::Name),
    ("bun.lockb", Part::Name),
    ("pnpm-lock.yaml", Part::Name),
    ("yarn.lock", Part::Name),
    ("pom.xml", Part::Name),
    ("build.gradle", Part::Name),
    ("build.gradle.kts", Part::Name),
];

/// The part of `file` that counts; `None` if it is not there or says nothing about tools.
fn part(file: &Path, part: &Part) -> Option<Vec<u8>> {
    let f = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(file)
        .ok()?;
    if !f.metadata().ok()?.is_file() {
        return None;
    }
    let mut text = vec![];
    if !matches!(part, Part::Name) {
        f.take(1 << 20).read_to_end(&mut text).ok()?;
    }
    match part {
        Part::All => Some(text),
        Part::Name => Some(vec![]),
        // The file itself says that the language is used.
        Part::Lines(starts) => {
            let text = String::from_utf8_lossy(&text);
            let mut out = String::new();
            for l in text.lines().map(str::trim_start) {
                if starts.iter().any(|s| l.starts_with(s)) {
                    out.push_str(l);
                    out.push('\n');
                }
            }
            Some(out.into_bytes()).filter(|o| !o.is_empty() || !file.ends_with("pyproject.toml"))
        }
        Part::Keys(keys) => {
            let v: serde_json::Value = serde_json::from_slice(&text).ok()?;
            let found: Vec<_> = keys.iter().filter_map(|k| Some((k, v.get(k)?))).collect();
            (!found.is_empty()).then(|| serde_json::to_vec(&found).unwrap_or_default())
        }
    }
}

/// Name and hash of everything in `folder`, and in `at` below it, that asks for tools.
pub fn wishes(folder: &Path, at: Option<&Path>) -> Vec<(String, String)> {
    use sha2::Digest;
    let mut dirs = vec![folder];
    dirs.extend(at.filter(|a| *a != folder && a.starts_with(folder)));
    let mut out = vec![];
    for d in dirs {
        for (name, what) in FILES {
            if let Some(b) = part(&d.join(name), what) {
                let below = d.strip_prefix(folder).unwrap_or(d).join(name);
                let hash = pocket_image::oci::hex(&sha2::Sha256::digest(&b));
                out.push((below.display().to_string(), hash));
            }
        }
    }
    if !out.is_empty() {
        let hash = pocket_image::oci::hex(&sha2::Sha256::digest(SCRIPT.as_bytes()));
        out.push(("project.js".into(), hash));
    }
    out
}

/// On entry: version files may have changed since the last visit.
pub async fn check(
    d: &Daemon,
    name: &str,
    at: Option<&Path>,
    progress: &(dyn Fn(&str) + Send + Sync),
) -> R<()> {
    let rec = d.find(name)?;
    let Some(folder) = &rec.info.repo_path else {
        return Ok(());
    };
    let start = at.and_then(|a| a.canonicalize().ok());
    if rec.info.preset != crate::presets::BASE || wishes(folder, start.as_deref()).is_empty() {
        return Ok(());
    }
    let live = d.running(&rec)?;
    let inside = d.dir_inside(&live, at).await?;
    let mut dirs = vec![live.dir.clone()];
    dirs.extend((inside != live.dir).then_some(inside));
    ensure(&live, &dirs, progress).await;
    Ok(())
}

/// Installs what the VM lacks for the projects in `dirs`. Whether it installed something and
/// nothing failed: a VM without a tool is still a VM, so a failure is only told.
pub async fn ensure(live: &Live, dirs: &[String], progress: &(dyn Fn(&str) + Send + Sync)) -> bool {
    // The profile has the PATH and the certificates of a shell there.
    let start = "[ -r /etc/profile ] && . /etc/profile >/dev/null 2>&1; \
                 command -v mise >/dev/null 2>&1 || exit 0; exec /usr/local/bin/node - \"$@\"";
    let mut argv = vec!["/bin/sh", "-c", start, "sh"];
    argv.extend(dirs.iter().map(String::as_str));
    let req = ExecReq {
        argv: &argv,
        env: vec![],
        cwd: "/",
        user: live.user.as_deref(),
        stdin: Some(SCRIPT.as_bytes().to_vec()),
    };
    let mut told = 0;
    let lines = live.guest.exec_lines(req, |l| {
        if let Some(l) = l.strip_prefix("+ ") {
            progress(l);
        } else if let Some(l) = l.strip_prefix("= ")
            && told < 50
        {
            told += 1;
            let l = pocket_git::files::printable(l.as_bytes());
            tracing::info!("{}: {l}", live.name);
            progress(&format!("note: · {l}"));
        } else if let Some(l) = l.strip_prefix("! ")
            && told < 50
        {
            told += 1;
            progress(&format!("warning: {l}"));
        }
    });
    let why = match tokio::time::timeout(LIMIT, lines).await {
        Ok(Ok(out)) => match out.status.code() {
            0 | 11 => return false,
            10 => return true,
            c => format!("status {c} {}", out.stderr_text().trim()),
        },
        Ok(Err(e)) => e.to_string(),
        Err(_) => format!("not done after {} minutes", LIMIT.as_secs() / 60),
    };
    let why: String = why.chars().take(400).collect();
    progress(&format!(
        "warning: the project's tools could not be checked: {why}"
    ));
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_what_asks_for_a_tool_changes_the_key() {
        let d = std::env::temp_dir().join(format!("pocket-wishes-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(d.join("web")).unwrap();
        let put = |f: &str, t: &str| std::fs::write(d.join(f), t).unwrap();
        put("README.md", "hi");
        put("package.json", r#"{"dependencies":{"a":"1"}}"#);
        put("pyproject.toml", "[project]\nname = \"x\"\n");
        assert_eq!(wishes(&d, None), []);
        put(
            "package.json",
            r#"{"engines":{"node":">=20"},"dependencies":{"a":"1"}}"#,
        );
        put("go.mod", "module m\n\ngo 1.25\n");
        let first = wishes(&d, None);
        assert_eq!(first.len(), 3, "{first:?}");
        put(
            "package.json",
            r#"{"engines":{"node":">=20"},"dependencies":{"a":"2"}}"#,
        );
        put("go.mod", "module m\n\ngo 1.25\n\nrequire x v1\n");
        assert_eq!(wishes(&d, None), first);
        put("go.mod", "module m\n\ngo 1.26\n");
        assert_ne!(wishes(&d, None), first);

        // The folder the user stands in counts, one outside does not; no links, no pipes.
        put("web/.nvmrc", "22\n");
        let web = wishes(&d, Some(&d.join("web")));
        assert!(web.iter().any(|(n, _)| n == "web/.nvmrc"), "{web:?}");
        assert_eq!(wishes(&d, Some(Path::new("/etc"))).len(), 3);
        std::os::unix::fs::symlink("/etc/passwd", d.join(".nvmrc")).unwrap();
        let fifo = std::ffi::CString::new(d.join(".ruby-version").to_str().unwrap()).unwrap();
        // SAFETY: a valid path.
        assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o600) }, 0);
        assert_eq!(wishes(&d, None).len(), 3);
        std::fs::remove_dir_all(&d).unwrap();
    }
}
