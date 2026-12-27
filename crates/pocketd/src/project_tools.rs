//! Tools a project asks for (V7, V16). What its files mean is found out in the VM, by mise and
//! `guest/tools/project.js`; the host only hashes the lines that matter, to know which disk
//! template fits.

use crate::install::Meter;
use std::io::Read;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::sync::Mutex;
use std::time::{Duration, Instant};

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
    (".mise.local.toml", Part::All),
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

/// `top` and every folder from there down to `at`: version files hold for what is below them.
fn between<'a>(top: &'a Path, at: Option<&'a Path>) -> Vec<&'a Path> {
    let at = at.filter(|a| a.starts_with(top)).unwrap_or(top);
    let mut dirs: Vec<_> = at.ancestors().take_while(|d| d.starts_with(top)).collect();
    dirs.reverse();
    dirs
}

/// The same for a VM, where the project is in `top`.
pub fn dirs_inside(top: &str, at: &str) -> Vec<String> {
    let dirs = between(Path::new(top), Some(Path::new(at)));
    dirs.iter().map(|d| d.display().to_string()).collect()
}

/// Name and hash of everything from `folder` down to `at` that asks for tools.
pub fn wishes(folder: &Path, at: Option<&Path>) -> Vec<(String, String)> {
    use sha2::Digest;
    let mut out = vec![];
    for d in between(folder, at) {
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

/// The lowest folder of the project that has wishes of its own.
pub fn place(wishes: &[(String, String)]) -> String {
    fn dir(name: &str) -> Option<&str> {
        let of = |file: &str| {
            let d = name.strip_suffix(file)?;
            (d.is_empty() || d.ends_with('/')).then_some(d)
        };
        // `.config/mise.toml` ends with `mise.toml`, too.
        FILES
            .iter()
            .filter_map(|(f, _)| of(f))
            .min_by_key(|d| d.len())
    }
    let dirs = wishes.iter().filter_map(|(n, _)| dir(n));
    dirs.max_by_key(|d| d.len()).unwrap_or_default().to_string()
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
    let dirs = dirs_inside(&live.dir, &inside);
    ensure(d, &live, &dirs, progress).await;
    Ok(())
}

/// Only project.js knows the whole step. A mise progress bar may describe a
/// bootstrap script that finished long before the actual toolchain.
fn install_stage(line: &str) -> Option<String> {
    let (tool, file) = line
        .strip_prefix("+ installing ")?
        .strip_suffix(')')?
        .rsplit_once(" (")?;
    let label = format!("installing {tool} for {file}");
    Some(pocket_git::files::printable(label.as_bytes()))
}

/// Installs what the VM lacks for the projects in `dirs`. A VM without a tool is still a VM, so
/// a failure is only told.
pub async fn ensure(
    d: &Daemon,
    live: &Live,
    dirs: &[String],
    progress: &(dyn Fn(&str) + Send + Sync),
) -> Done {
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
    let activity = d.activity(&live.id);
    let current = Mutex::new(Some(Meter::new("checking the project's tools", &activity)));
    let mut told = 0;
    let lines = live.guest.exec_lines(req, |l| {
        if let Some(stage) = install_stage(l) {
            *current.lock().unwrap() = Some(Meter::new(&stage, &activity));
            progress(&stage);
        } else if let Some(l) = l.strip_prefix("= ")
            && told < 50
        {
            *current.lock().unwrap() = None;
            told += 1;
            let l = pocket_git::files::printable(l.as_bytes());
            tracing::info!("{}: {l}", live.name);
            progress(&format!("note: · {l}"));
        } else if let Some(l) = l.strip_prefix("! ")
            && told < 50
        {
            *current.lock().unwrap() = None;
            told += 1;
            progress(&format!("warning: {l}"));
        }
    });
    let monitor = async {
        let mut tick = tokio::time::interval(Duration::from_secs(1));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        tokio::pin!(lines);
        loop {
            tokio::select! {
                result = &mut lines => break result,
                _ = tick.tick() => {
                    let line = current.lock().unwrap().as_mut()
                        .and_then(|m| m.sample(&activity, Instant::now()));
                    if let Some(line) = line {
                        progress(&line);
                    }
                }
            }
        }
    };
    let why = match tokio::time::timeout(LIMIT, monitor).await {
        Ok(Ok(out)) => match out.status.code() {
            0 => return Done::default(),
            c @ 21..=27 => {
                let has = |flag| (c - 20) & flag != 0;
                return Done {
                    installed: has(1),
                    refused: has(2),
                    passing: has(4),
                };
            }
            c => format!("status {c} {}", out.stderr_text().trim()),
        },
        Ok(Err(e)) => e.to_string(),
        Err(_) => format!("not done after {} minutes", LIMIT.as_secs() / 60),
    };
    let why: String = why.chars().take(400).collect();
    progress(&format!(
        "warning: the project's tools could not be checked: {why}"
    ));
    Done {
        passing: true,
        ..Done::default()
    }
}

#[derive(Clone, Copy, Default)]
pub struct Done {
    pub installed: bool,
    /// Something cannot be installed; the VM remembers that.
    pub refused: bool,
    /// Something could not be installed this time.
    pub passing: bool,
}

impl Done {
    /// A template of this VM saves the next one work.
    pub fn worth_keeping(self) -> bool {
        self.installed || self.refused
    }

    pub fn incomplete(self) -> bool {
        self.refused || self.passing
    }
}

/// How long a template that lacks a tool is used; as long as `PATIENCE` in the script.
pub const INCOMPLETE_FOR: Duration = Duration::from_secs(3600);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ignore_individual_download_bars() {
        assert_eq!(
            install_stage("+ installing rust stable (rust-toolchain.toml)").as_deref(),
            Some("installing rust stable for rust-toolchain.toml")
        );
        for line in [
            "+ rust@stable 30/30 kB 386 B/s",
            "+ installing rustup",
            "+ download https://sh.rustup.rs",
        ] {
            assert!(install_stage(line).is_none());
        }
    }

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
        // So does every folder on the way there.
        std::fs::create_dir_all(d.join("web/src/a")).unwrap();
        assert_eq!(wishes(&d, Some(&d.join("web/src/a"))), web);
        assert_eq!((place(&web), place(&first)), ("web/".into(), "".into()));
        let below = |n: &str| place(&[(n.to_string(), String::new())]);
        assert_eq!(
            (below("a/.config/mise.toml"), below(".mise/config.toml")),
            ("a/".into(), "".into())
        );
        assert_eq!(
            dirs_inside("/p/x", "/p/x/a/b"),
            ["/p/x", "/p/x/a", "/p/x/a/b"]
        );
        assert_eq!(dirs_inside("/p/x", "/p/xy"), ["/p/x"]);
        assert_eq!(wishes(&d, Some(Path::new("/etc"))).len(), 3);
        std::os::unix::fs::symlink("/etc/passwd", d.join(".nvmrc")).unwrap();
        let fifo = std::ffi::CString::new(d.join(".ruby-version").to_str().unwrap()).unwrap();
        // SAFETY: a valid path.
        assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o600) }, 0);
        assert_eq!(wishes(&d, None).len(), 3);
        std::fs::remove_dir_all(&d).unwrap();
    }
}
