//! `pocket update`: what `latest` stands for. The tools layer is made once and kept, so the
//! versions it was made with are recorded beside it; a new layer is made when they change.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use pocket_proto::rpc::{ErrorCode, PocketKind, ToolVersion};

use crate::daemon::{Daemon, Live, R, err};
use crate::guest::ExecReq;
use crate::tools::{self, Choice, LATEST};
use crate::{config, presets};

/// Name of an agent or language to the version `latest` stood for.
pub type Known = BTreeMap<String, String>;

const FILE: &str = "tools.json";
const MAX_ANSWER: u64 = 1 << 20;
const LOOKUP: Duration = Duration::from_secs(45);
/// Of one agent in a VM, on a slow line.
const UPDATE: Duration = Duration::from_secs(900);

/// Empty if nothing was recorded or the file is damaged: that costs one more build.
pub fn known(d: &Daemon) -> Known {
    let text = std::fs::read(d.paths.data.join(FILE)).unwrap_or_default();
    let mut all: Known = serde_json::from_slice(&text).unwrap_or_default();
    all.retain(|_, v| tools::version_ok(v));
    all
}

fn remember(d: &Daemon, known: &Known) -> R<()> {
    let path = d.paths.data.join(FILE);
    let tmp = d.paths.data.join(format!(".{FILE}.{}", std::process::id()));
    serde_json::to_vec_pretty(known)
        .map_err(std::io::Error::from)
        .and_then(|b| std::fs::write(&tmp, b))
        .and_then(|()| std::fs::File::open(&tmp)?.sync_all())
        .and_then(|()| std::fs::rename(&tmp, &path))
        .map_err(|e| {
            let _ = std::fs::remove_file(&tmp);
            err(
                ErrorCode::HostSetup,
                format!("write {}: {e}", path.display()),
            )
            .hint("free some disk space or correct the folder's permissions, then try again")
        })
}

/// An npm package's description, a bare version, or mise's list with the newest at the end.
fn version_in(answer: &[u8]) -> Option<String> {
    let text = std::str::from_utf8(answer).ok()?;
    let released = |v: &str| {
        v.starts_with(|c: char| c.is_ascii_digit())
            && v.bytes().all(|b| b.is_ascii_digit() || b".+".contains(&b))
    };
    let v = if text.trim_start().starts_with('{') {
        let v: serde_json::Value = serde_json::from_str(text).ok()?;
        v.get("version")?.as_str()?.to_string()
    } else {
        text.lines()
            .map(str::trim)
            .rfind(|l| released(l))?
            .to_string()
    };
    (v.starts_with(|c: char| c.is_ascii_digit()) && tools::version_ok(&v)).then_some(v)
}

fn look_up_one(url: &str) -> Result<String, String> {
    match pocket_image::download::small(url, MAX_ANSWER) {
        Ok(Some(b)) => version_in(&b).ok_or_else(|| format!("{url}: no version in the answer")),
        Ok(None) => Err(format!("{url}: not found")),
        Err(e) => Err(e.to_string()),
    }
}

/// Debug builds take the versions in `POCKETD_TEST_LATEST` (`mu=0.5.8,go=1.27.5`) and look up
/// none if it is set: what tests install comes from a cache that may not have today's.
fn said_by_test(name: &str) -> Option<Result<String, String>> {
    if !cfg!(debug_assertions) {
        return None;
    }
    let all = std::env::var("POCKETD_TEST_LATEST").ok()?;
    let found = all.split(',').find_map(|v| {
        let (n, v) = v.split_once('=')?;
        (n == name).then(|| v.to_string())
    });
    Some(found.ok_or_else(|| "not looked up in tests".into()))
}

/// The newest version of everything in `choice` that is not pinned.
async fn look_up(choice: &Choice) -> R<Vec<(&'static str, Result<String, String>)>> {
    let jobs: Vec<_> = choice
        .items()?
        .into_iter()
        .filter(|i| i.version == LATEST)
        .map(|i| {
            let job = tokio::task::spawn_blocking(move || {
                said_by_test(i.name).unwrap_or_else(|| look_up_one(&i.source))
            });
            (i.name, job)
        })
        .collect();
    let until = tokio::time::Instant::now() + LOOKUP;
    let mut out = vec![];
    for (name, job) in jobs {
        let r = match tokio::time::timeout_at(until, job).await {
            Ok(Ok(r)) => r,
            Ok(Err(e)) => Err(e.to_string()),
            Err(_) => Err("no answer in time".into()),
        };
        if let Err(e) = &r {
            tracing::warn!("latest version of {name}: {e}");
        }
        out.push((name, r));
    }
    Ok(out)
}

/// For a layer that has to be made anyway. What cannot be found out stays as it was.
pub async fn refreshed(d: &Daemon, choice: &Choice) -> R<Known> {
    let mut all = known(d);
    for (name, r) in look_up(choice).await? {
        if let Ok(v) = r {
            all.insert(name.into(), v);
        }
    }
    Ok(all)
}

/// After the layer for `known` exists: new VMs get it from here on.
pub fn adopt(d: &Daemon, new: &Known) -> R<()> {
    if *new != known(d) {
        remember(d, new)?;
        crate::images::auto(d);
    }
    Ok(())
}

fn compare(
    choice: &Choice,
    before: &Known,
    found: &[(&'static str, Result<String, String>)],
) -> R<Vec<ToolVersion>> {
    Ok(choice
        .items()?
        .into_iter()
        .map(|i| {
            let pinned = i.version != LATEST;
            let from = match pinned {
                true => Some(i.version.to_string()),
                false => before.get(i.name).cloned(),
            };
            let look = found.iter().find(|(n, _)| *n == i.name).map(|(_, r)| r);
            ToolVersion {
                name: i.name.into(),
                label: i.label.into(),
                to: match look {
                    Some(Ok(v)) => Some(v.clone()),
                    _ => from.clone(),
                },
                from,
                pinned,
                problem: look.and_then(|r| r.as_ref().err().cloned()),
            }
        })
        .collect())
}

/// Looks up the newest versions and, unless this is only a `check`, makes the layer for new
/// VMs of them. The old one is used until the new one is complete.
pub async fn update(
    d: &Arc<Daemon>,
    check: bool,
    progress: &(dyn Fn(&str) + Send + Sync),
) -> R<Vec<ToolVersion>> {
    let choice = config::tools_choice()
        .map_err(|e| err(ErrorCode::BadRequest, e).hint("correct the file and try again"))?;
    if choice.items()?.is_empty() {
        return Err(
            err(ErrorCode::BadRequest, "no agents are chosen for new VMs")
                .hint("choose some with `pocket setup`"),
        );
    }
    progress("looking up the latest versions");
    let found = look_up(&choice).await?;
    if let Some((_, Err(e))) = found.first()
        && found.iter().all(|(_, r)| r.is_err())
    {
        return Err(err(
            ErrorCode::HostSetup,
            format!("the latest versions cannot be looked up: {e}"),
        )
        .hint("check the internet connection and try again; nothing was changed"));
    }
    let out = compare(&choice, &known(d), &found)?;
    if check {
        return Ok(out);
    }
    let base = match presets::resolve(d, presets::BASE) {
        Ok(i) => i,
        Err(e) if e.code == ErrorCode::NotFound => {
            presets::pull(d, presets::BASE, progress).await?
        }
        Err(e) => return Err(e),
    };
    let found: Known = found
        .into_iter()
        .filter_map(|(n, r)| Some((n.to_string(), r.ok()?)))
        .collect();
    tools::renew(d, &base, &choice, found, progress).await?;
    Ok(out)
}

const WHICH: &str = "for a; do ! command -v \"$a\" >/dev/null 2>&1 || echo \"$a\"; done";

const IN_VM: &str = "\"$1\" --version 2>/dev/null | head -n 1
eval \"$2\" >&2 || exit 1
hash -r
\"$1\" --version 2>/dev/null | head -n 1";

/// The version in a line such as `codex-cli 0.180.0`. A guest said it.
fn told(line: &str) -> Option<String> {
    line.split_whitespace()
        .map(|w| w.strip_prefix('v').unwrap_or(w))
        .find(|w| w.starts_with(|c: char| c.is_ascii_digit()) && tools::version_ok(w))
        .map(String::from)
}

fn as_user<'a>(live: &'a Live, argv: &'a [&'a str]) -> ExecReq<'a> {
    ExecReq {
        argv,
        env: vec![],
        cwd: "/",
        user: live.user.as_deref(),
        stdin: None,
    }
}

/// Runs the updaters of the agents that are in a VM. Pinned ones stay as they are.
pub async fn update_vm(
    d: &Arc<Daemon>,
    name: &str,
    progress: &(dyn Fn(&str) + Send + Sync),
) -> R<Vec<ToolVersion>> {
    let rec = d.find(name)?;
    if !matches!(rec.info.kind, PocketKind::Folder | PocketKind::Named) {
        return Err(err(
            ErrorCode::BadRequest,
            format!("{} has no agents that pocket installed", rec.info.name),
        )
        .hint("make a new VM with `pocket new`"));
    }
    let live = d.running(&rec)?;
    let pinned = config::tools_choice()
        .map_err(|e| err(ErrorCode::BadRequest, e).hint("correct the file and try again"))?
        .pinned()?;
    // A login shell has the PATH and the certificates.
    let mut argv = vec!["/bin/bash", "-lc", WHICH, "sh"];
    argv.extend(tools::updaters().map(|u| u.0));
    let there = tokio::time::timeout(
        Duration::from_secs(20),
        live.guest.exec(as_user(&live, &argv), 64 << 10),
    )
    .await
    .map_err(|_| "no answer within 20 seconds".to_string())
    .and_then(|r| r.map_err(|e| e.to_string()))
    .map_err(|e| {
        err(ErrorCode::Guest, format!("{}: {e}", rec.info.name))
            .hint("restart it with `pocket stop` and `pocket start`, then try again")
    })?;
    let there = String::from_utf8_lossy(&there.stdout).into_owned();
    let mut out = vec![];
    for (agent, label, update) in tools::updaters() {
        if pinned.contains(&agent) || !there.lines().any(|l| l == agent) {
            continue;
        }
        progress(&format!("{}: updating {label}", rec.info.name));
        let argv = ["/bin/bash", "-lc", IN_VM, "sh", agent, update];
        let run = live.guest.exec(as_user(&live, &argv), 64 << 10);
        let (from, to, problem) = match tokio::time::timeout(UPDATE, run).await {
            Ok(Ok(o)) => {
                let text = String::from_utf8_lossy(&o.stdout).into_owned();
                let mut versions = text.lines();
                let (from, to) = (versions.next(), versions.next());
                let said = o.stderr_text();
                let last = said.lines().rev().find(|l| !l.trim().is_empty());
                let why = (!o.ok()).then(|| {
                    let l = last.unwrap_or("its updater failed").trim();
                    let l: String = l.chars().take(300).collect();
                    pocket_git::files::printable(l.as_bytes())
                });
                (from.and_then(told), to.and_then(told), why)
            }
            Ok(Err(e)) => (None, None, Some(e.to_string())),
            Err(_) => {
                let m = UPDATE.as_secs() / 60;
                (None, None, Some(format!("not done after {m} minutes")))
            }
        };
        out.push(ToolVersion {
            name: agent.into(),
            label: label.into(),
            to: to.or_else(|| from.clone()),
            from,
            pinned: false,
            problem,
        });
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn versions_are_found_in_every_kind_of_answer() {
        let v = |s: &str| version_in(s.as_bytes());
        assert_eq!(
            v(r#"{"name":"@mu-agent/mu","version":"0.5.8"}"#).as_deref(),
            Some("0.5.8")
        );
        assert_eq!(v("2.1.358\n").as_deref(), Some("2.1.358"));
        assert_eq!(
            v("1.89.0\n1.90.0\nnightly\nbeta\nstable\n").as_deref(),
            Some("1.90.0")
        );
        assert_eq!(
            v("4.1.0-preview2\n4.1.0\n4.2-dev\n").as_deref(),
            Some("4.1.0")
        );
        assert_eq!(v("27.0.1+0\n27.0.1.1+4\n").as_deref(), Some("27.0.1.1+4"));
        for bad in [
            "",
            "<html>\n",
            r#"{"error":"x"}"#,
            r#"{"version":"$(id)"}"#,
            r#"{"version":"1 2"}"#,
            r#"{"version":"npm:evil"}"#,
            r#"{"version":"latest"}"#,
        ] {
            assert_eq!(v(bad), None, "{bad}");
        }
    }

    #[test]
    fn versions_are_found_in_what_agents_print() {
        for (line, want) in [
            ("mu 0.5.8", Some("0.5.8")),
            ("2.1.358 (Claude Code)", Some("2.1.358")),
            ("codex-cli 0.180.0", Some("0.180.0")),
            ("opencode v2.7.0", Some("2.7.0")),
            ("command not found", None),
            ("1\u{1b}[2J", None),
        ] {
            assert_eq!(told(line).as_deref(), want, "{line}");
        }
    }

    #[test]
    fn pinned_versions_and_failed_lookups_change_nothing() {
        let choice = Choice {
            agents: vec!["mu".into(), "pi@1.10.0".into(), "codex".into()],
            languages: vec!["go".into()],
            docker: true,
        };
        let before = Known::from([
            ("mu".into(), "0.5.5".into()),
            ("codex".into(), "0.179.0".into()),
            ("pi".into(), "1.9.0".into()),
        ]);
        let found = [
            ("mu", Ok("0.5.8".to_string())),
            ("codex", Err("HTTP 500".to_string())),
            ("go", Ok("1.27.5".to_string())),
        ];
        let all = compare(&choice, &before, &found).unwrap();
        let of = |n: &str| {
            let t = all.iter().find(|t| t.name == n).unwrap();
            (t.from.as_deref(), t.to.as_deref(), t.pinned)
        };
        assert_eq!(of("mu"), (Some("0.5.5"), Some("0.5.8"), false));
        assert_eq!(of("codex"), (Some("0.179.0"), Some("0.179.0"), false));
        assert_eq!(of("pi"), (Some("1.10.0"), Some("1.10.0"), true));
        assert_eq!(of("go"), (None, Some("1.27.5"), false));
        assert!(all.iter().any(|t| t.name == "codex" && t.problem.is_some()));
    }
}
