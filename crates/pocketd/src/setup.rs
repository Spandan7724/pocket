//! `pocket setup` and `pocket config`: what the daemon knows about this machine, the answers
//! in `config.toml`, and what a changed answer means for VMs that exist already.

use std::path::Path;
use std::sync::Arc;

use pocket_proto::rpc::{
    AgentChoice, ErrorCode, HostLogin, LanguageChoice, Settings, SetupInfo, ShellChoice,
    ShellFileInfo,
};
use pocket_store::PocketRecord;

use crate::config;
use crate::daemon::{Daemon, Meta, R, err};
use crate::logins::{self, Secret};
use crate::{presets, shellcfg, tools};

/// Suggested limits (V13): 4 CPUs, a quarter of the memory between 2 and 8 GB, 50 GB disk.
/// Never more than [`check_size`] takes: "2 GB" machines have a little less.
fn suggested_size(cpus: u16, memory_mib: u64) -> (u8, u32, u64) {
    let memory = (memory_mib / 4 / 1024).clamp(2, 8) * 1024;
    let memory = memory.min((memory_mib / 512).max(1) * 512);
    (cpus.clamp(1, 4) as u8, memory as u32, 50 << 10)
}

fn host_cpus() -> u16 {
    std::thread::available_parallelism().map_or(1, |n| n.get().min(1024) as u16)
}

fn host_memory_mib() -> u64 {
    let text = std::fs::read_to_string("/proc/meminfo").unwrap_or_default();
    text.lines()
        .find_map(|l| l.strip_prefix("MemTotal:"))
        .and_then(|v| v.trim().strip_suffix("kB")?.trim().parse::<u64>().ok())
        .map_or(4096, |k| k / 1024)
}

fn in_path(name: &str) -> bool {
    std::env::var_os("PATH")
        .is_some_and(|p| std::env::split_paths(&p).any(|d| d.join(name).is_file()))
}

fn used_on_host(home: &Path, agent: &str) -> bool {
    let traces: &[&str] = match agent {
        "mu" => &[".mu"],
        "claude" => &[".claude", ".claude.json"],
        "codex" => &[".codex"],
        "opencode" => &[".config/opencode", ".local/share/opencode"],
        "pi" => &[".pi/agent"],
        _ => &[],
    };
    in_path(agent) || traces.iter().any(|t| home.join(t).exists())
}

fn host_logins(d: &Daemon) -> Vec<HostLogin> {
    let mut out = vec![];
    for a in logins::AGENTS {
        let found = d.logins.of(a);
        for l in &found.logins {
            out.push(HostLogin {
                agent: a.name().into(),
                provider: l.provider.clone(),
                kind: match l.secret {
                    Secret::Key(_) => "API key",
                    Secret::Account(_) => "ChatGPT login",
                }
                .into(),
                problem: None,
                copyable: false,
            });
        }
        for r in &found.refused {
            out.push(HostLogin {
                agent: a.name().into(),
                provider: r.provider.clone(),
                kind: "login".into(),
                problem: Some(r.why.clone()),
                copyable: r.copyable,
            });
        }
    }
    out
}

pub fn info(d: &Daemon) -> R<SetupInfo> {
    let home = crate::provision::home();
    let logins = host_logins(d);
    let (cpus, memory) = (host_cpus(), host_memory_mib());
    let agents: Vec<AgentChoice> = tools::agents()
        .map(|(name, label)| AgentChoice {
            found: used_on_host(&home, name),
            name: name.into(),
            label: label.into(),
        })
        .collect();
    let known = d.known_secrets();
    let shells = shellcfg::SHELLS
        .iter()
        .map(|s| ShellChoice {
            name: s.to_string(),
            files: shellcfg::files(&home, s, &known)
                .into_iter()
                .map(|f| ShellFileInfo {
                    path: f.path,
                    left_out: f.left_out,
                })
                .collect(),
        })
        .collect();
    let suggest = |chosen: Option<Vec<String>>| {
        let chosen = chosen.unwrap_or_else(|| {
            let found = agents.iter().filter(|a| a.found).map(|a| a.name.clone());
            let mut v: Vec<String> = found.collect();
            if v.is_empty() {
                v.push(agents[0].name.clone());
            }
            v
        });
        let has = |n: &str| chosen.iter().any(|c| c.split('@').next() == Some(n));
        let (cpus, memory_mib, disk_mib) = suggested_size(cpus, memory);
        let shell = crate::account::login_shell().unwrap_or_default();
        let (git_name, git_email) = pocket_git::identity();
        Settings {
            logins: logins::AGENTS
                .iter()
                .map(|a| a.name().to_string())
                .filter(|a| has(a))
                .filter(|a| logins.iter().any(|l| &l.agent == a && l.problem.is_none()))
                .collect(),
            agents: chosen,
            languages: vec![],
            docker: false,
            copy_logins: vec![],
            git_name,
            git_email,
            shell: match shellcfg::SHELLS.contains(&shell.as_str()) {
                true => shell,
                false => "bash".into(),
            },
            shell_settings: true,
            cpus,
            memory_mib,
            disk_mib,
            model_port: None,
        }
    };
    let (settings, configured) =
        config::settings(suggest).map_err(|e| err(ErrorCode::BadRequest, e))?;
    Ok(SetupInfo {
        configured,
        settings,
        agents,
        languages: tools::languages()
            .map(|(name, label)| LanguageChoice {
                name: name.into(),
                label: label.into(),
            })
            .collect(),
        shells,
        logins,
        stored: d
            .db(|s| s.secrets())?
            .into_iter()
            .map(|r| r.provider)
            .collect(),
        host_cpus: cpus,
        host_memory_mib: memory,
    })
}

fn check(d: &Daemon, s: &Settings) -> R<()> {
    let bad = |m: String| Err(err(ErrorCode::BadRequest, m));
    tools::Choice {
        agents: s.agents.clone(),
        languages: s.languages.clone(),
        docker: s.docker,
    }
    .check()?;
    for a in &s.logins {
        if logins::Agent::named(a).is_none() {
            return bad(format!("{a:?} has no login that VMs can use"));
        }
    }
    let found = host_logins(d);
    for c in &s.copy_logins {
        let known = found
            .iter()
            .any(|l| l.copyable && *c == format!("{}/{}", l.agent, l.provider));
        // One agreed to earlier may be gone from the host by now.
        let earlier = config::login_choice().is_ok_and(|x| x.copy.contains(c));
        if !known && !earlier {
            return bad(format!(
                "{c:?} is no login on this machine that needs to be copied"
            ));
        }
    }
    for (what, v) in [("git name", &s.git_name), ("git email", &s.git_email)] {
        if v.as_ref()
            .is_some_and(|v| v.len() > 200 || v.chars().any(|c| c.is_control() || "<>".contains(c)))
        {
            return bad(format!("the {what} has characters git does not allow"));
        }
    }
    if !shellcfg::SHELLS.contains(&s.shell.as_str()) {
        return Err(err(
            ErrorCode::BadRequest,
            format!("unknown shell {:?}", s.shell),
        )
        .hint(format!("available: {}", shellcfg::SHELLS.join(", "))));
    }
    check_size(Some(s.cpus), Some(s.memory_mib))?;
    if !(5 << 10..=16 << 20).contains(&s.disk_mib) {
        return bad(format!("{} disk: use 5G up to 16384G", size(s.disk_mib)));
    }
    if s.model_port == Some(0) {
        return bad("port 0 does not exist".into());
    }
    Ok(())
}

pub fn check_size(cpus: Option<u8>, memory_mib: Option<u32>) -> R<()> {
    let has = host_cpus().min(64);
    if let Some(n) = cpus.filter(|n| *n == 0 || u16::from(*n) > has) {
        return Err(err(
            ErrorCode::BadRequest,
            format!("{n} CPUs: this machine has {has}"),
        ));
    }
    let has = host_memory_mib();
    if let Some(n) = memory_mib.filter(|n| *n < 512 || u64::from(*n) > has) {
        return Err(err(
            ErrorCode::BadRequest,
            format!(
                "{} memory: use 512M up to the {} this machine has",
                size(n.into()),
                size(has)
            ),
        ));
    }
    Ok(())
}

pub fn size(mib: u64) -> String {
    match mib % 1024 {
        0 => format!("{} GB", mib / 1024),
        _ => format!("{mib} MB"),
    }
}

/// One change of the config file at a time.
static ONE: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// Lets VMs use this agent's login, with or without an earlier `setup`.
pub fn allow_login(a: logins::Agent) -> R<()> {
    let _one = ONE.lock().unwrap_or_else(|e| e.into_inner());
    config::allow_login(a).map_err(|e| err(ErrorCode::HostSetup, e))
}

/// Keeps the answers. What concerns the outside of a VM holds at once.
pub async fn save(d: &Arc<Daemon>, s: Settings) -> R<()> {
    {
        let _one = ONE.lock().unwrap_or_else(|e| e.into_inner());
        check(d, &s)?;
        config::save(&s).map_err(|e| err(ErrorCode::HostSetup, e))?;
    }
    for live in d.all_live() {
        d.send_host_port(&live).await;
    }
    Ok(())
}

/// The base image and the tools layer for new VMs.
pub async fn prepare(d: &Arc<Daemon>, progress: &(dyn Fn(&str) + Send + Sync)) -> R<()> {
    use std::sync::atomic::{AtomicBool, Ordering};
    let cached = AtomicBool::new(true);
    progress("checking saved images for the base system and selected tools");
    let layers = presets::current_layers(
        d,
        presets::BASE,
        pocket_proto::rpc::PocketKind::Named,
        &|s| {
            cached.store(false, Ordering::Relaxed);
            progress(s);
        },
    )
    .await?;
    let images = if layers.tools.is_some() {
        "Base system and selected tools"
    } else {
        "Base system"
    };
    let how = if cached.load(Ordering::Relaxed) {
        "reused from cache"
    } else {
        "ready for new pockets"
    };
    progress(&format!("note: ✓ {images} {how}"));
    Ok(())
}

/// Size and shell of a VM at its next full start.
pub struct Wanted {
    pub cpus: u8,
    pub memory_mib: u32,
    pub disk_mib: u64,
    pub shell: Option<String>,
}

pub fn wanted(rec: &PocketRecord, meta: &Meta) -> Wanted {
    let disk_mib = (rec.info.disk_bytes >> 20).max(meta.own_disk_mib.unwrap_or(0));
    // Nothing changes because of a file that cannot be read.
    let Some(default) = config::vm_size() else {
        return Wanted {
            cpus: rec.info.vcpus,
            memory_mib: rec.info.memory_mib,
            disk_mib,
            shell: None,
        };
    };
    Wanted {
        cpus: match meta.own_cpus {
            Some(n) => n,
            None if meta.follows_settings => default.cpus,
            None => rec.info.vcpus,
        },
        memory_mib: match meta.own_memory_mib {
            Some(n) => n,
            None if meta.follows_settings => default.memory_mib,
            None => rec.info.memory_mib,
        },
        disk_mib,
        shell: meta
            .account
            .as_ref()
            .and_then(|_| crate::account::host())
            .map(|a| a.shell),
    }
}

/// What the next full start changes, in words.
pub fn after_restart(rec: &PocketRecord, meta: &Meta) -> Vec<String> {
    let w = wanted(rec, meta);
    let mut out = vec![];
    if w.cpus != rec.info.vcpus {
        out.push(format!(
            "{} CPU{}",
            w.cpus,
            if w.cpus == 1 { "" } else { "s" }
        ));
    }
    if w.memory_mib != rec.info.memory_mib {
        out.push(format!("{} memory", size(w.memory_mib.into())));
    }
    if w.disk_mib << 20 > rec.info.disk_bytes {
        out.push(format!("{} disk", size(w.disk_mib)));
    }
    if let (Some(s), Some(a)) = (w.shell, &meta.account)
        && s != a.shell
    {
        out.push(s);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sizes_fit_the_machine() {
        assert_eq!(suggested_size(32, 31_000), (4, 7 << 10, 50 << 10));
        assert_eq!(suggested_size(2, 4_000), (2, 2 << 10, 50 << 10));
        assert_eq!(suggested_size(64, 256_000), (4, 8 << 10, 50 << 10));
        // What the kernel keeps for itself is missing from a "2 GB" machine.
        assert_eq!(suggested_size(2, 1_950), (2, 1536, 50 << 10));
        assert_eq!(suggested_size(1, 900), (1, 512, 50 << 10));
        assert_eq!(
            (size(4096).as_str(), size(1536).as_str()),
            ("4 GB", "1536 MB")
        );
    }
}
