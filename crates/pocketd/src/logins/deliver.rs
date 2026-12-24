//! Putting stand-ins where the agents in a VM look for their logins.

use std::sync::Arc;

use super::{Add, Agent, File, Found, Given, Secret, opencode_sql, update};
use crate::daemon::{Daemon, Meta, R, err, now_ms};
use crate::guest::GuestConn;
use crate::inject::PocketHooks;
use crate::provision::{sh_args, write_home_file};
use pocket_proto::rpc::ErrorCode;

const READ: &str = "f=\"$HOME/$1\"; [ ! -f \"$f\" ] || head -c 4194304 \"$f\"";

/// Only into a database OpenCode itself made (the tools layer has an empty one).
const OPENCODE: &str = "db=\"$HOME/.local/share/opencode/opencode.db\"
if [ -f \"$db\" ] && command -v sqlite3 >/dev/null; then
  umask 077; sqlite3 \"$db\" >/dev/null && echo done
else cat >/dev/null; fi";

fn file(a: Agent) -> Option<&'static str> {
    match a {
        Agent::Mu => Some(".mu/auth.json"),
        Agent::Codex => Some(".codex/auth.json"),
        Agent::Pi => Some(".pi/agent/auth.json"),
        Agent::OpenCode => None,
    }
}

/// The logins of `found` this VM was not given yet, with their entries. Without `stand_ins`
/// only the copies the user agreed to.
pub fn new_ones(
    agent: Agent,
    found: &Found,
    stand_ins: bool,
    copy: &[String],
    have: &[Given],
) -> Vec<(Given, Add)> {
    let mut out = vec![];
    let earlier = |id: &str| have.iter().find(|g| g.agent == agent && g.id == id);
    for l in found.logins.iter().filter(|_| stand_ins) {
        let account = matches!(l.secret, Secret::Account(_));
        let old = earlier(&l.id);
        // A copy stays what it is, also when pocket could keep the login outside by now.
        if old.is_some_and(|g| g.copied || g.access.is_some() == account) {
            continue;
        }
        // Logged in again on the host under another id (OpenCode).
        let gone = || {
            have.iter().find(|g| {
                g.agent == agent
                    && g.provider == l.provider
                    && !g.copied
                    && !found.logins.iter().any(|x| x.id == g.id)
            })
        };
        let given = Given::new(l);
        let add = Add {
            id: l.id.clone(),
            provider: l.provider.clone(),
            value: given.entry(l),
            row: l.row.clone().map(|mut r| {
                // The user's own words, and they may be the key itself.
                if crate::keys::has_key(&r.label)
                    || matches!(&l.secret, Secret::Key(k) if r.label.contains(k.as_str()))
                {
                    r.label = "default".into();
                }
                r
            }),
            instead_of: old
                .or_else(gone)
                .filter(|g| !g.stand_in.is_empty())
                .map(|g| (g.id.clone(), g.stand_in.clone())),
        };
        out.push((given, add));
    }
    for r in &found.refused {
        let agreed = copy.contains(&format!("{}/{}", agent.name(), r.provider));
        if r.copyable && agreed && earlier(&r.id).is_none() {
            let add = Add {
                id: r.id.clone(),
                provider: r.provider.clone(),
                value: r.raw.clone(),
                row: r.row.clone(),
                instead_of: None,
            };
            out.push((Given::copy_of(r), add));
        }
    }
    out
}

/// Gives the VM what it does not have yet of the logins chosen in `setup`. A login that was
/// removed inside stays removed. Stand-ins that came with a template go in any case.
pub async fn deliver(
    d: &Arc<Daemon>,
    guest: &GuestConn,
    name: &str,
    meta: &mut Meta,
    hooks: &PocketHooks,
) -> R<()> {
    let choice = match meta.agent_logins {
        true => crate::config::logins_to_give().map_err(|e| err(ErrorCode::BadRequest, e))?,
        false => Default::default(),
    };
    let user = meta.user.clone();
    let user = user.as_deref();
    for agent in super::AGENTS {
        let stale: Vec<Given> = meta.template_logins.clone();
        let stale: Vec<Given> = stale.into_iter().filter(|g| g.agent == agent).collect();
        let stand_ins = choice.agents.contains(&agent);
        let copies = |c: &String| c.split('/').next() == Some(agent.name());
        let found = if stand_ins || choice.copy.iter().any(copies) {
            let logins = d.logins.clone();
            tokio::task::spawn_blocking(move || logins.of(agent))
                .await
                .map_err(|e| err(ErrorCode::Internal, e.to_string()))?
        } else if stale.is_empty() {
            continue;
        } else {
            Default::default()
        };
        let new = new_ones(agent, &found, stand_ins, &choice.copy, &meta.logins);
        let copied = |id: &str| new.iter().any(|(g, _)| g.copied && g.id == id);
        for r in found.refused.iter().filter(|r| !copied(&r.id)) {
            tracing::info!(
                "{name}: {} login for {} left out: {}",
                r.agent.label(),
                r.provider,
                r.why
            );
        }
        if new.is_empty() && stale.is_empty() {
            continue;
        }
        let (given, adds): (Vec<Given>, Vec<Add>) = new.into_iter().unzip();
        match file(agent) {
            Some(f) => {
                let now = sh_args(guest, user, READ, &[f], vec![], "read the VM's logins").await?;
                let now = (!now.is_empty()).then_some(now.as_str());
                match update(agent, now, &stale, &adds, found.active.as_deref()) {
                    File::Keep => {}
                    File::Write(t) => write_home_file(guest, user, f, t.as_bytes(), true).await?,
                    File::Remove => {
                        let rm = "rm -f \"$HOME/$1\"";
                        sh_args(guest, user, rm, &[f], vec![], "remove another VM's logins")
                            .await?;
                    }
                }
            }
            None => {
                let sql = opencode_sql(&stale, &adds, now_ms()).into_bytes();
                let out = sh_args(guest, user, OPENCODE, &[], sql, "write OpenCode's logins").await;
                match out {
                    Ok(o) if o.trim() == "done" => {}
                    // Not installed; tried again at the next start.
                    Ok(_) => continue,
                    // A newer OpenCode with another table must not keep the VM from starting.
                    Err(e) => {
                        tracing::warn!("{name}: {}", e.message);
                        continue;
                    }
                }
            }
        }
        meta.template_logins.retain(|g| g.agent != agent);
        for g in given {
            tracing::info!(
                "{name}: {} login for {} {}",
                agent.label(),
                g.provider,
                if g.copied {
                    "copied in"
                } else {
                    "given as a stand-in"
                }
            );
            meta.logins.retain(|x| (x.agent, &x.id) != (g.agent, &g.id));
            meta.logins.push(g);
        }
    }
    *hooks.logins.write().unwrap() = meta.logins.clone();
    Ok(())
}
