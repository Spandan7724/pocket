//! `pocket update`: newer agents for new VMs, and in VMs that exist.

use clap::Args;
use pocket_proto::rpc::{PocketKind, PocketState, Request, Response, ToolVersion};

use crate::client::Client;
use crate::error::{CliError, Result};
use crate::{end_progress, json, pockets, progress_printer, resolve_pocket};

#[derive(Args)]
pub struct UpdateArgs {
    /// Update the agents inside these VMs instead. One that sleeps or is off is started.
    #[arg(value_name = "VM")]
    names: Vec<String>,
    /// Also update the agents inside every VM that is running.
    #[arg(long, conflicts_with = "names")]
    vms: bool,
    /// Only show what is newer.
    #[arg(long, conflicts_with_all = ["names", "vms"])]
    check: bool,
}

fn ask(c: &mut Client, req: Request, j: bool) -> Result<Vec<ToolVersion>> {
    let r = c.request_with(req, progress_printer(j));
    end_progress();
    match r? {
        Response::ToolVersions(v) => Ok(v),
        _ => Err(CliError::new("internal", 70, "unexpected reply")),
    }
}

fn newer(t: &ToolVersion) -> bool {
    !t.pinned && t.problem.is_none() && t.from != t.to
}

fn line(t: &ToolVersion) -> String {
    let to = t.to.as_deref().unwrap_or("unknown version");
    let what = match (&t.problem, &t.from) {
        (Some(why), _) => format!("not updated: {why}"),
        _ if t.pinned => format!("{to} (pinned)"),
        (_, Some(from)) if newer(t) => format!("{from} → {to}"),
        (_, None) if newer(t) => format!("→ {to}"),
        _ => format!("{to} (up to date)"),
    };
    format!("  {:<12} {what}", t.label)
}

fn show(title: &str, all: &[ToolVersion]) {
    println!("{title}");
    for t in all {
        println!("{}", line(t));
    }
}

/// VMs made with the agents of `setup`.
fn has_agents(k: PocketKind) -> bool {
    matches!(k, PocketKind::Folder | PocketKind::Named)
}

pub fn update(c: &mut Client, args: &UpdateArgs, j: bool) -> Result<u8> {
    let mut failed = false;
    let mut out = serde_json::Map::new();
    if args.names.is_empty() {
        let all = ask(c, Request::UpdateTools { check: args.check }, j)?;
        failed |= all.iter().any(|t| t.problem.is_some());
        if j {
            out.insert("new_vms".into(), serde_json::json!(all));
        } else {
            show("New VMs", &all);
            match (all.iter().any(newer), args.check) {
                (true, true) => println!("`pocket update` installs them for new VMs"),
                (true, false) => println!("VMs you have keep theirs: `pocket update VM`"),
                _ => {}
            }
        }
    }
    let mut names = vec![];
    for v in &args.names {
        let name = resolve_pocket(c, v)?;
        if !names.contains(&name) {
            names.push(name);
        }
    }
    let list = pockets(c)?;
    if args.vms {
        let all = list.iter().filter(|p| has_agents(p.kind));
        let (on, off): (Vec<_>, Vec<_>) = all.partition(|p| p.state == PocketState::Running);
        names.extend(on.iter().map(|p| p.name.clone()));
        if !off.is_empty() && !j {
            let off: Vec<_> = off.iter().map(|p| p.name.as_str()).collect();
            println!("Not running, so left alone: {}", off.join(", "));
        }
    }
    let mut vms = serde_json::Map::new();
    for name in names {
        let off = list
            .iter()
            .any(|p| p.name == name && has_agents(p.kind) && p.state != PocketState::Running);
        let r = match off {
            true => c
                .request(Request::Start {
                    pocket: name.clone(),
                })
                .map(drop),
            false => Ok(()),
        };
        let r = r.and_then(|()| {
            let pocket = name.clone();
            ask(c, Request::UpdateAgents { pocket }, j)
        });
        match r {
            Ok(all) => {
                failed |= all.iter().any(|t| t.problem.is_some());
                if j {
                    vms.insert(name, serde_json::json!(all));
                } else if all.is_empty() {
                    println!("{name}\n  no agents to update");
                } else {
                    show(&name, &all);
                }
            }
            // The others can still be updated.
            Err(e) if args.vms => {
                failed = true;
                eprintln!("pocket: {name}: {}", e.message);
                vms.insert(name, serde_json::json!({ "error": e.message }));
            }
            Err(e) => return Err(e),
        }
    }
    if j {
        if !args.check {
            out.insert("vms".into(), vms.into());
        }
        json(&out);
    }
    Ok(u8::from(failed))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_line_says_what_happened() {
        let t = |from: Option<&str>, to: &str, pinned, problem: Option<&str>| {
            line(&ToolVersion {
                name: "mu".into(),
                label: "mu".into(),
                from: from.map(Into::into),
                to: Some(to.into()),
                pinned,
                problem: problem.map(Into::into),
            })
        };
        assert!(t(Some("0.5.5"), "0.5.8", false, None).ends_with("0.5.5 → 0.5.8"));
        assert!(t(None, "0.5.8", false, None).ends_with(" → 0.5.8"));
        assert!(t(Some("0.5.8"), "0.5.8", false, None).ends_with("(up to date)"));
        assert!(t(Some("0.5.2"), "0.5.2", true, None).ends_with("(pinned)"));
        assert!(t(Some("0.5.5"), "0.5.5", false, Some("HTTP 500")).ends_with("HTTP 500"));
    }
}
