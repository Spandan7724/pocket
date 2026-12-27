use crate::{CliError, Client, Result, dashboard, vm};
use pocket_proto::rpc::{PocketState, Request, Response, ReviewOf, session_state};
use serde::Deserialize;
use serde_json::{Value, json};

#[derive(Deserialize)]
#[serde(tag = "op", rename_all = "lowercase", deny_unknown_fields)]
pub(super) enum Call {
    List,
    Watch { id: String, session: String },
    Create { name: String, project: bool },
    Pocket { id: String, action: Action },
}

#[derive(Deserialize)]
#[serde(rename_all = "lowercase")]
pub(super) enum Action {
    Sessions,
    Network,
    Ports,
    Changes,
    Start,
    Resume,
    Pause,
    Stop,
    Hibernate,
    Shell,
}

fn unexpected() -> CliError {
    CliError::daemon("Unexpected response from pocketd")
        .hint("Check that pocket and pocketd have matching versions.")
}

pub(super) enum Output {
    Data(Value),
    Screen(std::os::unix::net::UnixStream, pocket_proto::guest::PtySize),
}

pub(super) fn dispatch(call: Call) -> Result<Output> {
    let mut c = Client::connect()?;
    let list = crate::pockets(&mut c)?;
    let folder = || -> Result<_> {
        let path = vm::cwd()?;
        Ok((!vm::around_home(&path)).then_some(path))
    };
    let (id, action) = match call {
        Call::List => {
            let pockets: Vec<_> = list
                .iter()
                .map(|p| {
                    json!({
                        "id":p.id,"name":p.name,"state":p.state.label(),"folder":p.repo_path.as_ref().map(|path|path.to_string_lossy()),
                        "kind":p.kind.label(),"leased":p.kind.is_leased(),"cpus":p.vcpus,
                        "memory":p.memory_mib,"disk":p.disk_bytes,"used":p.disk_used_bytes,
                        "profile":p.net_profile,"mode":p.net_mode,"created":p.created_at,
                        "image":p.preset,"branch":p.branch,"pending":p.after_restart,
                    })
                })
                .collect();
            return Ok(Output::Data(
                json!({"pockets":pockets,"folder":folder()?.and_then(|p|p.into_os_string().into_string().ok())}),
            ));
        }
        Call::Create { name, project } => {
            if name.is_empty()
                || name.len() > 40
                || name.starts_with('-')
                || name.ends_with('-')
                || !name
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
            {
                return Err(CliError::usage(
                    "Use 1–40 lowercase letters, numbers or interior hyphens.",
                ));
            }
            let repo = if project {
                Some(folder()?.ok_or_else(|| {
                    CliError::usage("Run pocket web inside a project folder to copy it.")
                })?)
            } else {
                None
            };
            let req = dashboard::with_project(crate::default_new(Some(name), None, repo))?;
            let Response::Pocket(p) = c.request(Request::NewPocket(req))? else {
                return Err(unexpected());
            };
            return Ok(Output::Data(json!({"id":p.id})));
        }
        Call::Pocket { id, action } => (id, action),
        Call::Watch { id, session } => {
            let p = resolve(&list, &id)?;
            if p.state != PocketState::Running || !pocket_proto::guest::valid_name(&session) {
                return Err(CliError::usage(
                    "Choose a live session on a running pocket.",
                ));
            }
            let Response::Sessions(items) = c.request(Request::SessionList {
                pocket: id.clone(),
                peek: true,
            })?
            else {
                return Err(unexpected());
            };
            let size = items
                .iter()
                .find(|s| s.name == session && s.exited.is_none())
                .ok_or_else(|| CliError::usage("The session ended. Choose a live session."))?
                .size;
            if !(1..=300).contains(&size.rows) || !(1..=600).contains(&size.cols) {
                return Err(CliError::usage(
                    "The screen is too large for web preview. Attach from the terminal.",
                ));
            }
            let Response::Attach {
                vsock_uds,
                session,
                token,
            } = c.request(Request::AttachAuthorize {
                pocket: id,
                session: Some(session),
            })?
            else {
                return Err(unexpected());
            };
            let stream = crate::vsock::open(
                &vsock_uds,
                &pocket_proto::guest::StreamOpen::Attach {
                    session,
                    size,
                    token,
                    replay_scrollback: true,
                },
            )?;
            return Ok(Output::Screen(stream, size));
        }
    };
    let p = resolve(&list, &id)?;
    let pocket = id;
    let running = p.state == PocketState::Running;
    let req = match action {
        Action::Network => Request::NetLog { pocket, limit: 100 },
        Action::Sessions if running => Request::SessionList { pocket, peek: true },
        Action::Ports if running => Request::Ports { pocket },
        Action::Changes if running && p.repo_path.is_some() => Request::Review {
            pocket,
            want: ReviewOf::Diff,
        },
        _ if p.kind.is_leased() => {
            return Err(CliError::usage("This VM is managed by its caller."));
        }
        Action::Start if p.state == PocketState::Stopped => Request::Start { pocket },
        Action::Resume if matches!(p.state, PocketState::Paused | PocketState::Hibernated) => {
            Request::Resume { pocket }
        }
        Action::Pause if running => Request::Pause { pocket },
        Action::Stop if running => Request::Stop { pocket },
        Action::Hibernate if running => Request::Hibernate { pocket },
        Action::Shell if running => Request::SessionCreate {
            pocket,
            name: None,
            argv: None,
            rows: 24,
            cols: 80,
            term: Some("xterm-256color".into()),
            terminfo: None,
            at: None,
        },
        _ => {
            return Err(CliError::usage(
                "This action isn't available in the current state. Refresh the dashboard.",
            ));
        }
    };
    let data = match c.request(req)? {
        Response::Sessions(sessions) => {
            let now = crate::now_ms();
            Value::Array(
                sessions
                    .iter()
                    .map(|s| {
                        json!({
                            "name": s.name, "program": s.program.as_ref().or(s.argv.first()),
                            "tail": s.tail, "state": session_state(s, now),
                            "started": s.created_unix_ms, "last": s.last_output_unix_ms
                        })
                    })
                    .collect(),
            )
        }
        Response::NetLog(entries) => Value::Array(
            entries
                .into_iter()
                .map(|e| {
                    json!({
                        "host": e.host, "port": e.port, "verdict": e.verdict,
                        "time": e.ts_ms, "method": e.method.unwrap_or(e.kind)
                    })
                })
                .collect(),
        ),
        Response::Ports(ports) => json!(ports),
        Response::Review(r) => json!({
            "diff": r.diff, "changes": r.changes, "notes": r.notes,
            "held": r.held, "conflicts": r.conflicts
        }),
        Response::Pocket(p) => json!({"id": p.id}),
        Response::Session { name } => json!({"name": name}),
        _ => return Err(unexpected()),
    };
    Ok(Output::Data(data))
}
fn resolve<'a>(
    list: &'a [pocket_proto::rpc::PocketInfo],
    id: &str,
) -> Result<&'a pocket_proto::rpc::PocketInfo> {
    let p = list
        .iter()
        .find(|p| p.id == id)
        .ok_or_else(|| CliError::usage("This pocket is gone. Refresh the list."))?;
    if list.iter().any(|other| other.name == id && other.id != id) {
        return Err(CliError::usage(
            "Ambiguous pocket ID. Use the CLI with the exact name.",
        ));
    }
    Ok(p)
}
