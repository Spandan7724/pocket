//! UDS RPC server (CONTRACTS.md §2): peer-cred check, `Hello` version handshake, requests
//! served concurrently, event subscriptions.

use std::sync::Arc;

use pocket_proto::rpc::{
    self, ClientMsg, DaemonMsg, ErrorCode, RPC_VERSION, Request, Response, RpcError,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::mpsc;

use crate::daemon::{Daemon, answered, err};
use crate::lease::Lease;
use crate::{doctor, presets, secrets};

/// The next connection, if it is from a program of this user.
pub async fn accept(l: &UnixListener) -> Option<UnixStream> {
    let (s, _) = crate::limits::accepted("clients", || l.accept()).await;
    // POCKETD_TEST_PEER_UID exercises the rejection path in tests (no second user).
    let uid = std::env::var("POCKETD_TEST_PEER_UID")
        .ok()
        .filter(|_| cfg!(debug_assertions))
        .and_then(|u| u.parse().ok())
        .unwrap_or_else(|| unsafe { libc::getuid() });
    match s.peer_cred() {
        Ok(c) if c.uid() == uid => Some(s),
        Ok(c) => {
            tracing::warn!("rejected connection from uid {}", c.uid());
            None
        }
        Err(e) => {
            tracing::warn!("peer credentials: {e}");
            None
        }
    }
}

pub async fn serve(d: Arc<Daemon>, l: UnixListener, stop: Arc<tokio::sync::Notify>) {
    loop {
        let Some(s) = accept(&l).await else { continue };
        let (d, stop) = (d.clone(), stop.clone());
        tokio::spawn(async move {
            if let Err(e) = connection(d, s, stop).await {
                tracing::debug!("client connection: {e}");
            }
        });
    }
}

async fn read_msg(r: &mut tokio::net::unix::OwnedReadHalf) -> std::io::Result<Option<ClientMsg>> {
    let mut len = [0u8; 4];
    match r.read_exact(&mut len).await {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e),
    }
    let mut buf = vec![0u8; rpc::frame_len(len)?];
    r.read_exact(&mut buf).await?;
    rpc::decode(&buf).map(Some)
}

/// Texts can quote a VM: file names, commit messages, what its programs said. None of it may
/// drive the terminal of whoever reads it.
fn for_terminal(mut m: DaemonMsg) -> DaemonMsg {
    use rpc::{ApprovalWhat, Event, PocketState};
    fn clean(text: &mut String) {
        *text = pocket_git::files::printable(text.as_bytes());
    }
    fn net(n: &mut rpc::NetEntry) {
        clean(&mut n.host);
        clean(&mut n.reason);
        for s in [&mut n.method, &mut n.path, &mut n.ip]
            .into_iter()
            .flatten()
        {
            clean(s);
        }
    }
    fn port(p: &mut rpc::PortInfo) {
        if let Some(s) = &mut p.process {
            clean(s)
        }
    }
    fn approval(a: &mut rpc::ApprovalInfo) {
        match &mut a.what {
            ApprovalWhat::Network { host, reason, .. } => {
                clean(host);
                clean(reason);
            }
            ApprovalWhat::File { path } => clean(path),
            ApprovalWhat::OpenUrl { url } => clean(url),
            ApprovalWhat::SshSign { key, comment } => {
                clean(key);
                clean(comment);
            }
        }
    }
    fn state(s: &mut PocketState) {
        if let PocketState::Broken { reason } = s {
            clean(reason);
        }
    }
    match &mut m {
        DaemonMsg::Response { result: Ok(r), .. } => match r {
            Response::Pocket(p) => state(&mut p.state),
            Response::Pockets(ps) => ps.iter_mut().for_each(|p| state(&mut p.state)),
            Response::Entered(e) => {
                state(&mut e.pocket.state);
                clean(&mut e.session);
                e.running.iter_mut().for_each(clean);
            }
            Response::Busy { programs, .. } => programs.iter_mut().for_each(clean),
            Response::Session { name } => clean(name),
            Response::Sessions(ss) => {
                for s in ss {
                    clean(&mut s.name);
                    clean(&mut s.tail);
                    s.argv.iter_mut().for_each(clean);
                }
            }
            Response::NetLog(ns) => ns.iter_mut().for_each(net),
            Response::Ports(ps) => ps.iter_mut().for_each(port),
            Response::Approvals(aa) => aa.iter_mut().for_each(approval),
            _ => {}
        },
        DaemonMsg::Event { event, .. } => match event {
            Event::PocketState { from, to, .. } => {
                state(from);
                state(to);
            }
            Event::Net(n) => net(n),
            Event::SessionExited { session, .. } => clean(session),
            Event::Port { port: p, .. } => port(p),
            Event::Approval(a) => approval(a),
            Event::Notice {
                session,
                title,
                body,
                ..
            } => {
                if let Some(s) = session {
                    clean(s);
                }
                clean(title);
                clean(body);
            }
            Event::ApprovalDone { .. } => {}
        },
        _ => {}
    }

    let safe = |s: String| pocket_git::files::printable_text(s.as_bytes());
    match m {
        DaemonMsg::Response {
            id,
            result: Ok(Response::Text { text, url }),
        } => DaemonMsg::Response {
            id,
            result: Ok(Response::Text {
                text: safe(text),
                url: url.map(safe),
            }),
        },
        DaemonMsg::Response { id, result: Err(e) } => DaemonMsg::Response {
            id,
            result: Err(RpcError {
                message: safe(e.message),
                hint: e.hint.map(safe),
                ..e
            }),
        },
        DaemonMsg::Progress { id, stage, pct } => DaemonMsg::Progress {
            id,
            stage: safe(stage),
            pct,
        },
        m => m,
    }
}

async fn connection(
    d: Arc<Daemon>,
    s: UnixStream,
    stop: Arc<tokio::sync::Notify>,
) -> std::io::Result<()> {
    let lease = Lease::of(&s);
    let (mut r, mut w) = s.into_split();
    let (tx, mut rx) = mpsc::channel::<DaemonMsg>(64);
    let writer = tokio::spawn(async move {
        while let Some(m) = rx.recv().await {
            let m = for_terminal(m);
            let frame = rpc::encode(&m).or_else(|e| match &m {
                // Too large: the client must not wait for ever.
                DaemonMsg::Response { id, .. } => rpc::encode(&DaemonMsg::Response {
                    id: *id,
                    result: Err(err(ErrorCode::Internal, format!("the answer: {e}"))),
                }),
                _ => Err(e),
            });
            let Ok(frame) = frame else { continue };
            if w.write_all(&frame).await.is_err() {
                break;
            }
        }
    });
    match read_msg(&mut r).await? {
        Some(ClientMsg::Hello {
            proto_version,
            client,
        }) if proto_version == RPC_VERSION => {
            tracing::debug!("client {client}");
            let _ = tx.try_send(DaemonMsg::Hello {
                proto_version: RPC_VERSION,
                daemon_version: std::env::var("POCKETD_TEST_VERSION")
                    .ok()
                    .filter(|_| cfg!(debug_assertions))
                    .unwrap_or_else(|| env!("CARGO_PKG_VERSION").into()),
            });
        }
        Some(ClientMsg::Hello { proto_version, .. }) => {
            let _ = tx.try_send(DaemonMsg::Response {
                id: 0,
                result: Err(err(
                    ErrorCode::VersionMismatch,
                    format!("pocket speaks RPC version {proto_version}, pocketd speaks {RPC_VERSION}"),
                )
                .hint("restart the daemon after upgrading: `pocket daemon restart`, then rerun your command")),
            });
            drop(tx);
            let _ = writer.await;
            return Ok(());
        }
        _ => return Ok(()),
    }
    while let Ok(Some(msg)) = read_msg(&mut r).await {
        match msg {
            ClientMsg::Hello { .. } | ClientMsg::Cancel { .. } => {}
            ClientMsg::Subscribe { id, topics } => {
                let mut ev = d.events.subscribe();
                let tx = tx.clone();
                let _ = tx.try_send(DaemonMsg::Response {
                    id,
                    result: Ok(Response::Done),
                });
                tokio::spawn(async move {
                    loop {
                        match ev.recv().await {
                            Ok((seq, event)) => {
                                let wanted = topics.contains(&event.topic());
                                if wanted && tx.send(DaemonMsg::Event { seq, event }).await.is_err()
                                {
                                    break;
                                }
                            }
                            Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                            Err(_) => break,
                        }
                    }
                });
            }
            ClientMsg::Request { id, req } => {
                let (d, tx, stop) = (d.clone(), tx.clone(), stop.clone());
                let lease = lease.clone();
                tokio::spawn(async move {
                    let ptx = tx.clone();
                    let is_stop = matches!(req, Request::DaemonStop);
                    let progress = move |stage: &str| {
                        let _ = ptx.try_send(DaemonMsg::Progress {
                            id,
                            stage: stage.into(),
                            pct: None,
                        });
                    };
                    let work = async move { handle(&d, req, &lease, &progress).await };
                    let result = answered(work).await;
                    let _ = tx.send(DaemonMsg::Response { id, result }).await;
                    if is_stop {
                        stop.notify_one();
                    }
                });
            }
        }
    }
    lease.end(&d);
    drop(tx);
    writer.abort();
    Ok(())
}

/// The VM a request is about, as somebody typed it.
fn vm_of(req: &mut Request) -> Option<&mut String> {
    match req {
        Request::ProjectTools { pocket, .. }
        | Request::Busy { pocket }
        | Request::Resize { pocket, .. }
        | Request::Stop { pocket }
        | Request::Start { pocket }
        | Request::Exec { pocket, .. }
        | Request::SessionCreate { pocket, .. }
        | Request::SessionList { pocket, .. }
        | Request::SessionKill { pocket, .. }
        | Request::AttachAuthorize { pocket, .. }
        | Request::NetLog { pocket, .. }
        | Request::ConfigPull { pocket, .. }
        | Request::Diff { pocket, .. }
        | Request::Apply { pocket, .. }
        | Request::Review { pocket, .. }
        | Request::ApplyFiles { pocket, .. }
        | Request::Undo { pocket }
        | Request::Pr { pocket, .. }
        | Request::Sync { pocket, .. }
        | Request::NetAllow { pocket, .. }
        | Request::NetDeny { pocket, .. }
        | Request::Ports { pocket }
        | Request::PortAdd { pocket, .. }
        | Request::PasteImage { pocket, .. }
        | Request::Pause { pocket }
        | Request::Resume { pocket }
        | Request::Hibernate { pocket }
        | Request::CopyIn { pocket, .. }
        | Request::CopyOut { pocket, .. }
        | Request::Save { pocket, .. }
        | Request::SshPrepare { pocket, .. } => Some(pocket),
        // `Remove` takes a whole name only.
        _ => None,
    }
}

/// Requests that need the pocket's guest resume a paused or hibernated pocket first.
fn wakes(req: &Request) -> Option<&str> {
    match req {
        Request::Exec { pocket, .. }
        | Request::Start { pocket }
        | Request::Resume { pocket }
        | Request::SessionCreate { pocket, .. }
        | Request::SessionList {
            pocket,
            peek: false,
        }
        | Request::SessionKill { pocket, .. }
        | Request::AttachAuthorize { pocket, .. }
        | Request::ConfigPull { pocket, .. }
        | Request::Diff { pocket, .. }
        | Request::Apply { pocket, .. }
        | Request::Review { pocket, .. }
        | Request::ApplyFiles { pocket, .. }
        | Request::Pr { pocket, .. }
        | Request::Sync { pocket, .. }
        | Request::Ports { pocket }
        | Request::PortAdd { pocket, .. }
        | Request::PasteImage { pocket, .. }
        | Request::CopyIn { pocket, .. }
        | Request::CopyOut { pocket, .. }
        | Request::Save { pocket, .. }
        | Request::ProjectTools { pocket, .. }
        | Request::SshPrepare { pocket, .. } => Some(pocket),
        _ => None,
    }
}

async fn handle(
    d: &Arc<Daemon>,
    mut req: Request,
    lease: &Lease,
    progress: &(dyn Fn(&str) + Send + Sync),
) -> Result<Response, RpcError> {
    if matches!(
        req,
        Request::NewPocket(_) | Request::Enter { .. } | Request::Start { .. }
    ) {
        d.say_old_chatgpt(progress);
    }
    if let Some(vm) = vm_of(&mut req) {
        // Looked up once: later the same letters could lead to another VM.
        *vm = d.find(vm)?.info.id;
    }
    if let Some(p) = wakes(&req)
        && !d.wake(p).await?
    {
        progress(crate::enter::STARTED_AGAIN);
    }
    let report_share = matches!(
        &req,
        Request::NewPocket(_) | Request::Start { .. } | Request::Enter { .. }
    );
    let response = match req {
        Request::NewPocket(n) if n.kind.is_leased() => {
            let owner = lease.owner();
            let p = d.new_pocket(n, owner, progress).await?;
            lease.add(d, &p);
            Response::Pocket(p)
        }
        Request::NewPocket(n) => Response::Pocket(d.new_pocket(n, None, progress).await?),
        Request::Enter {
            folder,
            at,
            rows,
            cols,
            term,
            terminfo,
            new,
        } => {
            let t = crate::enter::Terminal {
                at,
                rows,
                cols,
                term,
                terminfo,
            };
            let e = crate::enter::enter(d, &folder, t, new, lease, progress).await?;
            Response::Entered(Box::new(e))
        }
        Request::ProjectTools { pocket, at } => {
            crate::project_tools::check(d, &pocket, at.as_deref(), progress).await?;
            Response::Done
        }
        Request::Busy { pocket } => {
            let (programs, terminals) = crate::enter::busy(d, &pocket).await?;
            Response::Busy {
                programs,
                terminals,
            }
        }
        Request::List => Response::Pockets(d.list()?),
        Request::Setup => Response::Setup(Box::new(crate::setup::info(d)?)),
        Request::SaveSettings(s) => {
            crate::setup::save(d, s).await?;
            Response::Done
        }
        Request::Prepare => {
            crate::setup::prepare(d, progress).await?;
            Response::Done
        }
        Request::UpdateTools { check } => {
            Response::ToolVersions(crate::updates::update(d, check, progress).await?)
        }
        Request::UpdateAgents { pocket } => {
            Response::ToolVersions(crate::updates::update_vm(d, &pocket, progress).await?)
        }
        Request::Resize {
            pocket,
            cpus,
            memory_mib,
            disk_mib,
            reset,
        } => Response::Pocket(d.resize(&pocket, cpus, memory_mib, disk_mib, reset).await?),
        Request::Stop { pocket } => Response::Pocket(d.stop(&pocket).await?),
        Request::Start { pocket } => Response::Pocket(d.start(&pocket).await?),
        Request::Remove { pocket } => {
            d.remove(&pocket).await?;
            Response::Done
        }
        Request::ExecSignal {
            vsock_uds,
            pid,
            exec_id,
            signal,
        } => {
            let live = d
                .all_live()
                .into_iter()
                .find(|l| l.vm.pid == pid && l.vm.vsock_uds == vsock_uds)
                .ok_or_else(|| err(ErrorCode::NotFound, "the command's VM is gone"))?;
            live.guest
                .request(pocket_proto::guest::HostReq::ExecSignal { exec_id, signal })
                .await
                .map_err(crate::daemon::guest_err)?;
            Response::Done
        }
        Request::Exec {
            pocket,
            argv,
            env,
            cwd,
            at,
            tty,
            root,
        } => {
            if argv.is_empty() {
                return Err(
                    err(ErrorCode::BadRequest, "nothing to run").hint("pass a command after `--`")
                );
            }
            let (exec_id, vsock_uds, pid) = d
                .exec(&pocket, argv, env, cwd, at.as_deref(), tty, root)
                .await?;
            Response::ExecStarted {
                exec_id,
                vsock_uds,
                pid,
            }
        }
        Request::SessionCreate {
            pocket,
            name,
            argv,
            rows,
            cols,
            term,
            terminfo,
            at,
        } => {
            let at = at.as_deref();
            Response::Session {
                name: d
                    .session_create(&pocket, name, argv, rows, cols, term, terminfo, at)
                    .await?,
            }
        }
        Request::SessionList { pocket, peek } => {
            if peek {
                let rec = d.find(&pocket)?;
                if rec.info.state != pocket_proto::rpc::PocketState::Running {
                    return Err(err(
                        ErrorCode::InvalidState,
                        format!("VM {} is {}", rec.info.name, rec.info.state.label()),
                    ));
                }
            }
            Response::Sessions(d.sessions(&pocket).await?)
        }
        Request::SessionKill {
            pocket,
            session,
            signal,
        } => {
            d.session_kill(&pocket, &session, signal).await?;
            Response::Done
        }
        Request::AttachAuthorize { pocket, session } => {
            let (session, vsock_uds, token) = d.attach_authorize(&pocket, session).await?;
            Response::Attach {
                session,
                vsock_uds,
                token,
            }
        }
        Request::NetLog { pocket, limit } => {
            let rec = d.find(&pocket)?;
            Response::NetLog(d.db(|s| s.net_log(&rec.info.id, &rec.info.name, limit))?)
        }
        Request::Pull { preset } => {
            let img = presets::pull(d, &preset, progress).await?;
            Response::Image {
                name: preset,
                digest: img.digest,
            }
        }
        Request::Diff {
            pocket,
            uncommitted,
            stat,
            color,
        } => Response::Text {
            text: crate::review::diff(d, &pocket, uncommitted, stat, color).await?,
            url: None,
        },
        Request::Apply {
            pocket,
            mode,
            onto,
            uncommitted,
            message,
        } => Response::Text {
            text: crate::review::apply(d, &pocket, mode, onto, uncommitted, message).await?,
            url: None,
        },
        Request::Review { pocket, want } => {
            Response::Review(crate::project::review(d, &pocket, want).await?)
        }
        Request::Include {
            folder,
            add,
            remove,
        } => Response::Paths(crate::project::include(d, &folder, &add, &remove)?),
        Request::ApplyFiles {
            pocket,
            token,
            want,
            picks,
        } => Response::Text {
            text: crate::project::apply(d, &pocket, &token, want, picks).await?,
            url: None,
        },
        Request::Undo { pocket } => Response::Text {
            text: crate::project::undo(d, &pocket).await?,
            url: None,
        },
        Request::Pr {
            pocket,
            title,
            body,
            draft,
            base,
        } => {
            let (text, url) = crate::review::pr(d, &pocket, title, body, draft, base).await?;
            Response::Text {
                text,
                url: Some(url),
            }
        }
        Request::Sync { pocket, rebase } => Response::Text {
            text: crate::review::sync(d, &pocket, rebase).await?,
            url: None,
        },
        Request::ConfigPull { pocket, accept } => {
            Response::ConfigChanges(crate::agentcfg::pull(d, &pocket, accept).await?)
        }
        Request::Approvals { pocket } => {
            let pocket = match pocket {
                Some(p) => Some(d.find(&p)?.info.name),
                None => None,
            };
            Response::Approvals(d.approvals_for(pocket.as_deref()))
        }
        Request::Approve { id, decision } => {
            d.approve(id, decision).await?;
            Response::Done
        }
        Request::NetAllow {
            pocket,
            hosts,
            once,
        } => {
            d.net_allow(&pocket, &hosts, once).await?;
            Response::Done
        }
        Request::NetDeny { pocket, hosts } => match d.net_deny(&pocket, &hosts).await? {
            Some(note) => Response::Text {
                text: note.into(),
                url: None,
            },
            None => Response::Done,
        },
        Request::Ports { pocket } => {
            let rec = d.find(&pocket)?;
            let live = d.live(&rec.info.id).ok_or_else(|| {
                err(
                    ErrorCode::InvalidState,
                    format!("VM {} is not running", rec.info.name),
                )
            })?;
            Response::Ports(
                live.host
                    .ports
                    .lock()
                    .unwrap()
                    .values()
                    .map(|f| f.info.clone())
                    .collect(),
            )
        }
        Request::PortAdd {
            pocket,
            guest,
            host,
        } => {
            let rec = d.find(&pocket)?;
            let live = d.live(&rec.info.id).ok_or_else(|| {
                err(
                    ErrorCode::InvalidState,
                    format!("VM {} is not running", rec.info.name),
                )
            })?;
            if guest == 0 || host == Some(0) {
                return Err(err(ErrorCode::BadRequest, "port 0"));
            }
            let info = d.forward_port(&live, guest, host, None, false).await?;
            Response::Ports(vec![info])
        }
        Request::PasteImage { pocket, data } => Response::Text {
            text: d.paste_image(&pocket, data).await?,
            url: None,
        },
        Request::SecretAdd(a) => Response::Secret(d.secret_add(a)?),
        Request::SecretList => Response::Secrets(
            d.db(|s| s.secrets())?
                .iter()
                .map(secrets::info_from_record)
                .collect(),
        ),
        Request::SecretRemove { name } => {
            d.secret_remove(&name)?;
            Response::Done
        }
        Request::SecretBind {
            name,
            hosts,
            env,
            header,
        } => Response::Secret(d.secret_bind(&name, &hosts, &env, &header)?),
        Request::Doctor => Response::Doctor(doctor::checks(d)),
        Request::DaemonStop => {
            crate::pool::drain(d).await;
            Response::Done
        }
        Request::Templates => Response::Templates(crate::templates::list(d)?),
        Request::Images => Response::Images(crate::images::list(d)?),
        Request::Gc { dry_run, only } => {
            let d = d.clone();
            Response::Gc(
                tokio::task::spawn_blocking(move || {
                    crate::images::gc(&d, dry_run, true, only.as_deref())
                })
                .await
                .map_err(|e| err(ErrorCode::Internal, e.to_string()))??,
            )
        }
        Request::Pause { pocket } => Response::Pocket(d.pause(&pocket).await?),
        Request::Resume { pocket } => Response::Pocket(d.resume(&pocket).await?),
        Request::Hibernate { pocket } => Response::Pocket(d.hibernate(&pocket).await?),
        Request::Pool => Response::Pool(d.pool.info(d)),
        Request::CopyIn { pocket, src, dst } => Response::Text {
            text: crate::files::copy_in(d, &pocket, &src, &dst).await?,
            url: None,
        },
        Request::CopyOut { pocket, src, dst } => Response::Text {
            text: crate::files::copy_out(d, &pocket, &src, &dst).await?,
            url: None,
        },
        Request::Save { pocket, name } => {
            Response::Templates(vec![crate::templates::save(d, &pocket, &name).await?])
        }
        Request::SshPrepare { pocket, public_key } => {
            crate::ssh::prepare(d, &pocket, &public_key).await?
        }
        Request::Bench {
            runs,
            preset,
            density,
            memory_mib,
        } => Response::Json(
            crate::bench::run(d, runs, &preset, density, memory_mib, progress).await?,
        ),
    };
    if report_share {
        let info = match &response {
            Response::Pocket(p) => Some(p),
            Response::Entered(e) => Some(&e.pocket),
            _ => None,
        };
        if let Some(p) = info
            && d.paths
                .pocket_runtime(&p.id)
                .join("unconfined-share")
                .is_file()
        {
            progress(
                "note: virtiofsd is running without a namespace sandbox. Enable unprivileged user namespaces or remove the shared folder.",
            );
        }
    }
    Ok(response)
}
