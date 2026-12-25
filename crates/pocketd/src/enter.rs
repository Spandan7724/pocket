//! `pocket` in a folder (ARCHITECTURE.md v2 §6): one VM per folder, any number of terminals.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use pocket_proto::guest::{HostReq, Reply, SessionInfo};
use pocket_proto::rpc::{Entered, ErrorCode, NewPocket, PocketKind, PocketState, is_shell};
use pocket_store::PocketRecord;

use crate::daemon::{Daemon, Live, R, err, guest_err, list_sessions};
use crate::lease::Lease;

/// What was running in it is gone, so nobody should look for it.
pub const STARTED_AGAIN: &str = "note: its memory could not be used: pocket or this machine's \
    kernel is another one now, or it was cut off while it woke; it was started again from its disk";

pub struct Terminal {
    pub at: PathBuf,
    pub rows: u16,
    pub cols: u16,
    pub term: Option<String>,
    pub terminfo: Option<Vec<u8>>,
}

fn of_folder(d: &Daemon, folder: &Path) -> R<Option<PocketRecord>> {
    let all = d.db(|s| s.pockets())?;
    Ok(all
        .into_iter()
        .find(|r| r.info.kind == PocketKind::Folder && r.info.repo_path.as_deref() == Some(folder)))
}

pub async fn enter(
    d: &Arc<Daemon>,
    folder: &Path,
    t: Terminal,
    new: Option<Box<NewPocket>>,
    lease: &Lease,
    progress: &(dyn Fn(&str) + Send + Sync),
) -> R<Entered> {
    let folder = crate::workspace::resolve(folder)?.path;
    let lock = d.op_lock(&format!("enter:{}", folder.display()));
    let _one = match lock.clone().try_lock_owned() {
        Ok(g) => g,
        Err(_) => {
            progress("another terminal is opening this folder");
            lock.lock_owned().await
        }
    };
    let mut found = of_folder(d, &folder)?;
    if let Some(r) = &found
        && d.reserved.lock().unwrap().contains(&r.info.id)
    {
        progress("pocket is busy with this VM; one moment");
        drop(d.op_lock(&r.info.id).lock_owned().await);
        found = of_folder(d, &folder)?;
    }
    let created = found.is_none();
    let mut fresh = created;
    let id = match (found, new) {
        (Some(r), _) => {
            match r.info.state {
                PocketState::Running => {}
                PocketState::Paused | PocketState::Hibernated => {
                    progress("waking the VM");
                    if !d.wake_in(&r.info.id, Some(&t)).await? {
                        fresh = true;
                        progress(STARTED_AGAIN);
                    }
                }
                _ => {
                    progress("starting the VM");
                    d.start_in(&r.info.id, Some(&t)).await?;
                    fresh = true;
                }
            }
            r.info.id
        }
        (None, Some(n)) => {
            let n = NewPocket {
                kind: PocketKind::Folder,
                name: None,
                repo: Some(folder.clone()),
                start_in: Some(t.at.clone()),
                ..*n
            };
            d.new_pocket(n, None, progress).await?.id
        }
        (None, None) => {
            return Err(err(
                ErrorCode::NotFound,
                format!("no VM for {}", folder.display()),
            )
            .hint("run `pocket` in the folder"));
        }
    };
    let rec = d.find_exact(&id)?;
    let live = d.running(&rec)?;
    // Before there is a session with the project's own command: that one has just begun.
    let running = if fresh {
        vec![]
    } else {
        programs(&live).await?
    };
    let (session, old) = session(d, &rec, &live, &folder, &t, fresh).await?;
    lease.hand(d, &live.id, &session);
    Ok(Entered {
        pocket: d.info(d.again(&rec)?),
        session,
        created,
        back: old && !fresh,
        running,
    })
}

/// The session for a new terminal, and whether it was there already. One that was left with a
/// program at work comes first. An idle shell is taken up only at the project's top: from another
/// folder the user expects to be in that folder.
async fn session(
    d: &Daemon,
    rec: &PocketRecord,
    live: &Live,
    folder: &Path,
    t: &Terminal,
    fresh: bool,
) -> R<(String, bool)> {
    let mut list = list_sessions(live).await?;
    for s in list.iter().filter(|s| s.exited.is_some()) {
        let forget = HostReq::SessionKill {
            name: s.name.clone(),
            signal: 0,
        };
        let _ = live.guest.request(forget).await;
    }
    list.retain(|s| s.exited.is_none());
    let free = {
        let handed = d.handed.lock().unwrap();
        let taken = |s: &SessionInfo| handed.iter().any(|(id, n)| *id == live.id && *n == s.name);
        let mut l: Vec<&SessionInfo> = list
            .iter()
            .filter(|s| s.attached == 0 && !taken(s))
            .collect();
        l.sort_by_key(|s| std::cmp::Reverse(s.last_output_unix_ms));
        l
    };
    let top = t.at.canonicalize().is_ok_and(|p| p == folder);
    let at_work = free.iter().find(|s| at_work(s).is_some());
    // The start of the VM just opened one in the right folder.
    let idle = free.first().filter(|_| top || fresh);
    if let Some(s) = at_work.or(idle) {
        return Ok((s.name.clone(), true));
    }
    let command = Daemon::meta(rec).command.filter(|_| list.is_empty());
    let new = d.create_session_with(
        live,
        None,
        command,
        t.rows,
        t.cols,
        t.term.clone(),
        t.terminfo.clone(),
        Some(&t.at),
    );
    Ok((new.await?, false))
}

/// The program a session is busy with, if it is more than a shell that waits.
fn at_work(s: &SessionInfo) -> Option<String> {
    if s.exited.is_some() {
        return None;
    }
    s.program.clone().or_else(|| {
        let first = s.argv.first().filter(|_| !is_shell(&s.argv))?;
        Some(first.rsplit('/').next().unwrap_or(first).to_string())
    })
}

async fn programs(live: &Live) -> R<Vec<String>> {
    let mut l = match live
        .guest
        .request(HostReq::Running)
        .await
        .map_err(guest_err)?
    {
        Reply::Running(l) => l,
        other => return Err(err(ErrorCode::Guest, format!("unexpected reply {other:?}"))),
    };
    l.extend(list_sessions(live).await?.iter().filter_map(at_work));
    l.sort();
    l.dedup();
    Ok(l)
}

/// Programs at work and terminals open; nothing of either in a VM that sleeps.
pub async fn busy(d: &Daemon, name: &str) -> R<(Vec<String>, u32)> {
    let rec = d.find(name)?;
    let Some(live) = d
        .live(&rec.info.id)
        .filter(|_| rec.info.state == PocketState::Running)
    else {
        return Ok((vec![], 0));
    };
    let list = list_sessions(&live).await?;
    let open = list.iter().filter(|s| s.exited.is_none());
    let terminals = open.map(|s| s.attached).sum();
    Ok((programs(&live).await?, terminals))
}
