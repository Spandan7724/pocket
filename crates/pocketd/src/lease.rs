//! Throw-away VMs belong to the program that asked for them (V1, V28). They go when its
//! connection closes or its process ends, whichever comes first: a child it left behind can keep
//! the connection open, and a restart of pocketd closes it without anything being over.

use std::sync::{Arc, Mutex};

use pocket_proto::rpc::PocketInfo;
use pocket_store::PocketRecord;
use pocket_vmm::process;
use tokio::net::UnixStream;

use crate::daemon::Daemon;

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Process {
    pub pid: u32,
    /// A pid alone may be another process by now.
    pub started: u64,
}

impl Process {
    fn alive(self) -> bool {
        process::alive(self.pid, self.started)
    }
}

#[derive(Default)]
struct State {
    over: bool,
    vms: Vec<String>,
    sessions: Vec<(String, String)>,
}

/// What one connection has: throw-away VMs, and the session its terminal shows.
#[derive(Clone)]
pub struct Lease {
    owner: Option<Process>,
    state: Arc<Mutex<State>>,
}

impl Lease {
    pub fn of(s: &UnixStream) -> Lease {
        let pid = s.peer_cred().ok().and_then(|c| c.pid());
        let owner = pid.and_then(|p| u32::try_from(p).ok()).and_then(|pid| {
            let started = process::start_time(pid)?;
            Some(Process { pid, started })
        });
        Lease {
            owner,
            state: Default::default(),
        }
    }

    pub fn owner(&self) -> Option<Process> {
        self.owner
    }

    pub fn add(&self, d: &Arc<Daemon>, p: &PocketInfo) {
        let mut s = self.state.lock().unwrap();
        if s.over {
            drop(s);
            return remove(d, p.id.clone(), "its program ended while it was being made");
        }
        s.vms.push(p.id.clone());
        drop(s);
        if let Ok(rec) = d.find(&p.name) {
            watch(d, &rec);
        }
    }

    /// No other terminal gets this session while the connection lasts.
    pub fn hand(&self, d: &Daemon, vm: &str, session: &str) {
        let mut s = self.state.lock().unwrap();
        if !s.over {
            let it = (vm.to_string(), session.to_string());
            s.sessions.push(it.clone());
            d.handed.lock().unwrap().push(it);
        }
    }

    /// The connection is closed.
    pub fn end(&self, d: &Arc<Daemon>) {
        let (vms, sessions) = {
            let mut s = self.state.lock().unwrap();
            s.over = true;
            (std::mem::take(&mut s.vms), std::mem::take(&mut s.sessions))
        };
        let mut handed = d.handed.lock().unwrap();
        for it in sessions {
            if let Some(i) = handed.iter().position(|h| *h == it) {
                handed.swap_remove(i);
            }
        }
        drop(handed);
        for id in vms {
            remove(d, id, "its program closed the connection");
        }
    }
}

fn remove(d: &Arc<Daemon>, id: String, why: &'static str) {
    let d = d.clone();
    tokio::spawn(async move {
        // It may be gone, or be kept by now.
        let list = d.db(|s| s.pockets()).unwrap_or_default();
        let Some(rec) = list.into_iter().find(|r| r.info.id == id) else {
            return;
        };
        if !rec.info.kind.is_leased() {
            return;
        }
        tracing::info!("{}: {why}", rec.info.name);
        if let Err(e) = d.remove(&rec.info.name).await {
            tracing::warn!("{}: remove: {}", rec.info.name, e.message);
        }
    });
}

/// Whether nobody is left who could use this VM. For VMs found at the start of pocketd, whose
/// connections are all gone.
pub fn is_over(rec: &PocketRecord) -> bool {
    use pocket_proto::rpc::PocketState;
    rec.info.kind.is_leased()
        && (rec.info.state == PocketState::Creating
            || !Daemon::meta(rec).owner.is_some_and(Process::alive))
}

/// Removes the VM when its owner ends.
pub fn watch(d: &Arc<Daemon>, rec: &PocketRecord) {
    let Some(p) = Daemon::meta(rec).owner else {
        return;
    };
    if !rec.info.kind.is_leased() {
        return;
    }
    let (weak, id) = (Arc::downgrade(d), rec.info.id.clone());
    tokio::spawn(async move {
        let _ = process::wait_exit(p.pid, p.started).await;
        if let Some(d) = weak.upgrade() {
            remove(&d, id, "its program ended");
        }
    });
}
