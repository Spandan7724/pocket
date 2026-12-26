//! Whether another VM fits into memory (V14). A VM's size is a limit, not a reservation, so this
//! counts what VMs really use. If the next one does not fit, idle VMs sleep, longest idle first.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use pocket_proto::rpc::{ErrorCode, PocketState};
use pocket_store::PocketRecord;

use crate::daemon::{Daemon, R, err};

/// What a VM takes at least once it does something.
const START_MIB: u64 = 384;
/// Until a VM that just started has touched its memory, it counts with `START_MIB`.
const SETTLES: Duration = Duration::from_secs(60);

#[derive(Default)]
pub struct Room {
    /// One VM at a time is let in; two must not get the same memory.
    turn: tokio::sync::Mutex<()>,
    /// VMs that were let in a short time ago.
    recent: std::sync::Mutex<HashMap<String, Recent>>,
    /// Held while the memory of a VM is written to the disk.
    saving: tokio::sync::Mutex<()>,
    /// VMs (id, name) whose memory pocket gave up on while the VMM was still writing it.
    stuck: std::sync::Mutex<HashMap<String, String>>,
}

struct Recent {
    since: Instant,
    /// Not in `Daemon::live` yet.
    booting: bool,
}

/// Whether this was a moment ago, before there was a VM to boot. An older one says nothing about
/// the memory there is now.
fn let_in(r: &Recent) -> bool {
    r.booting && r.since.elapsed() < SETTLES
}

fn host_mib(field: &str) -> Option<u64> {
    let text = std::fs::read_to_string("/proc/meminfo").ok()?;
    let line = text.lines().find_map(|l| l.strip_prefix(field))?;
    let kib: u64 = line
        .trim_start_matches(':')
        .split_whitespace()
        .next()?
        .parse()
        .ok()?;
    Some(kib >> 10)
}

struct Use {
    name: Option<String>,
    mib: u64,
    recent: bool,
}

/// Every running VM, those kept ready included.
fn in_use(d: &Daemon) -> Vec<Use> {
    let mut recent = d.room.recent.lock().unwrap();
    let mut all = vec![];
    let live = d.live.lock().unwrap();
    recent.retain(|id, r| r.since.elapsed() < SETTLES && (r.booting || live.contains_key(id)));
    for l in live.values() {
        all.push(Use {
            name: Some(l.name.clone()),
            mib: pocket_vmm::process::memory_mib(l.vm.pid),
            recent: recent.contains_key(&l.id),
        });
    }
    for pid in d.pool.pids() {
        all.push(Use {
            name: None,
            mib: pocket_vmm::process::memory_mib(pid),
            recent: false,
        });
    }
    for _ in recent.keys().filter(|id| !live.contains_key(*id)) {
        all.push(Use {
            name: None,
            mib: 0,
            recent: true,
        });
    }
    all
}

/// What they count with against `total_memory`.
fn counted(all: &[Use]) -> u64 {
    all.iter().map(|u| u.mib.max(START_MIB)).sum()
}

/// Memory another VM may still take, in MiB, and what limits it.
fn free(all: &[Use]) -> (u64, &'static str) {
    let owed: u64 = all
        .iter()
        .filter(|u| u.recent)
        .map(|u| START_MIB.saturating_sub(u.mib))
        .sum();
    let host = match (host_mib("MemAvailable"), host_mib("MemTotal")) {
        (Some(free), Some(total)) => free.saturating_sub(owed + (total / 20).max(512)),
        _ => u64::MAX,
    };
    let Some(limit) = crate::config::total_memory_mib() else {
        return (host, "this computer");
    };
    let used = counted(all);
    let left = limit.saturating_sub(used);
    if left < host {
        (left, "`total_memory` in the settings")
    } else {
        (host, "this computer")
    }
}

/// Whether a VM can be kept ready without being in the way.
pub fn plenty(d: &Daemon) -> bool {
    free(&in_use(d)).0 > 3 * START_MIB
}

pub fn free_disk_mib(dir: &std::path::Path) -> Option<u64> {
    #[cfg(debug_assertions)]
    if let Ok(v) = std::env::var("POCKETD_TEST_FREE_DISK") {
        return pocket_proto::rpc::parse_size_mib(&v);
    }
    let path = std::ffi::CString::new(dir.as_os_str().as_encoded_bytes()).ok()?;
    // SAFETY: an all-zero statvfs is valid, the path is NUL-terminated, and the call fills it.
    let mut st: libc::statvfs = unsafe { std::mem::zeroed() };
    // SAFETY: as above.
    let r = unsafe { libc::statvfs(path.as_ptr(), &mut st) };
    (r == 0).then(|| (st.f_bavail as u64).saturating_mul(st.f_frsize as u64) >> 20)
}

/// Before the memory of a VM is written to the disk. The VMM writes all of it, also what is
/// empty, which is taken out afterwards; so one VM at a time, and only if there is room.
pub async fn saving<'a>(
    d: &'a Daemon,
    name: &str,
    memory_mib: u32,
) -> R<tokio::sync::MutexGuard<'a, ()>> {
    let turn = d.room.saving.lock().await;
    // As if another VM had been saved meanwhile.
    let hold = std::env::var("POCKETD_TEST_SAVING")
        .ok()
        .filter(|_| cfg!(debug_assertions));
    if let Some(ms) = hold.and_then(|v| pocket_proto::rpc::parse_duration_ms(&v)) {
        tokio::time::sleep(Duration::from_millis(ms)).await;
    }
    // It may still take disk space, and nobody should wait for a disk that stands still.
    if let Some(other) = d.room.stuck.lock().unwrap().values().next() {
        return Err(err(
            ErrorCode::HostSetup,
            format!(
                "the memory of {name} cannot be saved now: the disk still has not taken that of \
                 {other}"
            ),
        )
        .hint("try again later"));
    }
    let need = u64::from(memory_mib) + 512;
    let dir = &d.paths.data;
    if let Some(free) = free_disk_mib(dir).filter(|free| *free < need) {
        return Err(err(
            ErrorCode::HostSetup,
            format!(
                "not enough disk space to save the memory of {name}: it takes {} for a moment, \
                 and {} has {} left",
                gb(need),
                dir.display(),
                gb(free)
            ),
        )
        .hint(format!(
            "free some space, or `pocket stop {name}`, which keeps its files but ends its programs"
        )));
    }
    Ok(turn)
}

/// Until its VMM answers again, no other memory is saved.
pub fn stuck(d: &Arc<Daemon>, live: &crate::daemon::Live) {
    let (id, vm) = (live.id.clone(), live.vm.clone());
    let mut all = d.room.stuck.lock().unwrap();
    if all.insert(id.clone(), live.name.clone()).is_some() {
        return;
    }
    drop(all);
    let weak = Arc::downgrade(d);
    tokio::spawn(async move {
        while let Some(d) = weak.upgrade() {
            let answers = d.backend.adopt(&vm).await;
            if answers.is_ok() || !pocket_vmm::process::alive(vm.pid, vm.start_time) {
                d.room.stuck.lock().unwrap().remove(&id);
                return;
            }
            drop(d);
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
    });
}

fn gb(mib: u64) -> String {
    format!("{:.1} GB", mib as f64 / 1024.0)
}

/// Lets the VM `id` start. Called with its lock held, or before it exists.
pub async fn make_room(
    d: &Arc<Daemon>,
    id: &str,
    name: &str,
    memory_mib: u32,
    progress: &(dyn Fn(&str) + Send + Sync),
) -> R<()> {
    let need = START_MIB.min(memory_mib.into());
    let _turn = d.room.turn.lock().await;
    if d.room.recent.lock().unwrap().get(id).is_some_and(let_in) {
        return Ok(());
    }
    let fits = |d: &Daemon| free(&in_use(d)).0 >= need;
    if !fits(d) {
        crate::pool::drain(d).await;
    }
    let mut busy = vec![];
    if !fits(d) {
        for rec in crate::lifecycle::longest_idle_first(d).await? {
            if fits(d) {
                break;
            }
            if rec.info.id == id {
                continue;
            }
            match sleep(d, &rec, progress).await {
                Ok(true) => {}
                Ok(false) => busy.push(rec.info.name),
                Err(e) => {
                    tracing::warn!("{}: sleep to make room: {}", rec.info.name, e.message);
                    busy.push(rec.info.name);
                }
            }
        }
    }
    let all = in_use(d);
    let (left, limit) = free(&all);
    if left >= need {
        let mut recent = d.room.recent.lock().unwrap();
        let now = Recent {
            since: Instant::now(),
            booting: true,
        };
        recent.insert(id.to_string(), now);
        return Ok(());
    }
    let mut names: Vec<_> = all.iter().filter_map(|u| u.name.as_deref()).collect();
    names.sort_unstable();
    let vms = match names.len() {
        0 => "no other VM is running".to_string(),
        n => format!(
            "{n} busy VM{} use{} {}: {}",
            if n == 1 { "" } else { "s" },
            if n == 1 { "s" } else { "" },
            // The same count as in what is left, or the two do not add up.
            gb(counted(&all)),
            names.join(", ")
        ),
    };
    tracing::info!("{name}: no room: {left} MiB left, {need} needed; busy: {busy:?}");
    Err(err(
        ErrorCode::HostSetup,
        format!(
            "not enough memory for {name}: it needs {} to start and {limit} leaves {}; {vms}",
            gb(need),
            gb(left)
        ),
    )
    .hint(match (names.first(), limit.starts_with('`')) {
        (Some(n), true) => format!(
            "stop a VM, for example `pocket stop {n}`, or raise `total_memory` in config.toml"
        ),
        (Some(n), false) => {
            format!("stop a VM, for example `pocket stop {n}`, or close other programs")
        }
        (None, true) => "raise `total_memory` in config.toml".into(),
        (None, false) => "close other programs".into(),
    }))
}

/// The VM runs now, or its start failed.
pub fn booted(d: &Daemon, id: &str) {
    if let Some(r) = d.room.recent.lock().unwrap().get_mut(id) {
        r.booting = false;
    }
}

/// Puts an idle VM to sleep; `false` if it is not idle or cannot sleep.
async fn sleep(
    d: &Arc<Daemon>,
    rec: &PocketRecord,
    progress: &(dyn Fn(&str) + Send + Sync),
) -> R<bool> {
    // Waited for without the VM's lock: whoever wants the VM meanwhile gets it.
    let turn = saving(d, &rec.info.name, rec.info.memory_mib).await?;
    // Someone is starting, stopping or using it.
    let lock = d.op_lock(&rec.info.id);
    let Ok(_g) = lock.try_lock() else {
        return Ok(false);
    };
    // From here on nobody begins anything in it.
    let _reserved = crate::lifecycle::Reserved::new(d, &rec.info.id);
    if !crate::lifecycle::can_sleep(d, rec).await? {
        return Ok(false);
    }
    progress(&format!("note: {} sleeps to make room", rec.info.name));
    tracing::info!("{}: idle; sleeps to make room", rec.info.name);
    let rec = d.again(rec)?;
    d.hibernate_now(&rec, turn).await?;
    Ok(matches!(d.again(&rec)?.info.state, PocketState::Hibernated))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_vm_that_was_let_in_long_ago_is_asked_about_again() {
        let ago = |secs| {
            Instant::now()
                .checked_sub(Duration::from_secs(secs))
                .unwrap()
        };
        let r = |since, booting| let_in(&Recent { since, booting });
        assert!(r(ago(1), true));
        assert!(!r(ago(61), true), "hours ago is no answer for now");
        assert!(!r(ago(1), false), "it ran, slept and wakes again");
    }
}
