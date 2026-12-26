//! Folder VMs that nobody used for 30 days are deleted, unless they hold work that never reached
//! the project (V12). The host cannot read a VM's disk, so an old VM is started once to find out.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use pocket_proto::rpc::{PocketKind, PocketState};
use pocket_store::PocketRecord;

use crate::daemon::{Daemon, R, now_ms};

const EVERY: Duration = Duration::from_secs(3600);
/// A VM that could not be looked at is tried again after this long.
const RETRY: Duration = Duration::from_secs(24 * 3600);

pub fn spawn(d: &Arc<Daemon>) {
    let weak = Arc::downgrade(d);
    let tested = crate::daemon::test_later_ms().is_some();
    tokio::spawn(async move {
        let mut failed: HashMap<String, Instant> = HashMap::new();
        loop {
            // Not while the user waits for the first command after starting the computer.
            tokio::time::sleep(if tested {
                Duration::from_secs(1)
            } else {
                EVERY
            })
            .await;
            let Some(d) = weak.upgrade() else { return };
            once(&d, &mut failed).await;
        }
    });
}

async fn once(d: &Arc<Daemon>, failed: &mut HashMap<String, Instant>) {
    let limit = d.config.delete_after_ms;
    if limit == 0 {
        return;
    }
    let now = now_ms();
    let old = |t: u64| now.saturating_sub(t) > limit;
    failed.retain(|_, t| t.elapsed() < RETRY);
    for rec in d.db(|s| s.pockets()).unwrap_or_default() {
        let checked = Daemon::meta(&rec).kept_since == Some(rec.info.last_active_at);
        let asleep = matches!(
            rec.info.state,
            PocketState::Hibernated | PocketState::Stopped
        );
        if rec.info.kind != PocketKind::Folder
            || !asleep
            || checked
            || !old(rec.info.last_active_at)
            || failed.contains_key(&rec.info.id)
        {
            continue;
        }
        if !crate::memory::plenty(d) {
            // It can wait; no other VM should have to sleep for this.
            break;
        }
        if let Err(e) = look(d, &rec).await {
            tracing::warn!(
                "{}: unused for long; it could not be checked for unapplied changes: {}",
                rec.info.name,
                e.message
            );
            failed.insert(rec.info.id.clone(), Instant::now());
        }
    }
    let d = d.clone();
    let _ =
        tokio::task::spawn_blocking(move || crate::templates::drop_unused(&d, limit, now)).await;
}

/// Deletes the VM, or puts it back as it was if it holds unapplied work. Its lock is held all
/// the time, so nobody can come back to it in between; they wait and find it as they left it.
async fn look(d: &Arc<Daemon>, old: &PocketRecord) -> R<()> {
    let (id, name) = (&old.info.id, &old.info.name);
    let lock = d.op_lock(id);
    let _guard = lock.lock().await;
    let rec = d.again(old)?;
    if (&rec.info.state, rec.info.last_active_at) != (&old.info.state, old.info.last_active_at) {
        return Ok(());
    }
    if rec.info.state == PocketState::Hibernated {
        // Woken, it could not be put back to sleep.
        drop(crate::memory::saving(d, name, rec.info.memory_mib).await?);
    }
    let _reserved = crate::lifecycle::Reserved::new(d, id);
    // Without a first session: what the project starts on its own is for its user.
    let whole = match rec.info.state {
        PocketState::Stopped => d.start_locked(rec.clone(), None).await.map(|_| false)?,
        _ => d.resume_locked(&rec, None).await?,
    };
    let work = crate::project::unapplied(d, id).await;
    // Tests come back in the middle of a look, which may take less than a tenth of a second.
    let hold = std::env::var("POCKETD_TEST_LOOK")
        .ok()
        .filter(|_| cfg!(debug_assertions));
    if let Some(ms) = hold.and_then(|v| pocket_proto::rpc::parse_duration_ms(&v)) {
        tokio::time::sleep(Duration::from_millis(ms)).await;
    }
    let now = d.again(&rec)?;
    if matches!(work, Ok(None)) {
        tracing::info!("{name}: unused for long and without unapplied changes; removed");
        return d.remove_locked(&now).await;
    }
    let back = if whole {
        d.hibernate_locked(&now).await
    } else {
        d.stop_locked(&now).await
    };
    d.db(|s| s.touch(id, rec.info.last_active_at))?;
    back?;
    if let Some(why) = work? {
        tracing::info!("{name}: unused for long, but kept: {why}");
        let mut meta = Daemon::meta(&d.again(&rec)?);
        meta.kept_since = Some(rec.info.last_active_at);
        d.save_meta(id, &meta)?;
    }
    Ok(())
}
