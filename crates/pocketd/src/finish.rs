//! Work that pocketd ends only after: writing files of the user, and logins it renewed.

use std::fs::File;
use std::io::Write;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use pocket_proto::rpc::ErrorCode;

use crate::daemon::{R, err};

static OPEN: AtomicUsize = AtomicUsize::new(0);
static ENDING: AtomicBool = AtomicBool::new(false);

/// pocketd stays until this and all copies are dropped. A blocking job needs a copy of its own:
/// whoever waits for it can be gone before it ends.
pub struct Finish(());

/// Before the first write. Once pocketd ends nothing new begins, for nobody would wait for it.
pub fn first() -> R<Finish> {
    OPEN.fetch_add(1, Ordering::SeqCst);
    let f = Finish(());
    if ENDING.load(Ordering::SeqCst) {
        return Err(err(
            ErrorCode::InvalidState,
            "pocketd is ending; nothing was written",
        )
        .hint("run the command again"));
    }
    Ok(f)
}

impl Clone for Finish {
    fn clone(&self) -> Finish {
        OPEN.fetch_add(1, Ordering::SeqCst);
        Finish(())
    }
}

impl Drop for Finish {
    fn drop(&mut self) {
        OPEN.fetch_sub(1, Ordering::SeqCst);
    }
}

/// For the test that ends pocketd in the middle of an apply.
pub fn test_pause() {
    if cfg!(debug_assertions)
        && let Ok(s) = std::env::var("POCKETD_TEST_WRITING")
    {
        std::thread::sleep(Duration::from_secs(s.parse().unwrap_or(0)));
    }
}

/// `lock` is what `pocket` finds held meanwhile; it says why.
pub async fn all_done(mut lock: &File) {
    ENDING.store(true, Ordering::SeqCst);
    if OPEN.load(Ordering::SeqCst) > 0 {
        tracing::info!("waiting for files that are being written");
        let _ = lock.write_all(pocket_proto::rpc::ENDING);
    }
    while OPEN.load(Ordering::SeqCst) > 0 {
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}
