//! Work that pocketd ends only after: writing files of the user, and logins it renewed.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

static OPEN: AtomicUsize = AtomicUsize::new(0);

/// pocketd stays until this and all copies are dropped. A blocking job needs a copy of its own:
/// whoever waits for it can be gone before it ends.
pub struct Finish(());

pub fn first() -> Finish {
    OPEN.fetch_add(1, Ordering::SeqCst);
    Finish(())
}

impl Clone for Finish {
    fn clone(&self) -> Finish {
        first()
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

pub async fn all_done() {
    if OPEN.load(Ordering::SeqCst) > 0 {
        tracing::info!("waiting for files that are being written");
    }
    while OPEN.load(Ordering::SeqCst) > 0 {
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}
