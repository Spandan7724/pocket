//! What keeps one VM, or one passing error, from costing the others anything.

use std::future::Future;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use tokio::sync::{OwnedSemaphorePermit, Semaphore};

/// The next connection. What makes `accept` fail passes, such as too many open files: nothing may
/// stop listening for it, and trying again at once would only keep the CPU busy.
pub async fn accepted<T, F>(what: &str, mut accept: impl FnMut() -> F) -> T
where
    F: Future<Output = std::io::Result<T>>,
{
    let mut told = false;
    loop {
        match accept().await {
            Ok(c) => return c,
            Err(e) => {
                if !std::mem::replace(&mut told, true) {
                    tracing::warn!("{what}: accept: {e}");
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        }
    }
}

/// Ports of one VM that are forwarded without being asked for.
pub const AUTO_FORWARDS: usize = 128;
/// `git upload-pack` processes of one VM.
pub const GIT: usize = 8;
/// Connections of one VM to the ssh agent.
pub const AGENT: usize = 64;

/// Open connections of one VM, in each direction. Each needs two files, so that a VM never gets
/// more than a quarter of those pocketd may open.
pub fn connections() -> usize {
    connections_of(pocket_spawn::open_files())
}

fn connections_of(files: u64) -> usize {
    (files / 8).clamp(16, 1024) as usize
}

/// A number of places. Who holds one gives it back by dropping it.
#[derive(Clone)]
pub struct Places(Arc<Semaphore>, Arc<Seldom>);

impl Places {
    pub fn new(n: usize) -> Places {
        Places(Arc::new(Semaphore::new(n)), Default::default())
    }

    /// `None` if all are taken. The VMM waits for whoever does not accept its connections, and
    /// the whole VM with it: they are refused rather than left waiting.
    pub fn take(&self, vm: &str, what: &str) -> Option<OwnedSemaphorePermit> {
        let place = self.0.clone().try_acquire_owned().ok();
        if place.is_none()
            && let Some(n) = self.1.now()
        {
            tracing::warn!("{vm}: too many {what} at once, refused {n}");
        }
        place
    }

    pub async fn wait(&self) -> OwnedSemaphorePermit {
        let place = self.0.clone().acquire_owned().await;
        place.expect("never closed")
    }
}

/// For log lines that a VM can cause as often as it likes.
#[derive(Default)]
pub struct Seldom(Mutex<(Option<Instant>, u64)>);

impl Seldom {
    /// At most every 10 seconds: how many there were since the last time.
    pub fn now(&self) -> Option<u64> {
        let mut s = self.0.lock().unwrap();
        s.1 += 1;
        if s.0.is_some_and(|t| t.elapsed() < Duration::from_secs(10)) {
            return None;
        }
        s.0 = Some(Instant::now());
        Some(std::mem::take(&mut s.1))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn listening_goes_on_after_an_error() {
        let codes = [libc::EMFILE, libc::ENFILE, libc::ECONNABORTED, libc::ENOMEM];
        let mut left = codes.into_iter();
        let c = accepted("test", || {
            let r = left.next().map(std::io::Error::from_raw_os_error);
            async move { r.map_or(Ok("connected"), Err) }
        });
        assert_eq!(c.await, "connected");
        assert!(left.next().is_none());
    }

    #[tokio::test]
    async fn places_come_back() {
        let p = Places::new(2);
        let (one, two) = (p.take("a", "x").unwrap(), p.take("a", "x").unwrap());
        assert!(p.take("a", "x").is_none());
        drop(one);
        let three = p.take("a", "x").unwrap();
        let broken = tokio::spawn(async move {
            let _place = two;
            panic!("a connection that fails");
        });
        assert!(broken.await.is_err());
        let _four = p.wait().await;
        assert!(p.take("a", "x").is_none());
        drop(three);
    }

    #[test]
    fn a_vm_gets_a_quarter_at_most() {
        for files in [256, 1024, 4096, 524288, u64::MAX] {
            assert!(connections_of(files) as u64 * 2 <= files / 4, "{files}");
        }
        assert_eq!(connections_of(524288), 1024);
    }

    #[test]
    fn a_flood_is_one_line() {
        let s = Seldom::default();
        assert_eq!(s.now(), Some(1));
        assert!((0..1000).all(|_| s.now().is_none()));
    }
}
