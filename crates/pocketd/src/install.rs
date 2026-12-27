//! Installation traffic is measured at the VM proxy. A tool can run several downloaders
//! in succession, each reporting a total for just one file.

use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use crate::daemon::Activity;

pub struct Meter {
    stage: String,
    start: Instant,
    baseline: u64,
    previous: (Instant, u64),
}

fn bytes(n: u64) -> String {
    match n {
        0..1000 => format!("{n} B"),
        1000..1_000_000 => format!("{:.0} kB", n as f64 / 1e3),
        1_000_000..10_000_000 => format!("{:.1} MB", n as f64 / 1e6),
        10_000_000..1_000_000_000 => format!("{:.0} MB", n as f64 / 1e6),
        _ => format!("{:.2} GB", n as f64 / 1e9),
    }
}

impl Meter {
    pub fn new(stage: &str, activity: &Activity) -> Self {
        let start = Instant::now();
        let baseline = activity.received.load(Ordering::Relaxed);
        Self {
            stage: stage.into(),
            start,
            baseline,
            previous: (start, baseline),
        }
    }

    pub fn sample(&mut self, activity: &Activity, now: Instant) -> Option<String> {
        let interval = now.duration_since(self.previous.0);
        if interval < Duration::from_millis(500) {
            return None;
        }
        let total = activity.received.load(Ordering::Relaxed);
        let delta = total.saturating_sub(self.previous.1);
        self.previous = (now, total);
        let received = total.saturating_sub(self.baseline);
        let seconds = now.duration_since(self.start).as_secs();
        let elapsed = if seconds < 60 {
            format!("{seconds}s")
        } else {
            format!("{}m {:02}s", seconds / 60, seconds % 60)
        };
        let mut line = self.stage.clone();
        if received > 0 {
            line.push_str(&format!(" · VM ↓ {}", bytes(received)));
            if delta > 0 {
                let rate = (delta as f64 / interval.as_secs_f64()).round() as u64;
                line.push_str(&format!(" · {}/s", bytes(rate)));
            }
        }
        Some(format!("{line} · {elapsed}"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_finished_script_does_not_set_the_toolchain_rate() {
        let vm = Activity::default();
        vm.received.store(900_000, Ordering::Relaxed);
        let mut m = Meter::new("installing rust stable for rust-toolchain.toml", &vm);
        let start = m.start;
        let at = |s| start + Duration::from_secs(s);
        vm.received.fetch_add(30_000, Ordering::Relaxed);
        assert!(m.sample(&vm, at(1)).unwrap().contains("30 kB/s"));
        let quiet = m.sample(&vm, at(78)).unwrap();
        assert!(quiet.ends_with("VM ↓ 30 kB · 1m 18s"), "{quiet}");
        vm.received.fetch_add(100_000_000, Ordering::Relaxed);
        let line = m.sample(&vm, at(128)).unwrap();
        assert!(line.ends_with("VM ↓ 100 MB · 2.0 MB/s · 2m 08s"), "{line}");
        let mut next = Meter::new("unpacking", &vm);
        assert_eq!(
            next.sample(&vm, next.start + Duration::from_secs(1))
                .unwrap(),
            "unpacking · 1s"
        );
    }
}
