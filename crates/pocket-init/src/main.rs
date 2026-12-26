//! pocket-init: PID 1 of every pocket (ARCHITECTURE.md §3.5). Boots the guest, then serves
//! the host protocol (CONTRACTS.md §3) over vsock.

mod boot;
mod control;
mod docker;
mod exec;
mod guestsock;
mod hostport;
mod netlink;
mod netmode;
mod netshim;
mod notify;
mod ports;
mod process;
mod project;
mod reaper;
mod replay;
mod session;
mod shutdown;
mod sys;
mod users;

use std::sync::Arc;

use pocket_proto::guest::{CONTROL_PORT, STREAM_PORT};

fn background(f: impl FnOnce() + Send + 'static) {
    if let Err(e) = std::thread::Builder::new().spawn(f) {
        log!("cannot start worker: {e}");
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
}
fn fatal(msg: &str) -> ! {
    sys::log_at(2, &format!("fatal: {msg}; powering off"));
    sys::poweroff()
}

fn signal_loop() {
    loop {
        match sys::wait_signal() {
            libc::SIGCHLD => {
                reaper::reap_all();
            }
            sig => {
                log!("signal {sig}: shutting down");
                if let Err(e) = shutdown::shutdown(2000) {
                    log!("shutdown: {e}");
                }
                sys::poweroff();
            }
        }
    }
}

fn main() {
    let t_start = sys::boottime_ns();
    if sys::getpid() != 1 {
        eprintln!("pocket-init runs only as PID 1 inside a VM");
        std::process::exit(2);
    }
    // Returning from PID 1 panics the kernel; turn every failure into a power-off.
    std::panic::set_hook(Box::new(|info| fatal(&info.to_string())));
    // Proxy descriptors share PID 1 with the control connection.
    let mut limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: limit is writable and the new soft limit never exceeds the hard one.
    unsafe {
        if libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit) == 0 {
            limit.rlim_cur = limit.rlim_cur.max(limit.rlim_max.min(16384));
            if libc::setrlimit(libc::RLIMIT_NOFILE, &limit) != 0 {
                log!("cannot raise file limit");
            }
        }
    }
    sys::block_handled_signals();

    let mut phases = boot::Phases::default();
    if let Err(e) = boot::boot(&mut phases) {
        fatal(&format!("boot: {e}"));
    }
    crate::background(signal_loop);
    reaper::reap_all();

    let control = sys::vsock_listen(CONTROL_PORT)
        .unwrap_or_else(|e| fatal(&format!("listen {CONTROL_PORT}: {e}")));
    let streams = sys::vsock_listen(STREAM_PORT)
        .unwrap_or_else(|e| fatal(&format!("listen {STREAM_PORT}: {e}")));
    let t_ready = sys::boottime_ns();
    let ready = Arc::new(control::ReadyInfo {
        boot_ns: t_ready,
        init_ns: t_ready - t_start,
    });
    log!(
        "ready: {:.2} ms after kernel start, {:.2} ms in pocket-init ({})",
        t_ready as f64 / 1e6,
        ready.init_ns as f64 / 1e6,
        phases.summary(t_start)
    );

    crate::background(move || {
        loop {
            match sys::accept(&streams) {
                Ok(c) => {
                    crate::background(move || control::serve_stream(c));
                }
                Err(e) => {
                    log!("accept {STREAM_PORT}: {e}");
                    std::thread::sleep(std::time::Duration::from_millis(50));
                }
            }
        }
    });
    loop {
        match sys::accept(&control) {
            Ok(c) => {
                let ready = ready.clone();
                crate::background(move || control::serve_control(c, &ready));
            }
            Err(e) => {
                log!("accept {CONTROL_PORT}: {e}");
                std::thread::sleep(std::time::Duration::from_millis(50));
            }
        }
    }
}
