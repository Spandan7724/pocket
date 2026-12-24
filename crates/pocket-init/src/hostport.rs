//! The one host port the user opened to VMs (V34), for a local model server: it answers on the
//! guest's 127.0.0.1 under the same number. The host decides where a connection really goes.

use std::io;
use std::net::{Ipv4Addr, TcpListener, TcpStream};
use std::os::fd::AsRawFd;
use std::sync::atomic::{AtomicBool, AtomicU16, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::Duration;

use pocket_proto::guest::HOST_PORT;

use crate::{log, sys};

struct Open {
    port: u16,
    listener: TcpListener,
    closed: Arc<AtomicBool>,
}

static OPEN: Mutex<Option<Open>> = Mutex::new(None);
/// 0 = none. Not a server of the VM, so it is not announced to the host.
pub static PORT: AtomicU16 = AtomicU16::new(0);

pub fn set(port: Option<u16>) -> io::Result<()> {
    let mut open = OPEN.lock().unwrap_or_else(|e| e.into_inner());
    if open.as_ref().map(|o| o.port) == port {
        return Ok(());
    }
    if let Some(o) = open.take() {
        o.closed.store(true, Ordering::SeqCst);
        // SAFETY: plain syscall on a descriptor we own; it ends the blocked accept.
        unsafe { libc::shutdown(o.listener.as_raw_fd(), libc::SHUT_RDWR) };
        PORT.store(0, Ordering::SeqCst);
    }
    let Some(port) = port else { return Ok(()) };
    PORT.store(port, Ordering::SeqCst);
    let l = TcpListener::bind((Ipv4Addr::LOCALHOST, port))
        .inspect_err(|_| PORT.store(0, Ordering::SeqCst))?;
    let accept = l.try_clone()?;
    let closed = Arc::new(AtomicBool::new(false));
    let over = closed.clone();
    spawn(move || {
        loop {
            match accept.accept() {
                Ok((c, _)) => {
                    let started = spawn(move || {
                        if let Err(e) = forward(c) {
                            log!("host port {port}: {e}");
                        }
                    });
                    if let Err(e) = started {
                        log!("host port {port}: {e}");
                    }
                }
                Err(_) if over.load(Ordering::SeqCst) => return,
                // Out of descriptors, most likely: some come back when connections end.
                Err(e) => {
                    log!("host port {port}: accept: {e}");
                    std::thread::sleep(Duration::from_millis(200));
                }
            }
        }
    })
    .inspect_err(|_| PORT.store(0, Ordering::SeqCst))?;
    *open = Some(Open {
        port,
        listener: l,
        closed,
    });
    Ok(())
}

/// `std::thread::spawn` panics when there is no room for another thread, and a panic here ends
/// the VM.
fn spawn(f: impl FnOnce() + Send + 'static) -> io::Result<JoinHandle<()>> {
    std::thread::Builder::new().spawn(f)
}

fn forward(tcp: TcpStream) -> io::Result<()> {
    tcp.set_nodelay(true)?;
    let host = sys::vsock_connect(libc::VMADDR_CID_HOST, HOST_PORT)?;
    let (tcp2, host2) = (tcp.try_clone()?, host.try_clone()?);
    let up = spawn(move || {
        let _ = sys::pump(&tcp2, &host2);
        sys::shutdown_write(&host2);
    })?;
    let _ = sys::pump(&host, &tcp);
    // The host is done: nobody is left to read what the client still sends.
    let _ = tcp.shutdown(std::net::Shutdown::Both);
    sys::shutdown_both(&host);
    let _ = up.join();
    Ok(())
}
