//! The one host port the user opened to VMs (V34), for a local model server: it answers on the
//! guest's 127.0.0.1 under the same number. The host decides where a connection really goes.

use std::io;
use std::net::{Ipv4Addr, TcpListener, TcpStream};
use std::os::fd::AsRawFd;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU16, Ordering};

use pocket_proto::guest::HOST_PORT;

use crate::{log, sys};

static OPEN: Mutex<Option<(u16, TcpListener)>> = Mutex::new(None);
/// 0 = none. Not a server of the VM, so it is not announced to the host.
pub static PORT: AtomicU16 = AtomicU16::new(0);

pub fn set(port: Option<u16>) -> io::Result<()> {
    let mut open = OPEN.lock().unwrap_or_else(|e| e.into_inner());
    if open.as_ref().map(|(p, _)| *p) == port {
        return Ok(());
    }
    if let Some((_, l)) = open.take() {
        // SAFETY: plain syscall on a descriptor we own; it ends the blocked accept.
        unsafe { libc::shutdown(l.as_raw_fd(), libc::SHUT_RDWR) };
        PORT.store(0, Ordering::SeqCst);
    }
    let Some(port) = port else { return Ok(()) };
    PORT.store(port, Ordering::SeqCst);
    let l = TcpListener::bind((Ipv4Addr::LOCALHOST, port))
        .inspect_err(|_| PORT.store(0, Ordering::SeqCst))?;
    let accept = l.try_clone()?;
    *open = Some((port, l));
    std::thread::spawn(move || {
        while let Ok((c, _)) = accept.accept() {
            std::thread::spawn(move || {
                if let Err(e) = forward(c) {
                    log!("host port {port}: {e}");
                }
            });
        }
    });
    Ok(())
}

fn forward(tcp: TcpStream) -> io::Result<()> {
    tcp.set_nodelay(true)?;
    let host = sys::vsock_connect(libc::VMADDR_CID_HOST, HOST_PORT)?;
    let (tcp2, host2) = (tcp.try_clone()?, host.try_clone()?);
    let up = std::thread::spawn(move || {
        let _ = sys::pump(&tcp2, &host2);
        sys::shutdown_write(&host2);
    });
    let _ = sys::pump(&host, &tcp);
    // The host is done: nobody is left to read what the client still sends.
    let _ = tcp.shutdown(std::net::Shutdown::Both);
    sys::shutdown_both(&host);
    let _ = up.join();
    Ok(())
}
