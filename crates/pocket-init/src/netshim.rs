//! Env-proxy mode (ARCHITECTURE.md §6): an HTTP proxy endpoint on guest loopback whose
//! connections are forwarded, unparsed, over vsock to the host proxy, which enforces policy.

use std::fs::File;
use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering::Relaxed};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use pocket_proto::frame::send;
use pocket_proto::guest::{PROXY_PORT, ProxyOpen};

use crate::{log, sys};

static STARTED: OnceLock<u16> = OnceLock::new();

pub fn start(port: u16) -> io::Result<()> {
    if port == 0 || STARTED.get().is_some() {
        return Ok(());
    }
    let l = TcpListener::bind((Ipv4Addr::LOCALHOST, port))?;
    let _ = STARTED.set(port);
    log!("proxy shim listening on 127.0.0.1:{port}");
    crate::background(move || {
        for c in l.incoming() {
            match c {
                Ok(c) => {
                    crate::background(move || {
                        if let Err(e) = forward(c) {
                            log!("proxy shim: {e}");
                        }
                    });
                }
                Err(e) => log!("proxy shim accept: {e}"),
            }
        }
    });
    Ok(())
}

fn forward(tcp: TcpStream) -> io::Result<()> {
    forward_with(tcp, ProxyOpen::HttpProxy)
}

/// How long a server may take to answer a client that closed its side without asking.
const ANSWER_WAIT: Duration = Duration::from_secs(10);

/// One TCP connection to the host proxy port, opened with `open`.
pub fn forward_with(tcp: TcpStream, open: ProxyOpen) -> io::Result<()> {
    tcp.set_nodelay(true)?;
    let host = sys::vsock_connect(libc::VMADDR_CID_HOST, PROXY_PORT)?;
    send(&mut &host, &open).map_err(io::Error::other)?;
    let (tcp2, host2) = (tcp.try_clone()?, host.try_clone()?);
    let answered = Arc::new(AtomicBool::new(false));
    let seen = answered.clone();
    let up = std::thread::Builder::new().spawn(move || {
        let asked = AtomicBool::new(false);
        copy(&tcp2, &host2, &asked);
        sys::shutdown_write(&host2);
        // The host does not see this end of a stream. A client that left without a word, such
        // as a port check, would hold the connection open on both sides.
        if !asked.load(Relaxed) {
            std::thread::sleep(ANSWER_WAIT);
            if !seen.load(Relaxed) {
                sys::shutdown_both(&host2);
            }
        }
    })?;
    copy(&host, &tcp, &answered);
    let _ = tcp.shutdown(std::net::Shutdown::Write);
    let _ = up.join();
    Ok(())
}

fn copy(mut from: impl Read, to: impl AsWrite, any: &AtomicBool) {
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        match from.read(&mut buf) {
            Ok(0) | Err(_) => return,
            Ok(n) => {
                any.store(true, Relaxed);
                if to.write_all_to(&buf[..n]).is_err() {
                    return;
                }
            }
        }
    }
}

trait AsWrite {
    fn write_all_to(&self, b: &[u8]) -> io::Result<()>;
}

impl AsWrite for &File {
    fn write_all_to(&self, b: &[u8]) -> io::Result<()> {
        (&mut &**self).write_all(b)
    }
}

impl AsWrite for &TcpStream {
    fn write_all_to(&self, b: &[u8]) -> io::Result<()> {
        (&mut &**self).write_all(b)
    }
}
