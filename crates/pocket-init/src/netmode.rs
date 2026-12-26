//! Network modes besides the env proxy (ARCHITECTURE.md §6).
//!
//! Transparent, the default: a TUN device carries the default route, and nftables redirects
//! every TCP connection leaving through it to the listener here and every DNS query to the shim
//! here, set up without any tool from the image. The listener recovers the original
//! destination and opens a `ProxyOpen::Direct` stream; the shim asks the host (`ProxyOpen::Dns`) and answers with an address from 198.18.0.0/15 that maps back
//! to the name. The host polices both exactly like the proxy; nothing here is a control —
//! with no NIC, a guest that removes the rules simply has no network.
//!
//! Full: the passt NIC, addressed statically.

use std::collections::HashMap;
use std::fs::File;
use std::io::{self, Read};
use std::net::{IpAddr, Ipv4Addr, TcpListener, TcpStream, UdpSocket};
use std::os::fd::AsRawFd;
use std::sync::Mutex;

use pocket_proto::frame::{recv, send};
use pocket_proto::guest::{DnsReply, PROXY_PORT, ProxyOpen};

use crate::{log, netlink, sys};

pub const TRANSPARENT_PORT: u16 = 3129;
/// Answers DNS queries of containers. Not port 53 on all addresses: that is the user's.
/// Of the VM itself; whatever is routed for a container keeps the container's.
const ADDRESS: Ipv4Addr = Ipv4Addr::new(10, 77, 0, 2);
const CONTAINER_DNS_PORT: u16 = 3130;
const TUN: &str = "pocket0";

/// Opens the TUN device and drains it: packets that are not redirected (UDP other than
/// DNS, ICMP) go nowhere.
fn tun() -> io::Result<()> {
    let f = File::options()
        .read(true)
        .write(true)
        .open("/dev/net/tun")?;
    // struct ifreq { char name[16]; short flags; ... }
    let mut req = [0u8; 40];
    req[..TUN.len()].copy_from_slice(TUN.as_bytes());
    let flags: libc::c_short = (libc::IFF_TUN | libc::IFF_NO_PI) as libc::c_short;
    req[16..18].copy_from_slice(&flags.to_ne_bytes());
    const TUNSETIFF: libc::c_ulong = 0x4004_54ca;
    // SAFETY: TUNSETIFF reads an ifreq-sized buffer we own.
    if unsafe { libc::ioctl(f.as_raw_fd(), TUNSETIFF as _, req.as_mut_ptr()) } < 0 {
        return Err(io::Error::last_os_error());
    }
    std::thread::spawn(move || {
        let mut f = f;
        let mut buf = vec![0u8; 65536];
        while f.read(&mut buf).is_ok() {}
    });
    Ok(())
}

/// Many images have a link here, to a file of a service that does not run.
fn resolv_conf(text: &str) -> io::Result<()> {
    const PATH: &str = "/etc/resolv.conf";
    std::fs::create_dir_all("/etc")?;
    if std::fs::symlink_metadata(PATH).is_ok_and(|m| m.is_symlink()) {
        std::fs::remove_file(PATH)?;
    }
    std::fs::write(PATH, text)
}

static STARTED: std::sync::OnceLock<()> = std::sync::OnceLock::new();

pub fn start_transparent() -> io::Result<()> {
    if STARTED.get().is_some() {
        return Ok(());
    }
    tun()?;
    netlink::configure(TUN, ADDRESS, 24, None)?;
    let to = netlink::Takers {
        tcp: TRANSPARENT_PORT,
        dns: 53,
        container_dns: CONTAINER_DNS_PORT,
    };
    netlink::redirect(TUN, to)?;
    resolv_conf("nameserver 127.0.0.1\noptions ndots:0 attempts:2\n")?;
    let tcp = TcpListener::bind((Ipv4Addr::UNSPECIFIED, TRANSPARENT_PORT))?;
    std::thread::spawn(move || {
        for c in tcp.incoming().flatten() {
            std::thread::spawn(move || {
                if let Err(e) = redirected(c) {
                    log!("transparent: {e}");
                }
            });
        }
    });
    for at in [
        (Ipv4Addr::LOCALHOST, 53),
        (Ipv4Addr::UNSPECIFIED, CONTAINER_DNS_PORT),
    ] {
        let udp = UdpSocket::bind(at)?;
        std::thread::spawn(move || dns_loop(udp));
    }
    let _ = STARTED.set(());
    log!("transparent networking: TUN {TUN}, TCP → :{TRANSPARENT_PORT}, DNS → 127.0.0.1:53");
    Ok(())
}

pub fn start_full() -> io::Result<()> {
    if STARTED.set(()).is_err() {
        return Ok(());
    }
    let (addr, via) = (Ipv4Addr::new(10, 0, 2, 15), Ipv4Addr::new(10, 0, 2, 2));
    netlink::configure("eth0", addr, 24, Some(via))?;
    resolv_conf("nameserver 10.0.2.3\n")?;
    log!("full networking on eth0 (passt): not filtered by the pocket proxy");
    Ok(())
}

// ---- names ↔ local addresses ------------------------------------------------------------

struct Names {
    by_ip: HashMap<u32, String>,
    by_name: HashMap<String, u32>,
    next: u32,
}

static NAMES: Mutex<Option<Names>> = Mutex::new(None);
const BASE: u32 = u32::from_be_bytes([198, 18, 0, 1]);
const SPAN: u32 = 1 << 17;

fn address_for(name: &str) -> Ipv4Addr {
    let mut g = NAMES.lock().unwrap_or_else(|e| e.into_inner());
    let n = g.get_or_insert_with(|| Names {
        by_ip: HashMap::new(),
        by_name: HashMap::new(),
        next: 0,
    });
    if let Some(&ip) = n.by_name.get(name) {
        return Ipv4Addr::from(ip);
    }
    let ip = BASE + n.next % SPAN;
    n.next += 1;
    if let Some(old) = n.by_ip.insert(ip, name.to_string()) {
        n.by_name.remove(&old);
    }
    n.by_name.insert(name.to_string(), ip);
    Ipv4Addr::from(ip)
}

fn name_of(ip: Ipv4Addr) -> Option<String> {
    let g = NAMES.lock().unwrap_or_else(|e| e.into_inner());
    g.as_ref()?.by_ip.get(&u32::from(ip)).cloned()
}

fn original_dst(s: &TcpStream) -> io::Result<(Ipv4Addr, u16)> {
    const SO_ORIGINAL_DST: libc::c_int = 80;
    let mut a: libc::sockaddr_in = unsafe { std::mem::zeroed() };
    let mut len = std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t;
    // SAFETY: getsockopt writes at most `len` bytes into `a`.
    let r = unsafe {
        libc::getsockopt(
            s.as_raw_fd(),
            libc::SOL_IP,
            SO_ORIGINAL_DST,
            (&raw mut a).cast(),
            &mut len,
        )
    };
    if r != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok((
        Ipv4Addr::from(u32::from_be(a.sin_addr.s_addr)),
        u16::from_be(a.sin_port),
    ))
}

fn redirected(c: TcpStream) -> io::Result<()> {
    let (ip, port) = original_dst(&c)?;
    let own = |from: IpAddr| from.is_loopback() || from == IpAddr::V4(ADDRESS);
    let container = !own(c.peer_addr()?.ip());
    let host = name_of(ip).unwrap_or_else(|| ip.to_string());
    crate::netshim::forward_with(
        c,
        ProxyOpen::Direct {
            host,
            port,
            sni: None,
            container,
        },
    )
}

// ---- DNS shim -----------------------------------------------------------------------------

fn host_allows(name: &str) -> Result<(), String> {
    let s = sys::vsock_connect(libc::VMADDR_CID_HOST, PROXY_PORT).map_err(|e| e.to_string())?;
    send(&mut &s, &ProxyOpen::Dns { name: name.into() }).map_err(|e| e.to_string())?;
    match recv::<_, DnsReply>(&mut &s) {
        Ok(Some(DnsReply(r))) => r,
        _ => Err("no answer from the host".into()),
    }
}

/// Question name, its end offset and type, from a query.
fn question(q: &[u8]) -> Option<(String, usize, u16)> {
    if q.len() < 12 || u16::from_be_bytes([q[4], q[5]]) != 1 {
        return None;
    }
    let mut i = 12;
    let mut labels = vec![];
    loop {
        let len = *q.get(i)? as usize;
        i += 1;
        if len == 0 {
            break;
        }
        if len > 63 {
            return None;
        }
        labels.push(
            std::str::from_utf8(q.get(i..i + len)?)
                .ok()?
                .to_ascii_lowercase(),
        );
        i += len;
    }
    let fields = q.get(i..i + 4)?;
    let qtype = u16::from_be_bytes([fields[0], fields[1]]);
    Some((labels.join("."), i + 4, qtype))
}

/// `rcode` 0 with an A answer when `addr` is set, else no answers.
fn answer(q: &[u8], end: usize, rcode: u8, addr: Option<Ipv4Addr>) -> Vec<u8> {
    let mut r = q[..end].to_vec();
    r[2] = 0x80 | (q[2] & 0x01); // QR, keep RD
    r[3] = 0x80 | rcode; // RA
    r[6..8].copy_from_slice(&(addr.is_some() as u16).to_be_bytes());
    r[8..12].fill(0);
    if let Some(a) = addr {
        r.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 5, 0, 4]);
        r.extend_from_slice(&a.octets());
    }
    r
}

fn dns_loop(udp: UdpSocket) {
    let mut buf = [0u8; 1500];
    loop {
        let Ok((n, from)) = udp.recv_from(&mut buf) else {
            continue;
        };
        let q = buf[..n].to_vec();
        let Ok(sock) = udp.try_clone() else { continue };
        std::thread::spawn(move || {
            let Some((name, end, qtype)) = question(&q) else {
                return;
            };
            let reply = match host_allows(&name) {
                Ok(()) if qtype == 1 => answer(&q, end, 0, Some(address_for(&name))),
                // AAAA and the rest: the name exists, but only IPv4 is routed.
                Ok(()) => answer(&q, end, 0, None),
                Err(_) => answer(&q, end, 3, None),
            };
            let _ = sock.send_to(&reply, from);
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dns_questions_and_answers() {
        // id 0x1234, RD, one question: example.com A IN
        let mut q = vec![0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
        for l in ["Example", "com"] {
            q.push(l.len() as u8);
            q.extend(l.as_bytes());
        }
        q.extend([0, 0, 1, 0, 1]);
        let (name, end, qtype) = question(&q).unwrap();
        assert_eq!((name.as_str(), end, qtype), ("example.com", q.len(), 1));
        let a = answer(&q, end, 0, Some(address_for("example.com")));
        assert_eq!(&a[..2], &[0x12, 0x34]);
        assert_eq!(a[3] & 0x0f, 0);
        assert_eq!(&a[a.len() - 4..], &[198, 18, 0, 1]);
        assert_eq!(
            name_of(Ipv4Addr::new(198, 18, 0, 1)).as_deref(),
            Some("example.com")
        );
        assert_eq!(address_for("example.com"), Ipv4Addr::new(198, 18, 0, 1));
        let nx = answer(&q, end, 3, None);
        assert_eq!(nx[3] & 0x0f, 3);
        for n in 0..q.len() {
            assert!(question(&q[..n]).is_none());
        }
    }
}
