//! Whether an address is in a network this machine is part of. Private ranges are refused
//! anyway; this is for offices, campuses and VPNs that use public addresses. The kernel is asked
//! for the matching entry of its route table (rtnetlink(7)).

use std::io;
use std::net::IpAddr;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

const RTM_NEWROUTE: u16 = 24;
const RTM_GETROUTE: u16 = 26;
/// Answer with the table entry, not with a route made for this one address.
const RTM_F_FIB_MATCH: u32 = 0x2000;
const RTA_DST: u16 = 1;
const RTA_GATEWAY: u16 = 5;
const RTA_MULTIPATH: u16 = 9;
const RTA_VIA: u16 = 18;
const RTN_UNICAST: u8 = 1;
const RTN_LOCAL: u8 = 2;
const RTN_MULTICAST: u8 = 5;
const RTPROT_KERNEL: u8 = 2;
const RTPROT_RA: u8 = 9;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Route {
    v6: bool,
    kind: u8,
    protocol: u8,
    prefix: u8,
    gateway: bool,
}

pub fn own_network(ip: IpAddr) -> Option<&'static str> {
    lookup(ip).ok().flatten().and_then(why)
}

fn why(r: Route) -> Option<&'static str> {
    match r.kind {
        RTN_LOCAL => return Some("an address of this machine"),
        RTN_UNICAST => {}
        3..=RTN_MULTICAST => return Some("in your own network"),
        _ => return None,
    }
    // Added by the system for every network an interface is in.
    let connected = !r.gateway && [RTPROT_KERNEL, RTPROT_RA].contains(&r.protocol);
    if connected && r.prefix > 0 {
        return Some("in your own network");
    }
    // A VPN for all traffic also has routes, but short ones: only the whole internet in pieces.
    // A route to one address through a gateway is how a VPN or DNS server itself is reached.
    let (short, host) = if r.v6 { (48, 128) } else { (16, 32) };
    (r.prefix > short && !(r.gateway && r.prefix == host))
        .then_some("in a network this machine has a route of its own to")
}

fn lookup(ip: IpAddr) -> io::Result<Option<Route>> {
    let (family, addr) = match ip {
        IpAddr::V4(a) => (libc::AF_INET as u8, a.octets().to_vec()),
        IpAddr::V6(a) => (libc::AF_INET6 as u8, a.octets().to_vec()),
    };
    let mut m = Vec::with_capacity(64);
    let total = 16 + 12 + 4 + addr.len();
    m.extend((total as u32).to_ne_bytes());
    m.extend(RTM_GETROUTE.to_ne_bytes());
    m.extend((libc::NLM_F_REQUEST as u16).to_ne_bytes());
    m.extend([0; 8]);
    m.extend([family, (addr.len() * 8) as u8, 0, 0, 0, 0, 0, 0]);
    m.extend(RTM_F_FIB_MATCH.to_ne_bytes());
    m.extend((4 + addr.len() as u16).to_ne_bytes());
    m.extend(RTA_DST.to_ne_bytes());
    m.extend(addr);

    // SAFETY: plain socket calls on a descriptor owned here, with buffers of the given sizes.
    let n;
    let mut buf = [0u8; 8192];
    unsafe {
        let fd = libc::socket(
            libc::AF_NETLINK,
            libc::SOCK_RAW | libc::SOCK_CLOEXEC,
            libc::NETLINK_ROUTE,
        );
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        let fd = OwnedFd::from_raw_fd(fd);
        let wait = libc::timeval {
            tv_sec: 1,
            tv_usec: 0,
        };
        libc::setsockopt(
            fd.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_RCVTIMEO,
            (&raw const wait).cast(),
            size_of::<libc::timeval>() as u32,
        );
        if libc::send(fd.as_raw_fd(), m.as_ptr().cast(), m.len(), 0) < 0 {
            return Err(io::Error::last_os_error());
        }
        n = libc::recv(fd.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len(), 0);
    }
    if n < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(parse(&buf[..n as usize]))
}

/// The first message of a reply; `None` if it is an error, such as "no route".
fn parse(b: &[u8]) -> Option<Route> {
    let u16_at = |i: usize| Some(u16::from_ne_bytes(b.get(i..i + 2)?.try_into().ok()?));
    let len = u32::from_ne_bytes(b.get(..4)?.try_into().ok()?) as usize;
    if u16_at(4)? != RTM_NEWROUTE || len > b.len() {
        return None;
    }
    let m = b.get(16..28)?;
    let mut r = Route {
        v6: i32::from(m[0]) == libc::AF_INET6,
        prefix: m[1],
        protocol: m[5],
        kind: m[7],
        gateway: false,
    };
    let mut i = 28;
    while i + 4 <= len {
        let size = usize::from(u16_at(i)?);
        if size < 4 {
            break;
        }
        r.gateway |= [RTA_GATEWAY, RTA_VIA, RTA_MULTIPATH].contains(&u16_at(i + 2)?);
        i += size.next_multiple_of(4);
    }
    Some(r)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::Command;

    /// Runs itself again in a network namespace with made-up public networks.
    #[test]
    fn public_addresses_of_the_own_network_are_known() {
        const INSIDE: &str = "POCKET_TEST_IN_NETNS";
        if std::env::var_os(INSIDE).is_none() {
            let ns = |cmd: &str| {
                Command::new("unshare")
                    .args(["-Urn", "sh", "-ec", cmd, "sh"])
                    .arg(std::env::current_exe().unwrap())
                    .env(INSIDE, "1")
                    .output()
            };
            if !ns("ip link show lo").is_ok_and(|o| o.status.success()) {
                eprintln!("SKIP: network namespaces are not available here");
                return;
            }
            let o = ns("ip link set lo up
                 ip link add lan type dummy; ip link add vpn type dummy
                 ip addr add 93.184.215.14/24 dev lan; ip addr add 2a02:1234:5:6::10/128 dev lan
                 ip link set lan up; ip link set vpn up
                 ip route add default via 93.184.215.1
                 ip route add 198.200.10.0/24 dev vpn
                 ip route add 128.0.0.0/2 dev vpn
                 ip route add 9.9.9.9/32 via 93.184.215.1
                 ip -6 route add 2a02:1234:5:6::/64 dev lan proto ra
                 ip -6 route add 2a02:1234:5:7::/64 via 2a02:1234:5:6::1 dev lan
                 ip -6 route add default via 2a02:1234:5:6::1 dev lan
                 exec \"$1\" --exact routes::tests::public_addresses_of_the_own_network_are_known --nocapture")
            .unwrap();
            let said = String::from_utf8_lossy(&o.stdout) + String::from_utf8_lossy(&o.stderr);
            assert!(o.status.success() && said.contains("1 passed"), "{said}");
            return;
        }
        let own = |s: &str| own_network(s.parse().unwrap());
        for ip in ["127.0.0.1", "93.184.215.14", "2a02:1234:5:6::10"] {
            assert_eq!(own(ip), Some("an address of this machine"), "{ip}");
        }
        for ip in [
            "93.184.215.15",
            "93.184.215.255",
            "198.200.10.5",
            "2a02:1234:5:6::99",
            "2a02:1234:5:7::1",
        ] {
            assert!(own(ip).is_some(), "{ip}");
        }
        for ip in ["1.1.1.1", "9.9.9.9", "150.1.1.1", "2606:4700::1111"] {
            assert_eq!(own(ip), None, "{ip}");
        }
    }

    #[test]
    fn replies_are_read_with_care() {
        for n in 0..40 {
            assert_eq!(parse(&vec![24; n]), None);
        }
        assert!(lookup("127.0.0.1".parse().unwrap()).unwrap().is_some());
    }
}
