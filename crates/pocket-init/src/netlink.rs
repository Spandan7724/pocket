//! The few routing and nftables requests transparent networking needs, sent to the kernel
//! directly: an image needs neither `ip` nor `nft`.

use std::ffi::CString;
use std::fs::File;
use std::io::{self, Read, Write};
use std::net::Ipv4Addr;
use std::os::fd::FromRawFd;

const REQUEST: u16 = libc::NLM_F_REQUEST as u16;
const ACK: u16 = libc::NLM_F_ACK as u16;
const CREATE: u16 = libc::NLM_F_CREATE as u16;
const REPLACE: u16 = libc::NLM_F_REPLACE as u16;
const APPEND: u16 = libc::NLM_F_APPEND as u16;

/// Length-prefixed, padded attributes.
#[derive(Default)]
struct Attrs(Vec<u8>);

impl Attrs {
    fn raw(mut self, kind: u16, data: &[u8]) -> Attrs {
        self.0
            .extend_from_slice(&(4 + data.len() as u16).to_ne_bytes());
        self.0.extend_from_slice(&kind.to_ne_bytes());
        self.0.extend_from_slice(data);
        self.0.resize(self.0.len().next_multiple_of(4), 0);
        self
    }

    /// nftables numbers are big-endian.
    fn num(self, kind: u16, n: u32) -> Attrs {
        self.raw(kind, &n.to_be_bytes())
    }

    fn text(self, kind: u16, s: &str) -> Attrs {
        self.raw(kind, &[s.as_bytes(), b"\0"].concat())
    }

    fn nest(self, kind: u16, inner: Attrs) -> Attrs {
        self.raw(kind | libc::NLA_F_NESTED as u16, &inner.0)
    }
}

fn message(kind: u16, flags: u16, seq: u32, header: &[u8], attrs: Attrs) -> Vec<u8> {
    let len = 16 + header.len() + attrs.0.len();
    let mut m = Vec::with_capacity(len);
    m.extend_from_slice(&(len as u32).to_ne_bytes());
    m.extend_from_slice(&kind.to_ne_bytes());
    m.extend_from_slice(&(REQUEST | flags).to_ne_bytes());
    m.extend_from_slice(&seq.to_ne_bytes());
    m.extend_from_slice(&0u32.to_ne_bytes());
    m.extend_from_slice(header);
    m.extend_from_slice(&attrs.0);
    m
}

/// Sends `data` as one datagram and waits for `acks` confirmations.
fn talk(family: libc::c_int, data: &[u8], acks: usize) -> io::Result<()> {
    // SAFETY: plain socket creation; the descriptor is owned by `f` from here on.
    let mut f = unsafe {
        let fd = libc::socket(
            libc::AF_NETLINK,
            libc::SOCK_RAW | libc::SOCK_CLOEXEC,
            family,
        );
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        File::from_raw_fd(fd)
    };
    f.write_all(data)?;
    let mut buf = vec![0u8; 32 * 1024];
    let mut left = acks;
    while left > 0 {
        let n = f.read(&mut buf)?;
        let mut b = &buf[..n];
        while b.len() >= 16 {
            let len = u32::from_ne_bytes([b[0], b[1], b[2], b[3]]) as usize;
            if len < 16 || len > b.len() {
                return Err(io::Error::other("malformed netlink reply"));
            }
            if u16::from_ne_bytes([b[4], b[5]]) == libc::NLMSG_ERROR as u16 && len >= 20 {
                let e = i32::from_ne_bytes([b[16], b[17], b[18], b[19]]);
                if e != 0 {
                    return Err(io::Error::from_raw_os_error(-e));
                }
                left = left.saturating_sub(1);
            }
            b = &b[len.next_multiple_of(4).min(b.len())..];
        }
    }
    Ok(())
}

fn index(dev: &str) -> io::Result<u32> {
    let name = CString::new(dev).map_err(io::Error::other)?;
    // SAFETY: `name` is a valid C string.
    match unsafe { libc::if_nametoindex(name.as_ptr()) } {
        0 => Err(io::Error::last_os_error()),
        i => Ok(i),
    }
}

/// Gives `dev` an address, brings it up and sends the default route there.
pub fn configure(dev: &str, addr: Ipv4Addr, prefix: u8, via: Option<Ipv4Addr>) -> io::Result<()> {
    const INET: u8 = libc::AF_INET as u8;
    let i = index(dev)?;
    let send = |m: Vec<u8>| talk(libc::NETLINK_ROUTE, &m, 1);

    // struct ifaddrmsg
    let mut h = vec![INET, prefix, 0, libc::RT_SCOPE_UNIVERSE];
    h.extend_from_slice(&i.to_ne_bytes());
    let a = Attrs::default()
        .raw(libc::IFA_LOCAL, &addr.octets())
        .raw(libc::IFA_ADDRESS, &addr.octets());
    send(message(libc::RTM_NEWADDR, ACK | CREATE | REPLACE, 1, &h, a))?;

    // struct ifinfomsg
    let up = libc::IFF_UP as u32;
    let mut h = vec![0u8; 4];
    h.extend_from_slice(&i.to_ne_bytes());
    h.extend_from_slice(&up.to_ne_bytes());
    h.extend_from_slice(&up.to_ne_bytes());
    send(message(libc::RTM_NEWLINK, ACK, 2, &h, Attrs::default()))?;

    // struct rtmsg
    let scope = match via {
        Some(_) => libc::RT_SCOPE_UNIVERSE,
        None => libc::RT_SCOPE_LINK,
    };
    let h = [
        &[INET, 0, 0, 0, libc::RT_TABLE_MAIN, libc::RTPROT_BOOT][..],
        &[scope, libc::RTN_UNICAST, 0, 0, 0, 0],
    ]
    .concat();
    let mut a = Attrs::default().raw(libc::RTA_OIF, &i.to_ne_bytes());
    if let Some(g) = via {
        a = a.raw(libc::RTA_GATEWAY, &g.octets());
    }
    send(message(
        libc::RTM_NEWROUTE,
        ACK | CREATE | REPLACE,
        3,
        &h,
        a,
    ))
}

// ---- nftables (linux/netfilter/nf_tables.h) ------------------------------------------------

const SUBSYSTEM: u16 = 10;
const NEW_TABLE: u16 = 0;
const NEW_CHAIN: u16 = 3;
const NEW_RULE: u16 = 6;
const LIST_ELEM: u16 = 1;
const DATA_VALUE: u16 = 1;
const REG_1: u32 = 1;
const META_OIFNAME: u32 = 7;
const META_L4PROTO: u32 = 16;
const TRANSPORT_HEADER: u32 = 2;

fn expr(list: Attrs, name: &str, data: Attrs) -> Attrs {
    list.nest(LIST_ELEM, Attrs::default().text(1, name).nest(2, data))
}

/// Loads the packet's `key` and goes on only if it equals `value`.
fn meta_is(list: Attrs, key: u32, value: &[u8]) -> Attrs {
    let list = expr(list, "meta", Attrs::default().num(1, REG_1).num(2, key));
    equals(list, value)
}

fn equals(list: Attrs, value: &[u8]) -> Attrs {
    let data = Attrs::default().raw(DATA_VALUE, value);
    expr(
        list,
        "cmp",
        Attrs::default().num(1, REG_1).num(2, 0).nest(3, data),
    )
}

fn port_is(list: Attrs, port: u16) -> Attrs {
    let load = Attrs::default()
        .num(1, REG_1)
        .num(2, TRANSPORT_HEADER)
        .num(3, 2)
        .num(4, 2);
    equals(expr(list, "payload", load), &port.to_be_bytes())
}

/// Rewrites the destination to this machine, `port`.
fn send_to(list: Attrs, port: u16) -> Attrs {
    let data = Attrs::default().raw(DATA_VALUE, &port.to_be_bytes());
    let list = expr(
        list,
        "immediate",
        Attrs::default().num(1, REG_1).nest(2, data),
    );
    expr(list, "redir", Attrs::default().num(1, REG_1))
}

/// Goes on only if the packet, which came in from a container, will leave through `dev`.
fn routed_to(list: Attrs, dev: &[u8]) -> Attrs {
    const OIFNAME: u32 = 2;
    const DADDR: u32 = 2;
    let look = Attrs::default().num(1, REG_1).num(2, OIFNAME).num(3, DADDR);
    equals(expr(list, "fib", look), dev)
}

/// Ports on this machine that take over connections and DNS queries.
#[derive(Clone, Copy)]
pub struct Takers {
    pub tcp: u16,
    pub dns: u16,
    /// DNS queries of containers, which do not come from this machine's loopback.
    pub container_dns: u16,
}

/// Redirects what leaves through `dev`, from this machine and from containers in it: every TCP
/// connection and UDP port 53. Containers reach each other, as that does not leave.
///
/// ```text
/// table ip pocket {
///   chain output { type nat hook output priority -100; policy accept;
///     oifname DEV meta l4proto tcp redirect to :TCP
///     oifname DEV udp dport 53 redirect to :DNS }
///   chain containers { type nat hook prerouting priority -100; policy accept;
///     fib daddr oifname DEV meta l4proto tcp redirect to :TCP
///     fib daddr oifname DEV udp dport 53 redirect to :CONTAINER_DNS } }
/// ```
fn redirect_batch(dev: &str, to: Takers) -> Vec<u8> {
    const TABLE: &str = "pocket";
    const OUTPUT: &str = "output";
    const CONTAINERS: &str = "containers";
    const PRE_ROUTING: u32 = 0;
    const LOCAL_OUT: u32 = 3;
    const DSTNAT: i32 = -100;
    const ACCEPT: u32 = 1;
    // struct nfgenmsg; the batch markers carry the subsystem in `res_id`.
    let inet = [libc::AF_INET as u8, 0, 0, 0];
    let marker = [0, 0, 0, SUBSYSTEM as u8];
    let op = |kind: u16, flags: u16, seq: u32, a: Attrs| {
        message(SUBSYSTEM << 8 | kind, ACK | CREATE | flags, seq, &inet, a)
    };
    let mut name = dev.as_bytes().to_vec();
    name.resize(libc::IFNAMSIZ, 0);
    let out = || meta_is(Attrs::default(), META_OIFNAME, &name);
    let routed = || routed_to(Attrs::default(), &name);
    let proto = |l: Attrs, p: libc::c_int| meta_is(l, META_L4PROTO, &[p as u8]);
    let dns = |l: Attrs| port_is(proto(l, libc::IPPROTO_UDP), 53);
    let rule = |seq: u32, chain: &str, exprs: Attrs| {
        let a = Attrs::default().text(1, TABLE).text(2, chain);
        op(NEW_RULE, APPEND, seq, a.nest(4, exprs))
    };
    let chain = |seq: u32, name: &str, hook: u32| {
        let a = Attrs::default()
            .text(1, TABLE)
            .text(3, name)
            .nest(4, Attrs::default().num(1, hook).num(2, DSTNAT as u32))
            .num(5, ACCEPT)
            .text(7, "nat");
        op(NEW_CHAIN, 0, seq, a)
    };
    let mark =
        |kind: libc::c_int, seq: u32| message(kind as u16, 0, seq, &marker, Attrs::default());
    [
        mark(libc::NFNL_MSG_BATCH_BEGIN, 1),
        op(NEW_TABLE, 0, 2, Attrs::default().text(1, TABLE)),
        chain(3, OUTPUT, LOCAL_OUT),
        rule(4, OUTPUT, send_to(proto(out(), libc::IPPROTO_TCP), to.tcp)),
        rule(5, OUTPUT, send_to(dns(out()), to.dns)),
        chain(6, CONTAINERS, PRE_ROUTING),
        rule(
            7,
            CONTAINERS,
            send_to(proto(routed(), libc::IPPROTO_TCP), to.tcp),
        ),
        rule(8, CONTAINERS, send_to(dns(routed()), to.container_dns)),
        mark(libc::NFNL_MSG_BATCH_END, 9),
    ]
    .concat()
}

pub fn redirect(dev: &str, to: Takers) -> io::Result<()> {
    talk(libc::NETLINK_NETFILTER, &redirect_batch(dev, to), 7)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn messages_are_aligned_and_sized() {
        let a = Attrs::default().text(1, "abcd").num(2, 7);
        assert_eq!(a.0.len(), 12 + 8);
        assert_eq!(&a.0[..2], &9u16.to_ne_bytes());
        let batch = redirect_batch(
            "pocket0",
            Takers {
                tcp: 3129,
                dns: 53,
                container_dns: 3130,
            },
        );
        let mut b = &batch[..];
        let mut n = 0;
        while !b.is_empty() {
            let len = u32::from_ne_bytes(b[..4].try_into().unwrap()) as usize;
            assert_eq!(len % 4, 0);
            b = &b[len..];
            n += 1;
        }
        assert_eq!(n, 9);
    }
}
