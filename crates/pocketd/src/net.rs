//! Per-pocket host listeners for guest-initiated vsock streams: the egress proxy
//! (port 1026) and the read-only git transport (port 1027).

use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::Path;
use std::pin::Pin;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex, RwLock};
use std::task::{Context, Poll};

use pocket_net::mitm::Mitm;
use pocket_net::policy::{Policy, Rule, is_final};
use pocket_net::proxy::{
    Connector, DIRECT, FROM_CONTAINER, ProxyCtx, Resolver, SystemResolver, TcpConnector,
};
use pocket_proto::frame::{MAX_FRAME, decode};
use pocket_proto::guest::{GIT_PORT, GitOpen, HOST_PORT, PROXY_PORT, ProxyOpen};
use pocket_proto::rpc::{ErrorCode, Event};
use pocket_store::PocketRecord;
use pocket_vmm::vsock::host_listener_path;
use tokio::io::AsyncReadExt;
use tokio::net::{UnixListener, UnixStream};
use tokio::task::JoinHandle;

use crate::daemon::{Daemon, R, err};
use crate::limits::{self, Places, accepted};

pub fn policy_for(profile: &str, allow: &[String]) -> R<Policy> {
    let mut p = Policy::profile(profile).ok_or_else(|| {
        err(
            ErrorCode::BadRequest,
            format!("unknown network profile {profile:?}"),
        )
        .hint(format!(
            "use one of: {}",
            pocket_net::policy::PROFILES.join(", ")
        ))
    })?;
    for a in allow {
        p.allow
            .push(Rule::parse(a).map_err(|e| err(ErrorCode::BadRequest, e.to_string()))?);
    }
    Ok(p)
}

/// Upstream resolver and connector. Debug builds honour `POCKETD_TEST_UPSTREAM`
/// (`host,host=127.0.0.1:port`) so integration tests can stand up fake HTTPS services on
/// loopback, which the always-denied ranges would otherwise (rightly) refuse.
pub fn upstream() -> (Arc<dyn Resolver>, Arc<dyn Connector>) {
    #[cfg(debug_assertions)]
    if let Ok(spec) = std::env::var("POCKETD_TEST_UPSTREAM")
        && let Some((hosts, addr)) = spec.split_once('=')
        && let Ok(addr) = addr.parse::<std::net::SocketAddr>()
    {
        let hosts: Vec<String> = hosts.split(',').map(String::from).collect();
        return (
            Arc::new(test_upstream::Dns(hosts)),
            Arc::new(test_upstream::Redirect(addr)),
        );
    }
    (Arc::new(SystemResolver), Arc::new(TcpConnector))
}

/// Debug builds open the sites in `POCKETD_TEST_OPEN`, so that tests can answer for them.
pub fn opened_for_tests(host: &str) -> bool {
    cfg!(debug_assertions)
        && std::env::var("POCKETD_TEST_OPEN").is_ok_and(|v| v.split(',').any(|h| h == host))
}

#[cfg(debug_assertions)]
mod test_upstream {
    use pocket_net::proxy::{ConnectFut, Connector, ResolveFut, Resolver, TcpConnector, Upstream};
    use std::net::{IpAddr, SocketAddr};

    /// TEST-NET-free public stand-in address for redirected names.
    const FAKE: IpAddr = IpAddr::V4(std::net::Ipv4Addr::new(93, 184, 215, 14));

    pub struct Dns(pub Vec<String>);
    impl Resolver for Dns {
        fn resolve<'a>(&'a self, host: &'a str) -> ResolveFut<'a> {
            // A name whose address changes after the first lookup.
            if host == "rebind.test" {
                static ASKED: std::sync::atomic::AtomicUsize =
                    std::sync::atomic::AtomicUsize::new(0);
                let n = ASKED.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let ip = if n == 0 {
                    FAKE
                } else {
                    IpAddr::from([127, 0, 0, 1])
                };
                return Box::pin(async move { Ok(vec![ip]) });
            }
            if self.0.iter().any(|h| h == host) {
                return Box::pin(async { Ok(vec![FAKE]) });
            }
            pocket_net::proxy::SystemResolver.resolve(host)
        }
    }

    pub struct Redirect(pub SocketAddr);
    impl Connector for Redirect {
        fn connect(&self, addr: SocketAddr) -> ConnectFut<'_> {
            if addr.ip() != FAKE {
                return TcpConnector.connect(addr);
            }
            let to = self.0;
            Box::pin(async move {
                Ok(Box::new(tokio::net::TcpStream::connect(to).await?) as Box<dyn Upstream>)
            })
        }
    }
}

pub fn proxy_ctx(
    d: &Arc<Daemon>,
    rec: &PocketRecord,
    allow: &[String],
    mitm: Option<Arc<Mitm>>,
) -> R<Arc<ProxyCtx>> {
    let policy = policy_for(&rec.info.net_profile, allow)?;
    let d2 = d.clone();
    let id = rec.info.id.clone();
    let (resolver, connector) = upstream();
    Ok(Arc::new(ProxyCtx {
        pocket: rec.info.name.clone(),
        policy: RwLock::new(policy),
        resolver,
        connector,
        log: Box::new(move |e| {
            tracing::info!(
                "net {}: {:?} {} {}:{} {}{}",
                e.pocket,
                e.verdict,
                e.kind,
                e.host,
                e.port,
                e.reason,
                e.path
                    .as_deref()
                    .map(|p| format!(" {p}"))
                    .unwrap_or_default()
            );
            let _ = d2.db(|s| s.log_net(&id, &e));
            d2.emit(Event::Net(e));
        }),
        mitm,
        local: Some(Box::new(this_machine)),
        on_block: {
            let d3 = d.clone();
            let name = rec.info.name.clone();
            let told = Mutex::new(HashSet::new());
            Some(Box::new(move |host: &str, port: u16, why: &str| {
                if !is_final(why) {
                    d3.request_network_approval(&name, host, Some(port), why);
                    return;
                }
                // No answer would open it. Said once, and not for ever new names.
                let mut told = told.lock().unwrap();
                if told.len() < 64 && told.insert(host.to_owned()) {
                    d3.emit(Event::Notice {
                        pocket: name.clone(),
                        session: None,
                        kind: "blocked".into(),
                        title: format!("blocked {host}"),
                        body: why.chars().take(256).collect(),
                    });
                }
            }))
        },
    }))
}

/// Whether `ip` is this machine or in its home network. Private ranges are refused anyway, but
/// a server's own address, every IPv6 address at home and an office network can be public.
fn this_machine(ip: IpAddr) -> Option<&'static str> {
    interfaces()
        .into_iter()
        .find_map(|(own, bits)| near(ip, own, bits))
        .or_else(|| crate::routes::own_network(ip))
}

fn near(ip: IpAddr, own: IpAddr, bits: u32) -> Option<&'static str> {
    if ip == own {
        return Some("an address of this machine");
    }
    match (ip, own) {
        (IpAddr::V6(a), IpAddr::V6(b)) if bits > 0 => {
            let shift = 128 - bits.min(128);
            (u128::from(a) >> shift == u128::from(b) >> shift).then_some("in your own network")
        }
        (IpAddr::V4(a), IpAddr::V4(b)) if bits > 0 => {
            let shift = 32 - bits.min(32);
            (u32::from(a) >> shift == u32::from(b) >> shift).then_some("in your own network")
        }
        _ => None,
    }
}

/// Addresses of the network interfaces with their prefix lengths.
fn interfaces() -> Vec<(IpAddr, u32)> {
    let mut out = vec![];
    // SAFETY: getifaddrs fills a list that stays valid until freeifaddrs; every address is
    // read as the type its family names.
    unsafe {
        let mut first = std::ptr::null_mut();
        if libc::getifaddrs(&mut first) != 0 {
            return out;
        }
        let ip = |p: *const libc::sockaddr| -> Option<IpAddr> {
            match i32::from(p.as_ref()?.sa_family) {
                libc::AF_INET => {
                    let a = &*p.cast::<libc::sockaddr_in>();
                    Some(Ipv4Addr::from(u32::from_be(a.sin_addr.s_addr)).into())
                }
                libc::AF_INET6 => {
                    let a = &*p.cast::<libc::sockaddr_in6>();
                    Some(Ipv6Addr::from(a.sin6_addr.s6_addr).into())
                }
                _ => None,
            }
        };
        let mut i = first;
        while let Some(a) = i.as_ref() {
            if let Some(own) = ip(a.ifa_addr) {
                let bits = match ip(a.ifa_netmask) {
                    Some(IpAddr::V4(m)) => u32::from(m).count_ones(),
                    Some(IpAddr::V6(m)) => u128::from(m).count_ones(),
                    None => 128,
                };
                out.push((own, bits));
            }
            i = a.ifa_next;
        }
        libc::freeifaddrs(first);
    }
    out
}

fn bind(path: &Path) -> R<UnixListener> {
    let _ = std::fs::remove_file(path);
    UnixListener::bind(path).map_err(|e| {
        err(
            ErrorCode::HostSetup,
            format!("listen on {}: {e}", path.display()),
        )
    })
}

/// Counts what a VM receives, so that an installation can show how far its downloads are.
struct Counted(UnixStream, Arc<crate::daemon::Activity>);

impl tokio::io::AsyncRead for Counted {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.0).poll_read(cx, buf)
    }
}

impl tokio::io::AsyncWrite for Counted {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let r = Pin::new(&mut self.0).poll_write(cx, buf);
        if let Poll::Ready(Ok(n)) = r {
            self.1.received.fetch_add(n as u64, Ordering::Relaxed);
        }
        r
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.0).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.0).poll_shutdown(cx)
    }
}

async fn first_frame<T: serde::de::DeserializeOwned + pocket_proto::frame::Validate>(
    s: &mut (impl tokio::io::AsyncRead + Unpin),
) -> Option<T> {
    let read = async {
        let len = s.read_u32().await.ok()? as usize;
        if len > MAX_FRAME.min(4096) {
            return None;
        }
        let mut buf = vec![0u8; len];
        s.read_exact(&mut buf).await.ok()?;
        decode(&buf).ok()
    };
    tokio::time::timeout(std::time::Duration::from_secs(10), read)
        .await
        .ok()
        .flatten()
}

pub fn listen(
    d: &Arc<Daemon>,
    rec: &PocketRecord,
    vsock_uds: &Path,
    proxy: Arc<ProxyCtx>,
) -> R<Vec<JoinHandle<()>>> {
    let mut tasks = vec![];
    let l = bind(&host_listener_path(vsock_uds, PROXY_PORT))?;
    let activity = d.activity(&rec.info.id);
    // All that the VM opens, of every kind.
    let places = Places::new(limits::connections());
    let (name, free) = (rec.info.name.clone(), places.clone());
    tasks.push(tokio::spawn(async move {
        loop {
            let (s, _) = accepted(&name, || l.accept()).await;
            let Some(place) = free.take(&name, "connections") else {
                continue;
            };
            let mut s = Counted(s, activity.clone());
            let ctx = proxy.clone();
            let busy = activity.begin();
            tokio::spawn(async move {
                let _held = (busy, place);
                match first_frame::<ProxyOpen>(&mut s).await {
                    Some(ProxyOpen::HttpProxy) => pocket_net::proxy::serve(s, ctx).await,
                    // Transparent mode: policed exactly like CONNECT (the guest is hostile
                    // either way; a guest in proxy mode gains nothing by sending these).
                    Some(ProxyOpen::Direct {
                        host,
                        port,
                        container,
                        ..
                    }) => {
                        let from = if container { FROM_CONTAINER } else { DIRECT };
                        pocket_net::proxy::serve_direct(s, ctx, &host, port, from).await
                    }
                    Some(ProxyOpen::Dns { name }) => {
                        let r = pocket_net::proxy::dns_check(&ctx, &name).await;
                        let reply = pocket_proto::guest::DnsReply(r);
                        if let Ok(frame) = pocket_proto::frame::encode(&reply) {
                            use tokio::io::AsyncWriteExt;
                            let _ = s.write_all(&frame).await;
                        }
                    }
                    None => tracing::warn!("{}: rejected proxy stream", ctx.pocket),
                }
            });
        }
    }));
    let l = bind(&host_listener_path(vsock_uds, HOST_PORT))?;
    let activity = d.activity(&rec.info.id);
    let (name, offline) = (rec.info.name.clone(), rec.info.net_profile == "offline");
    let free = places.clone();
    tasks.push(tokio::spawn(async move {
        loop {
            let (s, _) = accepted(&name, || l.accept()).await;
            let Some(place) = free.take(&name, "connections") else {
                continue;
            };
            let (name, busy) = (name.clone(), activity.begin());
            tokio::spawn(async move {
                let _held = (busy, place);
                host_port(&name, offline, s).await;
            });
        }
    }));
    // Only a repository of the folder itself: one around it, such as a home kept in git, is not
    // the VM's to read.
    let repo = rec.info.repo_path.as_deref();
    if let Some(repo) = repo.and_then(pocket_git::own_git_dir) {
        let l = bind(&host_listener_path(vsock_uds, GIT_PORT))?;
        let name = rec.info.name.clone();
        let _ = d;
        tasks.push(tokio::spawn(async move {
            let running = Places::new(limits::GIT);
            loop {
                let (mut s, _) = accepted(&name, || l.accept()).await;
                let Some(place) = places.take(&name, "connections") else {
                    continue;
                };
                let (repo, name, running) = (repo.clone(), name.clone(), running.clone());
                tokio::spawn(async move {
                    let _place = place;
                    if first_frame::<GitOpen>(&mut s).await.is_none() {
                        tracing::warn!("{name}: rejected git stream");
                        return;
                    }
                    let _running = running.wait().await;
                    if let Err(e) = serve_upload_pack(s, &repo).await {
                        tracing::warn!("{name}: git upload-pack: {e}");
                    }
                });
            }
        }));
    }
    Ok(tasks)
}

/// How often an open connection looks whether its port still is the one the user opened.
const STILL_OPEN: std::time::Duration = std::time::Duration::from_secs(2);

/// One connection from a VM to the host port the user opened (V34). Everything is looked up
/// anew, so closing the port holds at once for new connections, and ends open ones soon after,
/// also when the file was edited by hand.
async fn host_port(name: &str, offline: bool, mut s: UnixStream) {
    let port = match crate::config::model_port() {
        Ok(Some(p)) if !offline => p,
        Ok(_) => {
            tracing::warn!("{name}: refused a connection to the host: no port is open to it");
            return;
        }
        Err(e) => {
            tracing::warn!("{name}: refused a connection to the host: {e}");
            return;
        }
    };
    match tokio::net::TcpStream::connect((Ipv4Addr::LOCALHOST, port)).await {
        Ok(mut t) => {
            tracing::info!("{name}: connected to port {port} on this machine");
            let _ = t.set_nodelay(true);
            let closed = async {
                loop {
                    tokio::time::sleep(STILL_OPEN).await;
                    // A file saved half-edited closes nothing; a new connection waits for it.
                    if crate::config::model_port().is_ok_and(|now| now != Some(port)) {
                        return;
                    }
                }
            };
            tokio::select! {
                _ = tokio::io::copy_bidirectional(&mut s, &mut t) => {}
                () = closed => tracing::info!("{name}: port {port} was closed, and a connection with it"),
            }
        }
        Err(e) => tracing::info!("{name}: port {port} on this machine: {e}"),
    }
}

/// Read-only `git upload-pack` on the pocket's own repository; the guest picks no path.
async fn serve_upload_pack(s: UnixStream, repo: &Path) -> std::io::Result<()> {
    let mut cmd = tokio::process::Command::from(pocket_git::upload_pack(repo));
    let mut child = cmd
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .kill_on_drop(true)
        .spawn()?;
    let mut stderr = child.stderr.take().unwrap();
    let mut stdin = child.stdin.take().unwrap();
    let mut stdout = child.stdout.take().unwrap();
    let (mut r, mut w) = s.into_split();
    let up = tokio::spawn(async move {
        let _ = tokio::io::copy(&mut r, &mut stdin).await;
    });
    let _ = tokio::io::copy(&mut stdout, &mut w).await;
    // If the VM went away in between, git must not go on waiting for a reader.
    drop(stdout);
    let _ = tokio::io::AsyncWriteExt::shutdown(&mut w).await;
    up.abort();
    let st = child.wait().await?;
    if !st.success() {
        let mut msg = String::new();
        let _ = tokio::io::AsyncReadExt::read_to_string(&mut stderr, &mut msg).await;
        return Err(std::io::Error::other(format!("{st}: {}", msg.trim())));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn git_ends_when_the_vm_leaves_in_the_middle() {
        let dir = std::env::temp_dir().join(format!("pocket-leave-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let git = |args: &[&str]| {
            let mut c = std::process::Command::new("git");
            c.arg("-C").arg(&dir).args(args);
            let who = ["user.name=t", "user.email=t@t"];
            c.envs([("GIT_CONFIG_COUNT", "2")]);
            for (i, kv) in who.iter().enumerate() {
                let (k, v) = kv.split_once('=').unwrap();
                c.env(format!("GIT_CONFIG_KEY_{i}"), k);
                c.env(format!("GIT_CONFIG_VALUE_{i}"), v);
            }
            let o = c.output().unwrap();
            assert!(o.status.success(), "{o:?}");
            String::from_utf8(o.stdout).unwrap().trim().to_string()
        };
        git(&["init", "-q"]);
        git(&["commit", "-q", "--allow-empty", "-m", "x"]);
        let id = git(&["rev-parse", "HEAD"]);
        // More names than fit into a pipe and a socket.
        let refs: String = (0..50_000)
            .map(|i| format!("{id} refs/tags/t{i:06}\n"))
            .collect();
        std::fs::write(dir.join(".git/packed-refs"), refs).unwrap();

        let (mut vm, host) = UnixStream::pair().unwrap();
        let repo = dir.join(".git");
        let served = serve_upload_pack(host, &repo);
        let leave = async {
            vm.read_exact(&mut [0; 1000]).await.unwrap();
            drop(vm);
        };
        let both = async { tokio::join!(served, leave) };
        let end = tokio::time::timeout(std::time::Duration::from_secs(20), both).await;
        std::fs::remove_dir_all(&dir).unwrap();
        assert!(end.is_ok(), "git still runs");
    }

    #[test]
    fn the_host_and_its_network_are_not_the_internet() {
        let all = interfaces();
        assert!(
            all.contains(&(IpAddr::V4(Ipv4Addr::LOCALHOST), 8)),
            "{all:?}"
        );
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        let v6 = |a: &str| near(ip(a), ip("2a02:1234:5:6::10"), 64).is_some();
        assert!(v6("2a02:1234:5:6::10") && v6("2a02:1234:5:6:ffff::1"));
        assert!(!v6("2a02:1234:5:7::1") && !v6("93.184.215.14"));
        let v4 = |a: &str| near(ip(a), ip("93.184.215.14"), 24).is_some();
        assert!(v4("93.184.215.14") && v4("93.184.215.15") && !v4("93.184.216.1"));
        assert!(near(ip("2a00::1"), ip("2a02::1"), 0).is_none());
    }
}
