//! Host side of env-proxy mode: one guest connection = one HTTP proxy conversation
//! (`CONNECT host:port` or an absolute-form `http://` request). Everything from the guest
//! is hostile: the head is size- and time-limited, the target is policy-checked by name,
//! every resolved address is checked against the always-denied ranges, and we connect to
//! exactly the address we checked (no second resolution → no DNS rebinding window).

use std::collections::HashMap;
use std::future::Future;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::{Arc, LazyLock, Mutex, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use pocket_proto::rpc::{NetEntry, Verdict};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;

use crate::policy::{Policy, forbidden_ip, normalize_host};
use crate::sni::{self, Greeting};

const MAX_HEAD: usize = 64 * 1024;
const HEAD_TIMEOUT: Duration = Duration::from_secs(30);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(15);

pub type ResolveFut<'a> = Pin<Box<dyn Future<Output = io::Result<Vec<IpAddr>>> + Send + 'a>>;

pub trait Resolver: Send + Sync {
    fn resolve<'a>(&'a self, host: &'a str) -> ResolveFut<'a>;
}

pub struct SystemResolver;

impl Resolver for SystemResolver {
    fn resolve<'a>(&'a self, host: &'a str) -> ResolveFut<'a> {
        Box::pin(async move {
            if let Some(known) = LOOKUPS.lock().unwrap().get(host)
                && known.0.elapsed() < KNOWN_FOR
            {
                return Ok(known.1.clone());
            }
            let host = host.to_string();
            let found = hedged(ASK_AGAIN, || {
                let host = host.clone();
                async move {
                    let addrs = tokio::net::lookup_host((host, 0)).await?;
                    Ok(addrs.map(|a| a.ip()).collect::<Vec<_>>())
                }
            })
            .await?;
            let mut all = LOOKUPS.lock().unwrap();
            all.retain(|_, (at, _)| at.elapsed() < KNOWN_FOR);
            all.insert(host, (Instant::now(), found.clone()));
            Ok(found)
        })
    }
}

type Known = HashMap<String, (Instant, Vec<IpAddr>)>;
/// A program asks for each name at least twice: in its own lookup, and when it connects.
static LOOKUPS: LazyLock<Mutex<Known>> = LazyLock::new(Default::default);
const KNOWN_FOR: Duration = Duration::from_secs(10);

/// The host's resolver waits 5 s after one lost packet, by when many programs have given up.
const ASK_AGAIN: Duration = Duration::from_millis(1200);

/// Asks up to three times, `wait` apart, without giving up on the earlier ones. The first
/// success counts, or the last error.
async fn hedged<T, F>(wait: Duration, ask: impl Fn() -> F) -> io::Result<T>
where
    T: Send + 'static,
    F: Future<Output = io::Result<T>> + Send + 'static,
{
    let mut running = tokio::task::JoinSet::new();
    running.spawn(ask());
    let mut more = 2;
    loop {
        let r = tokio::select! {
            r = running.join_next() => r,
            _ = tokio::time::sleep(wait), if more > 0 => {
                more -= 1;
                running.spawn(ask());
                continue;
            }
        };
        match r {
            Some(Ok(Ok(v))) => return Ok(v),
            Some(Ok(Err(e))) if running.is_empty() => return Err(e),
            Some(Err(e)) if running.is_empty() => return Err(io::Error::other(e)),
            Some(_) => {}
            None => return Err(io::Error::other("nothing was asked")),
        }
    }
}

pub trait Upstream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Upstream for T {}

pub type ConnectFut<'a> = Pin<Box<dyn Future<Output = io::Result<Box<dyn Upstream>>> + Send + 'a>>;

/// Opens upstream connections to an already-checked address.
pub trait Connector: Send + Sync {
    fn connect(&self, addr: SocketAddr) -> ConnectFut<'_>;
}

pub struct TcpConnector;

impl Connector for TcpConnector {
    fn connect(&self, addr: SocketAddr) -> ConnectFut<'_> {
        Box::pin(async move {
            let s = TcpStream::connect(addr).await?;
            let _ = s.set_nodelay(true);
            Ok(Box::new(s) as Box<dyn Upstream>)
        })
    }
}

/// `(host, port, reason)` of a destination the policy blocked.
pub type BlockHook = Box<dyn Fn(&str, u16, &str) + Send + Sync>;

pub type LocalCheck = Box<dyn Fn(IpAddr) -> Option<&'static str> + Send + Sync>;

pub struct ProxyCtx {
    pub pocket: String,
    pub policy: RwLock<Policy>,
    pub resolver: Arc<dyn Resolver>,
    pub connector: Arc<dyn Connector>,
    pub log: Box<dyn Fn(NetEntry) + Send + Sync>,
    /// TLS interception for the destinations its hooks claim; `None` = pass-through only.
    pub mitm: Option<Arc<crate::mitm::Mitm>>,
    /// Why the host refuses an address besides [`forbidden_ip`]: its own addresses and its
    /// home network can be public ones.
    pub local: Option<LocalCheck>,
    /// Called when the policy (not an always-denied range) blocks `host:port`.
    pub on_block: Option<BlockHook>,
}

impl ProxyCtx {
    fn forbidden(&self, ip: IpAddr) -> Option<&'static str> {
        forbidden_ip(ip).or_else(|| self.local.as_ref().and_then(|f| f(ip)))
    }

    fn blocked(&self, host: &str, port: u16, why: &str) {
        if let Some(f) = &self.on_block {
            f(host, port, why);
        }
    }
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

pub(crate) struct Head {
    pub(crate) method: String,
    pub(crate) target: String,
    pub(crate) version: String,
    pub(crate) headers: Vec<(String, String)>,
    /// Bytes after the head (start of a body or of the tunnelled stream).
    pub(crate) rest: Vec<u8>,
}

async fn read_head<S: AsyncRead + Unpin>(s: &mut S) -> io::Result<Option<Head>> {
    read_head_with(s, Vec::with_capacity(4096)).await
}

pub(crate) async fn read_head_with<S: AsyncRead + Unpin>(
    s: &mut S,
    mut buf: Vec<u8>,
) -> io::Result<Option<Head>> {
    let mut chunk = [0u8; 4096];
    let end = loop {
        if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break i;
        }
        if buf.len() > MAX_HEAD {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "request head too large",
            ));
        }
        let n = s.read(&mut chunk).await?;
        if n == 0 {
            return if buf.is_empty() {
                Ok(None)
            } else {
                Err(io::ErrorKind::UnexpectedEof.into())
            };
        }
        buf.extend_from_slice(&chunk[..n]);
    };
    parse_head(&buf, end).map(Some)
}

fn parse_head(buf: &[u8], end: usize) -> io::Result<Head> {
    let text = std::str::from_utf8(&buf[..end])
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "non-UTF-8 request head"))?;
    let mut lines = text.split("\r\n");
    let line = lines.next().unwrap_or_default();
    let mut parts = line.split(' ');
    let (Some(method), Some(target), Some(version), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "malformed request line",
        ));
    };
    if !matches!(version, "HTTP/1.0" | "HTTP/1.1")
        || target.is_empty()
        || target.bytes().any(|b| b.is_ascii_control())
        || method.is_empty()
        || !method.bytes().all(|b| b.is_ascii_uppercase())
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "malformed request line",
        ));
    }
    let mut headers = vec![];
    for l in lines {
        let (k, v) = l
            .split_once(':')
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "malformed header"))?;
        if k.is_empty()
            || k.bytes().any(|b| b <= b' ' || b == 0x7f)
            || v.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0)
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "malformed header",
            ));
        }
        headers.push((k.to_string(), v.trim_matches([' ', '\t']).to_string()));
    }
    body_framing(&headers, true)?;
    Ok(Head {
        method: method.into(),
        target: target.into(),
        version: version.into(),
        headers,
        rest: buf[end + 4..].to_vec(),
    })
}

/// Every parser the proxy runs on guest bytes before any policy check; the fuzz target
/// drives this.
pub fn fuzz_parsers(data: &[u8]) {
    let _ = chunk_size(data);
    let _ = sni::greeting(data);
    let Some(end) = data.windows(4).position(|w| w == b"\r\n\r\n") else {
        return;
    };
    if let Ok(h) = parse_head(data, end) {
        let _ = body_framing(&h.headers, true);
        let _ = body_framing(&h.headers, false);
        for chunk in data[end + 4..].split_inclusive(|b| *b == b'\n').take(128) {
            let _ = chunk_size(chunk);
        }
        let _ = split_authority(&h.target, None);
        let _ = split_authority(&h.target, Some(80));
        for (_, v) in &h.headers {
            let _ = split_authority(v, Some(80));
        }
        if let Some(rest) = h.target.strip_prefix("http://") {
            let _ = split_authority(rest.split('/').next().unwrap_or(""), Some(80));
        }
    }
}

/// `host:port` with optional `[v6]`; `default` when the port is absent.
pub(crate) fn split_authority(a: &str, default: Option<u16>) -> Option<(String, u16)> {
    let (host, port) = if let Some(rest) = a.strip_prefix('[') {
        let (h, after) = rest.split_once(']')?;
        let port = match after.strip_prefix(':') {
            Some(p) => p.parse().ok()?,
            None if after.is_empty() => default?,
            None => return None,
        };
        (h.to_string(), port)
    } else {
        match a.rsplit_once(':') {
            Some((h, p)) if !h.contains(':') => (h.to_string(), p.parse().ok()?),
            None => (a.to_string(), default?),
            _ => return None,
        }
    };
    if host.is_empty() || port == 0 || host.bytes().any(|b| b <= b' ' || b"/?#@\\".contains(&b)) {
        return None;
    }
    Some((normalize_host(&host), port))
}

pub(crate) async fn respond<S: AsyncWrite + Unpin>(s: &mut S, code: u16, reason: &str, body: &str) {
    let msg = format!(
        "HTTP/1.1 {code} {reason}\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\nX-Pocket-Blocked: 1\r\n\r\n{body}",
        body.len()
    );
    let _ = s.write_all(msg.as_bytes()).await;
    let _ = s.shutdown().await;
}

pub(crate) struct Outcome {
    pub(crate) entry: NetEntry,
}

impl Outcome {
    pub(crate) fn new(pocket: &str, kind: &str, host: &str, port: u16) -> Outcome {
        Outcome {
            entry: NetEntry {
                pocket: pocket.into(),
                ts_ms: now_ms(),
                kind: kind.into(),
                host: host.into(),
                ip: None,
                port,
                method: None,
                path: None,
                status: None,
                bytes_up: 0,
                bytes_down: 0,
                verdict: Verdict::Denied,
                reason: String::new(),
                injected: false,
            },
        }
    }
}

/// Resolves and checks every address; returns the connected upstream.
pub(crate) async fn connect_checked(
    ctx: &ProxyCtx,
    host: &str,
    port: u16,
    o: &mut Outcome,
) -> Result<Box<dyn Upstream>, String> {
    let addrs = match host.parse::<IpAddr>() {
        Ok(ip) => vec![ip],
        Err(_) => ctx
            .resolver
            .resolve(host)
            .await
            .map_err(|e| format!("cannot resolve {host}: {e}"))?,
    };
    if addrs.is_empty() {
        return Err(format!("{host} has no addresses"));
    }
    if let Some((ip, why)) = addrs
        .iter()
        .find_map(|ip| ctx.forbidden(*ip).map(|w| (ip, w)))
    {
        o.entry.ip = Some(ip.to_string());
        return Err(format!(
            "{host} resolves to {ip}, which is {why} (always denied)"
        ));
    }
    let denied = {
        let policy = ctx.policy.read().unwrap();
        addrs
            .iter()
            .find_map(|ip| policy.denied_ip(*ip, Some(port)).map(|w| (*ip, w)))
    };
    if let Some((ip, why)) = denied {
        o.entry.ip = Some(ip.to_string());
        return Err(format!("{host} resolves to {ip}: {why}"));
    }
    let (ip, r) = first_to_answer(&ctx.connector, &addrs, port).await;
    o.entry.ip = Some(ip.to_string());
    r.map_err(|e| format!("connect {host}:{port}: {e}"))
}

/// How many connections are tried at most, also to a single address.
const CONNECT_TRIES: usize = 4;

/// Connects to the addresses in turn: to the next one when one fails, and also when one does not
/// answer for a moment, without giving up on it. With no other address left, a silent one is
/// asked again. The error is that of the last to fail.
async fn first_to_answer(
    connector: &Arc<dyn Connector>,
    addrs: &[IpAddr],
    port: u16,
) -> (IpAddr, Result<Box<dyn Upstream>, String>) {
    let mut running = tokio::task::JoinSet::new();
    let mut tried = 0;
    let mut try_next = |running: &mut tokio::task::JoinSet<_>| {
        let ip = addrs[tried % addrs.len()];
        tried += 1;
        let c = connector.clone();
        running.spawn(async move {
            let s = tokio::time::timeout(CONNECT_TIMEOUT, c.connect(SocketAddr::new(ip, port)));
            let r = match s.await {
                Ok(r) => r.map_err(|e| e.to_string()),
                Err(_) => Err("timed out".into()),
            };
            (ip, r)
        });
        tried
    };
    let mut n = try_next(&mut running);
    loop {
        let r = tokio::select! {
            r = running.join_next() => r,
            _ = tokio::time::sleep(ASK_AGAIN), if n < CONNECT_TRIES.max(addrs.len()) => {
                n = try_next(&mut running);
                continue;
            }
        };
        match r {
            Some(Ok((ip, Err(e)))) if n >= addrs.len() && running.is_empty() => {
                return (ip, Err(e));
            }
            Some(Ok((_, Err(_)))) if n < addrs.len() => n = try_next(&mut running),
            Some(Ok((_, Err(_)))) => {}
            Some(Ok(done)) => return done,
            Some(Err(_)) | None => return (addrs[0], Err("the attempt ended".into())),
        }
    }
}

/// Serves one guest proxy connection to completion and logs it.
pub async fn serve<S>(mut guest: S, ctx: Arc<ProxyCtx>)
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let head = match tokio::time::timeout(HEAD_TIMEOUT, read_head(&mut guest)).await {
        Ok(Ok(Some(h))) => h,
        Ok(Ok(None)) => return,
        Ok(Err(e)) => {
            respond(
                &mut guest,
                400,
                "Bad Request",
                &format!("pocket proxy: {e}\n"),
            )
            .await;
            return;
        }
        Err(_) => {
            respond(
                &mut guest,
                408,
                "Request Timeout",
                "pocket proxy: request head timed out\n",
            )
            .await;
            return;
        }
    };
    let o = if head.method == "CONNECT" {
        connect(&mut guest, head, &ctx, "connect").await
    } else {
        // Logs each request itself.
        plain(&mut guest, head, &ctx).await
    };
    if let Some(o) = o {
        (ctx.log)(o.entry);
    }
}

async fn connect<S>(guest: &mut S, head: Head, ctx: &ProxyCtx, kind: &str) -> Option<Outcome>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let Some((host, port)) = split_authority(&head.target, None) else {
        respond(
            guest,
            400,
            "Bad Request",
            "pocket proxy: CONNECT needs host:port\n",
        )
        .await;
        return None;
    };
    let mut o = Outcome::new(&ctx.pocket, kind, &host, port);
    o.entry.method = Some("CONNECT".into());
    let decision = ctx.policy.read().unwrap().decide(&host, port);
    if let Err(why) = decision {
        ctx.blocked(&host, port, &why);
        o.entry.reason = why.clone();
        respond(
            guest,
            403,
            "Forbidden",
            &format!("blocked by pocket: {why}\n"),
        )
        .await;
        return Some(o);
    }
    if let Some(m) = &ctx.mitm
        && match kind {
            FROM_CONTAINER => m.hooks.intercepts_container(&host, port),
            _ => m.hooks.intercepts(&host, port),
        }
    {
        return crate::mitm::serve(guest, head, &host, port, ctx, m, o).await;
    }
    let mut up = match connect_checked(ctx, &host, port, &mut o).await {
        Ok(s) => s,
        Err(why) => {
            o.entry.reason = why.clone();
            let code = if crate::policy::is_final(&why) {
                403
            } else {
                502
            };
            respond(
                guest,
                code,
                "Blocked",
                &format!("blocked by pocket: {why}\n"),
            )
            .await;
            return Some(o);
        }
    };
    o.entry.verdict = Verdict::Allowed;
    o.entry.reason = "allowed".into();
    if guest
        .write_all(format!("{} 200 Connection established\r\n\r\n", head.version).as_bytes())
        .await
        .is_err()
    {
        return Some(o);
    }
    let t = tunnel(guest, &mut up, head.rest, ctx, &host, port);
    let t = watched(ctx, &o.entry, t).await;
    o.entry.bytes_up = t.up;
    o.entry.bytes_down = t.down;
    if let Some(why) = t.refused {
        o.entry.verdict = Verdict::Denied;
        o.entry.reason = why;
    }
    Some(o)
}

/// Connections that last longer are logged when they get this old, and again at the end.
const LONG_LIVED: Duration = Duration::from_secs(10);
/// A connection on which neither side has said anything is closed after this long: it would
/// keep the VM from ever counting as idle.
const SILENT: Duration = Duration::from_secs(300);
/// How long a server may take to answer a client that closed its side without asking.
const ANSWER_WAIT: Duration = Duration::from_secs(10);

/// Runs `f`, and logs `entry` as still open if it takes long: seen while it lasts, not only
/// once it ends.
pub(crate) async fn watched<F: Future>(ctx: &ProxyCtx, entry: &NetEntry, f: F) -> F::Output {
    tokio::pin!(f);
    match tokio::time::timeout(LONG_LIVED, &mut f).await {
        Ok(r) => r,
        Err(_) => {
            let mut open = entry.clone();
            open.reason = "allowed, still open".into();
            (ctx.log)(open);
            f.await
        }
    }
}

/// Counts what is written, also when a copy ends in an error.
pub(crate) struct Counted<'a, S: ?Sized> {
    inner: &'a mut S,
    pub(crate) written: u64,
}

impl<'a, S: ?Sized> Counted<'a, S> {
    pub(crate) fn new(inner: &'a mut S) -> Self {
        Counted { inner, written: 0 }
    }
}

impl<S: AsyncRead + Unpin + ?Sized> AsyncRead for Counted<'_, S> {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        std::pin::Pin::new(&mut *self.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin + ?Sized> AsyncWrite for Counted<'_, S> {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<io::Result<usize>> {
        let r = std::pin::Pin::new(&mut *self.inner).poll_write(cx, buf);
        if let std::task::Poll::Ready(Ok(n)) = &r {
            self.written += *n as u64;
        }
        r
    }
    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        std::pin::Pin::new(&mut *self.inner).poll_flush(cx)
    }
    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        std::pin::Pin::new(&mut *self.inner).poll_shutdown(cx)
    }
}

#[derive(Default)]
struct Tunnel {
    up: u64,
    down: u64,
    refused: Option<String>,
}

/// Copies both ways, after a look at the name in a TLS greeting.
async fn tunnel<S>(
    guest: &mut S,
    up: &mut Box<dyn Upstream>,
    first: Vec<u8>,
    ctx: &ProxyCtx,
    host: &str,
    port: u16,
) -> Tunnel
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let (mut guest, mut up) = (Counted::new(guest), Counted::new(up));
    let refused = pass(&mut guest, &mut up, first, ctx, host, port)
        .await
        .err();
    Tunnel {
        up: up.written,
        down: guest.written,
        refused,
    }
}

/// `Err` says why the connection is refused. Unless every name is allowed anyway, the name in a
/// TLS greeting must be the one the policy allowed (no domain fronting). A site pocket has to
/// look into is never reached under another name or by its address.
async fn pass<G, U>(
    guest: &mut G,
    up: &mut U,
    mut first: Vec<u8>,
    ctx: &ProxyCtx,
    host: &str,
    port: u16,
) -> Result<(), String>
where
    G: AsyncRead + AsyncWrite + Unpin,
    U: AsyncRead + AsyncWrite + Unpin,
{
    let mut from_guest = vec![0u8; 16 * 1024 + 5];
    let mut from_server = vec![0u8; 16 * 1024];
    let mut silent = true;
    // Either side may speak first: ssh, mail and database servers greet their clients.
    while first.is_empty() {
        let next = async {
            tokio::select! {
                r = guest.read(&mut from_guest) => (true, r.unwrap_or(0)),
                r = up.read(&mut from_server) => (false, r.unwrap_or(0)),
            }
        };
        let (by_guest, n) = if silent {
            match tokio::time::timeout(SILENT, next).await {
                Ok(r) => r,
                Err(_) => return Ok(()),
            }
        } else {
            next.await
        };
        if n == 0 && by_guest {
            // The client may only be done sending: pass on what the server still says.
            let _ = up.shutdown().await;
            let mut wait = ANSWER_WAIT;
            while let Ok(Ok(n @ 1..)) = tokio::time::timeout(wait, up.read(&mut from_server)).await
            {
                wait = SILENT;
                if guest.write_all(&from_server[..n]).await.is_err() {
                    break;
                }
            }
            return Ok(());
        }
        if by_guest {
            first.extend_from_slice(&from_guest[..n]);
        } else if n == 0 || guest.write_all(&from_server[..n]).await.is_err() {
            return Ok(());
        }
        silent = false;
    }

    let restricted = || !ctx.policy.read().unwrap().unrestricted();
    let limit = tokio::time::Instant::now() + HEAD_TIMEOUT;
    let greeting = loop {
        match sni::greeting(&first) {
            Greeting::Partial => {}
            g => break g,
        }
        match tokio::time::timeout_at(limit, guest.read(&mut from_guest)).await {
            Ok(Ok(n @ 1..)) => first.extend_from_slice(&from_guest[..n]),
            _ => break Greeting::Partial,
        }
    };
    match greeting {
        Greeting::Hello(Some(name)) => {
            let name = normalize_host(&name);
            let looked_into = || {
                ctx.mitm
                    .as_ref()
                    .is_some_and(|m| m.hooks.intercepts(&name, port))
            };
            if name != host && (restricted() || looked_into()) {
                return Err(format!(
                    "TLS SNI {name} does not match CONNECT target {host}"
                ));
            }
        }
        Greeting::Partial | Greeting::Malformed if restricted() => {
            return Err("the TLS greeting is not complete, so its SNI cannot be checked".into());
        }
        _ => {}
    }
    if up.write_all(&first).await.is_ok() {
        let _ = tokio::io::copy_bidirectional(guest, up).await;
    }
    Ok(())
}

/// The kinds of transparent connections, as the log names them.
pub const DIRECT: &str = "direct";
pub const FROM_CONTAINER: &str = "container";

/// Transparent mode: a TCP stream the guest redirected to `host:port` (a name its DNS shim
/// handed out an address for, or an IP literal). It takes exactly the CONNECT path —
/// policy, resolution and always-denied ranges, SNI check, interception, logging — with
/// the proxy's HTTP replies swallowed, since the client never spoke to a proxy.
///
/// From a container the same rules hold, but next to nothing is intercepted: it would not trust
/// the certificate. So it is not given logins either.
pub async fn serve_direct<S>(
    guest: S,
    ctx: Arc<ProxyCtx>,
    host: &str,
    port: u16,
    from: &'static str,
) where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let host = normalize_host(host);
    let target = match host.parse::<IpAddr>() {
        Ok(IpAddr::V6(_)) => format!("[{host}]:{port}"),
        _ => format!("{host}:{port}"),
    };
    let head = Head {
        method: "CONNECT".into(),
        target,
        version: "HTTP/1.1".into(),
        headers: vec![],
        rest: vec![],
    };
    let mut g = Quiet::new(guest);
    if let Some(o) = connect(&mut g, head, &ctx, from).await {
        (ctx.log)(o.entry);
    }
}

/// Transparent-mode DNS: the name must be allowed, resolve, and not only to always-denied
/// addresses. Every query is logged.
pub async fn dns_check(ctx: &ProxyCtx, name: &str) -> Result<(), String> {
    let name = normalize_host(name);
    let mut o = Outcome::new(&ctx.pocket, "dns", &name, 53);
    o.entry.method = Some("A".into());
    let r = async {
        let decision = ctx.policy.read().unwrap().decide_name(&name);
        if let Err(why) = decision {
            ctx.blocked(&name, 443, &why);
            return Err(why);
        }
        let addrs = tokio::time::timeout(CONNECT_TIMEOUT, ctx.resolver.resolve(&name))
            .await
            .map_err(|_| format!("resolving {name} timed out"))?
            .map_err(|e| format!("cannot resolve {name}: {e}"))?;
        o.entry.ip = addrs.first().map(|a| a.to_string());
        if !addrs.is_empty() && addrs.iter().all(|a| ctx.forbidden(*a).is_some()) {
            return Err(format!("{name} resolves only to always-denied addresses"));
        }
        let denied = |a: &IpAddr| ctx.policy.read().unwrap().denied_ip(*a, None);
        if let Some(why) = addrs.iter().find_map(denied) {
            return Err(format!("{name}: {why}"));
        }
        if addrs.is_empty() {
            return Err(format!("{name} has no addresses"));
        }
        Ok(())
    }
    .await;
    match &r {
        Ok(()) => {
            o.entry.verdict = Verdict::Allowed;
            o.entry.reason = "allowed".into();
        }
        Err(why) => o.entry.reason = why.clone(),
    }
    (ctx.log)(o.entry);
    r
}

/// Writes through to the guest except the proxy's HTTP reply head; a non-200 reply (a
/// refusal) closes the stream without sending anything.
struct Quiet<S> {
    inner: S,
    head: Vec<u8>,
    state: u8, // 0 = in reply head, 1 = passing through, 2 = refused
}

impl<S> Quiet<S> {
    fn new(inner: S) -> Quiet<S> {
        Quiet {
            inner,
            head: vec![],
            state: 0,
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for Quiet<S> {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        if self.state == 2 {
            return std::task::Poll::Ready(Ok(()));
        }
        std::pin::Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Quiet<S> {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<io::Result<usize>> {
        use std::task::Poll;
        match self.state {
            1 => std::pin::Pin::new(&mut self.inner).poll_write(cx, buf),
            2 => Poll::Ready(Ok(buf.len())),
            _ => {
                let before = self.head.len();
                self.head.extend_from_slice(buf);
                let Some(end) = self.head.windows(4).position(|w| w == b"\r\n\r\n") else {
                    if self.head.len() > 8192 {
                        self.state = 2;
                    }
                    return Poll::Ready(Ok(buf.len()));
                };
                self.state = if self.head.starts_with(b"HTTP/1.1 200") {
                    1
                } else {
                    2
                };
                // Report only the head bytes as written; the caller resends the rest.
                let used = (end + 4).saturating_sub(before).min(buf.len());
                self.head.clear();
                Poll::Ready(Ok(used.max(1).min(buf.len())))
            }
        }
    }
    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

pub(crate) const HOP_BY_HOP: &[&str] = &[
    "connection",
    "proxy-connection",
    "keep-alive",
    "proxy-authorization",
    "proxy-authenticate",
    "upgrade",
    "te",
    "expect",
];
pub(crate) const IDLE: Duration = Duration::from_secs(60);
const MAX_LINE: usize = 8 * 1024;

pub(crate) fn bad_data(msg: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg)
}

/// A reader with bytes already pulled off the socket in front of it.
pub(crate) struct Src<'a, R> {
    pub(crate) r: &'a mut R,
    pub(crate) buf: Vec<u8>,
}

impl<R: AsyncRead + Unpin> Src<'_, R> {
    pub(crate) async fn fill(&mut self) -> io::Result<bool> {
        let mut chunk = [0u8; 16 * 1024];
        let n = self.r.read(&mut chunk).await?;
        self.buf.extend_from_slice(&chunk[..n]);
        Ok(n > 0)
    }

    pub(crate) async fn line(&mut self) -> io::Result<Vec<u8>> {
        loop {
            if let Some(i) = self.buf.windows(2).position(|w| w == b"\r\n") {
                if i > MAX_LINE || self.buf[..i].iter().any(|b| matches!(b, b'\n' | b'\r')) {
                    return Err(bad_data("invalid line ending or length"));
                }
                let l = self.buf[..i + 2].to_vec();
                self.buf.drain(..i + 2);
                return Ok(l);
            }
            if self.buf.len() > MAX_LINE {
                return Err(bad_data("line too long"));
            }
            if !self.fill().await? {
                return Err(io::ErrorKind::UnexpectedEof.into());
            }
        }
    }

    /// What there is, at most `n` bytes, and at least one.
    pub(crate) async fn part(&mut self, n: u64) -> io::Result<Vec<u8>> {
        if self.buf.is_empty() && !self.fill().await? {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        let k = n.min(self.buf.len() as u64) as usize;
        Ok(self.buf.drain(..k).collect())
    }

    pub(crate) async fn copy_n<W: AsyncWrite + Unpin>(
        &mut self,
        mut n: u64,
        w: &mut W,
    ) -> io::Result<u64> {
        let total = n;
        while n > 0 {
            if self.buf.is_empty() && !self.fill().await? {
                return Err(io::ErrorKind::UnexpectedEof.into());
            }
            let k = (n as usize).min(self.buf.len());
            w.write_all(&self.buf[..k]).await?;
            self.buf.drain(..k);
            n -= k as u64;
        }
        Ok(total)
    }

    pub(crate) async fn copy_chunked<W: AsyncWrite + Unpin>(
        &mut self,
        w: &mut W,
    ) -> io::Result<u64> {
        let mut total = 0;
        loop {
            let l = self.line().await?;
            let size = chunk_size(&l)?;
            if size > u64::MAX - 2 - total - l.len() as u64 {
                return Err(bad_data("chunk too large"));
            }
            w.write_all(&l).await?;
            total += l.len() as u64;
            if size == 0 {
                loop {
                    let t = self.line().await?;
                    w.write_all(&t).await?;
                    total += t.len() as u64;
                    if t == b"\r\n" {
                        return Ok(total);
                    }
                }
            }
            total += self.copy_n(size, w).await?;
            if self.line().await? != b"\r\n" {
                return Err(bad_data("missing chunk terminator"));
            }
            w.write_all(b"\r\n").await?;
            total += 2;
        }
    }

    pub(crate) async fn copy_to_end<W: AsyncWrite + Unpin>(
        &mut self,
        w: &mut W,
    ) -> io::Result<u64> {
        let mut total = self.buf.len() as u64;
        w.write_all(&self.buf).await?;
        self.buf.clear();
        total += tokio::io::copy(self.r, w).await?;
        Ok(total)
    }
}

#[derive(Debug, PartialEq)]
pub(crate) enum Framing {
    Empty,
    Length(u64),
    Chunked,
    UntilClose,
}

pub(crate) fn header<'a>(h: &'a [(String, String)], name: &str) -> Option<&'a str> {
    h.iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.as_str())
}

pub(crate) fn has_token(h: &[(String, String)], name: &str, token: &str) -> bool {
    h.iter()
        .filter(|(k, _)| k.eq_ignore_ascii_case(name))
        .any(|(_, v)| v.split(',').any(|t| t.trim().eq_ignore_ascii_case(token)))
}

pub(crate) fn chunk_size(line: &[u8]) -> io::Result<u64> {
    let bad = || bad_data("invalid chunk size");
    let l = line.strip_suffix(b"\r\n").ok_or_else(bad)?;
    let digits = l.split(|b| *b == b';').next().ok_or_else(bad)?;
    if !digits.iter().all(u8::is_ascii_hexdigit) || l.iter().any(u8::is_ascii_control) {
        return Err(bad());
    }
    let size = u64::from_str_radix(std::str::from_utf8(digits).map_err(|_| bad())?, 16)
        .map_err(|_| bad())?;
    size.checked_add(2).ok_or_else(bad)?;
    Ok(size)
}

pub(crate) fn body_framing(h: &[(String, String)], request: bool) -> io::Result<Framing> {
    let mut encodings = h
        .iter()
        .filter(|(k, _)| k.eq_ignore_ascii_case("transfer-encoding"));
    if let Some((_, encoding)) = encodings.next() {
        if encodings.next().is_some()
            || !encoding.eq_ignore_ascii_case("chunked")
            || header(h, "content-length").is_some()
        {
            return Err(bad_data("ambiguous or unsupported transfer encoding"));
        }
        return Ok(Framing::Chunked);
    }
    let lens: Vec<&str> = h
        .iter()
        .filter(|(k, _)| k.eq_ignore_ascii_case("content-length"))
        .map(|(_, v)| v.as_str())
        .collect();
    match lens.as_slice() {
        [] if request => Ok(Framing::Empty),
        [] => Ok(Framing::UntilClose),
        [l] if l.bytes().all(|b| b.is_ascii_digit()) => l
            .parse()
            .map(Framing::Length)
            .map_err(|_| bad_data("bad content-length")),
        _ => Err(bad_data("several content-length headers")),
    }
}

pub(crate) struct RespHead {
    pub(crate) raw: Vec<u8>,
    pub(crate) status: u16,
    pub(crate) headers: Vec<(String, String)>,
}

pub(crate) async fn read_resp_head<R: AsyncRead + Unpin>(
    src: &mut Src<'_, R>,
) -> io::Result<RespHead> {
    let mut raw = vec![];
    loop {
        let l = src.line().await?;
        raw.extend_from_slice(&l);
        if l == b"\r\n" {
            break;
        }
        if raw.len() > MAX_HEAD {
            return Err(bad_data("response head too large"));
        }
    }
    let text = String::from_utf8_lossy(&raw);
    let mut lines = text.split("\r\n");
    let status = lines
        .next()
        .and_then(|l| l.split(' ').nth(1))
        .and_then(|c| c.parse().ok())
        .ok_or_else(|| bad_data("bad status line"))?;
    let headers = lines
        .filter_map(|l| l.split_once(':'))
        .map(|(k, v)| (k.trim().to_string(), v.trim().to_string()))
        .collect();
    Ok(RespHead {
        raw,
        status,
        headers,
    })
}

pub(crate) const BROKEN_OFF: &str = "allowed, broken off while sending";

/// Passes raw bytes both ways after a protocol switch, adding to the counts of `o`.
pub(crate) async fn splice<G, U>(ctx: &ProxyCtx, o: &mut Outcome, guest: &mut G, up: &mut U)
where
    G: AsyncRead + AsyncWrite + Unpin,
    U: AsyncRead + AsyncWrite + Unpin,
{
    let (mut guest, mut up) = (Counted::new(guest), Counted::new(up));
    let copy = tokio::io::copy_bidirectional(&mut guest, &mut up);
    let _ = watched(ctx, &o.entry, copy).await;
    o.entry.bytes_up += up.written;
    o.entry.bytes_down += guest.written;
}

/// Copies a response body, adding to `down` what arrived, also of one that broke off.
pub(crate) async fn answer_body<R, G>(
    ctx: &ProxyCtx,
    o: &Outcome,
    from: &mut Src<'_, R>,
    framing: io::Result<Framing>,
    guest: &mut G,
    down: &mut u64,
) -> io::Result<()>
where
    R: AsyncRead + Unpin,
    G: AsyncWrite + Unpin,
{
    let mut to = Counted::new(guest);
    let r = watched(ctx, &o.entry, async {
        match framing? {
            Framing::Empty => Ok(0),
            Framing::Length(n) => from.copy_n(n, &mut to).await,
            Framing::Chunked => from.copy_chunked(&mut to).await,
            Framing::UntilClose => from.copy_to_end(&mut to).await,
        }
    })
    .await;
    *down += to.written;
    r.map(|_| ())
}

struct UpstreamConn {
    host: String,
    port: u16,
    io: Box<dyn Upstream>,
    buf: Vec<u8>,
}

/// Plain-HTTP proxying with keep-alive: every request on the guest connection is checked
/// and logged on its own; upstream connections are reused while the target stays the same.
async fn plain<S>(guest: &mut S, first: Head, ctx: &ProxyCtx) -> Option<Outcome>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut next = Some(first);
    let mut up: Option<UpstreamConn> = None;
    let mut leftover = Vec::new();
    loop {
        let head = match next.take() {
            Some(h) => h,
            None => {
                match tokio::time::timeout(
                    IDLE,
                    read_head_with(guest, std::mem::take(&mut leftover)),
                )
                .await
                {
                    Ok(Ok(Some(h))) => h,
                    _ => return None,
                }
            }
        };
        let (o, keep) = one_request(guest, head, ctx, &mut up, &mut leftover).await;
        if let Some(o) = o {
            (ctx.log)(o.entry);
        }
        if !keep {
            return None;
        }
    }
}

/// Returns the log entry and whether the guest connection stays open.
async fn one_request<S>(
    guest: &mut S,
    head: Head,
    ctx: &ProxyCtx,
    up: &mut Option<UpstreamConn>,
    leftover: &mut Vec<u8>,
) -> (Option<Outcome>, bool)
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let Some(rest) = head.target.strip_prefix("http://") else {
        let why = if head.target.starts_with("https://") {
            "pocket proxy: this client sent an https:// URL without CONNECT; use curl or GNU wget\n"
        } else {
            "pocket proxy: only CONNECT and absolute http:// requests are proxied\n"
        };
        respond(guest, 400, "Bad Request", why).await;
        return (None, false);
    };
    let (authority, path) = match rest.find(['/', '?']) {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/"),
    };
    let path = if path.starts_with('?') {
        format!("/{path}")
    } else {
        path.to_string()
    };
    if authority.contains('@') {
        respond(
            guest,
            400,
            "Bad Request",
            "pocket proxy: credentials in URLs are not proxied\n",
        )
        .await;
        return (None, false);
    }
    let Some((host, port)) = split_authority(authority, Some(80)) else {
        respond(
            guest,
            400,
            "Bad Request",
            "pocket proxy: bad request target\n",
        )
        .await;
        return (None, false);
    };
    let mut o = Outcome::new(&ctx.pocket, "http", &host, port);
    o.entry.method = Some(head.method.clone());
    o.entry.path = Some(path.chars().take(512).collect());
    let deny = |o: &mut Outcome, why: String| {
        o.entry.reason = why;
    };
    // A Host header naming something else would let an allowed target route elsewhere.
    if let Some(h) = header(&head.headers, "host") {
        let matches = split_authority(h, Some(80)).is_some_and(|(hh, hp)| hh == host && hp == port);
        if !matches {
            deny(
                &mut o,
                format!("Host header {h:?} does not match request target {host}:{port}"),
            );
            respond(
                guest,
                403,
                "Forbidden",
                &format!("blocked by pocket: {}\n", o.entry.reason),
            )
            .await;
            return (Some(o), false);
        }
    }
    let req_body = match body_framing(&head.headers, true) {
        Ok(f) => f,
        Err(e) => {
            respond(guest, 400, "Bad Request", &format!("pocket proxy: {e}\n")).await;
            return (None, false);
        }
    };
    let decision = ctx.policy.read().unwrap().decide(&host, port);
    if let Err(why) = decision {
        ctx.blocked(&host, port, &why);
        deny(&mut o, why.clone());
        respond(
            guest,
            403,
            "Forbidden",
            &format!("blocked by pocket: {why}\n"),
        )
        .await;
        return (Some(o), false);
    }
    if up
        .as_ref()
        .is_some_and(|u| u.host != host || u.port != port)
    {
        *up = None;
    }
    if up.is_none() {
        match connect_checked(ctx, &host, port, &mut o).await {
            Ok(io) => {
                *up = Some(UpstreamConn {
                    host: host.clone(),
                    port,
                    io,
                    buf: vec![],
                })
            }
            Err(why) => {
                let code = if crate::policy::is_final(&why) {
                    403
                } else {
                    502
                };
                deny(&mut o, why.clone());
                respond(
                    guest,
                    code,
                    "Blocked",
                    &format!("blocked by pocket: {why}\n"),
                )
                .await;
                return (Some(o), false);
            }
        }
    }
    o.entry.verdict = Verdict::Allowed;
    o.entry.reason = "allowed".into();
    let u = up.as_mut().unwrap();
    let upgrade = header(&head.headers, "upgrade").map(String::from);
    let client_close = has_token(&head.headers, "connection", "close")
        || (head.version == "HTTP/1.0" && !has_token(&head.headers, "connection", "keep-alive"));
    let is_head = head.method == "HEAD";
    let mut req = format!("{} {path} HTTP/1.1\r\n", head.method);
    let mut has_host = false;
    for (k, v) in &head.headers {
        let lk = k.to_ascii_lowercase();
        if HOP_BY_HOP.contains(&lk.as_str()) {
            continue;
        }
        has_host |= lk == "host";
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    if !has_host {
        req.push_str(&format!("Host: {authority}\r\n"));
    }
    match &upgrade {
        Some(proto) => req.push_str(&format!("Connection: Upgrade\r\nUpgrade: {proto}\r\n\r\n")),
        None if client_close => req.push_str("Connection: close\r\n\r\n"),
        None => req.push_str("\r\n"),
    }
    if has_token(&head.headers, "expect", "100-continue")
        && guest
            .write_all(b"HTTP/1.1 100 Continue\r\n\r\n")
            .await
            .is_err()
    {
        o.entry.reason = BROKEN_OFF.into();
        return (Some(o), false);
    }
    let mut gsrc = Src {
        r: &mut *guest,
        buf: head.rest,
    };
    let mut to = Counted::new(&mut u.io);
    let sent = watched(ctx, &o.entry, async {
        to.write_all(req.as_bytes()).await?;
        match req_body {
            Framing::Length(n) => gsrc.copy_n(n, &mut to).await,
            Framing::Chunked => gsrc.copy_chunked(&mut to).await,
            _ => Ok(0),
        }
    })
    .await;
    o.entry.bytes_up = to.written;
    *leftover = std::mem::take(&mut gsrc.buf);
    if sent.is_err() {
        o.entry.reason = BROKEN_OFF.into();
        *up = None;
        return (Some(o), false);
    }
    let mut usrc = Src {
        r: &mut u.io,
        buf: std::mem::take(&mut u.buf),
    };
    let resp = watched(ctx, &o.entry, async {
        loop {
            match tokio::time::timeout(IDLE, read_resp_head(&mut usrc)).await {
                Ok(Ok(r)) if (100..200).contains(&r.status) && r.status != 101 => continue,
                Ok(Ok(r)) => break Some(r),
                _ => break None,
            }
        }
    })
    .await;
    let Some(resp) = resp else {
        o.entry.reason = "upstream closed without a response".into();
        respond(guest, 502, "Bad Gateway", "pocket proxy: upstream closed\n").await;
        *up = None;
        return (Some(o), false);
    };
    o.entry.status = Some(resp.status);
    if guest.write_all(&resp.raw).await.is_err() {
        *up = None;
        return (Some(o), false);
    }
    let mut down = resp.raw.len() as u64;
    if resp.status == 101 && upgrade.is_some() {
        // Protocol switch (e.g. WebSocket): splice raw bytes until either side closes.
        let pending = std::mem::take(&mut usrc.buf);
        let _ = guest.write_all(&pending).await;
        let mut io = up.take().unwrap().io;
        if !leftover.is_empty() {
            let _ = io.write_all(leftover).await;
        }
        splice(ctx, &mut o, guest, &mut io).await;
        o.entry.bytes_down += down + pending.len() as u64;
        return (Some(o), false);
    }
    let framing = if is_head || resp.status == 204 || resp.status == 304 {
        Ok(Framing::Empty)
    } else {
        body_framing(&resp.headers, false)
    };
    let until_close = matches!(framing, Ok(Framing::UntilClose));
    // A body that ends at close: this connection cannot carry another response.
    let copied = answer_body(ctx, &o, &mut usrc, framing, guest, &mut down).await;
    u.buf = std::mem::take(&mut usrc.buf);
    o.entry.bytes_down = down;
    if copied.is_err() {
        *up = None;
        return (Some(o), false);
    }
    let upstream_close = until_close || has_token(&resp.headers, "connection", "close");
    if upstream_close {
        *up = None;
    }
    let _ = guest.flush().await;
    (Some(o), !(client_close || until_close))
}

#[cfg(test)]
mod quiet_tests {
    use super::Quiet;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[tokio::test]
    async fn swallows_the_reply_head_and_refusals() {
        let (a, mut b) = tokio::io::duplex(4096);
        let mut q = Quiet::new(a);
        q.write_all(b"HTTP/1.1 200 Connection established\r\n\r\nTLS-bytes")
            .await
            .unwrap();
        q.write_all(b" more").await.unwrap();
        drop(q);
        let mut got = vec![];
        b.read_to_end(&mut got).await.unwrap();
        assert_eq!(got, b"TLS-bytes more");

        let (a, mut b) = tokio::io::duplex(4096);
        let mut q = Quiet::new(a);
        q.write_all(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 9\r\n\r\nblocked!\n")
            .await
            .unwrap();
        drop(q);
        let mut got = vec![];
        b.read_to_end(&mut got).await.unwrap();
        assert!(got.is_empty(), "{got:?}");
    }

    #[test]
    fn names_for_dns() {
        let mut p = crate::policy::Policy::profile("strict").unwrap();
        assert!(p.decide_name("api.anthropic.com").is_ok());
        assert!(p.decide_name("evil.example").is_err());
        p.allow
            .push(crate::policy::Rule::parse("db.internal.test:5432").unwrap());
        assert!(
            p.decide_name("db.internal.test").is_ok(),
            "any port counts for DNS"
        );
        p.deny
            .push(crate::policy::Rule::parse("api.anthropic.com").unwrap());
        assert!(p.decide_name("api.anthropic.com").is_err());
    }
}

#[cfg(test)]
mod lookups {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;

    #[tokio::test(start_paused = true)]
    async fn one_lost_packet_does_not_make_a_lookup_slow() {
        let ms = Duration::from_millis;
        // How long each try takes, and whether it finds something.
        let run = |tries: &'static [(u64, bool)]| async move {
            let n = Arc::new(AtomicUsize::new(0));
            let began = tokio::time::Instant::now();
            let r = hedged(ms(1200), || {
                let (wait, ok) = tries[n.fetch_add(1, Ordering::SeqCst)];
                async move {
                    tokio::time::sleep(ms(wait)).await;
                    if ok {
                        Ok(wait)
                    } else {
                        Err(io::Error::other("no such name"))
                    }
                }
            });
            (
                r.await.ok(),
                began.elapsed().as_millis() / 10 * 10,
                n.load(Ordering::SeqCst),
            )
        };
        assert_eq!(run(&[(50, true)]).await, (Some(50), 50, 1));
        assert_eq!(run(&[(50, false)]).await, (None, 50, 1));
        assert_eq!(run(&[(5000, true), (50, true)]).await, (Some(50), 1250, 2));
        assert_eq!(
            run(&[(1300, false), (400, true)]).await,
            (Some(400), 1600, 2)
        );
        let slow = &[(5000, true), (5000, true), (5000, true)];
        assert_eq!(run(slow).await, (Some(5000), 5000, 3));
    }
}

#[cfg(test)]
mod connecting {
    use super::*;

    /// By the last number of the address: how long until it answers, 0 for "refused at once".
    struct Net(Mutex<Vec<u8>>, Mutex<Vec<u64>>);

    impl Connector for Net {
        fn connect(&self, addr: SocketAddr) -> ConnectFut<'_> {
            let IpAddr::V4(ip) = addr.ip() else {
                unreachable!()
            };
            self.0.lock().unwrap().push(ip.octets()[3]);
            let wait = self.1.lock().unwrap().remove(0);
            Box::pin(async move {
                tokio::time::sleep(Duration::from_millis(wait)).await;
                if wait == 0 {
                    return Err(io::Error::other("refused"));
                }
                Ok(Box::new(tokio::io::duplex(1).0) as Box<dyn Upstream>)
            })
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_silent_address_does_not_hold_up_a_connection() {
        let run = async |addrs: &[u8], waits: &[u64]| {
            let net = Arc::new(Net(Default::default(), Mutex::new(waits.to_vec())));
            let addrs: Vec<IpAddr> = addrs
                .iter()
                .map(|n| IpAddr::from([192, 0, 2, *n]))
                .collect();
            let began = tokio::time::Instant::now();
            let c: Arc<dyn Connector> = net.clone();
            let (ip, r) = first_to_answer(&c, &addrs, 80).await;
            let IpAddr::V4(ip) = ip else { unreachable!() };
            let tried = net.0.lock().unwrap().clone();
            let took = began.elapsed().as_millis() as u64 / 10 * 10;
            (ip.octets()[3], r.map(drop), took, tried)
        };
        assert_eq!(run(&[1, 2], &[50]).await, (1, Ok(()), 50, vec![1]));
        let refused = Err("refused".to_string());
        assert_eq!(run(&[1], &[0]).await, (1, refused.clone(), 0, vec![1]));
        assert_eq!(run(&[1, 2], &[0, 0]).await, (2, refused, 0, vec![1, 2]));
        assert_eq!(run(&[1, 2], &[0, 30]).await, (2, Ok(()), 30, vec![1, 2]));
        // Silent: the next one is asked meanwhile, and the same one again if it is the only one.
        let long = 9000;
        assert_eq!(
            run(&[1, 2], &[long, 50]).await,
            (2, Ok(()), 1250, vec![1, 2])
        );
        assert_eq!(run(&[1], &[long, 50]).await, (1, Ok(()), 1250, vec![1, 1]));
        assert_eq!(
            run(&[1], &[1300, long]).await,
            (1, Ok(()), 1300, vec![1, 1])
        );
        let never = 1 << 40;
        let (_, r, took, tried) = run(&[1], &[never; 4]).await;
        assert_eq!(r, Err("timed out".into()));
        assert!(took < 60_000 && tried.len() == 4, "{took} {tried:?}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn authorities() {
        assert_eq!(
            split_authority("Example.com:443", None),
            Some(("example.com".into(), 443))
        );
        assert_eq!(
            split_authority("[::1]:8080", None),
            Some(("::1".into(), 8080))
        );
        assert_eq!(
            split_authority("a.com", Some(80)),
            Some(("a.com".into(), 80))
        );
        assert_eq!(split_authority("a.com", None), None);
        for bad in [
            "a.com:0",
            "a.com:x",
            "u@a.com:1",
            ":443",
            "[::1]x",
            "a b:1",
            "::1:443",
        ] {
            assert_eq!(split_authority(bad, None), None, "{bad}");
        }
    }
}

#[test]
fn ambiguous_framing_is_rejected() {
    for head in [
        "GET /\nx HTTP/1.1",
        "POST / HTTP/1.1\r\nContent-Length: +4",
        "POST / HTTP/1.1\r\nTransfer-Encoding: chunked, identity",
        "POST / HTTP/1.1\r\nContent-Length: 1\r\nTransfer-Encoding: chunked",
        "POST / HTTP/1.1\r\nContent-Length: 1\r\nContent-Length: 1",
    ] {
        assert!(parse_head(head.as_bytes(), head.len()).is_err(), "{head:?}");
    }
    for l in ["ffffffffffffffff\r\n", "+4\r\n", "1\n0\r\n"] {
        assert!(chunk_size(l.as_bytes()).is_err());
    }
    assert_eq!(chunk_size(b"ab\r\n").unwrap(), 171);
}
