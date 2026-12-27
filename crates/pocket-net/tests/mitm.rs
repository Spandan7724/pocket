//! Selective TLS interception against a local fake HTTPS upstream with its own CA: bound
//! destinations are terminated (pocket-CA leaf, credentials injected, upstream verified);
//! un-bound destinations pass through and the client sees the upstream's real certificate.

use std::net::SocketAddr;
use std::sync::{Arc, Mutex, RwLock};

use pocket_net::ca::Ca;
use pocket_net::mitm::{
    Action, Answer, AnswerFut, AnswerReader, HookFut, LocalResponse, Mitm, MitmHooks, ReqHead,
};
use pocket_net::policy::{Policy, Rule};
use pocket_net::proxy::{ConnectFut, Connector, ProxyCtx, ResolveFut, Resolver, Upstream, serve};
use pocket_proto::rpc::{NetEntry, Verdict};
use rcgen::{BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use rustls::{ClientConfig, RootCertStore};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, duplex};
use tokio::net::TcpListener;
use tokio_rustls::{TlsAcceptor, TlsConnector};

struct Dns;
impl Resolver for Dns {
    fn resolve<'a>(&'a self, _host: &'a str) -> ResolveFut<'a> {
        Box::pin(async { Ok(vec!["93.184.215.14".parse().unwrap()]) })
    }
}

struct Redirect(SocketAddr);
impl Connector for Redirect {
    fn connect(&self, _addr: SocketAddr) -> ConnectFut<'_> {
        let to = self.0;
        Box::pin(async move {
            Ok(Box::new(tokio::net::TcpStream::connect(to).await?) as Box<dyn Upstream>)
        })
    }
}

struct TestCa {
    cert: CertificateDer<'static>,
    issuer: Issuer<'static, KeyPair>,
}

fn test_ca() -> TestCa {
    let mut p = CertificateParams::new(Vec::<String>::new()).unwrap();
    p.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    p.distinguished_name
        .push(rcgen::DnType::CommonName, "fake upstream CA");
    let key = KeyPair::generate().unwrap();
    let cert = p.self_signed(&key).unwrap();
    TestCa {
        cert: cert.der().clone(),
        issuer: Issuer::new(p, key),
    }
}

fn server_config(ca: &TestCa, names: &[&str]) -> Arc<rustls::ServerConfig> {
    let key = KeyPair::generate().unwrap();
    let cert = CertificateParams::new(names.iter().map(|s| s.to_string()).collect::<Vec<_>>())
        .unwrap()
        .signed_by(&key, &ca.issuer)
        .unwrap();
    pocket_net::tls::server_config(
        vec![cert.der().clone(), ca.cert.clone()],
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der())),
    )
    .unwrap()
}

/// Fake HTTPS upstream for every name in `names`: records request heads, never echoes them.
async fn fake_upstream(ca: &TestCa, names: &[&str]) -> (SocketAddr, Arc<Mutex<Vec<String>>>) {
    let cfg = server_config(ca, names);
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    let seen: Arc<Mutex<Vec<String>>> = Default::default();
    let s2 = seen.clone();
    tokio::spawn(async move {
        loop {
            let (tcp, _) = l.accept().await.unwrap();
            let acc = TlsAcceptor::from(cfg.clone());
            let seen = s2.clone();
            tokio::spawn(async move {
                let Ok(mut t) = acc.accept(tcp).await else {
                    return;
                };
                let mut buf = Vec::new();
                let mut chunk = [0u8; 4096];
                loop {
                    let Ok(n) = t.read(&mut chunk).await else {
                        return;
                    };
                    if n == 0 {
                        return;
                    }
                    buf.extend_from_slice(&chunk[..n]);
                    while let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        let head = String::from_utf8_lossy(&buf[..i]).into_owned();
                        let len: usize = head
                            .lines()
                            .find_map(|l| {
                                l.to_ascii_lowercase()
                                    .strip_prefix("content-length:")
                                    .map(|v| v.trim().parse().unwrap())
                            })
                            .unwrap_or(0);
                        while buf.len() < i + 4 + len {
                            let n = t.read(&mut chunk).await.unwrap_or(0);
                            if n == 0 {
                                return;
                            }
                            buf.extend_from_slice(&chunk[..n]);
                        }
                        buf.drain(..i + 4 + len);
                        let thinks = head.contains("X-Silent");
                        seen.lock().unwrap().push(head);
                        if thinks {
                            continue;
                        }
                        let _ = t
                            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 8\r\n\r\nupstream")
                            .await;
                    }
                }
            });
        }
    });
    (addr, seen)
}

struct Hooks;
impl MitmHooks for Hooks {
    fn intercepts(&self, host: &str, _port: u16) -> bool {
        host == "bound.test"
    }
    fn body_needed(&self, _host: &str, req: &ReqHead) -> usize {
        if req.method == "POST" { 64 } else { 0 }
    }
    fn request<'a>(
        &'a self,
        _host: &'a str,
        req: &'a mut ReqHead,
        body: &'a [u8],
        _complete: bool,
    ) -> HookFut<'a> {
        Box::pin(async move {
            if body.windows(4).any(|w| w == b"main") {
                return Action::Respond(LocalResponse {
                    status: 403,
                    content_type: "text/plain".into(),
                    extra_headers: vec![],
                    body: b"guardrail".to_vec(),
                    reason: "push to main".into(),
                    denied: true,
                });
            }
            let mut injected = false;
            for (_, v) in req.headers.iter_mut() {
                if v.contains("PLACEHOLDER") {
                    *v = v.replace("PLACEHOLDER", "REALSECRET");
                    injected = true;
                }
            }
            Action::Forward { injected }
        })
    }
}

struct H {
    ctx: Arc<ProxyCtx>,
    log: Arc<Mutex<Vec<NetEntry>>>,
    seen: Arc<Mutex<Vec<String>>>,
    pocket_ca: CertificateDer<'static>,
    upstream_ca: CertificateDer<'static>,
}

async fn harness() -> H {
    let up_ca = test_ca();
    let (addr, seen) = fake_upstream(&up_ca, &["bound.test", "free.test"]).await;
    harness_at(up_ca, addr, seen, Arc::new(Hooks))
}

fn harness_at(
    up_ca: TestCa,
    addr: SocketAddr,
    seen: Arc<Mutex<Vec<String>>>,
    hooks: Arc<dyn MitmHooks>,
) -> H {
    static N: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
    let dir = std::env::temp_dir().join(format!(
        "pocket-mitm-{}-{}",
        std::process::id(),
        N.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    ));
    let _ = std::fs::remove_dir_all(&dir);
    let ca = Arc::new(Ca::load_or_create(&dir).unwrap());
    let mut roots = RootCertStore::empty();
    roots.add(up_ca.cert.clone()).unwrap();
    let log: Arc<Mutex<Vec<NetEntry>>> = Default::default();
    let l2 = log.clone();
    let mut policy = Policy::profile("offline").unwrap();
    policy.allow.push(Rule::parse("*.test").unwrap());
    let ctx = Arc::new(ProxyCtx {
        pocket: "p".into(),
        policy: RwLock::new(policy),
        resolver: Arc::new(Dns),
        connector: Arc::new(Redirect(addr)),
        log: Box::new(move |e| l2.lock().unwrap().push(e)),
        mitm: Some(Arc::new(Mitm {
            ca: ca.clone(),
            client: pocket_net::tls::client_config(roots),
            hooks,
        })),
        local: None,
        on_block: None,
    });
    H {
        ctx,
        log,
        seen,
        pocket_ca: ca.cert_der().clone(),
        upstream_ca: up_ca.cert,
    }
}

/// CONNECT through the proxy, then TLS trusting only `root`; returns the TLS stream and the
/// certificate chain the client was shown.
async fn tunnel(
    h: &H,
    host: &str,
    root: &CertificateDer<'static>,
) -> Result<
    (
        impl AsyncRead + AsyncWrite + Unpin,
        Vec<CertificateDer<'static>>,
    ),
    String,
> {
    let (mut c, s) = duplex(1 << 16);
    tokio::spawn(serve(s, h.ctx.clone()));
    c.write_all(format!("CONNECT {host}:443 HTTP/1.1\r\nHost: {host}:443\r\n\r\n").as_bytes())
        .await
        .unwrap();
    let mut resp = Vec::new();
    while !resp.ends_with(b"\r\n\r\n") {
        let mut b = [0u8; 1];
        if c.read(&mut b).await.unwrap() == 0 {
            return Err(String::from_utf8_lossy(&resp).into());
        }
        resp.push(b[0]);
    }
    assert!(
        resp.starts_with(b"HTTP/1.1 200"),
        "{}",
        String::from_utf8_lossy(&resp)
    );
    let mut roots = RootCertStore::empty();
    roots.add(root.clone()).unwrap();
    let cfg = ClientConfig::builder_with_provider(pocket_net::tls::provider())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let t = TlsConnector::from(Arc::new(cfg))
        .connect(ServerName::try_from(host.to_string()).unwrap(), c)
        .await
        .map_err(|e| e.to_string())?;
    let chain = t
        .get_ref()
        .1
        .peer_certificates()
        .unwrap_or_default()
        .to_vec();
    Ok((t, chain))
}

async fn get(t: &mut (impl AsyncRead + AsyncWrite + Unpin), req: &str) -> String {
    t.write_all(req.as_bytes()).await.unwrap();
    let mut out = Vec::new();
    let mut chunk = [0u8; 4096];
    while !out.ends_with(b"upstream") && !out.ends_with(b"guardrail") {
        let n = t.read(&mut chunk).await.unwrap();
        assert!(n > 0, "closed after {}", String::from_utf8_lossy(&out));
        out.extend_from_slice(&chunk[..n]);
    }
    String::from_utf8_lossy(&out).into_owned()
}

#[tokio::test]
async fn bound_domain_is_intercepted_and_injected() {
    let h = harness().await;
    let (mut t, chain) = tunnel(&h, "bound.test", &h.pocket_ca).await.unwrap();
    assert_eq!(
        chain.last(),
        Some(&h.pocket_ca),
        "leaf chains to the pocket CA"
    );
    let r = get(&mut t, "GET /v1/messages HTTP/1.1\r\nHost: bound.test\r\nAuthorization: Bearer PLACEHOLDER\r\n\r\n").await;
    assert!(r.starts_with("HTTP/1.1 200"), "{r}");
    // Keep-alive: a second request on the same tunnel.
    let r = get(&mut t, "GET /two HTTP/1.1\r\nHost: bound.test\r\n\r\n").await;
    assert!(r.starts_with("HTTP/1.1 200"), "{r}");
    let r = get(&mut t, "POST /git-receive-pack HTTP/1.1\r\nHost: bound.test\r\nContent-Length: 22\r\n\r\nupdate refs/heads/main").await;
    assert!(r.contains("guardrail") && r.contains("403"), "{r}");
    let seen = h.seen.lock().unwrap().clone();
    assert_eq!(seen.len(), 2, "{seen:?}");
    assert!(
        seen[0].contains("Authorization: Bearer REALSECRET"),
        "{}",
        seen[0]
    );
    assert!(!seen.iter().any(|s| s.contains("PLACEHOLDER")));
    drop(t);
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    let log = h.log.lock().unwrap().clone();
    let first = log
        .iter()
        .find(|e| e.path.as_deref() == Some("/v1/messages"))
        .unwrap();
    assert!(first.injected && first.kind == "https" && first.status == Some(200));
    let blocked = log.iter().find(|e| e.verdict == Verdict::Denied).unwrap();
    assert_eq!(blocked.reason, "push to main");
}

#[tokio::test]
async fn flushes_the_last_bytes_of_an_intercepted_upload_before_waiting_for_headers() {
    struct Buffered(Arc<dyn Connector>);
    impl Connector for Buffered {
        fn connect(&self, addr: SocketAddr) -> ConnectFut<'_> {
            Box::pin(async move {
                let stream = self.0.connect(addr).await?;
                Ok(Box::new(tokio::io::BufWriter::new(stream)) as Box<dyn Upstream>)
            })
        }
    }

    let mut h = harness().await;
    let ctx = Arc::get_mut(&mut h.ctx).unwrap();
    ctx.connector = Arc::new(Buffered(ctx.connector.clone()));
    let (mut t, _) = tunnel(&h, "bound.test", &h.pocket_ca).await.unwrap();
    let body = "x".repeat(128 * 1024 + 17);
    let req = format!(
        "POST /chat/completions HTTP/1.1\r\nHost: bound.test\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    );
    let response = tokio::time::timeout(std::time::Duration::from_secs(3), get(&mut t, &req))
        .await
        .expect("upstream did not receive the complete body");
    assert!(response.starts_with("HTTP/1.1 200"), "{response}");
}

/// A model can think for minutes before its first word.
#[tokio::test]
async fn a_request_is_logged_while_the_server_is_silent() {
    let h = harness().await;
    let (mut t, _) = tunnel(&h, "bound.test", &h.pocket_ca).await.unwrap();
    t.write_all(b"GET /think HTTP/1.1\r\nHost: bound.test\r\nX-Silent: 1\r\n\r\n")
        .await
        .unwrap();
    while h.seen.lock().unwrap().is_empty() {
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    }
    tokio::time::pause();
    tokio::time::sleep(std::time::Duration::from_secs(15)).await;
    let log = h.log.lock().unwrap().clone();
    let of = |e: &&NetEntry| e.path.as_deref() == Some("/think");
    let e = log.iter().find(of).unwrap_or_else(|| panic!("{log:?}"));
    assert!(e.reason.contains("still open"), "{}", e.reason);
    tokio::time::advance(std::time::Duration::from_secs(300)).await;
    tokio::time::resume();
    let response = until(&mut t, b"upstream response timed out\n").await;
    assert!(response.starts_with("HTTP/1.1 504"), "{response}");
}

#[tokio::test]
async fn bound_domain_rejects_wrong_host_header() {
    let h = harness().await;
    let (mut t, _) = tunnel(&h, "bound.test", &h.pocket_ca).await.unwrap();
    t.write_all(b"GET / HTTP/1.1\r\nHost: free.test\r\n\r\n")
        .await
        .unwrap();
    let mut out = String::new();
    let _ = t.read_to_string(&mut out).await;
    assert!(out.starts_with("HTTP/1.1 403"), "{out}");
    assert!(h.seen.lock().unwrap().is_empty());
}

#[tokio::test]
async fn unbound_domain_sees_the_real_certificate() {
    let h = harness().await;
    let (mut t, chain) = tunnel(&h, "free.test", &h.upstream_ca).await.unwrap();
    assert!(chain.iter().all(|c| c != &h.pocket_ca));
    let r = get(
        &mut t,
        "GET / HTTP/1.1\r\nHost: free.test\r\nAuthorization: Bearer PLACEHOLDER\r\n\r\n",
    )
    .await;
    assert!(r.starts_with("HTTP/1.1 200"));
    assert!(
        h.seen.lock().unwrap()[0].contains("PLACEHOLDER"),
        "pass-through is untouched"
    );
    // A client trusting only the pocket CA cannot talk to an un-bound domain.
    assert!(tunnel(&h, "free.test", &h.pocket_ca).await.is_err());
}

/// With the open web any address may be reached, but not a site pocket looks into.
#[tokio::test]
async fn a_bound_domain_cannot_be_reached_around_the_interception() {
    let h = harness().await;
    *h.ctx.policy.write().unwrap() = Policy::profile("open").unwrap();
    for (host, name, passes) in [
        ("93.184.215.14", "bound.test", false),
        ("free.test", "bound.test", false),
        ("93.184.215.14", "free.test", true),
    ] {
        let (mut client, server) = duplex(1 << 16);
        let task = tokio::spawn(serve(server, h.ctx.clone()));
        client
            .write_all(format!("CONNECT {host}:443 HTTP/1.1\r\n\r\n").as_bytes())
            .await
            .unwrap();
        let mut b = [0u8; 256];
        let n = client.read(&mut b).await.unwrap();
        assert!(b[..n].starts_with(b"HTTP/1.1 200"));
        let mut roots = RootCertStore::empty();
        roots.add(h.upstream_ca.clone()).unwrap();
        let tls = TlsConnector::from(pocket_net::tls::client_config(roots))
            .connect(ServerName::try_from(name).unwrap(), client)
            .await;
        assert_eq!(tls.is_ok(), passes, "{name} at {host}");
        drop(tls);
        task.await.unwrap();
        let e = h.log.lock().unwrap().pop().unwrap();
        assert_eq!(e.verdict == Verdict::Allowed, passes, "{}", e.reason);
    }
}

#[tokio::test]
async fn an_intercepted_request_that_breaks_off_is_logged() {
    let h = harness().await;
    let (mut t, _) = tunnel(&h, "bound.test", &h.pocket_ca).await.unwrap();
    t.write_all(b"PUT /up HTTP/1.1\r\nHost: bound.test\r\nContent-Length: 900\r\n\r\nproject")
        .await
        .unwrap();
    let (t2, _) = tunnel(&h, "bound.test", &h.pocket_ca).await.unwrap();
    for mut t in [t, t2] {
        // Closed for sending only, so that the server's side of the handshake can end.
        t.shutdown().await.unwrap();
        let _ = t.read_to_end(&mut vec![]).await;
    }
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    while h.log.lock().unwrap().len() < 2 && std::time::Instant::now() < deadline {
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    let log = h.log.lock().unwrap();
    let mut said: Vec<&str> = log.iter().map(|e| e.reason.as_str()).collect();
    said.sort();
    assert_eq!(
        said,
        ["allowed, broken off while sending", "allowed, no request"]
    );
    assert!(log.iter().any(|e| e.bytes_up > 7));
}

/// Hides REALSECRET in answers, and records their bodies.
struct Hiding(Arc<Mutex<Vec<u8>>>);

impl MitmHooks for Hiding {
    fn intercepts(&self, host: &str, port: u16) -> bool {
        Hooks.intercepts(host, port)
    }
    fn request<'a>(
        &'a self,
        host: &'a str,
        req: &'a mut ReqHead,
        body: &'a [u8],
        complete: bool,
    ) -> HookFut<'a> {
        Hooks.request(host, req, body, complete)
    }
    fn exchange<'a>(
        &'a self,
        host: &'a str,
        req: &'a mut ReqHead,
        body: &'a [u8],
        complete: bool,
    ) -> AnswerFut<'a> {
        Box::pin(async move {
            let replace = vec![(b"REALSECRET".to_vec(), b"PLACEHOLDE".to_vec())];
            let reader: Box<dyn AnswerReader> = Box::new(Records(self.0.clone()));
            let a = self.request(host, req, body, complete).await;
            let reader = Some(reader);
            (a, Answer { replace, reader })
        })
    }
}

struct Records(Arc<Mutex<Vec<u8>>>);

impl AnswerReader for Records {
    fn head(&mut self, status: u16, _: &[(String, String)]) {
        self.0.lock().unwrap().extend(format!("{status}|").bytes());
    }
    fn body(&mut self, data: &[u8]) {
        self.0.lock().unwrap().extend_from_slice(data);
    }
}

type Parts = Vec<Vec<u8>>;

/// An upstream that answers each request with the next list of parts; each part after the
/// first waits for a word from the test.
async fn scripted(
    answers: Vec<Parts>,
) -> (
    H,
    Arc<Mutex<Vec<u8>>>,
    tokio::sync::mpsc::UnboundedSender<()>,
) {
    let ca = test_ca();
    let cfg = server_config(&ca, &["bound.test"]);
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    let (go, mut wait) = tokio::sync::mpsc::unbounded_channel();
    let seen: Arc<Mutex<Vec<String>>> = Default::default();
    let s2 = seen.clone();
    tokio::spawn(async move {
        let (tcp, _) = l.accept().await.unwrap();
        let mut t = TlsAcceptor::from(cfg).accept(tcp).await.unwrap();
        for parts in answers {
            let mut head = vec![];
            while !head.ends_with(b"\r\n\r\n") {
                head.push(t.read_u8().await.unwrap());
            }
            s2.lock().unwrap().push(String::from_utf8(head).unwrap());
            for (i, p) in parts.iter().enumerate() {
                if i > 0 && wait.recv().await.is_none() {
                    return;
                }
                t.write_all(p).await.unwrap();
                t.flush().await.unwrap();
            }
        }
        let _ = t.shutdown().await;
    });
    let read = Arc::new(Mutex::new(vec![]));
    let h = harness_at(ca, addr, seen, Arc::new(Hiding(read.clone())));
    (h, read, go)
}

async fn until(t: &mut (impl AsyncRead + Unpin), end: &[u8]) -> String {
    let mut out = vec![];
    while !out.ends_with(end) {
        let mut b = [0u8; 1];
        let read = t.read_exact(&mut b);
        let r = tokio::time::timeout(std::time::Duration::from_secs(10), read).await;
        if !matches!(r, Ok(Ok(_))) {
            panic!("only {:?}", String::from_utf8_lossy(&out));
        }
        out.push(b[0]);
    }
    String::from_utf8(out).unwrap()
}

const ASK: &[u8] = b"GET / HTTP/1.1\r\nHost: bound.test\r\nx-api-key: PLACEHOLDER\r\n\r\n";

#[tokio::test]
async fn distinguishes_early_close_from_invalid_headers() {
    for (reply, reason) in [
        (b"".as_slice(), "upstream closed without a response"),
        (
            b"bad status\r\n\r\n".as_slice(),
            "invalid upstream response",
        ),
    ] {
        let (h, _, _) = scripted(vec![vec![reply.to_vec()]]).await;
        let (mut t, _) = tunnel(&h, "bound.test", &h.pocket_ca).await.unwrap();
        t.write_all(ASK).await.unwrap();
        let response = until(&mut t, format!("{reason}\n").as_bytes()).await;
        assert!(response.starts_with("HTTP/1.1 502"), "{response}");
        assert_eq!(h.log.lock().unwrap().last().unwrap().reason, reason);
    }
}

#[tokio::test]
async fn a_login_quoted_in_an_answer_does_not_reach_the_vm() {
    let p = |parts: &[&str]| -> Parts { parts.iter().map(|p| p.as_bytes().to_vec()).collect() };
    let (h, read, go) = scripted(vec![
        p(&[
            "HTTP/1.1 100 Continue\r\nX-Echo: REALSECRET\r\n\r\nHTTP/1.1 200 OK\r\nX-Echo: REALSECRET\r\nContent-Length: 24\r\n\r\nyou sent REAL",
            "SECRET REA.",
        ]),
        p(&[
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n6;x=y\r\na REAL\r\n",
            "8\r\nSECRET b\r\n3\r\nREA\r\n",
            "0\r\nX-Echo: REALSECRET\r\n\r\n",
        ]),
        p(&["HTTP/1.1 200 OK\r\n\r\nto the end REALS", "ECRET REAL"]),
    ])
    .await;
    let (mut t, _) = tunnel(&h, "bound.test", &h.pocket_ca).await.unwrap();
    for _ in 0..4 {
        go.send(()).unwrap();
    }
    t.write_all(ASK).await.unwrap();
    let a = until(&mut t, b"REA.").await;
    assert_eq!(a.matches("X-Echo: PLACEHOLDE\r\n").count(), 2, "{a}");
    assert!(a.ends_with("\r\n\r\nyou sent PLACEHOLDE REA."), "{a}");
    t.write_all(ASK).await.unwrap();
    let a = until(&mut t, b"0\r\nX-Echo: PLACEHOLDE\r\n\r\n").await;
    let (_, body) = a.split_once("\r\n\r\n").unwrap();
    let mut plain = String::new();
    let mut rest = body;
    while let Some((n, more)) = rest.split_once("\r\n") {
        let n = usize::from_str_radix(n, 16).unwrap();
        if n == 0 {
            break;
        }
        plain.push_str(&more[..n]);
        rest = more[n..].strip_prefix("\r\n").unwrap();
    }
    assert_eq!(plain, "a PLACEHOLDE bREA");
    t.write_all(ASK).await.unwrap();
    let mut a = String::new();
    let _ = t.read_to_string(&mut a).await;
    assert!(a.ends_with("\r\n\r\nto the end PLACEHOLDE REAL"), "{a}");
    assert!(h.seen.lock().unwrap()[0].contains("x-api-key: REALSECRET"));
    let read = String::from_utf8(read.lock().unwrap().clone()).unwrap();
    assert_eq!(
        read,
        "200|you sent REALSECRET REA.200|a REALSECRET bREA200|to the end REALSECRET REAL"
    );
}

/// The words of a model go on as they come, before the server sends any more.
#[tokio::test]
async fn an_answer_that_is_looked_through_still_streams() {
    let event = |i: u32| format!("data: REAL word {i}\n\n");
    let mut parts = vec![b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n".to_vec()];
    parts.extend((0..50).map(|i| {
        let e = event(i);
        format!("{:x}\r\n{e}\r\n", e.len()).into_bytes()
    }));
    let (h, _, go) = scripted(vec![parts]).await;
    let (mut t, _) = tunnel(&h, "bound.test", &h.pocket_ca).await.unwrap();
    t.write_all(ASK).await.unwrap();
    until(&mut t, b"\r\n\r\n").await;
    for i in 0..50 {
        go.send(()).unwrap();
        until(&mut t, format!("{}\r\n", event(i)).as_bytes()).await;
    }
}

#[tokio::test]
async fn a_request_that_comes_back_or_leaves_http_is_not_passed_on() {
    for m in ["TRACE", "TRACK", "CONNECT"] {
        let h = harness().await;
        let (mut t, _) = tunnel(&h, "bound.test", &h.pocket_ca).await.unwrap();
        let req = format!("{m} / HTTP/1.1\r\nHost: bound.test\r\nx-api-key: PLACEHOLDER\r\n\r\n");
        t.write_all(req.as_bytes()).await.unwrap();
        let mut out = String::new();
        let _ = t.read_to_string(&mut out).await;
        assert!(out.starts_with("HTTP/1.1 405"), "{m}: {out}");
        assert!(h.seen.lock().unwrap().is_empty(), "{m}");
    }
    let h = harness().await;
    let (mut t, _) = tunnel(&h, "bound.test", &h.pocket_ca).await.unwrap();
    for p in ["h2c", "websocket"] {
        let req = format!(
            "GET / HTTP/1.1\r\nHost: bound.test\r\nConnection: Upgrade\r\nUpgrade: {p}\r\n\r\n"
        );
        get(&mut t, &req).await;
    }
    let seen = h.seen.lock().unwrap();
    assert!(!seen[0].contains("pgrade") && seen[1].contains("Upgrade: websocket"));
}
