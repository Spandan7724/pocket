use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};

use pocket_net::policy::{Policy, Rule};
use pocket_net::proxy::{ConnectFut, Connector, ProxyCtx, ResolveFut, Resolver, Upstream, serve};
use pocket_proto::rpc::{NetEntry, Verdict};
use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};
use tokio::net::TcpListener;

const PUBLIC: &str = "93.184.215.14";

#[derive(Default)]
struct FakeDns {
    rebind_calls: AtomicUsize,
    calls: AtomicUsize,
}

impl Resolver for FakeDns {
    fn resolve<'a>(&'a self, host: &'a str) -> ResolveFut<'a> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        let ips: Vec<&str> = match host {
            "allowed.test" | "evil.test" => vec![PUBLIC],
            "private.test" => vec!["10.0.0.5"],
            "own.test" => vec!["93.184.215.99"],
            "metadata.test" => vec!["169.254.169.254"],
            "loop.test" => vec!["127.0.0.1"],
            "mixed.test" => vec![PUBLIC, "127.0.0.1"],
            "v6loop.test" => vec!["::1"],
            "rebind.test" => {
                if self.rebind_calls.fetch_add(1, Ordering::SeqCst) == 0 {
                    vec![PUBLIC]
                } else {
                    vec!["127.0.0.1"]
                }
            }
            _ => vec![],
        };
        let ips = ips.into_iter().map(|s| s.parse().unwrap()).collect();
        Box::pin(async move { Ok(ips) })
    }
}

/// Sends every connection to a local fake upstream and records the requested address.
struct Redirect {
    to: SocketAddr,
    seen: Mutex<Vec<SocketAddr>>,
}

impl Connector for Redirect {
    fn connect(&self, addr: SocketAddr) -> ConnectFut<'_> {
        self.seen.lock().unwrap().push(addr);
        let to = self.to;
        Box::pin(async move {
            Ok(Box::new(tokio::net::TcpStream::connect(to).await?) as Box<dyn Upstream>)
        })
    }
}

struct Harness {
    ctx: Arc<ProxyCtx>,
    log: Arc<Mutex<Vec<NetEntry>>>,
    dns: Arc<FakeDns>,
    conn: Arc<Redirect>,
    upstream_got: Arc<Mutex<Vec<Vec<u8>>>>,
}

async fn harness(policy: Policy) -> Harness {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let to = l.local_addr().unwrap();
    let upstream_got: Arc<Mutex<Vec<Vec<u8>>>> = Default::default();
    let got = upstream_got.clone();
    tokio::spawn(async move {
        loop {
            let (mut s, _) = l.accept().await.unwrap();
            let got = got.clone();
            tokio::spawn(async move {
                let mut buf = vec![0u8; 65536];
                let mut upload = false;
                loop {
                    let n = s.read(&mut buf).await.unwrap_or(0);
                    got.lock().unwrap().push(buf[..n].to_vec());
                    if n == 0 {
                        break;
                    }
                    upload |= buf.starts_with(b"POST ") || buf.starts_with(b"PUT ");
                    if upload {
                        continue;
                    }
                    if buf.starts_with(b"GET /chunked") {
                        let _ = s
                            .write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n2\r\nde\r\n0\r\n\r\n")
                            .await;
                    } else if buf.starts_with(b"GET ") {
                        let _ = s
                            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello")
                            .await;
                    } else {
                        let _ = s.write_all(b"tls-reply").await;
                        break;
                    }
                }
            });
        }
    });
    let log: Arc<Mutex<Vec<NetEntry>>> = Default::default();
    let l2 = log.clone();
    let dns = Arc::new(FakeDns::default());
    let conn = Arc::new(Redirect {
        to,
        seen: Mutex::new(vec![]),
    });
    let ctx = Arc::new(ProxyCtx {
        pocket: "p".into(),
        policy: RwLock::new(policy),
        resolver: dns.clone(),
        connector: conn.clone(),
        log: Box::new(move |e| l2.lock().unwrap().push(e)),
        mitm: None,
        // Stands for the host's own public address.
        local: Some(Box::new(|ip| {
            (ip.to_string() == "93.184.215.99").then_some("an address of this machine")
        })),
        on_block: None,
    });
    Harness {
        ctx,
        log,
        dns,
        conn,
        upstream_got,
    }
}

/// Runs one proxy conversation: sends `req`, then `after` once the head is answered.
async fn talk(h: &Harness, req: &[u8], after: &[u8]) -> String {
    let (mut client, server) = duplex(1 << 20);
    let task = tokio::spawn(serve(server, h.ctx.clone()));
    client.write_all(req).await.unwrap();
    let mut out = vec![];
    let mut buf = vec![0u8; 65536];
    let n = client.read(&mut buf).await.unwrap();
    out.extend_from_slice(&buf[..n]);
    if !after.is_empty() && out.starts_with(b"HTTP/1.1 200") {
        client.write_all(after).await.unwrap();
    }
    client.shutdown().await.unwrap();
    while let Ok(n) = client.read(&mut buf).await {
        if n == 0 {
            break;
        }
        out.extend_from_slice(&buf[..n]);
    }
    task.await.unwrap();
    String::from_utf8_lossy(&out).into_owned()
}

fn wildcard() -> Policy {
    Policy {
        profile: "wild".into(),
        allow: vec![
            Rule::parse("*").unwrap(),
            Rule::parse("0.0.0.0/0").unwrap(),
            Rule::parse("[::/0]").unwrap(),
        ],
        deny: vec![],
        default_ports: vec![80, 443],
        any_port: false,
    }
}

fn hello(name: &str) -> Vec<u8> {
    // Minimal TLS 1.2-framed ClientHello with one SNI entry.
    let mut sni = vec![0u8];
    sni.extend((name.len() as u16).to_be_bytes());
    sni.extend(name.as_bytes());
    let mut list = (sni.len() as u16).to_be_bytes().to_vec();
    list.extend(sni);
    let mut ext = vec![0, 0];
    ext.extend((list.len() as u16).to_be_bytes());
    ext.extend(list);
    let mut body = vec![3, 3];
    body.extend([7u8; 32]);
    body.extend([0, 0, 2, 0x13, 0x01, 1, 0]);
    body.extend((ext.len() as u16).to_be_bytes());
    body.extend(ext);
    let mut hs = vec![1, 0];
    hs.extend((body.len() as u16).to_be_bytes());
    hs.extend(body);
    let mut rec = vec![0x16, 3, 1];
    rec.extend((hs.len() as u16).to_be_bytes());
    rec.extend(hs);
    rec
}

#[tokio::test]
async fn allowed_connect_tunnels_to_the_checked_address() {
    let h = harness(wildcard()).await;
    let out = talk(
        &h,
        b"CONNECT allowed.test:443 HTTP/1.1\r\nHost: allowed.test:443\r\n\r\n",
        &hello("allowed.test"),
    )
    .await;
    assert!(out.starts_with("HTTP/1.1 200"), "{out}");
    assert!(out.ends_with("tls-reply"), "{out}");
    assert_eq!(h.upstream_got.lock().unwrap()[0], hello("allowed.test"));
    let e = &h.log.lock().unwrap()[0];
    assert_eq!(
        (e.verdict, e.host.as_str(), e.ip.as_deref(), e.port),
        (Verdict::Allowed, "allowed.test", Some(PUBLIC), 443)
    );
    assert!(e.bytes_up > 0 && e.bytes_down == 9);
    assert_eq!(
        *h.conn.seen.lock().unwrap(),
        [SocketAddr::new(PUBLIC.parse().unwrap(), 443)]
    );
}

#[tokio::test]
async fn private_loopback_link_local_and_metadata_denied_even_via_wildcard() {
    let h = harness(Policy::profile("open").unwrap()).await;
    for target in [
        "private.test:443",
        "metadata.test:80",
        "loop.test:443",
        "v6loop.test:443",
        "mixed.test:443",
        "own.test:443",
        "93.184.215.99:22",
        "127.0.0.1:443",
        "10.1.2.3:443",
        "192.168.0.1:443",
        "172.20.0.1:443",
        "169.254.169.254:80",
        "100.100.100.200:80",
        "[::1]:443",
        "[fe80::1]:443",
        "[fd00:ec2::254]:80",
        "[::ffff:127.0.0.1]:443",
        "localhost:443",
    ] {
        let out = talk(
            &h,
            format!("CONNECT {target} HTTP/1.1\r\n\r\n").as_bytes(),
            b"",
        )
        .await;
        assert!(
            out.starts_with("HTTP/1.1 403") || out.starts_with("HTTP/1.1 502"),
            "{target}: {out}"
        );
        let e = h.log.lock().unwrap().last().unwrap().clone();
        assert_eq!(e.verdict, Verdict::Denied, "{target}");
        if target != "localhost:443" {
            assert!(e.reason.contains("always denied"), "{target}: {}", e.reason);
        }
    }
    let plain = talk(
        &h,
        b"GET http://169.254.169.254/latest/meta-data/ HTTP/1.1\r\nHost: 169.254.169.254\r\n\r\n",
        b"",
    )
    .await;
    assert!(plain.starts_with("HTTP/1.1 403"), "{plain}");
    assert!(
        h.conn.seen.lock().unwrap().is_empty(),
        "nothing private was ever dialled"
    );
    assert!(h.upstream_got.lock().unwrap().is_empty());
}

#[tokio::test]
async fn dns_rebinding_cannot_reach_a_private_address() {
    let h = harness(wildcard()).await;
    let out = talk(
        &h,
        b"CONNECT rebind.test:443 HTTP/1.1\r\n\r\n",
        &hello("rebind.test"),
    )
    .await;
    assert!(out.starts_with("HTTP/1.1 200"), "{out}");
    assert_eq!(
        h.dns.calls.load(Ordering::SeqCst),
        1,
        "resolved exactly once per request"
    );
    let out = talk(
        &h,
        b"CONNECT rebind.test:443 HTTP/1.1\r\n\r\n",
        &hello("rebind.test"),
    )
    .await;
    assert!(out.starts_with("HTTP/1.1 403"), "{out}");
    assert_eq!(
        *h.conn.seen.lock().unwrap(),
        [SocketAddr::new(PUBLIC.parse::<IpAddr>().unwrap(), 443)]
    );
}

#[tokio::test]
async fn sni_must_match_the_connect_target() {
    let h = harness(wildcard()).await;
    let _ = talk(
        &h,
        b"CONNECT allowed.test:443 HTTP/1.1\r\n\r\n",
        &hello("evil.test"),
    )
    .await;
    assert!(
        h.upstream_got.lock().unwrap().iter().all(|d| d.is_empty()),
        "no bytes forwarded"
    );
    let e = h.log.lock().unwrap()[0].clone();
    assert_eq!(e.verdict, Verdict::Denied);
    assert!(e.reason.contains("SNI"), "{}", e.reason);
}

#[tokio::test]
async fn open_reaches_any_public_address_whatever_the_greeting_says() {
    let h = harness(Policy::profile("open").unwrap()).await;
    // `curl --resolve`, DNS over HTTPS: the address comes first, the name only in the greeting.
    let target = format!("CONNECT {PUBLIC}:8443 HTTP/1.1\r\n\r\n");
    let out = talk(&h, target.as_bytes(), &hello("evil.test")).await;
    assert!(out.ends_with("tls-reply"), "{out}");
    // A denied name brings the check back.
    let mut pol = Policy::profile("open").unwrap();
    pol.deny.push(Rule::parse("evil.test").unwrap());
    let h = harness(pol).await;
    let _ = talk(&h, target.as_bytes(), &hello("evil.test")).await;
    let e = h.log.lock().unwrap()[0].clone();
    assert_eq!(e.verdict, Verdict::Denied, "{}", e.reason);
}

#[tokio::test]
async fn servers_may_speak_first_and_silent_connections_are_logged() {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let to = l.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (mut s, _) = l.accept().await.unwrap();
            let _ = s.write_all(b"220 ready\r\n").await;
            let mut b = [0u8; 64];
            let n = s.read(&mut b).await.unwrap_or(0);
            let _ = s.write_all(&b[..n]).await;
        }
    });
    let mut h = harness(Policy::profile("open").unwrap()).await;
    let conn = Arc::new(Redirect {
        to,
        seen: Mutex::new(vec![]),
    });
    Arc::get_mut(&mut h.ctx).unwrap().connector = conn;
    let (mut c, server) = duplex(1 << 16);
    let task = tokio::spawn(serve(server, h.ctx.clone()));
    c.write_all(b"CONNECT allowed.test:25 HTTP/1.1\r\n\r\n")
        .await
        .unwrap();
    let mut got = String::new();
    let mut b = [0u8; 256];
    while !got.ends_with("220 ready\r\n") {
        let read = tokio::time::timeout(std::time::Duration::from_secs(5), c.read(&mut b));
        let n = read.await.expect("the server's greeting").unwrap();
        got.push_str(std::str::from_utf8(&b[..n]).unwrap());
    }
    c.write_all(b"HELO").await.unwrap();
    let n = c.read(&mut b).await.unwrap();
    assert_eq!(&b[..n], b"HELO");
    drop(c);
    task.await.unwrap();
    // The client closes at once without a byte: still in the log.
    let out = talk(&h, b"CONNECT allowed.test:26 HTTP/1.1\r\n\r\n", b"").await;
    assert!(out.ends_with("220 ready\r\n"), "{out}");
    let log = h.log.lock().unwrap();
    assert_eq!(log.len(), 2);
    assert_eq!((log[0].bytes_up, log[0].bytes_down), (4, 15));
    assert!(log.iter().all(|e| e.verdict == Verdict::Allowed));
}

#[tokio::test]
async fn plain_http_is_rewritten_and_logged() {
    let mut pol = Policy::profile("strict").unwrap();
    pol.allow.push(Rule::parse("allowed.test").unwrap());
    let h = harness(pol).await;
    let out = talk(&h, b"GET http://allowed.test/a/b?c=1 HTTP/1.1\r\nHost: allowed.test\r\nProxy-Connection: keep-alive\r\nUser-Agent: t\r\n\r\n", b"").await;
    assert!(out.ends_with("hello"), "{out}");
    let sent = String::from_utf8(h.upstream_got.lock().unwrap()[0].clone()).unwrap();
    assert!(sent.starts_with("GET /a/b?c=1 HTTP/1.1\r\n"), "{sent}");
    assert!(!sent.to_lowercase().contains("proxy-connection"), "{sent}");
    let e = h.log.lock().unwrap()[0].clone();
    assert_eq!(
        (e.verdict, e.status, e.method.as_deref(), e.path.as_deref()),
        (Verdict::Allowed, Some(200), Some("GET"), Some("/a/b?c=1"))
    );

    let out = talk(
        &h,
        b"GET http://allowed.test/ HTTP/1.1\r\nHost: evil.test\r\n\r\n",
        b"",
    )
    .await;
    assert!(out.starts_with("HTTP/1.1 403"), "Host mismatch: {out}");
    let out = talk(&h, b"CONNECT example.org:443 HTTP/1.1\r\n\r\n", b"").await;
    assert!(
        out.starts_with("HTTP/1.1 403") && out.contains("not allowed by profile strict"),
        "{out}"
    );
    let out = talk(&h, b"CONNECT allowed.test:22 HTTP/1.1\r\n\r\n", b"").await;
    assert!(out.starts_with("HTTP/1.1 403"), "{out}");
    for junk in [
        &b"\x16\x03\x01garbage\r\n\r\n"[..],
        b"GET / HTTP/1.1\r\n\r\n",
        b"get http://a/ HTTP/1.1\r\n\r\n",
        b"GET https://allowed.test/ HTTP/1.1\r\n\r\n",
    ] {
        let out = talk(&h, junk, b"").await;
        assert!(out.starts_with("HTTP/1.1 400"), "{out}");
    }
    let log = h.log.lock().unwrap();
    assert_eq!(
        log.iter().filter(|e| e.verdict == Verdict::Denied).count(),
        3
    );
}

#[tokio::test]
async fn plain_http_keep_alive_reuses_the_upstream_and_logs_each_request() {
    let mut pol = Policy::profile("strict").unwrap();
    pol.allow.push(Rule::parse("allowed.test").unwrap());
    let h = harness(pol).await;
    let (mut client, server) = duplex(1 << 20);
    let task = tokio::spawn(serve(server, h.ctx.clone()));
    let mut buf = vec![0u8; 4096];
    let mut read_until = async |client: &mut tokio::io::DuplexStream, needle: &str| {
        let mut out = String::new();
        while !out.contains(needle) {
            let n = client.read(&mut buf).await.unwrap();
            assert!(n > 0, "closed early: {out}");
            out.push_str(&String::from_utf8_lossy(&buf[..n]));
        }
        out
    };
    client
        .write_all(b"GET http://allowed.test/one HTTP/1.1\r\nHost: allowed.test\r\n\r\n")
        .await
        .unwrap();
    read_until(&mut client, "hello").await;
    client
        .write_all(b"GET http://allowed.test/chunked HTTP/1.1\r\nHost: allowed.test\r\n\r\n")
        .await
        .unwrap();
    let out = read_until(&mut client, "0\r\n\r\n").await;
    assert!(out.contains("3\r\nabc\r\n2\r\nde\r\n"), "{out}");
    // A request to a host outside the policy on the same connection is still blocked.
    client
        .write_all(b"GET http://example.org/ HTTP/1.1\r\nHost: example.org\r\n\r\n")
        .await
        .unwrap();
    let out = read_until(&mut client, "blocked by pocket").await;
    assert!(out.starts_with("HTTP/1.1 403"), "{out}");
    client.shutdown().await.unwrap();
    task.await.unwrap();
    assert_eq!(
        h.conn.seen.lock().unwrap().len(),
        1,
        "one upstream connection for both requests"
    );
    let log = h.log.lock().unwrap();
    let paths: Vec<_> = log
        .iter()
        .map(|e| (e.path.clone().unwrap_or_default(), e.verdict))
        .collect();
    assert_eq!(
        paths,
        [
            ("/one".into(), Verdict::Allowed),
            ("/chunked".into(), Verdict::Allowed),
            ("/".into(), Verdict::Denied)
        ]
    );
    assert_eq!(log[1].status, Some(200));
}

/// Sends `parts` with a pause between them, then hangs up.
async fn drip(h: &Harness, parts: &[&[u8]]) -> String {
    let (mut client, server) = duplex(1 << 20);
    let task = tokio::spawn(serve(server, h.ctx.clone()));
    let mut out = vec![];
    let mut buf = vec![0u8; 65536];
    for p in parts {
        if client.write_all(p).await.is_err() {
            break;
        }
        let wait = std::time::Duration::from_millis(20);
        while let Ok(Ok(n @ 1..)) = tokio::time::timeout(wait, client.read(&mut buf)).await {
            out.extend_from_slice(&buf[..n]);
        }
    }
    drop(client);
    task.await.unwrap();
    String::from_utf8_lossy(&out).into_owned()
}

fn sent(h: &Harness) -> usize {
    h.upstream_got.lock().unwrap().iter().map(Vec::len).sum()
}

/// A request that breaks off has already carried data out: it is in the log, with its size.
#[tokio::test]
async fn a_request_that_breaks_off_is_logged() {
    let post = "POST http://allowed.test/up HTTP/1.1\r\n";
    for (head, body) in [
        (
            "Transfer-Encoding: chunked\r\n\r\n",
            "7\r\nproject\r\nzz\r\n",
        ),
        ("Content-Length: 5000\r\n\r\n", "project"),
    ] {
        let h = harness(Policy::profile("open").unwrap()).await;
        let head = format!("{post}{head}");
        drip(&h, &[head.as_bytes(), body.as_bytes()]).await;
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        let got = String::from_utf8_lossy(&h.upstream_got.lock().unwrap().concat()).into_owned();
        assert!(got.contains("project"), "{got}");
        let log = h.log.lock().unwrap();
        assert_eq!(log.len(), 1, "{log:?}");
        assert_eq!(log[0].verdict, Verdict::Allowed);
        assert!(log[0].reason.contains("broken off"), "{}", log[0].reason);
        assert_eq!(log[0].bytes_up, got.len() as u64);
    }
}

#[tokio::test]
async fn a_slow_upload_is_logged_while_it_lasts() {
    let h = harness(Policy::profile("open").unwrap()).await;
    let (mut client, server) = duplex(1 << 16);
    let task = tokio::spawn(serve(server, h.ctx.clone()));
    client
        .write_all(b"POST http://allowed.test/up HTTP/1.1\r\nContent-Length: 50\r\n\r\nsome")
        .await
        .unwrap();
    while sent(&h) == 0 {
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    }
    tokio::time::pause();
    tokio::time::sleep(std::time::Duration::from_secs(30)).await;
    assert!(h.log.lock().unwrap()[0].reason.contains("still open"));
    drop(client);
    task.await.unwrap();
    assert_eq!(h.log.lock().unwrap().len(), 2);
}

/// The request is out; that the server thinks for long must not keep it from the log.
#[tokio::test]
async fn a_request_is_logged_while_the_server_is_silent() {
    let h = harness(Policy::profile("open").unwrap()).await;
    let (mut client, server) = duplex(1 << 16);
    let task = tokio::spawn(serve(server, h.ctx.clone()));
    let ask = b"PUT http://allowed.test/up HTTP/1.1\r\nX-Silent: 1\r\nContent-Length: 0\r\n\r\n";
    client.write_all(ask).await.unwrap();
    while sent(&h) == 0 {
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    }
    tokio::time::pause();
    tokio::time::sleep(std::time::Duration::from_secs(15)).await;
    {
        let log = h.log.lock().unwrap();
        assert_eq!(log.len(), 1, "{log:?}");
        assert!(log[0].reason.contains("still open"), "{}", log[0].reason);
    }
    drop(client);
    task.await.unwrap();
}

/// `pocket deny` with an address range holds for every way to write an address in it.
#[tokio::test]
async fn a_denied_range_holds_for_names_too() {
    for rule in ["93.184.215.0/24", PUBLIC, "93.184.215.0/24:443"] {
        let mut pol = Policy::profile("open").unwrap();
        pol.deny.push(Rule::parse(rule).unwrap());
        let h = harness(pol).await;
        for target in ["allowed.test:443", "93.184.215.14:443"] {
            let req = format!("CONNECT {target} HTTP/1.1\r\n\r\n");
            let out = talk(&h, req.as_bytes(), b"").await;
            assert!(out.starts_with("HTTP/1.1 403"), "{rule} {target}: {out}");
        }
        let looked_up = pocket_net::proxy::dns_check(&h.ctx, "allowed.test").await;
        assert_eq!(looked_up.is_ok(), rule.ends_with(":443"), "{rule}");
        assert!(h.conn.seen.lock().unwrap().is_empty());
    }
    let mut pol = Policy::profile("open").unwrap();
    pol.deny.push(Rule::parse("93.184.215.0/24").unwrap());
    for ip in ["64:ff9b::5db8:d70e", "2002:5db8:d70e::1"] {
        assert!(pol.denied_ip(ip.parse().unwrap(), Some(443)).is_some());
    }
    assert!(pol.denied_ip("1.1.1.1".parse().unwrap(), None).is_none());
}

/// Neither pieces nor a server that speaks first get a greeting past the check of its name.
#[tokio::test]
async fn a_greeting_in_pieces_is_still_checked() {
    let connect = b"CONNECT allowed.test:443 HTTP/1.1\r\n\r\n";
    let evil = hello("evil.test");
    let records: Vec<u8> = evil[5..]
        .iter()
        .flat_map(|b| [0x16, 3, 1, 0, 1, *b])
        .collect();
    for parts in [
        vec![&connect[..], &evil[..1], &evil[1..]],
        vec![&connect[..], &evil[..5], &evil[5..60], &evil[60..]],
        vec![&connect[..], &records[..]],
        vec![&connect[..], &evil[..40]],
        vec![&connect[..], &[0x16, 3, 1, 0, 0], &evil[..]],
    ] {
        let h = harness(wildcard()).await;
        drip(&h, &parts).await;
        assert_eq!(sent(&h), 0, "bytes were forwarded");
        let e = h.log.lock().unwrap()[0].clone();
        assert_eq!(e.verdict, Verdict::Denied);
        assert!(e.reason.contains("SNI"), "{}", e.reason);
    }
    let h = harness(wildcard()).await;
    let good = hello("allowed.test");
    let out = drip(&h, &[connect, &good[..3], &good[3..]]).await;
    assert!(out.ends_with("tls-reply"), "{out}");
}

#[tokio::test]
async fn a_connection_without_a_word_does_not_stay_open() {
    let h = harness(Policy::profile("open").unwrap()).await;
    let (mut client, server) = duplex(1 << 16);
    let task = tokio::spawn(serve(server, h.ctx.clone()));
    client
        .write_all(b"CONNECT allowed.test:9000 HTTP/1.1\r\n\r\n")
        .await
        .unwrap();
    let mut b = [0u8; 256];
    assert!(client.read(&mut b).await.unwrap() > 0);
    tokio::time::pause();
    let start = tokio::time::Instant::now();
    let hour = std::time::Duration::from_secs(3600);
    tokio::time::timeout(hour, task).await.unwrap().unwrap();
    assert!(start.elapsed().as_secs() >= 300);
}

/// A port check: connects, says nothing, hangs up. The server never notices.
#[tokio::test]
async fn a_client_that_left_without_a_word_is_let_go_soon() {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let to = l.local_addr().unwrap();
    let held = tokio::spawn(async move { (l.accept().await.unwrap(), l) });
    let mut h = harness(Policy::profile("open").unwrap()).await;
    let seen = Mutex::new(vec![]);
    Arc::get_mut(&mut h.ctx).unwrap().connector = Arc::new(Redirect { to, seen });
    let (mut client, server) = duplex(1 << 16);
    let task = tokio::spawn(serve(server, h.ctx.clone()));
    client
        .write_all(b"CONNECT allowed.test:9000 HTTP/1.1\r\n\r\n")
        .await
        .unwrap();
    let mut b = [0u8; 256];
    assert!(client.read(&mut b).await.unwrap() > 0);
    let _held = held.await.unwrap();
    drop(client);
    tokio::time::pause();
    let soon = std::time::Duration::from_secs(15);
    tokio::time::timeout(soon, task).await.unwrap().unwrap();
    assert_eq!(h.log.lock().unwrap().last().unwrap().reason, "allowed");
}
