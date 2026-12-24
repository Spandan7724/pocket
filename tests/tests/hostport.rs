//! S4, V34: with the local model port open, mu in a VM reaches the model server on the host and
//! no other host port; closed, it reaches nothing.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};

use pocket_tests::cli::Env;
use pocket_tests::kvm_or_skip;
use pocket_tests::provider::Provider;

struct Server {
    port: u16,
    hits: Arc<AtomicU32>,
    paths: Arc<Mutex<Vec<String>>>,
}

/// Answers like `llama-server`, on all addresses of the host.
fn llama_server(p: Arc<Provider>) -> Server {
    let l = TcpListener::bind("0.0.0.0:0").unwrap();
    let s = Server {
        port: l.local_addr().unwrap().port(),
        hits: Arc::default(),
        paths: Arc::default(),
    };
    let (hits, paths) = (s.hits.clone(), s.paths.clone());
    std::thread::spawn(move || {
        for c in l.incoming().flatten() {
            hits.fetch_add(1, Ordering::SeqCst);
            let (p, paths) = (p.clone(), paths.clone());
            std::thread::spawn(move || {
                let mut r = BufReader::new(c.try_clone().unwrap());
                let mut w = c;
                let mut head = String::new();
                while r.read_line(&mut head).is_ok_and(|n| n > 2) {}
                let len = head
                    .lines()
                    .filter_map(|l| l.split_once(':'))
                    .find(|(k, _)| k.eq_ignore_ascii_case("content-length"))
                    .map_or(0, |(_, v)| v.trim().parse().unwrap());
                let mut body = vec![0; len];
                r.read_exact(&mut body).unwrap();
                let path = head.split(' ').nth(1).unwrap_or("").to_string();
                paths.lock().unwrap().push(path.clone());
                let _ = if path.ends_with("/chat/completions") {
                    p.completions("stand-in", true, &mut w)
                } else {
                    let b = r#"{"object":"list","data":[{"id":"stand-in","object":"model","meta":{"n_ctx_train":32768}}]}"#;
                    write!(
                        w,
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{b}",
                        b.len()
                    )
                };
            });
        }
    });
    s
}

/// What a TCP or a raw vsock connection from inside gets as an answer to a request.
const PROBE: &str = r#"
import socket, sys
kind, to, port = sys.argv[1], sys.argv[2], int(sys.argv[3])
s = socket.socket(socket.AF_VSOCK if kind == "vsock" else socket.AF_INET)
s.settimeout(5)
try:
    s.connect((2, port) if kind == "vsock" else (to, port))
    s.sendall(b"GET /v1/models HTTP/1.1\r\nHost: x\r\n\r\n")
    got = b""
    while more := s.recv(4096):
        got += more
    print("answer" if b"stand-in" in got else "nothing")
except OSError as e:
    print("nothing", e)
"#;

/// Opens many connections at once and says how many; then closes them all.
const FLOOD: &str = r#"
import resource, socket, sys, time
resource.setrlimit(resource.RLIMIT_NOFILE, (4096, 4096))
all, end = [], time.time() + 6
while len(all) < 1200 and time.time() < end:
    s = socket.socket()
    # A full queue drops the first try; the next comes after a second.
    s.settimeout(1.2)
    try:
        s.connect(("127.0.0.1", int(sys.argv[1])))
        all.append(s)
    except OSError:
        pass
print(len(all))
"#;

/// One connection that sends nothing and says when it ended.
const HOLD: &str = r#"
import socket, sys
s = socket.create_connection(("127.0.0.1", int(sys.argv[1])))
s.settimeout(20)
print("open", flush=True)
try:
    print("ended" if s.recv(1) == b"" else "data", flush=True)
except socket.timeout:
    print("still open", flush=True)
except OSError:
    print("ended", flush=True)
"#;

/// The port outlives more connections than pocket-init can hold, and closing it on the host
/// ends the ones that are open.
#[test]
fn the_host_port_outlives_a_flood_and_ends_when_closed() {
    use std::process::Stdio;
    let Some(a) = kvm_or_skip() else { return };
    let env = Env::new("hpflood", a.system.parent().unwrap());
    let model = llama_server(Provider::new(vec![], vec![]));
    let conf = env.config();
    let closed = std::fs::read_to_string(&conf).unwrap();
    std::fs::write(
        &conf,
        format!("{closed}\n[host]\nmodel_port = {}\n", model.port),
    )
    .unwrap();
    let vm = &format!("hpf-{}", std::process::id());
    env.ok(&["new", vm, "--no-repo", "--detach"]);
    let port = model.port.to_string();
    let python = |code: &'static str| ["exec", vm, "--", "sudo", "python3", "-c", code];
    let get = || {
        let probe = [&python(PROBE)[..], &["tcp", "127.0.0.1", &port]].concat();
        env.ok(&probe).trim().starts_with("answer")
    };
    assert!(get());
    let n = env.ok(&[&python(FLOOD)[..], &[&port]].concat());
    assert!(n.trim().parse::<u32>().unwrap() > 200, "too few: {n}");
    let until = std::time::Instant::now() + std::time::Duration::from_secs(10);
    while !get() {
        assert!(std::time::Instant::now() < until, "the port is dead");
        std::thread::sleep(std::time::Duration::from_millis(200));
    }

    let hits = model.hits.load(Ordering::SeqCst);
    let mut held = env
        .cmd("pocket")
        .args([&python(HOLD)[..], &[&port]].concat())
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut said = BufReader::new(held.stdout.take().unwrap()).lines();
    assert_eq!(said.next().unwrap().unwrap(), "open");
    // The guest accepts before the host has looked.
    while model.hits.load(Ordering::SeqCst) == hits {
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    // By hand, so nobody tells pocketd.
    std::fs::write(&conf, &closed).unwrap();
    let t = std::time::Instant::now();
    assert_eq!(said.next().unwrap().unwrap(), "ended");
    assert!(t.elapsed() < std::time::Duration::from_secs(6));
    held.wait().unwrap();
    assert!(!get());
}

#[test]
fn one_host_port_and_only_while_it_is_open() {
    let Some(a) = kvm_or_skip() else { return };
    let env = Env::new("hostport", a.system.parent().unwrap()).with_agents(&["mu"]);
    let env = pocket_tests::downloads::cached(env);
    let p = Provider::new(vec![], vec![]);
    let model = llama_server(p.clone());
    let other = llama_server(p.clone());
    let conf = env.root.join("config/pocket/config.toml");
    let closed = std::fs::read_to_string(&conf).unwrap();
    let open = format!("{closed}\n[host]\nmodel_port = {}\n", model.port);

    let vm = &format!("hp-{}", std::process::id());
    let base = format!("LLAMA_CPP_BASE_URL=http://127.0.0.1:{}", model.port);
    env.ok(&["new", vm, "--no-repo", "--detach", "--env", &base]);
    let own = std::net::UdpSocket::bind("0.0.0.0:0").unwrap();
    // Sends nothing; tells which address the host has on its network.
    let own = own
        .connect("192.0.2.1:9")
        .and_then(|()| own.local_addr())
        .map(|a| a.ip().to_string())
        .unwrap_or_else(|_| "127.0.0.2".into());
    let get = |vm: &str, kind: &str, to: &str, port: u16| {
        let port = port.to_string();
        let o = env.ok(&[
            "exec", vm, "--", "sudo", "python3", "-c", PROBE, kind, to, &port,
        ]);
        o.trim().starts_with("answer")
    };
    let vsock = pocket_proto::guest::HOST_PORT as u16;
    let nothing = |vm: &str, but: &[u16]| {
        for port in [model.port, other.port] {
            for to in ["127.0.0.1", own.as_str()] {
                if to != "127.0.0.1" || !but.contains(&port) {
                    assert!(!get(vm, "tcp", to, port), "reached {to}:{port}");
                }
            }
        }
    };

    nothing(vm, &[]);
    assert!(!get(vm, "vsock", "", vsock), "root in the VM got through");
    assert_eq!(model.hits.load(Ordering::SeqCst), 0);

    std::fs::write(&conf, &open).unwrap();
    env.ok(&["stop", vm]);
    env.ok(&["start", vm]);
    assert!(get(vm, "tcp", "127.0.0.1", model.port));
    let mu = "cd /tmp; mu --model llama-cpp/stand-in -p 'Say the word.'";
    let out = env.ok(&["exec", vm, "--", "bash", "-lc", mu]);
    assert!(out.contains(&p.reply), "{out}");
    let paths = model.paths.lock().unwrap().clone();
    assert!(
        paths.iter().any(|p| p.ends_with("/chat/completions")),
        "{paths:?}"
    );
    nothing(vm, &[model.port]);
    assert_eq!(other.hits.load(Ordering::SeqCst), 0);
    // It is not taken for a server of the VM and offered back to the host.
    let ports = env.json(&["port", vm]);
    assert!(
        !ports.to_string().contains(&model.port.to_string()),
        "{ports}"
    );

    // It survives sleep, and is never there for a VM without a network.
    env.ok(&["hibernate", vm]);
    env.ok(&["start", vm]);
    assert!(get(vm, "tcp", "127.0.0.1", model.port));
    let off = &format!("hpoff-{}", std::process::id());
    env.ok(&["new", off, "--no-repo", "--detach", "--net", "offline"]);
    let hits = model.hits.load(Ordering::SeqCst);
    nothing(off, &[]);
    assert!(!get(off, "vsock", "", vsock));

    // Closed again: at once, also for a VM that is running.
    std::fs::write(&conf, &closed).unwrap();
    nothing(vm, &[]);
    assert!(!get(vm, "vsock", "", vsock));
    assert_eq!(model.hits.load(Ordering::SeqCst), hits);
}
