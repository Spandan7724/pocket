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
    print("answer" if b"stand-in" in s.recv(4096) else "nothing")
except OSError as e:
    print("nothing", e)
"#;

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
