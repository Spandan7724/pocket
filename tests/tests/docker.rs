//! S9: Docker inside a VM, when `setup` was asked for it.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use pocket_tests::cli::Env;
use pocket_tests::kvm_or_skip;

/// An installation with Docker, its data on a disk: images are large.
fn with_docker(tag: &str, assets: &Path) -> Env {
    set_up(pocket_tests::downloads::cached(empty(tag, assets)))
}

fn empty(tag: &str, assets: &Path) -> Env {
    Env::new(tag, assets).untouched().data_on_disk()
}

fn set_up(env: Env) -> Env {
    let how = ["setup", "--yes", "--agents", "none", "--docker"];
    env.ok(&[&how[..], &["--memory", "2G"]].concat());
    env
}

fn sh(env: &Env, vm: &str, script: &str) -> String {
    env.ok(&["exec", vm, "--", "bash", "-c", script])
}

const COMPOSE: &str = "\
services:
  db:
    image: postgres:17-alpine
    restart: always
    environment: { POSTGRES_PASSWORD: example }
    volumes: [ \"data:/var/lib/postgresql/data\" ]
    healthcheck: { test: pg_isready -h 127.0.0.1 -U postgres, interval: 1s, retries: 60 }
  web:
    image: postgres:17-alpine
    depends_on: { db: { condition: service_healthy } }
    environment: { PGPASSWORD: example }
    ports: [ \"8080:8080\" ]
    volumes: [ \".:/src:ro\" ]
    command: sh /src/serve.sh
volumes: { data: {} }
";

/// Answers every request with a number out of the database, which it finds by its name.
const SERVE: &str = r#"[ "$1" = answer ] || while :; do nc -l -p 8080 -e sh "$0" answer; done
read -r request
printf 'HTTP/1.0 200 OK\r\n\r\nsum=%s\n' "$(psql -h db -U postgres -Atc 'select sum(n) from t' 2>&1)""#;

/// As when the VM has too little memory for it.
#[test]
fn docker_commands_end_when_docker_is_killed_again_and_again() {
    let Some(a) = kvm_or_skip() else { return };
    let env = empty("dockkill", a.system.parent().unwrap()).with_templates(0);
    let env = set_up(pocket_tests::downloads::cached(env));
    env.ok(&["new", "dock", "--no-repo", "--detach"]);
    let sh = |s: &str| sh(&env, "dock", s);
    let starter = "/usr/local/lib/pocket/dockerd";
    sh(&format!(
        "sudo mv {starter} {starter}.real && printf '#!/bin/sh\\nkill -9 $$\\n' | sudo tee {starter} && \
         sudo chmod 755 {starter}"
    ));
    let said = sh("timeout 60 docker ps 2>&1; echo $?");
    assert!(said.trim().ends_with("\n1"), "{said}");
    // It works again once it can run.
    sh(&format!("sudo mv {starter}.real {starter}"));
    sh("timeout 60 docker ps");
}

#[test]
fn hello_world_and_a_compose_project_with_a_database() {
    let Some(a) = kvm_or_skip() else { return };
    let env = empty("docker", a.system.parent().unwrap()).with_templates(0);
    let env = set_up(pocket_tests::downloads::cached(env));
    let vm = "dock";
    env.ok(&["new", vm, "--no-repo", "--detach"]);
    let sh = |s: &str| sh(&env, vm, s);
    assert_eq!(sh("pgrep dockerd || echo not yet"), "not yet\n");

    // As the user, without sudo and without waiting for anything.
    let said = sh("docker run --rm hello-world");
    assert!(said.contains("Hello from Docker!"), "{said}");
    // Layers on overlay, not copied one by one; and not inside the root overlay.
    let info = sh("docker info -f '{{.Driver}} {{.CgroupVersion}}'");
    assert!(
        info.contains("overlay") && info.trim().ends_with('2'),
        "{info}"
    );

    sh(&format!(
        "mkdir ~/shop && cd ~/shop && cat > compose.yaml <<'E'\n{COMPOSE}E\ncat > serve.sh <<'E'\n{SERVE}\nE"
    ));
    let said = sh("cd ~/shop && docker compose up -d --wait 2>&1 && docker compose ps");
    assert!(said.contains("healthy"), "{said}");
    let sql = "create table t(n int); insert into t select generate_series(1, 100)";
    sh(&format!(
        "cd ~/shop && docker compose exec -T db psql -U postgres -c '{sql}'"
    ));
    let ask = "curl -s --retry 20 --retry-all-errors --retry-delay 1 -m 5 http://127.0.0.1:8080/";
    assert_eq!(sh(ask), "sum=5050\n");

    // An image of one's own; the build reaches the web by name.
    let build = "mkdir ~/img && cd ~/img && printf 'FROM alpine\\nRUN wget -q -O /page http://example.com/\\n' > Dockerfile \
                 && docker build -q -t mine . >/dev/null && docker run --rm mine cat /page";
    assert!(sh(build).to_lowercase().contains("<html"));

    // Asleep and awake again, everything goes on.
    env.ok(&["hibernate", vm]);
    assert_eq!(sh(ask), "sum=5050\n");

    // After a full stop, what is to run always does, without anyone calling Docker. Every
    // container was asked to end first, also with one among them that does not listen (`web`).
    let clean = "trap 'exit 7' TERM; while :; do sleep 0.1; done";
    sh(&format!(
        "docker run -d --name clean alpine sh -c \"{clean}\""
    ));
    env.ok(&["stop", vm]);
    env.ok(&["start", vm]);
    let end = Instant::now() + Duration::from_secs(60);
    while !sh("pgrep -x postgres | head -1; true").contains(|c: char| c.is_ascii_digit()) {
        assert!(Instant::now() < end, "the database did not come back");
        std::thread::sleep(Duration::from_millis(500));
    }
    assert_eq!(sh("docker inspect -f '{{.State.ExitCode}}' clean"), "7\n");
    assert!(
        sh("docker logs $(docker ps -aqf name=db) 2>&1").contains("database system is shut down")
    );
    sh("cd ~/shop && docker compose up -d --wait 2>&1");
    assert_eq!(sh(ask), "sum=5050\n");
    // Killed, or in a copy of the VM, whose processes do not go on, it starts again by itself.
    let database = |vm: &str, but: &str| {
        let end = Instant::now() + Duration::from_secs(60);
        loop {
            let now = self::sh(&env, vm, "pgrep -xo postgres; true");
            if !now.trim().is_empty() && now != but {
                return now;
            }
            assert!(Instant::now() < end, "{vm}: no database");
            std::thread::sleep(Duration::from_millis(300));
        }
    };
    let before = database(vm, "");
    sh("sudo pkill -9 dockerd; sudo pkill -9 containerd; sudo pkill -9 postgres; true");
    database(vm, &before);
    sh("cd ~/shop && docker compose up -d --wait 2>&1");
    env.ok(&["save", vm, "--as", "shop"]);
    env.ok(&["new", "copy", "--template", "shop", "--no-repo", "--detach"]);
    database("copy", "");
    env.ok(&["rm", "copy", "--force"]);
    sh("cd ~/shop && docker compose down -v 2>&1");
    assert_eq!(sh("docker ps -q | wc -l"), "0\n");
}

/// pocket looks into the VM's connections to the host of a project's origin. A container would not
/// trust its certificate, so there it only passes them on.
#[test]
fn containers_reach_sites_that_pocket_looks_into() {
    let Some(a) = kvm_or_skip() else { return };
    // Without the cache of downloads, whose certificate only the VM would trust.
    let env = set_up(empty("dockhub", a.system.parent().unwrap()));
    let dir = env.root.join("home/app");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("a.txt"), "a\n").unwrap();
    for args in [
        &["init", "-q"][..],
        &[
            "remote",
            "add",
            "origin",
            "https://gitlab.com/gitlab-org/gitlab",
        ],
        &["add", "."],
        &[
            "-c",
            "user.name=T",
            "-c",
            "user.email=t@example.com",
            "commit",
            "-qm",
            "one",
        ],
    ] {
        let mut git = std::process::Command::new("git");
        assert!(git.args(args).current_dir(&dir).status().unwrap().success());
    }
    env.ok(&["new", "app", "--folder", dir.to_str().unwrap(), "--detach"]);
    let issuer =
        "curl -sSo /dev/null -w '%{certs}' https://gitlab.com/robots.txt | grep -m1 -i issuer";
    let said = sh(&env, "app", issuer).to_lowercase();
    assert!(said.contains("pocket"), "{said}");
    let get = "wget -O- https://gitlab.com/robots.txt | grep -m1 -i user-agent";
    let run = format!("docker run --rm alpine sh -c '{get}'");
    let o = env.pocket(&["exec", "app", "--", "bash", "-c", &run]);
    let said = String::from_utf8_lossy(&o.stdout).to_lowercase();
    assert!(said.contains("user-agent"), "{o:?}");
    let l = env.json(&["logs", "app", "--net", "-n", "500"]);
    let l = l.as_array().unwrap();
    let of = |kind: &str| {
        l.iter()
            .any(|e| e["host"] == "gitlab.com" && e["kind"] == kind)
    };
    assert!(of("container"), "{l:#?}");

    // Where pocket's proxy is the only way out, images come through that.
    std::fs::write(
        dir.join("pocket.toml"),
        "version = 1\n[network]\nmode = \"proxy\"\n",
    )
    .unwrap();
    let folder = dir.to_str().unwrap();
    env.ok(&["new", "proxied", "--folder", folder, "--detach"]);
    let said = sh(&env, "proxied", "docker run --rm hello-world");
    assert!(said.contains("Hello from Docker!"), "{said}");
}

fn service(addr: &str) -> (u16, Arc<AtomicUsize>) {
    let l = TcpListener::bind((addr, 0)).unwrap();
    let port = l.local_addr().unwrap().port();
    let seen: Arc<AtomicUsize> = Default::default();
    let n = seen.clone();
    std::thread::spawn(move || {
        for mut s in l.incoming().flatten() {
            n.fetch_add(1, Ordering::SeqCst);
            let _ = s.write_all(b"HTTP/1.0 200 OK\r\n\r\nhost service\n");
            let _ = s.read(&mut [0u8; 512]);
        }
    });
    (port, seen)
}

/// What `tests/network.rs` tries from a VM, from a container in one.
#[test]
fn containers_have_the_network_rules_of_their_vm() {
    let Some(a) = kvm_or_skip() else { return };
    let (local, all) = (service("127.0.0.1"), service("0.0.0.0"));
    let env = with_docker("docknet", a.system.parent().unwrap());
    let own = std::net::UdpSocket::bind("0.0.0.0:0").and_then(|s| {
        s.connect("192.0.2.1:9")?;
        s.local_addr()
    });
    let own = own.map_or("10.0.0.1".into(), |a| a.ip().to_string());
    let udp = std::net::UdpSocket::bind("0.0.0.0:0").unwrap();
    udp.set_read_timeout(Some(Duration::from_millis(300)))
        .unwrap();
    let port = udp.local_addr().unwrap().port();
    env.ok(&["new", "open", "--no-repo", "--detach"]);
    env.ok(&["deny", "open", "example.org"]);
    env.ok(&[
        "new",
        "strict",
        "--no-repo",
        "--detach",
        "--net",
        "strict",
        "--allow",
        "mirror.gcr.io",
    ]);
    let log = |vm: &str| {
        let l = env.json(&["logs", vm, "--net", "-n", "500"]);
        l.as_array().unwrap().clone()
    };
    let logged = |vm: &str, host: &str, verdict: &str| {
        let end = Instant::now() + Duration::from_secs(20);
        while !log(vm)
            .iter()
            .any(|e| e["host"] == host && e["verdict"] == verdict)
        {
            assert!(
                Instant::now() < end,
                "{vm} {host} {verdict}: {:#?}",
                log(vm)
            );
            std::thread::sleep(Duration::from_millis(200));
        }
    };
    // The profile of common sources has Docker's own images.
    env.ok(&["new", "dev", "--no-repo", "--detach", "--net", "dev"]);
    sh(
        &env,
        "dev",
        "docker run --rm hello-world | grep 'Hello from Docker!'",
    );
    env.ok(&["stop", "dev"]);
    let gateways = "$(ip route | awk '/default/ {print $3}')";
    // The usual network of a container, one of a project's own, and the VM's itself.
    for net in ["bridge", "mine", "host"] {
        let run = |vm: &str, script: &str| {
            let c = format!(
                "docker network create mine >/dev/null 2>&1; docker run --rm --privileged --network {net} alpine sh -c \"$0\""
            );
            env.pocket(&["exec", vm, "--", "bash", "-c", &c, script])
        };
        let get = |host: &str, port: u16| {
            format!(
                "timeout 15 wget -S -T 8 -O /dev/null http://{host}:{port}/ 2>&1 | grep -m1 HTTP/1"
            )
        };
        let o = run("open", &get("example.com", 80));
        assert!(
            String::from_utf8_lossy(&o.stdout).contains("200 OK"),
            "{net}: {o:?}"
        );
        logged("open", "example.com", "Allowed");
        let refused = |vm: &str, host: &str, port: u16| {
            let o = run(vm, &get(host, port));
            assert!(
                !o.status.success(),
                "{net}: {vm} reached {host}:{port}: {o:?}"
            );
        };
        for port in [local.0, all.0] {
            for host in ["127.0.0.1", gateways, own.as_str(), "host.docker.internal"] {
                refused("open", host, port);
            }
        }
        for ip in ["10.0.0.1", "192.168.1.1", "169.254.169.254"] {
            refused("open", ip, 80);
            logged("open", ip, "Denied");
        }
        refused("open", "example.org", 80);
        logged("open", "example.org", "Denied");
        // Other ways out than TCP through the usual route.
        let o = run("open", "ping -c 1 -W 2 1.1.1.1");
        assert!(!o.status.success(), "{net}: {o:?}");
        // Observe delivery on the host. A silent UDP service says nothing about reachability.
        let o = run(
            "open",
            &format!(
                "ip route add 1.0.0.0/8 via 10.77.0.1 2>/dev/null; timeout 2 busybox ntpd -n -d -q -p {own}:{port}"
            ),
        );
        assert!(
            matches!(o.status.code(), Some(124 | 137 | 143)),
            "{net}: {o:?}"
        );
        let mut b = [0; 512];
        let e = udp
            .recv_from(&mut b)
            .expect_err("container UDP reached the host");
        assert!(matches!(
            e.kind(),
            std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
        ));

        for host in ["example.com", "1.1.1.1"] {
            refused("strict", host, 80);
        }
        logged("strict", "1.1.1.1", "Denied");
    }
    let l = log("strict");
    assert!(
        l.iter()
            .all(|e| e["verdict"] == "Denied" || e["host"] == "mirror.gcr.io"),
        "{l:#?}"
    );
    for (_, seen) in [&local, &all] {
        assert_eq!(seen.load(Ordering::SeqCst), 0);
    }
    // A port that a container opens is reached from the host like any other of the VM.
    env.ok(&[
        "exec",
        "open",
        "--",
        "docker",
        "run",
        "-d",
        "-p",
        "8099:80",
        "alpine",
        "sh",
        "-c",
        "while :; do printf 'HTTP/1.0 200 OK\\r\\n\\r\\nin a container\\n' | nc -l -p 80; done",
    ]);
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let host = l.local_addr().unwrap().port();
    drop(l);
    env.ok(&["port", "open", &format!("8099:{host}")]);
    let end = Instant::now() + Duration::from_secs(20);
    loop {
        let mut said = String::new();
        if let Ok(mut s) = TcpStream::connect(("127.0.0.1", host)) {
            let _ = s.write_all(b"GET / HTTP/1.0\r\n\r\n");
            let _ = s.read_to_string(&mut said);
        }
        if said.contains("in a container") {
            break;
        }
        assert!(Instant::now() < end, "{said:?}");
        std::thread::sleep(Duration::from_millis(300));
    }
}

#[test]
fn nothing_of_docker_is_there_without_the_setting() {
    let Some(a) = kvm_or_skip() else { return };
    let env = Env::new("nodock", a.system.parent().unwrap()).untouched();
    env.ok(&["setup", "--yes", "--agents", "none", "--memory", "2G"]);
    env.ok(&["new", "plain", "--no-repo", "--detach"]);
    let found = sh(
        &env,
        "plain",
        "ls -d /usr/bin/*docker* /usr/*bin/containerd* /usr/*bin/runc /etc/docker /var/lib/docker \
         /var/lib/containerd /run/docker* /usr/local/lib/pocket/dockerd ~/.docker 2>/dev/null; \
         dpkg -l | grep -iE 'docker|containerd|runc'; ip link | grep -i docker; pgrep -l docker; true",
    );
    assert_eq!(found, "");
}
