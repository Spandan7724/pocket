//! S3: the open web by default for any program on any image, nothing of the host or its
//! network, and everything in the log.

use std::io::{Read, Write};
use std::net::TcpListener;
use std::time::{Duration, Instant};

use pocket_tests::cli::Env;
use pocket_tests::{kvm_or_skip, registry};

/// debian:stable-slim for amd64 and arm64, pinned so that a cached copy needs no network.
const DEBIAN: &str =
    "debian@sha256:09afc6087a444deec19abd798c3329eb75ced50e45e37455e4fe638ef4bc84db";

fn log(env: &Env, vm: &str) -> Vec<serde_json::Value> {
    let l = env.json(&["logs", vm, "--net", "-n", "500"]);
    l.as_array().unwrap().clone()
}

fn wait_for(env: &Env, vm: &str, host: &str, verdict: &str) -> serde_json::Value {
    let end = Instant::now() + Duration::from_secs(20);
    loop {
        let l = log(env, vm);
        let hit = l
            .iter()
            .find(|e| e["host"] == host && e["verdict"] == verdict && e["kind"] != "dns");
        if let Some(e) = hit {
            return e.clone();
        }
        assert!(
            Instant::now() < end,
            "{host} {verdict} is not in the log: {l:#?}"
        );
        std::thread::sleep(Duration::from_millis(200));
    }
}

/// Images with neither pocket's tools nor `nft` (Debian not even `ip` or `curl`).
const IMAGES: [(&str, &str); 3] = [
    ("--preset", "base"),
    ("--preset", "test"), // the unchanged Alpine mini root file system
    ("--image", DEBIAN),
];

fn new(env: &Env, vm: &str, image: (&str, &str), more: &[&str]) {
    let args = ["new", vm, image.0, image.1, "--no-repo", "--detach"];
    env.ok(&[&args[..], more].concat());
}

/// A plain TCP request in whatever the image has: perl on Debian, busybox on Alpine.
fn get(host: &str, port: u16) -> String {
    format!(
        r#"if command -v perl >/dev/null; then
  perl -MIO::Socket::INET -e '
    my $s = IO::Socket::INET->new(PeerAddr => "{host}", PeerPort => {port}, Timeout => 8) or exit 7;
    $SIG{{ALRM}} = sub {{ exit 8 }}; alarm 15;
    print $s "GET / HTTP/1.0\\r\\nHost: {host}\\r\\n\\r\\n"; my $l = <$s>; defined $l or exit 9; print $l'
else printf 'GET / HTTP/1.0\\r\\nHost: {host}\\r\\n\\r\\n' | timeout 15 nc -w 10 {host} {port} | head -1 | grep .; fi"#
    )
}

#[test]
fn any_program_reaches_the_web_on_any_image() {
    let Some(a) = kvm_or_skip() else { return };
    let env = Env::new("open", a.system.parent().unwrap());
    for (i, image) in IMAGES.into_iter().enumerate() {
        let vm = format!("open{i}-{}", std::process::id());
        new(&env, &vm, image, &[]);
        let sh = |s: &str| env.pocket(&["exec", &vm, "--", "sh", "-c", s]);
        let vars = env.ok(&["exec", &vm, "--", "env"]);
        assert!(!vars.to_lowercase().contains("proxy"), "{image:?}: {vars}");
        let o = sh(&get("example.com", 80));
        let said = String::from_utf8_lossy(&o.stdout).into_owned();
        assert!(
            o.status.success() && said.starts_with("HTTP/1."),
            "{image:?}: {o:?}"
        );
        let e = wait_for(&env, &vm, "example.com", "Allowed");
        assert!(e["bytes_down"].as_u64().unwrap() > 0, "{e}");
        // The VM still has no network card.
        let real = env.ok(&[
            "exec",
            &vm,
            "--",
            "sh",
            "-c",
            "ls -d /sys/class/net/*/device 2>/dev/null; true",
        ]);
        assert_eq!(real, "", "{image:?}");
        // Nothing of pocket's own shows up as a port of the user's.
        assert_eq!(env.json(&["port", &vm]), serde_json::json!([]), "{image:?}");
        env.ok(&["rm", "-f", &vm]);
    }
    // The downloaded image stays for the next VM until the user cleans up.
    let has = |env: &Env| env.ok(&["images"]).contains(&format!("image:{DEBIAN}"));
    assert!(has(&env));
    let said = env.ok(&["pull", DEBIAN]);
    assert!(said.contains("sha256:"), "{said}");
    let plan = env.json(&["gc", "--dry-run"]);
    assert!(
        plan["removed"].to_string().contains("image:debian"),
        "{plan}"
    );
}

/// On the host: a service on loopback, one on every address, and one that greets first.
struct Service {
    port: u16,
    seen: std::sync::Arc<std::sync::atomic::AtomicUsize>,
}

fn service(addr: &str) -> Service {
    let l = TcpListener::bind((addr, 0)).unwrap();
    let port = l.local_addr().unwrap().port();
    let seen: std::sync::Arc<std::sync::atomic::AtomicUsize> = Default::default();
    let n = seen.clone();
    std::thread::spawn(move || {
        for mut s in l.incoming().flatten() {
            n.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let _ = s.write_all(b"HTTP/1.0 200 OK\r\n\r\nhost service\n");
            let _ = s.read(&mut [0u8; 512]);
        }
    });
    Service { port, seen }
}

#[test]
fn the_host_and_its_network_stay_out_of_reach() {
    let Some(a) = kvm_or_skip() else { return };
    let (local, all) = (service("127.0.0.1"), service("0.0.0.0"));
    let env = Env::new("closed", a.system.parent().unwrap())
        .set("POCKETD_TEST_UPSTREAM", "nothing.test=127.0.0.1:9");
    // The machine's own address, as another computer at home would use it.
    let own = std::net::UdpSocket::bind("0.0.0.0:0").and_then(|s| {
        s.connect("192.0.2.1:9")?;
        s.local_addr()
    });
    let own = own
        .map(|a| a.ip().to_string())
        .unwrap_or_else(|_| "10.0.0.1".into());
    let name = std::fs::read_to_string("/proc/sys/kernel/hostname").unwrap();
    for (i, image) in IMAGES.into_iter().enumerate() {
        let vm = format!("shut{i}-{}", std::process::id());
        new(&env, &vm, image, &[]);
        let refused = |host: &str, port: u16| {
            let o = env.pocket(&["exec", &vm, "--", "sh", "-c", &get(host, port)]);
            assert!(
                !o.status.success(),
                "{image:?} reached {host}:{port}: {o:?}"
            );
        };
        for port in [local.port, all.port] {
            // In the VM these are its own; nothing listens there.
            refused("127.0.0.1", port);
            refused("localhost", port);
            // Names and addresses of the host.
            refused(&own, port);
            refused(name.trim(), port);
            refused("rebind.test", port);
            refused("rebind.test", port);
        }
        // A public address when first asked, then this computer: refused for what it is now.
        if i == 0 {
            let e = wait_for(&env, &vm, "rebind.test", "Denied");
            let why = e["reason"].as_str().unwrap();
            assert!(
                why.contains("127.0.0.1") && why.contains("always denied"),
                "{e}"
            );
        }
        for ip in [
            "10.0.0.1",
            "172.16.0.1",
            "192.168.1.1",
            "169.254.169.254",
            "100.100.100.200",
        ] {
            refused(ip, 80);
            let e = wait_for(&env, &vm, ip, "Denied");
            assert!(
                e["reason"].as_str().unwrap().contains("always denied"),
                "{e}"
            );
        }
        // Speaking to the host's proxy port directly, as a hostile VM would.
        for target in [
            "127.0.0.1",
            "[::1]",
            "[::ffff:127.0.0.1]",
            "localhost",
            own.as_str(),
        ] {
            let ask = format!(
                "printf 'CONNECT {target}:{} HTTP/1.1\\r\\n\\r\\n'",
                local.port
            );
            let script = format!(
                "if command -v nc >/dev/null; then {ask} | timeout 10 nc -w 5 127.0.0.1 3128 | head -1; fi"
            );
            let said = env.ok(&["exec", &vm, "--", "sh", "-c", &script]);
            assert!(!said.contains(" 200 "), "{image:?} {target}: {said}");
        }
        env.ok(&["rm", "-f", &vm]);
    }
    for s in [&local, &all] {
        assert_eq!(s.seen.load(std::sync::atomic::Ordering::SeqCst), 0);
    }
}

#[test]
fn every_connection_is_logged_and_strict_stays_strict() {
    let Some(a) = kvm_or_skip() else { return };
    let env = Env::new("netlog", a.system.parent().unwrap());
    let (open, strict) = (
        format!("lo-{}", std::process::id()),
        format!("ls-{}", std::process::id()),
    );
    new(&env, &open, ("--preset", "base"), &[]);
    new(&env, &strict, ("--preset", "base"), &["--net", "strict"]);
    let sh = |vm: &str, s: &str| env.pocket(&["exec", vm, "--", "bash", "-c", s]);

    // A web page, a server that speaks first on another port, an address, a silent connection.
    assert!(
        sh(&open, "curl -sSf -o /dev/null https://example.com/")
            .status
            .success()
    );
    let o = sh(
        &open,
        "timeout 20 bash -c 'exec 3<>/dev/tcp/github.com/22; head -c 4 <&3'",
    );
    assert_eq!(String::from_utf8_lossy(&o.stdout), "SSH-", "{o:?}");
    assert!(
        sh(&open, "curl -s -o /dev/null -k https://1.1.1.1/")
            .status
            .success()
    );
    sh(&open, "exec 3<>/dev/tcp/example.com/443; exec 3>&-");
    for (host, port) in [("example.com", 443), ("github.com", 22), ("1.1.1.1", 443)] {
        assert_eq!(wait_for(&env, &open, host, "Allowed")["port"], port);
    }
    let end = Instant::now() + Duration::from_secs(10);
    while log(&env, &open)
        .iter()
        .filter(|e| e["host"] == "example.com" && e["kind"] != "dns")
        .count()
        < 2
    {
        assert!(
            Instant::now() < end,
            "the silent connection is not in the log"
        );
        std::thread::sleep(Duration::from_millis(200));
    }
    // A connection that stays open shows up while it does.
    env.ok(&[
        "exec",
        &open,
        "--",
        "bash",
        "-c",
        "setsid bash -c 'exec 3<>/dev/tcp/example.org/443; sleep 60' >/dev/null 2>&1 &",
    ]);
    let e = wait_for(&env, &open, "example.org", "Allowed");
    assert!(e["reason"].as_str().unwrap().contains("still open"), "{e}");

    // Strict: only the agents' sites, by name, by address, and whatever the tool does.
    let bare =
        "env -u HTTP_PROXY -u HTTPS_PROXY -u http_proxy -u https_proxy curl -s -m 10 -o /dev/null";
    assert!(
        sh(&strict, &format!("{bare} https://api.anthropic.com/"))
            .status
            .success()
    );
    for url in [
        "https://example.com/",
        "http://1.1.1.1/",
        "https://registry.npmjs.org/",
    ] {
        assert!(
            !sh(&strict, &format!("{bare} {url}")).status.success(),
            "{url}"
        );
        assert!(
            !sh(&strict, &format!("curl -sf -m 10 -o /dev/null {url}"))
                .status
                .success()
        );
    }
    // The name in the greeting must be the allowed one.
    let front = "curl -s -m 10 -o /dev/null --connect-to example.com:443:api.anthropic.com:443 https://example.com/";
    assert!(
        !sh(
            &strict,
            &format!("{bare} {}", &front["curl -s -m 10 -o /dev/null".len()..])
        )
        .status
        .success()
    );
    let l = log(&env, &strict);
    assert!(
        l.iter()
            .all(|e| e["verdict"] == "Denied" || e["host"] == "api.anthropic.com"),
        "{l:#?}"
    );
}

/// An answer to it would go to another VM whose name begins with the same letters.
#[test]
fn a_request_goes_with_its_vm() {
    let Some(a) = kvm_or_skip() else { return };
    let env = Env::new("requests", a.system.parent().unwrap());
    let one = format!("asks-{}", std::process::id());
    let two = format!("{one}-2");
    for vm in [&one, &two] {
        new(&env, vm, ("--preset", "test"), &["--net", "strict"]);
        env.pocket(&["exec", vm, "--", "sh", "-c", &get("example.com", 80)]);
    }
    let all = env.json(&["approvals"]);
    let all = all.as_array().unwrap();
    let old = all.iter().find(|r| r["pocket"] == one.as_str()).unwrap();
    env.ok(&["rm", &one, "--force"]);
    let o = env.pocket(&["approve", &old["id"].to_string(), "--vm"]);
    assert!(!o.status.success(), "its VM is gone");
    let left = env.json(&["approvals"]);
    let left = left.as_array().unwrap();
    assert!(!left.is_empty() && left.iter().all(|r| r["pocket"] == two.as_str()));
}

#[test]
fn what_no_answer_can_open_is_not_asked_about() {
    let Some(a) = kvm_or_skip() else { return };
    let env = Env::new("final", a.system.parent().unwrap());
    let vm = format!("final-{}", std::process::id());
    new(&env, &vm, ("--preset", "test"), &["--net", "strict"]);
    for host in ["192.168.1.1", "169.254.169.254", "example.com"] {
        env.pocket(&["exec", &vm, "--", "sh", "-c", &get(host, 80)]);
    }
    let asked = env.json(&["approvals"]);
    let asked: Vec<_> = asked.as_array().unwrap().iter().collect();
    assert_eq!(asked.len(), 1, "{asked:#?}");
    assert_eq!(asked[0]["what"]["Network"]["host"], "example.com");
    for to in ["192.168.1.1", "192.168.1.1:8080"] {
        let o = env.pocket(&["allow", &vm, to]);
        assert!(!o.status.success());
        let said = String::from_utf8_lossy(&o.stderr);
        assert!(
            said.contains("stays blocked") && said.contains("--net full"),
            "{said}"
        );
    }
}

#[test]
fn a_port_check_does_not_keep_the_vm_awake() {
    let Some(a) = kvm_or_skip() else { return };
    // Accepts, says nothing and never hangs up.
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    std::thread::spawn(move || l.incoming().flatten().collect::<Vec<_>>());
    let env = Env::new("silent", a.system.parent().unwrap()).set(
        "POCKETD_TEST_UPSTREAM",
        &format!("silent.test=127.0.0.1:{port}"),
    );
    let vm = format!("silent-{}", std::process::id());
    new(&env, &vm, ("--preset", "test"), &[]);
    env.pocket(&["exec", &vm, "--", "nc", "-z", "silent.test", "9000"]);
    let end = Instant::now() + Duration::from_secs(40);
    while !log(&env, &vm)
        .iter()
        .any(|e| e["host"] == "silent.test" && e["kind"] != "dns" && e["reason"] == "allowed")
    {
        assert!(Instant::now() < end, "{:#?}", log(&env, &vm));
        std::thread::sleep(Duration::from_millis(300));
    }
}

/// An image as many are: a `PATH` of its own, a link for `resolv.conf`, no certificates.
#[test]
fn an_image_from_a_registry_works_as_it_was_meant() {
    let Some(a) = kvm_or_skip() else { return };
    let assets = a.system.parent().unwrap();
    let env = Env::new("made", assets).set("POCKET_PRESET_CACHE", "");
    let root = env.root.join("layer");
    for d in ["etc/ssl/certs", "opt/tool/bin"] {
        std::fs::create_dir_all(root.join(d)).unwrap();
    }
    let link = root.join("etc/resolv.conf");
    std::os::unix::fs::symlink("../run/systemd/resolve/stub-resolv.conf", link).unwrap();
    std::fs::write(root.join("etc/ssl/certs/.wh.ca-certificates.crt"), "").unwrap();
    let tool = root.join("opt/tool/bin/tool");
    std::fs::write(&tool, "#!/bin/sh\necho tool $GREETING\n").unwrap();
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(&tool, std::fs::Permissions::from_mode(0o755)).unwrap();
    let layer = std::process::Command::new("tar")
        .arg("-C")
        .arg(&root)
        .args(["--owner=0", "--group=0", "-czf", "-", "."])
        .output()
        .unwrap()
        .stdout;
    let base = std::fs::read(assets.join("cache/alpine-minirootfs.tar.gz")).unwrap();
    let config = r#"{"config":{"Env":["PATH=/opt/tool/bin:/usr/sbin:/usr/bin:/sbin:/bin","GREETING=it's here","HOME=/nowhere"]}}"#;
    let reg = registry::start(
        registry::layered(vec![base, layer], config),
        registry::Mood::Fine,
    );
    let name = |tag: &str| format!("{}/made/up:{tag}", reg.host());
    let vm = |n: &str| format!("made{n}-{}", std::process::id());
    new(&env, &vm("1"), ("--image", &name("one")), &[]);
    let sh = |s: &str| env.ok(&["exec", &vm("1"), "--", "sh", "-c", s]);
    assert_eq!(sh("tool"), "tool it's here\n");
    assert_eq!(sh("sh -lc tool"), "tool it's here\n");
    assert_eq!(sh("echo $HOME $REQUESTS_CA_BUNDLE"), "/root\n");
    assert!(sh("cat /etc/resolv.conf").contains("nameserver 127.0.0.1"));
    sh("test -s /usr/local/share/ca-certificates/pocket-ca.crt");

    // A second name for the same image: both stay known, without asking the registry again.
    new(&env, &vm("2"), ("--image", &name("two")), &[]);
    let asked = reg.hits();
    let o = env.pocket(&[
        "new",
        &vm("3"),
        "--image",
        &name("one"),
        "--no-repo",
        "--detach",
        "--allow",
        "example.com",
    ]);
    let said = String::from_utf8_lossy(&o.stderr);
    assert!(
        o.status.success()
            && said
                .lines()
                .any(|l| l.starts_with("network: only the `dev` sites")),
        "a line that stays: {said}"
    );
    new(&env, &vm("4"), ("--image", &name("two")), &[]);
    assert_eq!(reg.hits(), asked);
    let list = env.json(&["images"]);
    let list = list.as_array().unwrap();
    assert_eq!(list.len(), 1, "{list:?}");
    let shown = list[0]["preset"].as_str().unwrap();
    assert!(
        shown.contains(&name("one")) && shown.contains(&name("two")),
        "{shown}"
    );

    // A list of allowed sites is not silently the whole web.
    let info = env.json(&["ls"]);
    let info = info.as_array().unwrap();
    let profile = |n: &str| {
        let i = info.iter().find(|i| i["name"] == vm(n)).unwrap();
        i["net_profile"].as_str().unwrap().to_string()
    };
    assert_eq!((profile("3"), profile("4")), ("dev".into(), "open".into()));

    // What a rule cannot do is said, and an address rule holds.
    let deny = |n: &str, what: &str| {
        let o = env.pocket(&["deny", &vm(n), what]);
        assert!(o.status.success());
        String::from_utf8_lossy(&o.stderr).contains("by name only")
    };
    assert!(deny("4", "example.com") && !deny("4", "198.200.10.0/24") && !deny("3", "x.org"));
}
