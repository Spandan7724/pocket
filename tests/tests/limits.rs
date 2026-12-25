//! What one VM does must cost neither the others nor its own connection to pocketd.

use std::time::{Duration, Instant};

use pocket_tests::cli::Env;
use pocket_tests::kvm_or_skip;

fn until<T>(what: &str, mut f: impl FnMut() -> Option<T>) -> T {
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        if let Some(v) = f() {
            return v;
        }
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        std::thread::sleep(Duration::from_millis(200));
    }
}

/// A notification command that writes down what it was told, and its limit of open files.
fn recorder(env: &mut Env) -> std::path::PathBuf {
    use std::os::unix::fs::PermissionsExt;
    let (script, log) = (env.root.join("notify.sh"), env.root.join("notify.log"));
    let text = format!(
        "#!/bin/sh\nprintf '%s | %s\\n' \"files $(ulimit -Sn)\" \"$*\" >> {}\n",
        log.display()
    );
    std::fs::write(&script, text).unwrap();
    std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
    let cmd = script.to_string_lossy().into_owned();
    env.extra.push(("POCKET_NOTIFY_CMD".into(), cmd));
    log
}

#[test]
fn a_long_notification_does_not_cut_the_vm_off() {
    let Some(a) = kvm_or_skip() else { return };
    let mut env = Env::new("longnote", a.system.parent().unwrap());
    let log = recorder(&mut env);
    let vm = format!("longnote-{}", std::process::id());
    let (title, hindi, chinese) = ("T".repeat(300), "क".repeat(500), "漢".repeat(900));
    let say = format!(
        "sleep 1; printf '\\033]777;notify;{title};one\\007'; sleep 2; \
         printf '\\033]9;{hindi}\\007'; sleep 2; printf '\\033]9;{chinese}\\007'; exec sh"
    );
    let args = ["new", &vm, "--preset", "test", "--no-repo", "--detach"];
    env.ok(&[&args[..], &["--", "sh", "-c", &say]].concat());
    for (what, text) in [
        ("the title", "T".repeat(200)),
        ("Hindi", "क".repeat(300)),
        ("Chinese", "漢".repeat(300)),
    ] {
        until(what, || {
            let said = std::fs::read_to_string(&log).unwrap_or_default();
            said.contains(&text).then_some(())
        });
    }
    let t = Instant::now();
    assert_eq!(env.ok(&["exec", &vm, "--", "echo", "here"]).trim(), "here");
    env.ok(&["stop", &vm]);
    assert!(t.elapsed() < Duration::from_secs(20), "{:?}", t.elapsed());
    let log = env.log();
    assert!(
        !log.contains("guest control connection") && !log.contains("not stopped cleanly"),
        "{log}"
    );
}

/// The soft limit of open files of this process, which pocketd begins with.
fn soft_limit(n: u64) -> u64 {
    // SAFETY: both calls get a valid struct.
    unsafe {
        let mut l: libc::rlimit = std::mem::zeroed();
        assert_eq!(libc::getrlimit(libc::RLIMIT_NOFILE, &mut l), 0);
        let old = std::mem::replace(&mut l.rlim_cur, n);
        assert_eq!(libc::setrlimit(libc::RLIMIT_NOFILE, &l), 0);
        old
    }
}

fn soft_limit_of(pid: &str) -> String {
    let l = std::fs::read_to_string(format!("/proc/{pid}/limits")).unwrap();
    let l = l.lines().find(|l| l.starts_with("Max open files")).unwrap();
    l.split_whitespace().nth(3).unwrap().to_string()
}

#[test]
fn a_vm_with_very_many_ports_leaves_the_others_their_network() {
    let Some(a) = kvm_or_skip() else { return };
    let mut env = Env::new("ports", a.system.parent().unwrap());
    let log = recorder(&mut env);
    let old = soft_limit(1024);
    let pid = std::process::id();
    let (evil, victim) = (format!("evil-{pid}"), format!("victim-{pid}"));
    for vm in [&evil, &victim] {
        let args = ["new", vm, "--preset", "base", "--no-repo", "--detach"];
        env.ok(&[&args[..], &["--net", "strict"]].concat());
    }
    soft_limit(old);

    let sh = |vm: &str, s: &str| env.ok(&["exec", vm, "--", "bash", "-c", s]);
    // Any answer of the proxy, a refusal too, shows that pocketd took the connection.
    let connects = || {
        let ask = "curl -s -o /dev/null -w '%{http_code}' -m 10 http://blocked.test/; true";
        assert_eq!(sh(&victim, ask).trim(), "403");
    };
    connects();
    // Connections all the time, to meet every error there is to meet.
    let busy = "import time,urllib.request
while True:
    try: urllib.request.urlopen('http://blocked.test/',timeout=10)
    except Exception: pass
    time.sleep(.05)
";
    let start = "cat > /tmp/busy.py; setsid python3 /tmp/busy.py >/tmp/busy.log 2>&1 </dev/null &";
    let o = env.pocket_stdin(&["exec", &victim, "--", "sh", "-c", start], busy);
    assert!(o.status.success());
    let listen = "import socket,time,resource,os
resource.setrlimit(resource.RLIMIT_NOFILE,(resource.getrlimit(resource.RLIMIT_NOFILE)[1],)*2)
def on(ports):
    l=[]
    for p in ports:
        s=socket.socket(); s.bind(('127.0.0.1',p)); s.listen(1); l.append(s)
    return l
l=on(range(20000,21200))
end=time.time()+90
while not os.path.exists('/tmp/half') and time.time()<end: time.sleep(.1)
for s in l[:600]: s.close()
while not os.path.exists('/tmp/all') and time.time()<end: time.sleep(.1)
";
    let o = env.pocket_stdin(
        &["exec", &evil, "--", "sh", "-c", "cat > /tmp/listen.py"],
        listen,
    );
    assert!(o.status.success());
    sh(
        &evil,
        "setsid python3 /tmp/listen.py >/tmp/listen.log 2>&1 </dev/null &",
    );
    let ports = || -> Vec<u64> {
        let v = env.json(&["port", &evil]);
        let v = v.as_array().unwrap().iter();
        v.map(|p| p["guest"].as_u64().unwrap()).collect()
    };
    let told = || std::fs::read_to_string(&log).unwrap_or_default();
    until("many ports", || (ports().len() >= 100).then_some(()));
    // pocketd hears of all of them.
    std::thread::sleep(Duration::from_secs(8));
    connects();
    until("the notice", || told().contains("ports").then_some(()));
    let open = ports();
    assert!((100..=300).contains(&open.len()), "{}", open.len());
    // Ports that close make room for those that had to wait.
    sh(&evil, "touch /tmp/half");
    until("the waiting ports", || {
        let now = ports();
        (now.len() == open.len() && now.iter().all(|p| *p >= 20600)).then_some(())
    });
    sh(&evil, "touch /tmp/all");
    until("no port", || ports().is_empty().then_some(()));
    connects();
    let notices = told().lines().filter(|l| l.contains("ports")).count();
    assert_eq!(notices, 1, "{}", told());

    // pocketd raises its limit; what it starts has the one it came with.
    let daemon = env.daemon_pid().to_string();
    assert_ne!(soft_limit_of(&daemon), "1024");
    assert!(told().contains("files 1024 |"), "{}", told());
    let id = env.api_socket(&evil);
    let id = id.parent().unwrap().to_string_lossy().into_owned();
    let vmms: Vec<_> = std::fs::read_dir("/proc")
        .unwrap()
        .flatten()
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .filter(|p| {
            let cmd = std::fs::read(format!("/proc/{p}/cmdline")).unwrap_or_default();
            p.parse::<u32>().is_ok() && String::from_utf8_lossy(&cmd).contains(&id)
        })
        .collect();
    assert!(!vmms.is_empty());
    for p in vmms {
        assert_eq!(soft_limit_of(&p), "1024");
    }
}
