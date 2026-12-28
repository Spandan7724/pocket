use std::io::{Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixStream;

use pocket_tests::cli::Env;
use pocket_tests::kvm_or_skip;

fn uid() -> u32 {
    unsafe { libc::getuid() }
}

fn assets() -> Option<std::path::PathBuf> {
    let a = kvm_or_skip()?;
    Some(a.system.parent().unwrap().to_path_buf())
}

/// The one scope of the pocket `name`; scope names end in the pocket's id.
fn scope_dir(name: &str) -> std::path::PathBuf {
    let slice = format!(
        "/sys/fs/cgroup/user.slice/user-{0}.slice/user@{0}.service/pocket.slice",
        uid()
    );
    let found: Vec<_> = std::fs::read_dir(slice)
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| {
            let n = p.file_name().unwrap().to_string_lossy().into_owned();
            n.starts_with(&format!("pocket-{name}-")) && n.ends_with(".scope")
        })
        .collect();
    assert_eq!(found.len(), 1, "{found:?}");
    found[0].clone()
}

/// Two data folders of one user can hold pockets of the same name.
#[test]
fn pockets_of_the_same_name_in_two_data_folders_do_not_meet() {
    let Some(assets) = assets() else { return };
    let (a, b) = (Env::new("same-a", &assets), Env::new("same-b", &assets));
    let name = format!("same-{}", std::process::id());
    for env in [&a, &b] {
        env.ok(&["new", &name, "--preset", "test", "--no-repo", "--detach"]);
    }
    // Recreate the durable state between spawn and recording the process.
    a.ok(&["daemon", "stop"]);
    let script = "import sqlite3,sys; c=sqlite3.connect(sys.argv[1]); assert c.execute(\"UPDATE pockets SET state='creating',vm_json=NULL WHERE name=? AND vm_json IS NOT NULL\",(sys.argv[2],)).rowcount==1; c.commit()";
    assert!(
        std::process::Command::new("python3")
            .args(["-I", "-c", script])
            .arg(a.root.join("data/pocket/state.db"))
            .arg(&name)
            .status()
            .unwrap()
            .success()
    );
    a.ok(&["rm", "-f", &name]);
    let _ = scope_dir(&name);
    assert_eq!(b.ok(&["exec", &name, "--", "echo", "alive"]), "alive\n");
    b.ok(&["rm", "-f", &name]);
}

#[test]
fn boot_via_rpc_exec_uname_and_cgroup_limits() {
    let Some(assets) = assets() else { return };
    let env = Env::new("e2e", &assets);
    assert!(!env.socket().exists());
    let name = format!("e2e-{}", std::process::id());
    env.ok(&[
        "new",
        &name,
        "--preset",
        "test",
        "--no-repo",
        "--detach",
        "--cpus",
        "2",
        "--mem",
        "1G",
    ]);
    // The first command auto-started the daemon on a private 0600 socket.
    let mode = std::fs::metadata(env.socket())
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(mode, 0o600);
    let out = env.ok(&["exec", &name, "--", "uname", "-a"]);
    assert!(out.starts_with("Linux ") && out.contains(&name), "{out}");
    let o = env.pocket(&["exec", &name, "--", "sh", "-c", "echo err >&2; exit 42"]);
    assert_eq!(o.status.code(), Some(42));
    assert_eq!(String::from_utf8_lossy(&o.stderr), "err\n");

    let ls = env.json(&["ls"]);
    assert_eq!(ls[0]["name"], name.as_str());
    assert_eq!(ls[0]["state"], "Running");
    assert!(
        ls[0]["disk_used_bytes"].as_u64().unwrap() < 50 << 20,
        "{ls}"
    );

    if pocket_vmm::cgroup::systemd_scopes_available() {
        let cg = scope_dir(&name);
        let read = |f: &str| {
            std::fs::read_to_string(cg.join(f))
                .unwrap()
                .trim()
                .to_string()
        };
        eprintln!(
            "{}: memory.max={} cpu.max={} pids.max={}",
            cg.display(),
            read("memory.max"),
            read("cpu.max"),
            read("pids.max")
        );
        assert_eq!(read("memory.max"), ((1024u64 + 1024) << 20).to_string());
        assert_eq!(read("cpu.max"), "200000 100000");
        assert_eq!(read("pids.max"), "4096");
        let procs = read("cgroup.procs");
        let pid: u32 = procs.lines().next().unwrap().parse().unwrap();
        let exe = std::fs::read_link(format!("/proc/{pid}/exe")).unwrap();
        assert!(
            exe.ends_with("cloud-hypervisor"),
            "{exe:?} in the pocket scope"
        );
    }

    env.ok(&["stop", &name]);
    assert_eq!(env.json(&["ls"])[0]["state"], "Stopped");
    let o = env.pocket(&["exec", &name, "--", "true"]);
    assert_eq!(
        o.status.code(),
        Some(5),
        "exec on a stopped pocket is InvalidState"
    );
    assert!(String::from_utf8_lossy(&o.stderr).contains("pocket start"));
    env.ok(&["start", &name]);
    assert_eq!(env.ok(&["exec", &name, "--", "echo", "again"]), "again\n");
    env.ok(&["rm", "-f", &name]);
    assert!(env.json(&["ls"]).as_array().unwrap().is_empty());
}

#[test]
fn state_survives_daemon_restart_and_dead_vms_are_marked_broken() {
    let Some(assets) = assets() else { return };
    let env = Env::new("readopt", &assets);
    let (a, b) = (
        format!("ra-{}", std::process::id()),
        format!("rb-{}", std::process::id()),
    );
    for n in [&a, &b] {
        env.ok(&["new", n, "--preset", "test", "--no-repo", "--detach"]);
    }
    env.ok(&["exec", &a, "--", "sh", "-c", "echo persisted > /root/mark"]);
    let pid_of = |n: &str| -> u32 {
        std::fs::read_to_string(scope_dir(n).join("cgroup.procs"))
            .unwrap()
            .lines()
            .next()
            .unwrap()
            .parse()
            .unwrap()
    };
    let b_pid = pid_of(&b);
    env.ok(&["daemon", "stop"]);
    // While the daemon is down, one VM dies.
    unsafe { libc::kill(b_pid as i32, libc::SIGKILL) };
    std::thread::sleep(std::time::Duration::from_millis(300));
    let ls = env.json(&["ls"]);
    let state = |n: &str| {
        ls.as_array()
            .unwrap()
            .iter()
            .find(|p| p["name"] == n)
            .unwrap()["state"]
            .clone()
    };
    assert_eq!(state(&a), "Running", "{ls}");
    let broken = state(&b);
    eprintln!("{b}: {broken}");
    assert!(
        broken["Broken"]["reason"]
            .as_str()
            .unwrap()
            .contains("re-adopt"),
        "{broken}"
    );
    // The surviving VM was re-adopted: exec, sessions and its data still work.
    assert_eq!(
        env.ok(&["exec", &a, "--", "cat", "/root/mark"]),
        "persisted\n"
    );
    assert!(env.ok(&["sessions", &a]).contains("shell"));
    assert!(env.log().contains("re-adopted running VM"));
}

/// After an update of pocket, VMs of the old version may still run.
#[test]
fn a_vm_of_another_version_never_shares_its_disk_and_never_stays_behind() {
    let Some(assets) = assets() else { return };
    let env = Env::new("otherver", &assets);
    let other = env.root.join("other-version");
    let env = env.set("POCKETD_TEST_OTHER_PROTO", other.to_str().unwrap());
    let vms = ["oa", "ob", "oc", "od"].map(|n| format!("{n}-{}", std::process::id()));
    let mut pids = vec![];
    for n in &vms {
        env.ok(&["new", n, "--preset", "test", "--no-repo", "--detach"]);
        // The last writes are only in the VM's memory: nothing here waits for the disk, and
        // the kernel does not get to it by itself.
        let write = "echo 90000 > /proc/sys/vm/dirty_writeback_centisecs; \
                     echo 90000 > /proc/sys/vm/dirty_expire_centisecs; echo kept > /root/mark";
        env.ok(&["exec", n, "--", "sh", "-c", write]);
        let procs = std::fs::read_to_string(scope_dir(n).join("cgroup.procs")).unwrap();
        pids.push(procs.lines().next().unwrap().parse::<i32>().unwrap());
    }
    // SAFETY: signal 0 only asks whether the process exists.
    let runs = |pid: i32| unsafe { libc::kill(pid, 0) } == 0;
    env.ok(&["daemon", "stop"]);
    std::fs::write(&other, "").unwrap();
    let ls = env.ok(&["ls"]);
    assert!(ls.contains("another version of pocket"), "{ls}");
    assert!(ls.contains(&format!("pocket start {}", vms[0])), "{ls}");
    assert!(
        pids.iter().all(|p| runs(*p)),
        "nothing ends without being asked"
    );

    env.ok(&["rm", &vms[0], "--force"]);
    assert!(!runs(pids[0]), "the VM of a removed pocket still runs");
    env.ok(&["stop", &vms[1]]);
    assert!(!runs(pids[1]));
    std::fs::remove_file(&other).unwrap();
    for n in &vms[1..3] {
        env.ok(&["start", n]);
        assert_eq!(env.ok(&["exec", n, "--", "cat", "/root/mark"]), "kept\n");
    }
    assert!(!runs(pids[2]), "two VMs on one disk");
    // Back on the version that started it, the last one goes on as it was.
    env.ok(&["daemon", "stop"]);
    assert_eq!(
        env.ok(&["exec", &vms[3], "--", "cat", "/root/mark"]),
        "kept\n"
    );
    assert!(runs(pids[3]));

    // Asleep during the update: its files are there, and whoever comes first is told the rest.
    for args in [
        &["exec", &vms[3], "--", "cat", "/root/mark"][..],
        &["start", &vms[3]],
    ] {
        env.ok(&[
            "exec",
            &vms[3],
            "--",
            "sh",
            "-c",
            "sleep 1000 & echo kept > /root/mark",
        ]);
        env.ok(&["hibernate", &vms[3]]);
        std::fs::write(&other, "once").unwrap();
        let o = env.pocket(args);
        let said = String::from_utf8_lossy(&o.stderr).into_owned();
        assert!(o.status.success(), "{said}");
        assert!(!other.exists());
        assert!(said.contains("started again from its disk"), "{said}");
        let look = "cat /root/mark; pgrep sleep || echo gone";
        let left = env.ok(&["exec", &vms[3], "--", "sh", "-c", look]);
        assert_eq!(left, "kept\ngone\n");
    }
}

/// The disk of the log is full. The command that started pocketd is gone, and with it the other
/// end of its stderr.
#[test]
fn a_log_that_cannot_be_written_stops_nothing() {
    let Some(assets) = assets() else { return };
    let env = Env::new("nolog", &assets);
    let log = env.root.join("state/pocket/pocketd.log");
    std::fs::create_dir_all(log.parent().unwrap()).unwrap();
    std::os::unix::fs::symlink("/dev/full", &log).unwrap();
    env.ok(&["ls"]);
    let pid = env.daemon_pid();
    for name in ["one", "two", "three"] {
        // Storing a secret is logged.
        let o = std::process::Command::new("sh")
            .args(["-c", "echo value | timeout 20 \"$@\"", "sh"])
            .arg(env.cmd("pocket").get_program())
            .args(["secrets", "add", name, "--host", "example.com"])
            .envs(
                env.cmd("pocket")
                    .get_envs()
                    .filter_map(|(k, v)| Some((k, v?))),
            )
            .output()
            .unwrap();
        assert!(o.status.success(), "{o:?}");
        env.ok(&["ls"]);
    }
    assert_eq!(env.daemon_pid(), pid);
    env.ok(&["daemon", "stop"]);
}

/// The new version speaks to the old pocketd, but its fixes are not at work yet.
#[test]
fn a_pocketd_from_before_an_update_is_named() {
    let Some(assets) = assets() else { return };
    let env = Env::new("oldd", &assets).set("POCKETD_TEST_VERSION", "0.0.0-old");
    let o = env.pocket(&["ls"]);
    let said = String::from_utf8_lossy(&o.stderr).into_owned();
    assert!(o.status.success());
    assert!(said.contains("pocketd 0.0.0-old still runs"), "{said}");
    assert!(said.contains("pocket daemon restart"), "{said}");
    let before = env.daemon_pid();
    let said = env.ok(&["daemon", "restart"]);
    assert!(said.contains("running"), "{said}");
    assert_ne!(env.daemon_pid(), before);
    env.ok(&["daemon", "stop"]);
    let said = env.ok(&["daemon", "restart"]);
    assert!(said.contains("not running"), "{said}");
}

#[test]
fn rpc_handshake_rejects_version_mismatch() {
    let Some(assets) = assets() else { return };
    let env = Env::new("rpc", &assets);
    let _ = env.pocket(&["ls"]);
    let mut s = UnixStream::connect(env.socket()).unwrap();
    let hello = br#"{"Hello":{"proto_version":999,"client":"test"}}"#;
    s.write_all(&(hello.len() as u32).to_be_bytes()).unwrap();
    s.write_all(hello).unwrap();
    let mut len = [0u8; 4];
    s.read_exact(&mut len).unwrap();
    let mut buf = vec![0u8; u32::from_be_bytes(len) as usize];
    s.read_exact(&mut buf).unwrap();
    let reply = String::from_utf8(buf).unwrap();
    eprintln!("{reply}");
    assert!(
        reply.contains("VersionMismatch") && reply.contains("hint"),
        "{reply}"
    );
}

#[test]
fn daemon_stop_stops_a_daemon_of_another_rpc_version() {
    let env = Env::new("oldrpc", &std::env::temp_dir());
    std::fs::create_dir_all(env.socket().parent().unwrap()).unwrap();
    let path = env.socket();
    let path = path.as_os_str().as_encoded_bytes();
    let mut addr: libc::sockaddr_un = unsafe { std::mem::zeroed() };
    addr.sun_family = libc::AF_UNIX as libc::sa_family_t;
    for (d, s) in addr.sun_path.iter_mut().zip(path) {
        *d = *s as libc::c_char;
    }
    let fd = unsafe { libc::socket(libc::AF_UNIX, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0) };
    let rc = unsafe {
        libc::bind(
            fd,
            (&raw const addr).cast(),
            std::mem::size_of::<libc::sockaddr_un>() as libc::socklen_t,
        )
    };
    assert_eq!(rc, 0);
    // The stand-in daemon must be its own process, and it must call listen() itself:
    // SO_PEERCRED reports the listening process, which `daemon stop` signals. The child
    // only makes raw syscalls (no allocation after fork).
    let pid = unsafe { libc::fork() };
    assert!(pid >= 0);
    if pid == 0 {
        unsafe { libc::listen(fd, 8) };
        loop {
            let c = unsafe { libc::accept(fd, std::ptr::null_mut(), std::ptr::null_mut()) };
            if c >= 0 {
                unsafe { libc::close(c) };
            }
        }
    }
    unsafe { libc::close(fd) };
    // Until the child listens, connects are refused and the CLI would start a real pocketd.
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    while UnixStream::connect(env.socket()).is_err() {
        assert!(std::time::Instant::now() < deadline);
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
    let o = env.pocket(&["daemon", "status"]);
    assert!(
        String::from_utf8_lossy(&o.stdout).contains(&format!("pid {pid}")),
        "status names the unreachable daemon"
    );
    assert!(env.ok(&["daemon", "stop"]).contains("pocketd stopped"));
    let mut st = 0;
    assert_eq!(unsafe { libc::waitpid(pid, &mut st, 0) }, pid);
    assert!(libc::WIFSIGNALED(st) && libc::WTERMSIG(st) == libc::SIGTERM);
    std::fs::remove_file(env.socket()).unwrap();
}

#[test]
fn doctor_reports_checks_and_fixes() {
    let Some(assets) = assets() else { return };
    let env = Env::new("doctor", &assets);
    let out = env.ok(&["doctor"]);
    for name in [
        "kvm",
        "cgroups",
        "reflink",
        "disk space",
        "assets",
        "versions",
        "mkfs.erofs",
    ] {
        assert!(
            out.lines().any(|l| l
                .split_whitespace()
                .skip(1)
                .collect::<Vec<_>>()
                .join(" ")
                .starts_with(name)),
            "{name} missing:\n{out}"
        );
    }
    assert!(
        out.contains(&format!(
            "guest protocol v{}",
            pocket_proto::guest::PROTO_VERSION
        )) && out.contains("cloud-hypervisor 54"),
        "{out}"
    );
    let checks = env.json(&["doctor"]);
    assert!(
        checks
            .as_array()
            .unwrap()
            .iter()
            .all(|c| c["ok"] == true || c["fix"].is_string())
    );

    // Broken host: no KVM device, no assets. Every failure says how to fix it.
    let mut broken = Env::new("doctor-bad", &assets.join("nope"));
    broken
        .extra
        .push(("POCKET_DOCTOR_KVM".into(), "/nonexistent/kvm".into()));
    let o = broken.pocket(&["doctor"]);
    assert_eq!(o.status.code(), Some(1));
    let text = String::from_utf8_lossy(&o.stdout);
    for line in ["✗ kvm", "✗ assets"] {
        let i = text
            .find(line)
            .unwrap_or_else(|| panic!("{line} missing:\n{text}"));
        let next = text[i..].lines().nth(1).unwrap();
        assert!(
            next.trim_start().starts_with("fix:"),
            "no fix after {line}:\n{text}"
        );
    }
}

#[test]
fn errors_say_what_happened_and_how_to_fix_it() {
    let Some(assets) = assets() else { return };
    let env = Env::new("errors", &assets);
    let invalid: &[&[&str]] = &[
        &["--json", "ls", "--bogus"],
        &["run", "--json"],
        &["--json", "run", "--bogus", "--", "echo", "hi"],
        &[
            "--json",
            "run",
            "--no-files",
            "--include",
            ".env",
            "--",
            "true",
        ],
        &[
            "--json",
            "allow",
            "vm",
            "example.org",
            "--once",
            "--project",
        ],
    ];
    for args in invalid {
        let o = env.pocket(args);
        assert_eq!(o.status.code(), Some(2), "{args:?}");
        assert!(o.stdout.is_empty());
        let e: serde_json::Value = serde_json::from_slice(&o.stderr).unwrap();
        assert_eq!(e["error"]["code"], "usage");
        assert_eq!(e["error"]["exit"], 2);
        assert!(e["error"]["message"].as_str().unwrap().contains("Usage:"));
        assert!(!env.socket().exists(), "invalid command started the daemon");
    }
    let o = env.pocket(&["run", "--bogus", "--", "echo", "--json"]);
    assert!(String::from_utf8_lossy(&o.stderr).starts_with("error:"));
    assert!(env.pocket(&["--json", "run", "--help"]).status.success());
    let cases: &[(&[&str], i32, &str, &str)] = &[
        (
            &["exec", "nope", "--", "true"],
            3,
            "no VM named \"nope\"",
            "pocket ls",
        ),
        (
            &["new", "Bad_Name", "--no-repo", "--preset", "test"],
            2,
            "invalid VM name",
            "lowercase",
        ),
        (
            &["new", "x", "--no-repo", "--preset", "nosuch"],
            2,
            "pocket has no image",
            "available: base",
        ),
        (
            &["new", "x", "--no-repo", "--preset", "test", "--net", "wide"],
            2,
            "unknown network profile",
            "dev, strict, offline",
        ),
        (
            &[
                "new",
                "x",
                "--no-repo",
                "--preset",
                "test",
                "--allow",
                "a*b",
            ],
            2,
            "invalid rule",
            "",
        ),
        (
            &["new", "x", "--repo", "/", "--preset", "test"],
            2,
            "/ is the whole system",
            "--no-files",
        ),
        (&["kill", "x"], 2, "name the session", ""),
        (
            &["new", "--mem", "lots", "--preset", "test"],
            2,
            "invalid size",
            "4G",
        ),
    ];
    for (args, code, what, hint) in cases {
        let o = env.pocket(args);
        let err = String::from_utf8_lossy(&o.stderr);
        assert_eq!(o.status.code(), Some(*code), "{args:?}: {err}");
        assert!(err.contains(what), "{args:?}: {err}");
        assert!(err.contains('×'), "miette rendering: {err}");
        if !hint.is_empty() {
            assert!(
                err.contains("help:") && err.contains(hint),
                "{args:?}: {err}"
            );
        }
    }
}

#[test]
fn peer_credentials_are_checked() {
    let Some(assets) = assets() else { return };
    let mut env = Env::new("peercred", &assets);
    env.extra
        .push(("POCKETD_TEST_PEER_UID".into(), (uid() + 1).to_string()));
    let o = env.pocket(&["ls"]);
    assert_eq!(
        o.status.code(),
        Some(11),
        "a client with another uid must be refused"
    );
    assert!(
        env.log()
            .contains(&format!("rejected connection from uid {}", uid()))
    );
}

#[test]
fn events_reach_subscribers_and_kill_ends_sessions() {
    let Some(assets) = assets() else { return };
    let env = Env::new("events", &assets);
    let n = format!("ev-{}", std::process::id());
    env.ok(&["new", &n, "--preset", "test", "--no-repo", "--detach"]);
    let mut follow = env
        .cmd("pocket")
        .args(["--json", "logs", "ev-", "--net", "--follow"])
        .stdout(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    std::thread::sleep(std::time::Duration::from_millis(300));
    let _ = env.pocket(&[
        "exec",
        &n,
        "--",
        "wget",
        "-q",
        "-O-",
        "http://blocked.example/",
    ]);
    let mut out = follow.stdout.take().unwrap();
    let mut buf = vec![0u8; 4096];
    let k = out.read(&mut buf).unwrap();
    let line = String::from_utf8_lossy(&buf[..k]);
    eprintln!("follow: {line}");
    assert!(
        line.contains("blocked.example") && line.contains("Denied"),
        "{line}"
    );
    let _ = follow.kill();
    let _ = follow.wait();

    env.ok(&["kill", &format!("{n}:shell")]);
    std::thread::sleep(std::time::Duration::from_millis(300));
    let s = env.json(&["sessions", &n]);
    assert_eq!(s[0]["exited"]["Signal"], libc::SIGHUP, "{s}");
    env.ok(&["kill", &format!("{n}:shell")]);
    assert!(env.json(&["sessions", &n]).as_array().unwrap().is_empty());
}

#[test]
fn old_image_versions_are_removed_automatically_and_by_gc() {
    let Some(assets) = assets() else { return };
    let env = Env::new("images", &assets);
    // Never the real shared cache: `pocket gc` cleans it.
    let shared = env.root.join("shared-presets");
    let env = env.set("POCKET_PRESET_CACHE", shared.to_str().unwrap());
    let images = env.root.join("data/pocket/images");
    std::fs::create_dir_all(&images).unwrap();
    std::fs::create_dir_all(&shared).unwrap();
    let old = images.join("preset-base-1111111111111111.erofs");
    let oci = images.join(format!("{}.erofs", "ab".repeat(32)));
    let other = images.join("notes.txt");
    let cached = shared.join("base-2222222222222222.erofs");
    let cached_other = shared.join("README");
    for f in [&old, &oci, &other, &cached, &cached_other] {
        std::fs::write(f, vec![0u8; 4096]).unwrap();
    }

    // The daemon's start-up collection removes the data dir's unused version, nothing else.
    let list = env.json(&["images"]);
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    while old.exists() && std::time::Instant::now() < deadline {
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    assert!(!old.exists(), "unused data-dir version kept: {list}");
    for f in [&oci, &other, &cached, &cached_other] {
        assert!(f.exists(), "{} removed", f.display());
    }

    let list = env.json(&["images"]);
    let list = list.as_array().unwrap();
    assert_eq!(list.len(), 1, "{list:?}");
    assert_eq!(list[0]["version"], "2222222222222222");
    assert_eq!(list[0]["shared"], true);
    assert_eq!(list[0]["current"], false);
    assert_eq!(list[0]["used_by"].as_array().unwrap().len(), 0);
    assert!(env.ok(&["doctor"]).contains("old images"));

    let dry = env.json(&["gc", "--dry-run"]);
    assert_eq!(dry["removed"][0]["version"], "2222222222222222", "{dry}");
    assert!(cached.exists());

    // Without a terminal and without --force nothing is removed.
    let refused = env.pocket(&["gc"]);
    assert!(!refused.status.success() && cached.exists());
    let done = env.json(&["gc", "--force"]);
    assert_eq!(done["freed_bytes"], 4096, "{done}");
    assert!(!cached.exists() && cached_other.exists());
    assert_eq!(env.json(&["images"]).as_array().unwrap().len(), 0);
    assert!(env.ok(&["gc"]).contains("nothing to remove"));
    env.ok(&["daemon", "stop"]);
}

/// Someone's next command may start a new pocketd before `daemon stop` looks again.
#[test]
fn stop_is_done_although_the_next_command_starts_pocketd_again() {
    let Some(a) = kvm_or_skip() else { return };
    let env = Env::new("stop-again", a.system.parent().unwrap());
    env.ok(&["ls"]);
    let over = std::sync::atomic::AtomicBool::new(false);
    std::thread::scope(|s| {
        for _ in 0..4 {
            s.spawn(|| {
                while !over.load(std::sync::atomic::Ordering::SeqCst) {
                    let _ = env.cmd("pocket").arg("ls").output();
                }
            });
        }
        let stops: Vec<_> = (0..5)
            .map(|_| {
                let t = std::time::Instant::now();
                let o = env.cmd("pocket").args(["daemon", "stop"]).output();
                (o.unwrap(), t.elapsed())
            })
            .collect();
        over.store(true, std::sync::atomic::Ordering::SeqCst);
        for (o, took) in stops {
            let err = String::from_utf8_lossy(&o.stderr).into_owned();
            assert!(
                o.status.success() && !err.contains("did not exit") && took.as_secs() < 5,
                "{took:?}: {err}"
            );
        }
    });
}

#[test]
fn uninstall_keeps_disks_until_purge_and_never_removes_the_build() {
    let Some(a) = assets() else { return };
    let env = Env::new("uninstall", &a);
    let bin = env.root.join("home/.local/bin");
    std::fs::create_dir_all(&bin).unwrap();
    let link = bin.join("pocket");
    let exe = pocket_tests::cli::bin_dir().join("pocket");
    std::os::unix::fs::symlink(&exe, &link).unwrap();
    std::fs::write(bin.join("pocketd"), "unrelated").unwrap();
    let vm = format!("uninstall-{}", std::process::id());
    env.ok(&[
        "new",
        &vm,
        "--no-files",
        "--preset",
        "base",
        "--mem",
        "1G",
        "--disk",
        "4G",
        "-d",
    ]);
    assert!(!env.pocket(&["uninstall", "--purge"]).status.success());
    assert!(!env.pocket(&["uninstall", "--yes"]).status.success());
    let other = env.root.join("other");
    std::fs::create_dir_all(other.join("pocket")).unwrap();
    let mismatch = env
        .cmd("pocket")
        .env("XDG_DATA_HOME", &other)
        .args(["uninstall", "--purge", "--yes"])
        .output()
        .unwrap();
    assert!(!mismatch.status.success());
    assert!(String::from_utf8_lossy(&mismatch.stderr).contains("cannot verify pocketd"));
    assert!(link.exists() && other.join("pocket").exists());
    env.ok(&["exec", &vm, "--", "sh", "-c", "echo keep > ~/proof"]);
    env.ok(&["stop", &vm]);
    let out = env.json(&["uninstall", "--yes"]);
    assert_eq!(out["uninstalled"], true);
    assert_eq!(out["purged"], false);
    assert!(!link.is_symlink() && !env.socket().exists());
    assert!(env.config().exists());
    std::os::unix::fs::symlink(&exe, &link).unwrap();
    env.ok(&["start", &vm]);
    assert_eq!(
        env.ok(&["exec", &vm, "--", "sh", "-c", "cat ~/proof"])
            .trim(),
        "keep"
    );
    let outside = env.root.join("untouched");
    std::fs::create_dir(&outside).unwrap();
    std::fs::write(outside.join("sentinel"), "keep").unwrap();
    std::os::unix::fs::symlink(&outside, env.root.join("cache/pocket/elsewhere")).unwrap();
    let result = env.json(&["uninstall", "--purge", "--yes"]);
    assert_eq!(result["purged"], true);
    assert!(!link.is_symlink() && exe.exists());
    assert!(outside.join("sentinel").exists());
    assert_eq!(
        std::fs::read_to_string(bin.join("pocketd")).unwrap(),
        "unrelated"
    );
    for dir in ["config", "data", "state", "cache", "run"] {
        assert!(!env.root.join(dir).join("pocket").exists(), "{dir}");
    }
}

#[test]
fn uninstall_retries_keyring_failures_without_deleting_external_logins() {
    let Some(a) = assets() else { return };
    let env = Env::new("keyring-purge", &a);
    let tool = env.root.join("secret-tool");
    std::fs::write(
        &tool,
        r#"#!/bin/sh
case "$1" in
  store) cat > "$HOME/test-key" ;;
  clear)
    test "$*" = "clear service pocket store $XDG_DATA_HOME/pocket secret test" || exit 2
    test -e "$HOME/unlocked" || exit 3
    rm "$HOME/test-key" ;;
  *) exit 1 ;;
esac
"#,
    )
    .unwrap();
    std::fs::set_permissions(&tool, std::fs::Permissions::from_mode(0o755)).unwrap();
    let path = format!("{}:{}", env.root.display(), std::env::var("PATH").unwrap());
    let env = env.set("PATH", &path).set("POCKET_SECRET_STORE", "keyring");
    let external = env.root.join("home/.mu/auth.json");
    std::fs::create_dir_all(external.parent().unwrap()).unwrap();
    std::fs::write(&external, "{}").unwrap();
    assert!(
        env.pocket_stdin(
            &[
                "secrets",
                "add",
                "test",
                "--host",
                "api.example.com",
                "--env",
                "EXAMPLE",
                "--provider",
                "custom"
            ],
            "synthetic-test-value"
        )
        .status
        .success()
    );
    env.ok(&["daemon", "stop"]);
    let env = env.set("POCKET_SECRET_STORE", "file");
    let purge = ["uninstall", "--purge", "--yes"];
    assert!(!env.pocket(&purge).status.success());
    assert!(env.root.join("home/test-key").exists());
    assert_eq!(env.json(&["secrets", "ls"])[0]["name"], "test");
    std::fs::write(env.root.join("home/unlocked"), "").unwrap();
    env.ok(&purge);
    assert!(!env.root.join("home/test-key").exists());
    assert!(external.exists());
}
