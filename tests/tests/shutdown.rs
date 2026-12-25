//! What a stop does to the programs in a VM: those that save their work on SIGTERM get the time
//! for it, a shell at its prompt costs none, and nothing can refuse.

use std::path::Path;
use std::process::Command;
use std::time::{Duration, Instant};

use pocket_proto::guest::{HostReq, PtySize, Reply};
use pocket_tests::cli::Env;
use pocket_tests::guest::{Attach, Control, argv, sh};
use pocket_tests::pty::Pty;
use pocket_tests::{TestVm, VmOpts, kvm_or_skip, make_ext4, scratch_dir};

const T: Duration = Duration::from_secs(20);
const SIZE: PtySize = PtySize { rows: 24, cols: 80 };

fn session(ctl: &mut Control, name: &str, cmd: &[&str]) {
    let r = ctl.request(HostReq::SessionCreate {
        name: name.into(),
        argv: argv(cmd),
        env: vec![("PS1".into(), "$ ".into())],
        cwd: "/".into(),
        size: SIZE,
        user: None,
    });
    assert!(matches!(r, Ok(Reply::SessionCreated { .. })), "{r:?}");
}

/// Shuts the VM down; returns how long the guest took and its log.
fn shutdown(mut vm: TestVm, mut ctl: Control, timeout_ms: u32) -> (Duration, String) {
    let t = Instant::now();
    let id = ctl.send_req(HostReq::Shutdown { timeout_ms });
    assert_eq!(ctl.wait_reply(id), Ok(Reply::Done));
    let took = t.elapsed();
    assert!(vm.wait_exit(T).is_some_and(|s| s.success()));
    let log = std::fs::read_to_string(&vm.serial_log).unwrap();
    assert!(log.contains("pocket-init: shutdown: clean"), "{log}");
    (took, log)
}

#[test]
fn a_shell_at_its_prompt_does_not_hold_up_a_stop() {
    let Some(a) = kvm_or_skip() else { return };
    let vm = TestVm::boot(&a, "idlesh", VmOpts::default());
    let mut ctl = Control::connect(&vm.vsock_uds, T);
    session(&mut ctl, "shell", &["/bin/sh"]);
    let mut at = Attach::open(&mut ctl, &vm.vsock_uds, "shell", SIZE, true).unwrap();
    at.type_str("echo up-$((40+2))\n");
    at.wait_for("up-42", 0, T);
    let (took, log) = shutdown(vm, ctl, 15_000);
    eprintln!("an idle shell: stopped in {took:?}");
    assert!(!log.contains("ignored SIGTERM, killing"), "{log}");
    assert!(took < Duration::from_secs(8), "{took:?}");
}

#[test]
fn a_program_that_ignores_every_signal_is_killed() {
    let Some(a) = kvm_or_skip() else { return };
    let vm = TestVm::boot(&a, "stubborn", VmOpts::default());
    let mut ctl = Control::connect(&vm.vsock_uds, T);
    let stay = "trap '' TERM HUP INT QUIT; echo $$ > /tmp/stubborn; while :; do sleep 1; done";
    session(&mut ctl, "stubborn", &["/bin/sh", "-c", stay]);
    let wait = "until [ -s /tmp/stubborn ]; do sleep 0.05; done";
    sh(&mut ctl, &vm.vsock_uds, wait);
    let (_, log) = shutdown(vm, ctl, 500);
    assert!(log.contains("ignored SIGTERM, killing"), "{log}");
}

/// Started from a prompt, where the shell passes a hangup on to its jobs, next to a shell with
/// nothing to do, and as a session of its own.
#[test]
fn programs_get_the_time_to_save() {
    let Some(a) = kvm_or_skip() else { return };
    let dir = scratch_dir("saving");
    let disk = dir.join("disk.raw");
    make_ext4(&disk, 128);
    let boot = |tag| {
        let vm = TestVm::boot(
            &a,
            tag,
            VmOpts {
                pocket_disk: Some(disk.clone()),
                ..Default::default()
            },
        );
        let ctl = Control::connect(&vm.vsock_uds, T);
        (vm, ctl)
    };
    let (vm, mut ctl) = boot("saving");
    let u = vm.vsock_uds.clone();
    let script = "cat > /work/saver <<'E'\n\
        trap 'sleep 1; echo saved > /work/$1.saved; exit 0' TERM\n\
        touch /tmp/$1.ready; while :; do sleep 0.1; done\nE\n";
    sh(&mut ctl, &u, script);
    session(&mut ctl, "alone", &["/bin/sh", "/work/saver", "alone"]);
    session(&mut ctl, "idle", &["/bin/sh"]);
    session(&mut ctl, "shell", &["/bin/sh"]);
    let mut at = Attach::open(&mut ctl, &u, "shell", SIZE, true).unwrap();
    at.type_str("sh /work/saver behind & sh /work/saver front\n");
    let ready =
        "for n in alone behind front; do until [ -e /tmp/$n.ready ]; do sleep 0.05; done; done";
    sh(&mut ctl, &u, ready);
    shutdown(vm, ctl, 15_000);
    let (vm, mut ctl) = boot("saved");
    let got = sh(&mut ctl, &vm.vsock_uds, "cd /work; ls *.saved");
    assert_eq!(got, "alone.saved\nbehind.saved\nfront.saved\n");
    drop(vm);
    std::fs::remove_dir_all(dir).unwrap();
}

/// bash as people use it: what runs in it may save, and it keeps its history, which it only
/// writes when it is not killed.
#[test]
fn bash_keeps_its_history_and_lets_its_program_save() {
    let Some(a) = kvm_or_skip() else { return };
    let env = Env::new("bashstop", a.system.parent().unwrap());
    env.ok(&["new", "b", "--no-repo", "--detach", "--", "bash"]);
    let mut c = env.cmd("pocket");
    c.args(["attach", "b"]);
    let mut p = Pty::spawn(c, 24, 100);
    p.wait_for("$ ", 0, T);
    let program = "import signal,sys,time,os\n\
        def save(*a):\n    time.sleep(1); open(os.path.expanduser('~/saved'),'w').write('all of it'); sys.exit()\n\
        signal.signal(signal.SIGTERM, save); print('READY', 6*7, flush=True)\n\
        while True: time.sleep(1)\n";
    let write = format!("cat > ~/app.py <<'E'\n{program}E\n");
    env.ok(&["exec", "b", "--", "sh", "-c", &write]);
    p.write(b"python3 ~/app.py\r");
    p.wait_for("READY 42", 0, T);
    env.ok(&["stop", "b"]);
    env.ok(&["start", "b"]);
    let read = "cat ~/saved; echo; grep -c app.py ~/.bash_history";
    assert_eq!(
        env.ok(&["exec", "b", "--", "sh", "-c", read]),
        "all of it\n1\n"
    );
}

/// Bash misses a hangup now and then, when it comes just before the prompt.
#[test]
fn a_shell_that_misses_the_first_hangup_still_saves() {
    let Some(a) = kvm_or_skip() else { return };
    let system = a.system.parent().unwrap();
    assert_eq!(misses_the_first(system, "hangup", |shell| shell.into()), 2);
}

/// Here the outer shell and the kernel send more of them, but those can arrive as one.
#[test]
fn a_shell_inside_a_shell_that_misses_the_first_hangup_still_saves() {
    let Some(a) = kvm_or_skip() else { return };
    let system = a.system.parent().unwrap();
    let quoted = |s: &str| format!("'{}'", s.replace('\'', r"'\''"));
    let n = misses_the_first(system, "nested", |shell| {
        let inner = format!("bash -c {}; true", quoted(shell));
        format!("exec bash --norc -ic {}", quoted(&inner))
    });
    assert!(n >= 2, "{n}");
    let n = misses_the_first(system, "sudo", |shell| {
        let inner = format!("HOME=/home/$SUDO_USER; {shell}");
        format!("sudo bash -c {}; true", quoted(&inner))
    });
    assert!(n >= 2, "{n}");
}

/// How many it got when it saved.
fn misses_the_first(system: &Path, name: &str, start: impl Fn(&str) -> String) -> u32 {
    let env = Env::new(name, system);
    env.ok(&["new", "h", "--no-repo", "--detach"]);
    // Waits at its terminal, as at a prompt.
    let shell = "trap '' TERM; n=0; trap 'n=$((n+1)); [ $n -lt 2 ] || { echo $n > ~/saved; exit; }' HUP; \
                 echo up > ~/up; while :; do read -t 0.01; done";
    env.ok(&["run-in", "h", "--", "bash", "-c", &start(shell)]);
    let ready = "until [ -e ~/up ]; do sleep 0.05; done";
    env.ok(&["exec", "h", "--", "bash", "-c", ready]);
    env.ok(&["stop", "h"]);
    env.ok(&["start", "h"]);
    let n = env.ok(&["exec", "h", "--", "sh", "-c", "cat ~/saved"]);
    n.trim().parse().unwrap()
}

/// What a program starts to save its work does not get the second hangup.
#[test]
fn a_program_that_saves_after_the_hangup_gets_to_its_end() {
    let Some(a) = kvm_or_skip() else { return };
    let env = Env::new("saves", a.system.parent().unwrap());
    env.ok(&["new", "h", "--no-repo", "--detach"]);
    let shell = "trap '' TERM; trap 'sleep 2 && echo all > ~/saved; exit' HUP; \
                 echo up > ~/up; while :; do sleep 0.01; done";
    let start = format!("({shell}) >/dev/null 2>&1 &");
    env.ok(&["exec", "h", "--", "bash", "-c", &start]);
    let ready = "until [ -e ~/up ]; do sleep 0.05; done";
    env.ok(&["exec", "h", "--", "bash", "-c", ready]);
    env.ok(&["stop", "h"]);
    env.ok(&["start", "h"]);
    assert_eq!(
        env.ok(&["exec", "h", "--", "sh", "-c", "cat ~/saved"]),
        "all\n"
    );
}

/// Nor does an editor or an agent in the foreground of a terminal.
#[test]
fn a_program_on_a_terminal_gets_one_hangup() {
    let Some(a) = kvm_or_skip() else { return };
    let env = Env::new("one", a.system.parent().unwrap());
    env.ok(&["new", "h", "--no-repo", "--detach"]);
    let program = "$SIG{TERM} = 'IGNORE'; $n = 0; $SIG{HUP} = sub { $n++ }; \
                   open F, '>', \"$ENV{HOME}/up\"; close F; \
                   select undef, undef, undef, 0.01 until $n; \
                   $end = time + 2; select undef, undef, undef, 0.01 while time < $end; \
                   open F, '>', \"$ENV{HOME}/saved\"; print F \"$n\\n\"; close F;";
    env.ok(&["run-in", "h", "--", "perl", "-e", program]);
    let ready = "until [ -e ~/up ]; do sleep 0.05; done";
    env.ok(&["exec", "h", "--", "bash", "-c", ready]);
    env.ok(&["stop", "h"]);
    env.ok(&["start", "h"]);
    let saved = env.ok(&["exec", "h", "--", "sh", "-c", "cat ~/saved"]);
    assert_eq!(saved, "1\n");
}

/// At a logout, and when the computer goes down, systemd ends all that is the user's: pocketd
/// first, which has the VMs write their files and power off.
#[test]
fn a_logout_costs_no_files() {
    let Some(a) = kvm_or_skip() else { return };
    let env = Env::new("logout", a.system.parent().unwrap()).set("POCKETD_TEST_LOGOUT", "1");
    let host = env.root.join("shared");
    std::fs::create_dir_all(&host).unwrap();
    let share = format!("{}:/mnt/shared", host.display());
    env.ok(&[
        "new",
        "awake",
        "--no-repo",
        "--detach",
        "--share-dir",
        &share,
    ]);
    env.ok(&["new", "paused", "--no-repo", "--detach"]);
    // Written, but only to the memory of the VM.
    let write = "sudo sh -c 'echo 90000 > /proc/sys/vm/dirty_writeback_centisecs; \
                 echo 90000 > /proc/sys/vm/dirty_expire_centisecs'; echo kept > ~/note";
    for vm in ["awake", "paused"] {
        env.ok(&["exec", vm, "--", "sh", "-c", write]);
    }
    let last = "(trap 'echo saved > /mnt/shared/last; exit' TERM; echo > ~/up; \
                while :; do sleep 0.05; done) >/dev/null 2>&1 &";
    env.ok(&["exec", "awake", "--", "sh", "-c", last]);
    env.ok(&[
        "exec",
        "awake",
        "--",
        "sh",
        "-c",
        "until [ -e ~/up ]; do sleep 0.05; done",
    ]);
    env.ok(&["pause", "paused"]);

    let pid = env.daemon_pid();
    let group = std::fs::read_to_string(format!("/proc/{pid}/cgroup")).unwrap();
    assert!(group.contains("/pocketd.slice/"), "not of its own: {group}");
    let units = Command::new("systemctl")
        .args(["--user", "show", "-p", "Before", "pocket-awake-*.scope"])
        // SAFETY: getuid has no preconditions.
        .env(
            "XDG_RUNTIME_DIR",
            format!("/run/user/{}", unsafe { libc::getuid() }),
        )
        .output()
        .unwrap();
    let units = String::from_utf8_lossy(&units.stdout).into_owned();
    assert!(units.contains("pocketd.slice"), "{units}");
    // SAFETY: plain kill(2) on the daemon of this test.
    unsafe { libc::kill(pid, libc::SIGTERM) };
    let end = Instant::now() + Duration::from_secs(20);
    while Path::new(&format!("/proc/{pid}")).exists() {
        assert!(Instant::now() < end, "pocketd did not end");
        std::thread::sleep(Duration::from_millis(20));
    }
    assert_eq!(
        std::fs::read_to_string(host.join("last")).unwrap(),
        "saved\n"
    );
    for p in env.json(&["ls"]).as_array().unwrap() {
        assert_eq!(p["state"], "Stopped", "{p}");
    }
    for vm in ["awake", "paused"] {
        env.ok(&["start", vm]);
        assert_eq!(
            env.ok(&["exec", vm, "--", "sh", "-c", "cat ~/note"]),
            "kept\n"
        );
    }
}
