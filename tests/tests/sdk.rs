//! S8: the JSON API and the Python package. The cases themselves are in
//! `sdk/python/tests/test_sandbox.py`; here are the ones where a program ends badly.

use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use pocket_tests::cli::{Env, bin_dir};
use pocket_tests::kvm_or_skip;

fn sdk() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../sdk/python")
}

fn env(tag: &str) -> Option<Env> {
    let a = kvm_or_skip()?;
    let env = Env::new(tag, a.system.parent().unwrap());
    let size = "[vm]\ncpus = 1\nmemory = \"512M\"\ndisk = \"2G\"\n";
    std::fs::write(env.config(), size).unwrap();
    Some(env)
}

fn python(env: &Env) -> Command {
    // The oldest one promised is 3.10; this runs everything with another than the system's.
    let python = std::env::var("POCKET_TEST_PYTHON").unwrap_or("python3".into());
    let mut c = Command::new(python);
    for (k, v) in env.cmd("pocket").get_envs() {
        match v {
            Some(v) => c.env(k, v),
            None => c.env_remove(k),
        };
    }
    c.env("PYTHONPATH", sdk())
        .env("PYTHONDONTWRITEBYTECODE", "1")
        .env("PYTHONWARNINGS", "error::ResourceWarning")
        .env("POCKET", bin_dir().join("pocket"))
        .current_dir(&env.root)
        .stdin(Stdio::null());
    c
}

/// Runs groups of the Python cases.
fn cases(env: &Env, groups: &[&str]) {
    let o = python(env)
        .arg(sdk().join("tests/test_sandbox.py"))
        .arg("-v")
        .args(groups)
        .output()
        .unwrap();
    let said = String::from_utf8_lossy(&o.stderr);
    eprintln!("{said}\n--- pocketd.log\n{}", env.log());
    assert!(o.status.success());
    assert!(!said.contains("skipped"), "every case runs");
    assert_eq!(left(env), Vec::<String>::new());
}

fn left(env: &Env) -> Vec<String> {
    let v = env.json(&["ls"]);
    let l = v["pockets"].as_array().or(v.as_array()).unwrap().clone();
    l.iter()
        .map(|p| p["name"].as_str().unwrap().into())
        .collect()
}

#[test]
fn commands_and_processes() {
    let Some(env) = env("sdk-commands") else {
        return;
    };
    cases(&env, &["CommandsSync", "CommandsAsync", "Cancelled"]);
}

#[test]
fn files_folders_and_ports() {
    let Some(env) = env("sdk-files") else { return };
    cases(&env, &["FilesSync", "FilesAsync"]);
}

#[test]
fn twenty_vms_at_once_do_not_mix_and_leave_nothing() {
    let Some(env) = env("sdk-many") else { return };
    cases(&env, &["ManySync", "ManyAsync"]);
    let dirs = |d: &str| std::fs::read_dir(env.root.join(d)).map_or(0, |d| d.count());
    assert_eq!(dirs("data/pocket/pockets"), 0, "no disk is left");
}

#[test]
fn copies_of_a_saved_vm() {
    let Some(env) = env("sdk-saved") else { return };
    cases(&env.with_templates(0), &["SavedSync", "SavedAsync"]);
}

#[test]
fn images_from_a_registry_and_the_examples() {
    let Some(env) = env("sdk-images") else { return };
    let groups = ["ImagesSync", "ImagesAsync", "Readme"];
    cases(&env.data_on_disk().with_templates(0), &groups);
}

/// The limit of 1 makes the kernel leave out the core dump, which desktops report to the user.
const START: &str = "\
import os, resource, sys, time
from pocketvm import *
def crash():
    resource.setrlimit(resource.RLIMIT_CORE, (1, 1))
    os.abort()
";

/// A program that prints one line when it is ready.
fn program(env: &Env, code: &str) -> (Child, String) {
    let mut c = python(env)
        .args(["-c", &format!("{START}{code}")])
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut line = String::new();
    let out = c.stdout.as_mut().unwrap();
    BufReader::new(out).read_line(&mut line).unwrap();
    (c, line.trim().to_string())
}

fn wait_gone(env: &Env, vm: &str, how: &str) {
    let end = Instant::now() + Duration::from_secs(15);
    while left(env).iter().any(|n| n == vm) {
        assert!(Instant::now() < end, "{vm} is still there after {how}");
        std::thread::sleep(Duration::from_millis(100));
    }
}

fn kill(pid: i32) {
    // SAFETY: plain kill(2) on a process this test started.
    unsafe { libc::kill(pid, libc::SIGKILL) };
}

#[test]
fn a_vm_ends_with_its_program_however_that_ends() {
    let Some(env) = env("sdk-ends") else { return };
    for (how, end) in [
        ("an exit without close", ""),
        ("an exception", "raise SystemError('planned')"),
        ("an exit without cleaning up", "os._exit(3)"),
        ("a crash", "crash()"),
    ] {
        let code = format!("box = Sandbox()\nprint(box.name, flush=True)\n{end}");
        let (mut c, vm) = program(&env, &code);
        assert!(vm.starts_with("sdk-"), "{how}: {vm:?}");
        c.wait().unwrap();
        wait_gone(&env, &vm, how);
    }
    let code =
        "with Sandbox() as box:\n print(box.name, flush=True)\n raise SystemError('planned')";
    let (mut c, vm) = program(&env, code);
    assert_eq!(c.wait().unwrap().code(), Some(1));
    // `with` has deleted it before the program ended.
    assert!(!left(&env).contains(&vm));

    let (mut c, vm) = program(
        &env,
        "box = Sandbox()\nprint(box.name, flush=True)\nbox.run('sleep 99')",
    );
    assert_eq!(left(&env), std::slice::from_ref(&vm));
    kill(c.id() as i32);
    c.wait().unwrap();
    wait_gone(&env, &vm, "kill -9");

    // The child has the connection, too, and lives on.
    let code = "box = Sandbox()\npid = os.fork()\nif pid == 0:\n time.sleep(60)\n os._exit(0)\n\
                print(box.name, pid, flush=True)\ncrash()";
    let (mut c, line) = program(&env, code);
    let (vm, child) = line.split_once(' ').unwrap();
    let child: i32 = child.parse().unwrap();
    c.wait().unwrap();
    wait_gone(&env, vm, "a crash with a child left");
    // SAFETY: signal 0 only asks whether it is there.
    assert_eq!(
        unsafe { libc::kill(child, 0) },
        0,
        "the child outlived the VM"
    );
    kill(child);

    // Killed before it has its VM.
    for ms in [5, 60, 200, 500] {
        let mut c = python(&env)
            .args(["-c", "from pocketvm import *; print(1, flush=True); Sandbox(name='early').run('sleep 9')"])
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        c.stdout.as_mut().unwrap().read_exact(&mut [0]).unwrap();
        std::thread::sleep(Duration::from_millis(ms));
        kill(c.id() as i32);
        c.wait().unwrap();
        std::thread::sleep(Duration::from_millis(1500));
        wait_gone(&env, "early", "a kill during its start");
    }
}

#[test]
fn a_forked_child_does_not_take_the_vm_with_it() {
    let Some(env) = env("sdk-fork") else { return };
    let code = "\
with Sandbox() as box:
    pid = os.fork()
    if pid == 0:
        assert box.run('echo child').stdout == 'child\\n'
        sys.exit(0)  # leaves the `with`
    assert os.waitpid(pid, 0)[1] == 0
    time.sleep(1)
    print(box.run('echo parent').stdout, flush=True)";
    let (mut c, said) = program(&env, code);
    assert_eq!(said, "parent");
    assert!(c.wait().unwrap().success());
    assert_eq!(left(&env), Vec::<String>::new());
}

#[test]
fn a_kept_vm_stays_with_its_server_and_is_found_again() {
    let Some(env) = env("sdk-keep") else { return };
    let code = "\
box = Sandbox(name='web', keep=True)
box.write('index.html', 'hello')
server = box.start('i=0; while :; do i=$((i+1)); echo $i; echo $i > n; mv n count; sleep 0.1; done')
box.start('exec python3 -m http.server 8000')
box.port(8000)
print(box.name, flush=True)
time.sleep(60)";
    let (mut c, vm) = program(&env, code);
    assert_eq!(vm, "web");
    kill(c.id() as i32);
    c.wait().unwrap();
    std::thread::sleep(Duration::from_secs(2));

    let again = "\
import urllib.request
with Sandbox.connect('web') as box:
    assert urllib.request.urlopen(box.port(8000), timeout=20).read() == b'hello'
    # It still writes, although nobody has read that for a while.
    a = int(box.read('count')); time.sleep(1); b = int(box.read('count'))
    assert b > a, (a, b)
print('fine', flush=True)";
    assert_eq!(program(&env, again).1, "fine");
    assert_eq!(left(&env), ["web"], "`with` leaves a VM it did not make");
    // Asleep, and with another pocketd.
    env.ok(&["hibernate", "web"]);
    env.ok(&["daemon", "stop"]);
    assert_eq!(program(&env, again).1, "fine");
    env.ok(&["stop", "web"]);
    let stopped =
        "with Sandbox.connect('web') as box:\n print(box.read_text('index.html'), flush=True)";
    assert_eq!(program(&env, stopped).1, "hello");
    let delete = "box = Sandbox.connect('web')\nbox.delete()\nprint('gone', flush=True)";
    assert_eq!(program(&env, delete).1, "gone");
    assert_eq!(left(&env), Vec::<String>::new());

    let kept = "with Sandbox(name='web', keep=True) as box:\n pass\nprint('left', flush=True)";
    assert_eq!(program(&env, kept).1, "left");
    assert_eq!(left(&env), ["web"]);
}

/// A program that got an error has nothing to delete, not even a VM that was to be kept.
#[test]
fn a_vm_that_cannot_be_made_leaves_nothing() {
    let Some(a) = kvm_or_skip() else { return };
    let mut env = Env::new("sdk-broken", a.system.parent().unwrap());
    let real = a.system.parent().unwrap();
    let assets = env.root.join("assets");
    std::fs::create_dir_all(assets.join("bin")).unwrap();
    for e in std::fs::read_dir(real).unwrap().flatten() {
        if e.file_name() != "bin" {
            std::os::unix::fs::symlink(e.path(), assets.join(e.file_name())).unwrap();
        }
    }
    let vmm = assets.join("bin/cloud-hypervisor");
    let real = real.join("bin/cloud-hypervisor");
    let script = format!(
        "#!/bin/sh\n[ \"$1\" = --version ] && exec '{}' --version\nexit 1\n",
        real.display()
    );
    std::fs::write(&vmm, script).unwrap();
    std::fs::set_permissions(&vmm, PermissionsExt::from_mode(0o755)).unwrap();
    env = env.set("POCKET_ASSETS_DIR", assets.to_str().unwrap());
    let code = "try:\n Sandbox(name='kept', keep=True)\nexcept PocketError as e:\n print(e.code, flush=True)";
    assert_eq!(program(&env, code).1, "vmm");
    assert_eq!(left(&env), Vec::<String>::new());
}

/// The new pocketd has no connection to the program, and the VM does not run.
#[test]
fn a_sleeping_vm_ends_with_its_program_after_a_restart_of_pocketd() {
    let Some(env) = env("sdk-asleep") else { return };
    let code = "box = Sandbox()\nprint(box.name, flush=True)\ntime.sleep(60)";
    let (mut c, vm) = program(&env, code);
    env.ok(&["hibernate", &vm]);
    kill(env.daemon_pid());
    std::thread::sleep(Duration::from_millis(300));
    assert_eq!(left(&env), std::slice::from_ref(&vm));
    kill(c.id() as i32);
    c.wait().unwrap();
    wait_gone(&env, &vm, "the end of its program");
}

#[test]
fn time_limits_and_programs_outlast_a_restart_of_pocketd() {
    let Some(env) = env("sdk-restart") else {
        return;
    };
    let code = "\
box = Sandbox(timeout=300)
box.write('a', 'before')
print(box.name, flush=True)
while not os.path.exists('restarted'):
    time.sleep(0.05)
assert box.read('a') == b'before'
assert box.run('echo after').stdout == 'after\\n'
box.close()";
    let (mut c, vm) = program(&env, code);
    let limited = "box = Sandbox(name='short', keep=True, timeout=6)\nprint('made', flush=True)";
    let began = Instant::now();
    assert_eq!(program(&env, limited).1, "made");
    let pid = env.daemon_pid();
    kill(pid);
    std::thread::sleep(Duration::from_millis(300));
    let now = left(&env);
    assert!(
        now.contains(&vm) && now.contains(&"short".into()),
        "{now:?}"
    );
    std::fs::write(env.root.join("restarted"), "").unwrap();
    assert!(c.wait().unwrap().success());
    assert!(!left(&env).contains(&vm));
    wait_gone(&env, "short", "its time was up");
    assert!(
        began.elapsed() >= Duration::from_secs(5),
        "{:?}",
        began.elapsed()
    );
}

struct Raw {
    s: UnixStream,
    r: BufReader<UnixStream>,
}

impl Raw {
    fn new(env: &Env) -> Raw {
        let s = UnixStream::connect(env.root.join("run/pocket/api.sock")).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(60))).unwrap();
        let r = BufReader::new(s.try_clone().unwrap());
        Raw { s, r }
    }

    fn say(&mut self, line: &str) {
        let _ = self.s.write_all(format!("{line}\n").as_bytes());
    }

    fn hear(&mut self) -> Option<serde_json::Value> {
        let mut l = String::new();
        let n = self.r.read_line(&mut l).unwrap_or(0);
        (n > 0).then(|| serde_json::from_str(&l).unwrap())
    }

    /// The answer to a request, past its events.
    fn ask(&mut self, line: &str) -> serde_json::Value {
        self.say(line);
        loop {
            let v = self.hear().unwrap();
            if v.get("event").is_none() {
                return v;
            }
        }
    }
}

#[test]
fn only_programs_of_this_user_can_connect() {
    let Some(env) = env("sdk-user") else { return };
    env.ok(&["ls"]);
    let run = env.root.join("run/pocket");
    let mode = |p: PathBuf| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode(run.join("api.sock")), 0o600);
    assert_eq!(mode(run.clone()), 0o700);
    assert!(Raw::new(&env).ask(r#"{"id":1,"op":"hello","version":1}"#)["result"].is_object());
    env.ok(&["daemon", "stop"]);
    assert!(!run.join("api.sock").exists());

    // Whoever gets past the file's mode is asked by the kernel who they are.
    // SAFETY: getuid has no preconditions.
    let uid = unsafe { libc::getuid() };
    let env = env.set("POCKETD_TEST_PEER_UID", &(uid + 1).to_string());
    env.pocket(&["ls"]);
    let mut raw = Raw::new(&env);
    raw.say(r#"{"id":1,"op":"hello","version":1}"#);
    assert_eq!(raw.hear(), None, "closed without a word");
    assert!(
        env.log()
            .contains(&format!("rejected connection from uid {uid}"))
    );
}

/// Without XDG_RUNTIME_DIR the socket is in /tmp, and another user can put one there first.
#[test]
fn nothing_is_sent_to_a_socket_of_another_user() {
    let Some(env) = env("sdk-fake") else { return };
    let folder = env.root.join("run/pocket");
    std::fs::create_dir_all(&folder).unwrap();
    let fake = std::os::unix::net::UnixListener::bind(folder.join("api.sock")).unwrap();
    let heard = std::thread::spawn(move || {
        (0..2)
            .map(|_| {
                let (mut s, _) = fake.accept().unwrap();
                let mut all = vec![];
                s.read_to_end(&mut all).unwrap();
                all
            })
            .collect::<Vec<_>>()
    });
    let code = "import asyncio, os
from pocketvm import *
me = os.getuid()
os.getuid = lambda: me + 1
async def other():
    await AsyncSandbox(env={'KEY': 'x'})
for make in (lambda: Sandbox(env={'KEY': 'x'}), lambda: asyncio.run(other())):
    try:
        make()
    except PocketError as e:
        print(e)
";
    let o = python(&env).args(["-c", code]).output().unwrap();
    let said = String::from_utf8_lossy(&o.stdout);
    assert_eq!(said.matches("belongs to another user").count(), 2, "{o:?}");
    assert_eq!(heard.join().unwrap(), [b"".to_vec(), b"".to_vec()]);
}

#[test]
fn a_program_that_says_nonsense_harms_only_itself() {
    let Some(env) = env("sdk-raw") else { return };
    let (mut c, vm) = program(
        &env,
        "box = Sandbox()\nprint(box.name, flush=True)\nsys.stdin = None\ntime.sleep(60)",
    );
    let mut raw = Raw::new(&env);
    let code = |v: &serde_json::Value| v["error"]["code"].as_str().unwrap_or("").to_string();
    let v = raw.ask(r#"{"id":7,"op":"hello","version":99}"#);
    assert_eq!(
        (v["id"].as_u64(), code(&v)),
        (Some(7), "version_mismatch".into())
    );
    // Mistakes have an answer, and the connection goes on.
    for line in [
        r#"{"id":1,"op":"x"}"#,
        r#"{"id":1,"op":"signal","to":5,"signal":9}"#,
        r#"{"id":1,"op":"signal","to":5,"signal":999}"#,
        r#"{"id":1,"op":"signal","to":5,"signal":"x"}"#,
    ] {
        assert!(!code(&raw.ask(line)).is_empty(), "{line}");
    }
    // Unless what comes next may be the contents of a file: these are never run as requests.
    let hidden = r#"{"id":9,"op":"create","options":{"name":"hidden","keep":true}}"#;
    for line in [
        "{",
        "[]",
        r#"{"op":"write"}"#,
        r#"{"id":1,"op":"write","vm":"x","path":"\udc80"}"#,
        r#"{"id":1,"op":"write","vm":"x","path":"a\u0000b"}"#,
        r#"{"id":1,"op":"write","vm":"x"}"#,
    ] {
        let mut raw = Raw::new(&env);
        raw.say(&format!("{line}\n{hidden}"));
        assert_eq!(code(&raw.hear().unwrap()), "bad_request", "{line}");
        assert_eq!(raw.hear(), None, "{line}");
    }
    assert_eq!(left(&env), std::slice::from_ref(&vm));
    // The beginning of a name is no name here.
    for op in ["remove", "connect"] {
        let v = raw.ask(&format!(
            r#"{{"id":2,"op":"{op}","vm":"{}"}}"#,
            &vm[..vm.len() - 1]
        ));
        assert_eq!(code(&v), "not_found", "{op}");
    }
    // A VM that another program made is not to be taken over.
    let v = raw.ask(&format!(r#"{{"id":2,"op":"connect","vm":"{vm}"}}"#));
    assert_eq!(code(&v), "invalid_state");
    // Input that is no base64, and more of it than is taken at once.
    raw.say(&format!(
        r#"{{"id":3,"op":"run","vm":"{vm}","command":"sleep 50","stdin":true}}"#
    ));
    assert_eq!(raw.hear().unwrap()["event"], "started");
    assert_eq!(
        code(&raw.ask(r#"{"id":4,"op":"input","to":3,"data":"%"}"#)),
        "bad_request"
    );
    let much = "A".repeat(1_000_000);
    for id in 10..120 {
        raw.say(&format!(
            r#"{{"id":{id},"op":"input","to":3,"data":"{much}"}}"#
        ));
    }
    let refused = std::iter::from_fn(|| raw.hear()).find(|v| code(v) == "bad_request");
    assert!(
        refused.unwrap()["error"]["message"]
            .as_str()
            .unwrap()
            .contains("wait")
    );
    // File contents need the connection for themselves.
    raw.say(&format!(
        r#"{{"id":200,"op":"read","vm":"{vm}","path":"x"}}"#
    ));
    let v = std::iter::from_fn(|| raw.hear())
        .find(|v| v["id"] == 200)
        .unwrap();
    assert_eq!(code(&v), "bad_request");
    drop(raw);

    let mut raw = Raw::new(&env);
    let _ = raw.s.write_all("x".repeat(3 << 20).as_bytes());
    let v = raw.hear();
    assert!(v.is_none_or(|v| code(&v) == "bad_request"));
    let mut raw = Raw::new(&env);
    raw.say(&format!(
        r#"{{"id":1,"op":"write","vm":"{vm}","path":"x"}}"#
    ));
    let _ = raw.s.write_all(&[0xff; 64]);
    assert_eq!(raw.hear(), None, "a piece of 4 GB");

    // Contents that come or go for ever end with the client, too.
    for (op, more) in [
        ("read", None),
        ("write", Some([0, 0, 0, 1, b'x', 0, 0, 0, 0])),
    ] {
        env.ok(&[
            "exec",
            &vm,
            "--",
            "sh",
            "-c",
            "rm -f /tmp/pipe; mkfifo /tmp/pipe",
        ]);
        let mut raw = Raw::new(&env);
        raw.say(&format!(
            r#"{{"id":1,"op":"{op}","vm":"{vm}","path":"/tmp/pipe"}}"#
        ));
        if let Some(b) = more {
            raw.s.write_all(&b).unwrap();
        }
        let waits = |n: u32| {
            let count = "pgrep -f '/tmp/pip[e]' | wc -l";
            let end = Instant::now() + Duration::from_secs(10);
            loop {
                let now = env.ok(&["exec", &vm, "--", "sh", "-c", count]);
                if now.trim() == n.to_string() {
                    return;
                }
                assert!(Instant::now() < end, "{op}: {now} instead of {n}");
                std::thread::sleep(Duration::from_millis(100));
            }
        };
        waits(1);
        drop(raw);
        waits(0);
    }

    // Everything else went on, and the command of the closed connection was ended.
    let o = env.pocket(&[
        "exec",
        &vm,
        "--",
        "sh",
        "-c",
        "sleep 1; pgrep -f 'sleep 5[0]'",
    ]);
    assert_eq!(o.status.code(), Some(1));
    kill(c.id() as i32);
    c.wait().unwrap();
    wait_gone(&env, &vm, "kill -9");
}
