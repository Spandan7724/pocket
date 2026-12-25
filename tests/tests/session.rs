use std::time::Duration;

use pocket_proto::ProtoError;
use pocket_proto::frame::recv;
use pocket_proto::guest::{AttachOut, ErrorKind, ExitStatus, GuestEvent, HostReq, PtySize, Reply};
use pocket_tests::guest::{Attach, Control, argv, new_token};
use pocket_tests::{TestVm, VmOpts, kvm_or_skip};

const T: Duration = Duration::from_secs(10);
const SIZE: PtySize = PtySize {
    rows: 30,
    cols: 100,
};

fn create(
    ctl: &mut Control,
    name: &str,
    cmd: &[&str],
) -> Result<Reply, pocket_proto::guest::GuestError> {
    ctl.request(HostReq::SessionCreate {
        name: name.into(),
        argv: argv(cmd),
        env: vec![("PS1".into(), "$ ".into())],
        cwd: "/work".into(),
        size: SIZE,
        user: None,
    })
}

fn list(ctl: &mut Control) -> Vec<pocket_proto::guest::SessionInfo> {
    match ctl.request(HostReq::SessionList) {
        Ok(Reply::Sessions(s)) => s,
        other => panic!("{other:?}"),
    }
}

#[test]
fn sessions_survive_disconnect_and_replay_scrollback() {
    let Some(a) = kvm_or_skip() else { return };
    let vm = TestVm::boot(&a, "session", VmOpts::default());
    let u = &vm.vsock_uds;
    let mut ctl = Control::connect(u, T);

    assert!(
        matches!(create(&mut ctl, "shell", &["/bin/sh"]), Ok(Reply::SessionCreated { pid }) if pid > 1)
    );
    let err = create(&mut ctl, "shell", &["/bin/sh"]).unwrap_err();
    assert_eq!(err.kind, ErrorKind::AlreadyExists);

    // Every attach needs a fresh daemon-issued token; tokens are single use.
    let err = Attach::open_with_token(u, "shell", SIZE, true, new_token())
        .err()
        .unwrap();
    assert_eq!(err.kind, ErrorKind::InvalidRequest);
    let token = new_token();
    ctl.request(HostReq::AuthorizeAttach {
        session: "shell".into(),
        token: token.clone(),
    })
    .unwrap();
    let mut at = Attach::open_with_token(u, "shell", SIZE, true, token.clone()).unwrap();
    let reuse = Attach::open_with_token(u, "shell", SIZE, true, token)
        .err()
        .unwrap();
    assert_eq!(reuse.kind, ErrorKind::InvalidRequest);
    at.type_str("echo marker-$((40+2)); stty size\n");
    at.wait_for("marker-42", 0, T);
    at.wait_for("30 100", 0, T);
    let s = list(&mut ctl);
    assert_eq!(
        (s.len(), s[0].name.as_str(), s[0].attached, s[0].exited),
        (1, "shell", 1, None)
    );

    // Resize while attached.
    at.resize(PtySize {
        rows: 40,
        cols: 120,
    });
    let mark = at.seen.len();
    at.type_str("stty size\n");
    at.wait_for("40 120", mark, T);

    // Detach, drop the control connection too (as if pocketd restarted), and come back.
    drop(at);
    drop(ctl);
    let mut ctl = Control::connect(u, T);
    let s = list(&mut ctl);
    assert_eq!((s.len(), s[0].attached, s[0].exited), (1, 0, None), "{s:?}");

    let mut at = Attach::open(
        &mut ctl,
        u,
        "shell",
        PtySize {
            rows: 40,
            cols: 120,
        },
        true,
    )
    .unwrap();
    let replay = at.wait_for("marker-42", 0, T);
    assert!(
        replay.contains("40 120"),
        "scrollback replay incomplete:\n{replay}"
    );
    let mark = at.seen.len();
    at.type_str("echo still-$((6*7))\n");
    at.wait_for("still-42", mark, T);

    // A second client sees the same live output; attaching without replay skips history.
    let mut other = Attach::open(
        &mut ctl,
        u,
        "shell",
        PtySize {
            rows: 40,
            cols: 120,
        },
        false,
    )
    .unwrap();
    at.type_str("echo shared-output\n");
    other.wait_for("shared-output", 0, T);
    assert!(!String::from_utf8_lossy(&other.seen).contains("marker-42"));
    assert_eq!(list(&mut ctl)[0].attached, 2);

    // Exit from inside: both clients get Exited, the host gets SessionExited.
    at.type_str("exit 5\n");
    let ev = ctl.wait_event(T, |e| matches!(e, GuestEvent::SessionExited { .. }));
    assert_eq!(
        ev,
        GuestEvent::SessionExited {
            name: "shell".into(),
            status: ExitStatus::Code(5)
        }
    );
    let s = list(&mut ctl);
    assert_eq!((s[0].exited, s[0].attached), (Some(ExitStatus::Code(5)), 0));

    // Attaching to an exited session replays and reports the status.
    let mut late = Attach::open(&mut ctl, u, "shell", SIZE, true).unwrap();
    late.wait_for("shared-output", 0, T);

    assert_eq!(
        ctl.request(HostReq::SessionKill {
            name: "shell".into(),
            signal: 0
        }),
        Ok(Reply::Done)
    );
    assert!(list(&mut ctl).is_empty());
    let err = Attach::open(&mut ctl, u, "shell", SIZE, false)
        .err()
        .unwrap();
    assert_eq!(err.kind, ErrorKind::NotFound);
}

#[test]
fn kill_signals_the_whole_session() {
    let Some(a) = kvm_or_skip() else { return };
    let vm = TestVm::boot(&a, "kill", VmOpts::default());
    let u = &vm.vsock_uds;
    let mut ctl = Control::connect(u, T);
    create(
        &mut ctl,
        "busy",
        &["/bin/sh", "-c", "sleep 1000 & sleep 1000; echo unreachable"],
    )
    .unwrap();
    std::thread::sleep(Duration::from_millis(200));
    let err = ctl
        .request(HostReq::SessionKill {
            name: "busy".into(),
            signal: 0,
        })
        .unwrap_err();
    assert_eq!(
        err.kind,
        ErrorKind::InvalidRequest,
        "running sessions cannot be forgotten"
    );

    assert_eq!(
        ctl.request(HostReq::SessionKill {
            name: "busy".into(),
            signal: libc::SIGTERM
        }),
        Ok(Reply::Done)
    );
    let ev = ctl.wait_event(T, |e| matches!(e, GuestEvent::SessionExited { .. }));
    assert_eq!(
        ev,
        GuestEvent::SessionExited {
            name: "busy".into(),
            status: ExitStatus::Signal(libc::SIGTERM)
        }
    );
    // The background `sleep` was in the same process group and is gone too.
    let r = pocket_tests::guest::exec(&mut ctl, u, &["/bin/sh", "-c", "pgrep sleep || echo none"]);
    assert_eq!(r.out().trim(), "none");
    let err = ctl
        .request(HostReq::SessionKill {
            name: "nope".into(),
            signal: 15,
        })
        .unwrap_err();
    assert_eq!(err.kind, ErrorKind::NotFound);
}

/// fish waits 2 s for this answer and then prints a warning. The attached terminal gives it;
/// with nobody attached the session does, once.
#[test]
fn a_detached_session_answers_the_device_attributes_query() {
    let Some(a) = kvm_or_skip() else { return };
    let vm = TestVm::boot(&a, "da1", VmOpts::default());
    let u = &vm.vsock_uds;
    let mut ctl = Control::connect(u, T);
    let ask = |out: &str| {
        format!(
            "stty raw -echo min 0 time 10; printf '\\033[c'; cat > {out}; stty sane; echo asked; exec sh"
        )
    };
    create(&mut ctl, "alone", &["/bin/sh", "-c", &ask("/tmp/alone")]).unwrap();
    let read = |ctl: &mut Control, f: &str| pocket_tests::guest::sh(ctl, u, &format!("cat {f}"));
    // Attaching earlier would make this terminal the one that has to answer.
    let deadline = std::time::Instant::now() + T;
    while !list(&mut ctl)[0].tail.contains("$ ") {
        assert!(std::time::Instant::now() < deadline, "{:?}", list(&mut ctl));
        std::thread::sleep(Duration::from_millis(50));
    }
    assert_eq!(read(&mut ctl, "/tmp/alone"), "\x1b[?1;2c");
    // The replay does not ask this terminal again.
    let mut at = Attach::open(&mut ctl, u, "alone", SIZE, true).unwrap();
    at.wait_for("asked", 0, T);
    assert!(!at.seen.windows(3).any(|w| w == b"\x1b[c"));

    // Attached: the query goes to the terminal, and only its answer comes back.
    let mark = at.seen.len();
    at.type_str(&format!("{}\n", ask("/tmp/attached")));
    at.wait_for("\x1b[c", mark, T);
    at.type_str("\x1b[?62c");
    at.wait_for("asked", at.seen.len(), T);
    assert_eq!(read(&mut ctl, "/tmp/attached"), "\x1b[?62c");
    let mut late = Attach::open(&mut ctl, u, "alone", SIZE, true).unwrap();
    late.wait_for("asked", 0, T);
    assert!(!late.seen.windows(3).any(|w| w == b"\x1b[c"));
}

/// Reads to the end of the stream; the exit status, if it came.
fn to_the_end(at: &mut Attach) -> Option<ExitStatus> {
    at.stream.set_read_timeout(Some(T)).unwrap();
    loop {
        match recv::<_, AttachOut>(&mut at.stream) {
            Ok(Some(AttachOut::Data(d))) => at.seen.extend(d),
            Ok(Some(AttachOut::Exited(st))) => return Some(st),
            Ok(None) | Err(ProtoError::Truncated) => return None,
            Err(e) => panic!("the stream stays open and silent: {e}"),
        }
    }
}

/// As `wait_for`, for much output.
fn read_until(at: &mut Attach, needle: &str) {
    at.stream.set_read_timeout(Some(T)).unwrap();
    let mut from = at.seen.len();
    while !at.seen[from..]
        .windows(needle.len())
        .any(|w| w == needle.as_bytes())
    {
        from = at.seen.len().saturating_sub(needle.len()).max(from);
        match recv::<_, AttachOut>(&mut at.stream) {
            Ok(Some(AttachOut::Data(d))) => at.seen.extend(d),
            other => panic!(
                "after {} bytes, before {needle:?}: {other:?}",
                at.seen.len()
            ),
        }
    }
}

fn attach(ctl: &mut Control, vm: &TestVm, name: &str, replay: bool) -> Attach {
    Attach::open(ctl, &vm.vsock_uds, name, SIZE, replay).unwrap()
}

#[test]
fn a_program_waits_for_a_slow_terminal_but_not_for_one_that_is_stuck() {
    let Some(a) = kvm_or_skip() else { return };
    let vm = TestVm::boot(&a, "slow", VmOpts::default());
    let mut ctl = Control::connect(&vm.vsock_uds, T);
    create(&mut ctl, "s", &["/bin/sh"]).unwrap();

    // Slower than the program, with pauses: nothing is missing.
    let mut slow = attach(&mut ctl, &vm, "s", true);
    slow.type_str("seq 1 400000; echo do''ne\n");
    for _ in 0..3 {
        std::thread::sleep(Duration::from_millis(700));
        read_until(&mut slow, "\n");
    }
    read_until(&mut slow, "done");
    let text = String::from_utf8_lossy(&slow.seen).into_owned();
    let lines = text.lines().filter_map(|l| l.parse::<u32>().ok());
    assert!(lines.eq(1..=400_000), "output is missing");

    // Ctrl-C and a new size get through while the output waits.
    slow.type_str("yes\n");
    std::thread::sleep(Duration::from_millis(500));
    slow.resize(PtySize { rows: 41, cols: 99 });
    slow.type_str("\x03");
    std::thread::sleep(Duration::from_millis(200));
    let mark = slow.seen.len();
    slow.type_str("stty size\n");
    read_until(&mut slow, "41 99");
    let rest = slow.seen.len() - mark;
    assert!(rest < 2 << 20, "{rest} bytes after Ctrl-C");

    // Two that take nothing any more: the third goes on after a while, and they are told.
    let mut stuck = attach(&mut ctl, &vm, "s", false);
    let start = std::time::Instant::now();
    slow.type_str("seq 1 800000; echo all''s well\n");
    read_until(&mut slow, "alls well");
    eprintln!("with a stuck client: {:?}", start.elapsed());
    assert_eq!(list(&mut ctl)[0].attached, 1);
    assert_eq!(to_the_end(&mut stuck), None);

    // With nobody else there the program goes on, too, and what comes last is kept.
    slow.type_str("seq 1 2000000; echo fini''shed\n");
    let deadline = std::time::Instant::now() + Duration::from_secs(30);
    while !list(&mut ctl)[0].tail.contains("$ ") || list(&mut ctl)[0].attached > 0 {
        assert!(std::time::Instant::now() < deadline, "{:?}", list(&mut ctl));
        std::thread::sleep(Duration::from_millis(100));
    }
    assert_eq!(to_the_end(&mut slow), None);
    let mut again = attach(&mut ctl, &vm, "s", true);
    again.wait_for("2000000\r\nfinished", 0, T);
}

#[test]
fn a_session_ends_with_its_shell_and_not_with_what_that_left_behind() {
    let Some(a) = kvm_or_skip() else { return };
    let vm = TestVm::boot(&a, "ends", VmOpts::default());
    let u = &vm.vsock_uds;
    let mut ctl = Control::connect(u, T);
    let mut run = |name: &str, script: &str| {
        create(&mut ctl, name, &["/bin/sh"]).unwrap();
        let mut at = attach(&mut ctl, &vm, name, true);
        at.type_str(script);
        let start = std::time::Instant::now();
        let st = to_the_end(&mut at);
        assert!(
            start.elapsed() < Duration::from_secs(3),
            "{name}: {:?}",
            start.elapsed()
        );
        let ev = ctl.wait_event(T, |e| matches!(e, GuestEvent::SessionExited { .. }));
        let (name, status) = (name.to_string(), st.unwrap());
        assert_eq!(ev, GuestEvent::SessionExited { name, status });
        (status, String::from_utf8_lossy(&at.seen).into_owned())
    };
    let (st, _) = run("quiet", "sleep 1000 &\nexit 5\n");
    assert_eq!(st, ExitStatus::Code(5));
    // All of the shell's own output is there.
    let (st, out) = run("last", "sleep 1001 & seq 1 100000; echo by''e; exit 6\n");
    assert_eq!(st, ExitStatus::Code(6));
    assert!(out.contains("100000\r\nbye"), "{}", &out[out.len() - 200..]);
    // One that never stops writing.
    let (st, _) = run("loud", "yes &\nexit 7\n");
    assert_eq!(st, ExitStatus::Code(7));
    let (st, _) = run("killed", "sleep 1002 & kill -9 $$\n");
    assert_eq!(st, ExitStatus::Signal(libc::SIGKILL));

    assert!(
        list(&mut ctl)
            .iter()
            .all(|s| s.exited.is_some() && s.attached == 0)
    );
    // As when a window closes: the jobs have no terminal any more, and one that writes ends.
    let r = pocket_tests::guest::sh(
        &mut ctl,
        u,
        "sleep 0.3; pgrep -x yes || echo no yes; for p in $(pgrep -x sleep); do readlink /proc/$p/fd/1; done; ls /dev/pts",
    );
    assert!(r.starts_with("no yes\n"), "{r}");
    assert!(r.ends_with("\nptmx\n"), "a terminal is still there: {r}");
    eprintln!("{r}");
}
