//! S5: `pocket` in a folder, leaving it, `pocket run`, and help.

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use pocket_tests::cli::Env;
use pocket_tests::kvm_or_skip;
use pocket_tests::pty::Pty;

const T: Duration = Duration::from_secs(90);

fn env(tag: &str) -> Option<Env> {
    let a = kvm_or_skip()?;
    let mut env = Env::new(tag, a.system.parent().unwrap());
    // A prompt that is the same everywhere.
    env.extra.push(("SHELL".into(), "/bin/bash".into()));
    std::fs::write(
        env.config(),
        "[vm]\ncpus = 2\nmemory = \"1G\"\n[shell]\nprogram = \"bash\"\n",
    )
    .unwrap();
    Some(env)
}

fn put(dir: &Path, p: &str, text: &str) {
    let f = dir.join(p);
    std::fs::create_dir_all(f.parent().unwrap()).unwrap();
    std::fs::write(f, text).unwrap();
}

fn read(dir: &Path, p: &str) -> String {
    std::fs::read_to_string(dir.join(p)).unwrap()
}

fn project(env: &Env, name: &str) -> PathBuf {
    let dir = env.root.join("home/code").join(name);
    put(&dir, "a.txt", "one\ntwo\nthree\nfour\nfive\n");
    put(&dir, "src/main.txt", "main\n");
    dir
}

fn git(dir: &Path, args: &[&str]) -> String {
    let o = Command::new("git")
        .args(["-c", "maintenance.auto=false", "-c", "gc.auto=0"])
        .args(["-c", "user.name=T", "-c", "user.email=t@example.com", "-C"])
        .arg(dir)
        .args(args)
        .output()
        .unwrap();
    assert!(o.status.success(), "git {args:?}: {o:?}");
    String::from_utf8_lossy(&o.stdout).trim().to_string()
}

fn terminal(env: &Env, dir: &Path, args: &[&str]) -> Pty {
    terminal_of(env, dir, args, "xterm-256color")
}

fn terminal_of(env: &Env, dir: &Path, args: &[&str], term: &str) -> Pty {
    let mut c = env.cmd("pocket");
    c.args(args)
        .current_dir(dir)
        .env("TERM", term)
        .env("HOME", env.root.join("home"));
    Pty::spawn(c, 40, 120)
}

/// Types a line and waits for what it makes the shell print. `$((…))` in the line keeps the echo
/// of the typing from looking like the answer.
fn line(p: &mut Pty, cmd: &str, answer: &str) {
    let mark = p.mark();
    p.write(format!("{cmd}\r").as_bytes());
    p.wait_for(answer, mark, T);
}

fn at_prompt(p: &mut Pty) {
    line(p, "echo ready $((20 + 3))", "ready 23");
}

fn vms(env: &Env) -> Vec<serde_json::Value> {
    env.json(&["ls"]).as_array().unwrap().clone()
}

fn until(what: &str, mut ok: impl FnMut() -> bool) {
    let end = Instant::now() + Duration::from_secs(30);
    while !ok() {
        assert!(Instant::now() < end, "{what}");
        std::thread::sleep(Duration::from_millis(50));
    }
}

#[test]
fn a_folder_has_one_vm_and_every_terminal_joins_it() {
    let Some(env) = env("enter") else { return };
    let dir = project(&env, "Web App");
    // Two at the same moment, and one in a folder of the project.
    let mut a = terminal(&env, &dir, &[]);
    let mut c = terminal(&env, &dir, &[]);
    at_prompt(&mut a);
    at_prompt(&mut c);
    line(&mut a, "tty > /tmp/a; echo wrote $((1 + 0))", "wrote 1");
    line(
        &mut c,
        "tty | cmp -s - /tmp/a || echo apart $((2 + 0))",
        "apart 2",
    );
    c.write(b"exit\r");
    c.wait_exit(T);
    let mut b = terminal(&env, &dir.join("src"), &[]);
    at_prompt(&mut b);
    let list = vms(&env);
    assert_eq!(list.len(), 1, "{list:?}");
    assert_eq!(list[0]["name"], "web-app");
    assert_eq!(list[0]["kind"], "folder");
    let d = dir.to_str().unwrap();
    line(&mut a, "echo at=$PWD=", &format!("at={d}="));
    line(&mut b, "echo at=$PWD=", &format!("at={d}/src="));
    line(
        &mut a,
        "echo 1 > /tmp/shared; echo wrote $((1 + 1))",
        "wrote 2",
    );
    line(&mut b, "cat /tmp/shared; echo read $((1 + 2))", "read 3");
    // Leaving one with nothing changed asks nothing and leaves the other alone.
    let mark = a.mark();
    a.write(b"exit 7\r");
    assert_eq!(a.wait_exit(T).code(), Some(7));
    let said = a.text_since(mark);
    assert!(
        !said.contains("[k]eep") && !said.contains("wait there"),
        "{said}"
    );
    at_prompt(&mut b);

    // It is still there after sleeping.
    b.write(b"exit\r");
    b.wait_exit(T);
    env.ok(&["hibernate", "web-app"]);
    let mut c = terminal(&env, &dir, &[]);
    line(&mut c, "cat /tmp/shared; echo again $((3 + 3))", "again 6");
    // And after a full stop, where only the disk is left.
    c.write(b"exit\r");
    c.wait_exit(T);
    env.ok(&["stop", "web-app"]);
    let mut c = terminal_of(&env, &dir.join("src"), &[], "screen-256color");
    line(&mut c, "echo at=$PWD=", &format!("at={d}/src="));
    line(&mut c, "echo term=$TERM=", "term=screen-256color=");
    assert_eq!(vms(&env).len(), 1);
    // In the shell the start opened, not in one more beside it.
    let open = env.json(&["sessions", "web-app"]);
    assert_eq!(open.as_array().unwrap().len(), 1, "{open}");
}

#[test]
fn leaving_offers_apply_view_keep_and_discard() {
    let Some(env) = env("leave") else { return };
    for of_git in [false, true] {
        let name = if of_git { "repo" } else { "plain" };
        let dir = project(&env, name);
        if of_git {
            git(&dir, &["init", "-q", "-b", "main"]);
            git(&dir, &["add", "."]);
            git(&dir, &["commit", "-qm", "first"]);
        }
        let ask = "[a]pply";
        let mut p = terminal(&env, &dir, &[]);
        at_prompt(&mut p);
        let commit = if of_git {
            "git -c user.name=V -c user.email=v@x commit -qam inside; "
        } else {
            ""
        };
        let change = format!(
            "sed -i s/one/ONE/ a.txt; echo new > new.txt; {commit}echo tool > ~/tool; echo did $((4 + 4))"
        );
        line(&mut p, &change, "did 8");
        // View, then Enter: kept.
        p.write(b"exit\r");
        p.wait_for(ask, 0, T);
        let mark = p.mark();
        p.write(b"v\r");
        let seen = p.wait_for(ask, mark, T);
        assert!(seen.contains("ONE") && seen.contains("new.txt"), "{seen}");
        p.write(b"\r");
        assert_eq!(p.wait_exit(T).code(), Some(0));
        assert!(p.text_since(mark).contains(&format!("kept in {name}")));
        assert!(!dir.join("new.txt").exists());

        // Discard asks once more. The project is the host's again, the rest of the VM stays.
        put(&dir, "b.txt", "made on the host\n");
        let mut p = terminal(&env, &dir, &[]);
        p.wait_for("brought in 1 file you changed since: b.txt", 0, T);
        line(&mut p, "cat new.txt b.txt; echo saw $((5 + 4))", "saw 9");
        let mark = p.mark();
        p.write(b"exit\r");
        p.wait_for(ask, mark, T);
        let mark = p.mark();
        p.write(b"d\r");
        let asked = p.wait_for("Take back 2 files", mark, T);
        assert_eq!(asked.contains("1 commit made in the VM"), of_git, "{asked}");
        p.write(b"\r");
        p.wait_for(ask, mark, T);
        p.write(b"d\r");
        std::thread::sleep(Duration::from_millis(200));
        p.wait_for("[y/N]", mark, T);
        let mark = p.mark();
        p.write(b"y\r");
        p.wait_for("2 files taken back", mark, T);
        p.wait_exit(T);
        let look = "cat a.txt b.txt ~/tool; ls; git log --oneline 2>/dev/null | wc -l; git status --short 2>/dev/null; true";
        let d = dir.to_str().unwrap();
        let now = env.ok(&["exec", name, "-w", d, "--", "bash", "-c", look]);
        assert!(now.starts_with("one\ntwo") && now.contains("tool"), "{now}");
        assert!(
            now.contains("made on the host") && !now.contains("new.txt"),
            "{now}"
        );
        if of_git {
            assert!(
                now.contains("\n1\n") && now.ends_with("?? b.txt\n"),
                "{now}"
            );
        }

        // Apply, with a file both sides changed.
        let mut p = terminal(&env, &dir, &[]);
        line(
            &mut p,
            "sed -i s/two/VM/ a.txt; echo 3 > c.txt; echo did $((5 + 5))",
            "did 10",
        );
        put(&dir, "a.txt", "one\nHOST\nthree\nfour\nfive\n");
        p.write(b"exit\r");
        p.wait_for(ask, 0, T);
        let mark = p.mark();
        p.write(b"a\r");
        p.wait_for("take the [v]m's", mark, T);
        p.write(b"v\r");
        p.wait_for("applied 2 files", mark, T);
        p.wait_exit(T);
        assert!(read(&dir, "a.txt").contains("VM") && read(&dir, "c.txt") == "3\n");

        // Everything is the same on both sides now: nothing to ask.
        let mut p = terminal(&env, &dir, &[]);
        at_prompt(&mut p);
        p.write(b"exit\r");
        p.wait_exit(T);
        assert!(!p.text_since(0).contains(ask));
    }
}

#[test]
fn a_closed_terminal_leaves_the_command_running_and_pocket_goes_back_to_it() {
    let Some(env) = env("close") else { return };
    let dir = project(&env, "app");
    let mut p = terminal(&env, &dir, &[]);
    at_prompt(&mut p);
    p.write(b"python3 -c 'import time\rfor i in range(10**6): print(\"tick\", i, flush=True); open(\"/tmp/n\", \"w\").write(str(i)); time.sleep(0.1)'\r");
    p.wait_for("tick 5", 0, T);
    // What a terminal emulator does when its window is closed.
    unsafe { libc::kill(p.child.id() as i32, libc::SIGHUP) };
    p.wait_exit(T);
    drop(p);
    let n = || -> u64 {
        let t = env.ok(&["exec", "app", "--", "cat", "/tmp/n"]);
        t.trim().parse().unwrap_or(0)
    };
    let before = n();
    until("the command goes on", || n() > before + 5);

    // An edit made meanwhile does not get under the program.
    put(&dir, "a.txt", "edited on the host\n");
    let mut p = terminal(&env, &dir, &[]);
    let said = p.wait_for("tick", 0, T);
    assert!(said.contains("back in the session you left open"), "{said}");
    assert!(said.contains("python3 is still at work"), "{said}");
    assert!(said.contains("1 file changed in your folder"), "{said}");
    let inside = env.ok(&["exec", "app", "--", "cat", "a.txt"]);
    assert!(inside.starts_with("one"), "{inside}");

    // A second terminal gets a shell of its own; leaving it says what still runs.
    let mut q = terminal(&env, &dir, &[]);
    line(&mut q, "echo x > made.txt; echo own $((6 + 5))", "own 11");
    let mark = q.mark();
    q.write(b"exit\r");
    q.wait_exit(T);
    let said = q.text_since(mark);
    assert!(said.contains("python3 is still at work"), "{said}");
    assert!(
        said.contains("pocket apply app") && !said.contains("[d]iscard"),
        "{said}"
    );

    p.write(b"\x03");
    at_prompt(&mut p);
}

#[test]
fn discard_takes_back_the_commits_of_the_vm_and_no_others() {
    let Some(env) = env("commits") else { return };
    let discard = |p: &mut Pty, say: &str| {
        p.write(b"exit\r");
        p.wait_for("[a]pply", 0, T);
        p.write(b"d\r");
        p.wait_for(say, 0, T);
        p.wait_for("[y/N]", 0, T);
        p.write(b"y\r");
        p.wait_for("taken back", 0, T);
        p.wait_exit(T);
    };
    let me = "git config user.name V; git config user.email v@example.com";

    // Commits of the host that came by `sync` are not the VM's.
    let dir = project(&env, "synced");
    git(&dir, &["init", "-q", "-b", "main"]);
    git(&dir, &["add", "."]);
    git(&dir, &["commit", "-qm", "first"]);
    let mut p = terminal(&env, &dir, &[]);
    at_prompt(&mut p);
    for n in ["second", "third"] {
        put(&dir, "host.txt", n);
        git(&dir, &["add", "."]);
        git(&dir, &["commit", "-qm", n]);
    }
    env.ok(&["sync", "synced", "--commits"]);
    line(
        &mut p,
        &format!(
            "{me}; echo x > made.txt; git add made.txt; git commit -qm own; echo did $((1 + 1))"
        ),
        "did 2",
    );
    discard(&mut p, "1 commit made in the VM");
    let log = env.ok(&["exec", "synced", "--", "git", "log", "--format=%s"]);
    assert_eq!(log, "third\nsecond\nfirst\n");
    let state = env.ok(&["exec", "synced", "--", "git", "status", "--short"]);
    assert_eq!(state, "");

    // A repository without any commit has none afterwards, either.
    let dir = project(&env, "unborn");
    git(&dir, &["init", "-q", "-b", "main"]);
    let mut p = terminal(&env, &dir, &[]);
    line(
        &mut p,
        &format!(
            "{me}; git add .; git commit -qm a; echo x > made.txt; git add .; git commit -qm b; echo did $((1 + 1))"
        ),
        "did 2",
    );
    discard(&mut p, "2 commits made in the VM");
    let o = env.pocket(&["exec", "unborn", "--", "git", "log"]);
    assert!(!o.status.success(), "{o:?}");
    let state = env.ok(&["exec", "unborn", "--", "git", "status", "--short"]);
    assert_eq!(state, "?? a.txt\n?? src/\n");
}

#[test]
fn discard_leaves_a_commit_that_came_after_the_question() {
    let Some(env) = env("late") else { return };
    let dir = project(&env, "late");
    git(&dir, &["init", "-q", "-b", "main"]);
    git(&dir, &["add", "."]);
    git(&dir, &["commit", "-qm", "first"]);
    let mut p = terminal(&env, &dir, &[]);
    line(&mut p, "echo x > made.txt; echo did $((1 + 1))", "did 2");
    p.write(b"exit\r");
    p.wait_for("[a]pply", 0, T);
    p.write(b"d\r");
    p.wait_for("[y/N]", 0, T);
    let commit = "git -c user.name=V -c user.email=v@x commit -q --allow-empty -m late";
    env.ok(&["exec", "late", "--", "sh", "-c", commit]);
    p.write(b"y\r");
    p.wait_for("changed since the review", 0, T);
    p.wait_exit(T);
    let log = env.ok(&["exec", "late", "--", "git", "log", "--format=%s"]);
    assert_eq!(log, "late\nfirst\n");
    env.ok(&["exec", "late", "--", "test", "-f", "made.txt"]);
}

#[test]
fn a_sparse_checkout_is_not_a_deletion() {
    let Some(env) = env("sparse") else { return };
    let dir = project(&env, "mono");
    put(&dir, "other/big.txt", "elsewhere\n");
    git(&dir, &["init", "-q", "-b", "main"]);
    git(&dir, &["add", "."]);
    git(&dir, &["commit", "-qm", "first"]);
    git(&dir, &["sparse-checkout", "set", "src"]);
    assert!(!dir.join("other").exists());
    let mut p = terminal(&env, &dir, &[]);
    at_prompt(&mut p);
    let inside = |cmd: &str| env.ok(&["exec", "mono", "--", "bash", "-c", cmd]);
    assert_eq!(inside("git status --short; ls -d other || true"), "");
    inside("echo more >> src/main.txt; git -c user.name=V -c user.email=v@x commit -qam work");
    assert_eq!(
        inside(
            "git show --format= --name-status HEAD; git ls-tree -r --name-only HEAD | grep other"
        ),
        "M\tsrc/main.txt\nother/big.txt\n"
    );
    env.ok(&["apply", "mono", "--yes"]);
    assert_eq!(git(&dir, &["status", "--short"]), "M src/main.txt");
}

/// Both sides changed one line; and somebody puts the VM to sleep from another window.
#[test]
fn what_is_brought_in_is_named_and_sleep_is_no_error() {
    let Some(env) = env("named") else { return };
    let dir = project(&env, "app");
    let mut p = terminal(&env, &dir, &[]);
    at_prompt(&mut p);
    line(&mut p, "echo inside > a.txt; echo did $((4 + 4))", "did 8");
    p.write(b"exit\r");
    p.wait_for("[a]pply", 0, T);
    p.write(b"k\r");
    p.wait_exit(T);

    let enter = |answer: &str| {
        put(&dir, "a.txt", &format!("outside, then {answer}\n"));
        put(&dir, "b.txt", &format!("changed for {answer}\n"));
        let mut p = terminal(&env, &dir, &[]);
        p.wait_for("(q quits)", 0, T);
        p.write(format!("{answer}\r").as_bytes());
        p
    };
    let mut p = enter("v");
    p.wait_for("brought in 1 file you changed since: b.txt", 0, T);
    at_prompt(&mut p);
    p.write(b"exit\r");
    p.wait_for("[a]pply", 0, T);
    p.write(b"k\r");
    p.wait_exit(T);
    let mut p = enter("m");
    p.wait_for("brought in 2 files you changed since: b.txt, a.txt", 0, T);
    at_prompt(&mut p);

    let mark = p.mark();
    env.ok(&["hibernate", "app"]);
    p.wait_for("[app was put to sleep · `pocket` here wakes it", mark, T);
    assert_eq!(p.wait_exit(T).code(), Some(0));
    let mut p = terminal(&env, &dir, &[]);
    line(&mut p, "cat a.txt; echo did $((4 + 5))", "did 9");
    assert!(p.text_since(0).contains("outside, then m"));
    // An `exit` after Ctrl-C has 130. It is no hangup, and nothing waits.
    let at = std::time::Instant::now();
    p.write(b"exit 130\r");
    p.wait_exit(T);
    assert!(at.elapsed().as_millis() < 2500, "{:?}", at.elapsed());
    let mut p = terminal(&env, &dir, &[]);
    at_prompt(&mut p);

    for _ in 0..5 {
        env.ok(&["stop", "app"]);
        let said = p.wait_for("`pocket` here starts it again]", 0, T);
        assert!(said.contains("[app was stopped"), "{said}");
        p.wait_exit(T);
        let vm = &env.json(&["ls"])[0];
        assert_eq!(vm["state"], "Stopped", "{vm}");
        p = terminal(&env, &dir, &[]);
        at_prompt(&mut p);
    }
}

#[test]
fn a_command_of_the_project_and_one_as_root_count_as_work() {
    let Some(env) = env("work") else { return };
    let dir = project(&env, "app");
    put(
        &dir,
        "pocket.toml",
        "version = 1\n[sandbox]\ndefault_session = \"python3\"\n",
    );
    let mut p = terminal(&env, &dir, &[]);
    p.wait_for(">>> ", 0, T);
    p.write(b"exit()\r");
    p.wait_exit(T);
    // It has just begun: the edits still come in.
    put(&dir, "a.txt", "edited\n");
    let mut p = terminal(&env, &dir, &[]);
    let said = p.wait_for(">>> ", 0, T);
    assert!(
        said.contains("brought in 1 file you changed since: a.txt"),
        "{said}"
    );
    p.write(b"exit()\r");
    p.wait_exit(T);

    let mut c = env.cmd("pocket");
    c.args([
        "exec",
        "--root",
        "app",
        "--",
        "sh",
        "-c",
        "echo up; sleep 100",
    ]);
    let mut at_work = c
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    std::io::Read::read_exact(at_work.stdout.as_mut().unwrap(), &mut [0u8; 3]).unwrap();
    let mut p = terminal(&env, &dir, &["sh"]);
    line(&mut p, "echo x > made.txt; echo did $((1 + 1))", "did 2");
    let mark = p.mark();
    p.write(b"exit\r");
    p.wait_exit(T);
    let said = p.text_since(mark);
    assert!(said.contains("still at work in app"), "{said}");
    at_work.kill().unwrap();
    at_work.wait().unwrap();
}

#[test]
fn ctrl_c_in_a_long_view_leads_back_to_the_question() {
    let Some(env) = env("pager") else { return };
    let dir = project(&env, "app");
    let mut p = terminal(&env, &dir, &[]);
    line(&mut p, "seq 500 > long.txt; echo did $((1 + 1))", "did 2");
    p.write(b"exit\r");
    p.wait_for("[a]pply", 0, T);
    let mark = p.mark();
    p.write(b"v\r");
    p.wait_for("+20", mark, T);
    p.write(b"\x03");
    std::thread::sleep(Duration::from_millis(300));
    assert!(p.child.try_wait().unwrap().is_none(), "pocket is gone");
    let mark = p.mark();
    p.write(b"q");
    p.wait_for("[a]pply", mark, T);
    p.write(b"k\r");
    assert!(p.wait_exit(T).success());
}

#[test]
fn a_vm_whose_memory_is_lost_says_so_and_starts_again() {
    let Some(env) = env("lost") else { return };
    let dir = project(&env, "app");
    let mut p = terminal(&env, &dir, &[]);
    line(
        &mut p,
        "echo saved > ~/saved; sync; sleep 1000 & echo did $((1 + 1))",
        "did 2",
    );
    unsafe { libc::kill(p.child.id() as i32, libc::SIGHUP) };
    p.wait_exit(T);
    env.ok(&["hibernate", "app"]);
    let id = vms(&env)[0]["id"].as_str().unwrap().to_string();
    let of_vm = env.root.join("data/pocket/pockets").join(id);
    let saved = std::fs::read_dir(of_vm)
        .unwrap()
        .flatten()
        .find(|e| e.file_name().to_string_lossy().starts_with("hibernate-"))
        .unwrap();
    for f in std::fs::read_dir(saved.path()).unwrap().flatten() {
        std::fs::remove_file(f.path()).unwrap();
    }
    let mut p = terminal(&env, &dir.join("src"), &[]);
    let d = dir.to_str().unwrap();
    line(
        &mut p,
        "echo at=$PWD=$(cat ~/saved)=",
        &format!("at={d}/src=saved="),
    );
    let said = p.text_since(0);
    assert!(said.contains("started again from its disk"), "{said}");
    assert!(!said.contains("back in the session"), "{said}");
}

struct Ran {
    code: Option<i32>,
    out: Vec<u8>,
    err: String,
}

fn run(env: &Env, dir: &Path, args: &[&str], input: Option<&[u8]>) -> Ran {
    use std::io::Write;
    let mut c = env.cmd("pocket");
    c.arg("run").args(args).current_dir(dir);
    c.stdin(if input.is_some() {
        Stdio::piped()
    } else {
        Stdio::null()
    });
    let mut child = c
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let stdin = child.stdin.take();
    let o = std::thread::scope(|s| {
        if let (Some(mut i), Some(data)) = (stdin, input) {
            s.spawn(move || i.write_all(data));
        }
        child.wait_with_output().unwrap()
    });
    let err = String::from_utf8_lossy(&o.stderr).into_owned();
    eprintln!("$ pocket run {args:?} [exit {:?}]\n{err}", o.status.code());
    Ran {
        code: o.status.code(),
        out: o.stdout,
        err,
    }
}

/// No VM, no files of one, no process and no copy of the project.
fn nothing_left(env: &Env) {
    let empty = |p: PathBuf| std::fs::read_dir(p).map_or(true, |mut d| d.next().is_none());
    until("everything of the VM is gone", || {
        vms(env).is_empty()
            && empty(env.root.join("data/pocket/pockets"))
            && empty(env.root.join("run/pocket/p"))
            && std::fs::read_dir(env.root.join("data/pocket/projects"))
                .into_iter()
                .flatten()
                .flatten()
                .all(|e| !e.path().join("store.git").exists())
    });
}

#[test]
fn run_is_exact_and_leaves_nothing_behind() {
    let Some(env) = env("run") else { return };
    let dir = project(&env, "job");
    put(&dir, ".env", "KEY=secret\n");
    git(&dir, &["init", "-q", "-b", "main"]);
    git(&dir, &["add", "a.txt"]);
    git(&dir, &["commit", "-qm", "first"]);

    let r = run(&env, &dir, &["cat a.txt src/main.txt; pwd; ls -A"], None);
    let text = String::from_utf8(r.out).unwrap();
    assert!(text.starts_with("one\ntwo\n") && text.contains("five\nmain\n"));
    assert!(text.contains(&format!("{}\n", dir.display())) && !text.contains(".env"));
    assert_eq!((r.code, r.err.as_str()), (Some(0), ""));
    nothing_left(&env);

    // Output and error apart, byte for byte, without a line end, and the exit code.
    let script = r"printf 'a\0\377b'; printf 'to stderr' >&2; exit 41";
    let r = run(&env, &dir, &[script], None);
    assert_eq!(r.out, b"a\0\xffb");
    assert_eq!((r.code, r.err.as_str()), (Some(41), "to stderr"));

    // In a pipe, from a folder inside, with arguments as they are.
    let data: Vec<u8> = (0..3_000_000u32).flat_map(|i| i.to_le_bytes()).collect();
    let r = run(&env, &dir.join("src"), &["cat"], Some(&data));
    assert!(r.out == data && r.code == Some(0), "{} bytes", r.out.len());
    let args = ["--", "printf", "%s|", "a b", "$HOME", "*"];
    let r = run(&env, &dir.join("src"), &args, None);
    assert_eq!(r.out, b"a b|$HOME|*|");
    let r = run(&env, &dir.join("src"), &["ls", "-A"], None);
    assert_eq!(r.out, b"main.txt\n");

    // It ends with the command, whatever that left running, also if that never stops writing.
    let r = run(&env, &dir, &["yes >&2 & sleep 0.2; echo over"], None);
    assert_eq!((r.code, r.out.as_slice()), (Some(0), &b"over\n"[..]));
    let t = Instant::now();
    let r = run(&env, &dir, &["sleep 300 & echo done"], None);
    assert_eq!((r.code, r.out.as_slice()), (Some(0), &b"done\n"[..]));
    assert!(t.elapsed() < Duration::from_secs(60));
    let r = run(&env, &dir, &["no-such-program", "x"], None);
    assert_eq!(r.code, Some(127), "{}", r.err);

    // One right after the other: the end of the last VM must not get in the way of the next.
    for i in 0..6 {
        let r = run(&env, &dir, &["cat a.txt"], None);
        assert_eq!(r.code, Some(0), "{i}: {}", r.err);
    }

    // The folder is as before, whatever the command did to its copy.
    run(
        &env,
        &dir,
        &["rm -rf a.txt src; echo x > made; git add -A"],
        None,
    );
    assert!(read(&dir, "a.txt").starts_with("one") && !dir.join("made").exists());
    assert_eq!(git(&dir, &["status", "--short"]), "?? .env\n?? src/");
    nothing_left(&env);

    // pocket's own failures are told apart from the command's.
    let r = run(&env, &dir, &["--image", "no such image", "true"], None);
    assert_eq!(r.code, Some(125), "{}", r.err);
    let r = run(&env, &env.root.join("home"), &["true"], None);
    assert_eq!(r.code, Some(125));
    assert!(r.err.contains("--no-files"), "{}", r.err);
    let r = run(
        &env,
        &env.root.join("home"),
        &["--no-files", "echo here"],
        None,
    );
    assert_eq!(r.out, b"here\n");

    // `--keep` keeps it, with the command's files.
    let r = run(&env, &dir, &["--keep", "echo kept > made; exit 3"], None);
    assert_eq!(r.code, Some(3));
    assert!(r.err.contains("kept as job-1"), "{}", r.err);
    assert_eq!(
        env.ok(&[
            "exec",
            "job-1",
            "--",
            "cat",
            &format!("{}/made", dir.display())
        ]),
        "kept\n"
    );
}

#[test]
fn run_ends_with_its_terminal_its_program_and_across_a_new_pocketd() {
    let Some(env) = env("lease") else { return };
    let dir = project(&env, "job");
    let start = || {
        let mut c = env.cmd("pocket");
        c.args(["run", "echo up; sleep 1000"]).current_dir(&dir);
        c.stdin(Stdio::null()).stdout(Stdio::piped());
        let mut child = c.spawn().unwrap();
        let mut b = [0u8; 3];
        std::io::Read::read_exact(child.stdout.as_mut().unwrap(), &mut b).unwrap();
        child
    };
    let mut c = start();
    assert_eq!(vms(&env)[0]["kind"], "run");
    c.kill().unwrap();
    c.wait().unwrap();
    nothing_left(&env);

    // Ctrl-C reaches the command, also behind a shell.
    let mut c = start();
    unsafe { libc::kill(c.id() as i32, libc::SIGINT) };
    assert_eq!(c.wait().unwrap().code(), Some(130));
    nothing_left(&env);

    // A new pocketd keeps the VM while its program lives, and not longer.
    let mut c = start();
    env.ok(&["daemon", "stop"]);
    assert_eq!(vms(&env).len(), 1);
    c.kill().unwrap();
    c.wait().unwrap();
    nothing_left(&env);
    let mut c = start();
    env.ok(&["daemon", "stop"]);
    c.kill().unwrap();
    c.wait().unwrap();
    nothing_left(&env);

    // Signals and window sizes reach the command, not pocket.
    let script = "trap 'echo caught; exit 3' INT; trap 'stty size' WINCH; echo up; while :; do sleep 0.1; done";
    let mut p = terminal(&env, &dir, &["run", script]);
    p.wait_for("up", 0, T);
    p.resize(33, 99);
    p.wait_for("33 99", 0, T);
    unsafe { libc::kill(p.child.id() as i32, libc::SIGINT) };
    p.wait_for("caught", 0, T);
    assert_eq!(p.wait_exit(T).code(), Some(3));
    nothing_left(&env);

    // Where a server can be reached is said while it runs.
    let mut p = terminal(&env, &dir, &["run", "python3", "-m", "http.server", "8123"]);
    p.wait_for("port 8123 of the VM: http://127.0.0.1:", 0, T);
    p.write(b"\x03");
    p.wait_exit(T);
    nothing_left(&env);

    // In a terminal it is one: size, colors, and gone when the window closes.
    let mut p = terminal(&env, &dir, &["run", "tty && stty size && sleep 1000"]);
    p.wait_for("40 120", 0, T);
    unsafe { libc::kill(p.child.id() as i32, libc::SIGHUP) };
    p.wait_exit(T);
    nothing_left(&env);
}

#[test]
fn run_works_in_an_image_without_git() {
    let Some(env) = env("bare") else { return };
    let dir = project(&env, "job");
    put(&dir, "run.sh", "#!/bin/sh\necho ran\n");
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(dir.join("run.sh"), PermissionsExt::from_mode(0o755)).unwrap();
    put(&dir, ".gitattributes", "src export-ignore\n");
    git(&dir, &["init", "-q", "-b", "main"]);
    git(&dir, &["add", "."]);
    git(&dir, &["commit", "-qm", "first"]);
    put(&dir, "a.txt", "not committed\n");
    let script =
        "./run.sh; cat a.txt src/main.txt; head -1 /etc/os-release; command -v git || exit 9";
    let r = run(&env, &dir, &["--image", "alpine:3.22", script], None);
    let text = String::from_utf8(r.out).unwrap();
    assert_eq!(
        text, "ran\nnot committed\nmain\nNAME=\"Alpine Linux\"\n",
        "{}",
        r.err
    );
    assert_eq!(r.code, Some(9), "the image has git after all");
    nothing_left(&env);
}

#[test]
fn only_vms_that_stay_get_logins() {
    let Some(env) = env("nologins") else { return };
    let dir = project(&env, "job");
    // A made-up login on the host, chosen for VMs.
    put(
        &env.root.join("home"),
        ".mu/auth.json",
        r#"{"version":1,"providers":{"anthropic":{"type":"apiKey","apiKey":"sk-ant-made-up-0123456789"}}}"#,
    );
    let conf = std::fs::read_to_string(env.config()).unwrap();
    let more = "[tools]\nagents = [\"mu\"]\n[logins]\nagents = [\"mu\"]\n";
    std::fs::write(env.config(), conf + more).unwrap();
    let o = env.pocket_stdin(
        &[
            "secrets",
            "add",
            "tok",
            "--host",
            "example.com",
            "--env",
            "MY_TOKEN",
        ],
        "real-value-1234567890",
    );
    assert!(o.status.success());
    let show = "echo =$MY_TOKEN=";
    let r = run(&env, &dir, &[show], None);
    assert_eq!(r.out, b"==\n", "{}", r.err);
    for how in [["--logins", show].as_slice(), &["--secret", "tok", show]] {
        let r = run(&env, &dir, how, None);
        let text = String::from_utf8(r.out).unwrap();
        assert!(text.len() > 10 && !text.contains("real-value"), "{text}");
    }
    let login = "grep -q apiKey ~/.mu/auth.json && echo 1; grep -c made-up ~/.mu/auth.json; true";
    let r = run(&env, &dir, &["--logins", "--secret", "tok", login], None);
    assert_eq!(r.out, b"1\n0\n", "{}", r.err);
    let r = run(&env, &dir, &["ls ~/.mu/auth.json"], None);
    assert_eq!(r.code, Some(2), "{}", r.err);
    let mut p = terminal(&env, &dir, &[]);
    line(&mut p, "echo ${#MY_TOKEN}-$((7 + 7))", "-14");
    assert!(!p.text_since(0).contains("\n0-14"));
}

#[test]
fn help_shows_eight_commands_and_all_of_them_on_request() {
    let Some(env) = env("help") else { return };
    let commands = |t: &str| -> Vec<String> {
        t.lines()
            .filter(|l| l.starts_with("  pocket"))
            .map(|l| l.split_whitespace().nth(1).unwrap().to_string())
            .collect()
    };
    let short = env.ok(&["help"]);
    assert_eq!(
        commands(&short)[1..],
        ["setup", "run", "new", "ls", "apply", "rm", "config"]
    );
    assert_eq!(commands(&short).len(), 8);
    assert_eq!(env.ok(&["--help"]).trim(), short.trim());
    let all = env.ok(&["help", "--all"]);
    for c in ["ui", "exec", "hibernate", "doctor", "sync", "logs", "gc"] {
        assert!(
            all.lines().any(|l| l.starts_with(&format!("  {c} "))),
            "{c}"
        );
        assert!(env.ok(&["help", c]).contains("Usage:"), "{c}");
    }
    assert!(
        !all.contains("pocket's") && !all.contains("a pocket "),
        "{all}"
    );
    // The program is called pocket, what it makes is a VM.
    for c in all
        .lines()
        .filter_map(|l| l.strip_prefix("  ")?.split(' ').next())
    {
        if c.is_empty() || c == "Without" {
            continue;
        }
        let help = env.ok(&["help", c]);
        let old = ["POCKET>", "[POCKET", " pockets", "a pocket "];
        assert!(!old.iter().any(|o| help.contains(o)), "{help}");
    }
    let o = env.pocket(&["help", "nonsense"]);
    assert_eq!(o.status.code(), Some(2));
    // Without a terminal there is nothing to open.
    let o = env.pocket(&[]);
    assert_eq!(o.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&o.stderr).contains("pocket run"));

    let mut p = terminal(&env, &env.root.join("home"), &["ui"]);
    p.wait_screen(|s| s.contains("No pockets yet"), T);
    p.write(b"q");
    assert!(p.wait_exit(T).success());
}

/// The shell is what a session is for: what it leaves in the background does not hold it.
#[test]
fn leaving_ends_the_session_although_a_job_still_runs() {
    let Some(env) = env("jobs") else { return };
    let dir = project(&env, "jobs");
    let mut a = terminal(&env, &dir, &[]);
    line(&mut a, "sleep 987 & echo did $((1 + 1))", "did 2");
    let start = Instant::now();
    a.write(b"exit 5\r");
    assert_eq!(a.wait_exit(T).code(), Some(5));
    assert!(start.elapsed() < Duration::from_secs(10));
    // The job goes on, and the next terminal gets a shell that answers.
    env.ok(&["exec", "jobs", "--", "pgrep", "-f", "^sleep 987"]);
    let mut b = terminal(&env, &dir, &[]);
    at_prompt(&mut b);
    b.write(b"exit\r");
    assert_eq!(b.wait_exit(T).code(), Some(0));

    // zsh and fish ask first, and end their jobs.
    for shell in ["bash", "zsh", "fish"] {
        let name = format!("jobs-{shell}");
        env.ok(&["new", &name, "--no-repo", "--detach", "--", shell]);
        let mut p = terminal(&env, &dir, &["attach", &name]);
        p.wait_screen(|s| s.trim_end().ends_with(['$', '%', '>']), T);
        p.write(b"sleep 988 &\r");
        std::thread::sleep(Duration::from_millis(300));
        p.write(b"exit 6\r");
        std::thread::sleep(Duration::from_millis(700));
        if p.child.try_wait().unwrap().is_none() {
            p.write(b"exit 6\r");
        }
        assert_eq!(
            p.wait_exit(Duration::from_secs(10)).code(),
            Some(6),
            "{shell}"
        );
        env.ok(&["rm", "-f", &name]);
    }
}
