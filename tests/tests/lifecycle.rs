//! S7: limited memory, VMs nobody uses, disks that grow, and a pocketd that ends in the middle.

use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::process::Stdio;
use std::time::{Duration, Instant};

use pocket_tests::cli::Env;
use pocket_tests::kvm_or_skip;
use pocket_tests::pty::{enter, shell};

fn env(tag: &str, more: &str) -> Option<Env> {
    let a = kvm_or_skip()?;
    let env = Env::new(tag, a.system.parent().unwrap()).set("POCKET_IDLE_TICK", "300ms");
    let text = format!(
        "[shell]\nprogram = \"bash\"\n[vm]\ncpus = 1\nmemory = \"512M\"\ndisk = \"2G\"\n{more}"
    );
    std::fs::write(env.config(), text).unwrap();
    Some(env)
}

fn state(env: &Env, name: &str) -> Option<String> {
    let v = env.json(&["ls"]);
    let all = v["pockets"].as_array().or(v.as_array()).unwrap().clone();
    let p = all.into_iter().find(|p| p["name"] == name)?;
    let s = &p["state"];
    Some(match s.as_str() {
        Some(s) => s.to_string(),
        None => s.as_object().unwrap().keys().next().unwrap().clone(),
    })
}

fn wait(what: &str, limit: u64, mut ok: impl FnMut() -> bool) {
    let end = Instant::now() + Duration::from_secs(limit);
    while !ok() {
        assert!(Instant::now() < end, "{what}: not within {limit} s");
        std::thread::sleep(Duration::from_millis(200));
    }
}

fn new(env: &Env, name: &str) -> std::process::Output {
    env.pocket(&["new", name, "--no-files", "--detach"])
}

/// A command that uses the CPU and one that only talks.
fn busy(env: &Env, vm: &str, what: &str) {
    env.ok(&["run-in", vm, "--name", "agent", "--", "sh", "-c", what]);
}
const COMPUTES: &str = "while :; do :; done";
const TALKS: &str = "while :; do date; sleep 0.2; done";

#[test]
fn idle_vms_sleep_for_others_and_busy_ones_never() {
    // Room for two VMs, however much of their 512 MB they use.
    let Some(env) = env("memory", "total_memory = \"1150M\"\n") else {
        return;
    };
    assert!(new(&env, "first").status.success());
    env.ok(&["exec", "first", "--", "sh", "-c", "echo kept > /dev/shm/a"]);
    std::thread::sleep(Duration::from_secs(2));
    assert!(new(&env, "second").status.success());
    std::thread::sleep(Duration::from_secs(3));
    assert_eq!(state(&env, "first").as_deref(), Some("Running"));

    // The one that is idle for longer makes room, and the user is told.
    let o = new(&env, "third");
    let said = String::from_utf8_lossy(&o.stderr).into_owned();
    assert!(o.status.success(), "{said}");
    assert!(said.contains("first sleeps to make room"), "{said}");
    assert_eq!(state(&env, "first").as_deref(), Some("Hibernated"));
    assert_eq!(state(&env, "second").as_deref(), Some("Running"));

    // A program that works, silently or not, keeps its VM awake.
    busy(&env, "third", COMPUTES);
    busy(&env, "second", TALKS);
    std::thread::sleep(Duration::from_secs(3));
    for refused in [
        new(&env, "fourth"),
        env.pocket(&["exec", "first", "--", "true"]),
    ] {
        let said = String::from_utf8_lossy(&refused.stderr).replace("\n  │ ", " ");
        assert_eq!(refused.status.code(), Some(7), "{said}");
        assert_eq!(state(&env, "first").as_deref(), Some("Hibernated"));
        for part in [
            "not enough memory for",
            "`total_memory` in the settings leaves",
            "2 busy VMs use",
            "second, third",
            "pocket stop second",
            "raise `total_memory`",
        ] {
            assert!(said.contains(part), "{part}: {said}");
        }
    }
    assert_eq!(state(&env, "fourth"), None, "a refused VM leaves nothing");
    for vm in ["second", "third"] {
        assert_eq!(state(&env, vm).as_deref(), Some("Running"), "{vm}");
    }

    // The fixes it names work, without a new pocketd, and what slept goes on.
    let text = std::fs::read_to_string(env.config()).unwrap();
    std::fs::write(env.config(), text.replace("1150M", "1540M")).unwrap();
    assert!(new(&env, "fourth").status.success());
    env.ok(&["stop", "fourth"]);
    std::fs::write(env.config(), text).unwrap();
    env.ok(&["stop", "third"]);
    assert_eq!(
        env.ok(&["exec", "first", "--", "cat", "/dev/shm/a"]).trim(),
        "kept"
    );
}

/// Quiet, but sleep would cut them off or was ruled out.
#[test]
fn waiting_commands_and_vms_told_never_to_sleep_stay_awake() {
    let Some(env) = env("awake", "total_memory = \"1530M\"\n") else {
        return;
    };
    assert!(new(&env, "waits").status.success());
    let mut c = env.cmd("pocket");
    c.args(["exec", "waits", "--", "sh", "-c", "sleep 25; echo waited"]);
    let waits = c
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let never = project(&env, "never");
    let toml = "version = 1\n[idle]\nhibernate_after = \"never\"\n";
    std::fs::write(never.join("pocket.toml"), toml).unwrap();
    env.ok(&[
        "new",
        "never",
        "--folder",
        never.to_str().unwrap(),
        "--detach",
    ]);
    assert!(new(&env, "idle").status.success());
    std::thread::sleep(Duration::from_secs(4));

    assert!(new(&env, "next").status.success());
    let states = |vms: [&str; 3]| vms.map(|vm| state(&env, vm).unwrap());
    let awake = states(["waits", "never", "idle"]);
    assert_eq!(awake, ["Running", "Running", "Hibernated"]);
    let o = waits.wait_with_output().unwrap();
    assert_eq!(String::from_utf8_lossy(&o.stdout), "waited\n");
}

/// While another VM is saved, one that waits for its turn is used again.
#[test]
fn a_vm_used_again_before_its_turn_stays_awake() {
    let Some(env) = env("turn", "total_memory = \"1150M\"\n") else {
        return;
    };
    let env = env.set("POCKETD_TEST_SAVING", "3s");
    assert!(new(&env, "first").status.success());
    std::thread::sleep(Duration::from_secs(2));
    assert!(new(&env, "second").status.success());
    std::thread::sleep(Duration::from_secs(3));
    std::thread::scope(|s| {
        let third = s.spawn(|| new(&env, "third"));
        std::thread::sleep(Duration::from_millis(1500));
        let used = env.ok(&["exec", "first", "--", "sh", "-c", "sleep 12; echo whole"]);
        assert_eq!(used, "whole\n");
        assert!(third.join().unwrap().status.success());
    });
    assert_eq!(state(&env, "first").as_deref(), Some("Running"));
    assert_eq!(state(&env, "second").as_deref(), Some("Hibernated"));
}

/// Started just while it falls asleep, it wakes with its programs instead of booting its disk.
#[test]
fn a_start_during_sleep_loses_nothing() {
    let Some(env) = env("start", "") else { return };
    let env = env.set("POCKETD_TEST_SAVING", "2s");
    assert!(new(&env, "web").status.success());
    env.ok(&["exec", "web", "--", "sh", "-c", "echo kept > /dev/shm/a"]);
    std::thread::scope(|s| {
        s.spawn(|| env.ok(&["hibernate", "web"]));
        std::thread::sleep(Duration::from_millis(700));
        env.ok(&["start", "web"]);
    });
    assert_eq!(
        env.ok(&["exec", "web", "--", "cat", "/dev/shm/a"]),
        "kept\n"
    );
}

/// Its terminal is gone, so a command that says nothing does not keep the VM awake.
#[test]
fn a_command_nobody_waits_for_any_more_lets_the_vm_sleep() {
    let Some(env) = env("left", "") else { return };
    let env = env
        .set("POCKET_IDLE_PAUSE", "2s")
        .set("POCKET_IDLE_HIBERNATE", "never");
    assert!(new(&env, "web").status.success());
    let mut c = env.cmd("pocket");
    c.args(["exec", "web", "--", "sleep", "500"]);
    let mut c = c.stdin(Stdio::null()).spawn().unwrap();
    std::thread::sleep(Duration::from_secs(5));
    assert_eq!(state(&env, "web").as_deref(), Some("Running"));
    c.kill().unwrap();
    c.wait().unwrap();
    wait("the pause", 20, || {
        state(&env, "web").as_deref() == Some("Paused")
    });
}

#[test]
fn many_starts_at_once_do_not_get_the_same_memory() {
    let Some(env) = env("memory-race", "total_memory = \"1150M\"\n") else {
        return;
    };
    env.ok(&["ls"]);
    let codes: Vec<_> = std::thread::scope(|s| {
        let all: Vec<_> = (0..5)
            .map(|i| {
                let env = &env;
                s.spawn(move || new(env, &format!("vm{i}")).status.code())
            })
            .collect();
        all.into_iter().map(|t| t.join().unwrap()).collect()
    });
    let started = codes.iter().filter(|c| **c == Some(0)).count();
    assert!((1..=2).contains(&started), "{codes:?}");
    assert!(
        codes.iter().all(|c| [Some(0), Some(7)].contains(c)),
        "{codes:?}"
    );
}

fn project(env: &Env, name: &str) -> PathBuf {
    let dir = env.root.join("home").join(name);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("a.txt"), "one\n").unwrap();
    dir
}

fn git(dir: &std::path::Path, args: &[&str]) {
    let who = ["-c", "user.name=T", "-c", "user.email=t@example.com"];
    let mut c = std::process::Command::new("git");
    assert!(
        c.args(who)
            .args(args)
            .current_dir(dir)
            .status()
            .unwrap()
            .success()
    );
}

#[test]
fn unused_folder_vms_go_after_thirty_days_unless_they_hold_work() {
    let Some(env) = env("unused", "") else { return };
    let clean = project(&env, "clean");
    shell(&mut enter(&env, &clean), "echo not-a-change > ~/notes");
    // Build output is not work, a new file is.
    let build = project(&env, "build");
    shell(
        &mut enter(&env, &build),
        "mkdir target && echo x > target/x",
    );
    let edited = project(&env, "edited");
    shell(&mut enter(&env, &edited), "echo two > new.txt");
    // Neither are commits that the host has; a stash is.
    let stash = project(&env, "stash");
    let same = project(&env, "same");
    for dir in [&stash, &same] {
        git(dir, &["init", "-q", "-b", "main"]);
        git(dir, &["add", "."]);
        git(dir, &["commit", "-qm", "first"]);
        git(dir, &["branch", "other"]);
    }
    shell(&mut enter(&env, &same), "git status");
    shell(&mut enter(&env, &stash), "echo two > a.txt && git stash");
    // Its folder is gone; it has nothing that was not there.
    let gone = project(&env, "gone");
    shell(&mut enter(&env, &gone), "true");
    std::fs::remove_dir_all(&gone).unwrap();
    // Gone, too, but the only copy of a stash is in the VM.
    let lost = project(&env, "lost");
    git(&lost, &["init", "-q", "-b", "main"]);
    git(&lost, &["add", "."]);
    git(&lost, &["commit", "-qm", "first"]);
    shell(&mut enter(&env, &lost), "echo two > a.txt && git stash");
    std::fs::remove_dir_all(&lost).unwrap();
    // A repository without a commit has no HEAD.
    let empty = project(&env, "empty");
    git(&empty, &["init", "-q", "-b", "main"]);
    shell(&mut enter(&env, &empty), "true");
    // The project had no commit, so the only ones there are were made in the VM.
    let first = project(&env, "first");
    git(&first, &["init", "-q", "-b", "main"]);
    let commit = "git add . && git -c user.name=T -c user.email=t@example.com commit -qm one";
    shell(&mut enter(&env, &first), commit);
    std::fs::remove_dir_all(&first).unwrap();
    // What a project starts on its own does not run for the look, or this would have a new file.
    let starts = project(&env, "starts");
    let toml = "version = 1\n[sandbox]\ndefault_session = \"./dev.sh\"\n";
    let script = starts.join("dev.sh");
    std::fs::write(&script, "#!/bin/sh\ndate > ran\nexec bash\n").unwrap();
    std::fs::set_permissions(&script, PermissionsExt::from_mode(0o755)).unwrap();
    std::fs::write(starts.join("pocket.toml"), toml).unwrap();
    shell(&mut enter(&env, &starts), "rm ran");
    assert!(new(&env, "named").status.success());
    let all = [
        "clean", "build", "edited", "stash", "same", "gone", "lost", "starts", "empty", "named",
        "first",
    ];
    for (i, vm) in all.iter().enumerate() {
        // Asleep or stopped makes no difference.
        env.ok(&[if i % 2 == 0 { "hibernate" } else { "stop" }, vm]);
    }
    let used = |env: &Env, vm: &str| {
        let v = env.json(&["ls"]);
        let l = v["pockets"].as_array().or(v.as_array()).unwrap().clone();
        l.iter().find(|p| p["name"] == vm).unwrap()["last_active_at"].clone()
    };
    let before = used(&env, "edited");
    let slept = ["edited", "stash", "lost", "named", "first"].map(|vm| (vm, state(&env, vm)));
    env.ok(&["daemon", "stop"]);

    let env = env.set("POCKETD_TEST_LATER", "29d");
    env.ok(&["ls"]);
    std::thread::sleep(Duration::from_secs(4));
    for vm in all {
        assert!(state(&env, vm).is_some(), "{vm} went before its time");
    }
    env.ok(&["daemon", "stop"]);

    let env = env.set("POCKETD_TEST_LATER", "31d");
    let left = |vm: &str| state(&env, vm);
    wait("old VMs removed", 60, || {
        ["clean", "build", "same", "gone", "starts", "empty"]
            .iter()
            .all(|v| left(v).is_none())
    });
    wait("the others looked at", 60, || {
        ["edited", "stash", "lost", "first"].iter().all(|v| {
            env.log()
                .contains(&format!("{v}: unused for long, but kept"))
        })
    });
    for (vm, was) in &slept {
        assert_eq!(&left(vm), was, "{vm} is put back as it was");
    }
    assert_eq!(used(&env, "edited"), before, "being looked at is not use");
    // They are looked at once, not every hour.
    std::thread::sleep(Duration::from_secs(3));
    assert_eq!(
        env.log()
            .matches("edited: unused for long, but kept")
            .count(),
        1
    );
    // Once applied, there is no reason to keep it.
    let mut c = env.cmd("pocket");
    let o = c
        .args(["apply", "--yes"])
        .current_dir(&edited)
        .stdin(Stdio::null());
    assert!(o.output().unwrap().status.success());
    assert_eq!(
        std::fs::read_to_string(edited.join("new.txt")).unwrap(),
        "two\n"
    );
    env.ok(&["stop", "edited"]);
    env.ok(&["daemon", "stop"]);
    let env = env.set("POCKETD_TEST_LATER", "62d");
    wait("the applied one removed", 60, || {
        state(&env, "edited").is_none()
    });
    assert!(state(&env, "stash").is_some());
}

/// Woken for the look, it could not be put back to sleep.
#[test]
fn without_disk_space_an_old_vm_sleeps_on() {
    let Some(env) = env("back-full", "") else {
        return;
    };
    let dir = project(&env, "one");
    shell(&mut enter(&env, &dir), "echo mine > /dev/shm/note");
    env.ok(&["hibernate", "one"]);
    env.ok(&["daemon", "stop"]);
    let env = env
        .set("POCKETD_TEST_LATER", "31d")
        .set("POCKETD_TEST_FREE_DISK", "600M");
    env.ok(&["ls"]);
    let failed = "one: unused for long; it could not be checked";
    wait("the look", 60, || env.log().contains(failed));
    assert_eq!(state(&env, "one").as_deref(), Some("Hibernated"));
    let note = env.ok(&["exec", "one", "--", "cat", "/dev/shm/note"]);
    assert_eq!(note, "mine\n");
}

/// Someone comes back after a month, just when pocket looks at the VM.
#[test]
fn coming_back_during_the_look_waits_and_finds_everything() {
    for how in ["stop", "hibernate"] {
        let Some(env) = env("back", "") else { return };
        let dir = project(&env, "one");
        shell(
            &mut enter(&env, &dir),
            "head -c 60M /dev/urandom > big && echo mine > ~/note",
        );
        env.ok(&[how, "one"]);
        env.ok(&["daemon", "stop"]);
        let env = env
            .set("POCKETD_TEST_LATER", "31d")
            .set("POCKETD_TEST_LOOK", "3s");
        wait("the look", 60, || {
            state(&env, "one").as_deref() == Some("Running")
        });
        let said = shell(&mut enter(&env, &dir), "cat ~/note && ls -s big");
        assert!(said.contains("mine"), "{how}: {said}");
        assert!(
            env.log().contains("one: unused for long, but kept"),
            "{how}"
        );
        assert_eq!(
            state(&env, "one").as_deref(),
            Some("Running"),
            "{how}: it is in use again"
        );
    }
}

#[test]
fn a_disk_grows_with_everything_on_it_and_never_shrinks() {
    let Some(env) = env("disk", "") else { return };
    assert!(new(&env, "web").status.success());
    let sh = |s: &str| {
        env.ok(&["exec", "web", "--", "sh", "-c", s])
            .trim()
            .to_string()
    };
    let size = || {
        sh("df -BM --output=size ~ | tail -1 | tr -dc 0-9")
            .parse::<u64>()
            .unwrap()
    };
    sh(
        "head -c 300M /dev/urandom > ~/big; mkdir ~/d; for i in $(seq 500); do echo $i > ~/d/$i; done; sync",
    );
    let sums = "cd; cat big d/* | sha256sum";
    let (sum, small) = (sh(sums), size());
    assert!((1500..2100).contains(&small), "{small}");

    let set = |s: &str| env.pocket(&["config", "--vm", "web", "--disk", s]);
    let o = set("1G");
    let said = String::from_utf8_lossy(&o.stderr).into_owned();
    assert_eq!(o.status.code(), Some(2), "{said}");
    assert!(
        said.contains("web has a disk of 2 GB, and a disk can only grow"),
        "{said}"
    );

    // More than a file on ext4 can hold; it would not start again.
    assert_eq!(set("16384G").status.code(), Some(2));

    let o = set("30G");
    let said = String::from_utf8_lossy(&o.stdout).into_owned();
    assert!(said.contains("30 GB disk after a restart"), "{said}");
    assert_eq!(size(), small, "not while it runs");
    // Sleep keeps the old size, for the memory knows the disk.
    env.ok(&["hibernate", "web"]);
    assert_eq!((size(), sh(sums)), (small, sum.clone()));
    env.ok(&["stop", "web"]);
    env.ok(&["start", "web"]);
    assert!((28_000..31_000).contains(&size()), "{}", size());
    assert_eq!(sh(sums), sum);
    // More than fitted before.
    sh("head -c 2500M /dev/zero > ~/more; sync; rm ~/more");
    // Neither back nor by a full circle through sleep.
    assert_eq!(set("2G").status.code(), Some(2));
    env.ok(&["hibernate", "web"]);
    assert_eq!(sh(sums), sum);
    env.ok(&["stop", "web"]);
    env.ok(&["start", "web"]);
    assert_eq!(sh(sums), sum);
    // The file on the host takes only what is in it.
    let v = env.json(&["ls"]);
    let p = &v["pockets"].as_array().or(v.as_array()).unwrap()[0];
    assert_eq!(p["disk_bytes"], 30u64 << 30);
}

/// pocketd is killed while it writes the memory of a VM: the VM goes on, and nothing is left.
#[test]
fn a_pocketd_that_ends_while_a_vm_falls_asleep_costs_nothing() {
    let Some(env) = env("cut", "") else { return };
    assert!(new(&env, "web").status.success());
    env.ok(&[
        "exec",
        "web",
        "--",
        "sh",
        "-c",
        "head -c 200M /dev/urandom > /dev/shm/a; sha256sum < /dev/shm/a > ~/sum",
    ]);
    let data = env.root.join("data/pocket/pockets");
    let images = || -> Vec<PathBuf> {
        let vm = std::fs::read_dir(&data)
            .unwrap()
            .next()
            .unwrap()
            .unwrap()
            .path();
        let all = std::fs::read_dir(vm).unwrap().map(|e| e.unwrap().path());
        all.filter(|p| {
            p.file_name()
                .unwrap()
                .to_string_lossy()
                .starts_with("hibernate-")
        })
        .collect()
    };
    let pid = env.daemon_pid();
    let mut c = env.cmd("pocket");
    let mut sleep = c
        .args(["hibernate", "web"])
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let end = Instant::now() + Duration::from_secs(30);
    while !images().iter().any(|d| d.join("memory-ranges").exists()) {
        assert!(Instant::now() < end);
        std::thread::sleep(Duration::from_millis(1));
    }
    // SAFETY: plain kill(2) on this environment's own daemon.
    assert_eq!(unsafe { libc::kill(pid, libc::SIGKILL) }, 0);
    sleep.wait().unwrap();
    let same = "sha256sum < /dev/shm/a | cmp - ~/sum && date +%s";
    let now = env.ok(&["exec", "web", "--", "sh", "-c", same]);
    let host = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap();
    assert!(now.trim().parse::<u64>().unwrap().abs_diff(host.as_secs()) < 5);
    // The next sleep is complete, and the half one is gone.
    env.ok(&["hibernate", "web"]);
    assert_eq!(images().len(), 1);
    env.ok(&["exec", "web", "--", "sh", "-c", same]);
}

/// The memory goes to the disk whole before the empty part is taken out.
#[test]
fn without_disk_space_a_vm_stays_awake_and_is_not_tried_all_the_time() {
    let Some(env) = env("full", "") else { return };
    let env = env
        .set("POCKETD_TEST_FREE_DISK", "600M")
        .set("POCKET_IDLE_PAUSE", "1s")
        .set("POCKET_IDLE_HIBERNATE", "2s");
    assert!(new(&env, "web").status.success());
    let o = env.pocket(&["hibernate", "web"]);
    let said = String::from_utf8_lossy(&o.stderr).replace("\n  │ ", " ");
    assert_eq!(o.status.code(), Some(7), "{said}");
    assert!(
        said.contains("not enough disk space to save the memory of web"),
        "{said}"
    );
    assert!(said.contains("pocket stop web"), "{said}");
    wait("the first try", 30, || {
        env.log().contains("web: idle hibernate")
    });
    std::thread::sleep(Duration::from_millis(1200));
    assert_eq!(env.log().matches("web: idle hibernate").count(), 1);
    assert_eq!(env.ok(&["exec", "web", "--", "echo", "here"]), "here\n");
}

/// What a VM read once is not part of what sleep writes to the disk.
#[test]
fn sleep_saves_what_programs_need_and_not_the_cache() {
    let Some(env) = env("slim", "") else { return };
    env.ok(&["new", "web", "--no-files", "--detach", "--mem", "1500M"]);
    let read = "head -c 700M /dev/urandom > ~/f; cat ~/f > /dev/null; echo kept > /dev/shm/a; \
                awk '/^Cached/ {print int($2 / 1024)}' /proc/meminfo";
    let cached = env.ok(&["exec", "web", "--", "sh", "-c", read]);
    assert!(cached.trim().parse::<u64>().unwrap() > 600, "{cached}");
    env.ok(&["hibernate", "web"]);
    let log = env.log();
    let line = log
        .lines()
        .find(|l| l.contains("web: hibernated in"))
        .unwrap();
    let mib = line
        .split('(')
        .nth(1)
        .and_then(|l| l.split_whitespace().next())
        .unwrap();
    assert!(mib.parse::<u64>().unwrap() < 450, "{line}");
    let after = env.ok(&[
        "exec",
        "web",
        "--",
        "sh",
        "-c",
        "cat /dev/shm/a; free -m | awk '/Mem/ {print $2}'",
    ]);
    let mut l = after.lines();
    assert_eq!(l.next(), Some("kept"));
    assert!(
        l.next().unwrap().trim().parse::<u64>().unwrap() > 1300,
        "{after}"
    );
}

/// The beginning of a name is enough to use a VM, which is then named, but never to delete one.
#[test]
fn only_a_whole_name_deletes_a_vm() {
    let Some(env) = env("names", "") else { return };
    for n in ["app", "app-1"] {
        assert!(new(&env, n).status.success());
    }
    env.ok(&["rm", "-f", "app"]);
    let o = env.pocket(&["rm", "-f", "app"]);
    let said = String::from_utf8_lossy(&o.stderr).into_owned();
    assert_eq!(o.status.code(), Some(3), "{said}");
    assert!(said.contains("app-1"), "{said}");
    let o = env.pocket(&["exec", "ap", "--", "echo", "here"]);
    assert_eq!(o.stdout, b"here\n");
    assert!(String::from_utf8_lossy(&o.stderr).contains("app-1"));
    let o = env.pocket(&["kill", "ap:shell"]);
    assert!(String::from_utf8_lossy(&o.stdout).contains("app-1:shell"));
    let id = env.json(&["ls"])[0]["id"].as_str().unwrap().to_string();
    assert_eq!(env.ok(&["rm", "-f", &id]), "removed app-1\n");
    assert_eq!(env.json(&["ls"]).as_array().unwrap().len(), 0);
}

fn kill(pid: i32, signal: i32) {
    // SAFETY: plain kill(2) on a process of this environment.
    assert_eq!(unsafe { libc::kill(pid, signal) }, 0);
}

/// VM processes of this environment.
fn vmms(env: &Env) -> Vec<i32> {
    let ours = env.root.join("run").display().to_string();
    let all = std::fs::read_dir("/proc").unwrap().flatten();
    all.filter_map(|e| e.file_name().to_str()?.parse::<i32>().ok())
        .filter(|pid| {
            let args = std::fs::read(format!("/proc/{pid}/cmdline")).unwrap_or_default();
            let args = String::from_utf8_lossy(&args).into_owned();
            let program = args.split('\0').next().unwrap();
            program.ends_with("cloud-hypervisor") && args.contains(&ours)
        })
        .collect()
}

fn wake_and_kill_pocketd(env: &mut Env, at: &str) {
    wake_and_kill_pocketd_after(env, at, Duration::from_millis(1500));
}

fn wake_and_kill_pocketd_after(env: &mut Env, at: &str, runs: Duration) {
    env.ok(&["hibernate", "web"]);
    env.ok(&["daemon", "stop"]);
    env.extra.push((at.into(), "20s".into()));
    env.ok(&["ls"]);
    let said = env.log().matches("test: waits").count();
    let mut c = env.cmd("pocket");
    let mut wakes = c
        .args(["exec", "web", "--", "true"])
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    wait("the VM's process", 30, || {
        env.log().matches("test: waits").count() > said
    });
    std::thread::sleep(runs);
    kill(env.daemon_pid(), libc::SIGKILL);
    wakes.wait().unwrap();
    env.extra.retain(|(k, _)| k != at);
}

/// pocketd is killed while a VM wakes. Whatever the VM wrote since then stays.
#[test]
fn memory_a_vm_went_on_from_is_never_used_again() {
    let Some(mut env) = env("twice", "") else {
        return;
    };
    assert!(new(&env, "web").status.success());
    let count = "echo kept > /dev/shm/a; (i=0; while :; do i=$((i+1)); echo $i > ~/n.tmp; \
                 mv ~/n.tmp ~/n; sync; sleep 0.05; done) >/dev/null 2>&1 &";
    env.ok(&["exec", "web", "--", "sh", "-c", count]);
    let n = |env: &Env| -> (u64, String) {
        let o = env.pocket(&["exec", "web", "--", "sh", "-c", "cat ~/n"]);
        let n = String::from_utf8_lossy(&o.stdout).trim().parse().unwrap();
        (n, String::from_utf8_lossy(&o.stderr).into_owned())
    };
    let memory = ["exec", "web", "--", "cat", "/dev/shm/a"];

    // Loaded, but it did not run yet: the memory is as good as before.
    wake_and_kill_pocketd(&mut env, "POCKETD_TEST_LOADED");
    assert_eq!(vmms(&env).len(), 1);
    assert_eq!(env.ok(&memory), "kept\n");
    assert_eq!(vmms(&env).len(), 1);

    // It runs, and goes on running.
    wake_and_kill_pocketd(&mut env, "POCKETD_TEST_WAKING");
    let vm = vmms(&env);
    assert_eq!(env.ok(&memory), "kept\n");
    assert_eq!(vmms(&env), vm);

    // It ran, and ended before the next pocketd.
    let (before, _) = n(&env);
    // Each step is a `sync`: on a slow disk few fit into a second.
    wake_and_kill_pocketd_after(&mut env, "POCKETD_TEST_WAKING", Duration::from_secs(6));
    for pid in vmms(&env) {
        kill(pid, libc::SIGKILL);
    }
    wait("the end of the VM", 10, || vmms(&env).is_empty());
    let (after, said) = n(&env);
    assert!(said.contains("started again from its disk"), "{said}");
    assert!(after > before + 10, "{before}, then {after}");

    // It ends while the next pocketd takes it over.
    env.ok(&["exec", "web", "--", "sh", "-c", count]);
    wake_and_kill_pocketd(&mut env, "POCKETD_TEST_WAKING");
    let vm = vmms(&env);
    assert_eq!(vm.len(), 1);
    kill(vm[0], libc::SIGSTOP);
    let begun = env.log().matches("listening on").count();
    let mut c = env.cmd("pocket");
    let c = c.args(["exec", "web", "--", "true"]).stderr(Stdio::piped());
    let wakes = c.spawn().unwrap();
    wait("the next pocketd", 30, || {
        env.log().matches("listening on").count() > begun
    });
    std::thread::sleep(Duration::from_millis(500));
    kill(vm[0], libc::SIGKILL);
    let o = wakes.wait_with_output().unwrap();
    let said = String::from_utf8_lossy(&o.stderr).into_owned();
    assert!(o.status.success(), "{said}");
    assert!(said.contains("started again from its disk"), "{said}");

    for at in ["POCKETD_TEST_LOADED", "POCKETD_TEST_WAKING"] {
        wake_and_kill_pocketd(&mut env, at);
        assert_eq!(vmms(&env).len(), 1);
        env.ok(&["rm", "-f", "web"]);
        assert_eq!(vmms(&env), [0; 0]);
        assert!(new(&env, "web").status.success());
    }
}

/// Stops the VM's process as soon as it writes its memory, as if the disk did not take it.
fn hibernate_on_a_slow_disk(env: &Env, stands: impl FnOnce(&mut std::process::Child)) -> String {
    let writes = || {
        let all = std::fs::read_dir(env.root.join("data/pocket/pockets")).unwrap();
        let files = all.flatten().flat_map(|vm| std::fs::read_dir(vm.path()));
        files
            .flat_map(|f| f.flatten())
            .any(|f| f.path().join("memory-ranges").exists())
    };
    let mut c = env.cmd("pocket");
    let mut sleeps = c
        .args(["hibernate", "web"])
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let end = Instant::now() + Duration::from_secs(30);
    while !writes() {
        assert!(Instant::now() < end);
        std::thread::sleep(Duration::from_millis(1));
    }
    let vm = vmms(env)[0];
    kill(vm, libc::SIGSTOP);
    stands(&mut sleeps);
    kill(vm, libc::SIGCONT);
    let o = sleeps.wait_with_output().unwrap();
    String::from_utf8_lossy(&o.stderr).into_owned()
}

#[test]
fn a_slow_disk_does_not_keep_a_vm_from_sleeping() {
    let Some(env) = env("slow", "") else { return };
    assert!(new(&env, "web").status.success());
    env.ok(&["exec", "web", "--", "sh", "-c", "echo kept > /dev/shm/a"]);
    let said = hibernate_on_a_slow_disk(&env, |_| std::thread::sleep(Duration::from_secs(13)));
    assert_eq!(state(&env, "web").as_deref(), Some("Hibernated"), "{said}");
    assert_eq!(
        env.ok(&["exec", "web", "--", "cat", "/dev/shm/a"]),
        "kept\n"
    );
}

/// The disk stands still for so long that pocket gives up. The VM is never frozen and called running.
#[test]
fn a_vm_whose_memory_could_not_be_saved_goes_on() {
    let Some(env) = env("stuck", "") else { return };
    let env = env.set("POCKETD_TEST_SAVE_LIMIT", "2s");
    for n in ["web", "other"] {
        assert!(new(&env, n).status.success());
    }
    env.ok(&["stop", "other"]);
    env.ok(&["exec", "web", "--", "sh", "-c", "echo kept > /dev/shm/a"]);
    let memory = ["exec", "web", "--", "cat", "/dev/shm/a"];
    // The disk comes back while pocket still tries.
    let said = hibernate_on_a_slow_disk(&env, |_| {
        wait("giving up", 30, || {
            env.log().contains("memory was not saved")
        })
    });
    assert!(said.contains("runs on"), "{said}");
    assert_eq!(state(&env, "web").as_deref(), Some("Running"));
    assert_eq!(env.ok(&memory), "kept\n");
    // And only after that.
    let said = hibernate_on_a_slow_disk(&env, |sleeps| {
        assert!(!sleeps.wait().unwrap().success());
        assert_eq!(state(&env, "web").as_deref(), Some("Paused"));
        // Others are told, and do not wait for that disk.
        env.ok(&["start", "other"]);
        let o = env.pocket(&["hibernate", "other"]);
        let said = String::from_utf8_lossy(&o.stderr).into_owned();
        assert!(!o.status.success() && said.contains("web"), "{said}");
    });
    assert!(said.contains("paused"), "{said}");
    assert_eq!(env.ok(&memory), "kept\n");
    assert_eq!(state(&env, "web").as_deref(), Some("Running"));
    env.ok(&["hibernate", "web"]);
    assert_eq!(env.ok(&memory), "kept\n");
}

#[test]
fn hibernation_uses_the_system_disk_from_boot() {
    let Some(mut env) = env("upgrade", "") else {
        return;
    };
    let private = env.root.join("assets");
    std::fs::create_dir(&private).unwrap();
    for entry in std::fs::read_dir(&env.assets).unwrap() {
        let entry = entry.unwrap();
        std::os::unix::fs::symlink(entry.path(), private.join(entry.file_name())).unwrap();
    }
    env.assets = private;
    env.ok(&["new", "web", "--no-files", "--detach"]);
    env.ok(&[
        "exec",
        "web",
        "--",
        "sh",
        "-c",
        "touch ~/kept /dev/shm/transient",
    ]);
    let disk = env.assets.join("system.erofs");
    let next = env.assets.join("next");
    let size = std::fs::copy(&disk, &next).unwrap();
    // Change the digest while keeping a bootable EROFS filesystem.
    std::fs::OpenOptions::new()
        .write(true)
        .open(&next)
        .unwrap()
        .set_len(size + 4096)
        .unwrap();
    std::fs::rename(next, disk).unwrap();
    env.ok(&["hibernate", "web"]);
    env.ok(&[
        "exec",
        "web",
        "--",
        "sh",
        "-c",
        "test -e ~/kept && test ! -e /dev/shm/transient",
    ]);
    assert!(env.log().contains("booting the disk"));
}
