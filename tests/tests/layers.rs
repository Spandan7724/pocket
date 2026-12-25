//! S1: base layer, shared tools layer, the VM's own disk, and the account inside.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use pocket_image::oci::build_erofs_from_tar;
use pocket_proto::guest::{Account, HostReq, NetMode, Reply};
use pocket_tests::cli::Env;
use pocket_tests::guest::{Control, sh};
use pocket_tests::tar::{Entry, Kind, archive};
use pocket_tests::{TestVm, VmOpts, kvm_or_skip, make_ext4, scratch_dir};

fn configure(ctl: &mut Control, account: Option<Account>) -> Option<String> {
    let r = ctl.request(HostReq::Configure {
        hostname: "layers".into(),
        rng_seed: vec![7; 64],
        time_unix_nanos: 0,
        env: vec![],
        proxy_port: 3128,
        machine_id: "ab".repeat(16),
        net_mode: NetMode::Proxy,
        account,
        project: None,
    });
    match r {
        Ok(Reply::Configured { user }) => user,
        other => panic!("{other:?}"),
    }
}

fn sam() -> Account {
    Account {
        name: "sam".into(),
        uid: 1234,
        gid: 1234,
        home: "/home/sam".into(),
        shell: "fish".into(),
    }
}

#[test]
fn the_tools_layer_covers_the_base_and_the_disk_covers_both() {
    let Some(a) = kvm_or_skip() else { return };
    let dir = scratch_dir("layers");
    let e = |path, kind, uid| Entry {
        path,
        kind,
        uid,
        opaque: false,
    };
    let tar = archive(&[
        e("etc", Kind::Dir, 0),
        e("etc/motd", Kind::File("from tools\n"), 0),
        // The base (Alpine) has both; deleting them in the builder leaves these marks.
        e("etc/issue", Kind::Whiteout, 0),
        Entry {
            path: "etc/apk",
            kind: Kind::Dir,
            uid: 0,
            opaque: true,
        },
        e("home", Kind::Dir, 0),
        e("home/sam", Kind::Dir, 1234),
        e("home/sam/agent", Kind::File("v1\n"), 1234),
    ]);
    std::fs::write(dir.join("tools.tar"), tar).unwrap();
    let tools = dir.join("tools.erofs");
    build_erofs_from_tar(Path::new("mkfs.erofs"), &dir.join("tools.tar"), &tools).unwrap();
    let disk = dir.join("disk.raw");
    make_ext4(&disk, 256);
    let boot = |tag| {
        let vm = TestVm::boot(
            &a,
            tag,
            VmOpts {
                pocket_disk: Some(disk.clone()),
                tools: Some(tools.clone()),
                ..Default::default()
            },
        );
        let ctl = Control::connect(&vm.vsock_uds, Duration::from_secs(10));
        (vm, ctl)
    };
    let (mut vm, mut ctl) = boot("tools1");
    let u = vm.vsock_uds.clone();
    assert_eq!(configure(&mut ctl, Some(sam())).as_deref(), Some("sam"));
    assert_eq!(sh(&mut ctl, &u, "cat /etc/motd"), "from tools\n");
    assert_eq!(
        sh(&mut ctl, &u, "ls /etc/issue 2>/dev/null; ls -A /etc/apk"),
        "",
        "deletions in the tools layer do not hide the base"
    );
    assert!(sh(&mut ctl, &u, "cat /etc/alpine-release").starts_with("3."));
    assert_eq!(
        sh(&mut ctl, &u, "stat -c %U:%u /home/sam/agent"),
        "sam:1234\n"
    );
    sh(
        &mut ctl,
        &u,
        "echo v2 > /home/sam/agent && echo mine > /etc/motd",
    );
    // A plain rename(2) of directories from either layer; `mv` would hide a failure by
    // copying. The inode number tells.
    for d in ["/home/sam", "/etc/periodic"] {
        let r = sh(
            &mut ctl,
            &u,
            &format!("stat -c %i {d}; mv {d} {d}.moved; stat -c %i {d}.moved; mv {d}.moved {d}"),
        );
        let ino: Vec<&str> = r.lines().collect();
        assert_eq!(ino[0], ino[1], "{d} was copied, not renamed");
    }
    let id = ctl.send_req(HostReq::Shutdown { timeout_ms: 1000 });
    assert_eq!(ctl.wait_reply(id), Ok(Reply::Done));
    vm.wait_exit(Duration::from_secs(10)).unwrap();

    let before = std::fs::read(&tools).unwrap();
    let (vm, mut ctl) = boot("tools2");
    let u = vm.vsock_uds.clone();
    configure(&mut ctl, Some(sam()));
    assert_eq!(
        sh(&mut ctl, &u, "cat /home/sam/agent /etc/motd"),
        "v2\nmine\n"
    );
    drop(vm);
    assert_eq!(std::fs::read(&tools).unwrap(), before);
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn a_disk_from_before_v2_keeps_its_home() {
    let Some(a) = kvm_or_skip() else { return };
    let dir = scratch_dir("oldhome");
    let disk = dir.join("disk.raw");
    make_ext4(&disk, 256);
    // What v1's pocket-init left on the disk.
    let st = Command::new("debugfs")
        .args(["-w", "-R", "mkdir /home"])
        .arg(&disk)
        .status()
        .unwrap();
    assert!(st.success());
    let vm = TestVm::boot(
        &a,
        "oldhome",
        VmOpts {
            pocket_disk: Some(disk),
            ..Default::default()
        },
    );
    let mut ctl = Control::connect(&vm.vsock_uds, Duration::from_secs(10));
    let m = sh(&mut ctl, &vm.vsock_uds, "grep ' /home ' /proc/mounts");
    assert!(m.starts_with("/dev/vdb /home ext4 rw"), "{m}");
    let id = ctl.send_req(HostReq::Shutdown { timeout_ms: 1000 });
    assert_eq!(ctl.wait_reply(id), Ok(Reply::Done));
    drop(vm);
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn an_account_whose_name_the_image_uses_falls_back() {
    let Some(a) = kvm_or_skip() else { return };
    let vm = TestVm::boot(&a, "acct", VmOpts::default());
    let mut ctl = Control::connect(&vm.vsock_uds, Duration::from_secs(10));
    // Alpine has a system user `games`.
    let user = configure(
        &mut ctl,
        Some(Account {
            name: "games".into(),
            home: "/home/games".into(),
            ..sam()
        }),
    );
    assert_eq!(user.as_deref(), Some("dev"));
    let u = &vm.vsock_uds;
    assert_eq!(sh(&mut ctl, u, "id -u dev; id -u games"), "1234\n35\n");
    assert_eq!(sh(&mut ctl, u, "stat -c %U /home/dev"), "dev\n");
}

fn tools_images(cache: &Path) -> BTreeMap<PathBuf, u64> {
    std::fs::read_dir(cache)
        .unwrap()
        .flatten()
        .filter(|e| e.file_name().to_string_lossy().starts_with("tools-"))
        .map(|e| (e.path(), e.metadata().unwrap().len()))
        .collect()
}

fn sha(p: &Path) -> String {
    let o = Command::new("sha256sum").arg(p).output().unwrap();
    String::from_utf8_lossy(&o.stdout)[..64].to_string()
}

fn inside(env: &Env, vm: &str, script: &str) -> String {
    env.ok(&["exec", vm, "--", "sh", "-c", script])
        .trim()
        .to_string()
}

const POCKET_CAS: &str = "openssl storeutl -noout -text -certs \
    /etc/ssl/certs/ca-certificates.crt | grep 'Subject:' | grep -ic pocket";

/// A preset cache of its own, sharing the built base where the filesystem can.
fn own_cache(assets: &Path, tag: &str) -> PathBuf {
    let dir = assets.join(format!("cache-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    for e in std::fs::read_dir(assets.join("presets")).unwrap().flatten() {
        if e.file_name().to_string_lossy().starts_with("base-") {
            let st = Command::new("cp")
                .arg("--reflink=auto")
                .arg(e.path())
                .arg(&dir)
                .status()
                .unwrap();
            assert!(st.success());
        }
    }
    dir
}

#[test]
fn the_account_inside_is_the_hosts() {
    let Some(a) = kvm_or_skip() else { return };
    let env = Env::new("acct", a.vmm.parent().unwrap().parent().unwrap());
    env.ok(&["new", "acct", "--no-repo", "--detach"]);
    let host = |args: &[&str]| {
        let o = Command::new(args[0]).args(&args[1..]).output().unwrap();
        String::from_utf8_lossy(&o.stdout).trim().to_string()
    };
    let uid = host(&["id", "-u"]);
    let pw = host(&["getent", "passwd", &uid]);
    let f: Vec<&str> = pw.split(':').collect();
    let script = "echo $(id -un):$(id -u):$(id -g):$HOME:$(basename $SHELL)";
    let shell = f[6].rsplit('/').next().unwrap();
    let want = format!("{}:{uid}:{}:{}:{shell}", f[0], f[3], f[5]);
    assert_eq!(inside(&env, "acct", script), want);
    assert_eq!(
        inside(&env, "acct", "stat -c %U:%a ~; sudo -n id -u"),
        format!("{}:750\n0", f[0])
    );
    // The same after a full restart, and no second account appears.
    env.ok(&["stop", "acct"]);
    env.ok(&["start", "acct"]);
    assert_eq!(inside(&env, "acct", script), want);
    let same_uid = format!("awk -F: '$3 == {uid}' /etc/passwd | wc -l");
    assert_eq!(inside(&env, "acct", &same_uid), "1");
    // The base is shared: only this machine's pocket CA may be trusted in it.
    assert_eq!(inside(&env, "acct", POCKET_CAS), "1");
}

#[test]
fn two_vms_share_one_tools_layer_and_update_apart() {
    let Some(a) = kvm_or_skip() else { return };
    let assets = a.vmm.parent().unwrap().parent().unwrap().to_path_buf();
    let cache = own_cache(&assets, "tools");
    let env = Env::new("tools", &assets)
        .set("POCKET_PRESET_CACHE", cache.to_str().unwrap())
        .with_templates(0)
        .with_agents(&["mu@0.5.2", "pi@1.10.0"]);
    let env = pocket_tests::downloads::cached(env);
    // Saving a half-edited config during the long build costs neither the VM nor the layer.
    let config = env.root.join("config/pocket/config.toml");
    // Not the default, to tell what was used.
    let good = std::fs::read_to_string(&config).unwrap();
    let good = good.replace("cpus = 2", "cpus = 3");
    std::fs::write(&config, &good).unwrap();
    std::thread::scope(|s| {
        let first = s.spawn(|| env.ok(&["new", "one", "--no-repo", "--detach"]));
        while !env.log().contains("build-tools") {
            assert!(!first.is_finished(), "no builder VM was seen");
            std::thread::sleep(Duration::from_millis(100));
        }
        std::fs::write(&config, "[tools\nagents = [").unwrap();
        first.join().unwrap();
    });
    // What was chosen before still holds for it.
    assert_eq!(inside(&env, "one", "nproc"), "3");
    let o = env.pocket(&["new", "two", "--no-repo", "--detach"]);
    let text = String::from_utf8_lossy(&o.stderr);
    assert!(
        !o.status.success() && text.contains("config.toml"),
        "{text}"
    );
    std::fs::write(&config, good).unwrap();
    env.ok(&["new", "two", "--no-repo", "--detach"]);
    let images = tools_images(&cache);
    assert_eq!(images.len(), 1, "{images:?}");
    let layer = images.keys().next().unwrap();
    let before = sha(layer);
    let list = env.json(&["images"]);
    let used = list
        .as_array()
        .unwrap()
        .iter()
        .find(|i| i["preset"] == "tools")
        .unwrap()["used_by"]
        .clone();
    assert_eq!(used, serde_json::json!(["VM one", "VM two"]));

    let versions = "mu --version; pi --version";
    let old = inside(&env, "one", versions);
    assert!(old.contains("0.5.2") && old.contains("1.10.0"), "{old}");
    assert_eq!(inside(&env, "two", versions), old);
    // Neither VM holds a copy.
    for vm in env.json(&["ls"]).as_array().unwrap() {
        let used = vm["disk_used_bytes"].as_u64().unwrap();
        assert!(used < 150 << 20, "{} uses {used} bytes", vm["name"]);
    }

    let out = inside(&env, "one", "mu self update 2>&1");
    let new = inside(&env, "one", "mu --version");
    assert!(!new.contains("0.5.2"), "mu did not update: {out}\n{new}");
    assert_eq!(inside(&env, "two", versions), old);
    assert_eq!(sha(layer), before, "the shared layer changed");
    // The update is on the VM's own disk: there after a restart, and not in a new VM.
    env.ok(&["stop", "one"]);
    env.ok(&["start", "one"]);
    assert_eq!(inside(&env, "one", "mu --version"), new);
    env.ok(&["new", "three", "--no-repo", "--detach"]);
    assert_eq!(inside(&env, "three", versions), old);
    env.ok(&["bench", "--preset", "base", "--runs", "1", "--density", "0"]);
    drop(env);

    // Another pocket installation finds the layer in the shared cache: nothing of the
    // machine that built it may come along, neither its CA nor the git settings it added.
    let env = Env::new("tools2", &assets)
        .set("POCKET_PRESET_CACHE", cache.to_str().unwrap())
        .with_agents(&["pi@1.10.0", "mu@0.5.2"]);
    env.ok(&["new", "far", "--no-repo", "--detach", "--ssh-agent"]);
    assert_eq!(tools_images(&cache), images);
    assert_eq!(inside(&env, "far", versions), old);
    assert_eq!(inside(&env, "far", POCKET_CAS), "1");
    let rewrites = "git config --system --get-regexp 'url.*insteadof' | wc -l";
    assert_eq!(inside(&env, "far", rewrites), "0");
    drop(env);
    std::fs::remove_dir_all(cache).unwrap();
}

/// The VM that builds is no VM of the user, and nobody would ever end it.
#[test]
fn a_builder_ends_with_its_pocketd_and_other_vms_go_on() {
    let Some(a) = kvm_or_skip() else { return };
    let assets = a.vmm.parent().unwrap().parent().unwrap().to_path_buf();
    let cache = own_cache(&assets, "stray");
    let env = Env::new("stray", &assets)
        .set("POCKET_PRESET_CACHE", cache.to_str().unwrap())
        .with_templates(0);
    let env = pocket_tests::downloads::cached(env);
    env.ok(&["new", "stays", "--no-repo", "--detach"]);
    env.ok(&["exec", "stays", "--", "sh", "-c", "echo here > /tmp/here"]);
    let env = env.with_agents(&["mu@0.5.2"]);
    let run = env.root.join("run/pocket").display().to_string();
    let vms = || -> usize {
        let all = std::fs::read_dir("/proc").unwrap().flatten();
        all.filter_map(|p| std::fs::read(p.path().join("cmdline")).ok())
            .filter(|c| {
                let c = String::from_utf8_lossy(c);
                c.contains("--api-socket") && c.contains(&run)
            })
            .count()
    };
    let end = std::time::Instant::now() + Duration::from_secs(60);
    while vms() != 1 {
        assert!(std::time::Instant::now() < end, "a template is still built");
        std::thread::sleep(Duration::from_millis(50));
    }
    for killed in [false, true] {
        let mut first = env
            .cmd("pocket")
            .args(["new", "waits", "--no-repo", "--detach"])
            .spawn()
            .unwrap();
        let end = std::time::Instant::now() + Duration::from_secs(60);
        while vms() < 2 {
            assert!(std::time::Instant::now() < end, "no builder VM was seen");
            std::thread::sleep(Duration::from_millis(50));
        }
        if killed {
            // SAFETY: plain kill(2) on this environment's own daemon.
            unsafe { libc::kill(env.daemon_pid(), libc::SIGKILL) };
        } else {
            env.ok(&["daemon", "stop"]);
        }
        let _ = first.wait();
        if killed {
            env.ok(&["daemon", "start"]);
        }
        assert_eq!(vms(), 1, "killed: {killed}");
        assert_eq!(inside(&env, "stays", "cat /tmp/here"), "here");
        let left = std::fs::read_dir(env.root.join("data/pocket/pockets")).unwrap();
        assert_eq!(left.count(), 1, "killed: {killed}");
    }

    // A pocketd for another data folder shares the runtime folder, and knows none of them.
    env.ok(&["daemon", "stop"]);
    let mut other = env.cmd("pocket");
    let other = other.env("XDG_DATA_HOME", env.root.join("other"));
    assert!(other.args(["ls"]).status().unwrap().success());
    env.ok(&["daemon", "stop"]);
    assert_eq!(vms(), 1, "ended by a pocketd that does not know it");
    assert_eq!(inside(&env, "stays", "cat /tmp/here"), "here");
    let _ = std::fs::remove_dir_all(&cache);
}

#[test]
fn a_vm_keeps_its_base_when_a_newer_one_arrives() {
    let Some(a) = kvm_or_skip() else { return };
    let assets = a.vmm.parent().unwrap().parent().unwrap().to_path_buf();
    let cache = own_cache(&assets, "newer");
    let cache_s = cache.to_str().unwrap().to_string();
    let env = Env::new("newer", &assets).set("POCKET_PRESET_CACHE", &cache_s);
    let os = ". /etc/os-release; echo $ID $VERSION_ID";
    env.ok(&["new", "old", "--no-repo", "--detach"]);
    assert_eq!(inside(&env, "old", os), "ubuntu 26.04");
    inside(&env, "old", "echo kept > ~/note");
    env.ok(&["stop", "old"]);
    env.ok(&["daemon", "stop"]);

    // The "newer pocket" ships a base that is plainly another system.
    let key = "e".repeat(64);
    std::fs::copy(&a.base, cache.join(format!("base-{}.erofs", &key[..16]))).unwrap();
    let env = env.set("POCKETD_TEST_BASE_KEY", &key);
    env.ok(&["new", "young", "--no-repo", "--detach"]);
    assert!(inside(&env, "young", os).starts_with("alpine "));
    env.ok(&["start", "old"]);
    assert_eq!(inside(&env, "old", os), "ubuntu 26.04");
    assert_eq!(inside(&env, "old", "cat ~/note"), "kept");

    // Its base stays while it exists, also when cleaning up by hand, and goes after it.
    let bases = || {
        std::fs::read_dir(&cache)
            .unwrap()
            .flatten()
            .filter(|e| e.file_name().to_string_lossy().starts_with("base-"))
            .count()
    };
    env.ok(&["stop", "old"]);
    env.ok(&["gc", "--force"]);
    env.ok(&["start", "old"]);
    assert_eq!(inside(&env, "old", os), "ubuntu 26.04");
    env.ok(&["rm", "old", "--force"]);
    env.ok(&["gc", "--force"]);
    assert_eq!(bases(), 1);
    drop(env);
    std::fs::remove_dir_all(cache).unwrap();
}
