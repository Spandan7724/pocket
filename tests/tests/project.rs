//! S2: the project's folder inside the VM.

use std::time::Duration;

use pocket_proto::guest::{Account, HostReq, NetMode, Reply};
use pocket_tests::guest::{Control, sh};
use pocket_tests::{TestVm, VmOpts, kvm_or_skip, make_ext4, scratch_dir};

const T: Duration = Duration::from_secs(10);

fn configure(ctl: &mut Control, project: &str) -> Result<Reply, String> {
    ctl.request(HostReq::Configure {
        hostname: "project".into(),
        rng_seed: vec![7; 64],
        time_unix_nanos: 0,
        env: vec![],
        proxy_port: 3128,
        machine_id: "ab".repeat(16),
        net_mode: NetMode::Proxy,
        account: Some(Account {
            name: "sam".into(),
            uid: 1234,
            gid: 1234,
            home: "/home/sam".into(),
            shell: "sh".into(),
        }),
        project: Some(project.into()),
    })
    .map_err(|e| e.message)
}

/// The project is where the host has it, on the VM's disk, and nowhere else.
#[test]
fn the_project_is_at_the_hosts_path() {
    let Some(a) = kvm_or_skip() else { return };
    let dir = scratch_dir("project");
    for (n, (path, parent, owner)) in [
        ("/home/sam/code/web app \u{fc}", "/home/sam/code", "sam"),
        ("/tmp/x/site", "/tmp/x", "root"),
        ("/work/etc-thing", "/work", "root"),
        ("/data", "/", "root"),
    ]
    .into_iter()
    .enumerate()
    {
        let disk = dir.join(format!("disk{n}.raw"));
        make_ext4(&disk, 128);
        for round in 1..=2 {
            let opts = VmOpts {
                pocket_disk: Some(disk.clone()),
                ..Default::default()
            };
            let mut vm = TestVm::boot(&a, &format!("project{n}-{round}"), opts);
            let mut ctl = Control::connect(&vm.vsock_uds, T);
            let u = vm.vsock_uds.clone();
            if round == 1 {
                let e = configure(&mut ctl, "/home/sam").unwrap_err();
                assert!(e.contains("home folder"), "{e}");
            }
            // Twice: a VM resumed or adopted by a new daemon is configured again.
            for _ in 0..2 {
                configure(&mut ctl, path).unwrap();
            }
            let stat = sh(&mut ctl, &u, &format!("stat -c %U \"{parent}\" \"{path}\""));
            assert_eq!(stat, format!("{owner}\nsam\n"), "{path}");
            // Not a second time at the old place.
            let work = sh(&mut ctl, &u, "ls -A /work");
            let want = path
                .strip_prefix("/work/")
                .map_or(String::new(), |n| format!("{n}\n"));
            assert_eq!(work, want, "{path}");
            if round == 1 {
                sh(&mut ctl, &u, &format!("echo mine > \"{path}/f\""));
            } else {
                assert_eq!(sh(&mut ctl, &u, &format!("cat \"{path}/f\"")), "mine\n");
            }
            let id = ctl.send_req(HostReq::Shutdown { timeout_ms: 1000 });
            assert_eq!(ctl.wait_reply(id), Ok(Reply::Done));
            vm.wait_exit(T).unwrap();
            let serial = std::fs::read_to_string(&vm.serial_log).unwrap();
            assert!(serial.contains("pocket-init: shutdown: clean"), "{serial}");
        }
    }
    std::fs::remove_dir_all(dir).unwrap();
}
