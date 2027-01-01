//! Runs the VM tests several at a time, each in a process of its own. `cargo test` runs the test
//! binaries one after another, and most of a VM test is waiting.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Condvar, Mutex};
use std::time::Instant;

use serde_json::Value;

use crate::bail;
use crate::util::{Result, out, output, root, sha256, step};

/// These measure latency: they run at the end, with nothing else going on.
const ALONE: &[&str] = &[
    "attach::keystroke_round_trip_time",
    "boot::boot_time_to_ready",
    "speed::warm_pool_claims_refills_and_respects_its_memory_cap",
];

/// Peaks in MiB: files in the temporary folder, and those together with the memory of the VMs
/// (the folder is often a tmpfs).
#[derive(Clone, Copy, Default, Debug, PartialEq)]
struct Need {
    tmp: u64,
    memory: u64,
}

const fn need(tmp: u64, memory: u64) -> Need {
    Need { tmp, memory }
}

/// Measured. Three that save a VM's memory at once overran the part of a tmpfs that one user
/// gets; the two with logins together took 16 GB.
const LARGE: &[(&str, Need)] = &[
    (
        "logins::chatgpt_logins_work_renew_and_stay_outside",
        need(750, 9500),
    ),
    ("logins::api_keys_work_and_stay_outside", need(750, 7800)),
    (
        "layers::two_vms_share_one_tools_layer_and_update_apart",
        need(4300, 6200),
    ),
    (
        "setup::every_agent_updates_itself_and_languages_are_there",
        need(3000, 6100),
    ),
    (
        "setup::update_brings_the_latest_agents_to_new_vms_and_into_old_ones",
        need(900, 1400),
    ),
    (
        "files_more::a_secret_follows_the_include_list_into_and_out_of_new_vms",
        need(4300, 4600),
    ),
    (
        "files_more::a_saved_template_without_a_project_starts_in_its_files",
        need(4300, 4600),
    ),
    (
        "egress::package_managers_work_through_the_dev_profile",
        need(1600, 3800),
    ),
    (
        "hostport::one_host_port_and_only_while_it_is_open",
        need(2200, 2600),
    ),
    (
        "tui::base_has_the_common_tools_and_the_tools_layer_every_agent",
        need(750, 2600),
    ),
    ("usability::sidekernel_checklist", need(750, 2400)),
    (
        "logins::vms_from_snapshots_have_logins_of_their_own",
        need(2700, 5000),
    ),
    (
        "logins::vms_from_disk_templates_have_logins_of_their_own",
        need(750, 2400),
    ),
    ("setup::copies_stay_out_of_snapshots", need(900, 1300)),
    (
        "speed::unusable_hibernation_memory_costs_no_files",
        need(2100, 2300),
    ),
    (
        "secrets::credentials_are_injected_and_never_enter_the_guest",
        need(750, 1900),
    ),
    (
        "speed::project_setup_becomes_a_snapshot_template",
        need(750, 1100),
    ),
    // Whole toolchains on the VMs' disks.
    (
        "project_tools::node_python_and_go_projects_run_their_tests_on_first_entry",
        need(1300, 2300),
    ),
    (
        "project_tools::rust_and_ruby_projects_run_their_tests_on_first_entry",
        need(3300, 2300),
    ),
    (
        "project_tools::version_ranges_and_languages_without_a_version_are_served",
        need(1400, 2300),
    ),
    (
        "project_tools::a_failed_install_gives_a_shell_and_says_why",
        need(750, 2300),
    ),
    (
        "project_tools::throw_away_vms_do_not_download_the_tools_again",
        need(6000, 2300),
    ),
    (
        "project_tools::an_agent_keeps_its_own_node_in_an_old_project",
        need(750, 2600),
    ),
    (
        "project_tools::throw_away_vms_do_not_get_settings_through_a_template",
        need(3000, 2300),
    ),
    (
        "project_tools::one_version_for_all_folders_and_the_users_choice_stays",
        need(900, 2300),
    ),
    (
        "project_tools::tools_come_through_the_dev_profile_and_a_chosen_java_stays",
        need(900, 2300),
    ),
    (
        "lifecycle::a_disk_grows_with_everything_on_it_and_never_shrinks",
        need(3500, 750),
    ),
    (
        "lifecycle::a_pocketd_that_ends_while_a_vm_falls_asleep_costs_nothing",
        need(1000, 750),
    ),
    (
        "lifecycle::sleep_saves_what_programs_need_and_not_the_cache",
        need(2300, 1700),
    ),
    (
        "lifecycle::idle_vms_sleep_for_others_and_busy_ones_never",
        need(1000, 1500),
    ),
    (
        "lifecycle::waiting_commands_and_vms_told_never_to_sleep_stay_awake",
        need(1000, 1500),
    ),
    (
        "lifecycle::unused_folder_vms_go_after_thirty_days_unless_they_hold_work",
        need(2000, 2800),
    ),
    (
        "lifecycle::coming_back_during_the_look_waits_and_finds_everything",
        need(1200, 1000),
    ),
    (
        "lifecycle::many_starts_at_once_do_not_get_the_same_memory",
        need(750, 1300),
    ),
    (
        "sdk::twenty_vms_at_once_do_not_mix_and_leave_nothing",
        need(750, 5000),
    ),
    ("sdk::copies_of_a_saved_vm", need(1200, 1500)),
    (
        "sdk::images_from_a_registry_and_the_examples",
        need(750, 1600),
    ),
    ("sdk::commands_and_processes", need(750, 1300)),
    (
        "docker::hello_world_and_a_compose_project_with_a_database",
        need(300, 2600),
    ),
    (
        "docker::containers_have_the_network_rules_of_their_vm",
        need(300, 4600),
    ),
    (
        "docker::containers_reach_sites_that_pocket_looks_into",
        need(300, 2600),
    ),
];
/// Tests that use a layer of agents or tools. When the base or the install scripts changed, each
/// builds its own again, and several at once overran the folder.
const BUILD: &[&str] = &[
    "docker::",
    "hostport::one_host_port_",
    "layers::two_vms_",
    "logins::",
    "project_tools::an_agent_keeps_",
    "setup::",
    "tui::base_has_",
    "usability::sidekernel_",
];
/// The builder's memory, its disk and the archive that is made of it.
const BUILDING: Need = need(6500, 4300);
/// Enough for any other test.
const USUAL: Need = need(750, 750);

struct Test {
    binary: PathBuf,
    name: String,
    /// `<test file>::<name>`
    id: String,
    need: Need,
}

fn need_of(test: &str, layers_built: bool) -> Need {
    let n = LARGE.iter().find(|(id, _)| *id == test);
    let n = n.map_or(USUAL, |(_, n)| *n);
    if layers_built || !BUILD.iter().any(|b| test.starts_with(b)) {
        return n;
    }
    need(n.tmp + BUILDING.tmp, n.memory + BUILDING.memory)
}

/// Exists once all tests passed with the layers that today's base and scripts give.
fn layers_mark() -> Result<PathBuf> {
    let mut of = vec![root().join("crates/pocketd/src/tools.rs")];
    for e in fs::read_dir(root().join("guest/tools"))? {
        of.push(e?.path());
    }
    of.sort();
    let presets = out().join("presets");
    let bases = fs::read_dir(&presets).into_iter().flatten().flatten();
    let newest = bases
        .filter(|e| e.file_name().to_string_lossy().starts_with("base-"))
        .max_by_key(|e| e.metadata().and_then(|m| m.modified()).ok());
    let mut all = newest.map_or_else(String::new, |e| e.file_name().to_string_lossy().into());
    for f in of {
        all.push_str(&sha256(&f)?);
    }
    let sum = output(Command::new("sh").args(["-c", "printf %s \"$1\" | sha256sum", "sh", &all]))?;
    Ok(presets.join(format!(".layers-{}", &sum[..16])))
}

/// The tests still to start, and what the running ones may need.
struct Queue {
    waiting: Vec<Test>,
    running: usize,
    used: Need,
}

impl Queue {
    /// The first test there is room for; with nothing running, the first in any case.
    fn take(&mut self, room: Need) -> Option<Test> {
        let fits = |t: &Test| {
            let n = t.need;
            self.running == 0
                || (self.used.tmp + n.tmp <= room.tmp && self.used.memory + n.memory <= room.memory)
        };
        let t = self.waiting.remove(self.waiting.iter().position(fits)?);
        self.running += 1;
        self.used.tmp += t.need.tmp;
        self.used.memory += t.need.memory;
        Some(t)
    }

    fn done(&mut self, t: &Test) {
        self.running -= 1;
        self.used.tmp -= t.need.tmp;
        self.used.memory -= t.need.memory;
    }
}

/// MiB from `df --output=fstype,size,used,avail -B1M`.
fn tmp_room(df: &str) -> Option<u64> {
    let mut f = df.lines().last()?.split_whitespace();
    let kind = f.next()?;
    let mut n = f.map(|v| v.parse::<u64>().ok());
    let (size, used, avail) = (n.next()??, n.next()??, n.next()??);
    Some(match kind {
        "tmpfs" => avail.min((size * 8 / 10).saturating_sub(used)),
        _ => avail,
    })
}

/// 85% of the free memory: a developer's machine has more to do.
fn memory_room(meminfo: &str) -> Option<u64> {
    let line = meminfo
        .lines()
        .find_map(|l| l.strip_prefix("MemAvailable:"))?;
    let kib: u64 = line.split_whitespace().next()?.parse().ok()?;
    Some(kib / 1024 * 85 / 100)
}

/// Four at a time on 4 CPUs beat two (132 s against 193 s).
fn jobs() -> Result<usize> {
    if let Ok(n) = std::env::var("POCKET_TEST_JOBS") {
        return match n.parse() {
            Ok(n) if n > 0 => Ok(n),
            _ => bail!("POCKET_TEST_JOBS={n}: expected a number above 0"),
        };
    }
    let cpus = std::thread::available_parallelism().map_or(4, |n| n.get());
    Ok(cpus.clamp(2, 8))
}

/// (test file, binary) for every test target of `pocket-tests`.
fn binaries(cargo_messages: &str) -> Vec<(String, PathBuf)> {
    cargo_messages
        .lines()
        .filter_map(|l| serde_json::from_str::<Value>(l).ok())
        .filter(|m| m["reason"] == "compiler-artifact" && m["profile"]["test"] == true)
        .filter_map(|m| {
            Some((
                m["target"]["name"].as_str()?.to_string(),
                m["executable"].as_str()?.into(),
            ))
        })
        .collect()
}

/// Longest first, so that no long one is left for the end; unknown ones may be long.
fn order(tests: &mut [Test], last: &BTreeMap<String, f64>) {
    let time = |t: &Test| last.get(&t.id).copied().unwrap_or(f64::MAX);
    tests.sort_by(|a, b| time(b).total_cmp(&time(a)).then_with(|| a.id.cmp(&b.id)));
}

pub fn run(env: &[(&str, &Path)]) -> Result {
    let jobs = jobs()?;
    let tmp = std::env::temp_dir();
    let df = output(
        Command::new("df")
            .args(["--output=fstype,size,used,avail", "-B1M"])
            .arg(&tmp),
    )?;
    let meminfo = fs::read_to_string("/proc/meminfo")?;
    let (Some(space), Some(memory)) = (tmp_room(&df), memory_room(&meminfo)) else {
        bail!("cannot tell how much room there is: {df}{meminfo}");
    };
    let room = need(space, memory);
    step(&format!(
        "integration tests (KVM), up to {jobs} at a time in {memory} MiB of memory and {space} MiB of {}",
        tmp.display()
    ));
    let built = output(
        Command::new(env!("CARGO"))
            .current_dir(root())
            .args(["test", "--package", "pocket-tests", "--locked", "--no-run"])
            .arg("--message-format=json-render-diagnostics")
            .stderr(Stdio::inherit()),
    )?;
    let command = |binary: &Path| {
        let mut c = Command::new(binary);
        c.current_dir(root().join("tests"))
            .envs(env.iter().copied())
            .stdin(Stdio::null());
        c
    };
    let mark = layers_mark()?;
    let built_before = mark.exists();
    if !built_before {
        eprintln!("the layers of agents and tools are built anew: those tests take turns");
    }
    let mut tests = vec![];
    for (file, binary) in binaries(&built) {
        let list = output(command(&binary).args(["--list", "--format", "terse"]))?;
        for name in list.lines().filter_map(|l| l.strip_suffix(": test")) {
            let id = format!("{file}::{name}");
            tests.push(Test {
                binary: binary.clone(),
                name: name.into(),
                need: need_of(&id, built_before),
                id,
            });
        }
    }
    let total = tests.len();
    if let Some((id, _)) = LARGE
        .iter()
        .find(|(id, _)| tests.iter().all(|t| t.id != *id))
    {
        bail!("{id} was renamed or is gone: update LARGE");
    }
    if let Some(b) = BUILD
        .iter()
        .find(|b| !tests.iter().any(|t| t.id.starts_with(*b)))
    {
        bail!("no test begins with {b}: update BUILD");
    }
    let (alone, mut pool): (Vec<_>, Vec<_>) = tests
        .into_iter()
        .partition(|t| ALONE.contains(&t.id.as_str()));
    if alone.len() != ALONE.len() || pool.is_empty() {
        bail!("tests that must run alone were renamed or are gone: {ALONE:?}");
    }
    let times_file = out().join("test-times.json");
    let last = fs::read(&times_file)
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default();
    order(&mut pool, &last);

    let results = Mutex::new(BTreeMap::new());
    let one = |t: &Test| {
        let started = Instant::now();
        eprintln!("starting {} (20 minute limit)", t.id);
        let r = Command::new("timeout")
            .args(["--kill-after=15s", "20m"])
            .arg(&t.binary)
            .current_dir(root().join("tests"))
            .envs(env.iter().copied())
            .stdin(Stdio::null())
            .args(["--exact", &t.name, "--show-output"])
            .output();
        let skipped = r
            .as_ref()
            .is_ok_and(|o| String::from_utf8_lossy(&o.stdout).contains("skipping KVM test:"));
        let secs = started.elapsed().as_secs_f64();
        let ok = r.as_ref().is_ok_and(|o| {
            o.status.success() && String::from_utf8_lossy(&o.stdout).contains("ok. 1 passed;")
        });
        let mut done = results.lock().unwrap();
        done.insert(t.id.clone(), (secs, ok, skipped));
        let word = if skipped {
            "SKIPPED"
        } else if ok {
            "ok    "
        } else {
            "FAILED"
        };
        eprintln!("[{:>3}/{total}] {word} {secs:5.1}s {}", done.len(), t.id);
        match r {
            Ok(o) if !ok || skipped => eprintln!(
                "{}{}",
                String::from_utf8_lossy(&o.stdout),
                String::from_utf8_lossy(&o.stderr)
            ),
            Err(e) => eprintln!("{}: {e}", t.binary.display()),
            _ => {}
        }
    };
    let started = Instant::now();
    let queue = Mutex::new(Queue {
        waiting: pool,
        running: 0,
        used: Need::default(),
    });
    let freed = Condvar::new();
    std::thread::scope(|s| {
        for _ in 0..jobs {
            s.spawn(|| {
                let mut q = queue.lock().unwrap();
                while !q.waiting.is_empty() {
                    let Some(t) = q.take(room) else {
                        q = freed.wait(q).unwrap();
                        continue;
                    };
                    drop(q);
                    one(&t);
                    q = queue.lock().unwrap();
                    q.done(&t);
                    freed.notify_all();
                }
            });
        }
    });
    alone.iter().for_each(one);

    let results = results.into_inner().unwrap();
    let skipped = results
        .values()
        .filter(|(_, ok, skip)| *ok && *skip)
        .count();
    let failed: Vec<&str> = results
        .iter()
        .filter(|(_, (_, ok, _))| !ok)
        .map(|(id, _)| id.as_str())
        .collect();
    eprintln!(
        "{} of {total} VM tests passed in {:.0?} ({:.0} s one after another)",
        results.len() - failed.len() - skipped,
        started.elapsed(),
        results.values().map(|(s, _, _)| s).sum::<f64>()
    );
    if !failed.is_empty() || results.len() != total {
        bail!("VM tests failed: {}", failed.join(", "));
    }
    if skipped > 0 {
        eprintln!("{skipped} VM tests skipped");
        return Ok(());
    }
    let times: BTreeMap<&String, f64> = results.iter().map(|(id, (s, _, _))| (id, *s)).collect();
    fs::write(times_file, serde_json::to_vec_pretty(&times)?)?;
    if let Some(presets) = mark.parent() {
        fs::create_dir_all(presets)?;
    }
    fs::write(mark, "")?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tests(ids: &[&str]) -> Vec<Test> {
        let test = |id: &&str| Test {
            binary: "x".into(),
            name: id.rsplit("::").next().unwrap().into(),
            id: id.to_string(),
            need: need_of(id, true),
        };
        ids.iter().map(test).collect()
    }

    fn queue(ids: &[&str]) -> Queue {
        Queue {
            waiting: tests(ids),
            running: 0,
            used: Need::default(),
        }
    }

    #[test]
    fn tests_that_need_much_wait_for_each_other() {
        let [a, b, c] = ["files_more::a_sec", "files_more::a_sav", "layers::two"]
            .map(|p| LARGE.iter().find(|(id, _)| id.starts_with(p)).unwrap().0);
        let mut q = queue(&[a, b, c, "a::small", "a::other"]);
        let room = need(8000, 100_000);
        let first = q.take(room).unwrap();
        assert_eq!(first.id, a);
        assert_eq!(q.take(room).unwrap().id, "a::small");
        assert_eq!(q.take(room).unwrap().id, "a::other");
        assert!(q.take(room).is_none());
        q.done(&first);
        assert_eq!(q.take(room).unwrap().id, b);
        assert!(q.take(room).is_none());
        // Too little for even one: it is tried, not waited for forever.
        q.running = 0;
        assert_eq!(q.take(need(10, 10)).unwrap().id, c);
    }

    #[test]
    fn tests_that_build_layers_need_more_until_those_are_there() {
        let id = "docker::hello_world_and_a_compose_project_with_a_database";
        assert_eq!(need_of(id, true), need(300, 2600));
        assert_eq!(need_of(id, false), need(6800, 6900));
        assert_eq!(need_of("exec::exit_codes", false), USUAL);
    }

    #[test]
    fn memory_is_shared_out_like_the_folder() {
        let (a, b) = (LARGE[0].0, LARGE[1].0);
        let mut q = queue(&[a, b, "a::small"]);
        let room = need(100_000, 12_000);
        let first = q.take(room).unwrap();
        assert_eq!(q.take(room).unwrap().id, "a::small");
        assert!(q.take(room).is_none());
        q.done(&first);
        assert_eq!(q.take(room).unwrap().id, b);
        assert_eq!(q.used.memory, LARGE[1].1.memory + USUAL.memory);
        let info = "MemTotal: 32000000 kB\nMemAvailable:   20480000 kB\n";
        assert_eq!(memory_room(info), Some(17_000));
        assert_eq!(memory_room("MemTotal: 1 kB"), None);
    }

    #[test]
    fn one_user_gets_a_part_of_a_tmpfs() {
        let df = |l: &str| tmp_room(&format!("Type  1M-blocks  Used Avail\n{l}\n"));
        assert_eq!(df("tmpfs 15896 4373 11524"), Some(8343));
        assert_eq!(df("tmpfs 15896 13000 2896"), Some(0));
        assert_eq!(df("ext4 72000 58000 14000"), Some(14000));
        assert_eq!(df("tmpfs - - -"), None);
    }

    #[test]
    fn only_test_binaries_are_taken_from_cargos_messages() {
        let artifact = |name: &str, test: bool, exe: Value| {
            serde_json::json!({"reason": "compiler-artifact", "target": {"name": name},
                "profile": {"test": test}, "executable": exe})
            .to_string()
        };
        let text = [
            artifact("pocket-proto", false, Value::Null),
            artifact("speed", true, "/t/speed-1".into()),
            artifact("pocketd", false, "/t/pocketd".into()),
            r#"{"reason":"build-finished","success":true}"#.into(),
        ]
        .join("\n");
        assert_eq!(binaries(&text), [("speed".into(), "/t/speed-1".into())]);
    }

    #[test]
    fn the_longest_go_first_and_unknown_ones_before_them() {
        let mut tests = tests(&["a::short", "a::new", "b::long"]);
        let last = [("a::short".into(), 1.0), ("b::long".into(), 9.0)].into();
        order(&mut tests, &last);
        let ids: Vec<&str> = tests.iter().map(|t| t.id.as_str()).collect();
        assert_eq!(ids, ["a::new", "b::long", "a::short"]);
    }
}
