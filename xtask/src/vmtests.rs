//! Runs the VM tests several at a time, each in a process of its own. `cargo test` runs the test
//! binaries one after another, and most of a VM test is waiting.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Mutex;
use std::time::Instant;

use serde_json::Value;

use crate::bail;
use crate::util::{Result, out, output, root, step};

/// These measure latency: they run at the end, with nothing else going on.
const ALONE: &[&str] = &[
    "attach::keystroke_round_trip_time",
    "boot::boot_time_to_ready",
];

struct Test {
    binary: PathBuf,
    name: String,
    /// `<test file>::<name>`
    id: String,
}

/// Four at a time on 4 CPUs beat two (132 s against 193 s). Eight took 11 GB, in VMs and in a
/// tmpfs `/tmp`. Free memory counts, not all of it: a developer's machine has more to do.
fn default_jobs(cpus: usize, free_gib: usize) -> usize {
    cpus.min(free_gib / 2).clamp(2, 8)
}

fn jobs() -> Result<usize> {
    if let Ok(n) = std::env::var("POCKET_TEST_JOBS") {
        return match n.parse() {
            Ok(n) if n > 0 => Ok(n),
            _ => bail!("POCKET_TEST_JOBS={n}: expected a number above 0"),
        };
    }
    let cpus = std::thread::available_parallelism().map_or(4, |n| n.get());
    let kib = fs::read_to_string("/proc/meminfo")?
        .lines()
        .find_map(|l| l.strip_prefix("MemAvailable:")?.split_whitespace().next())
        .and_then(|v| v.parse::<usize>().ok())
        .unwrap_or(0);
    Ok(default_jobs(cpus, kib >> 20))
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
    step(&format!("integration tests (KVM), {jobs} at a time"));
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
    let mut tests = vec![];
    for (file, binary) in binaries(&built) {
        let list = output(command(&binary).args(["--list", "--format", "terse"]))?;
        for name in list.lines().filter_map(|l| l.strip_suffix(": test")) {
            tests.push(Test {
                binary: binary.clone(),
                name: name.into(),
                id: format!("{file}::{name}"),
            });
        }
    }
    let total = tests.len();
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
        let r = command(&t.binary).args(["--exact", &t.name]).output();
        let secs = started.elapsed().as_secs_f64();
        let ok = r.as_ref().is_ok_and(|o| {
            o.status.success() && String::from_utf8_lossy(&o.stdout).contains("ok. 1 passed;")
        });
        let mut done = results.lock().unwrap();
        done.insert(t.id.clone(), (secs, ok));
        let word = if ok { "ok    " } else { "FAILED" };
        eprintln!("[{:>3}/{total}] {word} {secs:5.1}s {}", done.len(), t.id);
        match r {
            Ok(o) if !ok => eprintln!(
                "{}{}",
                String::from_utf8_lossy(&o.stdout),
                String::from_utf8_lossy(&o.stderr)
            ),
            Err(e) => eprintln!("{}: {e}", t.binary.display()),
            _ => {}
        }
    };
    let started = Instant::now();
    let queue = Mutex::new(pool.iter());
    std::thread::scope(|s| {
        for _ in 0..jobs {
            s.spawn(|| {
                loop {
                    let next = queue.lock().unwrap().next();
                    let Some(t) = next else { break };
                    one(t);
                }
            });
        }
    });
    alone.iter().for_each(one);

    let results = results.into_inner().unwrap();
    let failed: Vec<&str> = results
        .iter()
        .filter(|(_, (_, ok))| !ok)
        .map(|(id, _)| id.as_str())
        .collect();
    eprintln!(
        "{} of {total} VM tests passed in {:.0?} ({:.0} s one after another)",
        results.len() - failed.len(),
        started.elapsed(),
        results.values().map(|(s, _)| s).sum::<f64>()
    );
    if !failed.is_empty() || results.len() != total {
        bail!("VM tests failed: {}", failed.join(", "));
    }
    let times: BTreeMap<&String, f64> = results.iter().map(|(id, (s, _))| (id, *s)).collect();
    fs::write(times_file, serde_json::to_vec_pretty(&times)?)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn as_many_at_a_time_as_the_machine_takes() {
        assert_eq!(default_jobs(32, 18), 8);
        assert_eq!(default_jobs(32, 12), 6);
        assert_eq!(default_jobs(4, 14), 4);
        assert_eq!(default_jobs(4, 5), 2);
        assert_eq!(default_jobs(2, 1), 2);
        assert_eq!(default_jobs(128, 512), 8);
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
        let mut tests: Vec<Test> = ["a::short", "a::new", "b::long"]
            .map(|id| Test {
                binary: "x".into(),
                name: id[3..].into(),
                id: id.into(),
            })
            .into();
        let last = [("a::short".into(), 1.0), ("b::long".into(), 9.0)].into();
        order(&mut tests, &last);
        let ids: Vec<&str> = tests.iter().map(|t| t.id.as_str()).collect();
        assert_eq!(ids, ["a::new", "b::long", "a::short"]);
    }
}
