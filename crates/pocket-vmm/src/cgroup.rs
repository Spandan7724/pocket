//! cgroup v2 scope per VMM, created through the systemd user manager (rootless delegation).

use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::OnceLock;
use std::sync::atomic::{AtomicBool, Ordering};

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CgroupSpec {
    /// Scope name without `.scope`, e.g. `pocket-web-1`.
    pub unit: String,
    pub slice: String,
    /// 100 = one full CPU.
    pub cpu_quota_pct: u32,
    pub memory_max_bytes: u64,
    pub tasks_max: u32,
}

/// Points systemd user tools at the user manager even when `XDG_RUNTIME_DIR` was
/// redirected (tests, CI isolation): they connect to `$XDG_RUNTIME_DIR/systemd/private`.
fn user_bus(c: &mut Command) -> &mut Command {
    let private = |d: &std::path::Path| d.join("systemd/private").exists();
    let ours = std::env::var_os("XDG_RUNTIME_DIR").map(std::path::PathBuf::from);
    let real = std::path::PathBuf::from(format!("/run/user/{}", unsafe { libc::getuid() }));
    if !ours.as_deref().is_some_and(private) && private(&real) {
        c.env("XDG_RUNTIME_DIR", real);
    }
    c
}

/// Where pocketd itself runs. At a logout systemd ends everything of the user; as VMs are ordered
/// before this slice, pocketd ends first and has shut them down by then. Without that they would
/// be killed with files not yet written.
const DAEMON_SLICE: &str = "pocketd.slice";
static LEAVING: AtomicBool = AtomicBool::new(false);

/// From now on nothing waits for a scope to go: systemd does not end it before pocketd.
pub fn leaving() {
    LEAVING.store(true, Ordering::SeqCst);
}

/// Whether everything of this user is about to end.
pub fn session_ends() -> bool {
    user_bus(&mut pocket_spawn::command("systemctl"))
        .args(["--user", "is-system-running"])
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .is_ok_and(|o| o.stdout.starts_with(b"stopping"))
}

/// Takes this process out of the terminal or login session it was started from. Call it before
/// there are threads: without a session bus it replaces the process with a new one.
pub fn own_scope() {
    const DONE: &str = "POCKETD_IN_SCOPE";
    if std::env::var_os(DONE).is_some() || !systemd_scopes_available() {
        return;
    }
    let pid = std::process::id();
    let unit = format!("pocketd-{pid}");
    if !busctl_available() {
        use std::os::unix::process::CommandExt;
        // `user_bus` would leave the new process with another runtime folder.
        let runtime = std::env::var_os("XDG_RUNTIME_DIR").map(PathBuf::from);
        if !runtime.is_some_and(|d| d.join("systemd/private").exists()) {
            return;
        }
        let Ok(exe) = std::env::current_exe() else {
            return;
        };
        let _ = user_bus(&mut pocket_spawn::command("systemd-run"))
            .args(["--user", "--scope", "--quiet", "--collect"])
            .arg(format!("--unit={unit}"))
            .arg(format!("--slice={DAEMON_SLICE}"))
            .arg("--")
            .arg(exe)
            .args(std::env::args_os().skip(1))
            .env(DONE, "1")
            .exec();
        return;
    }
    let slice = ["Slice", "s", DAEMON_SLICE];
    if let Ok(mut c) = scope(&unit, pid, &[&slice]) {
        std::thread::spawn(move || c.wait());
    }
}

/// Whether `systemd-run --user --scope` works here (cached).
pub fn systemd_scopes_available() -> bool {
    static OK: OnceLock<bool> = OnceLock::new();
    *OK.get_or_init(|| {
        user_bus(&mut pocket_spawn::command("systemd-run"))
            .args(["--user", "--scope", "--quiet", "--collect", "true"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|s| s.success())
    })
}

/// Wraps `inner` so it runs in its own scope with the limits applied. `systemd-run
/// --scope` execs the command, so the spawned pid is the VMM itself.
pub fn wrap(spec: &CgroupSpec, inner: &Command) -> Command {
    let mut c = pocket_spawn::command("systemd-run");
    user_bus(&mut c);
    c.args(["--user", "--scope", "--quiet", "--collect"])
        .arg(format!("--unit={}", spec.unit))
        .arg(format!("--slice={}", spec.slice))
        .arg(format!("--property=CPUQuota={}%", spec.cpu_quota_pct))
        .arg(format!("--property=MemoryMax={}", spec.memory_max_bytes))
        .arg(format!("--property=TasksMax={}", spec.tasks_max))
        .arg(format!("--property=Before={DAEMON_SLICE}"))
        .arg("--")
        .arg(inner.get_program())
        .args(inner.get_args());
    c
}

/// For a program that a VM needs to its end, such as one that writes its shared folders.
pub fn helper(program: &std::path::Path) -> Command {
    if !systemd_scopes_available() {
        return pocket_spawn::command(program);
    }
    let mut c = pocket_spawn::command("systemd-run");
    user_bus(&mut c);
    c.args(["--user", "--scope", "--quiet", "--collect"])
        .arg("--slice=pocket.slice")
        .arg(format!("--property=Before={DAEMON_SLICE}"))
        .arg("--")
        .arg(program);
    c
}

/// Moves the already running `pid` into a new scope with the limits applied: the call
/// `systemd-run --scope` makes, issued with `busctl` so the VMM can start in parallel
/// instead of after it (~15 ms on the start path). The caller waits for the child.
pub fn adopt(spec: &CgroupSpec, pid: u32) -> std::io::Result<std::process::Child> {
    let (memory, tasks) = (
        spec.memory_max_bytes.to_string(),
        spec.tasks_max.to_string(),
    );
    let cpu = (spec.cpu_quota_pct as u64 * 10_000).to_string();
    let props: [&[&str]; 5] = [
        &["Slice", "s", &spec.slice],
        &["MemoryMax", "t", &memory],
        &["CPUQuotaPerSecUSec", "t", &cpu],
        &["TasksMax", "t", &tasks],
        &["Before", "as", "1", DAEMON_SLICE],
    ];
    scope(&spec.unit, pid, &props)
}

fn scope(unit: &str, pid: u32, props: &[&[&str]]) -> std::io::Result<std::process::Child> {
    let mut c = pocket_spawn::command("busctl");
    user_bus(&mut c);
    c.args([
        "--user",
        "call",
        "org.freedesktop.systemd1",
        "/org/freedesktop/systemd1",
        "org.freedesktop.systemd1.Manager",
        "StartTransientUnit",
        "ssa(sv)a(sa(sv))",
    ])
    .arg(format!("{unit}.scope"))
    .arg("fail")
    .arg((props.len() + 2).to_string())
    .args(["PIDs", "au", "1"])
    .arg(pid.to_string())
    .args(props.concat())
    .args(["CollectMode", "s", "inactive-or-failed"])
    .arg("0")
    .stdin(Stdio::null())
    .stdout(Stdio::null())
    .stderr(Stdio::piped())
    .spawn()
}

/// Whether `busctl` can create scopes (cached); otherwise `wrap` is used. Not on a Debian without
/// a desktop: it has no session bus.
pub fn busctl_available() -> bool {
    static OK: OnceLock<bool> = OnceLock::new();
    *OK.get_or_init(|| {
        user_bus(&mut pocket_spawn::command("busctl"))
            .args([
                "--user",
                "get-property",
                "org.freedesktop.systemd1",
                "/org/freedesktop/systemd1",
                "org.freedesktop.systemd1.Manager",
                "Version",
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|s| s.success())
    })
}

pub fn stop_scope(unit: &str) {
    let _ = user_bus(&mut pocket_spawn::command("systemctl"))
        .args(["--user", "stop"])
        .args(LEAVING.load(Ordering::SeqCst).then_some("--no-block"))
        .arg(format!("{unit}.scope"))
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
}

/// cgroup v2 directory of a process.
pub fn cgroup_dir(pid: u32) -> Option<PathBuf> {
    let s = std::fs::read_to_string(format!("/proc/{pid}/cgroup")).ok()?;
    let rel = s.lines().find_map(|l| l.strip_prefix("0::"))?;
    Some(PathBuf::from("/sys/fs/cgroup").join(rel.trim_start_matches('/')))
}

/// Delegated controllers available to the user manager (`cpu memory pids …`).
pub fn delegated_controllers() -> Option<String> {
    let uid = unsafe { libc::getuid() };
    std::fs::read_to_string(format!(
        "/sys/fs/cgroup/user.slice/user-{uid}.slice/user@{uid}.service/cgroup.controllers"
    ))
    .ok()
    .map(|s| s.trim().to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wrap_puts_limits_before_the_command() {
        let spec = CgroupSpec {
            unit: "pocket-a".into(),
            slice: "pocket.slice".into(),
            cpu_quota_pct: 200,
            memory_max_bytes: 1 << 30,
            tasks_max: 512,
        };
        let mut inner = Command::new("/bin/vmm");
        inner.arg("--x");
        let c = wrap(&spec, &inner);
        let args: Vec<_> = c.get_args().map(|a| a.to_str().unwrap()).collect();
        assert_eq!(
            args,
            [
                "--user",
                "--scope",
                "--quiet",
                "--collect",
                "--unit=pocket-a",
                "--slice=pocket.slice",
                "--property=CPUQuota=200%",
                "--property=MemoryMax=1073741824",
                "--property=TasksMax=512",
                "--property=Before=pocketd.slice",
                "--",
                "/bin/vmm",
                "--x"
            ]
        );
    }
}
