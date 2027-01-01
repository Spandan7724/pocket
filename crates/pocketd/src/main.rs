//! pocketd: the per-user daemon (ARCHITECTURE.md §3.2). Started on demand by `pocket`.

mod account;
mod agentcfg;
mod api;
mod bench;
mod config;
mod daemon;
mod doctor;
mod downloads;
mod enter;
mod expiry;
mod files;
mod finish;
mod fullnet;
mod guard;
mod guest;
mod host;
mod images;
mod inject;
mod install;
mod keys;
mod lease;
mod lifecycle;
mod limits;
mod logins;
mod memory;
mod net;
mod paths;
mod pool;
mod presets;
mod project;
mod project_tools;
mod provision;
mod review;
mod routes;
mod rpc;
mod secrets;
mod setup;
mod share;
mod shellcfg;
mod ssh;
mod sshagent;
mod strays;
mod templates;
mod tools;
mod updates;
mod workspace;

use std::os::fd::AsRawFd;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::process::ExitCode;
use std::sync::Arc;

/// A full disk must cost log lines, not pocketd: the logger prints a failed write to stderr.
struct Log(Arc<std::fs::File>);

impl std::io::Write for Log {
    fn write(&mut self, line: &[u8]) -> std::io::Result<usize> {
        if self.0.metadata().is_ok_and(|m| m.len() >= 32 << 20) {
            let _ = self.0.set_len(0);
        }
        let _ = (&*self.0).write_all(line);
        Ok(line.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn lock_data(dir: &std::path::Path) -> std::io::Result<std::fs::File> {
    let f = std::fs::File::open(dir)?;
    // SAFETY: flock holds the directory inode across runtime path changes.
    if unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(f)
}

#[test]
fn data_directory_has_a_single_owner() {
    let root = std::env::temp_dir().join(format!("pocket-lock-{}", std::process::id()));
    std::fs::create_dir(&root).unwrap();
    let owner = lock_data(&root).unwrap();
    assert!(lock_data(&root.join(".")).is_err());
    drop(owner);
    assert!(lock_data(&root).is_ok());
    std::fs::remove_dir(root).unwrap();
}

fn lock(paths: &paths::Paths) -> std::io::Result<std::fs::File> {
    // What another pocketd says in it stays.
    let f = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(paths.runtime.join("pocketd.lock"))?;
    // SAFETY: flock on an open descriptor.
    if unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::AddrInUse,
            "another pocketd is running for this user",
        ));
    }
    f.set_len(0)?;
    Ok(f)
}

/// `pocketd git-bridge <vsock-uds> <repo>`: the `ext::` transport for host fetches from a
/// guest. Speaks git-upload-pack only; anything else (a push) is refused.
fn git_bridge(args: &[String]) -> ExitCode {
    use pocket_proto::guest::{STREAM_PORT, StreamAck, StreamOpen};
    use std::io::{Read, Write};
    let (Some(uds), Some(repo)) = (args.first(), args.get(1)) else {
        eprintln!("usage: pocketd git-bridge VSOCK_UDS REPO");
        return ExitCode::from(2);
    };
    if std::env::var("GIT_EXT_SERVICE").as_deref() != Ok("git-upload-pack") {
        eprintln!("pocketd git-bridge: only git-upload-pack is allowed");
        return ExitCode::from(2);
    }
    let run = || -> std::io::Result<()> {
        let s = pocket_vmm::vsock::connect(std::path::Path::new(uds), STREAM_PORT)?;
        pocket_proto::frame::send(&mut &s, &StreamOpen::GitUploadPack { repo: repo.clone() })
            .map_err(std::io::Error::other)?;
        match pocket_proto::frame::recv::<_, StreamAck>(&mut &s).map_err(std::io::Error::other)? {
            Some(StreamAck(Ok(()))) => {}
            Some(StreamAck(Err(e))) => return Err(std::io::Error::other(e.to_string())),
            None => return Err(std::io::Error::other("pocket closed the stream")),
        }
        let mut up = s.try_clone()?;
        std::thread::spawn(move || {
            let mut stdin = std::io::stdin().lock();
            let mut buf = vec![0u8; 64 * 1024];
            while let Ok(n) = stdin.read(&mut buf) {
                if n == 0 || up.write_all(&buf[..n]).is_err() {
                    break;
                }
            }
            let _ = up.shutdown(std::net::Shutdown::Write);
        });
        let mut down = &s;
        let mut out = std::io::stdout().lock();
        let mut buf = vec![0u8; 64 * 1024];
        loop {
            let n = down.read(&mut buf)?;
            if n == 0 {
                break;
            }
            out.write_all(&buf[..n])?;
            out.flush()?;
        }
        Ok(())
    };
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("pocketd git-bridge: {e}");
            ExitCode::from(128)
        }
    }
}

/// `mkfs.ext4` lies where Debian has no PATH for users.
fn find_admin_tools() {
    let path = std::env::var_os("PATH").unwrap_or_default();
    let mut dirs: Vec<_> = std::env::split_paths(&path).collect();
    for d in ["/usr/sbin", "/sbin"].map(std::path::PathBuf::from) {
        if !dirs.contains(&d) {
            dirs.push(d);
        }
    }
    if let Ok(p) = std::env::join_paths(dirs) {
        // SAFETY: nothing else runs yet.
        unsafe { std::env::set_var("PATH", p) };
    }
}

fn main() -> ExitCode {
    let argv: Vec<String> = std::env::args().collect();
    if argv.get(1).map(String::as_str) == Some("git-bridge") {
        return git_bridge(&argv[2..]);
    }
    find_admin_tools();
    let foreground = std::env::args().any(|a| a == "--foreground");
    if std::env::args().any(|a| a == "--version") {
        println!("pocketd {}", env!("CARGO_PKG_VERSION"));
        return ExitCode::SUCCESS;
    }
    if argv.get(1).map(String::as_str) == Some("--base-version") {
        println!("{}", presets::key_of_base());
        return ExitCode::SUCCESS;
    }
    if !foreground {
        pocket_vmm::cgroup::own_scope();
    }
    pocket_spawn::raise_open_files();
    let paths = paths::Paths::from_env();
    if let Err(e) = paths.ensure() {
        eprintln!("pocketd: cannot create its directories: {e}");
        return ExitCode::FAILURE;
    }
    let _data_lock = match lock_data(&paths.data) {
        Ok(f) => f,
        Err(e) => {
            eprintln!(
                "pocketd: cannot exclusively lock {}: {e}. Stop any other pocketd using this data directory.",
                paths.data.display()
            );
            return ExitCode::from(3);
        }
    };
    let log = std::fs::OpenOptions::new()
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .create(true)
        .append(true)
        .open(paths.state.join("pocketd.log"))
        .and_then(|f| {
            f.set_permissions(std::fs::Permissions::from_mode(0o600))?;
            Ok(f)
        });
    let filter = tracing_subscriber::EnvFilter::try_from_env("POCKET_LOG")
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info"));
    let log = log.ok().filter(|_| !foreground).map(Arc::new);
    match log.clone() {
        Some(f) => tracing_subscriber::fmt()
            .with_env_filter(filter)
            .with_ansi(false)
            .with_writer(move || Log(f.clone()))
            .init(),
        None if !foreground => tracing_subscriber::fmt()
            .with_env_filter(filter)
            .with_writer(std::io::sink)
            .init(),
        None => tracing_subscriber::fmt()
            .with_env_filter(filter)
            .with_writer(std::io::stderr)
            .init(),
    }
    let lock = match lock(&paths) {
        Ok(l) => l,
        Err(e) => {
            eprintln!("pocketd: {e}");
            return ExitCode::from(3);
        }
    };
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("tokio runtime");
    strays::end(&paths);
    let code = rt.block_on(run(paths.clone(), &lock, log));
    // What writes files of the user has ended (`finish.rs`); a download would not for long.
    rt.shutdown_timeout(std::time::Duration::from_secs(4));
    strays::end(&paths);
    code
}

async fn session_ends() -> bool {
    let test = cfg!(debug_assertions) && std::env::var_os("POCKETD_TEST_LOGOUT").is_some();
    let ends = tokio::task::spawn_blocking(pocket_vmm::cgroup::session_ends);
    test || ends.await.unwrap_or(false)
}

async fn run(
    paths: paths::Paths,
    lock: &std::fs::File,
    log: Option<Arc<std::fs::File>>,
) -> ExitCode {
    let store = match pocket_store::Store::open(&paths.db()) {
        Ok(s) => s,
        Err(e) => {
            tracing::error!("{e}");
            eprintln!("pocketd: {e}");
            return ExitCode::FAILURE;
        }
    };
    let backend = match pocket_vmm::default_backend(paths.vmm()) {
        Ok(b) => b,
        Err(e) => {
            tracing::error!("{e}");
            eprintln!("pocketd: {e} (run `pocket doctor`)");
            return ExitCode::FAILURE;
        }
    };
    let (sock, api_sock) = (paths.socket(), paths.api_socket());
    let listen = |sock: &std::path::Path| {
        let _ = std::fs::remove_file(sock);
        let l = tokio::net::UnixListener::bind(sock)
            .inspect_err(|e| eprintln!("pocketd: listen on {}: {e}", sock.display()))?;
        std::fs::set_permissions(sock, std::fs::Permissions::from_mode(0o600))?;
        std::io::Result::Ok(l)
    };
    let (Ok(api_listener), Ok(listener)) = (listen(&api_sock), listen(&sock)) else {
        return ExitCode::FAILURE;
    };
    // Whoever started pocketd reads why it could not, and goes away now. Printing to a pipe that
    // is closed is a panic.
    if let Some(log) = log {
        // SAFETY: both descriptors are open; the old stderr is closed by this.
        unsafe { libc::dup2(log.as_raw_fd(), libc::STDERR_FILENO) };
    }
    let d = daemon::Daemon::new(paths, store, backend);
    tracing::info!(
        "pocketd {} listening on {} ({} {})",
        env!("CARGO_PKG_VERSION"),
        sock.display(),
        d.backend.name(),
        d.backend.version()
    );
    templates::drop_unfinished(&d);
    d.replace_old_chatgpt();
    d.readopt().await;
    images::spawn_auto(&d);
    pool::spawn(&d);
    lifecycle::spawn_idle_manager(&d);
    expiry::spawn(&d);
    lease::watch_ends(&d);
    let stop = Arc::new(tokio::sync::Notify::new());
    let server = tokio::spawn(rpc::serve(d.clone(), listener, stop.clone()));
    let api = tokio::spawn(api::serve(d.clone(), api_listener));
    let mut term =
        tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).expect("signal");
    tokio::select! {
        _ = stop.notified() => {}
        _ = term.recv() => {}
        _ = tokio::signal::ctrl_c() => {}
    }
    server.abort();
    api.abort();
    if session_ends().await {
        tracing::info!("the user logs out: ending all VMs");
        pocket_vmm::cgroup::leaving();
        pool::drain(&d).await;
        d.stop_all().await;
    } else {
        // VMs keep running in their own scopes; the next pocketd re-adopts them.
        tracing::info!("pocketd stopping; VMs keep running");
        pool::drain(&d).await;
    }
    d.detach_all();
    let _ = std::fs::remove_file(&sock);
    let _ = std::fs::remove_file(&api_sock);
    finish::all_done(lock).await;
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    ExitCode::SUCCESS
}
