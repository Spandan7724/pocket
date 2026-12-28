//! Blocking RPC client for pocketd; starts the daemon on demand.

use std::io;
use std::os::unix::net::UnixStream;
use std::os::unix::process::CommandExt;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use pocket_proto::rpc::{self, ClientMsg, DaemonMsg, Event, RPC_VERSION, Request, Response, Topic};

use crate::error::{CliError, Result};

pub fn runtime_dir() -> PathBuf {
    match std::env::var_os("XDG_RUNTIME_DIR").filter(|v| !v.is_empty()) {
        Some(d) => PathBuf::from(d).join("pocket"),
        None => std::env::temp_dir().join(format!("pocket-{}", unsafe { libc::getuid() })),
    }
}

pub fn socket_path() -> PathBuf {
    runtime_dir().join("pocketd.sock")
}

fn pocketd_binary() -> PathBuf {
    if let Some(p) = std::env::var_os("POCKETD").filter(|v| !v.is_empty()) {
        return p.into();
    }
    if let Ok(exe) = std::env::current_exe()
        && let Some(dir) = exe.parent()
        && dir.join("pocketd").exists()
    {
        return dir.join("pocketd");
    }
    "pocketd".into()
}

pub struct Client {
    s: UnixStream,
    next_id: u64,
    pub daemon_version: String,
    /// Print pocketd's notes, also for requests that show no progress.
    notes: bool,
}

fn uid() -> u32 {
    // SAFETY: getuid has no preconditions.
    unsafe { libc::getuid() }
}

/// Pid of the listener, if user `me` runs it. Without XDG_RUNTIME_DIR the socket is in /tmp,
/// where another user can be first; nothing may be sent to theirs.
fn check_peer(s: &UnixStream, me: u32) -> Result<i32> {
    use std::os::fd::AsRawFd;
    let mut cred = libc::ucred {
        pid: 0,
        uid: u32::MAX,
        gid: 0,
    };
    let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    // SAFETY: getsockopt writes at most `len` bytes into `cred`.
    let rc = unsafe {
        libc::getsockopt(
            s.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&raw mut cred).cast(),
            &mut len,
        )
    };
    if rc == 0 && cred.pid > 0 && cred.uid == me {
        return Ok(cred.pid);
    }
    Err(CliError::daemon(format!(
        "{} belongs to another user, so nothing was sent to it",
        socket_path().display()
    ))
    .hint("set XDG_RUNTIME_DIR to a folder that only you can write to"))
}

fn send(s: &mut UnixStream, m: &ClientMsg) -> Result<()> {
    rpc::write(s, m).map_err(|e| CliError::daemon(format!("pocketd connection: {e}")))
}

fn recv(s: &mut UnixStream) -> Result<DaemonMsg> {
    match rpc::read(s) {
        Ok(Some(m)) => Ok(m),
        Ok(None) => Err(CliError::daemon("pocketd closed the connection")
            .hint("check $XDG_STATE_HOME/pocket/pocketd.log")),
        Err(e) => Err(CliError::daemon(format!("pocketd connection: {e}"))),
    }
}

impl Client {
    fn handshake(mut s: UnixStream) -> Result<Client> {
        send(
            &mut s,
            &ClientMsg::Hello {
                proto_version: RPC_VERSION,
                client: format!("pocket {}", env!("CARGO_PKG_VERSION")),
            },
        )?;
        match recv(&mut s)? {
            DaemonMsg::Hello { daemon_version, .. } => Ok(Client {
                s,
                next_id: 1,
                daemon_version,
                notes: false,
            }),
            DaemonMsg::Response { result: Err(e), .. } => Err(e.into()),
            other => Err(CliError::daemon(format!(
                "unexpected handshake reply {other:?}"
            ))),
        }
    }

    /// For commands that talk to a person, unlike the dashboard, which draws on the screen.
    pub fn connect_aloud() -> Result<Client> {
        let mut c = Client::starting(true)?;
        c.notes = true;
        if c.daemon_version != env!("CARGO_PKG_VERSION") {
            eprintln!(
                "note: pocketd {} still runs; `pocket daemon restart` switches to {} (VMs keep running)",
                c.daemon_version,
                env!("CARGO_PKG_VERSION")
            );
        }
        Ok(c)
    }

    /// Connects, starting pocketd if nothing listens yet.
    pub fn connect() -> Result<Client> {
        Client::starting(false)
    }

    /// `aloud`: a person waits, and is told why it can take long. The dashboard draws on the
    /// screen, and is better off with an error soon.
    fn starting(aloud: bool) -> Result<Client> {
        let sock = socket_path();
        if let Ok(s) = UnixStream::connect(&sock) {
            check_peer(&s, uid())?;
            return Client::handshake(s);
        }
        let bin = pocketd_binary();
        let mut deadline = Instant::now() + Duration::from_secs(10);
        let give_up = Instant::now() + Duration::from_secs(600);
        let mut told = false;
        let mut child: Option<std::process::Child> = None;
        loop {
            if let Ok(s) = UnixStream::connect(&sock) {
                // pocketd outlives us; it is reparented when we exit.
                if let Some(c) = child {
                    std::mem::forget(c);
                }
                check_peer(&s, uid())?;
                return Client::handshake(s);
            }
            if child.is_none() {
                let mut cmd = Command::new(&bin);
                cmd.stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::piped())
                    .process_group(0);
                child = Some(cmd.spawn().map_err(|e| {
                    CliError::daemon(format!("could not start {}: {e}", bin.display()))
                        .hint("install pocketd next to pocket, or set POCKETD to its path")
                })?);
            }
            if let Some(c) = child.as_mut()
                && let Ok(Some(st)) = c.try_wait()
            {
                let mut err = String::new();
                if let Some(mut e) = c.stderr.take() {
                    let _ = io::Read::read_to_string(&mut e, &mut err);
                }
                child = None;
                // 3 = another pocketd holds the lock (starting, or still shutting down).
                if st.code() != Some(3) {
                    return Err(
                        CliError::daemon(format!("pocketd exited ({st}): {}", err.trim())).hint(
                            "run `pocket doctor`; details in $XDG_STATE_HOME/pocket/pocketd.log",
                        ),
                    );
                }
            }
            if aloud && child.is_none() && Client::ending() && Instant::now() < give_up {
                if !told {
                    eprintln!("waiting for the last pocketd: it finishes writing files");
                    told = true;
                }
                std::thread::sleep(Duration::from_millis(200));
                deadline = Instant::now() + Duration::from_secs(10);
            }
            if Instant::now() > deadline {
                if Client::ending() {
                    return Err(CliError::daemon("the last pocketd still writes files")
                        .hint("it ends by itself; try again then"));
                }
                return Err(CliError::daemon("pocketd did not start within 10 s")
                    .hint("check $XDG_STATE_HOME/pocket/pocketd.log"));
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    /// What the pocketd that holds the lock wrote into it; `None` if there is none.
    fn lock_held() -> Option<Vec<u8>> {
        use std::os::fd::AsRawFd;
        let mut f = std::fs::File::open(runtime_dir().join("pocketd.lock")).ok()?;
        // SAFETY: flock on an open descriptor; released when `f` drops. Shared, for another
        // command may look at the same moment.
        if unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_SH | libc::LOCK_NB) } == 0 {
            return None;
        }
        let mut said = vec![];
        let _ = io::Read::read_to_end(&mut f, &mut said);
        Some(said)
    }

    /// Whether a pocketd was told to stop and still writes files. Nothing listens then.
    pub fn ending() -> bool {
        Client::lock_held().is_some_and(|s| s == rpc::ENDING)
    }

    /// Waits until the pocketd with `pid` is gone. Another command may start the next one at once.
    pub fn wait_daemon_gone(pid: Option<i32>, timeout: Duration) -> bool {
        let deadline = Instant::now() + timeout;
        loop {
            let free = Client::lock_held().is_none();
            let next = pid.is_some() && Client::listener_pid().is_some_and(|p| Some(p) != pid);
            if free || next {
                return true;
            }
            if Instant::now() > deadline {
                return false;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    /// Connects only if a daemon already runs.
    pub fn connect_existing() -> Option<Client> {
        UnixStream::connect(socket_path())
            .ok()
            .filter(|s| check_peer(s, uid()).is_ok())
            .and_then(|s| Client::handshake(s).ok())
    }

    pub fn peer_pid(&self) -> Result<i32> {
        check_peer(&self.s, uid())
    }

    /// Pid of the process listening on the daemon socket, if it is ours. Used to stop a
    /// pocketd whose RPC version we can't speak.
    pub fn listener_pid() -> Option<i32> {
        let s = UnixStream::connect(socket_path()).ok()?;
        check_peer(&s, uid()).ok()
    }

    pub fn request_with(
        &mut self,
        req: Request,
        mut progress: impl FnMut(&str),
    ) -> Result<Response> {
        let id = self.next_id;
        self.next_id += 1;
        send(&mut self.s, &ClientMsg::Request { id, req })?;
        loop {
            match recv(&mut self.s)? {
                DaemonMsg::Response { id: rid, result } if rid == id => {
                    return result.map_err(Into::into);
                }
                DaemonMsg::Progress { id: rid, stage, .. } if rid == id => progress(&stage),
                _ => {}
            }
        }
    }

    pub fn request(&mut self, req: Request) -> Result<Response> {
        let notes = self.notes;
        self.request_with(req, |s| {
            if notes && s.starts_with("note: ") {
                eprintln!("{s}");
            }
        })
    }

    pub fn subscribe(&mut self, topics: Vec<Topic>) -> Result<()> {
        let id = self.next_id;
        self.next_id += 1;
        send(&mut self.s, &ClientMsg::Subscribe { id, topics })?;
        loop {
            if let DaemonMsg::Response { id: rid, result } = recv(&mut self.s)?
                && rid == id
            {
                return result.map(|_| ()).map_err(Into::into);
            }
        }
    }

    pub fn next_event(&mut self) -> Result<Event> {
        loop {
            if let DaemonMsg::Event { event, .. } = recv(&mut self.s)? {
                return Ok(event);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_socket_of_another_user_is_refused() {
        let (a, _b) = UnixStream::pair().unwrap();
        assert_eq!(check_peer(&a, uid()).unwrap(), std::process::id() as i32);
        assert!(check_peer(&a, uid() + 1).is_err());
    }
}
