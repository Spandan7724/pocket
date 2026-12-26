//! Exec service: `Exec` starts the process; the host then opens `StreamOpen::ExecIo` to
//! stream stdin/stdout/stderr and receive the exit status. Output waits in the pipes
//! (back-pressuring the child) until the stream is attached.

use std::collections::HashMap;
use std::fs::File;
use std::io::{Read, Write};
use std::os::fd::AsRawFd;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::Receiver;
use std::sync::{Arc, Mutex};

use pocket_proto::frame::{recv, send};
use pocket_proto::guest::{ErrorKind, ExecIn, ExecOut, ExitStatus, GuestError, PtySize};

use crate::process::{Stdio3, spawn};
use crate::{log, sys};

const CHUNK: usize = 32 * 1024;

struct Entry {
    pid: i32,
    by_user: bool,
    stdin: Option<File>,
    outputs: Vec<(File, bool)>, // (fd, is_stderr)
    pty: Option<File>,
    status: Receiver<ExitStatus>,
}

static EXECS: Mutex<Option<HashMap<u64, Entry>>> = Mutex::new(None);

#[derive(Clone)]
struct Command {
    id: u64,
    pid: i32,
    /// The user's, and somebody on the host still waits for it.
    awaited: bool,
}

/// Commands that were started and have not ended.
static COMMANDS: Mutex<Vec<Command>> = Mutex::new(Vec::new());

fn commands() -> std::sync::MutexGuard<'static, Vec<Command>> {
    COMMANDS.lock().unwrap_or_else(|e| e.into_inner())
}

/// Commands of the user that run now. Those of pocketd itself are root's or `pocket-guest`.
pub fn running() -> Vec<String> {
    let l = commands().clone();
    l.into_iter()
        .filter(|c| c.awaited)
        .map(|c| crate::process::program(c.pid))
        .filter(|n| n != "pocket-guest")
        .collect()
}

pub fn attended() -> bool {
    commands().iter().any(|c| c.awaited)
}

/// Only to its group: that id is not given to anyone else while a member is left.
pub fn signal(id: u64, signal: i32) -> Result<(), GuestError> {
    let found = commands().iter().find(|c| c.id == id).cloned();
    let gone = || GuestError::new(ErrorKind::NotFound, format!("command {id} has ended"));
    let c = found.ok_or_else(gone)?;
    sys::kill(-c.pid, signal).map_err(|_| gone())
}

pub fn start(
    id: u64,
    argv: &[String],
    env: &[(String, String)],
    cwd: &str,
    pty: Option<PtySize>,
    user: Option<&str>,
    by_user: bool,
) -> Result<u32, GuestError> {
    let io = |e: std::io::Error| GuestError::new(ErrorKind::Io, e.to_string());
    let mut execs = EXECS.lock().unwrap_or_else(|e| e.into_inner());
    let map = execs.get_or_insert_with(HashMap::new);
    if map.contains_key(&id) {
        return Err(GuestError::new(
            ErrorKind::AlreadyExists,
            format!("exec id {id} in use"),
        ));
    }
    let entry = match pty {
        Some(size) => {
            let (master, slave) = sys::openpty(size).map_err(io)?;
            let (child, status) = spawn(argv, env, cwd, Stdio3::Pty(slave), user)?;
            Entry {
                pid: child.id() as i32,
                by_user,
                stdin: None,
                outputs: vec![(master.try_clone().map_err(io)?, false)],
                pty: Some(master),
                status,
            }
        }
        None => {
            let (mut child, status) = spawn(argv, env, cwd, Stdio3::Pipes, user)?;
            let out = File::from(std::os::fd::OwnedFd::from(child.stdout.take().unwrap()));
            let err = File::from(std::os::fd::OwnedFd::from(child.stderr.take().unwrap()));
            let stdin = File::from(std::os::fd::OwnedFd::from(child.stdin.take().unwrap()));
            Entry {
                pid: child.id() as i32,
                by_user,
                stdin: Some(stdin),
                outputs: vec![(out, false), (err, true)],
                pty: None,
                status,
            }
        }
    };
    let pid = entry.pid as u32;
    map.insert(id, entry);
    Ok(pid)
}

pub fn forget_all() {
    EXECS.lock().unwrap_or_else(|e| e.into_inner()).take();
}

fn take(id: u64) -> Option<Entry> {
    EXECS
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .as_mut()?
        .remove(&id)
}

/// Serves an `ExecIo` stream. The `StreamAck` has not been sent yet.
pub fn attach_io(id: u64, conn: File) {
    let Some(mut e) = take(id) else {
        let err = GuestError::new(ErrorKind::NotFound, format!("no pending exec {id}"));
        let _ = send(&mut &conn, &pocket_proto::guest::StreamAck(Err(err)));
        return;
    };
    // Before the host hears of it: it may send a signal at once.
    commands().push(Command {
        id,
        pid: e.pid,
        awaited: e.by_user,
    });
    let _entry = Entered(id);
    if send(&mut &conn, &pocket_proto::guest::StreamAck(Ok(()))).is_err() {
        return;
    }
    let Ok(out_conn) = conn.try_clone() else {
        return;
    };
    let outputs = std::mem::take(&mut e.outputs);
    let status = e.status;
    let keep = Arc::new(AtomicBool::new(false));
    let kept = keep.clone();
    let Ok(pump) =
        std::thread::Builder::new().spawn(move || pump_output(outputs, status, out_conn, &kept))
    else {
        let _ = sys::kill(e.pid, libc::SIGKILL);
        return;
    };

    let mut stdin = e.stdin.take();
    let input = e.pty.as_ref().and_then(|p| p.try_clone().ok());
    loop {
        let msg = match recv::<_, ExecIn>(&mut &conn) {
            Ok(Some(m)) => m,
            Ok(None) => break,
            Err(err) => {
                log!("exec {id}: bad frame from host: {err}");
                break;
            }
        };
        match msg {
            ExecIn::Stdin(data) => {
                let res = match (&mut stdin, &input) {
                    (Some(w), _) => w.write_all(&data),
                    (None, Some(pty)) => (&mut &*pty).write_all(&data),
                    (None, None) => Ok(()),
                };
                if let Err(err) = res {
                    log!("exec {id}: stdin write: {err}");
                }
            }
            ExecIn::CloseStdin => stdin = None,
            ExecIn::KeepRunning => keep.store(true, Ordering::SeqCst),
            // To the whole group, as a terminal does: the command may be a shell that waits.
            ExecIn::Signal(sig) => {
                if sys::kill(-e.pid, sig).is_err() {
                    let _ = sys::kill(e.pid, sig);
                }
            }
            ExecIn::Resize(size) => {
                if let Some(p) = &e.pty {
                    let _ = sys::set_winsize(p.as_raw_fd(), size);
                }
            }
        }
    }
    drop(stdin);
    // Nobody waits for it any more, so it alone does not keep the VM awake.
    for c in commands().iter_mut().filter(|c| c.id == id) {
        c.awaited = false;
    }
    let _ = pump.join();
}

struct Entered(u64);

impl Drop for Entered {
    fn drop(&mut self) {
        commands().retain(|c| c.id != self.0);
    }
}

/// The most a pipe holds on Linux without privileges.
const MAX_PIPE: usize = 1 << 20;

/// Ends with the command. What it left running may hold its output open for ever; from then on
/// that is read and dropped, so that nothing there breaks on a closed pipe.
fn pump_output(
    mut outputs: Vec<(File, bool)>,
    status: Receiver<ExitStatus>,
    conn: File,
    keep: &AtomicBool,
) {
    let mut left = false;
    let mut buf = vec![0u8; CHUNK];
    let mut ended: Option<ExitStatus> = None;
    // Of what is still in the pipes then, at most this much: something may go on writing.
    let mut rest = MAX_PIPE;
    while !outputs.is_empty() {
        if ended.is_none() {
            ended = status.try_recv().ok();
        }
        let mut fds: Vec<libc::pollfd> = outputs
            .iter()
            .map(|(f, _)| libc::pollfd {
                fd: f.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            })
            .collect();
        // SAFETY: fds points to a live Vec of pollfd.
        // Everything the command wrote before it ended is there without waiting.
        let wait = if ended.is_some() { 0 } else { 50 };
        let r = unsafe { libc::poll(fds.as_mut_ptr(), fds.len() as libc::nfds_t, wait) };
        if r < 0 {
            if std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return;
        }
        if r == 0 {
            if ended.is_some() {
                break;
            }
            continue;
        }
        let mut closed = vec![];
        for (i, p) in fds.iter().enumerate() {
            if p.revents == 0 {
                continue;
            }
            let (f, is_err) = &mut outputs[i];
            match f.read(&mut buf) {
                Ok(0) | Err(_) => closed.push(i), // EIO on a pty master = all slaves closed
                Ok(n) => {
                    if ended.is_some() {
                        rest = rest.saturating_sub(n);
                    }
                    let data = buf[..n].to_vec();
                    let msg = if *is_err {
                        ExecOut::Stderr(data)
                    } else {
                        ExecOut::Stdout(data)
                    };
                    if !left && send(&mut &conn, &msg).is_err() {
                        if !keep.load(Ordering::SeqCst) {
                            return;
                        }
                        left = true;
                    }
                }
            }
        }
        for i in closed.into_iter().rev() {
            outputs.remove(i);
        }
        if rest == 0 {
            break;
        }
    }
    if let Some(st) = ended.or_else(|| status.recv().ok()) {
        let _ = send(&mut &conn, &ExecOut::Exited(st));
    }
    sys::shutdown_write(&conn);
    for (mut f, _) in outputs {
        crate::background(move || {
            let mut junk = [0u8; 4096];
            while f.read(&mut junk).is_ok_and(|n| n > 0) {}
        });
    }
}
