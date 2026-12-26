//! Persistent PTY sessions. Output is kept in a scrollback ring and fanned out to every
//! attached client; sessions outlive any host connection (tmux-like).

use std::collections::{HashMap, VecDeque};
use std::fs::File;
use std::io::{Read, Write};
use std::os::fd::AsRawFd;
use std::sync::mpsc::{Receiver, SyncSender, sync_channel};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use pocket_proto::frame::{recv, send};
use pocket_proto::guest::{
    ATTACH_TOKEN_TTL_MS, AttachIn, AttachOut, ErrorKind, ExitStatus, GuestError, GuestEvent,
    PtySize, SessionInfo, StreamAck,
};

use crate::process::{Stdio3, spawn};
use crate::{control, log, sys};

const SCROLLBACK: usize = 1 << 20;
const CHUNK: usize = 32 * 1024;
/// Output chunks queued per client before the program has to wait, as on any slow terminal. What
/// is in here still appears after Ctrl-C.
const CLIENT_QUEUE: usize = 32;
/// A client that takes nothing for this long, or twice as long if a part of a frame got through
/// before, is dropped, so that the program and the other clients can go on.
const STUCK: Duration = Duration::from_secs(3);
/// The most that is read after the first program ended: more than a pty holds.
const LAST_OUTPUT: usize = 64 * 1024;

struct State {
    scrollback: VecDeque<u8>,
    clients: Vec<(u64, SyncSender<AttachOut>)>,
    size: PtySize,
    exited: Option<ExitStatus>,
    last_output_unix_ms: u64,
    last_bell_unix_ms: u64,
    tail: crate::notify::Tail,
}

pub struct Session {
    name: String,
    pid: u32,
    argv: Vec<String>,
    created_unix_ms: u64,
    /// Gone after the end: closing it is what hangs up the terminal.
    master: Mutex<Option<Arc<File>>>,
    state: Mutex<State>,
}

impl Session {
    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn master(&self) -> Option<Arc<File>> {
        let m = self.master.lock().unwrap_or_else(|e| e.into_inner());
        m.clone()
    }

    fn resize(&self, size: PtySize) {
        if let Some(m) = self.master() {
            let _ = sys::set_winsize(m.as_raw_fd(), size);
        }
        self.state().size = size;
    }

    /// The program in the foreground, unless it is the one the session began with.
    fn program(&self) -> Option<String> {
        if self.state().exited.is_some() {
            return None;
        }
        sys::foreground(self.master()?.as_raw_fd())
            .filter(|g| *g != self.pid as i32)
            .map(crate::process::program)
    }

    fn info(&self) -> SessionInfo {
        let program = self.program();
        let st = self.state();
        SessionInfo {
            name: self.name.clone(),
            pid: self.pid,
            argv: self.argv.clone(),
            created_unix_ms: self.created_unix_ms,
            size: st.size,
            attached: st.clients.len() as u32,
            exited: st.exited,
            last_output_unix_ms: st.last_output_unix_ms,
            last_bell_unix_ms: st.last_bell_unix_ms,
            tail: st.tail.text(),
            program,
        }
    }
}

static SESSIONS: Mutex<Option<HashMap<String, Arc<Session>>>> = Mutex::new(None);
static NEXT_CLIENT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);

fn sessions() -> MutexGuard<'static, Option<HashMap<String, Arc<Session>>>> {
    SESSIONS.lock().unwrap_or_else(|e| e.into_inner())
}

fn get(name: &str) -> Result<Arc<Session>, GuestError> {
    sessions()
        .as_ref()
        .and_then(|m| m.get(name).cloned())
        .ok_or_else(|| GuestError::new(ErrorKind::NotFound, format!("no session named {name}")))
}

pub fn create(
    name: &str,
    argv: &[String],
    env: &[(String, String)],
    cwd: &str,
    size: PtySize,
    user: Option<&str>,
) -> Result<u32, GuestError> {
    let mut map = sessions();
    let map = map.get_or_insert_with(HashMap::new);
    if map.contains_key(name) {
        return Err(GuestError::new(
            ErrorKind::AlreadyExists,
            format!("session {name} exists"),
        ));
    }
    let io = |e: std::io::Error| GuestError::new(ErrorKind::Io, format!("pty: {e}"));
    let (master, slave) = sys::openpty(size).map_err(io)?;
    sys::set_nonblocking(&master).map_err(io)?;
    let (child, status) = spawn(argv, env, cwd, Stdio3::Pty(slave), user)?;
    let s = Arc::new(Session {
        name: name.into(),
        pid: child.id(),
        argv: argv.to_vec(),
        created_unix_ms: sys::unix_ms(),
        master: Mutex::new(Some(Arc::new(master))),
        state: Mutex::new(State {
            scrollback: VecDeque::new(),
            clients: Vec::new(),
            size,
            exited: None,
            last_output_unix_ms: 0,
            last_bell_unix_ms: 0,
            tail: Default::default(),
        }),
    });
    map.insert(name.into(), s.clone());
    let pid = s.pid;
    if let Err(e) = std::thread::Builder::new().spawn(move || pump(s, status)) {
        map.remove(name);
        let _ = sys::kill(pid as i32, libc::SIGKILL);
        return Err(io(e));
    }
    Ok(pid)
}

/// Hands out the output until the first program ends, or nobody has the terminal open. What it
/// left in the background may keep it open for ever; it loses the terminal then, as it does when
/// a window closes.
fn pump(s: Arc<Session>, status: Receiver<ExitStatus>) {
    let Some(master) = s.master() else { return };
    // None if it has ended already, or no descriptor is free.
    let program = sys::pidfd_open(s.pid);
    let mut scan = crate::notify::Scanner::default();
    let mut buf = vec![0u8; CHUNK];
    let mut ended = None;
    let mut rest = LAST_OUTPUT;
    while rest > 0 {
        let fds = [
            master.as_raw_fd(),
            program.as_ref().map_or(-1, |p| p.as_raw_fd()),
        ];
        let (output, exit) = match (&ended, &program) {
            (None, Some(_)) => sys::readable(fds, -1),
            (None, None) => sys::readable(fds, 50),
            (Some(_), _) => sys::readable([fds[0], -1], 0),
        };
        if ended.is_none() {
            ended = if exit {
                Some(status.recv().unwrap_or(ExitStatus::Code(0)))
            } else {
                status.try_recv().ok()
            };
            if ended.is_none() && !output {
                continue;
            }
        }
        if ended.is_some() && s.state().exited.is_none() {
            // From here on nobody is sent into this session.
            s.state().exited = ended;
            continue;
        }
        if !output {
            break;
        }
        match (&*master).read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                hand_out(&s, &master, &mut scan, &buf[..n]);
                if ended.is_some() {
                    rest = rest.saturating_sub(n);
                }
            }
            Err(e) if retry(&e) => {}
            Err(_) => break, // EIO: no slave left open
        }
    }
    let st = ended.unwrap_or_else(|| status.recv().unwrap_or(ExitStatus::Code(0)));
    s.master.lock().unwrap_or_else(|e| e.into_inner()).take();
    drop(master);
    let clients = {
        let mut state = s.state();
        state.exited = Some(st);
        std::mem::take(&mut state.clients)
    };
    for (_, tx) in clients {
        let _ = tx.send(AttachOut::Exited(st));
    }
    let current = sessions()
        .as_ref()
        .and_then(|m| m.get(&s.name))
        .is_some_and(|c| Arc::ptr_eq(c, &s));
    if !current {
        return;
    }
    control::broadcast(GuestEvent::SessionExited {
        name: s.name.clone(),
        status: st,
    });
}

fn retry(e: &std::io::Error) -> bool {
    use std::io::ErrorKind::{Interrupted, WouldBlock};
    matches!(e.kind(), Interrupted | WouldBlock)
}

fn hand_out(s: &Session, master: &File, scan: &mut crate::notify::Scanner, data: &[u8]) {
    let found = scan.feed(data);
    if !found.is_empty() {
        s.state().last_bell_unix_ms = sys::unix_ms();
    }
    for f in found {
        control::broadcast(match f {
            crate::notify::Found::Bell => GuestEvent::SessionBell {
                name: s.name.clone(),
            },
            crate::notify::Found::Notify { title, body } => GuestEvent::Notify {
                session: Some(s.name.clone()),
                title,
                body,
            },
        });
    }
    let mut st = s.state();
    st.last_output_unix_ms = sys::unix_ms();
    let answer = scan.take_asked() && st.clients.is_empty();
    st.tail.feed(data);
    st.scrollback.extend(data);
    let excess = st.scrollback.len().saturating_sub(SCROLLBACK);
    st.scrollback.drain(..excess);
    let clients = st.clients.clone();
    drop(st);
    // Waits while a client is behind, but never with the lock: input, new clients and
    // questions about the session must get through meanwhile.
    for (id, tx) in clients {
        if tx.send(AttachOut::Data(data.to_vec())).is_err() {
            detach(s, id);
        }
    }
    // Nobody attached yet: answer for the terminal, as tmux does (VT100 with advanced
    // video), or fish stalls for 2 s and prints a warning. Never wait on a full input
    // buffer, this thread also drains the output.
    if answer {
        let _ = (&*master).write(b"\x1b[?1;2c");
    }
}

/// Input for the session's programs. Waits for one that does not read, but not longer than the
/// session or this client lasts. False if either is over.
fn type_in(s: &Session, id: u64, mut data: &[u8]) -> bool {
    while !data.is_empty() {
        let Some(master) = s.master() else {
            return false;
        };
        match (&*master).write(data) {
            Ok(n) => data = &data[n..],
            Err(e) if retry(&e) => {
                sys::wait_writable(master.as_raw_fd(), 100);
                if !s.state().clients.iter().any(|(c, _)| *c == id) {
                    return false;
                }
            }
            Err(_) => return false,
        }
    }
    true
}

pub fn list() -> Vec<SessionInfo> {
    let mut v: Vec<SessionInfo> = sessions()
        .as_ref()
        .map(|m| m.values().map(|s| s.info()).collect())
        .unwrap_or_default();
    v.sort_by(|a, b| {
        a.created_unix_ms
            .cmp(&b.created_unix_ms)
            .then(a.name.cmp(&b.name))
    });
    v
}

/// The programs in the foreground of all sessions.
pub fn foreground() -> Vec<String> {
    list().into_iter().filter_map(|s| s.program).collect()
}

pub fn kill(name: &str, signal: i32) -> Result<(), GuestError> {
    let s = get(name)?;
    if signal == 0 {
        if s.state().exited.is_none() {
            return Err(GuestError::new(
                ErrorKind::InvalidRequest,
                format!("session {name} is still running"),
            ));
        }
        sessions().as_mut().map(|m| m.remove(name));
        return Ok(());
    }
    // The session leader's pid is also its process group id. ESRCH means the group exited
    // after the check above; the caller wanted it gone, so that is success.
    match sys::kill(-(s.pid as i32), signal) {
        Err(e) if e.raw_os_error() == Some(libc::ESRCH) => Ok(()),
        r => r.map_err(|e| GuestError::new(ErrorKind::Io, format!("kill: {e}"))),
    }
}

/// Restore hook of a clone: every process but PID 1 belongs to the VM it was cloned
/// from (stale randomness, identity and environment), so all of them go.
pub fn forget_all() {
    sessions().take();
    TOKENS.lock().unwrap_or_else(|e| e.into_inner()).clear();
    crate::exec::forget_all();
    // kill(-1) from PID 1 signals every process except PID 1 itself.
    let _ = sys::kill(-1, libc::SIGKILL);
    // Until it is gone, a process holds its folder, and the project is about to move.
    let end = std::time::Instant::now() + std::time::Duration::from_secs(5);
    loop {
        crate::reaper::reap_all();
        if !sys::has_children() || std::time::Instant::now() >= end {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(1));
    }
}

struct Token {
    token: Vec<u8>,
    session: String,
    expires_ns: u64,
}

static TOKENS: Mutex<Vec<Token>> = Mutex::new(Vec::new());

pub fn authorize(session: &str, token: Vec<u8>) {
    let now = sys::boottime_ns();
    let mut t = TOKENS.lock().unwrap_or_else(|e| e.into_inner());
    t.retain(|t| t.expires_ns > now);
    if t.len() >= 1024 {
        t.remove(0);
    }
    t.push(Token {
        token,
        session: session.into(),
        expires_ns: now + ATTACH_TOKEN_TTL_MS * 1_000_000,
    });
}

/// Single use: a matching token is removed whether or not the attach then succeeds.
fn consume(session: &str, token: &[u8]) -> bool {
    let now = sys::boottime_ns();
    let mut t = TOKENS.lock().unwrap_or_else(|e| e.into_inner());
    t.retain(|t| t.expires_ns > now);
    match t
        .iter()
        .position(|t| t.session == session && sys::ct_eq(&t.token, token))
    {
        Some(i) => {
            t.remove(i);
            true
        }
        None => false,
    }
}

/// Serves an `Attach` stream. The `StreamAck` has not been sent yet.
pub fn attach(name: &str, size: PtySize, replay: bool, token: &[u8], conn: File) {
    if !consume(name, token) {
        let e = GuestError::new(
            ErrorKind::InvalidRequest,
            "attach token missing, used or expired; ask pocketd to authorize the attach",
        );
        let _ = send(&mut &conn, &StreamAck(Err(e)));
        return;
    }
    let s = match get(name) {
        Ok(s) => s,
        Err(e) => {
            let _ = send(&mut &conn, &StreamAck(Err(e)));
            return;
        }
    };
    let id = NEXT_CLIENT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let rx = {
        let mut st = s.state();
        let backlog = if replay {
            st.scrollback.len().div_ceil(CHUNK)
        } else {
            0
        };
        let (tx, rx) = sync_channel(CLIENT_QUEUE + backlog + 1);
        if replay {
            let (a, b) = st.scrollback.as_slices();
            let all = crate::replay::without_queries(&[a, b].concat());
            for chunk in all.chunks(CHUNK) {
                let _ = tx.try_send(AttachOut::Data(chunk.to_vec()));
            }
        }
        match st.exited {
            Some(status) => {
                let _ = tx.try_send(AttachOut::Exited(status));
            }
            None => {
                if st.size != size {
                    if let Some(m) = s.master() {
                        let _ = sys::set_winsize(m.as_raw_fd(), size);
                    }
                    st.size = size;
                }
                st.clients.push((id, tx));
            }
        }
        rx
    };
    if send(&mut &conn, &StreamAck(Ok(()))).is_err() {
        detach(&s, id);
        return;
    }
    let Ok(out) = conn.try_clone() else {
        detach(&s, id);
        return;
    };
    let _ = sys::set_send_timeout(&out, STUCK);
    let Ok(writer) = std::thread::Builder::new().spawn(move || {
        for msg in rx {
            let exited = matches!(msg, AttachOut::Exited(_));
            if let Err(e) = send(&mut &out, &msg) {
                log!("session client {id} dropped: {e}");
                // It must learn of this, or it waits for ever and still types into the session.
                sys::shutdown_both(&out);
                break;
            }
            if exited {
                sys::shutdown_write(&out);
                break;
            }
        }
    }) else {
        detach(&s, id);
        return;
    };
    loop {
        match recv::<_, AttachIn>(&mut &conn) {
            Ok(Some(AttachIn::Data(d))) => {
                if !type_in(&s, id, &d) {
                    break;
                }
            }
            Ok(Some(AttachIn::Resize(sz))) => {
                s.resize(sz);
            }
            Ok(None) => break,
            Err(e) => {
                log!("session {name}: bad frame from host: {e}");
                break;
            }
        }
    }
    detach(&s, id);
    sys::shutdown_write(&conn);
    let _ = writer.join();
}

fn detach(s: &Session, id: u64) {
    s.state().clients.retain(|(c, _)| *c != id);
}
