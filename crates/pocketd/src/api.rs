//! `api.sock`: the JSON API for programs (CONTRACTS.md §2b). A VM made here ends with the
//! connection that made it or with its program, whichever is first, unless it is to be kept.

use std::collections::HashMap;
use std::os::fd::AsRawFd;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use pocket_proto::api::{self, API_VERSION, Create, MAX_LINE, Op, Request};
use pocket_proto::frame::encode;
use pocket_proto::guest::{ExecIn, ExecOut, ExitStatus, HostReq, MAX_CHUNK, Reply};
use pocket_proto::rpc::{
    self, ErrorCode, NewPocket, PocketInfo, PocketKind, PocketState, RpcError,
};
use pocket_store::PocketRecord;
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::unix::OwnedReadHalf;
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::{mpsc, oneshot, watch};

use crate::daemon::{Daemon, Live, R, answered, err, guest_err};
use crate::guest::ExecReq;
use crate::lease::Lease;

/// Requests of one connection at the same time.
const MAX_AT_ONCE: usize = 256;
const MAX_INPUTS: usize = 64;

struct Input {
    data: Vec<u8>,
    end: bool,
    taken: oneshot::Sender<()>,
}

#[derive(Clone)]
struct Running {
    live: Arc<Live>,
    exec_id: u64,
    input: mpsc::Sender<Input>,
}

struct Conn {
    d: Arc<Daemon>,
    lease: Lease,
    out: mpsc::Sender<Vec<u8>>,
    running: Mutex<HashMap<u64, Running>>,
    /// The client is gone.
    gone: watch::Receiver<bool>,
}

pub async fn serve(d: Arc<Daemon>, l: UnixListener) {
    loop {
        if let Some(s) = crate::rpc::accept(&l).await {
            let d = d.clone();
            tokio::spawn(connection(d, s));
        }
    }
}

async fn connection(d: Arc<Daemon>, s: UnixStream) {
    let lease = Lease::of(&s);
    let (r, mut w) = s.into_split();
    let (out, mut rx) = mpsc::channel::<Vec<u8>>(32);
    let writer = tokio::spawn(async move {
        while let Some(b) = rx.recv().await {
            if w.write_all(&b).await.is_err() {
                break;
            }
        }
    });
    let (left, gone) = watch::channel(false);
    let c = Arc::new(Conn {
        d: d.clone(),
        lease: lease.clone(),
        out,
        running: Default::default(),
        gone,
    });
    if let Err(e) = requests(&c, BufReader::new(r)).await {
        tracing::debug!("API connection: {e}");
    }
    let _ = left.send(true);
    lease.end(&d);
    drop(c);
    // Ends when the last request has; what they still say goes nowhere.
    let _ = tokio::time::timeout(Duration::from_secs(1), writer).await;
}

/// Until the client closes the connection or says something that is no request.
async fn requests(c: &Arc<Conn>, mut r: BufReader<OwnedReadHalf>) -> std::io::Result<()> {
    let active = Arc::new(tokio::sync::Semaphore::new(MAX_AT_ONCE));
    let mut line = vec![];
    loop {
        line.clear();
        let most = MAX_LINE as u64 + 1;
        (&mut r).take(most).read_until(b'\n', &mut line).await?;
        if line.pop() != Some(b'\n') {
            if line.len() >= MAX_LINE {
                let e = err(ErrorCode::BadRequest, "the request is too long");
                c.say(api::failure(0, &e)).await;
            }
            return Ok(());
        }
        if line.trim_ascii().is_empty() {
            continue;
        }
        let Request { id, op } = match api::parse(&line) {
            Ok(r) => r,
            Err(b) => {
                c.finish(b.id, Err(err(ErrorCode::BadRequest, b.why))).await;
                if b.lost {
                    discard(&mut r).await;
                    return Ok(());
                }
                continue;
            }
        };
        // File contents share the connection, so nothing else can use it meanwhile.
        if matches!(op, Op::Write { .. } | Op::Read { .. }) {
            if active.available_permits() < MAX_AT_ONCE {
                let e = err(
                    ErrorCode::BadRequest,
                    "file contents need a connection where nothing else runs",
                );
                c.finish(id, Err(e)).await;
                discard(&mut r).await;
                return Ok(());
            }
            let result = match op {
                Op::Write { vm, path } => write(c, &vm, &path, &mut r).await?,
                Op::Read { vm, path } => read(c, &vm, &path, &r).await,
                _ => unreachable!(),
            };
            c.finish(id, result).await;
            continue;
        }
        let Ok(permit) = active.clone().try_acquire_owned() else {
            let e = err(ErrorCode::BadRequest, "too many requests at once");
            c.finish(id, Err(e)).await;
            continue;
        };
        let c = c.clone();
        tokio::spawn(async move {
            let c2 = c.clone();
            let result = answered(async move { handle(&c2, id, op).await }).await;
            drop(permit);
            c.finish(id, result).await;
        });
    }
}

/// Until nothing more comes: a client whose writing fails may not read why.
async fn discard(r: &mut BufReader<OwnedReadHalf>) {
    let mut buf = vec![0; 64 << 10];
    while let Ok(Ok(1..)) = tokio::time::timeout(Duration::from_secs(1), r.read(&mut buf)).await {}
}

/// Messages can quote a VM, and programs print them.
fn printable(e: RpcError) -> RpcError {
    let safe = |s: String| pocket_git::files::printable_text(s.as_bytes());
    RpcError {
        message: safe(e.message),
        hint: e.hint.map(safe),
        ..e
    }
}

impl Conn {
    /// Waits while the client does not read.
    async fn say(&self, b: Vec<u8>) -> bool {
        self.out.send(b).await.is_ok()
    }

    async fn finish(&self, id: u64, result: R<Value>) {
        let b = match result {
            Ok(v) => api::answer(id, v),
            Err(e) => api::failure(id, &printable(e)),
        };
        self.say(b).await;
    }

    /// By its whole name or its id: the beginning of a name could mean another VM.
    fn vm(&self, vm: &str) -> R<PocketRecord> {
        self.d.find_exact(vm).map_err(|e| match e.code {
            ErrorCode::NotFound => err(
                ErrorCode::NotFound,
                "there is no such VM; it was deleted, or its time was up",
            ),
            _ => e,
        })
    }

    async fn live(&self, vm: &str) -> R<Arc<Live>> {
        let id = self.vm(vm)?.info.id;
        self.d.wake(&id).await?;
        self.d.running(&self.vm(&id)?)
    }
}

async fn handle(c: &Arc<Conn>, id: u64, op: Op) -> R<Value> {
    let d = &c.d;
    Ok(match op {
        Op::Hello { version } if version == API_VERSION => {
            json!({ "version": API_VERSION, "pocketd": env!("CARGO_PKG_VERSION") })
        }
        Op::Hello { version } => {
            return Err(err(
                ErrorCode::VersionMismatch,
                format!("the program speaks API version {version}, pocketd speaks {API_VERSION}"),
            )
            .hint(
                "update pocket and the `pocketvm` package to the same version, then run \
                 `pocket daemon restart`",
            ));
        }
        Op::Create { options } => create(c, id, *options).await?,
        Op::Connect { vm } => {
            let rec = d.find_exact(&vm)?;
            let owner = Daemon::meta(&rec).owner;
            if rec.info.kind.is_leased() && owner != c.lease.owner() {
                return Err(err(
                    ErrorCode::InvalidState,
                    format!("{vm} belongs to another program and ends with it"),
                )
                .hint("make it with keep=True to use it from several programs"));
            }
            let id = rec.info.id;
            // Stopped, or not started again after the computer was.
            if matches!(
                rec.info.state,
                PocketState::Stopped | PocketState::Broken { .. }
            ) {
                d.start_in(&id, None).await?;
            }
            let live = c.live(&id).await?;
            describe(&d.info(c.vm(&id)?), &live)
        }
        Op::Run {
            vm,
            command,
            cwd,
            env,
            root,
            stdin,
            keep_running,
        } => {
            let live = c.live(&vm).await?;
            let cwd = cwd.map(|p| crate::files::guest_path(&live.dir, &p));
            let env = env.into_iter().collect();
            let argv = api::argv(command);
            let cwd = cwd.transpose()?;
            let (exec_id, ..) = d.exec(&live.id, argv, env, cwd, None, None, root).await?;
            run(c, id, live, exec_id, stdin, keep_running).await?
        }
        Op::Input { to, data, end } => {
            let data = STANDARD
                .decode(data)
                .map_err(|e| err(ErrorCode::BadRequest, format!("`data` is not base64: {e}")))?;
            let (taken, wait) = oneshot::channel();
            let msg = Input { data, end, taken };
            running(c, to)?
                .input
                .try_send(msg)
                .map_err(|_| err(ErrorCode::BadRequest, "wait until earlier input is taken"))?;
            wait.await.map_err(|_| ended(to))?;
            json!({})
        }
        Op::Signal { to, signal } => {
            let r = running(c, to)?;
            let exec_id = r.exec_id;
            // It may have ended just now.
            let _ = r
                .live
                .guest
                .request(HostReq::ExecSignal { exec_id, signal })
                .await;
            json!({})
        }
        Op::Upload { vm, from, to } => {
            let id = &c.live(&vm).await?.id;
            crate::files::copy_in(d, id, from.as_ref(), &to).await?;
            json!({})
        }
        Op::Download { vm, from, to } => {
            let id = &c.live(&vm).await?.id;
            let said = crate::files::copy_out(d, id, &from, to.as_ref()).await?;
            json!({ "message": pocket_git::files::printable_text(said.as_bytes()) })
        }
        Op::Port {
            vm,
            port,
            host,
            wait_ms,
        } => {
            let live = c.live(&vm).await?;
            let mut gone = c.gone.clone();
            tokio::select! {
                r = listens(&live, port, wait_ms) => r?,
                _ = gone.wait_for(|g| *g) => return Err(left()),
            }
            let p = d.forward_port(&live, port, host, None, false).await?;
            json!({ "host": "127.0.0.1", "port": p.host })
        }
        Op::Save { vm, name } => {
            let id = &c.live(&vm).await?.id;
            crate::templates::save(d, id, &name).await?;
            json!({})
        }
        Op::Remove { vm } => {
            d.remove(&c.vm(&vm)?.info.id).await?;
            json!({})
        }
        Op::Write { .. } | Op::Read { .. } => unreachable!("handled by the caller"),
    })
}

fn describe(p: &PocketInfo, live: &Live) -> Value {
    json!({
        "vm": p.name,
        "id": p.id,
        "keep": p.kind.is_kept(),
        "cpus": p.vcpus,
        "memory_mib": p.memory_mib,
        "dir": live.dir,
        "user": live.user.as_deref().unwrap_or("root"),
    })
}

async fn create(c: &Conn, id: u64, o: Create) -> R<Value> {
    let d = &c.d;
    let size = |name: &str, s: &Option<String>| -> R<Option<u64>> {
        let Some(s) = s else { return Ok(None) };
        let bad = || {
            let why = format!("{name}: {s:?} is not a size");
            err(ErrorCode::BadRequest, why).hint("use e.g. \"4G\" or \"512M\"")
        };
        rpc::parse_size_mib(s).map(Some).ok_or_else(bad)
    };
    let (memory, disk) = (size("memory", &o.memory)?, size("disk", &o.disk)?);
    let saved = match &o.image {
        Some(i) => crate::templates::is_saved(d, i)?,
        None => false,
    };
    if saved && (o.cpus.is_some() || memory.is_some() || disk.is_some()) {
        return Err(err(
            ErrorCode::BadRequest,
            "a copy of a saved VM has the size of that VM",
        )
        .hint("leave out cpus, memory and disk, or save a VM of the size you want"));
    }
    let req = NewPocket {
        kind: if o.keep {
            PocketKind::Named
        } else {
            PocketKind::Sdk
        },
        name: o.name,
        preset: o
            .image
            .as_ref()
            .filter(|_| !saved)
            .map(|i| format!("image:{i}")),
        template: o.image.clone().filter(|_| saved),
        repo: None,
        cpus: o.cpus,
        memory_mib: memory.map(|m| m.min(u32::MAX.into()) as u32),
        disk_mib: disk,
        net_profile: o.net,
        allow: o.allow,
        deny: o.deny,
        command: None,
        term: None,
        secrets: Some(o.secrets),
        copy_secrets: vec![],
        sync_config: false,
        ssh_agent: false,
        // Ports open on the host when the program asks for them.
        auto_forward: false,
        forward: vec![],
        env: o.env.into_iter().collect(),
        git_protected: vec![],
        git_allow_push: vec![],
        setup: None,
        share: vec![],
        idle_pause_ms: None,
        idle_hibernate_ms: None,
        net_mode: None,
        terminfo: None,
        large: false,
        include: vec![],
        logins: Some(o.logins),
        start_in: None,
    };
    let out = c.out.clone();
    let progress = move |stage: &str| {
        let text = pocket_git::files::printable_text(stage.as_bytes());
        // Not worth waiting for a client that does not read.
        let _ = out.try_send(api::event(id, "progress", &text));
    };
    let owner = (!o.keep).then(|| c.lease.owner()).flatten();
    let made = d.new_pocket_or(req, owner, false, &progress).await;
    let p = made.map_err(|e| {
        let name = o.image.as_deref().unwrap_or_default();
        if e.hint.is_none() && crate::daemon::valid_pocket_name(name) && !saved {
            return e.hint(format!("there is no saved VM named {name} either"));
        }
        e
    })?;
    if !o.keep {
        c.lease.add(d, &p);
    }
    let ready = async {
        if let Some(ms) = o.timeout_ms {
            crate::lease::end_after(d, &p.id, ms)?;
        }
        c.live(&p.id).await
    };
    match ready.await {
        Ok(live) => Ok(describe(&p, &live)),
        Err(e) => {
            // The program never learns of it, so it could not delete it.
            if let Err(e) = d.remove(&p.id).await {
                tracing::warn!("{}: remove what is left of it: {}", p.name, e.message);
            }
            Err(e)
        }
    }
}

fn left() -> RpcError {
    err(ErrorCode::InvalidState, "the program is gone")
}

/// Ends when the client has closed the connection. For requests during which nobody reads from
/// it, and which may wait for something in the VM for ever.
async fn hung_up(r: &BufReader<OwnedReadHalf>) {
    let s: &UnixStream = r.get_ref().as_ref();
    loop {
        let mut p = libc::pollfd {
            fd: s.as_raw_fd(),
            events: libc::POLLRDHUP,
            revents: 0,
        };
        // SAFETY: `p` is one valid pollfd, and `s` keeps its descriptor open.
        if unsafe { libc::poll(&mut p, 1, 0) } != 0 {
            return;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
}

fn ended(id: u64) -> RpcError {
    let why = format!("the command of request {id} has ended or never began");
    err(ErrorCode::NotFound, why)
}

fn running(c: &Conn, id: u64) -> R<Running> {
    let all = c.running.lock().unwrap();
    all.get(&id).cloned().ok_or_else(|| ended(id))
}

/// Streams a command that was started. It is killed when the client leaves, unless it is to
/// go on.
async fn run(
    c: &Conn,
    id: u64,
    live: Arc<Live>,
    exec_id: u64,
    stdin: bool,
    keep_running: bool,
) -> R<Value> {
    let mut s = live.guest.exec_io(exec_id).await.map_err(guest_err)?;
    let (mut from, mut to) = s.split();
    let mut frames = vec![];
    if keep_running {
        frames.push(ExecIn::KeepRunning);
    }
    if !stdin {
        frames.push(ExecIn::CloseStdin);
    }
    for f in frames {
        send(&mut to, &f).await?;
    }
    let (input, mut inputs) = mpsc::channel::<Input>(MAX_INPUTS);
    let it = Running {
        live: live.clone(),
        exec_id,
        input,
    };
    c.running.lock().unwrap().insert(id, it);
    c.say(api::event(id, "started", "")).await;

    let output = async {
        while let Some(m) = crate::guest::read_exec_out(&mut from)
            .await
            .map_err(guest_err)?
        {
            let (name, data) = match m {
                ExecOut::Stdout(b) => ("stdout", b),
                ExecOut::Stderr(b) => ("stderr", b),
                ExecOut::Exited(ExitStatus::Code(n)) => return Ok(json!({ "exit_code": n })),
                // As Python's subprocess has it.
                ExecOut::Exited(ExitStatus::Signal(n)) => return Ok(json!({ "exit_code": -n })),
            };
            c.say(api::event(id, name, &STANDARD.encode(data))).await;
        }
        Err(err(
            ErrorCode::Guest,
            format!("{} ended while the command ran", live.name),
        ))
    };
    let feed = async {
        while let Some(m) = inputs.recv().await {
            for part in m.data.chunks(MAX_CHUNK) {
                send(&mut to, &ExecIn::Stdin(part.to_vec())).await?;
            }
            if m.end {
                send(&mut to, &ExecIn::CloseStdin).await?;
            }
            let _ = m.taken.send(());
        }
        std::future::pending::<R<()>>().await
    };
    let mut gone = c.gone.clone();
    let closed = async { gone.wait_for(|g| *g).await.is_ok() };
    let result = tokio::select! {
        r = output => r,
        // The command may have ended; its output says so.
        Err(e) = feed => Err(e),
        _ = closed => {
            if !keep_running {
                let signal = libc::SIGKILL;
                let _ = live.guest.request(HostReq::ExecSignal { exec_id, signal }).await;
            }
            Err(left())
        }
    };
    c.running.lock().unwrap().remove(&id);
    result
}

async fn send(to: &mut (impl AsyncWriteExt + Unpin), m: &ExecIn) -> R<()> {
    let b = encode(m).map_err(|e| err(ErrorCode::Internal, e.to_string()))?;
    to.write_all(&b)
        .await
        .map_err(|e| err(ErrorCode::Guest, format!("send to the VM: {e}")))
}

async fn listens(live: &Live, port: u16, wait_ms: u64) -> R<()> {
    let started = Instant::now();
    loop {
        let ask = live.guest.request(HostReq::Listens { port });
        if ask.await.map_err(guest_err)? == Reply::Yes(true) {
            return Ok(());
        }
        if wait_ms == 0 {
            // The port is wanted now, whether or not something answers there yet.
            return Ok(());
        }
        if started.elapsed() >= Duration::from_millis(wait_ms) {
            return Err(err(
                ErrorCode::NotFound,
                format!("nothing listens on port {port} in {}", live.name),
            )
            .hint("look at what the server printed; wait=0 opens the port at once"));
        }
        tokio::time::sleep(Duration::from_millis(30)).await;
    }
}

/// `sh -c SCRIPT sh PATH` as the VM's user, its input open.
async fn on_file(live: &Live, script: &str, path: &str) -> R<OnFile> {
    let path = crate::files::guest_path(&live.dir, path)?;
    let req = ExecReq {
        argv: &["/bin/sh", "-c", script, "sh", &path],
        env: vec![("LC_ALL".into(), "C".into())],
        cwd: "/",
        user: live.user.as_deref(),
        stdin: None,
    };
    let (s, exec_id) = live.guest.exec_stream_open(req).await.map_err(guest_err)?;
    Ok(OnFile { s, exec_id })
}

struct OnFile {
    s: UnixStream,
    exec_id: u64,
}

impl OnFile {
    async fn kill(&self, live: &Live) {
        let (exec_id, signal) = (self.exec_id, libc::SIGKILL);
        let _ = live
            .guest
            .request(HostReq::ExecSignal { exec_id, signal })
            .await;
    }
}

fn outcome(status: Option<ExitStatus>, stderr: &[u8]) -> R<Value> {
    if status == Some(ExitStatus::Code(0)) {
        return Ok(json!({}));
    }
    let text = String::from_utf8_lossy(stderr).trim().to_string();
    let code = if text.contains("No such file") {
        ErrorCode::NotFound
    } else {
        ErrorCode::BadRequest
    };
    let text = if text.is_empty() {
        "the VM ended meanwhile".into()
    } else {
        text
    };
    Err(err(code, text))
}

/// The outer error is the connection's. The contents are read to their end even if the VM does
/// not want them, so that the client gets to hear why.
async fn write(
    c: &Conn,
    vm: &str,
    path: &str,
    r: &mut BufReader<OwnedReadHalf>,
) -> std::io::Result<R<Value>> {
    const SCRIPT: &str = "mkdir -p -- \"$(dirname -- \"$1\")\" && cat > \"$1\"";
    let opened = async {
        let live = c.live(vm).await?;
        let busy = c.d.activity(&live.id).begin();
        Ok((on_file(&live, SCRIPT, path).await?, live, busy))
    };
    let mut file = opened.await;
    let done = fill(&mut file, r).await;
    match file {
        Err(e) => done.map(|()| Err(e)),
        Ok((f, live, _busy)) if done.is_err() => {
            f.kill(&live).await;
            done.map(|()| Err(left()))
        }
        Ok((mut f, live, _busy)) => {
            let end = async {
                send(&mut f.s, &ExecIn::CloseStdin).await?;
                finished(&mut f.s, None).await
            };
            let result = tokio::select! {
                r = end => Some(r),
                _ = hung_up(r) => None,
            };
            if result.is_none() {
                f.kill(&live).await;
            }
            Ok(result.unwrap_or_else(|| Err(left())))
        }
    }
}

/// Passes the pieces from the client on.
async fn fill<T>(
    file: &mut R<(OnFile, Arc<Live>, T)>,
    r: &mut BufReader<OwnedReadHalf>,
) -> std::io::Result<()> {
    let mut buf = vec![];
    loop {
        let mut head = [0u8; 4];
        r.read_exact(&mut head).await?;
        let Some(len) = api::piece_len(head) else {
            return Err(std::io::Error::other("a piece of a file is too long"));
        };
        if len == 0 {
            return Ok(());
        }
        buf.resize(len, 0);
        r.read_exact(&mut buf).await?;
        let Ok((f, ..)) = file else { continue };
        for part in buf.chunks(MAX_CHUNK) {
            let part = ExecIn::Stdin(part.to_vec());
            let sent = tokio::select! {
                s = send(&mut f.s, &part) => s,
                _ = hung_up(r) => return Err(std::io::ErrorKind::BrokenPipe.into()),
            };
            if let Err(e) = sent {
                *file = Err(e);
                break;
            }
        }
    }
}

/// Until the command has ended. What it prints goes to `out`.
async fn finished(s: &mut UnixStream, out: Option<&Conn>) -> R<Value> {
    let mut stderr = vec![];
    while let Some(m) = crate::guest::read_exec_out(s).await.map_err(guest_err)? {
        match m {
            ExecOut::Stdout(b) if !b.is_empty() => {
                if let Some(c) = out
                    && !c.say(api::piece(&b)).await
                {
                    return Err(left());
                }
            }
            ExecOut::Stderr(b) if stderr.len() < 8192 => stderr.extend(b),
            ExecOut::Exited(st) => return outcome(Some(st), &stderr),
            _ => {}
        }
    }
    outcome(None, &stderr)
}

async fn read(c: &Conn, vm: &str, path: &str, r: &BufReader<OwnedReadHalf>) -> R<Value> {
    let result = async {
        let live = c.live(vm).await?;
        let _busy = c.d.activity(&live.id).begin();
        let mut f = on_file(&live, "exec cat -- \"$1\"", path).await?;
        let contents = async {
            send(&mut f.s, &ExecIn::CloseStdin).await?;
            finished(&mut f.s, Some(c)).await
        };
        let result = tokio::select! {
            r = contents => Some(r),
            _ = hung_up(r) => None,
        };
        if result.is_none() {
            f.kill(&live).await;
        }
        result.unwrap_or_else(|| Err(left()))
    }
    .await;
    c.say(api::piece(&[])).await;
    result
}
