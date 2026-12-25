//! `api.sock`: the JSON API for programs (CONTRACTS.md §2b). A VM made here ends with the
//! connection that made it or with its program, whichever is first, unless it is to be kept.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use pocket_proto::api::{self, API_VERSION, Create, MAX_LINE, Op, Request};
use pocket_proto::frame::encode;
use pocket_proto::guest::{ExecIn, ExecOut, ExitStatus, HostReq, MAX_CHUNK, Reply};
use pocket_proto::rpc::{self, ErrorCode, NewPocket, PocketInfo, PocketKind, RpcError};
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::unix::OwnedReadHalf;
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::{mpsc, oneshot, watch};

use crate::daemon::{Daemon, Live, R, err, guest_err};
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
                return Ok(());
            }
            let result = match op {
                Op::Write { vm, path } => write(c, &vm, &path, &mut r).await?,
                Op::Read { vm, path } => read(c, &vm, &path).await,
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
            let result = handle(&c, id, op).await;
            drop(permit);
            c.finish(id, result).await;
        });
    }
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

    async fn live(&self, vm: &str) -> R<Arc<Live>> {
        self.d.wake(vm).await?;
        self.d.running(&self.d.find(vm)?)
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
                 `pocket daemon stop`",
            ));
        }
        Op::Create { options } => create(c, id, *options).await?,
        Op::Connect { vm } => {
            let rec = d.find(&vm)?;
            let owner = Daemon::meta(&rec).owner;
            if rec.info.kind.is_leased() && owner != c.lease.owner() {
                return Err(err(
                    ErrorCode::InvalidState,
                    format!("{vm} belongs to another program and ends with it"),
                )
                .hint("make it with keep=True to use it from several programs"));
            }
            let live = c.live(&vm).await?;
            describe(&d.info(d.find(&vm)?), &live)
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
            let (exec_id, _) = d.exec(&vm, argv, env, cwd, None, None, root).await?;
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
            c.live(&vm).await?;
            crate::files::copy_in(d, &vm, from.as_ref(), &to).await?;
            json!({})
        }
        Op::Download { vm, from, to } => {
            c.live(&vm).await?;
            let said = crate::files::copy_out(d, &vm, &from, to.as_ref()).await?;
            json!({ "message": pocket_git::files::printable_text(said.as_bytes()) })
        }
        Op::Port {
            vm,
            port,
            host,
            wait_ms,
        } => {
            let live = c.live(&vm).await?;
            listens(&live, port, wait_ms).await?;
            let p = d.forward_port(&live, port, host, None, false).await?;
            json!({ "host": "127.0.0.1", "port": p.host })
        }
        Op::Save { vm, name } => {
            c.live(&vm).await?;
            crate::templates::save(d, &vm, &name).await?;
            json!({})
        }
        Op::Remove { vm } => {
            d.remove(&vm).await?;
            json!({})
        }
        Op::Write { .. } | Op::Read { .. } => unreachable!("handled by the caller"),
    })
}

fn describe(p: &PocketInfo, live: &Live) -> Value {
    json!({
        "vm": p.name,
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
    let p = d.new_pocket(req, owner, &progress).await.map_err(|e| {
        let name = o.image.as_deref().unwrap_or_default();
        if e.hint.is_none() && crate::daemon::valid_pocket_name(name) && !saved {
            return e.hint(format!("there is no saved VM named {name} either"));
        }
        e
    })?;
    if !o.keep {
        c.lease.add(d, &p);
    }
    if let Some(ms) = o.timeout_ms {
        crate::lease::end_after(d, &p.id, ms)?;
    }
    let live = c.live(&p.name).await?;
    Ok(describe(&p, &live))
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
    let left = async { gone.wait_for(|g| *g).await.is_ok() };
    let result = tokio::select! {
        r = output => r,
        // The command may have ended; its output says so.
        Err(e) = feed => Err(e),
        _ = left => {
            if !keep_running {
                let signal = libc::SIGKILL;
                let _ = live.guest.request(HostReq::ExecSignal { exec_id, signal }).await;
            }
            Err(err(ErrorCode::InvalidState, "the program is gone"))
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
async fn on_file(live: &Live, script: &str, path: &str) -> R<UnixStream> {
    let path = crate::files::guest_path(&live.dir, path)?;
    let req = ExecReq {
        argv: &["/bin/sh", "-c", script, "sh", &path],
        env: vec![("LC_ALL".into(), "C".into())],
        cwd: "/",
        user: live.user.as_deref(),
        stdin: None,
    };
    live.guest.exec_stream_open(req).await.map_err(guest_err)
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
        Ok((on_file(&live, SCRIPT, path).await?, busy))
    };
    let mut file = opened.await;
    let mut buf = vec![];
    loop {
        let mut head = [0u8; 4];
        r.read_exact(&mut head).await?;
        let Some(len) = api::piece_len(head) else {
            return Err(std::io::Error::other("a piece of a file is too long"));
        };
        if len == 0 {
            break;
        }
        buf.resize(len, 0);
        r.read_exact(&mut buf).await?;
        let Ok((s, _)) = &mut file else { continue };
        for part in buf.chunks(MAX_CHUNK) {
            if let Err(e) = send(s, &ExecIn::Stdin(part.to_vec())).await {
                file = Err(e);
                break;
            }
        }
    }
    let (mut s, _busy) = match file {
        Ok(f) => f,
        Err(e) => return Ok(Err(e)),
    };
    Ok(async {
        send(&mut s, &ExecIn::CloseStdin).await?;
        let mut stderr = vec![];
        while let Some(m) = crate::guest::read_exec_out(&mut s)
            .await
            .map_err(guest_err)?
        {
            match m {
                ExecOut::Stderr(b) if stderr.len() < 8192 => stderr.extend(b),
                ExecOut::Exited(st) => return outcome(Some(st), &stderr),
                _ => {}
            }
        }
        outcome(None, &stderr)
    }
    .await)
}

async fn read(c: &Conn, vm: &str, path: &str) -> R<Value> {
    let result = async {
        let live = c.live(vm).await?;
        let _busy = c.d.activity(&live.id).begin();
        let mut s = on_file(&live, "exec cat -- \"$1\"", path).await?;
        send(&mut s, &ExecIn::CloseStdin).await?;
        let mut stderr = vec![];
        while let Some(m) = crate::guest::read_exec_out(&mut s)
            .await
            .map_err(guest_err)?
        {
            match m {
                ExecOut::Stdout(b) if !b.is_empty() => {
                    if !c.say(api::piece(&b)).await {
                        return Err(err(ErrorCode::InvalidState, "the program is gone"));
                    }
                }
                ExecOut::Stderr(b) if stderr.len() < 8192 => stderr.extend(b),
                ExecOut::Exited(st) => return outcome(Some(st), &stderr),
                _ => {}
            }
        }
        outcome(None, &stderr)
    }
    .await;
    c.say(api::piece(&[])).await;
    result
}
