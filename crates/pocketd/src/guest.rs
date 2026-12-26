//! Async client for a pocket's `pocket-init` control connection. Every guest frame goes
//! through `pocket_proto::frame::decode` (size limit, no trailing bytes, validation).

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Weak};
use std::time::{Duration, Instant};

use pocket_proto::frame::{MAX_FRAME, Validate, decode, encode};
use pocket_proto::guest::{
    CONTROL_PORT, GuestError, GuestEvent, GuestMsg, HostMsg, HostReq, PROTO_VERSION, Reply, answers,
};
use pocket_vmm::vsock;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixStream;
use tokio::net::unix::{OwnedReadHalf, OwnedWriteHalf};
use tokio::sync::{Mutex, mpsc, oneshot};

use crate::limits::Seldom;

#[derive(Debug, thiserror::Error)]
pub enum GuestConnError {
    #[error("guest connection: {0}")]
    Io(#[from] std::io::Error),
    #[error("guest protocol: {0}")]
    Proto(#[from] pocket_proto::ProtoError),
    #[error("it was started by another version of pocket (protocol {0}, now {PROTO_VERSION})")]
    Version(u32),
    #[error("guest sent {0} before Hello/Ready")]
    Handshake(String),
    #[error("guest connection closed")]
    Closed,
    #[error("guest did not answer within {0:?}")]
    Timeout(Duration),
    #[error("{0}")]
    Guest(GuestError),
}

type Pending = std::sync::Mutex<HashMap<u64, oneshot::Sender<Result<Reply, GuestConnError>>>>;

pub struct GuestConn {
    /// `None` once the connection has ended. Held while a new one is made, so that requests wait
    /// for it.
    writer: Mutex<Option<OwnedWriteHalf>>,
    pending: Pending,
    next_id: AtomicU64,
    /// The VM was told to shut down.
    ending: AtomicBool,
    pub vsock_uds: PathBuf,
    pub init_version: String,
    pub boot_ns: u64,
}

pub async fn read_msg(r: &mut OwnedReadHalf) -> Result<Option<GuestMsg>, GuestConnError> {
    let payload = read_payload(r).await?;
    Ok(payload.map(|p| decode(&p)).transpose()?)
}

/// One intact frame, whatever it holds.
async fn read_payload(
    r: &mut (impl AsyncReadExt + Unpin),
) -> Result<Option<Vec<u8>>, GuestConnError> {
    let mut len = [0u8; 4];
    match r.read_exact(&mut len).await {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e.into()),
    }
    let len = u32::from_be_bytes(len) as usize;
    if len > MAX_FRAME {
        return Err(pocket_proto::ProtoError::FrameTooLarge {
            len,
            max: MAX_FRAME,
        }
        .into());
    }
    let mut buf = vec![0u8; len];
    r.read_exact(&mut buf).await?;
    Ok(Some(buf))
}

/// Debug builds are a pocketd of another version while the file in `POCKETD_TEST_OTHER_PROTO`
/// exists, or for one VM if it says `once`.
fn version() -> u32 {
    let other = || {
        let f = std::env::var_os("POCKETD_TEST_OTHER_PROTO")?;
        let text = std::fs::read_to_string(&f).ok()?;
        (text != "once" || std::fs::remove_file(&f).is_ok()).then_some(())
    };
    match cfg!(debug_assertions) && other().is_some() {
        true => PROTO_VERSION + 1,
        false => PROTO_VERSION,
    }
}

/// Containers may take 5 s to end, then other programs 3 s, and killed ones a few more. Cut off
/// earlier, the VM's disk would not be written to its end.
pub const SHUTDOWN_LIMIT: Duration = Duration::from_secs(18);

/// Only in protocol 9 was `Shutdown` number 11.
fn ask_to_shut_down(mut frame: Vec<u8>, proto_version: u32) -> Vec<u8> {
    // Length (4 bytes), `Request`, its id, the number of the request.
    if proto_version == 9 && frame.get(6) == Some(&10) {
        frame[6] = 11;
    }
    frame
}

async fn handshake(
    s: UnixStream,
) -> Result<(OwnedReadHalf, OwnedWriteHalf, String, u64), GuestConnError> {
    let (mut r, mut w) = s.into_split();
    let hs = async {
        let init_version = match read_msg(&mut r).await? {
            Some(GuestMsg::Hello {
                proto_version,
                init_version,
            }) if proto_version == version() => init_version,
            Some(GuestMsg::Hello { proto_version, .. }) => {
                return Err(GuestConnError::Version(proto_version));
            }
            other => return Err(GuestConnError::Handshake(format!("{other:?}"))),
        };
        match read_msg(&mut r).await? {
            Some(GuestMsg::Ready {
                boot_ns_since_kernel_start,
                ..
            }) => Ok((init_version, boot_ns_since_kernel_start)),
            other => Err(GuestConnError::Handshake(format!("{other:?}"))),
        }
    };
    let (init_version, boot_ns) = tokio::time::timeout(Duration::from_secs(10), hs)
        .await
        .map_err(|_| GuestConnError::Timeout(Duration::from_secs(10)))??;
    let hello = HostMsg::Hello {
        proto_version: PROTO_VERSION,
    };
    w.write_all(&encode(&hello)?).await?;
    Ok((r, w, init_version, boot_ns))
}

/// Hands out what the guest says until its connection, or `guest`, is gone for good.
async fn listen(guest: Weak<GuestConn>, mut r: OwnedReadHalf, events: mpsc::Sender<GuestEvent>) {
    /// One that ends sooner is made anew with a pause: a VM may break it for ever.
    const SETTLED: Duration = Duration::from_secs(10);
    let [skipped, broken, lost] = [(); 3].map(|()| Seldom::default());
    let mut since = Instant::now();
    // Replies share this stream with events. Never stall a reply behind a full queue.
    // Port transitions can be coalesced by port number, including during startup.
    let mut ports = std::collections::BTreeMap::<u16, GuestEvent>::new();
    loop {
        let end = loop {
            let read = read_payload(&mut r);
            tokio::pin!(read);
            let frame = loop {
                tokio::select! {
                    biased;
                    slot=events.reserve(),if !ports.is_empty()=>{
                       match slot{
                         Ok(slot)=>slot.send(ports.pop_first().unwrap().1),
                         Err(_)=>ports.clear(),
                       }
                    }
                    frame=&mut read=>break frame,
                }
            };
            let payload = match frame {
                Ok(Some(p)) => p,
                Ok(None) => break None,
                Err(e) => break Some(e),
            };
            let Some(g) = guest.upgrade() else { return };
            match decode(&payload) {
                Ok(GuestMsg::Reply { id, result }) => {
                    g.answer(id, result.map_err(GuestConnError::Guest));
                }
                Ok(GuestMsg::Event(e)) => match e {
                    GuestEvent::PortOpened { port, .. } | GuestEvent::PortClosed { port, .. } => {
                        ports.insert(port, e);
                    }
                    _ => {
                        let _ = events.try_send(e);
                    }
                },
                other => {
                    if let Some(n) = skipped.now() {
                        let what = match &other {
                            Ok(m) => format!("unexpected {m:?}"),
                            Err(e) => e.to_string(),
                        };
                        tracing::warn!("guest control connection: skipped {n} messages: {what}");
                    }
                    if let (Err(e), Some(id)) = (other, answers(&payload)) {
                        g.answer(id, Err(e.into()));
                    }
                }
            }
        };
        if let Some(e) = end
            && let Some(n) = broken.now()
        {
            tracing::warn!("guest control connection: broken {n} times: {e}");
        }
        let Some(g) = guest.upgrade() else { return };
        let mut writer = g.writer.lock().await;
        *writer = None;
        // Whoever waits for an answer learns that there will be none.
        g.pending.lock().unwrap().clear();
        drop(r);
        if since.elapsed() < SETTLED {
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
        let Some((r2, w)) = g.again(&events).await else {
            return;
        };
        (r, since) = (r2, Instant::now());
        *writer = Some(w);
        if let Some(n) = lost.now() {
            tracing::warn!("guest control connection: lost {n} times, and there again");
        }
    }
}

impl GuestConn {
    /// Connects (retrying until `timeout`), does the Hello/Ready handshake and starts the
    /// reader task. Guest events go to `events`; the channel closes when the guest does.
    pub async fn connect(
        vsock_uds: &Path,
        timeout: Duration,
        events: mpsc::Sender<GuestEvent>,
    ) -> Result<Arc<GuestConn>, GuestConnError> {
        let s: UnixStream = vsock::connect_retry_async(vsock_uds, CONTROL_PORT, timeout).await?;
        let (r, w, init_version, boot_ns) = handshake(s).await?;
        let g = Arc::new(GuestConn {
            writer: Mutex::new(Some(w)),
            pending: Default::default(),
            next_id: AtomicU64::new(1),
            ending: AtomicBool::new(false),
            vsock_uds: vsock_uds.to_path_buf(),
            init_version,
            boot_ns,
        });
        tokio::spawn(listen(Arc::downgrade(&g), r, events));
        Ok(g)
    }

    /// Asks a VM of any pocket version to save its files and power off, in its own protocol.
    /// Returns when it has saved them; it may still be on its way out.
    pub async fn shut_down_any(vsock_uds: &Path) -> Result<(), GuestConnError> {
        let ask = async {
            let wait = Duration::from_secs(5);
            let s: UnixStream = vsock::connect_retry_async(vsock_uds, CONTROL_PORT, wait).await?;
            let (mut r, mut w) = s.into_split();
            let proto_version = match read_msg(&mut r).await? {
                Some(GuestMsg::Hello { proto_version, .. }) => proto_version,
                other => return Err(GuestConnError::Handshake(format!("{other:?}"))),
            };
            w.write_all(&encode(&HostMsg::Hello { proto_version })?)
                .await?;
            let ask = HostMsg::Request {
                id: 1,
                req: HostReq::Shutdown { timeout_ms: 3000 },
            };
            w.write_all(&ask_to_shut_down(encode(&ask)?, proto_version))
                .await?;
            loop {
                match read_msg(&mut r).await {
                    Ok(Some(GuestMsg::Reply { id: 1, result })) => {
                        return result.map(drop).map_err(GuestConnError::Guest);
                    }
                    Ok(None) => return Err(GuestConnError::Closed),
                    Err(e @ GuestConnError::Io(_)) => return Err(e),
                    // Events, some of which this version may not know.
                    Ok(Some(_)) | Err(_) => {}
                }
            }
        };
        let most = SHUTDOWN_LIMIT;
        tokio::time::timeout(most, ask)
            .await
            .map_err(|_| GuestConnError::Timeout(most))?
    }

    /// Sends `req`; returns its id (the exec id for `Exec`) and the reply.
    pub async fn request_id(
        &self,
        req: HostReq,
        timeout: Duration,
    ) -> Result<(u64, Reply), GuestConnError> {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let ends = matches!(req, HostReq::Shutdown { .. });
        let msg = HostMsg::Request { id, req };
        // The guest would end the connection over it.
        msg.validate()?;
        let frame = encode(&msg)?;
        let deadline = tokio::time::Instant::now() + timeout;
        let late = |_| GuestConnError::Timeout(timeout);
        let (tx, rx) = oneshot::channel();
        {
            let writer = tokio::time::timeout_at(deadline, self.writer.lock());
            let mut writer = writer.await.map_err(late)?;
            let w = writer.as_mut().ok_or(GuestConnError::Closed)?;
            self.pending.lock().unwrap().insert(id, tx);
            self.ending.fetch_or(ends, Ordering::SeqCst);
            let sent = tokio::time::timeout_at(deadline, w.write_all(&frame)).await;
            if !matches!(sent, Ok(Ok(()))) {
                // Part of the frame may be out: nothing can follow it.
                *writer = None;
                self.pending.lock().unwrap().remove(&id);
                sent.map_err(late)??;
            }
        }
        match tokio::time::timeout_at(deadline, rx).await {
            Err(e) => {
                self.pending.lock().unwrap().remove(&id);
                Err(late(e))
            }
            Ok(Err(_)) => Err(GuestConnError::Closed),
            Ok(Ok(r)) => r.map(|r| (id, r)),
        }
    }

    fn answer(&self, id: u64, result: Result<Reply, GuestConnError>) {
        if let Some(tx) = self.pending.lock().unwrap().remove(&id) {
            let _ = tx.send(result);
        }
    }

    /// A new connection to the same VM, if it still runs.
    async fn again(
        &self,
        events: &mpsc::Sender<GuestEvent>,
    ) -> Option<(OwnedReadHalf, OwnedWriteHalf)> {
        for wait in [0, 100, 200, 400, 800, 1600] {
            tokio::time::sleep(Duration::from_millis(wait)).await;
            // Another VM may be behind the socket by now.
            if self.ending.load(Ordering::SeqCst) || events.is_closed() {
                return None;
            }
            let new = async {
                let s = vsock::connect_async(&self.vsock_uds, CONTROL_PORT).await?;
                handshake(s).await
            };
            match tokio::time::timeout(Duration::from_secs(5), new).await {
                Ok(Ok((r, w, version, boot_ns))) => {
                    let same = version == self.init_version && boot_ns == self.boot_ns;
                    return same.then_some((r, w));
                }
                Ok(Err(GuestConnError::Version(_))) => return None,
                _ => {}
            }
        }
        None
    }

    pub async fn request(&self, req: HostReq) -> Result<Reply, GuestConnError> {
        self.request_id(req, Duration::from_secs(30))
            .await
            .map(|(_, r)| r)
    }
}

pub struct ExecOutput {
    pub status: pocket_proto::guest::ExitStatus,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
}

impl ExecOutput {
    pub fn ok(&self) -> bool {
        self.status == pocket_proto::guest::ExitStatus::Code(0)
    }

    /// Safe to print.
    pub fn stderr_text(&self) -> String {
        pocket_git::files::printable_text(self.stderr.trim_ascii())
    }
}

pub struct ExecReq<'a> {
    pub argv: &'a [&'a str],
    pub env: Vec<(String, String)>,
    pub cwd: &'a str,
    pub user: Option<&'a str>,
    pub stdin: Option<Vec<u8>>,
}

async fn read_frame<T: serde::de::DeserializeOwned + pocket_proto::frame::Validate>(
    r: &mut (impl AsyncReadExt + Unpin),
) -> Result<Option<T>, GuestConnError> {
    let payload = read_payload(r).await?;
    Ok(payload.map(|p| decode(&p)).transpose()?)
}

/// Next frame of an exec stream (guest output: validated like every guest frame).
pub async fn read_exec_out(
    r: &mut (impl AsyncReadExt + Unpin),
) -> Result<Option<pocket_proto::guest::ExecOut>, GuestConnError> {
    read_frame(r).await
}

impl GuestConn {
    /// Starts a process and opens its `ExecIo` stream with stdin left open: the caller
    /// sends `ExecIn` frames.
    pub async fn exec_stream_open(
        &self,
        req: ExecReq<'_>,
    ) -> Result<(UnixStream, u64), GuestConnError> {
        self.exec_stream_inner(req, false).await
    }

    /// Starts a process and opens its `ExecIo` stream.
    pub async fn exec_stream(&self, req: ExecReq<'_>) -> Result<UnixStream, GuestConnError> {
        self.exec_stream_inner(req, true).await.map(|(s, _)| s)
    }

    /// The input and output of a command that was started.
    pub async fn exec_io(&self, exec_id: u64) -> Result<UnixStream, GuestConnError> {
        use pocket_proto::guest::{STREAM_PORT, StreamAck, StreamOpen};
        let mut s = vsock::connect_async(&self.vsock_uds, STREAM_PORT).await?;
        s.write_all(&encode(&StreamOpen::ExecIo { exec_id })?)
            .await?;
        match read_frame::<StreamAck>(&mut s).await? {
            Some(StreamAck(Ok(()))) => Ok(s),
            Some(StreamAck(Err(e))) => Err(GuestConnError::Guest(e)),
            None => Err(GuestConnError::Closed),
        }
    }

    async fn exec_stream_inner(
        &self,
        req: ExecReq<'_>,
        close_stdin: bool,
    ) -> Result<(UnixStream, u64), GuestConnError> {
        let (id, reply) = self
            .request_id(
                HostReq::Exec {
                    argv: req.argv.iter().map(|s| s.to_string()).collect(),
                    env: req.env,
                    cwd: req.cwd.into(),
                    pty: None,
                    user: req.user.map(String::from),
                    by_user: false,
                },
                Duration::from_secs(30),
            )
            .await?;
        if !matches!(reply, Reply::ExecStarted { .. }) {
            return Err(GuestConnError::Handshake(format!("{reply:?}")));
        }
        let mut s = self.exec_io(id).await?;
        if !close_stdin {
            return Ok((s, id));
        }
        if let Some(data) = req.stdin {
            use pocket_proto::guest::{ExecIn, MAX_CHUNK};
            for c in data.chunks(MAX_CHUNK) {
                s.write_all(&encode(&ExecIn::Stdin(c.to_vec()))?).await?;
            }
            s.write_all(&encode(&ExecIn::CloseStdin)?).await?;
        } else {
            s.write_all(&encode(&pocket_proto::guest::ExecIn::CloseStdin)?)
                .await?;
        }
        Ok((s, id))
    }

    /// Runs a process to completion, collecting output (stdout capped at `max_out`).
    pub async fn exec(
        &self,
        req: ExecReq<'_>,
        max_out: usize,
    ) -> Result<ExecOutput, GuestConnError> {
        use pocket_proto::guest::{ExecOut, ExitStatus};
        let mut s = self.exec_stream(req).await?;
        let mut out = ExecOutput {
            status: ExitStatus::Code(-1),
            stdout: vec![],
            stderr: vec![],
        };
        while let Some(m) = read_frame::<ExecOut>(&mut s).await? {
            match m {
                ExecOut::Stdout(d) => {
                    if out.stdout.len() < max_out {
                        out.stdout.extend(d);
                    }
                }
                ExecOut::Stderr(d) => {
                    if out.stderr.len() < 1 << 20 {
                        out.stderr.extend(d);
                    }
                }
                ExecOut::Exited(st) => {
                    out.status = st;
                    break;
                }
            }
        }
        Ok(out)
    }

    /// Runs a process, writing its stdout to `sink`.
    /// Runs a command and hands out its standard output line by line, each cut at 1,000 bytes.
    /// The lines are what the guest says, and nothing more.
    pub async fn exec_lines(
        &self,
        req: ExecReq<'_>,
        mut line: impl FnMut(&str),
    ) -> Result<ExecOutput, GuestConnError> {
        use pocket_proto::guest::{ExecOut, ExitStatus};
        const LONGEST: usize = 1000;
        let mut s = self.exec_stream(req).await?;
        let mut out = ExecOutput {
            status: ExitStatus::Code(-1),
            stdout: vec![],
            stderr: vec![],
        };
        while let Some(m) = read_frame::<ExecOut>(&mut s).await? {
            match m {
                ExecOut::Stdout(d) => {
                    for b in d {
                        if b == b'\n' {
                            line(&String::from_utf8_lossy(&std::mem::take(&mut out.stdout)));
                        } else if out.stdout.len() < LONGEST {
                            out.stdout.push(b);
                        }
                    }
                }
                ExecOut::Stderr(d) => {
                    if out.stderr.len() < 1 << 16 {
                        out.stderr.extend(d);
                    }
                }
                ExecOut::Exited(st) => {
                    out.status = st;
                    break;
                }
            }
        }
        Ok(out)
    }

    pub async fn exec_to(
        &self,
        req: ExecReq<'_>,
        sink: &mut (impl AsyncWriteExt + Unpin),
    ) -> Result<ExecOutput, GuestConnError> {
        use pocket_proto::guest::{ExecOut, ExitStatus};
        let mut s = self.exec_stream(req).await?;
        let mut out = ExecOutput {
            status: ExitStatus::Code(-1),
            stdout: vec![],
            stderr: vec![],
        };
        while let Some(m) = read_frame::<ExecOut>(&mut s).await? {
            match m {
                ExecOut::Stdout(d) => sink.write_all(&d).await?,
                ExecOut::Stderr(d) => {
                    if out.stderr.len() < 1 << 20 {
                        out.stderr.extend(d);
                    }
                }
                ExecOut::Exited(st) => {
                    out.status = st;
                    break;
                }
            }
        }
        sink.flush().await?;
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::UnixListener;

    /// Plays a VM behind its socket, up to where requests begin.
    async fn vm(l: &UnixListener, boot_ns: u64) -> UnixStream {
        let (mut s, _) = l.accept().await.unwrap();
        while s.read_u8().await.unwrap() != b'\n' {}
        s.write_all(b"OK 1\n").await.unwrap();
        let hello = GuestMsg::Hello {
            proto_version: PROTO_VERSION,
            init_version: "1".into(),
        };
        let ready = GuestMsg::Ready {
            boot_ns_since_kernel_start: boot_ns,
            init_ns: 0,
        };
        for m in [hello, ready] {
            s.write_all(&encode(&m).unwrap()).await.unwrap();
        }
        let said = read_frame::<HostMsg>(&mut s).await.unwrap().unwrap();
        assert!(matches!(said, HostMsg::Hello { .. }));
        s
    }

    async fn asked(s: &mut UnixStream) -> u64 {
        match read_frame(s).await.unwrap() {
            Some(HostMsg::Request { id, .. }) => id,
            other => panic!("{other:?}"),
        }
    }

    async fn say(s: &mut UnixStream, m: GuestMsg) {
        s.write_all(&encode(&m).unwrap()).await.unwrap();
    }

    fn notify(title: &str) -> GuestMsg {
        GuestMsg::Event(GuestEvent::Notify {
            session: None,
            title: title.into(),
            body: String::new(),
        })
    }

    type Events = mpsc::Receiver<GuestEvent>;

    struct Listener(UnixListener, PathBuf);
    impl Drop for Listener {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.1);
        }
    }
    async fn connected(name: &str) -> (Listener, UnixStream, Arc<GuestConn>, Events) {
        let path = std::env::temp_dir().join(format!("pocket-g-{name}-{}", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let l = UnixListener::bind(&path).unwrap();
        let (tx, rx) = mpsc::channel(256);
        let wait = Duration::from_secs(10);
        let (s, g) = tokio::join!(vm(&l, 5), GuestConn::connect(&path, wait, tx));
        (Listener(l, path), s, g.unwrap(), rx)
    }

    #[tokio::test]
    async fn full_event_queue_keeps_port_changes_and_allows_replies() {
        let (_l, mut s, g, mut events) = connected("ports").await;
        let (reply, ()) = tokio::join!(g.request(HostReq::Running), async {
            let id = asked(&mut s).await;
            for port in 1..=600 {
                say(
                    &mut s,
                    GuestMsg::Event(GuestEvent::PortClosed {
                        port,
                        proto: pocket_proto::guest::Proto::Tcp,
                    }),
                )
                .await;
            }
            say(
                &mut s,
                GuestMsg::Reply {
                    id,
                    result: Ok(Reply::Done),
                },
            )
            .await;
        });
        assert_eq!(reply.unwrap(), Reply::Done);
        for port in 1..=600 {
            let e = tokio::time::timeout(Duration::from_secs(2), events.recv())
                .await
                .unwrap();
            assert!(matches!(e,Some(GuestEvent::PortClosed{port:p,..}) if p==port));
        }
    }

    #[tokio::test]
    async fn a_busy_writer_cannot_hold_a_request_past_its_deadline() {
        let (_l, _s, g, _events) = connected("busy").await;
        let held = g.writer.lock().await;
        let result = g
            .request_id(HostReq::Running, Duration::from_millis(20))
            .await;
        assert!(matches!(result, Err(GuestConnError::Timeout(_))));
        assert!(g.pending.lock().unwrap().is_empty());
        assert!(held.is_some());
        drop(held);
    }

    #[tokio::test]
    async fn one_invalid_message_costs_only_itself() {
        let (_l, mut s, g, mut events) = connected("skip").await;
        // Too long, of a kind nobody knows, with something behind it, empty.
        say(&mut s, notify(&"x".repeat(300))).await;
        for frame in [&[0, 0, 0, 2, 3, 99][..], &[0, 0, 0, 3, 2, 1, 9], &[0; 4]] {
            s.write_all(frame).await.unwrap();
        }
        say(&mut s, notify("good")).await;
        let GuestMsg::Event(good) = notify("good") else {
            unreachable!()
        };
        assert_eq!(events.recv().await, Some(good));

        let t = Instant::now();
        let (r, ()) = tokio::join!(g.request(HostReq::Running), async {
            let result = Ok(Reply::Running(vec!["\x1b".into()]));
            let id = asked(&mut s).await;
            say(&mut s, GuestMsg::Reply { id, result }).await;
        });
        assert!(matches!(r, Err(GuestConnError::Proto(_))), "{r:?}");
        assert!(t.elapsed() < Duration::from_secs(10));
        let (r, ()) = tokio::join!(g.request(HostReq::Running), async {
            let result = Ok(Reply::Done);
            let id = asked(&mut s).await;
            say(&mut s, GuestMsg::Reply { id, result }).await;
        });
        assert_eq!(r.unwrap(), Reply::Done);
    }

    #[tokio::test]
    async fn a_broken_connection_is_made_again_to_the_same_vm_only() {
        let (l, mut s, g, mut events) = connected("again").await;
        let (lost, mut s) = tokio::join!(g.request(HostReq::Running), async {
            asked(&mut s).await;
            s.write_all(&u32::MAX.to_be_bytes()).await.unwrap();
            vm(&l.0, 5).await
        });
        assert!(matches!(lost, Err(GuestConnError::Closed)), "{lost:?}");
        say(&mut s, notify("later")).await;
        assert!(events.recv().await.is_some());
        let (r, ()) = tokio::join!(g.request(HostReq::Running), async {
            let result = Ok(Reply::Done);
            let id = asked(&mut s).await;
            say(&mut s, GuestMsg::Reply { id, result }).await;
        });
        assert_eq!(r.unwrap(), Reply::Done);

        drop(s);
        let _other = vm(&l.0, 6).await;
        let r = g.request(HostReq::Running).await;
        assert!(matches!(r, Err(GuestConnError::Closed)), "{r:?}");
    }

    #[tokio::test]
    async fn a_request_the_vm_would_refuse_is_not_sent() {
        let (_l, mut s, g, _events) = connected("refuse").await;
        let r = g.request(HostReq::Listens { port: 0 }).await;
        assert!(matches!(r, Err(GuestConnError::Proto(_))), "{r:?}");
        let (r, ()) = tokio::join!(g.request(HostReq::Running), async {
            let result = Ok(Reply::Done);
            let id = asked(&mut s).await;
            say(&mut s, GuestMsg::Reply { id, result }).await;
        });
        assert_eq!(r.unwrap(), Reply::Done);
    }

    #[test]
    fn protocol_9_is_asked_with_its_own_number() {
        let ask = HostMsg::Request {
            id: 1,
            req: HostReq::Shutdown { timeout_ms: 3000 },
        };
        let ask = encode(&ask).unwrap();
        assert_eq!(ask_to_shut_down(ask.clone(), 6), ask);
        assert_eq!(ask_to_shut_down(ask, 9), [0, 0, 0, 5, 1, 1, 11, 184, 23]);
    }
}
