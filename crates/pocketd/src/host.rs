//! Host integrations (M8): guest port events → runtime forwards on host loopback, URL
//! opening (http/https only, localhost URLs rewritten to their forwards), desktop
//! notifications, image paste, and the approvals queue shared by network requests and
//! ssh-agent signatures. Every guest event is hostile input and was validated on decode.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use pocket_net::policy::{Pattern, Rule, forbidden_ip};
use pocket_proto::guest::{ApprovalKind, GuestEvent, STREAM_PORT, StreamAck, StreamOpen};
use pocket_proto::rpc::{
    ApprovalInfo, ApprovalWhat, Decision, ErrorCode, Event, PocketState, PortInfo,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::oneshot;
use tokio::task::JoinHandle;

use crate::daemon::{Daemon, Live, R, err, now_ms};
use crate::limits::{self, Places};

pub struct Forward {
    pub info: PortInfo,
    task: JoinHandle<()>,
}

impl Drop for Forward {
    fn drop(&mut self) {
        self.task.abort();
    }
}

// Equal entries are independent grants, including the profile's own defaults.
fn expire_grants(allowed: &mut Vec<Rule>, expired: &[Rule]) {
    for rule in expired {
        if let Some(i) = allowed.iter().rposition(|r| r == rule) {
            allowed.swap_remove(i);
        }
    }
}

pub struct HostState {
    pub ports: Mutex<BTreeMap<u16, Forward>>,
    pub auto_forward: bool,
    waiting: Mutex<Waiting>,
    /// For connections through the forwards.
    places: Places,
    last_open: Mutex<Option<Instant>>,
    notices: Places,
    recent: Mutex<std::collections::VecDeque<Instant>>,
}

impl HostState {
    pub fn new(auto_forward: bool) -> HostState {
        HostState {
            auto_forward,
            ports: Default::default(),
            waiting: Default::default(),
            places: Places::new(limits::connections()),
            last_open: Default::default(),
            notices: Places::new(4),
            recent: Default::default(),
        }
    }

    fn auto_forwards(&self) -> usize {
        let ports = self.ports.lock().unwrap();
        ports.values().filter(|f| f.info.auto).count()
    }
}

/// Open ports of a VM that has as many automatic forwards as it may have.
#[derive(Default)]
struct Waiting {
    ports: BTreeMap<u16, Option<String>>,
    told: bool,
}

impl Waiting {
    /// Whether this is the first that has to wait.
    fn add(&mut self, port: u16, process: Option<String>) -> bool {
        self.ports.insert(port, process);
        !std::mem::replace(&mut self.told, true)
    }

    fn next(&mut self, open: usize) -> Option<(u16, Option<String>)> {
        (open < limits::AUTO_FORWARDS)
            .then(|| self.ports.pop_first())
            .flatten()
    }
}

pub struct Pending {
    pub info: ApprovalInfo,
    file: Option<std::fs::File>,
    pub waiter: Option<oneshot::Sender<Decision>>,
}

async fn splice(mut tcp: tokio::net::TcpStream, uds: std::path::PathBuf, port: u16) {
    let _ = tcp.set_nodelay(true);
    let Ok(mut s) = pocket_vmm::vsock::connect_async(&uds, STREAM_PORT).await else {
        return;
    };
    let Ok(frame) = pocket_proto::frame::encode(&StreamOpen::PortForward { port }) else {
        return;
    };
    if s.write_all(&frame).await.is_err() {
        return;
    }
    let ack = async {
        let len = s.read_u32().await.ok()? as usize;
        if len > 4096 {
            return None;
        }
        let mut b = vec![0u8; len];
        s.read_exact(&mut b).await.ok()?;
        pocket_proto::frame::decode::<StreamAck>(&b).ok()
    };
    match tokio::time::timeout(Duration::from_secs(10), ack).await {
        Ok(Some(StreamAck(Ok(())))) => {
            let _ = tokio::io::copy_bidirectional(&mut tcp, &mut s).await;
        }
        _ => {
            let _ = tcp
                .write_all(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
                .await;
        }
    }
}

impl Daemon {
    /// Forwards host `127.0.0.1:<host>` (or a free port when taken and `auto`) to the guest.
    pub async fn forward_port(
        self: &Arc<Self>,
        live: &Arc<Live>,
        guest: u16,
        host: Option<u16>,
        process: Option<String>,
        auto: bool,
    ) -> R<PortInfo> {
        let open = live
            .host
            .ports
            .lock()
            .unwrap()
            .get(&guest)
            .map(|f| f.info.clone());
        if let Some(open) = open {
            if host.is_none_or(|h| h == open.host) {
                return Ok(open);
            }
            if !open.auto {
                return Err(err(
                    ErrorCode::AlreadyExists,
                    format!(
                        "port {guest} of {} is open at 127.0.0.1:{} already",
                        live.name, open.host
                    ),
                ));
            }
            // pocket had picked that one by itself. It makes room once the other is open; what
            // is connected goes on.
        }
        let want = host.unwrap_or(guest);
        let l = match TcpListener::bind(("127.0.0.1", want)).await {
            Ok(l) => l,
            Err(_) if auto || host.is_none() => TcpListener::bind(("127.0.0.1", 0))
                .await
                .map_err(|e| err(ErrorCode::HostSetup, format!("bind a host port: {e}")))?,
            Err(e) => {
                return Err(err(
                    ErrorCode::BadRequest,
                    format!("host port {want} is not available: {e}"),
                )
                .hint("pick another host port: `pocket port POCKET GUEST:HOST`"));
            }
        };
        let hp = l.local_addr().map(|a| a.port()).unwrap_or(want);
        let uds = live.vm.vsock_uds.clone();
        let activity = self.activity(&live.id);
        let (d, name) = (Arc::downgrade(self), live.name.clone());
        let id = live.id.clone();
        let places = live.host.places.clone();
        let task = tokio::spawn(async move {
            loop {
                let (tcp, _) = limits::accepted(&name, || l.accept()).await;
                // Further ones wait in the kernel.
                let place = places.wait().await;
                let busy = activity.begin();
                let (uds, d, name) = (uds.clone(), d.clone(), name.clone());
                let id = id.clone();
                tokio::spawn(async move {
                    let _held = (busy, place);
                    // A connection to a paused pocket's port resumes it.
                    if let Some(d) = d.upgrade()
                        && let Err(e) = d.wake(&id).await
                    {
                        tracing::warn!("{name}: resume for port {guest}: {}", e.message);
                    }
                    splice(tcp, uds, guest).await
                });
            }
        });
        let info = PortInfo {
            guest,
            host: hp,
            process,
            auto,
        };
        let it = Forward {
            info: info.clone(),
            task,
        };
        let old = live.host.ports.lock().unwrap().insert(guest, it);
        if let Some(old) = old {
            self.emit(Event::Port {
                pocket: live.name.clone(),
                port: old.info.clone(),
                open: false,
            });
        }
        tracing::info!("{}: forwarding 127.0.0.1:{hp} → guest :{guest}", live.name);
        self.emit(Event::Port {
            pocket: live.name.clone(),
            port: info.clone(),
            open: true,
        });
        Ok(info)
    }

    async fn auto_forward(
        self: &Arc<Self>,
        live: &Arc<Live>,
        port: u16,
        process: Option<String>,
    ) -> bool {
        let r = self.forward_port(live, port, None, process, true).await;
        if let Err(e) = &r {
            tracing::warn!("{}: forward port {port}: {}", live.name, e.message);
        }
        r.is_ok()
    }

    pub async fn guest_event(self: &Arc<Self>, live: &Arc<Live>, ev: GuestEvent) {
        match ev {
            GuestEvent::PortOpened { port, process, .. } => {
                if !live.host.auto_forward {
                    return;
                }
                if live.host.auto_forwards() < limits::AUTO_FORWARDS {
                    self.auto_forward(live, port, process).await;
                    return;
                }
                if live.host.waiting.lock().unwrap().add(port, process) {
                    let most = limits::AUTO_FORWARDS;
                    self.notice(
                        live,
                        None,
                        "ports",
                        &format!("pocket · {}", live.name),
                        &format!(
                            "{most} ports are open on this computer, and no more open by \
                             themselves; `pocket port {} PORT` opens another one",
                            live.name
                        ),
                    );
                }
            }
            GuestEvent::PortClosed { port, .. } => {
                live.host.waiting.lock().unwrap().ports.remove(&port);
                let removed = {
                    let mut ports = live.host.ports.lock().unwrap();
                    match ports.get(&port) {
                        Some(f) if f.info.auto => ports.remove(&port),
                        _ => None,
                    }
                };
                if let Some(f) = removed {
                    self.emit(Event::Port {
                        pocket: live.name.clone(),
                        port: f.info.clone(),
                        open: false,
                    });
                }
                loop {
                    let open = live.host.auto_forwards();
                    let next = live.host.waiting.lock().unwrap().next(open);
                    let Some((port, process)) = next else { break };
                    if !self.auto_forward(live, port, process).await {
                        break;
                    }
                }
            }
            GuestEvent::OpenUrl { url } => self.open_url(live, &url),
            GuestEvent::SessionBell { name } => {
                let body = format!("session {name} rang the bell");
                self.notice(
                    live,
                    Some(name),
                    "bell",
                    &format!("pocket · {}", live.name),
                    &body,
                );
            }
            GuestEvent::Notify {
                session,
                title,
                body,
            } => {
                let title = if title.is_empty() {
                    format!("pocket · {}", live.name)
                } else {
                    title
                };
                self.notice(live, session, "notify", &title, &body);
            }
            GuestEvent::ApprovalRequest {
                kind: ApprovalKind::Host { host, port },
            } => {
                self.request_network_approval(
                    &live.name,
                    &host,
                    port,
                    "requested from inside the VM",
                );
            }
            GuestEvent::ApprovalRequest {
                kind: ApprovalKind::File { path },
            } => {
                if std::path::Path::new(&path).is_absolute() && !path.chars().any(char::is_control)
                {
                    self.queue_approval(&live.name, ApprovalWhat::File { path });
                }
            }
            GuestEvent::SessionExited { name, status } => self.emit(Event::SessionExited {
                pocket: live.name.clone(),
                session: name,
                status,
            }),
            GuestEvent::Metrics { .. } => {}
        }
    }

    pub(crate) fn notice(
        &self,
        live: &Live,
        session: Option<String>,
        kind: &str,
        title: &str,
        body: &str,
    ) {
        if matches!(kind, "bell" | "notify") {
            let mut recent = live.host.recent.lock().unwrap();
            recent.retain(|t| t.elapsed() < Duration::from_secs(10));
            if recent.len() >= 8 {
                return;
            }
            recent.push_back(Instant::now());
        }
        self.emit(Event::Notice {
            pocket: live.name.clone(),
            session,
            kind: kind.into(),
            title: title.into(),
            body: body.into(),
        });
        let Some(permit) = live.host.notices.take(&live.name, "desktop notifications") else {
            return;
        };
        let cmd = std::env::var("POCKET_NOTIFY_CMD").unwrap_or_else(|_| "notify-send".into());
        let _ = pocket_spawn::command(cmd)
            .args(["-a", "pocket", "--", title, body])
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .map(|mut c| {
                tokio::task::spawn_blocking(move || {
                    let _permit = permit;
                    let _ = c.wait();
                });
            });
    }

    /// Opens an http(s) URL from the guest in the host browser, at most once a second;
    /// `localhost` URLs point at the matching host forward (OAuth callbacks, dev servers).
    fn open_url(&self, live: &Live, url: &str) {
        {
            let mut last = live.host.last_open.lock().unwrap();
            if last.is_some_and(|t| t.elapsed() < Duration::from_secs(1)) {
                tracing::warn!("{}: URL open rate-limited", live.name);
                return;
            }
            *last = Some(Instant::now());
        }

        if !(url.starts_with("http://") || url.starts_with("https://"))
            || url.bytes().any(|b| !b.is_ascii_graphic())
        {
            return;
        }
        if let Some(url) = rewrite_local(url, &live.host.ports.lock().unwrap()) {
            self.launch_url(&live.name, &url);
        } else {
            self.queue_approval(
                &live.name,
                ApprovalWhat::OpenUrl {
                    url: url.to_string(),
                },
            );
        }
    }

    fn launch_url(&self, pocket: &str, url: &str) {
        tracing::info!("{pocket}: opening approved URL");
        let cmd = std::env::var("POCKET_OPEN_CMD").unwrap_or_else(|_| "xdg-open".into());
        let _ = pocket_spawn::command(cmd)
            .arg(url)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .map(|mut c| {
                std::thread::spawn(move || c.wait());
            });
        self.emit(Event::Notice {
            pocket: pocket.into(),
            session: None,
            kind: "url".into(),
            title: "opened in your browser".into(),
            body: url.into(),
        });
    }

    fn queue_approval(&self, pocket: &str, what: ApprovalWhat) {
        let file = if let ApprovalWhat::File { path } = &what {
            let Ok(file) = pin_file(path.as_ref()) else {
                return;
            };
            Some(file)
        } else {
            None
        };
        let mut q = self.approvals.lock().unwrap();
        if q.iter().filter(|p| p.info.pocket == pocket).count() >= 64
            || q.iter()
                .any(|p| p.info.pocket == pocket && p.info.what == what)
        {
            return;
        }
        let info = ApprovalInfo {
            id: self.next_approval(),
            pocket: pocket.into(),
            what,
            created_ms: now_ms(),
        };
        q.push(Pending {
            info: info.clone(),
            waiter: None,
            file,
        });
        drop(q);
        self.emit(Event::Approval(info));
    }

    pub fn request_network_approval(&self, pocket: &str, host: &str, port: Option<u16>, why: &str) {
        let mut q = self.approvals.lock().unwrap();
        let dup = q.iter().any(|p| {
            p.info.pocket == pocket
                && matches!(&p.info.what, ApprovalWhat::Network { host: h, .. } if h == host)
        });
        if dup {
            return;
        }
        let info = ApprovalInfo {
            id: self.next_approval(),
            pocket: pocket.into(),
            what: ApprovalWhat::Network {
                host: host.into(),
                port,
                reason: why.chars().take(256).collect(),
            },
            created_ms: now_ms(),
        };
        q.push(Pending {
            info: info.clone(),
            waiter: None,
            file: None,
        });
        // Bounded: the oldest unanswered network requests fall off.
        while q.iter().filter(|p| p.info.pocket == pocket).count() > 64 {
            let i = q.iter().position(|p| p.info.pocket == pocket).unwrap();
            q.remove(i);
        }
        drop(q);
        self.emit(Event::Approval(info));
    }

    /// Queues a request that blocks its caller until answered (or `timeout`, = deny).
    pub async fn ask(&self, pocket: &str, what: ApprovalWhat, timeout: Duration) -> Decision {
        let (tx, rx) = oneshot::channel();
        let info = ApprovalInfo {
            id: self.next_approval(),
            pocket: pocket.into(),
            what,
            created_ms: now_ms(),
        };
        let id = info.id;
        {
            let mut q = self.approvals.lock().unwrap();
            if q.iter().filter(|p| p.info.pocket == pocket).count() >= 64 {
                return Decision::Deny;
            }
            q.push(Pending {
                info: info.clone(),
                file: None,
                waiter: Some(tx),
            });
        }
        self.emit(Event::Approval(info));
        let d = tokio::time::timeout(timeout, rx).await;
        self.approvals.lock().unwrap().retain(|p| p.info.id != id);
        match d {
            Ok(Ok(d)) => d,
            _ => Decision::Deny,
        }
    }

    /// When the VM is gone. They hold only its name, which another VM may have next.
    pub fn drop_approvals(&self, pocket: &str) {
        let gone: Vec<Pending> = {
            let mut q = self.approvals.lock().unwrap();
            q.extract_if(.., |p| p.info.pocket == pocket).collect()
        };
        for p in gone {
            self.emit(Event::ApprovalDone {
                id: p.info.id,
                pocket: p.info.pocket,
                decision: Decision::Deny,
            });
        }
    }

    pub fn approvals_for(&self, pocket: Option<&str>) -> Vec<ApprovalInfo> {
        self.approvals
            .lock()
            .unwrap()
            .iter()
            .filter(|p| pocket.is_none_or(|n| p.info.pocket == n))
            .map(|p| p.info.clone())
            .collect()
    }

    pub async fn approve(self: &Arc<Self>, id: u64, decision: Decision) -> R<()> {
        let p = {
            let mut q = self.approvals.lock().unwrap();
            let i = q.iter().position(|p| p.info.id == id).ok_or_else(|| {
                err(ErrorCode::NotFound, format!("no pending request {id}"))
                    .hint("`pocket approvals` lists pending requests")
            })?;
            q.remove(i)
        };
        let vm = match decision {
            Decision::Deny => String::new(),
            // Else the beginning of another VM's name would do.
            _ => self.find_exact(&p.info.pocket)?.info.id,
        };
        if let ApprovalWhat::Network { host, port, .. } = &p.info.what
            && decision != Decision::Deny
        {
            let rule = match port {
                Some(p) if *p != 443 && *p != 80 => format!("{host}:{p}"),
                _ => host.clone(),
            };
            self.net_allow(&vm, &[rule], decision == Decision::Once)
                .await?;
        }
        if let ApprovalWhat::File { path } = &p.info.what
            && decision != Decision::Deny
        {
            let pinned = p
                .file
                .ok_or_else(|| err(ErrorCode::BadRequest, "no file selected"))?;
            self.copy_file_in(&vm, path, pinned).await?;
        }
        if let ApprovalWhat::OpenUrl { url } = &p.info.what
            && decision != Decision::Deny
        {
            self.launch_url(&p.info.pocket, url);
        }
        if let Some(w) = p.waiter {
            let _ = w.send(decision);
        }
        self.emit(Event::ApprovalDone {
            id,
            pocket: p.info.pocket.clone(),
            decision,
        });
        Ok(())
    }

    pub async fn net_allow(self: &Arc<Self>, pocket: &str, hosts: &[String], once: bool) -> R<()> {
        let rec = self.find(pocket)?;
        let mut rules = vec![];
        for h in hosts {
            let rule = Rule::parse(h).map_err(|e| err(ErrorCode::BadRequest, e.to_string()))?;
            if let Pattern::Cidr(ip, 32 | 128) = rule.pattern
                && let Some(why) = forbidden_ip(ip)
            {
                return Err(err(
                    ErrorCode::BadRequest,
                    format!("{ip} is {why}, which stays blocked whatever is allowed"),
                )
                .hint(
                    "for a model server on this computer: `pocket config --model-port PORT`; \
                     a VM made with `--net full` has a network without any filter",
                ));
            }
            rules.push(rule);
        }
        let lock = self.op_lock(&rec.info.id);
        let _held = lock.lock().await;
        let rec = self.again(&rec)?;
        let live = self.live(&rec.info.id);
        if once && (rec.info.state != PocketState::Running || live.is_none()) {
            return Err(err(
                ErrorCode::InvalidState,
                format!(
                    "temporary access requires a running VM; {} is {}",
                    rec.info.name,
                    rec.info.state.label()
                ),
            )
            .hint("start or resume the VM and retry, or omit --once for persistent access"));
        }
        let mut meta = Daemon::meta(&rec);
        for denied in &meta.deny {
            if let Ok(deny) = Rule::parse(denied)
                && let Some((host, _)) =
                    hosts.iter().zip(&rules).find(|(_, rule)| deny.blocks(rule))
            {
                return Err(err(
                    ErrorCode::InvalidState,
                    format!(
                        "cannot allow {host}: {denied} is denied for {}",
                        rec.info.name
                    ),
                )
                .hint(
                    "deny rules take precedence; create a new VM without the conflicting deny rule",
                ));
            }
        }
        if !once {
            for h in hosts {
                if !meta.allow.contains(h) {
                    meta.allow.push(h.clone());
                }
            }
            self.save_meta(&rec.info.id, &meta)?;
        }
        if let Some(live) = live {
            let mut policy = live.proxy.policy.write().unwrap();
            policy.allow.extend(rules.iter().cloned());
            if once {
                // A later boot has its own policy, even when it has the same VM id.
                let proxy = Arc::downgrade(&live.proxy);
                let expired = rules.clone();
                tokio::spawn(async move {
                    tokio::time::sleep(Duration::from_secs(120)).await;
                    if let Some(proxy) = proxy.upgrade() {
                        expire_grants(&mut proxy.policy.write().unwrap().allow, &expired);
                    }
                });
            }
        }
        let resolved: Vec<ApprovalInfo> = {
            let mut q = self.approvals.lock().unwrap();
            let (hit, keep): (Vec<_>, Vec<_>) =
                std::mem::take(&mut *q).into_iter().partition(|p| {
                    p.info.pocket == rec.info.name
                        && matches!(&p.info.what, ApprovalWhat::Network { host, port, .. }
                        if rules.iter().any(|r| r.allows(host, port.unwrap_or(443))))
                });
            *q = keep;
            hit.into_iter().map(|p| p.info).collect()
        };
        for i in resolved {
            self.emit(Event::ApprovalDone {
                id: i.id,
                pocket: i.pocket,
                decision: if once {
                    Decision::Once
                } else {
                    Decision::Pocket
                },
            });
        }
        tracing::info!(
            "{}: allowed {} ({})",
            rec.info.name,
            hosts.join(", "),
            if once { "2 min" } else { "pocket" }
        );
        Ok(())
    }

    /// Returns what the user should know about how far the rules reach.
    pub async fn net_deny(&self, pocket: &str, hosts: &[String]) -> R<Option<&'static str>> {
        let rec = self.find(pocket)?;
        let mut rules = vec![];
        for h in hosts {
            rules.push(Rule::parse(h).map_err(|e| err(ErrorCode::BadRequest, e.to_string()))?);
        }
        let lock = self.op_lock(&rec.info.id);
        let _held = lock.lock().await;
        let rec = self.again(&rec)?;
        if let Some(live) = self.live(&rec.info.id) {
            let mut p = live.proxy.policy.write().unwrap();
            p.allow.retain(|r| !rules.contains(r));
            p.deny.extend(rules.iter().cloned());
        }
        self.db(|s| {
            let Some(current) = s.pockets()?.into_iter().find(|r| r.info.id == rec.info.id) else {
                return Ok(());
            };
            let mut meta = Daemon::meta(&current);
            meta.allow.retain(|a| !hosts.contains(a));
            for h in hosts {
                if !meta.deny.contains(h) {
                    meta.deny.push(h.clone());
                }
            }
            s.set_meta(&rec.info.id, &serde_json::to_string(&meta).unwrap())
        })?;
        let mut q = self.approvals.lock().unwrap();
        let done: Vec<u64> = q
            .iter()
            .filter(|p| {
                p.info.pocket == rec.info.name
                    && matches!(&p.info.what, ApprovalWhat::Network { host, .. } if hosts.contains(host))
            })
            .map(|p| p.info.id)
            .collect();
        q.retain(|p| !done.contains(&p.info.id));
        drop(q);
        for id in done {
            self.emit(Event::ApprovalDone {
                id,
                pocket: rec.info.name.clone(),
                decision: Decision::Deny,
            });
        }
        let open = rec.info.net_profile == pocket_net::policy::DEFAULT_PROFILE;
        let by_name = hosts.iter().any(|h| crate::daemon::names_a_site(h));
        Ok((open && by_name).then_some(crate::daemon::DENY_BY_NAME))
    }

    /// Copies an approved host file to `/tmp/pocket-files/` in the pocket (regular files
    /// up to 64 MiB; the path the user approved is the one opened, no symbolic links).
    async fn copy_file_in(&self, pocket: &str, path: &str, pinned: std::fs::File) -> R<()> {
        let rec = self.find(pocket)?;
        let live = self.live(&rec.info.id).ok_or_else(|| {
            err(
                ErrorCode::InvalidState,
                format!("VM {} is not running", rec.info.name),
            )
        })?;
        let real = std::path::Path::new(path);
        let data = approved_file(real, &pinned).map_err(|e| {
            err(ErrorCode::BadRequest, format!("cannot copy {path}: {e}")).hint(
                "choose an absolute path to a regular file up to 64 MiB without symbolic links",
            )
        })?;
        let name: String = real
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| "file".into())
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || "._-".contains(c) {
                    c
                } else {
                    '_'
                }
            })
            .collect();
        let dest = format!("/tmp/pocket-files/{name}");
        crate::provision::sh_args(
            &live.guest,
            live.user.as_deref(),
            "set -e; mkdir -p /tmp/pocket-files; cat > \"$1.tmp\"; mv \"$1.tmp\" \"$1\"",
            &[&dest],
            data,
            "copy a host file in",
        )
        .await?;
        tracing::info!("{}: copied {} to {dest}", rec.info.name, real.display());
        self.emit(Event::Notice {
            pocket: rec.info.name.clone(),
            session: None,
            kind: "notify".into(),
            title: "copied into the VM".into(),
            body: dest,
        });
        Ok(())
    }

    /// Writes a pasted image where the guest's clipboard shims serve it from.
    pub async fn paste_image(&self, pocket: &str, data: Vec<u8>) -> R<String> {
        let rec = self.find(pocket)?;
        let live = self.live(&rec.info.id).ok_or_else(|| {
            err(
                ErrorCode::InvalidState,
                format!("VM {} is not running", rec.info.name),
            )
        })?;
        if data.len() > 32 << 20 || !data.starts_with(b"\x89PNG\r\n\x1a\n") {
            return Err(err(
                ErrorCode::BadRequest,
                "only PNG images up to 32 MiB can be pasted",
            ));
        }
        let path = format!("/tmp/pocket-paste/paste-{}.png", now_ms());
        crate::provision::sh_args(
            &live.guest,
            live.user.as_deref(),
            "set -e; mkdir -p /tmp/pocket-paste; cat > \"$1.tmp\"; mv \"$1.tmp\" \"$1\"; ln -sfn \"$1\" /tmp/pocket-paste/latest.png",
            &[&path],
            data,
            "paste image",
        )
        .await?;
        Ok(path)
    }
}

/// `http://localhost:3000/cb` → `http://127.0.0.1:<host port>/cb` when 3000 is forwarded.
fn rewrite_local(url: &str, ports: &BTreeMap<u16, Forward>) -> Option<String> {
    let (scheme, rest) = url.split_once("://")?;
    let (auth, path) = rest.split_at(rest.find(['/', '?', '#']).unwrap_or(rest.len()));
    let (host, port) = auth.rsplit_once(':')?;
    if !["localhost", "127.0.0.1", "[::1]", "0.0.0.0"].contains(&host) {
        return None;
    }
    let f = ports.get(&port.parse::<u16>().ok()?)?;
    Some(format!("{scheme}://127.0.0.1:{}{path}", f.info.host))
}

const MAX_FILE: u64 = 64 << 20;
fn pin_file(path: &std::path::Path) -> std::io::Result<std::fs::File> {
    use std::os::fd::FromRawFd;
    use std::path::Component;
    if !path.is_absolute() {
        return Err(std::io::ErrorKind::InvalidInput.into());
    }
    let mut file = std::fs::File::open("/")?;
    let mut parts = path.components().skip(1).peekable();
    while let Some(part) = parts.next() {
        let Component::Normal(name) = part else {
            return Err(std::io::ErrorKind::InvalidInput.into());
        };
        let name = std::ffi::CString::new(name.as_encoded_bytes())?;
        let flags = if parts.peek().is_some() {
            libc::O_DIRECTORY | libc::O_PATH
        } else {
            libc::O_PATH
        };
        // SAFETY: the parent stays open, and name is a single NUL-terminated component.
        let fd = unsafe {
            libc::openat(
                std::os::fd::AsRawFd::as_raw_fd(&file),
                name.as_ptr(),
                flags | libc::O_CLOEXEC | libc::O_NOFOLLOW,
            )
        };
        if fd < 0 {
            return Err(std::io::Error::last_os_error());
        }
        // SAFETY: this successful open returned a new owned descriptor.
        file = unsafe { std::fs::File::from_raw_fd(fd) };
    }

    let meta = file.metadata()?;
    if !meta.is_file() || meta.len() > MAX_FILE {
        return Err(std::io::ErrorKind::InvalidInput.into());
    }
    Ok(file)
}
fn approved_file(path: &std::path::Path, pinned: &std::fs::File) -> std::io::Result<Vec<u8>> {
    use std::io::Read;
    use std::os::fd::AsRawFd;
    use std::os::unix::fs::MetadataExt;
    let original = pinned.metadata()?;
    let current = pin_file(path)?.metadata()?;
    if (original.dev(), original.ino()) != (current.dev(), current.ino()) {
        return Err(std::io::Error::other("file changed since the request"));
    }
    let file = std::fs::File::open(format!("/proc/self/fd/{}", pinned.as_raw_fd()))?;
    let mut bytes = vec![];
    file.take(MAX_FILE + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_FILE {
        return Err(std::io::ErrorKind::InvalidData.into());
    }
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_paths_and_urls_require_the_intended_target() {
        let root = std::env::temp_dir().join(format!("approval-{}", std::process::id()));
        std::fs::create_dir(&root).unwrap();
        std::fs::write(root.join("x"), "ok").unwrap();
        std::os::unix::fs::symlink("x", root.join("link")).unwrap();
        std::os::unix::fs::symlink(".", root.join("dir")).unwrap();
        let path = root.join("x");
        let pinned = pin_file(&path).unwrap();
        assert_eq!(approved_file(&path, &pinned).unwrap(), b"ok");
        std::fs::rename(&path, root.join("old")).unwrap();
        std::fs::write(&path, "replacement").unwrap();
        assert!(approved_file(&path, &pinned).is_err());
        for p in ["link", "dir/x", "../x"] {
            assert!(pin_file(&root.join(p)).is_err());
        }
        std::fs::remove_dir_all(root).unwrap();
        for url in [
            "http://127.0.0.1:631/",
            "http://192.168.1.1/",
            "https://example.org",
        ] {
            assert!(rewrite_local(url, &BTreeMap::new()).is_none());
        }
    }
    #[test]
    fn expiring_a_grant_keeps_identical_and_unrelated_grants() {
        let site = Rule::parse("example.org").unwrap();
        let other = Rule::parse("example.org:443").unwrap();
        let mut allowed = vec![site.clone(), other.clone(), site.clone(), site.clone()];
        for remaining in [2, 1, 0] {
            expire_grants(&mut allowed, std::slice::from_ref(&site));
            assert_eq!(allowed.iter().filter(|r| **r == site).count(), remaining);
            assert!(allowed.contains(&other));
        }
    }

    #[test]
    fn ports_beyond_the_limit_wait_for_a_place() {
        let mut w = Waiting::default();
        assert!(w.add(7000, None) && !w.add(7001, None) && !w.add(7002, None));
        assert_eq!(w.next(limits::AUTO_FORWARDS), None);
        w.ports.remove(&7000);
        assert_eq!(w.next(limits::AUTO_FORWARDS - 1), Some((7001, None)));
        assert_eq!(w.next(0), Some((7002, None)));
        assert_eq!(w.next(0), None);
        assert!(!w.add(7003, None), "said once only");
    }
}
