//! Push guardrails (SECURITY.md §Git, D22): smart-HTTP `git-receive-pack` requests to the
//! pocket's git hosts are parsed before anything reaches the remote. A guest may push only to
//! allowed ref patterns (default `refs/heads/pocket/*`) and to branches it created itself;
//! protected refs (`main`, `master`, `release/*`, the default branch) can never be updated,
//! force-pushed or deleted from a pocket.

use std::collections::HashSet;
use std::io::Write as _;
use std::sync::{Arc, Mutex};

use flate2::write::MultiGzDecoder;
use pocket_net::mitm::{AnswerReader, LocalResponse, ReqHead};

const MAX_COMMANDS: usize = 64 * 1024;
/// More than the answer to that many commands can hold.
const MAX_REPORT: usize = 1 << 20;
const SERVICE: &str = "git-receive-pack";

#[derive(Debug, Clone)]
pub struct PushGuard {
    pub hosts: Vec<String>,
    /// Branch patterns (`pocket/*`, `feature`); `*` matches within and across `/`.
    pub allow: Vec<String>,
    pub protected: Vec<String>,
    /// Branches the guest created through the proxy, each with its repository (shared across
    /// clones of the guard).
    pub created: Created,
}

pub type Created = Arc<Mutex<Branches>>;

#[derive(Default, Debug)]
pub struct Branches {
    file: Option<std::path::PathBuf>,
    entries: HashSet<(String, String)>,
}
impl Branches {
    fn load(file: std::path::PathBuf) -> Self {
        let entries = std::fs::read(&file)
            .ok()
            .and_then(|b| serde_json::from_slice(&b).ok())
            .unwrap_or_default();
        Self {
            file: Some(file),
            entries,
        }
    }
    fn contains(&self, k: &(String, String)) -> bool {
        self.entries.contains(k)
    }
    fn remove(&mut self, k: &(String, String)) -> bool {
        let removed = self.entries.remove(k);
        if removed {
            self.save();
        }
        removed
    }
    fn extend(&mut self, keys: impl Iterator<Item = (String, String)>) {
        let before = self.entries.len();
        for k in keys {
            if self.entries.len() >= 1024 {
                break;
            }
            if k.0.len() + k.1.len() <= 4096 {
                self.entries.insert(k);
            }
        }
        if before != self.entries.len() {
            self.save();
        }
    }
    fn save(&self) {
        let Some(file) = &self.file else { return };
        let tmp = file.with_extension("tmp");
        let result = std::fs::write(&tmp, serde_json::to_vec(&self.entries).unwrap())
            .and_then(|_| std::fs::rename(tmp, file));
        if let Err(e) = result {
            let _ = std::fs::remove_file(file);
            tracing::warn!("could not save VM branch permissions: {e}");
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub struct Command {
    pub old: String,
    pub new: String,
    pub refname: String,
}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct Push {
    pub cmds: Vec<Command>,
    pub caps: Vec<String>,
}

impl Push {
    fn has(&self, caps: &[&str]) -> bool {
        self.caps.iter().any(|c| caps.contains(&c.as_str()))
    }
}

/// All zeros: "no such ref", in either hash format.
fn none(id: &str) -> bool {
    id.bytes().all(|b| b == b'0')
}

pub fn glob(pat: &str, s: &str) -> bool {
    match pat.split_once('*') {
        None => pat == s,
        Some((pre, rest)) => {
            s.starts_with(pre) && (0..=s.len() - pre.len()).any(|i| glob(rest, &s[pre.len() + i..]))
        }
    }
}

/// Length of the packet at the start of `b`: `Some(0)` ends a list, `None` is not a length.
fn pkt_len(b: &[u8; 4]) -> Option<usize> {
    if !b.iter().all(u8::is_ascii_hexdigit) {
        return None;
    }
    let n = usize::from_str_radix(std::str::from_utf8(b).ok()?, 16).ok()?;
    (n == 0 || n >= 4).then_some(n)
}

/// What git itself accepts as the name of a ref.
fn valid_ref(r: &str) -> bool {
    r.starts_with("refs/")
        && !r.ends_with('.')
        && !r.contains("..")
        && !r.contains("@{")
        && !r
            .bytes()
            .any(|b| b <= b' ' || b == 0x7f || b"~^:?*[\\".contains(&b))
        && r.split('/')
            .all(|p| !p.is_empty() && !p.starts_with('.') && !p.ends_with(".lock"))
}

/// The ref updates at the start of a receive-pack request. Every line must be understood: what
/// is skipped here could still be a command to the server. The error comes with the
/// capabilities, as far as they were read, so that it can be answered in git's own terms.
pub fn parse_commands(body: &[u8], complete: bool) -> Result<Push, (&'static str, Push)> {
    let mut p = Push::default();
    match read_commands(body, complete, &mut p) {
        Ok(()) => Ok(p),
        Err(why) => Err((why, p)),
    }
}

fn read_commands(body: &[u8], complete: bool, p: &mut Push) -> Result<(), &'static str> {
    const BAD: &str = "malformed push request";
    let short = if complete || body.len() < MAX_COMMANDS {
        BAD
    } else {
        "push command list too large"
    };
    let id = |s: &str| (s.len() == 40 || s.len() == 64) && s.bytes().all(|b| b.is_ascii_hexdigit());
    let mut refs = HashSet::new();
    let mut i = 0;
    loop {
        let len = pkt_len(body.get(i..i + 4).ok_or(short)?.try_into().unwrap()).ok_or(BAD)?;
        if len == 0 {
            // git asks with an empty list whether a login is needed; it has nothing after it.
            return if p.cmds.is_empty() && !(i == 0 && complete && body.len() == 4) {
                Err(BAD)
            } else {
                Ok(())
            };
        }
        let line = body.get(i + 4..i + len).ok_or(short)?;
        i += len;
        let line = line.strip_suffix(b"\n").unwrap_or(line);
        let (text, caps) = match line.iter().position(|b| *b == 0) {
            Some(z) => (&line[..z], Some(&line[z + 1..])),
            None => (line, None),
        };
        if let Some(c) = caps {
            if !p.caps.is_empty() || !p.cmds.is_empty() {
                return Err(BAD);
            }
            let c = std::str::from_utf8(c).map_err(|_| BAD)?;
            p.caps = c.split_ascii_whitespace().map(String::from).collect();
        }
        let text = std::str::from_utf8(text).map_err(|_| BAD)?;
        if text.starts_with("push-cert") {
            return Err("signed pushes are not possible from a VM; push with --no-signed");
        }
        if let Some(s) = text.strip_prefix("shallow ") {
            if caps.is_some() || !id(s) {
                return Err(BAD);
            }
            continue;
        }
        let mut f = text.split(' ');
        let (Some(old), Some(new), Some(r), None) = (f.next(), f.next(), f.next(), f.next()) else {
            return Err(BAD);
        };
        if !id(old) || !id(new) || old.len() != new.len() || !valid_ref(r) || !refs.insert(r) {
            return Err(BAD);
        }
        p.cmds.push(Command {
            old: old.into(),
            new: new.into(),
            refname: r.into(),
        });
    }
}

fn pkt(data: &[u8]) -> Vec<u8> {
    let mut v = format!("{:04x}", data.len() + 4).into_bytes();
    v.extend_from_slice(data);
    v
}

/// A receive-pack result rejecting every command, in the framing the client asked for, so
/// git prints `! [remote rejected] main (…)` instead of a bare HTTP error.
fn rejection(p: &Push, why: &[(String, String)]) -> Vec<u8> {
    let mut report = pkt(b"unpack ok\n");
    for c in &p.cmds {
        let reason = why
            .iter()
            .find(|(r, _)| r == &c.refname)
            .map(|(_, w)| w.as_str())
            .unwrap_or("rejected with other refs by pocket");
        report.extend(pkt(format!("ng {} {reason}\n", c.refname).as_bytes()));
    }
    let said = why
        .iter()
        .map(|(r, w)| format!("pocket: push to {r} blocked: {w}\n"));
    framed(p, report, said.collect())
}

/// `report` as the client asked for it, with lines for its user.
fn framed(p: &Push, mut report: Vec<u8>, said: Vec<String>) -> Vec<u8> {
    report.extend_from_slice(b"0000");
    if !p.has(BANDS) {
        return report;
    }
    let mut out = vec![];
    for line in said {
        let mut m = vec![2u8];
        m.extend_from_slice(line.as_bytes());
        out.extend(pkt(&m));
    }
    for chunk in report.chunks(65_000) {
        let mut m = vec![1u8];
        m.extend_from_slice(chunk);
        out.extend(pkt(&m));
    }
    out.extend_from_slice(b"0000");
    out
}

const BANDS: &[&str] = &["side-band-64k", "side-band"];
const REPORTS: &[&str] = &["report-status", "report-status-v2"];
const RESULT: &str = "application/x-git-receive-pack-result";

pub const DEFAULT_PROTECTED: &[&str] = &["main", "master", "release/*", "trunk", "develop"];
pub const DEFAULT_ALLOW: &[&str] = &["pocket/*"];

/// Guard for a pocket: its origin's host plus GitHub when a GitHub credential is injected.
pub fn for_pocket(
    meta: &crate::daemon::Meta,
    hooks: &crate::inject::PocketHooks,
) -> Option<PushGuard> {
    let mut hosts: Vec<String> = meta.origin_host.iter().cloned().collect();
    let github = hooks
        .items
        .read()
        .unwrap()
        .iter()
        .any(|i| i.info.provider == "github");
    if github && !hosts.iter().any(|h| h == "github.com") {
        hosts.push("github.com".into());
    }
    if hosts.is_empty() {
        return None;
    }
    let s = |v: &[&str]| v.iter().map(|x| x.to_string()).collect::<Vec<_>>();
    let mut protected = if meta.git_protected.is_empty() {
        s(DEFAULT_PROTECTED)
    } else {
        meta.git_protected.clone()
    };
    if let Some(b) = &meta.base_branch
        && !protected.contains(b)
    {
        protected.push(b.clone());
    }
    Some(PushGuard {
        hosts,
        allow: if meta.git_allow_push.is_empty() {
            s(DEFAULT_ALLOW)
        } else {
            meta.git_allow_push.clone()
        },
        protected,
        created: hooks
            .daemon
            .upgrade()
            .map(|d| {
                Arc::new(Mutex::new(Branches::load(
                    d.paths.pocket_dir(&hooks.pocket_id).join("branches.json"),
                )))
            })
            .unwrap_or_default(),
    })
}

/// What a request to a guarded host has to do with pushing.
#[derive(Debug, PartialEq, Eq)]
enum Kind {
    Other,
    /// Asks what may be pushed.
    Offer,
    Push,
    /// Could be a push to the server, but not one written the way git does.
    Odd,
}

/// Whether some server could read the service's name in `s`: as a word of its own, in any case
/// and however often it is percent-encoded.
fn names_service(s: &str) -> bool {
    let mut s = s.to_string();
    for _ in 0..8 {
        let word = |c: char| c.is_ascii_alphanumeric() || "._-".contains(c);
        if s.split(|c| !word(c))
            .any(|w| w.trim_matches('.').eq_ignore_ascii_case(SERVICE))
        {
            return true;
        }
        let next = crate::inject::form_decoded(&s);
        if next == s {
            return false;
        }
        s = next;
    }
    true
}

fn kind(req: &ReqHead) -> Kind {
    if req.path.bytes().any(|b| b <= b' ' || b == 0x7f) || !clear_length(req) {
        return Kind::Odd;
    }
    let (path, query) = match req.path.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (req.path.as_str(), None),
    };
    if req.method == "POST" && query.is_none() && repo(path).is_some() {
        return Kind::Push;
    }
    let mut types = req.headers.iter();
    if names_service(path)
        || types.any(|(k, v)| k.eq_ignore_ascii_case("content-type") && names_type(v))
    {
        return Kind::Odd;
    }
    match query.is_some_and(names_service) {
        true if ["GET", "HEAD"].contains(&req.method.as_str()) => Kind::Offer,
        true => Kind::Odd,
        false => Kind::Other,
    }
}

fn names_type(v: &str) -> bool {
    v.to_ascii_lowercase().contains(SERVICE)
}

/// Whether every server sees the end of the body where pocket sees it.
fn clear_length(req: &ReqHead) -> bool {
    let all = |name: &str| -> Vec<&str> {
        let of = req.headers.iter();
        of.filter(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
            .collect()
    };
    match (&all("content-length")[..], &all("transfer-encoding")[..]) {
        ([], []) => true,
        ([n], []) => !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()),
        ([], [t]) => t.eq_ignore_ascii_case("chunked"),
        _ => false,
    }
}

/// The path of the repository a push goes to.
fn repo(path: &str) -> Option<&str> {
    path.strip_suffix(SERVICE)?.strip_suffix('/')
}

/// The decoded body prefix (receive-pack requests may be gzip-compressed); `None` for another
/// encoding.
fn decoded(req: &ReqHead, body: &[u8]) -> Option<Vec<u8>> {
    let mut encodings = req
        .headers
        .iter()
        .filter(|(k, _)| k.eq_ignore_ascii_case("content-encoding"));
    match (encodings.next(), encodings.next()) {
        (None, _) => return Some(body.to_vec()),
        (Some((_, e)), None) if e.eq_ignore_ascii_case("gzip") => {}
        _ => return None,
    }
    let mut out = vec![];
    let mut d = flate2::read::GzDecoder::new(body);
    let mut buf = [0u8; 8192];
    while let Ok(n) = std::io::Read::read(&mut d, &mut buf) {
        if n == 0 || out.len() > MAX_COMMANDS {
            break;
        }
        out.extend_from_slice(&buf[..n]);
    }
    Some(out)
}

fn refusal(reason: String, status: u16, content_type: &str, body: Vec<u8>) -> LocalResponse {
    LocalResponse {
        status,
        content_type: content_type.into(),
        extra_headers: vec![("Cache-Control".into(), "no-cache".into())],
        body,
        reason,
        denied: true,
    }
}

impl PushGuard {
    pub fn covers(&self, host: &str) -> bool {
        self.hosts
            .iter()
            .any(|h| crate::inject::host_matches(h, host))
    }

    pub fn body_needed(&self, host: &str, req: &ReqHead) -> usize {
        if self.covers(host) && kind(req) == Kind::Push {
            MAX_COMMANDS
        } else {
            0
        }
    }

    fn verdict(&self, repo: &str, c: &Command) -> Result<(), String> {
        let Some(branch) = c.refname.strip_prefix("refs/heads/") else {
            return Err("only branches can be pushed from a VM (no tags or other refs)".into());
        };
        if self.protected.iter().any(|p| glob(p, branch)) {
            return Err(if none(&c.new) {
                "deleting a protected branch".into()
            } else {
                "protected branch; push to a pocket/* branch and open a PR".into()
            });
        }
        if self.allow.iter().any(|p| glob(p, branch)) {
            return Ok(());
        }
        let created = self.created.lock().unwrap();
        if created.contains(&(repo.to_string(), branch.to_string())) {
            return Ok(());
        }
        // The server refuses this one if the branch exists.
        if none(&c.old) && !none(&c.new) {
            return Ok(());
        }
        Err("branch not created in this VM and not in git.allow_push".into())
    }

    /// `None` = forward; `Some` = answer locally (rejected push).
    pub fn check(
        &self,
        host: &str,
        req: &ReqHead,
        body: &[u8],
        complete: bool,
    ) -> Option<LocalResponse> {
        if !self.covers(host) {
            return None;
        }
        let plain = |why: &str| {
            let body = format!("blocked by pocket: {why}\n").into_bytes();
            Some(refusal(
                format!("push blocked: {why}"),
                403,
                "text/plain",
                body,
            ))
        };
        match kind(req) {
            Kind::Other | Kind::Offer => return None,
            Kind::Odd => {
                return plain("this could be a push, but is not written the way git does it");
            }
            Kind::Push => {}
        }
        // Nothing sent, nothing pushed: some ways to log in start like this.
        if complete && body.is_empty() {
            return None;
        }
        let Some(body) = decoded(req, body) else {
            return plain("malformed push request");
        };
        let p = match parse_commands(&body, complete) {
            Ok(p) => p,
            Err((why, p)) if p.has(REPORTS) => {
                let report = pkt(format!("unpack {why}\n").as_bytes());
                return Some(refusal(
                    format!("push blocked: {why}"),
                    200,
                    RESULT,
                    framed(&p, report, vec![format!("pocket: push blocked: {why}\n")]),
                ));
            }
            Err((why, _)) => return plain(why),
        };
        let at = place(host, req);
        let why: Vec<(String, String)> = p
            .cmds
            .iter()
            .filter_map(|c| self.verdict(&at, c).err().map(|w| (c.refname.clone(), w)))
            .collect();
        if why.is_empty() {
            return None;
        }
        let summary = why
            .iter()
            .map(|(r, w)| format!("{r}: {w}"))
            .collect::<Vec<_>>()
            .join("; ");
        Some(refusal(
            format!("push blocked: {summary}"),
            200,
            RESULT,
            rejection(&p, &why),
        ))
    }

    /// Prepares a request that [`PushGuard::check`] let through, and says what to do with the
    /// answer.
    pub fn forward(&self, host: &str, req: &mut ReqHead, body: &[u8], complete: bool) -> Forward {
        let mut f = Forward::default();
        if !self.covers(host) {
            return f;
        }
        match kind(req) {
            // Then git does not try to sign, or says itself that it cannot be done. No ref has a
            // space in its name, and the length stays the same.
            Kind::Offer => f.replace = Some((b" push-cert=", b" push-none=")),
            Kind::Push => {
                let p = decoded(req, body).and_then(|b| parse_commands(&b, complete).ok());
                f.report = p.and_then(|p| self.await_report(place(host, req), p));
            }
            _ => return f,
        }
        req.set_header("Accept-Encoding", "identity".into());
        f
    }

    fn await_report(&self, repo: String, p: Push) -> Option<Report> {
        let (mut new, mut gone) = (vec![], vec![]);
        let mut created = self.created.lock().unwrap();
        for c in &p.cmds {
            let Some(b) = c.refname.strip_prefix("refs/heads/") else {
                continue;
            };
            let key = (repo.clone(), b.to_string());
            if none(&c.new) {
                // Whoever makes it again may be someone else.
                if created.remove(&key) {
                    gone.push(key);
                }
            } else if none(&c.old) {
                new.push(key);
            }
        }
        if !p.has(REPORTS) || new.is_empty() && gone.is_empty() {
            return None;
        }
        let bands = p.has(BANDS);
        Some(Report {
            created: self.created.clone(),
            new,
            gone,
            refs: p.cmds.into_iter().map(|c| (c.refname, None)).collect(),
            last: None,
            unpacked: false,
            state: State::Head,
            size: 0,
            bands,
            outer: Packets::default(),
            inner: Packets::default(),
            gzip: None,
        })
    }
}

/// Names a repository in [`PushGuard::created`]. The address as it was written: the same one
/// leads to the same repository, whatever the server makes of it.
fn place(host: &str, req: &ReqHead) -> String {
    format!("{host}{}", repo(&req.path).unwrap_or(&req.path))
}

#[derive(Default)]
pub struct Forward {
    /// Replaced in the answer.
    pub replace: Option<(&'static [u8], &'static [u8])>,
    pub report: Option<Report>,
}

#[derive(Default)]
struct Packets(Vec<u8>);

impl Packets {
    /// Hands over each whole packet, `None` for the end of a list. `None`: these are no packets.
    fn feed(
        &mut self,
        data: &[u8],
        mut each: impl FnMut(Option<&[u8]>) -> Option<()>,
    ) -> Option<()> {
        self.0.extend_from_slice(data);
        let mut i = 0;
        while let Some(head) = self.0.get(i..i + 4) {
            let len = pkt_len(head.try_into().unwrap())?;
            if len == 0 {
                i += 4;
                each(None)?;
                continue;
            }
            let Some(p) = self.0.get(i + 4..i + len) else {
                break;
            };
            i += len;
            each(Some(p))?;
        }
        self.0.drain(..i);
        Some(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    Head,
    Body,
    /// Read to its end, or not a report pocket understands.
    Over,
}

/// Reads the server's report on a push. Only a branch that it calls made counts as made by the
/// VM; without a whole report nothing does.
pub struct Report {
    created: Created,
    /// Branches the push makes, and those of the VM that it deletes.
    new: Vec<(String, String)>,
    gone: Vec<(String, String)>,
    /// Every ref of the push, with what the server said about it.
    refs: Vec<(String, Option<bool>)>,
    last: Option<usize>,
    unpacked: bool,
    state: State,
    size: usize,
    bands: bool,
    outer: Packets,
    inner: Packets,
    gzip: Option<MultiGzDecoder<Vec<u8>>>,
}

impl Report {
    fn read(&mut self, data: &[u8]) -> Option<()> {
        if !self.bands {
            return self.report(data);
        }
        let mut outer = std::mem::take(&mut self.outer);
        outer.feed(data, |p| {
            if self.state == State::Over {
                return Some(());
            }
            match p?.split_first()? {
                (1, d) => self.report(d),
                (2, _) => Some(()),
                _ => None,
            }
        })?;
        self.outer = outer;
        Some(())
    }

    fn report(&mut self, data: &[u8]) -> Option<()> {
        self.size += data.len();
        if self.size > MAX_REPORT {
            return None;
        }
        let mut inner = std::mem::take(&mut self.inner);
        inner.feed(data, |p| match p {
            _ if self.state == State::Over => Some(()),
            None => {
                self.settle();
                Some(())
            }
            Some(line) => self.line(line),
        })?;
        self.inner = inner;
        Some(())
    }

    fn line(&mut self, line: &[u8]) -> Option<()> {
        let line = std::str::from_utf8(line).ok()?;
        let line = line.strip_suffix('\n').unwrap_or(line);
        if !self.unpacked {
            self.unpacked = line == "unpack ok";
            return self.unpacked.then_some(());
        }
        let (word, rest) = line.split_once(' ')?;
        let (name, ok) = match word {
            "ok" => (rest, true),
            "ng" => (rest.split(' ').next()?, false),
            // What was done differs from what was asked, for example under another name.
            "option" => {
                self.refs[self.last?].1 = Some(false);
                return Some(());
            }
            _ => return None,
        };
        let i = self.refs.iter().position(|(r, _)| r == name)?;
        if self.refs[i].1.replace(ok).is_some() {
            return None;
        }
        self.last = Some(i);
        Some(())
    }

    fn settle(&mut self) {
        self.state = State::Over;
        let said = |branch: &str| {
            let of = |r: &str| r.strip_prefix("refs/heads/") == Some(branch);
            self.refs.iter().find(|(r, _)| of(r)).and_then(|(_, s)| *s)
        };
        let mut created = self.created.lock().unwrap();
        created.extend(
            self.new
                .iter()
                .filter(|b| said(&b.1) == Some(true))
                .cloned(),
        );
        created.extend(
            self.gone
                .iter()
                .filter(|b| said(&b.1) == Some(false))
                .cloned(),
        );
    }
}

impl AnswerReader for Report {
    fn head(&mut self, status: u16, headers: &[(String, String)]) {
        let of = |name: &str| -> Vec<String> {
            let all = headers.iter().filter(|(k, _)| k.eq_ignore_ascii_case(name));
            all.map(|(_, v)| v.trim().to_ascii_lowercase()).collect()
        };
        let plain = match of("content-encoding")[..] {
            [] => true,
            [ref e] if e == "identity" => true,
            [ref e] if e == "gzip" => {
                self.gzip = Some(MultiGzDecoder::new(vec![]));
                true
            }
            _ => false,
        };
        if (400..500).contains(&status) {
            // Not carried out; git may try again with a login.
            self.created.lock().unwrap().extend(self.gone.drain(..));
        }
        self.state = if status == 200 && of("content-type") == [RESULT] && plain {
            State::Body
        } else {
            State::Over
        };
    }

    fn body(&mut self, data: &[u8]) {
        for part in data.chunks(1024) {
            if self.state != State::Body {
                return;
            }
            let read = match &mut self.gzip {
                None => self.read(part),
                Some(z) => match z.write_all(part).and_then(|()| z.flush()) {
                    Ok(()) => {
                        let plain = std::mem::take(z.get_mut());
                        self.read(&plain)
                    }
                    Err(_) => None,
                },
            };
            if read.is_none() {
                tracing::debug!("the answer to a push is not a report of git");
                self.state = State::Over;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn body(cmds: &[(&str, &str, &str)]) -> Vec<u8> {
        let mut b = vec![];
        for (i, (o, n, r)) in cmds.iter().enumerate() {
            let line = if i == 0 {
                format!("{o} {n} {r}\0report-status side-band-64k\n")
            } else {
                format!("{o} {n} {r}\n")
            };
            b.extend(pkt(line.as_bytes()));
        }
        b.extend_from_slice(b"0000PACK....");
        b
    }

    fn guard() -> PushGuard {
        PushGuard {
            hosts: vec!["github.com".into()],
            allow: vec!["pocket/*".into()],
            protected: vec!["main".into(), "master".into(), "release/*".into()],
            created: Default::default(),
        }
    }

    fn req() -> ReqHead {
        ReqHead {
            method: "POST".into(),
            path: "/o/r.git/git-receive-pack".into(),
            headers: vec![],
        }
    }

    const ZERO: &str = "0000000000000000000000000000000000000000";
    const A: &str = "1111111111111111111111111111111111111111";
    const B: &str = "2222222222222222222222222222222222222222";

    #[test]
    fn protected_refs_blocked_allowed_pass() {
        let g = guard();
        let r = req();
        assert!(
            g.check(
                "github.com",
                &r,
                &body(&[(A, B, "refs/heads/pocket/x")]),
                true
            )
            .is_none()
        );
        let blocked = g
            .check("github.com", &r, &body(&[(A, B, "refs/heads/main")]), true)
            .unwrap();
        assert!(blocked.denied && blocked.reason.contains("protected"));
        assert!(String::from_utf8_lossy(&blocked.body).contains("ng refs/heads/main"));
        let del = g
            .check(
                "github.com",
                &r,
                &body(&[(A, ZERO, "refs/heads/release/1")]),
                true,
            )
            .unwrap();
        assert!(
            del.reason.contains("deleting a protected branch"),
            "{}",
            del.reason
        );
        assert!(
            g.check("github.com", &r, &body(&[(A, B, "refs/tags/v1")]), true)
                .is_some()
        );
        // Mixed push: everything is rejected.
        assert!(
            g.check(
                "github.com",
                &r,
                &body(&[(A, B, "refs/heads/pocket/x"), (A, B, "refs/heads/main")]),
                true
            )
            .is_some()
        );
        // A new branch may be created, then updated; an existing foreign one may not.
        assert!(
            g.check(
                "github.com",
                &r,
                &body(&[(ZERO, B, "refs/heads/feat")]),
                true
            )
            .is_none()
        );
        report(
            &g,
            &body(&[(ZERO, B, "refs/heads/feat")]),
            &[&answer("ok refs/heads/feat")],
        );
        assert!(
            g.check("github.com", &r, &body(&[(B, A, "refs/heads/feat")]), true)
                .is_none()
        );
        assert!(
            g.check("github.com", &r, &body(&[(A, B, "refs/heads/other")]), true)
                .is_some()
        );
        assert!(
            g.check("gitlab.com", &r, &body(&[(A, B, "refs/heads/main")]), true)
                .is_none()
        );
        assert!(g.check("github.com", &r, b"garbage", true).is_some());
    }

    #[test]
    fn globs() {
        assert!(glob("pocket/*", "pocket/a/b"));
        assert!(glob("release/*", "release/1.0"));
        assert!(!glob("release/*", "releases"));
        assert!(glob("main", "main") && !glob("main", "main2"));
    }

    const RP: &str = "/o/r.git/git-receive-pack";

    fn at(method: &str, path: &str) -> ReqHead {
        ReqHead {
            method: method.into(),
            path: path.into(),
            headers: vec![],
        }
    }

    fn lines(lines: &[&[u8]]) -> Vec<u8> {
        let mut b: Vec<u8> = lines.iter().flat_map(|l| pkt(l)).collect();
        b.extend_from_slice(b"0000");
        b
    }

    /// A whole report on one ref, in the way of side-band-64k.
    fn answer(line: &str) -> Vec<u8> {
        let inner = lines(&[b"unpack ok\n", format!("{line}\n").as_bytes()]);
        let mut out = pkt(b"\x02hello from a hook\n");
        out.extend(pkt(b"\x01"));
        for c in inner.chunks(7) {
            out.extend(pkt(&[&[1], c].concat()));
        }
        out.extend_from_slice(b"0000");
        out
    }

    fn result() -> Vec<(String, String)> {
        vec![("Content-Type".into(), RESULT.into())]
    }

    fn report(g: &PushGuard, push: &[u8], parts: &[&[u8]]) {
        if let Some(mut r) = g.forward("github.com", &mut req(), push, true).report {
            r.head(200, &result());
            parts.iter().for_each(|p| r.body(p));
        }
    }

    #[test]
    fn what_the_guard_does_not_understand_is_refused() {
        let g = guard();
        let main = format!("{A} {B} refs/heads/main\n");
        let ok = format!("{A} {B} refs/heads/pocket/x");
        let with = |s: &str| format!("{s}\0report-status side-band-64k\n").into_bytes();
        let cert = format!("push-cert x\n\n{main}");
        let shallow = format!("shallow {A}");
        let refused = |b: &[u8]| g.check("github.com", &req(), b, true);
        for b in [
            lines(&[&with("push-cert"), cert.as_bytes(), b"push-cert-end\n"]),
            lines(&[&with("push-cert\n"), cert.as_bytes(), b"push-cert-end\n"]),
            lines(&[cert.as_bytes()]),
            lines(&[&with(&format!("shallow {main}"))]),
            lines(&[format!("shallow {A} {main}").as_bytes(), &with(&ok)]),
            lines(&[shallow.as_bytes()]),
            lines(&[&with(&ok), format!("{main}\0x").as_bytes()]),
            lines(&[&with(&ok), b""]),
            lines(&[&with(&ok), with(&ok).as_slice()]),
            lines(&[
                &with(&ok),
                format!("{B} {A} refs/heads/pocket/x").as_bytes(),
            ]),
            lines(&[&with(&format!("{A} {B} refs/heads/pocket/../main"))]),
            lines(&[&with(&format!("{A} {B} refs/heads/pocket//x"))]),
            lines(&[&with(&format!("{A} {B} refs/heads/pocket/x\n"))]),
            [b"0000", lines(&[main.as_bytes()]).as_slice()].concat(),
            [b"0001", lines(&[main.as_bytes()]).as_slice()].concat(),
            b"0000PACK".to_vec(),
            b"+004".to_vec(),
        ] {
            let text = String::from_utf8_lossy(&b).into_owned();
            assert!(refused(&b).is_some_and(|r| r.denied), "{text}");
        }
        // Said in a way git shows.
        let r = refused(&lines(&[&with("push-cert"), cert.as_bytes()])).unwrap();
        let text = String::from_utf8_lossy(&r.body).into_owned();
        assert!(r.status == 200 && text.contains("unpack signed"), "{text}");

        let passes = |b: &[u8]| refused(b).is_none();
        assert!(
            passes(b"0000"),
            "git asks this way whether it needs a login"
        );
        assert!(passes(b""));
        assert!(g.check("github.com", &req(), b"0000", false).is_some());
        assert!(passes(&lines(&[shallow.as_bytes(), &with(&ok)])));
        let mut options = lines(&[&with(&ok)]);
        options.extend(lines(&[b"ci.skip"]));
        options.extend_from_slice(b"PACK....");
        assert!(passes(&options));
        let long = "3".repeat(64);
        assert!(passes(&lines(&[&with(&format!(
            "{} {long} refs/heads/new",
            "0".repeat(64)
        ))])));
    }

    #[test]
    fn no_other_way_to_write_the_address_gets_past_the_guard() {
        let g = guard();
        let push = body(&[(A, B, "refs/heads/main")]);
        let refused = |r: &ReqHead| g.check("github.com", r, &push, true).is_some();
        for p in [
            "/o/r.git/git-receive-pac%6b",
            "/o/r.git/git-receive-pac%6B",
            "/o/r.git/%67it-receive-pack",
            "/o/r.git/git-receive-pac%256b",
            "/o/r.git/git-receive-pac%25256b",
            "/o/r.git%2fgit-receive-pack",
            "/o/r.git/git-receive-pack/",
            "/o/r.git/git-receive-pack//",
            "/o/r.git/git-receive-pack/.",
            "/o/r.git/x/../git-receive-pack/",
            "/o/r.git/git-receive-pack/x/..",
            "/o/r.git/git-receive-pack%2f",
            "/o/r.git/git-receive-pack#x",
            "/o/r.git/git-receive-pack%23x",
            "/o/r.git/git-receive-pack;a=b",
            "/o/r.git/git-receive-pack%3bx",
            "/o/r.git/git-receive-pack%00",
            "/o/r.git/git-receive-pack%20",
            "/o/r.git/git-receive-pack.",
            "/o/r.git\\git-receive-pack",
            "/o/r.git/Git-Receive-Pack",
            "/o/r.git/git-receive-pack?",
            "/o/r.git/git-receive-pack?a=b",
            "/o/r.git/git-receive-pack%3fa",
            "/o/r.git?service=git-receive-pack",
            "/o/r.git?/git-receive-pac%6b",
            "/x\tHTTP/1.1\nPOST\t/o/r.git/git-receive-pack",
            "/o//r.git//git-receive-pack",
            RP,
        ] {
            assert!(refused(&at("POST", p)), "{p}");
        }
        for m in ["GET", "PUT", "PATCH", "HEAD", "OPTIONS"] {
            assert!(refused(&at(m, RP)), "{m}");
        }
        let with = |path: &str, h: &[(&str, &str)]| ReqHead {
            headers: h
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect(),
            ..at("POST", path)
        };
        let kind = "application/x-git-receive-pack-request";
        assert!(refused(&with("/strange", &[("content-type", kind)])));
        let ok = body(&[(A, B, "refs/heads/pocket/x")]);
        for h in [
            &[("Content-Length", "9"), ("Transfer-Encoding", "chunked")][..],
            &[("Content-Length", "9"), ("content-length", "8")],
            &[("Content-Length", "+9")],
            &[("Transfer-Encoding", "chunked, identity")],
            &[("Content-Encoding", "br")],
            &[("Content-Encoding", "x-gzip")],
            &[
                ("Content-Encoding", "identity"),
                ("Content-Encoding", "gzip"),
            ],
        ] {
            let r = with(RP, h);
            assert!(g.check("github.com", &r, &ok, true).is_some(), "{h:?}");
        }

        let passes = |r: &ReqHead| g.check("github.com", r, b"", true).is_none();
        for (m, p) in [
            ("GET", "/o/r.git/info/refs?service=git-receive-pack"),
            ("GET", "/o/r.git/info/refs?service=git-upload-pack"),
            ("POST", "/o/r.git/git-upload-pack"),
            ("POST", "/o/r.git/info/lfs/objects/batch"),
            (
                "GET",
                "/git/git/blob/master/Documentation/git-receive-pack.adoc",
            ),
            ("GET", "/search?q=git-receive-pack&type=code"),
            ("GET", "/o/r/compare/main...feat%2Fx?a=100%25"),
        ] {
            assert!(passes(&at(m, p)), "{m} {p}");
        }
        // A space in the name of a repository is ordinary.
        let spaced = at("POST", "/My%20Project/_git/r/git-receive-pack");
        assert!(g.check("github.com", &spaced, &ok, true).is_none());
        assert_eq!(g.body_needed("github.com", &spaced), MAX_COMMANDS);
    }

    #[test]
    fn a_branch_is_the_vms_only_once_the_server_says_so() {
        const REF: &str = "refs/heads/colleague";
        let create = body(&[(ZERO, B, REF)]);
        let own = |g: &PushGuard| {
            let on = |old, new| {
                let b = body(&[(old, new, REF)]);
                g.check("github.com", &req(), &b, true).is_none()
            };
            let (force, delete) = (on(A, B), on(A, ZERO));
            assert_eq!(force, delete);
            force
        };
        let ok = answer(&format!("ok {REF}"));
        let raw =
            |l: &[&[u8]]| [pkt(&[&[1], lines(l).as_slice()].concat()), b"0000".to_vec()].concat();
        let said = format!("ok {REF}\n").into_bytes();
        for (not, a) in [
            ("refused", answer(&format!("ng {REF} already exists"))),
            ("another ref", answer("ok refs/heads/other")),
            ("half", ok[..ok.len() - 14].to_vec()),
            ("no unpack line", raw(&[&said])),
            ("failed", raw(&[b"unpack failed\n", &said])),
            ("twice", raw(&[b"unpack ok\n", &said, &said])),
            (
                "elsewhere",
                raw(&[b"unpack ok\n", &said, b"option refname refs/heads/x\n"]),
            ),
            ("no bands", lines(&[b"unpack ok\n", &said])),
            (
                "only said",
                pkt(&[&[2], lines(&[b"unpack ok\n", &said]).as_slice()].concat()),
            ),
            ("broken off", pkt(&[&[3], said.as_slice()].concat())),
            ("noise", b"ok refs/heads/colleague\n".repeat(99)),
            ("endless", raw(&[b"unpack ok\n"]).repeat(3)),
            ("nothing", vec![]),
        ] {
            let g = guard();
            report(&g, &create, &[&a]);
            assert!(!own(&g), "{not}");
        }
        // However it arrives.
        for n in 1..ok.len() {
            let g = guard();
            report(&g, &create, &ok.chunks(n).collect::<Vec<_>>());
            assert!(own(&g), "in parts of {n}");
        }
        let hooks = pkt(&[&[2u8], [b'.'; 60_000].as_slice()].concat()).repeat(50);
        let g = guard();
        report(&g, &create, &[&hooks, &ok]);
        assert!(own(&g), "after 3 MB from a hook");

        // The server's head counts too.
        for (status, more, mine) in [
            (200, None, true),
            (201, None, false),
            (200, Some(("Content-Type", "text/html")), false),
            (200, Some(("Content-Encoding", "br")), false),
        ] {
            let g = guard();
            let mut r = g
                .forward("github.com", &mut req(), &create, true)
                .report
                .unwrap();
            let mut h = result();
            h.extend(more.map(|(k, v)| (k.to_string(), v.to_string())));
            r.head(status, &h);
            r.body(&ok);
            assert_eq!(own(&g), mine, "{status} {more:?}");
        }
        let g = guard();
        let mut r = g
            .forward("github.com", &mut req(), &create, true)
            .report
            .unwrap();
        let mut h = result();
        h.push(("Content-Encoding".into(), "gzip".into()));
        r.head(200, &h);
        let mut z = flate2::write::GzEncoder::new(vec![], Default::default());
        z.write_all(&ok).unwrap();
        z.finish().unwrap().chunks(5).for_each(|c| r.body(c));
        assert!(own(&g), "compressed");

        // Without side bands, and without any report.
        let ask = |caps: &str| lines(&[format!("{ZERO} {B} {REF}\0{caps}").as_bytes()]);
        let plain = lines(&[b"unpack ok\n", &said]);
        for (caps, mine) in [("report-status-v2", true), ("ofs-delta", false)] {
            let g = guard();
            report(&g, &ask(caps), &[&plain]);
            assert_eq!(own(&g), mine, "{caps}");
        }

        // It belongs to one repository, and only as long as it is there.
        let g = guard();
        report(&g, &create, &[&ok]);
        let update = body(&[(A, B, REF)]);
        let other = at("POST", "/o/other.git/git-receive-pack");
        assert!(g.check("github.com", &other, &update, true).is_some());
        let delete = body(&[(B, ZERO, REF)]);
        report(&g, &delete, &[&answer(&format!("ng {REF} hook declined"))]);
        assert!(own(&g));
        let mut r = g
            .forward("github.com", &mut req(), &delete, true)
            .report
            .unwrap();
        r.head(401, &[]);
        assert!(own(&g));
        report(&g, &delete, &[&ok]);
        assert!(!own(&g));
    }

    /// Serves `root` with git's own server behind the guard, as the proxy does.
    fn serve(root: std::path::PathBuf, g: PushGuard) -> u16 {
        use std::io::{BufRead, BufReader, Read};
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let one = move |s: std::net::TcpStream, root: &std::path::Path, g: &PushGuard| {
            let mut from = BufReader::new(s.try_clone().unwrap());
            let mut line = || {
                let mut l = String::new();
                from.read_line(&mut l).unwrap();
                l.trim_end().to_string()
            };
            let first = line();
            let mut f = first.split(' ');
            let mut r = at(f.next().unwrap(), f.next().unwrap_or("/"));
            loop {
                let l = line();
                let Some((k, v)) = l.split_once(": ") else {
                    break;
                };
                r.headers.push((k.to_lowercase(), v.into()));
            }
            r.headers.retain(|(k, _)| k != "expect");
            let mut body = vec![];
            if r.header("transfer-encoding").is_some() {
                loop {
                    let mut size = String::new();
                    from.read_line(&mut size).unwrap();
                    let n = usize::from_str_radix(size.trim(), 16).unwrap();
                    let mut chunk = vec![0; n + 2];
                    from.read_exact(&mut chunk).unwrap();
                    body.extend_from_slice(&chunk[..n]);
                    if n == 0 {
                        break;
                    }
                }
            } else if let Some(n) = r.header("content-length") {
                body.resize(n.parse().unwrap(), 0);
                from.read_exact(&mut body).unwrap();
            }
            let mut s = s;
            let need = g.body_needed("127.0.0.1", &r).min(body.len());
            let (seen, complete) = (&body[..need], need == body.len());
            if let Some(a) = g.check("127.0.0.1", &r, seen, complete) {
                let head = format!(
                    "HTTP/1.1 {} X\r\nContent-Type: {}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    a.status,
                    a.content_type,
                    a.body.len()
                );
                s.write_all(&[head.as_bytes(), &a.body].concat()).unwrap();
                return;
            }
            let f = g.forward("127.0.0.1", &mut r, seen, complete);
            let (path, query) = r.path.split_once('?').unwrap_or((&r.path, ""));
            let mut c = std::process::Command::new("git")
                .arg("http-backend")
                .env("GIT_PROJECT_ROOT", root)
                .env("GIT_HTTP_EXPORT_ALL", "1")
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .env("REMOTE_USER", "x")
                .env("REQUEST_METHOD", &r.method)
                .env("PATH_INFO", path)
                .env("QUERY_STRING", query)
                .env("CONTENT_TYPE", r.header("content-type").unwrap_or(""))
                .env(
                    "HTTP_CONTENT_ENCODING",
                    r.header("content-encoding").unwrap_or(""),
                )
                .stdin(std::process::Stdio::piped())
                .stdout(std::process::Stdio::piped())
                .spawn()
                .unwrap();
            let _ = c.stdin.take().unwrap().write_all(&body);
            let mut out = c.wait_with_output().unwrap().stdout;
            if let Some((a, b)) = f.replace {
                for i in 0..out.len() - a.len() {
                    if out[i..].starts_with(a) {
                        out[i..i + a.len()].copy_from_slice(b);
                    }
                }
            }
            let end = out.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
            if let Some(mut r) = f.report {
                r.head(200, &result());
                r.body(&out[end..]);
            }
            s.write_all(b"HTTP/1.1 200 OK\r\nConnection: close\r\n")
                .unwrap();
            s.write_all(&out).unwrap();
        };
        std::thread::spawn(move || {
            for s in l.incoming() {
                one(s.unwrap(), &root, &g);
            }
        });
        port
    }

    #[test]
    fn pushes_of_a_real_git() {
        let dir = std::env::temp_dir().join(format!("pocket-guard-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let git = |args: &[&str]| {
            let o = std::process::Command::new("git")
                .args([
                    "-c",
                    "user.name=t",
                    "-c",
                    "user.email=t@t",
                    "-c",
                    "init.defaultBranch=main",
                ])
                .args(args)
                .current_dir(&dir)
                .env("HOME", &dir)
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .env("GIT_TERMINAL_PROMPT", "0")
                .stdin(std::process::Stdio::null())
                .output()
                .unwrap();
            let text = [o.stdout, o.stderr].concat();
            (
                o.status.success(),
                String::from_utf8_lossy(&text).into_owned(),
            )
        };
        let run = |args: &[&str]| {
            let (ok, text) = git(args);
            assert!(ok, "git {args:?}: {text}");
            text
        };
        run(&["init", "-q", "--bare", "r.git"]);
        for (k, v) in [
            ("http.receivepack", "true"),
            ("receive.certNonceSeed", "seed"),
            ("receive.advertisePushOptions", "true"),
            ("receive.autogc", "false"),
        ] {
            run(&["-C", "r.git", "config", k, v]);
        }
        run(&["init", "-q", "w"]);
        run(&["-C", "w", "commit", "-q", "--allow-empty", "-m", "one"]);
        run(&[
            "-C",
            "w",
            "push",
            "-q",
            "../r.git",
            "main",
            "main:colleague",
        ]);
        std::fs::write(
            dir.join("w/big"),
            (0..90_000u32)
                .flat_map(|i| i.wrapping_mul(2_654_435_761).to_le_bytes())
                .collect::<Vec<_>>(),
        )
        .unwrap();
        run(&["-C", "w", "add", "."]);
        run(&["-C", "w", "commit", "-q", "-m", "two"]);
        let g = PushGuard {
            hosts: vec!["127.0.0.1".into()],
            ..guard()
        };
        let url = format!("http://127.0.0.1:{}/r.git", serve(dir.clone(), g));
        let push =
            |more: &[&str], what: &str| git(&[&["-C", "w", "push"], more, &[&url, what]].concat());
        let yes = |more: &[&str], what: &str| {
            let (ok, text) = push(more, what);
            assert!(ok, "{more:?} {what}: {text}");
        };
        let no = |more: &[&str], what: &str, why: &str| {
            let (ok, text) = push(more, what);
            assert!(!ok && text.contains(why), "{more:?} {what}: {text}");
        };
        yes(&[], "main:pocket/a");
        yes(&["-o", "ci.skip"], "main:pocket/b");
        yes(&["--signed=if-asked"], "main:pocket/c");
        no(
            &["--signed=yes"],
            "main:pocket/d",
            "does not support --signed",
        );
        no(&[], "main:main", "protected branch");
        no(&["--force"], "main:colleague", "not created in this VM");
        // Made here, then changed, forced and deleted here.
        yes(&[], "main~1:refs/heads/feat");
        yes(&[], "main:feat");
        yes(&["--force"], "main~1:refs/heads/feat");
        yes(&["--delete"], "feat");
        // Large ones come in chunks, after an empty question.
        run(&["-C", "w", "config", "http.postBuffer", "65536"]);
        yes(&[], "main:large");
        yes(&["--force"], "main~1:refs/heads/large");
        // Asks for a branch that is there already, whatever git says of it.
        let one = run(&["-C", "r.git", "rev-parse", "colleague"]);
        let two = run(&["-C", "w", "rev-parse", "main"]);
        assert_ne!(one, two);
        let raw = lines(&[
            format!("{ZERO} {} refs/heads/colleague\0report-status", two.trim()).as_bytes(),
        ]);
        std::fs::write(dir.join("raw"), [raw.as_slice(), &empty_pack()].concat()).unwrap();
        let o = std::process::Command::new("curl")
            .args([
                "-s",
                "--noproxy",
                "*",
                "-H",
                "Content-Type: application/x-git-receive-pack-request",
            ])
            .args(["--data-binary", "@raw", &format!("{url}/git-receive-pack")])
            .current_dir(&dir)
            .output()
            .unwrap();
        let text = String::from_utf8_lossy(&o.stdout).into_owned();
        assert!(text.contains("ng refs/heads/colleague"), "{text}");
        no(&["--force"], "main:colleague", "not created in this VM");
        no(&["--delete"], "colleague", "not created in this VM");
        assert_eq!(run(&["-C", "r.git", "rev-parse", "colleague"]), one);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    fn empty_pack() -> Vec<u8> {
        let mut p = b"PACK\0\0\0\x02\0\0\0\0".to_vec();
        let sum = ring::digest::digest(&ring::digest::SHA1_FOR_LEGACY_USE_ONLY, &p);
        p.extend_from_slice(sum.as_ref());
        p
    }
}
