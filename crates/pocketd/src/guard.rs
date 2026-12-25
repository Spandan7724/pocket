//! Push guardrails (SECURITY.md §Git, D22): smart-HTTP `git-receive-pack` requests to the
//! pocket's git hosts are parsed before anything reaches the remote. A guest may push only to
//! allowed ref patterns (default `refs/heads/pocket/*`) and to branches it created itself;
//! protected refs (`main`, `master`, `release/*`, the default branch) can never be updated,
//! force-pushed or deleted from a pocket.

use std::collections::HashSet;
use std::sync::{Arc, Mutex};

use pocket_net::mitm::{LocalResponse, ReqHead};

const MAX_COMMANDS: usize = 64 * 1024;
const SERVICE: &str = "git-receive-pack";

#[derive(Debug, Clone)]
pub struct PushGuard {
    pub hosts: Vec<String>,
    /// Branch patterns (`pocket/*`, `feature`); `*` matches within and across `/`.
    pub allow: Vec<String>,
    pub protected: Vec<String>,
    /// Branches the guest created through the proxy (shared across clones of the guard).
    pub created: Arc<Mutex<Vec<String>>>,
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
        created: Default::default(),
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

    fn verdict(&self, c: &Command) -> Result<(), String> {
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
        if created.iter().any(|b| b == branch) {
            return Ok(());
        }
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
        let why: Vec<(String, String)> = p
            .cmds
            .iter()
            .filter_map(|c| self.verdict(c).err().map(|w| (c.refname.clone(), w)))
            .collect();
        if why.is_empty() {
            let mut created = self.created.lock().unwrap();
            for c in &p.cmds {
                if none(&c.old)
                    && let Some(b) = c.refname.strip_prefix("refs/heads/")
                    && !created.iter().any(|x| x == b)
                {
                    created.push(b.to_string());
                }
            }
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
    pub fn forward(&self, host: &str, req: &mut ReqHead) -> Forward {
        let mut f = Forward::default();
        if self.covers(host) && kind(req) == Kind::Offer {
            // Then git does not try to sign, or says itself that it cannot be done. No ref has a
            // space in its name, and the length stays the same.
            f.replace = Some((b" push-cert=", b" push-none="));
            req.set_header("Accept-Encoding", "identity".into());
        }
        f
    }
}

#[derive(Default)]
pub struct Forward {
    /// Replaced in the answer.
    pub replace: Option<(&'static [u8], &'static [u8])>,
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
}
