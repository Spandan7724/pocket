//! Keeps what tests download from package registries in `<assets>/test-downloads`. The VMs
//! still install everything from scratch through pocket's filter; only the way from pocketd to
//! the registry is short. `POCKET_TEST_FRESH=1` goes to the real registries instead.

use std::fs::{self, File};
use std::io::{self, Read, Seek, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

use sha2::{Digest, Sha256};

use crate::cli::Env;
use crate::fake::{self, Req};

const HOSTS: &[&str] = &[
    "registry.npmjs.org",
    "pypi.org",
    "files.pythonhosted.org",
    "index.crates.io",
    "static.crates.io",
    "static.rust-lang.org",
    "downloads.claude.ai",
    "nodejs.org",
    "go.dev",
    "dl.google.com",
    "github.com",
    "mise-versions.jdx.dev",
    "mirror.gcr.io",
];

/// Answers that can change, such as "the latest version", are asked again after this long.
const LISTING_AGE: Duration = Duration::from_secs(24 * 3600);

pub fn cached(env: Env) -> Env {
    if fresh() {
        return env;
    }
    with(
        env,
        &[],
        Arc::new(|_, _| Err(io::ErrorKind::NotFound.into())),
    )
    .0
}

fn fresh() -> bool {
    std::env::var_os("POCKET_TEST_FRESH").is_some_and(|v| v == "1")
}

/// Like [`cached`], with `names` answered by `play`.
pub fn with(env: Env, names: &[&str], play: fake::Raw) -> (Env, fake::Fake) {
    let hosts: &[&str] = if fresh() { &[] } else { HOSTS };
    let dir = env.assets.join("test-downloads");
    fs::create_dir_all(&dir).unwrap();
    let agent: ureq::Agent = ureq::Agent::config_builder()
        .http_status_as_error(false)
        .timeout_connect(Some(Duration::from_secs(15)))
        .timeout_recv_response(Some(Duration::from_secs(60)))
        .build()
        .into();
    let f = fake::serve(
        &[hosts, names].concat(),
        &env.root.join("downloads"),
        Arc::new(move |req, out| {
            if HOSTS.contains(&req.sni.as_str()) {
                answer(&agent, &dir, req, out)
            } else {
                play(req, out)
            }
        }),
    );
    let env = env
        .set("POCKETD_TEST_UPSTREAM", &f.upstream_env())
        .set("POCKETD_TEST_OPEN", &hosts.join(","))
        .set("SSL_CERT_FILE", f.ca_file.to_str().unwrap());
    (env, f)
}

/// The version is part of the address.
fn fixed(req: &Req) -> bool {
    let p = req.path.split('?').next().unwrap();
    [".tgz", ".whl", ".crate", ".tar.gz", ".tar.xz", ".tar.zst"]
        .iter()
        .any(|e| p.ends_with(e))
        || (req.sni == "static.crates.io" && p.ends_with("/download"))
        || (req.sni == "mirror.gcr.io" && p.contains("/sha256:"))
        || (req.sni == "downloads.claude.ai"
            && p.split('/')
                .any(|s| s.contains('.') && s.starts_with(|c: char| c.is_ascii_digit())))
}

fn kept(req: &Req, file: &Path) -> Option<File> {
    let f = File::open(file).ok()?;
    let age = f.metadata().ok()?.modified().ok()?.elapsed().ok();
    (fixed(req) || age.is_some_and(|a| a < LISTING_AGE)).then_some(f)
}

fn head(out: &mut dyn Write, status: u16, kind: &str, len: u64) -> io::Result<()> {
    write!(
        out,
        "HTTP/1.1 {status} X\r\nContent-Type: {kind}\r\nContent-Length: {len}\r\n\r\n"
    )
}

fn answer(agent: &ureq::Agent, dir: &Path, req: &Req, out: &mut dyn Write) -> io::Result<()> {
    let url = format!("https://{}{}", req.sni, req.path);
    // Tokens for a registry are short-lived.
    let asks_git = req.method == "POST" && req.path.ends_with("/git-upload-pack");
    let readable =
        asks_git || (req.method == "GET" || req.method == "HEAD") && !req.path.contains("/token");
    let accept = req.header("accept").unwrap_or_else(|| "*/*".into());
    let mut asked = format!("{} {url} {accept}", req.method).into_bytes();
    if asks_git {
        asked.extend(&req.body);
    }
    let key: String = Sha256::digest(asked)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let file = dir.join(key);
    if readable && let Some(mut f) = kept(req, &file) {
        // `<length> <content type>\n`, then the body.
        let mut line = Vec::new();
        let mut b = [0u8];
        while f.read(&mut b)? == 1 && b[0] != b'\n' {
            line.push(b[0]);
        }
        let line = String::from_utf8(line).map_err(io::Error::other)?;
        let (len, kind) = line.split_once(' ').ok_or(io::ErrorKind::InvalidData)?;
        head(out, 200, kind, len.parse().map_err(io::Error::other)?)?;
        io::copy(&mut f, out)?;
        return Ok(());
    }

    eprintln!("downloading {} {url}", req.method);
    let mut b = ureq::http::Request::builder()
        .method(req.method.as_str())
        .uri(&url)
        .header("accept", accept)
        .header("accept-encoding", "identity");
    for h in ["user-agent", "content-type"] {
        if let Some(v) = req.header(h) {
            b = b.header(h, v);
        }
    }
    let r = if readable && !asks_git {
        agent.run(b.body(()).map_err(io::Error::other)?)
    } else {
        agent.run(b.body(req.body.clone()).map_err(io::Error::other)?)
    };
    let mut resp = match r {
        Ok(r) => r,
        Err(e) => {
            let text = format!("test download cache: {url}: {e}");
            head(out, 502, "text/plain", text.len() as u64)?;
            return out.write_all(text.as_bytes());
        }
    };
    let status = resp.status().as_u16();
    let header = |n: &str| Some(resp.headers().get(n)?.to_str().ok()?.to_string());
    let kind = header("content-type").unwrap_or_else(|| "application/octet-stream".into());
    let known = header("content-length").and_then(|v| v.parse::<u64>().ok());
    let no_body = req.method == "HEAD" || matches!(status, 204 | 304);
    let known = known.or(no_body.then_some(0));
    let mut body = resp.body_mut().with_config().limit(u64::MAX).reader();
    // Passed on as it comes, as clients give up on a server that says nothing for long.
    match known {
        Some(n) => head(out, status, &kind, n)?,
        None => write!(
            out,
            "HTTP/1.1 {status} X\r\nContent-Type: {kind}\r\nTransfer-Encoding: chunked\r\n\r\n"
        )?,
    }

    static N: AtomicU32 = AtomicU32::new(0);
    let part = Part(dir.join(format!(
        "part-{}-{}",
        std::process::id(),
        N.fetch_add(1, Ordering::Relaxed)
    )));
    let mut f = File::create(&part.0)?;
    writeln!(f, "{:020} {kind}", known.unwrap_or(0))?;
    let mut buf = vec![0u8; 256 * 1024];
    let mut got = 0;
    loop {
        let n = body.read(&mut buf)?;
        if known.is_none() {
            write!(out, "{n:x}\r\n")?;
        }
        out.write_all(&buf[..n])?;
        if known.is_none() {
            out.write_all(b"\r\n")?;
        }
        out.flush()?;
        if n == 0 {
            break;
        }
        got += n as u64;
        f.write_all(&buf[..n])?;
    }
    match known {
        Some(n) if req.method != "HEAD" && got != n => {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        Some(_) => {}
        None => {
            f.rewind()?;
            write!(f, "{got:020}")?;
        }
    }
    if readable && status == 200 {
        fs::rename(&part.0, &file)?;
    }
    Ok(())
}

struct Part(PathBuf);

impl Drop for Part {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}
