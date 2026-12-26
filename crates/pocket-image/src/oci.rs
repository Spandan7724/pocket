//! OCI distribution client (pull only) and the digest-addressed erofs image cache.

use std::fs::{self, File};
use std::io::{self, BufReader, BufWriter, Read, Write};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

use serde::Deserialize;
use sha2::{Digest, Sha256};

use crate::download::body;
use crate::layers;

const MAX_MANIFEST: u64 = 4 << 20;
const MAX_RETRIES: u32 = 8;
/// Rounds in which no source could be reached at all: more looks like no network.
const MAX_UNREACHABLE: u32 = 2;
const MAX_BLOB_ATTEMPTS: u32 = 4;

const HUB_REGISTRY: &str = "registry-1.docker.io";

/// Where Docker Hub images come from, in order. The mirrors carry the official images (the
/// first also other popular ones) and only step in when the Hub is busy: it limits
/// anonymous pulls per address, which CI runners and offices share.
pub const DOCKER_HUB: &[&str] = &[
    "registry-1.docker.io",
    "mirror.gcr.io",
    "public.ecr.aws/docker",
];

/// Wait before asking every source again: `Retry-After` when given, else 1, 2, 4, 8, 16,
/// 16, 16, 16 s (about 80 s in all).
fn retry_delay(attempt: u32, retry_after_secs: Option<u64>) -> Duration {
    let secs = retry_after_secs.unwrap_or(1 << attempt.min(4));
    Duration::from_secs(secs.min(30))
}
const MANIFEST_TYPES: &str = "application/vnd.oci.image.index.v1+json, \
    application/vnd.docker.distribution.manifest.list.v2+json, \
    application/vnd.oci.image.manifest.v1+json, \
    application/vnd.docker.distribution.manifest.v2+json";

#[derive(Debug, thiserror::Error)]
pub enum ImageError {
    #[error("invalid image reference {0:?}: {1}")]
    Reference(String, &'static str),
    #[error("registry request {url} failed: {msg}")]
    Http { url: String, msg: String },
    #[error("{what}: digest mismatch (expected {expected}, got {actual})")]
    Digest {
        what: String,
        expected: String,
        actual: String,
    },
    #[error("image {0} has no manifest for linux/{1}")]
    NoPlatform(String, String),
    #[error("unsupported layer media type {0}")]
    MediaType(String),
    #[error("mkfs.erofs failed: {0}")]
    Mkfs(String),
    #[error("{what}: {source}")]
    Io {
        what: String,
        #[source]
        source: io::Error,
    },
    #[error("malformed manifest: {0}")]
    Manifest(String),
}

pub(crate) fn io_err(what: impl Into<String>) -> impl FnOnce(io::Error) -> ImageError {
    let what = what.into();
    move |source| ImageError::Io { what, source }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reference {
    /// API host, e.g. `registry-1.docker.io`.
    pub registry: String,
    pub repository: String,
    pub tag: Option<String>,
    pub digest: Option<String>,
}

impl Reference {
    pub fn parse(s: &str) -> Result<Reference, ImageError> {
        let bad = |why| ImageError::Reference(s.into(), why);
        if s.is_empty() || s.len() > 512 || s.contains(char::is_whitespace) {
            return Err(bad("empty, too long or contains whitespace"));
        }
        let (rest, digest) = match s.split_once('@') {
            Some((r, d)) => {
                let hex = d
                    .strip_prefix("sha256:")
                    .ok_or_else(|| bad("only sha256 digests"))?;
                if hex.len() != 64 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
                    return Err(bad("digest must be sha256:<64 hex>"));
                }
                (r, Some(d.to_ascii_lowercase()))
            }
            None => (s, None),
        };
        let (domain, path) = match rest.split_once('/') {
            Some((d, p)) if d.contains(['.', ':']) || d == "localhost" => (d.to_string(), p),
            _ => ("docker.io".to_string(), rest),
        };
        let host = domain.split(':').next().unwrap_or_default();
        let host_ok = host.split('.').all(|l| {
            l.bytes().next().is_some_and(|b| b.is_ascii_alphanumeric())
                && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        });
        let port_ok = domain
            .split_once(':')
            .is_none_or(|(_, p)| p.parse::<u16>().is_ok());
        if !host_ok || !port_ok {
            return Err(bad("invalid registry host"));
        }
        let (path, tag) = match path.rsplit_once(':') {
            Some((p, t)) if !t.contains('/') => (p, Some(t.to_string())),
            _ => (path, None),
        };
        let valid = |c: &str| {
            c.bytes().next().is_some_and(|b| b.is_ascii_alphanumeric())
                && c.bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"._-".contains(&b))
        };
        if !path.split('/').all(valid) {
            return Err(bad("repository must be lowercase [a-z0-9._-] components"));
        }
        let repository = if domain == "docker.io" && !path.contains('/') {
            format!("library/{path}")
        } else {
            path.to_string()
        };
        let registry = if domain == "docker.io" {
            HUB_REGISTRY.into()
        } else {
            domain
        };
        let tag = match (tag, &digest) {
            (None, None) => Some("latest".into()),
            (t, _) => t,
        };
        Ok(Reference {
            registry,
            repository,
            tag,
            digest,
        })
    }

    fn reference(&self) -> &str {
        self.digest
            .as_deref()
            .or(self.tag.as_deref())
            .unwrap_or("latest")
    }
}

#[derive(Deserialize)]
struct Descriptor {
    #[serde(rename = "mediaType", default)]
    media_type: String,
    digest: String,
    #[serde(default)]
    size: u64,
    #[serde(default)]
    platform: Option<Platform>,
}

#[derive(Deserialize)]
struct Platform {
    architecture: String,
    os: String,
    #[serde(default)]
    variant: Option<String>,
}

#[derive(Deserialize)]
struct Manifest {
    #[serde(rename = "mediaType", default)]
    media_type: String,
    #[serde(default)]
    manifests: Vec<Descriptor>,
    #[serde(default)]
    layers: Vec<Descriptor>,
    #[serde(default)]
    config: Option<Descriptor>,
}

#[derive(Deserialize, Default)]
struct ImageConfig {
    architecture: Option<String>,
    os: Option<String>,
    #[serde(default)]
    config: Option<Settings>,
}

#[derive(Deserialize, Default)]
struct Settings {
    #[serde(rename = "Env", default)]
    env: Option<Vec<String>>,
}

fn durable_rename(src: &Path, dest: &Path) -> io::Result<()> {
    File::open(src)?.sync_all()?;
    fs::rename(src, dest)?;
    File::open(
        dest.parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new(".")),
    )?
    .sync_all()
}
fn atomic_write(dest: &Path, bytes: &[u8]) -> io::Result<()> {
    static NEXT: AtomicU32 = AtomicU32::new(0);
    let tmp = dest.with_added_extension(format!(
        "{}-{}.tmp",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    let result = fs::write(&tmp, bytes).and_then(|_| durable_rename(&tmp, dest));
    if result.is_err() {
        let _ = fs::remove_file(tmp);
    }
    result
}
fn valid_env(image: &Path) -> bool {
    let path = env_path(image);
    path.metadata().is_ok_and(|m| m.len() <= MAX_CONFIG * 2)
        && fs::read(path).is_ok_and(|b| serde_json::from_slice::<Vec<String>>(&b).is_ok())
}
const MAX_CONFIG: u64 = 4 << 20;

/// Where the variables an image sets (`ENV`) are kept, next to the image itself.
pub fn env_path(image: &Path) -> PathBuf {
    image.with_extension("env")
}

/// The variables an image sets, such as a `PATH` with its own programs. Who and where the
/// user is stays pocket's to say.
pub fn image_env(image: &Path) -> Vec<(String, String)> {
    let text = fs::read(env_path(image)).unwrap_or_default();
    let all: Vec<String> = serde_json::from_slice(&text).unwrap_or_default();
    all.iter()
        .filter_map(|v| v.split_once('='))
        .filter(|(k, v)| {
            k.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
                && k.bytes().next().is_some_and(|b| !b.is_ascii_digit())
                && !v.contains(['\0', '\n'])
                && !["HOME", "USER", "LOGNAME", "SHELL", "TERM"].contains(k)
        })
        .take(256)
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect()
}

pub fn oci_arch() -> &'static str {
    match std::env::consts::ARCH {
        "x86_64" => "amd64",
        "aarch64" => "arm64",
        other => other,
    }
}

struct Source {
    /// `https://host[/prefix]`; plain HTTP only for loopback registries, as Docker does.
    host: String,
    prefix: String,
    loopback: bool,
    token: Option<String>,
}

impl Source {
    fn parse(s: &str) -> Source {
        let (host, prefix) = s.split_once('/').unwrap_or((s, ""));
        let name = host.rsplit_once(':').map_or(host, |(h, _)| h);
        Source {
            host: host.into(),
            prefix: if prefix.is_empty() {
                String::new()
            } else {
                format!("{prefix}/")
            },
            loopback: name == "localhost"
                || name
                    .parse::<std::net::Ipv4Addr>()
                    .is_ok_and(|a| a.is_loopback()),
            token: None,
        }
    }

    fn url(&self, repository: &str, rest: &str) -> String {
        let scheme = if self.loopback { "http" } else { "https" };
        format!(
            "{scheme}://{}/v2/{}{repository}/{rest}",
            self.host, self.prefix
        )
    }
}

enum Answer {
    Got(ureq::http::Response<ureq::Body>),
    /// Rate-limited or down; worth asking again after this many seconds.
    Busy(ImageError, Option<u64>),
    Unreachable(ImageError),
    Refused(ImageError),
}

/// One repository, from its registry and that registry's mirrors.
struct Registry {
    agent: ureq::Agent,
    repository: String,
    /// The first is the registry the reference names: only its "no" is final.
    sources: Vec<Source>,
    /// The source that answered last, asked first.
    preferred: usize,
}

pub(crate) fn http(url: &str, e: impl std::fmt::Display) -> ImageError {
    ImageError::Http {
        url: url.into(),
        msg: e.to_string(),
    }
}

/// A manifest or a token.
fn small(url: &str, resp: ureq::http::Response<ureq::Body>) -> Result<Vec<u8>, ImageError> {
    let mut v = vec![];
    let mut r = body(resp).take(MAX_MANIFEST + 1);
    r.read_to_end(&mut v).map_err(|e| http(url, e))?;
    if v.len() as u64 > MAX_MANIFEST {
        return Err(http(url, format!("more than {MAX_MANIFEST} bytes")));
    }
    Ok(v)
}

impl Registry {
    fn new(repository: &str, sources: Vec<Source>) -> Registry {
        let agent = ureq::Agent::config_builder()
            .http_status_as_error(false)
            .timeout_connect(Some(Duration::from_secs(15)))
            .timeout_recv_response(Some(Duration::from_secs(60)))
            .user_agent(concat!("pocket/", env!("CARGO_PKG_VERSION")))
            .build()
            .into();
        Registry {
            agent,
            repository: repository.into(),
            sources,
            preferred: 0,
        }
    }

    /// Anonymous bearer token per the `WWW-Authenticate` challenge (Docker Hub, GHCR).
    /// `Some(answer)` when none could be had.
    fn authenticate(&mut self, source: usize, challenge: &str) -> Option<Answer> {
        let Some(params) = challenge.strip_prefix("Bearer ") else {
            return Some(Answer::Refused(http(
                "auth",
                format!("unsupported challenge {challenge:?}"),
            )));
        };
        let mut realm = None;
        let mut query = vec![];
        for kv in params.split(',') {
            if let Some((k, v)) = kv.trim().split_once('=') {
                let v = v.trim_matches('"');
                if k == "realm" {
                    realm = Some(v.to_string());
                } else if k == "service" || k == "scope" {
                    query.push((k.to_string(), v.to_string()));
                }
            }
        }
        let Some(realm) = realm else {
            return Some(Answer::Refused(http("auth", "challenge without realm")));
        };
        if !realm.starts_with("https://") {
            return Some(Answer::Refused(http(&realm, "token realm must be https")));
        }
        let mut req = self.agent.get(&realm);
        for (k, v) in &query {
            req = req.query(k, v);
        }
        let resp = match self.classify(&realm, req.call()) {
            Answer::Got(r) => r,
            other => return Some(other),
        };
        #[derive(Deserialize)]
        struct Tok {
            token: Option<String>,
            access_token: Option<String>,
        }
        let body = match small(&realm, resp) {
            Ok(b) => b,
            Err(e) => return Some(Answer::Unreachable(e)),
        };
        match serde_json::from_slice::<Tok>(&body) {
            Ok(t) => self.sources[source].token = t.token.or(t.access_token),
            Err(e) => return Some(Answer::Refused(http(&realm, e))),
        }
        None
    }

    fn classify(
        &self,
        url: &str,
        r: Result<ureq::http::Response<ureq::Body>, ureq::Error>,
    ) -> Answer {
        let resp = match r {
            Ok(r) => r,
            Err(e) => return Answer::Unreachable(http(url, e)),
        };
        let status = resp.status().as_u16();
        match status {
            200 => Answer::Got(resp),
            429 | 500 | 502 | 503 | 504 => {
                let after = resp
                    .headers()
                    .get("retry-after")
                    .and_then(|v| v.to_str().ok())
                    .and_then(|v| v.trim().parse::<u64>().ok())
                    .filter(|s| *s > 0);
                Answer::Busy(http(url, format!("HTTP {status}")), after)
            }
            s => Answer::Refused(http(url, format!("HTTP {s}"))),
        }
    }

    fn ask(&mut self, source: usize, rest: &str, accept: Option<&str>) -> Answer {
        let url = self.sources[source].url(&self.repository, rest);
        let mut authed = false;
        loop {
            let mut req = self.agent.get(&url);
            if let Some(a) = accept {
                req = req.header("Accept", a);
            }
            if let Some(t) = &self.sources[source].token {
                req = req.header("Authorization", format!("Bearer {t}"));
            }
            let r = req.call();
            match r {
                Ok(resp) if resp.status() == 401 && !authed => {
                    authed = true;
                    let ch = resp
                        .headers()
                        .get("www-authenticate")
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or_default()
                        .to_string();
                    if let Some(a) = self.authenticate(source, &ch) {
                        return a;
                    }
                }
                r => return self.classify(&url, r),
            }
        }
    }

    /// Asks each source in turn, then waits and starts over while any of them is only busy.
    fn get(
        &mut self,
        rest: &str,
        accept: Option<&str>,
    ) -> Result<ureq::http::Response<ureq::Body>, ImageError> {
        let (mut round, mut unreachable) = (0, 0);
        loop {
            let first = self.preferred;
            let order =
                std::iter::once(first).chain((0..self.sources.len()).filter(|i| *i != first));
            let (mut busy, mut down, mut wait) = (None, None, None::<u64>);
            for i in order.collect::<Vec<_>>() {
                match self.ask(i, rest, accept) {
                    Answer::Got(r) => {
                        self.preferred = i;
                        return Ok(r);
                    }
                    Answer::Refused(e) if i == 0 => return Err(e),
                    Answer::Refused(_) => {}
                    Answer::Busy(e, after) => {
                        wait = match (wait, after) {
                            (Some(a), Some(b)) => Some(a.min(b)),
                            (a, b) => a.or(b),
                        };
                        // Report the named registry's trouble rather than a mirror's.
                        if i == 0 || busy.is_none() {
                            busy = Some(e);
                        }
                    }
                    Answer::Unreachable(e) => {
                        if i == 0 || down.is_none() {
                            down = Some(e);
                        }
                    }
                }
            }
            if busy.is_none() {
                unreachable += 1;
            }
            if round >= MAX_RETRIES || unreachable > MAX_UNREACHABLE {
                return Err(busy
                    .or(down)
                    .unwrap_or_else(|| http(rest, "no source has this image")));
            }
            std::thread::sleep(retry_delay(round, wait));
            round += 1;
        }
    }

    fn manifest(&mut self, reference: &str) -> Result<(Vec<u8>, String), ImageError> {
        let rest = format!("manifests/{reference}");
        let resp = self.get(&rest, Some(MANIFEST_TYPES))?;
        let url = self.sources[self.preferred].url(&self.repository, &rest);
        let body = small(&url, resp)?;
        let digest = format!("sha256:{}", hex(&Sha256::digest(&body)));
        if reference.starts_with("sha256:") && reference != digest {
            return Err(ImageError::Digest {
                what: url,
                expected: reference.into(),
                actual: digest,
            });
        }
        Ok((body, digest))
    }

    fn blob(&mut self, d: &Descriptor, dest: &Path) -> Result<(), ImageError> {
        let tmp = dest.with_added_extension(format!("{}.partial", std::process::id()));
        let mut attempt = 0;
        let r = loop {
            attempt += 1;
            match self.blob_once(d, &tmp) {
                // A connection that broke off or went silent; a full-length blob with the wrong content
                // is not retried.
                Err(ImageError::Http { .. }) if attempt < MAX_BLOB_ATTEMPTS => {}
                r => break r,
            }
        };
        if r.is_err() {
            let _ = fs::remove_file(&tmp);
        }
        r?;
        durable_rename(&tmp, dest).map_err(io_err(dest.display().to_string()))
    }

    fn blob_once(&mut self, d: &Descriptor, tmp: &Path) -> Result<(), ImageError> {
        let rest = format!("blobs/{}", d.digest);
        let resp = self.get(&rest, None)?;
        let url = self.sources[self.preferred].url(&self.repository, &rest);
        let what = || tmp.display().to_string();
        let mut f = BufWriter::new(File::create(tmp).map_err(io_err(what()))?);
        let mut hasher = Sha256::new();
        let mut reader = body(resp);
        let mut buf = vec![0u8; 256 * 1024];
        let mut total = 0u64;
        loop {
            let n = reader.read(&mut buf).map_err(|e| http(&url, e))?;
            if n == 0 {
                break;
            }
            if total + n as u64 > d.size {
                return Err(ImageError::Manifest(format!(
                    "blob exceeds declared size {}",
                    d.size
                )));
            }
            hasher.update(&buf[..n]);
            f.write_all(&buf[..n]).map_err(io_err(what()))?;
            total += n as u64;
        }
        f.flush().map_err(io_err(what()))?;
        if d.size != 0 && total < d.size {
            return Err(http(
                &url,
                format!("ended after {total} of {} bytes", d.size),
            ));
        }
        let actual = format!("sha256:{}", hex(&hasher.finalize()));
        if actual != d.digest || (d.size != 0 && total != d.size) {
            return Err(ImageError::Digest {
                what: url,
                expected: d.digest.clone(),
                actual,
            });
        }
        Ok(())
    }
}

pub fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn digest_hex(d: &str) -> Result<&str, ImageError> {
    d.strip_prefix("sha256:")
        .filter(|h| h.len() == 64 && h.bytes().all(|b| b.is_ascii_hexdigit()))
        .ok_or_else(|| ImageError::Manifest(format!("bad digest {d:?}")))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PulledImage {
    /// Platform manifest digest; the cache key.
    pub digest: String,
    pub path: PathBuf,
    pub cache_hit: bool,
}

/// `images/<hex>.erofs` keyed by manifest digest; blobs under `blobs/sha256/`.
pub struct ImageStore {
    pub images_dir: PathBuf,
    pub blobs_dir: PathBuf,
    pub mkfs_erofs: PathBuf,
    /// `host[:port][/prefix]` of Docker Hub and its mirrors ([`DOCKER_HUB`]).
    pub docker_hub: Vec<String>,
}

impl ImageStore {
    pub fn new(images_dir: PathBuf, blobs_dir: PathBuf, mkfs_erofs: PathBuf) -> ImageStore {
        ImageStore {
            images_dir,
            blobs_dir,
            mkfs_erofs,
            docker_hub: DOCKER_HUB.iter().map(|s| s.to_string()).collect(),
        }
    }

    /// A registry cache can be shared by several daemons. Only remove a build
    /// while holding its own image lock.
    pub fn drop_unfinished(dir: &Path, blobs: &Path) {
        let digest = |s: &str| s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit());
        let mut legacy = std::collections::HashMap::new();
        for item in fs::read_dir(dir).into_iter().flatten().flatten() {
            let name = item.file_name();
            let Some(hex) = name
                .to_str()
                .and_then(|n| n.strip_suffix(".lock"))
                .filter(|h| digest(h))
            else {
                continue;
            };
            // Earlier versions used only the first 16 digits. Skip ambiguous prefixes.
            legacy
                .entry(hex[..16].to_owned())
                .and_modify(|p| *p = None)
                .or_insert(Some(item.path()));
            let work = item.path().with_extension("build");
            if work.is_dir()
                && let Ok(lock) = File::open(item.path())
                && lock.try_lock().is_ok()
            {
                let _ = fs::remove_dir_all(work);
            }
        }
        for (prefix, path) in legacy {
            let work = dir.join(format!("{prefix}.build"));
            if work.is_dir()
                && let Some(path) = path
                && let Ok(lock) = File::open(path)
                && lock.try_lock().is_ok()
            {
                let _ = fs::remove_dir_all(work);
            }
        }
        // Legacy downloads had no per-blob lock. Leave recent work to older daemons.
        for item in fs::read_dir(blobs).into_iter().flatten().flatten() {
            let name = item.file_name();
            if name
                .to_str()
                .and_then(|s| s.strip_suffix(".partial"))
                .is_some_and(digest)
                && let Ok(meta) = item.metadata()
                && meta.is_file()
                && let Ok(at) = meta.modified()
                && at
                    .elapsed()
                    .is_ok_and(|age| age >= Duration::from_secs(86400))
            {
                let _ = fs::remove_file(item.path());
            }
        }
    }

    fn sources(&self, r: &Reference) -> Vec<Source> {
        if r.registry == HUB_REGISTRY && !self.docker_hub.is_empty() {
            self.docker_hub.iter().map(|s| Source::parse(s)).collect()
        } else {
            vec![Source::parse(&r.registry)]
        }
    }

    pub fn image_path(&self, digest: &str) -> Result<PathBuf, ImageError> {
        Ok(self
            .images_dir
            .join(format!("{}.erofs", digest_hex(digest)?)))
    }

    /// Pulls `reference` for linux/<host arch> and returns its erofs image. A digest
    /// already in the cache needs no network; a tag costs one manifest request.
    pub fn pull(
        &self,
        reference: &str,
        progress: &dyn Fn(&str),
    ) -> Result<PulledImage, ImageError> {
        let r = Reference::parse(reference)?;
        for d in [&self.images_dir, &self.blobs_dir] {
            fs::create_dir_all(d).map_err(io_err(d.display().to_string()))?;
        }
        if let Some(d) = &r.digest {
            let link = self.images_dir.join(format!("{}.link", digest_hex(d)?));
            let platform = fs::read_to_string(&link)
                .ok()
                .filter(|s| digest_hex(s.trim()).is_ok())
                .unwrap_or_else(|| d.clone());
            let p = self.image_path(platform.trim())?;
            if p.exists() && valid_env(&p) {
                return Ok(PulledImage {
                    digest: platform.trim().into(),
                    path: p,
                    cache_hit: true,
                });
            }
        }
        let mut reg = Registry::new(&r.repository, self.sources(&r));
        progress(&format!("resolving {reference}"));
        let (body, top_digest) = reg.manifest(r.reference())?;
        let mut m: Manifest =
            serde_json::from_slice(&body).map_err(|e| ImageError::Manifest(e.to_string()))?;
        let mut digest = top_digest.clone();
        if !m.manifests.is_empty() {
            let arch = oci_arch();
            let pick = m
                .manifests
                .iter()
                .find(|d| {
                    d.platform.as_ref().is_some_and(|p| {
                        p.os == "linux"
                            && p.architecture == arch
                            && (arch != "arm64" || p.variant.as_deref().is_none_or(|v| v == "v8"))
                    })
                })
                .ok_or_else(|| ImageError::NoPlatform(reference.into(), arch.into()))?;
            let (body, d) = reg.manifest(&pick.digest.clone())?;
            m = serde_json::from_slice(&body).map_err(|e| ImageError::Manifest(e.to_string()))?;
            digest = d;
            let link = self
                .images_dir
                .join(format!("{}.link", digest_hex(&top_digest)?));
            atomic_write(&link, digest.as_bytes()).map_err(io_err("write platform digest"))?;
        }
        let _ = &m.media_type;
        let out = self.image_path(&digest)?;
        // Several daemons can share a cache; the second one waits and finds the image.
        let lock = out.with_extension("lock");
        let lock = File::create(&lock).map_err(io_err(lock.display().to_string()))?;
        lock.lock().map_err(io_err("lock the image"))?;
        let work = out.with_extension("build");
        struct WorkingDir(PathBuf);
        impl Drop for WorkingDir {
            fn drop(&mut self) {
                let _ = fs::remove_dir_all(&self.0);
            }
        }
        let _ = fs::remove_dir_all(&work);
        fs::create_dir(&work).map_err(io_err(work.display().to_string()))?;
        let _cleanup = WorkingDir(work.clone());
        let env = env_path(&out);
        if !valid_env(&out)
            && let Some(c) = m.config.as_ref()
        {
            if c.size > MAX_CONFIG {
                return Err(ImageError::Manifest("image config exceeds 4 MiB".into()));
            }
            let blob = work.join(digest_hex(&c.digest)?);
            reg.blob(c, &blob)?;
            let text = fs::read(&blob).map_err(io_err(blob.display().to_string()))?;
            let _ = fs::remove_file(&blob);
            let c: ImageConfig =
                serde_json::from_slice(&text).map_err(|e| ImageError::Manifest(e.to_string()))?;
            if c.architecture.as_deref().is_some_and(|a| a != oci_arch())
                || c.os.as_deref().is_some_and(|s| s != "linux")
            {
                return Err(ImageError::NoPlatform(reference.into(), oci_arch().into()));
            }
            let vars = c.config.and_then(|c| c.env).unwrap_or_default();
            atomic_write(&env, &serde_json::to_vec(&vars).unwrap())
                .map_err(io_err(env.display().to_string()))?;
        }
        if out.exists() {
            return Ok(PulledImage {
                digest,
                path: out,
                cache_hit: true,
            });
        }
        let result = (|| {
            let mut tars = vec![];
            let mut remaining = 16u64 << 30;
            if m.layers.len() > 256
                || m.layers
                    .iter()
                    .try_fold(0u64, |sum, l| sum.checked_add(l.size))
                    .is_none_or(|n| n > remaining)
            {
                return Err(ImageError::Manifest(
                    "too many layers or image exceeds 16 GiB".into(),
                ));
            }
            for (i, l) in m.layers.iter().enumerate() {
                let gz = match l.media_type.as_str() {
                    t if t.ends_with("tar+gzip") || t.ends_with("tar.gzip") => true,
                    t if t.ends_with(".tar") || t.ends_with("tar") => false,
                    t => return Err(ImageError::MediaType(t.into())),
                };
                let blob = work.join(digest_hex(&l.digest)?);
                if !blob.metadata().is_ok_and(|m| m.len() == l.size) {
                    progress(&format!(
                        "layer {}/{}: {} ({:.1} MiB)",
                        i + 1,
                        m.layers.len(),
                        &l.digest[..19],
                        l.size as f64 / 1048576.0
                    ));
                    reg.blob(l, &blob)?;
                }
                let tar = work.join(format!("layer{i}.tar"));
                let src = File::open(&blob).map_err(io_err(blob.display().to_string()))?;
                let mut dst =
                    BufWriter::new(File::create(&tar).map_err(io_err(tar.display().to_string()))?);
                let input: Box<dyn Read> = if gz {
                    Box::new(flate2::read::GzDecoder::new(BufReader::new(src)))
                } else {
                    Box::new(BufReader::new(src))
                };
                let used = io::copy(&mut input.take(remaining + 1), &mut dst)
                    .map_err(io_err(format!("unpack {}", l.digest)))?;
                remaining = remaining
                    .checked_sub(used)
                    .ok_or_else(|| ImageError::Manifest("expanded image exceeds 16 GiB".into()))?;
                dst.flush().map_err(io_err(tar.display().to_string()))?;
                tars.push(tar);
            }
            progress("merging layers");
            let merged = work.join("merged.tar");
            layers::merge(&tars, &merged).map_err(io_err("merge layers"))?;
            for t in &tars {
                let _ = fs::remove_file(t);
            }
            progress("building erofs");
            let made = work.join("image.erofs");
            build_erofs_from_tar(&self.mkfs_erofs, &merged, &made)?;
            durable_rename(&made, &out).map_err(io_err(out.display().to_string()))
        })();
        result?;
        Ok(PulledImage {
            digest,
            path: out,
            cache_hit: false,
        })
    }
}

/// Uncompressed (DAX-capable) erofs from a tarball, padded to 2 MiB for virtio-pmem.
pub fn build_erofs_from_tar(mkfs: &Path, tar: &Path, out: &Path) -> Result<(), ImageError> {
    // Daemons sharing a preset cache may build the same layer at once: each writes its own.
    static N: AtomicU32 = AtomicU32::new(0);
    let n = N.fetch_add(1, Ordering::Relaxed);
    let tmp = out.with_extension(format!("{}-{n}.tmp", std::process::id()));
    let _ = fs::remove_file(&tmp);
    let o = pocket_spawn::command(mkfs)
        .stdout(Stdio::null())
        .arg("--tar=f")
        .arg("-Uc1b9d5a2-0000-4000-8000-706f636b6574")
        .arg(&tmp)
        .arg(tar)
        .stdin(Stdio::null())
        .output()
        .map_err(io_err(format!("run {}", mkfs.display())))?;
    if !o.status.success() {
        let _ = fs::remove_file(&tmp);
        return Err(ImageError::Mkfs(
            String::from_utf8_lossy(&o.stderr).into_owned(),
        ));
    }
    pad_2m(&tmp)?;
    durable_rename(&tmp, out).map_err(io_err(out.display().to_string()))
}

pub fn pad_2m(p: &Path) -> Result<(), ImageError> {
    let f = File::options()
        .write(true)
        .open(p)
        .map_err(io_err(p.display().to_string()))?;
    let len = f.metadata().map_err(io_err(p.display().to_string()))?.len();
    f.set_len(len.div_ceil(2 << 20) * (2 << 20))
        .map_err(io_err(p.display().to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn abandoned_builds_are_removed_only_when_unlocked() {
        let dir = std::env::temp_dir().join(format!("pocket-sweep-{}", std::process::id()));
        fs::create_dir(&dir).unwrap();
        let id = "a".repeat(64);
        let work = dir.join(format!("{id}.build"));
        let old = dir.join(format!("{}.build", &id[..16]));
        fs::create_dir(&old).unwrap();
        fs::create_dir(&work).unwrap();
        let partial = dir.join(format!("{id}.partial"));
        let file = File::create(&partial).unwrap();
        let lock = File::create(dir.join(format!("{id}.lock"))).unwrap();
        lock.lock().unwrap();
        ImageStore::drop_unfinished(&dir, &dir);
        assert!(work.exists() && old.exists() && partial.exists());
        drop(lock);
        file.set_modified(std::time::UNIX_EPOCH).unwrap();
        ImageStore::drop_unfinished(&dir, &dir);
        assert!(!work.exists() && !old.exists() && !partial.exists());
        fs::remove_dir_all(dir).unwrap();
    }

    /// Such a connection gives no error, and whoever wants another image waits behind it.
    #[test]
    fn a_connection_that_goes_silent_is_given_up() {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let at = l.local_addr().unwrap().to_string();
        std::thread::spawn(move || {
            let mut open = vec![];
            for n in 0..100 {
                let mut c = l.accept().unwrap().0;
                let _ = c.read(&mut [0; 2048]);
                let body: &[u8] = if n % 2 == 0 { b"wh" } else { b"whole" };
                let head = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\n";
                let _ = c.write_all(&[head, body].concat());
                open.push(c);
            }
        });
        let dir = std::env::temp_dir().join(format!("pocket-silent-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let (tx, rx) = std::sync::mpsc::channel();
        let to = dir.join("blob");
        std::thread::spawn(move || {
            let digest = format!("sha256:{}", hex(&Sha256::digest(b"whole")));
            let d: Descriptor =
                serde_json::from_value(serde_json::json!({"digest": digest, "size": 5})).unwrap();
            let mut r = Registry::new("a/b", vec![Source::parse(&at)]);
            let blob = r.blob(&d, &to).map(|()| fs::read(&to).unwrap());
            // The next answer breaks off, too.
            let _ = tx.send((blob.unwrap(), r.manifest("latest").is_err()));
        });
        let got = rx.recv_timeout(Duration::from_secs(15));
        assert_eq!(got.expect("it waits for ever"), (b"whole".to_vec(), true));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn retry_backoff() {
        let d: Vec<u64> = (0..6).map(|a| retry_delay(a, None).as_secs()).collect();
        assert_eq!(d, [1, 2, 4, 8, 16, 16]);
        assert_eq!(retry_delay(0, Some(7)).as_secs(), 7);
        assert_eq!(retry_delay(0, Some(3600)).as_secs(), 30);
    }

    #[test]
    fn references() {
        let r = Reference::parse("ubuntu:24.04").unwrap();
        assert_eq!(
            (r.registry.as_str(), r.repository.as_str(), r.tag.as_deref()),
            ("registry-1.docker.io", "library/ubuntu", Some("24.04"))
        );
        let r = Reference::parse("alpine").unwrap();
        assert_eq!(r.tag.as_deref(), Some("latest"));
        let d = format!("sha256:{}", "a".repeat(64));
        let r = Reference::parse(&format!("ghcr.io/org/img@{d}")).unwrap();
        assert_eq!(
            (r.registry.as_str(), r.repository.as_str(), r.tag, r.digest),
            ("ghcr.io", "org/img", None, Some(d))
        );
        let r = Reference::parse("localhost:5000/x/y:t").unwrap();
        assert_eq!(
            (r.registry.as_str(), r.repository.as_str()),
            ("localhost:5000", "x/y")
        );
        for bad in ["", "UPPER", "a b", "x@sha256:12", "x@md5:aa", "../x"] {
            assert!(Reference::parse(bad).is_err(), "{bad}");
        }
    }
}
