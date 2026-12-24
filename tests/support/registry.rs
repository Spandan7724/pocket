//! A local OCI registry (plain HTTP on loopback) that can rate-limit, for pull tests.

use std::collections::HashMap;
use std::io::{BufRead, BufReader, Write};
use std::net::{SocketAddr, TcpListener};
use std::path::Path;
use std::process::Command;
use std::sync::{Arc, Mutex};

use pocket_image::oci::{hex, oci_arch};
use sha2::{Digest, Sha256};

fn digest(b: &[u8]) -> String {
    format!("sha256:{}", hex(&Sha256::digest(b)))
}

/// One-layer image contents by digest, plus the index a tag points at.
#[derive(Clone)]
pub struct Content {
    pub index: String,
    pub manifest: String,
    objects: Arc<HashMap<String, Vec<u8>>>,
}

/// An image whose only layer holds `files` (path, content).
pub fn image(dir: &Path, files: &[(&str, &str)]) -> Content {
    let root = dir.join("rootfs");
    for (p, text) in files {
        let f = root.join(p);
        std::fs::create_dir_all(f.parent().unwrap()).unwrap();
        std::fs::write(f, text).unwrap();
    }
    let tar = Command::new("tar")
        .arg("-C")
        .arg(&root)
        .args(["--sort=name", "--owner=0", "--group=0", "-czf", "-", "."])
        .output()
        .unwrap();
    assert!(tar.status.success());
    let config = r#"{"config":{"Env":["GREETING=hello"],"WorkingDir":"/srv"}}"#;
    layered(vec![tar.stdout], config)
}

/// An image of gzipped tar archives, the lowest first.
pub fn layered(layers: Vec<Vec<u8>>, config: &str) -> Content {
    let config = config.as_bytes().to_vec();
    let list: Vec<String> = layers
        .iter()
        .map(|l| {
            format!(
                r#"{{"mediaType":"application/vnd.oci.image.layer.v1.tar+gzip","digest":"{}","size":{}}}"#,
                digest(l),
                l.len()
            )
        })
        .collect();
    let manifest = format!(
        r#"{{"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json","config":{{"mediaType":"application/vnd.oci.image.config.v1+json","digest":"{}","size":{}}},"layers":[{}]}}"#,
        digest(&config),
        config.len(),
        list.join(",")
    )
    .into_bytes();
    let index = format!(
        r#"{{"schemaVersion":2,"mediaType":"application/vnd.oci.image.index.v1+json","manifests":[{{"mediaType":"application/vnd.oci.image.manifest.v1+json","digest":"{}","size":{},"platform":{{"os":"linux","architecture":"{}"}}}}]}}"#,
        digest(&manifest),
        manifest.len(),
        oci_arch()
    )
    .into_bytes();
    let (i, m) = (digest(&index), digest(&manifest));
    let objects = [config, manifest, index]
        .into_iter()
        .chain(layers)
        .map(|b| (digest(&b), b))
        .collect();
    Content {
        index: i,
        manifest: m,
        objects: Arc::new(objects),
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mood {
    Fine,
    /// Every request gets a 429.
    Limited,
    /// The first `n` requests get a 429.
    LimitedFor(usize),
    /// No such image.
    Missing,
    /// Blobs arrive with a flipped byte.
    Corrupt,
    /// Blob connections close half-way, this many times.
    Cuts(usize),
}

pub struct Registry {
    pub addr: SocketAddr,
    /// Request paths in order.
    pub seen: Arc<Mutex<Vec<String>>>,
}

impl Registry {
    pub fn host(&self) -> String {
        self.addr.to_string()
    }

    pub fn hits(&self) -> usize {
        self.seen.lock().unwrap().len()
    }
}

pub fn start(content: Content, mood: Mood) -> Registry {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    let seen: Arc<Mutex<Vec<String>>> = Default::default();
    let log = seen.clone();
    let cuts = Arc::new(Mutex::new(0usize));
    std::thread::spawn(move || {
        for tcp in l.incoming().flatten() {
            let (content, log, cuts) = (content.clone(), log.clone(), cuts.clone());
            std::thread::spawn(move || {
                let mut r = BufReader::new(tcp);
                loop {
                    let mut first = String::new();
                    if r.read_line(&mut first).unwrap_or(0) == 0 {
                        return;
                    }
                    loop {
                        let mut h = String::new();
                        if r.read_line(&mut h).unwrap_or(0) == 0 {
                            return;
                        }
                        if h == "\r\n" {
                            break;
                        }
                    }
                    let path = first.split(' ').nth(1).unwrap_or("").to_string();
                    let n = {
                        let mut g = log.lock().unwrap();
                        g.push(path.clone());
                        g.len()
                    };
                    let limited = match mood {
                        Mood::Limited => true,
                        Mood::LimitedFor(k) => n <= k,
                        _ => false,
                    };
                    let last = path.rsplit('/').next().unwrap_or("");
                    let want = if last.starts_with("sha256:") {
                        last
                    } else {
                        content.index.as_str()
                    };
                    let is_blob = path.contains("/blobs/");
                    let w = r.get_mut();
                    let (status, mut body) = if limited {
                        ("429 Too Many Requests", b"slow down".to_vec())
                    } else if mood == Mood::Missing {
                        ("404 Not Found", vec![])
                    } else {
                        match content.objects.get(want) {
                            Some(b) => ("200 OK", b.clone()),
                            None => ("404 Not Found", vec![]),
                        }
                    };
                    if is_blob && mood == Mood::Corrupt && !body.is_empty() {
                        let mid = body.len() / 2;
                        body[mid] ^= 0xff;
                    }
                    let retry = if limited { "Retry-After: 0\r\n" } else { "" };
                    let head = format!(
                        "HTTP/1.1 {status}\r\nContent-Length: {}\r\n{retry}\r\n",
                        body.len()
                    );
                    if w.write_all(head.as_bytes()).is_err() {
                        return;
                    }
                    if let Mood::Cuts(k) = mood
                        && is_blob
                    {
                        let mut c = cuts.lock().unwrap();
                        if *c < k {
                            *c += 1;
                            let _ = w.write_all(&body[..body.len() / 2]);
                            return;
                        }
                    }
                    if w.write_all(&body).is_err() || w.flush().is_err() {
                        return;
                    }
                }
            });
        }
    });
    Registry { addr, seen }
}
