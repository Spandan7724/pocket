//! The base system as we built it (V27): downloaded from an address that need not be trusted,
//! for only what is signed with the release key is used. Without an address, or if that has
//! nothing for this version, the base is built here from Ubuntu's own packages.

use std::path::Path;
use std::sync::Arc;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use pocket_image::download::{self, Expected};
use pocket_image::oci::ImageError;
use pocket_proto::rpc::ErrorCode;
use serde::Deserialize;

use crate::daemon::{Daemon, R, err};

/// Set when a release is built (`cargo xtask release`).
const URL: Option<&str> = option_env!("POCKET_DOWNLOAD_URL");
const KEY: Option<&str> = option_env!("POCKET_DOWNLOAD_KEY");

/// What is signed begins with this, so that a signature for something else is worth nothing.
const PURPOSE: &[u8] = b"pocket image v1\n";
/// Beginning of the names of unfinished downloads.
const PART: &str = "download-";
const MAX_MANIFEST: u64 = 64 << 10;

#[derive(Debug, Deserialize)]
struct Manifest {
    name: String,
    /// The whole key of the image: the recipe this pocket has built in.
    version: String,
    arch: String,
    file: String,
    size: u64,
    sha256: String,
    unpacked: u64,
}

struct Address {
    url: String,
    /// Ed25519.
    key: Vec<u8>,
}

/// `[downloads]` in config.toml: another `url`, with its own `key` if somebody else signed what
/// is there, or `url = "off"`.
fn address() -> R<Option<Address>> {
    let bad = |why: &str| {
        err(
            ErrorCode::BadRequest,
            format!("[downloads] in config.toml: {why}"),
        )
        .hint("`url = \"off\"` builds the base system here instead")
    };
    // Who switched downloads off gets none because of a mistake elsewhere in the file.
    let doc = crate::config::read().map_err(|e| {
        err(
            ErrorCode::BadRequest,
            format!("cannot read the settings: {e}"),
        )
        .hint("correct the file and try again")
    })?;
    let own = |k: &str| match doc.as_ref().and_then(|d| d.get("downloads")?.get(k)) {
        None => Ok(None),
        Some(v) => match v.as_str() {
            Some(s) => Ok(Some(s.to_string())),
            None => Err(bad(&format!("{k}: a text in quotes is expected"))),
        },
    };
    if doc
        .as_ref()
        .and_then(|d| d.get("downloads"))
        .is_some_and(|t| !t.is_table_like())
    {
        return Err(bad("a table is expected"));
    }
    let (url, key) = (own("url")?, own("key")?);
    let Some(url) = url.or_else(|| URL.map(String::from)) else {
        return Ok(None);
    };
    if url == "off" || url.is_empty() {
        return Ok(None);
    }
    if !url.starts_with("https://") && !url.starts_with("http://") {
        return Err(bad(&format!("url: {url:?} is no http address")));
    }
    let key = key.or_else(|| KEY.map(String::from));
    let key =
        key.ok_or_else(|| bad("this build of pocket has no release key, so `key` is needed"))?;
    let key = STANDARD.decode(key.trim()).ok().filter(|k| k.len() == 32);
    Ok(Some(Address {
        url: url.trim_end_matches('/').into(),
        key: key.ok_or_else(|| bad("key: not a base64 Ed25519 key"))?,
    }))
}

/// What each file system has to hold: the download and what it unpacks to can go to different ones.
fn room<'a>(part: &'a Path, size: u64, out: &'a Path, unpacked: u64) -> Vec<(&'a Path, u64)> {
    use std::os::unix::fs::MetadataExt;
    let dev = |p: &Path| std::fs::metadata(p).ok().map(|m| m.dev());
    if dev(part) == dev(out) {
        vec![(out, size + unpacked)]
    } else {
        vec![(part, size), (out, unpacked)]
    }
}

fn signed(manifest: &[u8], signature: &[u8], key: &[u8]) -> bool {
    let Ok(sig) = STANDARD.decode(signature.trim_ascii()) else {
        return false;
    };
    let key = ring::signature::UnparsedPublicKey::new(&ring::signature::ED25519, key);
    key.verify(&[PURPOSE, manifest].concat(), &sig).is_ok()
}

fn refused(what: &str) -> pocket_proto::rpc::RpcError {
    err(
        ErrorCode::Image,
        format!("the downloaded base system is not used: {what}"),
    )
    .hint("try again later; or build it here with `url = \"off\"` under [downloads] in config.toml")
}

/// Without the address, which is already named.
fn short(e: &pocket_image::oci::ImageError) -> String {
    match e {
        pocket_image::oci::ImageError::Http { msg, .. } if msg == "timeout: connect" => {
            "it does not answer".into()
        }
        pocket_image::oci::ImageError::Http { msg, .. } => msg.clone(),
        e => e.to_string(),
    }
}

/// The manifest, if it is signed and for what was asked.
fn checked(m: &[u8], sig: &[u8], key: &[u8], name: &str, version: &str, arch: &str) -> R<Manifest> {
    if !signed(m, sig, key) {
        return Err(refused("its description has no valid signature"));
    }
    let m: Manifest =
        serde_json::from_slice(m).map_err(|e| refused(&format!("its description: {e}")))?;
    if (m.name.as_str(), m.version.as_str(), m.arch.as_str()) != (name, version, arch) {
        return Err(refused(&format!(
            "the address gave {} {} for {} instead of {name} {version} for {arch}",
            m.name, m.version, m.arch
        )));
    }
    let plain = |c: char| c.is_ascii_alphanumeric() || "-_.".contains(c);
    let sha = m.sha256.len() == 64 && m.sha256.bytes().all(|b| b.is_ascii_hexdigit());
    if !sha || m.file.is_empty() || !m.file.chars().all(plain) || m.file.starts_with('.') {
        return Err(refused("its description makes no sense"));
    }
    Ok(m)
}

/// Puts version `key` of `name` at `out`. `false` if there is nothing to download.
pub async fn get(
    d: &Arc<Daemon>,
    name: &str,
    key: &str,
    out: &Path,
    progress: &(dyn Fn(&str) + Send + Sync),
) -> R<bool> {
    let Some(at) = address()? else {
        return Ok(false);
    };
    let arch = std::env::consts::ARCH;
    let dir = format!("{}/{name}/{}/{arch}", at.url, crate::presets::version(key));
    let small = |file: &str| {
        let url = format!("{dir}/{file}");
        tokio::task::spawn_blocking(move || download::small(&url, MAX_MANIFEST))
    };
    let host = at.url.split("://").nth(1).unwrap_or(&at.url);
    let host = host.split('/').next().unwrap_or(host);
    // A mirror's password can be in front of it.
    let host = host.rsplit('@').next().unwrap_or(host);
    progress(&format!("downloading the base system from {host}"));
    let (m, sig) = tokio::join!(small("manifest.json"), small("manifest.json.sig"));
    let gone = |e: tokio::task::JoinError| err(ErrorCode::Internal, e.to_string());
    let (m, sig) = match (m.map_err(gone)?, sig.map_err(gone)?) {
        (Ok(Some(m)), Ok(Some(sig))) => (m, sig),
        (Ok(None), _) => {
            progress("note: there is no ready-made base system for this version; building it here");
            return Ok(false);
        }
        (Ok(_), Ok(None)) => return Err(refused("its description has no signature")),
        (Err(e), _) | (_, Err(e)) => {
            progress(&format!(
                "note: the base system cannot be downloaded from {host} ({}); building it here",
                short(&e)
            ));
            return Ok(false);
        }
    };
    let m = checked(&m, &sig, &at.key, name, key, arch)?;
    let folder = d.paths.blobs();
    std::fs::create_dir_all(&folder).map_err(|e| {
        err(
            ErrorCode::HostSetup,
            format!("create {}: {e}", folder.display()),
        )
    })?;
    // By its content, so that what an earlier try left is only added to the same file.
    let part = folder.join(format!("{PART}{}", &m.sha256[..32]));
    let left = std::fs::metadata(&part).map_or(0, |m| m.len());
    let to = out.parent().unwrap_or(out);
    for (dir, need) in room(&folder, m.size.saturating_sub(left), to, m.unpacked) {
        let need = need >> 20;
        if let Some(free) = crate::memory::free_disk_mib(dir).filter(|f| *f < need + 512) {
            return Err(err(
                ErrorCode::HostSetup,
                format!(
                    "not enough disk space for the base system: it takes {need} MB for a moment, \
                     and {} has {free} MB left",
                    dir.display()
                ),
            )
            .hint("free some space and try again"));
        }
    }
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<String>();
    let (url, out) = (format!("{dir}/{}", m.file), out.to_path_buf());
    let job = tokio::task::spawn_blocking(move || {
        let want = Expected {
            size: m.size,
            sha256: m.sha256,
        };
        let said = std::cell::Cell::new(None::<std::time::Instant>);
        let mb = |n: u64| n as f64 / 1e6;
        download::file(&url, &part, &want, &|got| {
            if said.get().is_none_or(|t| t.elapsed().as_millis() > 500) || got == want.size {
                said.set(Some(std::time::Instant::now()));
                let _ = tx.send(format!(
                    "downloading the base system · {:.0} of {:.0} MB downloaded",
                    mb(got),
                    mb(want.size)
                ));
            }
        })?;
        let _ = tx.send("unpacking the base system".into());
        download::unpack(&part, &out, m.unpacked)?;
        // Also what is left of older versions.
        for e in std::fs::read_dir(&folder).into_iter().flatten().flatten() {
            if e.file_name().to_string_lossy().starts_with(PART) {
                let _ = std::fs::remove_file(e.path());
            }
        }
        Ok::<_, ImageError>(())
    });
    while let Some(s) = rx.recv().await {
        progress(&s);
    }
    match job.await.map_err(gone)? {
        Ok(()) => Ok(true),
        Err(ImageError::Digest { .. }) => Err(refused("the file is not the one that was signed")),
        Err(e @ ImageError::Http { .. }) => Err(err(
            ErrorCode::Image,
            format!("the download of the base system broke off: {e}"),
        )
        .hint("run the command again: it goes on where it stopped")),
        Err(e) => Err(err(ErrorCode::Image, e.to_string())),
    }
}

#[cfg(test)]
mod tests {
    use ring::signature::{Ed25519KeyPair, KeyPair};

    use super::*;

    #[test]
    fn each_file_system_needs_room_for_its_part() {
        let (a, b) = (Path::new("/"), Path::new("/proc"));
        assert_eq!(room(a, 1, a, 2), [(a, 3)]);
        assert_eq!(room(a, 1, b, 2), [(a, 1), (b, 2)]);
    }

    #[test]
    fn only_a_signed_description_of_what_was_asked_counts() {
        let pair = Ed25519KeyPair::from_seed_unchecked(&[7; 32]).unwrap();
        let key = pair.public_key().as_ref();
        let sign = |m: &[u8]| STANDARD.encode(pair.sign(&[PURPOSE, m].concat()));
        let text = |file: &str, sha: &str| {
            format!(
                r#"{{"name":"base","version":"v1","arch":"x86_64","file":"{file}","size":1,"sha256":"{sha}","unpacked":2,"built_at":3}}"#
            )
        };
        let sha = "a".repeat(64);
        let good = text("base.erofs.zst", &sha);
        let ask = |m: &str, sig: &str, version: &str, arch: &str| {
            checked(m.as_bytes(), sig.as_bytes(), key, "base", version, arch)
        };
        let sig = sign(good.as_bytes());
        assert_eq!(
            ask(&good, &format!("{sig}\n"), "v1", "x86_64")
                .unwrap()
                .size,
            1
        );
        let why = |r: R<Manifest>| r.unwrap_err().message;
        let changed = good.replace("\"size\":1", "\"size\":2");
        for s in [sig.as_str(), "", "%%%", &STANDARD.encode([0; 64])] {
            assert!(why(ask(&changed, s, "v1", "x86_64")).contains("no valid signature"));
        }
        // Signed for another purpose, or by someone else.
        let bare = STANDARD.encode(pair.sign(good.as_bytes()));
        assert!(why(ask(&good, &bare, "v1", "x86_64")).contains("no valid signature"));
        let other = Ed25519KeyPair::from_seed_unchecked(&[8; 32]).unwrap();
        let theirs = STANDARD.encode(other.sign(&[PURPOSE, good.as_bytes()].concat()));
        assert!(why(ask(&good, &theirs, "v1", "x86_64")).contains("no valid signature"));
        // An old or foreign one that is signed properly.
        assert!(why(ask(&good, &sig, "v2", "x86_64")).contains("instead of base v2"));
        assert!(why(ask(&good, &sig, "v1", "aarch64")).contains("for aarch64"));
        for bad in [
            text("../x", &sha),
            text("", &sha),
            text(".x", &sha),
            text("x", "ab"),
        ] {
            let sig = sign(bad.as_bytes());
            assert!(why(ask(&bad, &sig, "v1", "x86_64")).contains("makes no sense"));
        }
    }
}
