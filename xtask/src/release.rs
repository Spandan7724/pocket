//! `cargo xtask release`: everything that is published, made in `target/dist` and not uploaded.
//! `POCKET_DOWNLOAD_URL` is where `site/` will be, `POCKET_RELEASE_KEY` the Ed25519 key (PEM)
//! that signs images. The version is that of the workspace. `POCKET_RELEASE_QUICK=1` leaves out
//! the build for aarch64, which is only a check.

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;

use crate::util::{Result, fetch, fresh_dir, out, output, root, run, sha256, step};
use crate::{assets, bail};

/// For the C parts (SQLite, ring); Rust brings the library itself.
const MUSL: &str = "https://musl.libc.org/releases/musl-1.2.6.tar.gz";
const MUSL_SHA256: &str = "d585fd3b613c66151fc3249e8ed44f77020cb5e6c1e635a616d3f9f82460512a";

fn headers(arch: &str) -> Result<PathBuf> {
    let dir = out()
        .join("cache")
        .join(format!("musl-{arch}-{}", &MUSL_SHA256[..12]));
    if dir.join("usr/include/stdio.h").exists() {
        return Ok(dir);
    }
    let tgz = out().join("cache/musl.tar.gz");
    fetch(MUSL, MUSL_SHA256, &tgz)?;
    let src = out().join("src").join(format!("musl-{arch}"));
    fresh_dir(&src)?;
    run(Command::new("tar")
        .arg("-xzf")
        .arg(&tgz)
        .args(["--strip-components=1", "-C"])
        .arg(&src))?;
    run(Command::new("make")
        .current_dir(&src)
        .arg("-s")
        .arg(format!("ARCH={arch}"))
        .arg(format!("prefix={}", dir.join("usr").display()))
        .arg("install-headers"))?;
    Ok(dir)
}

/// For the CI: a function that musl lacks shows only when the static programs are linked.
pub fn static_programs() -> Result {
    build("x86_64", &[]).map(drop)
}

fn build(arch: &str, env: &[(&str, &str)]) -> Result<PathBuf> {
    let target = format!("{arch}-unknown-linux-musl");
    step(&format!("static pocket + pocketd for {target}"));
    let sr = headers(arch)?;
    let t = target.replace('-', "_");
    let mut c = Command::new(env!("CARGO"));
    c.current_dir(root())
        .envs(env.iter().copied())
        .env(format!("CC_{t}"), "clang")
        .env(
            format!("CFLAGS_{t}"),
            format!("--target={arch}-linux-musl --sysroot={}", sr.display()),
        )
        .env(format!("AR_{t}"), "ar")
        .env(
            format!("CARGO_TARGET_{}_LINKER", t.to_ascii_uppercase()),
            "rust-lld",
        )
        .args([
            "build",
            "--release",
            "--locked",
            "--target",
            &target,
            "-p",
            "pocket-cli",
            "-p",
            "pocketd",
        ]);
    run(&mut c)?;
    let dir = root().join("target").join(&target).join("release");
    for b in ["pocket", "pocketd"] {
        assets::check_static(&dir.join(b))?;
        eprintln!(
            "{b} ({target}): static, {} bytes",
            fs::metadata(dir.join(b))?.len()
        );
    }
    Ok(dir)
}

fn copy(src: &Path, dst: &Path, mode: u32) -> Result {
    fs::create_dir_all(dst.parent().unwrap())?;
    fs::copy(src, dst)?;
    fs::set_permissions(dst, fs::Permissions::from_mode(mode))?;
    Ok(())
}

/// Cloud Hypervisor is built against this machine's glibc. Newer symbols than Ubuntu 22.04
/// (2.35) has would keep it from starting there.
const NEWEST_GLIBC: u32 = 35;

fn check_glibc(bin: &Path) -> Result {
    let data = fs::read(bin)?;
    let mut newest = 0;
    for (i, _) in data
        .windows(8)
        .enumerate()
        .filter(|(_, w)| w == b"GLIBC_2.")
    {
        let digits = data[i + 8..].iter().take_while(|b| b.is_ascii_digit());
        newest = newest.max(digits.fold(0, |n, b| n * 10 + u32::from(b - b'0')));
    }
    if newest > NEWEST_GLIBC {
        bail!("{} needs glibc 2.{newest}", bin.display());
    }
    eprintln!("{}: glibc 2.{newest} or newer", bin.display());
    Ok(())
}

/// The release key: `POCKET_RELEASE_KEY`, else a throwaway one for trying things out.
fn key() -> Result<PathBuf> {
    if let Some(k) = std::env::var_os("POCKET_RELEASE_KEY") {
        return Ok(k.into());
    }
    let k = out().join("test-release-key.pem");
    if !k.exists() {
        run(Command::new("openssl")
            .args(["genpkey", "-algorithm", "ed25519", "-out"])
            .arg(&k))?;
        fs::set_permissions(&k, fs::Permissions::from_mode(0o600))?;
    }
    eprintln!(
        "signing with a test key: {} (not for publishing)",
        k.display()
    );
    Ok(k)
}

/// As pocketd wants it: base64 of the 32 bytes at the end of the DER form.
fn public(key: &Path) -> Result<String> {
    let script = "set -e; openssl pkey -in \"$1\" -pubout -outform DER | tail -c 32 | base64 -w0";
    let mut c = Command::new("sh");
    let text = output(c.args(["-c", script, "sh"]).arg(key))?;
    if text.trim().len() != 44 {
        bail!("{} is not an Ed25519 key", key.display());
    }
    Ok(text.trim().into())
}

fn fill(name: &str, values: &[(&str, &str)]) -> Result<String> {
    let mut text = fs::read_to_string(root().join("dist").join(name))?;
    for (k, v) in values {
        text = text.replace(&format!("@{k}@"), v);
    }
    Ok(text)
}

fn wheel(ver: &str, to: &Path) -> Result {
    step("Python package");
    // From a copy, as it gets the version of the release.
    let src = out().join("sdk");
    let _ = fs::remove_dir_all(&src);
    run(Command::new("cp")
        .arg("-R")
        .arg(root().join("sdk/python"))
        .arg(&src))?;
    let wire = src.join("pocketvm/_wire.py");
    let text = fs::read_to_string(&wire)?;
    let set = text.replace(
        "__version__ = \"0.0.0\"",
        &format!("__version__ = \"{ver}\""),
    );
    if set == text && ver != "0.0.0" {
        bail!("no version to replace in {}", wire.display());
    }
    fs::write(&wire, set)?;
    run(Command::new("uv")
        .args(["build", "--quiet", "--out-dir"])
        .arg(to)
        .arg(&src))
}

pub fn release() -> Result {
    let ver = env!("CARGO_PKG_VERSION");
    let dist = root().join("target/dist");
    let _ = fs::remove_dir_all(&dist);
    let site = dist.join("site");
    let files = site.join(ver);
    fs::create_dir_all(&files)?;
    let url =
        std::env::var("POCKET_DOWNLOAD_URL").unwrap_or_else(|_| "https://downloads.invalid".into());
    let url = url.trim_end_matches('/');
    let key = key()?;
    let public = public(&key)?;

    // The guest side: current kernel, system image and VMM.
    crate::kernel::build(false)?;
    let vmm = assets::vmm()?;
    check_glibc(&vmm)?;
    assets::system()?;
    // Compiled in, so that it is known what a program downloads and whom it trusts.
    let of = [
        ("POCKET_DOWNLOAD_URL", url),
        ("POCKET_DOWNLOAD_KEY", &public),
    ];
    let bins = build("x86_64", &of)?;
    // Only shows that it builds: its guest side needs an arm64 computer.
    if std::env::var_os("POCKET_RELEASE_QUICK").is_none() {
        build("aarch64", &of)?;
    }

    let name = format!("pocketvm-{ver}-x86_64-linux");
    let stage = dist.join("stage").join(&name);
    let share = stage.join("share/pocket");
    for (from, to, mode) in [
        (bins.join("pocket"), stage.join("bin/pocket"), 0o755),
        (bins.join("pocketd"), stage.join("bin/pocketd"), 0o755),
        (root().join("LICENSE"), stage.join("LICENSE"), 0o644),
        (root().join("NOTICE"), stage.join("NOTICE"), 0o644),
        (
            out().join("kernel/vmlinux"),
            share.join("kernel/vmlinux"),
            0o644,
        ),
        (assets::system_image(), share.join("system.erofs"), 0o644),
        (vmm, share.join("bin/cloud-hypervisor"), 0o755),
    ] {
        copy(&from, &to, mode)?;
    }
    let tgz = files.join(format!("{name}.tar.gz"));
    run(Command::new("tar")
        .args(["--owner=0", "--group=0", "--sort=name", "-czf"])
        .arg(&tgz)
        .arg("-C")
        .arg(dist.join("stage"))
        .arg(&name))?;
    fs::remove_dir_all(dist.join("stage"))?;

    let sum = sha256(&tgz)?;
    let pkgver = ver.replace('-', "_");
    let values = [
        ("URL", url),
        ("VERSION", ver),
        ("PKGVER", &pkgver),
        ("SHA256_x86_64", &sum),
    ];
    fs::write(site.join("install.sh"), fill("install.sh", &values)?)?;
    fs::create_dir_all(dist.join("aur"))?;
    fs::write(dist.join("aur/PKGBUILD"), fill("PKGBUILD", &values)?)?;
    wheel(ver, &dist.join("python"))?;

    step("base system");
    let mut c = Command::new(bins.join("pocketd"));
    let base = output(c.arg("--base-version"))?;
    let base = base.trim();
    let presets =
        std::env::var_os("POCKET_PRESET_CACHE").map_or(out().join("presets"), PathBuf::from);
    let image = presets.join(format!("base-{}.erofs", &base[..16]));
    if !image.exists() {
        bail!(
            "{} is missing: `POCKET_PRESET_CACHE={} pocket pull base` builds it",
            image.display(),
            presets.display()
        );
    }
    run(Command::new(root().join("dist/image.sh"))
        .arg(&image)
        .args(["base", base, "x86_64"])
        .args([&key, &site]))?;

    eprintln!("\nin {} (nothing is published):", dist.display());
    eprintln!("  site/    everything at {url}");
    eprintln!("  aur/     the package pocketvm-bin");
    eprintln!("  python/  the package pocketvm, for PyPI");
    run(Command::new("find")
        .current_dir(&dist)
        .args([".", "-type", "f", "-printf", "%12s  %P\\n"]))
}
