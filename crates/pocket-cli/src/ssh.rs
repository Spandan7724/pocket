//! `pocket ssh-proxy | ssh | code`: OpenSSH (and editors' remote modes) over vsock. The key
//! pair is pocket's own (`$XDG_DATA_HOME/pocket/ssh/`); the guest's host key is pinned per
//! pocket alias `pocket-<name>`.

use std::io::{IsTerminal, Read, Write};
use std::path::{Path, PathBuf};
use std::process::Command;

use pocket_proto::guest::StreamOpen;
use pocket_proto::rpc::{Request, Response};

use crate::client::Client;
use crate::error::{CliError, Result};

pub fn dir() -> PathBuf {
    std::env::var_os("XDG_DATA_HOME")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            PathBuf::from(std::env::var_os("HOME").unwrap_or_default()).join(".local/share")
        })
        .join("pocket/ssh")
}

fn key() -> Result<(PathBuf, String)> {
    let d = dir();
    std::fs::create_dir_all(&d).map_err(|e| CliError::io(&format!("create {}", d.display()), e))?;
    use std::os::unix::fs::PermissionsExt;
    let _ = std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o700));
    let k = d.join("id_ed25519");
    if !k.exists() {
        let st = Command::new("ssh-keygen")
            .args(["-q", "-t", "ed25519", "-N", "", "-C", "pocket", "-f"])
            .arg(&k)
            .status()
            .map_err(|e| {
                CliError::io("run ssh-keygen", e).hint("install OpenSSH (the `ssh` client tools)")
            })?;
        if !st.success() {
            return Err(CliError::new("host_setup", 7, "ssh-keygen failed"));
        }
    }
    let public = std::fs::read_to_string(k.with_extension("pub"))
        .map_err(|e| CliError::io("read the pocket ssh public key", e))?;
    Ok((k, public.trim().to_string()))
}

fn prepare(c: &mut Client, pocket: &str) -> Result<(PathBuf, String, String, PathBuf)> {
    let (k, public) = key()?;
    match c.request(Request::SshPrepare {
        pocket: pocket.into(),
        public_key: public,
    })? {
        Response::Ssh {
            vsock_uds,
            user,
            host_key,
        } => Ok((vsock_uds, user, host_key, k)),
        _ => Err(CliError::new("internal", 70, "unexpected reply")),
    }
}

/// Stdin/stdout ↔ the pocket's sshd: OpenSSH `ProxyCommand`.
pub fn proxy(c: &mut Client, pocket: &str) -> Result<u8> {
    let (uds, ..) = prepare(c, pocket)?;
    let s = crate::vsock::open(&uds, &StreamOpen::PortForward { port: 22 })?;
    let mut up = s.try_clone().map_err(|e| CliError::io("ssh stream", e))?;
    std::thread::spawn(move || {
        let mut stdin = std::io::stdin().lock();
        let mut buf = vec![0u8; 64 * 1024];
        while let Ok(n) = stdin.read(&mut buf) {
            if n == 0 || up.write_all(&buf[..n]).is_err() {
                break;
            }
        }
        let _ = up.shutdown(std::net::Shutdown::Write);
    });
    let mut down = &s;
    let mut out = std::io::stdout().lock();
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        match down.read(&mut buf) {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                if out.write_all(&buf[..n]).and_then(|()| out.flush()).is_err() {
                    break;
                }
            }
        }
    }
    Ok(0)
}

fn alias(pocket: &str) -> String {
    format!("pocket-{pocket}")
}

/// known_hosts with this pocket's host key (replacing an older one for the alias).
fn pin(pocket: &str, host_key: &str) -> Result<PathBuf> {
    let kh = dir().join("known_hosts");
    let a = alias(pocket);
    let mut lines: Vec<String> = std::fs::read_to_string(&kh)
        .unwrap_or_default()
        .lines()
        .filter(|l| l.split_whitespace().next() != Some(a.as_str()))
        .map(String::from)
        .collect();
    lines.push(format!("{a} {host_key}"));
    std::fs::write(&kh, lines.join("\n") + "\n")
        .map_err(|e| CliError::io(&format!("write {}", kh.display()), e))?;
    Ok(kh)
}

fn exe() -> String {
    std::env::current_exe()
        .map(|p| p.display().to_string())
        .unwrap_or_else(|_| "pocket".into())
}

/// `ssh` options that reach `pocket` through the proxy, as `-o` pairs.
fn options(pocket: &str, key: &std::path::Path, known_hosts: &std::path::Path) -> Vec<String> {
    vec![
        format!("ProxyCommand={} ssh-proxy {pocket}", exe()),
        format!("IdentityFile={}", key.display()),
        "IdentitiesOnly=yes".into(),
        format!("UserKnownHostsFile={}", known_hosts.display()),
        "StrictHostKeyChecking=yes".into(),
        "LogLevel=ERROR".into(),
    ]
}

pub fn ssh(c: &mut Client, pocket: &str, command: &[String]) -> Result<u8> {
    let (_, user, host_key, k) = prepare(c, pocket)?;
    let kh = pin(pocket, &host_key)?;
    let mut cmd = Command::new("ssh");
    cmd.arg("-F").arg("/dev/null");
    for o in options(pocket, &k, &kh) {
        cmd.arg("-o").arg(o);
    }
    if command.is_empty() {
        cmd.arg("-t");
    }
    cmd.arg(format!("{user}@{}", alias(pocket))).args(command);
    use std::process::Stdio;
    let out = std::io::stdout().is_terminal();
    let err = std::io::stderr().is_terminal();
    if out {
        cmd.stdout(Stdio::piped());
    }
    if err {
        cmd.stderr(Stdio::piped());
    }
    let mut child = cmd
        .spawn()
        .map_err(|e| CliError::io("run ssh", e).hint("install the OpenSSH client"))?;
    let st = std::thread::scope(|scope| -> std::io::Result<_> {
        let errors = child
            .stderr
            .take()
            .map(|pipe| scope.spawn(move || filtered(pipe, std::io::stderr())));
        let result = child
            .stdout
            .take()
            .map(|pipe| filtered(pipe, std::io::stdout()))
            .transpose();
        if result.is_err() {
            let _ = child.kill();
        }
        let status = child.wait()?;
        result?;
        if let Some(errors) = errors {
            errors
                .join()
                .map_err(|_| std::io::Error::other("ssh error stream failed"))??;
        }
        Ok(status)
    })
    .map_err(|e| CliError::io("read ssh output", e))?;
    Ok(st.code().unwrap_or(255).clamp(0, 255) as u8)
}

fn filtered(mut input: impl Read, mut output: impl Write) -> std::io::Result<()> {
    use crate::notice::{Clip, Osc52, clipboard_policy};
    // SSH has no attach approval prompt. Never pass through a pending request.
    let mut filter = Osc52::new(match clipboard_policy() {
        Clip::Ask => Clip::Deny,
        p => p,
    });
    let mut buf = [0; 16384];
    loop {
        let n = input.read(&mut buf)?;
        if n == 0 {
            output.write_all(filter.finish())?;
            return output.flush();
        }
        let (safe, _) = filter.feed(&buf[..n]);
        output.write_all(&safe)?;
        output.flush()?;
    }
}

#[test]
fn ssh_terminal_blocks_clipboard_reads() {
    let mut out = vec![];
    filtered(&b"before\x1b]52;c;?\x07after"[..], &mut out).unwrap();
    assert_eq!(out, b"beforeafter");
}

fn config_bytes(path: &Path) -> std::io::Result<Option<Vec<u8>>> {
    match std::fs::symlink_metadata(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
        Ok(m) if m.is_file() => std::fs::read(path).map(Some),
        Ok(_) => Err(std::io::Error::other(
            "expected a regular SSH configuration file",
        )),
    }
}

fn update_config(path: &Path, old: Option<Vec<u8>>, data: &[u8]) -> std::io::Result<()> {
    use std::os::unix::fs::OpenOptionsExt;
    let tmp = path.with_extension(format!("pocket-{}", std::process::id()));
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&tmp)?;
    let result = (|| {
        file.write_all(data)?;
        file.sync_all()?;
        if config_bytes(path)? != old {
            return Err(std::io::Error::other(
                "SSH configuration changed during update",
            ));
        }
        std::fs::rename(&tmp, path)
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(tmp);
    }
    result
}

fn include_config(path: &Path) -> std::io::Result<bool> {
    let old = config_bytes(path)?;
    let text = old.as_deref().unwrap_or_default();
    let include = b"Include pocket/config";
    if text
        .split(|b| *b == b'\n')
        .any(|line| line.trim_ascii() == include)
    {
        return Ok(false);
    }
    let data = [include.as_slice(), b"\n\n", text].concat();
    update_config(path, old, &data)?;
    Ok(true)
}

#[test]
fn ssh_config_preserves_bytes_and_refuses_links() {
    let dir = std::env::temp_dir().join(format!("pocket-ssh-{}", std::process::id()));
    std::fs::create_dir(&dir).unwrap();
    let path = dir.join("config");
    let old = b"# Jos\xe9\nHost work\n";
    std::fs::write(&path, old).unwrap();
    assert!(include_config(&path).unwrap());
    assert!(!include_config(&path).unwrap());
    assert!(std::fs::read(&path).unwrap().ends_with(old));
    std::os::unix::fs::symlink(&path, dir.join("link")).unwrap();
    assert!(include_config(&dir.join("link")).is_err());
    std::fs::remove_dir_all(dir).unwrap();
}

/// `~/.ssh/pocket/config` holds a `Host pocket-<name>` block per pocket; `~/.ssh/config`
/// includes it (added once, at the top, so it wins over wildcard hosts).
fn write_config(
    pocket: &str,
    user: &str,
    key: &std::path::Path,
    kh: &std::path::Path,
) -> Result<(PathBuf, bool)> {
    let home = PathBuf::from(std::env::var_os("HOME").unwrap_or_default());
    let sshdir = home.join(".ssh");
    let pdir = sshdir.join("pocket");
    std::fs::create_dir_all(&pdir)
        .map_err(|e| CliError::io(&format!("create {}", pdir.display()), e))?;
    let conf = pdir.join("config");
    let a = alias(pocket);
    let previous = config_bytes(&conf).map_err(|e| CliError::io("read pocket SSH config", e))?;
    let old = std::str::from_utf8(previous.as_deref().unwrap_or_default())
        .map_err(|e| CliError::io("read pocket SSH config", std::io::Error::other(e)))?;
    let mut blocks: Vec<String> = old
        .split("\n\n")
        .filter(|b| {
            !b.trim().is_empty()
                && !b
                    .lines()
                    .next()
                    .is_some_and(|l| l.trim() == format!("Host {a}"))
        })
        .map(|b| b.trim().to_string())
        .collect();
    let mut b = format!("Host {a}\n  HostName {a}\n  User {user}\n");
    for o in options(pocket, key, kh) {
        let (k, v) = o.split_once('=').unwrap();
        b.push_str(&format!("  {k} {v}\n"));
    }
    blocks.push(b.trim().to_string());
    update_config(&conf, previous, (blocks.join("\n\n") + "\n").as_bytes())
        .map_err(|e| CliError::io(&format!("write {}", conf.display()), e))?;
    let main = sshdir.join("config");
    let added = include_config(&main)
        .map_err(|e| CliError::io(&format!("update {}", main.display()), e))?;
    Ok((conf, added))
}

fn project_dir(c: &mut Client, pocket: &str) -> Result<String> {
    let Response::Pockets(list) = c.request(Request::List)? else {
        return Ok("/work".into());
    };
    Ok(list
        .into_iter()
        .find(|p| p.name == pocket)
        .map_or_else(|| "/work".into(), |p| p.dir))
}

fn url_path(p: &str) -> String {
    p.bytes()
        .map(|b| match b {
            b'/' | b'-' | b'.' | b'_' | b'~' => (b as char).to_string(),
            b if b.is_ascii_alphanumeric() => (b as char).to_string(),
            b => format!("%{b:02X}"),
        })
        .collect()
}

pub fn code(c: &mut Client, pocket: &str, editor: Option<&str>, print: bool) -> Result<u8> {
    let (_, user, host_key, k) = prepare(c, pocket)?;
    let kh = pin(pocket, &host_key)?;
    let dir = &project_dir(c, pocket)?;
    let (conf, added) = write_config(pocket, &user, &k, &kh)?;
    if added {
        eprintln!("· added `Include pocket/config` to ~/.ssh/config (entries for pocket hosts)");
    }
    let found = |b: &str| {
        std::env::var_os("PATH")
            .is_some_and(|p| std::env::split_paths(&p).any(|d| d.join(b).is_file()))
    };
    let editor = match editor {
        Some(e) => e.to_string(),
        None => ["code", "cursor", "zed"]
            .into_iter()
            .find(|b| found(b))
            .unwrap_or("code")
            .to_string(),
    };
    let a = alias(pocket);
    let args: Vec<String> = match editor.as_str() {
        "code" | "cursor" | "codium" => {
            vec!["--remote".into(), format!("ssh-remote+{a}"), dir.clone()]
        }
        "zed" => vec![format!("ssh://{user}@{a}{}", url_path(dir))],
        other => {
            return Err(CliError::usage(format!("unknown editor {other:?}"))
                .hint("use --editor code, cursor or zed (or `pocket ssh` for anything else)"));
        }
    };
    if print {
        println!("{editor} {}", args.join(" "));
        println!("# ssh host {a} in {}", conf.display());
        return Ok(0);
    }
    Command::new(&editor).args(&args).spawn().map_err(|e| {
        CliError::io(&format!("start {editor}"), e).hint("install it or pass --editor")
    })?;
    eprintln!("opened {editor} on {a}:{dir}");
    Ok(0)
}
