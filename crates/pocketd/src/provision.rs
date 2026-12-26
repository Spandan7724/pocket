//! Guest setup after every configured boot: the pocket CA in the guest trust stores, git
//! credential helpers and SSH→HTTPS rewrites, placeholder credentials, and (first boot only)
//! the user's agent config.

use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use pocket_proto::rpc::ErrorCode;
use pocket_store::PocketRecord;

use crate::daemon::{Daemon, Meta, R, err};
use crate::guest::{ExecReq, GuestConn};
use crate::inject::PocketHooks;

pub const GUEST_CA: &str = "/etc/pocket/ca.crt";

pub fn home() -> PathBuf {
    PathBuf::from(std::env::var_os("HOME").unwrap_or_else(|| "/".into()))
}

/// Atomic write of a host file with mode 0600.
pub fn write_private(path: &Path, data: &[u8]) -> std::io::Result<()> {
    let tmp = path.with_extension("pocket-tmp");
    let _ = std::fs::remove_file(&tmp);
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&tmp)?;
    if let Ok(meta) = path.symlink_metadata() {
        use std::os::unix::fs::PermissionsExt;
        if !meta.is_file() {
            return Err(std::io::Error::other("expected a regular settings file"));
        }
        f.set_permissions(std::fs::Permissions::from_mode(
            0o600 | (meta.permissions().mode() & 0o100),
        ))?;
    }
    f.write_all(data)?;
    f.sync_all()?;
    std::fs::rename(&tmp, path)
}

/// Environment for every guest process: CA bundle locations and each injected secret's
/// variables holding its placeholder (the real value only for explicit copy-ins).
pub fn guest_env(hooks: &PocketHooks) -> Vec<(String, String)> {
    let mut v = vec![
        ("NODE_EXTRA_CA_CERTS".to_string(), GUEST_CA.to_string()),
        (
            "REQUESTS_CA_BUNDLE".to_string(),
            "/etc/ssl/certs/ca-certificates.crt".to_string(),
        ),
    ];
    for it in hooks.items.read().unwrap().iter() {
        let value = if it.meta.copy_in {
            it.real.clone()
        } else {
            it.meta.placeholder.clone()
        };
        for e in &it.info.env {
            v.push((e.clone(), value.clone()));
        }
    }
    v
}

/// Every new VM waits for this. A bundle is replaced and not added to: for that, the overlay would
/// first copy all of it to the VM's disk and wait for the disk.
const CA_SCRIPT: &str = r#"set -e
umask 022
# The second place is for certificate packages installed or updated later, on Debian and Alpine.
mkdir -p /etc/pocket /usr/local/share/ca-certificates
tee /usr/local/share/ca-certificates/pocket-ca.crt > /etc/pocket/ca.crt
{ read -r key; read -r key; } < /etc/pocket/ca.crt
add() {
  if [ -f "$1" ] && ! grep -qF "$key" "$1"; then
    { cat "$1"; echo; cat /etc/pocket/ca.crt; } > "$1.pocket"
    mv -f "$1.pocket" "$1"
  fi
}
for b in /etc/ssl/certs/ca-certificates.crt /etc/pki/tls/certs/ca-bundle.crt /etc/ssl/cert.pem; do
  if [ -L "$b" ]; then b=$(readlink -f "$b" 2>/dev/null || echo "$b"); fi
  add "$b"
done
# The same for Red Hat.
if [ -d /etc/pki ]; then
  mkdir -p /etc/pki/ca-trust/source/anchors
  cp /etc/pocket/ca.crt /etc/pki/ca-trust/source/anchors/pocket-ca.crt
  if [ -f /etc/pki/tls/certs/ca-bundle.crt ] && [ ! -e /etc/ssl/certs/ca-certificates.crt ]; then
    mkdir -p /etc/ssl/certs
    ln -sf /etc/pki/tls/certs/ca-bundle.crt /etc/ssl/certs/ca-certificates.crt
  fi
fi
for f in /usr/lib/python3/dist-packages/certifi/cacert.pem /usr/lib/python3/dist-packages/pip/_vendor/certifi/cacert.pem \
         /usr/local/lib/python3*/dist-packages/certifi/cacert.pem /usr/lib/python3*/site-packages/certifi/cacert.pem \
         /usr/local/lib/python3*/site-packages/certifi/cacert.pem /etc/ssl/certs/java/cacerts.pem; do
  add "$f"
done
"#;

/// Login shells build their own `PATH`; this puts an image's own programs back into it.
pub async fn login_path(guest: &GuestConn, path: &str) -> R<()> {
    let quoted = path.replace('\'', r"'\''");
    sh(
        guest,
        None,
        "mkdir -p /etc/profile.d && cat > /etc/profile.d/pocket-image.sh",
        format!("PATH='{quoted}':\"$PATH\"\nexport PATH\n").into_bytes(),
        "keep the image's PATH",
    )
    .await
    .map(|_| ())
}

/// System git config: tokens come from the env placeholders; SSH remotes of the common
/// forges go over HTTPS through the proxy (unless SSH agent forwarding is on).
fn git_script(github: bool, rewrite_ssh: bool) -> String {
    let mut s = String::from("command -v git >/dev/null 2>&1 || exit 0\nset -e\n");
    if github {
        s.push_str(
            "git config --system credential.https://github.com.helper \
             '!f() { test \"$1\" = get && echo username=x-access-token && echo \"password=${GH_TOKEN:-$GITHUB_TOKEN}\"; }; f'\n",
        );
    }
    for h in ["github.com", "gitlab.com", "bitbucket.org", "codeberg.org"] {
        if rewrite_ssh {
            s.push_str(&format!(
                "git config --system --replace-all url.https://{h}/.insteadOf git@{h}: '^git@{h}:$'\n\
                 git config --system --replace-all url.https://{h}/.insteadOf ssh://git@{h}/ '^ssh://git@{h}/$'\n"
            ));
        } else {
            // A template may have been made from a VM without agent forwarding.
            s.push_str(&format!(
                "git config --system --unset-all url.https://{h}/.insteadOf '^(ssh://)?git@{h}[:/]$' || true\n"
            ));
        }
    }
    // The user's own, for everything outside a repository; `$1` and `$2` may be empty.
    s.push_str(
        "for p in \"user.name=$1\" \"user.email=$2\"; do\n\
           if [ -n \"${p#*=}\" ]; then git config --system --replace-all \"${p%%=*}\" \"${p#*=}\"\n\
           else git config --system --unset-all \"${p%%=*}\" || true; fi\n\
         done\n",
    );
    s
}

/// `sh -c script sh ARGS…` with `stdin`.
pub async fn sh_args(
    guest: &GuestConn,
    user: Option<&str>,
    script: &str,
    args: &[&str],
    stdin: Vec<u8>,
    what: &str,
) -> R<String> {
    let mut argv = vec!["/bin/sh", "-c", script, "sh"];
    argv.extend_from_slice(args);
    let out = tokio::time::timeout(
        std::time::Duration::from_secs(20),
        guest.exec(
            ExecReq {
                argv: &argv,
                env: vec![],
                cwd: "/",
                user,
                stdin: Some(stdin),
            },
            1 << 20,
        ),
    )
    .await
    .map_err(|_| {
        err(
            ErrorCode::Guest,
            format!("{what}: guest did not respond within 20 seconds"),
        )
    })?
    .map_err(|e| err(ErrorCode::Guest, format!("{what}: {e}")))?;
    if !out.ok() {
        return Err(err(
            ErrorCode::Guest,
            format!(
                "{what} failed in the VM ({:?}): {}",
                out.status,
                out.stderr_text()
            ),
        ));
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

pub async fn sh(
    guest: &GuestConn,
    user: Option<&str>,
    script: &str,
    stdin: Vec<u8>,
    what: &str,
) -> R<String> {
    let out = tokio::time::timeout(
        std::time::Duration::from_secs(20),
        guest.exec(
            ExecReq {
                argv: &["/bin/sh", "-c", script],
                env: vec![],
                cwd: "/",
                user,
                stdin: Some(stdin),
            },
            1 << 20,
        ),
    )
    .await
    .map_err(|_| {
        err(
            ErrorCode::Guest,
            format!("{what}: guest did not respond within 20 seconds"),
        )
    })?
    .map_err(|e| err(ErrorCode::Guest, format!("{what}: {e}")))?;
    if !out.ok() {
        return Err(err(
            ErrorCode::Guest,
            format!(
                "{what} failed in the VM ({:?}): {}",
                out.status,
                out.stderr_text()
            ),
        ));
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

/// Writes `$HOME/<rel>` as `user` (mode 0600) unless it exists.
pub async fn write_home_file(
    guest: &GuestConn,
    user: Option<&str>,
    rel: &str,
    data: &[u8],
    overwrite: bool,
) -> R<()> {
    let script = format!(
        "set -e; f=\"$HOME/$1\"; {} mkdir -p \"$(dirname \"$f\")\"; umask 077; cat > \"$f.pocket-tmp\"; mv \"$f.pocket-tmp\" \"$f\"",
        if overwrite {
            ""
        } else {
            "[ -e \"$f\" ] && { cat >/dev/null; exit 0; };"
        }
    );
    let out = guest
        .exec(
            ExecReq {
                argv: &["/bin/sh", "-c", &script, "sh", rel],
                env: vec![],
                cwd: "/",
                user,
                stdin: Some(data.to_vec()),
            },
            4096,
        )
        .await
        .map_err(|e| err(ErrorCode::Guest, format!("write ~/{rel}: {e}")))?;
    if !out.ok() {
        return Err(err(
            ErrorCode::Guest,
            format!("write ~/{rel}: {}", out.stderr_text()),
        ));
    }
    Ok(())
}

pub async fn provision(
    d: &Arc<Daemon>,
    guest: &GuestConn,
    rec: &PocketRecord,
    meta: &mut Meta,
    hooks: &PocketHooks,
) -> R<()> {
    let ca = d.ca()?;
    sh(
        guest,
        None,
        CA_SCRIPT,
        ca.cert_pem().as_bytes().to_vec(),
        "install the pocket CA",
    )
    .await?;
    let github = hooks
        .items
        .read()
        .unwrap()
        .iter()
        .any(|i| i.info.provider == "github" && !i.info.env.is_empty());
    let (name, email) = crate::config::git_identity();
    sh_args(
        guest,
        None,
        &git_script(github, !meta.ssh_agent),
        &[&name.unwrap_or_default(), &email.unwrap_or_default()],
        vec![],
        "configure git",
    )
    .await?;
    if !meta.repo_identity {
        old_identity(guest, rec, meta).await?;
        meta.repo_identity = true;
    }
    crate::logins::deliver(d, guest, &rec.info.name, meta, hooks).await
}

/// The user's own agent and shell settings, once. Not part of a boot: a project's template is
/// made before, for its other VMs may not be meant to have them.
/// Answers with what the user should know about them.
pub async fn settings(d: &Arc<Daemon>, live: &crate::daemon::Live) -> R<Vec<String>> {
    let rec = d.find_exact(&live.id)?;
    let mut meta = Daemon::meta(&rec);
    let mut notes = vec![];
    if meta.provisioned {
        return Ok(notes);
    }
    if meta.sync_config {
        notes = crate::agentcfg::copy_in(d, &live.guest, &rec, &meta, &live.hooks).await?;
        shell_settings(d, &live.guest, &rec, &meta).await?;
    }
    meta.provisioned = true;
    d.save_meta(&live.id, &meta)?;
    Ok(notes)
}

/// VMs made earlier have the host's identity in their repository, where it hides the one from
/// `setup`.
async fn old_identity(guest: &GuestConn, rec: &PocketRecord, meta: &Meta) -> R<()> {
    let Some(repo) = &rec.info.repo_path else {
        return Ok(());
    };
    let own = pocket_git::repo_info(repo).map_or((None, None), |i| (i.user_name, i.user_email));
    let host = pocket_git::identity();
    let old = |own: Option<String>, host: Option<String>| match own {
        Some(_) => String::new(),
        None => host.unwrap_or_default(),
    };
    let dir = meta.project_path.as_deref().unwrap_or("/work");
    let script = "cd \"$1\" 2>/dev/null && [ -e .git ] || exit 0\n\
         for p in \"user.name=$2\" \"user.email=$3\"; do\n\
           k=\"${p%%=*}\"; v=\"${p#*=}\"\n\
           [ -z \"$v\" ] || [ \"$(git config --local --get \"$k\")\" != \"$v\" ] || git config --local --unset-all \"$k\"\n\
         done; exit 0";
    let (name, email) = (old(own.0, host.0), old(own.1, host.1));
    let args = [dir, &name, &email];
    let user = meta.user.as_deref();
    let what = "update the repository's git identity";
    sh_args(guest, user, script, &args, vec![], what)
        .await
        .map(drop)
}

/// The settings of the chosen shell (V29), once, when the VM is made.
async fn shell_settings(
    d: &Arc<Daemon>,
    guest: &GuestConn,
    rec: &PocketRecord,
    meta: &Meta,
) -> R<()> {
    let (_, copy) = crate::config::shell();
    let Some(account) = meta.account.as_ref().filter(|_| copy) else {
        return Ok(());
    };
    let (daemon, shell) = (d.clone(), account.shell.clone());
    let files = tokio::task::spawn_blocking(move || {
        crate::shellcfg::files(&home(), &shell, &daemon.known_secrets())
    })
    .await
    .map_err(|e| err(ErrorCode::Internal, e.to_string()))?;
    if files.is_empty() {
        return Ok(());
    }
    let mut tar = tar::Builder::new(Vec::new());
    for f in &files {
        let mut h = tar::Header::new_gnu();
        h.set_size(f.data.len() as u64);
        h.set_mode(f.mode);
        h.set_cksum();
        tar.append_data(&mut h, &f.path, f.data.as_slice())
            .map_err(|e| err(ErrorCode::Internal, format!("pack {}: {e}", f.path)))?;
        if !f.left_out.is_empty() {
            tracing::info!(
                "{}: ~/{}: left out {}",
                rec.info.name,
                f.path,
                f.left_out.join(", ")
            );
        }
    }
    let data = tar
        .into_inner()
        .map_err(|e| err(ErrorCode::Internal, format!("pack shell settings: {e}")))?;
    sh(
        guest,
        meta.user.as_deref(),
        "cd \"$HOME\" && tar -x -o -f -",
        data,
        "copy shell settings in",
    )
    .await?;
    tracing::info!(
        "{}: copied {} shell settings files in",
        rec.info.name,
        files.len()
    );
    Ok(())
}
