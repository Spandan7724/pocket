//! The options a new VM can have, the same for `pocket new` and `pocket run`.

use std::path::{Path, PathBuf};

use clap::Args;
use pocket_proto::rpc::{NewPocket, PocketInfo, PocketKind, Request, Response, ShareDir};

use crate::client::Client;
use crate::error::{CliError, Result};
use crate::{absolute, confirm, default_new, parse_forward, parse_size_mib, project};

/// How pocketd knows an image of a registry from its own.
pub fn from_registry(image: &str) -> String {
    format!("image:{image}")
}

/// `base` is pocket's own image, as is `test` of its tests; anything else is one of a registry.
pub fn image(name: &str) -> String {
    match name {
        "base" | "test" => name.into(),
        _ => from_registry(name.strip_prefix("image:").unwrap_or(name)),
    }
}

#[derive(Args, Default)]
pub struct VmArgs {
    /// Use an image of a registry instead of pocket's own, such as python:3.12.
    #[arg(long, conflicts_with_all = ["preset", "template"])]
    image: Option<String>,
    #[arg(long, hide = true)]
    preset: Option<String>,
    /// Start from a template made with `pocket save VM --as NAME`.
    #[arg(long)]
    template: Option<String>,
    /// Folder to copy in (default: the current one, or the repository around it).
    #[arg(long, alias = "repo", conflicts_with = "no_files")]
    folder: Option<PathBuf>,
    /// Don't copy a folder in.
    #[arg(long, alias = "no-repo")]
    no_files: bool,
    /// A secret file of the folder (such as .env) its VMs may have, from now on.
    #[arg(long, conflicts_with = "no_files")]
    include: Vec<PathBuf>,
    /// Copy the folder without asking, even if it is very large.
    #[arg(long, short)]
    yes: bool,
    /// The most CPUs it uses.
    #[arg(long)]
    cpus: Option<u8>,
    /// Memory, e.g. 4G or 2048M.
    #[arg(long)]
    mem: Option<String>,
    /// Most the disk may grow to, e.g. 20G.
    #[arg(long)]
    disk: Option<String>,
    /// Network: open (any public address; the default), dev (package registries, forges and
    /// agents), strict (agents only), offline, or full (a real network card: NOT filtered, your
    /// home network is reachable).
    #[arg(long)]
    net: Option<String>,
    /// Extra allowed destinations (host, *.domain, CIDR, optional :port).
    #[arg(long)]
    allow: Vec<String>,
    /// Give it this stored secret (repeatable); the value itself stays outside.
    #[arg(long = "secret")]
    secrets: Vec<String>,
    /// Copy this secret's REAL value into the VM.
    #[arg(long = "copy-secret")]
    copy_secrets: Vec<String>,
    /// Environment for every process in the VM (KEY=VALUE, repeatable).
    #[arg(long = "env", short = 'e')]
    envs: Vec<String>,
    /// Forward GUEST[:HOST] port (repeatable); other ports forward automatically.
    #[arg(long = "forward", short = 'p')]
    forwards: Vec<String>,
    /// Don't forward ports automatically when programs in the VM listen.
    #[arg(long)]
    no_auto_forward: bool,
    /// Share a host directory with the VM: HOST[:GUEST][:ro] (default /mnt/NAME). Programs in
    /// the VM can change these files.
    #[arg(long = "share-dir")]
    share_dirs: Vec<String>,
}

pub fn cwd() -> Result<PathBuf> {
    std::env::current_dir()
        .and_then(|d| d.canonicalize())
        .map_err(|e| CliError::io("current directory", e))
}

/// The home folder, or one around it: never a project.
pub fn around_home(p: &Path) -> bool {
    let home = std::env::var_os("HOME").and_then(|h| Path::new(&h).canonicalize().ok());
    p.parent().is_none() || home.is_some_and(|h| h.starts_with(p))
}

fn share(spec: &str, quiet: bool) -> ShareDir {
    let mut parts: Vec<&str> = spec.split(':').collect();
    let read_only = parts.last() == Some(&"ro");
    if read_only {
        parts.pop();
    }
    let host = PathBuf::from(parts[0]);
    let guest = parts.get(1).map(|s| s.to_string()).unwrap_or_else(|| {
        let name = host.file_name().map(|n| n.to_string_lossy().into_owned());
        format!("/mnt/{}", name.unwrap_or_else(|| "share".into()))
    });
    if !read_only && !quiet {
        eprintln!(
            "warning: {} is shared writable: code in the VM can change or delete these files and plant Git hooks. Avoid running Git in this folder",
            host.display()
        );
    }
    if !quiet && !std::path::Path::new("/proc/self/ns/user").exists() {
        eprintln!("warning: shared folders may run without namespace isolation");
    }
    ShareDir {
        host,
        guest,
        read_only,
    }
}

impl VmArgs {
    /// The request these options stand for, with what `pocket.toml` of the folder adds.
    /// `folder` is the project if none is named.
    pub fn request(
        self,
        kind: PocketKind,
        folder: Option<PathBuf>,
        quiet: bool,
    ) -> Result<NewPocket> {
        let here = cwd()?;
        let base = match &self.folder {
            Some(r) => r
                .canonicalize()
                .map_err(|e| CliError::io(&format!("--folder {}", r.display()), e))?,
            None => here.clone(),
        };
        let folder = match (self.no_files, &self.folder) {
            (true, _) => None,
            (_, Some(_)) => Some(base.clone()),
            _ => folder,
        };
        let mut env = vec![];
        for e in &self.envs {
            let (k, v) = e
                .split_once('=')
                .ok_or_else(|| CliError::usage(format!("--env {e:?}: use KEY=VALUE")))?;
            env.push((k.to_string(), v.to_string()));
        }
        if !self.copy_secrets.is_empty() {
            eprintln!(
                "warning: --copy-secret puts the real value of {} inside the VM, where any code can read and send it",
                self.copy_secrets.join(", ")
            );
        }
        let memory = self.mem.as_deref().map(parse_size_mib).transpose()?;
        let mut req = NewPocket {
            kind,
            large: self.yes,
            include: absolute(&base, &self.include)?,
            cpus: self.cpus,
            memory_mib: memory.map(|m| m as u32),
            disk_mib: self.disk.as_deref().map(parse_size_mib).transpose()?,
            net_profile: self.net.clone(),
            allow: self.allow,
            secrets: (!self.secrets.is_empty()).then_some(self.secrets),
            copy_secrets: self.copy_secrets,
            auto_forward: !self.no_auto_forward,
            forward: self
                .forwards
                .iter()
                .map(|f| parse_forward(f))
                .collect::<Result<_>>()?,
            env,
            share: self.share_dirs.iter().map(|d| share(d, quiet)).collect(),
            net_mode: match self.net.as_deref() {
                Some("full") => Some("full".into()),
                _ => None,
            },
            template: self.template,
            start_in: folder.as_ref().map(|_| base),
            ..default_new(None, None, folder)
        };
        req.preset = self.image.as_deref().map(from_registry).or(self.preset);
        Ok(req)
    }
}

/// Adds what the folder's `pocket.toml` says. `secrets`: the user said which secrets.
pub fn with_project(req: &mut NewPocket, secrets: bool, quiet: bool) -> Result<()> {
    let asked = req.net_profile.clone();
    if let Some(repo) = req.repo.clone()
        && let Some((path, p)) = project::load(&repo)?
    {
        project::apply(&p, &repo, req, secrets)?;
        if !quiet {
            eprintln!("· using {}", path.display());
            for n in &p.notes {
                eprintln!("  note: {n}");
            }
        }
    }
    if [&req.net_mode, &req.net_profile].contains(&&Some("full".to_string())) {
        if !quiet {
            eprintln!(
                "⚠ --net full gives the VM a real network interface: connections that ignore the \
                 proxy settings are NOT filtered or logged, and it can reach your LAN. Only the \
                 host's loopback stays out of reach."
            );
        }
        // A VM can have written the file.
        if asked.as_deref() != Some("full")
            && !confirm("The folder's pocket.toml asks for this. Go on?")
        {
            return Err(CliError::new(
                "needs_yes",
                5,
                "the folder's pocket.toml asks for unfiltered network access",
            )
            .hint("allow it with --net full, or remove `profile = \"full\"` from pocket.toml"));
        }
    }
    Ok(())
}

/// Sends a request that may copy a large folder, and asks before it does.
pub fn asking<P: FnMut(&str)>(
    c: &mut Client,
    quiet: bool,
    mut request: impl FnMut(bool) -> Request,
    progress: impl Fn() -> P,
) -> Result<Response> {
    let mut r = c.request_with(request(false), progress());
    crate::end_progress();
    if let Err(e) = &r
        && e.code == "needs_yes"
        && !quiet
        && confirm(&format!("{}. Go on?", e.message))
    {
        r = c.request_with(request(true), progress());
        crate::end_progress();
    }
    r
}

pub fn create(c: &mut Client, req: &NewPocket, quiet: bool) -> Result<PocketInfo> {
    let r = asking(
        c,
        quiet,
        |yes| {
            let mut req = req.clone();
            req.large |= yes;
            Request::NewPocket(req)
        },
        || crate::progress_printer(quiet),
    );
    match r? {
        Response::Pocket(p) => Ok(p),
        _ => Err(CliError::new("internal", 70, "unexpected reply")),
    }
}
