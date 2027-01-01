//! `pocket`: thin client for pocketd (CLI.md). Every operation is an RPC; attach and exec
//! bytes go straight to the pocket's vsock socket.

mod attach;
mod bench;
mod client;
mod clipboard;
mod dashboard;
mod diff;
mod enter;
mod error;
mod exec;
mod help;
mod notice;
mod project;
mod review;
mod run;
mod secrets;
mod setup;
mod ssh;
mod term;
mod uninstall;
mod update;
mod vm;
mod vsock;
mod web;

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{Parser, Subcommand};
use pocket_proto::rpc::{
    Check, NetEntry, NewPocket, PocketInfo, PocketKind, Request, Response, ReviewOf, Topic, Verdict,
};

use crate::client::Client;
use crate::diff::printable_text;
use crate::error::{CliError, Result};

#[derive(Parser)]
#[command(
    name = "pocket",
    version,
    about = "Work in a VM that has a copy of your folder",
    disable_help_subcommand = true,
    override_help = help::SHORT
)]
struct Cli {
    /// Machine-readable output.
    #[arg(long, global = true)]
    json: bool,
    /// Without a command: this folder's VM.
    #[command(subcommand)]
    cmd: Option<Cmd>,
}

#[derive(Subcommand)]
#[allow(clippy::large_enum_variant)]
enum Cmd {
    /// Another VM with its own copy of the current folder.
    New {
        name: Option<String>,
        #[command(flatten)]
        vm: vm::VmArgs,
        /// Create it without opening it.
        #[arg(long, short)]
        detach: bool,
        /// Give it none of your logins and secrets.
        #[arg(long, conflicts_with = "secrets")]
        no_secrets: bool,
        /// Don't copy your agents' settings in.
        #[arg(long)]
        no_config: bool,
        /// Forward the host's ssh-agent; every signature needs your approval.
        #[arg(long)]
        ssh_agent: bool,
        /// Command for the first session instead of a login shell.
        #[arg(last = true)]
        command: Vec<String>,
    },
    /// Run one command in a VM that is deleted afterwards.
    Run(run::RunArgs),
    /// The dashboard: all VMs and what runs in them.
    Ui,
    /// Serve the local web dashboard until Ctrl-C. Open the private URL it prints.
    Web {
        /// Use sample data only, without contacting pocketd.
        #[arg(long)]
        demo: bool,
    },
    /// Show help: the everyday commands, every command (--all), or one of them.
    Help {
        #[arg(long)]
        all: bool,
        command: Vec<String>,
    },
    /// List your VMs.
    Ls,
    /// Go back into a VM: VM[:SESSION] (default: this folder's VM, its latest session).
    Attach {
        #[arg(default_value = ".", value_name = "VM[:SESSION]")]
        target: String,
    },
    /// Open one more shell in a VM.
    Sh {
        #[arg(default_value = ".", value_name = "VM")]
        pocket: String,
    },
    /// Run a command in a VM that is there already, with its exit status.
    Exec {
        #[arg(default_value = ".", value_name = "VM")]
        pocket: String,
        /// Allocate a terminal.
        #[arg(short, long)]
        tty: bool,
        /// Run as root instead of your user.
        #[arg(long)]
        root: bool,
        /// Working directory (default: the current folder's copy).
        #[arg(long, short = 'w')]
        workdir: Option<String>,
        #[arg(last = true, required = true)]
        command: Vec<String>,
    },
    /// List the sessions of a VM.
    Sessions {
        #[arg(default_value = ".", value_name = "VM")]
        pocket: String,
    },
    /// Start a command in a session of its own, without opening it.
    RunIn {
        #[arg(value_name = "VM")]
        pocket: String,
        #[arg(long)]
        name: Option<String>,
        #[arg(last = true, required = true)]
        command: Vec<String>,
    },
    /// End a session (VM:SESSION).
    Kill {
        #[arg(value_name = "VM:SESSION")]
        target: String,
        #[arg(long, default_value_t = libc::SIGHUP)]
        signal: i32,
    },
    /// Shut a VM down; its disk stays.
    Stop {
        #[arg(default_value = ".", value_name = "VM")]
        pocket: String,
    },
    /// Start or wake a VM.
    Start {
        #[arg(default_value = ".", value_name = "VM")]
        pocket: String,
    },
    /// Freeze a VM; it stays in memory.
    Pause {
        #[arg(default_value = ".", value_name = "VM")]
        pocket: String,
    },
    /// Go on with a frozen or sleeping VM.
    Resume {
        #[arg(default_value = ".", value_name = "VM")]
        pocket: String,
    },
    /// Put a VM to sleep on disk; any use wakes it.
    Hibernate {
        #[arg(default_value = ".", value_name = "VM")]
        pocket: String,
    },
    /// List snapshot templates and the warm pool.
    Templates,
    /// List built image versions, their size and what still uses them.
    Images,
    /// Remove images and templates that nothing uses.
    ///
    /// Old ones go by themselves; this also cleans a shared POCKET_PRESET_CACHE.
    Gc {
        /// Show what would be removed without removing it.
        #[arg(long)]
        dry_run: bool,
        /// Don't ask for confirmation.
        #[arg(long, short)]
        force: bool,
    },
    /// Copy files between here and a VM: `pocket cp ./x VM:/tmp/x`, `pocket cp VM:out .`
    Cp { src: String, dst: String },
    /// Save a VM as a template for new ones.
    Save {
        #[arg(default_value = ".", value_name = "VM")]
        pocket: String,
        #[arg(long = "as")]
        name: String,
    },
    /// OpenSSH ProxyCommand: connects stdin/stdout to the VM's sshd over vsock.
    SshProxy { pocket: String },
    /// SSH into a VM; `-- CMD` runs a command.
    Ssh {
        #[arg(default_value = ".", value_name = "VM")]
        pocket: String,
        #[arg(last = true)]
        command: Vec<String>,
    },
    /// Open a VM in VS Code, Cursor or Zed.
    Code {
        #[arg(default_value = ".", value_name = "VM")]
        pocket: String,
        /// code, cursor or zed (default: the first one installed).
        #[arg(long)]
        editor: Option<String>,
        /// Print the editor command instead of running it.
        #[arg(long)]
        print: bool,
    },
    /// Measure start paths, density and attach latency (JSON with --json).
    Bench {
        #[arg(long, default_value_t = 20)]
        runs: u32,
        #[arg(long, default_value = "base")]
        preset: String,
        /// Idle VMs for the density measurement (0 = skip).
        #[arg(long, default_value_t = 10)]
        density: u32,
        /// Guest memory of the measured VMs (default: the default of new VMs).
        #[arg(long)]
        mem: Option<String>,
        /// Fail (exit 1) when a p50 is >10% slower than this report from the same host.
        #[arg(long)]
        baseline: Option<PathBuf>,
        /// Also write the JSON report here.
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Delete VMs with their disks.
    Rm {
        #[arg(required = true, value_name = "VM")]
        pockets: Vec<String>,
        /// Don't ask for confirmation.
        #[arg(long, short, visible_alias = "yes", visible_short_alias = 'y')]
        force: bool,
    },
    /// Show what a VM changed.
    Diff {
        #[arg(default_value = ".", value_name = "VM")]
        pocket: String,
        /// Only what is committed in the VM.
        #[arg(long)]
        commits: bool,
        /// With --commits: and what is not.
        #[arg(long, hide = true, requires = "commits")]
        uncommitted: bool,
        /// Only the list of files.
        #[arg(long)]
        stat: bool,
    },
    /// Bring a VM's changes into your folder. Asks where you both changed the same thing.
    Apply {
        #[arg(default_value = ".", value_name = "VM")]
        pocket: String,
        /// Take the last apply back.
        #[arg(long, conflicts_with_all = ["pick", "mode"])]
        undo: bool,
        /// Where both sides changed the same thing, keep yours.
        #[arg(long, group = "pick")]
        mine: bool,
        /// … take the VM's.
        #[arg(long, group = "pick")]
        vm: bool,
        /// … keep both, between conflict markers.
        #[arg(long, group = "pick")]
        both: bool,
        /// Bring the VM's commits, too, onto the current branch.
        #[arg(long, conflicts_with = "undo")]
        commits: bool,
        /// Don't ask before writing.
        #[arg(long, short)]
        yes: bool,
        /// The VM's commits as one commit.
        #[arg(long, group = "mode", hide = true)]
        squash: bool,
        /// The VM's commits, with a merge commit.
        #[arg(long, group = "mode", hide = true)]
        merge: bool,
        /// The VM's commits, one by one.
        #[arg(long, group = "mode", hide = true)]
        cherry_pick: bool,
        /// Switch to this branch first.
        #[arg(long, hide = true, requires = "mode")]
        onto: Option<String>,
        #[arg(long, hide = true, requires = "mode")]
        uncommitted: bool,
        #[arg(long, short, hide = true, requires = "mode")]
        message: Option<String>,
    },
    /// Push a VM's branch from here and open a pull request.
    Pr {
        #[arg(default_value = ".", value_name = "VM")]
        pocket: String,
        #[arg(long)]
        title: Option<String>,
        #[arg(long)]
        body: Option<String>,
        #[arg(long)]
        draft: bool,
        /// Base branch (default: the branch the VM started from).
        #[arg(long)]
        base: Option<String>,
    },
    /// Bring your edits of the folder into a VM. Asks where you both changed the same thing.
    Sync {
        #[arg(default_value = ".", value_name = "VM")]
        pocket: String,
        /// Where both sides changed the same thing, take yours.
        #[arg(long, group = "pick")]
        mine: bool,
        /// … keep the VM's.
        #[arg(long, group = "pick")]
        vm: bool,
        /// … keep both, between conflict markers.
        #[arg(long, group = "pick")]
        both: bool,
        /// Don't ask before writing.
        #[arg(long, short)]
        yes: bool,
        /// Instead: merge the commits of the branch the VM started from.
        #[arg(long, conflicts_with = "pick")]
        commits: bool,
        /// With --commits: rebase the VM's branch on them.
        #[arg(long, requires = "commits")]
        rebase: bool,
    },
    /// Pending requests that need you: blocked destinations, ssh signatures.
    Approvals {
        #[arg(value_name = "VM")]
        pocket: Option<String>,
    },
    /// Answer a request (default: two minutes of network access or one action).
    Approve {
        id: u64,
        /// Allow for the VM's lifetime (network requests).
        #[arg(long = "vm", alias = "pocket")]
        pocket: bool,
        /// Refuse it.
        #[arg(long)]
        deny: bool,
    },
    /// Allow a VM to reach more destinations (host, *.domain, CIDR, optional :port).
    Allow {
        #[arg(value_name = "VM")]
        pocket: String,
        #[arg(required = true)]
        hosts: Vec<String>,
        /// Only for the next two minutes. The VM must be running.
        #[arg(long, conflicts_with = "project")]
        once: bool,
        /// Also add them to the project's pocket.toml.
        #[arg(long)]
        project: bool,
    },
    /// Refuse destinations to a VM.
    Deny {
        #[arg(value_name = "VM")]
        pocket: String,
        #[arg(required = true)]
        hosts: Vec<String>,
    },
    /// List port forwards, or forward GUEST[:HOST].
    Port {
        #[arg(value_name = "VM")]
        pocket: String,
        spec: Option<String>,
    },
    /// Open a forwarded port in the host browser (default: the only/first one).
    Open {
        #[arg(value_name = "VM")]
        pocket: String,
        port: Option<u16>,
    },
    /// Show what a VM connected to.
    Logs {
        #[arg(default_value = ".", value_name = "VM")]
        pocket: String,
        #[arg(long, hide = true)]
        net: bool,
        /// Go on with new entries as they come.
        #[arg(long, short)]
        follow: bool,
        #[arg(short = 'n', default_value_t = 50)]
        lines: u32,
    },
    /// Build or fetch an image ahead of time: `base`, or one of a registry.
    Pull { image: String },
    /// Store a login outside of all VMs: claude, openai or github.
    Login {
        provider: String,
        /// Secret name (default: the provider).
        #[arg(long)]
        name: Option<String>,
        /// openai: let VMs use the login Codex has on this machine. It stays there.
        #[arg(long)]
        from_codex: bool,
        /// github: use `gh auth token`.
        #[arg(long)]
        from_gh: bool,
    },
    /// Choose agents, logins, shell and size for new VMs. Asks in a terminal; a flag for each
    /// answer otherwise.
    Setup(setup::SettingsArgs),
    /// Get the latest agents and languages for new VMs, or the latest agents inside a VM.
    ///
    /// Pinned agents (NAME@VERSION in `pocket config --agents`) stay as they are. In a VM, start
    /// agents that are open again afterwards.
    Update(update::UpdateArgs),
    /// Change the answers of `pocket setup`, or the size of one VM (`--vm`).
    #[command(args_conflicts_with_subcommands = true)]
    Config {
        #[command(subcommand)]
        cmd: Option<ConfigCmd>,
        #[command(flatten)]
        args: setup::ConfigArgs,
    },
    /// Manage stored secrets and where they may be sent.
    Secrets {
        #[command(subcommand)]
        cmd: secrets::SecretsCmd,
    },
    /// Check this host and suggest fixes.
    Doctor,
    /// Write a pocket.toml for the current project.
    Init {
        /// Overwrite an existing pocket.toml.
        #[arg(long, short)]
        force: bool,
    },
    /// Remove the user installation, keeping VM disks and settings by default.
    Uninstall {
        /// Delete all VMs, unapplied work, stored credentials, settings, logs and caches.
        #[arg(long)]
        purge: bool,
        /// Skip confirmation, including the warning about data loss with --purge.
        #[arg(short, long)]
        yes: bool,
    },
    /// Manage the daemon.
    Daemon {
        #[command(subcommand)]
        cmd: DaemonCmd,
    },
}

#[derive(Subcommand)]
enum ConfigCmd {
    /// Show agent config (~/.claude, ~/.codex) changed in a VM and copy it back after
    /// confirmation.
    Pull {
        #[arg(value_name = "VM")]
        pocket: String,
        /// Apply without asking (the diff is still printed).
        #[arg(long, short)]
        yes: bool,
    },
    /// Secret files of this project that its VMs may have. Without a path: list them.
    Include {
        path: Vec<PathBuf>,
        /// Keep these files out again.
        #[arg(long)]
        remove: bool,
    },
}

#[derive(Subcommand)]
enum DaemonCmd {
    /// Start pocketd if it does not run. Every command does this on its own.
    Start,
    /// Stop pocketd. VMs go on running, and the next command finds them again.
    Stop,
    /// Stop pocketd and start it again, as after an update. VMs go on running; connections they
    /// have open at that moment are cut.
    Restart,
    /// Show whether pocketd runs.
    Status,
}

/// Whether one ran.
fn stop_daemon() -> Result<bool> {
    let pid = Client::listener_pid();
    if let Some(mut c) = Client::connect_existing() {
        c.request(Request::DaemonStop)?;
    } else if let Some(pid) = pid {
        // A pocketd of another RPC version; SIGTERM is its clean shutdown too.
        // SAFETY: plain kill(2) on a pid owned by our uid.
        unsafe { libc::kill(pid, libc::SIGTERM) };
    } else if !Client::ending() {
        return Ok(false);
    }
    if !Client::wait_daemon_gone(pid, std::time::Duration::from_secs(10)) {
        let mut e = CliError::daemon("pocketd has not ended after 10 s");
        if Client::ending() {
            e = e.hint("it finishes writing files, as for a large `pocket apply`, and then ends by itself; `pocket daemon status` shows whether it has");
        }
        return Err(e);
    }
    Ok(true)
}

fn parse_size_mib(s: &str) -> Result<u64> {
    pocket_proto::rpc::parse_size_mib(s)
        .ok_or_else(|| CliError::usage(format!("invalid size {s:?}")).hint("use e.g. 4G or 512M"))
}

/// `POCKET[:SESSION]`.
fn split_target(t: &str) -> (String, Option<String>) {
    match t.split_once(':') {
        Some((p, s)) if !s.is_empty() => (p.to_string(), Some(s.to_string())),
        Some((p, _)) => (p.to_string(), None),
        None => (t.to_string(), None),
    }
}

fn repo_root(start: &Path) -> Option<PathBuf> {
    let mut d = start.to_path_buf();
    loop {
        if d.join(".git").exists() {
            return Some(d);
        }
        if !d.pop() {
            return None;
        }
    }
}

fn pockets(c: &mut Client) -> Result<Vec<PocketInfo>> {
    match c.request(Request::List)? {
        Response::Pockets(l) => Ok(l),
        _ => Err(CliError::new("internal", 70, "unexpected reply")),
    }
}

/// The repository around `cwd`. One that covers the whole home is not a project.
fn repo_here(cwd: &Path) -> Option<PathBuf> {
    let home = std::env::var_os("HOME").and_then(|h| Path::new(&h).canonicalize().ok());
    let root = repo_root(cwd)?;
    let root = root.canonicalize().unwrap_or(root);
    home.is_none_or(|h| !h.starts_with(&root)).then_some(root)
}

/// The project folder around the current directory: a folder that has a pocket, a repository,
/// or else the directory itself.
fn project_folder(pockets: &[PocketInfo]) -> Result<PathBuf> {
    let cwd = std::env::current_dir()
        .and_then(|d| d.canonicalize())
        .map_err(|e| CliError::io("current directory", e))?;
    Ok(pockets
        .iter()
        .filter_map(|p| p.repo_path.clone())
        .filter(|p| cwd.starts_with(p))
        .chain(repo_here(&cwd))
        .max_by_key(|p| p.components().count())
        .unwrap_or(cwd))
}

fn absolute(base: &Path, paths: &[PathBuf]) -> Result<Vec<String>> {
    let one = |p: &PathBuf| {
        let full = base.join(p);
        // The parent only: the file may be a link, or gone.
        let full = match (full.parent().map(Path::canonicalize), full.file_name()) {
            (Some(Ok(d)), Some(n)) => d.join(n),
            _ => full,
        };
        let text = full.to_str().map(String::from);
        text.ok_or_else(|| CliError::usage(format!("{}: not a UTF-8 path", p.display())))
    };
    paths.iter().map(one).collect()
}

fn include(c: &mut Client, paths: Vec<PathBuf>, remove: bool, j: bool) -> Result<u8> {
    let cwd = std::env::current_dir()
        .and_then(|d| d.canonicalize())
        .map_err(|e| CliError::io("current directory", e))?;
    let folder = project_folder(&pockets(c)?)?;
    let names = absolute(&cwd, &paths)?;
    let changed = !names.is_empty();
    let (add, gone) = if remove {
        (vec![], names)
    } else {
        (names, vec![])
    };
    let r = c.request(Request::Include {
        folder: folder.clone(),
        add,
        remove: gone,
    })?;
    let Response::Paths(list) = r else {
        return Err(CliError::new("internal", 70, "unexpected reply"));
    };
    if j {
        json(&list);
        return Ok(0);
    }
    if list.is_empty() {
        println!("no secret files of {} go into its VMs", folder.display());
    } else {
        println!("VMs of {} may have:", folder.display());
        for p in list {
            println!("  {p}");
        }
        println!("Anything in a VM can read these files and send them away.");
    }
    if changed {
        println!("New VMs follow this; an existing one after `pocket sync NAME`.");
    }
    Ok(0)
}

/// `.` = the VM of the current folder, or else the newest one with a copy of it. The beginning of a
/// name becomes the whole one, and the user reads which VM that is.
fn resolve_pocket(c: &mut Client, p: &str) -> Result<String> {
    let list = pockets(c)?;
    if p != "." {
        if let [only] = begins_with(&list, p)[..] {
            eprintln!("note: {p} is the VM {}", only.name);
            return Ok(only.name.clone());
        }
        // Whole, or pocketd says what is wrong with it.
        return Ok(p.to_string());
    }
    let root = project_folder(&list)?;
    list.into_iter()
        .filter(|p| p.repo_path.as_deref() == Some(root.as_path()))
        .max_by_key(|p| (p.kind == PocketKind::Folder, p.created_at))
        .map(|p| p.name)
        .ok_or_else(|| {
            CliError::new("not_found", 3, format!("no VM for {}", root.display()))
                .hint("`pocket` makes one; `pocket ls` lists those you have")
        })
}

/// VMs that `p` is only the beginning of; none if there is one it names.
fn begins_with<'a>(list: &'a [PocketInfo], p: &str) -> Vec<&'a PocketInfo> {
    if p.is_empty() || list.iter().any(|v| v.name == p || v.id == p) {
        return vec![];
    }
    list.iter().filter(|v| v.name.starts_with(p)).collect()
}

/// For deleting, where the beginning of a name is not enough.
fn whole_pocket(c: &mut Client, p: &str) -> Result<PocketInfo> {
    let p = match p {
        "." => resolve_pocket(c, p)?,
        _ => p.to_string(),
    };
    let list = pockets(c)?;
    let like: Vec<_> = begins_with(&list, &p)
        .iter()
        .map(|v| v.name.as_str())
        .collect();
    let e = match like[..] {
        [] => CliError::new("not_found", 3, format!("no VM named {p:?}"))
            .hint("`pocket ls` lists VMs"),
        _ => CliError::new(
            "not_found",
            3,
            format!("no VM named {p:?}, only {}", like.join(", ")),
        )
        .hint("type the whole name to remove a VM"),
    };
    let by_name = list.iter().position(|v| v.name == p);
    let i = by_name.or_else(|| list.iter().position(|v| v.id == p));
    i.map(|i| list[i].clone()).ok_or(e)
}

fn json<T: serde::Serialize>(v: &T) {
    println!("{}", serde_json::to_string_pretty(v).unwrap());
}

fn human_bytes(b: u64) -> String {
    let units = ["B", "K", "M", "G", "T"];
    let mut v = b as f64;
    let mut i = 0;
    while v >= 1024.0 && i < units.len() - 1 {
        v /= 1024.0;
        i += 1;
    }
    if i == 0 {
        format!("{b}B")
    } else {
        format!("{v:.1}{}", units[i])
    }
}

fn ago(ms: u64) -> String {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0);
    let s = now.saturating_sub(ms) / 1000;
    match s {
        0..=59 => format!("{s}s ago"),
        60..=3599 => format!("{}m ago", s / 60),
        3600..=86399 => format!("{}h ago", s / 3600),
        _ => format!("{}d ago", s / 86400),
    }
}

fn glyph(state: &str) -> &'static str {
    match state {
        "running" => "●",
        "paused" => "‖",
        "hibernated" => "◌",
        "stopped" => "○",
        "creating" => "…",
        _ => "⚠",
    }
}

/// A `NewPocket` with every option at its default (scripts, bench, dashboard).
fn default_new(name: Option<String>, preset: Option<String>, repo: Option<PathBuf>) -> NewPocket {
    NewPocket {
        kind: Default::default(),
        name,
        preset,
        repo,
        cpus: None,
        memory_mib: None,
        disk_mib: None,
        net_profile: None,
        allow: vec![],
        deny: vec![],
        command: None,
        term: std::env::var("TERM").ok(),
        secrets: None,
        copy_secrets: vec![],
        large: false,
        include: vec![],
        logins: None,
        start_in: None,
        sync_config: true,
        ssh_agent: false,
        auto_forward: true,
        forward: vec![],
        env: vec![],
        git_protected: vec![],
        git_allow_push: vec![],
        setup: None,
        share: vec![],
        idle_pause_ms: None,
        idle_hibernate_ms: None,
        net_mode: None,
        template: None,
        terminfo: std::env::var("TERM")
            .ok()
            .and_then(|t| pocket_proto::rpc::find_terminfo(&t)),
    }
}

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn print_pockets(list: &[PocketInfo]) {
    if list.is_empty() {
        println!("no VMs yet — run `pocket` in a project folder");
        return;
    }
    let folder = |p: &PocketInfo| match &p.repo_path {
        Some(f) => enter::short(f),
        None => "-".into(),
    };
    let width = |min: usize, f: &dyn Fn(&PocketInfo) -> usize| {
        list.iter().map(f).max().unwrap_or(0).clamp(min, 48)
    };
    let (n, w) = (
        width(4, &|p| p.name.chars().count()),
        width(6, &|p| folder(p).chars().count()),
    );
    let images = list.iter().any(|p| p.preset != "base");
    let i = if images {
        width(5, &|p| p.preset.chars().count()) + 2
    } else {
        0
    };
    let head = if images { "IMAGE" } else { "" };
    println!(
        "{:<n$}  {:<12}  {:<w$}  {head:<i$}{:>6}  {:>7}  USED",
        "NAME", "STATE", "FOLDER", "MEM", "DISK"
    );
    for p in list {
        let state = p.state.label();
        let image = if images { p.preset.as_str() } else { "" };
        println!(
            "{:<n$}  {} {state:<10}  {:<w$}  {image:<i$}{:>6}  {:>7}  {}",
            p.name,
            glyph(state),
            folder(p),
            human_bytes((p.memory_mib as u64) << 20),
            human_bytes(p.disk_used_bytes),
            ago(p.last_active_at)
        );
        if let Some(t) = setup::restart_note(p) {
            println!("    {t}");
        }
        if let pocket_proto::rpc::PocketState::Broken { reason } = &p.state {
            println!("    ⚠ {reason}");
        }
        if p.net_mode.as_deref() == Some("full") {
            println!(
                "    ⚠ full network access (--net full): traffic outside the proxy is NOT filtered or logged"
            );
        }
    }
}

fn print_net(e: &NetEntry) {
    let t = e.ts_ms / 1000;
    let (h, m, s) = ((t / 3600) % 24, (t / 60) % 60, t % 60);
    let verdict = match e.verdict {
        Verdict::Allowed => "✓ allowed",
        Verdict::Denied => "✗ BLOCKED",
    };
    let what = match (&e.method, &e.path) {
        (Some(m), Some(p)) => format!("{m} {p}"),
        (Some(m), None) => m.clone(),
        _ => e.kind.clone(),
    };
    let status = e
        .status
        .map(|s| s.to_string())
        .unwrap_or_else(|| "-".into());
    println!(
        "{h:02}:{m:02}:{s:02}Z  {verdict:<10} {:<36} {:<22} {status:>4}  ↑{:<7} ↓{:<7} {}",
        format!("{}:{}", e.host, e.port),
        what.chars().take(22).collect::<String>(),
        human_bytes(e.bytes_up),
        human_bytes(e.bytes_down),
        if e.verdict == Verdict::Denied {
            e.reason.as_str()
        } else {
            ""
        }
    );
}

fn print_checks(checks: &[Check]) -> bool {
    let mut ok = true;
    for c in checks {
        let mark = if !c.ok {
            ok = false;
            "✗"
        } else if c.warn {
            "!"
        } else {
            "✓"
        };
        println!("{mark} {:<14} {}", c.name, c.detail);
        if let Some(f) = &c.fix
            && (!c.ok || c.warn)
        {
            println!("  {:<14} fix: {f}", "");
        }
    }
    ok
}

fn local_checks() -> Vec<Check> {
    let kvm = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/kvm");
    vec![Check {
        name: "kvm".into(),
        ok: kvm.is_ok(),
        warn: false,
        detail: match kvm {
            Ok(_) => "/dev/kvm is read-writable".into(),
            Err(e) => format!("/dev/kvm: {e}"),
        },
        fix: Some(
            "enable virtualization and add yourself to the kvm group: `sudo usermod -aG kvm $USER`"
                .into(),
        ),
    }]
}

fn progress_printer(json: bool) -> impl FnMut(&str) {
    let tty = term::is_tty(2);
    let theme =
        tty.then(|| pocket_tui::theme::Theme::detect(notice::ui_setting("theme").as_deref()));
    let mut last = String::new();
    move |stage: &str| {
        // Also when nobody is watching: what follows may not work.
        if let Some(w) = stage.strip_prefix("warning: ") {
            let clear = if tty { "\r\x1b[2K" } else { "" };
            eprintln!("{clear}pocket: {w}");
            return;
        }
        if json {
            return;
        }
        // Not a stage that passes: something to read.
        if let Some(note) = stage.strip_prefix("note: ") {
            let clear = if tty { "\r\x1b[2K" } else { "" };
            eprintln!("{clear}{note}");
            return;
        }
        if let Some(theme) = theme {
            let stage = stage.replace(['\n', '\t'], " ");
            let line = pocket_tui::progress::line(&stage, term::size().1, theme);
            eprint!("\r\x1b[2K{line}");
        } else {
            let step = stage.split(" · ").next().unwrap_or(stage);
            if step != last {
                last = step.into();
                eprintln!("· {stage}");
            }
        }
        let _ = std::io::stderr().flush();
    }
}

fn end_progress() {
    if term::is_tty(2) {
        eprint!("\r\x1b[2K");
    }
}

fn apply_needs_yes() -> CliError {
    CliError::new("needs_yes", 5, "applying changes requires confirmation")
        .hint("review with `pocket diff`, then pass --yes or apply interactively")
}

fn confirm(question: &str) -> bool {
    if !term::is_tty(0) {
        return false;
    }
    eprint!("{question} [y/N] ");
    let _ = std::io::stderr().flush();
    let mut s = String::new();
    std::io::stdin().read_line(&mut s).is_ok() && matches!(s.trim(), "y" | "Y" | "yes")
}

fn run(cli: Cli) -> Result<u8> {
    let j = cli.json;
    let Some(cmd) = cli.cmd else {
        if !(0..2).all(term::is_tty) {
            return Err(
                CliError::usage("`pocket` opens a VM in a terminal, and this is none")
                    .hint("`pocket run CMD` runs one command; `pocket help` shows the others"),
            );
        }
        let mut c = Client::connect_aloud()?;
        match setup::first_time(&mut c)? {
            setup::First::Cancelled => return Ok(0),
            // Whoever started here to look at the questions is done.
            setup::First::Done if vm::around_home(&vm::cwd()?) => {
                println!("ready — run `pocket` in a project folder");
                return Ok(0);
            }
            _ => return enter::enter(&mut c),
        }
    };
    match cmd {
        Cmd::Help { all, command } => help::help(all, &command),
        Cmd::Uninstall { purge, yes } => uninstall::run(purge, yes, j),
        Cmd::Ui => dashboard::run(),
        Cmd::Web { demo } => web::run(demo, j),
        Cmd::Doctor => {
            let checks = match Client::connect() {
                Ok(mut c) => match c.request(Request::Doctor)? {
                    Response::Doctor(v) => v,
                    _ => vec![],
                },
                Err(e) => {
                    let mut v = local_checks();
                    v.push(Check {
                        name: "daemon".into(),
                        ok: false,
                        warn: false,
                        detail: e.message,
                        fix: e.hint,
                    });
                    v
                }
            };
            if j {
                json(&checks);
                return Ok(if checks.iter().all(|c| c.ok) { 0 } else { 1 });
            }
            let ok = print_checks(&checks);
            println!(
                "{}",
                if ok {
                    "\nall checks passed"
                } else {
                    "\nsome checks failed; see the fixes above"
                }
            );
            Ok(if ok { 0 } else { 1 })
        }
        Cmd::Init { force } => {
            let cwd = std::env::current_dir().map_err(|e| CliError::io("current directory", e))?;
            let root = repo_root(&cwd).unwrap_or(cwd);
            if vm::around_home(&root) {
                return Err(
                    CliError::usage("cannot initialize your home or an enclosing folder")
                        .hint("run pocket init in a project directory"),
                );
            }
            let path = root.join(project::FILE);
            if path.exists() && !force {
                return Err(CliError::new(
                    "already_exists",
                    4,
                    format!("{} exists", path.display()),
                )
                .hint("edit it, or rerun with --force to replace it"));
            }
            let (text, found) = project::detect(&root);
            std::fs::write(&path, &text)
                .map_err(|e| CliError::io(&path.display().to_string(), e))?;
            if j {
                println!("{}", serde_json::json!({ "path": path, "detected": found }));
            } else {
                println!(
                    "wrote {} ({})\nnext: review it, commit it, then `pocket`",
                    path.display(),
                    if found.is_empty() {
                        "no toolchain detected".into()
                    } else {
                        format!("detected {}", found.join(", "))
                    }
                );
            }
            Ok(0)
        }
        Cmd::Daemon { cmd } => match cmd {
            DaemonCmd::Start => {
                let c = Client::connect_aloud()?;
                println!("pocketd {} running", c.daemon_version);
                Ok(0)
            }
            DaemonCmd::Stop => {
                println!(
                    "pocketd {}",
                    if stop_daemon()? {
                        "stopped"
                    } else {
                        "is not running"
                    }
                );
                Ok(0)
            }
            DaemonCmd::Restart => {
                if stop_daemon()? {
                    let c = Client::connect_aloud()?;
                    println!("pocketd {} running", c.daemon_version);
                } else {
                    println!("pocketd is not running; the next command starts it");
                }
                Ok(0)
            }
            DaemonCmd::Status if j => {
                let c = Client::connect_existing();
                json(
                    &serde_json::json!({"running":c.is_some(),"version":c.as_ref().map(|c|&c.daemon_version),"socket":client::socket_path()}),
                );
                Ok(u8::from(c.is_none()))
            }
            DaemonCmd::Status => match Client::connect_existing() {
                Some(c) => {
                    println!(
                        "pocketd {} running ({})",
                        c.daemon_version,
                        client::socket_path().display()
                    );
                    Ok(0)
                }
                None => {
                    if let Some(pid) = Client::listener_pid() {
                        println!(
                            "pocketd running (pid {pid}) but speaks another RPC version; \
                             switch with `pocket daemon restart`"
                        );
                    } else if Client::ending() {
                        println!("pocketd is ending: it finishes writing files");
                    } else {
                        println!("pocketd is not running");
                    }
                    Ok(1)
                }
            },
        },
        cmd => {
            let mut c = Client::connect_aloud()?;
            command(&mut c, cmd, j)
        }
    }
}

fn command(c: &mut Client, cmd: Cmd, j: bool) -> Result<u8> {
    match cmd {
        Cmd::Run(args) => run::run(c, args, j),
        Cmd::New {
            name,
            vm,
            detach,
            no_secrets,
            no_config,
            ssh_agent,
            command,
        } => {
            let here = project_folder(&pockets(c)?)?;
            let folder = (!vm::around_home(&here)).then_some(here);
            let mut req = vm.request(PocketKind::Named, folder, j)?;
            if no_secrets {
                req.secrets = Some(vec![]);
            }
            req.name = name;
            req.sync_config = !no_config;
            req.ssh_agent = ssh_agent;
            req.command = (!command.is_empty()).then_some(command);
            let secrets = req.secrets.is_some();
            vm::with_project(&mut req, secrets, j)?;
            let started = std::time::Instant::now();
            let p = vm::create(c, &req, j)?;
            if j {
                json(&p);
            } else {
                let of = match &p.repo_path {
                    Some(f) => format!("with a copy of {}", enter::short(f)),
                    None => "without files of yours".into(),
                };
                eprintln!(
                    "created {} {of} in {:.1}s",
                    p.name,
                    started.elapsed().as_secs_f64()
                );
            }
            if detach || j || !term::is_tty(0) {
                if !j {
                    eprintln!("open it with: pocket attach {}", p.name);
                }
                return Ok(0);
            }
            open(c, &p.name, Some("shell".into()))
        }
        Cmd::Ls => {
            let Response::Pockets(list) = c.request(Request::List)? else {
                return Err(CliError::new("internal", 70, "unexpected reply"));
            };
            if j {
                json(&list)
            } else {
                print_pockets(&list)
            }
            Ok(0)
        }
        Cmd::Attach { target } => {
            let (p, s) = split_target(&target);
            let p = resolve_pocket(c, &p)?;
            open(c, &p, s)
        }
        Cmd::Sh { pocket } => {
            let p = resolve_pocket(c, &pocket)?;
            let (rows, cols) = term::size();
            let Response::Session { name } = c.request(Request::SessionCreate {
                pocket: p.clone(),
                name: None,
                argv: None,
                rows,
                cols,
                term: std::env::var("TERM").ok(),
                terminfo: std::env::var("TERM")
                    .ok()
                    .and_then(|t| pocket_proto::rpc::find_terminfo(&t)),
                at: vm::cwd().ok(),
            })?
            else {
                return Err(CliError::new("internal", 70, "unexpected reply"));
            };
            open(c, &p, Some(name))
        }
        Cmd::Exec {
            pocket,
            tty,
            root,
            workdir,
            command,
        } => {
            let p = resolve_pocket(c, &pocket)?;
            let mut env = vec![];
            if tty && let Ok(t) = std::env::var("TERM") {
                env.push(("TERM".to_string(), t));
            }
            let Response::ExecStarted {
                exec_id,
                vsock_uds,
                pid,
            } = c.request(Request::Exec {
                pocket: p,
                argv: command,
                env,
                at: workdir.is_none().then(vm::cwd).and_then(|r| r.ok()),
                cwd: workdir,
                tty: tty.then(term::size),
                root,
            })?
            else {
                return Err(CliError::new("internal", 70, "unexpected reply"));
            };
            exec::run(&vsock_uds, pid, exec_id, tty, false)
        }
        Cmd::Sessions { pocket } => {
            let p = resolve_pocket(c, &pocket)?;
            let Response::Sessions(list) = c.request(Request::SessionList {
                pocket: p,
                peek: false,
            })?
            else {
                return Err(CliError::new("internal", 70, "unexpected reply"));
            };
            let now = now_ms();
            let states: Vec<_> = list
                .iter()
                .map(|s| pocket_proto::rpc::session_state(s, now))
                .collect();
            if j {
                let v: Vec<serde_json::Value> = list
                    .iter()
                    .zip(&states)
                    .map(|(s, st)| {
                        let mut v = serde_json::to_value(s).unwrap();
                        v["state"] = serde_json::to_value(st).unwrap();
                        v
                    })
                    .collect();
                json(&v);
            } else {
                println!(
                    "{:<16} {:<18} {:>7} {:>8}  COMMAND",
                    "SESSION", "STATE", "PID", "CLIENTS"
                );
                for (s, st) in list.iter().zip(&states) {
                    use pocket_proto::rpc::SessionState as S;
                    let state = match (st, s.exited) {
                        (_, Some(e)) => format!(
                            "{} exit {}",
                            if e.code() == 0 { "✓" } else { "✗" },
                            e.code()
                        ),
                        (S::Working, _) => "● working".into(),
                        (S::Waiting, _) => "○ waiting for input".into(),
                        _ => "· idle".into(),
                    };
                    println!(
                        "{:<16} {:<18} {:>7} {:>8}  {}",
                        s.name,
                        state,
                        s.pid,
                        s.attached,
                        s.argv.join(" ")
                    );
                }
            }
            Ok(0)
        }
        Cmd::RunIn {
            pocket,
            name,
            command,
        } => {
            let p = resolve_pocket(c, &pocket)?;
            let (rows, cols) = term::size();
            let Response::Session { name } = c.request(Request::SessionCreate {
                pocket: p.clone(),
                name,
                argv: Some(command),
                rows,
                cols,
                term: std::env::var("TERM").ok(),
                terminfo: std::env::var("TERM")
                    .ok()
                    .and_then(|t| pocket_proto::rpc::find_terminfo(&t)),
                at: vm::cwd().ok(),
            })?
            else {
                return Err(CliError::new("internal", 70, "unexpected reply"));
            };
            if j {
                json(&serde_json::json!({ "pocket": p, "session": name }));
            } else {
                println!("started {p}:{name} — attach with `pocket attach {p}:{name}`");
            }
            Ok(0)
        }
        Cmd::Kill { target, signal } => {
            let (p, s) = split_target(&target);
            let s =
                s.ok_or_else(|| CliError::usage("name the session: pocket kill POCKET:SESSION"))?;
            let p = resolve_pocket(c, &p)?;
            let Response::Sessions(list) = c.request(Request::SessionList {
                pocket: p.clone(),
                peek: false,
            })?
            else {
                return Err(CliError::new("internal", 70, "unexpected reply"));
            };
            let exited = list.iter().any(|x| x.name == s && x.exited.is_some());
            c.request(Request::SessionKill {
                pocket: p.clone(),
                session: s.clone(),
                signal: if exited { 0 } else { signal },
            })?;
            if !j {
                println!(
                    "{} {p}:{s}",
                    if exited {
                        "forgot exited session"
                    } else {
                        "signalled"
                    }
                );
            }
            Ok(0)
        }
        Cmd::Stop { pocket } => {
            let p = resolve_pocket(c, &pocket)?;
            let Response::Pocket(info) = c.request(Request::Stop { pocket: p })? else {
                return Err(CliError::new("internal", 70, "unexpected reply"));
            };
            if j {
                json(&info)
            } else {
                println!("stopped {}", info.name)
            }
            Ok(0)
        }
        Cmd::Pause { ref pocket } | Cmd::Resume { ref pocket } | Cmd::Hibernate { ref pocket } => {
            let pocket = resolve_pocket(c, pocket)?;
            let (req, verb) = match cmd {
                Cmd::Pause { .. } => (Request::Pause { pocket }, "paused"),
                Cmd::Resume { .. } => (Request::Resume { pocket }, "resumed"),
                _ => (Request::Hibernate { pocket }, "hibernated"),
            };
            let started = std::time::Instant::now();
            let Response::Pocket(info) = c.request(req)? else {
                return Err(CliError::new("internal", 70, "unexpected reply"));
            };
            if j {
                json(&info)
            } else {
                println!(
                    "{verb} {} in {:.0} ms",
                    info.name,
                    started.elapsed().as_secs_f64() * 1e3
                )
            }
            Ok(0)
        }
        Cmd::Bench {
            runs,
            preset,
            density,
            mem,
            baseline,
            out,
        } => {
            let mem = mem
                .as_deref()
                .map(parse_size_mib)
                .transpose()?
                .map(|m| m as u32);
            let report = bench::run(c, runs, &preset, density, mem, progress_printer(j))?;
            if let Some(o) = &out {
                std::fs::write(o, serde_json::to_string_pretty(&report).unwrap())
                    .map_err(|e| CliError::io(&format!("write {}", o.display()), e))?;
            }
            if j {
                json(&report);
            } else {
                bench::print(&report);
            }
            if let Some(b) = baseline {
                let reg = bench::regressions(&report, &b)?;
                if !reg.is_empty() {
                    for r in &reg {
                        eprintln!("✗ regression: {r}");
                    }
                    return Ok(1);
                }
                eprintln!("✓ no regression > 10% against {}", b.display());
            }
            Ok(0)
        }
        Cmd::Cp { src, dst } => {
            let split = |s: &str| -> Option<(String, String)> {
                // `P:path`; a host path with a colon must be written as ./a:b.
                let (p, path) = s.split_once(':')?;
                (!p.is_empty() && !p.contains('/') && !s.starts_with('.'))
                    .then(|| (p.into(), path.into()))
            };
            let req = match (split(&src), split(&dst)) {
                (Some((p, path)), None) => Request::CopyOut {
                    pocket: resolve_pocket(c, &p)?,
                    src: path,
                    dst: std::path::absolute(&dst).map_err(|e| CliError::io(&dst, e))?,
                },
                (None, Some((p, path))) => Request::CopyIn {
                    pocket: resolve_pocket(c, &p)?,
                    src: std::path::absolute(&src).map_err(|e| CliError::io(&src, e))?,
                    dst: path,
                },
                _ => {
                    return Err(
                        CliError::usage("one side of `pocket cp` names a VM: VM:PATH").hint(
                            "pocket cp ./file mypocket:/work/  or  pocket cp mypocket:/work/out .",
                        ),
                    );
                }
            };
            let Response::Text { text, .. } = c.request(req)? else {
                return Err(CliError::new("internal", 70, "unexpected reply"));
            };
            if j {
                json(&serde_json::json!({ "result": text }));
            } else {
                println!("{text}");
            }
            Ok(0)
        }
        Cmd::Save { pocket, name } => {
            let p = resolve_pocket(c, &pocket)?;
            let Response::Templates(t) = c.request_with(
                Request::Save {
                    pocket: p,
                    name: name.clone(),
                },
                progress_printer(j),
            )?
            else {
                return Err(CliError::new("internal", 70, "unexpected reply"));
            };
            end_progress();
            if j {
                json(&t);
            } else {
                println!(
                    "saved template {name} ({}); start VMs from it with `pocket new --template {name}`",
                    t.first()
                        .map(|t| human_bytes(t.size_bytes))
                        .unwrap_or_default()
                );
            }
            Ok(0)
        }
        Cmd::SshProxy { pocket } => {
            let p = resolve_pocket(c, &pocket)?;
            ssh::proxy(c, &p)
        }
        Cmd::Ssh { pocket, command } => {
            let p = resolve_pocket(c, &pocket)?;
            ssh::ssh(c, &p, &command)
        }
        Cmd::Code {
            pocket,
            editor,
            print,
        } => {
            let p = resolve_pocket(c, &pocket)?;
            ssh::code(c, &p, editor.as_deref(), print)
        }
        Cmd::Templates => {
            let Response::Templates(list) = c.request(Request::Templates)? else {
                return Err(CliError::new("internal", 70, "unexpected reply"));
            };
            let Response::Pool(pool) = c.request(Request::Pool)? else {
                return Err(CliError::new("internal", 70, "unexpected reply"));
            };
            if j {
                json(&serde_json::json!({ "templates": list, "pool": pool }));
                return Ok(0);
            }
            if list.is_empty() {
                println!("no templates yet — the first VM builds one");
            } else {
                let w = list
                    .iter()
                    .map(|t| t.preset.len())
                    .max()
                    .unwrap_or(0)
                    .max(10);
                println!(
                    "{:<22} {:<8} {:<w$} {:>4} {:>7} {:>8}  BUILT",
                    "KEY", "KIND", "IMAGE", "CPUS", "MEM", "SIZE"
                );
                for t in &list {
                    println!(
                        "{:<22} {:<8} {:<w$} {:>4} {:>7} {:>8}  {}",
                        t.name.clone().unwrap_or_else(|| t.key.clone()),
                        t.kind,
                        t.preset,
                        t.vcpus,
                        format!("{}M", t.memory_mib),
                        human_bytes(t.size_bytes),
                        ago(t.built_at)
                    );
                }
            }
            println!(
                "pool: {} ({} of {} ready, {} MiB of {} MiB cap{})",
                if pool.enabled { "on" } else { "off" },
                pool.ready,
                pool.size,
                pool.memory_mib,
                pool.max_total_memory_mib,
                pool.template
                    .as_deref()
                    .map(|t| format!(", template {t}"))
                    .unwrap_or_default()
            );
            Ok(0)
        }
        Cmd::Images => {
            let Response::Images(list) = c.request(Request::Images)? else {
                return Err(CliError::new("internal", 70, "unexpected reply"));
            };
            if j {
                json(&list);
                return Ok(0);
            }
            if list.is_empty() {
                println!("no images built yet — `pocket pull base` or the first VM builds one");
                return Ok(0);
            }
            let w = list
                .iter()
                .map(|i| i.preset.len())
                .max()
                .unwrap_or(0)
                .max(8);
            println!(
                "{:<w$} {:<16} {:>8} {:>9}  STATUS",
                "IMAGE", "VERSION", "SIZE", "BUILT"
            );
            for i in &list {
                let mut status = if i.current {
                    "current".to_string()
                } else if i.used_by.is_empty() {
                    "unused".to_string()
                } else {
                    format!("used by {}", i.used_by.join(", "))
                };
                if i.shared && !i.preset.starts_with("image:") {
                    status.push_str(" · shared cache");
                }
                println!(
                    "{:<w$} {:<16} {:>8} {:>9}  {status}",
                    i.preset,
                    i.version,
                    human_bytes(i.size_bytes),
                    i.built_at.map(ago).unwrap_or_else(|| "?".into())
                );
            }
            let unused: u64 = list
                .iter()
                .filter(|i| !i.current && i.used_by.is_empty())
                .map(|i| i.size_bytes)
                .sum();
            if unused > 0 {
                println!("{} unused — `pocket gc` removes it", human_bytes(unused));
            }
            Ok(0)
        }
        Cmd::Gc { dry_run, force } => {
            let mut gc = |dry_run, only| -> Result<pocket_proto::rpc::GcReport> {
                match c.request(Request::Gc { dry_run, only })? {
                    Response::Gc(r) => Ok(r),
                    _ => Err(CliError::new("internal", 70, "unexpected reply")),
                }
            };
            let plan = gc(true, None)?;
            let nothing = plan.removed.is_empty() && plan.templates.is_empty();
            let r = if dry_run || nothing {
                plan
            } else {
                if !force {
                    for i in &plan.removed {
                        eprintln!(
                            "  {} {} ({}) {}",
                            i.preset,
                            i.version,
                            human_bytes(i.size_bytes),
                            i.path.display()
                        );
                    }
                    let q = format!(
                        "remove these unused image versions ({})? They are downloaded or built again if needed",
                        human_bytes(plan.freed_bytes)
                    );
                    if !confirm(&q) {
                        return Err(CliError::usage("not removing anything")
                            .hint("confirm interactively, or pass --force"));
                    }
                }
                gc(
                    false,
                    Some(plan.removed.iter().map(|i| i.version.clone()).collect()),
                )?
            };
            if j {
                json(&r);
                return Ok(0);
            }
            if r.removed.is_empty() && r.templates.is_empty() {
                println!("nothing to remove");
                return Ok(0);
            }
            let verb = if dry_run { "would remove" } else { "removed" };
            for i in &r.removed {
                println!(
                    "{verb} {} {} ({}) {}",
                    i.preset,
                    i.version,
                    human_bytes(i.size_bytes),
                    i.path.display()
                );
            }
            for t in &r.templates {
                println!("{verb} template {t}");
            }
            println!(
                "{} {}",
                if dry_run { "would free" } else { "freed" },
                human_bytes(r.freed_bytes)
            );
            Ok(0)
        }
        Cmd::Start { pocket } => {
            let p = resolve_pocket(c, &pocket)?;
            let Response::Pocket(info) =
                c.request_with(Request::Start { pocket: p }, progress_printer(j))?
            else {
                return Err(CliError::new("internal", 70, "unexpected reply"));
            };
            end_progress();
            if j {
                json(&info)
            } else {
                println!("started {}", info.name)
            }
            Ok(0)
        }
        Cmd::Rm { pockets, force } => {
            let mut removed = Vec::new();
            for p in pockets {
                let vm = whole_pocket(c, &p)?;
                let p = vm.name;
                if !force {
                    let q = format!(
                        "remove {p}? Its disk, sessions and any work not applied to the host are lost"
                    );
                    if !confirm(&q) {
                        return Err(CliError::new("needs_yes", 5, format!("not removing {p}"))
                            .hint("confirm interactively, or pass --force"));
                    }
                }
                c.request(Request::Remove { pocket: vm.id })?;
                if !j {
                    println!("removed {p}");
                } else {
                    removed.push(p);
                }
            }
            if j {
                json(&serde_json::json!({"removed":removed}));
            }
            Ok(0)
        }
        Cmd::Logs {
            pocket,
            follow,
            lines,
            ..
        } => {
            let p = resolve_pocket(c, &pocket)?;
            let Response::NetLog(list) = c.request(Request::NetLog {
                pocket: p.clone(),
                limit: lines,
            })?
            else {
                return Err(CliError::new("internal", 70, "unexpected reply"));
            };
            if j && !follow {
                json(&list);
                return Ok(0);
            }
            if list.is_empty() && !j {
                eprintln!("{p} has made no connections yet");
            }
            for e in &list {
                if j {
                    println!("{}", serde_json::to_string(e).unwrap());
                } else {
                    print_net(e);
                }
            }
            if follow {
                c.subscribe(vec![Topic::Net])?;
                loop {
                    if let pocket_proto::rpc::Event::Net(e) = c.next_event()?
                        && e.pocket == p
                    {
                        if j {
                            println!("{}", serde_json::to_string(&e).unwrap());
                        } else {
                            print_net(&e);
                        }
                        let _ = std::io::stdout().flush();
                    }
                }
            }
            Ok(0)
        }
        Cmd::Pull { image } => {
            let preset = vm::image(&image);
            let r = c.request_with(Request::Pull { preset }, progress_printer(j));
            end_progress();
            let Response::Image { name, digest } = r? else {
                return Err(CliError::new("internal", 70, "unexpected reply"));
            };
            if j {
                println!("{}", serde_json::json!({"name": name, "digest": digest}));
            } else {
                println!("{name}: {digest}");
            }
            Ok(0)
        }
        Cmd::Diff {
            pocket,
            commits: false,
            uncommitted: _,
            stat,
        } => {
            let p = resolve_pocket(c, &pocket)?;
            review::diff(c, &p, stat, j)
        }
        Cmd::Diff {
            pocket,
            uncommitted,
            stat,
            ..
        } => {
            let p = resolve_pocket(c, &pocket)?;
            let r = c.request_with(
                Request::Diff {
                    pocket: p,
                    uncommitted,
                    stat,
                    color: false,
                },
                progress_printer(j),
            );
            end_progress();
            let Response::Text { text, .. } = r? else {
                return Err(CliError::new("internal", 70, "unexpected reply"));
            };
            if j {
                println!("{}", serde_json::json!({ "diff": text }));
            } else if text.is_empty() {
                println!("no changes");
            } else {
                review::print_diff(&text);
            }
            Ok(0)
        }
        Cmd::Apply {
            pocket,
            undo: true,
            yes,
            ..
        } => {
            let p = resolve_pocket(c, &pocket)?;
            if !yes
                && (j || !term::is_tty(1) || !confirm(&format!("Undo the last apply from {p}?")))
            {
                return Err(apply_needs_yes());
            }
            text_reply(c.request(Request::Undo { pocket: p })?, j)
        }
        Cmd::Apply {
            pocket,
            mine,
            vm,
            both,
            commits,
            yes,
            squash: false,
            merge: false,
            cherry_pick: false,
            ..
        } => {
            let p = resolve_pocket(c, &pocket)?;
            let want = if commits {
                ReviewOf::Commits
            } else {
                ReviewOf::Apply
            };
            review::apply(c, &p, want, review::pick(mine, vm, both), yes, j)
        }
        Cmd::Apply {
            pocket,
            merge,
            cherry_pick,
            onto,
            uncommitted,
            yes,
            message,
            ..
        } => {
            let p = resolve_pocket(c, &pocket)?;
            if !yes && (j || !term::is_tty(1) || !confirm(&format!("Apply commits from {p}?"))) {
                return Err(apply_needs_yes());
            }
            let mode = if merge {
                pocket_proto::rpc::ApplyMode::Merge
            } else if cherry_pick {
                pocket_proto::rpc::ApplyMode::CherryPick
            } else {
                pocket_proto::rpc::ApplyMode::Squash
            };
            text_reply(
                c.request(Request::Apply {
                    pocket: p,
                    mode,
                    onto,
                    uncommitted,
                    message,
                })?,
                j,
            )
        }
        Cmd::Pr {
            pocket,
            title,
            body,
            draft,
            base,
        } => {
            let p = resolve_pocket(c, &pocket)?;
            text_reply(
                c.request(Request::Pr {
                    pocket: p,
                    title,
                    body,
                    draft,
                    base,
                })?,
                j,
            )
        }
        Cmd::Sync {
            pocket,
            mine,
            vm,
            both,
            yes,
            commits: false,
            ..
        } => {
            let p = resolve_pocket(c, &pocket)?;
            let pick = review::pick(mine, vm, both);
            review::apply(c, &p, ReviewOf::Sync, pick, yes, j)
        }
        Cmd::Sync { pocket, rebase, .. } => {
            let p = resolve_pocket(c, &pocket)?;
            text_reply(c.request(Request::Sync { pocket: p, rebase })?, j)
        }
        Cmd::Approvals { pocket } => {
            let pocket = pocket.map(|p| resolve_pocket(c, &p)).transpose()?;
            let Response::Approvals(list) = c.request(Request::Approvals { pocket })? else {
                return Err(CliError::new("internal", 70, "unexpected reply"));
            };
            if j {
                json(&list);
            } else if list.is_empty() {
                println!("nothing is waiting for you");
            } else {
                println!("{:>5}  {:<20} REQUEST", "ID", "VM");
                for a in &list {
                    println!("{:>5}  {:<20} {}", a.id, a.pocket, describe_approval(a));
                }
                println!("\nanswer with `pocket approve ID [--vm|--deny]`");
            }
            Ok(0)
        }
        Cmd::Approve { id, pocket, deny } => {
            let decision = if deny {
                pocket_proto::rpc::Decision::Deny
            } else if pocket {
                pocket_proto::rpc::Decision::Pocket
            } else {
                pocket_proto::rpc::Decision::Once
            };
            c.request(Request::Approve { id, decision })?;
            if !j {
                println!("{} request {id}", if deny { "denied" } else { "approved" });
            }
            Ok(0)
        }
        Cmd::Allow {
            pocket,
            hosts,
            once,
            project,
        } => {
            let p = resolve_pocket(c, &pocket)?;
            c.request(Request::NetAllow {
                pocket: p.clone(),
                hosts: hosts.clone(),
                once,
            })?;
            if project {
                let path = project::allow_in_project(c, &p, &hosts)?;
                if !j {
                    println!("added {} to {}", hosts.join(", "), path.display());
                }
            }
            if j {
                json(
                    &serde_json::json!({"pocket":p,"allowed":hosts,"once":once,"project":project}),
                );
            } else {
                println!(
                    "allowed {} for {p}{}",
                    hosts.join(", "),
                    if once { " (two minutes)" } else { "" }
                );
            }
            Ok(0)
        }
        Cmd::Deny { pocket, hosts } => {
            let p = resolve_pocket(c, &pocket)?;
            let r = c.request(Request::NetDeny {
                pocket: p.clone(),
                hosts: hosts.clone(),
            })?;
            if !j {
                println!("denied {} for {p}", hosts.join(", "));
            }
            if let Response::Text { text, .. } = r {
                eprintln!("note: {text}");
            }
            Ok(0)
        }
        Cmd::Port { pocket, spec } => {
            let p = resolve_pocket(c, &pocket)?;
            let r = match spec {
                Some(s) => {
                    let (g, h) = parse_forward(&s)?;
                    c.request(Request::PortAdd {
                        pocket: p,
                        guest: g,
                        host: s.contains(':').then_some(h),
                    })?
                }
                None => c.request(Request::Ports { pocket: p })?,
            };
            let Response::Ports(list) = r else {
                return Err(CliError::new("internal", 70, "unexpected reply"));
            };
            if j {
                json(&list);
            } else if list.is_empty() {
                println!(
                    "no forwarded ports — programs listening in the VM are forwarded automatically"
                );
            } else {
                println!("{:>6}  {:<22} {:<6} PROCESS", "GUEST", "HOST", "AUTO");
                for f in list {
                    println!(
                        "{:>6}  127.0.0.1:{:<12} {:<6} {}",
                        f.guest,
                        f.host,
                        if f.auto { "yes" } else { "no" },
                        f.process.unwrap_or_default()
                    );
                }
            }
            Ok(0)
        }
        Cmd::Open { pocket, port } => {
            let p = resolve_pocket(c, &pocket)?;
            let Response::Ports(list) = c.request(Request::Ports { pocket: p.clone() })? else {
                return Err(CliError::new("internal", 70, "unexpected reply"));
            };
            let f = match port {
                Some(g) => list.iter().find(|f| f.guest == g),
                None => list.first(),
            }
            .ok_or_else(|| {
                CliError::new(
                    "not_found",
                    3,
                    format!(
                        "no forwarded port{} in {p}",
                        port.map(|x| format!(" {x}")).unwrap_or_default()
                    ),
                )
                .hint(format!(
                    "`pocket port {p}` lists forwards; start a server in the VM first"
                ))
            })?;
            let url = format!("http://127.0.0.1:{}/", f.host);
            open_browser(&url)?;
            if j {
                println!("{}", serde_json::json!({ "url": url }));
            } else {
                println!("opened {url} (guest port {})", f.guest);
            }
            Ok(0)
        }
        Cmd::Login {
            provider,
            name,
            from_codex,
            from_gh,
        } => secrets::login(c, &provider, name, from_codex, from_gh, j),
        Cmd::Secrets { cmd } => secrets::secrets(c, cmd, j),
        Cmd::Config {
            cmd: Some(ConfigCmd::Include { path, remove }),
            ..
        } => include(c, path, remove, j),
        Cmd::Config {
            cmd: Some(ConfigCmd::Pull { pocket, yes }),
            ..
        } => config_pull(c, &pocket, yes, j),
        Cmd::Config { cmd: None, args } => setup::config(c, &args, j),
        Cmd::Setup(args) => setup::setup(c, &args, j).map(|_| 0),
        Cmd::Update(args) => update::update(c, &args, j),
        Cmd::Doctor
        | Cmd::Uninstall { .. }
        | Cmd::Daemon { .. }
        | Cmd::Init { .. }
        | Cmd::Help { .. }
        | Cmd::Ui
        | Cmd::Web { .. } => {
            unreachable!()
        }
    }
}

/// Attaches, and asks about the VM's changes when the session has ended.
fn open(c: &mut Client, pocket: &str, session: Option<String>) -> Result<u8> {
    let end = attach::attach_to(c, pocket, session, false)?;
    enter::leave(c, pocket, &end)?;
    Ok(end.code)
}

/// `GUEST[:HOST]`.
fn parse_forward(s: &str) -> Result<(u16, u16)> {
    let bad = || {
        CliError::usage(format!("invalid port forward {s:?}"))
            .hint("use GUEST or GUEST:HOST, e.g. 5173 or 3000:8080")
    };
    let (g, h) = s.split_once(':').unwrap_or((s, s));
    let g: u16 = g.parse().map_err(|_| bad())?;
    let h: u16 = h.parse().map_err(|_| bad())?;
    if g == 0 || h == 0 {
        return Err(bad());
    }
    Ok((g, h))
}

fn describe_approval(a: &pocket_proto::rpc::ApprovalInfo) -> String {
    match &a.what {
        pocket_proto::rpc::ApprovalWhat::Network { host, port, reason } => format!(
            "network  {}{}  ({reason})",
            host,
            port.map(|p| format!(":{p}")).unwrap_or_default()
        ),
        pocket_proto::rpc::ApprovalWhat::SshSign { key, comment } => {
            format!("ssh sign  key {key} {comment}")
        }
        pocket_proto::rpc::ApprovalWhat::OpenUrl { url } => format!("open {url} in your browser"),
        pocket_proto::rpc::ApprovalWhat::File { path } => {
            format!("copy host file {path} into the VM")
        }
    }
}

fn open_browser(url: &str) -> Result<()> {
    let cmd = std::env::var("POCKET_OPEN_CMD").unwrap_or_else(|_| "xdg-open".into());
    std::process::Command::new(&cmd)
        .arg(url)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .map(|_| ())
        .map_err(|e| CliError::io(&format!("run {cmd}"), e).hint(format!("open {url} yourself")))
}

fn text_reply(r: Response, j: bool) -> Result<u8> {
    let Response::Text { text, url } = r else {
        return Err(CliError::new("internal", 70, "unexpected reply"));
    };
    if j {
        println!("{}", serde_json::json!({ "message": text, "url": url }));
    } else {
        println!("{}", text.trim_end());
    }
    Ok(0)
}

fn config_pull(c: &mut Client, pocket: &str, yes: bool, j: bool) -> Result<u8> {
    let p = resolve_pocket(c, pocket)?;
    let Response::ConfigChanges(changes) = c.request(Request::ConfigPull {
        pocket: p.clone(),
        accept: None,
    })?
    else {
        return Err(CliError::new("internal", 70, "unexpected reply"));
    };
    if j && !yes {
        json(&changes);
        return Ok(0);
    }
    if changes.is_empty() {
        if !j {
            println!("agent config in {p} matches the host");
        }
        return Ok(0);
    }
    if !j {
        println!(
            "Agent config changed in {p}. Config from a VM can run commands on this machine \
             (hooks, MCP servers, status line): review every line.\n"
        );
        for ch in &changes {
            let state = if ch.host.is_none() { "new" } else { "modified" };
            println!("── ~/{} ({state})", printable_text(&ch.path));
            if !ch.risky.is_empty() {
                println!("   ⚠ touches: {}", printable_text(&ch.risky.join(", ")));
            }
            if let Some(b) = &ch.blocked {
                println!("   ✗ skipped: {}", printable_text(b));
                continue;
            }
            print!(
                "{}",
                printable_text(&diff::unified(
                    ch.host.as_deref().unwrap_or(""),
                    &ch.guest,
                    3
                ))
            );
            println!();
        }
    }
    let ok: Vec<_> = changes.iter().filter(|ch| ch.blocked.is_none()).collect();
    if ok.is_empty() {
        return Ok(0);
    }
    if !yes
        && !confirm(&format!(
            "copy {} file(s) to your home directory?",
            ok.len()
        ))
    {
        return Err(CliError::usage("nothing copied")
            .hint("confirm interactively, or pass --yes after reviewing the diff"));
    }
    let Response::ConfigChanges(written) = c.request(Request::ConfigPull {
        pocket: p,
        accept: Some(
            ok.iter()
                .map(|ch| (ch.path.clone(), ch.sha256.clone()))
                .collect(),
        ),
    })?
    else {
        return Err(CliError::new("internal", 70, "unexpected reply"));
    };
    if j {
        json(&written);
    } else {
        for w in written {
            println!("wrote ~/{}", printable_text(&w.path));
        }
    }
    Ok(0)
}

fn json_error(e: &CliError, exit: u8) -> ExitCode {
    eprintln!(
        "{}",
        serde_json::json!({"error":{"code":e.code,"message":e.message,"hint":e.hint,"exit":exit}})
    );
    ExitCode::from(exit)
}

fn main() -> ExitCode {
    term::mute_signal_default(libc::SIGPIPE);
    let cli = match Cli::try_parse() {
        Ok(cli) => cli,
        Err(e) => {
            // Guest arguments after the separator cannot select the host's output format.
            let json = std::env::args_os()
                .skip(1)
                .take_while(|a| a != "--")
                .any(|a| a == "--json");
            if !json || !e.use_stderr() {
                e.exit();
            }
            let error = CliError::usage(e.to_string().trim_end())
                .hint("run `pocket help COMMAND` to see the options");
            return json_error(&error, error.exit);
        }
    };
    let json_errors = cli.json;
    let is_run = matches!(cli.cmd, Some(Cmd::Run(_)));
    if !is_run && !matches!(cli.cmd, Some(Cmd::Exec { .. })) {
        // SAFETY: use normal pipeline termination for non-streaming CLI output.
        unsafe {
            libc::signal(libc::SIGPIPE, libc::SIG_DFL);
        }
    }
    match run(cli) {
        Ok(code) => ExitCode::from(code),
        Err(e) => {
            let exit = if is_run { 125 } else { e.exit };
            if json_errors {
                return json_error(&e, exit);
            }
            eprintln!("{:?}", miette::Report::new(e));
            ExitCode::from(exit)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn run_rejects_unknown_options_but_passes_guest_flags() {
        assert!(Cli::try_parse_from(["pocket", "run", "--bogus", "--", "echo"]).is_err());
        for args in [
            ["pocket", "run", "ls", "-A"],
            ["pocket", "run", "--", "--bogus"],
            ["pocket", "run", "echo", "--json"],
        ] {
            let cli = Cli::try_parse_from(args).unwrap();
            assert!(!cli.json);
        }
    }

    #[test]
    fn sizes_and_targets() {
        assert_eq!(parse_size_mib("4G").unwrap(), 4096);
        assert_eq!(parse_size_mib("512M").unwrap(), 512);
        assert_eq!(parse_size_mib("1.5GiB").unwrap(), 1536);
        assert!(parse_size_mib("lots").is_err() && parse_size_mib("0").is_err());
        assert_eq!(
            split_target("web-1:claude"),
            ("web-1".into(), Some("claude".into()))
        );
        assert_eq!(split_target("web-1"), ("web-1".into(), None));
    }
}
