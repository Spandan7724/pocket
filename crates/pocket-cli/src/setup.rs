//! `pocket setup` and `pocket config`: the form in a terminal, or flags without one.

use clap::Args;
use pocket_proto::rpc::{Check, PocketInfo, Request, Response, Settings, SetupInfo};
use pocket_tui::setup::{Answers, Done, Form};
use pocket_tui::theme::Theme;

use crate::client::Client;
use crate::error::{CliError, Result};
use crate::{end_progress, json, parse_size_mib, progress_printer, secrets, term};

#[derive(Args, Default)]
pub struct SettingsArgs {
    /// Agents in new VMs: mu, claude, codex, opencode, pi (NAME@VERSION for a fixed one).
    #[arg(long, value_delimiter = ',', value_name = "LIST")]
    agents: Option<Vec<String>>,
    /// Agents that use the login they have on this machine; it stays here. `none` for none.
    #[arg(long, value_delimiter = ',', value_name = "LIST")]
    logins: Option<Vec<String>>,
    /// Copy a login that cannot stay outside into new VMs; anything there can read it.
    #[arg(long = "copy-login", value_name = "AGENT/PROVIDER")]
    copy_logins: Vec<String>,
    /// Let agents use GitHub as you, with the login of `gh`.
    #[arg(long, overrides_with = "no_github")]
    github: bool,
    #[arg(long)]
    no_github: bool,
    #[arg(long, value_name = "NAME")]
    git_name: Option<String>,
    #[arg(long, value_name = "EMAIL")]
    git_email: Option<String>,
    /// bash, zsh or fish.
    #[arg(long)]
    shell: Option<String>,
    /// Copy your settings of that shell; lines with keys are left out.
    #[arg(long, overrides_with = "no_shell_settings")]
    shell_settings: bool,
    #[arg(long)]
    no_shell_settings: bool,
    /// Extra toolchains (go, rust, java, ruby) and JS runtimes (bun, deno).
    /// Python, C, C++ and Node.js are included. Use `none` for no extras.
    #[arg(long, value_delimiter = ',', value_name = "LIST")]
    languages: Option<Vec<String>>,
    /// Install Docker, with compose, inside VMs.
    #[arg(long, overrides_with = "no_docker")]
    docker: bool,
    #[arg(long)]
    no_docker: bool,
    /// The most CPUs one VM uses.
    #[arg(long)]
    cpus: Option<u8>,
    /// The most memory one VM uses, e.g. 8G.
    #[arg(long)]
    memory: Option<String>,
    /// The most disk space, e.g. 50G. The disk of an existing VM (--vm) can only grow.
    #[arg(long)]
    disk: Option<String>,
    /// Port of a local model server that VMs may reach, or `off`.
    #[arg(long, value_name = "PORT")]
    model_port: Option<String>,
    /// Answer yes to every question.
    #[arg(long, short)]
    yes: bool,
}

const COPY: &str = "It is copied into every new VM. Anything that runs there can read it, send it \
elsewhere and use it later, and pocket cannot take it back.";

fn list(v: &[String]) -> Vec<String> {
    match v {
        [one] if one == "none" => vec![],
        v => v
            .iter()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect(),
    }
}

impl SettingsArgs {
    fn any(&self) -> bool {
        self.size() || self.besides_size()
    }

    fn besides_size(&self) -> bool {
        self.agents.is_some()
            || self.logins.is_some()
            || !self.copy_logins.is_empty()
            || self.github
            || self.no_github
            || self.git_name.is_some()
            || self.git_email.is_some()
            || self.shell.is_some()
            || self.shell_settings
            || self.no_shell_settings
            || self.languages.is_some()
            || self.docker
            || self.no_docker
            || self.model_port.is_some()
    }

    fn size(&self) -> bool {
        self.cpus.is_some() || self.memory.is_some() || self.disk.is_some()
    }

    fn memory_mib(&self) -> Result<Option<u32>> {
        let Some(m) = &self.memory else {
            return Ok(None);
        };
        let mib = parse_size_mib(m)?;
        u32::try_from(mib)
            .map(Some)
            .map_err(|_| CliError::usage(format!("{m} is too much memory")))
    }

    fn apply(&self, info: &SetupInfo) -> Result<Answers> {
        let mut s: Settings = info.settings.clone();
        if let Some(a) = &self.agents {
            s.agents = list(a);
            // Its login comes along with an agent, as in the form.
            let chosen = |n: &str| s.agents.iter().any(|a| a.split('@').next() == Some(n));
            s.logins = info
                .agents
                .iter()
                .filter(|a| chosen(&a.name))
                .filter(|a| {
                    let before = info.settings.agents.iter();
                    let had = before.clone().any(|x| x.split('@').next() == Some(&a.name));
                    let usable = info
                        .logins
                        .iter()
                        .any(|l| l.agent == a.name && l.problem.is_none());
                    match had {
                        true => info.settings.logins.contains(&a.name),
                        false => usable,
                    }
                })
                .map(|a| a.name.clone())
                .collect();
            s.copy_logins
                .retain(|c| chosen(c.split('/').next().unwrap_or("")));
        }
        if let Some(l) = &self.logins {
            s.logins = list(l);
        }
        for c in &self.copy_logins {
            let Some(l) = info
                .logins
                .iter()
                .find(|l| l.copyable && *c == format!("{}/{}", l.agent, l.provider))
            else {
                let can: Vec<String> = info
                    .logins
                    .iter()
                    .filter(|l| l.copyable)
                    .map(|l| format!("{}/{}", l.agent, l.provider))
                    .collect();
                return Err(
                    CliError::usage(format!("{c:?} is no login that has to be copied")).hint(
                        match can.is_empty() {
                            true => "all logins found here can stay outside VMs".to_string(),
                            false => format!("these are: {}", can.join(", ")),
                        },
                    ),
                );
            };
            if s.copy_logins.contains(c) {
                continue;
            }
            eprintln!(
                "⚠ {c} cannot stay outside: {}. {COPY}",
                l.problem.as_deref().unwrap_or("")
            );
            if !self.yes && !crate::confirm(&format!("copy {c} into VMs?")) {
                return Err(CliError::usage(format!("not copying {c}"))
                    .hint("confirm in a terminal, or add --yes; nothing was changed"));
            }
            s.copy_logins.push(c.clone());
        }
        let text = |v: &String| Some(v.trim().to_string()).filter(|v| !v.is_empty());
        if let Some(v) = &self.git_name {
            s.git_name = text(v);
        }
        if let Some(v) = &self.git_email {
            s.git_email = text(v);
        }
        if let Some(v) = &self.shell {
            s.shell = v.clone();
        }
        s.shell_settings = (s.shell_settings || self.shell_settings) && !self.no_shell_settings;
        if let Some(l) = &self.languages {
            s.languages = list(l);
        }
        s.docker = (s.docker || self.docker) && !self.no_docker;
        s.cpus = self.cpus.unwrap_or(s.cpus);
        s.memory_mib = self.memory_mib()?.unwrap_or(s.memory_mib);
        if let Some(d) = &self.disk {
            s.disk_mib = parse_size_mib(d)?;
        }
        if let Some(p) = &self.model_port {
            s.model_port = match p.as_str() {
                "off" | "none" => None,
                p => Some(p.parse().ok().filter(|p| *p > 0).ok_or_else(|| {
                    CliError::usage(format!("invalid port {p:?}")).hint("a number, or `off`")
                })?),
            };
        }
        let stored = info.stored.iter().any(|p| p == "github");
        Ok(Answers {
            settings: s,
            github: (stored || self.github) && !self.no_github,
            claude_token: false,
        })
    }
}

fn ask(c: &mut Client) -> Result<SetupInfo> {
    match c.request(Request::Setup)? {
        Response::Setup(i) => Ok(*i),
        _ => Err(CliError::new("internal", 70, "unexpected reply")),
    }
}

fn form(info: &SetupInfo, install: bool) -> Result<Option<Answers>> {
    let mut f = Form::new(info.clone(), Theme::detect(None));
    f.install = install;
    match pocket_tui::setup::run(&mut f).map_err(|e| CliError::io("terminal", e))? {
        Done::Save(a) => Ok(Some(*a)),
        Done::Cancel => Ok(None),
    }
}

/// The first `pocket` on a machine begins with setup. False: cancelled.
pub fn first_time(c: &mut Client) -> Result<First> {
    let info = ask(c)?;
    if info.configured {
        return Ok(First::Before);
    }
    Ok(match form(&info, true)? {
        Some(a) => {
            save(c, &info, a, true, false)?;
            First::Done
        }
        None => {
            eprintln!("nothing changed");
            First::Cancelled
        }
    })
}

pub enum First {
    /// Setup was done earlier.
    Before,
    Done,
    Cancelled,
}

/// `None`: cancelled, nothing changed.
pub fn setup(c: &mut Client, args: &SettingsArgs, j: bool) -> Result<Option<()>> {
    let info = ask(c)?;
    let answers = if args.any() || args.yes || j {
        args.apply(&info)?
    } else if term::is_tty(0) && term::is_tty(1) {
        match form(&info, true)? {
            Some(a) => a,
            None => {
                eprintln!("nothing changed");
                return Ok(None);
            }
        }
    } else {
        return Err(CliError::usage("setup asks questions, and this is no terminal")
            .hint("`pocket setup --yes` takes the suggestions; `pocket setup --help` lists a flag for every answer"));
    };
    save(c, &info, answers, true, j)?;
    if !j {
        println!("ready — run `pocket` in a project folder");
    }
    Ok(Some(()))
}

fn size(mib: u64) -> String {
    match mib % 1024 {
        0 => format!("{} GB", mib / 1024),
        _ => format!("{mib} MB"),
    }
}

fn save(c: &mut Client, info: &SetupInfo, a: Answers, build: bool, j: bool) -> Result<()> {
    let new = a.settings.clone();
    c.request(Request::SaveSettings(new.clone()))?;
    if build && !j {
        eprintln!(
            "✓ Saved defaults · {} · {} CPUs · {} RAM · {} disk",
            new.shell,
            new.cpus,
            size(new.memory_mib.into()),
            size(new.disk_mib)
        );
    }
    let stored = info.stored.iter().any(|p| p == "github");
    if a.github && !stored {
        github(c, j)?;
    } else if !a.github && stored {
        let Response::Secrets(all) = c.request(Request::SecretList)? else {
            return Err(CliError::new("internal", 70, "unexpected reply"));
        };
        for s in all.into_iter().filter(|s| s.provider == "github") {
            c.request(Request::SecretRemove { name: s.name })?;
        }
    }
    if a.claude_token {
        eprintln!("Claude Code: run `claude setup-token` in another terminal to get a token.");
        if let Err(e) = secrets::login(c, "claude", None, false, false, j) {
            eprintln!(
                "no token stored: {}. Later: `pocket login claude`",
                e.message
            );
        }
    }
    let old = &info.settings;
    let layer = |s: &Settings| (s.agents.clone(), s.languages.clone(), s.docker);
    let tools = layer(&new) != layer(old);
    if build {
        if !j {
            eprintln!("· Checking virtualization, disk space and host tools");
        }
        host_is_ready(c)?;
    }
    if build || tools {
        if !j {
            eprintln!("  Base     Ubuntu · Git · Python · Node.js · C/C++");
            if !new.agents.is_empty() {
                eprintln!("  Agents   {}", new.agents.join(", "));
            }
            let mut extras = new.languages.clone();
            if new.docker {
                extras.push("Docker + Compose".into());
            }
            if !extras.is_empty() {
                eprintln!("  Tools    {}", extras.join(", "));
            }
        }
        let r = c.request_with(Request::Prepare, progress_printer(j));
        end_progress();
        r.map_err(|e| {
            let retry = "your answers are saved; the next new VM tries again";
            let hint = match &e.hint {
                Some(h) => format!("{h}; {retry}"),
                None => retry.into(),
            };
            e.hint(hint)
        })?;
    }
    Ok(())
}

/// The checks of `pocket doctor` without which no VM can start. Without the others VMs run
/// worse, such as without limits, or there may be enough for this one.
const NEEDED: &[&str] = &[
    "kvm",
    "reflink", // fails only if the data folder cannot be written
    "assets",
    "mkfs.ext4",
    "mkfs.erofs",
    "git",
];

/// Better now than after a long download, or with the first VM.
fn host_is_ready(c: &mut Client) -> Result<()> {
    let Response::Doctor(checks) = c.request(Request::Doctor)? else {
        return Ok(());
    };
    let (never, worse): (Vec<_>, Vec<_>) = checks
        .into_iter()
        .filter(|c| !c.ok && !c.warn)
        .partition(|c| NEEDED.contains(&c.name.as_str()));
    let line = |c: &Check| format!("{}: {}", c.detail, c.fix.as_deref().unwrap_or_default());
    for c in &worse {
        eprintln!("warning: {}", line(c));
    }
    let missing: Vec<String> = never.iter().map(|c| format!("- {}", line(c))).collect();
    if missing.is_empty() {
        return Ok(());
    }
    Err(CliError::new(
        "host_setup",
        7,
        format!("no VM can run on this computer yet\n{}", missing.join("\n")),
    )
    .hint(
        "your answers are saved; `pocket setup --yes` goes on, `pocket doctor` shows every check",
    ))
}

fn github(c: &mut Client, j: bool) -> Result<()> {
    let from_gh = std::process::Command::new("gh")
        .args(["auth", "token"])
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .is_ok_and(|s| s.success());
    if !from_gh && !term::is_tty(0) {
        return Err(CliError::usage("`gh` is not logged in on this machine")
            .hint("run `gh auth login` first, or `pocket login github` and paste a token"));
    }
    secrets::login(c, "github", None, false, from_gh, j).map(drop)
}

#[derive(Args, Default)]
pub struct ConfigArgs {
    #[command(flatten)]
    settings: SettingsArgs,
    /// Change the size of this VM only.
    #[arg(long, value_name = "VM")]
    vm: Option<String>,
    /// With --vm: back to the size all VMs have.
    #[arg(long, requires = "vm")]
    reset: bool,
}

pub fn config(c: &mut Client, args: &ConfigArgs, j: bool) -> Result<u8> {
    if let Some(vm) = &args.vm {
        return one_vm(c, vm, args, j);
    }
    let info = ask(c)?;
    let given = args.settings.any();
    if !given && !(term::is_tty(0) && term::is_tty(1) && !j) {
        show(&info, j);
        return Ok(0);
    }
    if given && !info.configured {
        return Err(CliError::usage("pocket is not set up yet").hint(
            "run `pocket setup` first; it takes the same options, and `--yes` for the suggestions",
        ));
    }
    let answers = match given {
        true => args.settings.apply(&info)?,
        false => match form(&info, false)? {
            Some(a) => a,
            None => {
                eprintln!("nothing changed");
                return Ok(0);
            }
        },
    };
    let (old, new) = (info.settings.clone(), answers.settings.clone());
    save(c, &info, answers, false, j)?;
    let Response::Pockets(all) = c.request(Request::List)? else {
        return Err(CliError::new("internal", 70, "unexpected reply"));
    };
    if j {
        json(&ask(c)?.settings);
        return Ok(0);
    }
    println!("saved");
    let kept: Vec<&PocketInfo> = all.iter().filter(|p| p.kind.is_kept()).collect();
    if kept.is_empty() {
        return Ok(0);
    }
    for p in &kept {
        if let Some(t) = restart_note(p) {
            println!("{t}");
        }
    }
    let mut only_new = vec![];
    if old.agents != new.agents {
        only_new.push("agents");
    }
    if old.languages != new.languages {
        only_new.push("toolchains and runtimes");
    }
    if old.docker != new.docker {
        only_new.push("Docker setting");
    }
    if old.disk_mib != new.disk_mib {
        only_new.push("disk size");
    }
    if old.shell_settings != new.shell_settings {
        only_new.push("shell settings");
    }
    let more = |old: &[String], new: &[String]| new.iter().any(|l| !old.contains(l));
    if (&old.git_name, &old.git_email) != (&new.git_name, &new.git_email)
        || more(&old.logins, &new.logins)
        || more(&old.copy_logins, &new.copy_logins)
    {
        println!("the VMs you have get the new git name and logins at their next full start");
    }
    if !only_new.is_empty() {
        println!(
            "the {} of the VMs you have stay as they are; new VMs get the change",
            only_new.join(" and ")
        );
    }
    if old.copy_logins.iter().any(|l| !new.copy_logins.contains(l)) {
        println!(
            "⚠ VMs made before still hold the login that was copied; remove them with `pocket rm`"
        );
    }
    Ok(0)
}

/// `web: 8 CPUs and zsh after a restart: pocket stop web && pocket start web`
pub fn restart_note(p: &PocketInfo) -> Option<String> {
    if p.after_restart.is_empty() {
        return None;
    }
    let what = p.after_restart.join(" and ");
    Some(match p.state.label() {
        "stopped" => format!("{}: {what} from its next start", p.name),
        _ => format!(
            "{0}: {what} after a restart: pocket stop {0} && pocket start {0}",
            p.name
        ),
    })
}

fn one_vm(c: &mut Client, vm: &str, args: &ConfigArgs, j: bool) -> Result<u8> {
    let s = &args.settings;
    if s.besides_size() || !(s.size() || args.reset) {
        return Err(
            CliError::usage("--vm goes with --cpus, --memory, --disk or --reset")
                .hint("the other settings are for all VMs: leave out --vm"),
        );
    }
    let r = c.request(Request::Resize {
        pocket: vm.into(),
        cpus: s.cpus,
        memory_mib: s.memory_mib()?,
        disk_mib: s.disk.as_deref().map(parse_size_mib).transpose()?,
        reset: args.reset,
    })?;
    let Response::Pocket(p) = r else {
        return Err(CliError::new("internal", 70, "unexpected reply"));
    };
    if j {
        json(&p);
    } else {
        println!(
            "{}",
            restart_note(&p).unwrap_or_else(|| format!("{}: has that size already", p.name))
        );
    }
    Ok(0)
}

fn show(info: &SetupInfo, j: bool) {
    let s = &info.settings;
    if j {
        json(s);
        return;
    }
    let or_none = |v: &[String]| match v.is_empty() {
        true => "none".to_string(),
        false => v.join(", "),
    };
    let git = [s.git_name.clone(), s.git_email.clone()];
    let git: Vec<String> = git.into_iter().flatten().collect();
    if !info.configured {
        println!("not set up yet (`pocket setup`); these are the suggestions for this machine");
    }
    for (k, v) in [
        ("agents", or_none(&s.agents)),
        ("logins", or_none(&s.logins)),
        ("copied logins", or_none(&s.copy_logins)),
        ("git", or_none(&git)),
        (
            "shell",
            match s.shell_settings {
                true => format!("{}, with your settings", s.shell),
                false => s.shell.clone(),
            },
        ),
        ("extra tools", or_none(&s.languages)),
        ("docker", if s.docker { "on" } else { "off" }.into()),
        (
            "size",
            format!(
                "{} CPUs, {} memory, {} disk",
                s.cpus,
                size(s.memory_mib.into()),
                size(s.disk_mib)
            ),
        ),
        (
            "model port",
            s.model_port.map_or("off".into(), |p| p.to_string()),
        ),
    ] {
        println!("{k:<14} {v}");
    }
}
