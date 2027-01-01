//! `pocket help` (V19): eight commands, and every one with `--all`.

use clap::CommandFactory;

use crate::error::{CliError, Result};

pub const SHORT: &str = "\
Work in a VM that has a copy of your folder.

  pocket              Open this folder's VM; it is made on first use
  pocket setup        Choose agents, logins, shell and size for new VMs
  pocket run CMD      Run one command in a VM that is deleted afterwards
  pocket new NAME     Another VM, with its own copy of this folder
  pocket ls           List your VMs
  pocket apply        Bring a VM's changes into your folder (--undo takes them back)
  pocket rm NAME      Delete a VM
  pocket config       Change what `pocket setup` asked, or the size of one VM

`pocket help COMMAND` explains one, `pocket help --all` lists every command.
";

const GROUPS: &[(&str, &[&str])] = &[
    (
        "Everyday",
        &[
            "setup", "run", "new", "ls", "apply", "rm", "config", "update", "ui", "web", "help",
        ],
    ),
    ("Files", &["diff", "sync", "cp", "pr", "init"]),
    (
        "Inside a VM",
        &[
            "attach", "sh", "exec", "sessions", "run-in", "kill", "ssh", "code",
        ],
    ),
    (
        "Sleep and power",
        &["stop", "start", "pause", "resume", "hibernate"],
    ),
    (
        "Network",
        &[
            "logs",
            "allow",
            "deny",
            "approvals",
            "approve",
            "port",
            "open",
        ],
    ),
    ("Logins and secrets", &["login", "secrets"]),
    (
        "Images and templates",
        &["pull", "images", "templates", "save", "gc"],
    ),
    ("pocket itself", &["doctor", "daemon", "bench", "uninstall"]),
];

fn command(name: &str) -> Option<clap::Command> {
    let mut all = crate::Cli::command();
    all.build();
    all.find_subcommand(name).cloned()
}

fn about(c: &clap::Command) -> String {
    let text = c.get_about().map(|a| a.to_string()).unwrap_or_default();
    let first = text.split(". ").next().unwrap_or_default();
    first.trim_end_matches('.').to_string()
}

pub fn help(all: bool, path: &[String]) -> Result<u8> {
    if let Some((first, rest)) = path.split_first() {
        let mut c = command(first);
        for r in rest {
            c = c.and_then(|c| c.find_subcommand(r).cloned());
        }
        let Some(mut c) = c else {
            return Err(
                CliError::usage(format!("there is no command `{}`", path.join(" ")))
                    .hint("`pocket help --all` lists every command"),
            );
        };
        print!("{}", c.render_long_help());
        return Ok(0);
    }
    if !all {
        print!("{SHORT}");
        return Ok(0);
    }
    println!("pocket\n  Without a command: open this folder's VM; it is made on first use");
    for (title, names) in GROUPS {
        println!("\n{title}");
        for n in *names {
            if let Some(c) = command(n) {
                println!("  {n:<11} {}", about(&c));
            }
        }
    }
    println!(
        "\n`pocket help COMMAND` explains one. `--json` before a command gives output for programs."
    );
    Ok(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_command_is_listed_once_and_eight_are_shown_first() {
        let mut listed: Vec<&str> = GROUPS.iter().flat_map(|g| g.1).copied().collect();
        listed.sort_unstable();
        let mut all: Vec<String> = crate::Cli::command()
            .get_subcommands()
            // For OpenSSH, not for people.
            .filter(|c| c.get_name() != "ssh-proxy")
            .map(|c| c.get_name().to_string())
            .collect();
        all.sort();
        assert_eq!(listed, all);
        for n in &listed {
            let text = about(&command(n).unwrap());
            assert!(!text.is_empty() && text.len() < 85, "{n}: {text}");
        }
        let short: Vec<&str> = SHORT
            .lines()
            .filter(|l| l.starts_with("  pocket"))
            .collect();
        assert_eq!(short.len(), 8);
    }
}
