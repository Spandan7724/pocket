//! `pocket diff` and `pocket apply`: what the VM changed, and which side to keep where both
//! changed the same thing.

use std::io::{BufRead, IsTerminal, Write};

use pocket_proto::rpc::{FileStatus, FolderReview, Pick, Request, Response};

use crate::client::Client;
use crate::error::{CliError, Result};
use crate::term;

fn color() -> bool {
    term::is_tty(1) && std::env::var_os("NO_COLOR").is_none()
}

fn paint(on: bool, code: &str, s: &str) -> String {
    if on {
        format!("\x1b[{code}m{s}\x1b[0m")
    } else {
        s.to_string()
    }
}

fn ask_daemon(c: &mut Client, pocket: &str, diff: bool) -> Result<FolderReview> {
    match c.request(Request::Review {
        pocket: pocket.into(),
        diff,
    })? {
        Response::Review(r) => Ok(r),
        _ => Err(CliError::new("internal", 70, "unexpected reply")),
    }
}

pub fn diff(c: &mut Client, pocket: &str, json: bool) -> Result<u8> {
    let r = ask_daemon(c, pocket, true)?;
    if json {
        println!("{}", serde_json::to_string(&r).unwrap());
        return Ok(0);
    }
    print_diff(r.diff.as_deref().unwrap_or_default());
    if r.changes.is_empty() && r.conflicts.is_empty() {
        println!("no changes");
    }
    notes(&r);
    Ok(0)
}

fn print_diff(text: &str) {
    let on = color();
    for l in text.lines() {
        let code = match l.as_bytes().first() {
            _ if l.starts_with("diff ") || l.starts_with("+++") || l.starts_with("---") => "1",
            Some(b'+') => "32",
            Some(b'-') => "31",
            Some(b'@') => "36",
            _ => "0",
        };
        println!(
            "{}",
            if code == "0" {
                l.into()
            } else {
                paint(on, code, l)
            }
        );
    }
}

/// What the user must not miss, after the list or the diff.
fn notes(r: &FolderReview) {
    let on = color();
    let runs: Vec<_> = r.changes.iter().filter(|c| c.runs.is_some()).collect();
    if !runs.is_empty() {
        println!(
            "\n{}",
            paint(
                on,
                "1;33",
                "Look at these first, they can run by themselves:"
            )
        );
        for c in runs {
            println!("  ! {}  {}", c.path, c.runs.as_deref().unwrap_or_default());
        }
    }
    if !r.held.is_empty() {
        println!("\nNot taken over:");
        for (p, why) in &r.held {
            println!("  - {p}  {why}");
        }
    }
}

fn list(r: &FolderReview) {
    let on = color();
    for c in &r.changes {
        let (mark, code) = match c.status {
            FileStatus::New => ("new     ", "32"),
            FileStatus::Changed => ("changed ", "33"),
            FileStatus::Deleted => ("deleted ", "31"),
        };
        println!("  {} {}", paint(on, code, mark), c.path);
    }
    for c in &r.conflicts {
        println!("  {} {}  {}", paint(on, "1;35", "conflict"), c.path, c.why);
    }
}

fn line() -> Option<String> {
    let mut s = String::new();
    match std::io::stdin().lock().read_line(&mut s) {
        Ok(0) | Err(_) => None,
        Ok(_) => Some(s.trim().to_ascii_lowercase()),
    }
}

fn ask(question: &str) -> Option<String> {
    print!("{question} ");
    let _ = std::io::stdout().flush();
    line()
}

pub fn apply(
    c: &mut Client,
    pocket: &str,
    pick: Option<Pick>,
    yes: bool,
    json: bool,
) -> Result<u8> {
    let r = ask_daemon(c, pocket, false)?;
    let asking = !json && !yes && std::io::stdin().is_terminal() && std::io::stdout().is_terminal();
    if !json {
        if r.changes.is_empty() && r.conflicts.is_empty() {
            println!("nothing to apply: {} is up to date", r.folder.display());
            notes(&r);
            return Ok(0);
        }
        println!("{pocket} → {}", r.folder.display());
        list(&r);
        notes(&r);
        println!();
    }
    let stop = || {
        println!("nothing was written");
        Ok(1)
    };
    let picks = match pick {
        Some(p) => vec![p; r.conflicts.len()],
        None if r.conflicts.is_empty() => vec![],
        None if asking => {
            let mut v = vec![];
            for f in &r.conflicts {
                println!("{}: {}", f.path, f.why);
                let q = if f.both {
                    "  keep [m]ine, take the [v]m's, or [b]oth with markers? (q quits)"
                } else {
                    "  keep [m]ine or take the [v]m's? (q quits)"
                };
                v.push(loop {
                    match ask(q).as_deref() {
                        Some("m" | "mine") => break Pick::Mine,
                        Some("v" | "vm") => break Pick::Vm,
                        Some("b" | "both") if f.both => break Pick::Both,
                        None | Some("q" | "quit") => return stop(),
                        _ => {}
                    }
                });
            }
            v
        }
        None => {
            let files: Vec<&str> = r.conflicts.iter().map(|f| f.path.as_str()).collect();
            return Err(CliError::new(
                "conflict",
                5,
                format!(
                    "you and {pocket} both changed {}; nothing was written",
                    files.join(", ")
                ),
            )
            .hint("run it in a terminal to choose per file, or pass --mine, --vm or --both"));
        }
    };
    if asking {
        let n = r.changes.len() + r.conflicts.len();
        let files = if n == 1 { "file" } else { "files" };
        match ask(&format!("Write {n} {files}? [Y/n]")).as_deref() {
            Some("" | "y" | "yes") => {}
            _ => return stop(),
        }
    }
    let done = c.request(Request::ApplyFiles {
        pocket: pocket.into(),
        token: r.token.clone(),
        picks,
    })?;
    let Response::Text { text, .. } = done else {
        return Err(CliError::new("internal", 70, "unexpected reply"));
    };
    if json {
        println!("{}", serde_json::json!({ "message": text, "review": r }));
    } else {
        println!("{text}");
    }
    Ok(0)
}
