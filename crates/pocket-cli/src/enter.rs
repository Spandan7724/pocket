//! `pocket` in a folder: into its VM, and out again (docs/v2/ARCHITECTURE.md §6).

use std::path::Path;

use pocket_proto::rpc::{
    Entered, FolderReview, Pick, PocketInfo, PocketKind, PocketState, Request, Response, ReviewOf,
};

use crate::attach::{self, Left};
use crate::client::Client;
use crate::error::{CliError, Result};
use crate::{default_new, end_progress, pockets, progress_printer, review, term, vm};

/// `~/code/web` for a path below the home folder.
pub fn short(p: &Path) -> String {
    let home = std::env::var_os("HOME").filter(|h| !h.is_empty());
    match home.and_then(|h| p.strip_prefix(h).ok().map(Path::to_path_buf)) {
        Some(r) if r.as_os_str().is_empty() => "~".into(),
        Some(r) => format!("~/{}", r.display()),
        None => p.display().to_string(),
    }
}

pub fn files(n: usize) -> String {
    format!("{n} {}", if n == 1 { "file" } else { "files" })
}

/// `a`, `a and b`, `a, b and c`.
fn names(l: &[String]) -> String {
    match l {
        [] => String::new(),
        [a] => a.clone(),
        [first @ .., last] => format!("{} and {last}", first.join(", ")),
    }
}

fn are(l: &[String]) -> &'static str {
    if l.len() == 1 { "is" } else { "are" }
}

pub fn enter(c: &mut Client) -> Result<u8> {
    let cwd = vm::cwd()?;
    let all = pockets(c)?;
    let own: Vec<PocketInfo> = all
        .into_iter()
        .filter(|p| p.kind == PocketKind::Folder)
        .collect();
    let folder = crate::project_folder(&own)?;
    let mut known = own.iter().any(|p| p.repo_path.as_ref() == Some(&folder));
    if known && folder != cwd && !folder.join(".git").exists() {
        eprintln!("· this folder is part of {}", short(&folder));
    }
    let started = std::time::Instant::now();
    let e = loop {
        let new = if known {
            None
        } else {
            let mut req = default_new(None, None, Some(folder.clone()));
            req.kind = PocketKind::Folder;
            vm::with_project(&mut req, false, false)?;
            Some(Box::new(req))
        };
        match ask(c, &folder, &cwd, new) {
            // Removed a moment ago.
            Err(e) if known && e.code == "not_found" => known = false,
            r => break r?,
        }
    };
    let name = e.pocket.name.clone();
    if e.created {
        eprintln!(
            "· {name}: a VM with a copy of {}, made in {:.1}s",
            short(&folder),
            started.elapsed().as_secs_f64()
        );
        eprintln!("· leave with `exit`; pocket then asks what to do with your changes");
    } else {
        if e.back && !e.running.is_empty() {
            let (l, are) = (names(&e.running), are(&e.running));
            eprintln!("· back in the session you left open; {l} {are} still at work");
        } else if e.back {
            eprintln!("· back in the session you left open");
        }
        if let Err(e) = bring_in(c, &name, &e.running) {
            eprintln!("· your edits here were not brought in: {}", e.message);
        }
        if e.running.is_empty() {
            let r = c.request_with(
                Request::ProjectTools {
                    pocket: name.clone(),
                    at: Some(cwd),
                },
                progress_printer(false),
            );
            end_progress();
            if let Err(e) = r {
                eprintln!("· the project's tools were not checked: {}", e.message);
            }
        }
    }
    let end = attach::attach_to(c, &name, Some(e.session), true)?;
    leave(c, &name, &end)?;
    Ok(end.code)
}

fn ask(
    c: &mut Client,
    folder: &Path,
    at: &Path,
    new: Option<Box<pocket_proto::rpc::NewPocket>>,
) -> Result<Entered> {
    let (rows, cols) = term::size();
    let term = std::env::var("TERM").ok();
    let terminfo = term.as_deref().and_then(pocket_proto::rpc::find_terminfo);
    let r = vm::asking(
        c,
        false,
        |yes| Request::Enter {
            folder: folder.into(),
            at: at.into(),
            rows,
            cols,
            term: term.clone(),
            terminfo: terminfo.clone(),
            new: new.clone().map(|mut n| {
                n.large |= yes;
                n
            }),
        },
        || progress_printer(false),
    );
    match r? {
        Response::Entered(e) => Ok(*e),
        _ => Err(CliError::new("internal", 70, "unexpected reply")),
    }
}

/// Edits made in the folder since the last visit (V17). Not under a program at work.
fn bring_in(c: &mut Client, name: &str, running: &[String]) -> Result<()> {
    let r = review::of(c, name, ReviewOf::Sync)?;
    let n = r.changes.len() + r.conflicts.len();
    if n == 0 {
        return Ok(());
    }
    if !running.is_empty() {
        eprintln!(
            "· {} changed in your folder; {} {} at work here, so bring them in when it suits: `pocket sync`",
            files(n),
            names(running),
            are(running),
        );
        return Ok(());
    }
    let Some(picks) = review::questions(&r)? else {
        eprintln!("· nothing brought in; `pocket sync` asks again");
        return Ok(());
    };
    let taken = r.conflicts.iter().zip(&picks);
    let taken = taken.filter(|(_, p)| **p != Pick::Vm).map(|(c, _)| &c.path);
    let all: Vec<&str> = r
        .changes
        .iter()
        .map(|c| &c.path)
        .chain(taken)
        .map(|p| &**p)
        .collect();
    review::write(c, name, &r, ReviewOf::Sync, picks.clone())?;
    if all.is_empty() {
        return Ok(());
    }
    let more = if all.len() > 3 { ", …" } else { "" };
    eprintln!(
        "· brought in {} you changed since: {}{more}",
        files(all.len()),
        all[..all.len().min(3)].join(", ")
    );
    Ok(())
}

/// After a session: what happens to the VM's changes. Keeping them is always an answer.
pub fn leave(c: &mut Client, name: &str, end: &Left) -> Result<()> {
    if !end.exited {
        return Ok(());
    }
    let all = pockets(c)?;
    let Some(p) = all.into_iter().find(|p| p.name == name) else {
        return Ok(());
    };
    if p.repo_path.is_none() || p.kind == PocketKind::Legacy {
        return Ok(());
    }
    // A hangup, or an error below: perhaps somebody stopped the VM. Asking it would start it.
    let stopped = || {
        let is = attach::ended_as(name) == Some(PocketState::Stopped);
        if is {
            eprintln!("[{name} was stopped · its files are kept, `pocket` here starts it again]");
        }
        is
    };
    if end.code == 128 + libc::SIGHUP as u8 && stopped() {
        return Ok(());
    }
    if let Err(e) = questions(c, &p) {
        if e.code != "invalid_state" && stopped() {
            return Ok(());
        }
        eprintln!("· {}", e.message);
        if let Some(h) = e.hint {
            eprintln!("  {h}");
        }
    }
    Ok(())
}

fn changed(r: &FolderReview) -> usize {
    r.changes.len() + r.conflicts.len()
}

fn questions(c: &mut Client, p: &PocketInfo) -> Result<()> {
    let name = &p.name;
    let mut r = review::of(c, name, ReviewOf::Apply)?;
    if changed(&r) == 0 {
        return Ok(());
    }
    let Response::Busy {
        programs,
        terminals,
    } = c.request(Request::Busy {
        pocket: name.clone(),
    })?
    else {
        return Err(CliError::new("internal", 70, "unexpected reply"));
    };
    if terminals > 0 || !programs.is_empty() {
        let who = if programs.is_empty() {
            "another terminal is open".to_string()
        } else {
            format!("{} {} still at work", names(&programs), are(&programs))
        };
        eprintln!(
            "· {who} in {name}; its changes ({}) wait there: `pocket apply {name}`",
            files(changed(&r))
        );
        return Ok(());
    }
    review::overview(&r, name);
    loop {
        let q = "[a]pply to your folder, [v]iew, [k]eep in the VM (Enter), [d]iscard?";
        match review::ask(q).as_deref() {
            Some("a" | "apply") => {
                let Some(picks) = review::questions(&r)? else {
                    continue;
                };
                match review::write(c, name, &r, ReviewOf::Apply, picks) {
                    Ok(text) => {
                        println!("{text}");
                        return Ok(());
                    }
                    // Somebody edits the folder at this very moment.
                    Err(e) if e.code == "invalid_state" => {
                        println!("{}", e.message);
                        r = review::of(c, name, ReviewOf::Apply)?;
                        if changed(&r) == 0 {
                            return Ok(());
                        }
                        review::overview(&r, name);
                    }
                    Err(e) => return Err(e),
                }
            }
            Some("v" | "view") => {
                let d = review::of(c, name, ReviewOf::Diff)?;
                review::page(d.diff.as_deref().unwrap_or_default());
            }
            Some("d" | "discard") => {
                if discard(c, name)? {
                    return Ok(());
                }
            }
            Some("" | "k" | "keep") | None => {
                println!("kept in {name}; `pocket apply {name}` brings them over");
                return Ok(());
            }
            Some(_) => {}
        }
    }
}

fn discard(c: &mut Client, name: &str) -> Result<bool> {
    let r = c.request_with(
        Request::Review {
            pocket: name.into(),
            want: ReviewOf::Discard,
        },
        |_| {},
    );
    end_progress();
    let Response::Review(r) = r? else {
        return Err(CliError::new("internal", 70, "unexpected reply"));
    };
    for n in &r.notes {
        println!("note: {n}");
    }
    let q = format!(
        "Take back {} in {name}? Installed programs stay. [y/N]",
        files(r.changes.len())
    );
    if !matches!(review::ask(&q).as_deref(), Some("y" | "yes")) {
        return Ok(false);
    }
    println!("{}", review::write(c, name, &r, ReviewOf::Discard, vec![])?);
    Ok(true)
}
