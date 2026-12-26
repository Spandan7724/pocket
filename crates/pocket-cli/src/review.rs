//! `pocket diff` and `pocket apply`: what the VM changed, and which side to keep where both
//! changed the same thing.

use std::io::{BufRead, IsTerminal, Write};

use pocket_proto::rpc::{FileStatus, FolderReview, Pick, Request, Response, ReviewOf};

use pocket_tui::app::Shown;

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

pub fn pick(mine: bool, vm: bool, both: bool) -> Option<Pick> {
    match (mine, vm, both) {
        (true, ..) => Some(Pick::Mine),
        (_, true, _) => Some(Pick::Vm),
        (.., true) => Some(Pick::Both),
        _ => None,
    }
}

pub fn of(c: &mut Client, pocket: &str, want: ReviewOf) -> Result<FolderReview> {
    match c.request(Request::Review {
        pocket: pocket.into(),
        want,
    })? {
        Response::Review(r) => Ok(r),
        _ => Err(CliError::new("internal", 70, "unexpected reply")),
    }
}

pub fn diff(c: &mut Client, pocket: &str, stat: bool, json: bool) -> Result<u8> {
    let r = of(c, pocket, ReviewOf::Diff)?;
    if json {
        println!("{}", serde_json::to_string(&r).unwrap());
        return Ok(0);
    }
    if stat {
        list(&r);
    } else {
        print_diff(r.diff.as_deref().unwrap_or_default());
    }
    if r.changes.is_empty() && r.conflicts.is_empty() {
        println!("no changes");
    }
    if !stat && !r.conflicts.is_empty() {
        println!("\nYou both changed these; `pocket apply {pocket}` asks which to keep:");
        for c in &r.conflicts {
            println!("  {}  {}", c.path, c.why);
        }
    }
    notes(&r);
    Ok(0)
}

/// `text` comes from the daemon, which made it safe to print.
pub fn print_diff(text: &str) {
    for l in text.lines() {
        println!("{}", colored(l));
    }
}

fn colored(l: &str) -> String {
    let code = match l.as_bytes().first() {
        _ if l.starts_with("diff ") || l.starts_with("+++") || l.starts_with("---") => "1",
        Some(b'+') => "32",
        Some(b'-') => "31",
        Some(b'@') => "36",
        _ => return l.into(),
    };
    paint(color(), code, l)
}

/// The lines two sides disagree on: the user's above the VM's.
fn print_lines(text: &str) {
    let on = color();
    let mut code = "0";
    for l in text.lines() {
        let marker = ["<<<<<<< ", "=======", ">>>>>>> "]
            .iter()
            .any(|m| l.starts_with(m));
        if l.starts_with("<<<<<<< ") {
            code = "33";
        } else if l.starts_with("=======") {
            code = "36";
        }
        let l = if marker {
            paint(on, "2", l)
        } else {
            paint(on, code, l)
        };
        println!("    {l}");
    }
}

/// What the user must not miss, after the list or the diff.
fn notes(r: &FolderReview) {
    let on = color();
    if !r.only_committed.is_empty() {
        println!(
            "\n{}",
            paint(
                on,
                "1;33",
                "Only in the commits, not or not like this in your files:"
            )
        );
        for c in &r.only_committed {
            println!("  {} {}", mark(on, c.status), c.path);
        }
    }
    let runs = warnings(r);
    if !runs.is_empty() {
        println!(
            "\n{}",
            paint(
                on,
                "1;33",
                "Look at these first, they can run by themselves:"
            )
        );
        for (path, why) in runs {
            println!("  ! {path}  {why}");
        }
    }
    if !r.held.is_empty() {
        println!("\nNot taken over:");
        for (p, why) in &r.held {
            println!("  - {p}  {why}");
        }
    }
    for n in &r.notes {
        println!("\n{} {n}", paint(on, "1;33", "note:"));
    }
}

/// `(path, why)` of everything that can run by itself, whichever way it would arrive.
fn warnings(r: &FolderReview) -> Vec<(&str, &str)> {
    let files = r.changes.iter().chain(&r.only_committed);
    let files = files.chain(r.conflicts.iter().flat_map(|c| &c.below));
    let files = files.map(|c| (c.path.as_str(), c.runs.as_deref()));
    let asked = r.conflicts.iter();
    let asked = asked.map(|c| (c.path.as_str(), c.runs.as_deref()));
    let mut l: Vec<_> = files
        .chain(asked)
        .filter_map(|(p, w)| Some((p, w?)))
        .collect();
    l.sort_unstable();
    l.dedup();
    l
}

fn mark(on: bool, s: FileStatus) -> String {
    let (mark, code) = match s {
        FileStatus::New => ("new     ", "32"),
        FileStatus::Changed => ("changed ", "33"),
        FileStatus::Deleted => ("deleted ", "31"),
    };
    paint(on, code, mark)
}

fn list(r: &FolderReview) {
    let on = color();
    for (id, subject) in &r.commits {
        println!("  {} {id} {subject}", paint(on, "36", "commit  "));
    }
    for c in &r.changes {
        println!("  {} {}", mark(on, c.status), c.path);
    }
    for c in &r.conflicts {
        println!("  {} {}  {}", paint(on, "1;35", "conflict"), c.path, c.why);
        for b in &c.below {
            println!("           the VM's: {} {}", mark(on, b.status), b.path);
        }
    }
}

/// The changes for the dashboard's question.
pub fn summary(r: &FolderReview) -> Shown {
    let mut out = vec![];
    for c in &r.changes {
        let mark = match c.status {
            FileStatus::New => "new",
            FileStatus::Changed => "changed",
            FileStatus::Deleted => "deleted",
        };
        let runs = c.runs.as_ref().map(|w| format!("  ! {w}"));
        out.push(format!("{mark:<8} {}{}", c.path, runs.unwrap_or_default()));
    }
    for c in &r.conflicts {
        out.push(format!("conflict {}  {}", c.path, c.why));
    }
    // What needs a look comes first: a long list is cut at the end.
    out.sort_by_key(|l| !l.contains("  ! "));
    let held = r.held.iter();
    let mut notes: Vec<String> = held
        .map(|(p, why)| format!("not taken over: {p}  {why}"))
        .collect();
    notes.extend(r.notes.iter().map(|n| format!("note: {n}")));
    Shown {
        lines: out,
        notes,
        token: r.token.clone(),
        conflicts: r.conflicts.len(),
    }
}

fn line() -> Option<String> {
    let mut s = String::new();
    match std::io::stdin().lock().read_line(&mut s) {
        Ok(0) | Err(_) => None,
        Ok(_) => Some(s.trim().to_ascii_lowercase()),
    }
}

pub fn ask(question: &str) -> Option<String> {
    print!("{question} ");
    let _ = std::io::stdout().flush();
    line()
}

const SHOWN: usize = 15;

/// The VM's changes, for someone who is about to decide about them.
pub fn overview(r: &FolderReview, pocket: &str) {
    let n = r.changes.len() + r.conflicts.len();
    println!("\n{pocket} changed {}:", crate::enter::files(n));
    let more = r.changes.len().saturating_sub(SHOWN);
    let mut some = r.clone();
    some.changes.truncate(SHOWN);
    list(&some);
    if more > 0 {
        println!("  … and {more} more");
    }
    notes(r);
    println!();
}

/// A diff, a screen at a time if it is longer than one.
pub fn page(text: &str) {
    let (rows, _) = term::size();
    let long = text.lines().count() + 2 > rows as usize;
    let less = || {
        std::process::Command::new("less")
            .args(["-R", "-F", "-X"])
            .env_remove("LESS")
            .env("LESSSECURE", "1")
            .stdin(std::process::Stdio::piped())
            .spawn()
    };
    if long && let Ok(mut p) = less() {
        // Ctrl-C there stops a search; it must not end pocket and leave the pager behind.
        extern "C" fn nothing(_: libc::c_int) {}
        let f: extern "C" fn(libc::c_int) = nothing;
        // SAFETY: a handler that does nothing.
        let before = unsafe { libc::signal(libc::SIGINT, f as libc::sighandler_t) };
        if let Some(mut i) = p.stdin.take() {
            for l in text.lines() {
                // The user may have seen enough.
                if writeln!(i, "{}", colored(l)).is_err() {
                    break;
                }
            }
        }
        let _ = p.wait();
        // SAFETY: puts back what was there.
        unsafe { libc::signal(libc::SIGINT, before) };
        return;
    }
    print_diff(text);
}

/// Asks about every file both sides changed. `None`: the user does not want to say.
pub fn questions(r: &FolderReview) -> Result<Option<Vec<Pick>>> {
    let mut v = vec![];
    for f in &r.conflicts {
        println!("{}: {}", f.path, f.why);
        if let Some(w) = &f.runs {
            println!("  {}", paint(color(), "1;33", &format!("! {w}")));
        }
        if let Some(l) = &f.lines {
            print_lines(l);
        }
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
                None | Some("q" | "quit") => return Ok(None),
                _ => {}
            }
        });
    }
    Ok(Some(v))
}

/// Writes what `r` showed. Returns what was done, in words.
pub fn write(
    c: &mut Client,
    pocket: &str,
    r: &FolderReview,
    want: ReviewOf,
    picks: Vec<Pick>,
) -> Result<String> {
    let done = c.request(Request::ApplyFiles {
        pocket: pocket.into(),
        token: r.token.clone(),
        want,
        picks,
    })?;
    match done {
        Response::Text { text, .. } => Ok(text),
        _ => Err(CliError::new("internal", 70, "unexpected reply")),
    }
}

pub fn apply(
    c: &mut Client,
    pocket: &str,
    want: ReviewOf,
    pick: Option<Pick>,
    yes: bool,
    json: bool,
) -> Result<u8> {
    let r = of(c, pocket, want)?;
    let asking = !json && !yes && std::io::stdin().is_terminal() && std::io::stdout().is_terminal();
    if !json {
        let none = r.changes.is_empty() && r.conflicts.is_empty() && r.commits.is_empty();
        let folder = r.folder.display();
        match want {
            ReviewOf::Sync if none => println!("nothing to bring in: {pocket} is up to date"),
            _ if none => println!("nothing to apply: {folder} is up to date"),
            ReviewOf::Sync => println!("{folder} → {pocket}"),
            _ => println!("{pocket} → {folder}"),
        }
        list(&r);
        if want == ReviewOf::Commits && r.commits.is_empty() {
            println!("  {pocket} has no new commits");
        }
        if want != ReviewOf::Sync {
            notes(&r);
        }
        if none {
            return Ok(0);
        }
        println!();
    }
    let stop = || {
        println!("nothing was written");
        Ok(1)
    };
    let picks = match pick {
        Some(p) => vec![p; r.conflicts.len()],
        None if r.conflicts.is_empty() => vec![],
        None if asking => match questions(&r)? {
            Some(v) => v,
            None => return stop(),
        },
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
        let to = if want == ReviewOf::Sync {
            pocket
        } else {
            "your folder"
        };
        match ask(&format!("Write {n} {files} to {to}? [Y/n]")).as_deref() {
            Some("" | "y" | "yes") => {}
            _ => return stop(),
        }
    }
    if !asking && !yes && want != ReviewOf::Sync {
        return Err(crate::apply_needs_yes());
    }
    let text = write(c, pocket, &r, want, picks)?;
    if json {
        println!("{}", serde_json::json!({ "message": text, "review": r }));
    } else {
        println!("{text}");
    }
    Ok(0)
}
