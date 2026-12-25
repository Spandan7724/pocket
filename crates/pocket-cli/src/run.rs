//! `pocket run CMD`: a VM with a copy of the current folder, for one command (V1, V33).

use clap::Args;
use pocket_proto::rpc::{Event, PocketKind, Request, Response, Topic};

use crate::client::Client;
use crate::error::{CliError, Result};
use crate::{exec, project_folder, term, vm};

/// What went wrong was pocket's doing, not the command's.
const FAILED: u8 = 125;

#[derive(Args)]
pub struct RunArgs {
    /// Keep the VM afterwards.
    #[arg(long)]
    keep: bool,
    /// Give it your agents' logins and settings, as `pocket` does. They stay outside.
    #[arg(long)]
    logins: bool,
    #[command(flatten)]
    vm: vm::VmArgs,
    /// The command. A single argument runs in a shell: `pocket run "npm ci && npm test"`.
    #[arg(required = true, trailing_var_arg = true, allow_hyphen_values = true)]
    command: Vec<String>,
}

/// `PATH` as in a login shell; what an image's profile prints is not the command's output.
const PROFILE: &str = "[ -r /etc/profile ] && . /etc/profile >/dev/null 2>&1 </dev/null; ";

fn argv(command: Vec<String>) -> Vec<String> {
    let script = match command.as_slice() {
        [_] => {
            "if command -v bash >/dev/null 2>&1; then exec bash -c \"$1\"; else exec sh -c \"$1\"; fi"
        }
        _ => "exec \"$@\"",
    };
    let mut v = vec![
        "/bin/sh".into(),
        "-c".into(),
        format!("{PROFILE}{script}"),
        "sh".into(),
    ];
    v.extend(command);
    v
}

pub fn run(c: &mut Client, a: RunArgs, json: bool) -> Result<u8> {
    inner(c, a, json).map_err(|e| CliError { exit: FAILED, ..e })
}

fn inner(c: &mut Client, a: RunArgs, json: bool) -> Result<u8> {
    // The output is the command's alone, unless somebody is watching.
    let quiet = json || !term::is_tty(2);
    let kind = if a.keep {
        PocketKind::Named
    } else {
        PocketKind::Run
    };
    let folder = project_folder(&[])?;
    let mut req = a.vm.request(kind, Some(folder), quiet)?;
    let named = req.secrets.is_some();
    vm::with_project(&mut req, true, quiet)?;
    req.command = None;
    req.logins = Some(a.logins && !named);
    req.sync_config &= a.logins;
    let p = vm::create(c, &req, quiet)?;
    let tty = (0..3).all(term::is_tty);
    if !quiet {
        ports(p.name.clone());
    }
    let mut env = vec![];
    if tty && let Ok(t) = std::env::var("TERM") {
        env.push(("TERM".to_string(), t));
    }
    let Response::ExecStarted { exec_id, vsock_uds } = c.request(Request::Exec {
        pocket: p.name.clone(),
        argv: argv(a.command),
        env,
        cwd: None,
        at: req.start_in.clone(),
        tty: tty.then(term::size),
        root: false,
    })?
    else {
        return Err(CliError::new("internal", 70, "unexpected reply"));
    };
    let code = exec::run(&vsock_uds, exec_id, tty, true);
    if a.keep {
        let n = &p.name;
        eprintln!("kept as {n}: `pocket attach {n}` opens it, `pocket rm {n}` deletes it");
    } else {
        // pocketd does the same when this process ends; this way it is gone before.
        let _ = c.request(Request::Remove {
            pocket: p.name.clone(),
        });
    }
    code
}

/// Says where servers in the VM can be reached. Not across a full-screen program.
fn ports(name: String) {
    std::thread::spawn(move || -> Result<()> {
        let mut c = Client::connect()?;
        c.subscribe(vec![Topic::Notices])?;
        loop {
            if let Event::Port {
                pocket,
                port,
                open: true,
            } = c.next_event()?
                && pocket == name
                && !term::GUEST_ALT.load(std::sync::atomic::Ordering::SeqCst)
            {
                eprint!(
                    "\r\x1b[2m· port {} of the VM: http://127.0.0.1:{}\x1b[0m\r\n",
                    port.guest, port.host
                );
            }
        }
    });
}

#[cfg(test)]
mod tests {
    #[test]
    fn one_argument_is_a_line_for_a_shell_and_several_are_passed_as_they_are() {
        let one = super::argv(vec!["a && b".into()]);
        assert!(one[2].ends_with("fi") && one[2].contains("bash -c \"$1\""));
        assert_eq!(one[4..], ["a && b"]);
        let two = super::argv(vec!["echo".into(), "$x;".into()]);
        assert!(two[2].ends_with("exec \"$@\""));
        assert_eq!(two[4..], ["echo", "$x;"]);
    }
}
