//! `pocket exec`: one-shot command over the `ExecIo` stream; stdio streamed, signals
//! forwarded, the guest's exit status becomes ours.

use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::sync::{Arc, Mutex};

use pocket_proto::frame::{recv, send};
use pocket_proto::guest::{ExecIn, ExecOut, MAX_CHUNK, PtySize, StreamOpen};

use crate::error::{CliError, Result};
use crate::notice::{Osc52, clipboard_policy};
use crate::term::{self, RawGuard};
use crate::vsock;

/// From here on signals wait for the thread that sends them to the guest's process, instead of
/// ending pocket. A thread started earlier would still get them.
pub fn hold_signals() -> libc::sigset_t {
    let mut set: libc::sigset_t = unsafe { std::mem::zeroed() };
    // SAFETY: building and applying a local signal mask.
    unsafe {
        libc::sigemptyset(&mut set);
        for s in [
            libc::SIGINT,
            libc::SIGTERM,
            libc::SIGHUP,
            libc::SIGWINCH,
            libc::SIGQUIT,
        ] {
            libc::sigaddset(&mut set, s);
        }
        libc::pthread_sigmask(libc::SIG_BLOCK, &set, std::ptr::null_mut());
    }
    set
}

/// Output on its way to standard output and error. What goes to a terminal must not touch the
/// clipboard unasked; what goes to a file or a program stays as it is.
struct Output {
    /// One for both if they are the same terminal: it reads them as one stream.
    filters: Vec<Osc52>,
    of: [Option<usize>; 2],
    blocked: bool,
}

impl Output {
    fn new() -> Output {
        let terminal = |fd: i32| {
            // SAFETY: an all-zero stat is valid, and the call fills it.
            let mut st: libc::stat = unsafe { std::mem::zeroed() };
            // SAFETY: a valid pointer.
            (term::is_tty(fd) && unsafe { libc::fstat(fd, &mut st) } == 0).then_some(st.st_rdev)
        };
        let (out, err) = (terminal(1), terminal(2));
        let mut filters = vec![];
        let mut filter = || {
            filters.push(Osc52::new(clipboard_policy()));
            filters.len() - 1
        };
        let first = out.map(|_| filter());
        let of = [
            first,
            if err == out {
                first
            } else {
                err.map(|_| filter())
            },
        ];
        Output {
            filters,
            of,
            blocked: false,
        }
    }

    fn pass(&mut self, to: usize, data: Vec<u8>, w: &mut impl Write) {
        let data = match self.of[to] {
            Some(i) => {
                let (data, held) = self.filters[i].feed(&data);
                self.blocked |= !held.is_empty();
                data
            }
            None => data,
        };
        let _ = w.write_all(&data);
        let _ = w.flush();
    }

    fn end(&mut self, out: &mut impl Write, err: &mut impl Write) {
        let (mut ends, of) = (self.filters.iter_mut().map(Osc52::finish), self.of);
        if of[0].is_some() {
            let _ = out.write_all(ends.next().unwrap_or_default());
            let _ = out.flush();
        }
        let _ = err.write_all(ends.next().unwrap_or_default());
        if self.blocked && of[1].is_some() {
            let _ = err.write_all(
                b"\r\x1b[2m\xc2\xb7 the VM wanted to set your clipboard; [ui] clipboard_osc52 \
                  in config.toml does not allow it here\x1b[0m\r\n",
            );
        }
        let _ = err.flush();
    }
}

/// `own`: the VM is there for this command only, so it ends when the terminal closes.
pub fn run(uds: &Path, exec_id: u64, tty: bool, own: bool) -> Result<u8> {
    let stream = vsock::open(uds, &StreamOpen::ExecIo { exec_id })?;
    let w = Arc::new(Mutex::new(
        stream.try_clone().map_err(|e| CliError::io("exec", e))?,
    ));
    let _guard = if tty && term::is_tty(0) {
        Some(RawGuard::enter().map_err(|e| CliError::io("set raw mode", e))?)
    } else {
        None
    };
    let set = hold_signals();
    let w2 = w.clone();
    std::thread::spawn(move || {
        loop {
            let mut sig = 0;
            // SAFETY: sigwait on the mask built above.
            if unsafe { libc::sigwait(&set, &mut sig) } != 0 {
                return;
            }
            let msg = if sig == libc::SIGWINCH {
                let (rows, cols) = term::size();
                ExecIn::Resize(PtySize { rows, cols })
            } else {
                ExecIn::Signal(sig)
            };
            if send(&mut *w2.lock().unwrap(), &msg).is_err() {
                return;
            }
            if own && sig == libc::SIGHUP {
                std::process::exit(128 + libc::SIGHUP);
            }
        }
    });
    let forward_stdin = tty || !term::is_tty(0);
    if forward_stdin {
        let w3 = w.clone();
        std::thread::spawn(move || {
            let mut stdin = std::io::stdin().lock();
            let mut buf = vec![0u8; MAX_CHUNK];
            loop {
                match stdin.read(&mut buf) {
                    Ok(0) | Err(_) => {
                        let _ = send(&mut *w3.lock().unwrap(), &ExecIn::CloseStdin);
                        return;
                    }
                    Ok(n) => {
                        if send(&mut *w3.lock().unwrap(), &ExecIn::Stdin(buf[..n].to_vec()))
                            .is_err()
                        {
                            return;
                        }
                    }
                }
            }
        });
    } else {
        let _ = send(&mut *w.lock().unwrap(), &ExecIn::CloseStdin);
    }
    let mut alt = term::AltTracker::default();
    let mut r: UnixStream = stream;
    // Standard error is not locked: port notices go there meanwhile.
    let (mut out, mut err) = (std::io::stdout().lock(), std::io::stderr());
    let mut output = Output::new();
    let end = loop {
        match recv::<_, ExecOut>(&mut r) {
            Ok(Some(ExecOut::Stdout(d))) => {
                if tty {
                    alt.feed(&d);
                }
                output.pass(0, d, &mut out);
            }
            Ok(Some(ExecOut::Stderr(d))) => {
                output.pass(1, d, &mut err);
            }
            Ok(Some(ExecOut::Exited(st))) => break Ok(st.code().clamp(0, 255) as u8),
            Ok(None) => {
                break Err(CliError::new(
                    "guest",
                    8,
                    "the VM closed the exec stream before the command exited",
                ));
            }
            Err(e) => break Err(CliError::new("guest", 8, format!("exec stream: {e}"))),
        }
    };
    output.end(&mut out, &mut err);
    end
}
