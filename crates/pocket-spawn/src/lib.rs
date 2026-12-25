//! pocketd raises its own limit of open files. Programs it starts get back the one it was
//! started with: some close every possible file at their start, or use `select`.

use std::ffi::OsStr;
use std::os::unix::process::CommandExt;
use std::process::Command;
use std::sync::OnceLock;

static BEFORE: OnceLock<libc::rlimit> = OnceLock::new();

fn limit() -> Option<libc::rlimit> {
    let mut l = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: `l` is valid for the call.
    (unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut l) } == 0).then_some(l)
}

/// Raises the limit of this process as far as it may.
pub fn raise_open_files() {
    let Some(before) = limit() else { return };
    if before.rlim_cur >= before.rlim_max || BEFORE.set(before).is_err() {
        return;
    }
    let all = libc::rlimit {
        rlim_cur: before.rlim_max,
        ..before
    };
    // SAFETY: a plain system call; if it fails, the limit stays.
    unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &all) };
}

/// How many files this process may have open.
pub fn open_files() -> u64 {
    limit().map_or(1024, |l| l.rlim_cur)
}

/// `Command::new`, with the limit of open files as it was before `raise_open_files`.
pub fn command(program: impl AsRef<OsStr>) -> Command {
    let mut c = Command::new(program);
    if let Some(&before) = BEFORE.get() {
        // SAFETY: only a system call, which is allowed between fork and exec.
        unsafe {
            c.pre_exec(move || {
                libc::setrlimit(libc::RLIMIT_NOFILE, &before);
                Ok(())
            })
        };
    }
    c
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn programs_get_the_limit_from_before() {
        let said = |mut c: Command| {
            let o = c.args(["-c", "ulimit -Sn; ulimit -Hn"]).output().unwrap();
            String::from_utf8(o.stdout).unwrap()
        };
        let mut l = limit().unwrap();
        l.rlim_cur = 200;
        // SAFETY: a plain system call.
        assert_eq!(unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &l) }, 0);
        let usual = said(command("sh"));
        assert!(usual.starts_with("200\n"), "{usual}");
        raise_open_files();
        assert_eq!(open_files(), l.rlim_max);
        assert_eq!(said(command("sh")), usual);
        assert_ne!(said(Command::new("sh")), usual);
    }
}
