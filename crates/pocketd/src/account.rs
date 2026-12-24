//! The host user, as the account VMs get (V33).

use std::ffi::CStr;

use pocket_proto::guest::{Account, FALLBACK_USER, valid_home, valid_user_name};

struct Passwd {
    name: String,
    uid: u32,
    gid: u32,
    home: String,
    shell: String,
}

fn passwd() -> Option<Passwd> {
    let p = lookup();
    // Lets a test have its home folder in a temporary one.
    #[cfg(debug_assertions)]
    if let Ok(home) = std::env::var("POCKETD_TEST_HOME") {
        return p.map(|p| Passwd { home, ..p });
    }
    p
}

fn lookup() -> Option<Passwd> {
    // SAFETY: getpwuid_r fills `pw` with pointers into `buf`; both outlive the reads.
    unsafe {
        let uid = libc::getuid();
        let mut pw: libc::passwd = std::mem::zeroed();
        let mut buf = vec![0u8; 64 * 1024];
        let mut out = std::ptr::null_mut();
        let r = libc::getpwuid_r(uid, &mut pw, buf.as_mut_ptr().cast(), buf.len(), &mut out);
        if r != 0 || out.is_null() {
            return None;
        }
        let s = |p: *const libc::c_char| {
            if p.is_null() {
                String::new()
            } else {
                CStr::from_ptr(p).to_string_lossy().into_owned()
            }
        };
        Some(Passwd {
            name: s(pw.pw_name),
            uid,
            gid: pw.pw_gid,
            home: s(pw.pw_dir),
            shell: s(pw.pw_shell),
        })
    }
}

fn from_passwd(p: Passwd) -> Option<Account> {
    if p.uid == 0 {
        // Someone running pocket as root works as root inside, too.
        return None;
    }
    let name = if valid_user_name(&p.name) && p.name != "root" {
        p.name
    } else {
        FALLBACK_USER.to_string()
    };
    let home = p.home.trim_end_matches('/').to_string();
    let shell = p.shell.rsplit('/').next().unwrap_or_default().to_string();
    let a = Account {
        home: if valid_home(&home) {
            home
        } else {
            format!("/home/{name}")
        },
        name,
        uid: p.uid,
        gid: p.gid,
        shell: if valid_user_name(&shell) && !["nologin", "false"].contains(&shell.as_str()) {
            shell
        } else {
            "bash".into()
        },
    };
    a.valid().then_some(a)
}

/// `None` for root, and when the user database has no entry for this uid. The shell is the one
/// chosen in `setup`, else the user's own.
pub fn host() -> Option<Account> {
    let mut a = from_passwd(passwd()?)?;
    if let (Some(shell), _) = crate::config::shell() {
        a.shell = shell;
    }
    Some(a)
}

/// The user's shell on this machine.
pub fn login_shell() -> Option<String> {
    from_passwd(passwd()?).map(|a| a.shell)
}

/// The home folder in the user database, whatever `HOME` says.
pub fn home() -> Option<std::path::PathBuf> {
    passwd().map(|p| p.home.into())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(name: &str, uid: u32, home: &str, shell: &str) -> Option<Account> {
        from_passwd(Passwd {
            name: name.into(),
            uid,
            gid: 100,
            home: home.into(),
            shell: shell.into(),
        })
    }

    #[test]
    fn host_accounts() {
        let a = p("sam", 1000, "/home/sam/", "/usr/bin/fish").unwrap();
        assert_eq!(
            (a.name.as_str(), a.home.as_str(), a.shell.as_str(), a.gid),
            ("sam", "/home/sam", "fish", 100)
        );
        assert!(p("root", 0, "/root", "/bin/bash").is_none());
        // Names from a company directory, homes that cannot exist inside.
        let a = p("CORP\\sam", 7000, "/", "/usr/sbin/nologin").unwrap();
        assert_eq!(
            (a.name.as_str(), a.home.as_str(), a.shell.as_str()),
            ("dev", "/home/dev", "bash")
        );
        assert_eq!(p("sam", 1, "/tmp/sam", "").unwrap().home, "/home/sam");
    }
}
