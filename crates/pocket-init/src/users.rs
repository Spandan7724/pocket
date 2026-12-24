//! Guest accounts from `/etc/passwd` and `/etc/group`, and first-boot home setup.

use std::fs;
use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
use std::path::Path;

use pocket_proto::guest::{Account, FALLBACK_USER};

use crate::{log, sys};

/// What the last [`ensure_account`] applied: name and shell, one per line.
const APPLIED: &str = "/etc/pocket/account";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct User {
    pub name: String,
    pub uid: u32,
    pub gid: u32,
    pub home: String,
    pub shell: String,
    pub groups: Vec<u32>,
}

fn parse_passwd(text: &str) -> Vec<User> {
    text.lines()
        .filter_map(|l| {
            let f: Vec<&str> = l.split(':').collect();
            if f.len() < 7 {
                return None;
            }
            Some(User {
                name: f[0].into(),
                uid: f[2].parse().ok()?,
                gid: f[3].parse().ok()?,
                home: f[5].into(),
                shell: f[6].into(),
                groups: vec![],
            })
        })
        .collect()
}

fn supplementary(group_text: &str, name: &str) -> Vec<u32> {
    group_text
        .lines()
        .filter_map(|l| {
            let f: Vec<&str> = l.split(':').collect();
            if f.len() >= 4 && f[3].split(',').any(|m| m == name) {
                f[2].parse().ok()
            } else {
                None
            }
        })
        .collect()
}

pub fn lookup(name: &str) -> Option<User> {
    let mut u = parse_passwd(&fs::read_to_string("/etc/passwd").ok()?)
        .into_iter()
        .find(|u| u.name == name)?;
    u.groups = supplementary(&fs::read_to_string("/etc/group").unwrap_or_default(), name);
    Some(u)
}

fn regular_users() -> Vec<User> {
    parse_passwd(&fs::read_to_string("/etc/passwd").unwrap_or_default())
        .into_iter()
        .filter(|u| (1000..60000).contains(&u.uid) && u.home.starts_with("/home/"))
        .collect()
}

#[derive(Debug, PartialEq, Eq)]
struct Plan {
    /// The account that will be used.
    user: String,
    home: String,
    passwd: Option<String>,
    group: Option<String>,
    shadow: Option<String>,
}

fn with_line(text: &str, line: &str) -> String {
    let mut t = text.to_string();
    if !t.is_empty() && !t.ends_with('\n') {
        t.push('\n');
    }
    t + line + "\n"
}

/// New account files for `a`, `None` where nothing changes. An existing account with the
/// same name and uid is that account; a different one makes us use [`FALLBACK_USER`].
/// `applied` is the shell set last time: a shell the user picked inside stays until the
/// wanted one changes.
fn plan(
    passwd: &str,
    group: &str,
    shadow: Option<&str>,
    a: &Account,
    shell: &str,
    applied: Option<&str>,
) -> Plan {
    let users = parse_passwd(passwd);
    let find = |n: &str| users.iter().find(|u| u.name == n);
    let (name, home) = match find(&a.name) {
        Some(u) if u.uid != a.uid => (FALLBACK_USER, format!("/home/{FALLBACK_USER}")),
        _ => (a.name.as_str(), a.home.clone()),
    };
    if let Some(u) = find(name) {
        let set_home = applied.is_none() && u.uid == a.uid;
        let set_shell = applied != Some(shell);
        let new: Vec<String> = passwd
            .lines()
            .map(|l| {
                let mut f: Vec<&str> = l.split(':').collect();
                if f.len() == 7 && f[0] == name {
                    if set_home {
                        f[5] = &home;
                    }
                    if set_shell {
                        f[6] = shell;
                    }
                }
                f.join(":")
            })
            .collect();
        let new = new.join("\n") + "\n";
        return Plan {
            user: name.into(),
            home: if set_home { home } else { u.home.clone() },
            passwd: (new.trim_end() != passwd.trim_end()).then_some(new),
            group: None,
            shadow: None,
        };
    }
    let line = format!("{name}:x:{}:{}::{home}:{shell}", a.uid, a.gid);
    // Names are looked up by the first entry with a uid, so ours goes before an image's
    // own user with the same one (`node` in the node images).
    let uid = a.uid.to_string();
    let passwd = match passwd
        .lines()
        .position(|l| l.split(':').nth(2) == Some(&uid))
    {
        Some(i) => {
            let mut v: Vec<&str> = passwd.lines().collect();
            v.insert(i, &line);
            v.join("\n") + "\n"
        }
        None => with_line(passwd, &line),
    };
    let gid = a.gid.to_string();
    let groups = || group.lines().map(|l| l.split(':').collect::<Vec<_>>());
    let group = (!groups().any(|f| f.get(2) == Some(&gid.as_str()))).then(|| {
        let gname = if groups().any(|f| f[0] == name) {
            format!("g{gid}")
        } else {
            name.to_string()
        };
        with_line(group, &format!("{gname}:x:{gid}:"))
    });
    let shadow = shadow
        .filter(|s| !s.lines().any(|l| l.split(':').next() == Some(name)))
        .map(|s| with_line(s, &format!("{name}:*:19000:0:99999:7:::")));
    Plan {
        user: name.into(),
        home,
        passwd: Some(passwd),
        group,
        shadow,
    }
}

fn find_shell(name: &str) -> String {
    for n in [name, "bash", "sh"] {
        for d in ["/bin", "/usr/bin", "/usr/local/bin"] {
            let p = format!("{d}/{n}");
            if Path::new(&p).is_file() {
                return p;
            }
        }
    }
    "/bin/sh".into()
}

/// Replaces a file in one step, keeping its owner and mode.
fn replace(path: &str, text: &str, default_mode: u32) -> std::io::Result<()> {
    let tmp = format!("{path}.pocket-tmp");
    let old = fs::metadata(path).ok();
    fs::write(&tmp, text)?;
    let mode = old.as_ref().map_or(default_mode, |m| m.mode() & 0o7777);
    fs::set_permissions(&tmp, fs::Permissions::from_mode(mode))?;
    if let Some(m) = &old {
        sys::lchown(Path::new(&tmp), m.uid(), m.gid())?;
    }
    fs::rename(&tmp, path)
}

/// Makes sure `a` exists with a home and passwordless sudo; returns the name to use.
pub fn ensure_account(a: &Account) -> std::io::Result<String> {
    let read = |p: &str| fs::read_to_string(p).unwrap_or_default();
    let record = read(APPLIED);
    let applied = record
        .split_once('\n')
        .filter(|(n, _)| *n == a.name)
        .map(|(_, s)| s.trim());
    let shell = find_shell(&a.shell);
    let p = plan(
        &read("/etc/passwd"),
        &read("/etc/group"),
        fs::read_to_string("/etc/shadow").ok().as_deref(),
        a,
        &shell,
        applied,
    );
    for (path, text, mode) in [
        ("/etc/group", &p.group, 0o644),
        ("/etc/shadow", &p.shadow, 0o640),
        ("/etc/passwd", &p.passwd, 0o644),
    ] {
        if let Some(t) = text {
            replace(path, t, mode)?;
        }
    }
    let home = Path::new(&p.home);
    if !home.exists() {
        copy_tree(Path::new("/etc/skel"), home, a.uid, a.gid).or_else(|e| match e.kind() {
            std::io::ErrorKind::NotFound => sys::lchown(home, a.uid, a.gid),
            _ => Err(e),
        })?;
        fs::set_permissions(home, fs::Permissions::from_mode(0o750))?;
    }
    if applied != Some(shell.as_str()) {
        fs::create_dir_all("/etc/pocket")?;
        fs::write(APPLIED, format!("{}\n{shell}\n", a.name))?;
    }
    let sudoers = "/etc/sudoers.d/90-pocket-user";
    if Path::new("/etc/sudoers.d").is_dir() && !Path::new(sudoers).exists() {
        replace(
            sudoers,
            &format!("{} ALL=(ALL) NOPASSWD:ALL\n", p.user),
            0o440,
        )?;
    }
    give_work(a.uid, a.gid);
    Ok(p.user)
}

/// An empty root-owned `/work` goes to the account that will use it.
fn give_work(uid: u32, gid: u32) {
    if let Ok(m) = fs::metadata("/work")
        && m.uid() == 0
        && fs::read_dir("/work").is_ok_and(|mut d| d.next().is_none())
        && let Err(e) = sys::lchown(Path::new("/work"), uid, gid)
    {
        log!("chown /work: {e}");
    }
}

fn copy_tree(src: &Path, dst: &Path, uid: u32, gid: u32) -> std::io::Result<()> {
    fs::create_dir_all(dst)?;
    sys::lchown(dst, uid, gid)?;
    for e in fs::read_dir(src)? {
        let e = e?;
        let (s, d) = (e.path(), dst.join(e.file_name()));
        let ft = e.file_type()?;
        if ft.is_dir() {
            copy_tree(&s, &d, uid, gid)?;
        } else if ft.is_symlink() {
            symlink(fs::read_link(&s)?, &d)?;
        } else {
            fs::copy(&s, &d)?;
        }
        sys::lchown(&d, uid, gid)?;
    }
    Ok(())
}

/// Homes of the image's own users that are missing (disks from before v2 keep `/home`
/// apart from the image) are created from `/etc/skel`.
pub fn first_boot_setup() {
    let users = regular_users();
    for u in &users {
        let home = Path::new(&u.home);
        if home.exists() {
            continue;
        }
        match copy_tree(Path::new("/etc/skel"), home, u.uid, u.gid) {
            Ok(()) => {
                let _ = fs::set_permissions(home, fs::Permissions::from_mode(0o750));
            }
            Err(e) => log!("home for {}: {e}", u.name),
        }
    }
    if let Some(u) = users.first() {
        give_work(u.uid, u.gid);
    }
    // Login shells reset PATH, so expose the system helpers through /usr/local/bin.
    let helper = "/run/pocket/system/bin/pocket-guest";
    if Path::new(helper).exists() && Path::new("/usr/local/bin").is_dir() {
        for name in crate::guestsock::SHIMS {
            let link = Path::new("/usr/local/bin").join(name);
            if fs::symlink_metadata(&link).is_err() {
                let _ = symlink(helper, &link);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sam(uid: u32) -> Account {
        Account {
            name: "sam".into(),
            uid,
            gid: uid,
            home: "/home/sam".into(),
            shell: "fish".into(),
        }
    }

    #[test]
    fn a_new_account_is_added() {
        let p = plan(
            "root:x:0:0:root:/root:/bin/sh",
            "root:x:0:\n",
            Some("root:*:1::::::\n"),
            &sam(1000),
            "/bin/fish",
            None,
        );
        assert_eq!(p.user, "sam");
        assert_eq!(
            p.passwd.unwrap(),
            "root:x:0:0:root:/root:/bin/sh\nsam:x:1000:1000::/home/sam:/bin/fish\n"
        );
        assert_eq!(p.group.unwrap(), "root:x:0:\nsam:x:1000:\n");
        assert!(p.shadow.unwrap().contains("\nsam:*:"));
    }

    #[test]
    fn a_uid_the_image_uses_resolves_to_the_new_name() {
        let img = "root:x:0:0::/root:/bin/sh\nnode:x:1000:1000::/home/node:/bin/bash\n";
        let p = plan(img, "node:x:1000:\n", None, &sam(1000), "/bin/bash", None);
        let users = parse_passwd(&p.passwd.unwrap());
        assert_eq!(users.iter().find(|u| u.uid == 1000).unwrap().name, "sam");
        assert_eq!(users.len(), 3);
        assert_eq!((p.group, p.shadow), (None, None));
    }

    #[test]
    fn a_taken_name_falls_back() {
        let img = "root:x:0:0::/root:/bin/sh\nsam:x:5:60::/var/games:/usr/sbin/nologin\n";
        let p = plan(img, "", None, &sam(1000), "/bin/bash", None);
        assert_eq!((p.user.as_str(), p.home.as_str()), ("dev", "/home/dev"));
        let text = p.passwd.unwrap();
        assert!(text.contains("sam:x:5:60::/var/games:/usr/sbin/nologin\n"));
        assert!(text.contains("dev:x:1000:1000::/home/dev:/bin/bash\n"));
        let again = plan(&text, "", None, &sam(1000), "/bin/bash", Some("/bin/bash"));
        assert_eq!((again.user.as_str(), again.passwd), ("dev", None));
    }

    #[test]
    fn a_shell_chosen_inside_stays_until_the_wanted_one_changes() {
        let img = "sam:x:1000:1000::/home/sam:/bin/zsh\n";
        let same = plan(img, "", None, &sam(1000), "/bin/fish", Some("/bin/fish"));
        assert_eq!(same.passwd, None);
        let new = plan(img, "", None, &sam(1000), "/bin/bash", Some("/bin/fish"));
        assert_eq!(
            new.passwd.unwrap(),
            "sam:x:1000:1000::/home/sam:/bin/bash\n"
        );
    }

    #[test]
    fn passwd_and_groups() {
        let p = "root:x:0:0:root:/root:/bin/bash\nbad line\ndev:x:1000:1000::/home/dev:/bin/bash\n";
        let users = parse_passwd(p);
        assert_eq!(users.len(), 2);
        assert_eq!(
            (
                users[1].uid,
                users[1].home.as_str(),
                users[1].shell.as_str()
            ),
            (1000, "/home/dev", "/bin/bash")
        );
        let g = "sudo:x:27:dev,other\nadm:x:4:\ndocker:x:999:dev\nweird\n";
        assert_eq!(supplementary(g, "dev"), [27, 999]);
        assert!(supplementary(g, "nobody").is_empty());
    }
}
