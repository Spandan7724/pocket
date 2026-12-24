//! S2: project files between a host folder and its VM, the same way for a git folder, a plain
//! folder, a git worktree and an empty folder.

use std::collections::BTreeMap;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::process::Command;

use pocket_tests::cli::Env;
use pocket_tests::kvm_or_skip;

#[derive(Debug, Clone, Copy, PartialEq)]
enum Of {
    Git,
    Plain,
    Worktree,
    Empty,
}

const ALL: [Of; 4] = [Of::Git, Of::Plain, Of::Worktree, Of::Empty];

fn git(dir: &Path, args: &[&str]) -> String {
    let o = Command::new("git")
        .args(["-c", "user.name=T", "-c", "user.email=t@example.com", "-C"])
        .arg(dir)
        .args(args)
        .output()
        .unwrap();
    assert!(o.status.success(), "git {args:?}: {o:?}");
    String::from_utf8_lossy(&o.stdout).trim().to_string()
}

fn put(dir: &Path, p: &str, text: &str) {
    let f = dir.join(p);
    std::fs::create_dir_all(f.parent().unwrap()).unwrap();
    std::fs::write(f, text).unwrap();
}

/// A project with committed, edited, new, ignored, secret, odd and executable files.
fn folder(root: &Path, of: Of) -> PathBuf {
    let main = root.join(format!("{of:?} pröject").to_lowercase());
    std::fs::create_dir_all(&main).unwrap();
    if of == Of::Empty {
        return main;
    }
    put(&main, "README.md", "hello\n");
    put(&main, "src/app.js", "1\n2\n3\n4\n5\n6\n7\n8\n");
    put(&main, "crlf.txt", "a\r\nb\r\n");
    put(&main, "gone.txt", "x\n");
    put(&main, ".gitattributes", "*.txt text eol=lf\n");
    put(&main, ".gitignore", "*.log\n");
    let mut dir = main.clone();
    if of != Of::Plain {
        git(&main, &["init", "-q", "-b", "main"]);
        git(&main, &["add", "."]);
        git(&main, &["commit", "-qm", "first"]);
    }
    if of == Of::Worktree {
        dir = root.join("the worktree");
        let d = dir.to_str().unwrap();
        git(&main, &["worktree", "add", "-q", "-b", "side", d]);
    }
    std::fs::remove_file(dir.join("gone.txt")).unwrap();
    put(&dir, "README.md", "hello\nnot committed\n");
    put(&dir, "new file.txt", "new\n");
    put(&dir, "run.sh", "#!/bin/sh\necho ran\n");
    let x = std::fs::Permissions::from_mode(0o755);
    std::fs::set_permissions(dir.join("run.sh"), x).unwrap();
    symlink("README.md", dir.join("link")).unwrap();
    put(&dir, "debug.log", "ignored\n");
    put(&dir, ".env", "KEY=host-secret\n");
    put(&dir, "certs/server.key", "-----BEGIN PRIVATE KEY-----\n");
    dir
}

/// Everything at and below `dir`: kind, permissions, size, times and content.
fn state(dir: &Path) -> BTreeMap<PathBuf, (u32, u64, i64, Vec<u8>)> {
    let mut out = BTreeMap::new();
    let mut todo = vec![dir.to_path_buf()];
    while let Some(p) = todo.pop() {
        let m = std::fs::symlink_metadata(&p).unwrap();
        let data = if m.is_symlink() {
            let t = std::fs::read_link(&p).unwrap();
            t.as_os_str().as_bytes().to_vec()
        } else if m.is_dir() {
            todo.extend(std::fs::read_dir(&p).unwrap().map(|e| e.unwrap().path()));
            vec![]
        } else {
            std::fs::read(&p).unwrap()
        };
        out.insert(p, (m.mode(), m.size(), m.mtime(), data));
    }
    out
}

/// A line of `git status` about a file that stays on the host.
fn secret(l: &&str) -> bool {
    l.contains(".env") || l.contains("certs/")
}

fn new_vm(env: &Env, name: &str, dir: &Path) -> String {
    let d = dir.to_str().unwrap();
    let args = ["new", name, "--preset", "base", "--repo", d, "--detach"];
    let o = env.pocket(&args);
    assert!(o.status.success());
    String::from_utf8_lossy(&o.stderr).into_owned()
}

#[test]
fn a_folder_arrives_as_it_is_and_the_host_is_not_touched() {
    let Some(a) = kvm_or_skip() else { return };
    let env = Env::new("files", a.system.parent().unwrap());
    for of in ALL {
        let dir = folder(&env.root, of);
        let before = state(&env.root.join(dir.file_name().unwrap()));
        let vm = format!("in-{of:?}-{}", std::process::id()).to_lowercase();
        let said = new_vm(&env, &vm, &dir);
        let sh = |script: &str| env.ok(&["exec", &vm, "--", "sh", "-c", script]);
        assert_eq!(sh("pwd").trim_end(), dir.to_str().unwrap(), "{of:?}");
        assert_eq!(sh("ls -A /work"), "");
        assert_eq!(state(&dir), before, "{of:?}: the host folder changed");
        if of == Of::Empty {
            assert_eq!(sh("ls -A"), "");
            env.ok(&["rm", "-f", &vm]);
            continue;
        }
        assert_eq!(sh("cat README.md"), "hello\nnot committed\n");
        assert_eq!(sh("cat 'new file.txt'"), "new\n");
        // Byte for byte, whatever .gitattributes says.
        for f in ["crlf.txt", "src/app.js", ".gitattributes"] {
            let o = Command::new("sha256sum").arg(dir.join(f)).output().unwrap();
            let host = String::from_utf8_lossy(&o.stdout)[..64].to_string();
            assert_eq!(sh(&format!("sha256sum {f}"))[..64], host, "{of:?} {f}");
        }
        assert_eq!(sh("./run.sh; readlink link"), "ran\nREADME.md\n");
        assert_eq!(sh("ls gone.txt debug.log .env certs 2>/dev/null; true"), "");
        assert_eq!(sh("stat -c %U README.md src").trim(), {
            let u = pocket_tests::cli::host_user();
            format!("{u}\n{u}")
        });
        assert!(
            said.contains(".env") && said.contains("certs/server.key"),
            "{of:?}: secrets are not named:\n{said}"
        );
        if of == Of::Plain {
            assert_eq!(sh("ls -d .git 2>/dev/null; true"), "");
        } else {
            assert_eq!(sh("git log --format=%s"), "first\n");
            assert_eq!(
                sh("git branch --show-current").trim(),
                format!("pocket/{vm}")
            );
            let st = sh("git status --porcelain");
            assert!(
                st.contains(" M README.md") && st.contains(" D gone.txt"),
                "{st}"
            );
            let host = git(
                &dir,
                &["-c", "core.quotePath=true", "status", "--porcelain"],
            );
            assert_eq!(
                st.trim(),
                host.lines()
                    .filter(|l| !secret(l))
                    .collect::<Vec<_>>()
                    .join("\n")
                    .trim()
            );
        }
        env.ok(&["rm", "-f", &vm]);
    }
}
