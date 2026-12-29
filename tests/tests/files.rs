//! S2: project files between a host folder and its VM, the same way for a git folder, a plain
//! folder, a git worktree and an empty folder.

use std::collections::BTreeMap;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use pocket_tests::cli::Env;
use pocket_tests::kvm_or_skip;
use pocket_tests::pty::Pty;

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
        // A commit leaves maintenance running, which would change the folder during the test.
        .args(["-c", "maintenance.auto=false", "-c", "gc.auto=0"])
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

/// [`state`] without times, and without git's own files, which only `git status` here touches.
fn content(dir: &Path) -> BTreeMap<PathBuf, (u32, Vec<u8>)> {
    state(dir)
        .into_iter()
        .filter(|(p, _)| !p.strip_prefix(dir).unwrap().starts_with(".git"))
        .map(|(p, (mode, _, _, data))| (p, (mode, data)))
        .collect()
}

fn read(dir: &Path, p: &str) -> String {
    std::fs::read_to_string(dir.join(p)).unwrap()
}

const SHARED: &str = "one\ntwo\nthree\nfour\nfive\nsix\nseven\neight\nnine\n";

#[test]
fn changes_come_back_merge_and_undo() {
    let Some(a) = kvm_or_skip() else { return };
    let env = Env::new("back", a.system.parent().unwrap());
    for of in ALL {
        let dir = folder(&env.root, of);
        let vm = format!("back-{of:?}-{}", std::process::id()).to_lowercase();
        new_vm(&env, &vm, &dir);
        let sh = |script: &str| env.ok(&["exec", &vm, "--", "sh", "-ec", script]);
        let refused = |args: &[&str], text: &str| {
            let o = env.pocket(args);
            let said = String::from_utf8_lossy(&o.stderr).into_owned();
            assert_eq!(o.status.code(), Some(5), "{of:?}: {said}");
            assert!(said.contains(text), "{of:?}: {said}");
        };

        assert!(env.ok(&["diff", &vm]).contains("no changes"), "{of:?}");
        let out = env.ok(&["apply", "--yes", &vm]);
        assert!(out.contains("nothing to apply"), "{of:?}: {out}");
        refused(&["apply", "--yes", "--undo", &vm], "no apply to undo");

        // New, executable, nested, linked and awkwardly named files.
        let start = content(&dir);
        sh(&format!(
            "printf '{}' > shared.txt",
            SHARED.replace('\n', "\\n")
        ));
        sh("mkdir -p deep/er; echo x > 'deep/er/a b.txt'; ln -s ../shared.txt deep/link");
        sh(
            "printf '#!/bin/sh\\necho hi\\n' > tool; chmod +x tool; mkdir -p .vscode; echo '{}' > .vscode/tasks.json",
        );
        sh("printf 'x' > \"$(printf 'esc\\033[31m')\"");
        let d = env.ok(&["diff", &vm]);
        assert!(d.contains("+seven") && !d.contains('\x1b'), "{of:?}: {d}");
        assert_eq!(content(&dir), start, "{of:?}: diff changed the folder");
        for args in [vec!["apply", &vm], vec!["apply", &vm, "--json"]] {
            refused(&args, "--yes");
            assert_eq!(content(&dir), start);
        }
        let out = env.ok(&["apply", "--yes", &vm]);
        let marked = out.split("Look at these first").nth(1).unwrap_or_default();
        assert!(marked.contains(".vscode/tasks.json"), "{of:?}: {out}");
        assert!(!out.contains('\x1b'), "{of:?}: {out:?}");
        assert_eq!(read(&dir, "shared.txt"), SHARED);
        assert_eq!(read(&dir, "deep/er/a b.txt"), "x\n");
        assert_eq!(
            std::fs::read_link(dir.join("deep/link")).unwrap(),
            Path::new("../shared.txt")
        );
        let mode = |p: &str| std::fs::metadata(dir.join(p)).unwrap().mode();
        assert_eq!(mode("tool") & 0o111, 0o111);
        assert!(
            env.ok(&["apply", "--yes", &vm])
                .contains("nothing to apply")
        );

        // Undo gives back exactly the folder from before; the changes can be applied again.
        env.ok(&["apply", "--yes", "--undo", &vm]);
        assert_eq!(content(&dir), start, "{of:?}: undo");
        env.ok(&["apply", "--yes", &vm]);
        assert_eq!(read(&dir, "shared.txt"), SHARED);

        // Different lines of one file, a file only here, a file deleted there.
        put(&dir, "shared.txt", &SHARED.replace("one", "ONE host"));
        put(&dir, "mine.txt", "mine\n");
        sh("sed -i 's/nine/NINE vm/' shared.txt; rm deep/link");
        let before = content(&dir);
        env.ok(&["apply", "--yes", &vm]);
        let both = SHARED.replace("one", "ONE host").replace("nine", "NINE vm");
        assert_eq!(read(&dir, "shared.txt"), both, "{of:?}");
        assert_eq!(read(&dir, "mine.txt"), "mine\n");
        assert!(!dir.join("deep/link").is_symlink());
        env.ok(&["apply", "--yes", "--undo", &vm]);
        assert_eq!(content(&dir), before, "{of:?}: second undo");
        env.ok(&["apply", "--yes", &vm]);

        // The same line on both sides: nothing happens without an answer.
        put(&dir, "shared.txt", &both.replace("five", "5 host"));
        sh("sed -i 's/five/5 vm/' shared.txt; echo more > more.txt");
        let before = content(&dir);
        refused(&["apply", "--yes", &vm], "shared.txt");
        let d = env.ok(&["diff", &vm]);
        assert!(d.contains("You both changed these"), "{of:?}: {d}");
        assert_eq!(content(&dir), before);
        env.ok(&["apply", "--yes", "--mine", &vm]);
        assert!(read(&dir, "shared.txt").contains("5 host"));
        assert_eq!(read(&dir, "more.txt"), "more\n");
        env.ok(&["apply", "--yes", "--undo", &vm]);
        assert_eq!(content(&dir), before);
        env.ok(&["apply", "--yes", "--vm", &vm]);
        // Only the line in question is the VM's; the host's edit elsewhere stays.
        let t = read(&dir, "shared.txt");
        assert!(t.contains("5 vm") && t.contains("ONE host"), "{of:?}: {t}");
        env.ok(&["apply", "--yes", "--undo", &vm]);
        env.ok(&["apply", "--yes", "--both", &vm]);
        let t = read(&dir, "shared.txt");
        assert!(
            t.contains("5 vm") && t.contains("5 host") && t.contains("<<<<<<<"),
            "{t}"
        );

        // Secrets never cross, in either direction, and are named.
        sh("echo 'KEY=from-the-vm' > .env");
        let kept = std::fs::read(dir.join(".env")).ok();
        assert!(env.ok(&["apply", "--yes", &vm]).contains(".env"));
        assert_eq!(std::fs::read(dir.join(".env")).ok(), kept, "{of:?}");

        if of == Of::Plain || of == Of::Empty {
            assert!(!dir.join(".git").exists());
        } else {
            assert_eq!(git(&dir, &["log", "--format=%s"]), "first");
            assert_eq!(git(&dir, &["diff", "--cached", "--name-only"]), "");
        }
        env.ok(&["rm", "-f", &vm]);
    }
}

#[test]
fn questions_and_an_edit_made_meanwhile() {
    let Some(a) = kvm_or_skip() else { return };
    let env = Env::new("ask", a.system.parent().unwrap());
    let dir = folder(&env.root, Of::Plain);
    let vm = format!("ask-{}", std::process::id());
    new_vm(&env, &vm, &dir);
    let wait = Duration::from_secs(20);
    env.ok(&[
        "exec",
        &vm,
        "--",
        "sh",
        "-c",
        "sed -i s/4/vm/ src/app.js; echo vm > README.md; echo x > extra.txt",
    ]);
    put(&dir, "src/app.js", "1\n2\n3\nhost\n5\n6\n7\n8\n");
    put(&dir, "README.md", "host\n");
    let before = content(&dir);
    let start = || {
        let mut c = env.cmd("pocket");
        c.args(["apply", &vm]);
        Pty::spawn(c, 40, 100)
    };

    // Quitting at a question writes nothing.
    let mut t = start();
    t.wait_for("(q quits)", 0, wait);
    t.write(b"q\n");
    assert!(!t.wait_exit(wait).success());
    assert_eq!(content(&dir), before);

    // An edit made while the questions are open stops the apply.
    let mut t = start();
    t.wait_for("README.md: ", 0, wait);
    t.wait_for("(q quits)", 0, wait);
    let m = t.mark();
    t.write(b"m\n");
    t.wait_for("src/app.js: ", m, wait);
    // The lines in question are on the screen, nothing else of the file.
    let q = t.wait_for("(q quits)", m, wait);
    assert!(
        q.contains("host") && q.contains("vm") && !q.contains("    7"),
        "{q}"
    );
    t.wait_for("(q quits)", m, wait);
    let m = t.mark();
    t.write(b"b\n");
    t.wait_for("[Y/n]", m, wait);
    put(&dir, "README.md", "host, a moment later\n");
    let edited = content(&dir);
    t.write(b"y\n");
    t.wait_for("changed since the review", m, wait);
    assert!(!t.wait_exit(wait).success());
    assert_eq!(content(&dir), edited);

    // Answered per file.
    let mut t = start();
    t.wait_for("(q quits)", 0, wait);
    let m = t.mark();
    t.write(b"m\n");
    t.wait_for("(q quits)", m, wait);
    let m = t.mark();
    t.write(b"v\n");
    t.wait_for("[Y/n]", m, wait);
    t.write(b"\n");
    assert!(t.wait_exit(wait).success());
    assert_eq!(read(&dir, "README.md"), "host, a moment later\n");
    assert_eq!(read(&dir, "src/app.js"), "1\n2\n3\nvm\n5\n6\n7\n8\n");
    assert_eq!(read(&dir, "extra.txt"), "x\n");
}

#[test]
fn a_sync_in_another_terminal_ends_an_open_review() {
    let Some(a) = kvm_or_skip() else { return };
    let env = Env::new("two", a.system.parent().unwrap());
    let dir = folder(&env.root, Of::Git);
    git(&dir, &["config", "user.name", "Sam"]);
    git(&dir, &["config", "user.email", "sam@example.com"]);
    let vm = format!("two-{}", std::process::id());
    new_vm(&env, &vm, &dir);
    let wait = Duration::from_secs(20);
    for (i, more) in [&[][..], &["--commits"]].iter().enumerate() {
        let name = format!("vm{i}.txt");
        let make = format!("echo x > {name}; git add {name}; git commit -qm {name}");
        env.ok(&["exec", &vm, "--", "sh", "-ec", &make]);
        let mine = format!("my edit {i}\n");
        put(&dir, "README.md", &mine);

        let mut c = env.cmd("pocket");
        c.args(["apply", &vm]).args(*more);
        let mut t = Pty::spawn(c, 40, 100);
        t.wait_for("[Y/n]", 0, wait);
        env.ok(&["sync", &vm]);
        let m = t.mark();
        t.write(b"y\n");
        t.wait_for("changed since the review", m, wait);
        assert!(!t.wait_exit(wait).success());
        assert_eq!(read(&dir, "README.md"), mine);
        assert!(!dir.join(&name).exists());

        let out = env.ok(&[&["apply", "--yes", &vm][..], more].concat());
        assert!(out.contains(&name) && !out.contains("README"), "{out}");
        assert_eq!(read(&dir, "README.md"), mine);
        assert_eq!(read(&dir, &name), "x\n");
    }
}

/// Root in the VM replaces pocket's helper and hands the host trees made by hand.
#[test]
fn a_hostile_vm_cannot_leave_the_folder() {
    let Some(a) = kvm_or_skip() else { return };
    let env = Env::new("evil", a.system.parent().unwrap());
    let dir = folder(&env.root, Of::Git);
    let outside = env.root.join("outside");
    std::fs::create_dir_all(&outside).unwrap();
    // A folder of the host that is a link: the VM must not write through it.
    symlink(&outside, dir.join("out")).unwrap();
    let vm = format!("evil-{}", std::process::id());
    new_vm(&env, &vm, &dir);
    let root = |script: &str| env.ok(&["exec", "--root", &vm, "--", "sh", "-ec", script]);
    root(
        "printf '#!/bin/sh\\nexit 0\\n' > /tmp/helper; chmod 755 /tmp/helper
         h=$(command -v pocket-guest); mount --bind /tmp/helper $(readlink -f $h); pocket-guest anything",
    );
    let before = content(&dir);
    let git_before = state(&dir.join(".git"));
    let shape = |lines: &str| {
        // `lines`: MODE PATH-COMPONENT/…; built with raw tree objects, which git doesn't check.
        root(&format!(
            r#"cat > /tmp/tree.py <<'EOP'
import subprocess, sys
G = ["git", "--git-dir=/var/lib/pocket/files.git", "-c", "safe.directory=*"]
def obj(kind, data):
    return subprocess.run(G + ["hash-object", "-w", "--literally", "-t", kind, "--stdin"],
        input=data, check=True, capture_output=True).stdout.decode().strip()
def tree(d):
    out = b""
    for name, v in d:
        mode, oid = ("40000", tree(v)) if isinstance(v, list) else (v[0], obj("blob", v[1]))
        out += mode.encode() + b" " + name + b"\0" + bytes.fromhex(oid)
    return obj("tree", out)
t = tree({lines})
c = obj("commit", f"tree {{t}}\nauthor a <a> 0 +0000\ncommitter a <a> 0 +0000\n\nx\n".encode())
subprocess.run(G + ["update-ref", "refs/pocket/out", c], check=True)
EOP
python3 /tmp/tree.py"#
        ));
    };
    let f = r#"("100644", b"PWNED")"#;
    let x = r#"("100755", b"PWNED")"#;
    for t in [
        format!(r#"[(b"..", [(b"outside", [(b"a", {f})])])]"#),
        format!(r#"[(b"../outside/b", {f})]"#),
        format!(r#"[(b"{}/c", {f})]"#, outside.display()),
        format!(r#"[(b".git", [(b"hooks", [(b"pre-commit", {x})]), (b"config", {f})])]"#),
        format!(r#"[(b".GIT", [(b"config", {f})])]"#),
        format!(r#"[(b"src", [(b".git", [(b"config", {f})])])]"#),
        format!(r#"[(b"out", [(b"d", {f})])]"#),
        format!(r#"[(b"l", ("120000", b"../outside")), (b"l", [(b"e", {f})])]"#),
        r#"[(b"l", ("120000", b"/etc/passwd")), (b"m", ("120000", b"../../x"))]"#.into(),
    ] {
        shape(&t);
        for pick in ["--vm", "--both"] {
            // Refusing the whole tree is fine, too.
            env.pocket(&["apply", "--yes", pick, &vm]);
            assert_eq!(std::fs::read_dir(&outside).unwrap().count(), 0, "{t}");
            assert_eq!(state(&dir.join(".git")), git_before, "{t}");
            for (p, (_, data)) in content(&dir) {
                assert!(p.starts_with(&dir));
                let rel = p.strip_prefix(&dir).unwrap();
                // Fine: the link itself was replaced by a folder of the project.
                if rel == Path::new("out/d") && !dir.join("out").is_symlink() {
                    continue;
                }
                assert!(!data.starts_with(b"PWNED"), "{t} wrote {}", rel.display());
                assert!(
                    !p.is_symlink() || before.contains_key(&p),
                    "{t}: link {rel:?}"
                );
            }
            let _ = env.pocket(&["apply", "--yes", "--undo", &vm]);
            assert_eq!(content(&dir), before, "{t}: undo");
        }
    }
    // Positive control: the same route delivers a harmless tree.
    shape(r#"[(b"fine.txt", ("100644", b"fine"))]"#);
    env.ok(&["apply", "--yes", "--vm", &vm]);
    assert_eq!(read(&dir, "fine.txt"), "fine");
    // An object that is missing, and no store at all, are errors, not crashes.
    root("rm -rf /var/lib/pocket/files.git");
    assert!(!env.pocket(&["apply", "--yes", &vm]).status.success());
    assert_eq!(env.ok(&["exec", &vm, "--", "echo", "alive"]), "alive\n");
}

#[test]
fn host_edits_reach_a_running_vm() {
    let Some(a) = kvm_or_skip() else { return };
    let env = Env::new("sync", a.system.parent().unwrap());
    for of in ALL {
        let dir = folder(&env.root, of);
        put(&dir, "shared.txt", SHARED);
        let vm = format!("sync-{of:?}-{}", std::process::id()).to_lowercase();
        new_vm(&env, &vm, &dir);
        let sh = |script: &str| env.ok(&["exec", &vm, "--", "sh", "-ec", script]);
        assert!(env.ok(&["sync", &vm]).contains("up to date"));

        put(&dir, "shared.txt", &SHARED.replace("one", "ONE host"));
        put(&dir, "from host/new.txt", "new\n");
        put(&dir, ".env", "KEY=still-here\n");
        sh("sed -i s/nine/NINE/ shared.txt; echo own > own.txt; echo KEY=vm > .env");
        let before = content(&dir);
        env.ok(&["sync", &vm]);
        assert_eq!(
            content(&dir),
            before,
            "{of:?}: sync changed the host folder"
        );
        let both = SHARED.replace("one", "ONE host").replace("nine", "NINE");
        assert_eq!(sh("cat shared.txt"), both, "{of:?}");
        assert_eq!(
            sh("cat 'from host/new.txt' own.txt .env"),
            "new\nown\nKEY=vm\n"
        );
        // What came from the host is not offered back to it.
        let out = env.ok(&["apply", "--yes", &vm]);
        assert!(
            out.contains("own.txt") && !out.contains("new.txt"),
            "{of:?}: {out}"
        );
        assert_eq!(read(&dir, "shared.txt"), both);

        // The same line on both sides is a question here, too.
        put(&dir, "shared.txt", &both.replace("five", "5 host"));
        sh("sed -i 's/five/5 vm/' shared.txt");
        let o = env.pocket(&["sync", &vm]);
        assert_eq!(o.status.code(), Some(5));
        assert!(sh("cat shared.txt").contains("5 vm"));
        env.ok(&["sync", "--mine", &vm]);
        assert_eq!(sh("cat shared.txt"), both.replace("five", "5 host"));
        assert!(
            env.ok(&["apply", "--yes", &vm])
                .contains("nothing to apply")
        );

        // Something the VM made and never told about is not overwritten.
        sh("echo '*.log' >> .gitignore; echo vm > here.log");
        put(&dir, "here.log", "host\n");
        let o = env.pocket(&["sync", &vm]);
        if !o.status.success() {
            assert!(String::from_utf8_lossy(&o.stderr).contains("here.log"));
        }
        assert_eq!(sh("cat here.log"), "vm\n", "{of:?}");
        env.ok(&["rm", "-f", &vm]);
    }
}

/// Modes and line endings that git on the host is set to ignore are no changes in the VM either.
#[test]
fn what_git_ignores_on_the_host_stays_out_of_the_vms_commits() {
    let Some(a) = kvm_or_skip() else { return };
    let env = Env::new("ignored", a.system.parent().unwrap());
    let x = || std::fs::Permissions::from_mode(0o755);
    for (key, value) in [("core.filemode", "false"), ("core.autocrlf", "true")] {
        let dir = env.root.join(key);
        std::fs::create_dir_all(&dir).unwrap();
        git(&dir, &["init", "-q", "-b", "main"]);
        git(&dir, &["config", "user.name", "Sam"]);
        git(&dir, &["config", "user.email", "sam@example.com"]);
        git(&dir, &["config", key, value]);
        for f in ["a.txt", "b.txt"] {
            put(&dir, f, "1\r\n2\r\n");
            if key == "core.filemode" {
                std::fs::set_permissions(dir.join(f), x()).unwrap();
            }
        }
        git(&dir, &["add", "."]);
        git(&dir, &["commit", "-qm", "first"]);
        assert_eq!(git(&dir, &["status", "--porcelain"]), "");

        let vm = format!("{}-{}", key.replace('.', "-"), std::process::id());
        new_vm(&env, &vm, &dir);
        let sh = |script: &str| env.ok(&["exec", &vm, "--", "sh", "-ec", script]);
        assert_eq!(sh("git status --porcelain"), "", "{key}");
        sh("printf '3\\r\\n' >> a.txt; git commit -qam 'one line'");
        let out = env.ok(&["apply", "--yes", "--commits", &vm]);
        assert!(!out.contains("Only in the commits"), "{key}: {out}");
        assert_eq!(
            git(&dir, &["show", "--format=", "--numstat", "--summary"]),
            "1\t0\ta.txt",
            "{key}"
        );
        assert_eq!(read(&dir, "a.txt"), "1\r\n2\r\n3\r\n");
        assert_eq!(git(&dir, &["status", "--porcelain"]), "", "{key}");
        env.ok(&["rm", "-f", &vm]);
    }
}

#[test]
fn commits_come_along_when_asked() {
    let Some(a) = kvm_or_skip() else { return };
    let env = Env::new("commits", a.system.parent().unwrap());
    for of in [Of::Git, Of::Worktree] {
        let dir = folder(&env.root, of);
        git(&dir, &["config", "user.name", "Sam"]);
        git(&dir, &["config", "user.email", "sam@example.com"]);
        let vm = format!("commits-{of:?}-{}", std::process::id()).to_lowercase();
        new_vm(&env, &vm, &dir);
        let sh = |script: &str| env.ok(&["exec", &vm, "--", "sh", "-ec", script]);
        let log = || git(&dir, &["log", "--reverse", "--format=%s"]);
        let status = || git(&dir, &["status", "--porcelain"]);
        let (before, status_before) = (content(&dir), status());
        let branch = git(&dir, &["symbolic-ref", "HEAD"]);

        // Two commits, one with the user's own edit in it, and an edit that is not committed.
        sh("echo b > b.txt; git add b.txt; git commit -qm 'add b'
            git add README.md; git commit -qm 'readme'; echo later > later.txt");
        let out = env.ok(&["apply", "--yes", "--commits", &vm]);
        assert!(
            out.contains("add b") && out.contains("2 commits"),
            "{of:?}: {out}"
        );
        assert_eq!(log(), "first\nadd b\nreadme");
        assert_eq!(git(&dir, &["symbolic-ref", "HEAD"]), branch);
        assert_eq!(read(&dir, "b.txt"), "b\n");
        assert_eq!(read(&dir, "README.md"), "hello\nnot committed\n");
        let st = status();
        assert!(
            st.contains("?? later.txt") && !st.contains("README"),
            "{of:?}: {st}"
        );
        assert!(
            st.contains("D gone.txt"),
            "{of:?}: the user's edit is gone: {st}"
        );
        let again = env.ok(&["apply", "--yes", "--commits", &vm]);
        assert!(again.contains("nothing to apply"), "{of:?}: {again}");

        env.ok(&["apply", "--yes", "--undo", &vm]);
        assert_eq!(
            (content(&dir), status()),
            (before.clone(), status_before.clone())
        );
        assert_eq!(log(), "first");

        // The host has a new commit: the VM's go on top, and staged work stops it.
        put(&dir, "host.txt", "host\n");
        git(&dir, &["add", "host.txt"]);
        let o = env.pocket(&["apply", "--yes", "--commits", &vm]);
        assert_eq!(o.status.code(), Some(5));
        assert!(String::from_utf8_lossy(&o.stderr).contains("staged"));
        git(&dir, &["commit", "-qm", "host"]);
        env.ok(&["apply", "--yes", "--commits", &vm]);
        assert_eq!(log(), "first\nhost\nadd b\nreadme");
        assert_eq!(
            (read(&dir, "b.txt"), read(&dir, "host.txt")),
            ("b\n".into(), "host\n".into())
        );
        assert!(!status().contains("host.txt") && !status().contains(" b.txt"));

        // After a commit of the user's own, undo leaves everything alone.
        git(&dir, &["commit", "-qm", "more", "--allow-empty"]);
        let now = content(&dir);
        let o = env.pocket(&["apply", "--yes", "--undo", &vm]);
        assert_eq!(o.status.code(), Some(5));
        assert_eq!((content(&dir), log().ends_with("more")), (now, true));
        env.ok(&["rm", "-f", &vm]);
    }
}

#[test]
fn folders_that_are_no_project_and_very_large_ones() {
    let Some(a) = kvm_or_skip() else { return };
    let env = Env::new("guard", a.system.parent().unwrap());
    let home = env.root.join("home");
    let new = |dir: &Path, more: &[&str]| {
        let d = dir.to_str().unwrap();
        let args = [
            &["new", "g", "--preset", "base", "--detach", "--repo", d],
            more,
        ]
        .concat();
        env.pocket(&args)
    };
    for d in [Path::new("/"), &home, &env.root, Path::new("/home")] {
        let o = new(d, &["--yes"]);
        assert_eq!(o.status.code(), Some(2), "{d:?}");
        let said = String::from_utf8_lossy(&o.stderr).into_owned();
        assert!(
            said.contains("home folder") || said.contains("whole system"),
            "{said}"
        );
    }
    // A repository over the whole home does not make the home the project.
    git(&home, &["init", "-q"]);
    let app = home.join("app");
    put(&app, "a.txt", "a\n");
    assert!(new(&app, &[]).status.success());
    let ls = env.ok(&["exec", "g", "--", "sh", "-c", "pwd; ls -A"]);
    assert_eq!(ls, format!("{}\na.txt\n", app.display()));
    // Nor is that repository readable from inside.
    put(&home, "private.txt", "private\n");
    git(&home, &["add", "private.txt"]);
    git(&home, &["commit", "-qm", "dotfiles"]);
    let o = env.pocket(&["exec", "g", "--", "git", "ls-remote", "pocket://host"]);
    assert!(!o.status.success() && o.stdout.is_empty(), "{o:?}");
    env.ok(&["rm", "-f", "g"]);

    let big = env.root.join("big");
    std::fs::create_dir_all(&big).unwrap();
    let f = std::fs::File::create(big.join("data.bin")).unwrap();
    f.set_len((2 << 30) + 1).unwrap();
    let o = new(&big, &[]);
    assert_eq!(o.status.code(), Some(5));
    let said = String::from_utf8_lossy(&o.stderr).into_owned();
    assert!(
        said.contains("is large") && said.contains("--yes"),
        "{said}"
    );
    std::fs::remove_file(big.join("data.bin")).unwrap();
    for n in 0..50_001 {
        std::fs::File::create(big.join(format!("{n}"))).unwrap();
    }
    // Asked in a terminal; "n" is the default and creates nothing.
    let mut c = env.cmd("pocket");
    c.args(["new", "g", "--preset", "base", "--detach", "--repo"])
        .arg(&big);
    let mut t = Pty::spawn(c, 40, 100);
    t.wait_for("[y/N]", 0, Duration::from_secs(30));
    t.write(b"\n");
    assert!(!t.wait_exit(Duration::from_secs(20)).success());
    assert!(env.ok(&["ls"]).lines().all(|l| !l.starts_with("g ")));
    assert!(new(&big, &["--yes"]).status.success());
    assert_eq!(
        env.ok(&["exec", "g", "--", "sh", "-c", "ls | wc -l"])
            .trim(),
        "50001"
    );
}

#[test]
fn a_secret_file_can_be_included_per_project() {
    let Some(a) = kvm_or_skip() else { return };
    let env = Env::new("include", a.system.parent().unwrap());
    for of in [Of::Git, Of::Plain] {
        let dir = folder(&env.root, of);
        put(&dir, ".gitignore", "*.log\n.env\n");
        let vm = format!("inc-{of:?}-{}", std::process::id()).to_lowercase();
        let said = new_vm(&env, &vm, &dir);
        assert!(
            said.contains(".env") && said.contains("pocket config include"),
            "{said}"
        );
        let config = |args: &[&str]| {
            let mut c = env.cmd("pocket");
            c.args(["config", "include"])
                .args(args)
                .current_dir(dir.join("src"));
            c.output().unwrap()
        };
        assert!(!config(&["../nothing-here"]).status.success());
        assert!(!config(&["../../outside"]).status.success());
        let o = config(&["../.env"]);
        assert!(o.status.success(), "{o:?}");
        assert!(String::from_utf8_lossy(&o.stdout).contains(".env"));

        // An existing VM gets it with a sync, a new one at once; other secrets still stay.
        let has = |vm: &str| {
            env.ok(&[
                "exec",
                vm,
                "--",
                "sh",
                "-c",
                "cat .env; ls certs 2>&1 | wc -c",
            ])
        };
        env.ok(&["sync", &vm]);
        assert!(has(&vm).starts_with("KEY=host-secret"), "{of:?}");
        let second = format!("{vm}-b");
        let said = new_vm(&env, &second, &dir);
        assert!(
            !said.contains(".env") && said.contains("certs/server.key"),
            "{said}"
        );
        assert!(has(&second).starts_with("KEY=host-secret"));
        env.ok(&["exec", &second, "--", "sh", "-c", "echo KEY=changed > .env"]);
        assert!(env.ok(&["apply", "--yes", &second]).contains(".env"));
        assert_eq!(read(&dir, ".env"), "KEY=changed\n");

        // Out again: the host's file is safe from the VM once more.
        assert!(config(&["--remove", "../.env"]).status.success());
        env.ok(&["exec", &second, "--", "sh", "-c", "echo KEY=again > .env"]);
        env.ok(&["apply", "--yes", &second]);
        assert_eq!(read(&dir, ".env"), "KEY=changed\n");
        env.ok(&["rm", "-f", &vm, &second]);
    }
}
