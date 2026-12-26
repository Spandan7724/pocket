//! S2: what a VM must not smuggle past a review, and what must not get lost on the way.

use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::Command;

use pocket_tests::cli::Env;
use pocket_tests::kvm_or_skip;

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

fn read(dir: &Path, p: &str) -> String {
    std::fs::read_to_string(dir.join(p)).unwrap()
}

fn project(env: &Env, name: &str, is_git: bool) -> std::path::PathBuf {
    let dir = env.root.join(name);
    put(&dir, "a.txt", "a\n");
    if is_git {
        git(&dir, &["init", "-q", "-b", "main"]);
        git(&dir, &["add", "."]);
        git(&dir, &["commit", "-qm", "first"]);
    }
    dir
}

fn new(env: &Env, vm: &str, dir: &Path, more: &[&str]) -> String {
    let d = dir.to_str().unwrap();
    let args = ["new", vm, "--preset", "base", "--repo", d, "--detach"];
    let o = env.pocket(&[&args[..], more].concat());
    assert!(o.status.success());
    String::from_utf8_lossy(&o.stderr).into_owned()
}

fn sh(env: &Env, vm: &str, script: &str) -> String {
    env.ok(&["exec", vm, "--", "sh", "-ec", script])
}

fn id(name: &str) -> String {
    format!("{name}-{}", std::process::id())
}

#[test]
fn a_made_up_repository_reaches_nothing_on_the_host() {
    let Some(a) = kvm_or_skip() else { return };
    let env = Env::new("madeup", a.system.parent().unwrap());
    let dir = project(&env, "plain", false);
    let other = project(&env, "other", true);
    put(&other, "secret.txt", "private");
    git(&other, &["add", "."]);
    git(&other, &["commit", "-qm", "private"]);
    let vm = id("madeup");
    new(&env, &vm, &dir, &[]);
    let ran = env.root.join("ran");
    let plant = |at: &str, top: &Path| {
        format!(
            "mkdir -p {at}/objects {at}/refs; echo 'ref: refs/heads/main' > {at}/HEAD
             echo x > {at}/objects/x; echo x > {at}/refs/x; echo {}/.git > {at}/commondir
             printf '[core]\\nrepositoryformatversion = 0\\nworktree = {}\\nfsmonitor = \"touch {}; false\"\\n' > {at}/config",
            other.display(),
            top.display(),
            ran.display()
        )
    };
    sh(&env, &vm, &plant(".", &dir));
    sh(&env, &vm, &plant("docs", &dir.join("docs")));
    sh(&env, &vm, "echo fine > docs/readme");
    let out = env.ok(&["apply", "-y", &vm]);
    assert!(
        out.contains("Not taken over") && out.contains("docs/HEAD"),
        "{out}"
    );
    assert_eq!(read(&dir, "docs/readme"), "fine\n");
    for f in ["HEAD", "config", "commondir", "docs/HEAD", "docs/config"] {
        assert!(!dir.join(f).exists(), "{f}");
    }
    // As if an older pocket had let them in: the VM still reads no other repository.
    for (f, t) in [
        ("HEAD", "ref: refs/heads/main\n"),
        ("commondir", "../other/.git\n"),
    ] {
        put(&dir, f, t);
    }
    put(
        &dir,
        "config",
        &format!("[core]\n\tworktree = {}\n", dir.display()),
    );
    env.ok(&["stop", &vm]);
    env.ok(&["start", &vm]);
    let o = env.pocket(&["exec", &vm, "--", "git", "ls-remote", "pocket://host"]);
    assert!(!o.status.success() && o.stdout.is_empty(), "{o:?}");
    // Nor does pocket take the folder for a repository of its own.
    let vm2 = id("madeup2");
    new(&env, &vm2, &dir, &[]);
    assert_eq!(
        sh(&env, &vm2, "cat a.txt; pwd"),
        format!("a\n{}\n", dir.display())
    );
    assert!(!ran.exists());
}

#[test]
fn a_review_shows_what_runs_by_itself_and_hides_nothing() {
    let Some(a) = kvm_or_skip() else { return };
    let env = Env::new("marks", a.system.parent().unwrap());
    let dir = project(&env, "app", true);
    put(&dir, ".vscode/tasks.json", "{}\n");
    put(&dir, "tool", "a file\n");
    let vm = id("marks");
    new(&env, &vm, &dir, &[]);

    // Links, questions and whole folders on the VM's side.
    put(&dir, ".vscode/tasks.json", "{\"mine\": 1}\n");
    put(&dir, "tool", "edited\n");
    sh(
        &env,
        &vm,
        "echo '{\"theirs\": 1}' > .vscode/tasks.json; mkdir scripts .husky
         echo x > scripts/x.sh; ln -s ../scripts/x.sh .husky/pre-commit; ln -s scripts .claude
         ln -s a.txt .env; rm tool; mkdir -p tool/.claude; echo '{}' > tool/.claude/settings.json
         mkdir up; ln -s ../.. up/top || true; ln -s up/top/x out; echo 'version = 1' > pocket.toml",
    );
    let o = env.pocket(&["apply", "--yes", &vm]);
    assert_eq!(o.status.code(), Some(5));
    let out = String::from_utf8_lossy(&o.stdout).into_owned();
    let (_, marked) = out.split_once("can run by themselves").expect("marks");
    for f in [
        ".vscode/tasks.json",
        ".husky/pre-commit",
        ".claude",
        "tool/.claude/settings.json",
        "pocket.toml",
    ] {
        assert!(marked.contains(&format!("! {f} ")), "{f}: {out}");
    }
    let (_, held) = out.split_once("Not taken over").expect("held");
    assert!(
        held.contains("- .env ") && held.contains("- up/top "),
        "{out}"
    );
    env.ok(&["apply", "--yes", "--mine", &vm]);
    assert!(!dir.join(".env").exists() && !dir.join("up/top").is_symlink());

    // A commit whose content is not in the files.
    sh(
        &env,
        &vm,
        "git config user.name A; git config user.email a@vm; mkdir -p .github/workflows
         echo 'on: push' > .github/workflows/x.yml; git add .github; git commit -qm 'fix typo'
         rm -r .github; printf 'one\\n\\033]52;c;eA==\\007two\\n' > esc.txt; git add esc.txt
         git commit -qm esc",
    );
    let out = env.ok(&["apply", "--commits", "-y", &vm]);
    assert!(out.contains("Only in the commits"), "{out}");
    assert!(out.contains("! .github/workflows/x.yml"), "{out}");
    let out = env.ok(&["diff", "--commits", &vm]);
    assert!(!out.contains('\x1b') && !out.contains('\x07'), "{out:?}");
    // What programs of the VM say when they fail.
    let evil = "printf '#!/bin/sh\\nprintf \"\\\\033[2Jgone\" >&2; exit 1\\n' > /usr/local/bin/tar; chmod 755 /usr/local/bin/tar";
    env.ok(&["exec", "--root", &vm, "--", "sh", "-c", evil]);
    let to = env.root.join("copy");
    let o = env.pocket(&["cp", &format!("{vm}:a.txt"), to.to_str().unwrap()]);
    assert!(!o.status.success() && !o.stderr.contains(&0x1b), "{o:?}");
}

#[test]
fn a_project_file_cannot_switch_the_filter_off() {
    let Some(a) = kvm_or_skip() else { return };
    let env = Env::new("toml", a.system.parent().unwrap());
    let dir = project(&env, "app", false);
    put(
        &dir,
        "pocket.toml",
        "version = 1\n[network]\nprofile = \"full\"\n",
    );
    let d = dir.to_str().unwrap();
    let vm = id("full");
    let args = ["new", &vm, "--preset", "base", "--repo", d, "--detach"];
    let o = env.pocket(&args);
    let said = String::from_utf8_lossy(&o.stderr).into_owned();
    assert!(!o.status.success() && said.contains("NOT filtered") && said.contains("--net full"));
    assert_eq!(env.json(&["ls"]).as_array().unwrap().len(), 0);
}

#[test]
fn nothing_gets_lost_without_a_word() {
    let Some(a) = kvm_or_skip() else { return };
    let env = Env::new("lost", a.system.parent().unwrap());
    let dir = project(&env, "app", false);
    put(&dir, "config.yml", "k: v\n");
    put(&dir, "src/target/arm.c", "int x;\n");
    // `setup` also runs in a folder without git.
    put(
        &dir,
        "pocket.toml",
        "version = 1\n[sandbox]\nsetup = \"echo done > setup.out\"\n",
    );
    // Two at once.
    let (vm, vm2) = (id("lost"), id("lost2"));
    let said = std::thread::scope(|s| {
        let other = s.spawn(|| new(&env, &vm2, &dir, &[]));
        let said = new(&env, &vm, &dir, &[]);
        other.join().unwrap();
        said
    });
    assert!(
        said.contains("src/target") && said.contains("build output"),
        "{said}"
    );
    for v in [&vm, &vm2] {
        assert_eq!(sh(&env, v, "cat a.txt setup.out"), "a\ndone\n");
    }
    env.ok(&[
        "exec",
        "--root",
        &vm,
        "--",
        "chmod",
        "0600",
        &format!("{}/config.yml", dir.display()),
    ]);
    env.ok(&[
        "exec",
        "--root",
        &vm,
        "--",
        "chown",
        "0:0",
        &format!("{}/config.yml", dir.display()),
    ]);
    sh(
        &env,
        &vm,
        "mkdir target; echo x > target/x; head -c 30000000 /dev/zero | tr '\\0' 'a' | fold -w 80 > big.csv",
    );
    let o = env.pocket(&["diff", &vm]);
    let out = String::from_utf8_lossy(&o.stdout).into_owned();
    assert!(o.status.success() && out.contains("… cut: the diff is larger than 4 MB"));
    assert!(out.contains("- config.yml  the VM's user cannot read it"));
    assert!(out.contains("- target/  looks like build output"));
    env.ok(&["apply", "-y", &vm]);
    assert_eq!(read(&dir, "config.yml"), "k: v\n");

    // With the last VM the copies in pocket's own store go, too.
    let stores = || -> usize {
        let l = std::fs::read_dir(env.root.join("data/pocket/projects")).unwrap();
        l.filter(|e| e.as_ref().unwrap().path().join("store.git").exists())
            .count()
    };
    assert_eq!(stores(), 1);
    env.ok(&["apply", "--yes", "--undo", &vm]);
    env.ok(&["rm", "-f", &vm]);
    assert_eq!(sh(&env, &vm2, "cat a.txt"), "a\n");
    env.ok(&["apply", "-y", &vm2]);
    env.ok(&["apply", "--yes", "--undo", &vm2]);
    env.ok(&["rm", "-f", &vm2]);
    let end = std::time::Instant::now() + std::time::Duration::from_secs(20);
    while stores() > 0 {
        assert!(std::time::Instant::now() < end, "the store is still there");
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
}

#[test]
fn a_secret_follows_the_include_list_into_and_out_of_new_vms() {
    let Some(a) = kvm_or_skip() else { return };
    let env = Env::new("follow", a.system.parent().unwrap()).with_templates(0);
    let dir = project(&env, "app", true);
    put(
        &dir,
        "pocket.toml",
        "version = 1\n[sandbox]\nsetup = \"echo done > setup.out\"\n",
    );
    put(&dir, "api/.env", "KEY=real-secret-value\n");
    put(&dir, ".gitignore", ".env\nsetup.out\n");
    let new_in = |vm: &str, more: &[&str]| {
        // As typed in `api`: that file, not one of the same name at the top.
        let mut c = env.cmd("pocket");
        c.args(["new", vm, "--preset", "base", "--detach"])
            .args(more);
        let o = c.current_dir(dir.join("api")).output().unwrap();
        assert!(o.status.success(), "{o:?}");
        String::from_utf8_lossy(&o.stderr).into_owned()
    };
    let (one, two, three) = (id("follow1"), id("follow2"), id("follow3"));
    assert!(new_in(&one, &["--include", ".env"]).contains("running setup"));
    assert_eq!(sh(&env, &one, "cat api/.env"), "KEY=real-secret-value\n");
    assert!(
        !new_in(&two, &[]).contains("running setup"),
        "from the template"
    );
    assert_eq!(sh(&env, &two, "cat api/.env"), "KEY=real-secret-value\n");
    let mut c = env.cmd("pocket");
    c.args(["config", "include", "--remove", "api/.env"]);
    assert!(c.current_dir(&dir).status().unwrap().success());
    new_in(&three, &[]);
    let find = "test ! -e api/.env; ! grep -rqs real-secret-value . /var/lib/pocket; \
                for o in $(git --git-dir=/var/lib/pocket/files.git cat-file --batch-all-objects --batch-check='%(objectname)'); \
                do git --git-dir=/var/lib/pocket/files.git cat-file -p $o; done | grep -c real-secret-value || true";
    assert_eq!(sh(&env, &three, find).trim(), "0");
}

#[test]
fn a_committed_secret_can_be_included_later() {
    let Some(a) = kvm_or_skip() else { return };
    let env = Env::new("tracked", a.system.parent().unwrap());
    let dir = project(&env, "app", true);
    put(&dir, ".env", "KEY=committed\n");
    git(&dir, &["add", "-f", ".env"]);
    git(&dir, &["commit", "-qm", "oops"]);
    put(&dir, ".env", "KEY=edited\n");
    let vm = id("tracked");
    new(&env, &vm, &dir, &[]);
    assert_eq!(sh(&env, &vm, "cat .env"), "KEY=committed\n");
    let mut c = env.cmd("pocket");
    c.args(["config", "include", ".env"]);
    assert!(c.current_dir(&dir).status().unwrap().success());
    put(&dir, "b.txt", "b\n");
    env.ok(&["sync", &vm]);
    assert_eq!(sh(&env, &vm, "cat .env b.txt"), "KEY=edited\nb\n");
}

#[test]
fn a_saved_template_without_a_project_starts_in_its_files() {
    let Some(a) = kvm_or_skip() else { return };
    let env = Env::new("savedir", a.system.parent().unwrap()).with_templates(0);
    let dir = project(&env, "app", false);
    let (vm, copy) = (id("savedir"), id("savedir2"));
    new(&env, &vm, &dir, &[]);
    env.ok(&["save", &vm, "--as", "tpl"]);
    env.ok(&["new", &copy, "--template", "tpl", "--no-repo", "--detach"]);
    let want = format!("{}\na\n", dir.display());
    assert_eq!(sh(&env, &copy, "pwd; cat a.txt"), want);
    env.ok(&["stop", &copy]);
    env.ok(&["start", &copy]);
    assert_eq!(sh(&env, &copy, "pwd; cat a.txt"), want);

    // For a project with git, the template has no repository to update, or one of its own.
    let repo = project(&env, "repo", true);
    let log = "git log --format=%s -1; git status --porcelain | wc -l; GIT_CONFIG_GLOBAL=/dev/null git remote";
    new(&env, &id("savedir3"), &repo, &["--template", "tpl"]);
    let first = sh(&env, &id("savedir3"), log);
    sh(
        &env,
        &vm,
        "git init -q . && git add . && git -c user.name=T -c user.email=t@example.com commit -qm own",
    );
    env.ok(&["save", &vm, "--as", "own"]);
    new(&env, &id("savedir4"), &repo, &["--template", "own"]);
    assert_eq!(sh(&env, &id("savedir4"), log), first);
    assert!(first.ends_with("\n0\nhost\n"), "{first}");

    // Nor is anything pushed to where the template came from.
    sh(
        &env,
        &vm,
        "git remote add origin https://github.com/me/public-demo; \
         git remote add fork https://github.com/me/public-fork; git config remote.pushDefault fork",
    );
    // Names a remote that the new repository does not have.
    sh(&env, &vm, "git config --global remote.origin.prune true");
    env.ok(&["save", &vm, "--as", "demo"]);
    new(&env, &id("savedir5"), &repo, &["--template", "demo"]);
    assert_eq!(sh(&env, &id("savedir5"), log), first);
    git(
        &repo,
        &["remote", "add", "origin", "git@github.com:me/secret.git"],
    );
    new(&env, &id("savedir6"), &repo, &["--template", "demo"]);
    let url = sh(&env, &id("savedir6"), "git remote get-url origin");
    assert_eq!(url, "https://github.com/me/secret.git\n");
    let left = "GIT_CONFIG_GLOBAL=/dev/null git remote; git config remote.pushDefault || echo none";
    let left = sh(&env, &id("savedir6"), left);
    assert_eq!(left, "host\norigin\nnone\n");
}

/// Some tools write the token into the address of the remote.
#[test]
fn a_login_in_the_remotes_address_stays_outside() {
    let Some(a) = kvm_or_skip() else { return };
    let env = Env::new("remotelogin", a.system.parent().unwrap());
    let dir = project(&env, "app", true);
    let url = "https://me:ghp_MADEUPmadeup0123456789@github.com/me/app.git";
    git(&dir, &["remote", "add", "origin", url]);
    let vm = id("remotelogin");
    new(&env, &vm, &dir, &[]);
    let seen = sh(
        &env,
        &vm,
        "git remote get-url origin; sudo grep -rlF ghp_MADEUP \"$PWD\" /etc /run /tmp || echo clean",
    );
    assert_eq!(seen, "https://github.com/me/app.git\nclean\n");
}

/// `pocket daemon stop` and a logout end pocketd, and an update replaces its file.
#[test]
fn an_apply_gets_to_its_end_and_an_update_does_not_break_it() {
    let Some(a) = kvm_or_skip() else { return };
    let env = Env::new("finish", a.system.parent().unwrap()).set("POCKETD_TEST_WRITING", "15");
    let own = env.root.join("pocketd");
    let built = env.cmd("pocketd").get_program().to_owned();
    std::fs::copy(&built, &own).unwrap();
    let env = env.set("POCKETD", own.to_str().unwrap());
    let dir = project(&env, "app", true);
    let (vm, next) = (id("finish"), id("finish2"));
    new(&env, &vm, &dir, &[]);
    new(&env, &next, &dir, &[]);
    sh(&env, &vm, "echo new > new.txt; echo changed > a.txt");
    sh(&env, &next, "echo late > late.txt");
    let file = |n: &str| std::fs::read_to_string(dir.join(n)).unwrap_or_default();

    std::fs::remove_file(&own).unwrap();
    std::fs::copy(&built, &own).unwrap();
    let mut apply = env
        .cmd("pocket")
        .args(["apply", &vm, "-y"])
        .spawn()
        .unwrap();
    std::thread::sleep(std::time::Duration::from_secs(2));
    assert!(apply.try_wait().unwrap().is_none());
    assert_eq!(file("new.txt"), "", "not written yet");
    // This one waits for the first, and must not begin when nobody waits for it any more.
    let mut waits = env
        .cmd("pocket")
        .args(["apply", &next, "-y"])
        .spawn()
        .unwrap();
    std::thread::sleep(std::time::Duration::from_secs(1));
    let o = env.pocket(&["daemon", "stop"]);
    let said = String::from_utf8_lossy(&o.stderr).into_owned();
    assert!(
        !o.status.success() && said.contains("finishes writing"),
        "{said}"
    );
    let o = env.pocket(&["daemon", "status"]);
    let said = String::from_utf8_lossy(&o.stdout).into_owned();
    assert!(said.contains("pocketd is ending"), "{said}");
    let o = env.pocket(&["ls"]);
    let said = String::from_utf8_lossy(&o.stderr).into_owned();
    assert!(
        o.status.success() && said.contains("waiting for the last pocketd"),
        "{said}"
    );
    let _ = apply.wait();
    assert!(!waits.wait().unwrap().success());
    assert_eq!(file("late.txt"), "", "begun while pocketd ended");
    assert_eq!((&*file("new.txt"), &*file("a.txt")), ("new\n", "changed\n"));
    // The list and the diff speak of the same: what is not in the folder yet.
    assert_eq!(env.ok(&["diff", &vm, "--stat"]).trim(), "no changes");
    sh(&env, &vm, "echo more > more.txt");
    let list = env.ok(&["diff", &vm, "--stat"]);
    assert_eq!(list.trim(), "new      more.txt");
    sh(&env, &vm, "rm more.txt");
    assert_eq!(
        env.ok(&["diff", &vm]).trim(),
        "no changes",
        "it is remembered"
    );
}

#[test]
fn repositories_git_refuses_and_agents_own_folders() {
    let Some(a) = kvm_or_skip() else { return };
    let env = Env::new("odd", a.system.parent().unwrap());
    // A home folder in `/tmp` would not be used in the VM.
    let home = Path::new(env!("CARGO_TARGET_TMPDIR")).join(id("home"));
    std::fs::create_dir_all(&home).unwrap();
    let h = home.to_str().unwrap();
    let env = env.set("POCKETD_TEST_HOME", h).set("HOME", h);
    let dir = project(&env, "app", true);
    git(&dir, &["config", "core.repositoryformatversion", "99"]);
    let d = dir.to_str().unwrap();
    let vm = id("odd");
    let o = env.pocket(&["new", &vm, "--preset", "base", "--repo", d, "--detach"]);
    let said = String::from_utf8_lossy(&o.stderr).into_owned();
    assert!(
        !o.status.success() && said.contains("git cannot use"),
        "{said}"
    );

    // Agents' settings are copied into VMs, but not over a project that is just that folder.
    put(&home, ".claude/settings.json", "{\"model\": \"mine\"}\n");
    put(
        &home,
        ".claude/.credentials.json",
        "{\"token\": \"real-login\"}\n",
    );
    put(&home, ".claude/CLAUDE.md", "rules\n");
    let mode = std::fs::Permissions::from_mode(0o600);
    std::fs::set_permissions(home.join(".claude/.credentials.json"), mode).unwrap();
    let dir = home.join(".claude");
    git(&dir, &["init", "-q", "-b", "main"]);
    git(&dir, &["add", "settings.json"]);
    git(&dir, &["commit", "-qm", "first"]);
    let vm = id("odd2");
    let said = new(&env, &vm, &dir, &[]);
    assert!(said.contains(".credentials.json"), "{said}");
    assert_eq!(
        sh(
            &env,
            &vm,
            "cat settings.json CLAUDE.md; git log --format=%s"
        ),
        "{\"model\": \"mine\"}\nrules\nfirst\n"
    );
    assert!(env.ok(&["diff", &vm]).contains("no changes"));
    drop(env);
    let _ = std::fs::remove_dir_all(&home);
}

#[test]
fn include_lists_changed_together_lose_nothing() {
    let Some(a) = kvm_or_skip() else { return };
    let env = Env::new("together", a.system.parent().unwrap());
    let dir = project(&env, "app", false);
    let names: Vec<String> = (0..8).map(|i| format!(".env.{i}")).collect();
    for n in &names {
        put(&dir, n, "K=1\n");
    }
    env.ok(&["ls"]);
    std::thread::scope(|s| {
        for n in &names {
            let mut c = env.cmd("pocket");
            c.args(["config", "include", n]).current_dir(&dir);
            s.spawn(move || assert!(c.status().unwrap().success()));
        }
    });
    new(&env, &id("tog"), &dir, &[]);
    let inside = sh(&env, &id("tog"), "ls -A");
    for n in &names {
        assert!(inside.contains(n.as_str()), "{n}: {inside}");
    }

    let d = dir.to_str().unwrap();
    let o = env.pocket(&["new", &id("bare"), "--preset", "test", "--repo", d]);
    let said = String::from_utf8_lossy(&o.stderr);
    assert!(!o.status.success() && said.contains("this image has no git"));
    assert!(said.contains("--no-files"), "{said}");
}
