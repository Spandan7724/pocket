//! `pocket-guest project put|get`: the VM's half of exchanging project files with the host.
//! Runs as the VM's user. The host trusts nothing that comes out of here; the checks on this
//! side keep the user's and the agent's work in the VM from being overwritten.

use std::collections::BTreeSet;
use std::io;
use std::path::{Path, PathBuf};
use std::process::{ExitCode, Stdio};

use pocket_git::files::Files;
use pocket_git::store::{LeftOut, Skipped, Store};
use pocket_git::write::{Folder, Journal, WriteError};

const STORE: &str = "/var/lib/pocket/files.git";
/// What the host last sent; what the project held when it first arrived; what `get` found.
const BASE: &str = "refs/pocket/base";
const START: &str = "refs/pocket/start";
const OUT: &str = "refs/pocket/out";
/// The journal of a write that has not finished, in the store's folder.
const WRITING: &str = "writing";
/// Files changed while they were being replaced; nothing was written.
const CHANGED: u8 = 3;

struct Here {
    store: Store,
    folder: PathBuf,
    git: bool,
}

type Res<T> = Result<T, Box<dyn std::error::Error>>;

impl Here {
    fn at(&self, name: &str) -> Res<Files> {
        Ok(match self.store.get_ref(name)? {
            Some(c) => self.store.list(&c)?.files,
            None => Files::new(),
        })
    }

    /// The folder as it is, secrets included: the host names the new ones and refuses them.
    fn now(&self) -> Res<(Files, Vec<LeftOut>)> {
        let none = BTreeSet::new();
        let known = self.at(BASE)?;
        let scan = |include| self.store.scan(&self.folder, self.git, &known, include);
        let mut s = scan(&none)?;
        let secrets: BTreeSet<_> = s
            .left_out
            .iter()
            .filter(|l| l.why == Skipped::Secret)
            .filter_map(|l| l.path())
            .collect();
        if !secrets.is_empty() {
            s = scan(&secrets)?;
        }
        let s = self.store.snapshot(&self.folder, s)?;
        let (mut files, mut left) = (s.files, s.left_out);
        // What this user cannot read is unknown, not deleted.
        for p in left.iter().filter_map(|l| l.path()) {
            if let Some(e) = known.get(&p) {
                files.entry(p).or_insert_with(|| e.clone());
            }
        }
        let ignored = self.store.ignored(&self.folder, self.git, &none)?;
        left.extend(ignored.into_iter().filter(|l| l.why == Skipped::Build));
        Ok((files, left))
    }

    /// Takes back a write that a crash or a stopped VM cut off.
    fn recover(&self) -> Res<()> {
        let file = self.store.dir().join(WRITING);
        let Ok(text) = std::fs::read(&file) else {
            return Ok(());
        };
        let j: Journal = postcard::from_bytes(&text)?;
        Folder::open(&self.folder)?.recover(&self.store, &j)?;
        Ok(std::fs::remove_file(&file)?)
    }

    fn save(&self, j: &Journal) -> io::Result<()> {
        let file = self.store.dir().join(WRITING);
        let tmp = file.with_extension("tmp");
        let mut f = std::fs::File::create(&tmp)?;
        io::Write::write_all(&mut f, &postcard::to_allocvec(j).map_err(io::Error::other)?)?;
        f.sync_all()?;
        std::fs::rename(&tmp, &file)
    }

    fn mark(&self, name: &str, files: &Files) -> Res<String> {
        let c = self.store.commit(&self.store.write_tree(files)?, None)?;
        self.store.set_ref(name, &c)?;
        Ok(c)
    }

    /// Turns the folder from `from` (`-`: whatever is there) into `to`.
    fn put(&self, from: &str, to: &str) -> Res<ExitCode> {
        self.store.unpack(Stdio::inherit())?;
        let want = self.store.list(to)?.files;
        let first = from == "-";
        let mut have = if first {
            self.now()?.0
        } else {
            self.store.list(from)?.files
        };
        if first {
            // The disk may come from a project template: what its setup made stays.
            let known = self.at(BASE)?;
            let tracked = if self.git {
                pocket_git::tracked(&self.folder)?
            } else {
                BTreeSet::new()
            };
            have.retain(|p, _| {
                known.contains_key(p) || tracked.contains(p) || want.contains_key(p)
            });
            // Secrets that came with the git history stay as committed; the host never
            // sends its edited copy. Any other is from an earlier VM and has to go.
            let mut blobs = self.store.blobs()?;
            for p in pocket_git::store::secrets_in(&self.folder, &have, &mut blobs)? {
                if !want.contains_key(&p) && tracked.contains(&p) {
                    have.remove(&p);
                }
            }
        } else {
            // Those are not in `from`; one that the user includes now replaces the committed.
            let start = self.at(START)?;
            for p in want.keys() {
                if let Some(e) = start.get(p) {
                    have.entry(p.clone()).or_insert_with(|| e.clone());
                }
            }
        }
        let folder = Folder::open(&self.folder)?;
        let plan = folder.plan(&have, &want, "put");
        let done = plan.and_then(|mut j| folder.write(&self.store, &mut j, |j| self.save(j)));
        if !matches!(done, Err(WriteError::Unfinished { .. })) {
            let _ = std::fs::remove_file(self.store.dir().join(WRITING));
        }
        match done {
            Ok(()) => {}
            Err(WriteError::Changed(l)) => {
                for p in l {
                    eprintln!("{p}");
                }
                return Ok(ExitCode::from(CHANGED));
            }
            Err(e) => return Err(e.into()),
        }
        self.store.set_ref(BASE, to)?;
        if first {
            self.mark(START, &self.now()?.0)?;
        }
        Ok(ExitCode::SUCCESS)
    }

    fn get(&self) -> Res<ExitCode> {
        let (mut files, left) = self.now()?;
        let (start, base) = (self.at(START)?, self.at(BASE)?);
        let mut blobs = self.store.blobs()?;
        for p in pocket_git::store::secrets_in(&self.folder, &files, &mut blobs)? {
            if !base.contains_key(&p) && start.get(&p) == files.get(&p) {
                files.remove(&p);
            }
        }
        self.mark(OUT, &files)?;
        // For the user to know; the host reads a limited number of lines.
        for l in &left {
            match l.why {
                Skipped::Unreadable => println!("unreadable {}", l.name()),
                Skipped::Build => println!("build {}", l.name()),
                _ => {}
            }
        }
        Ok(ExitCode::SUCCESS)
    }
}

pub fn main(args: &[String]) -> io::Result<ExitCode> {
    let a: Vec<&str> = args.iter().map(String::as_str).collect();
    let (kind, folder, rest) = match a.as_slice() {
        [_, kind @ ("git" | "plain"), folder, rest @ ..] => (*kind, *folder, rest),
        _ => {
            eprintln!("usage: pocket-guest project put|get git|plain FOLDER [FROM TO]");
            return Ok(ExitCode::from(2));
        }
    };
    let run = || -> Res<ExitCode> {
        let h = Here {
            store: Store::open(Path::new(STORE))?,
            folder: folder.into(),
            git: kind == "git",
        };
        h.recover()?;
        match (a[0], rest) {
            ("put", [from, to]) => h.put(from, to),
            ("get", []) => h.get(),
            _ => Err("unknown command".into()),
        }
    };
    run().map_err(|e| io::Error::other(e.to_string()))
}
