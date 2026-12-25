//! Project files as git trees. Lists that come from a VM are hostile: every path is checked
//! here, once, and only a [`RelPath`] can reach the code that writes to the host folder.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsStr;
use std::fmt;
use std::os::unix::ffi::OsStrExt;
use std::path::Path;

use crate::GitError;

/// Temporary names used while writing; never valid in a list.
pub const TMP_PREFIX: &str = ".pocket-tmp-";
const MAX_PATH: usize = 4000;
/// More than any project; a bigger list is refused, not truncated.
pub const MAX_FILES: usize = 2_000_000;

/// A path below the project folder: relative, no `.`/`..`, never inside a `.git`.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RelPath(Vec<u8>);

/// A name as the most lenient file system compares it: ignored code points as on HFS+, trailing
/// dots, spaces and streams as on NTFS, any case, also of letters such as `ſ` and `ﬁ`.
fn folded(name: &[u8]) -> String {
    let text: String = String::from_utf8_lossy(name)
        .chars()
        .filter(|c| {
            !matches!(*c as u32,
                0x200c..=0x200f | 0x202a..=0x202e | 0x206a..=0x206f | 0xfeff)
        })
        .collect();
    text.split(':')
        .next()
        .unwrap_or("")
        .trim_end_matches(['.', ' '])
        .to_uppercase()
        .to_lowercase()
}

/// Whether a file system could take this name for `.git`, or for its short name on NTFS.
fn like_dot_git(name: &[u8]) -> bool {
    matches!(&*folded(name), ".git" | "git~1")
}

/// What git expects in a repository's folder, besides objects and refs also what it obeys.
const GIT_DIR: &[&str] = &[
    "head",
    "commondir",
    "objects",
    "refs",
    "packed-refs",
    "config",
    "config.worktree",
    "hooks",
    "info",
    "worktrees",
    "modules",
    "index",
    "gitdir",
    "shallow",
];

/// `p` and the folders it lies in that have one of these names: whatever makes a repository of
/// a folder is among them.
pub fn repository_parts(p: &RelPath) -> Vec<RelPath> {
    let mut v: Vec<RelPath> = std::iter::once(p.clone()).chain(p.parents()).collect();
    v.retain(|q| GIT_DIR.contains(&&*folded(q.name())));
    v
}

/// Which of `changed` would build a git repository out of a folder, without any `.git`. git
/// takes every folder with `HEAD`, `objects` and `refs` for one and runs commands from its
/// `config`. `all` are the files the project will have; what is in `folder` counts too, as it
/// can hold files the project leaves out.
pub fn git_dir_parts<'a>(
    changed: impl Iterator<Item = &'a RelPath>,
    all: impl Iterator<Item = &'a RelPath>,
    folder: &Path,
) -> Vec<RelPath> {
    // Each part of a path with one of the names above: the folder it is in, and the name.
    type Parts = Vec<(Vec<u8>, String)>;
    fn parts(p: &RelPath) -> Parts {
        let mut at = 0;
        let mut out = vec![];
        for name in p.0.split(|b| *b == b'/') {
            let plain = folded(name);
            if GIT_DIR.contains(&plain.as_str()) {
                out.push((p.0[..at].to_vec(), plain));
            }
            at += name.len() + 1;
        }
        out
    }
    fn key(dir: &[u8]) -> String {
        let names: Vec<String> = dir.split(|b| *b == b'/').map(folded).collect();
        names.join("/")
    }
    fn note(found: &mut (bool, bool), name: &str) {
        found.0 |= name == "head";
        found.1 |= ["objects", "refs", "commondir"].contains(&name);
    }
    let changed: Vec<(&RelPath, Parts)> = changed
        .map(|p| (p, parts(p)))
        .filter(|(_, l)| !l.is_empty())
        .collect();
    let mut has: BTreeMap<String, (bool, bool)> = BTreeMap::new();
    // Two spellings can be one folder or two: each is looked at, and they count together.
    let dirs: BTreeSet<&Vec<u8>> = changed.iter().flat_map(|(_, l)| l).map(|l| &l.0).collect();
    for dir in dirs {
        let found = has.entry(key(dir)).or_default();
        let there = std::fs::read_dir(folder.join(OsStr::from_bytes(dir)));
        for e in there.into_iter().flatten().flatten() {
            note(found, &folded(e.file_name().as_bytes()));
        }
    }
    if !has.is_empty() {
        for (dir, name) in all.flat_map(parts) {
            if let Some(f) = has.get_mut(&key(&dir)) {
                note(f, &name);
            }
        }
    }
    changed
        .into_iter()
        .filter(|(_, l)| {
            l.iter()
                .any(|(dir, _)| has.get(&key(dir)) == Some(&(true, true)))
        })
        .map(|(p, _)| p.clone())
        .collect()
}

fn valid_name(name: &[u8]) -> bool {
    !name.is_empty()
        && name.len() <= 255
        && name != b"."
        && name != b".."
        && !name.contains(&0)
        && !name.starts_with(TMP_PREFIX.as_bytes())
        && !like_dot_git(name)
}

impl RelPath {
    pub fn new(p: &[u8]) -> Option<RelPath> {
        (!p.is_empty() && p.len() <= MAX_PATH && p.split(|b| *b == b'/').all(valid_name))
            .then(|| RelPath(p.to_vec()))
    }

    pub fn bytes(&self) -> &[u8] {
        &self.0
    }

    pub fn as_path(&self) -> &Path {
        Path::new(OsStr::from_bytes(&self.0))
    }

    pub fn name(&self) -> &[u8] {
        self.0.rsplit(|b| *b == b'/').next().unwrap_or(&self.0)
    }

    pub fn parent(&self) -> Option<RelPath> {
        let i = self.0.iter().rposition(|b| *b == b'/')?;
        Some(RelPath(self.0[..i].to_vec()))
    }

    /// The folders it lies in, innermost first.
    pub fn parents(&self) -> impl Iterator<Item = RelPath> {
        std::iter::successors(self.parent(), RelPath::parent)
    }

    /// Whether `self` lies in the folder `dir`.
    pub fn is_below(&self, dir: &RelPath) -> bool {
        self.0.len() > dir.0.len() && self.0.starts_with(&dir.0) && self.0[dir.0.len()] == b'/'
    }
}

/// For messages: control characters could drive the user's terminal, so they are escaped.
impl fmt::Display for RelPath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&printable(&self.0))
    }
}

impl fmt::Debug for RelPath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:?}", String::from_utf8_lossy(&self.0))
    }
}

impl serde::Serialize for RelPath {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&crate::hex(&self.0))
    }
}

impl<'de> serde::Deserialize<'de> for RelPath {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<RelPath, D::Error> {
        let s = String::deserialize(d)?;
        crate::unhex(&s)
            .and_then(|b| RelPath::new(&b))
            .ok_or_else(|| serde::de::Error::custom("invalid path"))
    }
}

pub fn printable(b: &[u8]) -> String {
    let mut out = String::new();
    for c in String::from_utf8_lossy(b).chars() {
        // Direction overrides can make a name read as another one.
        if c.is_control() || matches!(c as u32, 0x200e | 0x200f | 0x202a..=0x202e | 0x2066..=0x2069)
        {
            out.extend(c.escape_unicode());
        } else {
            out.push(c);
        }
    }
    out
}

/// Text of a VM for the user's terminal: as [`printable`], but with its lines and tabs.
pub fn printable_text(b: &[u8]) -> String {
    b.split(|c| *c == b'\n')
        .map(|l| {
            l.split(|c| *c == b'\t')
                .map(printable)
                .collect::<Vec<_>>()
                .join("\t")
        })
        .collect::<Vec<_>>()
        .join("\n")
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub enum Kind {
    File,
    Exec,
    Symlink,
}

impl Kind {
    pub fn mode(self) -> &'static str {
        match self {
            Kind::File => "100644",
            Kind::Exec => "100755",
            Kind::Symlink => "120000",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Entry {
    pub kind: Kind,
    /// Blob id, 40 or 64 hex digits.
    pub oid: String,
}

pub type Files = BTreeMap<RelPath, Entry>;

/// A tree listing: what can be used, and the paths that cannot (submodules, unsafe names).
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Listing {
    pub files: Files,
    pub refused: Vec<Vec<u8>>,
}

fn valid_oid(o: &[u8]) -> bool {
    matches!(o.len(), 40 | 64)
        && o.iter()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(b))
}

/// Parses `git ls-tree -r -z` output. A malformed listing is an error; a well-formed entry
/// that must not be used is reported in `refused`.
pub fn parse_ls_tree(out: &[u8]) -> Result<Listing, GitError> {
    let bad = |why: &str| GitError::Failed {
        args: "ls-tree".into(),
        msg: format!("unexpected output: {why}"),
    };
    let mut l = Listing::default();
    for rec in out.split(|b| *b == 0).filter(|r| !r.is_empty()) {
        let tab = rec
            .iter()
            .position(|b| *b == b'\t')
            .ok_or_else(|| bad("no path"))?;
        let (meta, path) = (&rec[..tab], &rec[tab + 1..]);
        let mut f = meta.split(|b| *b == b' ');
        let (Some(mode), Some(typ), Some(oid), None) = (f.next(), f.next(), f.next(), f.next())
        else {
            return Err(bad("fields"));
        };
        if !valid_oid(oid) {
            return Err(bad("object id"));
        }
        if l.files.len() + l.refused.len() >= MAX_FILES {
            return Err(bad("too many files"));
        }
        let kind = match (mode, typ) {
            (b"100644" | b"100664", b"blob") => Some(Kind::File),
            (b"100755", b"blob") => Some(Kind::Exec),
            (b"120000", b"blob") => Some(Kind::Symlink),
            _ => None,
        };
        match (kind, RelPath::new(path)) {
            (Some(kind), Some(p)) => {
                let oid = String::from_utf8_lossy(oid).into_owned();
                l.files.insert(p, Entry { kind, oid });
            }
            _ => l.refused.push(path.to_vec()),
        }
    }
    // A crafted tree can list `a` as a file and `a/b` too.
    let below: Vec<RelPath> = l
        .files
        .keys()
        .filter(|p| p.parents().any(|d| l.files.contains_key(&d)))
        .cloned()
        .collect();
    for p in below {
        l.files.remove(&p);
        l.refused.push(p.0);
    }
    Ok(l)
}

#[cfg(test)]
mod tests {
    use super::*;

    pub fn p(s: &str) -> RelPath {
        RelPath::new(s.as_bytes()).unwrap()
    }

    #[test]
    fn paths_stay_below_the_folder_and_out_of_git() {
        for ok in [
            "a",
            "a/b.txt",
            ".gitignore",
            ".github/x",
            "git",
            "a/.gitkeep",
            "ünï/c",
            "a b",
        ] {
            assert!(RelPath::new(ok.as_bytes()).is_some(), "{ok}");
        }
        let long = "x".repeat(256);
        for bad in [
            "",
            "/",
            "/etc/passwd",
            "a/",
            "a//b",
            ".",
            "..",
            "../x",
            "a/../../x",
            "a/./b",
            "a\0b",
            ".git",
            ".git/config",
            "a/.git/hooks/x",
            ".GIT/config",
            ".Git",
            ".git ",
            ".git.",
            ".git::$INDEX_ALLOCATION/x",
            "git~1/config",
            ".g\u{200c}it/config",
            "\u{feff}.git",
            ".pocket-tmp-1",
            &long,
        ] {
            assert!(RelPath::new(bad.as_bytes()).is_none(), "{bad:?}");
        }
        assert!(RelPath::new(b"caf\xe9.txt").is_some(), "not UTF-8 but fine");
    }

    #[test]
    fn a_repository_without_dot_git_is_recognised() {
        let dir = std::env::temp_dir().join(format!("pocket-parts-{}", std::process::id()));
        std::fs::create_dir_all(dir.join("half/refs")).unwrap();
        let parts = |new: &[&str], there: &[&str]| -> Vec<String> {
            let new: Vec<RelPath> = new.iter().map(|s| p(s)).collect();
            let there: Vec<RelPath> = there.iter().map(|s| p(s)).collect();
            git_dir_parts(new.iter(), new.iter().chain(&there), &dir)
                .iter()
                .map(|p| p.to_string())
                .collect()
        };
        let all = ["d/HEAD", "d/config", "d/objects/x", "d/refs/y"];
        assert_eq!(parts(&all, &[]), all);
        assert_eq!(
            parts(&["HEAD", "commondir", "a"], &[]),
            ["HEAD", "commondir"]
        );
        assert_eq!(parts(&["D/head", "D/Objects/x"], &[]).len(), 2);
        // Piece by piece, on top of what is in the project or only on the disk.
        assert_eq!(
            parts(&["d/config"], &["d/HEAD", "d/objects/x"]),
            ["d/config"]
        );
        assert_eq!(parts(&["half/HEAD"], &[]), ["half/HEAD"]);
        // What is on the disk counts for each spelling.
        assert_eq!(parts(&["HALF/config", "half/HEAD"], &[]).len(), 2);
        assert_eq!(
            parts(&["d/HEAD", "d/ref\u{17f}/x", "d/con\u{fb01}g"], &[]).len(),
            3
        );
        for fine in [
            &["HEAD"][..],
            &["config", "refs/x", "objects/y"],
            &["a/HEAD", "b/objects/x"],
            &["d/readme"],
        ] {
            assert!(parts(fine, &[]).is_empty(), "{fine:?}");
        }
        assert!(parts(&["d/readme"], &["d/HEAD", "d/objects/x"]).is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn names_cannot_drive_the_terminal() {
        let n = RelPath::new("a\x1b[2Jb\u{202e}c".as_bytes()).unwrap();
        assert_eq!(n.to_string(), "a\\u{1b}[2Jb\\u{202e}c");
    }

    #[test]
    fn listings_keep_the_good_and_name_the_bad() {
        let o = "0123456789012345678901234567890123456789";
        let line = |m: &str, t: &str, p: &str| format!("{m} {t} {o}\t{p}\0");
        let text = [
            line("100644", "blob", "a.txt"),
            line("100755", "blob", "run"),
            line("120000", "blob", "link"),
            line("160000", "commit", "sub"),
            line("100644", "blob", "../out"),
            line("100644", "blob", ".git/config"),
            line("100600", "blob", "odd"),
        ]
        .concat();
        let l = parse_ls_tree(text.as_bytes()).unwrap();
        assert_eq!(
            l.files.keys().map(|k| k.to_string()).collect::<Vec<_>>(),
            ["a.txt", "link", "run"]
        );
        assert_eq!(l.files[&p("link")].kind, Kind::Symlink);
        assert_eq!(l.refused.len(), 4);
        for bad in ["100644 blob\tx\0", "100644 blob zz\tx\0", "nonsense\0"] {
            assert!(parse_ls_tree(bad.as_bytes()).is_err(), "{bad:?}");
        }
        assert_eq!(parse_ls_tree(b"").unwrap(), Listing::default());
        // The same name as file and folder, or as link and folder, would write through it.
        let both = [
            line("120000", "blob", "d"),
            line("100644", "blob", "d/x"),
            line("100644", "blob", "d/y/z"),
            line("100644", "blob", "d.txt"),
        ]
        .concat();
        let l = parse_ls_tree(both.as_bytes()).unwrap();
        assert_eq!(l.files.len(), 2);
        assert_eq!(l.refused.len(), 2);
    }
}
