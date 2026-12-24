//! Three-way merge of project files (V8). One rule per path; content is merged by
//! `git merge-file`. A file one side renamed and the other changed is merged at its new name.

use std::collections::{BTreeMap, BTreeSet};

use crate::GitError;
use crate::files::{Entry, Files, Kind, RelPath};

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum Why {
    /// Both changed the same lines.
    Lines,
    /// Both changed a file that cannot be merged by lines (binary, link).
    Whole,
    /// We changed it, they deleted it.
    TheyDeleted,
    /// We deleted it, they changed it.
    WeDeleted,
    /// A file on one side is a folder on the other.
    FileOrFolder,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Conflict {
    pub path: RelPath,
    pub why: Why,
    /// Our answer to the question. For [`Why::Lines`] only the overlapping lines are ours;
    /// what the other side changed elsewhere in the file is in both answers.
    pub ours: Option<Entry>,
    pub theirs: Option<Entry>,
    /// The file with both versions between markers, for [`Why::Lines`].
    pub both: Option<Entry>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum Pick {
    Ours,
    Theirs,
    Both,
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Merged {
    /// Without the conflicting paths.
    pub files: Files,
    pub conflicts: Vec<Conflict>,
    /// Both sides as they were merged, with the other side's renames followed.
    ours: Files,
    theirs: Files,
}

/// Old name → new name.
pub type Renames = BTreeMap<RelPath, RelPath>;

/// Moves files the other side renamed to their new name, in the base too, so that the change
/// made here and the rename meet on one path.
fn follow(base: &mut Files, side: &mut Files, renamed_by: &Files, renames: &Renames) {
    for (from, to) in renames {
        let changed = side.get(from).is_some_and(|e| base.get(from) != Some(e));
        if changed
            && !renamed_by.contains_key(from)
            && renamed_by.contains_key(to)
            && !side.contains_key(to)
            && !base.contains_key(to)
            && let (Some(b), Some(s)) = (base.remove(from), side.remove(from))
        {
            base.insert(to.clone(), b);
            side.insert(to.clone(), s);
        }
    }
}

/// Outcome of merging one file's content.
pub enum Text {
    Clean(String),
    Marked {
        ours: String,
        theirs: String,
        both: String,
    },
    /// Not text.
    Impossible,
}

/// `text(base, ours, theirs)` merges contents by blob id. `renames` are ours, then theirs.
pub fn merge(
    base: &Files,
    ours: &Files,
    theirs: &Files,
    renames: (&Renames, &Renames),
    mut text: impl FnMut(Option<&str>, &str, &str) -> Result<Text, GitError>,
) -> Result<Merged, GitError> {
    let (mut b, mut o, mut t) = (base.clone(), ours.clone(), theirs.clone());
    follow(&mut b, &mut t, ours, renames.0);
    follow(&mut b, &mut o, theirs, renames.1);
    let (base, ours, theirs) = (&b, &o, &t);
    let mut m = Merged::default();
    let all: BTreeSet<&RelPath> = base
        .keys()
        .chain(ours.keys())
        .chain(theirs.keys())
        .collect();
    for path in all {
        let (b, o, t) = (base.get(path), ours.get(path), theirs.get(path));
        let taken = if o == t || t == b {
            o
        } else if o == b {
            t
        } else {
            let mut c = Conflict {
                path: path.clone(),
                why: Why::Whole,
                ours: o.cloned(),
                theirs: t.cloned(),
                both: None,
            };
            match (o, t) {
                (None, _) => c.why = Why::WeDeleted,
                (_, None) => c.why = Why::TheyDeleted,
                (Some(o), Some(t)) if o.kind != Kind::Symlink && t.kind != Kind::Symlink => {
                    // Whoever changed the executable bit wins; it cannot differ three ways.
                    let kind = if Some(o.kind) == b.map(|b| b.kind) {
                        t.kind
                    } else {
                        o.kind
                    };
                    let from = b
                        .filter(|b| b.kind != Kind::Symlink)
                        .map(|b| b.oid.as_str());
                    let merged = if o.oid == t.oid || from == Some(&t.oid) {
                        Text::Clean(o.oid.clone())
                    } else if from == Some(&o.oid) {
                        Text::Clean(t.oid.clone())
                    } else {
                        text(from, &o.oid, &t.oid)?
                    };
                    match merged {
                        Text::Clean(oid) => {
                            m.files.insert(path.clone(), Entry { kind, oid });
                            continue;
                        }
                        Text::Marked { ours, theirs, both } => {
                            c.why = Why::Lines;
                            c.ours = Some(Entry { kind, oid: ours });
                            c.theirs = Some(Entry { kind, oid: theirs });
                            c.both = Some(Entry { kind, oid: both });
                        }
                        Text::Impossible => {}
                    }
                }
                _ => {}
            }
            m.conflicts.push(c);
            continue;
        };
        if let Some(e) = taken {
            m.files.insert(path.clone(), e.clone());
        }
    }
    file_or_folder(&mut m, ours, theirs);
    m.ours = o;
    m.theirs = t;
    Ok(m)
}

/// One side has a file where the other has a folder: asked about as one question, on the
/// file's path, and everything of either side below it is taken out of the clean result.
fn file_or_folder(m: &mut Merged, ours: &Files, theirs: &Files) {
    let used: BTreeSet<RelPath> = m
        .files
        .keys()
        .chain(m.conflicts.iter().map(|c| &c.path))
        .cloned()
        .collect();
    // Outermost, so that no question lies inside another.
    let roots: BTreeSet<RelPath> = used
        .iter()
        .filter_map(|p| p.parents().filter(|d| used.contains(d)).last())
        .collect();
    let covered = |p: &RelPath| roots.contains(p) || p.parents().any(|d| roots.contains(&d));
    m.files.retain(|p, _| !covered(p));
    m.conflicts.retain(|c| !covered(&c.path));
    m.conflicts.extend(roots.iter().map(|p| Conflict {
        path: p.clone(),
        why: Why::FileOrFolder,
        ours: ours.get(p).cloned(),
        theirs: theirs.get(p).cloned(),
        both: None,
    }));
    m.conflicts.sort_by(|a, b| a.path.cmp(&b.path));
}

/// The final files after the user's choices.
pub fn resolve(m: &Merged, mut pick: impl FnMut(&Conflict) -> Pick) -> Files {
    let mut out = m.files.clone();
    let mut folders: BTreeMap<RelPath, bool> = BTreeMap::new();
    for c in &m.conflicts {
        let pick = pick(c);
        if c.why == Why::FileOrFolder {
            folders.insert(c.path.clone(), pick == Pick::Theirs);
            continue;
        }
        let chosen = match (pick, &c.both) {
            (Pick::Both, Some(b)) => Some(b),
            (Pick::Theirs, _) => c.theirs.as_ref(),
            _ => c.ours.as_ref(),
        };
        if let Some(e) = chosen {
            out.insert(c.path.clone(), e.clone());
        }
    }
    if !folders.is_empty() {
        for (side, theirs) in [(&m.ours, false), (&m.theirs, true)] {
            for (p, e) in side {
                let root = std::iter::once(p.clone())
                    .chain(p.parents())
                    .find_map(|d| folders.get(&d));
                if root == Some(&theirs) {
                    out.insert(p.clone(), e.clone());
                }
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn files(l: &[(&str, &str)]) -> Files {
        l.iter()
            .map(|(p, v)| {
                let (kind, v) = match v.split_at(1) {
                    ("*", r) => (Kind::Exec, r),
                    ("@", r) => (Kind::Symlink, r),
                    _ => (Kind::File, *v),
                };
                let e = Entry {
                    kind,
                    oid: v.to_string(),
                };
                (RelPath::new(p.as_bytes()).unwrap(), e)
            })
            .collect()
    }

    fn run(b: &[(&str, &str)], o: &[(&str, &str)], t: &[(&str, &str)]) -> (Merged, Files, Files) {
        renamed(b, o, t, &[], &[])
    }

    fn renamed(
        b: &[(&str, &str)],
        o: &[(&str, &str)],
        t: &[(&str, &str)],
        ours: &[(&str, &str)],
        theirs: &[(&str, &str)],
    ) -> (Merged, Files, Files) {
        let (b, o, t) = (files(b), files(o), files(t));
        let r = |l: &[(&str, &str)]| -> Renames {
            let p = |s: &str| RelPath::new(s.as_bytes()).unwrap();
            l.iter().map(|(a, b)| (p(a), p(b))).collect()
        };
        let m = merge(&b, &o, &t, (&r(ours), &r(theirs)), |b, o, t| {
            Ok(if o.starts_with("bin") || t.starts_with("bin") {
                Text::Impossible
            } else if b.is_none() || o.contains('!') {
                Text::Marked {
                    ours: o.to_string(),
                    theirs: t.to_string(),
                    both: format!("<{o}|{t}>"),
                }
            } else {
                Text::Clean(format!("{o}+{t}"))
            })
        })
        .unwrap();
        (m, o, t)
    }

    fn whys(m: &Merged) -> Vec<(String, Why)> {
        m.conflicts
            .iter()
            .map(|c| (c.path.to_string(), c.why))
            .collect()
    }

    #[test]
    fn one_sided_changes_need_no_question() {
        let (m, ..) = run(
            &[
                ("same", "1"),
                ("we", "1"),
                ("they", "1"),
                ("wedel", "1"),
                ("theydel", "1"),
                ("gone", "1"),
            ],
            &[
                ("same", "1"),
                ("we", "2"),
                ("they", "1"),
                ("theydel", "1"),
                ("wenew", "1"),
                ("both", "9"),
            ],
            &[
                ("same", "1"),
                ("we", "1"),
                ("they", "2"),
                ("wedel", "1"),
                ("theynew", "1"),
                ("both", "9"),
            ],
        );
        assert_eq!(whys(&m), []);
        assert_eq!(
            m.files,
            files(&[
                ("same", "1"),
                ("we", "2"),
                ("they", "2"),
                ("wenew", "1"),
                ("theynew", "1"),
                ("both", "9")
            ])
        );
    }

    #[test]
    fn changes_on_both_sides_merge_or_ask() {
        let (m, ..) = run(
            &[
                ("ok", "1"),
                ("lines", "1"),
                ("del1", "1"),
                ("del2", "1"),
                ("pic", "1"),
                ("ln", "@1"),
            ],
            &[
                ("ok", "2"),
                ("lines", "2!"),
                ("del1", "2"),
                ("pic", "bin2"),
                ("ln", "@2"),
                ("add", "2"),
            ],
            &[
                ("ok", "3"),
                ("lines", "3"),
                ("del2", "3"),
                ("pic", "bin3"),
                ("ln", "@3"),
                ("add", "3"),
            ],
        );
        assert_eq!(m.files, files(&[("ok", "2+3")]));
        assert_eq!(
            whys(&m),
            [
                ("add".into(), Why::Lines),
                ("del1".into(), Why::TheyDeleted),
                ("del2".into(), Why::WeDeleted),
                ("lines".into(), Why::Lines),
                ("ln".into(), Why::Whole),
                ("pic".into(), Why::Whole),
            ]
        );
        let ours = resolve(&m, |_| Pick::Ours);
        assert_eq!(ours[&RelPath::new(b"lines").unwrap()].oid, "2!");
        assert!(!ours.contains_key(&RelPath::new(b"del2").unwrap()));
        let theirs = resolve(&m, |_| Pick::Theirs);
        assert!(!theirs.contains_key(&RelPath::new(b"del1").unwrap()));
        assert_eq!(theirs[&RelPath::new(b"del2").unwrap()].oid, "3");
        let both = resolve(&m, |_| Pick::Both);
        assert_eq!(both[&RelPath::new(b"lines").unwrap()].oid, "<2!|3>");
        // Nothing to mark in a picture: ours stays.
        assert_eq!(both[&RelPath::new(b"pic").unwrap()].oid, "bin2");
    }

    #[test]
    fn the_executable_bit_merges_with_the_content() {
        let (m, ..) = run(&[("s", "1")], &[("s", "2")], &[("s", "*1")]);
        assert_eq!(m.files, files(&[("s", "*2")]));
        let (m, ..) = run(&[("s", "*1")], &[("s", "1")], &[("s", "*2")]);
        assert_eq!(m.files, files(&[("s", "2")]));
        let (m, ..) = run(&[("s", "1")], &[("s", "*2")], &[("s", "3")]);
        assert_eq!(m.files, files(&[("s", "*2+3")]));
    }

    #[test]
    fn a_file_against_a_folder_is_one_question() {
        // They replaced the file by a folder, untouched here: no question.
        let (m, ..) = run(&[("a", "1")], &[("a", "1")], &[("a/x", "1")]);
        assert_eq!((whys(&m), m.files), (vec![], files(&[("a/x", "1")])));
        // We added a file, they a folder.
        let (m, o, t) = run(
            &[("k", "1")],
            &[("k", "1"), ("a", "1")],
            &[("k", "1"), ("a/x", "1"), ("a/y/z", "1")],
        );
        assert_eq!(whys(&m), [("a".into(), Why::FileOrFolder)]);
        assert_eq!(resolve(&m, |_| Pick::Ours), o);
        assert_eq!(resolve(&m, |_| Pick::Theirs), t);
        // We edited the file they turned into a folder.
        let (m, o, t) = run(&[("a", "1")], &[("a", "2")], &[("a/x", "1")]);
        assert_eq!(resolve(&m, |_| Pick::Ours), o);
        assert_eq!(resolve(&m, |_| Pick::Theirs), t);
    }

    #[test]
    fn a_rename_and_a_change_meet_at_the_new_name() {
        let (m, ..) = renamed(
            &[("a", "1")],
            &[("b", "1")],
            &[("a", "2")],
            &[("a", "b")],
            &[],
        );
        assert_eq!((whys(&m), m.files), (vec![], files(&[("b", "2")])));
        let (m, ..) = renamed(
            &[("a", "1")],
            &[("a", "2")],
            &[("b", "3")],
            &[],
            &[("a", "b")],
        );
        assert_eq!((whys(&m), m.files), (vec![], files(&[("b", "2+3")])));
        // The new name is taken here: nothing is guessed.
        let (m, o, _) = renamed(
            &[("a", "1")],
            &[("a", "2"), ("b", "7")],
            &[("b", "1")],
            &[],
            &[("a", "b")],
        );
        assert_eq!(
            whys(&m),
            [("a".into(), Why::TheyDeleted), ("b".into(), Why::Lines)]
        );
        assert_eq!(resolve(&m, |_| Pick::Ours), o);
        // Renamed differently on both sides, unchanged otherwise.
        let (m, ..) = renamed(
            &[("a", "1")],
            &[("b", "1")],
            &[("c", "1")],
            &[("a", "b")],
            &[("a", "c")],
        );
        assert_eq!(m.files, files(&[("b", "1"), ("c", "1")]));
    }

    /// Every small case: choosing one side everywhere gives that side wherever it changed
    /// something, no change is lost silently, and the result can exist on a disk.
    #[test]
    fn no_change_is_lost_whatever_the_sides_did() {
        let mut seed = 0x9e37_79b9_7f4a_7c15_u64;
        let mut next = |n: u64| {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            (seed % n) as usize
        };
        let paths = ["a", "a/x", "a/x/1", "a/y", "b", "b/z", "c"];
        let vals = ["1", "2", "3!", "*1", "@1", "bin"];
        for _ in 0..60_000 {
            let mut side = || {
                let mut l: Vec<(&str, &str)> = vec![];
                for p in paths {
                    let inside = l.iter().any(|(q, _)| p.starts_with(&format!("{q}/")));
                    if !inside && next(2) == 0 {
                        l.push((p, vals[next(6)]));
                    }
                }
                l
            };
            let (bl, ol, tl) = (side(), side(), side());
            let (m, o, t) = run(&bl, &ol, &tl);
            let b = files(&bl);
            for (pick, mine, other) in [(Pick::Ours, &o, &t), (Pick::Theirs, &t, &o)] {
                let r = resolve(&m, |_| pick);
                let case = format!("{bl:?}\n{ol:?}\n{tl:?}\n{pick:?} -> {r:?}");
                assert!(
                    !r.keys().any(|p| p.parents().any(|d| r.contains_key(&d))),
                    "{case}"
                );
                for p in b.keys().chain(o.keys()).chain(t.keys()) {
                    let (b, x, y, r) = (b.get(p), mine.get(p), other.get(p), r.get(p));
                    if x != b && y == b {
                        // Only this side touched the path. A folder question may still
                        // cover it, but then this side is what was chosen.
                        assert_eq!(r, x, "{p}: {case}");
                    }
                }
            }
        }
    }
}
