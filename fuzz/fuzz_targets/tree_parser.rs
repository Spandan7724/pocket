//! `git ls-tree` output of a tree a VM made, and the symlinks in it: whatever comes out must
//! be safe to write below the project folder.
#![no_main]

use libfuzzer_sys::fuzz_target;
use pocket_git::files::{Kind, RelPath, parse_ls_tree};
use pocket_git::write::link_escapes;

fuzz_target!(|data: &[u8]| {
    if let Some(p) = RelPath::new(data) {
        safe(&p);
    }
    let Ok(l) = parse_ls_tree(data) else { return };
    for (p, e) in &l.files {
        safe(p);
        assert!(matches!(e.oid.len(), 40 | 64));
        assert!(p.parents().all(|d| !l.files.contains_key(&d)));
        let _ = pocket_git::rules::secret(p);
        let _ = pocket_git::rules::runs_by_itself(p, Kind::File);
        assert!(!p.to_string().contains(char::is_control));
    }
    let mid = data.len() / 2;
    if let Some(p) = RelPath::new(&data[..mid])
        && !link_escapes(&p, &data[mid..])
    {
        let target = &data[mid..];
        assert!(!target.starts_with(b"/"));
        let mut depth = p.parents().count() as i64;
        for part in target.split(|b| *b == b'/') {
            depth += match part {
                b"" | b"." => 0,
                b".." => -1,
                _ => 1,
            };
            assert!(depth >= 0);
        }
    }
});

fn safe(p: &RelPath) {
    let b = p.bytes();
    assert!(!b.is_empty() && !b.starts_with(b"/") && !b.contains(&0));
    for name in b.split(|c| *c == b'/') {
        assert!(!matches!(name, b"" | b"." | b".."));
        assert!(!name.eq_ignore_ascii_case(b".git"));
    }
}
