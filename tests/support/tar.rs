//! Writes tar archives with entries a normal user cannot create on disk (device nodes,
//! `trusted.*` attributes), for image layer tests.

pub enum Kind<'a> {
    File(&'a str),
    Dir,
    /// An overlayfs whiteout: character device 0/0.
    Whiteout,
}

pub struct Entry<'a> {
    pub path: &'a str,
    pub kind: Kind<'a>,
    pub uid: u32,
    /// An overlayfs opaque directory: hides the lower layer's content.
    pub opaque: bool,
}

fn header(path: &str, typ: u8, size: usize, uid: u32, mode: u32) -> Vec<u8> {
    let mut h = vec![0u8; 512];
    let mut put = |at: usize, s: &str| h[at..at + s.len()].copy_from_slice(s.as_bytes());
    put(0, path);
    put(100, &format!("{mode:07o}"));
    put(108, &format!("{uid:07o}"));
    put(116, &format!("{uid:07o}"));
    put(124, &format!("{size:011o}"));
    put(136, "00000000000");
    put(148, "        ");
    put(257, "ustar\0");
    put(263, "00");
    put(329, "0000000");
    put(337, "0000000");
    h[156] = typ;
    let sum: u32 = h.iter().map(|b| *b as u32).sum();
    h[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
    h
}

fn padded(out: &mut Vec<u8>, data: &[u8]) {
    out.extend_from_slice(data);
    out.resize(out.len().next_multiple_of(512), 0);
}

pub fn archive(entries: &[Entry]) -> Vec<u8> {
    let mut out = vec![];
    for e in entries {
        if e.opaque {
            let body = "SCHILY.xattr.trusted.overlay.opaque=y\n";
            // The record's length counts its own digits.
            let rec = format!("{} {body}", body.len() + 3);
            assert_eq!(rec.len(), body.len() + 3);
            out.extend(header("pax", b'x', rec.len(), 0, 0o644));
            padded(&mut out, rec.as_bytes());
        }
        match e.kind {
            Kind::File(text) => {
                out.extend(header(e.path, b'0', text.len(), e.uid, 0o644));
                padded(&mut out, text.as_bytes());
            }
            Kind::Dir => out.extend(header(e.path, b'5', 0, e.uid, 0o755)),
            Kind::Whiteout => out.extend(header(e.path, b'3', 0, e.uid, 0)),
        }
    }
    out.resize(out.len() + 1024, 0);
    out
}
