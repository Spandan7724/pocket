use std::io;
pub fn invalid(reason: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, reason)
}

// Inspect raw headers before tar allocates long names, PAX records or sparse maps.
pub fn check_headers(
    file: impl io::Read + io::Seek,
    count: &mut usize,
    bytes: &mut u64,
) -> io::Result<()> {
    let mut ar = tar::Archive::new(file);
    for e in ar.entries_with_seek()?.raw(true) {
        let mut e = e?;
        *count += 1;
        if *count > 500_000 {
            return Err(invalid("image has too many entries"));
        }
        match e.header().entry_type().as_byte() {
            b'S' => return Err(invalid("sparse files are unsupported")),
            k @ (b'L' | b'K' | b'x' | b'g') => {
                if e.size() > 1 << 20 {
                    return Err(invalid("oversized tar extension"));
                }
                *bytes += e.size();
                if *bytes > 32 << 20 {
                    return Err(invalid("too much tar metadata"));
                }
                if matches!(k, b'x' | b'g')
                    && let Some(fields) = e.pax_extensions()?
                {
                    for f in fields {
                        let f = f?;
                        let k = f.key_bytes();
                        if k == b"size" || k.starts_with(b"GNU.sparse.") {
                            return Err(invalid("unsupported PAX size override or sparse file"));
                        }
                    }
                }
            }
            _ => {}
        }
    }
    Ok(())
}
