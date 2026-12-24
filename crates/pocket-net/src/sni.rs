//! Server name from a TLS ClientHello (RFC 8446 §4.1.2, RFC 6066 §3). Input is hostile:
//! every length is bounds-checked; anything unexpected yields `None`.

fn take<'a>(b: &mut &'a [u8], n: usize) -> Option<&'a [u8]> {
    if b.len() < n {
        return None;
    }
    let (h, t) = b.split_at(n);
    *b = t;
    Some(h)
}

fn u8_(b: &mut &[u8]) -> Option<usize> {
    take(b, 1).map(|x| x[0] as usize)
}

fn u16_(b: &mut &[u8]) -> Option<usize> {
    take(b, 2).map(|x| u16::from_be_bytes([x[0], x[1]]) as usize)
}

/// What the first bytes of a connection are.
#[derive(Debug, PartialEq, Eq)]
pub enum Greeting {
    NotTls,
    /// The start of a TLS greeting; the rest is still to come.
    Partial,
    Malformed,
    Hello(Option<String>),
}

/// Longer greetings are refused; real ones stay below 4 KiB, also with post-quantum keys.
const MAX_HELLO: usize = 64 * 1024;

/// A ClientHello may arrive in any number of reads and TLS records.
pub fn greeting(data: &[u8]) -> Greeting {
    match data {
        [] | [0x16] => return Greeting::Partial,
        [0x16, 3, ..] => {}
        _ => return Greeting::NotTls,
    }
    let mut b = data;
    let mut hs = Vec::new();
    loop {
        if let [1, a, x, y, ..] = hs[..] {
            let n = u32::from_be_bytes([0, a, x, y]) as usize;
            if n > MAX_HELLO {
                return Greeting::Malformed;
            }
            if hs.len() >= 4 + n {
                return hello_name(&hs[4..4 + n]).map_or(Greeting::Malformed, Greeting::Hello);
            }
        } else if hs.first().is_some_and(|t| *t != 1) || data.len() > 2 * MAX_HELLO {
            return Greeting::Malformed;
        }
        let Some(head) = take(&mut b, 5) else {
            return Greeting::Partial;
        };
        let len = u16::from_be_bytes([head[3], head[4]]) as usize;
        if head[0] != 0x16 || len == 0 {
            return Greeting::Malformed;
        }
        let part = len.min(b.len());
        hs.extend_from_slice(take(&mut b, part).unwrap_or_default());
    }
}

/// The host name in the body of a ClientHello; `None` if it is malformed.
fn hello_name(mut hs: &[u8]) -> Option<Option<String>> {
    take(&mut hs, 2 + 32)?;
    let sid = u8_(&mut hs)?;
    take(&mut hs, sid)?;
    let cs = u16_(&mut hs)?;
    take(&mut hs, cs)?;
    let comp = u8_(&mut hs)?;
    take(&mut hs, comp)?;
    if hs.is_empty() {
        return Some(None);
    }
    let ext_len = u16_(&mut hs)?;
    let mut exts = take(&mut hs, ext_len)?;
    while !exts.is_empty() {
        let ty = u16_(&mut exts)?;
        let len = u16_(&mut exts)?;
        let mut e = take(&mut exts, len)?;
        if ty != 0 {
            continue;
        }
        let list_len = u16_(&mut e)?;
        let mut list = take(&mut e, list_len)?;
        while !list.is_empty() {
            let kind = u8_(&mut list)?;
            let n = u16_(&mut list)?;
            let name = take(&mut list, n)?;
            if kind == 0 {
                let s = std::str::from_utf8(name).ok()?;
                let ok = !s.is_empty() && s.len() <= 253 && s.bytes().all(|c| c.is_ascii_graphic());
                return ok.then(|| Some(s.to_string()));
            }
        }
    }
    Some(None)
}

#[cfg(test)]
pub(crate) fn client_hello(name: &str) -> Vec<u8> {
    let mut sni = vec![0u8];
    sni.extend((name.len() as u16).to_be_bytes());
    sni.extend(name.as_bytes());
    let mut list = (sni.len() as u16).to_be_bytes().to_vec();
    list.extend(sni);
    let mut ext = 0u16.to_be_bytes().to_vec();
    ext.extend((list.len() as u16).to_be_bytes());
    ext.extend(list);
    let mut body = vec![3, 3];
    body.extend([7u8; 32]);
    body.push(0);
    body.extend(2u16.to_be_bytes());
    body.extend([0x13, 0x01]);
    body.extend([1, 0]);
    body.extend((ext.len() as u16).to_be_bytes());
    body.extend(ext);
    let mut hs = vec![1, 0];
    hs.extend((body.len() as u16).to_be_bytes());
    hs.extend(body);
    let mut rec = vec![0x16, 3, 1];
    rec.extend((hs.len() as u16).to_be_bytes());
    rec.extend(hs);
    rec
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_sni_and_survives_garbage() {
        let h = client_hello("example.com");
        let found = Greeting::Hello(Some("example.com".into()));
        assert_eq!(greeting(&h), found);
        for cut in 0..h.len() {
            assert_eq!(greeting(&h[..cut]), Greeting::Partial, "{cut}");
        }
        // One byte of the greeting per record.
        let split: Vec<u8> = h[5..].iter().flat_map(|b| [0x16, 3, 1, 0, 1, *b]).collect();
        assert_eq!(greeting(&split), found);
        for cut in 0..split.len() {
            assert_eq!(greeting(&split[..cut]), Greeting::Partial, "{cut}");
        }
        assert_eq!(greeting(b"GET / HTTP/1.1\r\n"), Greeting::NotTls);
        assert_eq!(greeting(&[0x16, 3, 1, 0, 0]), Greeting::Malformed);
        assert_eq!(
            greeting(&[0x16, 3, 1, 0, 4, 1, 255, 0, 0]),
            Greeting::Malformed
        );
        let mut x: u32 = 1;
        for _ in 0..20000 {
            let buf: Vec<u8> = (0..64)
                .map(|_| {
                    x ^= x << 13;
                    x ^= x >> 17;
                    x ^= x << 5;
                    x as u8
                })
                .collect();
            let mut b = vec![0x16, 3, 1, 0, 60, 1];
            b.extend(buf);
            let _ = greeting(&b);
        }
    }
}
