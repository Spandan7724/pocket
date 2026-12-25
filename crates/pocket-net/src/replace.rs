//! Replaces values in a stream, also where one is split over several parts.

pub(crate) struct Replace {
    /// Longest first; both of a pair have the same length.
    pairs: Vec<(Vec<u8>, Vec<u8>)>,
    starts: [bool; 256],
    /// The end of what came so far, while it could be the start of a value.
    held: Vec<u8>,
}

impl Replace {
    pub(crate) fn new(mut pairs: Vec<(Vec<u8>, Vec<u8>)>) -> Replace {
        pairs.retain(|(a, b)| !a.is_empty() && a.len() == b.len());
        pairs.sort_by_key(|(a, _)| std::cmp::Reverse(a.len()));
        let mut starts = [false; 256];
        for (a, _) in &pairs {
            starts[a[0] as usize] = true;
        }
        Replace {
            pairs,
            starts,
            held: vec![],
        }
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.pairs.is_empty()
    }

    /// The next part, without an end that has to wait for more.
    pub(crate) fn push(&mut self, data: &[u8]) -> Vec<u8> {
        let mut buf = std::mem::take(&mut self.held);
        buf.extend_from_slice(data);
        let waits = self.replace(&mut buf, true);
        self.held = buf.split_off(waits);
        buf
    }

    /// What still waits, once nothing more comes.
    pub(crate) fn end(&mut self) -> Vec<u8> {
        let mut buf = std::mem::take(&mut self.held);
        self.replace(&mut buf, false);
        buf
    }

    /// Something whole, apart from the stream.
    pub(crate) fn all(&self, data: &[u8]) -> Vec<u8> {
        let mut buf = data.to_vec();
        self.replace(&mut buf, false);
        buf
    }

    /// Returns where a value starts that may go on after the end, if `more` comes.
    fn replace(&self, buf: &mut [u8], more: bool) -> usize {
        let mut i = 0;
        while i < buf.len() {
            let rest = &mut buf[i..];
            if !self.starts[rest[0] as usize] {
                i += 1;
                continue;
            }
            let longer = |(a, _): &(Vec<u8>, Vec<u8>)| a.len() > rest.len() && a.starts_with(rest);
            if more && self.pairs.iter().any(longer) {
                return i;
            } else if let Some((a, b)) = self.pairs.iter().find(|(a, _)| rest.starts_with(a)) {
                rest[..a.len()].copy_from_slice(b);
                i += a.len();
            } else {
                i += 1;
            }
        }
        buf.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn r() -> Replace {
        Replace::new(vec![
            (b"ababREAL".to_vec(), b"standin1".to_vec()),
            (b"ababREAL-long".to_vec(), b"standin1-more".to_vec()),
        ])
    }

    #[test]
    fn a_value_is_found_however_it_is_split() {
        let text = b"x ababababREAL, aababREAL-long; ababREA ababREAL";
        let want = b"x ababstandin1, astandin1-more; ababREA standin1";
        for a in 0..=text.len() {
            for b in a..=text.len() {
                let mut r = r();
                let mut out = r.push(&text[..a]);
                out.extend(r.push(&text[a..b]));
                out.extend(r.push(&text[b..]));
                out.extend(r.end());
                assert_eq!(out, want, "{}", String::from_utf8_lossy(&out));
            }
        }
        assert_eq!(r().all(text), want);
    }

    #[test]
    fn only_a_possible_start_waits() {
        let mut r = r();
        assert_eq!(r.push(b"data: abab\n\n"), b"data: abab\n\n");
        assert_eq!(r.push(b"data: abab"), b"data: ");
        assert_eq!(r.end(), b"abab");
    }
}
