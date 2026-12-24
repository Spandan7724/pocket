//! Scrollback for a client that attaches later. Questions a program asked its terminal are
//! left out: they were answered then, and the new terminal would answer them again, into
//! whatever reads input now. Live output is never touched.

fn csi_asks(params: &[u8], inter: &[u8], last: u8) -> bool {
    let first = || params.split(|b| *b == b';').next().unwrap_or(&[]);
    match (last, inter) {
        // Device attributes: primary, secondary, tertiary. `?…c` is an answer.
        (b'c', b"") => matches!(params, b"" | b"0" | b">" | b">0" | b"=" | b"=0"),
        // Status and cursor reports; `>…n` sets key modifiers.
        (b'n', b"") => params.first().is_some_and(|b| *b != b'>'),
        // Terminal name and version.
        (b'q', b"") => params.first() == Some(&b'>'),
        // Mode state (DECRQM).
        (b'p', b"$") => true,
        // Kitty keyboard flags.
        (b'u', b"") => params == b"?",
        // Key modifier options.
        (b'm', b"") => params.first() == Some(&b'?'),
        // Window reports.
        (b't', b"") => matches!(
            first(),
            b"11" | b"13" | b"14" | b"15" | b"16" | b"18" | b"19" | b"20" | b"21"
        ),
        (b'x', b"") => matches!(params, b"" | b"0" | b"1"),
        _ => false,
    }
}

/// End of the escape string starting at `at` (after its introducer) and of its content.
fn string_end(d: &[u8], at: usize, bel: bool) -> Option<(usize, usize)> {
    let mut i = at;
    while i < d.len() {
        match d[i] {
            0x07 if bel => return Some((i, i + 1)),
            0x1b if d.get(i + 1) == Some(&b'\\') => return Some((i, i + 2)),
            _ => i += 1,
        }
    }
    None
}

pub fn without_queries(d: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(d.len());
    let mut i = 0;
    while i < d.len() {
        // ENQ asks for the answerback string.
        if d[i] == 0x05 {
            i += 1;
            continue;
        }
        if d[i] != 0x1b {
            out.push(d[i]);
            i += 1;
            continue;
        }
        let end = match d.get(i + 1) {
            Some(b'[') => {
                let p = i + 2;
                let run = |from: usize, lo: u8, hi: u8| {
                    from + d[from..]
                        .iter()
                        .take_while(|b| (lo..=hi).contains(*b))
                        .count()
                };
                let q = run(p, 0x30, 0x3f);
                let r = run(q, 0x20, 0x2f);
                d.get(r)
                    .filter(|last| csi_asks(&d[p..q], &d[q..r], **last))
                    .map(|_| r + 1)
            }
            // Colours, palette, clipboard: `…;?`.
            Some(b']') => string_end(d, i + 2, true)
                .filter(|(e, _)| d[i + 2..*e].ends_with(b";?"))
                .map(|(_, e)| e),
            // Terminfo (XTGETTCAP) and settings (DECRQSS).
            Some(b'P') if d[i + 2..].starts_with(b"+q") || d[i + 2..].starts_with(b"$q") => {
                string_end(d, i + 2, false).map(|(_, e)| e)
            }
            _ => None,
        };
        match end {
            Some(e) => i = e,
            None => {
                out.push(0x1b);
                i += 1;
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::without_queries;

    #[test]
    fn questions_go_and_everything_else_stays() {
        for ask in [
            &b"\x1b[c"[..],
            b"\x1b[0c",
            b"\x1b[>c",
            b"\x1b[=0c",
            b"\x1b[5n",
            b"\x1b[6n",
            b"\x1b[?6n",
            b"\x1b[>0q",
            b"\x1b[?2026$p",
            b"\x1b[?u",
            b"\x1b[?4m",
            b"\x1b[14t",
            b"\x1b[18;1t",
            b"\x1b]11;?\x07",
            b"\x1b]4;1;?\x1b\\",
            b"\x1b]52;c;?\x07",
            b"\x1bP+q696e646e\x1b\\",
            b"\x1bP$qm\x1b\\",
            b"\x05",
        ] {
            let all = [b"a\x1b[1m", ask, b"\x1b[0mb"].concat();
            assert_eq!(without_queries(&all), b"a\x1b[1m\x1b[0mb", "{ask:?}");
        }
        for keep in [
            &b"\x1b[?1;2c"[..],
            b"\x1b[1;31mred\x1b[m",
            b"\x1b[>4;1m",
            b"\x1b[>4;2n",
            b"\x1b[=1;1u",
            b"\x1b[>1u",
            b"\x1b[<u",
            b"\x1b[2 q",
            b"\x1b[!p",
            b"\x1b[8;24;80t",
            b"\x1b[22;0t",
            b"\x1b]0;is it?\x07",
            b"\x1b]11;#000000\x07",
            b"\x1b]52;c;aGk=\x07",
            b"\x1bPq#0;2;0;0;0\x1b\\",
            b"\x1b[?2004h\x1b(B\x1b7\x1b8",
            "ünïcödé\r\n".as_bytes(),
            // Cut off at the end: the rest arrives live.
            b"\x1b[",
            b"\x1b[?",
            b"\x1b]11;?",
            b"\x1bP+q69",
            b"\x1b",
        ] {
            assert_eq!(without_queries(keep), keep, "{keep:?}");
        }
    }
}
