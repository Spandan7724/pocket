use std::collections::HashSet;
pub const MAX_COMMANDS: usize = 64 * 1024;
#[derive(Debug, PartialEq, Eq)]
pub struct Command {
    pub old: String,
    pub new: String,
    pub refname: String,
}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct Push {
    pub cmds: Vec<Command>,
    pub caps: Vec<String>,
}

/// Length of the packet at the start of `b`: `Some(0)` ends a list, `None` is not a length.
pub fn pkt_len(b: &[u8; 4]) -> Option<usize> {
    if !b.iter().all(u8::is_ascii_hexdigit) {
        return None;
    }
    let n = usize::from_str_radix(std::str::from_utf8(b).ok()?, 16).ok()?;
    (n == 0 || n >= 4).then_some(n)
}

/// What git itself accepts as the name of a ref.
fn valid_ref(r: &str) -> bool {
    r.starts_with("refs/")
        && !r.ends_with('.')
        && !r.contains("..")
        && !r.contains("@{")
        && !r
            .bytes()
            .any(|b| b <= b' ' || b == 0x7f || b"~^:?*[\\".contains(&b))
        && r.split('/')
            .all(|p| !p.is_empty() && !p.starts_with('.') && !p.ends_with(".lock"))
}

/// The ref updates at the start of a receive-pack request. Every line must be understood: what
/// is skipped here could still be a command to the server. The error comes with the
/// capabilities, as far as they were read, so that it can be answered in git's own terms.
pub fn parse_commands(body: &[u8], complete: bool) -> Result<Push, (&'static str, Push)> {
    let mut p = Push::default();
    match read_commands(body, complete, &mut p) {
        Ok(()) => Ok(p),
        Err(why) => Err((why, p)),
    }
}

fn read_commands(body: &[u8], complete: bool, p: &mut Push) -> Result<(), &'static str> {
    const BAD: &str = "malformed push request";
    let short = if complete || body.len() < MAX_COMMANDS {
        BAD
    } else {
        "push command list too large"
    };
    let id = |s: &str| (s.len() == 40 || s.len() == 64) && s.bytes().all(|b| b.is_ascii_hexdigit());
    let mut refs = HashSet::new();
    let mut i = 0;
    loop {
        let len = pkt_len(body.get(i..i + 4).ok_or(short)?.try_into().unwrap()).ok_or(BAD)?;
        if len == 0 {
            // git asks with an empty list whether a login is needed; it has nothing after it.
            return if p.cmds.is_empty() && !(i == 0 && complete && body.len() == 4) {
                Err(BAD)
            } else {
                Ok(())
            };
        }
        let line = body.get(i + 4..i + len).ok_or(short)?;
        i += len;
        let line = line.strip_suffix(b"\n").unwrap_or(line);
        let (text, caps) = match line.iter().position(|b| *b == 0) {
            Some(z) => (&line[..z], Some(&line[z + 1..])),
            None => (line, None),
        };
        if let Some(c) = caps {
            if !p.caps.is_empty() || !p.cmds.is_empty() {
                return Err(BAD);
            }
            let c = std::str::from_utf8(c).map_err(|_| BAD)?;
            p.caps = c.split_ascii_whitespace().map(String::from).collect();
        }
        let text = std::str::from_utf8(text).map_err(|_| BAD)?;
        if text.starts_with("push-cert") {
            return Err("signed pushes are not possible from a VM; push with --no-signed");
        }
        if let Some(s) = text.strip_prefix("shallow ") {
            if caps.is_some() || !id(s) {
                return Err(BAD);
            }
            continue;
        }
        let mut f = text.split(' ');
        let (Some(old), Some(new), Some(r), None) = (f.next(), f.next(), f.next(), f.next()) else {
            return Err(BAD);
        };
        if !id(old) || !id(new) || old.len() != new.len() || !valid_ref(r) || !refs.insert(r) {
            return Err(BAD);
        }
        p.cmds.push(Command {
            old: old.into(),
            new: new.into(),
            refname: r.into(),
        });
    }
}
