//! Telling keys and passwords from other text in settings that go into a VM.

use std::cell::Cell;
use std::ops::Range;

/// Whether a setting of this name usually holds a secret.
pub fn secret_name(name: &str) -> bool {
    let k = name.to_ascii_lowercase().replace(['-', '_', '.'], "");
    // They say where a secret is, or how it is kept (Codex's `bearer_token_env_var`).
    let about = [
        "store", "storage", "envvar", "env", "envkey", "file", "path", "url", "type", "limit",
        "budget", "count", "stdin",
    ];
    if about.iter().any(|w| k.ends_with(w)) || k.contains("tokeniz") || k.contains("publickey") {
        return false;
    }
    [
        "token",
        "secret",
        "password",
        "passwd",
        "passphrase",
        "apikey",
        "accesskey",
        "authorization",
        "credential",
        "privatekey",
        "cookie",
        "bearer",
    ]
    .iter()
    .any(|w| k.contains(w))
}

/// Like [`secret_name`], with the shorter names that variables have.
pub fn secret_var(name: &str) -> bool {
    let up = name.to_ascii_uppercase();
    let mut parts = up.rsplit(['_', '-']);
    let last = parts.next().unwrap_or(&up);
    // `CACHE_KEY`, `leader_key`
    const OPEN: [&str; 9] = [
        "CACHE",
        "SORT",
        "PRIMARY",
        "PUBLIC",
        "FOREIGN",
        "PARTITION",
        "HOT",
        "LEADER",
        "PREFIX",
    ];
    let open = parts.next().is_some_and(|p| OPEN.contains(&p));
    secret_name(name)
        || (up.contains(['_', '-'])
            && !open
            && ["KEY", "PASS", "PAT", "PW", "PWD", "PSK", "AUTH", "DSN"].contains(&last))
        || ["PASS", "PASSPHRASE", "PAT"].contains(&up.as_str())
}

/// Whether an address in the text has a secret in it, such as `?api_key=abc`.
pub fn in_address(text: &str) -> bool {
    let mut out = vec![];
    let steps = Steps::of(text.len());
    addresses(text, &mut out, &steps);
    !out.is_empty() || steps.over()
}

/// How the keys of well-known services start, and how long the rest is at least.
const SHAPES: &[(&str, usize)] = &[
    ("sk-", 16),
    ("sk_live_", 16),
    ("sk_test_", 16),
    ("rk_live_", 16),
    ("ghp_", 20),
    ("gho_", 20),
    ("ghu_", 20),
    ("ghs_", 20),
    ("ghr_", 20),
    ("github_pat_", 20),
    ("glpat-", 16),
    ("xoxb-", 16),
    ("xoxp-", 16),
    ("xapp-", 16),
    ("AKIA", 16),
    ("ASIA", 16),
    ("AIza", 30),
    ("ya29.", 20),
    ("npm_", 30),
    ("hf_", 20),
    ("gsk_", 20),
    ("xai-", 20),
    ("pypi-", 30),
    ("rt.", 20),
    ("rt_", 20),
    ("eyJ", 40),
    ("rk_test_", 16),
    ("whsec_", 16),
    ("glrt-", 16),
    ("gldt-", 16),
    ("glptt-", 16),
    ("xoxa-", 16),
    ("xoxs-", 16),
    ("xoxe-", 16),
    ("xoxe.", 16),
    ("xoxc-", 16),
    ("xoxd-", 16),
    ("tvly-", 16),
    ("fc-", 24),
    ("ntn_", 20),
    ("lin_api_", 16),
    ("figd_", 16),
    ("sntrys_", 16),
    ("sntryu_", 16),
    ("shpat_", 16),
    ("dckr_pat_", 16),
    ("dop_v1_", 16),
    ("sbp_", 20),
    ("pplx-", 20),
    ("r8_", 20),
    ("ctx7sk-", 16),
    ("SG.", 30),
    ("AGE-SECRET-KEY-", 20),
];

/// Whether the text holds something with the shape of a key.
pub fn has_key(text: &str) -> bool {
    if text.contains("PRIVATE KEY-----") {
        return true;
    }
    let login = |rest: &str| {
        let host = rest
            .split(['/', '?', '#', ' ', '"', '\''])
            .next()
            .unwrap_or("");
        host.rsplit_once('@')
            .and_then(|(who, _)| who.split_once(':'))
            .is_some_and(|(_, pass)| !pass.is_empty() && !reference(pass))
    };
    if text.split("://").skip(1).any(login) {
        return true;
    }
    text.split(|c: char| !in_word(c)).any(shaped)
}

fn in_word(c: char) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.')
}

fn shaped(word: &str) -> bool {
    SHAPES.iter().any(|(start, rest)| {
        word.strip_prefix(start)
            .is_some_and(|r| r.len() >= *rest && mixed(r))
    })
}

fn mixed(s: &str) -> bool {
    s.bytes().any(|b| b.is_ascii_digit()) && s.bytes().any(|b| b.is_ascii_alphabetic())
}

/// `$NAME`, `${NAME}`, `{env:NAME}` and `{file:PATH}` name a secret without holding it.
pub fn reference(value: &str) -> bool {
    let v = value.trim();
    let v = v.strip_prefix("Bearer ").unwrap_or(v);
    let name = |n: &str| !n.is_empty() && n.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_');
    if let Some(inner) = v.strip_prefix("${").and_then(|r| r.strip_suffix('}')) {
        return name(inner);
    }
    if let Some(inner) = v.strip_prefix('{').and_then(|r| r.strip_suffix('}')) {
        return !inner.contains(['{', '}'])
            && (inner.strip_prefix("env:").is_some_and(name) || inner.starts_with("file:"));
    }
    v.strip_prefix('$').is_some_and(name)
}

/// How sure the text around a value has to be.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// Commands, scripts and lists of settings: what follows a name like `API_KEY=` is a value.
    Values,
    /// The same where a value goes on to the end of its line, spaces included.
    Lines,
    /// Source code and prose, where `token: string` is none: the value must look made up, too.
    Prose,
}

impl Kind {
    pub fn of(path: &str, text: &str) -> Kind {
        let name = path.rsplit('/').next().unwrap_or(path).to_ascii_lowercase();
        let end = name.rsplit_once('.').map_or("", |(_, e)| e);
        let script = text
            .strip_prefix("#!")
            .and_then(|t| t.lines().next())
            .is_some_and(|l| l.trim_end().ends_with("sh"));
        if name.starts_with(".env") && end != "envrc"
            || ["env", "yaml", "yml", "ini", "cfg", "conf", "properties"].contains(&end)
        {
            Kind::Lines
        } else if script || ["sh", "bash", "zsh", "fish", "envrc", "netrc", "npmrc"].contains(&end)
        {
            Kind::Values
        } else {
            Kind::Prose
        }
    }
}

/// A secret in a text: what it is called there, and where it stands.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hit {
    pub name: String,
    pub at: Range<usize>,
}

/// How far a search may go in a text. Values can begin inside each other, and a VM can write a file in which they all do.
pub struct Steps(Cell<usize>);

impl Steps {
    pub fn of(len: usize) -> Steps {
        Steps(Cell::new(len * 16 + 4000))
    }

    /// `false` when they are used up.
    pub fn go(&self, n: usize) -> bool {
        let left = self.0.get().checked_sub(n);
        self.0.set(left.unwrap_or(0));
        left.is_some()
    }

    pub fn over(&self) -> bool {
        self.0.get() == 0
    }
}

/// The name of the only hit in a text that took too many steps: all of it counts as a secret.
pub const TANGLED: &str = "text that is too tangled to look for keys in";

/// Whether the text has a private key, not only the line one begins with.
pub fn private_key(text: &str) -> bool {
    text.split("PRIVATE KEY-----").skip(1).any(|t| {
        let t = t.trim_start_matches(|c: char| !c.is_ascii_alphanumeric());
        let n = t
            .bytes()
            .take_while(|b| b.is_ascii_alphanumeric() || b"+/=".contains(b))
            .count();
        let ends = t
            .find("-----END")
            .is_some_and(|i| i > 0 && !t[..i].contains("XXXX"));
        // Encrypted ones have headers first.
        n >= 16 || ends || t.starts_with("Proc-Type")
    })
}

/// Every secret in a text, apart from private keys, in order and without overlaps. `ok`: stand-ins, which may stay.
pub fn find(text: &str, kind: Kind, ok: &[&str]) -> Vec<Hit> {
    let mut out = vec![];
    let steps = Steps::of(text.len());
    named(text, kind, &mut out, &steps);
    options(text, kind, &mut out, &steps);
    addresses(text, &mut out, &steps);
    if steps.over() {
        return vec![Hit {
            name: TANGLED.into(),
            at: 0..text.len(),
        }];
    }
    let mut at = 0;
    for w in text.split(|c: char| !in_word(c)) {
        if shaped(w) && !w.contains("xxxx") {
            out.push(Hit {
                name: "a key".into(),
                at: at..at + w.len(),
            });
        }
        // What separates words can be longer than a byte.
        at += w.len();
        at += text[at..].chars().next().map_or(0, char::len_utf8);
    }
    out.retain(|h| {
        let v = &text[h.at.clone()];
        !ok.iter()
            .any(|k| k.contains(v) || !literal(&v.replace(k, "")))
    });
    // Of those that overlap, the first named one gives the name.
    out.sort_by_key(|h| (h.at.start, h.name == "a key"));
    let mut all: Vec<Hit> = vec![];
    for h in out {
        match all.last_mut() {
            Some(l) if h.at.start < l.at.end => l.at.end = l.at.end.max(h.at.end),
            _ => all.push(h),
        }
    }
    all
}

/// The text with `with` in place of what was found.
pub fn blank(text: &str, hits: &[Hit], with: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut from = 0;
    for h in hits {
        out.push_str(&text[from..h.at.start]);
        out.push_str(with);
        from = h.at.end;
    }
    out.push_str(&text[from..]);
    out
}

/// Whether anything is left of a value without its variables and commands.
pub fn literal(value: &str) -> bool {
    let mut v = bare(value.trim());
    let mut left = false;
    while let Some(c) = v.chars().next() {
        let to = |end: &str| v.find(end).map_or(v.len(), |i| i + end.len());
        let skip = if v.starts_with("$(") {
            closing(v, 1)
        } else if v.starts_with("{{") || v.starts_with("${{") {
            to("}}")
        } else if let Some(name) = v.strip_prefix("${") {
            let end = name.find(['{', '}']).unwrap_or(name.len());
            // `${NAME:-value}`
            if let Some(i) = name[..end].find(":-") {
                v = bare(&name[i + 2..]);
                continue;
            }
            // `${NAME:+${OTHER:-value}}`
            match name[..end].ends_with('$') && name[end..].starts_with('{') {
                true => 2 + end - 1,
                false => (2 + end + 1).min(v.len()),
            }
        } else if v.starts_with("{env:") || v.starts_with("{file:") || template(v) {
            to("}")
        } else if let Some(rest) = v.strip_prefix('`') {
            rest.find('`').map_or(v.len(), |i| i + 2)
        } else if let Some(rest) = v.strip_prefix('$') {
            let name = |c: char| c.is_ascii_alphanumeric() || "_@*#?!:".contains(c);
            1 + rest.find(|c| !name(c)).unwrap_or(v.len() - 1)
        } else if v.starts_with("\\t") || v.starts_with("\\n") {
            2
        } else {
            left |= c.is_alphanumeric();
            c.len_utf8()
        };
        v = &v[skip..];
    }
    left
}

/// A value without `Bearer ` and, as in cookies, without the name in `session=$ID`.
fn bare(v: &str) -> &str {
    let v = scheme(v).1;
    let rest = v.trim_start_matches(in_word).strip_prefix('=');
    rest.filter(|r| r.starts_with(['$', '{'])).unwrap_or(v)
}

/// `{name}` or `{self.name}`
fn template(v: &str) -> bool {
    v.strip_prefix('{').is_some_and(|v| {
        v.starts_with(|c: char| in_word(c) && !c.is_ascii_digit())
            && v.trim_start_matches(in_word).starts_with('}')
    })
}

/// Where the bracket at `open` ends, or the text.
fn closing(v: &str, open: usize) -> usize {
    let mut depth = 0;
    for (i, c) in v.char_indices().skip_while(|(i, _)| *i < open) {
        match c {
            '(' | '{' => depth += 1,
            ')' | '}' => depth -= 1,
            _ => {}
        }
        if depth == 0 {
            return i + 1;
        }
    }
    v.len()
}

/// `Bearer abc` as the length of what is in front, and `abc`.
fn scheme(v: &str) -> (usize, &str) {
    const SCHEMES: [&str; 8] = [
        "bearer", "basic", "token", "bot", "apikey", "api-key", "key", "digest",
    ];
    let known = |s: &&&str| {
        v.get(..s.len()).is_some_and(|v| v.eq_ignore_ascii_case(s)) && v[s.len()..].starts_with(' ')
    };
    let Some(s) = SCHEMES.iter().find(known) else {
        return (0, v);
    };
    let rest = v[s.len()..].trim_start();
    (v.len() - rest.len(), rest)
}

/// Long and mixed as only made-up text is; not a path, an address or a file's checksum.
pub fn random(v: &str) -> bool {
    v.len() >= 32
        && v.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_-+=".contains(&b))
        && v.bytes().filter(u8::is_ascii_digit).count() >= 3
        && v.bytes().any(|b| b.is_ascii_uppercase())
        && v.bytes().any(|b| b.is_ascii_lowercase())
        && !v.starts_with("sha")
}

fn made_up(v: &str, least: usize) -> bool {
    v.len() >= least && mixed(v) && !v.contains(char::is_whitespace) && !v.contains("://")
}

/// Values that are no secret, whatever they are called.
pub fn plain(name: &str, value: &str) -> bool {
    const WORDS: [&str; 26] = [
        "pass",
        "password",
        "true",
        "false",
        "yes",
        "no",
        "on",
        "off",
        "none",
        "null",
        "nil",
        "undefined",
        "auto",
        "default",
        "required",
        "optional",
        "string",
        "str",
        "bearer",
        "basic",
        "oauth",
        "oauth2",
        "file",
        "keyring",
        "changeme",
        "redacted-by-pocket",
    ];
    let v = value.trim();
    let low = v.to_ascii_lowercase();
    let digits = !v.is_empty() && v.bytes().all(|b| b.is_ascii_digit());
    let version = v.contains('.') && v.bytes().all(|b| b.is_ascii_digit() || b == b'.');
    // "PAT" is short for "pattern", too.
    let pattern = name.to_ascii_uppercase().ends_with("PAT") && v.contains(['[', '(', '*', '\\']);
    let n = name.to_ascii_lowercase();
    let path = ["/", "~/", "./", "../"].iter().any(|s| v.starts_with(s))
        && !v.contains(char::is_whitespace)
        && !v.split('/').any(|p| p.len() >= 20 && random(&p.repeat(2)));
    WORDS.contains(&low.as_str())
        || (digits && (v.len() <= 2 || n.contains("tokens") || n.contains("max")))
        || path
        || version
        || pattern
        || low.starts_with("your")
        || low.contains("xxxx")
        || low.starts_with("&lt;")
        || (v.starts_with('<') && v.ends_with('>'))
        || (low.starts_with("http://") || low.starts_with("https://"))
            && !v.contains(char::is_whitespace)
            // Addresses in addresses in addresses are odd enough.
            && v.matches("://").nth(4).is_none()
            && !in_address(v)
}

/// Whether `value` is a secret, going by its name.
fn judge(name: &str, value: &str, kind: Kind, quoted: bool) -> bool {
    if !literal(value) || plain(name, value) {
        return false;
    }
    let strong = secret_name(name);
    let caps = !name.bytes().any(|b| b.is_ascii_lowercase());
    if !strong && !secret_var(name) {
        return kind != Kind::Prose && random(value);
    }
    match kind {
        Kind::Prose if quoted => made_up(value, 8),
        Kind::Prose => {
            let word = |b: u8| b.is_ascii_alphanumeric() || b"_-+/=".contains(&b);
            made_up(value, 16) && value.bytes().all(word)
        }
        _ => strong || caps || made_up(value, 8),
    }
}

/// `NAME=value`, `name: value`, `"name": "value"`, `${NAME:-value}` and lists of them.
fn named(text: &str, kind: Kind, out: &mut Vec<Hit>, steps: &Steps) {
    let b = text.as_bytes();
    let get = |i: usize| b.get(i).copied().unwrap_or(b'\n');
    for i in 1..b.len() {
        let (sep, before, after) = (b[i], b[i - 1], get(i + 1));
        let skip = match sep {
            b'=' => b"=!<>~".contains(&before) || b"=~>".contains(&after),
            b':' => before == b':' || b":=/".contains(&after),
            _ => true,
        };
        if skip {
            continue;
        }
        let mut end = i;
        if sep == b'=' && b"+:".contains(&before) {
            end -= 1;
        }
        let from = end;
        // `"name": `, `config['name'] = `, `name?: `
        while end > 0 && b" \t\"'`\\]?".contains(&b[end - 1]) {
            end -= 1;
        }
        let is_name = |b: u8| b.is_ascii_alphanumeric() || b"_-.".contains(&b);
        let mut start = end;
        while start > 0 && is_name(b[start - 1]) && end - start < 100 {
            start -= 1;
        }
        let name = text[start..end].trim_start_matches(['-', '.']);
        let front = start.checked_sub(1).map_or(b'\n', |i| b[i]);
        let default = front == b'{' && start > 1 && b[start - 2] == b'$';
        if name.is_empty() || front == b'$' || (default && !(sep == b':' && after == b'-')) {
            continue;
        }
        let mut k = i + 1 + usize::from(default);
        let spaced = b" \t".contains(&get(k));
        if spaced && sep == b'=' && kind == Kind::Values && from == end {
            continue;
        }
        while b" \t".contains(&get(k)) && k < b.len() {
            k += 1;
        }
        if get(k) == b'\\' && get(k + 1) == b'\n' {
            k += 2;
            while b" \t".contains(&get(k)) && k < b.len() {
                k += 1;
            }
        }
        // `"no token: log in"`
        let words = sep == b':'
            && spaced
            && b" \t".contains(&front)
            && text[..start]
                .trim_end_matches([' ', '\t'])
                .ends_with(|c: char| c.is_alphanumeric());
        // `f"…"`, `b"…"`
        if get(k).is_ascii_alphabetic() && b"\"'".contains(&get(k + 1)) {
            k += 1;
        }
        let list = match get(k) {
            b'[' => Some(b']'),
            b'(' if !spaced => Some(b')'),
            _ => None,
        };
        k += usize::from(list.is_some());
        loop {
            while list.is_some() && b" \t\n,".contains(&get(k)) && k < b.len() {
                k += 1;
            }
            if k >= b.len() || Some(b[k]) == list {
                break;
            }
            let (v, quoted, next) = value(text, k, default);
            if !steps.go(next.max(v.end) - k + 8) {
                return;
            }
            let (cut, bare) = scheme(&text[v.clone()]);
            let mut at = v.start + cut..v.end;
            // A name that is written like a variable is one, also in prose.
            let set = kind == Kind::Prose
                && sep == b'='
                && !spaced
                && from == end
                && !name.bytes().any(|b| b.is_ascii_lowercase());
            let code = ["process.", "os.", "import.", "self.", "this.", "Deno."];
            let how = match kind {
                Kind::Prose if set && !code.iter().any(|c| bare.starts_with(c)) => Kind::Values,
                k => k,
            };
            // `"NAME="` ends with this quote, it does not begin.
            let closed = quoted && text[v.clone()].starts_with(char::is_whitespace);
            let hit =
                !closed && judge(name, bare, how, quoted) && (!words || quoted || made_up(bare, 8));
            if hit {
                if !quoted && list.is_none() && kind == Kind::Lines {
                    let line = text[at.end..].lines().next().unwrap_or("");
                    if !steps.go(line.len()) {
                        return;
                    }
                    at.end += line.split(" #").next().unwrap_or("").trim_end().len();
                }
                out.push(Hit {
                    name: name.into(),
                    at,
                });
            }
            if list.is_none() || next <= k {
                break;
            }
            k = next;
        }
    }
}

/// The value that starts at `k`: its place without quotes, whether it has some, and what follows.
fn value(text: &str, k: usize, default: bool) -> (Range<usize>, bool, usize) {
    let mut from = k;
    loop {
        let (at, quoted, next) = word(text, from, default);
        // `Bearer abc`
        let more = !quoted && text[at.end..].starts_with(' ') && scheme(&text[from..=at.end]).0 > 0;
        if !more {
            return match from == k {
                true => (at, quoted, next),
                false => (k..at.end, false, next),
            };
        }
        from = at.end + 1;
    }
}

fn word(text: &str, k: usize, default: bool) -> (Range<usize>, bool, usize) {
    let b = text.as_bytes();
    let rest = &text[k..];
    for q in ["\\\"", "\\'", "\"\"\"", "\"", "'", "`"] {
        let Some(inner) = rest.strip_prefix(q) else {
            continue;
        };
        let from = k + q.len();
        let mut i = 0;
        while i < inner.len() && !inner[i..].starts_with(q) {
            let two = inner[i..].starts_with('\\') && !q.starts_with('\\');
            let mut c = inner[i..].chars();
            i += c.next().map_or(1, char::len_utf8);
            if two {
                i += c.next().map_or(0, char::len_utf8);
            }
        }
        return (from..from + i, true, (from + i + q.len()).min(text.len()));
    }
    let mut i = k;
    while i < b.len() {
        if b[i] == b'$' && matches!(b.get(i + 1), Some(b'(' | b'{')) {
            i += closing(&rest[i - k..], 1);
            continue;
        }
        let end = b[i].is_ascii_whitespace()
            || b"\"'`;&|,)}]<>".contains(&b[i])
            || (b[i] == b'\\' && matches!(b.get(i + 1), Some(b'"' | b'\'' | b'n')));
        if end || (default && b[i] == b'}') {
            break;
        }
        i += 1;
    }
    (k..i, false, i)
}

/// `--api-key value`, `curl -u me:value`, `set -gx NAME value`, `sshpass -p value`, `.netrc`.
fn options(text: &str, kind: Kind, out: &mut Vec<Hit>, steps: &Steps) {
    let mut base = 0;
    for line in text.split_inclusive('\n') {
        let mut words: Vec<Range<usize>> = vec![];
        let mut at = 0;
        for w in line.split(char::is_whitespace) {
            let quotes = |c: char| "\"'`\\(){}[];,".contains(c);
            let left = w.len() - w.trim_start_matches(quotes).len();
            let w2 = w.trim_matches(quotes);
            if !w2.is_empty() {
                words.push(base + at + left..base + at + left + w2.len());
            }
            at += w.len();
            at += line[at..].chars().next().map_or(0, char::len_utf8);
        }
        base += line.len();
        let word = |n: usize| words.get(n).map_or("", |r| &text[r.clone()]);
        let any = |names: &[&str]| {
            (0..words.len()).any(|n| names.contains(&word(n).rsplit('/').next().unwrap_or("")))
        };
        let web = any(&["curl", "wget", "http", "https", "xh"]);
        let mut hit = |name: &str, at: Range<usize>, quoted: bool| {
            let v = &text[at.clone()];
            let ok = kind != Kind::Prose || made_up(v, if quoted { 8 } else { 12 });
            if ok && literal(v) && !plain(name, v) {
                out.push(Hit {
                    name: name.into(),
                    at,
                });
            }
        };
        for n in 0..words.len() {
            if steps.over() {
                return;
            }
            let (w, next) = (word(n), words.get(n + 1).cloned());
            let after_quote = |at: usize| {
                at.checked_sub(1)
                    .is_some_and(|i| b"\"'".contains(&text.as_bytes()[i]))
            };
            let whole = |r: Range<usize>| {
                let r = match after_quote(r.start) {
                    true => value(text, r.start - 1, false).0,
                    false => r,
                };
                steps.go(r.len());
                r
            };
            if let Some(name) = w.strip_prefix("--").filter(|w| !w.contains(['=', ':']))
                && !name.starts_with("no-")
                && secret_var(&name.replace('-', "_"))
                && let Some(v) = next.clone()
            {
                let t = &text[v.clone()];
                let shown = t.to_ascii_lowercase().replace('_', "-");
                // A pattern of `case`, or a line of help.
                let after = text.as_bytes().get(words[n].end) == Some(&b')');
                let help = !secret_name(name) && !after_quote(v.start) && !mixed(t);
                if !(t.starts_with('-') || after || help) && !(name.ends_with(&shown) && shown != t)
                {
                    let v = whole(v);
                    let quoted = after_quote(v.start);
                    hit(name, v, quoted);
                }
            }
            let user = match w {
                "-u" | "--user" | "-U" | "--proxy-user" if web => next.clone(),
                _ if web && w.starts_with("-u") && w.contains(':') => {
                    words.get(n).map(|r| r.start + 2..r.end)
                }
                _ => w
                    .strip_prefix("--user=")
                    .filter(|_| web)
                    .and(words.get(n).map(|r| r.start + 7..r.end)),
            };
            if let Some(r) = user
                && let Some((who, _)) = text[r.clone()].split_once(':')
                && !text[r.clone()].contains("://")
            {
                hit("user", r.start + who.len() + 1..r.end, false);
            }
            let program = w.rsplit('/').next().unwrap_or("");
            let sshpass = program == "sshpass";
            if sshpass || ["mysql", "mysqldump", "mariadb"].contains(&program) {
                for m in n + 1..words.len() {
                    if !steps.go(8) {
                        return;
                    }
                    let r = words[m].clone();
                    if word(m) == "-p" && sshpass {
                        if let Some(v) = words.get(m + 1) {
                            hit("password", whole(v.clone()), true);
                        }
                        break;
                    }
                    if word(m).len() > 2 && word(m).starts_with("-p") {
                        hit("password", r.start + 2..r.end, true);
                        break;
                    }
                    if !word(m).starts_with('-') && sshpass {
                        break;
                    }
                }
            }
            if w == "set" && kind != Kind::Prose {
                let mut m = n + 1;
                while word(m).starts_with('-') && steps.go(8) {
                    m += 1;
                }
                let name = word(m);
                if secret_var(name) {
                    for r in words.iter().skip(m + 1) {
                        if !steps.go(r.len() + 8) {
                            return;
                        }
                        // The output of a command.
                        if text.as_bytes()[r.start - 1] == b'(' {
                            break;
                        }
                        hit(name, whole(r.clone()), false);
                        if text[r.end..].starts_with([';', ')']) {
                            break;
                        }
                    }
                }
            }
            if ["password", "passwd"].contains(&w)
                && (n == 0 || ["login", "machine"].contains(&word(n.saturating_sub(2))))
                && kind != Kind::Prose
                && let Some(v) = next
            {
                hit(w, v, false);
            }
        }
    }
}

/// Logins, parameters and the addresses that are a secret as a whole.
fn addresses(text: &str, out: &mut Vec<Hit>, steps: &Steps) {
    let mut push = |name: &str, v: &str| {
        let start = v.as_ptr() as usize - text.as_ptr() as usize;
        out.push(Hit {
            name: name.into(),
            at: start..start + v.len(),
        });
    };
    for (i, _) in text.match_indices("://") {
        let rest = &text[i + 3..];
        let ends = |c: char| c.is_whitespace() || "\"'`<>\\".contains(c);
        let all = &rest[..rest.find(ends).unwrap_or(rest.len())];
        if !steps.go(all.len() + 8) {
            return;
        }
        let (auth, tail) = all.split_at(all.find(['/', '?', '#']).unwrap_or(all.len()));
        let host = match auth.rsplit_once('@') {
            Some((who, host)) => {
                match who.split_once(':') {
                    Some((_, pass)) if literal(pass) && !plain("", pass) => push("login", pass),
                    None if made_up(who, 20) => push("login", who),
                    _ => {}
                }
                host
            }
            None => auth,
        };
        let (path, query) = tail.split_at(tail.find(['?', '#']).unwrap_or(tail.len()));
        for p in query.split(['?', '&', '#', ';']) {
            let Some((k, v)) = p.split_once('=') else {
                continue;
            };
            let k = k.strip_prefix("amp;").unwrap_or(k);
            let v = v.split([')', ']']).next().unwrap_or("");
            let v = v.trim_end_matches([',', '.']);
            let short = ["key", "sig", "signature", "auth", "pwd", "pass", "pw"];
            if (secret_var(k) || short.contains(&k.to_ascii_lowercase().as_str()))
                && literal(v)
                && !plain(k, v)
                && !(v.len() < 6 && v.bytes().all(|b| b.is_ascii_digit()))
            {
                push(k, v);
            }
        }
        let parts: Vec<&str> = path.split('/').skip(1).collect();
        const HOOKS: [(&str, &str); 6] = [
            ("hooks.slack.com", "services"),
            ("hooks.slack.com", "triggers"),
            ("hooks.slack.com", "workflows"),
            ("discord.com", "webhooks"),
            ("discordapp.com", "webhooks"),
            ("hooks.zapier.com", "catch"),
        ];
        for (h, start) in HOOKS {
            if host == h
                && let Some(n) = parts.iter().position(|p| *p == start)
                && let Some(last) = parts[n + 1..].iter().rfind(|p| made_up(p, 8))
            {
                push("webhook", last);
            }
        }
        if host == "api.telegram.org"
            && let Some(t) = parts.first().and_then(|p| p.strip_prefix("bot"))
            && made_up(t, 20)
        {
            push("bot", t);
        }
        // Servers that know their user by the address.
        if host.starts_with("mcp.") || parts.iter().any(|p| ["mcp", "sse"].contains(p)) {
            for p in parts.iter().filter(|p| made_up(p, 20)) {
                push("address", p);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keys_by_shape() {
        for yes in [
            "sk-ant-api03-abcDEF0123456789abcdef",
            "--api-key=sk-proj-abcDEF0123456789abcdef",
            "https://user:ghp_abcdefghij0123456789abcd@github.com/x",
            "AKIAIOSFODNN7EXAMPLE",
            "-----BEGIN OPENSSH PRIVATE KEY-----",
            "postgres://me:hunter2@db.example/x",
        ] {
            assert!(has_key(yes), "{yes}");
        }
        for no in [
            "sk-learn",
            "task-management-and-planning-2024",
            "npm_config_prefix",
            "claude-opus-5",
            "hf_transfer",
            "a sentence about tokens",
            "https://example.com/a:b@c",
            "postgres://me:$PASS@db.example/x",
        ] {
            assert!(!has_key(no), "{no}");
        }
    }

    #[test]
    fn names_of_secrets() {
        for yes in [
            "OPENAI_API_KEY",
            "x-api-key",
            "aws_secret_access_key",
            "Authorization",
        ] {
            assert!(secret_name(yes), "{yes}");
        }
        for no in [
            "cli_auth_credentials_store",
            "bearer_token_env_var",
            "model",
            "EDITOR",
        ] {
            assert!(!secret_name(no), "{no}");
        }
    }

    #[test]
    fn parameters_of_addresses() {
        for yes in [
            "https://a.example/?api_key=abc",
            "see https://a.example/x?a=1&key=abc#top",
        ] {
            assert!(in_address(yes), "{yes}");
        }
        for no in [
            "https://a.example/key=abc",
            "https://a.example/?version=2&key=",
            "https://a.example/?key=$KEY",
            "what? key=abc",
        ] {
            assert!(!in_address(no), "{no}");
        }
    }

    #[test]
    fn references_hold_no_secret() {
        for yes in [
            "$TOKEN",
            "${TOKEN}",
            "{env:TOKEN}",
            "{file:~/.key}",
            "Bearer $T",
        ] {
            assert!(reference(yes), "{yes}");
        }
        for no in [
            "",
            "$",
            "$TOKEN-abc123",
            "$ecret-pass word",
            "{env:A}real{env:B}",
            "abc",
        ] {
            assert!(!reference(no), "{no}");
        }
    }

    #[test]
    fn variables_with_defaults() {
        for yes in [
            "${A:-abc}",
            "${A:-${B:-abc}}",
            "${A:+${B:-abc}}",
            "${A:-Bearer abc}",
            "${A}abc",
        ] {
            assert!(literal(yes), "{yes}");
        }
        for no in [
            "${A:-}",
            "${A:-$B}",
            "${A:-${B:-${C}}}",
            "${A:+${B}}",
            "${A:-Bearer $B}",
            "${A:-$(cat b)}",
            "${{ secrets.ABC }}",
            "session=${A}",
        ] {
            assert!(!literal(no), "{no}");
        }
    }

    /// What values, lists, brackets, addresses and commands begin with, and what they are made of.
    const BITS: &[&str] = &[
        "a=[",
        "a=",
        "a:-",
        "a=\"",
        "a='\\",
        "a=\"\"\"",
        "a=`",
        "a=[x,",
        "a={x,",
        "KEY=(",
        "API_KEY=[a ",
        "API_KEY=x ",
        "A_KEY: ",
        "API_KEY = \\\n",
        "a=x1y2z3",
        "KEY=[http://a/?key=b,",
        "a=http://b?k=",
        "${",
        "$(",
        "a=$(",
        "a=${",
        "${A:-",
        "${A:-$",
        "${A:+${",
        "${{:-",
        "{{",
        "{a",
        "{env:",
        "$",
        "`",
        "}",
        ")",
        "]",
        "\"",
        "'",
        "\\",
        "\\n",
        " ",
        ",",
        "http://",
        "http://a?",
        "http://mcp.x/a1",
        "://a@",
        "?k=",
        "mcp/",
        "hooks.slack.com/services/T1/B2/abcd12345",
        "Bearer ",
        "a=Bearer ",
        "token ",
        "-u ",
        "--api-key ",
        "--api-key \"",
        "set ",
        "set - ",
        "set A_KEY ",
        "mysql ",
        "sshpass -",
        "curl -u a:b ",
        "PRIVATE KEY-----",
        "eyJ",
        "ghp_abcdefghij0123456789",
        "x1y2z3a4b5c6d7e8f9",
        "\u{e9}",
        "\u{85}",
        "\r",
        "\n",
    ];

    fn numbers() -> impl FnMut(usize) -> usize {
        let mut s = 88172645463325252u64;
        move |n| {
            s ^= s << 13;
            s ^= s >> 7;
            s ^= s << 17;
            (s % n as u64) as usize
        }
    }

    /// The seconds that every search in a text takes.
    fn search(text: &str, kind: Kind) -> f64 {
        let start = std::time::Instant::now();
        blank(text, &find(text, kind, &["x1y2"]), "B");
        let _ = (private_key(text), has_key(text), literal(text));
        let _ = (plain("n", text), in_address(text));
        start.elapsed().as_secs_f64()
    }

    #[test]
    fn any_text_can_be_searched() {
        let mut r = numbers();
        for _ in 0..10_000 {
            let t: String = (0..1 + r(14)).map(|_| BITS[r(BITS.len())]).collect();
            for kind in [Kind::Values, Kind::Lines, Kind::Prose] {
                search(&t, kind);
            }
        }
    }

    #[test]
    fn time_grows_with_the_text_only() {
        const KINDS: [Kind; 3] = [Kind::Values, Kind::Lines, Kind::Prose];
        let mut r = numbers();
        let mut units: Vec<String> = BITS
            .iter()
            .flat_map(|b| [b.to_string(), format!("{b}\n")])
            .collect();
        for _ in 0..40 {
            units.push((0..2 + r(4)).map(|_| BITS[r(BITS.len())]).collect());
        }
        // Eight times the text: 64 times the time if it grew with the square. The best of a few, as others use the machine.
        for (i, unit) in units.iter().enumerate() {
            let time = |n: usize| search(&unit.repeat(n / unit.len() + 1), KINDS[i % 3]);
            let ok = (0..5).any(|_| time(4_000) < 24.0 * time(500));
            assert!(ok, "{unit:?}");
        }
        // As large as a file may be.
        let n = 1 << 20;
        let all: String = (units.iter())
            .map(|u| u.repeat(n / units.len() / u.len()))
            .collect();
        let part = &all[..all.floor_char_boundary(n / 16)];
        let ok = (0..3).any(|_| search(&all, Kind::Lines) < 48.0 * search(part, Kind::Lines));
        assert!(ok);
        // Recursion would end the program.
        for unit in ["a=Bearer ", "${A:-"] {
            search(&unit.repeat(30_000), Kind::Values);
        }
    }

    #[test]
    fn a_tangled_text_counts_as_a_secret() {
        for unit in ["a=[x,", "a:-", "?k=", "http://", "mysql ", "a=$("] {
            let t = unit.repeat(20_000);
            let hits = find(&t, Kind::Values, &[]);
            assert_eq!(hits.len(), 1, "{unit}");
            assert_eq!(
                (hits[0].name.as_str(), &hits[0].at),
                (TANGLED, &(0..t.len()))
            );
        }
        // Large, but not tangled.
        let t = "export A=\"b c\" # see http://a.example/?b=c\nx = [1, 2, {\"a\": \"b\"}]\n"
            .repeat(9000);
        assert_eq!(find(&t, Kind::Values, &[]), vec![]);
    }
}
