//! The user's own shell settings for VMs (V29): copied once when a VM is made, never back.
//! Lines that hold keys are left out and named.

use std::path::Path;

use crate::keys;

pub const SHELLS: [&str; 3] = ["bash", "zsh", "fish"];

const MAX_FILE: u64 = 1 << 20;
const MAX_TOTAL: usize = 24 << 20;

/// Relative to the home folder; whole folders end in `/`.
fn paths(shell: &str) -> &'static [&'static str] {
    match shell {
        "bash" => &[
            ".bashrc",
            ".bash_profile",
            ".bash_login",
            ".profile",
            ".bash_aliases",
            ".bash_logout",
            ".inputrc",
            ".config/starship.toml",
        ],
        "zsh" => &[
            ".zshenv",
            ".zprofile",
            ".zshrc",
            ".zlogin",
            ".zlogout",
            ".zsh_aliases",
            ".p10k.zsh",
            ".config/zsh/",
            ".oh-my-zsh/",
            ".config/starship.toml",
        ],
        "fish" => &[".config/fish/", ".config/starship.toml"],
        _ => &[],
    }
}

/// Not settings: what was typed, and caches.
fn skipped(rel: &str) -> bool {
    let name = rel.rsplit('/').next().unwrap_or(rel);
    name.starts_with(".zcompdump")
        || name.ends_with(".zwc")
        || rel
            .split('/')
            .any(|p| [".git", "cache", "log"].contains(&p))
}

/// What was typed: a file called so, or anything in a folder called so. Plugins are, too
/// (`zsh-history-substring-search/`), but theirs are scripts.
fn history(rel: &str) -> bool {
    const SCRIPTS: [&str; 6] = [".zsh", ".sh", ".bash", ".fish", ".zsh-theme", ".plugin"];
    let (dir, name) = rel.rsplit_once('/').unwrap_or(("", rel));
    let typed = |n: &str| {
        ["history", "histories", "histfile"]
            .iter()
            .any(|h| n.contains(h))
    };
    let script = SCRIPTS
        .iter()
        .any(|s| name.len() > s.len() && name.ends_with(s));
    !script && (typed(name) || dir.split('/').any(typed))
}

/// Other people's code, kept in the settings folder. Only the shape of a value counts there:
/// a plugin has many harmless lines such as `token=$1`.
fn plugin(rel: &str) -> bool {
    rel.starts_with(".oh-my-zsh/") && !rel.starts_with(".oh-my-zsh/custom/")
}

pub struct ShellFile {
    pub path: String,
    pub data: Vec<u8>,
    pub mode: u32,
    /// `NAME (line 3)` for each line left out.
    pub left_out: Vec<String>,
}

/// `known`: real logins and stored secrets, wherever they turn up.
pub fn files(home: &Path, shell: &str, known: &[String]) -> Vec<ShellFile> {
    let mut out = vec![];
    let mut total = 0;
    for p in paths(shell) {
        walk(home, p.trim_end_matches('/'), known, &mut total, &mut out);
    }
    out
}

fn walk(home: &Path, rel: &str, known: &[String], total: &mut usize, out: &mut Vec<ShellFile>) {
    use std::os::unix::fs::PermissionsExt;
    if skipped(rel) {
        return;
    }
    let p = home.join(rel);
    // Settings are often links into a folder of dotfiles.
    let Ok(meta) = std::fs::metadata(&p) else {
        return;
    };
    if meta.is_dir() {
        // A link may lead to a folder of dotfiles, but not to one these settings lie in: that
        // would bring other programs' settings and their logins.
        let real = |p: &Path| p.canonicalize().ok();
        let parent = p.parent().unwrap_or(home);
        let (Some(to), Some(top), Some(near)) = (real(&p), real(home), real(parent)) else {
            return;
        };
        let above = top.join(rel).parent().is_some_and(|a| a.starts_with(&to));
        if above || near.starts_with(&to) || rel.split('/').count() > 12 {
            return;
        }
        let Ok(rd) = std::fs::read_dir(&p) else {
            return;
        };
        let mut names: Vec<_> = rd.flatten().map(|e| e.file_name()).collect();
        names.sort();
        for n in names {
            if let Some(n) = n.to_str() {
                walk(home, &format!("{rel}/{n}"), known, total, out);
            }
        }
        return;
    }
    if rel.starts_with(".config/zsh/")
        && ![
            ".zsh",
            ".zshrc",
            ".zprofile",
            ".zlogin",
            ".zshenv",
            ".zlogout",
            ".sh",
            ".zsh-theme",
        ]
        .iter()
        .any(|suffix| rel.ends_with(suffix))
    {
        return;
    }
    if history(rel)
        || !meta.is_file()
        || meta.len() > MAX_FILE
        || *total + meta.len() as usize > MAX_TOTAL
    {
        return;
    }
    // Compiled or otherwise not text: its content cannot be checked.
    let Some(text) = std::fs::read(&p)
        .ok()
        .and_then(|d| String::from_utf8(d).ok())
    else {
        return;
    };
    let (text, left_out) = clean(rel, &text, known);
    *total += text.len();
    out.push(ShellFile {
        path: rel.into(),
        data: text.into_bytes(),
        mode: meta.permissions().mode() & 0o755 | 0o600,
        left_out,
    });
}

/// The text without lines that hold a key, and what those lines were about.
pub fn clean(rel: &str, text: &str, known: &[String]) -> (String, Vec<String>) {
    let mut out = String::with_capacity(text.len());
    let mut names = vec![];
    let vars = rel.ends_with("/fish_variables");
    let only_shape = plugin(rel);
    let lines: Vec<&str> = text.split_inclusive('\n').collect();
    let mut i = 0;
    while i < lines.len() {
        let first = i;
        // One command can go on over several lines.
        let mut end = i + 1;
        while end < lines.len()
            && lines[end - 1]
                .trim_end_matches(['\n', '\r'])
                .ends_with('\\')
        {
            end += 1;
        }
        let mut whole = lines[first..end].concat();
        let mut found = secret_in(&whole, vars, only_shape, known);
        if found.is_none() && !vars && !only_shape && open_quote(&whole) {
            // A quoted value over several lines, such as a private key.
            let mut far = end;
            let mut more = whole.clone();
            while far < lines.len() && far - first < 100 && open_quote(&more) {
                more.push_str(lines[far]);
                far += 1;
            }
            if !open_quote(&more) {
                found = secret_in(&more, vars, only_shape, known);
                if found.is_some() {
                    (whole, end) = (more, far);
                }
            }
        }
        i = end;
        let Some(name) = found else {
            out.push_str(&whole);
            continue;
        };
        // The value may go on in the next lines.
        while !vars && open_quote(&whole) && i < lines.len() && i - first < 100 {
            whole.push_str(lines[i]);
            i += 1;
        }
        names.push(format!("{name} (line {})", first + 1));
        if !vars && !whole.trim_start().starts_with('#') {
            let indent: String = whole
                .chars()
                .take_while(|c| *c == ' ' || *c == '\t')
                .collect();
            // A command, so that a block it stood alone in stays valid.
            out.push_str(&format!("{indent}true # pocket left out: {name}\n"));
        }
    }
    (out, names)
}

fn open_quote(s: &str) -> bool {
    let mut quote = None;
    let mut it = s.chars().peekable();
    let mut before = ' ';
    while let Some(c) = it.next() {
        match (quote, c) {
            (None, '#') if before.is_whitespace() => while it.next_if(|c| *c != '\n').is_some() {},
            (None | Some('"'), '\\') => {
                it.next();
            }
            (None, '"' | '\'') => quote = Some(c),
            (Some(q), c) if q == c => quote = None,
            _ => {}
        }
        before = c;
    }
    quote.is_some()
}

fn known_or_shaped(text: &str, known: &[String]) -> bool {
    keys::has_key(text)
        || known
            .iter()
            .any(|k| k.len() >= 8 && text.contains(k.as_str()))
}

/// Long, and mixed as only made-up text is.
fn random(v: &str) -> bool {
    v.len() >= 32
        && v.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_-+=.".contains(&b))
        && v.bytes().any(|b| b.is_ascii_digit())
        && v.bytes().any(|b| b.is_ascii_uppercase())
        && v.bytes().any(|b| b.is_ascii_lowercase())
}

/// The name of the first secret in a command.
fn secret_in(line: &str, vars: bool, only_shape: bool, known: &[String]) -> Option<String> {
    if vars {
        return fish_variable(line, known);
    }
    // Some write `sk\x2dabc` in scripts, too.
    let line = &unescape(line);
    let shaped = known_or_shaped(line, known);
    if only_shape {
        return shaped.then(|| "a key".into());
    }
    if keys::in_address(line) && line.contains('?') {
        return Some("URL credential".into());
    }
    for (name, _) in line.match_indices("=(") {
        let var = line[..name]
            .rsplit(|c: char| !c.is_ascii_alphanumeric() && c != '_')
            .next()
            .unwrap_or("");
        if keys::secret_name(var) {
            return Some(var.into());
        }
    }
    let mut last = None;
    let words = words(line);
    for (n, w) in words.iter().enumerate() {
        if let Some((name, value)) = w.split_once('=') {
            let name = name.trim_end_matches('+');
            let bare = name.trim_start_matches('-');
            let ok = !bare.is_empty()
                && bare
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"_-".contains(&b));
            if ok {
                last = Some(bare.to_string());
                if holds(value)
                    && (keys::secret_var(bare) || random(value) || known_or_shaped(value, known))
                {
                    return Some(bare.into());
                }
            }
        }
        let next = words.get(n + 1).map(String::as_str).unwrap_or("");
        if matches!(w.as_str(), "-u" | "--user") && next.contains(':')
            || w.starts_with("-p")
                && words
                    .iter()
                    .any(|s| matches!(s.as_str(), "mysql" | "mariadb" | "sshpass"))
            || w == "-v" && keys::secret_var(next)
        {
            return Some("credential".into());
        }
        // fish: set -gx NAME VALUE…
        if w == "set" && n + 1 < words.len() {
            let mut rest = words[n + 1..].iter().skip_while(|w| w.starts_with('-'));
            if let Some(name) = rest.next() {
                last = Some(name.clone());
                let value: Vec<_> = rest.take_while(|w| !is_end(w)).collect();
                if value
                    .iter()
                    .any(|v| holds(v) && (keys::secret_var(name) || random(v)))
                {
                    return Some(name.clone());
                }
            }
        }
        let option = w.starts_with("--") && !w.contains('=') && keys::secret_name(w);
        if option && holds(next) && !next.starts_with('-') && !is_end(next) {
            return Some(w.trim_start_matches('-').into());
        }
        // `-H "Authorization: Bearer abc"`
        if let Some((name, value)) = w.split_once(':')
            && holds(value.trim())
            && !name.contains(char::is_whitespace)
            && keys::secret_name(name)
        {
            return Some(name.into());
        }
    }
    shaped.then(|| last.unwrap_or_else(|| "a key".into()))
}

/// `SETUVAR --export NAME:VALUE` in fish's file of variables. The value is escaped, spaces and the
/// character between the parts of a list too, so the line is split before anything is unescaped.
fn fish_variable(line: &str, known: &[String]) -> Option<String> {
    let set = line
        .split_whitespace()
        .skip(1)
        .find(|w| !w.starts_with('-'))
        .and_then(|w| w.split_once(':'));
    if let Some((name, value)) = set {
        let value = unescape(value);
        let mut parts = value.split(|c: char| c == '\x1e' || c.is_whitespace());
        if (!value.is_empty() && keys::secret_var(name)) || parts.any(random) {
            return Some(name.into());
        }
    }
    known_or_shaped(&unescape(line), known)
        .then(|| set.map_or_else(|| "a key".into(), |(name, _)| name.into()))
}

fn is_end(w: &str) -> bool {
    [";", "&&", "||", "|", "&"].contains(&w)
}

/// Whether the text is a value itself, not a variable or the output of a command.
fn holds(v: &str) -> bool {
    let v = v.trim();
    let v = v.strip_prefix("Bearer ").unwrap_or(v).trim();
    let from_command = |a: &str, b: &str| v.starts_with(a) && v.ends_with(b);
    !(v.is_empty()
        || keys::reference(v)
        || from_command("$(", ")")
        || from_command("(", ")")
        || from_command("`", "`"))
}

/// Splits like a shell, quotes removed. What is inside quotes or `$( … )` stays one word; a
/// quoted command (an alias) is split as well, after its word.
fn words(line: &str) -> Vec<String> {
    let mut out = vec![];
    split(line, 0, &mut out);
    out
}

fn split(line: &str, depth: u32, out: &mut Vec<String>) {
    let mut word = String::new();
    let mut quoted = vec![];
    let mut in_word = false;
    let mut nested = 0;
    let mut quote = None;
    let mut inner = String::new();
    let mut it = line.chars().peekable();
    let end =
        |word: &mut String, in_word: &mut bool, quoted: &mut Vec<String>, out: &mut Vec<String>| {
            if std::mem::take(in_word) {
                out.push(std::mem::take(word));
                for q in quoted.drain(..) {
                    if depth < 3 && q.contains(char::is_whitespace) {
                        split(&q, depth + 1, out);
                    }
                }
            }
        };
    while let Some(c) = it.next() {
        if let Some(q) = quote {
            if c == q {
                quote = None;
                quoted.push(std::mem::take(&mut inner));
                continue;
            }
            let c = match c {
                '\\' if q == '"' => it.next().unwrap_or('\\'),
                c => c,
            };
            word.push(c);
            inner.push(c);
            continue;
        }
        match c {
            '#' if !in_word => {
                // A key in a comment counts as well.
                let rest: String = std::iter::from_fn(|| it.next_if(|c| *c != '\n')).collect();
                if depth < 3 {
                    split(&rest, depth + 1, out);
                }
            }
            '"' | '\'' => {
                quote = Some(c);
                in_word = true;
            }
            '\\' => {
                if let Some(n) = it.next().filter(|n| *n != '\n') {
                    word.push(n);
                    in_word = true;
                }
            }
            '(' => {
                nested += 1;
                word.push(c);
                in_word = true;
            }
            ')' => {
                nested -= 1;
                word.push(c);
                in_word = true;
            }
            c if c.is_whitespace() && nested <= 0 => end(&mut word, &mut in_word, &mut quoted, out),
            ';' | '&' | '|' if nested <= 0 => {
                end(&mut word, &mut in_word, &mut quoted, out);
                out.push(c.to_string());
            }
            c => {
                word.push(c);
                in_word = true;
            }
        }
    }
    if quote.is_some() {
        quoted.push(inner);
    }
    end(&mut word, &mut in_word, &mut quoted, out);
}

/// `\x2d` and `\u002d` as characters.
fn unescape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(i) = rest.find('\\') {
        out.push_str(&rest[..i]);
        let tail = &rest[i..];
        let code = [("\\x", 2), ("\\u", 4)].iter().find_map(|(start, n)| {
            let hex = tail.strip_prefix(start)?.get(..*n)?;
            let c = char::from_u32(u32::from_str_radix(hex, 16).ok()?)?;
            Some((c, 2 + n))
        });
        let (c, n) = code.unwrap_or(('\\', 1));
        out.push(c);
        rest = &tail[n..];
    }
    out.push_str(rest);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const K: &str = "HIDDENhidden0123456789abcdef";

    fn cleaned(rel: &str, text: &str) -> (String, Vec<String>) {
        clean(rel, text, &["my-known-login-value".into()])
    }

    #[test]
    fn keys_stay_out_however_they_are_written() {
        for (line, name) in [
            (format!("export OPENAI_API_KEY={K}"), "OPENAI_API_KEY"),
            (
                format!("export OPENAI_API_KEY='{K}' # mine"),
                "OPENAI_API_KEY",
            ),
            (format!("OPENAI_API_KEY={K} mu"), "OPENAI_API_KEY"),
            (
                format!("alias m=\"OPENAI_API_KEY={K} mu\""),
                "OPENAI_API_KEY",
            ),
            (
                format!("[ -f x ] && export A=1 GITHUB_TOKEN={K}"),
                "GITHUB_TOKEN",
            ),
            (format!("set -gx MY_TOKEN {K}"), "MY_TOKEN"),
            (
                format!("set --export --global MY_TOKEN \"{K}\""),
                "MY_TOKEN",
            ),
            (format!("if true; set -gx DB_PASS {K}; end"), "DB_PASS"),
            (format!("export X=sk-ant-{K}"), "X"),
            ("export RESTIC_PASSWORD=HIDDEN".into(), "RESTIC_PASSWORD"),
            (
                "export SOMETHING=aB3dE5fG7hJ9kL1mN3pQ5rS7tU9vHIDDEN".into(),
                "SOMETHING",
            ),
            (format!("# export OLD_API_KEY={K}"), "OLD_API_KEY"),
            (
                format!("alias q='curl -H \"Authorization: Bearer {K}\" x.y'"),
                "Authorization",
            ),
            ("alias db='mysql --password HIDDEN'".into(), "password"),
            (
                "export DATABASE_URL=postgres://me:HIDDEN@db/x".into(),
                "DATABASE_URL",
            ),
            ("export HIDDEN=my-known-login-value".into(), "HIDDEN"),
        ] {
            let (out, names) = cleaned(".bashrc", &format!("a=1\n{line}\nb=2\n"));
            let shown = out.replace("left out: HIDDEN", "");
            assert!(
                !shown.contains("HIDDEN") && !shown.contains("my-known"),
                "{line}: {out}"
            );
            assert_eq!(names, [format!("{name} (line 2)")], "{line}");
            assert!(out.starts_with("a=1\n") && out.ends_with("b=2\n"), "{out}");
        }
    }

    #[test]
    fn values_over_several_lines_go_as_a_whole() {
        let cont = format!("export API_KEY=\\\n{K}\nb=2\n");
        let quoted = format!("export API_KEY=\"abc\n{K}\n\"\nb=2\n");
        let pem =
            "X=\"-----BEGIN RSA PRIVATE KEY-----\nHIDDEN\n-----END RSA PRIVATE KEY-----\"\nb=2\n";
        for t in [cont.as_str(), &quoted, pem] {
            let (out, names) = cleaned(".zshrc", t);
            assert!(!out.contains("HIDDEN") && out.ends_with("\nb=2\n"), "{out}");
            assert_eq!(names.len(), 1);
        }
    }

    #[test]
    fn fish_variables_are_unescaped_first() {
        let t = "# VERSION: 3.0\nSETUVAR --export MY_THING:sk\\x2dant\\x2dHIDDENhidden0123456789\n\
                 SETUVAR --export A_TOKEN:HIDDEN\nSETUVAR fish_color_command:blue\n";
        let (out, names) = cleaned(".config/fish/fish_variables", t);
        assert_eq!(out, "# VERSION: 3.0\nSETUVAR fish_color_command:blue\n");
        assert_eq!(names, ["MY_THING (line 2)", "A_TOKEN (line 3)"]);
    }

    #[test]
    fn fish_variables_with_spaces_and_lists_are_judged_whole() {
        let keep = "SETUVAR --export --path fish_user_paths:/home/me/bin\\x1e/opt/my\\x20tools\n\
                    SETUVAR my_title:a\\x20b\\x3ac\n";
        for (line, name) in [
            (
                "SETUVAR --export AUTH_HEADER:Bearer\\x20sk\\x2dant\\x2dapi03\\x2dHIDDENhidden0123456789",
                "AUTH_HEADER",
            ),
            (
                "SETUVAR DB_PASSWORD:correct\\x20horse\\x20HIDDEN",
                "DB_PASSWORD",
            ),
            (
                "SETUVAR --export MY_LIST:one\\x1eaB3dE5fG7hJ9kL1mN3pQ5rS7tU9vHIDDEN\\x1etwo",
                "MY_LIST",
            ),
            (
                "SETUVAR X:a\\x3ab\\x20my\\x2dknown\\x2dlogin\\x2dvalue",
                "X",
            ),
            ("sk-ant-api03-HIDDENhidden0123456789", "a key"),
        ] {
            let (out, names) = cleaned(".config/fish/fish_variables", &format!("{line}\n{keep}"));
            assert_eq!(out, keep, "{line}");
            assert_eq!(names, [format!("{name} (line 1)")]);
        }
    }

    #[test]
    fn shell_credentials_are_omitted() {
        for line in [
            "alias a='curl -u me:HIDDENabc123 x'",
            "alias a='mysql -pHIDDENabc123 db'",
            "export HOOK='https://a.example/?api_key=HIDDENabc123'",
            "API_TOKENS=(HIDDENabc123 other)",
            "printf -v API_TOKEN %s HIDDENabc123",
        ] {
            assert!(
                !cleaned(".bashrc", line).0.contains("HIDDENabc123"),
                "{line}"
            );
        }
    }
    #[test]
    fn ordinary_settings_stay_as_they_are() {
        let t = r#"export EDITOR=nvim PATH="$HOME/bin:$PATH"
export GITHUB_TOKEN=$(gh auth token)
export GITHUB_TOKEN="$OTHER"
set -gx GITHUB_TOKEN (gh auth token)
bindkey '^[[A' history-search-backward
export SSH_AUTH_SOCK=/run/user/1000/ssh.sock
alias gs='git status' ll="ls -la"
if [ -z "$OPENAI_API_KEY" ]; then echo "no key"; fi
PS1='\u@\h:\w\$ '
HISTSIZE=100000
fish_add_path ~/.local/bin
function t; echo "it's fine"; end
abbr -a gco 'git checkout'
export FZF_DEFAULT_OPTS="--color=fg:#d0d0d0,bg:#121212 --height 40%"
set -g fish_key_bindings fish_vi_key_bindings
"#;
        let (out, names) = cleaned(".bashrc", t);
        assert_eq!((out.as_str(), names), (t, vec![]));
    }

    #[test]
    fn a_block_with_only_a_key_stays_valid() {
        let t = format!("if true; then\n  export A_TOKEN={K}\nfi\n");
        let (out, _) = cleaned(".bashrc", &t);
        assert_eq!(
            out,
            "if true; then\n  true # pocket left out: A_TOKEN\nfi\n"
        );
    }

    #[test]
    fn plugins_called_history_are_not_history() {
        let omz = ".oh-my-zsh/custom/plugins/zsh-history-substring-search";
        for script in [
            &*format!("{omz}/zsh-history-substring-search.zsh"),
            &format!("{omz}/zsh-history-substring-search.plugin.zsh"),
            ".oh-my-zsh/plugins/history/history.plugin.zsh",
            ".oh-my-zsh/lib/history.zsh",
            ".config/fish/functions/history.fish",
        ] {
            assert!(!history(script) && !skipped(script), "{script}");
        }
        for typed in [
            ".zsh_history",
            ".zsh_history.bak",
            ".config/fish/fish_history",
            ".config/zsh/.histfile",
            ".config/zsh/.zhistory",
            ".config/zsh/history",
            ".config/zsh/history/2026-12",
            ".config/zsh/.history",
            ".config/zsh/zsh-history/2026-12",
            ".config/zsh/.zhistory/host",
        ] {
            assert!(history(typed), "{typed}");
        }
        // The folder of such a plugin is looked into.
        let d = std::env::temp_dir().join(format!("pocket-shellhist-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        let own = d.join(omz);
        std::fs::create_dir_all(&own).unwrap();
        std::fs::write(own.join("zsh-history-substring-search.zsh"), "x=1\n").unwrap();
        let got: Vec<String> = files(&d, "zsh", &[]).into_iter().map(|f| f.path).collect();
        assert_eq!(got, [format!("{omz}/zsh-history-substring-search.zsh")]);
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn settings_are_found_and_history_is_not_one() {
        let d = std::env::temp_dir().join(format!("pocket-shellcfg-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        let w = |p: &str, t: &[u8]| {
            let p = d.join(p);
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(p, t).unwrap();
        };
        w(".config/fish/config.fish", b"set -g fish_greeting\n");
        w(".config/fish/functions/a.fish", b"function a; end\n");
        w(".config/fish/fish_history", b"- cmd: secret\n");
        w(".config/fish/bin", b"\xff\xfe");
        w(".bashrc", b"x=1\n");
        w("dotfiles/zshrc", b"y=1\n");
        w(".zsh_history", b"secret\n");
        std::os::unix::fs::symlink("dotfiles/zshrc", d.join(".zshrc")).unwrap();
        w(".config/gh/hosts.yml", b"oauth_token: x\n");
        w("dotfiles/fish/b.fish", b"function b; end\n");
        for (to, at) in [
            ("..", "up"),
            ("../..", "home"),
            (".", "self"),
            ("../../dotfiles/fish", "more"),
        ] {
            std::os::unix::fs::symlink(to, d.join(".config/fish").join(at)).unwrap();
        }
        let of =
            |s: &str| -> Vec<String> { files(&d, s, &[]).into_iter().map(|f| f.path).collect() };
        let fish = of("fish");
        assert_eq!(
            fish[..2],
            [".config/fish/config.fish", ".config/fish/functions/a.fish"]
        );
        assert!(
            !fish
                .iter()
                .any(|f| f.contains("history") || f.ends_with("/bin"))
        );
        assert_eq!(of("zsh"), [".zshrc"]);
        assert_eq!(of("bash"), [".bashrc"]);
        assert!(of("tcsh").is_empty());
        std::fs::remove_dir_all(&d).unwrap();
    }
}
