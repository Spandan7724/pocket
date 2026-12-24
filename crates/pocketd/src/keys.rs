//! Telling keys and passwords from other text in settings that go into a VM.

/// Whether a setting of this name usually holds a secret.
pub fn secret_name(name: &str) -> bool {
    let k = name.to_ascii_lowercase().replace(['-', '_', '.'], "");
    // They say where a secret is, or how it is kept (Codex's `bearer_token_env_var`).
    let about = [
        "store", "storage", "envvar", "env", "envkey", "file", "path", "url", "type",
    ];
    if about.iter().any(|w| k.ends_with(w)) {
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
    let last = up.rsplit(['_', '-']).next().unwrap_or(&up);
    secret_name(name)
        || (up.contains('_')
            && ["KEY", "PASS", "PAT", "PW", "PWD", "PSK", "AUTH", "DSN"].contains(&last))
        || ["PASS", "PASSPHRASE", "PAT"].contains(&up.as_str())
}

/// Whether an address in the text has a secret among its parameters (`?api_key=abc`).
pub fn in_address(text: &str) -> bool {
    text.split_whitespace()
        .filter_map(|w| w.split_once("://")?.1.split_once('?'))
        .flat_map(|(_, query)| query.split(['&', '#']))
        .filter_map(|p| p.split_once('='))
        .any(|(k, v)| !v.is_empty() && !reference(v) && (secret_var(k) || k == "key"))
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
    let part = |c: char| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.');
    text.split(|c: char| !part(c)).any(|w| {
        SHAPES.iter().any(|(start, rest)| {
            w.strip_prefix(start).is_some_and(|r| {
                r.len() >= *rest
                    && r.bytes().any(|b| b.is_ascii_digit())
                    && r.bytes().any(|b| b.is_ascii_alphabetic())
            })
        })
    })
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
}
