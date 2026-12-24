//! Which files stay out of a VM (V4), and which can run by themselves on the host (V33).

use crate::files::{Kind, RelPath};

/// How to decide that a file holds a secret.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Secret {
    No,
    /// By its name alone.
    Yes,
    /// Only if it contains one of these.
    IfContains(&'static [&'static str]),
}

const PRIVATE_KEY: &[&str] = &["PRIVATE KEY"];
const NPM_TOKEN: &[&str] = &["_authToken=", "_auth=", "_password="];

/// Decides by the file's name. Certificates and `.npmrc` are often harmless, so their
/// content counts.
pub fn secret(path: &RelPath) -> Secret {
    let full = String::from_utf8_lossy(path.bytes()).to_ascii_lowercase();
    let name = full.rsplit('/').next().unwrap_or(&full);
    let ends = |l: &[&str]| l.iter().any(|e| name.ends_with(e));
    if name.starts_with(".env") {
        // Templates that are committed on purpose.
        let harmless = [".example", ".sample", ".template", ".dist", ".defaults"];
        return if ends(&harmless) {
            Secret::No
        } else {
            Secret::Yes
        };
    }
    if ends(&[".pem", ".key", ".asc", ".ppk"]) {
        return Secret::IfContains(PRIVATE_KEY);
    }
    if ends(&[".npmrc"]) {
        return Secret::IfContains(NPM_TOKEN);
    }
    if ends(&[".p12", ".pfx", ".jks", ".keystore", ".kdbx", ".tfvars"]) {
        return Secret::Yes;
    }
    let ssh = ["id_rsa", "id_dsa", "id_ecdsa", "id_ed25519"];
    if ssh.iter().any(|k| name.starts_with(k)) && !name.ends_with(".pub") {
        return Secret::IfContains(PRIVATE_KEY);
    }
    if [
        ".netrc",
        "_netrc",
        ".pypirc",
        ".git-credentials",
        ".pgpass",
        "credentials.json",
        "client_secret.json",
        "service-account.json",
        "secrets.json",
        "secrets.yml",
        "secrets.yaml",
        "secrets.toml",
    ]
    .contains(&name)
        || [".aws/credentials", ".docker/config.json", ".kube/config"]
            .iter()
            .any(|e| full == *e || full.ends_with(&format!("/{e}")))
    {
        return Secret::Yes;
    }
    Secret::No
}

/// Left out of folders without git, where nothing says what is build output.
pub const BUILD_OUTPUT: &[&str] = &[
    "node_modules",
    ".venv",
    "venv",
    "target",
    "__pycache__",
    ".next",
    ".nuxt",
    ".gradle",
    ".tox",
    ".mypy_cache",
    ".pytest_cache",
    ".ruff_cache",
];

/// Why a changed file deserves a closer look before it is applied: programs on the host run
/// it without being asked to.
pub fn runs_by_itself(path: &RelPath, kind: Kind) -> Option<&'static str> {
    if kind == Kind::Symlink {
        return None;
    }
    let full = String::from_utf8_lossy(path.bytes()).to_ascii_lowercase();
    let name = full.rsplit('/').next().unwrap_or(&full);
    let has =
        |dir: &str| full.starts_with(&format!("{dir}/")) || full.contains(&format!("/{dir}/"));
    let is = |p: &str| full == p || full.ends_with(&format!("/{p}"));
    if name == ".envrc" {
        return Some("direnv runs it when you enter the folder");
    }
    if ["tasks.json", "settings.json", "launch.json"].contains(&name) && has(".vscode")
        || has(".idea/runconfigurations")
        || is(".zed/tasks.json")
        || is(".zed/settings.json")
        || name.ends_with(".code-workspace")
        || [".nvim.lua", ".nvimrc", ".exrc", ".vimrc", ".dir-locals.el"].contains(&name)
    {
        return Some("your editor may run commands from it");
    }
    if has(".husky")
        || has(".githooks")
        || has("git-hooks")
        || [
            ".pre-commit-config.yaml",
            ".pre-commit-config.yml",
            "lefthook.yml",
            "lefthook.yaml",
            ".lefthook.yml",
            ".overcommit.yml",
        ]
        .contains(&name)
    {
        return Some("git hooks run it on commit or push");
    }
    if [".gitattributes", ".gitmodules", ".gitconfig"].contains(&name) {
        return Some("it can make git run other programs");
    }
    if [
        ".claude",
        ".codex",
        ".mu",
        ".pi",
        ".opencode",
        ".cursor",
        ".gemini",
    ]
    .iter()
    .any(|d| has(d))
        || [".mcp.json", "opencode.json", "opencode.jsonc"].contains(&name)
    {
        return Some("agents on your computer read it; it can hold hooks and commands");
    }
    if has(".github/workflows")
        || has(".github/actions")
        || has(".circleci")
        || has(".gitea/workflows")
        || has(".forgejo/workflows")
        || [
            ".gitlab-ci.yml",
            "azure-pipelines.yml",
            "jenkinsfile",
            ".travis.yml",
            "bitbucket-pipelines.yml",
        ]
        .contains(&name)
    {
        return Some("CI runs it after a push, with your repository's secrets");
    }
    if [
        "mise.toml",
        ".mise.toml",
        "mise.local.toml",
        ".tool-versions",
        "devenv.nix",
        "flake.nix",
    ]
    .contains(&name)
        || is(".config/mise/config.toml")
        || is(".mise/config.toml")
        || is(".cargo/config.toml")
        || is(".cargo/config")
    {
        return Some("your tools read it on their own and may run commands from it");
    }
    if ["conftest.py", "sitecustomize.py", "build.rs", "setup.py"].contains(&name) {
        return Some("it runs when you build or test");
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(s: &str) -> RelPath {
        RelPath::new(s.as_bytes()).unwrap()
    }

    #[test]
    fn secret_names() {
        for yes in [
            ".env",
            ".env.local",
            "api/.env.production",
            ".envrc",
            ".ENV",
            ".netrc",
            ".pypirc",
            "certs/me.p12",
            "infra/prod.tfvars",
            ".aws/credentials",
            "x/.docker/config.json",
            "credentials.json",
        ] {
            assert_eq!(secret(&p(yes)), Secret::Yes, "{yes}");
        }
        for no in [
            ".env.example",
            "api/.env.sample",
            "env.ts",
            "src/key.rs",
            "keys/readme.md",
            "id_rsa.pub",
            "config.json",
            "secrets.rs",
            "docs/credentials.md",
        ] {
            assert_eq!(secret(&p(no)), Secret::No, "{no}");
        }
        for maybe in ["server.key", "tls/cert.pem", "deploy/id_ed25519", ".npmrc"] {
            assert!(
                matches!(secret(&p(maybe)), Secret::IfContains(_)),
                "{maybe}"
            );
        }
    }

    #[test]
    fn files_that_run_by_themselves() {
        let f = |s: &str| runs_by_itself(&p(s), Kind::File).is_some();
        for yes in [
            ".envrc",
            "sub/.envrc",
            ".vscode/tasks.json",
            ".github/workflows/ci.yml",
            ".husky/pre-commit",
            ".claude/settings.json",
            ".mcp.json",
            "mise.toml",
            ".gitattributes",
            "web/.vscode/settings.json",
            ".mu/config.json",
            ".exrc",
        ] {
            assert!(f(yes), "{yes}");
        }
        for no in [
            "src/main.rs",
            "README.md",
            "tasks.json",
            "docs/workflows/a.md",
            "claude.md",
        ] {
            assert!(!f(no), "{no}");
        }
    }
}
