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

/// As [`secret`], for a file of the project in `folder`, which can be a program's own folder
/// such as `~/.codex`.
pub fn secret_in(folder: &std::path::Path, path: &RelPath) -> Secret {
    let full = folder.join(path.as_path());
    let full = full.to_string_lossy().to_ascii_lowercase();
    if LOGINS.iter().any(|l| full.ends_with(&format!("/{l}"))) {
        return Secret::Yes;
    }
    secret(path)
}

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
        || LOGINS
            .iter()
            .any(|e| full == *e || full.ends_with(&format!("/{e}")))
    {
        return Secret::Yes;
    }
    Secret::No
}

/// Logins that programs keep in their own folder, which can be inside a project.
const LOGINS: &[&str] = &[
    ".aws/credentials",
    ".cargo/credentials",
    ".cargo/credentials.toml",
    ".claude/.credentials.json",
    ".codex/auth.json",
    ".config/gcloud/application_default_credentials.json",
    ".config/gh/hosts.yml",
    ".docker/config.json",
    ".gem/credentials",
    ".gemini/oauth_creds.json",
    ".kube/config",
    ".local/share/opencode/auth.json",
    ".mu/auth.json",
    ".pi/agent/auth.json",
];

/// Left out of folders without git, where nothing says what is build output. The project's
/// `.gitignore` has the last word (`!src/target/`).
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

/// Folders whose files [`runs_by_itself`] knows.
const WATCHED: &[&str] = &[
    ".vscode",
    ".idea",
    ".zed",
    ".husky",
    ".githooks",
    "git-hooks",
    ".claude",
    ".codex",
    ".mu",
    ".pi",
    ".opencode",
    ".cursor",
    ".gemini",
    ".github",
    ".circleci",
    ".gitea",
    ".forgejo",
    ".mise",
    ".cargo",
    ".config",
];

/// Why a changed file deserves a closer look before it is applied: programs on the host run
/// it without being asked to.
pub fn runs_by_itself(path: &RelPath, kind: Kind) -> Option<&'static str> {
    let full = String::from_utf8_lossy(path.bytes()).to_ascii_lowercase();
    let name = full.rsplit('/').next().unwrap_or(&full);
    // A link can stand for a whole folder of such files.
    if kind == Kind::Symlink && WATCHED.contains(&name) {
        return Some("programs look for settings and commands in a folder of this name");
    }
    let slash = if kind == Kind::Symlink { "/" } else { "" };
    let below = format!("/{full}{slash}");
    let has = |dir: &str| below.contains(&format!("/{dir}/"));
    let is = |p: &str| full == p || full.ends_with(&format!("/{p}"));
    if has(".devcontainer")
        || has("hooks")
        || has(".lefthook")
        || [
            ".npmrc",
            ".pnpmfile.cjs",
            "lefthook.json",
            ".lefthook.json",
            "rust-toolchain",
            "rust-toolchain.toml",
            ".yarnrc.yml",
            "gradlew",
            ".gdbinit",
        ]
        .contains(&name)
    {
        return Some("developer tools may load it or run commands from it");
    }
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
    if [".tool-versions", "devenv.nix", "flake.nix"].contains(&name)
        || (name.ends_with(".toml")
            && (name.starts_with("mise.")
                || name.starts_with(".mise.")
                || has("mise")
                || has(".mise")))
        || is(".cargo/config.toml")
        || is(".cargo/config")
    {
        return Some("your tools read it on their own and may run commands from it");
    }
    if name == "pocket.toml" {
        return Some("new VMs of this folder follow it: their network, setup commands and more");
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
            ".codex/auth.json",
            "sub/.claude/.credentials.json",
            ".mu/auth.json",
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
        let link = |s: &str| runs_by_itself(&p(s), Kind::Symlink).is_some();
        for yes in [
            ".husky/pre-commit",
            ".vscode",
            "app/.claude",
            ".github/workflows",
            ".claude/settings.json",
            ".envrc",
        ] {
            assert!(link(yes), "{yes}");
        }
        let codex = std::path::Path::new("/home/me/.codex");
        assert_eq!(secret_in(codex, &p("auth.json")), Secret::Yes);
        assert_eq!(
            secret_in(std::path::Path::new("/w"), &p("auth.json")),
            Secret::No
        );
        assert!(!link("docs/a.md") && !link("vscode"));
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
            ".mise.local.toml",
            ".config/mise.toml",
            "mise/config.toml",
            "web/.config/mise/conf.d/a.toml",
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
            "promise.toml",
            "docs/workflows/a.md",
            "claude.md",
        ] {
            assert!(!f(no), "{no}");
        }
    }
}
