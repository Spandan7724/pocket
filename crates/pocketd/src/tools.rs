//! The tools layer (V3, V24): what the user chose in `setup`, installed once in a builder VM
//! as that user and stored as a read-only layer every VM of theirs shares.

use std::sync::Arc;

use pocket_proto::guest::Account;
use pocket_proto::rpc::ErrorCode;

use crate::daemon::{Daemon, R, err};
use crate::presets::{self, Image, Layers, Recipe, Step};
use crate::updates::{self, Known};

/// Bump to rebuild every tools layer.
const FORMAT: &str = "1";
/// Name of tools images in file names and the images table.
pub const NAME: &str = "tools";
/// The version of what is not pinned; [`updates`] knows what it stands for.
pub const LATEST: &str = "latest";

struct Agent {
    name: &'static str,
    label: &'static str,
    /// Runs as the VM user with `$VERSION` set.
    install: &'static str,
    /// Where its installer, too, finds the newest version.
    source: &'static str,
    /// The agent's own updater, in a VM that exists.
    update: &'static str,
}

const AGENTS: &[Agent] = &[
    Agent {
        name: "mu",
        label: "mu",
        install: "npm_i bun\nnpm_i --ignore-scripts \"@mu-agent/mu@$VERSION\"\nmu --version",
        source: "https://registry.npmjs.org/@mu-agent%2fmu/latest",
        update: "mu self update",
    },
    Agent {
        name: "claude",
        label: "Claude Code",
        install: "f=$(mktemp)\ncurl -fsSL --retry 5 -o \"$f\" https://claude.ai/install.sh\n\
                  for try in 1 2 3; do bash \"$f\" \"$VERSION\" && break; done\n\
                  rm \"$f\"\nclaude --version",
        source: "https://downloads.claude.ai/claude-code-releases/latest",
        update: "claude update",
    },
    Agent {
        name: "codex",
        label: "Codex",
        install: "npm_i \"@openai/codex@$VERSION\"\ncodex --version",
        source: "https://registry.npmjs.org/@openai%2fcodex/latest",
        update: "codex update",
    },
    Agent {
        name: "opencode",
        label: "OpenCode",
        install: include_str!("../../../guest/tools/opencode.sh"),
        source: "https://registry.npmjs.org/@opencode%2fcli/latest",
        update: "opencode upgrade",
    },
    Agent {
        name: "pi",
        label: "Pi",
        install: "npm_i --ignore-scripts \"@earendil-works/pi-coding-agent@$VERSION\"\npi --version",
        source: "https://registry.npmjs.org/@earendil-works%2fpi-coding-agent/latest",
        update: "pi update",
    },
];

/// Offered in `setup`, by their names in mise (V16). Python and Node are in the base image.
const LANGUAGES: &[(&str, &str)] = &[
    ("go", "Go"),
    ("rust", "Rust"),
    ("java", "Java"),
    ("ruby", "Ruby"),
    ("bun", "Bun"),
    ("deno", "Deno"),
];

/// What mise itself asks.
const LANGUAGE_VERSIONS: &str = "https://mise-versions.jdx.dev";

const LANGUAGE: &str = "set -eu
for attempt in 1 2 3; do
    mise use --global --yes \"$TOOL@$VERSION\" && break
    [ \"$attempt\" != 3 ] || exit 1
    echo \"mise failed (attempt $attempt), retrying\" >&2
    sleep 5
done
mise reshim";

/// Agents that npm installed start through `agent` of the base image, see there.
const STARTERS: &str = "set -eu
mkdir -p ~/.local/bin
for a in $AGENTS; do
    [ ! -e ~/.local/share/npm/bin/$a ] || ln -sf /usr/local/lib/pocket/agent ~/.local/bin/$a
done";

pub fn agents() -> impl Iterator<Item = (&'static str, &'static str)> {
    AGENTS.iter().map(|a| (a.name, a.label))
}

pub fn languages() -> impl Iterator<Item = (&'static str, &'static str)> {
    LANGUAGES.iter().copied()
}

/// Name, label and updater of each agent.
pub fn updaters() -> impl Iterator<Item = (&'static str, &'static str, &'static str)> {
    AGENTS.iter().map(|a| (a.name, a.label, a.update))
}

pub fn version_ok(v: &str) -> bool {
    !v.is_empty()
        && v.len() <= 64
        && v.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b".-+".contains(&b))
        && !v.starts_with('-')
}

const DOCKER: &str = include_str!("../../../guest/tools/docker.sh");

const NPM: &str = include_str!("../../../guest/tools/npm.sh");

const CLEANUP: &str = "rm -rf ~/.npm ~/.cache ~/.claude/downloads ~/.claude.json ~/.claude/.credentials.json ~/.codex/tmp";

/// Left out: what belongs to one VM (names, ids, DNS, git settings pocket adds at boot), mount points and caches.
const EXPORT: &str = "cd /run/pocket/disk/root/upper && tar --numeric-owner --xattrs \
    '--xattrs-include=*' --xattrs-exclude=trusted.overlay.origin \
    --xattrs-exclude=trusted.overlay.impure --xattrs-exclude=trusted.overlay.uuid --acls \
    --warning=no-file-changed --anchored \
    --exclude=./etc/hostname --exclude=./etc/hosts --exclude=./etc/machine-id \
    --exclude=./etc/resolv.conf --exclude=./etc/gitconfig --exclude=./run --exclude=./tmp --exclude=./proc \
    --exclude=./sys --exclude=./dev --exclude=./work \
    --exclude=./root/.npm --exclude=./root/.cache --exclude=./var/lib/apt/lists \
    --exclude=./var/cache/apt/archives -cf - . ; [ $? -le 1 ]";

/// What goes into the layer.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Choice {
    /// `name` or `name@version`.
    pub agents: Vec<String>,
    /// The same, for programming languages.
    pub languages: Vec<String>,
    pub docker: bool,
}

/// An agent or language of a [`Choice`].
pub struct Item<'a> {
    pub name: &'static str,
    pub label: &'static str,
    pub version: &'a str,
    pub source: String,
}

impl Choice {
    pub fn items(&self) -> R<Vec<Item<'_>>> {
        let agents = self.agents()?.into_iter().map(|(a, version)| Item {
            name: a.name,
            label: a.label,
            version,
            source: a.source.into(),
        });
        let languages = self.languages()?;
        let languages = languages.into_iter().map(|(name, label, version)| Item {
            name,
            label,
            version,
            source: format!("{LANGUAGE_VERSIONS}/{name}"),
        });
        Ok(agents.chain(languages).collect())
    }

    /// Agents with a version the user chose.
    pub fn pinned(&self) -> R<Vec<&'static str>> {
        let all = self.agents()?.into_iter();
        Ok(all.filter(|a| a.1 != LATEST).map(|a| a.0.name).collect())
    }

    pub fn is_empty(&self) -> bool {
        self.agents.is_empty() && self.languages.is_empty() && !self.docker
    }

    pub fn check(&self) -> R<()> {
        self.agents()?;
        self.languages().map(drop)
    }

    fn languages(&self) -> R<Vec<(&'static str, &'static str, &str)>> {
        let mut out: Vec<(&'static str, &'static str, &str)> = vec![];
        for l in &self.languages {
            let (name, version) = l.split_once('@').unwrap_or((l, LATEST));
            let (name, label) = LANGUAGES.iter().find(|x| x.0 == name).ok_or_else(|| {
                err(ErrorCode::BadRequest, format!("unknown language {name:?}")).hint(format!(
                    "available: {}; others can be installed in a VM with `mise use -g NAME`",
                    LANGUAGES.iter().map(|l| l.0).collect::<Vec<_>>().join(", ")
                ))
            })?;
            if !version_ok(version) {
                return Err(err(
                    ErrorCode::BadRequest,
                    format!("invalid version in {l:?}"),
                ));
            }
            if !out.iter().any(|(x, ..)| x == name) {
                out.push((name, label, version));
            }
        }
        out.sort();
        Ok(out)
    }

    fn agents(&self) -> R<Vec<(&'static Agent, &str)>> {
        let mut out: Vec<(&'static Agent, &str)> = vec![];
        for a in &self.agents {
            let (name, version) = a.split_once('@').unwrap_or((a, LATEST));
            let agent = AGENTS.iter().find(|x| x.name == name).ok_or_else(|| {
                err(ErrorCode::BadRequest, format!("unknown agent {name:?}")).hint(format!(
                    "available: {}",
                    AGENTS.iter().map(|a| a.name).collect::<Vec<_>>().join(", ")
                ))
            })?;
            if !version_ok(version) {
                return Err(err(
                    ErrorCode::BadRequest,
                    format!("invalid version in {a:?}"),
                ));
            }
            if !out.iter().any(|(x, _)| x.name == name) {
                out.push((agent, version));
            }
        }
        // The order they were ticked in must not make a new layer.
        out.sort_by_key(|(a, _)| a.name);
        Ok(out)
    }

    /// The layer's key: its content on `base` for `account`. The shell is left out: it is
    /// set at every boot, so changing it needs no new layer.
    fn key(&self, base: &str, account: &Account, known: &Known) -> R<String> {
        use sha2::Digest;
        let mut h = sha2::Sha256::new();
        for part in [
            FORMAT,
            base,
            &format!(
                "{}:{}:{}:{}",
                account.name, account.uid, account.gid, account.home
            ),
            NPM,
            STARTERS,
            CLEANUP,
            presets::SCRUB,
            EXPORT,
        ] {
            h.update(part.as_bytes());
            h.update(b"\0");
        }
        for (a, version) in self.agents()? {
            let version = exact(known, a.name, version);
            h.update(format!("{}\0{version}\0{}\0", a.name, a.install).as_bytes());
        }
        for (l, _, version) in self.languages()? {
            h.update(format!("{l}\0{version}\0{LANGUAGE}\0").as_bytes());
            // Installed as `latest`, which projects may ask mise for, so only the key has it.
            if let Some(v) = known.get(l).filter(|_| version == LATEST) {
                h.update(format!("{v}\0").as_bytes());
            }
        }
        if self.docker {
            h.update(DOCKER.as_bytes());
        }
        Ok(pocket_image::oci::hex(&h.finalize()))
    }
}

/// `latest` itself where nothing is known, as in layers from before `pocket update`.
fn exact<'a>(known: &'a Known, name: &str, version: &'a str) -> &'a str {
    match known.get(name) {
        Some(v) if version == LATEST => v,
        _ => version,
    }
}

/// The digest of the layer new VMs get, `None` when nothing was chosen (or the config
/// cannot be read).
pub fn current_digest(known: &Known) -> Option<String> {
    let choice = crate::config::tools_choice().ok()?;
    if choice.is_empty() {
        return None;
    }
    let base = presets::current_digest(presets::BASE)?;
    let key = choice.key(&base, &crate::account::host()?, known).ok()?;
    Some(format!("sha256:{key}"))
}

/// The layer for the current choice on `base`, built now if it is missing.
pub async fn ensure(
    d: &Arc<Daemon>,
    base: &Image,
    progress: &(dyn Fn(&str) + Send + Sync),
) -> R<Option<Image>> {
    let choice = crate::config::tools_choice().map_err(|e| {
        err(ErrorCode::BadRequest, e)
            .hint("fix the file; new VMs would silently miss the tools chosen in it")
    })?;
    if choice.is_empty() {
        return Ok(None);
    }
    let Some(account) = crate::account::host() else {
        tracing::warn!("no usable host account: VMs run without the chosen tools");
        return Ok(None);
    };
    let stored = |known: &Known| -> R<Option<Image>> {
        let key = choice.key(&base.digest, &account, known)?;
        presets::find_version(d, NAME, &format!("sha256:{key}"))
    };
    if let Some(i) = stored(&updates::known(d))? {
        return Ok(Some(i));
    }
    let _one = d.builds.turn(progress).await;
    if let Some(i) = stored(&updates::known(d))? {
        return Ok(Some(i));
    }
    d.builds.tell("looking up the latest versions");
    progress("looking up the latest versions");
    let known = updates::refreshed(d, &choice).await?;
    make(d, base, &choice, account, &known, progress)
        .await
        .map(Some)
}

/// The layer with the versions in `found` for what is not pinned, for all new VMs from now on.
pub async fn renew(
    d: &Arc<Daemon>,
    base: &Image,
    choice: &Choice,
    found: Known,
    progress: &(dyn Fn(&str) + Send + Sync),
) -> R<()> {
    let account = crate::account::host().ok_or_else(|| {
        err(
            ErrorCode::HostSetup,
            "VMs get no agents, for this account cannot be used in them",
        )
        .hint("run pocket as an ordinary user")
    })?;
    let _one = d.builds.turn(progress).await;
    let mut known = updates::known(d);
    known.extend(found);
    make(d, base, choice, account, &known, progress)
        .await
        .map(drop)
}

/// Builds the layer if it is missing. `known` counts only once it is there. The caller has
/// the turn to build.
async fn make(
    d: &Arc<Daemon>,
    base: &Image,
    choice: &Choice,
    account: Account,
    known: &Known,
    progress: &(dyn Fn(&str) + Send + Sync),
) -> R<Image> {
    let key = choice.key(&base.digest, &account, known)?;
    let image = match presets::find_version(d, NAME, &format!("sha256:{key}"))? {
        Some(i) => i,
        None => build(d, base, choice, account, known, &key, progress).await?,
    };
    updates::adopt(d, known)?;
    Ok(image)
}

async fn build(
    d: &Arc<Daemon>,
    base: &Image,
    choice: &Choice,
    account: Account,
    known: &Known,
    key: &str,
    progress: &(dyn Fn(&str) + Send + Sync),
) -> R<Image> {
    let say = |s: &str| {
        d.builds.tell(s);
        progress(s)
    };
    let progress: &(dyn Fn(&str) + Send + Sync) = &say;
    let agents: Vec<(&Agent, &str)> = choice
        .agents()?
        .into_iter()
        .map(|(a, version)| (a, exact(known, a.name, version)))
        .collect();
    let installing = |label: &str, version: &str| match version {
        LATEST => format!("installing {label}"),
        _ => format!("installing {label} {version}"),
    };
    let scripts: Vec<(String, String, &str)> = agents
        .iter()
        .map(|(a, version)| {
            let mut what = installing(a.label, version);
            if a.name == "mu" {
                what.push_str(" and Bun");
            }
            (what, format!("{NPM}\n{}", a.install), *version)
        })
        .collect();
    let languages: Vec<(String, &str, &str)> = choice
        .languages()?
        .into_iter()
        .map(|(name, label, version)| (installing(label, version), name, version))
        .collect();
    let mut steps: Vec<Step> = scripts
        .iter()
        .map(|(what, script, version)| Step {
            what,
            script,
            env: vec![("VERSION".into(), version.to_string())],
            as_user: true,
        })
        .collect();
    for (what, name, version) in &languages {
        steps.push(Step {
            what,
            script: LANGUAGE,
            env: vec![
                ("TOOL".into(), name.to_string()),
                ("VERSION".into(), version.to_string()),
            ],
            as_user: true,
        });
    }
    if choice.docker {
        steps.push(Step {
            what: "installing Docker and Compose",
            script: DOCKER,
            env: vec![],
            as_user: false,
        });
    }
    let names: Vec<&str> = agents.iter().map(|(a, _)| a.name).collect();
    steps.push(Step {
        what: if agents.is_empty() {
            "preparing the shell command directory"
        } else {
            "linking agent commands into the shell"
        },
        script: STARTERS,
        env: vec![("AGENTS".into(), names.join(" "))],
        as_user: true,
    });
    steps.push(Step {
        what: "clearing installer caches",
        script: CLEANUP,
        env: vec![],
        as_user: true,
    });
    // The layer may be used with another pocket CA later, like the base.
    steps.push(Step {
        what: "removing temporary VM settings",
        script: presets::SCRUB,
        env: vec![],
        as_user: false,
    });
    let layers = Layers {
        base: base.clone(),
        tools: None,
    };
    presets::build_into_store(
        d,
        NAME,
        key,
        Recipe {
            layers: &layers,
            account: Some(account),
            steps,
            export: EXPORT,
        },
        progress,
    )
    .await
}

#[cfg(test)]
mod tests {
    use super::*;

    fn choice(a: &[&str]) -> Choice {
        Choice {
            agents: a.iter().map(|s| s.to_string()).collect(),
            languages: vec![],
            docker: false,
        }
    }

    fn sam() -> Account {
        Account {
            name: "sam".into(),
            uid: 1000,
            gid: 1000,
            home: "/home/sam".into(),
            shell: "bash".into(),
        }
    }

    #[test]
    fn the_key_covers_what_changes_the_content() {
        let none = Known::new();
        let k = |c: &Choice, base: &str, a: &Account| c.key(base, a, &none).unwrap();
        let c = choice(&["mu", "pi"]);
        let first = k(&c, "b1", &sam());
        assert_eq!(first, k(&choice(&["pi", "mu", "mu"]), "b1", &sam()));
        assert_ne!(first, k(&c, "b2", &sam()), "base");
        assert_ne!(first, k(&choice(&["mu"]), "b1", &sam()), "agents");
        assert_ne!(first, k(&choice(&["mu@0.5.2", "pi"]), "b1", &sam()));
        let mut other = sam();
        other.uid = 1001;
        assert_ne!(first, k(&c, "b1", &other), "account");
        let mut fish = sam();
        fish.shell = "fish".into();
        assert_eq!(first, k(&c, "b1", &fish), "the shell needs no new layer");
        let mut go = c.clone();
        go.languages = vec!["go".into()];
        assert_ne!(first, k(&go, "b1", &sam()), "languages");
        let docker = Choice {
            docker: true,
            ..c.clone()
        };
        assert_ne!(first, k(&docker, "b1", &sam()), "docker");
    }

    #[test]
    fn a_new_version_of_what_is_not_pinned_makes_a_new_layer() {
        let known = |v: &[(&str, &str)]| -> Known {
            v.iter()
                .map(|(a, b)| (a.to_string(), b.to_string()))
                .collect()
        };
        let mut c = choice(&["mu", "pi@1.10.0"]);
        c.languages = vec!["go".into(), "bun@1.4.0".into()];
        let k = |v: &[(&str, &str)]| c.key("b", &sam(), &known(v)).unwrap();
        let first = k(&[("mu", "0.5.5"), ("go", "1.27.4")]);
        assert_ne!(first, k(&[]));
        assert_ne!(first, k(&[("mu", "0.5.8"), ("go", "1.27.4")]));
        assert_ne!(first, k(&[("mu", "0.5.5"), ("go", "1.27.5")]));
        let more = [
            ("mu", "0.5.5"),
            ("go", "1.27.4"),
            ("pi", "1.12.0"),
            ("bun", "1.5.0"),
            ("codex", "0.180.0"),
        ];
        assert_eq!(first, k(&more), "pinned or not chosen");
        let pinned = choice(&["mu@0.5.5"]).key("b", &sam(), &known(&[]));
        let same = choice(&["mu"]).key("b", &sam(), &known(&[("mu", "0.5.5")]));
        assert_eq!(pinned.unwrap(), same.unwrap());
    }

    #[test]
    fn versions_cannot_carry_shell_or_npm_syntax() {
        for bad in [
            "nope",
            "mu@",
            "mu@1 2",
            "mu@$(id)",
            "mu@../x",
            "mu@npm:evil",
        ] {
            assert!(
                choice(&[bad]).key("b", &sam(), &Known::new()).is_err(),
                "{bad}"
            );
            let c = Choice {
                agents: vec![],
                languages: vec![bad.replace("mu", "go")],
                docker: false,
            };
            assert!(c.check().is_err(), "{bad}");
        }
    }
}
