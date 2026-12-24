//! Daemon-side settings from `~/.config/pocket/config.toml` (`[pool]`, `[idle]`), with
//! environment overrides (`POCKET_POOL_SIZE`, `POCKET_POOL_MAX_MEMORY`, `POCKET_IDLE_PAUSE`,
//! `POCKET_IDLE_HIBERNATE`, `POCKET_IDLE_TICK`; the tick also drives session-state notifications).

use pocket_proto::rpc::parse_duration_ms;

#[derive(Debug, Clone)]
pub struct DaemonConfig {
    pub pool_enabled: bool,
    pub pool_size: u32,
    pub pool_max_memory_mib: u64,
    /// 0 = never.
    pub idle_pause_ms: u64,
    pub idle_hibernate_ms: u64,
    pub idle_tick_ms: u64,
}

impl Default for DaemonConfig {
    fn default() -> Self {
        DaemonConfig {
            pool_enabled: true,
            pool_size: 2,
            pool_max_memory_mib: 8 << 10,
            idle_pause_ms: 30 * 60_000,
            idle_hibernate_ms: 2 * 3_600_000,
            idle_tick_ms: 2_000,
        }
    }
}

/// `8G`, `512M`, `1024` (MiB).
fn parse_mib(s: &str) -> Option<u64> {
    let s = s.trim();
    let (n, mul) = match s.as_bytes().last()? {
        b'G' | b'g' => (&s[..s.len() - 1], 1024),
        b'M' | b'm' => (&s[..s.len() - 1], 1),
        _ => (s, 1),
    };
    n.parse::<u64>().ok()?.checked_mul(mul)
}

fn path() -> std::path::PathBuf {
    std::env::var_os("XDG_CONFIG_HOME")
        .filter(|v| !v.is_empty())
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| {
            std::path::PathBuf::from(std::env::var_os("HOME").unwrap_or_default()).join(".config")
        })
        .join("pocket/config.toml")
}

/// `None` when there is no config file.
fn read() -> Result<Option<toml_edit::DocumentMut>, String> {
    let path = path();
    let text = match std::fs::read_to_string(&path) {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("{}: {e}", path.display())),
    };
    let doc: toml_edit::DocumentMut = text
        .parse()
        .map_err(|e| format!("{}: {e}", path.display()))?;
    *last_good() = Some(doc.clone());
    Ok(Some(doc))
}

fn last_good() -> std::sync::MutexGuard<'static, Option<toml_edit::DocumentMut>> {
    static LAST: std::sync::Mutex<Option<toml_edit::DocumentMut>> = std::sync::Mutex::new(None);
    LAST.lock().unwrap_or_else(|e| e.into_inner())
}

/// For VMs on their way while the file is being edited: what it said when it could last be
/// read. Not for what must hold at once, such as a login that was switched off.
fn settled() -> Result<Option<toml_edit::DocumentMut>, String> {
    read().or_else(|e| match last_good().clone() {
        Some(doc) => Ok(Some(doc)),
        None => Err(e),
    })
}

/// The size of a VM that asks for none.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VmSize {
    pub cpus: u8,
    pub memory_mib: u32,
    pub disk_mib: u64,
}

pub const VM: VmSize = VmSize {
    cpus: crate::daemon::DEFAULT_CPUS,
    memory_mib: crate::daemon::DEFAULT_MEMORY_MIB,
    disk_mib: crate::daemon::DEFAULT_DISK_MIB,
};

/// `[vm]`. `None`: the file cannot be read and never could.
pub fn vm_size() -> Option<VmSize> {
    let doc = settled().ok()?;
    Some(doc.map_or(VM, |d| vm_size_from(&d)))
}

fn vm_size_from(doc: &toml_edit::DocumentMut) -> VmSize {
    let get = |k: &str| doc.get("vm").and_then(|t| t.get(k));
    let mib = |k: &str| get(k).and_then(|v| v.as_str()).and_then(parse_mib);
    VmSize {
        cpus: get("cpus")
            .and_then(|v| v.as_integer())
            .and_then(|n| u8::try_from(n).ok())
            .filter(|n| (1..=64).contains(n))
            .unwrap_or(VM.cpus),
        memory_mib: mib("memory")
            .and_then(|n| u32::try_from(n).ok())
            .filter(|n| (256..=1 << 20).contains(n))
            .unwrap_or(VM.memory_mib),
        disk_mib: mib("disk")
            .filter(|n| (1024..=1 << 24).contains(n))
            .unwrap_or(VM.disk_mib),
    }
}

/// `[shell]`: program and whether its settings go along.
pub fn shell() -> (Option<String>, bool) {
    settled()
        .ok()
        .flatten()
        .map_or((None, false), |d| shell_from(&d))
}

fn shell_from(doc: &toml_edit::DocumentMut) -> (Option<String>, bool) {
    let get = |k: &str| doc.get("shell").and_then(|t| t.get(k));
    (
        get("program")
            .and_then(|v| v.as_str())
            .filter(|s| crate::shellcfg::SHELLS.contains(s))
            .map(String::from),
        get("copy_settings")
            .and_then(|v| v.as_bool())
            .unwrap_or(false),
    )
}

/// `[git]` name and email.
pub fn git_identity() -> (Option<String>, Option<String>) {
    settled()
        .ok()
        .flatten()
        .map_or((None, None), |d| git_from(&d))
}

fn git_from(doc: &toml_edit::DocumentMut) -> (Option<String>, Option<String>) {
    let get = |k: &str| {
        let v = doc.get("git")?.get(k)?.as_str()?;
        (!v.is_empty()).then(|| v.to_string())
    };
    (get("name"), get("email"))
}

/// The saved answers of `setup`; `None` when it never ran.
pub fn settings() -> Result<Option<pocket_proto::rpc::Settings>, String> {
    read()?.map_or(Ok(None), |d| settings_from(&d))
}

fn settings_from(
    doc: &toml_edit::DocumentMut,
) -> Result<Option<pocket_proto::rpc::Settings>, String> {
    if doc.get("vm").is_none() {
        return Ok(None);
    }
    let size = vm_size_from(doc);
    let (shell, shell_settings) = shell_from(doc);
    let (git_name, git_email) = git_from(doc);
    Ok(Some(pocket_proto::rpc::Settings {
        agents: strings(doc, "tools", "agents"),
        languages: strings(doc, "tools", "languages"),
        logins: strings(doc, "logins", "agents"),
        copy_logins: strings(doc, "logins", "copy"),
        git_name,
        git_email,
        shell: shell
            .or_else(crate::account::login_shell)
            .filter(|s| crate::shellcfg::SHELLS.contains(&s.as_str()))
            .unwrap_or_else(|| "bash".into()),
        shell_settings,
        cpus: size.cpus,
        memory_mib: size.memory_mib,
        disk_mib: size.disk_mib,
        model_port: model_port_from(doc)?,
    }))
}

/// Writes the answers into the file, leaving everything else in it as it is.
pub fn save(s: &pocket_proto::rpc::Settings) -> Result<(), String> {
    let mut doc = read()?.unwrap_or_default();
    write_settings(&mut doc, s);
    let path = path();
    // A link into a folder of dotfiles stays a link.
    let path = path.canonicalize().unwrap_or(path);
    let dir = path.parent().ok_or("no config folder")?;
    let fail = |e: std::io::Error| format!("write {}: {e}", path.display());
    std::fs::create_dir_all(dir).map_err(fail)?;
    let tmp = dir.join(format!(".config.toml.{}", std::process::id()));
    std::fs::write(&tmp, doc.to_string())
        .and_then(|()| std::fs::File::open(&tmp)?.sync_all())
        .and_then(|()| std::fs::rename(&tmp, &path))
        .map_err(|e| {
            let _ = std::fs::remove_file(&tmp);
            fail(e)
        })
}

fn write_settings(doc: &mut toml_edit::DocumentMut, s: &pocket_proto::rpc::Settings) {
    use toml_edit::{Array, Item, value};
    let list = |v: &[String]| value(v.iter().collect::<Array>());
    let gb = |mib: u64| match mib % 1024 {
        0 => format!("{}G", mib / 1024),
        _ => format!("{mib}M"),
    };
    let text = |v: &Option<String>| v.as_ref().map_or(Item::None, value);
    let port = s.model_port.map_or(Item::None, |p| value(i64::from(p)));
    for (table, key, item) in [
        ("tools", "agents", list(&s.agents)),
        ("tools", "languages", list(&s.languages)),
        ("logins", "agents", list(&s.logins)),
        ("logins", "copy", list(&s.copy_logins)),
        ("git", "name", text(&s.git_name)),
        ("git", "email", text(&s.git_email)),
        ("shell", "program", value(&s.shell)),
        ("shell", "copy_settings", value(s.shell_settings)),
        ("vm", "cpus", value(i64::from(s.cpus))),
        ("vm", "memory", value(gb(s.memory_mib.into()))),
        ("vm", "disk", value(gb(s.disk_mib))),
        ("host", "model_port", port),
    ] {
        let t = doc.entry(table).or_insert_with(toml_edit::table);
        if !t.is_table_like() {
            *t = toml_edit::table();
        }
        let t = t.as_table_like_mut().unwrap();
        match item {
            Item::None => {
                t.remove(key);
            }
            // Keeps a comment behind the old value.
            Item::Value(mut new) => match t.get_mut(key).and_then(Item::as_value_mut) {
                Some(old) => {
                    *new.decor_mut() = old.decor().clone();
                    *old = new;
                }
                None => {
                    t.insert(key, Item::Value(new));
                }
            },
            other => {
                t.insert(key, other);
            }
        }
        if t.is_empty() {
            doc.remove(table);
        }
    }
}

/// `[tools]`, read when needed: `pocket config` may change it while the daemon runs.
pub fn tools_choice() -> Result<crate::tools::Choice, String> {
    Ok(read()?.map(|d| tools_from(&d)).unwrap_or_default())
}

/// `[logins]`: whose logins folder and named VMs get, and which of them only work as a copy.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LoginChoice {
    pub agents: Vec<crate::logins::Agent>,
    /// `agent/provider`, each agreed to by the user.
    pub copy: Vec<String>,
}

pub fn login_choice() -> Result<LoginChoice, String> {
    login_choice_from(read()?)
}

/// The same for a VM that is being made or started.
pub fn logins_to_give() -> Result<LoginChoice, String> {
    login_choice_from(settled()?)
}

fn login_choice_from(doc: Option<toml_edit::DocumentMut>) -> Result<LoginChoice, String> {
    let Some(doc) = doc else {
        return Ok(LoginChoice::default());
    };
    let mut c = LoginChoice {
        copy: strings(&doc, "logins", "copy"),
        ..Default::default()
    };
    for a in strings(&doc, "logins", "agents") {
        match crate::logins::Agent::named(&a) {
            Some(a) => c.agents.push(a),
            None => return Err(format!("[logins] agents: unknown agent {a:?}")),
        }
    }
    Ok(c)
}

/// `[host] model_port`: the one port on this machine that VMs may reach (V34).
pub fn model_port() -> Result<Option<u16>, String> {
    match read()? {
        Some(doc) => model_port_from(&doc),
        None => Ok(None),
    }
}

fn model_port_from(doc: &toml_edit::DocumentMut) -> Result<Option<u16>, String> {
    let Some(v) = doc.get("host").and_then(|t| t.get("model_port")) else {
        return Ok(None);
    };
    v.as_integer()
        .and_then(|n| u16::try_from(n).ok())
        .filter(|n| *n > 0)
        .map(Some)
        .ok_or_else(|| "[host] model_port: use a number from 1 to 65535".into())
}

fn strings(doc: &toml_edit::DocumentMut, table: &str, key: &str) -> Vec<String> {
    doc.get(table)
        .and_then(|t| t.get(key))
        .and_then(|v| v.as_array())
        .map(|a| {
            a.iter()
                .filter_map(|v| v.as_str().map(String::from))
                .collect()
        })
        .unwrap_or_default()
}

fn tools_from(doc: &toml_edit::DocumentMut) -> crate::tools::Choice {
    crate::tools::Choice {
        agents: strings(doc, "tools", "agents"),
        languages: strings(doc, "tools", "languages"),
    }
}

impl DaemonConfig {
    pub fn load() -> DaemonConfig {
        let mut c = DaemonConfig::default();
        match read() {
            Ok(Some(doc)) => c.apply_toml(&doc),
            Ok(None) => {}
            Err(e) => tracing::warn!("{e}; using defaults"),
        }
        c.apply_env(|k| std::env::var(k).ok());
        c
    }

    fn apply_toml(&mut self, doc: &toml_edit::DocumentMut) {
        let get = |t: &str, k: &str| doc.get(t).and_then(|t| t.get(k)).cloned();
        if let Some(v) = get("pool", "enabled").and_then(|v| v.as_bool()) {
            self.pool_enabled = v;
        }
        if let Some(v) = get("pool", "size").and_then(|v| v.as_integer()) {
            self.pool_size = v.clamp(0, 16) as u32;
        }
        if let Some(v) =
            get("pool", "max_total_memory").and_then(|v| v.as_str().and_then(parse_mib))
        {
            self.pool_max_memory_mib = v;
        }
        if let Some(v) =
            get("idle", "pause_after").and_then(|v| v.as_str().and_then(parse_duration_ms))
        {
            self.idle_pause_ms = v;
        }
        if let Some(v) =
            get("idle", "hibernate_after").and_then(|v| v.as_str().and_then(parse_duration_ms))
        {
            self.idle_hibernate_ms = v;
        }
    }

    fn apply_env(&mut self, var: impl Fn(&str) -> Option<String>) {
        if let Some(n) = var("POCKET_POOL_SIZE").and_then(|v| v.parse::<u32>().ok()) {
            self.pool_size = n.min(16);
            self.pool_enabled = n > 0;
        }
        if let Some(m) = var("POCKET_POOL_MAX_MEMORY").and_then(|v| parse_mib(&v)) {
            self.pool_max_memory_mib = m;
        }
        if let Some(ms) = var("POCKET_IDLE_PAUSE").and_then(|v| parse_duration_ms(&v)) {
            self.idle_pause_ms = ms;
        }
        if let Some(ms) = var("POCKET_IDLE_HIBERNATE").and_then(|v| parse_duration_ms(&v)) {
            self.idle_hibernate_ms = ms;
        }
        if let Some(ms) = var("POCKET_IDLE_TICK").and_then(|v| parse_duration_ms(&v)) {
            self.idle_tick_ms = ms.max(100);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tools() {
        let doc = |s: &str| s.parse::<toml_edit::DocumentMut>().unwrap();
        let c = tools_from(&doc("[tools]\nagents = [\"mu\", \"pi@1.2.3\"]\n"));
        assert_eq!(c.agents, ["mu", "pi@1.2.3"]);
        assert!(tools_from(&doc("")).is_empty());
        assert!(tools_from(&doc("tools = 3")).is_empty());
    }

    #[test]
    fn answers_are_kept_and_the_rest_of_the_file_too() {
        let mut doc: toml_edit::DocumentMut =
            "# mine\n[idle]\npause_after = \"10m\"\n\n[vm]\ncpus = 2 # few\n"
                .parse()
                .unwrap();
        assert!(
            settings_from(&"[idle]\n".parse().unwrap())
                .unwrap()
                .is_none()
        );
        let s = pocket_proto::rpc::Settings {
            agents: vec!["mu".into(), "pi@1.2.3".into()],
            languages: vec!["go".into()],
            logins: vec!["mu".into()],
            copy_logins: vec!["pi/amazon-bedrock".into()],
            git_name: Some("Sam \"S\" Doe".into()),
            git_email: Some("sam@example.com".into()),
            shell: "zsh".into(),
            shell_settings: true,
            cpus: 6,
            memory_mib: 1536,
            disk_mib: 50 << 10,
            model_port: Some(8000),
        };
        write_settings(&mut doc, &s);
        let text = doc.to_string();
        assert!(
            text.starts_with("# mine\n[idle]\npause_after = \"10m\"\n"),
            "{text}"
        );
        assert!(text.contains("cpus = 6 # few"), "{text}");
        let again: toml_edit::DocumentMut = text.parse().unwrap();
        assert_eq!(settings_from(&again).unwrap(), Some(s.clone()));
        let less = pocket_proto::rpc::Settings {
            git_name: None,
            git_email: None,
            model_port: None,
            copy_logins: vec![],
            ..s
        };
        write_settings(&mut doc, &less);
        let text = doc.to_string();
        assert!(
            !text.contains("[git]") && !text.contains("[host]"),
            "{text}"
        );
        assert_eq!(settings_from(&doc).unwrap(), Some(less));
    }

    #[test]
    fn model_port() {
        let port = |s: &str| model_port_from(&s.parse().unwrap());
        assert_eq!(port(""), Ok(None));
        assert_eq!(port("[host]\nmodel_port = 8000\n"), Ok(Some(8000)));
        for bad in ["0", "65536", "-1", "\"8000\"", "[8000, 22]"] {
            assert!(
                port(&format!("[host]\nmodel_port = {bad}\n")).is_err(),
                "{bad}"
            );
        }
    }

    #[test]
    fn file_then_env() {
        let mut c = DaemonConfig::default();
        let doc: toml_edit::DocumentMut =
            "[pool]\nsize = 3\nmax_total_memory = \"4G\"\n[idle]\npause_after = \"10m\"\nhibernate_after = \"never\"\n"
                .parse()
                .unwrap();
        c.apply_toml(&doc);
        assert_eq!((c.pool_size, c.pool_max_memory_mib), (3, 4096));
        assert_eq!((c.idle_pause_ms, c.idle_hibernate_ms), (600_000, 0));
        c.apply_env(|k| (k == "POCKET_POOL_SIZE").then(|| "0".to_string()));
        assert!(!c.pool_enabled);
        assert_eq!(parse_duration_ms("500ms"), Some(500));
        assert_eq!(parse_duration_ms("2x"), None);
    }
}
