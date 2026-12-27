//! The form of `pocket setup` and `pocket config`: one page, every answer filled in, so Enter
//! alone is enough. A pure model driven by keys, drawn by [`draw`].

use pocket_proto::rpc::{HostLogin, Settings, SetupInfo};
use ratatui::Frame;
use ratatui::crossterm::event::{KeyCode, KeyEvent, KeyEventKind, KeyModifiers};
use ratatui::layout::Rect;
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Clear, Paragraph, Wrap};
use std::io;

use crate::theme::Theme;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Answers {
    pub settings: Settings,
    /// Whether agents may use GitHub as the user (a stored token, V9).
    pub github: bool,
    /// Whether to ask for a Claude Code token after the form.
    pub claude_token: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Done {
    Save(Box<Answers>),
    Cancel,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Row {
    Agent(usize),
    Login(usize),
    ClaudeToken,
    /// Index into the logins that only work as a copy.
    Copy(usize),
    GitHub,
    GitName,
    GitEmail,
    Shell,
    ShellSettings,
    Language(usize),
    Docker,
    Cpus,
    Memory,
    Disk,
    Port,
}

pub struct Form {
    info: SetupInfo,
    pub install: bool,
    answers: Answers,
    focus: usize,
    /// A login to copy, waiting for a yes.
    asking: Option<usize>,
    pub theme: Theme,
}

/// The local model servers' usual port (`llama-server`, and mu's default).
const PORT: u16 = 8000;

const COPY_WARNING: &str = "Anything that runs in the VM can read it, send it elsewhere and keep using it. Pocket cannot revoke it.";

fn base(choice: &str) -> &str {
    choice.split('@').next().unwrap_or(choice)
}

fn toggle(list: &mut Vec<String>, name: &str) {
    match list.iter().position(|x| base(x) == name) {
        Some(i) => {
            list.remove(i);
        }
        None => list.push(name.into()),
    }
}

fn has(list: &[String], name: &str) -> bool {
    list.iter().any(|x| base(x) == name)
}

fn gb(mib: u64) -> String {
    match mib % 1024 {
        0 => format!("{} GB", mib / 1024),
        _ => format!("{mib} MB"),
    }
}

fn step(value: u64, by: u64, up: bool, min: u64, max: u64) -> u64 {
    let next = match up {
        true => value / by * by + by,
        false => value.saturating_sub(1) / by * by,
    };
    next.clamp(min.min(max), max)
}

impl Form {
    pub fn new(info: SetupInfo, theme: Theme) -> Form {
        let stored = |p: &str| info.stored.iter().any(|s| s == p);
        Form {
            answers: Answers {
                settings: info.settings.clone(),
                github: stored("github"),
                claude_token: false,
            },
            install: !info.configured,
            info,
            focus: 0,
            asking: None,
            theme,
        }
    }

    fn copies(&self) -> Vec<&HostLogin> {
        let agents = &self.answers.settings.agents;
        self.info
            .logins
            .iter()
            .filter(|l| l.copyable && has(agents, &l.agent))
            .collect()
    }

    fn usable(&self, agent: &str) -> Vec<&HostLogin> {
        let of = |l: &&HostLogin| l.agent == agent && l.problem.is_none();
        self.info.logins.iter().filter(of).collect()
    }

    fn rows(&self) -> Vec<Row> {
        let mut r: Vec<Row> = (0..self.info.agents.len()).map(Row::Agent).collect();
        let chosen = |n: &str| has(&self.answers.settings.agents, n);
        for (i, a) in self.info.agents.iter().enumerate() {
            if chosen(&a.name) && !self.usable(&a.name).is_empty() {
                r.push(Row::Login(i));
            }
        }
        if chosen("claude") {
            r.push(Row::ClaudeToken);
        }
        r.extend((0..self.copies().len()).map(Row::Copy));
        r.extend([Row::GitHub, Row::GitName, Row::GitEmail, Row::Shell]);
        if !self.shell_files().is_empty() {
            r.push(Row::ShellSettings);
        }
        r.extend((0..self.info.languages.len()).map(Row::Language));
        r.extend([Row::Docker, Row::Cpus, Row::Memory, Row::Disk, Row::Port]);
        r
    }

    fn shell_files(&self) -> &[pocket_proto::rpc::ShellFileInfo] {
        let s = &self.answers.settings.shell;
        let found = self.info.shells.iter().find(|x| &x.name == s);
        found.map_or(&[], |x| &x.files)
    }

    fn row(&self) -> Row {
        let rows = self.rows();
        rows[self.focus.min(rows.len() - 1)]
    }

    /// `None`: go on.
    pub fn key(&mut self, k: KeyEvent) -> Option<Done> {
        if k.kind == KeyEventKind::Release {
            return None;
        }
        let ctrl = k.modifiers.contains(KeyModifiers::CONTROL);
        if ctrl && k.code == KeyCode::Char('c') {
            return Some(Done::Cancel);
        }
        if let Some(i) = self.asking {
            if matches!(k.code, KeyCode::Char('y' | 'Y'))
                && let Some(l) = self.copies().get(i)
            {
                let name = format!("{}/{}", l.agent, l.provider);
                self.answers.settings.copy_logins.push(name);
            }
            self.asking = None;
            return None;
        }
        let row = self.row();
        let text = matches!(row, Row::GitName | Row::GitEmail | Row::Port);
        let last = self.rows().len() - 1;
        match k.code {
            KeyCode::Enter => return Some(Done::Save(Box::new(self.done()))),
            KeyCode::Esc => return Some(Done::Cancel),
            KeyCode::Up | KeyCode::BackTab => self.focus = self.focus.min(last).saturating_sub(1),
            KeyCode::Down | KeyCode::Tab => self.focus = (self.focus + 1).min(last),
            KeyCode::PageDown | KeyCode::PageUp => {
                let rows = self.rows();
                let section = self.section(row);
                let start = |i: usize| i == 0 || self.section(rows[i - 1]) != self.section(rows[i]);
                self.focus = if k.code == KeyCode::PageDown {
                    (self.focus + 1..=last).find(|&i| start(i)).unwrap_or(last)
                } else {
                    (0..self.focus)
                        .rev()
                        .find(|&i| start(i) && self.section(rows[i]) != section)
                        .unwrap_or(0)
                };
            }
            KeyCode::Home => self.focus = 0,
            KeyCode::End => self.focus = last,
            KeyCode::Left => self.change(row, false),
            KeyCode::Right => self.change(row, true),
            KeyCode::Backspace => self.edit(row, None),
            KeyCode::Char('u') if ctrl => self.clear(row),
            KeyCode::Char(' ') if !matches!(row, Row::GitName | Row::GitEmail) => self.choose(row),
            KeyCode::Char(c) if text && !ctrl => self.edit(row, Some(c)),
            KeyCode::Char('k') if !ctrl => self.focus = self.focus.min(last).saturating_sub(1),
            KeyCode::Char('j') if !ctrl => self.focus = (self.focus + 1).min(last),
            _ => {}
        }
        None
    }

    pub fn paste(&mut self, t: &str) {
        let row = self.row();
        if self.asking.is_none() {
            for c in t.chars().filter(|c| !c.is_control()) {
                self.edit(row, Some(c));
            }
        }
    }

    /// Answers about agents that are not chosen are dropped.
    fn done(&self) -> Answers {
        let mut a = self.answers.clone();
        let agents = a.settings.agents.clone();
        a.settings.logins.retain(|l| has(&agents, l));
        a.settings
            .copy_logins
            .retain(|c| has(&agents, c.split('/').next().unwrap_or("")));
        a.claude_token &= has(&agents, "claude");
        for v in [&mut a.settings.git_name, &mut a.settings.git_email] {
            *v = v
                .take()
                .map(|t| t.trim().to_string())
                .filter(|t| !t.is_empty());
        }
        a
    }

    fn choose(&mut self, row: Row) {
        match row {
            Row::Agent(i) => {
                let name = self.info.agents[i].name.clone();
                toggle(&mut self.answers.settings.agents, &name);
                let s = &mut self.answers.settings;
                let on = has(&s.agents, &name);
                s.logins.retain(|l| *l != name);
                if on && !self.usable(&name).is_empty() {
                    self.answers.settings.logins.push(name);
                }
            }
            Row::Login(i) => {
                let name = self.info.agents[i].name.clone();
                toggle(&mut self.answers.settings.logins, &name);
            }
            Row::ClaudeToken => self.answers.claude_token ^= true,
            Row::Copy(i) => {
                let l = self.copies()[i];
                let name = format!("{}/{}", l.agent, l.provider);
                let copy = &mut self.answers.settings.copy_logins;
                match copy.iter().position(|c| *c == name) {
                    Some(at) => {
                        copy.remove(at);
                    }
                    None => self.asking = Some(i),
                }
            }
            Row::GitHub => self.answers.github ^= true,
            Row::ShellSettings => self.answers.settings.shell_settings ^= true,
            Row::Docker => self.answers.settings.docker ^= true,
            Row::Language(i) => {
                let name = self.info.languages[i].name.clone();
                toggle(&mut self.answers.settings.languages, &name);
            }
            Row::Port => {
                let p = &mut self.answers.settings.model_port;
                *p = match p {
                    Some(_) => None,
                    None => Some(PORT),
                };
            }
            Row::Shell | Row::Cpus | Row::Memory | Row::Disk => self.change(row, true),
            Row::GitName | Row::GitEmail => {}
        }
    }

    fn change(&mut self, row: Row, up: bool) {
        let s = &mut self.answers.settings;
        let cpus = u64::from(self.info.host_cpus.clamp(1, 64));
        let memory = self.info.host_memory_mib / 1024 * 1024;
        match row {
            Row::Cpus => s.cpus = step(s.cpus.into(), 1, up, 1, cpus) as u8,
            Row::Memory => s.memory_mib = step(s.memory_mib.into(), 1024, up, 1024, memory) as u32,
            Row::Disk => s.disk_mib = step(s.disk_mib, 10 << 10, up, 10 << 10, 2000 << 10),
            Row::Shell => {
                let names: Vec<&String> = self.info.shells.iter().map(|x| &x.name).collect();
                let at = names.iter().position(|n| **n == s.shell).unwrap_or(0);
                let n = names.len();
                s.shell = names[(at + if up { 1 } else { n - 1 }) % n].clone();
            }
            _ => {}
        }
    }

    fn edit(&mut self, row: Row, c: Option<char>) {
        let s = &mut self.answers.settings;
        let field = match row {
            Row::GitName => &mut s.git_name,
            Row::GitEmail => &mut s.git_email,
            Row::Port => {
                let now = s.model_port.unwrap_or(0);
                s.model_port = match c {
                    Some(c) => c
                        .to_digit(10)
                        .and_then(|d| now.checked_mul(10)?.checked_add(d as u16))
                        .or(s.model_port),
                    None => Some(now / 10),
                }
                .filter(|p| *p > 0);
                return;
            }
            _ => return,
        };
        let mut t = field.take().unwrap_or_default();
        match c {
            Some(c) if t.len() < 200 && !c.is_control() && !"<>".contains(c) => t.push(c),
            Some(_) => {}
            None => {
                t.pop();
            }
        }
        *field = Some(t).filter(|t| !t.is_empty());
    }

    fn clear(&mut self, row: Row) {
        let s = &mut self.answers.settings;
        match row {
            Row::GitName => s.git_name = None,
            Row::GitEmail => s.git_email = None,
            Row::Port => s.model_port = None,
            _ => {}
        }
    }

    fn section(&self, row: Row) -> &'static str {
        match row {
            Row::Agent(_) => "Agents",
            Row::Login(_) | Row::ClaudeToken | Row::Copy(_) => "Logins",
            Row::GitHub | Row::GitName | Row::GitEmail => "Git",
            Row::Shell | Row::ShellSettings => "Shell",
            Row::Language(i) if matches!(self.info.languages[i].name.as_str(), "bun" | "deno") => {
                "JS runtimes"
            }
            Row::Language(_) => "Toolchains",
            Row::Docker => "Containers",
            Row::Cpus | Row::Memory | Row::Disk => "Size of a VM",
            Row::Port => "Local models",
        }
    }

    /// The answer, and a remark behind it.
    fn line(&self, row: Row) -> (String, String) {
        let s = &self.answers.settings;
        let tick = |on: bool, t: &str| format!("[{}] {t}", if on { 'x' } else { ' ' });
        let value = |name: &str, v: String| format!("{name:<8}‹ {v} ›");
        let field = |name: &str, v: &Option<String>| {
            let v = v.as_deref().unwrap_or("");
            format!("{name:<8}{v}{}", if row == self.row() { "▏" } else { "" })
        };
        match row {
            Row::Agent(i) => {
                let a = &self.info.agents[i];
                let version = s
                    .agents
                    .iter()
                    .find(|x| base(x) == a.name && x.contains('@'));
                let label = match version.and_then(|v| v.split_once('@')) {
                    Some((_, v)) => format!("{} {v}", a.label),
                    None => a.label.clone(),
                };
                let found = if a.found { "detected" } else { "" };
                (tick(has(&s.agents, &a.name), &label), found.into())
            }
            Row::Login(i) => {
                let a = &self.info.agents[i];
                let list: Vec<String> = self
                    .usable(&a.name)
                    .iter()
                    .map(|l| match l.kind.as_str() {
                        // The provider's internal name would say less.
                        "ChatGPT login" => l.kind.clone(),
                        k => format!("{} {k}", l.provider),
                    })
                    .collect();
                (tick(has(&s.logins, &a.name), &a.label), list.join(", "))
            }
            Row::ClaudeToken => {
                let stored = self.info.stored.iter().any(|p| p == "anthropic");
                let what = match stored {
                    true => "Replace the token of Claude Code",
                    false => "Give Claude Code a token",
                };
                let note = if stored {
                    "one is stored"
                } else {
                    "asked for next"
                };
                (tick(self.answers.claude_token, what), note.into())
            }
            Row::Copy(i) => {
                let l = self.copies()[i];
                let on = s
                    .copy_logins
                    .contains(&format!("{}/{}", l.agent, l.provider));
                let text = format!("Copy {} for {}", l.provider, self.label(&l.agent));
                (tick(on, &text), "⚠ readable in the VM".into())
            }
            Row::GitHub => (
                tick(self.answers.github, "GitHub as you"),
                "push, pull requests".into(),
            ),
            Row::GitName => (field("Name", &s.git_name), String::new()),
            Row::GitEmail => (field("Email", &s.git_email), String::new()),
            Row::Shell => (value("Default", s.shell.clone()), String::new()),
            Row::ShellSettings => {
                let files = self.shell_files();
                let out: usize = files.iter().map(|f| f.left_out.len()).sum();
                let mut note = format!("{} file{}", files.len(), plural(files.len()));
                if out > 0 {
                    note += &format!(", {out} line{} with keys left out", plural(out));
                }
                (tick(s.shell_settings, "Copy its settings"), note)
            }
            Row::Language(i) => {
                let l = &self.info.languages[i];
                let note = match l.name.as_str() {
                    "bun" if has(&s.agents, "mu") => "also installed by mu",
                    "bun" | "deno" => "JavaScript / TypeScript",
                    _ => "",
                };
                let version = s
                    .languages
                    .iter()
                    .filter_map(|v| v.split_once('@'))
                    .find(|(name, _)| *name == l.name);
                let label = match version {
                    Some((_, v)) => format!("{} {v}", l.label),
                    None => l.label.clone(),
                };
                (tick(has(&s.languages, &l.name), &label), note.into())
            }
            Row::Docker => (tick(s.docker, "Docker"), "with compose".into()),
            Row::Cpus => (
                value("CPUs", s.cpus.to_string()),
                format!("of {}", self.info.host_cpus),
            ),
            Row::Memory => (
                value("Memory", gb(s.memory_mib.into())),
                format!(
                    "of {}, used as needed",
                    gb(self.info.host_memory_mib / 1024 * 1024)
                ),
            ),
            Row::Disk => (value("Disk", gb(s.disk_mib)), "used as needed".into()),
            Row::Port => {
                let t = match s.model_port {
                    Some(p) => format!("Open port {p} of this machine"),
                    None => "Open a port of this machine".into(),
                };
                (tick(s.model_port.is_some(), &t), String::new())
            }
        }
    }

    fn label<'a>(&'a self, agent: &'a str) -> &'a str {
        let known = self.info.agents.iter().find(|a| a.name == agent);
        known.map_or(agent, |a| &a.label)
    }

    /// What the row in focus means.
    fn help(&self, row: Row, narrow: bool) -> Vec<String> {
        let one = |t: &str| vec![t.to_string()];
        match row {
            Row::Agent(_) => one(
                "Install selected agents in every new VM. Each VM can update them independently.",
            ),
            Row::Login(_) => {
                one("The VM uses this login through pocket. The real key stays on this machine.")
            }
            Row::ClaudeToken => {
                one("Get a token with claude setup-token or add it later with pocket login claude.")
            }
            Row::Copy(i) => vec![
                self.copies()[i].problem.clone().unwrap_or_default(),
                "Anything in the VM could read and reuse this login.".into(),
            ],
            Row::GitHub => {
                one("Allow pushes and pull requests in your name. Main and master stay protected.")
            }
            Row::GitName | Row::GitEmail => one("Used for commits inside the VM."),
            Row::Shell => one("The shell that opens when you enter a VM."),
            Row::ShellSettings => {
                let mut v = one("Copied once, when a VM is made. Nothing is copied back.");
                for f in self.shell_files() {
                    let out = match f.left_out.is_empty() {
                        true => String::new(),
                        false => format!("  left out: {}", f.left_out.join(", ")),
                    };
                    v.push(format!("~/{}{out}", f.path));
                }
                // The files with something left out are the ones to look at.
                v[1..].sort_by_key(|l| !l.contains("  left out: "));
                v
            }
            Row::Language(_) if narrow => vec![
                "Included in every VM: Python, C, C++ and Node.js.".into(),
                "Select extras here for all new VMs, or let projects request them as needed."
                    .into(),
            ],
            Row::Language(i)
                if self.info.languages[i].name == "bun"
                    && has(&self.answers.settings.agents, "mu") =>
            {
                one("mu already installs Bun. Select it here to also install it through mise.")
            }
            Row::Language(i) => {
                let label = &self.info.languages[i].label;
                vec![
                    format!("Install {label} in every new VM."),
                    "Leave it off to let projects request it as needed.".into(),
                ]
            }
            Row::Docker => {
                one("Starts on first use inside the VM, separate from Docker on this machine.")
            }
            Row::Cpus | Row::Memory | Row::Disk => {
                one("A limit per VM. Each VM uses only what it needs.")
            }
            Row::Port => one("Let VMs reach a local model server on this port at 127.0.0.1."),
        }
    }
}

fn plural(n: usize) -> &'static str {
    if n == 1 { "" } else { "s" }
}

fn centered(area: Rect, width: u16, height: u16) -> Rect {
    let w = width.min(area.width);
    let h = height.min(area.height);
    Rect::new(
        area.x + (area.width - w) / 2,
        area.y + (area.height - h) / 2,
        w,
        h,
    )
}

pub fn draw(f: &mut Frame, form: &Form) {
    let t = form.theme;
    let screen = f.area();
    let rows = form.rows();
    let focus = form.focus.min(rows.len() - 1);
    let row = rows[focus];
    let narrow = screen.width < 58;
    let mut lines = Vec::new();
    let mut at = 0;
    let mut included = None;
    for (i, &item) in rows.iter().enumerate() {
        let section = form.section(item);
        if i > 0 && section != form.section(rows[i - 1]) && screen.height >= 17 {
            lines.push(None);
        }
        if item == Row::Language(0) && !narrow {
            included = Some(lines.len());
            lines.push(None);
        }
        if i == focus {
            at = lines.len();
        }
        lines.push(Some(item));
    }
    let header = if screen.height >= 14 {
        2
    } else {
        u16::from(screen.height >= 4)
    };
    let help = match screen.height {
        0..=7 => 0,
        8..=13 => 2,
        _ => 4,
    };
    let footer = u16::from(screen.height >= 2);
    let area = centered(screen, 88, lines.len() as u16 + header + help + footer);
    let line = |y| Rect::new(area.x, y, area.width, 1);
    if header > 0 {
        let name = if form.install {
            "pocket setup"
        } else {
            "pocket config"
        };
        let note = if narrow {
            form.section(row)
        } else if form.install {
            "Change later with pocket config"
        } else {
            "Defaults for new VMs"
        };
        f.render_widget(
            Line::from(vec![
                Span::styled(format!(" {name}"), t.title()),
                Span::styled(format!("   {note}"), t.dim()),
            ]),
            line(area.y),
        );
        if area.width >= 54 {
            f.render_widget(
                Line::styled(format!("{} / {} ", focus + 1, rows.len()), t.dim()).right_aligned(),
                line(area.y),
            );
        }
    }
    let h = usize::from(area.height.saturating_sub(header + help + footer));
    let mut top = (at + 1 + h * 2 / 5)
        .saturating_sub(h)
        .min(lines.len().saturating_sub(h));
    if lines[top].is_none() && Some(top) != included {
        top += 1;
    }
    let mut previous = "";
    for (j, &item) in lines.iter().skip(top).take(h).enumerate() {
        if Some(j + top) == included {
            f.render_widget(
                Line::from(vec![
                    Span::styled(" Included        ", t.title()),
                    Span::styled("Python · C · C++ · Node.js", t.dim()),
                ]),
                line(area.y + header + j as u16),
            );
        }
        let Some(item) = item else { continue };
        let section = form.section(item);
        let here = j + top == at;
        let (text, note) = form.line(item);
        let mut spans = vec![];
        if !narrow {
            let label = if section == previous { "" } else { section };
            spans.push(Span::styled(format!(" {label:<14}"), t.title()));
        }
        previous = section;
        spans.push(Span::styled(if here { "▸ " } else { "  " }, t.key()));
        let pad = if narrow {
            0
        } else {
            24usize.saturating_sub(Span::raw(&text).width())
        };
        spans.push(Span::styled(
            format!("{text}{}", " ".repeat(pad)),
            if here {
                t.selected()
            } else {
                Default::default()
            },
        ));
        spans.push(Span::styled(format!("  {note}"), t.dim()));
        f.render_widget(Line::from(spans), line(area.y + header + j as u16));
    }
    for (show, y, mark) in [
        (top > 0, area.y + header, "↑"),
        (
            top + h < lines.len(),
            area.bottom().saturating_sub(footer + help + 1),
            "↓",
        ),
    ] {
        if show && area.width > 2 {
            f.render_widget(
                Span::styled(mark, t.key()),
                Rect::new(area.right() - 1, y, 1, 1),
            );
        }
    }
    if help > 0 {
        let rect = Rect::new(area.x, area.bottom() - footer - help, area.width, help);
        let text: Vec<_> = form.help(row, narrow).into_iter().map(Line::from).collect();
        let border = if help >= 4 {
            Borders::TOP
        } else {
            Borders::NONE
        };
        let block = Block::new()
            .borders(border)
            .border_style(t.dim())
            .padding(ratatui::widgets::Padding::horizontal(1));
        f.render_widget(
            Paragraph::new(text).wrap(Wrap { trim: true }).block(block),
            rect,
        );
    }
    if footer > 0 {
        let change = match row {
            Row::Shell | Row::Cpus | Row::Memory | Row::Disk => ("←→", "change"),
            Row::GitName | Row::GitEmail => ("type", "edit"),
            Row::Port => ("space", "toggle or type"),
            _ => ("space", "toggle"),
        };
        let mut hints = vec![("↑↓", "move")];
        if area.width >= 76 {
            hints.push(("PgUp/PgDn", "section"));
        }
        hints.extend([
            change,
            ("enter", if form.install { "install" } else { "save" }),
            ("esc", "cancel"),
        ]);
        let mut spans = vec![];
        for (key, action) in hints {
            spans.push(Span::styled(format!(" {key}"), t.key()));
            if !narrow || key == "enter" {
                spans.push(Span::styled(format!(" {action} "), t.dim()));
            }
        }
        f.render_widget(Line::from(spans), line(area.bottom() - 1));
    }
    if let Some(l) = form.asking.and_then(|i| form.copies().get(i).copied()) {
        f.render_widget(Clear, screen);
        if copy_too_small(screen) {
            f.render_widget(Line::from("Enlarge to 42×11 or Esc to cancel"), screen);
            return;
        }
        let rect = centered(screen, 70, if screen.width >= 70 { 8 } else { 11 });
        let question = format!(
            "Copy the {} login for {} into every new VM?",
            l.provider,
            form.label(&l.agent)
        );
        let prompt = vec![
            Line::styled(question, t.attention()),
            Line::default(),
            Line::from(COPY_WARNING),
            Line::default(),
            Line::styled("y copy it   any other key keep it out", t.key()),
        ];
        f.render_widget(
            Paragraph::new(prompt)
                .wrap(Wrap { trim: true })
                .block(Block::bordered().border_style(t.accent())),
            rect,
        );
    }
}

fn copy_too_small(area: Rect) -> bool {
    area.width < 42 || area.height < 11
}

pub fn run(form: &mut Form) -> io::Result<Done> {
    use ratatui::crossterm::event::{self, Event};
    let _guard = crate::run::Guard::enter()?;
    let mut term = ratatui::Terminal::new(ratatui::backend::CrosstermBackend::new(io::stdout()))?;
    loop {
        let screen = term.draw(|f| draw(f, form))?.area;
        match event::read()? {
            Event::Key(k)
                if form.asking.is_some()
                    && copy_too_small(screen)
                    && matches!(k.code, KeyCode::Char('y' | 'Y')) =>
            {
                continue;
            }
            Event::Key(k) => {
                if let Some(d) = form.key(k) {
                    return Ok(d);
                }
            }
            Event::Paste(p) => form.paste(&p),
            _ => {}
        }
    }
}
