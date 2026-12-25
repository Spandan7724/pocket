//! The form of `pocket setup` and `pocket config`: one page, every answer filled in, so Enter
//! alone is enough. A pure model driven by keys, drawn by [`draw`].

use pocket_proto::rpc::{HostLogin, Settings, SetupInfo};
use ratatui::Frame;
use ratatui::crossterm::event::{KeyCode, KeyEvent, KeyEventKind, KeyModifiers};
use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, BorderType, Clear, Paragraph, Wrap};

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
    answers: Answers,
    focus: usize,
    /// A login to copy, waiting for a yes.
    asking: Option<usize>,
    pub theme: Theme,
}

/// The local model servers' usual port (`llama-server`, and mu's default).
const PORT: u16 = 8000;

const COPY_WARNING: &str = "This login cannot stay outside: it would be copied into every new VM. \
Anything that runs in the VM can read it, send it elsewhere and use it later, and pocket cannot \
take it back.";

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

    fn section(row: Row) -> &'static str {
        match row {
            Row::Agent(_) => "Agents",
            Row::Login(_) | Row::ClaudeToken | Row::Copy(_) => "Logins",
            Row::GitHub | Row::GitName | Row::GitEmail => "Git",
            Row::Shell | Row::ShellSettings => "Shell",
            Row::Language(_) => "Languages",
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
                let found = if a.found { "used on this machine" } else { "" };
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
            Row::Shell => (value("Shell", s.shell.clone()), String::new()),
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
                (tick(has(&s.languages, &l.name), &l.label), String::new())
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
    fn help(&self, row: Row) -> Vec<String> {
        let one = |t: &str| vec![t.to_string()];
        match row {
            Row::Agent(_) => one(
                "Installed once and shared by all VMs. Each VM can update its own. Others can be \
                 installed inside a VM as usual.",
            ),
            Row::Login(_) => one(
                "The agent works in a VM with the login you have here. The login itself stays on \
                 this machine: the VM gets a stand-in, and pocket puts the real one into requests \
                 to that provider only.",
            ),
            Row::ClaudeToken => one(
                "Claude Code needs a token from `claude setup-token`, or an API key. You can also \
                 do this later with `pocket login claude`. The token stays on this machine.",
            ),
            Row::Copy(i) => {
                let why = self.copies()[i].problem.clone().unwrap_or_default();
                vec![
                    format!("Why it cannot stay outside: {why}."),
                    COPY_WARNING.into(),
                ]
            }
            Row::GitHub => one(
                "Lets agents in VMs push and open pull requests in your name. Off unless you \
                 want it. The token stays on this machine, and main and master stay protected.",
            ),
            Row::GitName | Row::GitEmail => one("For commits made in a VM."),
            Row::Shell => one("The shell you get in a VM."),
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
            Row::Language(_) => one(
                "For every VM. What a project needs besides that is found when you enter it. \
                 Python and Node are always there.",
            ),
            Row::Docker => one(
                "Docker of its own inside every new VM. It starts when it is first used. \
                 Containers have the same network rules as the VM, and your Docker here is \
                 never touched.",
            ),
            Row::Cpus | Row::Memory | Row::Disk => one(
                "The most one VM can use. It takes only what it needs, so this can be more than \
                 you would set aside.",
            ),
            Row::Port => one(
                "For a model server such as llama-server. VMs reach this one port at 127.0.0.1, \
                 and nothing else on this machine. Type a number to change it.",
            ),
        }
    }
}

fn plural(n: usize) -> &'static str {
    if n == 1 { "" } else { "s" }
}

pub fn draw(f: &mut Frame, form: &Form) {
    let t = form.theme;
    let area = f.area();
    let help_h = if area.height >= 30 { 7 } else { 5 };
    let [title, _, body, help, keys] = Layout::vertical([
        Constraint::Length(1),
        Constraint::Length(1),
        Constraint::Min(3),
        Constraint::Length(help_h),
        Constraint::Length(1),
    ])
    .areas(area);
    let (name, note) = match form.info.configured {
        true => (" pocket config", "answers for new VMs"),
        false => (
            " pocket setup",
            "change any of it later with `pocket config`",
        ),
    };
    f.render_widget(
        Line::from(vec![
            Span::styled(name, t.title()),
            Span::styled(format!("  {note}"), t.dim()),
        ]),
        title,
    );

    let rows = form.rows();
    let focus = form.focus.min(rows.len() - 1);
    // Lines on screen: a blank one between sections.
    let mut lines: Vec<Line> = vec![];
    let mut at = 0;
    let mut before = "";
    for (i, row) in rows.iter().enumerate() {
        let section = Form::section(*row);
        if section != before && !before.is_empty() {
            lines.push(Line::default());
        }
        let label = if section == before { "" } else { section };
        before = section;
        let (text, note) = form.line(*row);
        let here = i == focus;
        if here {
            at = lines.len();
        }
        let pad = 36usize.saturating_sub(text.chars().count());
        // Two columns stay free for the arrows.
        let room = (body.width as usize).saturating_sub(17 + 36 + 2 + 3);
        let note: String = match note.chars().count() > room {
            true => note
                .chars()
                .take(room.saturating_sub(1))
                .chain(['…'])
                .collect(),
            false => note,
        };
        let style = if here {
            t.selected()
        } else {
            Default::default()
        };
        let mark = if here { "▸ " } else { "  " };
        lines.push(Line::from(vec![
            Span::styled(format!(" {label:<14}"), t.title()),
            Span::styled(mark, t.accent()),
            Span::styled(format!("{text}{}", " ".repeat(pad)), style),
            Span::styled(format!("  {note}"), t.dim()),
        ]));
    }
    let h = body.height as usize;
    let top = (at + 1 + h / 3)
        .saturating_sub(h)
        .min(lines.len().saturating_sub(h));
    let more = lines.len() > top + h;
    f.render_widget(Paragraph::new(lines).scroll((top as u16, 0)), body);
    for (show, y, c) in [
        (top > 0, 0, "↑"),
        (more, body.height.saturating_sub(1), "↓"),
    ] {
        if show && body.width > 2 {
            let r = Rect::new(body.right() - 2, body.y + y, 1, 1);
            f.render_widget(Span::styled(c, t.accent()), r);
        }
    }

    let text: Vec<Line> = form.help(rows[focus]).into_iter().map(Line::from).collect();
    let block = Block::bordered()
        .border_type(BorderType::Rounded)
        .border_style(t.border(false));
    f.render_widget(
        Paragraph::new(text).wrap(Wrap { trim: true }).block(block),
        help,
    );

    let done = if form.info.configured {
        "save"
    } else {
        "save and install"
    };
    let mut hints = vec![];
    for (k, what) in [
        ("↑↓", "move"),
        ("space", "choose"),
        ("←→", "change"),
        ("enter", done),
        ("esc", "cancel"),
    ] {
        hints.push(Span::styled(format!(" {k}"), t.key()));
        hints.push(Span::styled(format!(" {what} "), t.dim()));
    }
    f.render_widget(Line::from(hints), keys);

    if let Some(l) = form.asking.and_then(|i| form.copies().get(i).copied()) {
        let w = area.width.saturating_sub(4).min(72);
        let h = (if w > 60 { 8 } else { 11 }).min(area.height);
        let r = Rect::new((area.width - w) / 2, (area.height - h) / 2, w, h);
        f.render_widget(Clear, r);
        let block = Block::bordered()
            .border_type(BorderType::Rounded)
            .border_style(t.border(true))
            .title(format!(
                " Copy the {} login of {} into VMs? ",
                l.provider,
                form.label(&l.agent)
            ));
        let text = vec![
            Line::from(COPY_WARNING),
            Line::default(),
            Line::from(vec![
                Span::styled("y", t.key()),
                Span::raw(" copy it   "),
                Span::styled("any other key", t.key()),
                Span::raw(" keep it out"),
            ]),
        ];
        f.render_widget(
            Paragraph::new(text).wrap(Wrap { trim: true }).block(block),
            r,
        );
    }
}

/// Runs the form in the terminal.
pub fn run(form: &mut Form) -> std::io::Result<Done> {
    use ratatui::crossterm::event::{self, Event};
    let guard = crate::run::Guard::enter()?;
    let mut term =
        ratatui::Terminal::new(ratatui::backend::CrosstermBackend::new(std::io::stdout()))?;
    let done = loop {
        term.draw(|f| draw(f, form))?;
        match event::read()? {
            Event::Key(k) => {
                if let Some(d) = form.key(k) {
                    break d;
                }
            }
            Event::Paste(p) => form.paste(&p),
            _ => {}
        }
    };
    drop(term);
    drop(guard);
    Ok(done)
}
