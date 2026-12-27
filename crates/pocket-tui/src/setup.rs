//! The form of `pocket setup` and `pocket config`: one page, every answer filled in, so Enter
//! alone is enough. A pure model driven by keys, drawn by [`draw`].

use pocket_proto::rpc::{HostLogin, Settings, SetupInfo};
use ratatui::buffer::Buffer;
use ratatui::crossterm::event::{KeyCode, KeyEvent, KeyEventKind, KeyModifiers};
use ratatui::crossterm::{cursor, execute, queue, terminal};
use ratatui::layout::Rect;
use ratatui::prelude::{IntoCrossterm, Widget};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Paragraph, Wrap};
use std::io::{self, Write};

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
                let section = Self::section(row);
                let start =
                    |i: usize| i == 0 || Self::section(rows[i - 1]) != Self::section(rows[i]);
                self.focus = if k.code == KeyCode::PageDown {
                    (self.focus + 1..=last).find(|&i| start(i)).unwrap_or(last)
                } else {
                    (0..self.focus)
                        .rev()
                        .find(|&i| start(i) && Self::section(rows[i]) != section)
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
            Row::Agent(_) => {
                one("New VMs include these agents. Change them later with pocket config.")
            }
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
            Row::Language(_) => {
                one("Python and Node are included. Projects can add other languages as needed.")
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

const HEIGHT: u16 = 10;

pub fn draw(form: &Form, width: u16, height: u16) -> Buffer {
    let area = Rect::new(0, 0, width.min(100), height.min(HEIGHT));
    let mut buf = Buffer::empty(area);
    let t = form.theme;
    let line = |y| Rect::new(0, y, area.width, 1);
    if let Some(l) = form.asking.and_then(|i| form.copies().get(i).copied()) {
        let question = format!(
            "Copy the {} login for {} into every new VM?",
            l.provider,
            form.label(&l.agent)
        );
        Paragraph::new(vec![
            Line::styled(question, t.attention()),
            Line::default(),
            Line::from(COPY_WARNING),
            Line::default(),
            Line::styled("y copy it   any other key keep it out", t.key()),
        ])
        .wrap(Wrap { trim: true })
        .render(area, &mut buf);
        return buf;
    }
    let rows = form.rows();
    let focus = form.focus.min(rows.len() - 1);
    let row = rows[focus];
    let name = if form.install {
        "pocket setup"
    } else {
        "pocket config"
    };
    let narrow = area.width < 56;
    let header = u16::from(area.height >= 3);
    if header > 0 {
        Line::from(vec![
            Span::styled(name, t.title()),
            Span::styled(format!("   {} / {}", focus + 1, rows.len()), t.dim()),
            Span::styled(
                if narrow {
                    format!("   {}", Form::section(row))
                } else {
                    "   PgUp/PgDn sections".into()
                },
                t.dim(),
            ),
        ])
        .render(line(0), &mut buf);
    }
    let details = if area.height < 7 {
        0
    } else if row == Row::ShellSettings {
        4
    } else {
        2
    };
    let count = area.height.saturating_sub(header + details + 1).max(1) as usize;
    let top = (focus + 2)
        .saturating_sub(count)
        .min(focus)
        .min(rows.len().saturating_sub(count));
    for (i, &item) in rows.iter().enumerate().skip(top).take(count) {
        let here = i == focus;
        let section = Form::section(item);
        let label = if i == top || section != Form::section(rows[i - 1]) {
            section
        } else {
            ""
        };
        let (text, note) = form.line(item);
        let mut spans = vec![];
        if !narrow {
            spans.push(Span::styled(format!("{label:<14}"), t.dim()));
        }
        spans.push(Span::styled(if here { "▸ " } else { "  " }, t.key()));
        spans.push(Span::styled(
            text,
            if here { t.title() } else { Default::default() },
        ));
        if !note.is_empty() {
            spans.push(Span::styled(format!("  {note}"), t.dim()));
        }
        Line::from(spans).render(line(header + (i - top) as u16), &mut buf);
    }
    if details > 0 {
        let help: Vec<Line> = form.help(row).into_iter().map(Line::from).collect();
        Paragraph::new(help)
            .style(t.dim())
            .wrap(Wrap { trim: true })
            .render(
                Rect::new(0, area.height - details - 1, area.width, details),
                &mut buf,
            );
    }
    if area.height > 1 {
        let change = match row {
            Row::Shell | Row::Cpus | Row::Memory | Row::Disk => "←→ change",
            Row::GitName | Row::GitEmail => "type to edit  ctrl+u clear",
            Row::Port => "space toggle  type port",
            _ => "space toggle",
        };
        let save = if form.install {
            "enter install"
        } else {
            "enter save"
        };
        let hints = if area.width < 64 {
            format!(
                "↑↓  {}  {save}  esc",
                change.split("  ").next().unwrap_or_default()
            )
        } else {
            format!("↑↓ move   {change}   {save}   esc cancel")
        };
        Line::styled(hints, t.accent()).render(line(area.height - 1), &mut buf);
    }
    buf
}

// Stay relative to the command line. An inline ratatui viewport would need a cursor
// position reply, which some terminals and PTYs never send.
fn paint(out: &mut impl Write, buf: &Buffer) -> io::Result<()> {
    use ratatui::crossterm::style::{ContentStyle, PrintStyledContent};
    let width = buf.area.width as usize;
    for (i, row) in buf.content.chunks(width).enumerate() {
        if i > 0 {
            write!(out, "\r\n")?;
        }
        queue!(out, terminal::Clear(terminal::ClearType::CurrentLine))?;
        let mut x = 0;
        let end = row
            .iter()
            .rposition(|c| c.symbol() != " ")
            .map_or(0, |i| i + 1);
        while x < end {
            let style = row[x].style();
            let mut run = String::new();
            while x < end && row[x].style() == style {
                let symbol = row[x].symbol();
                run.push_str(symbol);
                x += Span::raw(symbol).width().max(1);
            }
            let style: ContentStyle = style.into_crossterm();
            queue!(out, PrintStyledContent(style.apply(run)))?;
        }
    }
    write!(out, "\r")?;
    if buf.area.height > 1 {
        queue!(out, cursor::MoveUp(buf.area.height - 1))?;
    }
    out.flush()
}

struct Inline;

impl Drop for Inline {
    fn drop(&mut self) {
        let _ = execute!(
            io::stdout(),
            terminal::Clear(terminal::ClearType::FromCursorDown),
            ratatui::crossterm::event::DisableBracketedPaste,
            cursor::Show
        );
        let _ = terminal::disable_raw_mode();
    }
}

pub fn run(form: &mut Form) -> io::Result<Done> {
    use ratatui::crossterm::event::{self, Event};
    terminal::enable_raw_mode()?;
    let _guard = Inline;
    let mut out = io::BufWriter::new(io::stdout().lock());
    execute!(out, cursor::Hide, event::EnableBracketedPaste)?;
    loop {
        let (w, h) = terminal::size()?;
        let too_small = form.asking.is_some() && (w < 41 || h < HEIGHT);
        let buf = if too_small {
            let mut buf = Buffer::empty(Rect::new(0, 0, w.max(1), 1));
            Line::from("Enlarge to 41×10 or Esc to cancel").render(buf.area, &mut buf);
            buf
        } else {
            draw(form, w.saturating_sub(1).max(1), h.max(1))
        };
        paint(&mut out, &buf)?;
        match event::read()? {
            Event::Key(k) if too_small && matches!(k.code, KeyCode::Char('y' | 'Y')) => continue,
            Event::Key(k) => {
                if let Some(d) = form.key(k) {
                    return Ok(d);
                }
            }
            Event::Paste(p) => form.paste(&p),
            Event::Resize(..) => {
                execute!(out, terminal::Clear(terminal::ClearType::FromCursorDown))?
            }
            _ => {}
        }
    }
}
