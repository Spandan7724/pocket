//! Dashboard state and input handling. Pure: no I/O. Everything that talks to the daemon
//! goes out as a [`Cmd`] to the worker and comes back as an [`Update`], so a slow or dead
//! daemon can never stall a frame.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use pocket_proto::guest::SessionInfo;
use pocket_proto::rpc::{
    ApprovalInfo, Decision, NetEntry, PocketInfo, PocketState, PortInfo, SessionState,
    session_state,
};
use ratatui::crossterm::event::{KeyCode, KeyEvent, KeyEventKind, KeyModifiers, MouseEvent};

use crate::theme::Theme;

pub type Screen = Arc<Mutex<vt100::Parser>>;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Action {
    Pause,
    Resume,
    Hibernate,
    Stop,
    Start,
    Remove,
    /// With the token of the review that was on the screen.
    Apply(String),
    Pr,
    NewSession,
}

/// What an apply would do, as shown before it is confirmed.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Shown {
    pub lines: Vec<String>,
    /// What stays out, and other things to know.
    pub notes: Vec<String>,
    pub token: String,
    /// Questions that only `pocket apply` can ask.
    pub conflicts: usize,
}

/// The network choice that follows the project's `pocket.toml`.
pub const AUTO: &str = "auto";

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct NewSpec {
    pub name: Option<String>,
    /// `None` = scratch pocket.
    pub repo: Option<String>,
    pub preset: String,
    pub cpus: Option<u8>,
    pub memory: Option<String>,
    pub net: String,
    /// Default session command (`None` = shell).
    pub agent: Option<String>,
}

/// Requests to the worker. Sending never blocks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Cmd {
    Refresh,
    LoadDiff(String),
    LoadSummary(String),
    LoadNet(String),
    LoadPorts(String),
    /// Diff stat for a removal confirmation.
    LoadStat(String),
    /// The sessions to stream into panes (anything else is closed).
    Previews(Vec<(String, String)>),
    Pocket(String, Action),
    New(NewSpec),
    LoadSize,
    Approve(u64, Decision),
    OpenPort(u16),
    /// Remember the wizard's last values.
    SavePrefs(NewSpec),
}

pub enum Update {
    Connected(bool),
    Pockets(Vec<PocketInfo>),
    Sessions(String, Vec<SessionInfo>),
    Diff(String, Result<(String, ChangeSummary), String>),
    Summary(String, Result<ChangeSummary, String>),
    Stat(String, Result<Shown, String>),
    Net(String, Result<Vec<NetEntry>, String>),
    Ports(String, Result<Vec<PortInfo>, String>),
    Approvals(Vec<ApprovalInfo>),
    /// A live request seen on the event stream.
    Request(NetEntry),
    Preview(String, String, Screen),
    PreviewClosed(String, String),
    /// A preview screen changed.
    Redraw,
    Applied(String),
    Status(String),
    Error(String),
    Prefs(NewSpec),
    /// From `setup`: what a VM gets that asks for no size, and the agents there are.
    Settings {
        cpus: u8,
        memory_mib: u32,
        agents: Vec<String>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    Quit,
    Attach {
        pocket: String,
        session: Option<String>,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tab {
    Overview,
    Diff,
    Network,
    Ports,
}

pub const TABS: [Tab; 4] = [Tab::Overview, Tab::Diff, Tab::Network, Tab::Ports];

impl Tab {
    pub fn label(self) -> &'static str {
        match self {
            Tab::Overview => "Overview",
            Tab::Diff => "Changes",
            Tab::Network => "Network",
            Tab::Ports => "Ports",
        }
    }
}

pub enum Loaded<T> {
    Loading,
    Ready(T),
    Failed(String),
}

pub struct ChangeSummary {
    pub files: usize,
    pub added: u32,
    pub removed: u32,
    pub partial: bool,
}

#[derive(Default)]
pub struct Details {
    pub summary: Option<Loaded<ChangeSummary>>,
    pub diff: Option<Loaded<String>>,
    pub net: Option<Loaded<Vec<NetEntry>>>,
    pub ports: Option<Loaded<Vec<PortInfo>>>,
}

pub struct SessionRow {
    pub info: SessionInfo,
    pub state: SessionState,
}

pub struct PocketRow {
    pub info: PocketInfo,
    pub sessions: Vec<SessionRow>,
    pub expanded: bool,
}

impl PocketRow {
    pub fn waiting(&self) -> usize {
        self.sessions
            .iter()
            .filter(|s| s.state == SessionState::Waiting)
            .count()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Row {
    Pocket(usize),
    Session(usize, usize),
}

pub struct Field {
    pub label: &'static str,
    pub value: String,
    /// Cycled with ←/→ when set; free text otherwise.
    pub choices: Vec<String>,
    pub hint: &'static str,
}

pub struct Wizard {
    pub fields: Vec<Field>,
    pub focus: usize,
    /// CPUs and memory that a VM gets without asking.
    size: (String, String),
}

/// Fields of the wizard.
const CPUS: usize = 3;
const MEMORY: usize = 4;
const START: usize = 6;

fn names(v: &[&str]) -> Vec<String> {
    v.iter().map(|s| s.to_string()).collect()
}

/// The usual choices and the one that holds already, in order.
fn around(usual: &[&str], now: &str) -> Vec<String> {
    let mib = |s: &str| match s.strip_suffix('M') {
        Some(n) => n.parse().unwrap_or(0),
        None => s.trim_end_matches('G').parse::<u64>().unwrap_or(0) * 1024,
    };
    let mut v = names(usual);
    if !v.iter().any(|c| c == now) {
        v.push(now.into());
        v.sort_by_key(|c| mib(c));
    }
    v
}

pub enum Overlay {
    Help,
    Wizard(Wizard),
    Confirm {
        title: String,
        lines: Vec<String>,
        /// Pocket whose diff stat fills in the "what is lost" line.
        stat_for: Option<String>,
        cmd: Cmd,
    },
}

pub struct App {
    pub pockets: Vec<PocketRow>,
    pub sel: usize,
    pub tree_offset: usize,
    pub tab: Tab,
    pub overlay: Option<Overlay>,
    pub filter: String,
    pub filtering: bool,
    pub theme: Theme,
    pub status: Option<(String, Instant, bool)>,
    pub details: HashMap<String, Details>,
    pub approvals: Vec<ApprovalInfo>,
    pub(crate) drawn_approval: Option<ApprovalInfo>,
    pub screens: HashMap<(String, String), Screen>,
    pub advanced: bool,
    pub detail_scroll: u16,
    pub connected: bool,
    pub loaded: bool,
    pub prefs: NewSpec,
    /// CPUs and memory from `setup`, once known.
    size: Option<(String, String)>,
    /// Agents every VM has.
    agents: Vec<String>,
    pub stat: HashMap<String, Loaded<Shown>>,
    /// Host RAM, for the header.
    pub host_mem: u64,
    /// Last frame's render time.
    pub frame_us: u64,
    /// Tree rows' screen area from the last frame (mouse hits).
    pub tree_area: ratatui::layout::Rect,
    pub now_ms: u64,
    pub cwd_repo: Option<String>,
    overview_since: Instant,
    summary_pending: bool,
    last_previews: Vec<(String, String)>,
}

pub fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

impl App {
    pub fn new(theme: Theme) -> App {
        App {
            pockets: vec![],
            sel: 0,
            tree_offset: 0,
            tab: Tab::Overview,
            overlay: None,
            filter: String::new(),
            filtering: false,
            theme,
            status: None,
            details: HashMap::new(),
            approvals: vec![],
            drawn_approval: None,
            screens: HashMap::new(),
            advanced: false,
            detail_scroll: 0,
            connected: true,
            loaded: false,
            prefs: NewSpec {
                preset: "base".into(),
                net: AUTO.into(),
                ..Default::default()
            },
            size: None,
            agents: vec![],
            stat: HashMap::new(),
            host_mem: 0,
            frame_us: 0,
            tree_area: Default::default(),
            now_ms: now_ms(),
            cwd_repo: None,
            overview_since: Instant::now(),
            summary_pending: false,
            last_previews: vec![],
        }
    }

    // ---- rows and selection ------------------------------------------------------------

    fn matches(&self, p: &PocketRow) -> bool {
        self.filter.is_empty()
            || p.info.name.contains(&self.filter)
            || p.sessions
                .iter()
                .any(|s| s.info.name.contains(&self.filter))
    }

    pub fn rows(&self) -> Vec<Row> {
        let mut out = vec![];
        for (i, p) in self.pockets.iter().enumerate() {
            if !self.matches(p) {
                continue;
            }
            out.push(Row::Pocket(i));
            if p.expanded {
                for j in 0..p.sessions.len() {
                    out.push(Row::Session(i, j));
                }
            }
        }
        out
    }

    pub fn current(&self) -> Option<Row> {
        let rows = self.rows();
        rows.get(self.sel.min(rows.len().saturating_sub(1)))
            .copied()
    }

    pub fn current_pocket(&self) -> Option<&PocketRow> {
        match self.current()? {
            Row::Pocket(i) | Row::Session(i, _) => self.pockets.get(i),
        }
    }

    pub fn current_session(&self) -> Option<(&PocketRow, &SessionRow)> {
        let Row::Session(i, j) = self.current()? else {
            return None;
        };
        let p = self.pockets.get(i)?;
        Some((p, p.sessions.get(j)?))
    }

    fn select_by(&mut self, delta: isize) {
        let n = self.rows().len();
        if n == 0 {
            self.sel = 0;
            return;
        }
        self.sel = (self.sel as isize + delta).clamp(0, n as isize - 1) as usize;
    }

    pub fn set_status(&mut self, msg: impl Into<String>, error: bool) {
        self.status = Some((msg.into(), Instant::now(), error));
    }

    pub fn status_line(&self) -> Option<(&str, bool)> {
        self.status
            .as_ref()
            .filter(|(_, t, e)| t.elapsed() < Duration::from_secs(if *e { 8 } else { 4 }))
            .map(|(m, _, e)| (m.as_str(), *e))
    }

    // ---- updates from the worker -----------------------------------------------------

    pub fn apply(&mut self, u: Update) -> Vec<Cmd> {
        self.now_ms = now_ms();
        let mut out = vec![];
        match u {
            Update::Connected(c) => {
                self.connected = c;
                if !c {
                    self.set_status("pocketd is not reachable — retrying", true);
                }
            }
            Update::Pockets(list) => {
                let keep_name = self.current_pocket().map(|p| p.info.name.clone());
                let keep_session = self.current_session().map(|(_, s)| s.info.name.clone());
                let mut old: HashMap<String, PocketRow> = self
                    .pockets
                    .drain(..)
                    .map(|p| (p.info.name.clone(), p))
                    .collect();
                self.pockets = list
                    .into_iter()
                    .map(|info| match old.remove(&info.name) {
                        Some(mut p) if p.info.id == info.id => {
                            if p.info.state != info.state {
                                self.details.remove(&info.name);
                            }
                            p.info = info;
                            p
                        }
                        _ => PocketRow {
                            expanded: false,
                            info,
                            sessions: vec![],
                        },
                    })
                    .collect();
                self.details
                    .retain(|name, _| self.pockets.iter().any(|p| &p.info.name == name));
                self.pockets.sort_by(|a, b| a.info.name.cmp(&b.info.name));
                self.loaded = true;
                self.reselect(keep_name.as_deref(), keep_session.as_deref());
                out.extend(self.wanted_previews());
                out.extend(self.load_tab());
            }
            Update::Sessions(pocket, list) => {
                let selected = self.current_pocket().map(|p| p.info.name.clone());
                let session = self.current_session().map(|(_, s)| s.info.name.clone());
                let now = self.now_ms;
                if let Some(p) = self.pockets.iter_mut().find(|p| p.info.name == pocket) {
                    p.sessions = list
                        .into_iter()
                        .map(|info| SessionRow {
                            state: session_state(&info, now),
                            info,
                        })
                        .collect();
                }
                self.reselect(selected.as_deref(), session.as_deref());
                out.extend(self.wanted_previews());
            }
            Update::Summary(p, r) => {
                self.summary_pending = false;
                if let Some(d) = self.details.get_mut(&p)
                    && matches!(d.summary, Some(Loaded::Loading))
                {
                    d.summary = Some(loaded(r));
                }
            }
            Update::Diff(p, r) => {
                let d = self.details.entry(p).or_default();
                d.diff = Some(loaded(r.map(|(text, summary)| {
                    d.summary = Some(Loaded::Ready(summary));
                    text
                })));
            }
            Update::Stat(p, r) => {
                self.stat.insert(p, loaded(r));
            }
            Update::Net(p, r) => {
                self.details.entry(p).or_default().net = Some(loaded(r));
            }
            Update::Ports(p, r) => {
                self.details.entry(p).or_default().ports = Some(loaded(r));
            }
            Update::Approvals(a) => self.approvals = a,
            Update::Request(e) => {
                if let Some(Loaded::Ready(v)) =
                    self.details.get_mut(&e.pocket).and_then(|d| d.net.as_mut())
                {
                    v.push(e);
                }
            }
            Update::Preview(p, s, screen) => {
                self.screens.insert((p, s), screen);
            }
            Update::PreviewClosed(p, s) => {
                self.screens.remove(&(p, s));
            }
            Update::Redraw => {}
            Update::Applied(p) => {
                self.details.remove(&p);
                out.extend(self.load_tab());
            }
            Update::Status(m) => self.set_status(m, false),
            Update::Error(m) => self.set_status(m, true),
            Update::Prefs(p) => self.prefs = p,
            Update::Settings {
                cpus,
                memory_mib,
                agents,
            } => {
                self.agents = agents;
                let memory = match memory_mib % 1024 {
                    0 => format!("{}G", memory_mib / 1024),
                    _ => format!("{memory_mib}M"),
                };
                self.size = Some((cpus.to_string(), memory));
                let fresh = self.wizard();
                if let Some(Overlay::Wizard(w)) = &mut self.overlay {
                    let start = &mut w.fields[START];
                    if start.choices.len() == 1 {
                        start.value = fresh.fields[START].value.clone();
                    }
                    start.choices = fresh.fields[START].choices.clone();
                    for (i, old) in [(CPUS, &w.size.0), (MEMORY, &w.size.1)] {
                        let f = &mut w.fields[i];
                        let now = &fresh.fields[i];
                        if f.value == *old {
                            f.value = now.value.clone();
                        }
                        f.choices = now.choices.clone();
                    }
                    w.size = fresh.size;
                }
            }
        }
        out
    }

    fn reselect(&mut self, pocket: Option<&str>, session: Option<&str>) {
        let rows = self.rows();
        if let Some(name) = pocket {
            let at = rows.iter().position(|r| match *r {
                Row::Session(i, j) => {
                    self.pockets[i].info.name == name
                        && session.is_some_and(|s| self.pockets[i].sessions[j].info.name == s)
                }
                Row::Pocket(i) => session.is_none() && self.pockets[i].info.name == name,
            });
            let at = at.or_else(|| {
                rows.iter()
                    .position(|r| matches!(*r, Row::Pocket(i) if self.pockets[i].info.name == name))
            });
            if let Some(at) = at {
                self.sel = at;
                return;
            }
        }
        self.sel = self.sel.min(rows.len().saturating_sub(1));
    }

    pub fn wanted_previews(&mut self) -> Vec<Cmd> {
        let want = if self.tab == Tab::Overview {
            self.current_session()
                .filter(|(p, s)| {
                    p.info.state == PocketState::Running && s.state != SessionState::Exited
                })
                .map(|(p, s)| vec![(p.info.name.clone(), s.info.name.clone())])
                .unwrap_or_default()
        } else {
            vec![]
        };
        if want == self.last_previews {
            return vec![];
        }
        self.last_previews = want.clone();
        vec![Cmd::Previews(want)]
    }

    /// Loads what the visible tab needs.
    fn load_tab(&mut self) -> Vec<Cmd> {
        let Some(row) = self.current_pocket() else {
            return vec![];
        };
        if self.tab == Tab::Overview
            || (self.tab == Tab::Diff
                && (row.info.repo_path.is_none() || row.info.state != PocketState::Running))
        {
            return vec![];
        }
        let p = row.info.name.clone();
        let d = self.details.entry(p.clone()).or_default();
        match self.tab {
            Tab::Diff if d.diff.is_none() => {
                d.diff = Some(Loaded::Loading);
                vec![Cmd::LoadDiff(p)]
            }
            Tab::Network if d.net.is_none() => {
                d.net = Some(Loaded::Loading);
                vec![Cmd::LoadNet(p)]
            }
            Tab::Ports if d.ports.is_none() => {
                d.ports = Some(Loaded::Loading);
                vec![Cmd::LoadPorts(p)]
            }
            _ => vec![],
        }
    }

    pub fn overview_request(&mut self, now: Instant) -> Option<Cmd> {
        if self.summary_pending
            || self.overlay.is_some()
            || self.filtering
            || self.advanced
            || self.tab != Tab::Overview
            || now.duration_since(self.overview_since) < Duration::from_millis(500)
        {
            return None;
        }
        let Row::Pocket(i) = self.current()? else {
            return None;
        };
        let p = &self.pockets[i].info;
        if p.repo_path.is_none()
            || p.state != PocketState::Running
            || self
                .details
                .get(&p.name)
                .is_some_and(|d| d.summary.is_some())
        {
            return None;
        }
        self.details.entry(p.name.clone()).or_default().summary = Some(Loaded::Loading);
        self.summary_pending = true;
        Some(Cmd::LoadSummary(p.name.clone()))
    }

    fn after_move(&mut self) -> Vec<Cmd> {
        if matches!(self.current(), Some(Row::Session(..))) {
            self.tab = Tab::Overview;
        }
        self.after_tab()
    }

    fn after_tab(&mut self) -> Vec<Cmd> {
        self.overview_since = Instant::now();
        self.advanced = false;
        self.detail_scroll = 0;
        let mut out = self.wanted_previews();
        out.extend(self.load_tab());
        out
    }

    // ---- input -----------------------------------------------------------------------

    pub fn mouse(&mut self, m: MouseEvent) -> Vec<Cmd> {
        use ratatui::crossterm::event::{MouseButton, MouseEventKind};
        match m.kind {
            MouseEventKind::ScrollDown => {
                self.select_by(1);
                self.after_move()
            }
            MouseEventKind::ScrollUp => {
                self.select_by(-1);
                self.after_move()
            }
            MouseEventKind::Down(MouseButton::Left) => {
                let a = self.tree_area;
                if self.overlay.is_none()
                    && m.column >= a.x
                    && m.column < a.x + a.width
                    && m.row >= a.y
                    && m.row < a.y + a.height
                {
                    let at = self.tree_offset + (m.row - a.y) as usize;
                    if at < self.rows().len() {
                        self.sel = at;
                        return self.after_move();
                    }
                }
                vec![]
            }
            _ => vec![],
        }
    }

    pub fn paste(&mut self, text: &str) {
        if let Some(Overlay::Wizard(w)) = &mut self.overlay {
            let f = &mut w.fields[w.focus];
            if f.choices.is_empty() {
                f.value.push_str(text.trim());
            }
        } else if self.filtering {
            self.filter.push_str(text.trim());
        }
    }

    /// Returns the commands to send and, when the dashboard should exit, why.
    pub fn key(&mut self, k: KeyEvent) -> (Vec<Cmd>, Option<Outcome>) {
        self.now_ms = now_ms();
        if k.kind == KeyEventKind::Release {
            return (vec![], None);
        }
        let ctrl = k.modifiers.contains(KeyModifiers::CONTROL);
        if let Some(o) = self.overlay.take() {
            return self.overlay_key(o, k);
        }
        if self.filtering {
            match k.code {
                KeyCode::Esc => {
                    self.filtering = false;
                    self.filter.clear();
                }
                KeyCode::Enter => self.filtering = false,
                KeyCode::Backspace => {
                    self.filter.pop();
                }
                KeyCode::Char(c) => self.filter.push(c),
                _ => {}
            }
            self.sel = 0;
            return (self.after_move(), None);
        }
        if ctrl {
            return (
                vec![],
                (k.code == KeyCode::Char('c')).then_some(Outcome::Quit),
            );
        }
        let cmds = match k.code {
            KeyCode::Char('q') => return (vec![], Some(Outcome::Quit)),
            KeyCode::Down | KeyCode::Char('j') => {
                self.select_by(1);
                self.after_move()
            }
            KeyCode::Up | KeyCode::Char('k') => {
                self.select_by(-1);
                self.after_move()
            }
            KeyCode::Home => {
                self.sel = 0;
                self.after_move()
            }
            KeyCode::End => {
                self.sel = self.rows().len().saturating_sub(1);
                self.after_move()
            }
            KeyCode::Left | KeyCode::Char('h') => {
                if let Some(Row::Pocket(i) | Row::Session(i, _)) = self.current() {
                    self.pockets[i].expanded = false;
                    let at = self.rows().iter().position(|r| *r == Row::Pocket(i));
                    self.sel = at.unwrap_or(0);
                }
                self.after_move()
            }
            KeyCode::Right | KeyCode::Char('l') => {
                if let Some(Row::Pocket(i)) = self.current() {
                    self.pockets[i].expanded = true;
                    self.advanced = false;
                }
                vec![]
            }
            KeyCode::Enter => return (vec![], self.attach_target()),
            KeyCode::Tab | KeyCode::BackTab => {
                let i = TABS.iter().position(|t| *t == self.tab).unwrap_or(0);
                let n = if k.code == KeyCode::Tab {
                    i + 1
                } else {
                    i + TABS.len() - 1
                };
                self.tab = TABS[n % TABS.len()];
                self.after_tab()
            }
            KeyCode::Char(c @ '1'..='4') => {
                self.tab = TABS[(c as u8 - b'1') as usize];
                self.after_tab()
            }
            KeyCode::Char('v')
                if self.tab == Tab::Overview && matches!(self.current(), Some(Row::Pocket(_))) =>
            {
                self.advanced = !self.advanced;
                self.detail_scroll = 0;
                vec![]
            }
            KeyCode::Char('n') => {
                self.overlay = Some(Overlay::Wizard(self.wizard()));
                vec![Cmd::LoadSize]
            }
            KeyCode::Char('t') => self.on_pocket(Action::NewSession),
            KeyCode::Char('p') => {
                let resume = self.current_pocket().is_some_and(|p| {
                    matches!(p.info.state, PocketState::Paused | PocketState::Hibernated)
                });
                self.on_pocket(if resume {
                    Action::Resume
                } else {
                    Action::Pause
                })
            }
            KeyCode::Char('H') => self.on_pocket(Action::Hibernate),
            KeyCode::Char('s') => {
                let start = self.current_pocket().is_some_and(|p| {
                    matches!(
                        p.info.state,
                        PocketState::Stopped | PocketState::Broken { .. }
                    )
                });
                if start {
                    self.on_pocket(Action::Start)
                } else {
                    self.confirm_pocket(Action::Stop)
                }
            }
            KeyCode::Char('x') => self.confirm_pocket(Action::Remove),
            KeyCode::Char('a') if self.tab == Tab::Diff => {
                self.confirm_pocket(Action::Apply(String::new()))
            }
            KeyCode::Char('P') if self.tab == Tab::Diff => self.confirm_pocket(Action::Pr),
            KeyCode::Char('r') => {
                if let Some(p) = self.current_pocket().map(|p| p.info.name.clone()) {
                    self.details.remove(&p);
                }
                let mut v = vec![Cmd::Refresh];
                v.extend(self.load_tab());
                v
            }
            KeyCode::Char('o') if self.tab == Tab::Network => self.approve(Decision::Once),
            KeyCode::Char('A') if self.tab == Tab::Network => self.approve(Decision::Pocket),
            KeyCode::Char('D') if self.tab == Tab::Network => self.approve(Decision::Deny),
            KeyCode::Char('o') if self.tab == Tab::Ports => {
                let port = self.current_pocket().and_then(|p| {
                    match self.details.get(&p.info.name)?.ports.as_ref()? {
                        Loaded::Ready(v) => v.first().map(|f| f.host),
                        _ => None,
                    }
                });
                match port {
                    Some(h) => vec![Cmd::OpenPort(h)],
                    None => {
                        self.set_status("no forwarded port to open", true);
                        vec![]
                    }
                }
            }
            KeyCode::PageDown | KeyCode::Char('J') => {
                self.detail_scroll = self.detail_scroll.saturating_add(10);
                vec![]
            }
            KeyCode::PageUp | KeyCode::Char('K') => {
                self.detail_scroll = self.detail_scroll.saturating_sub(10);
                vec![]
            }
            KeyCode::Char('/') => {
                self.filtering = true;
                vec![]
            }
            KeyCode::Char('?') => {
                self.overlay = Some(Overlay::Help);
                vec![]
            }
            KeyCode::Esc => {
                if self.filter.is_empty() {
                    self.advanced = false;
                    self.detail_scroll = 0;
                    return (vec![], None);
                }
                self.filter.clear();
                self.after_move()
            }
            _ => vec![],
        };
        (cmds, None)
    }

    pub fn attach_target(&mut self) -> Option<Outcome> {
        let out = match self.current()? {
            Row::Session(i, j) => {
                let p = &self.pockets[i];
                Outcome::Attach {
                    pocket: p.info.name.clone(),
                    session: Some(p.sessions[j].info.name.clone()),
                }
            }
            Row::Pocket(i) => Outcome::Attach {
                pocket: self.pockets[i].info.name.clone(),
                session: None,
            },
        };
        let state = &self.current_pocket()?.info.state;
        if matches!(
            state,
            PocketState::Stopped | PocketState::Broken { .. } | PocketState::Creating
        ) {
            self.set_status(
                format!("the VM is {} — press s to start it", state.label()),
                true,
            );
            return None;
        }
        Some(out)
    }

    fn approve(&mut self, d: Decision) -> Vec<Cmd> {
        let Some(name) = self.current_pocket().map(|p| p.info.name.clone()) else {
            return vec![];
        };
        match self
            .drawn_approval
            .take()
            .filter(|a| a.pocket == name && self.approvals.contains(a))
        {
            Some(a) => {
                let id = a.id;
                self.approvals.retain(|x| x.id != id);
                vec![Cmd::Approve(id, d), Cmd::Refresh]
            }
            None => {
                self.set_status("review the current request before answering", true);
                vec![]
            }
        }
    }

    fn on_pocket(&mut self, a: Action) -> Vec<Cmd> {
        match self.current_pocket() {
            Some(p) => {
                let name = p.info.name.clone();
                self.set_status(format!("{} {name}…", verb(&a)), false);
                vec![Cmd::Pocket(name, a)]
            }
            None => {
                self.set_status("no VM selected — press n to create one", true);
                vec![]
            }
        }
    }

    /// Destructive actions confirm and say what is lost.
    fn confirm_pocket(&mut self, a: Action) -> Vec<Cmd> {
        let Some(p) = self.current_pocket() else {
            return vec![];
        };
        let name = p.info.name.clone();
        let sessions = p
            .sessions
            .iter()
            .filter(|s| s.state != SessionState::Exited)
            .count();
        let (title, mut lines, stat) = match a {
            Action::Remove => (
                format!("Remove {name}?"),
                vec![
                    format!("Deletes the VM, its disk and {sessions} running session(s)."),
                    "Work not applied with `a` (Changes tab) or pushed with P is lost.".into(),
                ],
                p.info.repo_path.is_some(),
            ),
            Action::Stop => (
                format!("Stop {name}?"),
                vec![format!(
                    "Shuts the VM down; {sessions} running session(s) end. The disk is kept."
                )],
                false,
            ),
            Action::Apply(_) => (
                format!("Apply {name}'s work?"),
                vec![
                    "Writes these changes into your folder as uncommitted edits.".into(),
                    format!("Undo: pocket apply --undo {name}"),
                ],
                true,
            ),
            Action::Pr => (
                format!("Open a pull request for {name}?"),
                vec!["Pushes the VM branch from this machine and opens a PR.".into()],
                true,
            ),
            _ => return self.on_pocket(a),
        };
        if p.info.repo_path.is_none() && matches!(a, Action::Apply(_) | Action::Pr) {
            self.set_status(format!("{name} has no repository"), true);
            return vec![];
        }
        lines.push(String::new());
        lines.push("y / ⏎ confirm · n / Esc cancel".into());
        let mut out = vec![];
        if stat {
            self.stat.insert(name.clone(), Loaded::Loading);
            out.push(Cmd::LoadStat(name.clone()));
        }
        self.overlay = Some(Overlay::Confirm {
            title,
            lines,
            stat_for: stat.then(|| name.clone()),
            cmd: Cmd::Pocket(name, a),
        });
        out
    }

    fn wizard(&self) -> Wizard {
        let p = &self.prefs;
        let repo = self.cwd_repo.clone().unwrap_or_default();
        let unknown = || ("default".to_string(), "default".to_string());
        let size = self.size.clone().unwrap_or_else(unknown);
        Wizard {
            focus: 0,
            size: size.clone(),
            fields: vec![
                Field {
                    label: "Name",
                    value: String::new(),
                    choices: vec![],
                    hint: "empty = picked for you",
                },
                Field {
                    label: "Repository",
                    value: repo,
                    choices: vec![],
                    hint: "path to clone in; empty = scratch pocket",
                },
                Field {
                    label: "Image",
                    value: p.preset.clone(),
                    choices: vec![],
                    hint: "base, or one of a registry, e.g. python:3.12",
                },
                Field {
                    label: "CPUs",
                    choices: around(&["1", "2", "4", "8"], &size.0),
                    value: size.0.clone(),
                    hint: "← → to change; else from setup or pocket.toml",
                },
                Field {
                    label: "Memory",
                    choices: around(&["1G", "2G", "4G", "8G", "16G"], &size.1),
                    value: size.1.clone(),
                    hint: "a ceiling; untouched memory costs nothing",
                },
                Field {
                    label: "Network",
                    value: p.net.clone(),
                    choices: names(&[AUTO, "open", "dev", "strict", "offline", "full"]),
                    hint: "auto = pocket.toml or open; full = unfiltered",
                },
                Field {
                    label: "Start",
                    value: p
                        .agent
                        .clone()
                        .filter(|a| self.agents.contains(a))
                        .unwrap_or_else(|| "shell".into()),
                    choices: ["shell".to_string()]
                        .into_iter()
                        .chain(self.agents.iter().cloned())
                        .collect(),
                    hint: "first session; agents come from `pocket setup`",
                },
            ],
        }
    }

    fn spec(w: &Wizard) -> NewSpec {
        let v = |i: usize| w.fields[i].value.trim().to_string();
        let some = |s: String| (!s.is_empty()).then_some(s);
        NewSpec {
            name: some(v(0)),
            repo: some(v(1)),
            preset: some(v(2)).unwrap_or_else(|| "base".into()),
            // Only a size the user picked is the VM's own; without one it follows the settings.
            cpus: Some(v(CPUS))
                .filter(|c| *c != w.size.0)
                .and_then(|c| c.parse().ok()),
            memory: some(v(MEMORY)).filter(|m| *m != w.size.1),
            net: some(v(5)).unwrap_or_else(|| AUTO.into()),
            agent: some(v(6)).filter(|a| a != "shell"),
        }
    }

    fn overlay_key(&mut self, o: Overlay, k: KeyEvent) -> (Vec<Cmd>, Option<Outcome>) {
        match o {
            Overlay::Help => {
                if !matches!(
                    k.code,
                    KeyCode::Esc | KeyCode::Char('?') | KeyCode::Char('q') | KeyCode::Enter
                ) {
                    self.overlay = Some(Overlay::Help);
                }
                (vec![], None)
            }
            Overlay::Confirm {
                title,
                lines,
                stat_for,
                cmd,
            } => match k.code {
                KeyCode::Char('y') | KeyCode::Enter => {
                    let mut cmd = cmd;
                    if let Cmd::Pocket(n, Action::Apply(token)) = &mut cmd {
                        // Only what is on the screen can be confirmed.
                        match self.stat.get(n) {
                            Some(Loaded::Ready(s)) if s.conflicts > 0 => {
                                let m = format!(
                                    "you both changed the same things; choose with `pocket apply {n}`"
                                );
                                self.set_status(m, true);
                                return (vec![], None);
                            }
                            Some(Loaded::Ready(s)) => *token = s.token.clone(),
                            _ => {
                                self.overlay = Some(Overlay::Confirm {
                                    title,
                                    lines,
                                    stat_for,
                                    cmd,
                                });
                                return (vec![], None);
                            }
                        }
                    }
                    if let Cmd::Pocket(n, a) = &cmd {
                        self.set_status(format!("{} {n}…", verb(a)), false);
                    }
                    (vec![cmd], None)
                }
                KeyCode::Char('n') | KeyCode::Esc | KeyCode::Char('q') => {
                    self.set_status("cancelled", false);
                    (vec![], None)
                }
                _ => {
                    self.overlay = Some(Overlay::Confirm {
                        title,
                        lines,
                        stat_for,
                        cmd,
                    });
                    (vec![], None)
                }
            },
            Overlay::Wizard(mut w) => {
                match k.code {
                    KeyCode::Esc => return (vec![], None),
                    KeyCode::Enter => {
                        let spec = App::spec(&w);
                        self.prefs = NewSpec {
                            name: None,
                            repo: None,
                            // A choice for one project must not override the next one's file.
                            net: AUTO.into(),
                            cpus: None,
                            memory: None,
                            ..spec.clone()
                        };
                        self.set_status(
                            format!(
                                "creating {}…",
                                spec.name.clone().unwrap_or_else(|| "a VM".into())
                            ),
                            false,
                        );
                        return (
                            vec![Cmd::SavePrefs(self.prefs.clone()), Cmd::New(spec)],
                            None,
                        );
                    }
                    KeyCode::Down | KeyCode::Tab => w.focus = (w.focus + 1) % w.fields.len(),
                    KeyCode::Up | KeyCode::BackTab => {
                        w.focus = (w.focus + w.fields.len() - 1) % w.fields.len()
                    }
                    KeyCode::Left | KeyCode::Right => {
                        let f = &mut w.fields[w.focus];
                        if !f.choices.is_empty() {
                            let i = f.choices.iter().position(|c| *c == f.value).unwrap_or(0);
                            let n = f.choices.len();
                            let j = if k.code == KeyCode::Right {
                                i + 1
                            } else {
                                i + n - 1
                            };
                            f.value = f.choices[j % n].clone();
                        }
                    }
                    KeyCode::Backspace => {
                        let f = &mut w.fields[w.focus];
                        if f.choices.is_empty() {
                            f.value.pop();
                        }
                    }
                    KeyCode::Char(c) => {
                        let f = &mut w.fields[w.focus];
                        if f.choices.is_empty() {
                            f.value.push(c);
                        }
                    }
                    _ => {}
                }
                self.overlay = Some(Overlay::Wizard(w));
                (vec![], None)
            }
        }
    }
}

fn loaded<T>(r: Result<T, String>) -> Loaded<T> {
    match r {
        Ok(v) => Loaded::Ready(v),
        Err(e) => Loaded::Failed(e),
    }
}

pub fn verb(a: &Action) -> &'static str {
    match a {
        Action::Pause => "pausing",
        Action::Resume => "resuming",
        Action::Hibernate => "hibernating",
        Action::Stop => "stopping",
        Action::Start => "starting",
        Action::Remove => "removing",
        Action::Apply(_) => "applying",
        Action::Pr => "opening a pull request for",
        Action::NewSession => "opening a shell in",
    }
}
