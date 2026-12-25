//! The clipboard filter for output of a VM: a question for the clipboard's content (OSC 52 with
//! `?`) never gets to the terminal, and what sets it follows `[ui] clipboard_osc52`.
//!
//! It reads the output as terminals do, and at the same time as tmux and screen do if pocket runs
//! inside one: both pass on what is wrapped in `ESC P … ESC \`. Bytes are held only while they
//! may be the beginning of such a sequence, which a terminal does not show either. What is dropped
//! leaves the filter in the state of a terminal that never saw it, so pieces that end up side by
//! side cannot form a sequence unnoticed.

use crate::notice::Clip;

/// The most a clipboard write may have.
const MAX: usize = 4 << 20;
/// The most that is held before it is known to be one.
const MAX_PREFIX: usize = 1024;

const ESC: u8 = 0x1b;
const BEL: u8 = 0x07;

pub enum Held {
    /// A clipboard write waiting for the user's yes (the full sequence).
    Ask(Vec<u8>),
    Blocked(usize),
}

fn cancels(b: u8) -> bool {
    b == 0x18 || b == 0x1a
}

/// Control characters that take effect, or none, in the middle of a sequence.
fn passed_over(b: u8) -> bool {
    b < 0x20 || b == 0x7f
}

enum Ch {
    Ascii,
    /// A C1 control: a byte outside of UTF-8 text, or the encoded character.
    C1(u8),
    Other,
}

#[derive(Clone, Copy, Default)]
struct Utf8 {
    left: u8,
    lo: u8,
    hi: u8,
    /// After `c2`, which begins an encoded C1 control.
    c1: bool,
}

impl Utf8 {
    fn step(&mut self, b: u8) -> Ch {
        if self.left > 0 {
            if (self.lo..=self.hi).contains(&b) {
                let c1 = std::mem::take(&mut self.c1) && b < 0xa0;
                (self.left, self.lo, self.hi) = (self.left - 1, 0x80, 0xbf);
                return if c1 { Ch::C1(b) } else { Ch::Other };
            }
            *self = Utf8::default();
        }
        let (left, lo, hi) = match b {
            0..0x80 => return Ch::Ascii,
            0x80..0xa0 => return Ch::C1(b),
            0xc2..=0xdf => (1, 0x80, 0xbf),
            0xe0 => (2, 0xa0, 0xbf),
            0xed => (2, 0x80, 0x9f),
            0xe1..=0xef => (2, 0x80, 0xbf),
            0xf0 => (3, 0x90, 0xbf),
            0xf1..=0xf3 => (3, 0x80, 0xbf),
            0xf4 => (3, 0x80, 0x8f),
            _ => return Ch::Other,
        };
        let c1 = b == 0xc2;
        *self = Utf8 { left, lo, hi, c1 };
        Ch::Other
    }
}

#[derive(Clone, Copy, Default, PartialEq, Eq)]
enum St {
    #[default]
    Ground,
    Esc,
    /// `ESC` and an intermediate character.
    Inter,
    Csi,
    /// A string of no interest, and whether BEL ends it.
    Str(bool),
    /// The number of an OSC.
    Num,
    /// The rest of an OSC 52.
    Body,
    /// ESC in or after an OSC 52.
    After,
}

#[derive(Clone, Copy, Default)]
struct Term {
    st: St,
    /// Cut to 16 bits, as some terminal may do.
    num: u16,
    digits: bool,
    /// The bytes that led to this state are out already.
    out: bool,
}

impl Term {
    fn open(&self) -> bool {
        matches!(self.st, St::Body | St::After)
    }

    fn is_52(&self) -> bool {
        self.st == St::Num && self.digits && self.num == 52
    }

    fn undecided(&self) -> bool {
        self.open() || !self.out && matches!(self.st, St::Esc | St::Num)
    }
}

/// How far tmux or screen is with a wrapper.
#[derive(Clone, Copy, Default)]
struct Wrap {
    open: bool,
    esc: bool,
    /// How much of `tmux;` was there.
    seen: u8,
    /// Where the last ESC began.
    at: usize,
}

const TMUX: &[u8] = b"tmux;";
const NOT_TMUX: u8 = 0xff;

/// Those who read the output: 0 is the terminal pocket writes to. Behind `n`, `2n + 1` gets what
/// `n` passes on if it is tmux, `2n + 2` if it is screen.
const VIEWS: usize = 7;

#[derive(Clone, Copy, Default)]
struct Views {
    utf8: [Utf8; VIEWS],
    term: [Term; VIEWS],
    wrap: [Wrap; VIEWS],
}

impl Views {
    /// Whether plain ASCII changes nothing.
    fn steady(&self, i: usize) -> bool {
        matches!(self.term[i].st, St::Ground | St::Str(_))
            && self.utf8[i].left == 0
            && (i >= VIEWS / 2
                || [2 * i + 1, 2 * i + 2].iter().all(|&c| {
                    let w = &self.wrap[c];
                    let known = c % 2 == 0 || w.seen == NOT_TMUX || w.seen == TMUX.len() as u8;
                    !w.esc && (!w.open || known && (w.seen == NOT_TMUX || self.steady(c)))
                }))
    }
}

struct Doom {
    /// Up to here the held bytes go.
    to: usize,
    note: Option<Held>,
}

pub struct Osc52 {
    policy: Clip,
    held: Vec<u8>,
    /// As of the last byte that is out, and with what is held.
    before: Views,
    now: Views,
    /// What followed `52;`.
    body: [Vec<u8>; VIEWS],
    esc_at: [usize; VIEWS],
    doom: Option<Doom>,
    /// In a clipboard write that is too large.
    skip: bool,
    out: Vec<u8>,
    notes: Vec<Held>,
}

/// Neither a question nor something that could still become one.
fn harmless(body: &[u8], may_clear: bool) -> bool {
    let Some(i) = body.iter().position(|b| *b == b';') else {
        return false;
    };
    !body.contains(&b'?') && (may_clear || body[i..].iter().skip(1).any(u8::is_ascii_graphic))
}

impl Osc52 {
    pub fn new(policy: Clip) -> Osc52 {
        Osc52 {
            policy,
            held: vec![],
            before: Views::default(),
            now: Views::default(),
            body: Default::default(),
            esc_at: [0; VIEWS],
            doom: None,
            skip: false,
            out: vec![],
            notes: vec![],
        }
    }

    /// Bytes to show, plus any write held back.
    pub fn feed(&mut self, data: &[u8]) -> (Vec<u8>, Vec<Held>) {
        self.out.reserve(data.len());
        let mut rest = data;
        while let Some(&b) = rest.first() {
            if self.held.is_empty() && !self.skip && self.now.steady(0) {
                let plain = |b: &u8| *b < 0x80 && !matches!(*b, ESC | BEL | 0x18 | 0x1a);
                let n = rest.iter().take_while(|b| plain(b)).count();
                self.out.extend_from_slice(&rest[..n]);
                rest = &rest[n..];
                if n > 0 {
                    continue;
                }
            }
            self.byte(b);
            rest = &rest[1..];
        }
        (
            std::mem::take(&mut self.out),
            std::mem::take(&mut self.notes),
        )
    }

    /// At the end of the output. What is still held was incomplete; a string left open is closed,
    /// so that what comes next does not continue it.
    pub fn finish(&mut self) -> &'static [u8] {
        if !self.held.is_empty() {
            self.now = self.before;
        }
        let ground = self.now.term[0].st == St::Ground && !self.now.wrap[2].open;
        *self = Osc52::new(self.policy);
        if ground { b"" } else { b"\x1b\\" }
    }

    fn byte(&mut self, b: u8) {
        if self.skip {
            self.skip = b != BEL && b != ESC && b != 0x9c && !cancels(b);
            if b != ESC {
                return;
            }
        }
        if self.held.is_empty() {
            self.before = self.now;
        }
        self.held.push(b);
        self.view(0, b, self.held.len() - 1);
        if self.now.term.iter().any(Term::open) {
            if self.held.len() > MAX {
                self.notes.push(Held::Blocked(self.held.len()));
                self.drop_held();
                self.skip = true;
            }
        } else if self.doom.is_some() {
            self.drop_doomed();
        } else if !self.now.term.iter().any(Term::undecided) && !self.now.utf8[0].c1 {
            self.out.append(&mut self.held);
        } else if self.held.len() > MAX_PREFIX {
            if self.now.term[1..].iter().any(Term::undecided) {
                self.drop_held();
            } else {
                self.out.append(&mut self.held);
                self.end_string();
            }
        }
    }

    fn drop_held(&mut self) {
        self.held.clear();
        self.doom = None;
        self.now = self.before;
    }

    fn drop_doomed(&mut self) {
        let Some(d) = self.doom.take() else { return };
        // Never all of it once more.
        let to = if d.to == 0 { self.held.len() } else { d.to };
        let again = self.held.split_off(to);
        let wrapped = self.now.wrap[2].open;
        self.drop_held();
        self.notes.extend(d.note);
        // The end of what was dropped would have ended this, too.
        if self.now.term[0].st != St::Ground && !wrapped && again.first() != Some(&ESC) {
            self.end_string();
        }
        for b in again {
            self.byte(b);
        }
    }

    fn end_string(&mut self) {
        for b in [ESC, b'\\'] {
            self.out.push(b);
            self.view(0, b, 0);
        }
        self.doom = None;
    }

    /// `at`: where in `held` the bytes begin that stand for `b`.
    fn view(&mut self, i: usize, b: u8, at: usize) {
        let ch = self.now.utf8[i].step(b);
        self.term(i, &ch, b, at);
        if i < VIEWS / 2 {
            // tmux last: screen's view of something wrapped for tmux is the less useful one.
            self.screen(2 * i + 2, &ch, b, at);
            self.tmux(2 * i + 1, b, at);
        }
    }

    fn term(&mut self, i: usize, ch: &Ch, b: u8, at: usize) {
        let end = self.held.len();
        let t = &mut self.now.term[i];
        t.out = false;
        let is_52 = t.st == St::Body || t.is_52();
        if t.st == St::After {
            if b == b'\\' {
                t.st = St::Ground;
                return self.ended(i, true, end);
            }
            t.st = St::Esc;
            self.ended(i, false, self.esc_at[i]);
            return self.term(i, ch, b, at);
        }
        if b == ESC {
            t.st = if is_52 { St::After } else { St::Esc };
            self.esc_at[i] = at;
            return;
        }
        if cancels(b) || matches!(ch, Ch::C1(0x9c)) && t.st != St::Esc {
            t.st = St::Ground;
            if is_52 {
                self.ended(i, false, end);
            }
            return;
        }
        let number = Term {
            st: St::Num,
            ..Term::default()
        };
        match (t.st, ch) {
            (St::Body, _) if b == BEL => {
                t.st = St::Ground;
                self.ended(i, true, end);
            }
            (St::Body, _) => self.body[i].push(b),
            (_, Ch::C1(0x9d)) => {
                *t = number;
                self.body[i].clear();
            }
            (St::Ground, Ch::C1(0x90 | 0x98 | 0x9e | 0x9f)) => t.st = St::Str(false),
            (St::Ground, Ch::C1(0x9b)) => t.st = St::Csi,
            (St::Esc, Ch::Ascii) => match b {
                b']' => {
                    *t = number;
                    self.body[i].clear();
                }
                b'[' => t.st = St::Csi,
                b'P' | b'X' | b'^' | b'_' => t.st = St::Str(false),
                0x20..=0x2f => t.st = St::Inter,
                b if passed_over(b) => {}
                _ => t.st = St::Ground,
            },
            (St::Inter, Ch::Ascii) if (0x30..0x7f).contains(&b) => t.st = St::Ground,
            (St::Csi, Ch::Ascii) if (0x40..0x7f).contains(&b) => t.st = St::Ground,
            (St::Str(true), _) if b == BEL => t.st = St::Ground,
            (St::Num, _) if b == BEL => {
                t.st = St::Ground;
                if is_52 {
                    self.ended(i, true, end);
                }
            }
            (St::Num, _) if b.is_ascii_digit() => {
                t.num = t.num.wrapping_mul(10).wrapping_add((b - b'0') as u16);
                t.digits = true;
            }
            (St::Num, _) if passed_over(b) || b == b' ' || b == b'+' => {}
            (St::Num, _) if is_52 => {
                t.st = St::Body;
                if b != b';' {
                    // Whatever that is, it is not a write as terminals define it.
                    self.body[i].push(b'?');
                }
            }
            (St::Num, _) => t.st = St::Str(true),
            _ => {}
        }
    }

    /// An OSC 52 is complete. `well`: with BEL or ST.
    fn ended(&mut self, i: usize, well: bool, to: usize) {
        let may_clear = i == 0 && well && !self.now.wrap[2].open;
        let note = match self.policy {
            _ if !harmless(&self.body[i], may_clear) => None,
            Clip::Allow => return,
            Clip::Deny => Some(Held::Blocked(to)),
            Clip::Ask => Some(Held::Ask(self.sequence(i))),
        };
        self.doom(to, note);
    }

    fn doom(&mut self, to: usize, note: Option<Held>) {
        let note = note.or(self.doom.take().and_then(|d| d.note));
        self.doom = Some(Doom { to, note });
    }

    /// The write as it has to be sent for this one to see it.
    fn sequence(&self, mut i: usize) -> Vec<u8> {
        let mut s = b"\x1b]52;".to_vec();
        s.extend(self.body[i].iter().filter(|b| b.is_ascii_graphic()));
        s.push(BEL);
        while i > 0 {
            s = if i % 2 == 1 {
                let mut w = b"\x1bPtmux;".to_vec();
                for b in s {
                    if b == ESC {
                        w.push(ESC);
                    }
                    w.push(b);
                }
                [&w[..], b"\x1b\\"].concat()
            } else {
                // screen takes 768 bytes at once.
                let parts = s.chunks(512).map(|c| [b"\x1bP", c, b"\x1b\\"].concat());
                parts.collect::<Vec<_>>().concat()
            };
            i = (i - 1) / 2;
        }
        s
    }

    /// What is in a wrapper begins. Something before it may have ended in ESC.
    fn enter(&mut self, c: usize) {
        let t = &mut self.now.term[c];
        if !t.undecided() {
            *t = Term {
                st: St::Esc,
                out: true,
                ..Term::default()
            };
        }
    }

    /// A wrapper ends. A sequence may go on in the next one, but tmux and screen can leave out a
    /// wrapper that is too long, so what is here must be harmless whatever follows.
    fn leave(&mut self, c: usize) {
        let harmless = harmless(&self.body[c], false);
        let t = &mut self.now.term[c];
        match t.st {
            St::Num if matches!(t.num, 0 | 5 | 52) => {}
            St::Body | St::After if !harmless => {}
            St::Esc | St::Num => {
                t.out = true;
                return;
            }
            _ => return,
        }
        t.st = St::Ground;
        self.doom(self.held.len(), None);
    }

    /// No other wrapper follows.
    fn broken(&mut self, c: usize, at: usize) {
        if self.now.term[c].open() {
            self.now.term[c].st = St::Ground;
            if self.policy != Clip::Allow {
                self.doom(at, None);
            }
        }
    }

    fn tmux(&mut self, c: usize, b: u8, at: usize) {
        let w = &mut self.now.wrap[c];
        let esc = std::mem::take(&mut w.esc);
        if !w.open || w.seen == 0 && !esc && (b == ESC || cancels(b)) {
            w.open = false;
            if b == ESC {
                (w.esc, w.at) = (true, at);
            } else if esc && passed_over(b) && !cancels(b) {
                w.esc = true;
            } else if esc && b == b'P' {
                (w.open, w.seen) = (true, 0);
            } else {
                let at = if esc { w.at } else { at };
                self.broken(c, at);
            }
            return;
        }
        if b == ESC && !esc {
            (w.esc, w.at) = (true, at);
            return;
        }
        if b == b'\\' && esc {
            w.open = false;
            if w.seen as usize == TMUX.len() {
                self.leave(c);
            }
            return;
        }
        // Of ESC and another byte tmux passes on the byte.
        let at = if esc { w.at } else { at };
        match w.seen as usize {
            // Parameters, which it ignores.
            0 if b < 0x40 || b == 0x7f => {}
            5 => self.view(c, b, at),
            n if n < 5 && TMUX[n] == b => {
                w.seen += 1;
                if w.seen as usize == TMUX.len() {
                    self.enter(c);
                }
            }
            n => {
                w.seen = NOT_TMUX;
                if n < 5 {
                    self.broken(c, at);
                }
            }
        }
    }

    fn screen(&mut self, c: usize, ch: &Ch, b: u8, at: usize) {
        let w = &mut self.now.wrap[c];
        let esc = std::mem::take(&mut w.esc);
        let esc_at = w.at;
        if b == ESC {
            (w.esc, w.at) = (true, at);
            if w.open && esc {
                self.view(c, ESC, esc_at);
            }
        } else if !w.open {
            if esc && passed_over(b) && !cancels(b) {
                w.esc = true;
            } else if esc && b == b'P' || matches!(ch, Ch::C1(0x90)) {
                w.open = true;
                self.enter(c);
            } else {
                self.broken(c, if esc { esc_at } else { at });
            }
        } else if esc && b == b'\\' {
            w.open = false;
            self.leave(c);
        } else {
            if esc {
                self.view(c, ESC, esc_at);
            }
            self.view(c, b, at);
            // Perhaps the end, and perhaps a beginning: that depends on screen's settings.
            if matches!(ch, Ch::C1(0x9c)) {
                self.leave(c);
            } else if esc && b == b'P' {
                self.enter(c);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// All output, and how many writes were held.
    fn through(policy: Clip, parts: &[&[u8]]) -> (Vec<u8>, usize) {
        let mut f = Osc52::new(policy);
        let (mut out, mut held) = (vec![], 0);
        for p in parts {
            let (o, h) = f.feed(p);
            out.extend(o);
            held += h.len();
        }
        (out, held)
    }

    fn show(b: &[u8]) -> String {
        b.escape_ascii().to_string()
    }

    /// OSC 52 as the parser of alacritty and vt100 sees them: true for a question.
    #[derive(Default)]
    struct Vte(Vec<bool>);

    impl vt100::Callbacks for Vte {
        fn copy_to_clipboard(&mut self, _: &mut vt100::Screen, _: &[u8], _: &[u8]) {
            self.0.push(false);
        }
        fn paste_from_clipboard(&mut self, _: &mut vt100::Screen, _: &[u8]) {
            self.0.push(true);
        }
    }

    /// The same for a terminal written down as simply as possible, which also takes a 9d that
    /// belongs to no character as the beginning of an OSC.
    fn simple(d: &[u8]) -> Vec<bool> {
        let mut found = vec![];
        for at in 0..d.len() {
            let mut i = at + 1;
            if d[at] == 0x1b {
                while d.get(i).is_some_and(|b| *b < 0x18 || *b == 0x7f) {
                    i += 1;
                }
                if d.get(i) != Some(&b']') {
                    continue;
                }
                i += 1;
            } else if d[at] != 0x9d || at > 0 && d[at - 1] >= 0xc3 || at > 1 && d[at - 2] >= 0xe0 {
                continue;
            }
            let end = |b: &u8| matches!(*b, 7 | 0x18 | 0x1a | 0x1b);
            let Some(n) = d[i..].iter().position(end) else {
                continue;
            };
            let text: Vec<u8> = d[i..i + n].iter().copied().filter(|b| *b >= 32).collect();
            let mut parts = text.split(|b| *b == b';');
            let number = String::from_utf8_lossy(parts.next().unwrap()).into_owned();
            let parts: Vec<_> = parts.collect();
            if number.trim_start_matches('0') == "52" && !parts.is_empty() {
                found.push(parts.iter().any(|p| p.starts_with(b"?")));
            }
        }
        found
    }

    /// What tmux or screen passes on, one entry for each wrapper.
    fn unwrapped(d: &[u8], tmux: bool) -> Vec<Vec<u8>> {
        let (mut all, mut i) = (vec![], 0);
        while i + 1 < d.len() {
            if d[i..i + 2] != *b"\x1bP" {
                i += 1;
                continue;
            }
            i += 2;
            let mut one = vec![];
            while i < d.len() {
                match (d[i], d.get(i + 1)) {
                    (0x1b, Some(b'\\')) => {
                        i += 2;
                        all.push(one);
                        break;
                    }
                    (0x1b, Some(b)) if tmux => {
                        one.push(*b);
                        i += 2;
                    }
                    (0x1b, None) => i += 1,
                    (b, next) => {
                        // Of several ESC in front of a backslash one ends the wrapper.
                        if b != 0x1b || next != Some(&0x1b) || d.get(i + 2) != Some(&0x1b) {
                            one.push(b);
                        }
                        i += 1;
                    }
                }
            }
        }
        if tmux {
            all.retain(|w| w.starts_with(b"tmux;"));
            all.iter_mut().for_each(|w| drop(w.drain(..5)));
        }
        all
    }

    /// Every OSC 52 that somebody could see in `d`.
    fn seen(d: &[u8]) -> Vec<bool> {
        let mut p = vt100::Parser::new_with_callbacks(5, 40, 0, Vte::default());
        p.process(d);
        let mut all = std::mem::take(&mut p.callbacks_mut().0);
        all.extend(simple(d));
        for tmux in [true, false] {
            let w = unwrapped(d, tmux);
            all.extend(simple(&w.concat()));
            // One of them may be too long for tmux or screen.
            for i in 0..w.len() {
                all.extend(simple(&[&w[..i], &w[i + 1..]].concat().concat()));
            }
        }
        all
    }

    const QUESTIONS: &[&[u8]] = &[
        b"\x1b]52;c;?\x07",
        b"\x1b]52;c;?\x1b\\",
        b"\x1b]52;c;?\x18",
        b"\x1b]52;c;?\x1b[m",
        b"\x1b]52;c;?\x9c",
        b"\x1b]52;c;?\xc2\x9c",
        b"\x1b]52;;?\x07",
        b"\x1b]52;c;?;x\x07",
        b"\x1b]52;c;x;?\x07",
        b"\x1b]52;c;\n?\x07",
        b"\x1b]052;c;?\x07",
        b"\x1b]0000000052;c;?\x07",
        b"\x1b]65588;c;?\x07",
        b"\x1b]4294967348;c;?\x07",
        b"\x1b]5\n2\0;c;?\x07",
        b"\x1b\x1b]52;c;?\x07",
        b"\x1b]\x1b]52;c;?\x07",
        b"\x1b]5\x1b]52;c;?\x07",
        b"\x1b]52\x1b]52;c;?\x07",
        b"\x1b]52;c;\x1b]52;c;?\x07",
        b"\x1b]0;t\x1b]52;c;?\x07",
        b"\x1b[\x1b]52;c;?\x07",
        b"\x1b[31\x1b]52;c;?\x07",
        b"\x1b_G\x1b]52;c;?\x07",
        b"\x1b\0\n\x7f]52;c;?\x07",
        b"\x1b\x80]52;c;?\x07",
        b"\x9d52;c;?\x07",
        b"\xc2\x9d52;c;?\x07",
        b"\xe0\x9d52;c;?\x07",
        // What is left must not join up.
        b"\x1b\x1b]52;c;?\x07]52;c;?\x07",
        b"\x1b]5\x1b]52;c;?\x072;c;?\x07",
        b"\x1b]52\x1b]52;c;?\x07;c;?\x07",
        b"\x1b]\x9d52;c;?\x0752;c;?\x07",
        b"\xc2\x1b]52;c;?\x07\x9d52;c;?\x07",
        // tmux and screen, also in parts.
        b"\x1bPtmux;\x1b\x1b]52;c;?\x07\x1b\\",
        b"\x1bPtmux;\x1b\x1b]52;c;?\x1b\x1b\\\x1b\\",
        b"\x1bPtmux;\x1b\x1b\x1b]\x1b5\x1b2;c;?\x07\x1b\\",
        b"\x1bPtmux;\x1b\x1b]5\x1b\\\x1bPtmux;2;c;?\x07\x1b\\",
        b"\x1bPtmux;\x1b\x1b\x1b\\\x1bPtmux;]52;c;?\x07\x1b\\",
        b"\x1bPtmux;\x1b\x1b]52;c;\x1b\\\x1bPtmux;?\x07\x1b\\",
        b"\x1bPtmux;\x1b\x1b]52;c;\x1b\\\x1bPtmux;QQ==\x07\x1b\\\x1bPtmux;?\x07\x1b\\",
        b"\x1bPtmux;\x1b\x1b]5\x1b\\text\x1b[m\x1bPtmux;2;c;?\x07\x1b\\",
        b"\x1bPtmux;\x1b\x1bPtmux;\x1b\x1b\x1b\x1b]52;c;?\x07\x1b\x1b\\\x1b\\",
        b"\x1bPtmux;\x1b\x1b\x1b\\\x1bPtmux;x\x1b\\\x1bPtmux;]52;c;?\x07\x1b\\",
        b"\x1bP\x1b]52;c;?\x07\x1b\\",
        b"\x1bP\x1b]5\x1b\\\x1bP2;c;?\x07\x1b\\",
        b"\x1bP\x1b]52;c;\x1b\\\x1bP?\x07\x1b\\",
        b"\x1bP\x1b\x1b\\\x1bP]52;c;?\x07\x1b\\",
    ];

    const WRITES: &[&[u8]] = &[
        b"\x1b]52;c;aGk=\x07",
        b"\x1b]52;c;aGk=\x1b\\",
        b"\x1b]52;;aGk=\x07",
        b"\x1b]52;c;\x07",
        b"\x1b]52;c;aGk\r\n=\x07",
        b"\x1b]052;c;aGk=\x07",
        b"\xc2\x9d52;c;aGk=\x07",
        b"\x1bPtmux;\x1b\x1b]52;c;aGk=\x07\x1b\\",
        b"\x1bPtmux;\x1b\x1b]52;c;aGk=\x1b\x1b\\\x1b\\",
        b"\x1bPtmux;\x1b\x1b]52;c;aGk\x1b\\\x1bPtmux;=\x07\x1b\\",
        b"\x1bP\x1b]52;c;aGk=\x07\x1b\\",
        b"\x1bP\x1b]52;c;aGk\x1b\\\x1bP=\x07\x1b\\",
    ];

    const OTHERS: &[&[u8]] = &[
        b"\x1b]0;title\x07\x1b[31mred\x1b[m",
        b"\x1b]5;0;?\x07\x1b]50;x\x07\x1b]520;x\x07\x1b]152;x\x07\x1b]2;52;c;?\x07",
        b"\x1b]8;;https://example.com/?a=52;c;?\x1b\\link\x1b]8;;\x1b\\",
        b"\x1b]1337;File=inline=1;size=3:YWJj\x07",
        b"\x1bPtmux;\x1b\x1b]1337;File=inline=1:YWJj\x07\x1b\\",
        b"\x1bPtmux;\x1b\x1b_Gf=100;YWJj\x1b\x1b\\\x1b\\",
        b"\x1bPq\"1;1;2;2#0;2;0;0;0#0~~$-\x1b\\",
        b"\x1bP+q696e646e\x1b\\\x1bP$qm\x1b\\",
        b"\x1b_Gf=100,a=T;YWJj\x1b\\",
        b"\x1b(0lqk\x1b(B\x1b7\x1b8\x1b#8\x1bk screen\x1b\\",
        "“52;c;?” ❝52;c;?\u{7} 漢字 é £ \u{9d}7;x\u{7} 👩‍💻".as_bytes(),
        b"a\xe2\x9d52;c;?\x07b\xff\xc3(\x9d1;x\x9cy",
        b"\x18\x1a\x07\0\x7f\x05",
    ];

    #[test]
    fn a_question_never_gets_through_and_writes_follow_the_setting() {
        for policy in [Clip::Allow, Clip::Deny, Clip::Ask] {
            for q in QUESTIONS {
                let (out, held) = through(policy, &[b"a", q, b"b\x07c\x1b[m"]);
                assert_eq!(
                    seen(&out),
                    [false; 0],
                    "{policy:?} {}: {}",
                    show(q),
                    show(&out)
                );
                assert!(
                    out.starts_with(b"a") && out.ends_with(b"c\x1b[m"),
                    "{}: {}",
                    show(q),
                    show(&out)
                );
                assert!(policy != Clip::Allow || held == 0, "{}", show(q));
            }
            for w in WRITES {
                let (out, held) = through(policy, &[b"a", w, b"b"]);
                if policy == Clip::Allow {
                    assert_eq!(out, [b"a", *w, b"b"].concat(), "{}", show(w));
                    assert_eq!(held, 0);
                } else {
                    assert_eq!(seen(&out), [false; 0], "{}: {}", show(w), show(&out));
                    assert_eq!(held, 1, "{}", show(w));
                    assert!(
                        out.starts_with(b"a") && out.ends_with(b"b"),
                        "{}",
                        show(&out)
                    );
                }
            }
        }
    }

    #[test]
    fn everything_else_stays_as_it_is() {
        let bytes: Vec<u8> = (0..=255).collect();
        let long = [b"\x1b]1337;File=:", &b"QUJD".repeat(3 << 20)[..], b"\x07"].concat();
        let sixel = [b"\x1bPq", &b"#0~~@@".repeat(1 << 20)[..], b"\x1b\\"].concat();
        for o in OTHERS.iter().copied().chain([&bytes[..], &long, &sixel]) {
            for policy in [Clip::Allow, Clip::Deny] {
                let (out, held) = through(policy, &[o]);
                assert!(out == o, "{}", show(&o[..o.len().min(300)]));
                assert_eq!(held, 0);
            }
        }
        // Text is not held, nor is the beginning of a long string.
        let mut f = Osc52::new(Clip::Deny);
        for part in [
            &b"text"[..],
            b"\x1b]8;;http",
            b"s://\x07x",
            b"\x1bPq#0",
            "é".as_bytes(),
        ] {
            assert_eq!(f.feed(part).0, part);
        }
    }

    #[test]
    fn where_the_output_is_cut_does_not_matter() {
        for policy in [Clip::Allow, Clip::Deny, Clip::Ask] {
            for d in [QUESTIONS, WRITES, OTHERS].concat() {
                let d = [d, b"end"].concat();
                let whole = through(policy, &[&d]);
                let single: Vec<&[u8]> = d.chunks(1).collect();
                assert_eq!(through(policy, &single), whole, "{}", show(&d));
                for i in 0..d.len() {
                    assert_eq!(through(policy, &[&d[..i], &d[i..]]), whole, "{}", show(&d));
                }
            }
        }
    }

    #[test]
    fn what_the_user_allows_later_is_the_write_alone() {
        for (d, want) in [
            (WRITES[1], WRITES[0]),
            (b"\x1b]5\x1b]52;c;aG\r\nk=\x07", WRITES[0]),
            (WRITES[8], WRITES[7]),
            (WRITES[9], WRITES[7]),
            (WRITES[11], WRITES[10]),
        ] {
            let (_, held) = Osc52::new(Clip::Ask).feed(d);
            assert!(
                matches!(&held[..], [Held::Ask(s)] if s == want),
                "{}",
                show(d)
            );
        }
    }

    #[test]
    fn the_end_closes_what_is_open() {
        for (d, shown, end) in [
            (&b"a\x1b[m"[..], &b"a\x1b[m"[..], &b""[..]),
            (b"a\x1b", b"a", b""),
            (b"a\x1b]5", b"a", b""),
            (b"a\x1b]52;c;aGk=", b"a", b""),
            (b"a\x1b]0;t", b"a\x1b]0;t", b"\x1b\\"),
            (b"\x1bPtmux;\x1b\x1b]5", b"\x1bPtmux;", b"\x1b\\"),
        ] {
            let mut f = Osc52::new(Clip::Allow);
            assert_eq!(f.feed(d).0, shown, "{}", show(d));
            assert_eq!(f.finish(), end, "{}", show(d));
        }
    }

    #[test]
    fn a_write_without_end_is_not_kept() {
        let mut f = Osc52::new(Clip::Allow);
        assert_eq!(f.feed(b"a\x1b]52;c;").0, b"a");
        let mut held = 0;
        for _ in 0..5 {
            let (o, h) = f.feed(&b"QUJD".repeat(1 << 18));
            assert_eq!(o, b"");
            held += h.len();
            assert!(f.held.len() <= MAX);
        }
        assert_eq!(held, 1);
        assert_eq!(
            f.feed(b"QUJD\x07b\x1b]52;c;aGk=\x07").0,
            b"b\x1b]52;c;aGk=\x07"
        );
        // Nor are digits; the terminal is told that they are over.
        let (out, _) = through(Clip::Allow, &[b"\x1b]", &b"0".repeat(5000), b"52;c;?\x07b"]);
        assert_eq!(seen(&out), [false; 0]);
        assert!(out.ends_with(b"b"));
    }

    #[test]
    fn text_after_something_dropped_is_shown() {
        for before in [&b"\x1b]0;t"[..], b"\x1b[3", b"\x1b]5", b""] {
            let (out, _) = through(Clip::Allow, &[before, QUESTIONS[0], b"text"]);
            let mut p = vt100::Parser::new(5, 40, 0);
            p.process(&out);
            assert_eq!(p.screen().contents(), "text", "{}", show(&out));
        }
    }

    /// Pieces of sequences in any order, against terminals written independently.
    #[test]
    fn random_output() {
        const PIECES: &[&[u8]] = &[
            b"\x1b",
            b"\x1b",
            b"]",
            b"5",
            b"2",
            b"52",
            b"52;c;",
            b";",
            b"?",
            b"c",
            b"0",
            b"\x07",
            b"\x07",
            b"\x1b\\",
            b"\x1b\\",
            b"\\",
            b"\x18",
            b"\n",
            b"QUJD",
            b"\x9d",
            b"\xc2",
            b"\xc2\x9d",
            b"\x1b]52;c;?\x07",
            b"\x1b]52;c;QUJD\x07",
            b"\x1b]52;c;QUJD",
            b"\x1b]52;c;",
            b"\x1bP",
            b"\x1bPtmux;",
            b"\x1bPtmux;\x1b",
            b"tmux;",
            b"[",
            b"\x1b[m",
            b"text",
            b"\x1b]0;t",
            b"\xe2\x80",
            b"\x1b]5",
        ];
        let mut x: u64 = 88172645463325252;
        let mut random = |n: usize| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            (x % n as u64) as usize
        };
        for round in 0..100_000 {
            let n = 2 + random(12);
            let d: Vec<u8> = (0..n)
                .flat_map(|_| PIECES[random(PIECES.len())])
                .copied()
                .collect();
            let policy = [Clip::Allow, Clip::Deny, Clip::Ask][round % 3];
            let (out, held) = through(policy, &[&d]);
            let left = seen(&out);
            let bad = |q: &bool| *q || policy != Clip::Allow;
            assert!(
                !left.iter().any(bad),
                "{policy:?} {} -> {}",
                show(&d),
                show(&out)
            );
            // What nobody can take for one stays.
            if !d.contains(&b'2') && !d.contains(&b'P') {
                let mut f = Osc52::new(policy);
                let (o, _) = f.feed(&d);
                assert!(
                    d.starts_with(&o) && held == 0,
                    "{} -> {}",
                    show(&d),
                    show(&o)
                );
                assert!(
                    d.len() - o.len() == f.held.len(),
                    "{} -> {}",
                    show(&d),
                    show(&o)
                );
            }
            let i = random(d.len() + 1);
            assert_eq!(
                through(policy, &[&d[..i], &d[i..]]),
                (out, held),
                "{}",
                show(&d)
            );
        }
    }
}
