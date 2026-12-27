//! Single-line progress on the normal terminal screen, after the setup form closes.

use crate::theme::Theme;
use ratatui::text::Span;

fn fit(text: &str, width: usize) -> String {
    if Span::raw(text).width() <= width {
        return text.into();
    }
    let mut result = String::new();
    let mut left = width.saturating_sub(1);
    for c in text.chars() {
        let w = Span::raw(&*c.encode_utf8(&mut [0; 4])).width();
        if w > left {
            break;
        }
        left -= w;
        result.push(c);
    }
    if width > 0 {
        result.push('…');
    }
    result
}

pub fn line(stage: &str, columns: u16, theme: Theme) -> String {
    if columns < 4 {
        return String::new();
    }
    let width = usize::from(columns - 3);
    let (label, details) = stage.split_once(" · ").unwrap_or((stage, ""));
    let suffix = if details.is_empty() {
        String::new()
    } else {
        format!(" · {details}")
    };
    let n = Span::raw(&suffix).width();
    // Keep the live counters visible when a project filename is long.
    let text = if n + 16 <= width {
        format!("{}{suffix}", fit(label, width - n))
    } else {
        fit(stage, width)
    };
    match theme.accent().fg {
        Some(ratatui::style::Color::Rgb(r, g, b)) => {
            format!("\x1b[1;38;2;{r};{g};{b}m›\x1b[0m {text}")
        }
        _ => format!("› {text}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::theme::Mode;
    #[test]
    fn long_stage_names_leave_room_for_live_traffic() {
        let stage =
            "installing rust stable for rust-toolchain.toml · VM ↓ 100 MB · 1.4 MB/s · 2m 04s";
        let narrow = line(stage, 72, Theme::new(Mode::Mono));
        assert!(narrow.starts_with("› installing rust stable"));
        assert!(narrow.ends_with("VM ↓ 100 MB · 1.4 MB/s · 2m 04s"));
        for w in 4..120 {
            let s = line(stage, w, Theme::new(Mode::Mono));
            assert!(Span::raw(s).width() < usize::from(w));
        }
    }
}
