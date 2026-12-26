use pocket_proto::rpc::{ApprovalInfo, ApprovalWhat};
use pocket_tui::app::{Cmd, Tab, Update};
use pocket_tui::{scenes, theme::Mode};
use ratatui::crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
#[test]
fn a_key_answers_what_was_on_the_screen() {
    let mut a = scenes::fleet(Mode::Dark);
    a.tab = Tab::Network;

    scenes::render(&mut a, 120, 12);
    // The refresh that arrives between the last frame and the key.
    let file = ApprovalInfo {
        id: 8,
        pocket: "webapp-1".into(),
        created_ms: 0,
        what: ApprovalWhat::File {
            path: "/home/u/.netrc".into(),
        },
    };
    a.apply(Update::Approvals(vec![file]));
    let (cmds, _) = a.key(KeyEvent::new(KeyCode::Char('o'), KeyModifiers::NONE));
    assert!(cmds.is_empty());
    scenes::render(&mut a, 120, 12);
    let (cmds, _) = a.key(KeyEvent::new(KeyCode::Char('o'), KeyModifiers::NONE));
    assert!(matches!(
        cmds.as_slice(),
        [Cmd::Approve(8, _), Cmd::Refresh]
    ));
}
