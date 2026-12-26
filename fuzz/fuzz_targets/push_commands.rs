#![no_main]
#[path = "../../crates/pocketd/src/guard/commands.rs"]
mod parser;
libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    let _ = parser::parse_commands(data, true);
    let _ = parser::parse_commands(data, false);
});
