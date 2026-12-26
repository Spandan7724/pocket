#![no_main]
#[path = "../../crates/pocketd/src/sshagent/wire.rs"]
mod parser;
libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    let mut pos = 0;
    while let Some((_, end)) = parser::string(data, pos) {
        pos = end;
    }
});
