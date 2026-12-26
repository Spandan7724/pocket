#![no_main]
#[path = "../../crates/pocket-image/src/layers/headers.rs"]
mod parser;
libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    let _ = parser::check_headers(std::io::Cursor::new(data), &mut 0, &mut 0);
});
