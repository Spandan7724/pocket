//! Requests to the JSON API, as a program may write them.
#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| pocket_proto::api::fuzz(data));
