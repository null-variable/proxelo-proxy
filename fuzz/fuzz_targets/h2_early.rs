#![no_main]

use libfuzzer_sys::fuzz_target;

#[path = "../../crates/server/src/h2_early.rs"]
mod h2_early;

use h2_early::{H2_PREFACE, last_early_stream};

fuzz_target!(|data: &[u8]| {
    let early = [H2_PREFACE, data].concat();
    let last = last_early_stream(&early);
    assert!(last <= 0x7fff_ffff);
    // More early data never makes an early stream a later one.
    for cut in [data.len() / 2, data.len().saturating_sub(1)] {
        assert!(last_early_stream(&early[..H2_PREFACE.len() + cut]) <= last);
    }
    // Without the preface it is not HTTP/2.
    if !data.starts_with(H2_PREFACE) {
        assert_eq!(last_early_stream(data), 0);
    }
});
