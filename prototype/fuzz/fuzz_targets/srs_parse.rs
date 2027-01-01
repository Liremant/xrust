#![no_main]

use libfuzzer_sys::fuzz_target;
use xrust::srs::{self, RuleSet};

fuzz_target!(|data: &[u8]| {
    let _ = RuleSet::from_srs_bytes(data);
    let _ = RuleSet::from_source_json(data);
    if let Ok(text) = std::str::from_utf8(data) {
        let _ = srs::parse_duration_str(text);
    }
});
