#![no_main]

use libfuzzer_sys::fuzz_target;
use xrust::vless::{self, Addons};

fuzz_target!(|data: &[u8]| {
    let _ = vless::parse_request_header(data);
    let _ = vless::parse_target_allow_zero_port(data);
    let _ = Addons::decode_protobuf(data);
    if let Ok(text) = std::str::from_utf8(data) {
        let _ = vless::parse_uuid(text);
    }
});
