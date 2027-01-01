#![no_main]

use libfuzzer_sys::fuzz_target;
use xrust::shadowtls;

fuzz_target!(|data: &[u8]| {
    let _ = shadowtls::parse_client_hello(data);
    let _ = shadowtls::parse_server_hello(data);
    let _ = shadowtls::verify_session_id("fuzz-password", data);
    let _ = shadowtls::hmac_sha1_tag4("fuzz-password", data);
});
