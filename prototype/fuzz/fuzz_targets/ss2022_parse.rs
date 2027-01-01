#![no_main]

use libfuzzer_sys::fuzz_target;
use xrust::ss2022::{self, Method};

fuzz_target!(|data: &[u8]| {
    let _ = ss2022::key_hash(data);
    if let Ok(text) = std::str::from_utf8(data) {
        let _ = Method::parse(text);
    }
    let key16 = [0x42u8; 16];
    let key32 = [0x24u8; 32];
    let _ = ss2022::relay_request(Method::Aes128, &key16, data);
    let _ = ss2022::relay_request(Method::Aes256, &key32, data);
    let _ = ss2022::packet_identity(Method::Aes128, &key16, data);
    let _ = ss2022::packet_identity(Method::Aes256, &key32, data);
    if data.len() >= 32 {
        let mut header = [0u8; 16];
        header.copy_from_slice(&data[16..32]);
        let _ = Method::Aes128.identify(&key16, &data[..16], header);
    }
});
