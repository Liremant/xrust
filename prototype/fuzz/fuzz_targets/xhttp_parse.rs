#![no_main]

use http::{HeaderMap, HeaderName, HeaderValue, Uri};
use libfuzzer_sys::fuzz_target;
use xrust::xhttp_config::Config;

fuzz_target!(|data: &[u8]| {
    if let Ok(value) = serde_json::from_slice::<serde_json::Value>(data) {
        if let Ok(cfg) = Config::parse(value) {
            let mut headers = HeaderMap::new();
            if let Ok(text) = std::str::from_utf8(data) {
                if let Ok(uri) = text.parse::<Uri>() {
                    let _ = cfg.padding_valid(&uri, &headers);
                    let _ = cfg.metadata(&uri, &headers);
                }
                if let Ok(val) = HeaderValue::from_str(text) {
                    headers.insert(HeaderName::from_static("x-padding"), val);
                    let _ = cfg.header_payload(&headers);
                }
            }
        }
    }
});
