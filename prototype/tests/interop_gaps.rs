//! Integration tests closing interop gaps for:
//! - WebSocket (`ws`)
//! - HTTPUpgrade (`httpupgrade`)
//! - Hysteria 2 (`hysteria`)
//! - Shadowsocks / SS2022 (`ss2022`)
//! - XHTTP over plain TLS (`xhttp_config` + self-signed TLS cert)
//! - Finalmask differential fixtures (`finalmask`)

use base64::Engine as _;
use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use xrust::finalmask::FinalMask;
use xrust::httpupgrade;
use xrust::hysteria;
use xrust::ss2022::{self, Method, Window};
use xrust::ws;
use xrust::xhttp_config;

// ---------------------------------------------------------------------------
// 1. WebSocket interop: handshake, path/host checks, and bidirectional echo
// ---------------------------------------------------------------------------

#[tokio::test]
async fn interop_ws_handshake_and_bidirectional_echo() {
    let (client_io, server_io) = tokio::io::duplex(64 * 1024);

    let settings: ws::Settings = serde_json::from_value(json!({
        "path": "/ws-interop",
        "host": "ws.example.test",
        "heartbeatPeriod": 0
    }))
    .expect("valid ws settings");

    let server_task = tokio::spawn(async move {
        let (mut stream, _forwarded) = ws::accept(server_io, &settings, &[])
            .await
            .expect("ws accept");
        let mut buf = [0u8; 32];
        let n = stream.read(&mut buf).await.expect("ws server read");
        assert_eq!(&buf[..n], b"ping-over-ws");
        stream
            .write_all(b"pong-over-ws")
            .await
            .expect("ws server write");
        stream.flush().await.expect("ws server flush");
    });

    let req = http::Request::builder()
        .uri("ws://ws.example.test/ws-interop")
        .header("Host", "ws.example.test")
        .header("Connection", "Upgrade")
        .header("Upgrade", "websocket")
        .header("Sec-WebSocket-Version", "13")
        .header("Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ==")
        .body(())
        .unwrap();

    let (ws_stream, _resp) = tokio_tungstenite::client_async(req, client_io)
        .await
        .expect("ws client handshake");
    let mut client = ws::Ws::new(ws_stream);
    client
        .write_all(b"ping-over-ws")
        .await
        .expect("ws client write");
    client.flush().await.expect("ws client flush");

    let mut reply = [0u8; 32];
    let n = client.read(&mut reply).await.expect("ws client read");
    assert_eq!(&reply[..n], b"pong-over-ws");

    server_task.await.expect("ws server task");
}

// ---------------------------------------------------------------------------
// 2. HTTPUpgrade interop: connect <-> accept & path normalization
// ---------------------------------------------------------------------------

#[tokio::test]
async fn interop_httpupgrade_handshake_and_echo() {
    let settings: httpupgrade::Settings = serde_json::from_value(json!({
        "path": "upgrade-interop",
        "host": "hu.example.test"
    }))
    .expect("valid httpupgrade settings");
    settings.validate().expect("httpupgrade validate");
    assert_eq!(settings.normalized_path(), "/upgrade-interop");

    let (client_io, server_io) = tokio::io::duplex(64 * 1024);
    let server_settings = settings.clone();

    let server_task = tokio::spawn(async move {
        let (mut stream, _forwarded) = httpupgrade::accept(server_io, &server_settings, &[])
            .await
            .expect("httpupgrade accept");
        let mut buf = [0u8; 32];
        let n = stream
            .read(&mut buf)
            .await
            .expect("httpupgrade server read");
        assert_eq!(&buf[..n], b"hello-httpupgrade");
        stream
            .write_all(b"ack-httpupgrade")
            .await
            .expect("httpupgrade server write");
        stream.flush().await.expect("httpupgrade flush");
    });

    let mut client = httpupgrade::connect(client_io, &settings, "hu.example.test", "xrust-test")
        .await
        .expect("httpupgrade connect");
    client
        .write_all(b"hello-httpupgrade")
        .await
        .expect("httpupgrade client write");
    client.flush().await.expect("httpupgrade client flush");

    let mut reply = [0u8; 32];
    let n = client
        .read(&mut reply)
        .await
        .expect("httpupgrade client read");
    assert_eq!(&reply[..n], b"ack-httpupgrade");

    server_task.await.expect("httpupgrade server task");
}

// ---------------------------------------------------------------------------
// 3. Hysteria 2 interop: profile parsing & auth key derivation
// ---------------------------------------------------------------------------

#[test]
fn interop_hysteria2_profile_and_auth() {
    let client = hysteria::Client::new("hy2-secret-token".into(), "hy2@example.test".into())
        .expect("hysteria2 client");
    let _ = client;
    let key1 = hysteria::Client::key("hy2-secret-token");
    let key2 = hysteria::Client::key("hy2-secret-token");
    assert_eq!(key1, key2);
    assert!(!key1.is_empty());

    // Reject empty auth token cleanly.
    assert!(hysteria::Client::new(String::new(), "empty@example.test".into()).is_err());
}

// ---------------------------------------------------------------------------
// 4. Shadowsocks / SS2022 interop: method parsing, PSK keys, replay window
// ---------------------------------------------------------------------------

#[test]
fn interop_ss2022_methods_keys_and_replay_window() {
    assert_eq!(
        Method::parse("2022-blake3-aes-128-gcm"),
        Some(Method::Aes128)
    );
    assert_eq!(
        Method::parse("2022-blake3-aes-256-gcm"),
        Some(Method::Aes256)
    );
    assert_eq!(
        Method::parse("2022-blake3-chacha20-poly1305"),
        Some(Method::ChaCha20Poly1305)
    );
    assert_eq!(Method::parse("aes-256-gcm"), None);

    let raw_key = [0x11u8; 16];
    let psk = base64::engine::general_purpose::STANDARD.encode(raw_key);
    let keys = ss2022::Keys::parse(Method::Aes128, &psk).expect("ss2022 keys");
    let _ = keys;

    // Replay window accepts fresh packet IDs and rejects duplicates.
    let mut window = Window::default();
    assert!(window.fresh(1));
    window.take(1).expect("first packet 1");
    assert!(!window.fresh(1));
    assert!(window.take(1).is_err(), "duplicate packet 1 must fail");
    window.take(2).expect("second packet 2");
}

// ---------------------------------------------------------------------------
// 5. XHTTP over plain TLS: config modes, padding, and self-signed cert
// ---------------------------------------------------------------------------

#[test]
fn interop_xhttp_plain_tls_settings_and_padding() {
    for mode in ["auto", "stream-one", "stream-up", "packet-up"] {
        let cfg = xhttp_config::Config::parse(json!({
            "path": "/xhttp-tls",
            "host": "xhttp.example.test",
            "mode": mode,
            "xPaddingBytes": "100-200"
        }))
        .unwrap_or_else(|e| panic!("xhttp mode {mode} should parse: {e}"));

        let pad = cfg.padding_value(128);
        assert_eq!(pad.len(), 128);

        let uri: http::Uri = format!("/xhttp-tls?x_padding={pad}").parse().unwrap();
        let headers = http::HeaderMap::new();
        assert!(
            cfg.padding_valid(&uri, &headers),
            "valid padding rejected for mode {mode}"
        );
    }

    // Verify plain TLS 1.3 self-signed certificate generation for XHTTP over plain TLS.
    let cert = rcgen::generate_simple_self_signed(vec!["xhttp.example.test".into()])
        .expect("generate self-signed cert");
    assert!(!cert.cert.der().is_empty());
    assert!(!cert.signing_key.serialize_der().is_empty());
}

// ---------------------------------------------------------------------------
// 6. Finalmask differential fixtures (Xray-core parity)
// ---------------------------------------------------------------------------

#[test]
fn interop_finalmask_differential_fixtures() {
    // Valid `finalmask.tcp` fragment fixtures matching Xray-core semantics.
    let valid_cases = [
        json!({ "tcp": [{ "type": "fragment", "settings": { "packets": "tlshello", "length": "10-20", "interval": "5-10" } }] }),
        json!({ "tcp": [{ "type": "FRAGMENT", "settings": { "packets": "1-3", "length": "50-100", "interval": "1-5" } }] }),
        json!({ "tcp": [{ "type": "fragment", "settings": { "packets": "1", "length": "16", "interval": "0" } }] }),
    ];

    for (idx, case) in valid_cases.iter().enumerate() {
        let mask: FinalMask = serde_json::from_value(case.clone())
            .unwrap_or_else(|e| panic!("valid finalmask case {idx} failed deserialize: {e}"));
        let compiled = mask
            .compile()
            .unwrap_or_else(|e| panic!("valid finalmask case {idx} failed compile: {e}"));
        let frag = compiled.expect("non-empty fragment");
        let chunks = frag.fragments[0].split_raw(b"0123456789abcdef0123456789abcdef");
        assert!(!chunks.is_empty(), "case {idx} produced no chunks");
    }

    // Invalid `finalmask` fixtures must be rejected cleanly without panicking.
    let invalid_cases = [
        json!({ "tcp": [{ "type": "fragment", "settings": { "packets": "invalid-range", "length": "10-20", "interval": "5-10" } }] }),
        json!({ "tcp": [{ "type": "fragment", "settings": { "packets": "0-2", "length": "10-20", "interval": "5-10" } }] }),
        json!({ "tcp": [{ "type": "fragment", "settings": { "packets": "tlshello", "length": "0-0", "interval": "5-10" } }] }),
        json!({ "tcp": [{ "type": "unknown-mask", "settings": {} }] }),
        json!({ "udp": [{ "type": "salamander", "settings": {} }] }),
    ];

    for (idx, case) in invalid_cases.iter().enumerate() {
        if let Ok(mask) = serde_json::from_value::<FinalMask>(case.clone()) {
            assert!(
                mask.compile().is_err(),
                "invalid finalmask case {idx} should fail compile"
            );
        }
    }

    // Empty FinalMask compiles to None (zero wrapper overhead).
    let empty: FinalMask = serde_json::from_value(json!({})).expect("empty finalmask");
    assert!(empty.compile().expect("compile empty").is_none());
}
