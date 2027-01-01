//! Deterministic Fuzz / Property & Multi-Connection Soak / Stress Test Suite
//! covering all 12 new `xrust` modules:
//! `anytls`, `tuic`, `ech_server`, `srs`, `tproxy`, `process_match`,
//! `api_clash`, `io_uring_copy`, `shadowtls`, `naive`, `mieru`, `shadowquic`.

use std::sync::Arc;
use std::time::Duration;

use bytes::{Bytes, BytesMut};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::Semaphore;

use xrust::{
    anytls, api_clash, ech_server, io_uring_copy, mieru, naive, process_match, shadowquic,
    shadowtls, srs, tproxy, tuic,
};

// ---------------------------------------------------------------------------
// Deterministic SplitMix64 PRNG for reproducible fuzzing
// ---------------------------------------------------------------------------

struct SplitMix64(u64);

impl SplitMix64 {
    fn new(seed: u64) -> Self {
        Self(seed)
    }

    #[inline]
    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    #[inline]
    fn next_u8(&mut self) -> u8 {
        (self.next_u64() & 0xff) as u8
    }

    #[inline]
    fn next_usize(&mut self, upper_exclusive: usize) -> usize {
        if upper_exclusive == 0 {
            return 0;
        }
        (self.next_u64() as usize) % upper_exclusive
    }

    fn fill_bytes(&mut self, dst: &mut [u8]) {
        let mut chunks = dst.chunks_exact_mut(8);
        for chunk in &mut chunks {
            chunk.copy_from_slice(&self.next_u64().to_le_bytes());
        }
        let rem = chunks.into_remainder();
        if !rem.is_empty() {
            let tail = self.next_u64().to_le_bytes();
            rem.copy_from_slice(&tail[..rem.len()]);
        }
    }

    /// Generates a mix of empty, tiny, medium, and oversized buffers.
    fn next_fuzz_buf(&mut self, iter: usize) -> Vec<u8> {
        let len = match iter % 16 {
            0 => 0,
            1 => 1,
            2 => 2,
            3 => 3,
            4 => self.next_usize(16),
            5..=11 => self.next_usize(256),
            12..=14 => self.next_usize(2048),
            _ => 4096 + self.next_usize(4096),
        };
        let mut buf = vec![0u8; len];
        self.fill_bytes(&mut buf);
        buf
    }

    /// Mutates a seed buffer (bit flips, truncation, extension, or byte overwrites).
    fn mutate(&mut self, seed: &[u8]) -> Vec<u8> {
        let mut out = seed.to_vec();
        match self.next_usize(4) {
            0 if !out.is_empty() => {
                // Truncate
                let new_len = self.next_usize(out.len());
                out.truncate(new_len);
            }
            1 if !out.is_empty() => {
                // Flip 1..=4 bytes
                let flips = 1 + self.next_usize(4);
                for _ in 0..flips {
                    let idx = self.next_usize(out.len());
                    out[idx] ^= self.next_u8().max(1);
                }
            }
            2 => {
                // Append random garbage
                let extra = 1 + self.next_usize(64);
                let start = out.len();
                out.resize(start + extra, 0);
                self.fill_bytes(&mut out[start..]);
            }
            _ => {
                // Overwrite a random slice
                if !out.is_empty() {
                    let idx = self.next_usize(out.len());
                    out[idx] = self.next_u8();
                }
            }
        }
        out
    }

    fn next_lossy_string(&mut self, max_len: usize) -> String {
        let len = self.next_usize(max_len + 1);
        let mut buf = vec![0u8; len];
        self.fill_bytes(&mut buf);
        String::from_utf8_lossy(&buf).into_owned()
    }
}

const FUZZ_ITERS: usize = 2_500;
const SOAK_STREAMS: usize = 200;

// ===========================================================================
// 1. Deterministic Fuzz / Property Tests (Zero Panics)
// ===========================================================================

#[tokio::test]
async fn fuzz_anytls_frame_and_addr_parsers() {
    let mut rng = SplitMix64::new(0xA171_5001);

    // Valid seed frames & SOCKS addresses for mutation.
    let valid_frame = anytls::Frame::psh(42, Bytes::from_static(b"hello-anytls")).encode();
    let valid_addr = [0x01u8, 127, 0, 0, 1, 0x01, 0xbb]; // IPv4 127.0.0.1:443

    for i in 0..FUZZ_ITERS {
        let buf = if i % 3 == 0 {
            rng.mutate(&valid_frame)
        } else if i % 3 == 1 {
            rng.mutate(&valid_addr)
        } else {
            rng.next_fuzz_buf(i)
        };

        let _ = anytls::FrameCommand::from_u8(rng.next_u8());
        let _ = anytls::decode_socks_addr(&buf);
        let _ = anytls::parse_settings_map(&buf);

        let mut slice = buf.as_slice();
        let _ = anytls::Frame::read_from(&mut slice).await;

        if i % 5 == 0 {
            let s = rng.next_lossy_string(128);
            let _ = anytls::PaddingScheme::parse_str(&s);
        }
    }
}

#[test]
fn fuzz_tuic_command_and_address_parsers() {
    let mut rng = SplitMix64::new(0x701C_0002);

    let valid_addr = {
        let mut b = BytesMut::new();
        let addr = tuic::Address::Domain("example.com".into(), 443);
        addr.encode(&mut b).unwrap();
        b.to_vec()
    };
    let valid_cmd = tuic::Command::Heartbeat.encode().unwrap().to_vec();

    for i in 0..FUZZ_ITERS {
        let buf = if i % 4 == 0 {
            rng.mutate(&valid_addr)
        } else if i % 4 == 1 {
            rng.mutate(&valid_cmd)
        } else {
            rng.next_fuzz_buf(i)
        };

        let _ = tuic::Address::decode_slice(&buf);
        let _ = tuic::Command::decode_slice(&buf);
        let _ = tuic::Command::decode_bytes(Bytes::copy_from_slice(&buf));
    }
}

#[test]
fn fuzz_ech_server_client_hello_and_config_parsers() {
    let mut rng = SplitMix64::new(0xEC45_0003);

    for i in 0..FUZZ_ITERS {
        let buf = rng.next_fuzz_buf(i);
        let _ = ech_server::parse_ech_config_list(&buf);
        let _ = ech_server::parse_single_ech_config(&buf);
        let _ = ech_server::parse_ech_outer_extension(&buf);
        let _ = ech_server::EchServerConfig::from_binary_key_bundle(&buf);

        if i % 5 == 0 {
            let s = rng.next_lossy_string(160);
            let _ = ech_server::EchServerConfig::from_pem_or_base64(&s);
        }
    }
}

#[test]
fn fuzz_srs_binary_ruleset_parser() {
    let mut rng = SplitMix64::new(0x5250_0004);

    for i in 0..FUZZ_ITERS {
        let mut buf = rng.next_fuzz_buf(i);
        // Half the inputs carry the valid "SRS" magic header + version byte
        // so the fuzzer exercises deep binary decoding paths.
        if i % 2 == 0 && buf.len() >= 4 {
            buf[0..3].copy_from_slice(&srs::SRS_MAGIC);
            buf[3] = (i % 5) as u8;
        }
        let _ = srs::RuleSet::from_srs_bytes(&buf);

        if i % 5 == 0 {
            let s = rng.next_lossy_string(32);
            let _ = srs::parse_duration_str(&s);
        }
    }
}

#[tokio::test]
async fn fuzz_shadowtls_record_and_client_hello_parsers() {
    let mut rng = SplitMix64::new(0x5415_0005);

    let session_id = shadowtls::generate_session_id("fuzz-password").unwrap();
    let valid_ch_record =
        shadowtls::build_tls13_client_hello_record("example.com", &session_id).unwrap();

    for i in 0..FUZZ_ITERS {
        let buf = if i % 3 == 0 {
            rng.mutate(&valid_ch_record)
        } else {
            rng.next_fuzz_buf(i)
        };

        let _ = shadowtls::parse_client_hello(&buf);
        let _ = shadowtls::parse_server_hello(&buf);
        let _ = shadowtls::verify_session_id("fuzz-password", &buf);

        let mut slice = buf.as_slice();
        let _ = shadowtls::read_tls_record(&mut slice).await;
    }
}

#[test]
fn fuzz_naive_padding_codec_and_headers() {
    let mut rng = SplitMix64::new(0xAA1E_0006);
    let users = vec![naive::NaiveUser {
        username: "alice".into(),
        password: "secret".into(),
        email: "alice@example.com".into(),
    }];

    for i in 0..FUZZ_ITERS {
        let buf = rng.next_fuzz_buf(i);
        let mut codec = naive::NaivePaddingCodec::new(true);
        let mut src = BytesMut::from(buf.as_slice());
        let mut dst = BytesMut::new();
        let _ = codec.decode(&mut src, &mut dst);

        if i % 3 == 0 {
            let s = rng.next_lossy_string(128);
            let _ = naive::validate_padding_header(&s);
            let _ = naive::parse_padding_type_request(&s);
            let _ = naive::parse_padding_type_reply(&s);
            let _ = naive::verify_basic_auth(&s, &users);
        }
    }
}

#[test]
fn fuzz_mieru_target_and_metadata_parsers() {
    let mut rng = SplitMix64::new(0x1E20_0007);
    let key = [0x42u8; 32];
    let cipher = mieru::SegmentCipher::new(&key).unwrap();
    let valid_seg = cipher
        .seal_segment(
            &mieru::Segment::new(
                mieru::SegmentProtocol::OpenSessionRequest,
                1,
                0,
                Bytes::from_static(b"\x01\x7f\x00\x00\x01\x01\xbb"),
            ),
            8,
        )
        .unwrap();

    for i in 0..FUZZ_ITERS {
        let buf = if i % 3 == 0 {
            rng.mutate(&valid_seg)
        } else {
            rng.next_fuzz_buf(i)
        };

        let _ = mieru::decode_target(&buf);
        let _ = mieru::SegmentProtocol::from_u8(rng.next_u8());
        let _ = cipher.open_segment(&buf);

        let mut meta = [0u8; mieru::METADATA_PLAIN_LEN];
        rng.fill_bytes(&mut meta);
        let _ = mieru::SegmentMetadata::decode(&meta);
    }
}

#[tokio::test]
async fn fuzz_shadowquic_req_and_target_parsers() {
    let mut rng = SplitMix64::new(0x500C_0008);
    let valid_req = shadowquic::SQReq::KeepAlive.encode().unwrap().to_vec();

    for i in 0..FUZZ_ITERS {
        let buf = if i % 3 == 0 {
            rng.mutate(&valid_req)
        } else {
            rng.next_fuzz_buf(i)
        };

        let _ = shadowquic::decode_target_slice(&buf);
        let _ = shadowquic::SQReq::decode_slice(&buf);
        let _ = shadowquic::SQReq::decode_bytes(Bytes::copy_from_slice(&buf));

        let mut slice = buf.as_slice();
        let _ = shadowquic::SQAuth::read_from(&mut slice).await;
    }
}

#[test]
fn fuzz_tproxy_and_process_match_parsers() {
    let mut rng = SplitMix64::new(0x7920_0009);

    for i in 0..FUZZ_ITERS {
        let buf = rng.next_fuzz_buf(i);
        let _ = tproxy::parse_orig_dst_v4(&buf);
        let _ = tproxy::parse_orig_dst_v6(&buf);
        let _ = tproxy::parse_orig_dst_cmsg(rng.next_u8() as i32, rng.next_u8() as i32, &buf);

        let s = rng.next_lossy_string(160);
        let _ = process_match::parse_proc_net_line(&s, false);
        let _ = process_match::parse_proc_net_line(&s, true);
        if i % 4 == 0 {
            let _ = process_match::parse_packages_list(&s);
        }

        // Also fuzz api_clash auth header parsing & io_uring_copy env config parsing.
        if i % 10 == 0 {
            if let Ok(req) = http::Request::builder()
                .uri("/version")
                .header("authorization", s.as_str())
                .body(())
            {
                let _ = api_clash::is_authorized(&req, "secret-token");
            }
            let cfg = io_uring_copy::IoUringConfig::from_env_with(|_| Some(s.clone()));
            let _ = cfg.validate();
            let _ = cfg.sanitized();
        }
    }
}

// ===========================================================================
// 2. Multi-Connection Soak / Stress Tests (200+ Streams, Zero Deadlocks)
// ===========================================================================

#[tokio::test]
async fn soak_anytls_multiplexed_streams() {
    let (client_io, server_io) = tokio::io::duplex(256 * 1024);
    let scheme = Arc::new(anytls::PaddingScheme::default_scheme());

    let client_sess = Arc::new(anytls::AnyTlsSession::new_client(client_io, scheme.clone()));
    let server_sess = Arc::new(anytls::AnyTlsSession::new_server(server_io, scheme));
    let mut accept_rx = server_sess.take_accept_rx().expect("server accept rx");

    // Server echo loop: accepts all multiplexed streams and echoes payloads back.
    let server_task = tokio::spawn(async move {
        let mut accepted = 0usize;
        while let Some((_target, mut stream)) = accept_rx.recv().await {
            accepted += 1;
            tokio::spawn(async move {
                let mut buf = vec![0u8; 4096];
                loop {
                    match stream.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if stream.write_all(&buf[..n]).await.is_err() {
                                break;
                            }
                        }
                    }
                }
                let _ = stream.shutdown().await;
            });
        }
        accepted
    });

    let target = anytls::decode_socks_addr(&[0x01, 127, 0, 0, 1, 0x00, 0x50])
        .unwrap()
        .0;

    // Run 200 multiplexed streams with bounded concurrency (16 in-flight at once).
    let sem = Arc::new(Semaphore::new(16));
    let mut handles = Vec::with_capacity(SOAK_STREAMS);
    for idx in 0..SOAK_STREAMS {
        let sess = client_sess.clone();
        let target = target.clone();
        let sem = sem.clone();
        handles.push(tokio::spawn(async move {
            let _permit = sem.acquire().await.unwrap();
            let mut stream = sess.open_stream(&target).await.expect("open_stream");
            let payload = format!(
                "anytls-soak-stream-{idx:04}-{}",
                "X".repeat((idx % 256) + 1)
            );
            stream.write_all(payload.as_bytes()).await.unwrap();
            stream.shutdown().await.unwrap();

            let mut echoed = Vec::new();
            stream.read_to_end(&mut echoed).await.unwrap();
            assert_eq!(echoed, payload.as_bytes(), "mismatch on stream {idx}");
        }));
    }

    tokio::time::timeout(Duration::from_secs(30), async {
        for h in handles {
            h.await.expect("client stream task panicked");
        }
    })
    .await
    .expect("soak_anytls_multiplexed_streams timed out");

    drop(client_sess);
    drop(server_sess);
    let accepted = tokio::time::timeout(Duration::from_secs(5), server_task)
        .await
        .expect("server teardown timed out")
        .expect("server task panicked");
    assert_eq!(accepted, SOAK_STREAMS);
}

#[tokio::test]
async fn soak_mieru_multiplexed_streams() {
    let (client_io, server_io) = tokio::io::duplex(256 * 1024);

    let inbound = mieru::MieruInbound::new(mieru::MieruInboundConfig {
        users: vec![mieru::MieruUser {
            name: "soak-user".into(),
            password: "soak-password".into(),
        }],
        ..Default::default()
    });
    let outbound = mieru::MieruOutbound::new(mieru::MieruOutboundConfig {
        server: "127.0.0.1".into(),
        port: 443,
        username: "soak-user".into(),
        password: "soak-password".into(),
        transport: mieru::MieruTransport::Tcp,
        multiplexing: mieru::MieruMultiplexingLevel::High,
        mtu: mieru::DEFAULT_MTU,
    });

    let (client_res, server_res) =
        tokio::join!(outbound.connect_over(client_io), inbound.accept(server_io),);
    let client_sess = Arc::new(client_res.expect("mieru client connect"));
    let (_user, server_sess) = server_res.expect("mieru server accept");

    let server_task = tokio::spawn(async move {
        let mut accepted = 0usize;
        while let Some((_target, mut stream)) = server_sess.accept_stream().await {
            accepted += 1;
            tokio::spawn(async move {
                let mut buf = vec![0u8; 4096];
                loop {
                    match stream.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if stream.write_all(&buf[..n]).await.is_err() {
                                break;
                            }
                        }
                    }
                }
                let _ = stream.shutdown().await;
            });
        }
        accepted
    });

    let target = mieru::decode_target(&[0x01, 127, 0, 0, 1, 0x01, 0xbb]).unwrap();
    let sem = Arc::new(Semaphore::new(16));
    let mut handles = Vec::with_capacity(SOAK_STREAMS);
    for idx in 0..SOAK_STREAMS {
        let sess = client_sess.clone();
        let target = target.clone();
        let sem = sem.clone();
        handles.push(tokio::spawn(async move {
            let _permit = sem.acquire().await.unwrap();
            let mut stream = sess.open_stream(&target).await.expect("mieru open_stream");
            let payload = format!("mieru-soak-{idx:04}-{}", "M".repeat((idx % 200) + 1));
            stream.write_all(payload.as_bytes()).await.unwrap();
            stream.shutdown().await.unwrap();

            let mut echoed = Vec::new();
            stream.read_to_end(&mut echoed).await.unwrap();
            assert_eq!(echoed, payload.as_bytes(), "mieru mismatch on stream {idx}");
        }));
    }

    tokio::time::timeout(Duration::from_secs(30), async {
        for h in handles {
            h.await.expect("mieru client task panicked");
        }
    })
    .await
    .expect("soak_mieru_multiplexed_streams timed out");

    drop(client_sess);
    let accepted = tokio::time::timeout(Duration::from_secs(5), server_task)
        .await
        .expect("mieru server teardown timed out")
        .expect("mieru server task panicked");
    assert_eq!(accepted, SOAK_STREAMS);
}

#[tokio::test]
async fn soak_naive_padded_streams() {
    let sem = Arc::new(Semaphore::new(32));
    let mut handles = Vec::with_capacity(SOAK_STREAMS);

    for idx in 0..SOAK_STREAMS {
        let sem = sem.clone();
        handles.push(tokio::spawn(async move {
            let _permit = sem.acquire().await.unwrap();
            let (a, b) = tokio::io::duplex(32 * 1024);
            let mut client = naive::NaivePaddedStream::new(a, true);
            let mut server = naive::NaivePaddedStream::new(b, true);

            let server_task = tokio::spawn(async move {
                let mut buf = vec![0u8; 4096];
                loop {
                    match server.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            server.write_all(&buf[..n]).await.unwrap();
                            server.flush().await.unwrap();
                        }
                    }
                }
                let _ = server.shutdown().await;
            });

            // Send 10 frames per stream (> MAX_PADDED_FRAMES=8) to exercise both
            // padded and unpadded passthrough phases.
            let mut expected = Vec::new();
            for frame_i in 0..10 {
                let chunk = format!(
                    "naive-{idx:04}-f{frame_i}-{}",
                    "N".repeat((idx + frame_i) % 64 + 1)
                );
                client.write_all(chunk.as_bytes()).await.unwrap();
                client.flush().await.unwrap();
                expected.extend_from_slice(chunk.as_bytes());
            }
            client.shutdown().await.unwrap();

            let mut echoed = Vec::new();
            client.read_to_end(&mut echoed).await.unwrap();
            assert_eq!(echoed, expected, "naive mismatch on stream {idx}");

            server_task.await.expect("naive server task panicked");
        }));
    }

    tokio::time::timeout(Duration::from_secs(30), async {
        for h in handles {
            h.await.expect("naive soak task panicked");
        }
    })
    .await
    .expect("soak_naive_padded_streams timed out");
}

#[tokio::test]
async fn soak_shadowtls_streams() {
    let sem = Arc::new(Semaphore::new(32));
    let mut handles = Vec::with_capacity(SOAK_STREAMS);

    for idx in 0..SOAK_STREAMS {
        let sem = sem.clone();
        handles.push(tokio::spawn(async move {
            let _permit = sem.acquire().await.unwrap();
            let (a, b) = tokio::io::duplex(64 * 1024);

            let password = "shadowtls-soak-password";
            let mut server_random = [0u8; shadowtls::SERVER_RANDOM_LEN];
            server_random[..8].copy_from_slice(&(idx as u64).to_le_bytes());

            let client_write_hmac = shadowtls::ShadowTlsHmac::new(password, &server_random);
            let client_read_hmac = shadowtls::ShadowTlsHmac::new(password, &server_random);
            let server_read_hmac = shadowtls::ShadowTlsHmac::new(password, &server_random);
            let server_write_hmac = shadowtls::ShadowTlsHmac::new(password, &server_random);

            let mut client =
                shadowtls::ShadowTlsStream::new(a, client_read_hmac, client_write_hmac, Vec::new());
            let mut server =
                shadowtls::ShadowTlsStream::new(b, server_read_hmac, server_write_hmac, Vec::new());

            let server_task = tokio::spawn(async move {
                let mut buf = vec![0u8; 4096];
                loop {
                    match server.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            server.write_all(&buf[..n]).await.unwrap();
                            server.flush().await.unwrap();
                        }
                    }
                }
                let _ = server.shutdown().await;
            });

            let mut expected = Vec::new();
            for chunk_i in 0..4 {
                let chunk = format!(
                    "shadowtls-{idx:04}-c{chunk_i}-{}",
                    "S".repeat(((idx * 17 + chunk_i * 31) % 512) + 1)
                );
                client.write_all(chunk.as_bytes()).await.unwrap();
                client.flush().await.unwrap();
                expected.extend_from_slice(chunk.as_bytes());
            }
            client.shutdown().await.unwrap();

            let mut echoed = Vec::new();
            client.read_to_end(&mut echoed).await.unwrap();
            assert_eq!(echoed, expected, "shadowtls mismatch on stream {idx}");

            server_task.await.expect("shadowtls server task panicked");
        }));
    }

    tokio::time::timeout(Duration::from_secs(30), async {
        for h in handles {
            h.await.expect("shadowtls soak task panicked");
        }
    })
    .await
    .expect("soak_shadowtls_streams timed out");
}
