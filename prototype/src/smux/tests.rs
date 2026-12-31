use super::wire::*;
use super::*;
use crate::egress::put_socks_target;
use crate::mux::tests::test_mux_context;
use tokio::io::AsyncReadExt;

#[tokio::test]
async fn padding_can_split_headers_and_end_mid_frame() -> Result<()> {
    let mut raw = encode(OPEN, 3, &[]);
    raw.extend(encode(DATA, 3, b"payload"));
    let mut encoded = vec![];
    for &byte in &raw[..16] {
        encoded.extend(padded(&[byte])?);
    }
    encoded.extend(&raw[16..]);
    let mut frames = Frames::new(&encoded[..], true);
    assert_eq!(frames.next().await?, (OPEN, 3, vec![]));
    assert_eq!(frames.next().await?, (DATA, 3, b"payload".to_vec()));
    assert!(!preface(&mut &[1, 0, 0][..]).await?);
    for header in [[2, 0, 0], [0, 2, 0], [1, 0, 2]] {
        assert!(preface(&mut &header[..]).await.is_err());
    }
    for invalid in [
        encode(4, 3, &[]),
        encode(OPEN, 3, b"x"),
        encode(DATA, 0, &[]),
        encode(3, 3, &[]),
    ] {
        assert!(Frames::new(&invalid[..], false).next().await.is_err());
    }
    Ok(())
}

#[tokio::test]
async fn udp_address_and_datagram_boundaries() -> Result<()> {
    let mut bytes = vec![];
    let v4 = Target::socket("127.0.0.1:1234".parse()?);
    let v6 = Target::socket("[::1]:4321".parse()?);
    bytes.extend(datagram(Some(&v4), b"one")?);
    bytes.extend(datagram(Some(&v6), b"two")?);
    bytes.extend(datagram(None, b"three")?);
    let mut input = &bytes[..];
    for (t, p, fixed) in [
        (&v4, "one", None),
        (&v6, "two", None),
        (&v4, "three", Some(&v4)),
    ] {
        let got = packet(&mut input, fixed).await?;
        assert_eq!(&got.target, t);
        assert_eq!(got.data, p.as_bytes());
    }
    assert!(input.is_empty());
    Ok(())
}

#[tokio::test]
async fn fin_drains_upload_and_bad_sibling_is_isolated() -> Result<()> {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let (mut client, server) = tokio::io::duplex(8192);
    let (r, w) = tokio::io::split(server);
    let server = tokio::spawn(relay(r, w, test_mux_context(addr), None));
    let mut req = vec![0, 0];
    put_socks_target(&mut req, &Target::socket(addr))?;
    req.extend(b"accepted");
    client
        .write_all(
            &[
                vec![0, 0],
                encode(OPEN, 3, &[]),
                encode(DATA, 3, &[0, 2]),
                encode(OPEN, 5, &[]),
                encode(DATA, 5, &req),
                encode(FIN, 5, &[]),
                encode(DATA, 5, b"late"),
            ]
            .concat(),
        )
        .await?;
    timeout(Duration::from_secs(3), async {
        let (mut remote, _) = listener.accept().await?;
        let mut bytes = vec![];
        remote.read_to_end(&mut bytes).await?;
        assert_eq!(bytes, b"accepted");
        let mut frames = Frames::new(&mut client, false);
        loop {
            let (cmd, id, data) = frames.next().await?;
            if id == 3 {
                assert_eq!(cmd, DATA);
                assert_eq!(data[0], 1);
                break;
            }
        }
        Ok::<_, anyhow::Error>(())
    })
    .await??;
    drop(client);
    assert!(timeout(Duration::from_secs(2), server).await??.is_err());
    Ok(())
}

#[tokio::test]
async fn authenticated_carrier_shares_user_limit_and_kick_closes_children() -> Result<()> {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let ctx = test_mux_context(addr);
    let account = ctx.user.clone().with_id(ctx.id);
    ctx.inbound
        .users
        .write()
        .unwrap()
        .insert(crate::state::user_key(ctx.id), account.clone());
    let limit = ctx.traffic.user_limiter.clone();
    limit.set_max_per_user(2);

    let mut startup = vec![0];
    startup.extend(ctx.id.as_bytes());
    startup.extend([0, 1]);
    crate::vless::put_target(&mut startup, &carrier_target());
    startup.extend(hello(false)?);
    let (mut client, server) = tokio::io::duplex(8192);
    let session = tokio::spawn(async move {
        crate::vless_session(
            server,
            ctx.peer,
            ctx.listener,
            &ctx.inbound,
            &ctx.backend,
            ctx.traffic,
            None,
        )
        .await
    });
    timeout(Duration::from_secs(3), async {
        client.write_all(&startup).await?;
        assert_eq!(client.read_u16().await?, 0);
        let mut req = vec![0, 0];
        put_socks_target(&mut req, &Target::socket(addr))?;
        req.extend(b"data");
        let (r, mut w) = tokio::io::split(client);
        let mut frames = Frames::new(r, false);
        let mut peers = Vec::new();
        for id in [3, 5, 7] {
            w.write_all(&[encode(OPEN, id, &[]), encode(DATA, id, &req)].concat())
                .await?;
            let (cmd, sid, status) = frames.next().await?;
            assert_eq!((cmd, sid), (DATA, id));
            if id == 7 {
                assert_eq!(status[0], 1);
                break;
            }
            assert_eq!(status, [0]);
            let (mut peer, _) = listener.accept().await?;
            let mut buf = [0; 4];
            peer.read_exact(&mut buf).await?;
            assert_eq!(&buf, b"data");
            peers.push(peer);
        }
        assert_eq!(limit.active_for(&account.email), 2);
        account.kick();
        session.await??;
        assert_eq!(limit.active_for(&account.email), 0);
        for mut peer in peers {
            assert_eq!(peer.read(&mut [0]).await?, 0);
        }
        Ok::<_, anyhow::Error>(())
    })
    .await??;
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn carrier_and_stream_handshakes_expire() -> Result<()> {
    for preface in [false, true] {
        let (mut client, server) = tokio::io::duplex(512);
        let (r, w) = tokio::io::split(server);
        let task = tokio::spawn(relay(r, w, test_mux_context("127.0.0.1:1".parse()?), None));
        if preface {
            client
                .write_all(&[vec![0, 0], encode(OPEN, 3, &[])].concat())
                .await?;
            assert_eq!(
                Frames::new(&mut client, false).next().await?,
                (FIN, 3, vec![])
            );
            drop(client);
        }
        assert!(task.await?.is_err());
    }
    Ok(())
}

#[test]
fn proxy_protocol_requires_an_unshared_vless_connection() -> Result<()> {
    use crate::egress::Egress;
    use serde_json::json;

    let mut outbound = json!({
        "protocol": "vless",
        "settings": {"address":"127.0.0.1", "port":443, "id":Uuid::new_v4().to_string(), "encryption":"none"},
        "streamSettings": {"network":"raw", "finalmask":{"tcp":[
            {"type":"proxy-protocol", "settings":{"version":1}}
        ]}}
    });
    Egress::compile(serde_json::from_value(outbound.clone())?)?;
    outbound["smux"] = json!({"enabled":false});
    Egress::compile(serde_json::from_value(outbound.clone())?)?;
    outbound["smux"]["enabled"] = json!(true);
    let error = Egress::compile(serde_json::from_value(outbound)?)
        .err()
        .expect("shared carrier must reject PROXY");
    assert!(
        error
            .to_string()
            .contains("smux conflicts with finalmask proxy-protocol")
    );
    Ok(())
}

#[test]
fn config_rejects_unsupported_options_and_conflicts() -> Result<()> {
    use crate::egress::Egress;
    use serde_json::json;
    let compile = |smux, mux, protocol| -> Result<_> {
        Egress::compile(serde_json::from_value(json!({
            "protocol":protocol, "settings":{"address":"127.0.0.1","port":1,
            "id":Uuid::new_v4().to_string(),"encryption":"none"},
            "smux":smux, "mux":{"enabled":mux}
        }))?)
    };
    let enabled = json!({"enabled":true, "protocol":"smux","maxConnections":1,"padding":true});
    assert!(
        matches!(compile(enabled.clone(), false, "vless")?, Egress::Vless(v) if v.smux.is_some())
    );
    assert!(compile(enabled.clone(), true, "vless").is_err());
    assert!(compile(enabled, false, "freedom").is_err());
    for bad in [
        json!({"enabled":true, "protocol":"h2mux"}),
        json!({"enabled":true, "logicalHalfClose":"auto"}),
        json!({"enabled":true, "brutal-opts":{"enabled":true}}),
        json!({"enabled":true, "minStreams":1, "maxStreams":2}),
        json!({"enabled":true, "maxConnections":1, "maxStreams":2}),
        json!({"enabled":true, "maxConnections":9}),
        json!({"enabled":true, "maxStreams":65}),
        json!({"enabled":true, "minStreams":-1}),
        json!({"enabled":true, "onlyTCP":true}),
    ] {
        assert!(compile(bad.clone(), false, "vless").is_err(), "{bad}");
    }
    Ok(())
}

#[tokio::test]
async fn pool_isolates_rejection_delivers_before_eof_and_resets() -> Result<()> {
    let settings: Settings = serde_json::from_str(r#"{"enabled":true,"maxConnections":1}"#)?;
    let client = settings.compile()?.unwrap();
    let target = Target::socket("127.0.0.1:123".parse()?);
    let (a, mut b) = tokio::io::duplex(8192);
    let mut rejected = client
        .open(&target, false, async {
            Ok(Box::new(a) as Box<dyn crate::backend::Tunnel>)
        })
        .await?;
    let mut accepted = client
        .open(&target, false, async { panic!("unexpected redial") })
        .await?;
    let mut waiting = client
        .open(&target, false, async { panic!("unexpected redial") })
        .await?;
    accepted.write_all(b"before status").await?;
    timeout(Duration::from_secs(2), async {
        assert!(!preface(&mut b).await?);
        let mut frames = Frames::new(&mut b, false);
        for id in [3, 5, 7] {
            assert_eq!(frames.next().await?, (OPEN, id, vec![]));
            let (cmd, sid, bytes) = frames.next().await?;
            assert_eq!((cmd, sid), (DATA, id));
            assert_eq!(request(&mut bytes.as_slice()).await?, (0, target.clone()));
        }
        assert_eq!(frames.next().await?, (DATA, 5, b"before status".to_vec()));
        b.write_all(
            &[
                encode(DATA, 3, b"\x01\x03bad"),
                encode(DATA, 5, b"\0ok"),
                encode(FIN, 5, &[]),
            ]
            .concat(),
        )
        .await?;
        assert!(rejected.read_u8().await.is_err());
        let mut data = vec![];
        accepted.read_to_end(&mut data).await?;
        assert_eq!(data, b"ok");
        assert!(accepted.write_all(b"late").await.is_err());
        client.reset_connections();
        assert!(waiting.read_u8().await.is_err());
        assert!(waiting.write_all(b"late").await.is_err());
        Ok::<_, anyhow::Error>(())
    })
    .await??;
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn ready_carrier_yields_to_reader_across_multiple_windows() -> Result<()> {
    // All frames are ready before the session starts: no socket wakeup
    // accidentally gives the consumer a chance to release its credits.
    let (a, mut b) = tokio::io::duplex(3 * 1024 * 1024);
    let (session, queue) = Session::new();
    let mut bulk = session.open(3, &[0, 0])?;
    let mut other = session.open(5, &[0, 0])?;
    b.write_all(&encode(DATA, 3, &[0])).await?;
    for n in 0..128 {
        b.write_all(&encode(DATA, 3, &[n; 16384])).await?;
        if n == 64 {
            b.write_all(&encode(DATA, 5, b"\0ok")).await?;
        }
    }
    b.write_all(&encode(FIN, 3, &[])).await?;
    let (r, w) = tokio::io::split(a);
    let task = tokio::spawn(async move { session.run(r, w, queue, false, None, None).await });
    let mut buf = vec![0; 16384];
    for n in 0..128 {
        bulk.read_exact(&mut buf).await?;
        assert!(buf.iter().all(|&b| b == n));
    }
    assert_eq!(bulk.read(&mut buf).await?, 0);
    other.read_exact(&mut buf[..2]).await?;
    assert_eq!(&buf[..2], b"ok");
    drop(b);
    assert!(task.await?.is_err());
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn brief_reader_pause_does_not_truncate_a_full_window() -> Result<()> {
    let (a, mut b) = tokio::io::duplex(512 * 1024);
    let (session, queue) = Session::new();
    let mut stream = session.open(3, &[0, 0])?;
    b.write_all(&encode(DATA, 3, &[0])).await?;
    // One frame beyond the 256 KiB window is ready before the reader runs.
    for i in 0..17 {
        b.write_all(&encode(DATA, 3, &[i; 16384])).await?;
    }
    let (r, w) = tokio::io::split(a);
    let task = tokio::spawn(async move { session.run(r, w, queue, false, None, None).await });
    tokio::time::sleep(Duration::from_millis(50)).await;
    let mut buf = vec![0; 16384];
    for i in 0..17 {
        timeout(Duration::from_secs(1), stream.read_exact(&mut buf)).await??;
        assert!(buf.iter().all(|&b| b == i));
    }
    drop(b);
    assert!(task.await?.is_err());
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn overloaded_stream_does_not_block_its_neighbor() -> Result<()> {
    let (a, mut b) = tokio::io::duplex(8192);
    let (session, queue) = Session::new();
    let mut slow = session.open(3, &[0, 0])?;
    let mut other = session.open(5, &[0, 0])?;
    let (r, w) = tokio::io::split(a);
    let task = tokio::spawn(async move { session.run(r, w, queue, false, None, None).await });
    for _ in 0..130 {
        b.write_all(&encode(DATA, 3, b"\0")).await?;
    }
    b.write_all(&encode(DATA, 5, b"\0alive")).await?;
    let mut data = [0; 5];
    timeout(Duration::from_millis(200), other.read_exact(&mut data)).await??;
    assert_eq!(&data, b"alive");
    assert!(slow.write_all(b"overflow").await.is_err());
    drop(b);
    assert!(task.await?.is_err());
    Ok(())
}

// Standalone stdin target for a byte mutator. No production hooks or extra workspace.
#[tokio::test]
#[ignore = "bounded fuzz input on stdin"]
async fn fuzz_wire() {
    use std::io::Read;
    let mut data = Vec::new();
    std::io::stdin()
        .take(262144)
        .read_to_end(&mut data)
        .unwrap();
    let mut input = data.as_slice();
    if let Ok(pad) = preface(&mut input).await {
        let mut frames = Frames::new(input, pad);
        while let Ok((cmd, _, payload)) = frames.next().await {
            if cmd == DATA {
                let _ = request(&mut payload.as_slice()).await;
            }
        }
    }
    let _ = Frames::new(data.as_slice(), false).next().await;
    let _ = request(&mut data.as_slice()).await;
    let _ = packet(&mut data.as_slice(), None).await;
}
