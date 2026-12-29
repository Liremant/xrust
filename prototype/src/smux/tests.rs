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
        while let Ok((DATA, _, payload)) = frames.next().await {
            let _ = request(&mut payload.as_slice()).await;
        }
    }
    let _ = Frames::new(data.as_slice(), false).next().await;
    let _ = request(&mut data.as_slice()).await;
    let _ = packet(&mut data.as_slice(), None).await;
}
