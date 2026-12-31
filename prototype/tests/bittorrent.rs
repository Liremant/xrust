//! Exercise the native classifier and rule actions together, not a blackhole outbound.
use std::net::Ipv4Addr;
use std::process::Stdio;
use std::time::Duration;

use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::process::Command;
use tokio::time::{sleep, timeout};
use uuid::Uuid;

const LOCAL: Ipv4Addr = Ipv4Addr::LOCALHOST;

async fn vless(port: u16, user: Uuid, command: u8, target: u16) -> TcpStream {
    let mut stream = TcpStream::connect((LOCAL, port)).await.unwrap();
    let mut request = vec![0];
    request.extend(user.as_bytes());
    request.extend([0, command]);
    request.extend(target.to_be_bytes());
    request.push(1);
    request.extend(LOCAL.octets());
    stream.write_all(&request).await.unwrap();
    assert_eq!(stream.read_u16().await.unwrap(), 0);
    stream
}

#[tokio::test]
async fn native_bittorrent_rule() {
    timeout(Duration::from_secs(15), run()).await.unwrap();
}

async fn run() {
    let origin = TcpListener::bind((LOCAL, 0)).await.unwrap();
    let tcp = origin.local_addr().unwrap().port();
    let socket = UdpSocket::bind((LOCAL, 0)).await.unwrap();
    let udp = socket.local_addr().unwrap().port();
    let port = TcpListener::bind((LOCAL, 0))
        .await
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let user = Uuid::new_v4();
    let other = Uuid::new_v4();
    let config = json!({
        "inbounds": [{"listen": "127.0.0.1", "port": port, "protocol": "vless",
            "sniffing": {"enabled": true}, "settings": {"decryption": "none", "clients": [
                {"id": user.to_string(), "email": "first@test.invalid"},
                {"id": other.to_string(), "email": "other@test.invalid"}]}}],
        "outbounds": [{"tag": "direct", "protocol": "freedom", "settings": {"finalRules": [
            {"action": "allow", "ip": ["127.0.0.1/32"], "port": format!("{tcp},{udp}")},
            {"action": "block"}]}}],
        "routing": {"rules": [
            {"type": "field", "network": "udp", "protocol": ["bittorrent"],
             "outboundTag": "direct", "action": ["blockTraffic"]},
            {"type": "field", "network": "tcp", "protocol": ["bittorrent"],
             "outboundTag": "direct", "action": ["blockTraffic", "banUser"], "userBanDuration": "1s"}]}
    });
    let mut core = Command::new(env!("CARGO_BIN_EXE_xrust"))
        .args(["run", "-c", "stdin:"])
        .stdin(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    core.stdin
        .take()
        .unwrap()
        .write_all(config.to_string().as_bytes())
        .await
        .unwrap();
    while TcpStream::connect((LOCAL, port)).await.is_err() {
        assert!(
            core.try_wait().unwrap().is_none(),
            "core exited during startup"
        );
        sleep(Duration::from_millis(20)).await;
    }

    // A refused datagram must neither reach the socket nor poison the next route.
    let mut data = vec![0u8; 20];
    data[0] = 1;
    data.extend_from_slice(b"\x13BitTorrent protocol");
    let dns = b"\x41\x00\x01\x00\x00\x01\0\0\0\0\0\0\x02io\0\0\x01\0\x01";
    let mut relay = vless(port, user, 2, udp).await;
    for packet in [data.as_slice(), b"BT-SEARCH * HTTP/1.1\r\n", dns] {
        relay.write_u16(packet.len() as u16).await.unwrap();
        relay.write_all(packet).await.unwrap();
    }
    let mut buffer = [0; 128];
    let (n, peer) = socket.recv_from(&mut buffer).await.unwrap();
    assert_eq!(&buffer[..n], dns);
    socket.send_to(dns, peer).await.unwrap();
    assert_eq!(relay.read_u16().await.unwrap(), dns.len() as u16);
    relay.read_exact(&mut buffer[..n]).await.unwrap();
    assert_eq!(&buffer[..n], dns);

    let normal = b"GET /status?info_hash=help&peer_id=tablet HTTP/1.1\r\nHost: local.test\r\n\r\n";
    let mut live = vless(port, user, 1, tcp).await;
    live.write_all(normal).await.unwrap();
    let (mut accepted, _) = origin.accept().await.unwrap();
    accepted
        .read_exact(&mut buffer[..normal.len()])
        .await
        .unwrap();
    assert_eq!(&buffer[..normal.len()], normal);
    let mut blocked = vless(port, user, 1, tcp).await;
    blocked
        .write_all(b"GET /ann?info%5Fhash=%000123456789012345678&peer_id=-UT2210-012345678901 HTTP/1.1\r\nHost: local.test\r\n\r\n")
        .await
        .unwrap();
    assert_eq!(
        accepted.read(&mut buffer).await.unwrap(),
        0,
        "existing stream not revoked"
    );
    assert_eq!(blocked.read(&mut buffer).await.unwrap(), 0);
    let mut retry = vless(port, user, 1, tcp).await;
    retry.write_all(b"retry").await.unwrap();
    assert_eq!(
        retry.read(&mut buffer).await.unwrap(),
        0,
        "ban not enforced"
    );

    // An innocent peer at the same IP still connects. A leaked tracker
    // request would be waiting ahead of this connection in the accept queue.
    for id in [other, user] {
        if id == user {
            sleep(Duration::from_millis(1100)).await;
        }
        let mut client = vless(port, id, 1, tcp).await;
        client.write_all(b"ok").await.unwrap();
        let (mut target, _) = origin.accept().await.unwrap();
        assert_eq!(target.read_u16().await.unwrap(), u16::from_be_bytes(*b"ok"));
    }
    core.kill().await.unwrap();
}
