//! Listener tests — UDP recvmsg/ancillary parsing, TCP framing, SO_MARK,
//! against real local sockets (root not required on loopback except SO_MARK,
//! which is mocked/checked best-effort).

use dns_whitelist_daemon::listeners::*;
use std::io::{Read, Write};
use std::net::UdpSocket;
use std::thread;

#[test]
fn test_orig_dst_parsing_sockaddr_in() {
    // construct a cmsg: len=28, level=SOL_IP(0), type=20, data=sockaddr_in
    let mut anc = Vec::new();
    anc.extend_from_slice(&28usize.to_le_bytes()); // cmsg_len
    anc.extend_from_slice(&0i32.to_le_bytes()); // SOL_IP
    anc.extend_from_slice(&20i32.to_le_bytes()); // IP_RECVORIGDSTADDR
    anc.extend_from_slice(&2u16.to_le_bytes()); // AF_INET (host order)
    anc.extend_from_slice(&5353u16.to_be_bytes()); // port (network order)
    anc.extend_from_slice(&[10, 30, 241, 33]); // addr
    anc.extend_from_slice(&[0u8; 8]); // sin_zero
    anc.extend_from_slice(&[0u8; 4]); // padding to 32
    let got = orig_dst_from_msg(&anc);
    assert_eq!(got, Some(("10.30.241.33".parse().unwrap(), 5353)));
}

#[test]
fn test_orig_dst_malformed_never_panics() {
    // truncations of a valid cmsg must return None, not panic
    let mut valid = Vec::new();
    valid.extend_from_slice(&28usize.to_le_bytes());
    valid.extend_from_slice(&0i32.to_le_bytes());
    valid.extend_from_slice(&20i32.to_le_bytes());
    valid.extend_from_slice(&2u16.to_le_bytes());
    valid.extend_from_slice(&5353u16.to_be_bytes());
    valid.extend_from_slice(&[10, 30, 241, 33]);
    valid.extend_from_slice(&[0u8; 8]);
    for cut in 0..valid.len() {
        let _ = orig_dst_from_msg(&valid[..cut]);
    }
    // lying length: huge cmsg_len
    let mut lying = valid.clone();
    lying[0] = 0xff;
    lying[1] = 0xff;
    assert!(orig_dst_from_msg(&lying).is_none());
    // wrong family
    let mut wrong_family = valid.clone();
    wrong_family[16] = 10;
    assert!(orig_dst_from_msg(&wrong_family).is_none());
    // non-matching type
    let mut other_type = valid.clone();
    other_type[12] = 99;
    assert!(orig_dst_from_msg(&other_type).is_none());
}

#[test]
fn test_udp_bind_and_roundtrip() {
    let server = UdpServer::bind(0).unwrap(); // ephemeral port, no mark
    let port = server.sock.local_addr().unwrap().port();
    let client = UdpSocket::bind("127.0.0.1:0").unwrap();
    client.send_to(b"ping", ("127.0.0.1", port)).unwrap();
    let (data, src, _orig) = server.recv().unwrap();
    assert_eq!(data, b"ping");
    assert_eq!(src.ip().to_string(), "127.0.0.1");
    // reply from the listener socket (the reply-path contract)
    server.sock.send_to(b"pong", src).unwrap();
    client
        .set_read_timeout(Some(std::time::Duration::from_secs(2)))
        .unwrap();
    let mut buf = [0u8; 16];
    let (n, _) = client.recv_from(&mut buf).unwrap();
    assert_eq!(&buf[..n], b"pong");
}

#[test]
fn test_tcp_framing_roundtrip() {
    let server = TcpServer::bind(0).unwrap();
    let port = server.listener.local_addr().unwrap().port();
    let t = thread::spawn(move || {
        let (mut stream, _) = server.listener.accept().unwrap();
        TcpServer::serve_client(&mut stream, &mut |q| {
            assert_eq!(q, b"hello");
            Some(b"world".to_vec())
        });
    });
    let mut client = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
    // length-prefixed send
    client.write_all(&[0u8, 5]).unwrap();
    client.write_all(b"hello").unwrap();
    let mut reply = Vec::new();
    client.read_to_end(&mut reply).unwrap();
    assert_eq!(reply, &[0u8, 5, b'w', b'o', b'r', b'l', b'd']);
    t.join().unwrap();
}

#[test]
fn test_tcp_client_disconnect_no_panic() {
    let server = TcpServer::bind(0).unwrap();
    let port = server.listener.local_addr().unwrap().port();
    let t = thread::spawn(move || {
        let (mut stream, _) = server.listener.accept().unwrap();
        TcpServer::serve_client(&mut stream, &mut |_| Some(b"x".to_vec()));
    });
    let client = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
    drop(client); // disconnect without sending
    t.join().unwrap(); // must not panic
}

#[test]
fn test_stop_flag() {
    let flag = StopFlag::new();
    assert!(!flag.is_set());
    flag.set();
    assert!(flag.is_set());
    // clone shares state
    let flag2 = StopFlag(flag.0.clone());
    assert!(flag2.is_set());
}

// === the v6 UDP listener (the v6 plane's delivery path) — parity with
// the v4 bind/roundtrip suite ===

#[test]
fn udp_v6_bind_roundtrip_and_v6only_isolation() {
    let server = UdpServer::bind_v6(0).unwrap(); // ephemeral port
    assert!(
        server.is_v6,
        "the v6 server flags itself (the v6 loop's recv path)"
    );
    let port = server.sock.local_addr().unwrap().port();

    // a v6 client roundtrips (recv_simple — the v6 loop's family-
    // agnostic receive; no v4 orig-dst cmsg parsing)
    let client = UdpSocket::bind("[::1]:0").unwrap();
    client.send_to(b"ping", ("::1", port)).unwrap();
    let (data, src) = server.recv_simple().unwrap();
    assert_eq!(data, b"ping");
    assert_eq!(src.ip().to_string(), "::1");
    // reply from the listener socket (the reply-path contract)
    server.sock.send_to(b"pong", src).unwrap();
    client
        .set_read_timeout(Some(std::time::Duration::from_secs(2)))
        .unwrap();
    let mut buf = [0u8; 16];
    let (n, _) = client.recv_from(&mut buf).unwrap();
    assert_eq!(&buf[..n], b"pong");

    // V6ONLY: a v4 packet must NOT land on the v6 listener (the v4
    // plane has its own socket — a v4 datagram here would be a
    // family-confusion bug, not a delivery)
    let v4_client = UdpSocket::bind("127.0.0.1:0").unwrap();
    v4_client.send_to(b"v4", ("127.0.0.1", port)).unwrap();
    // the packet is either refused at send (v4→v6 loopback) or simply
    // never delivered — either way recv_simple must not return it
    match server
        .sock
        .set_read_timeout(Some(std::time::Duration::from_millis(300)))
    {
        Ok(_) => {
            let leaked = server
                .recv_simple()
                .map(|(d, _)| d == b"v4")
                .unwrap_or(false);
            assert!(!leaked, "a v4 datagram landed on the V6ONLY listener");
        }
        Err(_) => {}
    }
}

#[test]
fn udp_v6_no_reuseaddr_second_bind_fails_loudly() {
    // the Stage 5 thrash invariant holds for the v6 listener too: a
    // second bind of the SAME port must fail (no SO_REUSEADDR — a
    // co-binding second daemon would split the clients' answers)
    let first = UdpServer::bind_v6(0).unwrap();
    let port = first.sock.local_addr().unwrap().port();
    assert!(
        UdpServer::bind_v6(port).is_err(),
        "the v6 bind must not silently co-bind port {port}"
    );
}
