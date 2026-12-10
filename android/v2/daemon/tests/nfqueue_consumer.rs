//! NFQUEUE consumer tests — wire parsing/building (pure), the log-line
//! contract shape, and the queue-bind message layout. The consumer loop
//! itself is live-on-device (needs the kernel queue).

use dns_whitelist_daemon::nfqueue_consumer::*;

/// Build a synthetic NFQNL_MSG_PACKET datagram the way the kernel emits
/// it: 16B nlmsghdr + 4B nfgenmsg + TLVs (host order).
fn packet_msg(queue: u16, id: u32, src: [u8; 4], dst: [u8; 4], proto: u8, sport: u16, dport: u16) -> Vec<u8> {
    fn nla(t: u16, val: &[u8]) -> Vec<u8> {
        let mut b = Vec::with_capacity(((4 + val.len()) + 3) & !3);
        b.extend_from_slice(&((4 + val.len()) as u16).to_le_bytes());
        b.extend_from_slice(&t.to_le_bytes());
        b.extend_from_slice(val);
        while b.len() % 4 != 0 {
            b.push(0);
        }
        b
    }
    // packet header TLV: {id u32be, hw_proto u16be, hook u8, pad u8}
    let hdr = nla(NFQA_PACKET_HDR, &[
        (id >> 24) as u8, (id >> 16) as u8, (id >> 8) as u8, id as u8,
        0x08, 0x00, // hw_protocol: ETH_P_IP
        0, 0, // hook + pad
    ]);
    // IPv4 packet: 20B header + 4B L4 (ports for tcp)
    let mut ip = Vec::with_capacity(20);
    ip.push(0x45); // v4, ihl=5
    ip.push(0); // tos
    ip.extend_from_slice(&(20u16 + 4).to_be_bytes()); // tot_len
    ip.extend_from_slice(&[0, 0, 0, 0]); // id/frag
    ip.push(64); ip.push(proto);
    ip.extend_from_slice(&[0, 0]); // checksum
    ip.extend_from_slice(&src);
    ip.extend_from_slice(&dst);
    // tcp pseudo-header: sport, dport BE
    ip.extend_from_slice(&sport.to_be_bytes());
    ip.extend_from_slice(&dport.to_be_bytes());
    let payload = nla(NFQA_PAYLOAD, &ip);
    // nlmsghdr + nfgenmsg
    let mut body = Vec::new();
    body.push(2); body.push(0);
    body.extend_from_slice(&queue.to_be_bytes());
    body.extend(hdr);
    body.extend(payload);
    let mut msg = Vec::new();
    msg.extend_from_slice(&((16 + body.len()) as u32).to_le_bytes());
    msg.extend_from_slice(&((NFNL_SUBSYS_QUEUE << 8) | 0u16).to_le_bytes()); // PACKET
    msg.extend_from_slice(&5u16.to_le_bytes());
    msg.extend_from_slice(&1u32.to_le_bytes());
    msg.extend_from_slice(&0u32.to_le_bytes());
    msg.extend(body);
    msg
}

#[test]
fn parse_packet_msg_extracts_full_identity() {
    let msg = packet_msg(100, 0xDEAD_BEEF, [172, 18, 175, 128], [151, 101, 3, 42], 6, 54321, 443);
    let p = parse_packet_msg(&msg).unwrap();
    assert_eq!(p.id, 0xDEAD_BEEF);
    assert_eq!(p.src, "172.18.175.128");
    assert_eq!(p.dst, "151.101.3.42");
    assert_eq!(p.proto, 6);
    assert_eq!(p.sport, 54321);
    assert_eq!(p.dport, 443);
}

#[test]
fn parse_packet_msg_rejects_wrong_types() {
    // empty / short
    assert!(parse_packet_msg(&[]).is_none());
    assert!(parse_packet_msg(&[0u8; 12]).is_none());
    // wrong subsystem (nflog's 12<<8 instead of queue's 1<<8)
    let mut msg = packet_msg(100, 1, [1, 2, 3, 4], [5, 6, 7, 8], 6, 1, 2);
    msg[5] = 12; // subsys byte
    assert!(parse_packet_msg(&msg).is_none());
    // no payload TLV
    let short = &msg[..msg.len() - 28];
    assert!(parse_packet_msg(short).is_none());
}

#[test]
fn verdict_msg_shape() {
    let v = build_verdict_msg(100, 0xABCD, NF_ACCEPT);
    // nlmsghdr: len=16+4+8=28, type=(1<<8)|2, flags=5, seq=1, pid=0
    let len = u32::from_le_bytes([v[0], v[1], v[2], v[3]]);
    assert_eq!(len, v.len() as u32);
    assert_eq!(u16::from_le_bytes([v[4], v[5]]), (1 << 8) | 2);
    assert_eq!(v[16], 2); // AF_INET
    assert_eq!(&v[18..20], &[0, 100], "res_id = htons(100)");
    // verdict hdr: verdict u32be (log-only plane: NF_ACCEPT=1 — the
    // in-chain REJECT is the terminal blocker), id u32be
    let vh = &v[24..];
    assert_eq!(&vh[0..4], &[0, 0, 0, 1], "NF_ACCEPT");
    assert_eq!(&vh[4..8], &[0, 0, 0xAB, 0xCD], "packet id 0xABCD be");
}

#[test]
fn bind_msg_shape() {
    let b = build_bind_msg(100);
    assert_eq!(u16::from_le_bytes([b[4], b[5]]), (1 << 8) | 1); // CONFIG
    assert_eq!(&b[18..20], &[0, 100], "res_id = htons(100)");
    // contains CFG_CMD BIND + CFG_PARAMS {range FFFF, mode 2}
    let text = b.iter().map(|x| format!("{x:02x}")).collect::<Vec<_>>().join(" ");
    assert!(text.contains("01 00 01 00"), "CFG_CMD BIND attr");
    assert!(text.contains("ff ff"), "copy_range 0xFFFF");
    assert!(text.contains("02"), "copy_mode packet");
}

#[test]
fn nfqueue_log_line_contract() {
    let p = QueuedPacket {
        id: 1, src: "172.18.175.128".into(), dst: "151.101.3.42".into(),
        proto: 1, sport: 0, dport: 0,
    };
    let line = format_nfqueue_line(&p);
    assert_eq!(line, "[-] Raw block (nfqueue): 172.18.175.128 -> 151.101.3.42:0 (icmp)");
    // tcp ports render
    let mut t = p.clone(); t.proto = 6; t.dport = 443;
    assert!(format_nfqueue_line(&t).contains("-> 151.101.3.42:443 (tcp)"));
}
