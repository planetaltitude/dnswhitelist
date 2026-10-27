//! NFLOG netlink datagram parser — Rust port of `_parse_nfulnl_packet`
//! (dns_whitelist_daemon_android.py:1078-1155). The REAL on-device kernel
//! frame format (verified 2026-10-26 by raw-dumping group-1 frames):
//! host-endian netlink, nested TLVs, IPs in nested TLV1, no L4 payload.
//! Must never panic and never loop (parity requirement).

/// Parsed packet identity. Ports are always None in this kernel's format
/// (no L4 payload attribute) — src/dst IPs are what the raw-block
/// pipeline needs.
pub struct NflogPacket {
    pub src: String,
    pub dst: String,
}

fn nla_walk(buf: &[u8]) -> Vec<(u16, bool, &[u8])> {
    // Yield (type&0x3FFF, nested, value) for each host-order TLV.
    // Bounded and non-panicking: malformed lengths terminate the walk.
    let mut out = Vec::new();
    let mut off = 0usize;
    while off + 4 <= buf.len() {
        let alen = u16::from_le_bytes([buf[off], buf[off + 1]]) as usize;
        let atype = u16::from_le_bytes([buf[off + 2], buf[off + 3]]);
        if alen < 4 || alen > buf.len() - off {
            return out;
        }
        out.push((atype & 0x3FFF, atype & 0x8000 != 0, &buf[off + 4..off + alen]));
        off += (alen + 3) & !3;
    }
    out
}

fn find_ips(buf: &[u8], depth: u8, out: &mut Vec<(u16, [u8; 4])>) {
    // Depth-bounded recursive search: yields (1, src4B) / (2, dst4B)
    // plain TLVs wherever they appear inside a nested attribute blob.
    if depth > 4 {
        return;
    }
    for (t, nested, val) in nla_walk(buf) {
        if !nested && val.len() == 4 && (t == 1 || t == 2) {
            out.push((t, [val[0], val[1], val[2], val[3]]));
        } else if nested {
            find_ips(val, depth + 1, out);
        }
    }
}

fn ip_str(b: &[u8; 4]) -> String {
    format!("{}.{}.{}.{}", b[0], b[1], b[2], b[3])
}

/// Parse one NFLOG netlink datagram into src/dst IPs, or None.
/// Every length field is kernel-supplied — all validated before use;
/// malformed frames return None instead of panicking or looping
/// (TLV advance is guaranteed >= 4 bytes so the walk terminates).
pub fn parse_nfulnl_packet(raw: &[u8]) -> Option<NflogPacket> {
    // netlink header: len, type, flags, seq, pid (16 bytes, host order)
    if raw.len() < 20 {
        return None;
    }
    let nl_len = u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]) as usize;
    let nl_type = u16::from_le_bytes([raw[4], raw[5]]);
    // nl_len must cover header+nfgenmsg and fit in the datagram;
    // msg low byte must be NFULNL_MSG_PACKET (0)
    if nl_len < 20 || nl_len > raw.len() || (nl_type & 0xFF) != 0 {
        return None;
    }
    // nfgenmsg: family(1) version(1) res_id(2) — on-device frames carry
    // res_id=0 regardless of the NFLOG group, so it cannot be gated on
    if raw[16] != 2 {
        // AF_INET == 2
        return None;
    }
    let body = &raw[20..nl_len];

    let mut src: Option<String> = None;
    let mut dst: Option<String> = None;
    // walk the top-level TLVs (host order, nested flag respected)
    for (_t, nested, val) in nla_walk(body) {
        if nested && val.len() > 4 {
            // recursively find the packet-identity block: plain TLVs
            // {1: src_ip(4B), 2: dst_ip(4B)} at any nesting depth
            let mut found = Vec::new();
            find_ips(val, 0, &mut found);
            for (ct, cv) in found {
                if ct == 1 && src.is_none() {
                    src = Some(ip_str(&cv));
                } else if ct == 2 && dst.is_none() {
                    dst = Some(ip_str(&cv));
                }
            }
        }
    }
    match (src, dst) {
        (Some(src), Some(dst)) => Some(NflogPacket { src, dst }),
        _ => None,
    }
}
