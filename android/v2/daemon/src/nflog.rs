//! NFLOG netlink datagram parser — Rust port of `_parse_nfulnl_packet`
//! (dns_whitelist_daemon_android.py:1078-1155). The REAL on-device kernel
//! frame format (verified 2026-10-26 by raw-dumping group-1 frames):
//! host-endian netlink, nested TLVs, IPs in nested TLV1, no L4 payload.
//! Must never panic and never loop (parity requirement).

/// Parsed packet identity. Ports are always None in this kernel's format
/// (no L4 payload attribute) — src/dst IPs are what the raw-block
/// pipeline needs. `prefix` is the `--nflog-prefix` text from the
/// iptables rule that logged the packet (TLV 10 / NFULA_PREFIX; absent
/// in legacy rules) — it discriminates the tap source (raw53 = raw-table
/// pre-DNS drop, tail = WHITELIST-tail reject, in = INPUT baseline,
/// dot853 = DoT probe) which is otherwise indistinguishable and made
/// 'site does not load' incidents undiagnosable.
pub struct NflogPacket {
    pub src: String,
    pub dst: String,
    pub prefix: Option<String>,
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
        out.push((
            atype & 0x3FFF,
            atype & 0x8000 != 0,
            &buf[off + 4..off + alen],
        ));
        off += (alen + 3) & !3;
    }
    out
}

fn find_ips(buf: &[u8], depth: u8, out: &mut Vec<(u16, Vec<u8>)>) {
    // Depth-bounded recursive search: yields plain TLVs of interest —
    // (1, src4B) / (2, dst4B) wherever they appear inside a nested
    // attribute blob, and (10, prefix-text) wherever the prefix TLV
    // nests with them.
    if depth > 4 {
        return;
    }
    for (t, nested, val) in nla_walk(buf) {
        if !nested && val.len() == 4 && (t == 1 || t == 2) {
            out.push((t, val.to_vec()));
        } else if !nested && t == 10 && val.len() > 2 {
            out.push((t, val.to_vec()));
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
    let mut prefix: Option<String> = None;
    // walk the top-level TLVs (host order, nested flag respected)
    for (_t, nested, val) in nla_walk(body) {
        if !nested && _t == 10 && val.len() > 2 {
            // NFULA_PREFIX (10): NUL-terminated text (top-level placement)
            let end = val.iter().position(|b| *b == 0).unwrap_or(val.len());
            prefix = Some(String::from_utf8_lossy(&val[..end]).into_owned());
        }
        if nested && val.len() > 4 {
            // recursively find the packet-identity block: plain TLVs
            // {1: src_ip(4B), 2: dst_ip(4B)} at any nesting depth — and
            // the prefix TLV, which some kernels nest with the payload
            let mut found = Vec::new();
            find_ips(val, 0, &mut found);
            for (ct, cv) in found {
                match ct {
                    1 if src.is_none() => {
                        let b = [cv[0], cv[1], cv[2], cv[3]];
                        src = Some(ip_str(&b));
                    }
                    2 if dst.is_none() => {
                        let b = [cv[0], cv[1], cv[2], cv[3]];
                        dst = Some(ip_str(&b));
                    }
                    10 if prefix.is_none() => {
                        let end = cv.iter().position(|b| *b == 0).unwrap_or(cv.len());
                        prefix = Some(String::from_utf8_lossy(&cv[..end]).into_owned());
                    }
                    _ => {}
                }
            }
        }
    }
    match (src, dst) {
        (Some(src), Some(dst)) => Some(NflogPacket { src, dst, prefix }),
        _ => None,
    }
}
