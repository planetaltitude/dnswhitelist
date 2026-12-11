//! Scoped conntrack flush for the DNS take-over race: when vpnhotspot
//! re-arms its tether DNS forwarding (DNAT :53 → its dnsmasq), FLOWS
//! ESTABLISHED while its rules sat above ours stay PINNED to dnsmasq by
//! conntrack — even after the watchdog's re-assert moves our REDIRECTs
//! back on top, the pinned flows keep dying (the client's "no DNS
//! replies" window). The fix: when the re-assert fires, destroy the
//! tether-DNS conntrack entries (dst = tether-ip, dport 53) so every
//! flow re-judges through the (now ours) NAT path.
//!
//! Permission PROBED on-device (2026-12-10): IPCTNL_MSG_CT_DELETE
//! acknowledged error=0 and the entry vanished from procfs. Same raw
//! netlink plumbing as nflog_consumer (no libc crate).
//!
//! Scope is deliberately tiny: only UDP/TCP entries whose DST is a
//! tether interface address and whose DST-PORT is 53 — all just DNS
//! lookups, safe to kill (clients retransmit within seconds). The
//! phone's own conns and all other tether traffic are untouched.

use crate::nflog_consumer::{
    close_fd, open_ctnetlink, recv_ack, sendto_kernel,
};

const AF_INET: u8 = 2;
const NFNL_SUBSYS_CTNETLINK: u16 = 1;
const IPCTNL_MSG_CT_DELETE: u8 = 2;
const NLM_F_REQUEST: u16 = 1;
const NLM_F_ACK: u16 = 4;

const CTA_TUPLE_ORIG: u16 = 1;
const CTA_TUPLE_IP: u16 = 1;
const CTA_TUPLE_PROTO: u16 = 2;
const CTA_IP_V4_SRC: u16 = 1;
const CTA_IP_V4_DST: u16 = 2;
const CTA_PROTO_NUM: u16 = 1;
const CTA_PROTO_DST_PORT: u16 = 3;

/// One parsed conntrack tuple (orig direction) — enough to destroy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsTuple {
    pub src: [u8; 4],
    pub dst: [u8; 4],
    pub dport: u16,
    pub proto: u8,
}

fn nla(t: u16, val: &[u8]) -> Vec<u8> {
    let mut b = Vec::with_capacity(((4 + val.len()) + 3) & !3);
    b.extend_from_slice(&((4 + val.len()) as u16).to_le_bytes());
    b.extend_from_slice(&t.to_le_bytes());
    b.extend_from_slice(val);
    b.resize(((4 + val.len()) + 3) & !3, 0);
    b
}

fn nla_nested(t: u16, payload: &[u8]) -> Vec<u8> {
    // the on-device probe validated this shape: NLA_F_NESTED rides the
    // LEN word (kernel-acked error=0 + the entry died)
    let len = (4 + payload.len()) | 0x8000;
    let mut b = Vec::with_capacity(4 + payload.len());
    b.extend_from_slice(&(len as u16).to_le_bytes());
    b.extend_from_slice(&t.to_le_bytes());
    b.extend_from_slice(payload);
    b
}

/// Build one IPCTNL_MSG_CT_DELETE for `t` (byte layout = the validated
/// probe's).
pub fn build_ct_delete(t: &DnsTuple) -> Vec<u8> {
    let ip_n = nla_nested(
        CTA_TUPLE_IP,
        &[nla(CTA_IP_V4_SRC, &t.src), nla(CTA_IP_V4_DST, &t.dst)].concat(),
    );
    let proto_n = nla_nested(
        CTA_TUPLE_PROTO,
        &[nla(CTA_PROTO_NUM, &[t.proto]), nla(CTA_PROTO_DST_PORT, &t.dport.to_be_bytes())]
            .concat(),
    );
    let tuple_n = nla_nested(CTA_TUPLE_ORIG, &[ip_n, proto_n].concat());
    let total = (16 + 4 + tuple_n.len()) as u32;
    let mut msg = Vec::with_capacity(total as usize);
    msg.extend_from_slice(&total.to_le_bytes());
    msg.extend_from_slice(
        &((NFNL_SUBSYS_CTNETLINK << 8) | IPCTNL_MSG_CT_DELETE as u16).to_le_bytes(),
    );
    msg.extend_from_slice(&(NLM_F_REQUEST | NLM_F_ACK).to_le_bytes());
    msg.extend_from_slice(&1u32.to_le_bytes()); // seq
    msg.extend_from_slice(&0u32.to_le_bytes()); // pid (kernel)
    msg.extend_from_slice(&[AF_INET, 0, 0, 0]); // nfgenmsg
    msg.extend_from_slice(&tuple_n);
    msg
}

/// Parse one /proc/net/nf_conntrack line into a DnsTuple — UDP/TCP only,
/// and only if the ORIG dst-port is 53 (the DNS flows; everything else
/// stays untouched).
pub fn parse_dns_line(line: &str) -> Option<DnsTuple> {
    let rest = line.strip_prefix("ipv4 ")?;
    let proto = if rest.contains(" udp ") {
        17u8
    } else if rest.contains(" tcp ") {
        6u8
    } else {
        return None;
    };
    let mut src = None;
    let mut dst = None;
    let mut dport = None;
    let mut first_quad = true;
    for tok in rest.split_whitespace() {
        let (k, v) = match tok.split_once('=') {
            Some(kv) => kv,
            None => continue, // proto/timeout/state tokens carry no '='
        };
        match k {
            // the ORIG direction appears first; stop collecting at the
            // REPLY quad (dst= of the second half)
            "src" => {
                if first_quad {
                    src = parse_ip4(v)
                }
            }
            "dst" => {
                if first_quad {
                    dst = parse_ip4(v);
                    first_quad = false; // next src/dst = reply direction
                }
            }
            "dport" => {
                if !first_quad {
                    // the dport FOLLOWING the orig dst (split tokens walk
                    // in order) — the first dport seen
                    if dport.is_none() {
                        dport = v.parse().ok();
                        break;
                    }
                }
            }
            _ => {}
        }
    }
    let dport = dport?;
    if dport != 53 {
        return None;
    }
    Some(DnsTuple {
        src: src?,
        dst: dst?,
        dport,
        proto,
    })
}

fn parse_ip4(s: &str) -> Option<[u8; 4]> {
    let mut out = [0u8; 4];
    for (i, oct) in s.split('.').enumerate() {
        if i > 3 {
            return None;
        }
        out[i] = oct.parse().ok()?;
    }
    Some(out)
}

/// The re-assert hook: flush every tether-DNS conntrack entry (dst =
/// one of `tether_ips`, dport 53). Best-effort — an error on one entry
/// doesn't stop the sweep (the window's stragglers retransmit anyway).
/// Returns (destroyed, failed).
pub fn flush_tether_dns_conntrack(
    log: &dyn Fn(String),
    tether_ips: &[[u8; 4]],
) -> (usize, usize) {
    let table = match std::fs::read_to_string("/proc/net/nf_conntrack") {
        Ok(t) => t,
        Err(e) => {
            log(format!("[!] dns-flow conntrack flush: procfs unreadable: {} (the re-assert still stands)", e));
            return (0, 0);
        }
    };
    let entries: Vec<DnsTuple> = table
        .lines()
        .filter_map(parse_dns_line)
        .filter(|t| tether_ips.iter().any(|ip| *ip == t.dst))
        .collect();
    if entries.is_empty() {
        return (0, 0);
    }
    let fd = match open_ctnetlink() {
        Some(fd) => fd,
        None => {
            log("[!] dns-flow conntrack flush: ctnetlink socket unavailable (pinned flows may linger until their natural timeout)".to_string());
            return (0, entries.len());
        }
    };
    let mut ok = 0;
    let mut errs = 0;
    for t in &entries {
        let msg = build_ct_delete(t);
        if sendto_kernel(fd, &msg).is_err() {
            errs += 1;
            continue;
        }
        match recv_ack(fd, 500) {
            Ok(0) => ok += 1,
            _ => errs += 1,
        }
    }
    close_fd(fd);
    log(format!(
        "[*] dns-flow conntrack flush: destroyed {} pinned entr{} ({} error{}) — flows re-judge through the re-asserted REDIRECTs",
        ok,
        if ok == 1 { "y" } else { "ies" },
        errs,
        if errs == 1 { "" } else { "s" }
    ));
    (ok, errs)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dns_line_parse_udp() {
        let line = "ipv4     2 udp      17 18 src=10.56.31.248 dst=10.56.31.38 sport=51341 dport=53 src=10.56.31.38 dst=10.56.31.248 sport=53 dport=51341";
        let t = parse_dns_line(line).unwrap();
        assert_eq!(t.src, [10, 56, 31, 248]);
        assert_eq!(t.dst, [10, 56, 31, 38]);
        assert_eq!(t.dport, 53);
        assert_eq!(t.proto, 17);
    }

    #[test]
    fn dns_line_parse_tcp() {
        let line = "ipv4     2 tcp      6 55 TIME_WAIT src=10.56.31.248 dst=10.56.31.38 sport=40412 dport=53 src=10.56.31.38 dst=10.56.31.248 sport=53 dport=40412";
        let t = parse_dns_line(line).unwrap();
        assert_eq!(t.proto, 6);
        assert_eq!(t.dport, 53);
    }

    #[test]
    fn non_dns_ports_rejected() {
        let line = "ipv4     2 tcp      6 427371 ESTABLISHED src=10.56.31.248 dst=1.2.3.4 sport=45916 dport=443 src=1.2.3.4 dst=10.56.31.248 sport=443 dport=45916";
        assert!(parse_dns_line(line).is_none());
    }

    #[test]
    fn v6_and_icmp_rejected() {
        assert!(parse_dns_line("ipv6     10 udp      17 18 src=::1 dst=::2 sport=1 dport=53").is_none());
        assert!(parse_dns_line("ipv4     2 icmp     1 24 src=10.0.0.1 dst=10.0.0.2 type=8").is_none());
        assert!(parse_dns_line("").is_none());
    }

    #[test]
    fn ct_delete_layout() {
        let t = DnsTuple {
            src: [10, 56, 31, 248],
            dst: [10, 56, 31, 38],
            dport: 53,
            proto: 17,
        };
        let m = build_ct_delete(&t);
        // nlmsghdr: len, type, flags, seq, pid
        let ty = u16::from_le_bytes(m[4..6].try_into().unwrap());
        assert_eq!(ty, (NFNL_SUBSYS_CTNETLINK << 8) | IPCTNL_MSG_CT_DELETE as u16);
        let flags = u16::from_le_bytes(m[6..8].try_into().unwrap());
        assert_eq!(flags, NLM_F_REQUEST | NLM_F_ACK);
        assert_eq!(u32::from_le_bytes(m[0..4].try_into().unwrap()) as usize, m.len());
        // nfgenmsg: AF_INET
        assert_eq!(m[16], AF_INET);
        // the dst ip appears in the payload (little-endian attr walk puts
        // the 4 bytes verbatim)
        let hex: Vec<String> = m.iter().map(|b| format!("{:02x}", b)).collect();
        assert!(hex.concat().contains("0a381f26"), "dst ip missing");
        // dport 53 = 0x0035 big-endian
        assert!(hex.concat().contains("0035"), "dport missing");
    }
}
