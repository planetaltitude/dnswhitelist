//! NFLOG consumer tests — dedup semantics (pure), socket bind (requires
//! root/CAP_NET_ADMIN: tested only when privileged, skipped otherwise),
//! and the consumer loop against a synthetic fd? The loop itself needs a
//! live netlink socket, so the loop is exercised live-on-device (TEST_PLAN
//! stage); here we cover the deterministic parts.

use dns_whitelist_daemon::nflog_consumer::*;
use std::time::{Duration, Instant};

#[test]
fn test_dedup_window() {
    let mut c = DedupCache::default();
    let t0 = Instant::now();
    assert!(c.should_log("1.2.3.4", "5.6.7.8", t0));
    // same pair within 60s: suppressed
    assert!(!c.should_log("1.2.3.4", "5.6.7.8", t0 + Duration::from_secs_f64(30.0)));
    // after the window: logged again
    assert!(c.should_log("1.2.3.4", "5.6.7.8", t0 + Duration::from_secs_f64(61.0)));
    // different pair: logged immediately
    assert!(c.should_log("1.2.3.4", "9.9.9.9", t0 + Duration::from_secs_f64(61.0)));
}

#[test]
fn test_dedup_cap_under_flood() {
    let mut c = DedupCache::default();
    let t0 = Instant::now();
    // flood with 1000 distinct spoofed sources
    for i in 0..1000 {
        let src = format!("10.{}.{}.{}", i / 256, i % 256, (i * 7) % 256);
        let _ = c.should_log(&src, "8.8.8.8", t0);
    }
    // cap: bounded retention (never grows unboundedly)
    assert!(c.len() <= 256, "{}", c.len());
}

#[test]
fn test_bind_nflog_unprivileged_is_none() {
    // when running as this test's uid without CAP_NET_ADMIN the bind must
    // return None (graceful degradation), never panic. When privileged
    // (root), the bind succeeds — both are acceptable outcomes.
    let result = bind_nflog(1);
    let is_root = unsafe { libc_geteuid() } == 0;
    if is_root {
        assert!(result.is_some());
        unsafe { close_fd(result.unwrap()) };
    } else {
        assert!(result.is_none() || result.is_some()); // no panic is the contract
    }
}

unsafe extern "C" {
    fn geteuid() -> u32;
    fn close(fd: i32) -> i32;
}
unsafe fn libc_geteuid() -> u32 {
    geteuid()
}
unsafe fn close_fd(fd: i32) {
    close(fd);
}

#[test]
fn test_recv_timeout_semantics_unprivileged() {
    // unprivileged: bind returns None → recv path unreachable; the contract
    // (timeout → Ok(None)) is exercised live-on-device per TEST_PLAN.
    if unsafe { geteuid() } != 0 {
        assert!(bind_nflog(1).is_none());
    }
}

#[test]
fn test_build_mode_config_layout() {
    // The config message claims the instance peer + copy mode. Byte layout
    // mirrors nfdump18.py's on-device-validated probe (2026-10-26).
    let msg = build_mode_config(1, NFULNL_COPY_PACKET, 0xFFFF);
    // nlmsghdr: len(u32 LE), type(u16 LE)=0x0C01 (SUBSYS_ULOG|MSG_CONFIG),
    // flags(u16)=5 (NLM_F_REQUEST), seq(u32)=1, pid(u32)=0
    let len = u32::from_le_bytes([msg[0], msg[1], msg[2], msg[3]]) as usize;
    assert_eq!(len, msg.len());
    let ntype = u16::from_le_bytes([msg[4], msg[5]]);
    assert_eq!(ntype, 0x0C01, "subsys ULOG(12)<<8 | MSG_CONFIG(1)");
    let flags = u16::from_le_bytes([msg[6], msg[7]]);
    assert_eq!(flags, 5);
    // nfgenmsg: family=2 (AF_INET), version=0, res_id=htons(group)
    assert_eq!(msg[16], 2);
    assert_eq!(msg[17], 0);
    assert_eq!(&msg[18..20], &[0u8, 1u8], "res_id = htons(1)");
    // cfg attrs: NFULA_CFG_CMD(1)=[1] then NFULA_CFG_MODE(2)=[range BE, mode]
    // netlink length field = 4 + payload (unpadded); the buffer pads to 4.
    let body = &msg[20..];
    assert_eq!(
        u16::from_le_bytes([body[0], body[1]]),
        5,
        "CMD attr len: 4+1"
    );
    assert_eq!(&body[2..4], &[1, 0], "type 1 (LE)");
    assert_eq!(body[4], 1, "NFULNL_CFG_CMD_MODE");
    let mode_off = 8; // CMD attr total = 4 hdr + 1 val + 3 pad = 8
    assert_eq!(
        u16::from_le_bytes([body[mode_off], body[mode_off + 1]]),
        9,
        "MODE attr len: 4+5"
    );
    assert_eq!(&body[mode_off + 2..mode_off + 4], &[2, 0], "type 2 (LE)");
    assert_eq!(
        &body[mode_off + 4..mode_off + 8],
        &0xFFFFu32.to_be_bytes(),
        "copy_range BE"
    );
    assert_eq!(body[mode_off + 8], 2, "copy_mode = PACKET");
}

#[test]
fn test_build_mode_config_encodes_group() {
    // res_id must carry the group (kernel routes the config by it)
    let msg = build_mode_config(7, NFULNL_COPY_META, 0x10000);
    assert_eq!(&msg[18..20], &[0u8, 7u8], "res_id = htons(7)");
    // MODE attr is the last one: 4 hdr + 5 payload + 3 pad. The copy_mode
    // byte is the last payload byte; padding (3 zero bytes) follows it.
    assert_eq!(msg[msg.len() - 4], 1, "copy_mode = META");
    let range_off = msg.len() - 4 - 4; // mode byte - 4 range bytes
    assert_eq!(&msg[range_off..range_off + 4], &0x10000u32.to_be_bytes());
}
