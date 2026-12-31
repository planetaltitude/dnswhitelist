// UNSAFE POLICY (the whole daemon): the syscall surface is `nix`'s
// typed, audited API (sockets, locks, signals — adopted 2026-12 after
// a coverage verification: nix PRESERVES unrecognized cmsg types as
// `ControlMessageOwned::Unknown` with the raw bytes, which rustix
// drops — and IP_RECVORIGDSTADDR, the mislabel check's foundation, is
// exactly such a cmsg). The remaining `unsafe` is four kinds of call
// site, each with a `// SAFETY:` comment stating the contract:
//   daemon_loop.rs  — nix's `sigaction` install (the handler is
//                     async-signal-safe: one atomic store)
//   nflog_consumer  — `BorrowedFd::borrow_raw` (the fd model is plain
//                     i32; the borrow wraps a live consumer-owned fd)
//   tapmirror.rs    — `libc::socket(AF_PACKET)` + `libc::bind` of a
//                     `libc::sockaddr_ll` (nix's SockProtocol is a
//                     closed enum without an ETH_P variant, and its
//                     LinkAddr is read-only: no safe constructor)
//   listeners.rs    — `UdpSocket::from_raw_fd` on the v6 listener (the
//                     fd is an OwnedFd nix created and armed with the
//                     PRE-bind IPV6_V6ONLY; from_raw_fd takes ownership
//                     and Drop closes it exactly once)
// The `IP_RECVORIGDSTADDR` sockopt itself is SAFE — typed via nix's
// exported setsockopt_impl! macro (the option is linux-only and absent
// from libc's linux headers, hence this crate's literal consts).
// Everything else — DNS wire parsing, the NFLOG frame readers, the
// signed-file/crypto verify paths — is safe Rust parsing plain
// slices. New unsafe still requires a `// SAFETY:` comment
// (clippy::undocumented_unsafe_blocks is a warning; unsafe fns may not
// elide their own unsafe ops — deny(unsafe_op_in_unsafe_fn)).
#![deny(unsafe_op_in_unsafe_fn)]
#![warn(clippy::undocumented_unsafe_blocks)]

pub mod config;
pub mod conntrack_poll;
pub mod daemon_loop;
pub mod dns_wire;
pub mod dnssec;
pub mod executor;
pub mod grammar;
pub mod iptables;
pub mod listeners;
pub mod minijson;
pub mod nflog;
pub mod nflog_consumer;
pub mod pipeline;
pub mod rate_limiter;
pub mod signed_files;
pub mod stats;
pub mod tapmirror;
pub mod upstream;
