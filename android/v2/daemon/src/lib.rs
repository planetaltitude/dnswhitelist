// UNSAFE POLICY (the whole daemon): `unsafe` is confined to raw
// syscall shims in FIVE files — daemon_loop.rs (signal), listeners.rs
// (setsockopt/recvmsg), nflog_consumer.rs + nfqueue_consumer.rs
// (netlink socket setup/recv/send), tapmirror.rs (AF_PACKET tap).
// Everything else — DNS wire parsing, the NFLOG/NFQUEUE frame readers,
// the signed-file/crypto verify paths — is safe Rust parsing plain
// slices. Every unsafe block carries a `// SAFETY:` comment stating
// the C contract it relies on; new unsafe requires one too
// (clippy::undocumented_unsafe_blocks is a warning; unsafe fns may not
// elide their own unsafe ops — deny(unsafe_op_in_unsafe_fn)).
#![deny(unsafe_op_in_unsafe_fn)]
#![warn(clippy::undocumented_unsafe_blocks)]

pub mod config;
pub mod conntrack_poll;
pub mod dns_wire;
pub mod grammar;
pub mod iptables;
pub mod minijson;
pub mod nflog;
pub mod nfqueue_consumer;
pub mod tapmirror;
pub mod pipeline;
pub mod rate_limiter;
pub mod upstream;
pub mod signed_files;
pub mod listeners;
pub mod nflog_consumer;
pub mod executor;
pub mod daemon_loop;
