#![no_std]

//! `kv-engine`: `no_std` + `alloc` RESP2 key-value store, CRC32 NVDIMM WAL,
//! and IPv6 cmdline config parser for `chaOS-kv`.

extern crate alloc;

pub mod config;
pub mod resp;
pub mod store;
pub mod wal;

pub use config::{NetConfig, parse_cmdline};
pub use resp::{ExecAction, ParseResult, ServerInfo, exec_command, parse_command};
pub use store::{KvStore, SetMode, SetOutcome};
pub use wal::{NvdimmWal, ReplayStats};
