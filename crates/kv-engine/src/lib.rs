#![no_std]

//! `kv-engine`: `no_std` + `alloc` RESP2 key-value store, CRC32 NVDIMM WAL,
//! and IPv6 cmdline config parser for `chaOS-kv`.

extern crate alloc;

pub mod config;
pub mod resp;
pub mod store;
pub mod wal;

pub use config::{NetConfig, Role, parse_cmdline};
pub use resp::{
    ArgBuf, ExecAction, ParseResult, ParseStatus, ServerInfo, exec_command, parse_command,
    parse_command_into,
};
pub use store::{KvStore, SetMode, SetOutcome};
pub use wal::{
    MSG_REPL_OP, NvdimmWal, ReplayStats, apply_repl_payload, encode_repl_del, encode_repl_flush,
    encode_repl_set,
};
