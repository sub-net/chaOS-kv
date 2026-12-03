//! Crash-safe append-only CRC32 write-ahead log (WAL) directly over memory-mapped
//! ACPI NFIT NVDIMM persistent memory (`&mut [u8]`).
//!
//! Layout:
//! - `[0..32]` Header:
//!   - `0..8`   magic `b"CHKVWAL1"`
//!   - `8..12`  version (`1u32`)
//!   - `12..16` reserved (`0u32`)
//!   - `16..24` committed `write_off` (`u64`, always `>= 32`)
//!   - `24..28` `header_crc32` (CRC32 over bytes `0..24`)
//!   - `28..32` reserved (`0u32`)
//! - `[32..write_off]` Sequential records:
//!   - `op: u8` (`1` = SET, `2` = DEL, `3` = FLUSH)
//!   - `flags: u8` (`bit 0` = has_ttl_ms)
//!   - `key_len: u16` (LE)
//!   - `val_len: u32` (LE)
//!   - optional `ttl_ms: u64` (LE, present if `flags & 1 != 0`)
//!   - `key: [u8; key_len]`
//!   - `val: [u8; val_len]`
//!   - `crc32: u32` (LE, CRC32 over all preceding record bytes)

use alloc::vec;
use alloc::vec::Vec;
use core::sync::atomic::{Ordering, fence};

use crate::store::{KvStore, SetMode};

/// `chaOS` raw Layer-2 fabric (`0x88B5`) message type for replicated KV WAL operations.
pub const MSG_REPL_OP: u8 = 1;

const WAL_MAGIC: [u8; 8] = *b"CHKVWAL1";
const WAL_VERSION: u32 = 1;
const HEADER_LEN: usize = 32;
const REC_FIXED_LEN: usize = 8; // op(1) + flags(1) + key_len(2) + val_len(4)
const CRC_LEN: usize = 4;

const OP_SET: u8 = 1;
const OP_DEL: u8 = 2;
const OP_FLUSH: u8 = 3;
const FLAG_HAS_TTL: u8 = 1 << 0;

/// Summary returned when mounting and replaying an NVDIMM WAL at boot.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ReplayStats {
    pub formatted_fresh: bool,
    pub replayed_ops: u64,
    pub truncated_tail: bool,
    pub bytes_used: u64,
    pub capacity_bytes: u64,
}

/// Persistent memory-mapped NVDIMM WAL.
pub struct NvdimmWal<'a> {
    buf: &'a mut [u8],
    write_off: usize,
    compactions: u64,
}

impl<'a> NvdimmWal<'a> {
    /// Mount an NVDIMM aperture, replaying any valid records into `store` (or formatting if empty).
    pub fn mount_and_replay(buf: &'a mut [u8], store: &mut KvStore, now_ms: u64) -> Option<(Self, ReplayStats)> {
        if buf.len() < HEADER_LEN + 64 {
            return None;
        }
        let capacity_bytes = buf.len() as u64;

        let valid_header = buf[..8] == WAL_MAGIC
            && u32::from_le_bytes(buf[8..12].try_into().unwrap()) == WAL_VERSION
            && crc32(&buf[..24]) == u32::from_le_bytes(buf[24..28].try_into().unwrap());

        if !valid_header {
            let mut wal = Self {
                buf,
                write_off: HEADER_LEN,
                compactions: 0,
            };
            wal.write_header(HEADER_LEN);
            return Some((
                wal,
                ReplayStats {
                    formatted_fresh: true,
                    replayed_ops: 0,
                    truncated_tail: false,
                    bytes_used: HEADER_LEN as u64,
                    capacity_bytes,
                },
            ));
        }

        let committed = u64::from_le_bytes(buf[16..24].try_into().unwrap()) as usize;
        let limit = committed.clamp(HEADER_LEN, buf.len());
        let mut off = HEADER_LEN;
        let mut replayed_ops = 0u64;
        let mut truncated_tail = false;

        while off < limit {
            match decode_record(&buf[off..limit]) {
                Some((rec_len, op, ttl_ms, key, val)) => {
                    match op {
                        OP_SET => {
                            store.set(key.to_vec(), val.to_vec(), ttl_ms, SetMode::Always, now_ms);
                        }
                        OP_DEL => {
                            store.del(key, now_ms);
                        }
                        OP_FLUSH => {
                            store.flush();
                        }
                        _ => {
                            truncated_tail = true;
                            break;
                        }
                    }
                    off += rec_len;
                    replayed_ops += 1;
                }
                None => {
                    truncated_tail = true;
                    break;
                }
            }
        }

        let mut wal = Self {
            buf,
            write_off: off,
            compactions: 0,
        };
        if truncated_tail || committed != off {
            wal.write_header(off);
        }

        Some((
            wal,
            ReplayStats {
                formatted_fresh: false,
                replayed_ops,
                truncated_tail,
                bytes_used: off as u64,
                capacity_bytes,
            },
        ))
    }

    pub fn capacity(&self) -> usize {
        self.buf.len()
    }

    pub fn bytes_used(&self) -> usize {
        self.write_off
    }

    pub fn compactions(&self) -> u64 {
        self.compactions
    }

    /// Append a `SET` record; compacts automatically if the aperture is full.
    pub fn log_set(&mut self, store: &KvStore, key: &[u8], val: &[u8], ttl_ms: Option<u64>, now_ms: u64) -> bool {
        if key.len() > u16::MAX as usize || val.len() > u32::MAX as usize {
            return false;
        }
        let needed = record_size(key.len(), val.len(), ttl_ms.is_some());
        if self.write_off + needed > self.buf.len() {
            self.compact(store, now_ms);
            if self.write_off + needed > self.buf.len() {
                return false;
            }
        }
        self.append_raw(OP_SET, ttl_ms, key, val)
    }

    /// Append a `DEL` record.
    pub fn log_del(&mut self, store: &KvStore, key: &[u8], now_ms: u64) -> bool {
        if key.len() > u16::MAX as usize {
            return false;
        }
        let needed = record_size(key.len(), 0, false);
        if self.write_off + needed > self.buf.len() {
            self.compact(store, now_ms);
            if self.write_off + needed > self.buf.len() {
                return false;
            }
        }
        self.append_raw(OP_DEL, None, key, &[])
    }

    /// Reset WAL to empty after `FLUSHDB`.
    pub fn log_flush(&mut self) {
        self.write_off = HEADER_LEN;
        self.write_header(HEADER_LEN);
    }

    /// Rewrite only currently live entries from `HEADER_LEN` to reclaim dead log space.
    pub fn compact(&mut self, store: &KvStore, now_ms: u64) {
        // Mark header as empty while rebuilding so a mid-compaction crash never reads stale tail bytes.
        let mut cursor = HEADER_LEN;
        for (k, v, rem_ttl) in store.live_entries(now_ms) {
            if k.len() > u16::MAX as usize || v.len() > u32::MAX as usize {
                continue;
            }
            let sz = record_size(k.len(), v.len(), rem_ttl.is_some());
            if cursor + sz > self.buf.len() {
                break;
            }
            encode_record(&mut self.buf[cursor..cursor + sz], OP_SET, rem_ttl, k, v);
            cursor += sz;
        }
        persist_barrier();
        self.write_off = cursor;
        self.write_header(cursor);
        self.compactions += 1;
    }

    fn append_raw(&mut self, op: u8, ttl_ms: Option<u64>, key: &[u8], val: &[u8]) -> bool {
        let sz = record_size(key.len(), val.len(), ttl_ms.is_some());
        if self.write_off + sz > self.buf.len() {
            return false;
        }
        let start = self.write_off;
        encode_record(&mut self.buf[start..start + sz], op, ttl_ms, key, val);
        persist_barrier();
        self.write_off = start + sz;
        self.write_header(self.write_off);
        true
    }

    fn write_header(&mut self, committed_off: usize) {
        self.buf[0..8].copy_from_slice(&WAL_MAGIC);
        self.buf[8..12].copy_from_slice(&WAL_VERSION.to_le_bytes());
        self.buf[12..16].copy_from_slice(&0u32.to_le_bytes());
        self.buf[16..24].copy_from_slice(&(committed_off as u64).to_le_bytes());
        let sum = crc32(&self.buf[0..24]);
        self.buf[24..28].copy_from_slice(&sum.to_le_bytes());
        self.buf[28..32].copy_from_slice(&0u32.to_le_bytes());
        persist_barrier();
    }
}

#[inline]
fn record_size(key_len: usize, val_len: usize, has_ttl: bool) -> usize {
    REC_FIXED_LEN + (if has_ttl { 8 } else { 0 }) + key_len + val_len + CRC_LEN
}

fn encode_record(dst: &mut [u8], op: u8, ttl_ms: Option<u64>, key: &[u8], val: &[u8]) {
    dst[0] = op;
    dst[1] = if ttl_ms.is_some() { FLAG_HAS_TTL } else { 0 };
    dst[2..4].copy_from_slice(&(key.len() as u16).to_le_bytes());
    dst[4..8].copy_from_slice(&(val.len() as u32).to_le_bytes());
    let mut off = 8;
    if let Some(ttl) = ttl_ms {
        dst[off..off + 8].copy_from_slice(&ttl.to_le_bytes());
        off += 8;
    }
    dst[off..off + key.len()].copy_from_slice(key);
    off += key.len();
    dst[off..off + val.len()].copy_from_slice(val);
    off += val.len();
    let sum = crc32(&dst[..off]);
    dst[off..off + 4].copy_from_slice(&sum.to_le_bytes());
}

fn decode_record(src: &[u8]) -> Option<(usize, u8, Option<u64>, &[u8], &[u8])> {
    if src.len() < REC_FIXED_LEN + CRC_LEN {
        return None;
    }
    let op = src[0];
    let flags = src[1];
    let key_len = u16::from_le_bytes([src[2], src[3]]) as usize;
    let val_len = u32::from_le_bytes([src[4], src[5], src[6], src[7]]) as usize;
    let has_ttl = (flags & FLAG_HAS_TTL) != 0;
    let total = record_size(key_len, val_len, has_ttl);
    if src.len() < total {
        return None;
    }
    let body_end = total - CRC_LEN;
    let expected = u32::from_le_bytes(src[body_end..total].try_into().unwrap());
    if crc32(&src[..body_end]) != expected {
        return None;
    }
    let mut off = 8;
    let ttl_ms = if has_ttl {
        let t = u64::from_le_bytes(src[off..off + 8].try_into().unwrap());
        off += 8;
        Some(t)
    } else {
        None
    };
    let key = &src[off..off + key_len];
    off += key_len;
    let val = &src[off..off + val_len];
    Some((total, op, ttl_ms, key, val))
}

#[inline]
fn persist_barrier() {
    fence(Ordering::SeqCst);
    #[cfg(target_arch = "x86_64")]
    unsafe {
        core::arch::asm!("sfence", options(nostack, preserves_flags));
    }
}

/// Encode a single `SET` WAL mutation for raw Layer-2 Ethernet (`0x88B5`) replication.
pub fn encode_repl_set(key: &[u8], val: &[u8], ttl_ms: Option<u64>) -> Option<Vec<u8>> {
    if key.len() > u16::MAX as usize || val.len() > u32::MAX as usize {
        return None;
    }
    let sz = record_size(key.len(), val.len(), ttl_ms.is_some());
    let mut buf = vec![0u8; sz];
    encode_record(&mut buf, OP_SET, ttl_ms, key, val);
    Some(buf)
}

/// Encode a single `DEL` WAL mutation for raw Layer-2 Ethernet (`0x88B5`) replication.
pub fn encode_repl_del(key: &[u8]) -> Option<Vec<u8>> {
    if key.len() > u16::MAX as usize {
        return None;
    }
    let sz = record_size(key.len(), 0, false);
    let mut buf = vec![0u8; sz];
    encode_record(&mut buf, OP_DEL, None, key, &[]);
    Some(buf)
}

/// Encode a `FLUSHDB` WAL mutation for raw Layer-2 Ethernet (`0x88B5`) replication.
pub fn encode_repl_flush() -> Vec<u8> {
    let sz = record_size(0, 0, false);
    let mut buf = vec![0u8; sz];
    encode_record(&mut buf, OP_FLUSH, None, &[], &[]);
    buf
}

/// Decode and apply one replicated WAL record received over raw Layer-2 Ethernet (`0x88B5`),
/// updating both `store` and the replica's local NVDIMM WAL if attached.
pub fn apply_repl_payload(
    payload: &[u8],
    store: &mut KvStore,
    mut wal: Option<&mut NvdimmWal<'_>>,
    now_ms: u64,
) -> bool {
    let Some((_len, op, ttl_ms, key, val)) = decode_record(payload) else {
        return false;
    };
    match op {
        OP_SET => {
            store.set(key.to_vec(), val.to_vec(), ttl_ms, SetMode::Always, now_ms);
            if let Some(w) = wal.as_deref_mut() {
                let _ = w.log_set(store, key, val, ttl_ms, now_ms);
            }
            true
        }
        OP_DEL => {
            store.del(key, now_ms);
            if let Some(w) = wal.as_deref_mut() {
                let _ = w.log_del(store, key, now_ms);
            }
            true
        }
        OP_FLUSH => {
            store.flush();
            if let Some(w) = wal.as_deref_mut() {
                w.log_flush();
            }
            true
        }
        _ => false,
    }
}

/// Compile-time slice-by-8 IEEE 802.3 CRC32 lookup tables (8 KiB in `.rodata`).
const CRC32_TABLES: [[u32; 256]; 8] = {
    const POLY: u32 = 0xEDB8_8320;
    let mut tables = [[0u32; 256]; 8];
    let mut i = 0usize;
    while i < 256 {
        let mut crc = i as u32;
        let mut bit = 0;
        while bit < 8 {
            if (crc & 1) != 0 {
                crc = (crc >> 1) ^ POLY;
            } else {
                crc >>= 1;
            }
            bit += 1;
        }
        tables[0][i] = crc;
        i += 1;
    }
    let mut t = 1usize;
    while t < 8 {
        let mut idx = 0usize;
        while idx < 256 {
            let prev = tables[t - 1][idx];
            tables[t][idx] = tables[0][(prev & 0xFF) as usize] ^ (prev >> 8);
            idx += 1;
        }
        t += 1;
    }
    tables
};

/// Standard IEEE 802.3 CRC32 (slice-by-8 lookup tables, ~12–15x faster than bit-by-bit).
#[inline]
pub fn crc32(mut data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    while data.len() >= 8 {
        let lo = u32::from_le_bytes([data[0], data[1], data[2], data[3]]) ^ crc;
        let hi = u32::from_le_bytes([data[4], data[5], data[6], data[7]]);
        crc = CRC32_TABLES[7][(lo & 0xFF) as usize]
            ^ CRC32_TABLES[6][((lo >> 8) & 0xFF) as usize]
            ^ CRC32_TABLES[5][((lo >> 16) & 0xFF) as usize]
            ^ CRC32_TABLES[4][((lo >> 24) & 0xFF) as usize]
            ^ CRC32_TABLES[3][(hi & 0xFF) as usize]
            ^ CRC32_TABLES[2][((hi >> 8) & 0xFF) as usize]
            ^ CRC32_TABLES[1][((hi >> 16) & 0xFF) as usize]
            ^ CRC32_TABLES[0][((hi >> 24) & 0xFF) as usize];
        data = &data[8..];
    }
    for &b in data {
        crc = CRC32_TABLES[0][((crc ^ (b as u32)) & 0xFF) as usize] ^ (crc >> 8);
    }
    !crc
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    #[test]
    fn wal_persists_replays_and_truncates_corrupt_tail() {
        let mut backing = vec![0u8; 4096];

        // Boot 1: fresh format + writes + delete
        {
            let mut store = KvStore::new();
            let (mut wal, stats) = NvdimmWal::mount_and_replay(&mut backing, &mut store, 0).unwrap();
            assert!(stats.formatted_fresh);
            store.set(b"a".to_vec(), b"one".to_vec(), None, SetMode::Always, 10);
            assert!(wal.log_set(&store, b"a", b"one", None, 10));
            store.set(b"b".to_vec(), b"two".to_vec(), Some(5000), SetMode::Always, 10);
            assert!(wal.log_set(&store, b"b", b"two", Some(5000), 10));
            store.set(b"c".to_vec(), b"gone".to_vec(), None, SetMode::Always, 10);
            assert!(wal.log_set(&store, b"c", b"gone", None, 10));
            store.del(b"c", 20);
            assert!(wal.log_del(&store, b"c", 20));
        }

        // Boot 2: cold replay recovers a + b, keeps c deleted
        {
            let mut store = KvStore::new();
            let (_wal, stats) = NvdimmWal::mount_and_replay(&mut backing, &mut store, 0).unwrap();
            assert!(!stats.formatted_fresh);
            assert_eq!(stats.replayed_ops, 4);
            assert!(!stats.truncated_tail);
            assert_eq!(store.get(b"a", 100), Some(b"one".as_slice()));
            assert_eq!(store.get(b"b", 100), Some(b"two".as_slice()));
            assert_eq!(store.get(b"c", 100), None);
        }

        // Simulate torn/corrupt last byte inside committed tail
        let committed = u64::from_le_bytes(backing[16..24].try_into().unwrap()) as usize;
        backing[committed - 1] ^= 0xFF;

        // Boot 3: stops cleanly before corrupt record instead of failing mount
        {
            let mut store = KvStore::new();
            let (_wal, stats) = NvdimmWal::mount_and_replay(&mut backing, &mut store, 0).unwrap();
            assert!(stats.truncated_tail);
            assert_eq!(stats.replayed_ops, 3);
            assert_eq!(store.get(b"a", 0), Some(b"one".as_slice()));
        }
    }
}
