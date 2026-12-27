//! In-memory `no_std` + `alloc` key-value store with monotonic-millisecond TTLs.
//!
//! Backed by 64-byte cache-line-interleaved 7-way SWAR buckets (7 control bytes + byte-7
//! overflow Bloom filter + 7 compact 8-byte slots in a single cache line, zero tombstones)
//! and a contiguous key+value byte arena with branchless expiry checks and loop-free peeled
//! home-bucket hot paths for clean inlining and out-of-order memory-level parallelism.

use alloc::alloc::{Layout, alloc, dealloc, handle_alloc_error};
use alloc::vec::Vec;
use core::fmt;
use core::ptr;
use core::slice;

/// Conditional write mode for `SET`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SetMode {
    Always,
    OnlyIfAbsent,
    OnlyIfExists,
}

/// Outcome of a `SET` operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SetOutcome {
    Written,
    SkippedCondition,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    pub value: Vec<u8>,
    /// Absolute monotonic millisecond deadline (derived from `chaos::time::now_ns() / 1_000_000`).
    pub expires_at_ms: Option<u64>,
}

// Control byte layout in Bucket::ctrl (u64):
// - Bytes 0..7: slot control bytes:
//   - 0x00..=0x7F: FULL slot with 7-bit H2 tag
//   - 0x80:        EMPTY slot (zero tombstones thanks to byte-7 overflow Bloom filter!)
// - Byte 7: 8-bit overflow Bloom filter
const CTRL_EMPTY: u8 = 0x80;
const EMPTY_CTRL_WORD: u64 = 0x0080_8080_8080_8080;

const SWAR_LO: u64 = 0x0101_0101_0101_0101;
const SWAR_HI_7: u64 = 0x0080_8080_8080_8080;

// 8-byte Slot packed into u64:
// - bits  0..28 (28 bits): arena_off (up to 256 MiB - 1) OR large_entries index when FLAG_LARGE=1
// - bits 28..38 (10 bits): klen (0..=1023)
// - bits 38..46 ( 8 bits): h3 tag = ((hash >> 48) & 0xFF) -> 15-bit total tag with 7-bit h2!
// - bit  46     ( 1 bit ): FLAG_LARGE
// - bit  47     ( 1 bit ): FLAG_EXPIRY (when set on arena slot, expires_at_ms: u64 sits at arena[off..off+8], key at off+8)
// - bits 48..64 (16 bits): vlen (0..=65535)
const OFF_MASK: u64 = (1u64 << 28) - 1;
const MAX_ARENA_OFF: usize = OFF_MASK as usize;
const KLEN_SHIFT: u32 = 28;
const KLEN_MASK_U64: u64 = 0x3FF;
const MAX_ARENA_KLEN: usize = 1023;
const H3_SHIFT: u32 = 38;
const FLAG_LARGE: u64 = 1u64 << 46;
const FLAG_EXPIRY: u64 = 1u64 << 47;
const VLEN_SHIFT: u32 = 48;
const MAX_ARENA_VLEN: usize = u16::MAX as usize;
// Bits 28..47: klen(10) + h3(8) + FLAG_LARGE(1)
const KH3_LARGE_MASK: u64 = ((1u64 << 19) - 1) << 28;

const MIN_BUCKETS: usize = 4;

static U64_MAX_SENTINEL: u64 = u64::MAX;

// RapidHash/WyHash mixing secrets
const HASH_S0: u64 = 0x2d35_8dcc_aa6c_78a5;
const HASH_S1: u64 = 0x8bb8_4b93_962e_acc9;
const HASH_S2: u64 = 0x4b33_a62e_d433_d4a3;

#[inline(always)]
fn wymix(a: u64, b: u64) -> u64 {
    let r = (a as u128).wrapping_mul(b as u128);
    (r as u64) ^ ((r >> 64) as u64)
}

#[inline(always)]
fn hash_bytes(bytes: &[u8]) -> u64 {
    let len = bytes.len();
    let p = bytes.as_ptr();
    unsafe {
        if len.wrapping_sub(8) <= 8 {
            let a = p.cast::<u64>().read_unaligned();
            let b = p.add(len - 8).cast::<u64>().read_unaligned();
            return wymix(a ^ HASH_S0, b ^ (HASH_S2 ^ (len as u64)));
        }
        if len < 8 {
            let seed = HASH_S0 ^ (len as u64);
            let (a, b) = if len >= 4 {
                (
                    p.cast::<u32>().read_unaligned() as u64,
                    p.add(len - 4).cast::<u32>().read_unaligned() as u64,
                )
            } else if len > 0 {
                let b0 = *p as u64;
                let b1 = *p.add(len >> 1) as u64;
                let b2 = *p.add(len - 1) as u64;
                ((b0 << 16) | (b1 << 8) | b2, 0)
            } else {
                (0, 0)
            };
            return wymix(a ^ seed, b ^ HASH_S2);
        }
        if len <= 32 {
            let a0 = p.cast::<u64>().read_unaligned();
            let b0 = p.add(8).cast::<u64>().read_unaligned();
            let a1 = p.add(len - 16).cast::<u64>().read_unaligned();
            let b1 = p.add(len - 8).cast::<u64>().read_unaligned();
            let seed = HASH_S0 ^ (len as u64);
            return wymix(a0 ^ seed, b0 ^ HASH_S1) ^ wymix(a1 ^ HASH_S2, b1 ^ seed);
        }
        let mut s = HASH_S0 ^ HASH_S1 ^ (len as u64);
        let mut off = 0usize;
        while len - off > 16 {
            let x = p.add(off).cast::<u64>().read_unaligned();
            let y = p.add(off + 8).cast::<u64>().read_unaligned();
            s = wymix(x ^ HASH_S1, y ^ s);
            off += 16;
        }
        let a = p.add(len - 16).cast::<u64>().read_unaligned();
        let b = p.add(len - 8).cast::<u64>().read_unaligned();
        wymix(a ^ HASH_S2, b ^ s)
    }
}

#[inline(always)]
fn h2_tag(hash: u64) -> u8 {
    (hash >> 57) as u8
}

#[inline(always)]
fn h3_tag(hash: u64) -> u64 {
    (hash >> 48) & 0xFF
}

#[inline(always)]
fn bloom_mask(hash: u64) -> u64 {
    1u64 << (56 + ((hash >> 45) & 7))
}

#[inline(always)]
fn make_expect_kh3(klen: usize, h: u64) -> u64 {
    if klen <= MAX_ARENA_KLEN {
        ((klen as u64) << KLEN_SHIFT) | (h3_tag(h) << H3_SHIFT)
    } else {
        u64::MAX
    }
}

/// Fast 7-way SWAR match for `tag` (`0x00..=0x7F`).
#[inline(always)]
fn swar_match_tag(word: u64, tag: u8) -> u64 {
    let cmp = word ^ (SWAR_LO.wrapping_mul(tag as u64));
    cmp.wrapping_sub(SWAR_LO) & !cmp & SWAR_HI_7
}

/// Exact 7-way SWAR match for `CTRL_EMPTY` (0x80).
#[inline(always)]
fn swar_match_empty(word: u64) -> u64 {
    word & SWAR_HI_7
}

/// Exact 7-way SWAR match for FULL slots (`0x00..=0x7F`).
#[inline(always)]
fn swar_match_full(word: u64) -> u64 {
    (!word) & SWAR_HI_7
}

#[inline(always)]
unsafe fn fast_bytes_eq(a: *const u8, b: *const u8, len: usize) -> bool {
    unsafe {
        if len.wrapping_sub(8) <= 8 {
            let a0 = a.cast::<u64>().read_unaligned();
            let b0 = b.cast::<u64>().read_unaligned();
            let a1 = a.add(len - 8).cast::<u64>().read_unaligned();
            let b1 = b.add(len - 8).cast::<u64>().read_unaligned();
            return ((a0 ^ b0) | (a1 ^ b1)) == 0;
        }
        if len > 16 {
            if len <= 32 {
                let d0 = a.cast::<u64>().read_unaligned() ^ b.cast::<u64>().read_unaligned();
                let d1 = a.add(8).cast::<u64>().read_unaligned()
                    ^ b.add(8).cast::<u64>().read_unaligned();
                let d2 = a.add(len - 16).cast::<u64>().read_unaligned()
                    ^ b.add(len - 16).cast::<u64>().read_unaligned();
                let d3 = a.add(len - 8).cast::<u64>().read_unaligned()
                    ^ b.add(len - 8).cast::<u64>().read_unaligned();
                return ((d0 | d1) | (d2 | d3)) == 0;
            }
            let mut off = 0usize;
            while off + 8 <= len {
                if a.add(off).cast::<u64>().read_unaligned()
                    != b.add(off).cast::<u64>().read_unaligned()
                {
                    return false;
                }
                off += 8;
            }
            if off < len {
                return a.add(len - 8).cast::<u64>().read_unaligned()
                    == b.add(len - 8).cast::<u64>().read_unaligned();
            }
            return true;
        }
        if len >= 4 {
            let a0 = a.cast::<u32>().read_unaligned();
            let b0 = b.cast::<u32>().read_unaligned();
            let a1 = a.add(len - 4).cast::<u32>().read_unaligned();
            let b1 = b.add(len - 4).cast::<u32>().read_unaligned();
            return ((a0 ^ b0) | (a1 ^ b1)) == 0;
        }
        if len >= 2 {
            let a0 = a.cast::<u16>().read_unaligned();
            let b0 = b.cast::<u16>().read_unaligned();
            let a1 = a.add(len - 2).cast::<u16>().read_unaligned();
            let b1 = b.add(len - 2).cast::<u16>().read_unaligned();
            return ((a0 ^ b0) | (a1 ^ b1)) == 0;
        }
        len == 0 || *a == *b
    }
}

/// 64-byte cache-line-aligned bucket holding 7 control bytes + 1-byte overflow Bloom filter + 7 packed 8-byte slots.
#[repr(C, align(64))]
struct Bucket {
    ctrl: u64,
    slots: [u64; 7],
}

const _: () = assert!(core::mem::size_of::<Bucket>() == 64);

struct LargeEntry {
    key: Vec<u8>,
    val: Vec<u8>,
    expires_at_ms: Option<u64>,
}

#[inline(always)]
fn slot_off(raw: u64) -> usize {
    (raw & OFF_MASK) as usize
}

#[inline(always)]
fn slot_klen(raw: u64) -> usize {
    ((raw >> KLEN_SHIFT) & KLEN_MASK_U64) as usize
}

#[inline(always)]
fn slot_vlen(raw: u64) -> usize {
    (raw >> VLEN_SHIFT) as usize
}

#[inline(always)]
fn slot_is_large(raw: u64) -> bool {
    (raw & FLAG_LARGE) != 0
}

#[inline(always)]
fn slot_has_expiry(raw: u64) -> bool {
    (raw & FLAG_EXPIRY) != 0
}

/// Branchless offset of key inside arena entry: 8 if `FLAG_EXPIRY` is set, else 0.
#[inline(always)]
fn slot_exp_pad(raw: u64) -> usize {
    ((raw >> 44) & 8) as usize
}

#[inline(always)]
fn pack_arena_slot(off: usize, klen: usize, h3: u64, vlen: usize, has_exp: bool) -> u64 {
    (off as u64)
        | ((klen as u64) << KLEN_SHIFT)
        | (h3 << H3_SHIFT)
        | (if has_exp { FLAG_EXPIRY } else { 0 })
        | ((vlen as u64) << VLEN_SHIFT)
}

#[inline(always)]
fn pack_large_slot(idx: usize, h3: u64, has_exp: bool) -> u64 {
    (idx as u64) | (h3 << H3_SHIFT) | FLAG_LARGE | (if has_exp { FLAG_EXPIRY } else { 0 })
}

#[inline(always)]
fn buckets_layout(num_buckets: usize) -> Layout {
    Layout::from_size_align(num_buckets * 64, 64).unwrap()
}

#[inline(always)]
fn max_load(num_buckets: usize) -> usize {
    num_buckets * 6
}

/// Ring-0 in-memory key-value store backed by 64B cache-line-interleaved SWAR buckets + contiguous byte arena.
pub struct KvStore {
    buckets: *mut Bucket,
    bucket_mask: usize,
    num_buckets: usize,
    len: usize,
    growth_left: usize,
    used_bytes: usize,
    expiring_count: usize,
    arena: Vec<u8>,
    arena_dead: usize,
    large_entries: Vec<Option<LargeEntry>>,
}

unsafe impl Send for KvStore {}
unsafe impl Sync for KvStore {}

impl Default for KvStore {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Debug for KvStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KvStore")
            .field("len", &self.len)
            .field("used_bytes", &self.used_bytes)
            .finish()
    }
}

impl Drop for KvStore {
    fn drop(&mut self) {
        self.dealloc_table_only();
    }
}

impl KvStore {
    #[inline]
    pub fn new() -> Self {
        Self {
            buckets: ptr::null_mut(),
            bucket_mask: 0,
            num_buckets: 0,
            len: 0,
            growth_left: 0,
            used_bytes: 0,
            expiring_count: 0,
            arena: Vec::new(),
            arena_dead: 0,
            large_entries: Vec::new(),
        }
    }

    #[inline]
    pub fn len(&self) -> usize {
        self.len
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Approximate payload bytes (sum of live keys + values).
    #[inline]
    pub fn used_bytes(&self) -> usize {
        self.used_bytes
    }

    /// Pre-allocate hash table and byte arena in one shot before WAL replay.
    #[inline]
    pub(crate) fn reserve_for_replay(&mut self, est_entries: usize, est_arena_bytes: usize) {
        let total_needed = self.len.saturating_add(est_entries);
        if total_needed > 0 {
            if self.num_buckets == 0 {
                let min_b = total_needed.div_ceil(4).max(MIN_BUCKETS);
                let target_b = min_b.next_power_of_two();
                self.alloc_fresh_table(target_b);
            } else if est_entries > self.growth_left {
                let min_b = total_needed.div_ceil(4).max(self.num_buckets << 1);
                let target_b = min_b.next_power_of_two();
                self.rehash_to(target_b);
            }
        }
        if est_arena_bytes > self.arena.capacity() - self.arena.len() {
            self.arena.reserve(est_arena_bytes);
        }
    }

    /// Iterate over all non-expired entries (used for NVDIMM WAL compaction and `KEYS`).
    pub fn live_entries(&self, now_ms: u64) -> impl Iterator<Item = (&[u8], &[u8], Option<u64>)> {
        LiveEntriesIter {
            buckets: self.buckets,
            arena_ptr: self.arena.as_ptr(),
            large: self.large_entries.as_slice(),
            bucket: 0,
            num_buckets: self.num_buckets,
            cur_mask: 0,
            now_ms,
        }
    }

    #[inline]
    fn dealloc_table_only(&mut self) {
        if self.num_buckets != 0 {
            unsafe {
                dealloc(self.buckets.cast::<u8>(), buckets_layout(self.num_buckets));
            }
            self.buckets = ptr::null_mut();
            self.bucket_mask = 0;
            self.num_buckets = 0;
        }
    }

    fn alloc_fresh_table(&mut self, new_buckets: usize) {
        let layout = buckets_layout(new_buckets);
        let ptr = unsafe { alloc(layout).cast::<Bucket>() };
        if ptr.is_null() {
            handle_alloc_error(layout);
        }
        unsafe {
            for i in 0..new_buckets {
                (*ptr.add(i)).ctrl = EMPTY_CTRL_WORD;
            }
        }
        self.buckets = ptr;
        self.bucket_mask = new_buckets - 1;
        self.num_buckets = new_buckets;
        self.growth_left = max_load(new_buckets);
    }

    #[cold]
    #[inline(never)]
    fn grow_or_rehash(&mut self) {
        let new_buckets = if self.num_buckets == 0 {
            MIN_BUCKETS
        } else {
            self.num_buckets << 1
        };
        self.rehash_to(new_buckets);
    }

    #[cold]
    #[inline(never)]
    fn rehash_to(&mut self, new_buckets: usize) {
        let new_layout = buckets_layout(new_buckets);
        let new_ptr = unsafe { alloc(new_layout).cast::<Bucket>() };
        if new_ptr.is_null() {
            handle_alloc_error(new_layout);
        }
        unsafe {
            for i in 0..new_buckets {
                (*new_ptr.add(i)).ctrl = EMPTY_CTRL_WORD;
            }
        }
        let new_mask = new_buckets - 1;

        let old_buckets = self.num_buckets;
        let old_ptr = self.buckets;
        let arena_ptr = self.arena.as_ptr();

        if old_buckets != 0 {
            unsafe {
                for b in 0..old_buckets {
                    let bkt = &*old_ptr.add(b);
                    let mut full = swar_match_full(bkt.ctrl);
                    while full != 0 {
                        let lane = (full.trailing_zeros() >> 3) as usize;
                        full &= full - 1;
                        let raw = bkt.slots[lane];
                        let key = if !slot_is_large(raw) {
                            let off = slot_off(raw) + slot_exp_pad(raw);
                            slice::from_raw_parts(arena_ptr.add(off), slot_klen(raw))
                        } else {
                            self.large_entries[slot_off(raw)]
                                .as_ref()
                                .unwrap()
                                .key
                                .as_slice()
                        };
                        let h = hash_bytes(key);
                        let tag = h2_tag(h);
                        let bmask = bloom_mask(h);
                        let mut nb = (h as usize) & new_mask;
                        let mut step = 1usize;
                        loop {
                            let nbkt = &mut *new_ptr.add(nb);
                            let avail = swar_match_empty(nbkt.ctrl);
                            if avail != 0 {
                                let nlane = (avail.trailing_zeros() >> 3) as usize;
                                *(&mut nbkt.ctrl as *mut u64 as *mut u8).add(nlane) = tag;
                                nbkt.slots[nlane] = raw;
                                break;
                            }
                            nbkt.ctrl |= bmask;
                            nb = (nb + step) & new_mask;
                            step += 1;
                        }
                    }
                }
                dealloc(old_ptr.cast::<u8>(), buckets_layout(old_buckets));
            }
        }

        self.buckets = new_ptr;
        self.bucket_mask = new_mask;
        self.num_buckets = new_buckets;
        self.growth_left = max_load(new_buckets) - self.len;
    }

    #[cold]
    #[inline(never)]
    fn compact_arena(&mut self) {
        let live_est = self.arena.len().saturating_sub(self.arena_dead);
        let mut new_arena: Vec<u8> = Vec::with_capacity(live_est.max(256));
        let old_ptr = self.arena.as_ptr();
        let num_buckets = self.num_buckets;
        unsafe {
            for b in 0..num_buckets {
                let bkt = &mut *self.buckets.add(b);
                let mut full = swar_match_full(bkt.ctrl);
                while full != 0 {
                    let lane = (full.trailing_zeros() >> 3) as usize;
                    full &= full - 1;
                    let raw = bkt.slots[lane];
                    if !slot_is_large(raw) {
                        let pad = slot_exp_pad(raw);
                        let tot = pad + slot_klen(raw) + slot_vlen(raw);
                        let new_off = new_arena.len();
                        if new_arena.capacity() - new_off < tot {
                            new_arena.reserve(tot);
                        }
                        ptr::copy_nonoverlapping(
                            old_ptr.add(slot_off(raw)),
                            new_arena.as_mut_ptr().add(new_off),
                            tot,
                        );
                        new_arena.set_len(new_off + tot);
                        bkt.slots[lane] = (raw & !OFF_MASK) | (new_off as u64);
                    }
                }
            }
        }
        self.arena = new_arena;
        self.arena_dead = 0;
    }

    #[inline(always)]
    fn maybe_compact_arena(&mut self) {
        if self.arena_dead >= 16384 && self.arena_dead > (self.arena.len() >> 1) {
            self.compact_arena();
        }
    }

    #[inline(always)]
    fn arena_push_kv(&mut self, key: &[u8], val: &[u8], expires_at_ms: Option<u64>) -> usize {
        let klen = key.len();
        let vlen = val.len();
        let pad = if expires_at_ms.is_some() { 8 } else { 0 };
        let need = pad + klen + vlen;
        let off = self.arena.len();
        if self.arena.capacity() - off < need {
            self.arena.reserve(need.max(256));
        }
        unsafe {
            let mut dst = self.arena.as_mut_ptr().add(off);
            if let Some(dl) = expires_at_ms {
                dst.cast::<u64>().write_unaligned(dl);
                dst = dst.add(8);
            }
            if klen != 0 {
                ptr::copy_nonoverlapping(key.as_ptr(), dst, klen);
                dst = dst.add(klen);
            }
            if vlen != 0 {
                ptr::copy_nonoverlapping(val.as_ptr(), dst, vlen);
            }
            self.arena.set_len(off + need);
        }
        off
    }

    #[inline(always)]
    fn push_large(&mut self, key: Vec<u8>, val: Vec<u8>, expires_at_ms: Option<u64>) -> usize {
        let idx = self.large_entries.len();
        self.large_entries.push(Some(LargeEntry {
            key,
            val,
            expires_at_ms,
        }));
        idx
    }

    #[cold]
    #[inline(never)]
    fn slot_large_key_eq(&self, raw: u64, key: &[u8]) -> bool {
        let k = self.large_entries[slot_off(raw)]
            .as_ref()
            .unwrap()
            .key
            .as_slice();
        k.len() == key.len() && unsafe { fast_bytes_eq(k.as_ptr(), key.as_ptr(), k.len()) }
    }

    #[cold]
    #[inline(never)]
    fn slot_large_is_expired(&self, raw: u64, now_ms: u64) -> bool {
        match self.large_entries[slot_off(raw)]
            .as_ref()
            .unwrap()
            .expires_at_ms
        {
            Some(dl) => now_ms >= dl,
            None => false,
        }
    }

    #[cold]
    #[inline(never)]
    fn slot_large_val(&self, raw: u64) -> &[u8] {
        self.large_entries[slot_off(raw)]
            .as_ref()
            .unwrap()
            .val
            .as_slice()
    }

    /// Branchless expiry check for arena slots: avoids 50/50 branch mispredictions when half of keys have TTLs.
    #[inline(always)]
    unsafe fn arena_slot_is_expired(arena_ptr: *const u8, raw: u64, now_ms: u64) -> bool {
        unsafe {
            let dl_ptr = if slot_has_expiry(raw) {
                arena_ptr.add(slot_off(raw)).cast::<u64>()
            } else {
                &raw const U64_MAX_SENTINEL
            };
            let dl = dl_ptr.read_unaligned();
            now_ms >= dl && slot_has_expiry(raw)
        }
    }

    #[inline(always)]
    unsafe fn slot_is_expired(&self, raw: u64, now_ms: u64) -> bool {
        if !slot_is_large(raw) {
            unsafe { Self::arena_slot_is_expired(self.arena.as_ptr(), raw, now_ms) }
        } else {
            self.slot_large_is_expired(raw, now_ms)
        }
    }

    #[inline(always)]
    unsafe fn slot_expires_at(&self, raw: u64) -> Option<u64> {
        if !slot_has_expiry(raw) {
            return None;
        }
        unsafe {
            if !slot_is_large(raw) {
                Some(
                    self.arena
                        .as_ptr()
                        .add(slot_off(raw))
                        .cast::<u64>()
                        .read_unaligned(),
                )
            } else {
                self.large_entries[slot_off(raw)]
                    .as_ref()
                    .unwrap()
                    .expires_at_ms
            }
        }
    }

    #[inline(always)]
    unsafe fn slot_val_slice(&self, raw: u64) -> &[u8] {
        if !slot_is_large(raw) {
            unsafe {
                let off = slot_off(raw) + slot_exp_pad(raw) + slot_klen(raw);
                slice::from_raw_parts(self.arena.as_ptr().add(off), slot_vlen(raw))
            }
        } else {
            self.slot_large_val(raw)
        }
    }

    /// Cold continuation when first `h2` match in home bucket didn't hit (collision, large entry, or overflow).
    #[cold]
    #[inline(never)]
    fn find_slot_after_first(
        &self,
        key: &[u8],
        h: u64,
        tag: u8,
        b0: usize,
        word0: u64,
        mut m: u64,
    ) -> Option<(usize, usize, u64)> {
        let klen = key.len();
        let expect_kh3 = make_expect_kh3(klen, h);
        let arena_ptr = self.arena.as_ptr();
        unsafe {
            // Check first lane for large entry, then remaining lanes in home bucket
            let bkt0 = &*self.buckets.add(b0);
            let first_lane = (m.trailing_zeros() >> 3) as usize;
            let raw0 = bkt0.slots[first_lane];
            if slot_is_large(raw0) && self.slot_large_key_eq(raw0, key) {
                return Some((b0, first_lane, raw0));
            }
            m &= m - 1;
            while m != 0 {
                let lane = (m.trailing_zeros() >> 3) as usize;
                m &= m - 1;
                let raw = bkt0.slots[lane];
                if (raw & KH3_LARGE_MASK) == expect_kh3 {
                    let kp = arena_ptr.add(slot_off(raw) + slot_exp_pad(raw));
                    if fast_bytes_eq(kp, key.as_ptr(), klen) {
                        return Some((b0, lane, raw));
                    }
                } else if slot_is_large(raw) && self.slot_large_key_eq(raw, key) {
                    return Some((b0, lane, raw));
                }
            }
            if (word0 >> 56) == 0 {
                return None;
            }
            self.find_slot_overflow(key, h, tag, word0)
        }
    }

    /// Cold overflow probe path when home bucket's byte-7 overflow Bloom filter is non-zero.
    #[cold]
    #[inline(never)]
    fn find_slot_overflow(
        &self,
        key: &[u8],
        h: u64,
        tag: u8,
        word0: u64,
    ) -> Option<(usize, usize, u64)> {
        let bmask = bloom_mask(h);
        if (word0 & bmask) == 0 {
            return None;
        }
        let klen = key.len();
        let expect_kh3 = make_expect_kh3(klen, h);
        let mask = self.bucket_mask;
        let mut b = ((h as usize) + 1) & mask;
        let mut step = 2usize;
        let arena_ptr = self.arena.as_ptr();
        unsafe {
            loop {
                let bkt = &*self.buckets.add(b);
                let word = bkt.ctrl;
                let mut m = swar_match_tag(word, tag);
                while m != 0 {
                    let lane = (m.trailing_zeros() >> 3) as usize;
                    m &= m - 1;
                    let raw = bkt.slots[lane];
                    if (raw & KH3_LARGE_MASK) == expect_kh3 {
                        let kp = arena_ptr.add(slot_off(raw) + slot_exp_pad(raw));
                        if fast_bytes_eq(kp, key.as_ptr(), klen) {
                            return Some((b, lane, raw));
                        }
                    } else if slot_is_large(raw) && self.slot_large_key_eq(raw, key) {
                        return Some((b, lane, raw));
                    }
                }
                if (word & bmask) == 0 || step > mask {
                    return None;
                }
                b = (b + step) & mask;
                step += 1;
            }
        }
    }

    /// Loop-free peeled home-bucket lookup (96%+ hits/misses never touch a loop!).
    #[inline(always)]
    fn find_slot(&self, key: &[u8]) -> Option<(usize, usize, u64)> {
        if self.len == 0 {
            return None;
        }
        let h = hash_bytes(key);
        let tag = h2_tag(h);
        let b = (h as usize) & self.bucket_mask;
        unsafe {
            let bkt = &*self.buckets.add(b);
            let word = bkt.ctrl;
            let m = swar_match_tag(word, tag);
            if m != 0 {
                let lane = (m.trailing_zeros() >> 3) as usize;
                let raw = bkt.slots[lane];
                let klen = key.len();
                if (raw & KH3_LARGE_MASK) == make_expect_kh3(klen, h) {
                    let kp = self.arena.as_ptr().add(slot_off(raw) + slot_exp_pad(raw));
                    if fast_bytes_eq(kp, key.as_ptr(), klen) {
                        return Some((b, lane, raw));
                    }
                }
                return self.find_slot_after_first(key, h, tag, b, word, m);
            }
            if (word >> 56) == 0 {
                return None;
            }
            self.find_slot_overflow(key, h, tag, word)
        }
    }

    #[inline(always)]
    #[allow(clippy::type_complexity)]
    fn find_or_prepare_insert(
        &self,
        key: &[u8],
        h: u64,
    ) -> Result<(usize, usize, u64), (usize, usize, u8, usize)> {
        let tag = h2_tag(h);
        let b0 = (h as usize) & self.bucket_mask;
        unsafe {
            let bkt = &*self.buckets.add(b0);
            let word = bkt.ctrl;
            let m = swar_match_tag(word, tag);
            if m != 0 {
                let lane = (m.trailing_zeros() >> 3) as usize;
                let raw = bkt.slots[lane];
                let klen = key.len();
                if (raw & KH3_LARGE_MASK) == make_expect_kh3(klen, h) {
                    let kp = self.arena.as_ptr().add(slot_off(raw) + slot_exp_pad(raw));
                    if fast_bytes_eq(kp, key.as_ptr(), klen) {
                        return Ok((b0, lane, raw));
                    }
                }
                return self.find_or_prepare_insert_slow(key, h, tag, b0, word, m);
            }
            if (word >> 56) == 0 {
                let avail = swar_match_empty(word);
                if avail != 0 {
                    let lane = (avail.trailing_zeros() >> 3) as usize;
                    return Err((b0, lane, tag, 0));
                }
            }
            self.find_or_prepare_insert_slow(key, h, tag, b0, word, 0)
        }
    }

    #[cold]
    #[inline(never)]
    #[allow(clippy::type_complexity)]
    fn find_or_prepare_insert_slow(
        &self,
        key: &[u8],
        h: u64,
        tag: u8,
        b0: usize,
        word0: u64,
        mut m0: u64,
    ) -> Result<(usize, usize, u64), (usize, usize, u8, usize)> {
        let klen = key.len();
        let expect_kh3 = make_expect_kh3(klen, h);
        let bmask = bloom_mask(h);
        let mask = self.bucket_mask;
        let arena_ptr = self.arena.as_ptr();
        unsafe {
            if m0 != 0 {
                let bkt0 = &*self.buckets.add(b0);
                let first_lane = (m0.trailing_zeros() >> 3) as usize;
                let raw0 = bkt0.slots[first_lane];
                if slot_is_large(raw0) && self.slot_large_key_eq(raw0, key) {
                    return Ok((b0, first_lane, raw0));
                }
                m0 &= m0 - 1;
                while m0 != 0 {
                    let lane = (m0.trailing_zeros() >> 3) as usize;
                    m0 &= m0 - 1;
                    let raw = bkt0.slots[lane];
                    if (raw & KH3_LARGE_MASK) == expect_kh3 {
                        let kp = arena_ptr.add(slot_off(raw) + slot_exp_pad(raw));
                        if fast_bytes_eq(kp, key.as_ptr(), klen) {
                            return Ok((b0, lane, raw));
                        }
                    } else if slot_is_large(raw) && self.slot_large_key_eq(raw, key) {
                        return Ok((b0, lane, raw));
                    }
                }
            }

            let avail0 = swar_match_empty(word0);
            if (word0 & bmask) == 0 {
                if avail0 != 0 {
                    let lane = (avail0.trailing_zeros() >> 3) as usize;
                    return Err((b0, lane, tag, 0));
                }
                let mut b = b0;
                let mut step = 0usize;
                loop {
                    step += 1;
                    b = (b + step) & mask;
                    let nbkt = &*self.buckets.add(b);
                    let avail = swar_match_empty(nbkt.ctrl);
                    if avail != 0 {
                        let lane = (avail.trailing_zeros() >> 3) as usize;
                        return Err((b, lane, tag, step));
                    }
                }
            }

            let (mut first_empty_b, mut first_empty_lane, mut first_empty_step) = if avail0 != 0 {
                (b0, (avail0.trailing_zeros() >> 3) as usize, 0usize)
            } else {
                (usize::MAX, 0usize, 0usize)
            };
            let mut b = b0;
            let mut step = 0usize;
            loop {
                step += 1;
                b = (b + step) & mask;
                let bkt = &*self.buckets.add(b);
                let word = bkt.ctrl;
                let mut m = swar_match_tag(word, tag);
                while m != 0 {
                    let lane = (m.trailing_zeros() >> 3) as usize;
                    m &= m - 1;
                    let raw = bkt.slots[lane];
                    if (raw & KH3_LARGE_MASK) == expect_kh3 {
                        let kp = arena_ptr.add(slot_off(raw) + slot_exp_pad(raw));
                        if fast_bytes_eq(kp, key.as_ptr(), klen) {
                            return Ok((b, lane, raw));
                        }
                    } else if slot_is_large(raw) && self.slot_large_key_eq(raw, key) {
                        return Ok((b, lane, raw));
                    }
                }
                if first_empty_b == usize::MAX {
                    let avail = swar_match_empty(word);
                    if avail != 0 {
                        first_empty_b = b;
                        first_empty_lane = (avail.trailing_zeros() >> 3) as usize;
                        first_empty_step = step;
                    }
                }
                if (word & bmask) == 0 || step >= mask {
                    if first_empty_b != usize::MAX {
                        return Err((first_empty_b, first_empty_lane, tag, first_empty_step));
                    }
                    loop {
                        step += 1;
                        b = (b + step) & mask;
                        let nbkt = &*self.buckets.add(b);
                        let avail = swar_match_empty(nbkt.ctrl);
                        if avail != 0 {
                            let lane = (avail.trailing_zeros() >> 3) as usize;
                            return Err((b, lane, tag, step));
                        }
                    }
                }
            }
        }
    }

    #[inline(always)]
    fn find_insert_slot_absent(&self, h: u64) -> (usize, usize, u8, usize) {
        let tag = h2_tag(h);
        let mask = self.bucket_mask;
        let mut b = (h as usize) & mask;
        let mut step = 0usize;
        unsafe {
            loop {
                let bkt = &*self.buckets.add(b);
                let avail = swar_match_empty(bkt.ctrl);
                if avail != 0 {
                    let lane = (avail.trailing_zeros() >> 3) as usize;
                    return (b, lane, tag, step);
                }
                step += 1;
                b = (b + step) & mask;
            }
        }
    }

    #[inline(always)]
    unsafe fn mark_overflow_bloom(&mut self, h: u64, steps: usize) {
        let bmask = bloom_mask(h);
        let mask = self.bucket_mask;
        let home_b = (h as usize) & mask;
        unsafe {
            (*self.buckets.add(home_b)).ctrl |= bmask;
            if steps > 1 {
                self.mark_overflow_bloom_multi(home_b, bmask, steps);
            }
        }
    }

    #[cold]
    #[inline(never)]
    unsafe fn mark_overflow_bloom_multi(&mut self, mut b: usize, bmask: u64, steps: usize) {
        let mask = self.bucket_mask;
        unsafe {
            for s in 1..steps {
                b = (b + s) & mask;
                (*self.buckets.add(b)).ctrl |= bmask;
            }
        }
    }

    #[inline(always)]
    unsafe fn remove_at(&mut self, b: usize, lane: usize, raw: u64) {
        unsafe {
            let had_expiry = slot_has_expiry(raw);
            let removed_bytes = if !slot_is_large(raw) {
                let off = slot_off(raw);
                let pad = slot_exp_pad(raw);
                let klen = slot_klen(raw);
                let vlen = slot_vlen(raw);
                let kv_tot = klen + vlen;
                let arena_tot = pad + kv_tot;
                if off + arena_tot == self.arena.len() {
                    self.arena.set_len(off);
                } else {
                    self.arena_dead += arena_tot;
                }
                kv_tot
            } else {
                let entry = self.large_entries[slot_off(raw)].take().unwrap();
                entry.key.len().saturating_add(entry.val.len())
            };

            if had_expiry {
                self.expiring_count -= 1;
            }
            self.used_bytes = self.used_bytes.saturating_sub(removed_bytes);
            self.len -= 1;

            let bkt = &mut *self.buckets.add(b);
            *(&mut bkt.ctrl as *mut u64 as *mut u8).add(lane) = CTRL_EMPTY;
            self.growth_left += 1;

            if self.len == 0 {
                self.arena.clear();
                self.arena_dead = 0;
            } else {
                self.maybe_compact_arena();
            }
        }
    }

    #[cold]
    #[inline(never)]
    unsafe fn remove_at_cold(&mut self, b: usize, lane: usize, raw: u64) {
        unsafe {
            self.remove_at(b, lane, raw);
        }
    }

    /// Overwrite value + expiry in existing slot `(b, lane)` from borrowed slice `value`.
    #[inline(always)]
    #[allow(clippy::too_many_arguments)]
    unsafe fn overwrite_slot_slice(
        &mut self,
        b: usize,
        lane: usize,
        raw: u64,
        h: u64,
        key: &[u8],
        value: &[u8],
        expires_at_ms: Option<u64>,
    ) {
        unsafe {
            let had_exp = slot_has_expiry(raw);
            let new_has_exp = expires_at_ms.is_some();
            let new_vlen = value.len();

            if !slot_is_large(raw) {
                let off = slot_off(raw);
                let old_pad = slot_exp_pad(raw);
                let klen = slot_klen(raw);
                let old_vlen = slot_vlen(raw);
                let new_pad = if new_has_exp { 8 } else { 0 };

                if new_pad == old_pad && new_vlen <= old_vlen {
                    let base = self.arena.as_mut_ptr().add(off);
                    if let Some(dl) = expires_at_ms {
                        base.cast::<u64>().write_unaligned(dl);
                    }
                    if new_vlen != 0 {
                        ptr::copy_nonoverlapping(
                            value.as_ptr(),
                            base.add(old_pad + klen),
                            new_vlen,
                        );
                    }
                    let old_tot = old_pad + klen + old_vlen;
                    if off + old_tot == self.arena.len() {
                        self.arena.set_len(off + new_pad + klen + new_vlen);
                    } else {
                        self.arena_dead += old_vlen - new_vlen;
                    }
                    (*self.buckets.add(b)).slots[lane] =
                        (raw & 0x0000_FFFF_FFFF_FFFF) | ((new_vlen as u64) << VLEN_SHIFT);
                    self.used_bytes = self
                        .used_bytes
                        .saturating_sub(old_vlen)
                        .saturating_add(new_vlen);
                    return;
                }
            }
            self.overwrite_slot_slice_slow(b, lane, raw, h, key, value, expires_at_ms, had_exp);
        }
    }

    #[cold]
    #[inline(never)]
    #[allow(clippy::too_many_arguments)]
    unsafe fn overwrite_slot_slice_slow(
        &mut self,
        b: usize,
        lane: usize,
        raw: u64,
        h: u64,
        key: &[u8],
        value: &[u8],
        expires_at_ms: Option<u64>,
        had_exp: bool,
    ) {
        unsafe {
            let new_has_exp = expires_at_ms.is_some();
            let new_vlen = value.len();
            let old_vlen: usize;

            if !slot_is_large(raw) {
                let off = slot_off(raw);
                let old_pad = slot_exp_pad(raw);
                let klen = slot_klen(raw);
                old_vlen = slot_vlen(raw);
                let old_tot = old_pad + klen + old_vlen;
                let new_pad = if new_has_exp { 8 } else { 0 };
                let new_tot = new_pad + klen + new_vlen;

                if new_pad < old_pad && new_vlen <= old_vlen {
                    let base = self.arena.as_mut_ptr().add(off);
                    if klen != 0 {
                        ptr::copy(base.add(8), base, klen);
                    }
                    if new_vlen != 0 {
                        ptr::copy_nonoverlapping(value.as_ptr(), base.add(klen), new_vlen);
                    }
                    if off + old_tot == self.arena.len() {
                        self.arena.set_len(off + new_tot);
                    } else {
                        self.arena_dead += old_tot - new_tot;
                    }
                    (*self.buckets.add(b)).slots[lane] = ((raw & 0x0000_FFFF_FFFF_FFFF)
                        & !FLAG_EXPIRY)
                        | ((new_vlen as u64) << VLEN_SHIFT);
                } else if new_vlen <= MAX_ARENA_VLEN
                    && off + old_tot == self.arena.len()
                    && off.saturating_add(new_tot) <= MAX_ARENA_OFF
                {
                    if new_tot > old_tot {
                        let extra = new_tot - old_tot;
                        if self.arena.capacity() - self.arena.len() < extra {
                            self.arena.reserve(extra.max(256));
                        }
                    }
                    let base = self.arena.as_mut_ptr().add(off);
                    if new_pad != old_pad && klen != 0 {
                        ptr::copy(base.add(old_pad), base.add(new_pad), klen);
                    }
                    if let Some(dl) = expires_at_ms {
                        base.cast::<u64>().write_unaligned(dl);
                    }
                    if new_vlen != 0 {
                        ptr::copy_nonoverlapping(
                            value.as_ptr(),
                            base.add(new_pad + klen),
                            new_vlen,
                        );
                    }
                    self.arena.set_len(off + new_tot);
                    (*self.buckets.add(b)).slots[lane] =
                        pack_arena_slot(off, klen, h3_tag(h), new_vlen, new_has_exp);
                } else if new_vlen <= MAX_ARENA_VLEN
                    && self.arena.len().saturating_add(new_tot) <= MAX_ARENA_OFF
                {
                    let new_off = self.arena_push_kv(key, value, expires_at_ms);
                    self.arena_dead += old_tot;
                    (*self.buckets.add(b)).slots[lane] =
                        pack_arena_slot(new_off, klen, h3_tag(h), new_vlen, new_has_exp);
                    self.maybe_compact_arena();
                } else {
                    let large_idx = self.push_large(key.to_vec(), value.to_vec(), expires_at_ms);
                    self.arena_dead += old_tot;
                    (*self.buckets.add(b)).slots[lane] =
                        pack_large_slot(large_idx, h3_tag(h), new_has_exp);
                    self.maybe_compact_arena();
                }
            } else {
                let entry = self.large_entries[slot_off(raw)].as_mut().unwrap();
                old_vlen = entry.val.len();
                entry.val.clear();
                entry.val.extend_from_slice(value);
                entry.expires_at_ms = expires_at_ms;
                let s = &mut (*self.buckets.add(b)).slots[lane];
                if new_has_exp {
                    *s |= FLAG_EXPIRY;
                } else {
                    *s &= !FLAG_EXPIRY;
                }
            }

            match (had_exp, new_has_exp) {
                (false, true) => self.expiring_count += 1,
                (true, false) => self.expiring_count -= 1,
                _ => {}
            }
            self.used_bytes = self
                .used_bytes
                .saturating_sub(old_vlen)
                .saturating_add(new_vlen);
        }
    }

    #[inline(always)]
    #[allow(clippy::too_many_arguments)]
    unsafe fn insert_new_slice(
        &mut self,
        b: usize,
        lane: usize,
        tag: u8,
        steps: usize,
        h: u64,
        key: &[u8],
        value: &[u8],
        expires_at_ms: Option<u64>,
    ) {
        unsafe {
            if steps != 0 {
                self.mark_overflow_bloom(h, steps);
            }
            let klen = key.len();
            let vlen = value.len();
            let has_exp = expires_at_ms.is_some();
            let pad = if has_exp { 8 } else { 0 };
            let raw = if klen <= MAX_ARENA_KLEN
                && vlen <= MAX_ARENA_VLEN
                && self
                    .arena
                    .len()
                    .saturating_add(pad)
                    .saturating_add(klen)
                    .saturating_add(vlen)
                    <= MAX_ARENA_OFF
            {
                let off = self.arena_push_kv(key, value, expires_at_ms);
                pack_arena_slot(off, klen, h3_tag(h), vlen, has_exp)
            } else {
                let large_idx = self.push_large(key.to_vec(), value.to_vec(), expires_at_ms);
                pack_large_slot(large_idx, h3_tag(h), has_exp)
            };
            let bkt = &mut *self.buckets.add(b);
            bkt.slots[lane] = raw;
            *(&mut bkt.ctrl as *mut u64 as *mut u8).add(lane) = tag;
            if has_exp {
                self.expiring_count += 1;
            }
            self.growth_left -= 1;
            self.len += 1;
            self.used_bytes = self.used_bytes.saturating_add(klen.saturating_add(vlen));
        }
    }

    #[cold]
    #[inline(never)]
    unsafe fn replay_verified_wal_fallback(
        &mut self,
        base_ptr: *const u8,
        mut cur: usize,
        end: usize,
        now_ms: u64,
    ) {
        unsafe {
            while cur < end {
                let rp2 = base_ptr.add(cur);
                let hdr2 = u64::from_le(rp2.cast::<u64>().read_unaligned());
                let op2 = hdr2 as u8;
                let flags2 = (hdr2 >> 8) as u8;
                let klen2 = ((hdr2 >> 16) & 0xFFFF) as usize;
                let vlen2 = (hdr2 >> 32) as usize;
                let (doff2, ttl2) = if (flags2 & 1) != 0 {
                    (
                        16usize,
                        Some(u64::from_le(rp2.add(8).cast::<u64>().read_unaligned())),
                    )
                } else {
                    (8usize, None)
                };
                let kv2 = slice::from_raw_parts(rp2.add(doff2), klen2 + vlen2);
                cur += doff2 + klen2 + vlen2 + 4;
                if op2 == 1 {
                    self.set_kv_contiguous_always(kv2, klen2, ttl2, now_ms);
                } else if op2 == 2 {
                    self.del(&kv2[..klen2], now_ms);
                } else if op2 == 3 {
                    self.flush();
                }
            }
        }
    }

    /// Tight register-resident batch replay over already CRC32-verified WAL bytes `buf[start..end]`.
    pub(crate) fn replay_verified_wal(
        &mut self,
        buf: &[u8],
        start: usize,
        end: usize,
        live_sets: usize,
        now_ms: u64,
    ) {
        let wal_span = end - start;
        self.reserve_for_replay(live_sets, wal_span);

        let base_ptr = buf.as_ptr();
        if self.num_buckets == 0 {
            unsafe {
                self.replay_verified_wal_fallback(base_ptr, start, end, now_ms);
            }
            return;
        }
        let mut cur = start;

        let buckets = self.buckets;
        let bmask_idx = self.bucket_mask;
        let arena_ptr = self.arena.as_mut_ptr();
        let arena_cap = self.arena.capacity();
        let mut arena_len = self.arena.len();
        let arena_safe = wal_span <= arena_cap - arena_len
            && arena_len.saturating_add(wal_span) <= MAX_ARENA_OFF;
        let mut len = self.len;
        let mut growth_left = self.growth_left;
        let mut used_bytes = self.used_bytes;
        let mut expiring_count = self.expiring_count;
        let mut arena_dead = self.arena_dead;

        unsafe {
            while cur < end {
                let rp = base_ptr.add(cur);
                let hdr = u64::from_le(rp.cast::<u64>().read_unaligned());
                let op = hdr as u8;
                let flags = (hdr >> 8) as u8;
                let klen = ((hdr >> 16) & 0xFFFF) as usize;
                let vlen = (hdr >> 32) as usize;
                let has_ttl = (flags & 1) != 0;
                let (data_off, ttl_ms) = if has_ttl {
                    let t = u64::from_le(rp.add(8).cast::<u64>().read_unaligned());
                    (16usize, Some(t))
                } else {
                    (8usize, None)
                };
                let kv_len = klen + vlen;
                let kv_ptr = rp.add(data_off);
                cur += data_off + kv_len + 4;

                if op == 1 {
                    let key = slice::from_raw_parts(kv_ptr, klen);
                    let h = hash_bytes(key);
                    let tag = h2_tag(h);
                    let b0 = (h as usize) & bmask_idx;
                    let bkt = &mut *buckets.add(b0);
                    let word = bkt.ctrl;
                    let pad = if has_ttl { 8 } else { 0 };
                    let need = pad + kv_len;

                    if arena_safe && klen <= MAX_ARENA_KLEN && vlen <= MAX_ARENA_VLEN {
                        let m = swar_match_tag(word, tag);
                        if m == 0 && (word >> 56) == 0 {
                            let avail = swar_match_empty(word);
                            if avail != 0 {
                                let lane = (avail.trailing_zeros() >> 3) as usize;
                                let off = arena_len;
                                let mut dst = arena_ptr.add(off);
                                if let Some(ms) = ttl_ms {
                                    dst.cast::<u64>().write_unaligned(now_ms.saturating_add(ms));
                                    dst = dst.add(8);
                                    expiring_count += 1;
                                }
                                if kv_len != 0 {
                                    ptr::copy_nonoverlapping(kv_ptr, dst, kv_len);
                                }
                                arena_len = off + need;
                                bkt.slots[lane] =
                                    pack_arena_slot(off, klen, h3_tag(h), vlen, has_ttl);
                                *(&mut bkt.ctrl as *mut u64 as *mut u8).add(lane) = tag;
                                growth_left -= 1;
                                len += 1;
                                used_bytes += kv_len;
                                continue;
                            }
                        } else if m != 0 {
                            // Fast in-register overwrite check for home-bucket existing key!
                            let lane = (m.trailing_zeros() >> 3) as usize;
                            let raw = bkt.slots[lane];
                            let expect_kh3 =
                                ((klen as u64) << KLEN_SHIFT) | (h3_tag(h) << H3_SHIFT);
                            if (raw & KH3_LARGE_MASK) == expect_kh3 {
                                let off = slot_off(raw);
                                let old_pad = slot_exp_pad(raw);
                                if fast_bytes_eq(arena_ptr.add(off + old_pad), kv_ptr, klen) {
                                    let old_vlen = slot_vlen(raw);
                                    if pad == old_pad && vlen <= old_vlen {
                                        let base = arena_ptr.add(off);
                                        if let Some(ms) = ttl_ms {
                                            base.cast::<u64>()
                                                .write_unaligned(now_ms.saturating_add(ms));
                                        }
                                        if vlen != 0 {
                                            ptr::copy_nonoverlapping(
                                                kv_ptr.add(klen),
                                                base.add(old_pad + klen),
                                                vlen,
                                            );
                                        }
                                        arena_dead += old_vlen - vlen;
                                        bkt.slots[lane] = (raw & 0x0000_FFFF_FFFF_FFFF)
                                            | ((vlen as u64) << VLEN_SHIFT);
                                        used_bytes = used_bytes - old_vlen + vlen;
                                        continue;
                                    } else {
                                        // Append new entry in pre-reserved arena directly in registers!
                                        let old_had_exp = slot_has_expiry(raw);
                                        let new_off = arena_len;
                                        let mut dst = arena_ptr.add(new_off);
                                        if let Some(ms) = ttl_ms {
                                            dst.cast::<u64>()
                                                .write_unaligned(now_ms.saturating_add(ms));
                                            dst = dst.add(8);
                                        }
                                        if kv_len != 0 {
                                            ptr::copy_nonoverlapping(kv_ptr, dst, kv_len);
                                        }
                                        arena_len = new_off + need;
                                        arena_dead += old_pad + klen + old_vlen;
                                        bkt.slots[lane] = pack_arena_slot(
                                            new_off,
                                            klen,
                                            h3_tag(h),
                                            vlen,
                                            has_ttl,
                                        );
                                        match (old_had_exp, has_ttl) {
                                            (false, true) => expiring_count += 1,
                                            (true, false) => expiring_count -= 1,
                                            _ => {}
                                        }
                                        used_bytes = used_bytes - old_vlen + vlen;
                                        continue;
                                    }
                                }
                            }
                        }
                    }

                    // Cold fallback for overflow / tag collision / large entry
                    self.arena.set_len(arena_len);
                    self.len = len;
                    self.growth_left = growth_left;
                    self.used_bytes = used_bytes;
                    self.expiring_count = expiring_count;
                    self.arena_dead = arena_dead;

                    let kv = slice::from_raw_parts(kv_ptr, kv_len);
                    self.set_kv_contiguous_always(kv, klen, ttl_ms, now_ms);

                    if self.buckets != buckets
                        || self.arena.as_mut_ptr() != arena_ptr
                        || self.arena.capacity() < arena_cap
                    {
                        self.replay_verified_wal_fallback(base_ptr, cur, end, now_ms);
                        return;
                    }
                    arena_len = self.arena.len();
                    len = self.len;
                    growth_left = self.growth_left;
                    used_bytes = self.used_bytes;
                    expiring_count = self.expiring_count;
                    arena_dead = self.arena_dead;
                } else if op == 2 {
                    // Fast in-register home-bucket delete!
                    let key = slice::from_raw_parts(kv_ptr, klen);
                    let h = hash_bytes(key);
                    let tag = h2_tag(h);
                    let b0 = (h as usize) & bmask_idx;
                    let bkt = &mut *buckets.add(b0);
                    let word = bkt.ctrl;
                    let m = swar_match_tag(word, tag);
                    if m == 0 && (word >> 56) == 0 {
                        continue;
                    }
                    if m != 0 && klen <= MAX_ARENA_KLEN {
                        let lane = (m.trailing_zeros() >> 3) as usize;
                        let raw = bkt.slots[lane];
                        let expect_kh3 = ((klen as u64) << KLEN_SHIFT) | (h3_tag(h) << H3_SHIFT);
                        if (raw & KH3_LARGE_MASK) == expect_kh3 {
                            let off = slot_off(raw);
                            let pad = slot_exp_pad(raw);
                            if fast_bytes_eq(arena_ptr.add(off + pad), kv_ptr, klen) {
                                let vlen_old = slot_vlen(raw);
                                let kv_tot = klen + vlen_old;
                                arena_dead += pad + kv_tot;
                                if slot_has_expiry(raw) {
                                    expiring_count -= 1;
                                }
                                used_bytes = used_bytes.saturating_sub(kv_tot);
                                len -= 1;
                                *(&mut bkt.ctrl as *mut u64 as *mut u8).add(lane) = CTRL_EMPTY;
                                growth_left += 1;
                                continue;
                            }
                        }
                    }
                    self.arena.set_len(arena_len);
                    self.len = len;
                    self.growth_left = growth_left;
                    self.used_bytes = used_bytes;
                    self.expiring_count = expiring_count;
                    self.arena_dead = arena_dead;
                    self.del(key, now_ms);
                    if self.buckets != buckets
                        || self.arena.as_mut_ptr() != arena_ptr
                        || self.arena.capacity() < arena_cap
                    {
                        self.replay_verified_wal_fallback(base_ptr, cur, end, now_ms);
                        return;
                    }
                    arena_len = self.arena.len();
                    len = self.len;
                    growth_left = self.growth_left;
                    used_bytes = self.used_bytes;
                    expiring_count = self.expiring_count;
                    arena_dead = self.arena_dead;
                }
            }

            self.arena.set_len(arena_len);
            self.len = len;
            self.growth_left = growth_left;
            self.used_bytes = used_bytes;
            self.expiring_count = expiring_count;
            self.arena_dead = arena_dead;
            if self.len == 0 {
                self.arena.clear();
                self.arena_dead = 0;
            }
        }
    }

    /// Specialized `SetMode::Always` insertion path for WAL/replication where `key` and `val` are contiguous.
    #[inline]
    pub(crate) fn set_kv_contiguous_always(
        &mut self,
        kv: &[u8],
        klen: usize,
        ttl_ms: Option<u64>,
        now_ms: u64,
    ) {
        let key = &kv[..klen];
        let value = &kv[klen..];
        let expires_at_ms = ttl_ms.map(|ms| now_ms.saturating_add(ms));
        if self.num_buckets == 0 {
            self.grow_or_rehash();
        }
        let h = hash_bytes(key);
        match self.find_or_prepare_insert(key, h) {
            Ok((b, lane, raw)) => unsafe {
                self.overwrite_slot_slice(b, lane, raw, h, key, value, expires_at_ms);
            },
            Err((mut b, mut lane, mut tag, mut steps)) => {
                if self.growth_left == 0 {
                    self.grow_or_rehash();
                    let (nb, nl, nt, ns) = self.find_insert_slot_absent(h);
                    b = nb;
                    lane = nl;
                    tag = nt;
                    steps = ns;
                }
                unsafe {
                    if steps != 0 {
                        self.mark_overflow_bloom(h, steps);
                    }
                    let vlen = value.len();
                    let has_exp = expires_at_ms.is_some();
                    let pad = if has_exp { 8 } else { 0 };
                    let need = pad + kv.len();
                    let raw = if klen <= MAX_ARENA_KLEN
                        && vlen <= MAX_ARENA_VLEN
                        && self.arena.len().saturating_add(need) <= MAX_ARENA_OFF
                    {
                        let off = self.arena.len();
                        if self.arena.capacity() - off < need {
                            self.arena.reserve(need.max(256));
                        }
                        let mut dst = self.arena.as_mut_ptr().add(off);
                        if let Some(dl) = expires_at_ms {
                            dst.cast::<u64>().write_unaligned(dl);
                            dst = dst.add(8);
                        }
                        if !kv.is_empty() {
                            ptr::copy_nonoverlapping(kv.as_ptr(), dst, kv.len());
                        }
                        self.arena.set_len(off + need);
                        pack_arena_slot(off, klen, h3_tag(h), vlen, has_exp)
                    } else {
                        let large_idx =
                            self.push_large(key.to_vec(), value.to_vec(), expires_at_ms);
                        pack_large_slot(large_idx, h3_tag(h), has_exp)
                    };
                    let bkt = &mut *self.buckets.add(b);
                    bkt.slots[lane] = raw;
                    *(&mut bkt.ctrl as *mut u64 as *mut u8).add(lane) = tag;
                    if has_exp {
                        self.expiring_count += 1;
                    }
                    self.growth_left -= 1;
                    self.len += 1;
                    self.used_bytes = self.used_bytes.saturating_add(kv.len());
                }
            }
        }
    }

    /// Loop-free peeled home-bucket read: returns `None` if absent, `Some(Ok(val))` if live, or `Some(Err(()))` if expired.
    #[inline(always)]
    pub fn get_checked(&self, key: &[u8], now_ms: u64) -> Option<Result<&[u8], ()>> {
        if self.len == 0 {
            return None;
        }
        let h = hash_bytes(key);
        let tag = h2_tag(h);
        let b = (h as usize) & self.bucket_mask;
        unsafe {
            let bkt = &*self.buckets.add(b);
            let word = bkt.ctrl;
            let m = swar_match_tag(word, tag);
            if m != 0 {
                let lane = (m.trailing_zeros() >> 3) as usize;
                let raw = bkt.slots[lane];
                let klen = key.len();
                if (raw & KH3_LARGE_MASK) == make_expect_kh3(klen, h) {
                    let arena_ptr = self.arena.as_ptr();
                    let kp = arena_ptr.add(slot_off(raw) + slot_exp_pad(raw));
                    if fast_bytes_eq(kp, key.as_ptr(), klen) {
                        if Self::arena_slot_is_expired(arena_ptr, raw, now_ms) {
                            return Some(Err(()));
                        }
                        return Some(Ok(slice::from_raw_parts(kp.add(klen), slot_vlen(raw))));
                    }
                }
                return self.get_checked_slow(key, h, tag, b, word, m, now_ms);
            }
            if (word >> 56) == 0 {
                return None;
            }
            self.get_checked_overflow(key, h, tag, word, now_ms)
        }
    }

    #[cold]
    #[inline(never)]
    #[allow(clippy::too_many_arguments)]
    fn get_checked_slow(
        &self,
        key: &[u8],
        h: u64,
        tag: u8,
        b0: usize,
        word0: u64,
        m: u64,
        now_ms: u64,
    ) -> Option<Result<&[u8], ()>> {
        let (_, _, raw) = self.find_slot_after_first(key, h, tag, b0, word0, m)?;
        unsafe {
            if self.slot_is_expired(raw, now_ms) {
                Some(Err(()))
            } else {
                Some(Ok(self.slot_val_slice(raw)))
            }
        }
    }

    #[cold]
    #[inline(never)]
    fn get_checked_overflow(
        &self,
        key: &[u8],
        h: u64,
        tag: u8,
        word0: u64,
        now_ms: u64,
    ) -> Option<Result<&[u8], ()>> {
        let (_, _, raw) = self.find_slot_overflow(key, h, tag, word0)?;
        unsafe {
            if self.slot_is_expired(raw, now_ms) {
                Some(Err(()))
            } else {
                Some(Ok(self.slot_val_slice(raw)))
            }
        }
    }

    /// Loop-free peeled home-bucket read with outlined cold paths for clean inlining & OOO MLP.
    #[inline(always)]
    pub fn get(&mut self, key: &[u8], now_ms: u64) -> Option<&[u8]> {
        if self.len == 0 {
            return None;
        }
        let h = hash_bytes(key);
        let tag = h2_tag(h);
        let b = (h as usize) & self.bucket_mask;
        unsafe {
            let bkt = &*self.buckets.add(b);
            let word = bkt.ctrl;
            let m = swar_match_tag(word, tag);
            if m != 0 {
                let lane = (m.trailing_zeros() >> 3) as usize;
                let raw = bkt.slots[lane];
                let klen = key.len();
                if (raw & KH3_LARGE_MASK) == make_expect_kh3(klen, h) {
                    let arena_ptr = self.arena.as_ptr();
                    let kp = arena_ptr.add(slot_off(raw) + slot_exp_pad(raw));
                    if fast_bytes_eq(kp, key.as_ptr(), klen) {
                        if Self::arena_slot_is_expired(arena_ptr, raw, now_ms) {
                            self.remove_at_cold(b, lane, raw);
                            return None;
                        }
                        return Some(slice::from_raw_parts(kp.add(klen), slot_vlen(raw)));
                    }
                }
                return self.get_slow(key, h, tag, b, word, m, now_ms);
            }
            if (word >> 56) == 0 {
                return None;
            }
            self.get_overflow(key, h, tag, word, now_ms)
        }
    }

    #[cold]
    #[inline(never)]
    #[allow(clippy::too_many_arguments)]
    fn get_slow(
        &mut self,
        key: &[u8],
        h: u64,
        tag: u8,
        b0: usize,
        word0: u64,
        m: u64,
        now_ms: u64,
    ) -> Option<&[u8]> {
        let (b, lane, raw) = self.find_slot_after_first(key, h, tag, b0, word0, m)?;
        unsafe {
            if self.slot_is_expired(raw, now_ms) {
                self.remove_at(b, lane, raw);
                return None;
            }
            Some(self.slot_val_slice(raw))
        }
    }

    #[cold]
    #[inline(never)]
    fn get_overflow(
        &mut self,
        key: &[u8],
        h: u64,
        tag: u8,
        word0: u64,
        now_ms: u64,
    ) -> Option<&[u8]> {
        let (b, lane, raw) = self.find_slot_overflow(key, h, tag, word0)?;
        unsafe {
            if self.slot_is_expired(raw, now_ms) {
                self.remove_at(b, lane, raw);
                return None;
            }
            Some(self.slot_val_slice(raw))
        }
    }

    #[inline(always)]
    pub fn exists(&mut self, key: &[u8], now_ms: u64) -> bool {
        let Some((b, lane, raw)) = self.find_slot(key) else {
            return false;
        };
        unsafe {
            if self.slot_is_expired(raw, now_ms) {
                self.remove_at_cold(b, lane, raw);
                false
            } else {
                true
            }
        }
    }

    /// Insert or overwrite `key` from borrowed slices, reusing existing buffer capacity on update.
    #[inline]
    pub fn set_slice(
        &mut self,
        key: &[u8],
        value: &[u8],
        ttl_ms: Option<u64>,
        mode: SetMode,
        now_ms: u64,
    ) -> SetOutcome {
        let expires_at_ms = ttl_ms.map(|ms| now_ms.saturating_add(ms));
        if self.num_buckets == 0 {
            if mode == SetMode::OnlyIfExists {
                return SetOutcome::SkippedCondition;
            }
            self.grow_or_rehash();
        }
        let h = hash_bytes(key);
        match self.find_or_prepare_insert(key, h) {
            Ok((b, lane, raw)) => unsafe {
                if mode != SetMode::Always {
                    let live = !self.slot_is_expired(raw, now_ms);
                    match mode {
                        SetMode::OnlyIfAbsent if live => return SetOutcome::SkippedCondition,
                        SetMode::OnlyIfExists if !live => {
                            self.remove_at_cold(b, lane, raw);
                            return SetOutcome::SkippedCondition;
                        }
                        _ => {}
                    }
                }
                self.overwrite_slot_slice(b, lane, raw, h, key, value, expires_at_ms);
                SetOutcome::Written
            },
            Err((mut b, mut lane, mut tag, mut steps)) => {
                if mode == SetMode::OnlyIfExists {
                    return SetOutcome::SkippedCondition;
                }
                if self.growth_left == 0 {
                    self.grow_or_rehash();
                    let (nb, nl, nt, ns) = self.find_insert_slot_absent(h);
                    b = nb;
                    lane = nl;
                    tag = nt;
                    steps = ns;
                }
                unsafe {
                    self.insert_new_slice(b, lane, tag, steps, h, key, value, expires_at_ms);
                }
                SetOutcome::Written
            }
        }
    }

    pub fn set(
        &mut self,
        key: Vec<u8>,
        value: Vec<u8>,
        ttl_ms: Option<u64>,
        mode: SetMode,
        now_ms: u64,
    ) -> SetOutcome {
        if key.len() <= MAX_ARENA_KLEN && value.len() <= MAX_ARENA_VLEN {
            return self.set_slice(key.as_slice(), value.as_slice(), ttl_ms, mode, now_ms);
        }
        let expires_at_ms = ttl_ms.map(|ms| now_ms.saturating_add(ms));
        if self.num_buckets == 0 {
            if mode == SetMode::OnlyIfExists {
                return SetOutcome::SkippedCondition;
            }
            self.grow_or_rehash();
        }
        let h = hash_bytes(key.as_slice());
        match self.find_or_prepare_insert(key.as_slice(), h) {
            Ok((b, lane, raw)) => unsafe {
                let live = !self.slot_is_expired(raw, now_ms);
                match mode {
                    SetMode::OnlyIfAbsent if live => return SetOutcome::SkippedCondition,
                    SetMode::OnlyIfExists if !live => {
                        self.remove_at_cold(b, lane, raw);
                        return SetOutcome::SkippedCondition;
                    }
                    _ => {}
                }
                let had_exp = slot_has_expiry(raw);
                let new_has_exp = expires_at_ms.is_some();
                let new_vlen = value.len();
                let old_vlen = if !slot_is_large(raw) {
                    let old_tot = slot_exp_pad(raw) + slot_klen(raw) + slot_vlen(raw);
                    let ov = slot_vlen(raw);
                    let large_idx = self.push_large(key, value, expires_at_ms);
                    self.arena_dead += old_tot;
                    (*self.buckets.add(b)).slots[lane] =
                        pack_large_slot(large_idx, h3_tag(h), new_has_exp);
                    self.maybe_compact_arena();
                    ov
                } else {
                    let entry = self.large_entries[slot_off(raw)].as_mut().unwrap();
                    let ov = entry.val.len();
                    entry.val = value;
                    entry.expires_at_ms = expires_at_ms;
                    let s = &mut (*self.buckets.add(b)).slots[lane];
                    if new_has_exp {
                        *s |= FLAG_EXPIRY;
                    } else {
                        *s &= !FLAG_EXPIRY;
                    }
                    ov
                };
                match (had_exp, new_has_exp) {
                    (false, true) => self.expiring_count += 1,
                    (true, false) => self.expiring_count -= 1,
                    _ => {}
                }
                self.used_bytes = self
                    .used_bytes
                    .saturating_sub(old_vlen)
                    .saturating_add(new_vlen);
                SetOutcome::Written
            },
            Err((mut b, mut lane, mut tag, mut steps)) => {
                if mode == SetMode::OnlyIfExists {
                    return SetOutcome::SkippedCondition;
                }
                if self.growth_left == 0 {
                    self.grow_or_rehash();
                    let (nb, nl, nt, ns) = self.find_insert_slot_absent(h);
                    b = nb;
                    lane = nl;
                    tag = nt;
                    steps = ns;
                }
                let added = key.len().saturating_add(value.len());
                let has_exp = expires_at_ms.is_some();
                let large_idx = self.push_large(key, value, expires_at_ms);
                unsafe {
                    if steps != 0 {
                        self.mark_overflow_bloom(h, steps);
                    }
                    let bkt = &mut *self.buckets.add(b);
                    bkt.slots[lane] = pack_large_slot(large_idx, h3_tag(h), has_exp);
                    *(&mut bkt.ctrl as *mut u64 as *mut u8).add(lane) = tag;
                    if has_exp {
                        self.expiring_count += 1;
                    }
                    self.growth_left -= 1;
                    self.len += 1;
                    self.used_bytes = self.used_bytes.saturating_add(added);
                }
                SetOutcome::Written
            }
        }
    }

    #[inline(always)]
    pub fn del(&mut self, key: &[u8], now_ms: u64) -> bool {
        let Some((b, lane, raw)) = self.find_slot(key) else {
            return false;
        };
        unsafe {
            let live = !self.slot_is_expired(raw, now_ms);
            self.remove_at(b, lane, raw);
            live
        }
    }

    #[inline]
    pub fn expire(&mut self, key: &[u8], ttl_ms: u64, now_ms: u64) -> bool {
        let Some((b, lane, raw)) = self.find_slot(key) else {
            return false;
        };
        unsafe {
            if self.slot_is_expired(raw, now_ms) {
                self.remove_at_cold(b, lane, raw);
                return false;
            }
            if ttl_ms == 0 {
                self.remove_at_cold(b, lane, raw);
                return true;
            }
            let dl = now_ms.saturating_add(ttl_ms);
            if !slot_is_large(raw) {
                if slot_has_expiry(raw) {
                    self.arena
                        .as_mut_ptr()
                        .add(slot_off(raw))
                        .cast::<u64>()
                        .write_unaligned(dl);
                } else {
                    self.upgrade_arena_expiry(b, lane, raw, dl);
                }
            } else {
                if !slot_has_expiry(raw) {
                    self.expiring_count += 1;
                    (*self.buckets.add(b)).slots[lane] = raw | FLAG_EXPIRY;
                }
                self.large_entries[slot_off(raw)]
                    .as_mut()
                    .unwrap()
                    .expires_at_ms = Some(dl);
            }
            true
        }
    }

    #[cold]
    #[inline(never)]
    unsafe fn upgrade_arena_expiry(&mut self, b: usize, lane: usize, raw: u64, dl: u64) {
        unsafe {
            let old_off = slot_off(raw);
            let klen = slot_klen(raw);
            let vlen = slot_vlen(raw);
            let kv_len = klen + vlen;
            let new_tot = 8 + kv_len;
            if old_off + kv_len == self.arena.len()
                && old_off.saturating_add(new_tot) <= MAX_ARENA_OFF
            {
                if self.arena.capacity() - self.arena.len() < 8 {
                    self.arena.reserve(256);
                }
                let base = self.arena.as_mut_ptr().add(old_off);
                if kv_len != 0 {
                    ptr::copy(base, base.add(8), kv_len);
                }
                base.cast::<u64>().write_unaligned(dl);
                self.arena.set_len(old_off + new_tot);
                (*self.buckets.add(b)).slots[lane] = raw | FLAG_EXPIRY;
            } else if self.arena.len().saturating_add(new_tot) <= MAX_ARENA_OFF {
                if self.arena.capacity() - self.arena.len() < new_tot {
                    self.arena.reserve(new_tot.max(256));
                }
                let new_off = self.arena.len();
                let dst = self.arena.as_mut_ptr().add(new_off);
                dst.cast::<u64>().write_unaligned(dl);
                if kv_len != 0 {
                    let src = self.arena.as_ptr().add(old_off);
                    ptr::copy_nonoverlapping(src, dst.add(8), kv_len);
                }
                self.arena.set_len(new_off + new_tot);
                self.arena_dead += kv_len;
                (*self.buckets.add(b)).slots[lane] =
                    (raw & !OFF_MASK) | (new_off as u64) | FLAG_EXPIRY;
                self.maybe_compact_arena();
            } else {
                let k = slice::from_raw_parts(self.arena.as_ptr().add(old_off), klen).to_vec();
                let v =
                    slice::from_raw_parts(self.arena.as_ptr().add(old_off + klen), vlen).to_vec();
                let h3 = (raw >> H3_SHIFT) & 0xFF;
                let large_idx = self.push_large(k, v, Some(dl));
                self.arena_dead += kv_len;
                (*self.buckets.add(b)).slots[lane] = pack_large_slot(large_idx, h3, true);
                self.maybe_compact_arena();
            }
            self.expiring_count += 1;
        }
    }

    /// Return remaining TTL in milliseconds: `Some(Some(rem))` if expiring,
    /// `Some(None)` if persistent (`-1`), `None` if key missing (`-2`).
    #[inline(always)]
    pub fn pttl(&mut self, key: &[u8], now_ms: u64) -> Option<Option<u64>> {
        let (b, lane, raw) = self.find_slot(key)?;
        unsafe {
            if let Some(dl) = self.slot_expires_at(raw) {
                if now_ms >= dl {
                    self.remove_at_cold(b, lane, raw);
                    None
                } else {
                    Some(Some(dl - now_ms))
                }
            } else {
                Some(None)
            }
        }
    }

    /// Increment integer value by `delta` (creating key `"0"` if absent).
    #[inline]
    #[allow(clippy::result_unit_err)]
    pub fn incr_by(
        &mut self,
        key: &[u8],
        delta: i64,
        now_ms: u64,
    ) -> Result<(i64, Vec<u8>, Option<u64>), ()> {
        let mut num_buf = [0u8; 24];
        if self.num_buckets == 0 {
            self.grow_or_rehash();
        }
        let h = hash_bytes(key);
        match self.find_or_prepare_insert(key, h) {
            Ok((b, lane, raw)) => unsafe {
                let (cur, new_exp, rem_ttl) = if let Some(dl) = self.slot_expires_at(raw) {
                    if now_ms >= dl {
                        (0i64, None, None)
                    } else {
                        let parsed = parse_i64_trimmed(self.slot_val_slice(raw)).ok_or(())?;
                        (parsed, Some(dl), Some(dl - now_ms))
                    }
                } else {
                    let parsed = parse_i64_trimmed(self.slot_val_slice(raw)).ok_or(())?;
                    (parsed, None, None)
                };
                let next = cur.checked_add(delta).ok_or(())?;
                let encoded = format_i64_stack(next, &mut num_buf);
                self.overwrite_slot_slice(b, lane, raw, h, key, encoded, new_exp);
                Ok((next, encoded.to_vec(), rem_ttl))
            },
            Err((mut b, mut lane, mut tag, mut steps)) => {
                if self.growth_left == 0 {
                    self.grow_or_rehash();
                    let (nb, nl, nt, ns) = self.find_insert_slot_absent(h);
                    b = nb;
                    lane = nl;
                    tag = nt;
                    steps = ns;
                }
                let next = delta;
                let encoded = format_i64_stack(next, &mut num_buf);
                unsafe {
                    self.insert_new_slice(b, lane, tag, steps, h, key, encoded, None);
                }
                Ok((next, encoded.to_vec(), None))
            }
        }
    }

    pub fn flush(&mut self) {
        self.dealloc_table_only();
        self.len = 0;
        self.growth_left = 0;
        self.used_bytes = 0;
        self.expiring_count = 0;
        self.arena = Vec::new();
        self.arena_dead = 0;
        self.large_entries = Vec::new();
    }

    /// Reclaim expired keys lazily (in-place, zero allocations).
    pub fn sweep_expired(&mut self, now_ms: u64) -> usize {
        if self.expiring_count == 0 {
            return 0;
        }
        let mut removed = 0usize;
        let num_buckets = self.num_buckets;
        unsafe {
            for b in 0..num_buckets {
                let word = (*self.buckets.add(b)).ctrl;
                let mut full = swar_match_full(word);
                while full != 0 {
                    let lane = (full.trailing_zeros() >> 3) as usize;
                    full &= full - 1;
                    let raw = (*self.buckets.add(b)).slots[lane];
                    if self.slot_is_expired(raw, now_ms) {
                        self.remove_at(b, lane, raw);
                        removed += 1;
                        if self.expiring_count == 0 {
                            return removed;
                        }
                    }
                }
            }
        }
        removed
    }
}

struct LiveEntriesIter<'a> {
    buckets: *const Bucket,
    arena_ptr: *const u8,
    large: &'a [Option<LargeEntry>],
    bucket: usize,
    num_buckets: usize,
    cur_mask: u64,
    now_ms: u64,
}

impl<'a> Iterator for LiveEntriesIter<'a> {
    type Item = (&'a [u8], &'a [u8], Option<u64>);

    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        unsafe {
            loop {
                while self.cur_mask != 0 {
                    let lane = (self.cur_mask.trailing_zeros() >> 3) as usize;
                    self.cur_mask &= self.cur_mask - 1;
                    let raw = (*self.buckets.add(self.bucket - 1)).slots[lane];
                    if !slot_is_large(raw) {
                        let off = slot_off(raw);
                        let rem = if slot_has_expiry(raw) {
                            let dl = self.arena_ptr.add(off).cast::<u64>().read_unaligned();
                            if self.now_ms >= dl {
                                continue;
                            }
                            Some(dl - self.now_ms)
                        } else {
                            None
                        };
                        let k_off = off + slot_exp_pad(raw);
                        let klen = slot_klen(raw);
                        let vlen = slot_vlen(raw);
                        let k = slice::from_raw_parts(self.arena_ptr.add(k_off), klen);
                        let v = slice::from_raw_parts(self.arena_ptr.add(k_off + klen), vlen);
                        return Some((k, v, rem));
                    } else {
                        let entry = self.large[slot_off(raw)].as_ref().unwrap();
                        let rem = if let Some(dl) = entry.expires_at_ms {
                            if self.now_ms >= dl {
                                continue;
                            }
                            Some(dl - self.now_ms)
                        } else {
                            None
                        };
                        return Some((entry.key.as_slice(), entry.val.as_slice(), rem));
                    }
                }
                if self.bucket >= self.num_buckets {
                    return None;
                }
                let word = (*self.buckets.add(self.bucket)).ctrl;
                self.bucket += 1;
                self.cur_mask = swar_match_full(word);
            }
        }
    }
}

#[inline(always)]
fn parse_i64_trimmed(bytes: &[u8]) -> Option<i64> {
    let end = bytes.len();
    if end == 0 {
        return None;
    }
    // Overflow-free fast path for 1..=18 ASCII digits (10^18 - 1 < i64::MAX)
    if end <= 18 && bytes[0].wrapping_sub(b'0') <= 9 {
        let mut acc = (bytes[0] - b'0') as u64;
        let mut ok = true;
        for &b in &bytes[1..] {
            let d = b.wrapping_sub(b'0');
            if d > 9 {
                ok = false;
                break;
            }
            acc = acc * 10 + d as u64;
        }
        if ok {
            return Some(acc as i64);
        }
    }
    parse_i64_trimmed_slow(bytes)
}

#[cold]
#[inline(never)]
fn parse_i64_trimmed_slow(bytes: &[u8]) -> Option<i64> {
    let mut start = 0usize;
    let mut end = bytes.len();
    while start < end && bytes[start].is_ascii_whitespace() {
        start += 1;
    }
    while end > start && bytes[end - 1].is_ascii_whitespace() {
        end -= 1;
    }
    let slice = &bytes[start..end];
    if slice.is_empty() {
        return None;
    }
    if slice[0] >= 0x80 || slice[slice.len() - 1] >= 0x80 {
        return core::str::from_utf8(bytes).ok()?.trim().parse::<i64>().ok();
    }
    let (neg, digits) = match slice[0] {
        b'-' => (true, &slice[1..]),
        b'+' => (false, &slice[1..]),
        _ => (false, slice),
    };
    if digits.is_empty() {
        return None;
    }
    let limit: u64 = if neg { 1u64 << 63 } else { (1u64 << 63) - 1 };
    let mut acc = 0u64;
    for &b in digits {
        let d = b.wrapping_sub(b'0');
        if d > 9 {
            return None;
        }
        acc = acc.checked_mul(10)?.checked_add(d as u64)?;
        if acc > limit {
            return None;
        }
    }
    if neg {
        Some((0u64.wrapping_sub(acc)) as i64)
    } else {
        Some(acc as i64)
    }
}

static DIGIT_PAIRS: [u8; 200] = *b"\
0001020304050607080910111213141516171819\
2021222324252627282930313233343536373839\
4041424344454647484950515253545556575859\
6061626364656667686970717273747576777879\
8081828384858687888990919293949596979899";

#[inline(always)]
fn format_i64_stack(n: i64, buf: &mut [u8; 24]) -> &[u8] {
    let neg = n < 0;
    let mut u = n.unsigned_abs();
    let mut i = buf.len();
    while u >= 100 {
        let rem = ((u % 100) * 2) as usize;
        u /= 100;
        i -= 2;
        buf[i] = DIGIT_PAIRS[rem];
        buf[i + 1] = DIGIT_PAIRS[rem + 1];
    }
    if u >= 10 {
        let rem = (u * 2) as usize;
        i -= 2;
        buf[i] = DIGIT_PAIRS[rem];
        buf[i + 1] = DIGIT_PAIRS[rem + 1];
    } else {
        i -= 1;
        buf[i] = b'0' + u as u8;
    }
    if neg {
        i -= 1;
        buf[i] = b'-';
    }
    &buf[i..]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ttl_nx_xx_and_incr_semantics() {
        let mut s = KvStore::new();
        assert_eq!(
            s.set(
                b"k".to_vec(),
                b"v1".to_vec(),
                Some(100),
                SetMode::OnlyIfExists,
                10
            ),
            SetOutcome::SkippedCondition
        );
        assert_eq!(
            s.set(
                b"k".to_vec(),
                b"v1".to_vec(),
                Some(100),
                SetMode::OnlyIfAbsent,
                10
            ),
            SetOutcome::Written
        );
        assert_eq!(
            s.set(
                b"k".to_vec(),
                b"v2".to_vec(),
                None,
                SetMode::OnlyIfAbsent,
                50
            ),
            SetOutcome::SkippedCondition
        );
        assert_eq!(s.get(b"k", 109), Some(b"v1".as_slice()));
        // Expires at t=110
        assert_eq!(s.get(b"k", 110), None);
        assert_eq!(s.used_bytes(), 0);

        assert_eq!(s.incr_by(b"cnt", 1, 200).unwrap().0, 1);
        assert_eq!(s.incr_by(b"cnt", 41, 200).unwrap().0, 42);
        assert_eq!(s.incr_by(b"cnt", -2, 200).unwrap().0, 40);
    }

    #[test]
    fn peeled_home_overflow_expire_and_max_ts() {
        let mut s = KvStore::new();
        s.set_slice(b"persist", b"ok", None, SetMode::Always, 0);
        assert_eq!(s.get(b"persist", u64::MAX), Some(b"ok".as_slice()));
        assert_eq!(
            s.get_checked(b"persist", u64::MAX),
            Some(Ok(b"ok".as_slice()))
        );

        for i in 0u32..2500 {
            let k = alloc::format!("k:{i:05}");
            let v = alloc::format!("v:{i:05}:payload");
            assert_eq!(
                s.set_slice(k.as_bytes(), v.as_bytes(), None, SetMode::Always, 100),
                SetOutcome::Written
            );
        }
        for i in 0u32..500 {
            let k = alloc::format!("k:{i:05}");
            assert!(s.expire(k.as_bytes(), 200, 100));
            assert_eq!(s.pttl(k.as_bytes(), 150), Some(Some(150)));
        }
        assert_eq!(s.sweep_expired(300), 500);
        for i in 500u32..2500 {
            let k = alloc::format!("k:{i:05}");
            let v = alloc::format!("v:{i:05}:payload");
            assert_eq!(s.get(k.as_bytes(), 300), Some(v.as_bytes()));
            assert_eq!(s.get_checked(k.as_bytes(), 300), Some(Ok(v.as_bytes())));
        }
    }

    #[test]
    fn wal_replay_del_compaction_invalidates_cached_arena_ptr() {
        use crate::wal::NvdimmWal;
        use alloc::vec;

        let mut backing = vec![0u8; 512 * 1024];

        // Boot 1: 60 overwritten 400B keys + 400 small keys deleted + 10 post-del SETs.
        {
            let mut store = KvStore::new();
            let (mut wal, stats) =
                NvdimmWal::mount_and_replay(&mut backing, &mut store, 100).unwrap();
            assert!(stats.formatted_fresh);

            for i in 0u32..60 {
                let k = alloc::format!("big:{i:03}");
                let v1 = vec![b'A' + (i % 26) as u8; 400];
                let v2 = vec![b'a' + (i % 26) as u8; 401];
                let v3 = vec![b'0' + (i % 10) as u8; 402];
                store.set_slice(k.as_bytes(), &v1, None, SetMode::Always, 100);
                assert!(wal.log_set(&store, k.as_bytes(), &v1, None, 100));
                store.set_slice(k.as_bytes(), &v2, None, SetMode::Always, 100);
                assert!(wal.log_set(&store, k.as_bytes(), &v2, None, 100));
                store.set_slice(k.as_bytes(), &v3, None, SetMode::Always, 100);
                assert!(wal.log_set(&store, k.as_bytes(), &v3, None, 100));
            }

            for i in 0u32..400 {
                let k = alloc::format!("sm:{i:04}");
                let v = alloc::format!("v:{i:04}");
                store.set_slice(k.as_bytes(), v.as_bytes(), None, SetMode::Always, 100);
                assert!(wal.log_set(&store, k.as_bytes(), v.as_bytes(), None, 100));
            }

            for i in 0u32..400 {
                let k = alloc::format!("sm:{i:04}");
                assert!(store.del(k.as_bytes(), 100));
                assert!(wal.log_del(&store, k.as_bytes(), 100));
            }

            for i in 0u32..10 {
                let k = alloc::format!("post:{i:02}");
                let v = alloc::format!("after_compact:{i:02}:payload");
                let ttl = if i % 2 == 0 { Some(5000) } else { None };
                store.set_slice(k.as_bytes(), v.as_bytes(), ttl, SetMode::Always, 100);
                assert!(wal.log_set(&store, k.as_bytes(), v.as_bytes(), ttl, 100));
            }
            assert_eq!(wal.compactions(), 0);
        }

        // Boot 2: replay through `NvdimmWal::mount_and_replay` triggers arena compaction mid-replay.
        {
            let mut replayed = KvStore::new();
            let (_wal, stats) =
                NvdimmWal::mount_and_replay(&mut backing, &mut replayed, 100).unwrap();
            assert!(!stats.formatted_fresh);
            assert!(!stats.truncated_tail);
            assert_eq!(stats.replayed_ops, 60 * 3 + 400 * 2 + 10);
            assert_eq!(replayed.len(), 70);

            for i in 0u32..60 {
                let k = alloc::format!("big:{i:03}");
                let expected = vec![b'0' + (i % 10) as u8; 402];
                assert_eq!(replayed.get(k.as_bytes(), 100), Some(expected.as_slice()));
            }
            for i in 0u32..400 {
                let k = alloc::format!("sm:{i:04}");
                assert_eq!(replayed.get(k.as_bytes(), 100), None);
            }
            for i in 0u32..10 {
                let k = alloc::format!("post:{i:02}");
                let expected = alloc::format!("after_compact:{i:02}:payload");
                assert_eq!(replayed.get(k.as_bytes(), 100), Some(expected.as_bytes()));
                if i % 2 == 0 {
                    assert_eq!(replayed.pttl(k.as_bytes(), 100), Some(Some(5000)));
                } else {
                    assert_eq!(replayed.pttl(k.as_bytes(), 100), Some(None));
                }
            }
        }

        // Edge case: FLUSH followed only by DEL records (0 live SETs -> empty table).
        {
            let mut store = KvStore::new();
            let (mut wal, _) = NvdimmWal::mount_and_replay(&mut backing, &mut store, 200).unwrap();
            wal.log_flush();
            store.flush();
            assert!(wal.log_del(&store, b"ghost", 200));
        }
        {
            let mut replayed = KvStore::new();
            let (_wal, stats) =
                NvdimmWal::mount_and_replay(&mut backing, &mut replayed, 200).unwrap();
            assert!(!stats.formatted_fresh);
            assert!(!stats.truncated_tail);
            assert_eq!(stats.replayed_ops, 1);
            assert!(replayed.is_empty());
        }
    }
}
