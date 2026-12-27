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

use alloc::vec::Vec;
use core::ptr;
use core::sync::atomic::Ordering;

use crate::store::KvStore;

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

const HEADER_PREFIX_16: [u8; 16] = [
    b'C', b'H', b'K', b'V', b'W', b'A', b'L', b'1', 1, 0, 0, 0, 0, 0, 0, 0,
];

/// Compile-time slice-by-8 IEEE 802.3 CRC32 lookup tables (fallback for non-PCLMUL CPUs / `< 16`B).
const CRC32_T: [[u32; 256]; 8] = {
    const POLY: u32 = 0xEDB8_8320;
    let mut tables = [[0u32; 256]; 8];

    let mut i = 0usize;
    while i < 256 {
        let mut c = i as u32;
        let mut bit = 0;
        while bit < 8 {
            if (c & 1) != 0 {
                c = (c >> 1) ^ POLY;
            } else {
                c >>= 1;
            }
            bit += 1;
        }
        tables[0][i] = c;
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

/// Precomputed inverted CRC32 state after feeding the constant 16-byte WAL header prefix.
const HEADER_PREFIX_CRC_STATE: u32 = {
    let mut c = !0u32;
    let mut i = 0usize;
    while i < 16 {
        c = CRC32_T[0][((c ^ (HEADER_PREFIX_16[i] as u32)) & 0xFF) as usize] ^ (c >> 8);
        i += 1;
    }
    c
};

#[cfg(target_arch = "x86_64")]
#[repr(C, align(64))]
struct WalCrcConsts {
    k_zmm_to_xmm: [u64; 8], // offset 0
    k_zmm_plus16: [u64; 8], // offset 64
    k_zmm_plus32: [u64; 8], // offset 128
    k3k4: [u64; 2],         // offset 192
    polymu64: [u64; 2],     // offset 208
    k1k2: [u64; 2],         // offset 224
    _pad0: [u64; 2],        // offset 240
    shuf: [u8; 48],         // offset 256
    _pad1: [u8; 16],        // offset 304
}

#[cfg(target_arch = "x86_64")]
static WAL_CRC_CONSTS: WalCrcConsts = WalCrcConsts {
    k_zmm_to_xmm: [
        0x0000_0000_3db1_ecdc,
        0x0000_0001_7435_9406,
        0x0000_0000_f1da_05aa,
        0x0000_0001_5a54_6366,
        0x0000_0001_7519_97d0,
        0x0000_0000_ccaa_009e,
        0,
        0,
    ],
    k_zmm_plus16: [
        0x0000_0001_5444_2bd4,
        0x0000_0001_c6e4_1596,
        0x0000_0000_3db1_ecdc,
        0x0000_0001_7435_9406,
        0x0000_0000_f1da_05aa,
        0x0000_0001_5a54_6366,
        0x0000_0001_7519_97d0,
        0x0000_0000_ccaa_009e,
    ],
    k_zmm_plus32: [
        0x0000_0001_5444_2bd4,
        0x0000_0001_c6e4_1596,
        0x0000_0001_5444_2bd4,
        0x0000_0001_c6e4_1596,
        0x0000_0000_f1da_05aa,
        0x0000_0001_5a54_6366,
        0x0000_0000_f1da_05aa,
        0x0000_0001_5a54_6366,
    ],
    k3k4: [0x0000_0001_7519_97d0, 0x0000_0000_ccaa_009e],
    polymu64: [0xb4e5_b025_f701_1641, 0x0000_0001_db71_0641],
    k1k2: [0x0000_0001_5444_2bd4, 0x0000_0001_c6e4_1596],
    _pad0: [0, 0],
    shuf: [
        0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80,
        0x80, 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d,
        0x0e, 0x0f, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80,
        0x80, 0x80, 0x80,
    ],
    _pad1: [0u8; 16],
};

/// Runtime SIMD tier for WAL CRC32:
/// - 1 = scalar slice-by-8
/// - 2 = SSE4.1 + SSSE3 + PCLMULQDQ
/// - 3 = AVX-512F + AVX-512VL + AVX2 + VPCLMULQDQ (with OSXSAVE + XCR0 & 0xE6 == 0xE6)
#[cfg(target_arch = "x86_64")]
#[inline(always)]
fn wal_simd_tier() -> u8 {
    use core::sync::atomic::AtomicU8;
    static CACHED: AtomicU8 = AtomicU8::new(0);
    let v = CACHED.load(Ordering::Relaxed);
    if v != 0 {
        return v;
    }
    detect_wal_simd_tier(&CACHED)
}

#[cfg(target_arch = "x86_64")]
#[cold]
#[inline(never)]
fn detect_wal_simd_tier(cached: &core::sync::atomic::AtomicU8) -> u8 {
    let leaf0 = core::arch::x86_64::__cpuid(0);
    let leaf1 = core::arch::x86_64::__cpuid(1);
    let has_sse = (leaf1.ecx & (1 << 1)) != 0
        && (leaf1.ecx & (1 << 9)) != 0
        && (leaf1.ecx & (1 << 19)) != 0
        && (leaf1.edx & (1 << 26)) != 0;

    let mut tier = if has_sse { 2u8 } else { 1u8 };

    if has_sse && leaf0.eax >= 7 && (leaf1.ecx & (1 << 27)) != 0 && (leaf1.ecx & (1 << 28)) != 0 {
        let eax: u32;
        let edx: u32;
        unsafe {
            core::arch::asm!(
                "xgetbv",
                in("ecx") 0u32,
                lateout("eax") eax,
                lateout("edx") edx,
                options(nomem, nostack, preserves_flags),
            );
        }
        let xcr0 = ((edx as u64) << 32) | (eax as u64);
        if (xcr0 & 0xE6) == 0xE6 {
            let leaf7 = core::arch::x86_64::__cpuid_count(7, 0);
            let has_avx512 = (leaf7.ebx & (1 << 3)) != 0
                && (leaf7.ebx & (1 << 5)) != 0
                && (leaf7.ebx & (1 << 16)) != 0
                && (leaf7.ebx & (1 << 31)) != 0
                && (leaf7.ecx & (1 << 10)) != 0;
            if has_avx512 {
                tier = 3;
            }
        }
    }

    cached.store(tier, Ordering::Relaxed);
    tier
}

#[cfg(target_arch = "x86_64")]
#[repr(C)]
struct StreamScanOut {
    valid_end: usize,
    replayed_ops: u64,
    apply_start: usize,
    live_sets: usize,
    truncated_tail: usize,
    has_flush: usize,
}

#[cfg(target_arch = "x86_64")]
unsafe extern "sysv64" {
    /// Table-free 6-instruction PCLMULQDQ Barrett reduction for 8-byte WAL header tail.
    fn __wal_crc32_sse_u64_state(word_le: u64, state_inv: u32, consts: *const WalCrcConsts) -> u32;

    /// Hardware 128-bit SSE4.1 + PCLMULQDQ IEEE 802.3 CRC32 for `len >= 16` (no AVX).
    fn __wal_crc32_sse_ge16(ptr: *const u8, len: usize, consts: *const WalCrcConsts) -> u32;

    /// Fused SSE4.1 + PCLMULQDQ record CRC (`len >= 16`) + header CRC (`off_u64`) in ONE call (no AVX/vzeroupper).
    /// Returns `(hdr_crc << 32) | rec_crc`.
    fn __wal_crc32_rec_and_hdr_sse(
        rec_ptr: *const u8,
        rec_len: usize,
        off_u64: u64,
        hdr_state_inv: u32,
        consts: *const WalCrcConsts,
    ) -> u64;

    /// Fused AVX-512 VPCLMULQDQ record CRC (`len >= 16`) + header CRC (`off_u64`) in ONE call.
    /// Returns `(hdr_crc << 32) | rec_crc`.
    fn __wal_crc32_rec_and_hdr_avx512(
        rec_ptr: *const u8,
        rec_len: usize,
        off_u64: u64,
        hdr_state_inv: u32,
        consts: *const WalCrcConsts,
    ) -> u64;

    /// Single-call inline-loop AVX-512 VPCLMULQDQ WAL stream verifier (zero stack arrays, zero calls, 1 vzeroupper).
    fn __wal_verify_stream_avx512(
        buf_ptr: *const u8,
        limit: usize,
        consts: *const WalCrcConsts,
        out: *mut StreamScanOut,
    );
}

#[cfg(target_arch = "x86_64")]
core::arch::global_asm!(
    r#"
// =========================================================================
// Table-free SSE PCLMULQDQ header CRC (offset 208 = polymu64)
// rdi = word_le, esi = state_inv, rdx = consts
// =========================================================================
.balign 16
.globl __wal_crc32_sse_u64_state
__wal_crc32_sse_u64_state:
    mov eax, esi
    xor rdi, rax
    movq xmm0, rdi
    movdqa xmm7, xmmword ptr [rdx + 208]
    movdqa xmm4, xmm0
    pclmulqdq xmm4, xmm7, 0x00
    pclmulqdq xmm4, xmm7, 0x10
    pxor xmm0, xmm4
    pextrd eax, xmm0, 2
    not eax
    ret

// =========================================================================
// Tier 2: SSE4.1 + PCLMULQDQ single-buffer CRC32 (len >= 16, no AVX)
// rdi = ptr, rsi = len (>= 16), rdx = consts
// =========================================================================
.balign 16
.globl __wal_crc32_sse_ge16
__wal_crc32_sse_ge16:
    pcmpeqd xmm4, xmm4
    psrldq xmm4, 12
    movdqu xmm0, xmmword ptr [rdi]
    pxor xmm0, xmm4
    add rdi, 16
    sub rsi, 16
    movdqa xmm8, xmmword ptr [rdx + 192]
    cmp rsi, 32
    jae 5f
    cmp rsi, 16
    jb 2f
    // 32 <= total < 48: 1 fold
    movdqa xmm4, xmm0
    pclmulqdq xmm0, xmm8, 0x00
    pclmulqdq xmm4, xmm8, 0x11
    movdqu xmm5, xmmword ptr [rdi]
    pxor xmm0, xmm4
    pxor xmm0, xmm5
    add rdi, 16
    sub rsi, 16
    jmp 2f
5:
    // 48 <= total < 64: parallel 2-pipe XMM fold (xmm0*k32 ^ xmm1*k16 ^ [rdi+16])!
    movdqu xmm1, xmmword ptr [rdi]
    movdqa xmm2, xmmword ptr [rdx + 96]   // k32 (lane 2 of k_zmm_plus16!)
    movdqa xmm4, xmm0
    movdqa xmm5, xmm1
    pclmulqdq xmm0, xmm2, 0x00
    pclmulqdq xmm4, xmm2, 0x11
    pclmulqdq xmm1, xmm8, 0x00
    pclmulqdq xmm5, xmm8, 0x11
    movdqu xmm3, xmmword ptr [rdi + 16]
    pxor xmm0, xmm4
    pxor xmm1, xmm5
    pxor xmm0, xmm3
    pxor xmm0, xmm1
    add rdi, 32
    sub rsi, 32
    cmp rsi, 16
    jb 2f
.balign 16
1:
    movdqa xmm4, xmm0
    pclmulqdq xmm0, xmm8, 0x00
    pclmulqdq xmm4, xmm8, 0x11
    movdqu xmm5, xmmword ptr [rdi]
    pxor xmm0, xmm4
    pxor xmm0, xmm5
    add rdi, 16
    sub rsi, 16
    cmp rsi, 16
    jae 1b
2:
    test rsi, rsi
    jz 3f
    movdqu xmm2, xmmword ptr [rdi + rsi - 16]
    lea rax, [rdx + 256]
    add rax, rsi
    movdqu xmm1, xmmword ptr [rax]
    movdqa xmm3, xmm0
    movdqu xmm4, xmmword ptr [rax + 16]
    pshufb xmm3, xmm4
    pshufb xmm0, xmm1
    movdqa xmm5, xmm0
    movdqa xmm0, xmm1
    pblendvb xmm2, xmm3
    movdqa xmm0, xmm5
    cmp rsi, 8
    ja 4f
    pclmulqdq xmm0, xmm8, 0x11
    pxor xmm0, xmm2
    jmp 3f
4:
    movdqa xmm4, xmm0
    pclmulqdq xmm0, xmm8, 0x00
    pclmulqdq xmm4, xmm8, 0x11
    pxor xmm0, xmm4
    pxor xmm0, xmm2
3:
    movdqa xmm4, xmm0
    pclmulqdq xmm4, xmm8, 0x10
    psrldq xmm0, 8
    pxor xmm0, xmm4
    movdqa xmm7, xmmword ptr [rdx + 208]
    movdqa xmm4, xmm0
    pclmulqdq xmm4, xmm7, 0x00
    pclmulqdq xmm4, xmm7, 0x10
    pxor xmm0, xmm4
    pextrd eax, xmm0, 2
    not eax
    ret

// =========================================================================
// Tier 2: Fused SSE4.1 + PCLMULQDQ record CRC (len >= 16) + header CRC
// rdi = rec_ptr, rsi = rec_len (>= 16), rdx = off_u64, ecx = hdr_state_inv, r8 = consts
// Returns rax = (hdr_crc << 32) | rec_crc
// =========================================================================
.balign 16
.globl __wal_crc32_rec_and_hdr_sse
__wal_crc32_rec_and_hdr_sse:
    mov eax, ecx
    xor rdx, rax
    movq xmm6, rdx
    movdqa xmm7, xmmword ptr [r8 + 208]
    movdqa xmm9, xmm6
    pclmulqdq xmm9, xmm7, 0x00

    pcmpeqd xmm4, xmm4
    psrldq xmm4, 12
    movdqu xmm0, xmmword ptr [rdi]
    pxor xmm0, xmm4
    add rdi, 16
    sub rsi, 16
    movdqa xmm8, xmmword ptr [r8 + 192]
    pclmulqdq xmm9, xmm7, 0x10
    pxor xmm6, xmm9

    cmp rsi, 48
    jae 6f
    cmp rsi, 32
    jae 5f
    cmp rsi, 16
    jb 2f
    // 32 <= total < 48: 1 fold
    movdqa xmm4, xmm0
    pclmulqdq xmm0, xmm8, 0x00
    pclmulqdq xmm4, xmm8, 0x11
    movdqu xmm5, xmmword ptr [rdi]
    pxor xmm0, xmm4
    pxor xmm0, xmm5
    add rdi, 16
    sub rsi, 16
    jmp 2f
6:
    // total >= 64: parallel 3-way XMM fold (xmm0*k48 ^ xmm1*k32 ^ xmm2*k16 ^ xmm3)!
    movdqu xmm1, xmmword ptr [rdi]
    movdqu xmm2, xmmword ptr [rdi + 16]
    movdqu xmm3, xmmword ptr [rdi + 32]
    movdqa xmm10, xmmword ptr [r8]        // k48
    movdqa xmm11, xmmword ptr [r8 + 16]   // k32
    movdqa xmm4, xmm0
    movdqa xmm5, xmm1
    pclmulqdq xmm0, xmm10, 0x00
    pclmulqdq xmm4, xmm10, 0x11
    pclmulqdq xmm1, xmm11, 0x00
    pclmulqdq xmm5, xmm11, 0x11
    movdqa xmm10, xmm2
    pclmulqdq xmm2, xmm8, 0x00
    pclmulqdq xmm10, xmm8, 0x11
    pxor xmm0, xmm4
    pxor xmm1, xmm5
    pxor xmm2, xmm10
    pxor xmm0, xmm3
    pxor xmm0, xmm1
    pxor xmm0, xmm2
    add rdi, 48
    sub rsi, 48
    cmp rsi, 16
    jb 2f
    jmp 1f
5:
    // 48 <= total < 64: parallel 2-pipe XMM fold (xmm0*k32 ^ xmm1*k16 ^ [rdi+16])!
    movdqu xmm1, xmmword ptr [rdi]
    movdqa xmm2, xmmword ptr [r8 + 96]   // k32 (lane 2 of k_zmm_plus16!)
    movdqa xmm4, xmm0
    movdqa xmm5, xmm1
    pclmulqdq xmm0, xmm2, 0x00
    pclmulqdq xmm4, xmm2, 0x11
    pclmulqdq xmm1, xmm8, 0x00
    pclmulqdq xmm5, xmm8, 0x11
    movdqu xmm3, xmmword ptr [rdi + 16]
    pxor xmm0, xmm4
    pxor xmm1, xmm5
    pxor xmm0, xmm3
    pxor xmm0, xmm1
    add rdi, 32
    sub rsi, 32
    cmp rsi, 16
    jb 2f
.balign 16
1:
    movdqa xmm4, xmm0
    pclmulqdq xmm0, xmm8, 0x00
    pclmulqdq xmm4, xmm8, 0x11
    movdqu xmm5, xmmword ptr [rdi]
    pxor xmm0, xmm4
    pxor xmm0, xmm5
    add rdi, 16
    sub rsi, 16
    cmp rsi, 16
    jae 1b
2:
    test rsi, rsi
    jz 3f
    movdqu xmm2, xmmword ptr [rdi + rsi - 16]
    lea rax, [r8 + 256]
    add rax, rsi
    movdqu xmm1, xmmword ptr [rax]
    movdqa xmm3, xmm0
    movdqu xmm4, xmmword ptr [rax + 16]
    pshufb xmm3, xmm4
    pshufb xmm0, xmm1
    movdqa xmm5, xmm0
    movdqa xmm0, xmm1
    pblendvb xmm2, xmm3
    movdqa xmm0, xmm5
    cmp rsi, 8
    ja 4f
    pclmulqdq xmm0, xmm8, 0x11
    pxor xmm0, xmm2
    jmp 3f
4:
    movdqa xmm4, xmm0
    pclmulqdq xmm0, xmm8, 0x00
    pclmulqdq xmm4, xmm8, 0x11
    pxor xmm0, xmm4
    pxor xmm0, xmm2
3:
    movdqa xmm4, xmm0
    pclmulqdq xmm4, xmm8, 0x10
    psrldq xmm0, 8
    pxor xmm0, xmm4
    movdqa xmm4, xmm0
    pclmulqdq xmm4, xmm7, 0x00
    pclmulqdq xmm4, xmm7, 0x10
    pxor xmm0, xmm4
    pextrd ecx, xmm6, 2
    pextrd eax, xmm0, 2
    not ecx
    not eax
    shl rcx, 32
    or rax, rcx
    ret

// =========================================================================
// Tier 3: Fused AVX-512 VPCLMULQDQ record CRC (len >= 16) + header CRC
// rdi = rec_ptr, rsi = rec_len (>= 16), rdx = off_u64, ecx = hdr_state_inv, r8 = consts
// Returns rax = (hdr_crc << 32) | rec_crc
// =========================================================================
.balign 32
.globl __wal_crc32_rec_and_hdr_avx512
__wal_crc32_rec_and_hdr_avx512:
    // Start header CRC in parallel with record fold!
    mov eax, ecx
    xor rdx, rax
    vmovq xmm6, rdx
    vmovdqa xmm7, xmmword ptr [r8 + 208]
    vpclmulqdq xmm9, xmm6, xmm7, 0x00

    vpcmpeqd xmm11, xmm11, xmm11
    vpsrldq xmm11, xmm11, 12
    vmovdqa xmm8, xmmword ptr [r8 + 192]
    vpclmulqdq xmm9, xmm9, xmm7, 0x10
    vpxor xmm6, xmm6, xmm9

    cmp rsi, 64
    jae 30f
    cmp rsi, 32
    jb 10f

    // 32 <= len <= 63
    vmovdqu ymm0, ymmword ptr [rdi]
    vpxor ymm0, ymm0, ymm11
    cmp rsi, 48
    jae 20f

    vextracti128 xmm1, ymm0, 1
    vpclmulqdq xmm4, xmm0, xmm8, 0x00
    vpclmulqdq xmm0, xmm0, xmm8, 0x11
    vpternlogd xmm0, xmm4, xmm1, 0x96
    add rdi, 32
    sub rsi, 32
    jmp 15f

20:
    vmovdqu ymm9, ymmword ptr [r8 + 96]
    vpclmulqdq ymm4, ymm0, ymm9, 0x00
    vpclmulqdq ymm0, ymm0, ymm9, 0x11
    vpxor ymm0, ymm0, ymm4
    vextracti128 xmm4, ymm0, 1
    vpternlogd xmm0, xmm4, xmmword ptr [rdi + 32], 0x96
    add rdi, 48
    sub rsi, 48
    jmp 15f

10:
    vmovdqu xmm0, xmmword ptr [rdi]
    vpxor xmm0, xmm0, xmm11
    add rdi, 16
    sub rsi, 16
    jmp 15f

30:
    vmovdqu64 zmm0, zmmword ptr [rdi]
    vpxord zmm0, zmm0, zmm11
    add rdi, 64
    sub rsi, 64
    cmp rsi, 64
    jb 32f
    vbroadcasti32x4 zmm10, xmmword ptr [r8 + 224]
.balign 16
31:
    vpclmulqdq zmm4, zmm0, zmm10, 0x00
    vpclmulqdq zmm0, zmm0, zmm10, 0x11
    vpternlogd zmm0, zmm4, zmmword ptr [rdi], 0x96
    add rdi, 64
    sub rsi, 64
    cmp rsi, 64
    jae 31b

32:
    cmp rsi, 32
    jae 35f
    cmp rsi, 16
    jb 34f
    vmovdqu64 zmm9, zmmword ptr [r8 + 64]
    vpclmulqdq zmm4, zmm0, zmm9, 0x00
    vpclmulqdq zmm5, zmm0, zmm9, 0x11
    vpxord zmm4, zmm4, zmm5
    vextracti64x4 ymm5, zmm4, 1
    vpxord ymm4, ymm4, ymm5
    vextracti128 xmm0, ymm4, 1
    vpternlogd xmm0, xmm4, xmmword ptr [rdi], 0x96
    add rdi, 16
    sub rsi, 16
    jmp 15f

35:
    vmovdqu64 zmm9, zmmword ptr [r8 + 128]
    vpclmulqdq zmm4, zmm0, zmm9, 0x00
    vpclmulqdq zmm5, zmm0, zmm9, 0x11
    vpxord zmm4, zmm4, zmm5
    vextracti64x4 ymm5, zmm4, 1
    vpternlogd ymm4, ymm5, ymmword ptr [rdi], 0x96
    add rdi, 32
    sub rsi, 32
    cmp rsi, 16
    jb 36f
    vmovdqu ymm9, ymmword ptr [r8 + 96]
    vpclmulqdq ymm5, ymm4, ymm9, 0x00
    vpclmulqdq ymm4, ymm4, ymm9, 0x11
    vpxor ymm4, ymm4, ymm5
    vextracti128 xmm0, ymm4, 1
    vpternlogd xmm0, xmm4, xmmword ptr [rdi], 0x96
    add rdi, 16
    sub rsi, 16
    jmp 15f

36:
    vextracti128 xmm5, ymm4, 1
    vpclmulqdq xmm0, xmm4, xmm8, 0x00
    vpclmulqdq xmm4, xmm4, xmm8, 0x11
    vpternlogd xmm0, xmm4, xmm5, 0x96
    jmp 15f

34:
    vmovdqu64 zmm9, zmmword ptr [r8]
    vpclmulqdq zmm4, zmm0, zmm9, 0x00
    vpclmulqdq zmm5, zmm0, zmm9, 0x11
    vpxord zmm4, zmm4, zmm5
    vextracti64x4 ymm5, zmm4, 1
    vpxord ymm4, ymm4, ymm5
    vextracti128 xmm5, ymm4, 1
    vextracti32x4 xmm0, zmm0, 3
    vpternlogd xmm0, xmm4, xmm5, 0x96

15:
    test rsi, rsi
    jz 19f
    vmovdqu xmm1, xmmword ptr [rdi + rsi - 16]
    lea rax, [r8 + 256]
    add rax, rsi
    vmovdqu xmm3, xmmword ptr [rax]
    vpshufb xmm2, xmm0, xmmword ptr [rax + 16]
    vpshufb xmm0, xmm0, xmm3
    vpblendvb xmm2, xmm1, xmm2, xmm3
    cmp rsi, 8
    ja 18f
    vpclmulqdq xmm0, xmm0, xmm8, 0x11
    vpxor xmm0, xmm0, xmm2
    jmp 19f
18:
    vpclmulqdq xmm4, xmm0, xmm8, 0x00
    vpclmulqdq xmm0, xmm0, xmm8, 0x11
    vpternlogd xmm0, xmm4, xmm2, 0x96

19:
    vpclmulqdq xmm4, xmm0, xmm8, 0x10
    vpsrldq xmm0, xmm0, 8
    vpxor xmm0, xmm0, xmm4
    vpclmulqdq xmm4, xmm0, xmm7, 0x00
    vpclmulqdq xmm4, xmm4, xmm7, 0x10
    vpxor xmm0, xmm0, xmm4
    vpextrd ecx, xmm6, 2
    vpextrd eax, xmm0, 2
    not ecx
    not eax
    shl rcx, 32
    or rax, rcx
    vzeroupper
    ret

// =========================================================================
// Tier 3: Single-call inline-loop AVX-512 VPCLMULQDQ WAL stream verifier
// Zero stack arrays, zero internal calls, hoisted constants, 1 vzeroupper!
// rdi = buf_ptr, rsi = limit (>= 32), rdx = consts, rcx = out (*mut StreamScanOut)
// =========================================================================
.balign 32
.globl __wal_verify_stream_avx512
__wal_verify_stream_avx512:
    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15

    lea r12, [rdi + 32]             // cur = buf + HEADER_LEN
    lea r13, [rdi + rsi]            // end = buf + limit
    xor r14d, r14d                  // replayed_ops = 0
    xor r15d, r15d                  // live_sets = 0
    mov rbx, r12                    // apply_start_ptr = buf + 32
    xor ebp, ebp                    // has_flush = 0

    cmp r12, r13
    jae 90f                         // empty WAL

    // Hoist XMM/YMM constants ONCE (do NOT touch ZMM unless a record >= 64B is encountered!)
    vmovdqa xmm8, xmmword ptr [rdx + 192]          // k3k4
    vmovdqa xmm7, xmmword ptr [rdx + 208]          // polymu64
    vmovdqu ymm14, ymmword ptr [rdx + 96]          // [k32, k16]
    vpcmpeqd xmm15, xmm15, xmm15
    vpsrldq xmm15, xmm15, 12                       // [0xFFFFFFFF, 0, 0, 0]

.balign 16
1:
    lea rax, [r12 + 12]
    cmp rax, r13
    ja 89f                          // truncated (< 12 bytes left)

    mov rax, qword ptr [r12]
    movzx r9d, al                   // r9 = op
    lea r10d, [r9 - 1]
    cmp r10d, 2                     // op in 1..=3?
    ja 89f

    mov r11d, eax
    shr r11d, 8
    and r11d, 1
    shl r11d, 3                     // 8 if has_ttl else 0
    mov r10d, eax
    shr r10d, 16
    and r10d, 0xFFFF                // klen
    shr rax, 32                     // vlen
    add r11, 8
    add r11, r10
    add r11, rax                    // r11 = body_end (>= 8)
    mov r8, r11                     // save body_end
    lea rsi, [r12 + r11 + 4]        // next_ptr = cur + body_end + 4
    cmp rsi, r13
    ja 89f
    cmp rsi, r12
    jb 89f

    // Fold [r12 .. r12 + r11] -> xmm0 INLINE (zero call/ret!)
    mov r10, r12
    cmp r11, 64
    jae 60f
    cmp r11, 32
    jae 40f
    cmp r11, 16
    jb 20f

    // 16 <= body_end <= 31
    vmovdqu xmm0, xmmword ptr [r10]
    vpxor xmm0, xmm0, xmm15
    add r10, 16
    sub r11, 16
    jz 70f
    jmp 50f

20:
    // 8 <= body_end <= 15
    vmovq xmm0, qword ptr [r10]
    vpxor xmm0, xmm0, xmm15
    cmp r11, 8
    je 21f
    vmovq xmm1, qword ptr [r10 + r11 - 8]
    lea rax, [rdx + 256]
    add rax, r11
    vpshufb xmm0, xmm0, xmmword ptr [rax]
    vpslldq xmm1, xmm1, 8
    vmovdqu xmm3, xmmword ptr [rax + 8]
    vpblendvb xmm0, xmm0, xmm1, xmm3
    jmp 70f
21:
    vpslldq xmm0, xmm0, 8
    jmp 70f

40:
    // 32 <= body_end <= 63
    vmovdqu ymm0, ymmword ptr [r10]
    vpxor ymm0, ymm0, ymm15
    cmp r11, 48
    jae 45f
    vextracti128 xmm1, ymm0, 1
    vpclmulqdq xmm4, xmm0, xmm8, 0x00
    vpclmulqdq xmm0, xmm0, xmm8, 0x11
    vpternlogd xmm0, xmm4, xmm1, 0x96
    add r10, 32
    sub r11, 32
    jz 70f
    jmp 50f
45:
    vpclmulqdq ymm4, ymm0, ymm14, 0x00
    vpclmulqdq ymm0, ymm0, ymm14, 0x11
    vpxor ymm0, ymm0, ymm4
    vextracti128 xmm4, ymm0, 1
    vpternlogd xmm0, xmm4, xmmword ptr [r10 + 32], 0x96
    add r10, 48
    sub r11, 48
    jz 70f
    jmp 50f

60:
    // body_end >= 64
    vmovdqu64 zmm0, zmmword ptr [r10]
    vpxord zmm0, zmm0, zmm15
    add r10, 64
    sub r11, 64
    cmp r11, 64
    jb 62f
    vbroadcasti32x4 zmm10, xmmword ptr [rdx + 224]
.balign 16
61:
    vpclmulqdq zmm4, zmm0, zmm10, 0x00
    vpclmulqdq zmm0, zmm0, zmm10, 0x11
    vpternlogd zmm0, zmm4, zmmword ptr [r10], 0x96
    add r10, 64
    sub r11, 64
    cmp r11, 64
    jae 61b
62:
    cmp r11, 32
    jae 65f
    cmp r11, 16
    jb 64f
    vmovdqu64 zmm5, zmmword ptr [rdx + 64]
    vpclmulqdq zmm4, zmm0, zmm5, 0x00
    vpclmulqdq zmm5, zmm0, zmm5, 0x11
    vpxord zmm4, zmm4, zmm5
    vextracti64x4 ymm5, zmm4, 1
    vpxord ymm4, ymm4, ymm5
    vextracti128 xmm0, ymm4, 1
    vpternlogd xmm0, xmm4, xmmword ptr [r10], 0x96
    add r10, 16
    sub r11, 16
    jz 70f
    jmp 50f
65:
    vmovdqu64 zmm5, zmmword ptr [rdx + 128]
    vpclmulqdq zmm4, zmm0, zmm5, 0x00
    vpclmulqdq zmm5, zmm0, zmm5, 0x11
    vpxord zmm4, zmm4, zmm5
    vextracti64x4 ymm5, zmm4, 1
    vpternlogd ymm4, ymm5, ymmword ptr [r10], 0x96
    add r10, 32
    sub r11, 32
    cmp r11, 16
    jb 66f
    vpclmulqdq ymm5, ymm4, ymm14, 0x00
    vpclmulqdq ymm4, ymm4, ymm14, 0x11
    vpxor ymm4, ymm4, ymm5
    vextracti128 xmm0, ymm4, 1
    vpternlogd xmm0, xmm4, xmmword ptr [r10], 0x96
    add r10, 16
    sub r11, 16
    jz 70f
    jmp 50f
66:
    vextracti128 xmm5, ymm4, 1
    vpclmulqdq xmm0, xmm4, xmm8, 0x00
    vpclmulqdq xmm4, xmm4, xmm8, 0x11
    vpternlogd xmm0, xmm4, xmm5, 0x96
    test r11, r11
    jz 70f
    jmp 50f
64:
    vmovdqu64 zmm5, zmmword ptr [rdx]
    vpclmulqdq zmm4, zmm0, zmm5, 0x00
    vpclmulqdq zmm5, zmm0, zmm5, 0x11
    vpxord zmm4, zmm4, zmm5
    vextracti64x4 ymm5, zmm4, 1
    vpxord ymm4, ymm4, ymm5
    vextracti128 xmm5, ymm4, 1
    vextracti32x4 xmm0, zmm0, 3
    vpternlogd xmm0, xmm4, xmm5, 0x96
    test r11, r11
    jz 70f

50:
    // Tail 1..=15 bytes
    vmovdqu xmm1, xmmword ptr [r10 + r11 - 16]
    lea rax, [rdx + 256]
    add rax, r11
    vmovdqu xmm3, xmmword ptr [rax]
    vpshufb xmm2, xmm0, xmmword ptr [rax + 16]
    vpshufb xmm0, xmm0, xmm3
    vpblendvb xmm2, xmm1, xmm2, xmm3
    cmp r11, 8
    ja 51f
    vpclmulqdq xmm0, xmm0, xmm8, 0x11
    vpxor xmm0, xmm0, xmm2
    jmp 70f
51:
    vpclmulqdq xmm4, xmm0, xmm8, 0x00
    vpclmulqdq xmm0, xmm0, xmm8, 0x11
    vpternlogd xmm0, xmm4, xmm2, 0x96

70:
    // Final 128->64 fold + Barrett reduction
    vpclmulqdq xmm4, xmm0, xmm8, 0x10
    vpsrldq xmm0, xmm0, 8
    vpxor xmm0, xmm0, xmm4
    vpclmulqdq xmm4, xmm0, xmm7, 0x00
    vpclmulqdq xmm4, xmm4, xmm7, 0x10
    vpxor xmm0, xmm0, xmm4
    vpextrd eax, xmm0, 2
    not eax
    cmp eax, dword ptr [r12 + r8]
    jne 89f

    // Valid record!
    inc r14
    cmp r9d, 1
    je 75f
    cmp r9d, 3
    je 76f
    mov r12, rsi
    cmp r12, r13
    jb 1b
    jmp 90f

75:
    inc r15
    mov r12, rsi
    cmp r12, r13
    jb 1b
    jmp 90f

76:
    mov rbx, rsi
    xor r15d, r15d
    mov ebp, 1
    mov r12, rsi
    cmp r12, r13
    jb 1b
    jmp 90f

89:
    // Truncated / corrupt tail
    mov eax, 1
    jmp 91f
90:
    xor eax, eax
91:
    sub r12, rdi
    sub rbx, rdi
    mov qword ptr [rcx],      r12
    mov qword ptr [rcx + 8],  r14
    mov qword ptr [rcx + 16], rbx
    mov qword ptr [rcx + 24], r15
    mov qword ptr [rcx + 32], rax
    mov qword ptr [rcx + 40], rbp

    vzeroupper
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret
"#
);

#[inline(always)]
fn crc32_step_u64(state: u32, word_le: u64) -> u32 {
    let lo = (word_le as u32) ^ state;
    let hi = (word_le >> 32) as u32;
    CRC32_T[7][(lo & 0xFF) as usize]
        ^ CRC32_T[6][((lo >> 8) & 0xFF) as usize]
        ^ CRC32_T[5][((lo >> 16) & 0xFF) as usize]
        ^ CRC32_T[4][((lo >> 24) & 0xFF) as usize]
        ^ CRC32_T[3][(hi & 0xFF) as usize]
        ^ CRC32_T[2][((hi >> 8) & 0xFF) as usize]
        ^ CRC32_T[1][((hi >> 16) & 0xFF) as usize]
        ^ CRC32_T[0][((hi >> 24) & 0xFF) as usize]
}

#[inline(always)]
fn crc32_state_slice(mut state: u32, data: &[u8]) -> u32 {
    let mut p = data.as_ptr();
    let mut rem = data.len();
    unsafe {
        while rem >= 8 {
            let w = u64::from_le(p.cast::<u64>().read_unaligned());
            state = crc32_step_u64(state, w);
            p = p.add(8);
            rem -= 8;
        }
        if rem >= 4 {
            let w = u32::from_le(p.cast::<u32>().read_unaligned()) ^ state;
            state = CRC32_T[3][(w & 0xFF) as usize]
                ^ CRC32_T[2][((w >> 8) & 0xFF) as usize]
                ^ CRC32_T[1][((w >> 16) & 0xFF) as usize]
                ^ CRC32_T[0][((w >> 24) & 0xFF) as usize];
            p = p.add(4);
            rem -= 4;
        }
        if rem >= 2 {
            let w = (u16::from_le(p.cast::<u16>().read_unaligned()) as u32) ^ state;
            state = (state >> 16)
                ^ CRC32_T[1][(w & 0xFF) as usize]
                ^ CRC32_T[0][((w >> 8) & 0xFF) as usize];
            p = p.add(2);
            rem -= 2;
        }
        if rem != 0 {
            let b = *p as u32;
            state = CRC32_T[0][((state ^ b) & 0xFF) as usize] ^ (state >> 8);
        }
    }
    state
}

#[inline(always)]
fn crc32_header_for_off(committed_off: u64) -> u32 {
    #[cfg(target_arch = "x86_64")]
    {
        if wal_simd_tier() >= 2 {
            return unsafe {
                __wal_crc32_sse_u64_state(
                    committed_off,
                    HEADER_PREFIX_CRC_STATE,
                    &raw const WAL_CRC_CONSTS,
                )
            };
        }
    }
    !crc32_step_u64(HEADER_PREFIX_CRC_STATE, committed_off)
}

#[inline(always)]
fn crc32_fast(data: &[u8]) -> u32 {
    let len = data.len();
    if len >= 128 {
        return crc32(data);
    }
    #[cfg(target_arch = "x86_64")]
    {
        if len >= 16 && wal_simd_tier() >= 2 {
            return unsafe { __wal_crc32_sse_ge16(data.as_ptr(), len, &raw const WAL_CRC_CONSTS) };
        }
    }
    !crc32_state_slice(!0u32, data)
}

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
    pub fn mount_and_replay(
        buf: &'a mut [u8],
        store: &mut KvStore,
        now_ms: u64,
    ) -> Option<(Self, ReplayStats)> {
        if buf.len() < HEADER_LEN + 64 {
            return None;
        }
        let capacity_bytes = buf.len() as u64;

        let expected_hdr_crc = u32::from_le_bytes([buf[24], buf[25], buf[26], buf[27]]);
        let prefix_canonical = buf[..16] == HEADER_PREFIX_16;
        let committed = u64::from_le_bytes(buf[16..24].try_into().unwrap());
        let valid_header = if prefix_canonical {
            crc32_header_for_off(committed) == expected_hdr_crc
        } else {
            buf[..8] == WAL_MAGIC
                && u32::from_le_bytes([buf[8], buf[9], buf[10], buf[11]]) == WAL_VERSION
                && crc32_fast(&buf[..24]) == expected_hdr_crc
        };

        if !valid_header {
            let mut wal = Self {
                buf,
                write_off: HEADER_LEN,
                compactions: 0,
            };
            wal.write_header_full(HEADER_LEN);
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

        let committed_usize = committed as usize;
        let limit = committed_usize.clamp(HEADER_LEN, buf.len());
        let mut off = HEADER_LEN;
        let mut replayed_ops = 0u64;
        let mut truncated_tail = false;

        #[cfg(target_arch = "x86_64")]
        let used_fast_stream = if limit > HEADER_LEN && wal_simd_tier() == 3 {
            let mut scan = StreamScanOut {
                valid_end: HEADER_LEN,
                replayed_ops: 0,
                apply_start: HEADER_LEN,
                live_sets: 0,
                truncated_tail: 0,
                has_flush: 0,
            };
            unsafe {
                __wal_verify_stream_avx512(
                    buf.as_ptr(),
                    limit,
                    &raw const WAL_CRC_CONSTS,
                    &mut scan,
                );
            }
            off = scan.valid_end;
            replayed_ops = scan.replayed_ops;
            truncated_tail = scan.truncated_tail != 0;
            if scan.has_flush != 0 {
                store.flush();
            }
            if scan.apply_start < off {
                store.replay_verified_wal(buf, scan.apply_start, off, scan.live_sets, now_ms);
            }
            true
        } else {
            false
        };

        #[cfg(not(target_arch = "x86_64"))]
        let used_fast_stream = false;

        if !used_fast_stream {
            let wal_bytes = limit - HEADER_LEN;
            if store.is_empty() && wal_bytes > 0 {
                let est_entries = (wal_bytes / 40).clamp(16, 4096);
                store.reserve_for_replay(est_entries, wal_bytes.min(256 * 1024));
            }
            while off < limit {
                match decode_record_raw(&buf[off..limit]) {
                    Some((rec_len, op, ttl_ms, kv, klen)) => {
                        match op {
                            OP_SET => {
                                store.set_kv_contiguous_always(kv, klen, ttl_ms, now_ms);
                            }
                            OP_DEL => {
                                store.del(&kv[..klen], now_ms);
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
        }

        let need_full_hdr = !prefix_canonical || buf[28..32] != [0u8; 4];
        let mut wal = Self {
            buf,
            write_off: off,
            compactions: 0,
        };
        if need_full_hdr || truncated_tail || committed_usize != off {
            wal.write_header_full(off);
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

    #[inline]
    pub fn capacity(&self) -> usize {
        self.buf.len()
    }

    #[inline]
    pub fn bytes_used(&self) -> usize {
        self.write_off
    }

    #[inline]
    pub fn compactions(&self) -> u64 {
        self.compactions
    }

    /// Append a `SET` record; compacts automatically if the aperture is full.
    #[inline]
    pub fn log_set(
        &mut self,
        store: &KvStore,
        key: &[u8],
        val: &[u8],
        ttl_ms: Option<u64>,
        now_ms: u64,
    ) -> bool {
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
        self.append_raw(OP_SET, ttl_ms, key, val, needed)
    }

    /// Append a `DEL` record.
    #[inline]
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
        self.append_raw(OP_DEL, None, key, &[], needed)
    }

    /// Reset WAL to empty after `FLUSHDB`.
    pub fn log_flush(&mut self) {
        self.write_off = HEADER_LEN;
        self.commit_header_off(HEADER_LEN);
    }

    /// Rewrite only currently live entries from `HEADER_LEN` to reclaim dead log space.
    #[cold]
    #[inline(never)]
    pub fn compact(&mut self, store: &KvStore, now_ms: u64) {
        let mut cursor = HEADER_LEN;
        let cap = self.buf.len();
        let base = self.buf.as_mut_ptr();
        for (k, v, rem_ttl) in store.live_entries(now_ms) {
            if k.len() > u16::MAX as usize || v.len() > u32::MAX as usize {
                continue;
            }
            let sz = record_size(k.len(), v.len(), rem_ttl.is_some());
            if cursor + sz > cap {
                break;
            }
            unsafe {
                encode_record_ptr(base.add(cursor), OP_SET, rem_ttl, k, v);
            }
            cursor += sz;
        }
        persist_barrier();
        self.write_off = cursor;
        self.commit_header_off(cursor);
        self.compactions += 1;
    }

    #[inline(always)]
    fn append_raw(
        &mut self,
        op: u8,
        ttl_ms: Option<u64>,
        key: &[u8],
        val: &[u8],
        sz: usize,
    ) -> bool {
        let start = self.write_off;
        if start + sz > self.buf.len() {
            return false;
        }
        let next_off = start + sz;
        let off_u64 = next_off as u64;
        let base = self.buf.as_mut_ptr();
        let hdr_crc = unsafe {
            let dst = base.add(start);
            let flags: u8 = if ttl_ms.is_some() { FLAG_HAS_TTL } else { 0 };
            let hdr_u64: u64 = (op as u64)
                | ((flags as u64) << 8)
                | ((key.len() as u64) << 16)
                | ((val.len() as u64) << 32);
            dst.cast::<u64>().write_unaligned(hdr_u64.to_le());

            let mut off = 8usize;
            if let Some(ttl) = ttl_ms {
                dst.add(8).cast::<u64>().write_unaligned(ttl.to_le());
                off = 16;
            }
            if !key.is_empty() {
                ptr::copy_nonoverlapping(key.as_ptr(), dst.add(off), key.len());
                off += key.len();
            }
            if !val.is_empty() {
                ptr::copy_nonoverlapping(val.as_ptr(), dst.add(off), val.len());
                off += val.len();
            }

            let (rec_crc, h_crc) = crc32_rec_and_hdr(dst, off, hdr_u64, key, val, off_u64);
            dst.add(off).cast::<u32>().write_unaligned(rec_crc.to_le());
            h_crc
        };
        persist_barrier();
        self.write_off = next_off;
        unsafe {
            base.add(16).cast::<u64>().write_unaligned(off_u64.to_le());
            base.add(24).cast::<u32>().write_unaligned(hdr_crc.to_le());
        }
        persist_barrier();
        true
    }

    /// Full 32-byte header initialization (magic + version + reserved + committed_off + crc32).
    fn write_header_full(&mut self, committed_off: usize) {
        let off_u64 = committed_off as u64;
        let sum = crc32_header_for_off(off_u64);
        unsafe {
            let p = self.buf.as_mut_ptr();
            ptr::copy_nonoverlapping(HEADER_PREFIX_16.as_ptr(), p, 16);
            p.add(16).cast::<u64>().write_unaligned(off_u64.to_le());
            p.add(24).cast::<u32>().write_unaligned(sum.to_le());
            p.add(28).cast::<u32>().write_unaligned(0u32);
        }
        persist_barrier();
    }

    /// Hot-path header commit: updates `committed_off` (8B) and `header_crc32` (4B) + persistence fence.
    #[inline(always)]
    fn commit_header_off(&mut self, committed_off: usize) {
        let off_u64 = committed_off as u64;
        let sum = crc32_header_for_off(off_u64);
        unsafe {
            let p = self.buf.as_mut_ptr();
            p.add(16).cast::<u64>().write_unaligned(off_u64.to_le());
            p.add(24).cast::<u32>().write_unaligned(sum.to_le());
        }
        persist_barrier();
    }
}

#[inline(always)]
unsafe fn crc32_rec_and_hdr(
    rec_ptr: *const u8,
    rec_len: usize,
    hdr_u64: u64,
    key: &[u8],
    val: &[u8],
    off_u64: u64,
) -> (u32, u32) {
    #[cfg(target_arch = "x86_64")]
    {
        if (16..256).contains(&rec_len) {
            let tier = wal_simd_tier();
            if rec_len >= 128 && tier == 3 {
                let both = unsafe {
                    __wal_crc32_rec_and_hdr_avx512(
                        rec_ptr,
                        rec_len,
                        off_u64,
                        HEADER_PREFIX_CRC_STATE,
                        &raw const WAL_CRC_CONSTS,
                    )
                };
                return (both as u32, (both >> 32) as u32);
            } else if tier >= 2 {
                let both = unsafe {
                    __wal_crc32_rec_and_hdr_sse(
                        rec_ptr,
                        rec_len,
                        off_u64,
                        HEADER_PREFIX_CRC_STATE,
                        &raw const WAL_CRC_CONSTS,
                    )
                };
                return (both as u32, (both >> 32) as u32);
            }
        }
    }
    let rec_crc = if rec_len >= 16 {
        crc32_fast(unsafe { core::slice::from_raw_parts(rec_ptr, rec_len) })
    } else {
        let mut st = crc32_step_u64(!0u32, hdr_u64);
        if !key.is_empty() {
            st = crc32_state_slice(st, key);
        }
        if !val.is_empty() {
            st = crc32_state_slice(st, val);
        }
        !st
    };
    (rec_crc, crc32_header_for_off(off_u64))
}

#[inline(always)]
fn record_size(key_len: usize, val_len: usize, has_ttl: bool) -> usize {
    REC_FIXED_LEN + (if has_ttl { 8 } else { 0 }) + key_len + val_len + CRC_LEN
}

/// Encode a WAL record into `dst` (caller guarantees `record_size` bytes available).
#[inline(always)]
unsafe fn encode_record_ptr(dst: *mut u8, op: u8, ttl_ms: Option<u64>, key: &[u8], val: &[u8]) {
    unsafe {
        let flags: u8 = if ttl_ms.is_some() { FLAG_HAS_TTL } else { 0 };
        let hdr_u64: u64 = (op as u64)
            | ((flags as u64) << 8)
            | ((key.len() as u64) << 16)
            | ((val.len() as u64) << 32);
        dst.cast::<u64>().write_unaligned(hdr_u64.to_le());

        let mut off = 8usize;
        if let Some(ttl) = ttl_ms {
            dst.add(8).cast::<u64>().write_unaligned(ttl.to_le());
            off = 16;
        }
        if !key.is_empty() {
            ptr::copy_nonoverlapping(key.as_ptr(), dst.add(off), key.len());
            off += key.len();
        }
        if !val.is_empty() {
            ptr::copy_nonoverlapping(val.as_ptr(), dst.add(off), val.len());
            off += val.len();
        }

        let sum = if off >= 16 {
            crc32_fast(core::slice::from_raw_parts(dst, off))
        } else {
            let mut st = crc32_step_u64(!0u32, hdr_u64);
            if !key.is_empty() {
                st = crc32_state_slice(st, key);
            }
            if !val.is_empty() {
                st = crc32_state_slice(st, val);
            }
            !st
        };

        dst.add(off).cast::<u32>().write_unaligned(sum.to_le());
    }
}

#[inline(always)]
#[allow(clippy::type_complexity)]
fn decode_record_raw(src: &[u8]) -> Option<(usize, u8, Option<u64>, &[u8], usize)> {
    if src.len() < REC_FIXED_LEN + CRC_LEN {
        return None;
    }
    let p = src.as_ptr();
    let hdr = unsafe { u64::from_le(p.cast::<u64>().read_unaligned()) };
    let op = hdr as u8;
    let flags = (hdr >> 8) as u8;
    let key_len = ((hdr >> 16) & 0xFFFF) as usize;
    let val_len = (hdr >> 32) as usize;
    let has_ttl = (flags & FLAG_HAS_TTL) != 0;
    let total = record_size(key_len, val_len, has_ttl);
    if src.len() < total {
        return None;
    }
    let body_end = total - CRC_LEN;
    let expected = unsafe { u32::from_le(p.add(body_end).cast::<u32>().read_unaligned()) };
    if crc32_fast(&src[..body_end]) != expected {
        return None;
    }
    let (off, ttl_ms) = if has_ttl {
        let t = unsafe { u64::from_le(p.add(8).cast::<u64>().read_unaligned()) };
        (16usize, Some(t))
    } else {
        (8usize, None)
    };
    Some((total, op, ttl_ms, &src[off..body_end], key_len))
}

#[inline(always)]
fn persist_barrier() {
    #[cfg(target_arch = "x86_64")]
    {
        core::sync::atomic::compiler_fence(Ordering::Release);
        unsafe {
            core::arch::asm!("sfence", options(nostack, preserves_flags));
        }
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        core::sync::atomic::fence(Ordering::SeqCst);
    }
}

/// Encode a single `SET` WAL mutation for raw Layer-2 Ethernet (`0x88B5`) replication.
pub fn encode_repl_set(key: &[u8], val: &[u8], ttl_ms: Option<u64>) -> Option<Vec<u8>> {
    if key.len() > u16::MAX as usize || val.len() > u32::MAX as usize {
        return None;
    }
    let sz = record_size(key.len(), val.len(), ttl_ms.is_some());
    let mut buf = Vec::with_capacity(sz);
    unsafe {
        encode_record_ptr(buf.as_mut_ptr(), OP_SET, ttl_ms, key, val);
        buf.set_len(sz);
    }
    Some(buf)
}

/// Encode a single `DEL` WAL mutation for raw Layer-2 Ethernet (`0x88B5`) replication.
pub fn encode_repl_del(key: &[u8]) -> Option<Vec<u8>> {
    if key.len() > u16::MAX as usize {
        return None;
    }
    let sz = record_size(key.len(), 0, false);
    let mut buf = Vec::with_capacity(sz);
    unsafe {
        encode_record_ptr(buf.as_mut_ptr(), OP_DEL, None, key, &[]);
        buf.set_len(sz);
    }
    Some(buf)
}

/// Encode a `FLUSHDB` WAL mutation for raw Layer-2 Ethernet (`0x88B5`) replication.
pub fn encode_repl_flush() -> Vec<u8> {
    let sz = record_size(0, 0, false);
    let mut buf = Vec::with_capacity(sz);
    unsafe {
        encode_record_ptr(buf.as_mut_ptr(), OP_FLUSH, None, &[], &[]);
        buf.set_len(sz);
    }
    buf
}

/// Decode and apply one replicated WAL record received over raw Layer-2 Ethernet (`0x88B5`),
/// updating both `store` and the replica's local NVDIMM WAL if attached.
pub fn apply_repl_payload(
    payload: &[u8],
    store: &mut KvStore,
    wal: Option<&mut NvdimmWal<'_>>,
    now_ms: u64,
) -> bool {
    let Some((_len, op, ttl_ms, kv, klen)) = decode_record_raw(payload) else {
        return false;
    };
    let key = &kv[..klen];
    let val = &kv[klen..];
    match op {
        OP_SET => {
            store.set_kv_contiguous_always(kv, klen, ttl_ms, now_ms);
            if let Some(w) = wal {
                let _ = w.log_set(store, key, val, ttl_ms, now_ms);
            }
            true
        }
        OP_DEL => {
            store.del(key, now_ms);
            if let Some(w) = wal {
                let _ = w.log_del(store, key, now_ms);
            }
            true
        }
        OP_FLUSH => {
            store.flush();
            if let Some(w) = wal {
                w.log_flush();
            }
            true
        }
        _ => false,
    }
}

/// Hardware-accelerated IEEE 802.3 CRC32 (`PCLMULQDQ` SIMD with slice-by-8 fallback).
pub use chaos_crc32::crc32;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::SetMode;
    use alloc::vec;

    #[test]
    fn crc32_fused_and_header_match_ieee() {
        let mut buf = [0u8; 420];
        let mut x = 0x1234_5678_9ABC_DEF0u64;
        for b in &mut buf {
            x = x.wrapping_mul(6364136223846793005).wrapping_add(1);
            *b = (x >> 56) as u8;
        }
        for len in 16..=260 {
            let s = &buf[..len];
            let off_u64 = (32 + len + 4) as u64;
            let mut hdr = [0u8; 24];
            hdr[..16].copy_from_slice(&HEADER_PREFIX_16);
            hdr[16..24].copy_from_slice(&off_u64.to_le_bytes());
            let exp_rec = crc32(s);
            let exp_hdr = crc32(&hdr);
            let (got_rec, got_hdr) =
                unsafe { crc32_rec_and_hdr(s.as_ptr(), len, 0, &[], &[], off_u64) };
            assert_eq!(got_rec, exp_rec, "rec mismatch at len={len}");
            assert_eq!(got_hdr, exp_hdr, "hdr mismatch at len={len}");
        }
    }

    #[test]
    fn wal_persists_replays_and_truncates_corrupt_tail() {
        let mut backing = vec![0u8; 8192];

        // Boot 1: fresh format + writes of varied sizes + delete
        {
            let mut store = KvStore::new();
            let (mut wal, stats) =
                NvdimmWal::mount_and_replay(&mut backing, &mut store, 0).unwrap();
            assert!(stats.formatted_fresh);
            store.set(b"a".to_vec(), b"one".to_vec(), None, SetMode::Always, 10);
            assert!(wal.log_set(&store, b"a", b"one", None, 10));
            store.set(
                b"b".to_vec(),
                b"two".to_vec(),
                Some(5000),
                SetMode::Always,
                10,
            );
            assert!(wal.log_set(&store, b"b", b"two", Some(5000), 10));
            store.set(b"c".to_vec(), b"gone".to_vec(), None, SetMode::Always, 10);
            assert!(wal.log_set(&store, b"c", b"gone", None, 10));
            store.del(b"c", 20);
            assert!(wal.log_del(&store, b"c", 20));
            let med = vec![b'm'; 45];
            let big = vec![b'B'; 150];
            store.set_slice(b"medium_key_1234", &med, None, SetMode::Always, 10);
            assert!(wal.log_set(&store, b"medium_key_1234", &med, None, 10));
            store.set_slice(b"big_key_12345678", &big, Some(9000), SetMode::Always, 10);
            assert!(wal.log_set(&store, b"big_key_12345678", &big, Some(9000), 10));
        }

        // Boot 2: cold replay recovers all live entries
        {
            let mut store = KvStore::new();
            let (_wal, stats) = NvdimmWal::mount_and_replay(&mut backing, &mut store, 0).unwrap();
            assert!(!stats.formatted_fresh);
            assert_eq!(stats.replayed_ops, 6);
            assert!(!stats.truncated_tail);
            assert_eq!(store.get(b"a", 100), Some(b"one".as_slice()));
            assert_eq!(store.get(b"b", 100), Some(b"two".as_slice()));
            assert_eq!(store.get(b"c", 100), None);
            assert_eq!(
                store.get(b"medium_key_1234", 100),
                Some(vec![b'm'; 45].as_slice())
            );
            assert_eq!(
                store.get(b"big_key_12345678", 100),
                Some(vec![b'B'; 150].as_slice())
            );
        }

        // Simulate torn/corrupt last byte inside committed tail
        let committed = u64::from_le_bytes(backing[16..24].try_into().unwrap()) as usize;
        backing[committed - 1] ^= 0xFF;

        // Boot 3: stops cleanly before corrupt record instead of failing mount
        {
            let mut store = KvStore::new();
            let (_wal, stats) = NvdimmWal::mount_and_replay(&mut backing, &mut store, 0).unwrap();
            assert!(stats.truncated_tail);
            assert_eq!(stats.replayed_ops, 5);
            assert_eq!(store.get(b"a", 0), Some(b"one".as_slice()));
            assert_eq!(store.get(b"big_key_12345678", 0), None);
        }
    }
}
