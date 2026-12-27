//! Streaming RESP2 (Redis Serialization Protocol) parser and command executor.

use alloc::format;
use alloc::vec::Vec;

use crate::config::Role;
use crate::store::{KvStore, SetMode, SetOutcome};
use crate::wal::{NvdimmWal, encode_repl_del, encode_repl_flush, encode_repl_set};

const MAX_BULK_ARGS: usize = 64;
const MAX_BULK_LEN: usize = 512 * 1024;
const MAX_KEYS_RETURNED: usize = 1000;

/// Result of attempting to parse one RESP2 or inline command from a TCP receive buffer.
#[derive(Debug, PartialEq, Eq)]
pub enum ParseResult<'a> {
    Command { args: Vec<&'a [u8]>, consumed: usize },
    Incomplete,
    Error(&'static str),
}

/// Zero-allocation parsed RESP2 / inline command outcome backed by a fixed stack buffer.
#[derive(Debug, PartialEq, Eq)]
pub enum ParseStatus {
    Command { argc: usize, consumed: usize },
    Incomplete,
    Error(&'static str),
}

/// Stack-allocated argument slice table (`MAX_BULK_ARGS` = 64) for zero-alloc parsing.
pub struct ArgBuf<'a> {
    items: [MaybeUninit<&'a [u8]>; MAX_BULK_ARGS],
    init_len: usize,
}

impl<'a> Default for ArgBuf<'a> {
    #[inline(always)]
    fn default() -> Self {
        Self {
            items: [const { MaybeUninit::uninit() }; MAX_BULK_ARGS],
            init_len: 0,
        }
    }
}

impl<'a> ArgBuf<'a> {
    #[inline(always)]
    pub fn as_slice(&self, argc: usize) -> &[&'a [u8]] {
        assert!(argc <= self.init_len);
        // SAFETY: `parse_command_into` initializes `items[..self.init_len]`.
        unsafe { slice::from_raw_parts(self.items.as_ptr().cast::<&'a [u8]>(), argc) }
    }
}

/// Post-command connection action.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExecAction {
    Continue,
    Quit,
}

/// Live server telemetry reported by `INFO`.
#[derive(Debug, Clone, Copy)]
pub struct ServerInfo<'a> {
    pub version: &'a str,
    pub boot_mode: &'a str,
    pub role: Role,
    pub cluster_id: u16,
    pub uptime_ms: u64,
    pub ip_mtu: usize,
    pub ipv6_str: &'a str,
    pub port: u16,
    pub ops_total: u64,
    pub active_conns: usize,
    pub nvdimm_replayed_ops: u64,
    pub heap_used_bytes: usize,
    pub heap_free_bytes: usize,
    pub l2_attached: bool,
    pub l2_mtu: usize,
    pub l2_tx_frames: u64,
    pub l2_rx_frames: u64,
    pub l2_replicated_ops: u64,
    pub rx_irq_armed: bool,
    pub lapic_wakeups: u64,
    pub irq_wakeups: u64,
}

use core::mem::MaybeUninit;
use core::slice;
use core::sync::atomic::{AtomicU8, Ordering};

const FEAT_UNINIT: u8 = 0;
const FEAT_SCALAR: u8 = 1;
const FEAT_AVX512: u8 = 2;

static CPU_FEAT: AtomicU8 = AtomicU8::new(FEAT_UNINIT);

const RET_INCOMPLETE: u64 = u64::MAX - 1;
const RET_ERR_INLINE_LONG: u64 = u64::MAX - 2;
const RET_INLINE_NL_TAG: u64 = 1u64 << 62;
const RET_INLINE_NL_MASK: u64 = RET_INLINE_NL_TAG - 1;

// Sentinel `argc` codes (> MAX_BULK_ARGS = 64) returned in `(argc, consumed)` register pairs.
const ASM_INCOMPLETE: usize = 66;
const ASM_ERR_MISSING_CRLF: usize = 67;
const ASM_ERR_TOO_LARGE: usize = 68;
const ASM_ERR_TOO_MANY_ARGS: usize = 69;
const ASM_ERR_EXPECTED_DOLLAR: usize = 70;
const ASM_ERR_INVALID_COUNT: usize = 71;
const ASM_ERR_INVALID_BULK_LEN: usize = 72;
const ASM_ERR_INLINE_TOO_LONG: usize = 73;

#[inline(always)]
fn encode_status(status: ParseStatus) -> (usize, usize) {
    match status {
        ParseStatus::Command { argc, consumed } => (argc, consumed),
        ParseStatus::Incomplete => (ASM_INCOMPLETE, 0),
        ParseStatus::Error(msg) => {
            let code = match msg.as_bytes().first().copied() {
                Some(b'm') => ASM_ERR_MISSING_CRLF,
                Some(b'b') => ASM_ERR_TOO_LARGE,
                Some(b't') => ASM_ERR_TOO_MANY_ARGS,
                Some(b'e') => ASM_ERR_EXPECTED_DOLLAR,
                Some(b'i') => match msg.as_bytes().get(8).copied() {
                    Some(b'm') => ASM_ERR_INVALID_COUNT,
                    Some(b'b') => ASM_ERR_INVALID_BULK_LEN,
                    _ => ASM_ERR_INLINE_TOO_LONG,
                },
                _ => ASM_ERR_INVALID_COUNT,
            };
            (code, 0)
        }
    }
}

#[cold]
#[inline(never)]
fn decode_err_msg(code: usize) -> &'static str {
    match code {
        ASM_ERR_MISSING_CRLF => "missing CRLF after bulk payload",
        ASM_ERR_TOO_LARGE => "bulk string exceeds 512 KiB limit",
        ASM_ERR_TOO_MANY_ARGS => "too many command arguments",
        ASM_ERR_EXPECTED_DOLLAR => "expected '$' bulk string",
        ASM_ERR_INVALID_COUNT => "invalid multibulk count",
        ASM_ERR_INVALID_BULK_LEN => "invalid bulk length",
        _ => "inline command too long",
    }
}

#[inline(always)]
fn decode_status_code(code: usize) -> ParseStatus {
    if code == ASM_INCOMPLETE {
        ParseStatus::Incomplete
    } else {
        ParseStatus::Error(decode_err_msg(code))
    }
}

#[cold]
#[inline(never)]
fn detect_cpu_features() -> u8 {
    #[cfg(target_arch = "x86_64")]
    let feat = unsafe { detect_x86_features() };
    #[cfg(not(target_arch = "x86_64"))]
    let feat = FEAT_SCALAR;
    CPU_FEAT.store(feat, Ordering::Relaxed);
    feat
}

#[cfg(target_arch = "x86_64")]
#[cold]
#[inline(never)]
unsafe fn detect_x86_features() -> u8 {
    let max_leaf: u32;
    unsafe {
        core::arch::asm!(
            "push rbx",
            "cpuid",
            "pop rbx",
            inout("eax") 0u32 => max_leaf,
            out("ecx") _,
            out("edx") _,
            options(nomem, preserves_flags),
        );
    }
    if max_leaf < 7 {
        return FEAT_SCALAR;
    }
    let ecx1: u32;
    unsafe {
        core::arch::asm!(
            "push rbx",
            "cpuid",
            "pop rbx",
            inout("eax") 1u32 => _,
            out("ecx") ecx1,
            out("edx") _,
            options(nomem, preserves_flags),
        );
    }
    // POPCNT (23), OSXSAVE (27), AVX (28)
    const NEED_ECX1: u32 = (1 << 23) | (1 << 27) | (1 << 28);
    if (ecx1 & NEED_ECX1) != NEED_ECX1 {
        return FEAT_SCALAR;
    }
    let xcr0_lo: u32;
    unsafe {
        core::arch::asm!(
            "xgetbv",
            in("ecx") 0u32,
            out("eax") xcr0_lo,
            out("edx") _,
            options(nomem, nostack, preserves_flags),
        );
    }
    // XMM (1), YMM (2), opmask (5), ZMM_Hi256 (6), Hi16_ZMM (7)
    if (xcr0_lo & 0xE6) != 0xE6 {
        return FEAT_SCALAR;
    }
    let ebx7: u32;
    unsafe {
        core::arch::asm!(
            "push rbx",
            "cpuid",
            "mov {ebx_out:e}, ebx",
            "pop rbx",
            inout("eax") 7u32 => _,
            inout("ecx") 0u32 => _,
            ebx_out = lateout(reg) ebx7,
            out("edx") _,
            options(nomem, preserves_flags),
        );
    }
    // BMI1 (3), AVX2 (5), BMI2 (8), AVX512F (16), AVX512BW (30), AVX512VL (31)
    const NEED_EBX7: u32 = (1 << 3) | (1 << 5) | (1 << 8) | (1 << 16) | (1 << 30) | (1 << 31);
    if (ebx7 & NEED_EBX7) == NEED_EBX7 {
        FEAT_AVX512
    } else {
        FEAT_SCALAR
    }
}

/// Parse a single RESP2 multibulk (`*N\r\n$L\r\n...`) or inline (`PING\r\n`) command into `out`
/// with zero heap allocations.
#[inline(always)]
pub fn parse_command_into<'a>(buf: &'a [u8], out: &mut ArgBuf<'a>) -> ParseStatus {
    let len = buf.len();
    let ptr = buf.as_ptr();
    let out_ptr = out.items.as_mut_ptr().cast::<&'a [u8]>();
    #[cfg(target_arch = "x86_64")]
    {
        let (argc, consumed) = if len >= 10 && unsafe { *ptr } == b'*' {
            let end = unsafe { ptr.add(len) };
            let (a, cur_ptr) = unsafe { parse_multibulk_gpr_inline(ptr, end, out_ptr) };
            if a <= MAX_BULK_ARGS {
                (a, (cur_ptr as usize).wrapping_sub(ptr as usize))
            } else {
                unsafe { decode_multibulk_slow_raw(a, ptr, end, out_ptr) }
            }
        } else if len == 0 {
            (ASM_INCOMPLETE, 0)
        } else if unsafe { *ptr } == b'*' {
            unsafe { parse_short_multibulk_raw(ptr, len, out_ptr) }
        } else {
            unsafe { parse_inline_fast_raw(ptr, len, out_ptr) }
        };
        if argc <= MAX_BULK_ARGS {
            out.init_len = argc;
            return ParseStatus::Command { argc, consumed };
        }
        out.init_len = 0;
        decode_status_code(argc)
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        let status = unsafe { parse_command_raw(buf, out_ptr) };
        out.init_len = match status {
            ParseStatus::Command { argc, .. } => argc,
            _ => 0,
        };
        status
    }
}

/// Parse a single RESP2 multibulk (`*N\r\n$L\r\n...`) or inline (`PING\r\n`) command.
#[inline]
pub fn parse_command(buf: &[u8]) -> ParseResult<'_> {
    let mut raw = [MaybeUninit::<&[u8]>::uninit(); MAX_BULK_ARGS];
    match unsafe { parse_command_raw(buf, raw.as_mut_ptr().cast::<&[u8]>()) } {
        ParseStatus::Command { argc, consumed } => {
            // SAFETY: parse_command_raw initializes `raw[..argc]` with `argc <= MAX_BULK_ARGS`.
            let slice = unsafe { slice::from_raw_parts(raw.as_ptr().cast::<&[u8]>(), argc) };
            ParseResult::Command {
                args: slice.to_vec(),
                consumed,
            }
        }
        ParseStatus::Incomplete => ParseResult::Incomplete,
        ParseStatus::Error(e) => ParseResult::Error(e),
    }
}

/// SAFETY: `out_ptr` must be valid for writes of up to `MAX_BULK_ARGS` elements of `&'a [u8]`.
#[inline(always)]
unsafe fn parse_command_raw<'a>(buf: &'a [u8], out_ptr: *mut &'a [u8]) -> ParseStatus {
    let len = buf.len();
    let ptr = buf.as_ptr();
    #[cfg(target_arch = "x86_64")]
    {
        let (argc, consumed) = if len >= 10 && unsafe { *ptr } == b'*' {
            let end = unsafe { ptr.add(len) };
            let (a, cur_ptr) = unsafe { parse_multibulk_gpr_inline(ptr, end, out_ptr) };
            if a <= MAX_BULK_ARGS {
                (a, (cur_ptr as usize).wrapping_sub(ptr as usize))
            } else {
                unsafe { decode_multibulk_slow_raw(a, ptr, end, out_ptr) }
            }
        } else if len == 0 {
            (ASM_INCOMPLETE, 0)
        } else if unsafe { *ptr } == b'*' {
            unsafe { parse_short_multibulk_raw(ptr, len, out_ptr) }
        } else {
            unsafe { parse_inline_fast_raw(ptr, len, out_ptr) }
        };
        if argc <= MAX_BULK_ARGS {
            return ParseStatus::Command { argc, consumed };
        }
        decode_status_code(argc)
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        if len == 0 {
            return ParseStatus::Incomplete;
        }
        if unsafe { *ptr } == b'*' {
            unsafe { parse_multibulk_raw(buf, ptr, len, out_ptr) }
        } else {
            unsafe { parse_inline_dispatch(buf, ptr, len, out_ptr) }
        }
    }
}

#[cfg(target_arch = "x86_64")]
#[cold]
#[inline(never)]
unsafe fn decode_multibulk_slow_raw<'a>(
    code: usize,
    ptr: *const u8,
    end: *const u8,
    out_ptr: *mut &'a [u8],
) -> (usize, usize) {
    if code >= ASM_INCOMPLETE {
        return (code, 0);
    }
    let len = (end as usize) - (ptr as usize);
    let buf = unsafe { slice::from_raw_parts(ptr, len) };
    encode_status(unsafe { parse_multibulk_nonfused(buf, ptr, len, out_ptr) })
}

#[cfg(target_arch = "x86_64")]
#[cold]
#[inline(never)]
unsafe fn parse_short_multibulk_raw<'a>(
    ptr: *const u8,
    len: usize,
    out_ptr: *mut &'a [u8],
) -> (usize, usize) {
    if len >= 4 {
        let w4 = unsafe { (ptr as *const u32).read_unaligned() };
        if w4 == 0x0A0D_302A {
            return (0, 4);
        }
        if (w4 & 0xFFFF_00FF) == 0x0A0D_002A {
            let d = ((w4 >> 8) as u8).wrapping_sub(b'1');
            if d < 9 {
                if len == 4 {
                    return (ASM_INCOMPLETE, 0);
                }
                if unsafe { *ptr.add(4) } != b'$' {
                    return (ASM_ERR_EXPECTED_DOLLAR, 0);
                }
                if len == 5 {
                    return (ASM_INCOMPLETE, 0);
                }
                let b5 = unsafe { *ptr.add(5) };
                if b5.wrapping_sub(b'0') < 10 {
                    if len == 6 {
                        return (ASM_INCOMPLETE, 0);
                    }
                    let b6 = unsafe { *ptr.add(6) };
                    if b6 == b'\r' && (len == 7 || unsafe { *ptr.add(7) } == b'\n') {
                        return (ASM_INCOMPLETE, 0);
                    }
                }
            }
        }
        if len >= 5 && w4 == 0x0D31_2D2A && unsafe { *ptr.add(4) } == b'\n' {
            return (0, 5);
        }
    } else {
        if len == 1 {
            return (ASM_INCOMPLETE, 0);
        }
        let b1 = unsafe { *ptr.add(1) };
        if b1.wrapping_sub(b'0') < 10 || b1 == b'-' {
            if len == 2 {
                return (ASM_INCOMPLETE, 0);
            }
            let b2 = unsafe { *ptr.add(2) };
            if b2 == b'\r' || b2.wrapping_sub(b'0') < 10 {
                return (ASM_INCOMPLETE, 0);
            }
        }
    }
    let buf = unsafe { slice::from_raw_parts(ptr, len) };
    encode_status(unsafe { parse_multibulk_nonfused(buf, ptr, len, out_ptr) })
}

#[cfg(target_arch = "x86_64")]
#[inline(always)]
unsafe fn parse_inline_fast_raw<'a>(
    ptr: *const u8,
    len: usize,
    out_ptr: *mut &'a [u8],
) -> (usize, usize) {
    let mut feat = CPU_FEAT.load(Ordering::Relaxed);
    if feat == FEAT_UNINIT {
        feat = detect_cpu_features();
    }
    if feat == FEAT_AVX512 {
        let ret = unsafe { parse_inline_avx512(ptr, len, out_ptr) };
        if ret < RET_INLINE_NL_TAG {
            return (
                (ret >> 48) as usize,
                (ret & 0x0000_FFFF_FFFF_FFFF) as usize,
            );
        }
        return unsafe { parse_inline_avx512_slow(ret, ptr, len, out_ptr) };
    }
    unsafe { parse_inline_scalar_raw(ptr, len, out_ptr) }
}

#[cfg(target_arch = "x86_64")]
#[cold]
#[inline(never)]
unsafe fn parse_inline_avx512_slow<'a>(
    ret: u64,
    ptr: *const u8,
    len: usize,
    out_ptr: *mut &'a [u8],
) -> (usize, usize) {
    if ret == RET_INCOMPLETE {
        return (ASM_INCOMPLETE, 0);
    }
    if ret == RET_ERR_INLINE_LONG {
        return (ASM_ERR_INLINE_TOO_LONG, 0);
    }
    if (ret & RET_INLINE_NL_TAG) != 0 {
        let nl = (ret & RET_INLINE_NL_MASK) as usize;
        return encode_status(unsafe { parse_inline_tokenize(ptr, nl, out_ptr) });
    }
    let buf = unsafe { slice::from_raw_parts(ptr, len) };
    encode_status(unsafe { parse_inline_raw(buf, ptr, len, out_ptr) })
}

#[cfg(target_arch = "x86_64")]
#[cold]
#[inline(never)]
unsafe fn parse_inline_scalar_raw<'a>(
    ptr: *const u8,
    len: usize,
    out_ptr: *mut &'a [u8],
) -> (usize, usize) {
    let buf = unsafe { slice::from_raw_parts(ptr, len) };
    encode_status(unsafe { parse_inline_raw(buf, ptr, len, out_ptr) })
}

/// Zero-call, zero-spill, 8-cycle/arg pure-GPR inline RESP2 multibulk parser.
/// Features:
/// - Zero-slow-LEA 1..2 digit pointer advance (`add t1, t1` + `shl t1, 2` + `lea [t4 + t1]`).
/// - Fused Header + Arg0 (`len0 == 3` GET/SET/DEL/TTL) + Arg1 parallel load (`cur2` in 8c!).
/// - Zero-load Fused `len0 == 4` (MGET/INCR/DECR/PING/ECHO/PTTL) reusing `[ptr+13..21]`.
/// - Early `byte[cur+3] >= '0'` exit in Arg 2 & Loop -> parallel 3..=6 digit tree for `large_val`!
/// - Inline `< 8` byte tail handling (`$0\r\n\r\n`, `$1\r\nX\r\n`, truncated incomplete).
/// Zero SSE/AVX/ZMM registers -> identical on `x86_64-unknown-none`, `uefi`, and `linux-gnu`.
#[cfg(target_arch = "x86_64")]
#[inline(always)]
unsafe fn parse_multibulk_gpr_inline<'a>(
    ptr: *const u8,
    end: *const u8,
    slot: *mut &'a [u8],
) -> (usize, *const u8) {
    let argc: usize;
    let cur_ptr: *const u8;
    unsafe {
        core::arch::asm!(
            // Entry guarantee: end - ptr >= 10 and byte [ptr] == '*'
            // --- Ultra-Fast Fused `*N\r\n$3\r\nXXX\r\n$L1\r\n` (GET/SET/DEL/TTL, argc 2..=9) ---
            "lea {t0}, [{ptr} + 21]",
            "cmp {t0}, {end}",
            "ja 31f",
            "mov {t0}, qword ptr [{ptr} + 13]",        // Arg 1 w (c0 -> c4)
            "movzx {t1:e}, byte ptr [{ptr} + 14]",     // Arg 1 b1 (c0 -> c4)
            "movzx ecx, byte ptr [{ptr} + 15]",        // Arg 1 b2 (c0 -> c4)
            "lea {t3}, [{ptr} - 29]",                  // ptr + 13 - 42 (FREE c0->c1)
            "lea {t4}, [{ptr} - 508]",                 // ptr + 13 - 521 (FREE c0->c1)
            "mov {cur}, qword ptr [{ptr}]",            // Header w0 (c1 -> c5)
            "movzx {argc:e}, byte ptr [{ptr} + 1]",    // N ascii (c1 -> c5)
            "add {t3}, {t1}",                          // cur2_1d
            "add {t4}, rcx",                           // ptr - 508 + b2
            "lea {t1:e}, [{t1} + {t1}*4]",             // 5*b1 (1c on Zen 4!)
            "sub ecx, 0x30",                           // d1
            "lea {t4}, [{t4} + {t1}*2]",               // cur2_2d (1c on Zen 4!)
            "cmp ecx, 10",                             // CF=1 iff is2
            "cmovb {t3}, {t4}",                        // t3 = cur2! (7c! CF intact)
            // Validate `*N\r\n$3\r\n` + N in 2..=9 + Arg 0 trailing CRLF at [ptr+11]
            "mov {t4}, 0xffffffffffff00ff",
            "and {cur}, {t4}",
            "mov {t4}, 0x0a0d33240a0d002a",
            "cmp {cur}, {t4}",
            "jne 30f",
            "sub {argc:e}, 0x30",
            "lea {t4:e}, [{argc} - 2]",
            "cmp {t4:e}, 8",
            "jae 31f",
            "cmp word ptr [{ptr} + 11], 0x0a0d",
            "jne 93f",
            // Store Arg 0: (ptr + 8, 3)
            "lea {t4}, [{ptr} + 8]",
            "mov qword ptr [{slot}], {t4}",
            "mov qword ptr [{slot} + 8], 3",
            // Immediately commit cur = cur2 + store Arg 1
            "mov {cur}, {t3}",                         // cur = cur2 (0c mov elim!)
            "lea {t4}, [{ptr} + 17]",                  // data_ptr1_1d
            "lea {t3}, [{ptr} + 18]",                  // data_ptr1_2d
            "cmp ecx, 10",
            "cmovb {t4}, {t3}",                        // t4 = data_ptr1
            "mov qword ptr [{slot} + 16], {t4}",
            "lea {t3}, [{cur} - 2]",
            "sub {t3}, {t4}",                          // blen1
            "mov qword ptr [{slot} + 24], {t3}",
            "cmp {t0:l}, 0x24",
            "jne 96f",
            "sub {t1:e}, 240",                         // 5*b1 - 240 = 5*d0
            "cmp {t1:e}, 46",
            "jae 91f",
            "mov {t4}, {t0}",
            "shr {t4}, 16",
            "mov {t3:e}, {t4:e}",
            "shr {t3:e}, 8",
            "cmp ecx, 10",
            "cmovb {t4:e}, {t3:e}",
            "cmp {t4:x}, 0x0a0d",
            "jne 50f",                                 // Arg 1 >= 3 digits
            "cmp {cur}, {end}",
            "ja 92f",
            "cmp word ptr [{cur} - 2], 0x0a0d",
            "jne 93f",
            "cmp {argc:e}, 2",
            "je 99f",                                  // count == 2 -> done! (returns cur directly!)

            // --- Unrolled Arg 2 (falls straight through from fused Arg 0+1!) ---
            "18:",
            "lea {t0}, [{cur} + 8]",
            "cmp {t0}, {end}",
            "ja 52f",
            "mov {t0}, qword ptr [{cur}]",
            "movzx {t1:e}, byte ptr [{cur} + 1]",
            "movzx ecx, byte ptr [{cur} + 2]",
            "test {t0:e}, 0x20000000",                 // ZERO extra load! Bit 5 of byte 3 == 1 iff digit ('0'..'9')!
            "jnz 20f",                                 // Early exit to parallel 3..6d tree (large_val hot path!)
            "lea {t3}, [{cur} - 42]",
            "lea {t4}, [{cur} - 521]",
            "add {t3}, {t1}",
            "add {t4}, rcx",
            "lea {t1:e}, [{t1} + {t1}*4]",             // 5*b1 (1c)
            "sub ecx, 0x30",                           // d1
            "lea {t4}, [{t4} + {t1}*2]",               // cur3_2d (1c)
            "cmp ecx, 10",                             // CF=1 iff is2
            "cmovb {t3}, {t4}",                        // t3 = cur3 (7c! CF intact)
            "lea {t4}, [{cur} + 4]",
            "lea {cur}, [{cur} + 5]",
            "cmovb {t4}, {cur}",                       // t4 = data_ptr2
            "mov {cur}, {t3}",                         // cur = cur3 (0c mov elim!)
            "mov qword ptr [{slot} + 32], {t4}",
            "lea {t3}, [{cur} - 2]",
            "sub {t3}, {t4}",                          // blen2
            "mov qword ptr [{slot} + 40], {t3}",
            "cmp {t0:l}, 0x24",
            "jne 96f",
            "sub {t1:e}, 240",
            "cmp {t1:e}, 46",
            "jae 91f",
            "mov {t4}, {t0}",
            "shr {t4}, 16",
            "mov {t3:e}, {t4:e}",
            "shr {t3:e}, 8",
            "cmp ecx, 10",
            "cmovb {t4:e}, {t3:e}",
            "cmp {t4:x}, 0x0a0d",
            "jne 91f",                                 // bit 5 of byte 3 was 0 -> cannot be valid 3..6d
            "cmp {cur}, {end}",
            "ja 92f",
            "cmp word ptr [{cur} - 2], 0x0a0d",
            "jne 93f",
            "cmp {argc:e}, 3",
            "je 99f",                                  // count == 3 -> done!

            // count >= 4: pack ((count - 3) << 16) | count and FALL STRAIGHT INTO 60:!
            "lea {t0:e}, [{argc} - 3]",
            "shl {t0:e}, 16",
            "or {argc:e}, {t0:e}",
            "add {slot}, 48",

            // --- Tight generic loop (argc = (rem_args << 16) | count) ---
            "60:",
            "lea {t0}, [{cur} + 8]",
            "cmp {t0}, {end}",
            "ja 90f",
            "mov {t0}, qword ptr [{cur}]",
            "movzx {t1:e}, byte ptr [{cur} + 1]",
            "movzx ecx, byte ptr [{cur} + 2]",
            "test {t0:e}, 0x20000000",                 // ZERO extra load! Early exit for 3..6d in loop!
            "jnz 65f",
            "lea {t3}, [{cur} - 42]",
            "lea {t4}, [{cur} - 521]",
            "add {t3}, {t1}",
            "add {t4}, rcx",
            "lea {t1:e}, [{t1} + {t1}*4]",
            "sub ecx, 0x30",
            "lea {t4}, [{t4} + {t1}*2]",
            "cmp ecx, 10",
            "cmovb {t3}, {t4}",
            "lea {t4}, [{cur} + 4]",
            "lea {cur}, [{cur} + 5]",
            "cmovb {t4}, {cur}",
            "mov {cur}, {t3}",
            "mov qword ptr [{slot}], {t4}",
            "lea {t3}, [{cur} - 2]",
            "sub {t3}, {t4}",
            "mov qword ptr [{slot} + 8], {t3}",
            "cmp {t0:l}, 0x24",
            "jne 96f",
            "sub {t1:e}, 240",
            "cmp {t1:e}, 46",
            "jae 91f",
            "mov {t4}, {t0}",
            "shr {t4}, 16",
            "mov {t3:e}, {t4:e}",
            "shr {t3:e}, 8",
            "cmp ecx, 10",
            "cmovb {t4:e}, {t3:e}",
            "cmp {t4:x}, 0x0a0d",
            "jne 91f",
            "cmp {cur}, {end}",
            "ja 92f",
            "cmp word ptr [{cur} - 2], 0x0a0d",
            "jne 93f",
            "add {slot}, 16",
            "sub {argc:e}, 0x10000",
            "test {argc:e}, 0xffff0000",
            "jnz 60b",
            "jmp 99f",

            // --- Ultra-Fast Early-Exit Parallel 3..=6 Digit Tree for Arg 2 (large_val hot path!) ---
            // Entry directly from `jnz 20f`: cur=cur_old, t0=qword[cur], t1=b1, ecx=b2
            "20:",
            "cmp {t0:l}, 0x24",
            "jne 96f",
            "sub {t1:e}, 0x30",                        // d0
            "cmp {t1:e}, 10",
            "jae 91f",
            "sub ecx, 0x30",                           // d1
            "cmp ecx, 10",
            "jae 91f",
            "lea {t3:e}, [{t1} + {t1}*4]",             // 5*d0 (1c)
            "lea {t3:e}, [rcx + {t3}*2]",              // t3 = A = 10*d0 + d1 (1c!)
            "mov {t1}, {t0}",
            "shr {t1}, 24",
            "movzx {t1:e}, {t1:l}",
            "sub {t1:e}, 0x30",                        // t1 = d2
            "cmp {t1:e}, 10",
            "jae 91f",
            "shr {t0}, 32",                            // t0:e = bytes 4,5,6,7
            "cmp {t0:x}, 0x0a0d",
            "je 23f",
            "movzx ecx, {t0:l}",
            "sub ecx, 0x30",                           // ecx = d3
            "cmp ecx, 10",
            "jae 91f",
            "shr {t0:e}, 8",                           // bytes 5,6,7
            "cmp {t0:x}, 0x0a0d",
            "je 24f",
            "movzx {t4:e}, {t0:l}",
            "sub {t4:e}, 0x30",                        // t4 = d4
            "cmp {t4:e}, 10",
            "jae 91f",
            "shr {t0:e}, 8",                           // bytes 6,7
            "cmp {t0:x}, 0x0a0d",
            "je 25f",
            // 6 digits: byte 6 = d5 (t0:l), byte 7 = '\r' ((t0>>8):l), byte 8 = '\n' ([cur+8])
            "imul {t3:e}, {t3:e}, 10000",              // 10000*A
            "imul {t1:e}, {t1:e}, 1000",               // 1000*d2
            "imul ecx, ecx, 100",                      // 100*d3
            "lea {t4:e}, [{t4} + {t4}*4]",             // 5*d4
            "add {t3:e}, {t1:e}",
            "add {t3:e}, ecx",
            "mov {t1:e}, {t0:e}",
            "shr {t1:e}, 8",
            "cmp {t1:l}, 0x0d",
            "jne 91f",
            "lea {t1}, [{cur} + 9]",
            "cmp {t1}, {end}",
            "ja 92f",
            "cmp byte ptr [{cur} + 8], 0x0a",
            "jne 91f",
            "movzx {t0:e}, {t0:l}",
            "sub {t0:e}, 0x30",                        // d5
            "cmp {t0:e}, 10",
            "jae 91f",
            "lea {t4:e}, [{t0} + {t4}*2]",             // 10*d4 + d5
            "add {t3:e}, {t4:e}",                      // blen = 6-digit
            "mov {t4}, {t1}",                          // data_ptr = cur + 9
            "cmp {t3:e}, 524288",
            "ja 94f",
            "jmp 27f",

            "23:",                                     // 3 digits: 10*A + d2
            "lea {t4:e}, [{t3} + {t3}*4]",
            "lea {t3:e}, [{t1} + {t4}*2]",
            "lea {t4}, [{cur} + 6]",
            "jmp 27f",

            "24:",                                     // 4 digits: 100*A + (10*d2 + d3)
            "imul {t3:e}, {t3:e}, 100",
            "lea {t4:e}, [{t1} + {t1}*4]",
            "lea {t1:e}, [rcx + {t4}*2]",
            "add {t3:e}, {t1:e}",
            "lea {t4}, [{cur} + 7]",
            "jmp 27f",

            "25:",                                     // 5 digits: 1000*A + 100*d2 + (10*d3 + d4)
            "imul {t3:e}, {t3:e}, 1000",
            "imul {t1:e}, {t1:e}, 100",
            "lea ecx, [rcx + rcx*4]",
            "lea ecx, [{t4} + rcx*2]",
            "add {t3:e}, {t1:e}",
            "add {t3:e}, ecx",
            "lea {t4}, [{cur} + 8]",

            "27:",                                     // Finish Arg 2: t4 = data_ptr, t3 = blen
            "lea {cur}, [{t4} + 2]",                   // data_ptr + 2
            "add {cur}, {t3}",                         // cur_next (1c after blen!)
            "cmp {cur}, {end}",
            "ja 92f",
            "cmp word ptr [{cur} - 2], 0x0a0d",
            "jne 93f",
            "mov qword ptr [{slot} + 32], {t4}",
            "mov qword ptr [{slot} + 40], {t3}",
            "cmp {argc:e}, 3",
            "je 99f",
            "lea {t0:e}, [{argc} - 3]",
            "shl {t0:e}, 16",
            "or {argc:e}, {t0:e}",
            "add {slot}, 48",
            "jmp 60b",

            // Loop / Arg 1 3..=6 digit cascade (entry: cur=cur_old, t0=qword[cur], t1=b1, ecx=b2)
            "65:",
            "cmp {t0:l}, 0x24",
            "jne 96f",
            "sub {t1:e}, 0x30",
            "cmp {t1:e}, 10",
            "jae 91f",
            "sub ecx, 0x30",
            "cmp ecx, 10",
            "jae 91f",
            "lea {t3:e}, [{t1} + {t1}*4]",
            "lea {t3:e}, [rcx + {t3}*2]",
            "mov {t1}, {t0}",
            "shr {t1}, 24",
            "movzx {t1:e}, {t1:l}",
            "sub {t1:e}, 0x30",
            "cmp {t1:e}, 10",
            "jae 91f",
            "shr {t0}, 32",
            "lea {t4:e}, [{t3} + {t3}*4]",
            "lea {t3:e}, [{t1} + {t4}*2]",
            "lea {t4}, [{cur} + 6]",
            "cmp {t0:x}, 0x0a0d",
            "je 66f",
            "movzx {t1:e}, {t0:l}",
            "sub {t1:e}, 0x30",
            "cmp {t1:e}, 10",
            "jae 91f",
            "lea {t4:e}, [{t3} + {t3}*4]",
            "lea {t3:e}, [{t1} + {t4}*2]",
            "shr {t0:e}, 8",
            "lea {t4}, [{cur} + 7]",
            "cmp {t0:x}, 0x0a0d",
            "je 66f",
            "movzx {t1:e}, {t0:l}",
            "sub {t1:e}, 0x30",
            "cmp {t1:e}, 10",
            "jae 91f",
            "lea {t4:e}, [{t3} + {t3}*4]",
            "lea {t3:e}, [{t1} + {t4}*2]",
            "shr {t0:e}, 8",
            "lea {t4}, [{cur} + 8]",
            "cmp {t0:x}, 0x0a0d",
            "je 66f",
            "movzx {t1:e}, {t0:l}",
            "sub {t1:e}, 0x30",
            "cmp {t1:e}, 10",
            "jae 91f",
            "shr {t0:e}, 8",
            "cmp {t0:l}, 0x0d",
            "jne 91f",
            "lea {t4}, [{cur} + 9]",
            "cmp {t4}, {end}",
            "ja 92f",
            "cmp byte ptr [{cur} + 8], 0x0a",
            "jne 91f",
            "lea {t0:e}, [{t3} + {t3}*4]",
            "lea {t3:e}, [{t1} + {t0}*2]",
            "cmp {t3:e}, 524288",
            "ja 94f",

            "66:",
            "lea {cur}, [{t4} + 2]",
            "add {cur}, {t3}",
            "cmp {cur}, {end}",
            "ja 92f",
            "cmp word ptr [{cur} - 2], 0x0a0d",
            "jne 93f",
            "mov qword ptr [{slot}], {t4}",
            "mov qword ptr [{slot} + 8], {t3}",
            "add {slot}, 16",
            "sub {argc:e}, 0x10000",
            "test {argc:e}, 0xffff0000",
            "jnz 60b",
            "jmp 99f",

            // Arg 1 (len0==3) had >= 3 digits: cur = ptr + 13, reload t1=b1, ecx=b2 from t0!
            "50:",
            "lea {cur}, [{ptr} + 13]",
            "mov {t1}, {t0}",
            "shr {t1}, 8",
            "movzx {t1:e}, {t1:l}",
            "mov rcx, {t0}",
            "shr rcx, 16",
            "movzx ecx, cl",
            "lea {t4:e}, [{argc} - 1]",
            "shl {t4:e}, 16",
            "or {argc:e}, {t4:e}",
            "add {slot}, 16",
            "jmp 65b",

            // Arg 2 < 8 bytes left
            "52:",
            "lea {t4:e}, [{argc} - 2]",
            "shl {t4:e}, 16",
            "or {argc:e}, {t4:e}",
            "add {slot}, 32",
            "jmp 90f",

            // --- Fast Zero-Load Fused `*N\r\n$4\r\nXXXX\r\n$L1\r\n` (MGET/INCR/DECR/PING/ECHO/PTTL) ---
            "30:",
            "mov {t4}, 0x0a0d34240a0d002a",
            "cmp {cur}, {t4}",
            "jne 31f",
            "sub {argc:e}, 0x30",
            "cmp {argc:e}, 1",
            "je 33f",                                  // *1\r\n$4\r\nPING\r\n fast path!
            "lea {t4:e}, [{argc} - 2]",
            "cmp {t4:e}, 8",
            "jae 31f",
            "cmp word ptr [{ptr} + 12], 0x0a0d",
            "jne 93f",
            "shr {t0}, 8",                             // bytes 14..20: $, b1, b2, b3, b4, b5, b6
            "cmp {t0:l}, 0x24",
            "jne 96f",
            "lea {t4}, [{ptr} + 8]",
            "mov qword ptr [{slot}], {t4}",
            "mov qword ptr [{slot} + 8], 4",
            "mov {t1}, {t0}",
            "shr {t1}, 8",
            "movzx {t1:e}, {t1:l}",                    // b1 (byte 15)
            "mov rcx, {t0}",
            "shr rcx, 16",
            "movzx ecx, cl",                           // b2 (byte 16)
            "lea {t3}, [{ptr} - 28]",                  // ptr + 14 - 42
            "lea {t4}, [{ptr} - 507]",                 // ptr + 14 - 521
            "add {t3}, {t1}",                          // cur2_1d
            "add {t4}, rcx",                           // ptr - 507 + b2
            "lea {t1:e}, [{t1} + {t1}*4]",             // 5*b1
            "sub ecx, 0x30",                           // d1
            "lea {t4}, [{t4} + {t1}*2]",               // cur2_2d
            "cmp ecx, 10",
            "cmovb {t3}, {t4}",                        // t3 = cur2
            "mov {cur}, {t3}",
            "lea {t4}, [{ptr} + 18]",
            "lea {t3}, [{ptr} + 19]",
            "cmovb {t4}, {t3}",
            "mov qword ptr [{slot} + 16], {t4}",
            "lea {t3}, [{cur} - 2]",
            "sub {t3}, {t4}",
            "mov qword ptr [{slot} + 24], {t3}",
            "sub {t1:e}, 240",
            "cmp {t1:e}, 46",
            "jae 91f",
            "mov {t4}, {t0}",
            "shr {t4}, 16",
            "mov {t3:e}, {t4:e}",
            "shr {t3:e}, 8",
            "cmp ecx, 10",
            "cmovb {t4:e}, {t3:e}",
            "cmp {t4:x}, 0x0a0d",
            "jne 32f",
            "cmp {cur}, {end}",
            "ja 92f",
            "cmp word ptr [{cur} - 2], 0x0a0d",
            "jne 93f",
            "cmp {argc:e}, 2",
            "je 99f",
            "jmp 18b",

            "33:",                                     // *1\r\n$4\r\nXXXX\r\n (PING/INFO/QUIT/ROLE!)
            "cmp word ptr [{ptr} + 12], 0x0a0d",
            "jne 93f",
            "lea {t4}, [{ptr} + 8]",
            "mov qword ptr [{slot}], {t4}",
            "mov qword ptr [{slot} + 8], 4",
            "lea {cur}, [{ptr} + 14]",
            "jmp 99f",

            "32:",                                     // Arg 1 >= 3 digits on len0==4
            "lea {cur}, [{ptr} + 14]",
            "lea {t0}, [{cur} + 8]",
            "cmp {t0}, {end}",
            "ja 91f",
            "mov {t0}, qword ptr [{cur}]",
            "movzx {t1:e}, byte ptr [{cur} + 1]",
            "movzx ecx, byte ptr [{cur} + 2]",
            "lea {t4:e}, [{argc} - 1]",
            "shl {t4:e}, 16",
            "or {argc:e}, {t4:e}",
            "add {slot}, 16",
            "jmp 65b",

            // --- General Fused Header + Arg 0 (len0 != 3,4, argc == 1, or rem < 21) ---
            "31:",
            "movzx {t1:e}, byte ptr [{ptr} + 5]",
            "lea {cur}, [{ptr} - 38]",
            "mov {t0}, qword ptr [{ptr}]",
            "movzx {argc:e}, byte ptr [{ptr} + 1]",
            "add {cur}, {t1}",
            "mov rcx, 0xffff00ffffff00ff",
            "and rcx, {t0}",
            "mov {t3}, 0x0a0d00240a0d002a",
            "cmp rcx, {t3}",
            "jne 40f",
            "sub {argc:e}, 0x30",
            "lea {t3:e}, [{argc} - 1]",
            "cmp {t3:e}, 9",
            "jae 40f",
            "sub {t1:e}, 0x30",
            "cmp {t1:e}, 10",
            "jae 40f",
            "cmp {cur}, {end}",
            "ja 92f",
            "cmp word ptr [{cur} - 2], 0x0a0d",
            "jne 93f",
            "lea {t3}, [{ptr} + 8]",
            "mov qword ptr [{slot}], {t3}",
            "mov qword ptr [{slot} + 8], {t1}",
            "cmp {argc:e}, 1",
            "je 99f",
            "lea {t4:e}, [{argc} - 1]",
            "shl {t4:e}, 16",
            "or {argc:e}, {t4:e}",
            "add {slot}, 16",
            "jmp 60b",

            // --- Non-fused headers (end - ptr >= 10): *0\r\n, *-N\r\n, *N\r\n, *NN\r\n ---
            "40:",
            "cmp {t0:e}, 0x0a0d302a",          // *0\r\n
            "je 41f",
            "mov {t1:e}, {t0:e}",
            "and {t1:e}, 0xffff00ff",
            "cmp {t1:e}, 0x0a0d002a",
            "jne 42f",
            "mov {t1:e}, {t0:e}",
            "shr {t1:e}, 8",
            "sub {t1:l}, 0x31",
            "cmp {t1:l}, 9",
            "jae 91f",
            "movzx {t1:e}, {t1:l}",
            "inc {t1:e}",
            "mov {argc:e}, {t1:e}",
            "shl {t1:e}, 16",
            "or {argc:e}, {t1:e}",
            "lea {cur}, [{ptr} + 4]",
            "jmp 60b",

            "41:",
            "xor {argc:e}, {argc:e}",
            "lea {cur}, [{ptr} + 4]",
            "jmp 99f",

            "42:",
            "cmp {t0:e}, 0x0d312d2a",          // *-1\r\n
            "jne 43f",
            "cmp byte ptr [{ptr} + 4], 0x0a",
            "jne 91f",
            "xor {argc:e}, {argc:e}",
            "lea {cur}, [{ptr} + 5]",
            "jmp 99f",

            "43:",                             // *NN\r\n (or 3-digit *NNN\r\n > 64 -> too many args)
            "cmp word ptr [{ptr} + 3], 0x0a0d",
            "jne 45f",
            "mov {t1:e}, {t0:e}",
            "shr {t1:e}, 8",
            "sub {t1:l}, 0x30",
            "cmp {t1:l}, 10",
            "jae 91f",
            "mov ecx, {t0:e}",
            "shr ecx, 16",
            "sub cl, 0x30",
            "cmp cl, 10",
            "jae 91f",
            "movzx {t1:e}, {t1:l}",
            "movzx ecx, cl",
            "lea {t1:e}, [{t1} + {t1}*4]",
            "lea {t1:e}, [rcx + {t1}*2]",
            "test {t1:e}, {t1:e}",
            "jz 44f",
            "cmp {t1:e}, 64",
            "ja 95f",
            "mov {argc:e}, {t1:e}",
            "shl {t1:e}, 16",
            "or {argc:e}, {t1:e}",
            "lea {cur}, [{ptr} + 5]",
            "jmp 60b",

            "45:",                             // 3-digit *NNN\r\n (NNN >= 100 -> ASM_ERR_TOO_MANY_ARGS)
            "cmp word ptr [{ptr} + 4], 0x0a0d",
            "jne 91f",
            "mov {t1:e}, {t0:e}",
            "shr {t1:e}, 8",
            "sub {t1:l}, 0x31",                // first digit '1'..'9'
            "cmp {t1:l}, 9",
            "jae 91f",
            "mov ecx, {t0:e}",
            "shr ecx, 16",
            "sub cl, 0x30",
            "cmp cl, 10",
            "jae 91f",
            "shr {t0:e}, 24",
            "sub {t0:l}, 0x30",
            "cmp {t0:l}, 10",
            "jae 91f",
            "jmp 95f",

            "44:",                             // *00\r\n
            "xor {argc:e}, {argc:e}",
            "lea {cur}, [{ptr} + 5]",
            "jmp 99f",

            // --- Inline < 8 bytes tail handler (cur <= end, end - cur < 8) ---
            "90:",
            "mov {t0}, {end}",
            "sub {t0}, {cur}",
            "jz 92f",
            "cmp byte ptr [{cur}], 0x24",
            "jne 96f",
            "cmp {t0:e}, 6",
            "jb 901f",
            "mov {t1:e}, dword ptr [{cur}]",
            "cmp {t1:e}, 0x0a0d3024",          // "$0\r\n"
            "jne 900f",
            "cmp word ptr [{cur} + 4], 0x0a0d",
            "jne 93f",
            "lea {t4}, [{cur} + 4]",
            "mov qword ptr [{slot}], {t4}",
            "mov qword ptr [{slot} + 8], 0",
            "add {cur}, 6",
            "add {slot}, 16",
            "sub {argc:e}, 0x10000",
            "test {argc:e}, 0xffff0000",
            "jnz 60b",
            "jmp 99f",

            "900:",
            "cmp {t0:e}, 7",
            "jb 91f",
            "cmp {t1:e}, 0x0a0d3124",          // "$1\r\n"
            "jne 91f",
            "cmp word ptr [{cur} + 5], 0x0a0d",
            "jne 93f",
            "lea {t4}, [{cur} + 4]",
            "mov qword ptr [{slot}], {t4}",
            "mov qword ptr [{slot} + 8], 1",
            "add {cur}, 7",
            "add {slot}, 16",
            "sub {argc:e}, 0x10000",
            "test {argc:e}, 0xffff0000",
            "jnz 92f",
            "jmp 99f",

            "901:",
            "cmp {t0:e}, 1",
            "je 92f",
            "movzx {t1:e}, byte ptr [{cur} + 1]",
            "sub {t1:e}, 0x30",
            "cmp {t1:e}, 10",
            "jae 91f",
            "cmp {t0:e}, 2",
            "je 92f",
            "movzx ecx, byte ptr [{cur} + 2]",
            "cmp ecx, 0x0d",
            "je 902f",
            "sub ecx, 0x30",
            "cmp ecx, 10",
            "jae 91f",
            "cmp {t0:e}, 3",
            "je 92f",
            "jmp 91f",

            "902:",
            "cmp {t0:e}, 3",
            "je 92f",
            "cmp byte ptr [{cur} + 3], 0x0a",
            "jne 91f",
            "jmp 92f",

            "91:", "mov {argc:e}, 65", "jmp 99f",
            "92:", "mov {argc:e}, 66", "jmp 99f",
            "93:", "mov {argc:e}, 67", "jmp 99f",
            "94:", "mov {argc:e}, 68", "jmp 99f",
            "95:", "mov {argc:e}, 69", "jmp 99f",
            "96:", "mov {argc:e}, 70",
            "99:",
            ptr = in(reg) ptr,
            end = in(reg) end,
            slot = inout(reg) slot => _,
            argc = out(reg) argc,
            cur = out(reg) cur_ptr,
            t0 = out(reg) _,
            t1 = out(reg) _,
            t3 = out(reg) _,
            t4 = out(reg) _,
            out("rcx") _,
            options(nostack),
        );
    }
    (argc, cur_ptr)
}

#[cfg(not(target_arch = "x86_64"))]
#[inline(never)]
unsafe fn parse_inline_dispatch<'a>(
    buf: &'a [u8],
    ptr: *const u8,
    len: usize,
    out_ptr: *mut &'a [u8],
) -> ParseStatus {
    #[cfg(target_arch = "x86_64")]
    {
        let mut feat = CPU_FEAT.load(Ordering::Relaxed);
        if feat == FEAT_UNINIT {
            feat = detect_cpu_features();
        }
        if feat == FEAT_AVX512 {
            let ret = unsafe { parse_inline_avx512(ptr, len, out_ptr) };
            if ret < RET_INLINE_NL_TAG {
                return ParseStatus::Command {
                    argc: (ret >> 48) as usize,
                    consumed: (ret & 0x0000_FFFF_FFFF_FFFF) as usize,
                };
            }
            if (ret & RET_INLINE_NL_TAG) != 0 && ret < RET_ERR_INLINE_LONG {
                let nl = (ret & RET_INLINE_NL_MASK) as usize;
                return unsafe { parse_inline_tokenize(ptr, nl, out_ptr) };
            }
            if ret == RET_INCOMPLETE {
                return ParseStatus::Incomplete;
            }
            if ret == RET_ERR_INLINE_LONG {
                return ParseStatus::Error("inline command too long");
            }
        }
    }
    unsafe { parse_inline_raw(buf, ptr, len, out_ptr) }
}

/// Ring-0 safe AVX-512BW+VL+BMI2 inline command parser & fast 256B/iter newline scanner.
#[cfg(target_arch = "x86_64")]
#[unsafe(naked)]
unsafe extern "sysv64" fn parse_inline_avx512<'a>(
    _ptr: *const u8,
    _len: usize,
    _out_ptr: *mut &'a [u8],
) -> u64 {
    core::arch::naked_asm!(
        // Inputs: rdi=ptr, rsi=len (>=1), rdx=out_ptr
        // Returns rax:
        //   (argc << 48) | consumed     if nl < 64
        //   (1 << 62) | nl              if nl >= 64 (exact nl offset, no rescan!)
        //   -2 (RET_INCOMPLETE)         if no \n and len <= 4096
        //   -3 (RET_ERR_INLINE_LONG)    if no \n and len > 4096
        // Single-shot 64B ZMM path with BMI2 bzhi + overlapped whitespace compare + 256B scan!
        "mov eax, 0x0a",
        "vpbroadcastb zmm1, eax",
        "cmp rsi, 64",
        "jb 1f",
        "vmovdqu8 zmm0, zmmword ptr [rdi]",
        "jmp 2f",

        "1:",
        "mov rax, -1",
        "bzhi rax, rax, rsi",
        "kmovq k1, rax",
        "vmovdqu8 zmm0 {{k1}}{{z}}, zmmword ptr [rdi]",

        "2:",
        "vpcmpeqb k1, zmm0, zmm1",
        "kmovq rax, k1",
        "test rax, rax",
        "jz 20f",

        // Newline found within first 64 bytes: overlap whitespace broadcast+compare with tzcnt & \r!
        "mov r10d, 0x20",
        "vpbroadcastb zmm2, r10d",
        "vpcmpeqb k2, zmm0, zmm2",
        "mov r10d, 0x09",
        "vpbroadcastb zmm3, r10d",
        "vpcmpeqb k3, zmm0, zmm3",
        "tzcnt rcx, rax",                // rcx = nl (0..=63)
        "lea r11, [rcx + 1]",            // r11 = consumed = nl + 1
        "mov r8, rcx",                   // r8 = line_end = nl
        "test rcx, rcx",
        "jz 15f",                        // nl == 0 -> argc=0, consumed=1
        "cmp byte ptr [rdi + rcx - 1], 0x0d",
        "jne 3f",
        "dec r8",                        // strip trailing \r
        "3:",
        "korq k2, k2, k3",
        "kmovq r9, k2",                  // ws_mask
        "not r9",
        "mov rax, -1",
        "bzhi rax, rax, r8",             // valid = (1 << line_end) - 1
        "and r9, rax",                   // tok = (!ws_mask) & valid
        "lea r8, [r9 + r9]",             // tok << 1
        "mov rax, r8",
        "not rax",
        "and rax, r9",                   // starts = tok & !(tok << 1)
        "not r9",
        "and r8, r9",                    // ends = (!tok) & (tok << 1)
        "xor r10d, r10d",                // argc = 0
        "test rax, rax",
        "jz 14f",

        "10:",
        "tzcnt rcx, rax",
        "tzcnt r9, r8",
        "sub r9, rcx",
        "add rcx, rdi",
        "mov qword ptr [rdx], rcx",
        "mov qword ptr [rdx + 8], r9",
        "add rdx, 16",
        "inc r10",
        "blsr r8, r8",
        "blsr rax, rax",
        "jnz 10b",

        "14:",
        "shl r10, 48",
        "or r10, r11",
        "mov rax, r10",
        "vzeroupper",
        "ret",

        "15:",
        "mov eax, 1",
        "vzeroupper",
        "ret",

        // No \n in first 64 bytes: scan 256B/iter for \n
        "20:",
        "mov r8d, 64",
        "21:",
        "lea rax, [r8 + 256]",
        "cmp rax, rsi",
        "ja 22f",
        "vmovdqu8 zmm0, zmmword ptr [rdi + r8]",
        "vmovdqu8 zmm2, zmmword ptr [rdi + r8 + 64]",
        "vmovdqu8 zmm3, zmmword ptr [rdi + r8 + 128]",
        "vmovdqu8 zmm4, zmmword ptr [rdi + r8 + 192]",
        "vpcmpeqb k1, zmm0, zmm1",
        "vpcmpeqb k2, zmm2, zmm1",
        "vpcmpeqb k3, zmm3, zmm1",
        "vpcmpeqb k4, zmm4, zmm1",
        "korq k5, k1, k2",
        "korq k6, k3, k4",
        "korq k5, k5, k6",
        "kmovq rax, k5",
        "test rax, rax",
        "jnz 26f",
        "add r8, 256",
        "jmp 21b",

        "22:",
        "lea rax, [r8 + 64]",
        "cmp rax, rsi",
        "ja 23f",
        "vmovdqu8 zmm0, zmmword ptr [rdi + r8]",
        "vpcmpeqb k1, zmm0, zmm1",
        "kmovq rax, k1",
        "test rax, rax",
        "jnz 25f",
        "add r8, 64",
        "jmp 22b",

        "23:",
        "mov rax, rsi",
        "sub rax, r8",
        "jbe 24f",
        "mov r9, -1",
        "bzhi r9, r9, rax",
        "kmovq k1, r9",
        "vmovdqu8 zmm0 {{k1}}{{z}}, zmmword ptr [rdi + r8]",
        "vpcmpeqb k1, zmm0, zmm1",
        "kmovq rax, k1",
        "test rax, rax",
        "jnz 25f",

        "24:", // no \n anywhere in buf
        "mov rax, -2",                   // RET_INCOMPLETE
        "mov r9, -3",                    // RET_ERR_INLINE_LONG
        "cmp rsi, 4096",
        "cmova rax, r9",
        "vzeroupper",
        "ret",

        "26:", // \n found in 256B block: locate exact 64B chunk
        "kmovq rax, k1",
        "test rax, rax",
        "jnz 25f",
        "add r8, 64",
        "kmovq rax, k2",
        "test rax, rax",
        "jnz 25f",
        "add r8, 64",
        "kmovq rax, k3",
        "test rax, rax",
        "jnz 25f",
        "add r8, 64",
        "kmovq rax, k4",

        "25:", // \n found at r8 + tzcnt(rax) -> return (1<<62) | nl
        "tzcnt rcx, rax",
        "add r8, rcx",
        "mov rax, 0x4000000000000000",
        "or rax, r8",
        "vzeroupper",
        "ret",
    );
}

#[inline]
fn find_byte(buf: &[u8], needle: u8) -> Option<usize> {
    let len = buf.len();
    let ptr = buf.as_ptr();
    let mask = (needle as u64).wrapping_mul(0x0101_0101_0101_0101u64);
    let mut i = 0usize;

    // Fast path for short lines (common in pipelined buffers): check first 16 bytes in 8-byte steps.
    if len >= 8 {
        let v = unsafe { (ptr as *const u64).read_unaligned() } ^ mask;
        let m = v.wrapping_sub(0x0101_0101_0101_0101) & !v & 0x8080_8080_8080_8080;
        if m != 0 {
            return Some((m.trailing_zeros() >> 3) as usize);
        }
        i = 8;
        if len >= 16 {
            let v = unsafe { (ptr.add(8) as *const u64).read_unaligned() } ^ mask;
            let m = v.wrapping_sub(0x0101_0101_0101_0101) & !v & 0x8080_8080_8080_8080;
            if m != 0 {
                return Some(8 + (m.trailing_zeros() >> 3) as usize);
            }
            i = 16;
        }
    }

    // 32-byte unrolled SWAR scan for longer lines / >4096 error scans.
    while i + 32 <= len {
        unsafe {
            let v0 = (ptr.add(i) as *const u64).read_unaligned() ^ mask;
            let v1 = (ptr.add(i + 8) as *const u64).read_unaligned() ^ mask;
            let v2 = (ptr.add(i + 16) as *const u64).read_unaligned() ^ mask;
            let v3 = (ptr.add(i + 24) as *const u64).read_unaligned() ^ mask;
            let m0 = v0.wrapping_sub(0x0101_0101_0101_0101) & !v0 & 0x8080_8080_8080_8080;
            let m1 = v1.wrapping_sub(0x0101_0101_0101_0101) & !v1 & 0x8080_8080_8080_8080;
            let m2 = v2.wrapping_sub(0x0101_0101_0101_0101) & !v2 & 0x8080_8080_8080_8080;
            let m3 = v3.wrapping_sub(0x0101_0101_0101_0101) & !v3 & 0x8080_8080_8080_8080;
            if (m0 | m1 | m2 | m3) != 0 {
                if m0 != 0 {
                    return Some(i + (m0.trailing_zeros() >> 3) as usize);
                }
                if m1 != 0 {
                    return Some(i + 8 + (m1.trailing_zeros() >> 3) as usize);
                }
                if m2 != 0 {
                    return Some(i + 16 + (m2.trailing_zeros() >> 3) as usize);
                }
                return Some(i + 24 + (m3.trailing_zeros() >> 3) as usize);
            }
        }
        i += 32;
    }

    while i + 8 <= len {
        let v = unsafe { (ptr.add(i) as *const u64).read_unaligned() } ^ mask;
        let m = v.wrapping_sub(0x0101_0101_0101_0101) & !v & 0x8080_8080_8080_8080;
        if m != 0 {
            return Some(i + (m.trailing_zeros() >> 3) as usize);
        }
        i += 8;
    }

    while i < len {
        if unsafe { *ptr.add(i) } == needle {
            return Some(i);
        }
        i += 1;
    }
    None
}

#[inline]
fn find_crlf(buf: &[u8]) -> Option<usize> {
    let mut offset = 0usize;
    while offset + 1 < buf.len() {
        let nl = find_byte(&buf[offset + 1..], b'\n')?;
        let cr_idx = offset + nl;
        if unsafe { *buf.as_ptr().add(cr_idx) } == b'\r' {
            return Some(cr_idx);
        }
        offset = cr_idx + 1;
    }
    None
}

#[inline]
fn parse_usize_ascii(b: &[u8]) -> Option<usize> {
    if b.is_empty() {
        return None;
    }
    let mut val = 0usize;
    for &c in b {
        let d = c.wrapping_sub(b'0');
        if d > 9 {
            return None;
        }
        val = val.checked_mul(10)?.checked_add(d as usize)?;
    }
    Some(val)
}

#[inline]
fn parse_isize_ascii(b: &[u8]) -> Option<isize> {
    if b.is_empty() {
        return None;
    }
    if b[0] == b'-' {
        let u = parse_usize_ascii(&b[1..])?;
        (u as isize).checked_neg()
    } else {
        let u = parse_usize_ascii(b)?;
        isize::try_from(u).ok()
    }
}

#[cfg(not(target_arch = "x86_64"))]
#[inline(always)]
unsafe fn parse_multibulk_raw<'a>(
    buf: &'a [u8],
    ptr: *const u8,
    len: usize,
    out_ptr: *mut &'a [u8],
) -> ParseStatus {
    // Ultra-fast fused path: `*N\r\n$L0\r\n` (1-digit count 1..=9, 1-digit arg0 len 0..=9).
    if len >= 10 {
        let w0 = unsafe { (ptr as *const u64).read_unaligned() };
        let b1 = (w0 >> 8) as u8;
        let b5 = (w0 >> 40) as u8;
        let d_cnt = b1.wrapping_sub(b'1');
        let d_len0 = b5.wrapping_sub(b'0');
        let hdr_diff = (w0 & 0xFFFF_00FF_FFFF_00FF) ^ 0x0A0D_0024_0A0D_002A;
        if hdr_diff == 0 && d_cnt < 9 && d_len0 < 10 {
            let len0 = d_len0 as usize;
            let next_pos = 10 + len0;
            if next_pos <= len {
                let p1 = unsafe { ptr.add(next_pos) };
                if unsafe { (p1.sub(2) as *const u16).read_unaligned() } == 0x0A0D {
                    unsafe {
                        out_ptr.write(slice::from_raw_parts(ptr.add(8), len0));
                    }
                    let count = (d_cnt as usize) + 1;
                    if count == 1 {
                        return ParseStatus::Command {
                            argc: 1,
                            consumed: next_pos,
                        };
                    }
                    let end = unsafe { ptr.add(len) };
                    return unsafe {
                        parse_bulk_args_loop(buf, ptr, end, p1, 1, count, out_ptr)
                    };
                }
                return ParseStatus::Error("missing CRLF after bulk payload");
            }
            return ParseStatus::Incomplete;
        }
    }
    unsafe { parse_multibulk_nonfused(buf, ptr, len, out_ptr) }
}

/// Zero-call, zero-spill inline bulk-argument parser loop.
/// Fast path handles 1-or-2 digit bulk lengths branchlessly with ONE validation branch,
/// and falls through inline to a 3..=6 digit cascade with zero function calls or `movabs`.
#[inline(always)]
unsafe fn parse_bulk_args_loop<'a>(
    buf: &'a [u8],
    ptr: *const u8,
    end: *const u8,
    mut cur: *const u8,
    arg_idx: usize,
    count: usize,
    out_ptr: *mut &'a [u8],
) -> ParseStatus {
    let mut slot = unsafe { out_ptr.add(arg_idx) };
    let slot_end = unsafe { out_ptr.add(count) };

    loop {
        let rem = (end as usize) - (cur as usize);
        if rem >= 8 {
            let w = unsafe { (cur as *const u64).read_unaligned() };
            let b0 = w as u8;
            let b1 = (w >> 8) as u8;
            let b2 = (w >> 16) as u8;
            let d0 = b1.wrapping_sub(b'0');
            let d1 = b2.wrapping_sub(b'0');
            let is2 = d1 < 10;
            let w_hi = (w >> 16) as u32;
            let crlf = if is2 { (w_hi >> 8) as u16 } else { w_hi as u16 };
            let bad = ((b0 ^ b'$') as u32) | ((crlf ^ 0x0A0D) as u32) | ((d0 >= 10) as u32);
            if bad == 0 {
                let d0_u = d0 as usize;
                let d1_u = d1 as usize;
                let len2 = d0_u * 10 + d1_u;
                let blen = if is2 { len2 } else { d0_u };
                let hdr = 4usize + (is2 as usize);
                let total = blen + hdr + 2;
                if total <= rem {
                    let next_cur = unsafe { cur.add(total) };
                    if unsafe { (next_cur.sub(2) as *const u16).read_unaligned() } == 0x0A0D {
                        unsafe {
                            slot.write(slice::from_raw_parts(cur.add(hdr), blen));
                            slot = slot.add(1);
                        }
                        cur = next_cur;
                        if slot == slot_end {
                            return ParseStatus::Command {
                                argc: count,
                                consumed: (cur as usize) - (ptr as usize),
                            };
                        }
                        continue;
                    }
                    return ParseStatus::Error("missing CRLF after bulk payload");
                }
                return ParseStatus::Incomplete;
            }

            // Inline 3..=6 digit fast cascade (for $100\r\n .. $524288\r\n, zero calls / zero movabs)
            if b0 == b'$' && d0 < 10 && d1 < 10 {
                let b3 = (w >> 24) as u8;
                let d2 = b3.wrapping_sub(b'0');
                if d2 < 10 {
                    let mut blen = ((d0 as usize) * 10 + (d1 as usize)) * 10 + (d2 as usize);
                    let hdr: usize;
                    if ((w >> 32) as u16) == 0x0A0D {
                        hdr = 6;
                    } else {
                        let d3 = ((w >> 32) as u8).wrapping_sub(b'0');
                        if d3 < 10 {
                            blen = blen * 10 + (d3 as usize);
                            if ((w >> 40) as u16) == 0x0A0D {
                                hdr = 7;
                            } else {
                                let d4 = ((w >> 40) as u8).wrapping_sub(b'0');
                                if d4 < 10 {
                                    blen = blen * 10 + (d4 as usize);
                                    if ((w >> 48) as u16) == 0x0A0D {
                                        hdr = 8;
                                    } else {
                                        let d5 = ((w >> 48) as u8).wrapping_sub(b'0');
                                        if d5 < 10
                                            && rem >= 9
                                            && (w >> 56) as u8 == b'\r'
                                            && unsafe { *cur.add(8) } == b'\n'
                                        {
                                            blen = blen * 10 + (d5 as usize);
                                            hdr = 9;
                                        } else {
                                            hdr = 0;
                                        }
                                    }
                                } else {
                                    hdr = 0;
                                }
                            }
                        } else {
                            hdr = 0;
                        }
                    }
                    if hdr != 0 {
                        if blen > MAX_BULK_LEN {
                            return ParseStatus::Error("bulk string exceeds 512 KiB limit");
                        }
                        let total = hdr + blen + 2;
                        if total <= rem {
                            let next_cur = unsafe { cur.add(total) };
                            if unsafe { (next_cur.sub(2) as *const u16).read_unaligned() } == 0x0A0D
                            {
                                unsafe {
                                    slot.write(slice::from_raw_parts(cur.add(hdr), blen));
                                    slot = slot.add(1);
                                }
                                cur = next_cur;
                                if slot == slot_end {
                                    return ParseStatus::Command {
                                        argc: count,
                                        consumed: (cur as usize) - (ptr as usize),
                                    };
                                }
                                continue;
                            }
                            return ParseStatus::Error("missing CRLF after bulk payload");
                        }
                        return ParseStatus::Incomplete;
                    }
                }
            }
        }

        let cur_pos = (cur as usize) - (ptr as usize);
        let cur_idx = ((slot as usize) - (out_ptr as usize)) / core::mem::size_of::<&[u8]>();
        return unsafe { parse_bulk_args_slow(buf, cur_pos, cur_idx, count, out_ptr) };
    }
}

#[cold]
#[inline(never)]
unsafe fn parse_multibulk_nonfused<'a>(
    buf: &'a [u8],
    ptr: *const u8,
    len: usize,
    out_ptr: *mut &'a [u8],
) -> ParseStatus {
    if len < 3 {
        return ParseStatus::Incomplete;
    }
    if len >= 4 {
        let w4 = unsafe { (ptr as *const u32).read_unaligned() };
        if w4 == 0x0A0D_302A {
            return ParseStatus::Command {
                argc: 0,
                consumed: 4,
            };
        }
        if (w4 & 0xFFFF_00FF) == 0x0A0D_002A {
            let d0 = ((w4 >> 8) as u8).wrapping_sub(b'1');
            if d0 < 9 {
                let end = unsafe { ptr.add(len) };
                return unsafe {
                    parse_bulk_args_loop(buf, ptr, end, ptr.add(4), 0, (d0 as usize) + 1, out_ptr)
                };
            }
        }
        if len >= 5 {
            if w4 == 0x0D31_2D2A && unsafe { *ptr.add(4) } == b'\n' {
                return ParseStatus::Command {
                    argc: 0,
                    consumed: 5,
                };
            }
            if unsafe { (ptr.add(3) as *const u16).read_unaligned() } == 0x0A0D {
                let c0 = ((w4 >> 8) as u8).wrapping_sub(b'0');
                let c1 = ((w4 >> 16) as u8).wrapping_sub(b'0');
                if c0 < 10 && c1 < 10 {
                    let count = (c0 as usize) * 10 + (c1 as usize);
                    if count == 0 {
                        return ParseStatus::Command {
                            argc: 0,
                            consumed: 5,
                        };
                    }
                    if count > MAX_BULK_ARGS {
                        return ParseStatus::Error("too many command arguments");
                    }
                    let end = unsafe { ptr.add(len) };
                    return unsafe {
                        parse_bulk_args_loop(buf, ptr, end, ptr.add(5), 0, count, out_ptr)
                    };
                }
            }
        }
    }
    let Some(first_end) = find_crlf(buf) else {
        return ParseStatus::Incomplete;
    };
    let Some(count) = parse_isize_ascii(&buf[1..first_end]) else {
        return ParseStatus::Error("invalid multibulk count");
    };
    if count <= 0 {
        return ParseStatus::Command {
            argc: 0,
            consumed: first_end + 2,
        };
    }
    let count = count as usize;
    if count > MAX_BULK_ARGS {
        return ParseStatus::Error("too many command arguments");
    }
    unsafe { parse_bulk_args_slow(buf, first_end + 2, 0, count, out_ptr) }
}

#[cold]
#[inline(never)]
unsafe fn parse_bulk_args_slow<'a>(
    buf: &'a [u8],
    mut pos: usize,
    arg_idx: usize,
    count: usize,
    out_ptr: *mut &'a [u8],
) -> ParseStatus {
    let mut i = arg_idx;
    while i < count {
        if pos >= buf.len() {
            return ParseStatus::Incomplete;
        }
        if buf[pos] != b'$' {
            return ParseStatus::Error("expected '$' bulk string");
        }
        let Some(len_rel) = find_crlf(&buf[pos..]) else {
            return ParseStatus::Incomplete;
        };
        let Some(len) = parse_usize_ascii(&buf[pos + 1..pos + len_rel]) else {
            return ParseStatus::Error("invalid bulk length");
        };
        if len > MAX_BULK_LEN {
            return ParseStatus::Error("bulk string exceeds 512 KiB limit");
        }
        let data_start = pos + len_rel + 2;
        let data_end = data_start + len;
        if buf.len() < data_end + 2 {
            return ParseStatus::Incomplete;
        }
        if buf[data_end] != b'\r' || buf[data_end + 1] != b'\n' {
            return ParseStatus::Error("missing CRLF after bulk payload");
        }
        unsafe {
            out_ptr.add(i).write(&buf[data_start..data_end]);
        }
        pos = data_end + 2;
        i += 1;
    }

    ParseStatus::Command {
        argc: count,
        consumed: pos,
    }
}

#[inline(never)]
unsafe fn parse_inline_tokenize<'a>(
    ptr: *const u8,
    nl: usize,
    out_ptr: *mut &'a [u8],
) -> ParseStatus {
    let line_end = if nl > 0 && unsafe { *ptr.add(nl - 1) } == b'\r' {
        nl - 1
    } else {
        nl
    };

    let mut argc = 0usize;
    let mut i = 0usize;
    while i < line_end {
        while i < line_end {
            let b = unsafe { *ptr.add(i) };
            if b != b' ' && b != b'\t' {
                break;
            }
            i += 1;
        }
        if i >= line_end {
            break;
        }
        let start = i;
        while i + 8 <= line_end {
            let w = unsafe { (ptr.add(i) as *const u64).read_unaligned() };
            let eq_sp = w ^ 0x2020_2020_2020_2020;
            let eq_tb = w ^ 0x0909_0909_0909_0909;
            let m_sp = eq_sp.wrapping_sub(0x0101_0101_0101_0101) & !eq_sp;
            let m_tb = eq_tb.wrapping_sub(0x0101_0101_0101_0101) & !eq_tb;
            let ws = (m_sp | m_tb) & 0x8080_8080_8080_8080;
            if ws != 0 {
                i += (ws.trailing_zeros() >> 3) as usize;
                break;
            }
            i += 8;
        }
        while i < line_end {
            let b = unsafe { *ptr.add(i) };
            if b == b' ' || b == b'\t' {
                break;
            }
            i += 1;
        }
        if argc >= MAX_BULK_ARGS {
            return ParseStatus::Error("too many command arguments");
        }
        unsafe {
            out_ptr
                .add(argc)
                .write(slice::from_raw_parts(ptr.add(start), i - start));
        }
        argc += 1;
    }
    ParseStatus::Command {
        argc,
        consumed: nl + 1,
    }
}

#[inline(never)]
unsafe fn parse_inline_raw<'a>(
    buf: &'a [u8],
    ptr: *const u8,
    len: usize,
    out_ptr: *mut &'a [u8],
) -> ParseStatus {
    let Some(nl) = find_byte(buf, b'\n') else {
        if len > 4096 {
            return ParseStatus::Error("inline command too long");
        }
        return ParseStatus::Incomplete;
    };
    unsafe { parse_inline_tokenize(ptr, nl, out_ptr) }
}

/// Execute one parsed RESP2 command against `store` + optional `wal`, appending
/// the RESP2 reply to `out` and any replicated WAL mutations to `repl_out`.
pub fn exec_command(
    store: &mut KvStore,
    mut wal: Option<&mut NvdimmWal<'_>>,
    args: &[&[u8]],
    now_ms: u64,
    info: &ServerInfo<'_>,
    out: &mut Vec<u8>,
    repl_out: &mut Vec<Vec<u8>>,
) -> ExecAction {
    if args.is_empty() {
        return ExecAction::Continue;
    }
    let mut cmd_upper = [0u8; 16];
    let cmd_len = args[0].len().min(cmd_upper.len());
    for i in 0..cmd_len {
        cmd_upper[i] = args[0][i].to_ascii_uppercase();
    }
    let cmd = &cmd_upper[..cmd_len];

    let is_write = matches!(
        cmd,
        b"SET"
            | b"DEL"
            | b"EXPIRE"
            | b"PEXPIRE"
            | b"INCR"
            | b"DECR"
            | b"INCRBY"
            | b"DECRBY"
            | b"FLUSHDB"
            | b"FLUSHALL"
    );
    if is_write && info.role == Role::Replica {
        write_err(out, "READONLY You can't write against a read only replica.");
        return ExecAction::Continue;
    }

    match cmd {
        b"PING" => {
            if args.len() >= 2 {
                write_bulk(out, args[1]);
            } else {
                out.extend_from_slice(b"+PONG\r\n");
            }
        }
        b"ROLE" => {
            write_bulk(out, info.role.as_str().as_bytes());
        }
        b"ECHO" => {
            if args.len() != 2 {
                write_err(out, "ERR wrong number of arguments for 'echo'");
            } else {
                write_bulk(out, args[1]);
            }
        }
        b"GET" => {
            if args.len() != 2 {
                write_err(out, "ERR wrong number of arguments for 'get'");
            } else {
                match store.get_checked(args[1], now_ms) {
                    Some(Ok(val)) => write_bulk(out, val),
                    Some(Err(())) => {
                        store.del(args[1], now_ms);
                        out.extend_from_slice(b"$-1\r\n");
                    }
                    None => out.extend_from_slice(b"$-1\r\n"),
                }
            }
        }
        b"MGET" => {
            if args.len() < 2 {
                write_err(out, "ERR wrong number of arguments for 'mget'");
            } else {
                write_array_header(out, args.len() - 1);
                for &k in &args[1..] {
                    match store.get_checked(k, now_ms) {
                        Some(Ok(val)) => write_bulk(out, val),
                        Some(Err(())) => {
                            store.del(k, now_ms);
                            out.extend_from_slice(b"$-1\r\n");
                        }
                        None => out.extend_from_slice(b"$-1\r\n"),
                    }
                }
            }
        }
        b"SET" => {
            if args.len() < 3 {
                write_err(out, "ERR wrong number of arguments for 'set'");
            } else {
                let mut ttl_ms: Option<u64> = None;
                let mut mode = SetMode::Always;
                let mut i = 3;
                let mut bad_opt = false;
                while i < args.len() {
                    if args[i].eq_ignore_ascii_case(b"EX") && i + 1 < args.len() {
                        match parse_u64(args[i + 1]) {
                            Some(s) if s > 0 => ttl_ms = Some(s.saturating_mul(1000)),
                            _ => {
                                bad_opt = true;
                                break;
                            }
                        }
                        i += 2;
                    } else if args[i].eq_ignore_ascii_case(b"PX") && i + 1 < args.len() {
                        match parse_u64(args[i + 1]) {
                            Some(ms) if ms > 0 => ttl_ms = Some(ms),
                            _ => {
                                bad_opt = true;
                                break;
                            }
                        }
                        i += 2;
                    } else if args[i].eq_ignore_ascii_case(b"NX") {
                        mode = SetMode::OnlyIfAbsent;
                        i += 1;
                    } else if args[i].eq_ignore_ascii_case(b"XX") {
                        mode = SetMode::OnlyIfExists;
                        i += 1;
                    } else {
                        bad_opt = true;
                        break;
                    }
                }
                if bad_opt {
                    write_err(out, "ERR syntax error in SET options");
                } else {
                    match store.set_slice(args[1], args[2], ttl_ms, mode, now_ms) {
                        SetOutcome::Written => {
                            if let Some(w) = wal.as_deref_mut() {
                                let _ = w.log_set(store, args[1], args[2], ttl_ms, now_ms);
                            }
                            if info.l2_attached
                                && info.role == Role::Primary
                                && let Some(pkt) = encode_repl_set(args[1], args[2], ttl_ms)
                            {
                                repl_out.push(pkt);
                            }
                            out.extend_from_slice(b"+OK\r\n");
                        }
                        SetOutcome::SkippedCondition => {
                            out.extend_from_slice(b"$-1\r\n");
                        }
                    }
                }
            }
        }
        b"DEL" => {
            if args.len() < 2 {
                write_err(out, "ERR wrong number of arguments for 'del'");
            } else {
                let mut deleted = 0i64;
                for &k in &args[1..] {
                    if store.del(k, now_ms) {
                        deleted += 1;
                        if let Some(w) = wal.as_deref_mut() {
                            let _ = w.log_del(store, k, now_ms);
                        }
                        if info.l2_attached
                            && info.role == Role::Primary
                            && let Some(pkt) = encode_repl_del(k)
                        {
                            repl_out.push(pkt);
                        }
                    }
                }
                write_int(out, deleted);
            }
        }
        b"EXISTS" => {
            if args.len() < 2 {
                write_err(out, "ERR wrong number of arguments for 'exists'");
            } else {
                let mut count = 0i64;
                for &k in &args[1..] {
                    if store.exists(k, now_ms) {
                        count += 1;
                    }
                }
                write_int(out, count);
            }
        }
        b"EXPIRE" | b"PEXPIRE" => {
            if args.len() != 3 {
                write_err(out, "ERR wrong number of arguments for 'expire'");
            } else if let Some(v) = parse_u64(args[2]) {
                let ms = if cmd == b"EXPIRE" {
                    v.saturating_mul(1000)
                } else {
                    v
                };
                if store.expire(args[1], ms, now_ms) {
                    if let Some(val) = store.get(args[1], now_ms).map(|s| s.to_vec()) {
                        if let Some(w) = wal.as_deref_mut() {
                            let _ = w.log_set(store, args[1], &val, Some(ms), now_ms);
                        }
                        if let Some(pkt) = encode_repl_set(args[1], &val, Some(ms)) {
                            repl_out.push(pkt);
                        }
                    } else {
                        if let Some(w) = wal.as_deref_mut() {
                            let _ = w.log_del(store, args[1], now_ms);
                        }
                        if let Some(pkt) = encode_repl_del(args[1]) {
                            repl_out.push(pkt);
                        }
                    }
                    write_int(out, 1);
                } else {
                    write_int(out, 0);
                }
            } else {
                write_err(out, "ERR value is not an integer or out of range");
            }
        }
        b"TTL" | b"PTTL" => {
            if args.len() != 2 {
                write_err(out, "ERR wrong number of arguments for 'ttl'");
            } else {
                match store.pttl(args[1], now_ms) {
                    None => write_int(out, -2),
                    Some(None) => write_int(out, -1),
                    Some(Some(ms)) => {
                        let val = if cmd == b"TTL" {
                            ((ms + 500) / 1000) as i64
                        } else {
                            ms as i64
                        };
                        write_int(out, val);
                    }
                }
            }
        }
        b"INCR" | b"DECR" | b"INCRBY" | b"DECRBY" => {
            let delta = match cmd {
                b"INCR" if args.len() == 2 => Some(1i64),
                b"DECR" if args.len() == 2 => Some(-1i64),
                b"INCRBY" if args.len() == 3 => parse_i64(args[2]),
                b"DECRBY" if args.len() == 3 => parse_i64(args[2]).and_then(|n| n.checked_neg()),
                _ => {
                    write_err(out, "ERR wrong number of arguments");
                    return ExecAction::Continue;
                }
            };
            let Some(delta) = delta else {
                write_err(out, "ERR value is not an integer or out of range");
                return ExecAction::Continue;
            };
            match store.incr_by(args[1], delta, now_ms) {
                Ok((val, encoded, rem_ttl)) => {
                    if let Some(w) = wal.as_deref_mut() {
                        let _ = w.log_set(store, args[1], &encoded, rem_ttl, now_ms);
                    }
                    if info.l2_attached
                        && info.role == Role::Primary
                        && let Some(pkt) = encode_repl_set(args[1], &encoded, rem_ttl)
                    {
                        repl_out.push(pkt);
                    }
                    write_int(out, val);
                }
                Err(()) => write_err(out, "ERR value is not an integer or out of range"),
            }
        }
        b"DBSIZE" => {
            store.sweep_expired(now_ms);
            write_int(out, store.len() as i64);
        }
        b"KEYS" => {
            let prefix: &[u8] = if args.len() >= 2 && args[1] != b"*" {
                args[1].strip_suffix(b"*").unwrap_or(args[1])
            } else {
                b""
            };
            let matched: Vec<&[u8]> = store
                .live_entries(now_ms)
                .filter(|(k, _, _)| k.starts_with(prefix))
                .take(MAX_KEYS_RETURNED)
                .map(|(k, _, _)| k)
                .collect();
            write_array_header(out, matched.len());
            for k in matched {
                write_bulk(out, k);
            }
        }
        b"FLUSHDB" | b"FLUSHALL" => {
            store.flush();
            if let Some(w) = wal.as_deref_mut() {
                w.log_flush();
            }
            repl_out.push(encode_repl_flush());
            out.extend_from_slice(b"+OK\r\n");
        }
        b"INFO" => {
            let (nv_attached, nv_used, nv_cap, nv_comp) = match wal.as_deref() {
                Some(w) => (true, w.bytes_used(), w.capacity(), w.compactions()),
                None => (false, 0, 0, 0),
            };
            let body = format!(
                "# Server\r\nchaos_kv_version:{}\r\nboot_mode:{}\r\nrole:{}\r\ncluster_id:{}\r\nuptime_ms:{}\r\nipv6_addr:{}\r\ntcp_port:{}\r\nip_mtu:{}\r\nactive_conns:{}\r\nops_total:{}\r\nrx_irq_armed:{}\r\nlapic_wakeups:{}\r\nirq_wakeups:{}\r\n# Store\r\nkeys:{}\r\nused_bytes:{}\r\nheap_used_bytes:{}\r\nheap_free_bytes:{}\r\n# Persistence\r\nnvdimm_attached:{}\r\nnvdimm_used_bytes:{}\r\nnvdimm_capacity_bytes:{}\r\nnvdimm_replayed_ops:{}\r\nnvdimm_compactions:{}\r\n# Replication\r\nl2_attached:{}\r\nl2_ethertype:0x88b5\r\nl2_mtu:{}\r\nl2_tx_frames:{}\r\nl2_rx_frames:{}\r\nl2_replicated_ops:{}\r\n",
                info.version,
                info.boot_mode,
                info.role.as_str(),
                info.cluster_id,
                info.uptime_ms,
                info.ipv6_str,
                info.port,
                info.ip_mtu,
                info.active_conns,
                info.ops_total,
                info.rx_irq_armed,
                info.lapic_wakeups,
                info.irq_wakeups,
                store.len(),
                store.used_bytes(),
                info.heap_used_bytes,
                info.heap_free_bytes,
                nv_attached,
                nv_used,
                nv_cap,
                info.nvdimm_replayed_ops,
                nv_comp,
                info.l2_attached,
                info.l2_mtu,
                info.l2_tx_frames,
                info.l2_rx_frames,
                info.l2_replicated_ops,
            );
            write_bulk(out, body.as_bytes());
        }
        b"COMMAND" => {
            // Minimal compatibility reply so `redis-cli` connects cleanly without error noise.
            out.extend_from_slice(b"*0\r\n");
        }
        b"QUIT" => {
            out.extend_from_slice(b"+OK\r\n");
            return ExecAction::Quit;
        }
        _ => {
            write_err(out, "ERR unknown command");
        }
    }
    ExecAction::Continue
}

#[inline]
fn parse_u64(b: &[u8]) -> Option<u64> {
    if b.is_empty() {
        return None;
    }
    let mut val = 0u64;
    for &c in b {
        let d = c.wrapping_sub(b'0');
        if d > 9 {
            return None;
        }
        val = val.checked_mul(10)?.checked_add(d as u64)?;
    }
    Some(val)
}

#[inline]
fn parse_i64(b: &[u8]) -> Option<i64> {
    if b.is_empty() {
        return None;
    }
    if b[0] == b'-' {
        let u = parse_u64(&b[1..])?;
        if u == (i64::MAX as u64) + 1 {
            Some(i64::MIN)
        } else {
            i64::try_from(u).ok().map(|n| -n)
        }
    } else {
        let u = parse_u64(b)?;
        i64::try_from(u).ok()
    }
}

#[inline]
fn write_prefixed_u64(out: &mut Vec<u8>, prefix: u8, mut n: u64) {
    let mut buf = [0u8; 24];
    let mut i = buf.len();
    buf[i - 1] = b'\n';
    buf[i - 2] = b'\r';
    i -= 2;
    loop {
        i -= 1;
        buf[i] = b'0' + (n % 10) as u8;
        n /= 10;
        if n == 0 {
            break;
        }
    }
    i -= 1;
    buf[i] = prefix;
    out.extend_from_slice(&buf[i..]);
}

#[inline]
pub fn write_bulk(out: &mut Vec<u8>, data: &[u8]) {
    write_prefixed_u64(out, b'$', data.len() as u64);
    out.extend_from_slice(data);
    out.extend_from_slice(b"\r\n");
}

#[inline]
pub fn write_int(out: &mut Vec<u8>, n: i64) {
    let mut buf = [0u8; 24];
    let mut i = buf.len();
    buf[i - 1] = b'\n';
    buf[i - 2] = b'\r';
    i -= 2;
    let neg = n < 0;
    let mut u = n.unsigned_abs();
    loop {
        i -= 1;
        buf[i] = b'0' + (u % 10) as u8;
        u /= 10;
        if u == 0 {
            break;
        }
    }
    if neg {
        i -= 1;
        buf[i] = b'-';
    }
    i -= 1;
    buf[i] = b':';
    out.extend_from_slice(&buf[i..]);
}

#[inline]
pub fn write_array_header(out: &mut Vec<u8>, len: usize) {
    write_prefixed_u64(out, b'*', len as u64);
}

#[inline]
pub fn write_err(out: &mut Vec<u8>, msg: &str) {
    out.push(b'-');
    out.extend_from_slice(msg.as_bytes());
    out.extend_from_slice(b"\r\n");
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dummy_info(role: Role) -> ServerInfo<'static> {
        ServerInfo {
            version: "0.1.0",
            boot_mode: "pvh",
            role,
            cluster_id: 1,
            uptime_ms: 42,
            ip_mtu: 9000,
            ipv6_str: "2001:db8::20",
            port: 6379,
            ops_total: 1,
            active_conns: 1,
            nvdimm_replayed_ops: 0,
            heap_used_bytes: 1024,
            heap_free_bytes: 65536,
            l2_attached: true,
            l2_mtu: 9000,
            l2_tx_frames: 0,
            l2_rx_frames: 0,
            l2_replicated_ops: 0,
            rx_irq_armed: true,
            lapic_wakeups: 0,
            irq_wakeups: 0,
        }
    }

    #[test]
    fn pipelined_resp2_and_inline_commands_parse_cleanly() {
        let wire = b"*3\r\n$3\r\nSET\r\n$3\r\nfoo\r\n$3\r\nbar\r\nGET foo\r\n*1\r\n$4\r\nPI";
        let mut store = KvStore::new();
        let mut out = Vec::new();
        let mut repl = Vec::new();
        let mut pos = 0;

        match parse_command(&wire[pos..]) {
            ParseResult::Command { args, consumed } => {
                exec_command(&mut store, None, &args, 100, &dummy_info(Role::Primary), &mut out, &mut repl);
                pos += consumed;
            }
            other => panic!("unexpected: {other:?}"),
        }
        match parse_command(&wire[pos..]) {
            ParseResult::Command { args, consumed } => {
                exec_command(&mut store, None, &args, 100, &dummy_info(Role::Primary), &mut out, &mut repl);
                pos += consumed;
            }
            other => panic!("unexpected: {other:?}"),
        }
        assert_eq!(parse_command(&wire[pos..]), ParseResult::Incomplete);
        assert_eq!(out, b"+OK\r\n$3\r\nbar\r\n");
        assert_eq!(repl.len(), 1);

        // Verify replica applies replicated WAL payload and rejects direct client writes
        let mut replica_store = KvStore::new();
        assert!(crate::wal::apply_repl_payload(&repl[0], &mut replica_store, None, 200));
        assert_eq!(replica_store.get(b"foo", 200), Some(b"bar".as_slice()));

        let mut ro_out = Vec::new();
        let mut ro_repl = Vec::new();
        exec_command(
            &mut replica_store,
            None,
            &[b"SET", b"x", b"y"],
            200,
            &dummy_info(Role::Replica),
            &mut ro_out,
            &mut ro_repl,
        );
        assert!(ro_out.starts_with(b"-READONLY"));
        assert!(ro_repl.is_empty());
    }

    #[test]
    fn arg_buf_resets_init_len_on_non_command() {
        let mut ab = ArgBuf::default();
        let valid = b"*2\r\n$3\r\nGET\r\n$3\r\nfoo\r\n";
        assert_eq!(
            parse_command_into(valid, &mut ab),
            ParseStatus::Command {
                argc: 2,
                consumed: valid.len(),
            }
        );
        assert_eq!(ab.as_slice(2), &[&b"GET"[..], &b"foo"[..]]);

        let trunc = b"*2\r\n$3\r\nGET\r\n$99\r\nxxx";
        assert_eq!(parse_command_into(trunc, &mut ab), ParseStatus::Incomplete);
        assert!(ab.as_slice(0).is_empty());

        // Also verify reset on ParseStatus::Error after a valid command
        assert_eq!(
            parse_command_into(valid, &mut ab),
            ParseStatus::Command {
                argc: 2,
                consumed: valid.len(),
            }
        );
        let bad_crlf = b"*2\r\n$3\r\nGET\r\n$3\r\nfooXX";
        assert!(matches!(
            parse_command_into(bad_crlf, &mut ab),
            ParseStatus::Error(_)
        ));
        assert!(ab.as_slice(0).is_empty());
    }

    #[test]
    #[should_panic(expected = "argc <= self.init_len")]
    fn arg_buf_panics_on_stale_argc_after_incomplete() {
        let mut ab = ArgBuf::default();
        let valid = b"*2\r\n$3\r\nGET\r\n$3\r\nfoo\r\n";
        assert_eq!(
            parse_command_into(valid, &mut ab),
            ParseStatus::Command {
                argc: 2,
                consumed: valid.len(),
            }
        );
        let trunc = b"*2\r\n$3\r\nGET\r\n$99\r\nxxx";
        assert_eq!(parse_command_into(trunc, &mut ab), ParseStatus::Incomplete);
        assert!(ab.as_slice(0).is_empty());
        let _ = ab.as_slice(2);
    }
}
