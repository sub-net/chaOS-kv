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
    items: [&'a [u8]; MAX_BULK_ARGS],
}

impl<'a> Default for ArgBuf<'a> {
    #[inline]
    fn default() -> Self {
        Self {
            items: [&[]; MAX_BULK_ARGS],
        }
    }
}

impl<'a> ArgBuf<'a> {
    #[inline]
    pub fn as_slice(&self, argc: usize) -> &[&'a [u8]] {
        &self.items[..argc]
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

/// Parse a single RESP2 multibulk (`*N\r\n$L\r\n...`) or inline (`PING\r\n`) command into `out`
/// with zero heap allocations.
#[inline]
pub fn parse_command_into<'a>(buf: &'a [u8], out: &mut ArgBuf<'a>) -> ParseStatus {
    if buf.is_empty() {
        return ParseStatus::Incomplete;
    }
    if buf[0] == b'*' {
        parse_multibulk_into(buf, out)
    } else {
        parse_inline_into(buf, out)
    }
}

/// Parse a single RESP2 multibulk (`*N\r\n$L\r\n...`) or inline (`PING\r\n`) command.
pub fn parse_command(buf: &[u8]) -> ParseResult<'_> {
    let mut arg_buf = ArgBuf::default();
    match parse_command_into(buf, &mut arg_buf) {
        ParseStatus::Command { argc, consumed } => ParseResult::Command {
            args: arg_buf.as_slice(argc).to_vec(),
            consumed,
        },
        ParseStatus::Incomplete => ParseResult::Incomplete,
        ParseStatus::Error(e) => ParseResult::Error(e),
    }
}

#[inline]
fn find_crlf(buf: &[u8]) -> Option<usize> {
    let mut i = 0usize;
    let limit = buf.len().saturating_sub(1);
    while i < limit {
        if buf[i] == b'\r' && buf[i + 1] == b'\n' {
            return Some(i);
        }
        i += 1;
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

fn parse_multibulk_into<'a>(buf: &'a [u8], out: &mut ArgBuf<'a>) -> ParseStatus {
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

    let mut pos = first_end + 2;
    for slot in &mut out.items[..count] {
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
        *slot = &buf[data_start..data_end];
        pos = data_end + 2;
    }

    ParseStatus::Command {
        argc: count,
        consumed: pos,
    }
}

fn parse_inline_into<'a>(buf: &'a [u8], out: &mut ArgBuf<'a>) -> ParseStatus {
    let Some(nl) = buf.iter().position(|&b| b == b'\n') else {
        if buf.len() > 4096 {
            return ParseStatus::Error("inline command too long");
        }
        return ParseStatus::Incomplete;
    };
    let line_end = if nl > 0 && buf[nl - 1] == b'\r' {
        nl - 1
    } else {
        nl
    };
    let line = &buf[..line_end];
    let mut argc = 0usize;
    let mut i = 0;
    while i < line.len() {
        while i < line.len() && (line[i] == b' ' || line[i] == b'\t') {
            i += 1;
        }
        if i >= line.len() {
            break;
        }
        let start = i;
        while i < line.len() && line[i] != b' ' && line[i] != b'\t' {
            i += 1;
        }
        if argc >= MAX_BULK_ARGS {
            return ParseStatus::Error("too many command arguments");
        }
        out.items[argc] = &line[start..i];
        argc += 1;
    }
    ParseStatus::Command {
        argc,
        consumed: nl + 1,
    }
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
}
