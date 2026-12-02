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

/// Parse a single RESP2 multibulk (`*N\r\n$L\r\n...`) or inline (`PING\r\n`) command.
pub fn parse_command(buf: &[u8]) -> ParseResult<'_> {
    if buf.is_empty() {
        return ParseResult::Incomplete;
    }
    if buf[0] == b'*' {
        parse_multibulk(buf)
    } else {
        parse_inline(buf)
    }
}

fn find_crlf(buf: &[u8]) -> Option<usize> {
    buf.windows(2).position(|w| w == b"\r\n")
}

fn parse_multibulk(buf: &[u8]) -> ParseResult<'_> {
    let Some(first_end) = find_crlf(buf) else {
        return ParseResult::Incomplete;
    };
    let count_str = match core::str::from_utf8(&buf[1..first_end]) {
        Ok(s) => s,
        Err(_) => return ParseResult::Error("invalid multibulk count"),
    };
    let count: isize = match count_str.parse() {
        Ok(n) => n,
        Err(_) => return ParseResult::Error("invalid multibulk count"),
    };
    if count <= 0 {
        return ParseResult::Command {
            args: Vec::new(),
            consumed: first_end + 2,
        };
    }
    let count = count as usize;
    if count > MAX_BULK_ARGS {
        return ParseResult::Error("too many command arguments");
    }

    let mut pos = first_end + 2;
    let mut args = Vec::with_capacity(count);
    for _ in 0..count {
        if pos >= buf.len() {
            return ParseResult::Incomplete;
        }
        if buf[pos] != b'$' {
            return ParseResult::Error("expected '$' bulk string");
        }
        let Some(len_rel) = find_crlf(&buf[pos..]) else {
            return ParseResult::Incomplete;
        };
        let len_str = match core::str::from_utf8(&buf[pos + 1..pos + len_rel]) {
            Ok(s) => s,
            Err(_) => return ParseResult::Error("invalid bulk length"),
        };
        let len: usize = match len_str.parse() {
            Ok(n) => n,
            Err(_) => return ParseResult::Error("invalid bulk length"),
        };
        if len > MAX_BULK_LEN {
            return ParseResult::Error("bulk string exceeds 512 KiB limit");
        }
        let data_start = pos + len_rel + 2;
        let data_end = data_start + len;
        if buf.len() < data_end + 2 {
            return ParseResult::Incomplete;
        }
        if &buf[data_end..data_end + 2] != b"\r\n" {
            return ParseResult::Error("missing CRLF after bulk payload");
        }
        args.push(&buf[data_start..data_end]);
        pos = data_end + 2;
    }

    ParseResult::Command {
        args,
        consumed: pos,
    }
}

fn parse_inline(buf: &[u8]) -> ParseResult<'_> {
    let Some(nl) = buf.iter().position(|&b| b == b'\n') else {
        if buf.len() > 4096 {
            return ParseResult::Error("inline command too long");
        }
        return ParseResult::Incomplete;
    };
    let line_end = if nl > 0 && buf[nl - 1] == b'\r' {
        nl - 1
    } else {
        nl
    };
    let line = &buf[..line_end];
    let mut args = Vec::new();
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
        args.push(&line[start..i]);
    }
    ParseResult::Command {
        args,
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
            } else if let Some(val) = store.get(args[1], now_ms) {
                write_bulk(out, val);
            } else {
                out.extend_from_slice(b"$-1\r\n");
            }
        }
        b"MGET" => {
            if args.len() < 2 {
                write_err(out, "ERR wrong number of arguments for 'mget'");
            } else {
                write_array_header(out, args.len() - 1);
                for &k in &args[1..] {
                    if let Some(val) = store.get(k, now_ms) {
                        write_bulk(out, val);
                    } else {
                        out.extend_from_slice(b"$-1\r\n");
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
                    match store.set(args[1].to_vec(), args[2].to_vec(), ttl_ms, mode, now_ms) {
                        SetOutcome::Written => {
                            if let Some(w) = wal.as_deref_mut() {
                                let _ = w.log_set(store, args[1], args[2], ttl_ms, now_ms);
                            }
                            if let Some(pkt) = encode_repl_set(args[1], args[2], ttl_ms) {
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
                        if let Some(pkt) = encode_repl_del(k) {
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
                    if let Some(pkt) = encode_repl_set(args[1], &encoded, rem_ttl) {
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
            let matched: Vec<Vec<u8>> = store
                .live_entries(now_ms)
                .filter(|(k, _, _)| k.starts_with(prefix))
                .take(MAX_KEYS_RETURNED)
                .map(|(k, _, _)| k.to_vec())
                .collect();
            write_array_header(out, matched.len());
            for k in matched {
                write_bulk(out, &k);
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

fn parse_u64(b: &[u8]) -> Option<u64> {
    core::str::from_utf8(b).ok()?.parse::<u64>().ok()
}

fn parse_i64(b: &[u8]) -> Option<i64> {
    core::str::from_utf8(b).ok()?.parse::<i64>().ok()
}

pub fn write_bulk(out: &mut Vec<u8>, data: &[u8]) {
    let hdr = format!("${}\r\n", data.len());
    out.extend_from_slice(hdr.as_bytes());
    out.extend_from_slice(data);
    out.extend_from_slice(b"\r\n");
}

pub fn write_int(out: &mut Vec<u8>, n: i64) {
    let line = format!(":{n}\r\n");
    out.extend_from_slice(line.as_bytes());
}

pub fn write_array_header(out: &mut Vec<u8>, len: usize) {
    let line = format!("*{len}\r\n");
    out.extend_from_slice(line.as_bytes());
}

pub fn write_err(out: &mut Vec<u8>, msg: &str) {
    out.extend_from_slice(b"-");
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
