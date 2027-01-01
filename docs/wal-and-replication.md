---
title: "chaOS-kv Storage, WAL, and Replication"
summary: "64-byte 7-way SWAR bucket layout, CHKVWAL1 CRC32 append-only NVDIMM WAL format, cmdline options, and raw Layer-2 0x88B5 replication."
nav_group: "Appliances"
nav_order: 15
tags: ["chaos", "kv", "wal", "nvdimm", "swar", "l2-fabric"]
slug: "kv-wal-and-replication"
---

# chaOS-kv Storage, WAL, and Replication

This reference describes the internal bucket layout, the `CHKVWAL1` persistent WAL format, runtime `-append` parameters, and raw Layer-2 replication in `chaOS-kv`.

## Runtime Limits and `-append` Parameters

`crates/unikernel/src/main.rs` sets fixed per-VM socket bounds:

- `MAX_CONNS = 16` concurrent pipelined TCP6 connections.
- `TCP_BUF_SIZE = 32 KiB` per RX and TX socket buffer.
- `MAX_RX_STAGING = 128 KiB` per connection staging buffer.

`crates/kv-engine/src/config.rs` parses space-separated `key=value` tokens from PVH `-append`:

| Token | Example | Behavior |
| :--- | :--- | :--- |
| `ip=<addr>/<prefix>` | `ip=2001:db8:100::20/64` | Static IPv6 CIDR (defaults to `/64` when prefix is omitted) |
| `gw=<addr>` | `gw=2001:db8:100::1` | Optional default IPv6 gateway |
| `port=<u16>` | `port=6379` | TCP6 listener port (must be greater than `0`) |
| `role=<mode>` | `role=primary` | `primary` (or `master`) accepts writes, `replica` (or `standby`) returns `-READONLY` |
| `cluster=<u16>` | `cluster=1` | Cluster filter ID for raw Layer-2 `0x88B5` frames |

## 64-Byte 7-Way SWAR Bucket Layout

`crates/kv-engine/src/store.rs` enforces a compile-time `size_of::<Bucket>() == 64` assertion so each bucket fits one cache line:

- `ctrl: u64`: Bytes `0..7` store seven slot control tags (`0x00..=0x7F` for full 7-bit H2 tag, `0x80` for empty with zero tombstones). Byte `7` holds an 8-bit overflow Bloom filter.
- `slots: [u64; 7]`: Seven packed 8-byte slot descriptors pointing into a contiguous key-value arena.

Each `u64` slot packs six fields:

| Bits | Width | Field | Notes |
| :--- | ---: | :--- | :--- |
| `0..28` | `28` | `arena_off` | Arena offset (up to `256 MiB - 1`), or `LargeEntry` index when `FLAG_LARGE = 1` |
| `28..38` | `10` | `klen` | Inline key length (`0..=1,023 B`) |
| `38..46` | `8` | `h3` | Secondary hash tag (`(hash >> 48) & 0xFF`), forming a 15-bit tag with H2 |
| `46` | `1` | `FLAG_LARGE` | Overflow key/value stored in `LargeEntry` vector |
| `47` | `1` | `FLAG_EXPIRY` | On inline arena entries, stores `expires_at_ms: u64` at `arena[off..off+8]` before key bytes |
| `48..64` | `16` | `vlen` | Inline value length (`0..=65,535 B`) |

## `CHKVWAL1` Persistent WAL Layout

When an ACPI `NFIT` NVDIMM aperture is attached, `crates/kv-engine/src/wal.rs` formats it as a CRC32 append-only log (`Wal::mount_and_replay`).

### File Header (`32` Bytes at Offset `0`)

| Offset | Type | Field |
| :--- | :--- | :--- |
| `0..8` | `[u8; 8]` | Magic `b"CHKVWAL1"` |
| `8..12` | `u32` (LE) | Format version (`1`) |
| `12..16` | `u32` (LE) | Reserved (`0`) |
| `16..24` | `u64` (LE) | Committed `write_off` (always `>= 32`) |
| `24..28` | `u32` (LE) | `header_crc32` over bytes `0..24` |
| `28..32` | `u32` (LE) | Reserved (`0`) |

### Sequential Record Layout (`[32..write_off]`)

- `op: u8` (`1` = `SET`, `2` = `DEL`, `3` = `FLUSH`).
- `flags: u8` (`bit 0` = `FLAG_HAS_TTL`).
- `key_len: u16` (LE) and `val_len: u32` (LE).
- Optional `ttl_ms: u64` (LE, present when `flags & 1 != 0`).
- Raw `key` bytes (`key_len`) and raw `val` bytes (`val_len`).
- Trailing `crc32: u32` (LE) over all preceding bytes of the record.

Writers execute an `sfence` barrier before updating the committed header offset. `log_set` and `log_del` call `compact(store, now_ms)` automatically when the aperture fills.

Recovery caveats in `crates/kv-engine/src/wal.rs`:

- An invalid header at mount formats a fresh WAL with `0` replayed operations (`formatted_fresh: true`).
- `compact` rewrites live entries in place starting at `HEADER_LEN` before committing the updated header offset. A crash mid-compaction leaves a mixed log.

## Raw Layer-2 Replication (`0x88B5`)

When a second `virtio-net-pci` NIC attaches to a dedicated L2 VLAN (`MTU 9000`), `chaOS-kv` streams mutations with fabric message type `MSG_REPL_OP = 1`:

- `encode_repl_set(key, val, ttl_ms)` encodes a `SET` mutation with optional millisecond TTL.
- `encode_repl_del(key)` encodes a `DEL` mutation.
- `encode_repl_flush()` encodes a `FLUSH` mutation.
- Replicas call `apply_repl_payload(...)` on receive and reject client writes with `-READONLY`.

Run `./scripts/qemu-kv-proof.sh` and `./scripts/qemu-kv-l2-ha-proof.sh` to verify persistence replay and primary-to-replica replication locally.

## Related Pages

- [chaOS-kv (RESP2 Key-Value Store)](/chaos/kv)
- [Raw Layer-2 Fabric and NFSv3 Client](/chaos/l2-fabric-and-nfsv3)
- [Proxmox VFIO, NVDIMM, and ivshmem-plain](/infra/proxmox-vfio)
