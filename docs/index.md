---
title: "chaOS-kv (RESP2 Key-Value Store)"
summary: "Ring-0 IPv6 RESP2 (Redis-compatible) key-value store with ACPI NFIT NVDIMM WAL and zero-IP raw Layer-2 0x88B5 replication."
nav_group: "Appliances"
nav_order: 10
tags: ["chaos", "kv", "resp2", "redis", "nvdimm", "ipv6", "l2-fabric"]
slug: "kv"
---

# chaOS-kv

**chaOS-kv** runs a Redis-compatible RESP2 key-value store directly in Ring-0 on [chaOS](/chaos/overview). It boots from a direct `x86_64` PVH ELF in `~55-65 ms` (or from a `68 MiB` GPT FAT32 UEFI ESP image for OVMF / HTTP6 boot).

Source repository: [git.exil.es/chaos/chaOS-kv](https://git.exil.es/chaos/chaOS-kv) (MITNC-1.1).

## Core Architecture

- **Networking:** IPv6-first VirtIO-net 1.0 (`smoltcp 0.13`, `MTU 1500..=9000`), **`16` concurrent pipelined TCP6 connections** on port `6379` (`32 KiB` RX/TX socket buffers, `128 KiB` RX staging).
- **Storage engine:** `64`-byte 7-way SWAR hash buckets with a byte-7 overflow Bloom filter and zero tombstones. Inline keys up to `1,023 B`, values up to `65,535 B`.
- **Persistence (`CHKVWAL1`):** Optional zero-copy ACPI `NFIT` NVDIMM aperture formatted as a crash-safe CRC32 append-only WAL (`32 B` header, `SET`/`DEL`/`FLUSH` records, `sfence` barrier, automatic compaction, cold-reboot replay). Runs purely in RAM when no NVDIMM is attached.
- **Zero-IP raw Layer-2 replication:** Attach a second `virtio-net-pci` NIC on a dedicated L2 VLAN (`MTU 9000`, EtherType `0x88B5`) and pass `role=primary cluster=1` or `role=replica cluster=1` via `-append`. Frames up to `8,980 B` carry CRC32-checked mutations with zero IP/TCP stack; replicas reject direct writes with `-READONLY`.
- **IRQ-driven idle loop:** Arms VirtIO MSI-X RX interrupts after `2 ms` of inactivity and sleeps with `hlt` (`~4 Hz` fallback timer when IRQs are active).

## Supported RESP2 Commands (23)

- **Connection / Meta:** `PING`, `ROLE`, `ECHO`, `INFO`, `COMMAND`, `QUIT`
- **Strings / Counters:** `GET`, `MGET`, `SET [EX s | PX ms] [NX | XX]`, `INCR`, `INCRBY`, `DECR`, `DECRBY`
- **Keys / Expiry:** `DEL`, `EXISTS`, `EXPIRE`, `PEXPIRE`, `TTL`, `PTTL`, `DBSIZE`, `KEYS [prefix*]`, `FLUSHDB`, `FLUSHALL`

Works directly with `redis-cli`, Rust `redis`/`fred`, Python `redis-py`, PHP/Laravel, and `kv-client`.

## Verification Proofs

```bash
cargo test
./scripts/qemu-kv-proof.sh
./scripts/qemu-kv-l2-ha-proof.sh
```

- `qemu-kv-proof.sh` tests pipelined RESP2 commands, TTL expiry, `200x` pipelined `GET` over IPv6 NDP + TCP (`MTU 9000`), and cold-reboot WAL replay on a `16 MiB` NVDIMM file.
- `qemu-kv-l2-ha-proof.sh` boots two PVH VMs connected over raw L2 `0x88B5`, replicates `6` mutations from primary to replica, and verifies `-READONLY` enforcement on the replica.

## Connecting from a Client

```bash
redis-cli -h 2001:db8:100::20 -p 6379 PING
redis-cli -h 2001:db8:100::20 -p 6379 SET hello world EX 300
redis-cli -h 2001:db8:100::20 -p 6379 INFO
kv-client --tcp '[2001:db8:100::20]:6379' 1000
```

See [chaOS-kv Storage, WAL, and Replication](/chaos/kv-wal-and-replication) for the 64-byte SWAR bucket layout, `CHKVWAL1` WAL records, and raw Layer-2 `0x88B5` replication details.
