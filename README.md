# chaOS-kv

Ring-0 IPv6 RESP2 (Redis-compatible) in-memory and NVDIMM-persistent key-value store built on [chaOS](https://git.exil.es/chaos/chaOS).

- **Boot time:** ~55–65 ms cold VM boot via direct x86_64 PVH ELF (`-kernel chaos-kv-pvh.elf`, 1 GiB huge pages); UEFI `BOOTX64.EFI` + 68 MiB GPT ESP image also built for OVMF / HTTP6 boot.
- **Networking:** IPv6-first VirtIO-net 1.0 (`smoltcp`, MTU 1500..=9000 jumbo frames), 16 concurrent pipelined TCP connections on port `6379`, runtime-configurable via `-append "ip=2001:db8:100::20/64 port=6379 gw=2001:db8:100::1"`.
- **Persistence:** Optional zero-copy ACPI NFIT NVDIMM aperture formatted as a crash-safe CRC32 append-only WAL (`CHKVWAL1`) with automatic compaction and cold-reboot replay. Runs purely in Ring-0 RAM if no NVDIMM is attached.
- **Zero-IP Raw L2 Replication:** Attach a second `virtio-net-pci` NIC on a dedicated hardware-switched L2 VLAN (MTU 9000, EtherType `0x88B5`) and pass `role=primary cluster=1` / `role=replica cluster=1` via `-append`. Every mutation on the primary streams straight to standby replicas in a single raw Ethernet frame (up to 8,980 B, CRC32-verified, zero IP/TCP stack on the replication NIC), and replicas enforce `-READONLY` on direct client writes.
- **Client compatibility:** Standard RESP2 + inline protocol — works directly with `redis-cli`, Rust `redis`/`fred`, Python `redis-py`, PHP/Laravel, and `kv-client`.

## Supported RESP2 Commands

`PING`, `ROLE`, `ECHO`, `GET`, `MGET`, `SET [EX s | PX ms] [NX | XX]`, `DEL`, `EXISTS`, `EXPIRE`, `PEXPIRE`, `TTL`, `PTTL`, `INCR`, `INCRBY`, `DECR`, `DECRBY`, `DBSIZE`, `KEYS [prefix*]`, `FLUSHDB`, `FLUSHALL`, `INFO`, `COMMAND`, `QUIT`.

## Quick Test (Live PVH + IPv6 MTU 9000 + NVDIMM + Dual-VM Raw L2 Proofs)

```bash
cargo test
./scripts/qemu-kv-proof.sh
./scripts/qemu-kv-l2-ha-proof.sh
```

`qemu-kv-proof.sh` boots a fresh PVH VM, executes pipelined RESP2 commands + TTL expiry + a 200× pipelined GET benchmark over real IPv6 NDP + TCP (MTU 9000), terminates the VM, cold-boots a brand-new PVH VM against the same 16 MiB NVDIMM file, and verifies all keys survive reboot.

## Connect from a Host (`redis-cli` or `kv-client`)

```bash
redis-cli -h 2001:db8:100::20 -p 6379 PING
redis-cli -h 2001:db8:100::20 -p 6379 SET hello world EX 300
redis-cli -h 2001:db8:100::20 -p 6379 INFO
kv-client --tcp '[2001:db8:100::20]:6379' 1000
```

## Proxmox VE Direct PVH Launch

```ini
bios: seabios
machine: q35
vga: none
tablet: 0
balloon: 0
cpu: host,flags=+invtsc;+pdpe1gb
hugepages: 1024
net0: virtio=...,bridge=vmbr0,mtu=9000,firewall=0
args: -machine q35,nvdimm=on,sata=off,hpet=off,graphics=off -cpu host,host-phys-bits=true,migratable=no,invtsc=on,pdpe1gb=on,kvm-pv-eoi=on -m 1024M,slots=2,maxmem=4096M -kernel /var/lib/vz/images/chaos-kv-pvh.elf -append "ip=2001:db8:100::20/64 port=6379 gw=2001:db8:100::1" -object memory-backend-file,id=nvdimm0,share=on,prealloc=on,mem-path=/var/lib/chaos/nvdimm/kv.img,size=1024M -device nvdimm,id=nv0,memdev=nvdimm0
```

## License

MITNC-1.1 (see `LICENSE`).

> **Contributing:** Development happens on [git.exil.es](https://git.exil.es) (GitHub is a mirror). If you want to contribute to this project, email **florian.berthold@sub-net.at** to request a `git.exil.es` account.
