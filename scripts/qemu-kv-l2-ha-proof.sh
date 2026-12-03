#!/usr/bin/env bash
set -euo pipefail

# Live Dual-VM QEMU KVM PVH proof of zero-IP Raw Layer-2 Ethernet (0x88B5, MTU 9000)
# Primary -> Replica NVDIMM WAL replication between TWO independent Ring-0 chaOS-kv VMs!

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
TARGET_DIR="${CARGO_TARGET_DIR:-$(cargo metadata --manifest-path "$ROOT_DIR/Cargo.toml" --format-version 1 --no-deps | python3 -c 'import sys,json; print(json.load(sys.stdin)["target_directory"])')}"
WORK_DIR="$(mktemp -d /tmp/chaos-kv-l2-ha.XXXXXX)"
PID1=""
PID2=""

cleanup() {
    for p in "$PID1" "$PID2"; do
        if [[ -n "$p" ]] && kill -0 "$p" 2>/dev/null; then
            kill "$p" 2>/dev/null || true
            wait "$p" 2>/dev/null || true
        fi
    done
    rm -rf "$WORK_DIR"
}
trap cleanup EXIT

PVH_LD="$(cargo metadata --manifest-path "$ROOT_DIR/Cargo.toml" --format-version 1 | python3 -c 'import sys,json,os; pkgs=json.load(sys.stdin)["packages"]; p=[x["manifest_path"] for x in pkgs if x["name"]=="chaos"][0]; print(os.path.join(os.path.dirname(p),"pvh.ld"))')"
echo "[1/4] Building chaOS-kv (release, PVH ELF with l2-fabric) and kv-client..."
RUSTC_WRAPPER="" RUSTFLAGS="-C link-arg=-T${PVH_LD} -C relocation-model=static -C llvm-args=-align-all-functions=5" \
    cargo build \
        --release \
        --manifest-path "$ROOT_DIR/Cargo.toml" \
        -p chaos-kv \
        --target x86_64-unknown-none \
        --no-default-features \
        --features pvh
cargo build --release --manifest-path "$ROOT_DIR/Cargo.toml" -p kv-client

ELF_BIN="$TARGET_DIR/x86_64-unknown-none/release/BOOTX64"
KV_CLIENT="$TARGET_DIR/release/kv-client"

NV1="$WORK_DIR/nv1.bin"
NV2="$WORK_DIR/nv2.bin"
truncate -s 16M "$NV1" "$NV2"

ACCEL_ARGS=()
if [[ -r /dev/kvm && -w /dev/kvm ]]; then
    ACCEL_ARGS=(-enable-kvm -cpu "host,host-phys-bits=true,+invtsc")
else
    ACCEL_ARGS=(-cpu qemu64)
fi

H1_SOCK="$WORK_DIR/host1.sock"
G1_SOCK="$WORK_DIR/guest1.sock"
H2_SOCK="$WORK_DIR/host2.sock"
G2_SOCK="$WORK_DIR/guest2.sock"
L2_1_SOCK="$WORK_DIR/l2-vm1.sock"
L2_2_SOCK="$WORK_DIR/l2-vm2.sock"

echo "[2/4] Booting TWO live PVH chaOS-kv VMs linked by raw L2 Ethernet (0x88B5, MTU 9000)..."
# Start VM2 (Replica) first so its L2 socket is bound before VM1 transmits
qemu-system-x86_64 \
    -nodefaults \
    -machine q35,nvdimm=on,sata=off,hpet=off,graphics=off \
    "${ACCEL_ARGS[@]}" \
    -m 512M,slots=2,maxmem=1G \
    -display none -monitor none \
    -serial "file:$WORK_DIR/vm2-replica.log" \
    -kernel "$ELF_BIN" \
    -append "ip=fd00:dead:beef::21/64 port=6379 role=replica cluster=42" \
    -object "memory-backend-file,id=nvdimm0,share=on,mem-path=$NV2,size=16M" \
    -device "nvdimm,id=nv0,memdev=nvdimm0" \
    -netdev "dgram,id=net0,local.type=unix,local.path=$G2_SOCK,remote.type=unix,remote.path=$H2_SOCK" \
    -device "virtio-net-pci,netdev=net0,mac=52:54:00:aa:00:21,disable-legacy=on,host_mtu=9000,romfile=" \
    -netdev "dgram,id=l2,local.type=unix,local.path=$L2_2_SOCK,remote.type=unix,remote.path=$L2_1_SOCK" \
    -device "virtio-net-pci,netdev=l2,mac=52:54:00:88:b5:21,disable-legacy=on,host_mtu=9000,romfile=" \
    -no-reboot &
PID2=$!

for _ in $(seq 1 80); do
    [[ -S "$L2_2_SOCK" ]] && grep -q "READY" "$WORK_DIR/vm2-replica.log" 2>/dev/null && break
    sleep 0.05
done

qemu-system-x86_64 \
    -nodefaults \
    -machine q35,nvdimm=on,sata=off,hpet=off,graphics=off \
    "${ACCEL_ARGS[@]}" \
    -m 512M,slots=2,maxmem=1G \
    -display none -monitor none \
    -serial "file:$WORK_DIR/vm1-primary.log" \
    -kernel "$ELF_BIN" \
    -append "ip=fd00:dead:beef::20/64 port=6379 role=primary cluster=42" \
    -object "memory-backend-file,id=nvdimm0,share=on,mem-path=$NV1,size=16M" \
    -device "nvdimm,id=nv0,memdev=nvdimm0" \
    -netdev "dgram,id=net0,local.type=unix,local.path=$G1_SOCK,remote.type=unix,remote.path=$H1_SOCK" \
    -device "virtio-net-pci,netdev=net0,mac=52:54:00:aa:00:20,disable-legacy=on,host_mtu=9000,romfile=" \
    -netdev "dgram,id=l2,local.type=unix,local.path=$L2_1_SOCK,remote.type=unix,remote.path=$L2_2_SOCK" \
    -device "virtio-net-pci,netdev=l2,mac=52:54:00:88:b5:20,disable-legacy=on,host_mtu=9000,romfile=" \
    -no-reboot &
PID1=$!

for _ in $(seq 1 80); do
    [[ -S "$L2_1_SOCK" ]] && grep -q "READY" "$WORK_DIR/vm1-primary.log" 2>/dev/null && break
    sleep 0.05
done

echo "[3/4] Writing 6 mutations to VM1 (primary) over IPv6 -> streaming via raw L2 0x88B5 to VM2 (replica)..."
"$KV_CLIENT" --dgram "$H1_SOCK" "$G1_SOCK" "fd00:dead:beef::20" "6379" "ha-primary" "9000"

# Give replica a brief beat (typically < 1 ms) to drain all 6 raw L2 frames
sleep 0.05

echo "[4/4] Verifying replicated keys + -READONLY guard on VM2 (replica) over IPv6..."
"$KV_CLIENT" --dgram "$H2_SOCK" "$G2_SOCK" "fd00:dead:beef::21" "6379" "ha-replica" "9000"

echo "--- VM1 (primary) COM1 ---"
cat "$WORK_DIR/vm1-primary.log"
echo "--- VM2 (replica) COM1 ---"
cat "$WORK_DIR/vm2-replica.log"
echo "DUAL-VM RAW LAYER-2 ETHERNET (0x88B5) REPLICATION PROOF PASSED."
