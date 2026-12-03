#!/usr/bin/env bash
set -euo pipefail

# Live 2-boot QEMU PVH proof for chaOS-kv:
#   Boot 1: Fresh 16 MiB NVDIMM + IPv6 MTU 9000 virtio-net -> RESP2 SET/GET/NX/INCR/MGET/TTL + 200x pipeline bench
#   Boot 2: Kill VM, cold-boot a brand-new PVH VM against the SAME NVDIMM -> prove all keys survived reboot!

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
TARGET_DIR="${CARGO_TARGET_DIR:-$(cargo metadata --manifest-path "$ROOT_DIR/Cargo.toml" --format-version 1 --no-deps | python3 -c 'import sys,json; print(json.load(sys.stdin)["target_directory"])')}"
WORK_DIR="$(mktemp -d /tmp/chaos-kv-proof.XXXXXX)"
QEMU_PID=""

cleanup() {
    if [[ -n "$QEMU_PID" ]] && kill -0 "$QEMU_PID" 2>/dev/null; then
        kill "$QEMU_PID" 2>/dev/null || true
        wait "$QEMU_PID" 2>/dev/null || true
    fi
    rm -rf "$WORK_DIR"
}
trap cleanup EXIT

PVH_LD="$(cargo metadata --manifest-path "$ROOT_DIR/Cargo.toml" --format-version 1 | python3 -c 'import sys,json,os; pkgs=json.load(sys.stdin)["packages"]; p=[x["manifest_path"] for x in pkgs if x["name"]=="chaos"][0]; print(os.path.join(os.path.dirname(p),"pvh.ld"))')"
echo "[1/4] Building chaOS-kv (release, x86_64-unknown-none, PVH ELF) and kv-client..."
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
ls -lh "$ELF_BIN"

NVDIMM_IMG="$WORK_DIR/nvdimm.bin"
truncate -s 16M "$NVDIMM_IMG"

ACCEL_ARGS=()
if [[ -r /dev/kvm && -w /dev/kvm ]]; then
    ACCEL_ARGS=(-enable-kvm -cpu "host,host-phys-bits=true,+invtsc")
else
    ACCEL_ARGS=(-cpu qemu64)
fi

run_boot_phase() {
    local phase="$1"
    local host_sock="$WORK_DIR/${phase}-host.sock"
    local guest_sock="$WORK_DIR/${phase}-guest.sock"
    local serial_log="$WORK_DIR/${phase}-serial.log"
    rm -f "$host_sock" "$guest_sock"

    # Launch kv-client first so host UNIX dgram socket is bound before QEMU connects
    "$KV_CLIENT" --dgram "$host_sock" "$guest_sock" "fd00:dead:beef::20" "6379" "$phase" "9000" &
    local client_pid=$!

    for _ in $(seq 1 50); do
        [[ -S "$host_sock" ]] && break
        sleep 0.02
    done

    local t0_ns
    t0_ns="$(date +%s%N)"
    qemu-system-x86_64 \
        -nodefaults \
        -machine q35,nvdimm=on,sata=off,hpet=off,graphics=off \
        "${ACCEL_ARGS[@]}" \
        -m 512M,slots=2,maxmem=1G \
        -display none \
        -monitor none \
        -serial "file:$serial_log" \
        -kernel "$ELF_BIN" \
        -append "ip=fd00:dead:beef::20/64 port=6379" \
        -object "memory-backend-file,id=nvdimm0,share=on,mem-path=$NVDIMM_IMG,size=16M" \
        -device "nvdimm,id=nv0,memdev=nvdimm0" \
        -netdev "dgram,id=net0,local.type=unix,local.path=$guest_sock,remote.type=unix,remote.path=$host_sock" \
        -device "virtio-net-pci,netdev=net0,disable-legacy=on,host_mtu=9000,romfile=" \
        -no-reboot &
    QEMU_PID=$!

    wait "$client_pid"
    local rc=$?
    local t1_ns
    t1_ns="$(date +%s%N)"

    kill "$QEMU_PID" 2>/dev/null || true
    wait "$QEMU_PID" 2>/dev/null || true
    QEMU_PID=""

    local elapsed_ms
    elapsed_ms="$(python3 -c "print(f'{($t1_ns - $t0_ns)/1e6:.1f}')")"
    echo "=== [$phase] completed in ${elapsed_ms} ms ==="
    cat "$serial_log"
    return "$rc"
}

echo "[2/4] Boot 1 (fresh NVDIMM WAL format + RESP2 suite + TTL expiry + 200x pipeline bench)..."
run_boot_phase "phase1"

echo "[3/4] Boot 2 (cold PVH reboot against SAME NVDIMM -> prove WAL replay persistence)..."
run_boot_phase "phase2"

echo "[4/4] ALL chaOS-kv LIVE IPv6 MTU 9000 + COLD-REBOOT NVDIMM PROOFS PASSED."
