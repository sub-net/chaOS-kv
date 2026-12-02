#!/usr/bin/env bash
set -euo pipefail

# Build a 68 MiB GPT FAT32 UEFI ESP image containing \EFI\BOOT\BOOTX64.EFI.
# Sized >= 64 MiB so EDK2 OVMF FatDxe always accepts the FAT32 cluster count (>= 65,525).

PATH="$PATH:/usr/sbin:/sbin"
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
TARGET_DIR="${CARGO_TARGET_DIR:-$(cargo metadata --manifest-path "$ROOT_DIR/Cargo.toml" --format-version 1 --no-deps | python3 -c 'import sys,json; print(json.load(sys.stdin)["target_directory"])')}"

OUT_IMG="$ROOT_DIR/dist/chaos-kv-esp.img"
while [[ $# -gt 0 ]]; do
    case "$1" in
        --out) OUT_IMG="$2"; shift 2 ;;
        *) echo "usage: $0 [--out path.img]" >&2; exit 2 ;;
    esac
done

RUSTC_WRAPPER="" cargo build --release --locked --manifest-path "$ROOT_DIR/Cargo.toml" -p chaos-kv --target x86_64-unknown-uefi
EFI_BIN="$TARGET_DIR/x86_64-unknown-uefi/release/BOOTX64.efi"

mkdir -p "$(dirname "$OUT_IMG")"
WORK_DIR="$(mktemp -d /tmp/chaos-kv-esp.XXXXXX)"
trap 'rm -rf "$WORK_DIR"' EXIT

PART_IMG="$WORK_DIR/esp-part.fat"
truncate -s 66M "$PART_IMG"
mformat -i "$PART_IMG" -F -v CHAOSKV ::
mmd -i "$PART_IMG" ::/EFI ::/EFI/BOOT
mcopy -i "$PART_IMG" "$EFI_BIN" ::/EFI/BOOT/BOOTX64.EFI

truncate -s 68M "$OUT_IMG"
sfdisk --quiet "$OUT_IMG" <<'EOF'
label: gpt
start=2048, size=135168, type=C12A7328-F81F-11D2-BA4B-00A0C93EC93B, name="EFI System"
EOF
dd if="$PART_IMG" of="$OUT_IMG" bs=512 seek=2048 conv=notrunc status=none
ls -lh "$OUT_IMG"
