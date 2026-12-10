#!/usr/bin/env bash
# ============================================================================
# ZeroLabz Chip Foundry — Phase 3 Minimal Firecracker ext4 Rootfs Builder
#
# Builds a rootless, read-only ~4 MiB ext4 rootfs containing ONLY the static
# lattice-vhsm-shell binary at /sbin/init (zero shell, zero libc, zero utils).
#
# Usage:
#   ./build_firecracker_rootfs.sh [output_rootfs.ext4] [optional_wire_src_dir]
# ============================================================================
set -euo pipefail

OUT_IMG="${1:-lattice-vhsm-rootfs.ext4}"
WIRE_SRC_DIR="${2:-}"
WORK_DIR="$(mktemp -d)"
trap 'rm -rf "$WORK_DIR"' EXIT

mkdir -p "$WORK_DIR/rootfs/sbin" "$WORK_DIR/rootfs/dev" "$WORK_DIR/rootfs/proc"

EXTRA_FLAGS=()
EXTRA_SRCS=()
if [[ -n "$WIRE_SRC_DIR" ]]; then
    EXTRA_FLAGS+=(
        "-DZEROLABZ_WIRE_NATIVE_HEADERS=1"
        "-I${WIRE_SRC_DIR}/src"
        "-I${WIRE_SRC_DIR}/deps/mlkem512"
        "-I${WIRE_SRC_DIR}/deps/monocypher"
    )
    # Collect pure C/C++20 core translation units (excluding Node-API glue)
    while IFS= read -r src; do
        EXTRA_SRCS+=("$src")
    done < <(find "${WIRE_SRC_DIR}/src" "${WIRE_SRC_DIR}/deps/mlkem512" "${WIRE_SRC_DIR}/deps/monocypher" \
        -type f \( -name '*.cc' -o -name '*.c' \) \
        ! -name '*addon*' ! -name '*napi*' ! -name '*binding*')
fi

echo "[rootfs] compiling static C++20 lattice-vhsm-shell..."
g++ -std=c++20 -static -O3 -Wall -Wextra -Werror \
    -I./include -I. \
    "${EXTRA_FLAGS[@]}" \
    ./adapters/wire_v02.cc ./shell/vsock_vhsm_shell.cc \
    "${EXTRA_SRCS[@]}" \
    -lpthread -o "$WORK_DIR/rootfs/sbin/init"

strip --strip-all "$WORK_DIR/rootfs/sbin/init"
chmod 0755 "$WORK_DIR/rootfs/sbin/init"

echo "[rootfs] packaging minimal ext4 image -> ${OUT_IMG}..."
rm -f "$OUT_IMG"
truncate -s 8M "$OUT_IMG"
mke2fs -q -t ext4 -d "$WORK_DIR/rootfs" -L "ZLABZ_VHSM" "$OUT_IMG"

echo "[rootfs] ready: ${OUT_IMG} ($(du -h "$OUT_IMG" | cut -f1))"