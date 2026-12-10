# Changelog

All notable changes to **ZeroLabz Chip Foundry** are documented in this file.

## [0.2.0] - 2026-12-10
### Added
- `adapters/lattice_core.cc`: Out-of-tree C++20 adapter for `@zerolabz/lattice-core` (`v1.0.3`) exposing `CHIP_OP_VERIFY_BARRIER` (`verify_simd_barrier`) and `CHIP_OP_PROJECT_VECTOR` (`StatelessSubMicroMapper<64, 16>`) with 32-byte AVX2 alignment guards.
- `lattice-core-shell` CMake target (`-DZEROLABZ_LATTICE_SRC_DIR`, `-mavx2 -mfma` / `/arch:AVX2`).
- Repository documentation suite (`README.md`, `LICENSE` Apache-2.0, `SECURITY.md`, `CHANGELOG.md`).

## [0.1.0] - 2026-12-10
### Added
- `include/chip_abi.h`: Stable 64-byte cache-line-aligned SPSC descriptor and 5-function C11/C++20 plugin vtable.
- `adapters/wire_v02.cc`: Zero-touch out-of-tree adapter wired 1-to-1 against `@zerolabz/wire` v0.2.2 (`MlKem512`, `AeadEncrypt`/`AeadDecryptInPlace`, `OneRttState`, `secure_alloc`).
- **Phase 1 (Pod Sidecar):** `shell/chip_shell.cc`, `include/lattice_ipc.h`, `bench/lattice_ipc_bench.cc`, `Dockerfile` (non-root distroless), `packaging/k8s/sidecar-pod.yaml`.
- **Phase 2 (Node DaemonSet & Wire Gateway):** `shell/daemon_shell.cc`, `include/lattice_ipc_uds.h` (sealed `memfd_create` + `SCM_RIGHTS`), `shell/udp_wire_gateway.cc`, `include/wire_transport.h`, `ebpf/xdp_filter.bpf.c`, `packaging/k8s/daemonset.yaml`.
- **Phase 3 (Firecracker MicroVM vHSM):** `shell/vsock_vhsm_shell.cc`, `packaging/firecracker/build_firecracker_rootfs.sh`, `packaging/firecracker/firecracker-vhsm.json`.
- `.github/workflows/chip-foundry.yml`: Ubuntu 24.04 CI with CTest, live two-process `/dev/shm` benchmark (1.43 µs p50), CycloneDX 1.7 CBOM, and GHCR distroless OCI publish.
