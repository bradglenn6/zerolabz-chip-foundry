# ZeroLabz Chip Foundry

[![CI](https://github.com/bradglenn6/zerolabz-chip-foundry/actions/workflows/chip-foundry.yml/badge.svg)](https://github.com/bradglenn6/zerolabz-chip-foundry/actions/workflows/chip-foundry.yml)
[![License](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)
[![C++20](https://img.shields.io/badge/C%2B%2B-20-00599C.svg)](CMakeLists.txt)
[![NIST FIPS 203](https://img.shields.io/badge/NIST-FIPS_203_ML--KEM--512-0A7E3A.svg)](adapters/wire_v02.cc)

**Out-of-tree C++20 "software chip" microservice platform for ZeroLabz post-quantum and zero-trust engines.**

ZeroLabz Chip Foundry consumes existing ZeroLabz native repositories (`@zerolabz/wire`, `@zerolabz/lattice-core`) as read-only pinned inputs and compiles their core C/C++20 primitives directly into standalone cloud-native microservices—with **zero modifications** to upstream `binding.gyp`, Node-API glue, or npm release pipelines.

## Why a Software Chip Foundry?

- **Zero-touch upstream builds:** Compiles pure C/C++20 translation units out-of-tree (`-DZEROLABZ_WIRE_SRC_DIR`, `-DZEROLABZ_LATTICE_SRC_DIR`), leaving existing Node.js packages intact.
- **Process-isolated key material:** `EpochKeyManager` ML-KEM-512 secret keys and `OneRttSession` ChaCha20-Poly1305 keys remain strictly inside `mlock` + `MADV_DONTDUMP` (Linux) / `VirtualLock` (Windows) private memory—never exposed to application runtimes or shared memory.
- **Sub-microsecond / low-microsecond data plane:** Replaces in-process FFI/Node-API bridges with a 64-byte cache-line-aligned, 65,536-slot lock-free SPSC ring over shared memory, UDP/`AF_XDP`, or `AF_VSOCK`.
- **Single ABI across three cloud form factors:** Every engine implements the same 5-function C11/C++20 plugin contract (`include/chip_abi.h`) and deploys unchanged as a Pod Sidecar, Node DaemonSet, or Firecracker MicroVM vHSM.

## Verified Performance (Ubuntu 24.04 CI)

Measured live across two separate Linux processes (`lattice-chip-shell` <-> `lattice-ipc-bench`, 10,000 iterations) linked against real ACVP-verified `@zerolabz/wire@v0.2.2` (ML-KEM-512 + Monocypher ChaCha20-Poly1305 + strict 812-byte AAD):

| Metric | Value | Notes |
| :--- | :--- | :--- |
| **Two-process `/dev/shm` p50** | **1,432 ns (1.43 µs)** | 4.6x faster than 6.65 µs Node-API bridge |
| **CTest verification suite** | **3 / 3 Passed (0.34s)** | Sidecar, Loopback UDP, and `AF_VSOCK` vHSM |
| **Replay & OOB protection** | **100% Enforced** | Two-phase inspect-then-commit + slice bounds checks |

## Supported Engine Adapters

| Adapter | Upstream Engine | Target Binary | Capabilities |
| :--- | :--- | :--- | :--- |
| `adapters/wire_v02.cc` | [`@zerolabz/wire`](https://github.com/bradglenn6/lattice-wire-native) (`v0.2.2`) | `lattice-chip-shell`, `lattice-daemon-shell`, `lattice-udp-gateway`, `lattice-vhsm-shell` | FIPS 203 ML-KEM-512 encaps/decaps, 1-RTT ChaCha20-Poly1305 AEAD (812-byte AAD), two-phase anti-replay, epoch rotation |
| `adapters/lattice_core.cc` | `@zerolabz/lattice-core` (`v1.0.3`) | `lattice-core-shell` | AVX2/FMA `verify_simd_barrier` (`CHIP_OP_VERIFY_BARRIER`), `StatelessSubMicroMapper<64,16>` orthogonal projection (`CHIP_OP_PROJECT_VECTOR`), 32-byte alignment guard |

## Deployment Architecture (Phases 1–3)

| Phase | Form Factor | IPC / Transport | Isolation Boundary | Artifacts |
| :--- | :--- | :--- | :--- | :--- |
| **Phase 1** | **Pod Sidecar** | Per-pod `emptyDir` (`/dev/shm`) SPSC ring | Non-root distroless container + `RuntimeDefault` seccomp | `shell/chip_shell.cc`, `include/lattice_ipc.h`, `packaging/k8s/sidecar-pod.yaml` |
| **Phase 2** | **Node DaemonSet + Wire Gateway** | Per-pod sealed `memfd_create` (`SCM_RIGHTS`) + batched UDP/`AF_XDP` | `hostIPC: false`, `F_SEAL_SHRINK\|F_SEAL_GROW`, eBPF XDP `"ZLW2"` filter | `shell/daemon_shell.cc`, `include/lattice_ipc_uds.h`, `shell/udp_wire_gateway.cc`, `ebpf/xdp_filter.bpf.c`, `packaging/k8s/daemonset.yaml` |
| **Phase 3** | **Firecracker MicroVM vHSM** | `AF_VSOCK` (`guest_cid: 3`, port `44331`) | Hardware KVM enclave, network-less, read-only ~8 MiB static ext4 rootfs | `shell/vsock_vhsm_shell.cc`, `packaging/firecracker/build_firecracker_rootfs.sh`, `packaging/firecracker/firecracker-vhsm.json` |

## Repository Layout

```text
zerolabz-chip-foundry/
├── CMakeLists.txt                     # Unified out-of-tree C++20/C11 build
├── Dockerfile                         # Multi-stage non-root distroless OCI image
├── include/
│   ├── chip_abi.h                     # 64-byte aligned SPSC descriptor & 5-function vtable
│   ├── lattice_ipc.h                  # Phase 1 /dev/shm zero-copy client
│   ├── lattice_ipc_uds.h              # Phase 2 UDS + SCM_RIGHTS memfd client
│   └── wire_transport.h               # 32-byte "ZLW2" UDP/AF_XDP header & 812-byte AAD binder
├── adapters/
│   ├── wire_v02.cc                    # @zerolabz/wire v0.2.2 adapter
│   └── lattice_core.cc                # @zerolabz/lattice-core v1.0.3 AVX2 adapter
├── shell/
│   ├── chip_shell.cc                  # Phase 1 Pod Sidecar host
│   ├── daemon_shell.cc                # Phase 2 Node DaemonSet host
│   ├── udp_wire_gateway.cc            # Phase 2 Batched recvmmsg / AF_XDP gateway
│   └── vsock_vhsm_shell.cc            # Phase 3 Firecracker PID 1 AF_VSOCK vHSM
├── ebpf/
│   └── xdp_filter.bpf.c               # Line-rate kernel XDP "ZLW2" filter & xsks_map redirect
├── bench/
│   └── lattice_ipc_bench.cc           # Live two-process /dev/shm verification & benchmark
├── packaging/
│   ├── k8s/                           # sidecar-pod.yaml & daemonset.yaml
│   └── firecracker/                   # build_firecracker_rootfs.sh & firecracker-vhsm.json
└── .github/workflows/
    └── chip-foundry.yml               # Build, CTest, live IPC bench, CycloneDX 1.7 CBOM, GHCR push
```

## Quick Start

### 1. Build with Contract Stubs (No External Dependencies)
```bash
cmake -B build -S . -DCMAKE_BUILD_TYPE=Release
cmake --build build --parallel
ctest --test-dir build --output-on-failure
```

### 2. Link Real Upstream ZeroLabz Repos (Zero Upstream Changes)
```bash
cmake -B build -S . -DCMAKE_BUILD_TYPE=Release \
  -DZEROLABZ_WIRE_SRC_DIR=/path/to/lattice-wire-native \
  -DZEROLABZ_LATTICE_SRC_DIR=/path/to/lattice
cmake --build build --parallel
ctest --test-dir build --output-on-failure
```

*(On Windows MSVC multi-config generators, omit `-DCMAKE_BUILD_TYPE=Release` and pass `--config Release` to `cmake --build` and `-C Release` to `ctest`.)*

### 3. Run the Live Two-Process `/dev/shm` Benchmark (Linux / WSL2)
```bash
./build/lattice-chip-shell --shm /zerolabz-bench0 &
SHELL_PID=$!
sleep 0.2
./build/lattice-ipc-bench --shm /zerolabz-bench0 --iters 10000
kill -TERM $SHELL_PID
```

### 4. Build the Distroless OCI Image
```bash
docker build -t ghcr.io/bradglenn6/lattice-wire-chip:latest .
```

### 5. Build the Phase 3 Firecracker Rootfs (Linux)
```bash
./packaging/firecracker/build_firecracker_rootfs.sh lattice-vhsm-rootfs.ext4 /path/to/lattice-wire-native
firecracker --no-api --config-file packaging/firecracker/firecracker-vhsm.json
```

## Security & Compliance

- **Cryptographic Bill of Materials:** Every CI run generates a CycloneDX 1.7 CBOM (`@cdxgen/cdxgen`) uploaded as a workflow artifact.
- **Memory & Multi-Tenant Hardening:** Secrets stay in `mlock`/`MADV_DONTDUMP` private pages; DaemonSet `memfd` rings are sealed with `F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_SEAL` to prevent `ftruncate()` `SIGBUS` DoS attacks.
- See [SECURITY.md](SECURITY.md) for vulnerability disclosure instructions.

## License

Licensed under the [Apache License, Version 2.0](LICENSE). The kernel-inline eBPF program in `ebpf/xdp_filter.bpf.c` is dual-licensed `Dual BSD/GPL` as required by the Linux kernel eBPF verifier.
