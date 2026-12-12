# ZeroLabz Chip Foundry (`lattice-wire-chip`)

Out-of-tree **C++20** software chip microservice foundry for ZeroLabz post-quantum (**FIPS 203 ML-KEM-512**) and SIMD zero-trust engines (`SPEC-LATTICE-WIRE-02`).

Isolates cryptographic key material and lattice operations outside application memory using page-aligned `mlock` / `MADV_DONTDUMP` enclaves, zero-copy `/dev/shm` and `memfd` IPC rings, and kernel-bypass (`eBPF`/`XDP`) data paths.

---

## Repository Architecture

| Directory | Description |
| :--- | :--- |
| `include/` | Core C++20 headers, ABI contracts, and SIMD lattice engine definitions (`@zerolabz/lattice-core`). |
| `adapters/` | Language and runtime bindings bridging application hosts to the out-of-process chip enclave. |
| `clients/` | Client SDKs, Prometheus metrics integration (`--metrics-cors`), and Live Chip Bridge for the 3D Studio UI. |
| `ebpf/` | `eBPF` and `XDP` kernel-space packet filtering and fast-path zero-trust enforcement programs. |
| `shell/` | Control-plane CLI utilities and authenticated epoch-rotation endpoints (`rotate-epoch`). |
| `packaging/` | Kubernetes DaemonSet manifests, Firecracker microVM configs, and OCI Helm charts (`charts/zerolabz-chip`). |
| `bench/` | Hardware cycle-accurate (`TSC`) latency benchmarks and throughput validation harnesses. |

---

## Key Capabilities

- **FIPS 203 ML-KEM-512 & ChaCha20-Poly1305 Enclave:** Keeps post-quantum session keys locked in non-swappable, dump-excluded memory (`mlock` / `MADV_DONTDUMP`) with zero exposure to Node.js/V8 or application heaps.
- **Zero-Copy Shared Memory IPC:** Sub-microsecond single-producer/single-consumer (SPSC) ring buffers over `/dev/shm` (Phase 1 sidecar) and Unix Domain Socket `memfd` rings (Phase 2 Kubernetes DaemonSet).
- **eBPF / XDP & MicroVM Support:** Kernel-level packet inspection and Firecracker microVM isolation primitives for multi-tenant edge and cloud nodes.
- **CI-Hardened Native Build:** Verified with CMake, CTest under AddressSanitizer (`ASan`) and UndefinedBehaviorSanitizer (`UBSan`), ABI stability checks, and Bearer-authenticated epoch rotation.

---

## Quick Start

### Build with CMake
```bash
cmake -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build -j
ctest --test-dir build --output-on-failure
