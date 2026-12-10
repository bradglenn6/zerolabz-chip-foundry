# Security Policy

## Supported Versions

| Version | Supported | Upstream Engine Parity |
| :--- | :--- | :--- |
| `0.2.x` | Yes | `@zerolabz/wire` v0.2.2, `@zerolabz/lattice-core` v1.0.3 |
| `0.1.x` | Security fixes only | `@zerolabz/wire` v0.2.2 |

## Security Boundaries & Invariants

ZeroLabz Chip Foundry is designed around strict process and memory isolation:

1. **Secret Residency:** ML-KEM-512 secret keys and ChaCha20-Poly1305 session keys stay inside private `mlock` + `MADV_DONTDUMP` (Linux) or `VirtualLock` (Windows) pages owned exclusively by the chip process, wiped deterministically on teardown.
2. **Untrusted Shared-Memory Arena:** All client-supplied offsets and lengths in `chip_frame_desc_t` are validated with overflow-safe bounds checks before dereference.
3. **Multi-Tenant DaemonSet Isolation:** Each connecting pod receives an anonymous `memfd_create` ring sealed with `F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_SEAL` over `SCM_RIGHTS`—preventing cross-pod memory inspection and `ftruncate()` `SIGBUS` DoS attacks.
4. **Two-Phase Anti-Replay & Strict AAD:** Replay watermarks are committed only after Poly1305 authentication succeeds against the 812-byte `SPEC-LATTICE-WIRE-02` AAD.

## Reporting a Vulnerability

Please do **not** open public GitHub issues for security vulnerabilities.

- Use **GitHub Private Vulnerability Reporting** (`Security` -> `Advisories` -> `Report a vulnerability`) on this repository.
- Include affected version/commit, deployment mode (Sidecar, DaemonSet, UDP/XDP, or Firecracker vHSM), reproduction steps, and impact assessment.
- We aim to acknowledge reports within 48 hours and provide a remediation timeline within 7 days.
