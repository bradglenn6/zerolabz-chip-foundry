# ZeroLabz AI Circuit Breaker Software Chip (`zerolabz-ai-breaker-chip`)

Deterministic, fail-closed internal circuit breaker built on the **ZeroLabz Chip Foundry** C++20 software chip architecture (`Apache-2.0`). Designed to sit between any generative intelligence runtime (LLM inference worker, agent loop, MCP tool runner, or `sentinel-proxy` upstream) and protected capabilities, disconnecting the model immediately on any deterministic invariant breach.

## Architecture Principles

1. **Process-Private Locked Authority (`mlock` / `MADV_DONTDUMP` / `VirtualLock`)**: The active 256-bit HMAC-SHA256 permit latch key and the out-of-band operator Bearer token live strictly inside process-private locked RAM (`LockedRegion<N>`). Neither ever enters `/dev/shm` or the AI host's V8/Python heap.
2. **Deterministic Finite-State Machine (Zero LLM-in-the-Loop)**:
   - `ZLB_STATE_CLOSED` → `ZLB_STATE_TRIPPED_OPEN` → `ZLB_STATE_LOCKED_OUT`
   - Evaluated in strict deterministic order: ABI magic/version guard → dead-man's monotonic watchdog → latch state → epoch continuity → capability bitmask → `@zerolabz/lattice-core` fixed-point barrier margin (`barrier_margin_fp`) → SHA-256 canary exfiltration deny-list → burst window ceiling → overflow-safe token & tool-call ceilings.
3. **Hard Disconnect via Epoch Burn & Key Zeroization**:
   - Tripping immediately increments `active_epoch`, zeroizes the in-RAM `latch_key_` with a compiler memory barrier, and fires registered `DisconnectHook`s (e.g., severing upstream LLM sockets, revoking `sentinel-proxy` eBPF sockmap entries, or freezing Firecracker microVMs).
   - Every in-flight permit minted before the trip immediately fails downstream verification.
   - The generative runtime cannot clear the latch over `/dev/shm`. Recovery requires an out-of-band `POST /v1/reset` authenticated via constant-time Bearer comparison (`--control-token-file`), which rotates a fresh OS CSPRNG key into locked RAM.
4. **ABI Drift Guards**: `include/zlb_breaker_abi.h` enforces cache-line alignment (`alignas(64)`) and compile-time `static_assert` size/offset checks (`ZlbBreakerRequest == 128B`, `ZlbBreakerResponse == 128B`, `ZlbShmSlot == 320B`).

## Quick Build & Verification

```bash
# Run deterministic unit tests + 10,000-iter latency benchmark
make test

# Run under AddressSanitizer + UndefinedBehaviorSanitizer
make asan

# Build standalone software chip daemon
make daemon
```

Or integrate directly into `zerolabz-chip-foundry` via CMake:

```bash
cmake -B build -DZLB_ENABLE_SANITIZERS=ON
cmake --build build
ctest --test-dir build --output-on-failure
```

## Daemon Control Plane & Observability

```bash
./zlb-breaker-daemon \
  --shm-name /zlb_ai_breaker_v1 \
  --control-token-file /run/secrets/breaker-control-token \
  --metrics-port 9092 \
  --metrics-loopback \
  --max-tokens 100000 \
  --max-tools 64 \
  --watchdog-ms 30000
```

| Endpoint | Auth | Behavior |
|---|---|---|
| `GET /healthz` | Open | Process liveness (`200 OK`) |
| `GET /readyz` | Open | `200 OK` when `CLOSED`, `503 Service Unavailable` when `TRIPPED_OPEN` / `LOCKED_OUT` |
| `GET /metrics` | Open | OpenMetrics telemetry (`zerolabz_breaker_state`, `zerolabz_breaker_epoch`, `zerolabz_breaker_trips_total`, etc.) |
| `POST /v1/trip` | Bearer (CT) | Operator kill-switch: burns epoch, zeroizes latch key, fires disconnect hooks |
| `POST /v1/reset` | Bearer (CT) | Rotates fresh `/dev/urandom` latch key into locked RAM, increments epoch, closes breaker |
