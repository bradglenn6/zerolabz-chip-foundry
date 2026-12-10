# @zerolabz/chip-client

Zero-runtime-dependency Node.js/TypeScript IPC and Control client for **[ZeroLabz Chip Foundry](https://github.com/bradglenn6/zerolabz-chip-foundry)**.

Connects Node.js microservices to a co-located `lattice-chip-shell` (Phase 1 Pod Sidecar over `/dev/shm`) or `lattice-daemon-shell` (Phase 2 Node DaemonSet over Unix domain socket + sealed `memfd` via `SCM_RIGHTS`) so **ML-KEM-512 private keys and ChaCha20-Poly1305 session keys never enter the V8 heap**.

## Install

```bash
npm install @zerolabz/chip-client
```

## Quick Start

```ts
import {
  ChipClient,
  ChipControlClient,
  MLKEM512_PUBLIC_KEY_LEN,
  WIRE02_AAD_LEN,
} from "@zerolabz/chip-client";

// Phase 1 Pod Sidecar (/dev/shm) — or use ChipClient.connectUnix("/run/zerolabz/chip.sock") for Phase 2 DaemonSet
const chip = ChipClient.connectShm(process.env.LATTICE_CHIP_SHM ?? "/zerolabz-lattice-chip0");

const peerPublicKey = new Uint8Array(MLKEM512_PUBLIC_KEY_LEN); // 800-byte peer ML-KEM-512 ek
const { sessionId, ciphertext } = chip.encapsulate(peerPublicKey);
const aad = new Uint8Array(WIRE02_AAD_LEN);
const plaintext = new TextEncoder().encode("zero-trust telemetry frame");

const sealed = chip.seal1Rtt(sessionId, 1n, plaintext, aad);
const opened = chip.open1Rtt(sessionId, 1n, sealed, aad);

chip.close();

// Kubernetes Observability & Live ML-KEM Epoch Rotation
const ctrl = new ChipControlClient("http://127.0.0.1:9091");
const { active_epoch } = await ctrl.rotateEpoch();
const { values } = await ctrl.metrics();
```

## License

Apache License 2.0
