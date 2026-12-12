# `@zerolabz/breaker-client` — Node-API (`/dev/shm`) Binding

Zero-dependency C++20 `<node_api.h>` client for the **ZeroLabz Deterministic AI Circuit Breaker Chip** (`zerolabz-ai-breaker-chip`). Drop this folder into `zerolabz-chip-foundry/zerolabz-breaker-node/` (sibling to `zerolabz-ai-breaker-chip/`) or merge `src/breaker_napi.cpp` into `clients/node/` (`@zerolabz/chip-client`).

## Why This Matters
- **Zero secrets in V8 heap**: The 256-bit HMAC-SHA256 latch key and Bearer control token never leave the breaker daemon's `mlock`/`MADV_DONTDUMP` RAM.
- **Fail-closed middleware**: `guardInference()` and `guardTool()` gate every LLM call and MCP tool invocation over lock-free `/dev/shm` IPC before execution, throwing `BreakerDisconnectedError` immediately on trip, timeout, or daemon loss.

## Build & Run Live E2E Test (Podman / Linux)

```bash
# 1. Build the C++20 daemon in ../zerolabz-ai-breaker-chip
make -C ../zerolabz-ai-breaker-chip daemon

# 2. Build the native Node-API addon (either via node-gyp or direct g++)
npm run build
# Direct g++ fallback (no node-gyp download required):
mkdir -p build/Release
g++ -std=c++20 -O2 -shared -fPIC -DNODE_GYP_MODULE_NAME=zlb_breaker_napi \
  -I/usr/include/node -I../zerolabz-ai-breaker-chip/include \
  src/breaker_napi.cpp -o build/Release/zlb_breaker_napi.node -lrt -lpthread

# 3. Run live E2E test + 2,000-iter /dev/shm benchmark
npm test
```

## Usage

```js
import { BreakerClient, Capability } from "@zerolabz/breaker-client";

const breaker = new BreakerClient("/zlb_ai_breaker_v1").attach();

const reply = await breaker.guardInference(
  { sessionId: 101, tokens: 512, barrierMargin: 0.42, payload: prompt },
  async (permit) => {
    // Pass permit.permitMac (Buffer) + permit.activeEpoch to sentinel-proxy or upstream gateway
    return await callAnyLLM(prompt, permit);
  }
);
```
