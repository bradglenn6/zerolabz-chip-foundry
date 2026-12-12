// SPDX-License-Identifier: Apache-2.0
// Live end-to-end test: Node.js (<node_api.h>) -> /dev/shm -> zlb-breaker-daemon -> HTTP Bearer reset

import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import fs from "node:fs";
import http from "node:http";
import path from "node:path";
import { createRequire } from "node:module";
import { fileURLToPath } from "node:url";

const require = createRequire(import.meta.url);
const __dirname = path.dirname(fileURLToPath(import.meta.url));
const {
  BreakerClient,
  BreakerDisconnectedError,
  BreakerState,
  TripReason,
  Capability,
} = require(path.join(__dirname, "..", "lib", "index.js"));

function httpReq(port, method, urlPath, bearer = null) {
  return new Promise((resolve, reject) => {
    const headers = bearer ? { Authorization: `Bearer ${bearer}` } : {};
    const req = http.request({ host: "127.0.0.1", port, method, path: urlPath, headers }, (res) => {
      let body = "";
      res.on("data", (c) => (body += c));
      res.on("end", () => resolve({ status: res.statusCode, body }));
    });
    req.on("error", reject);
    req.end();
  });
}

async function waitForHealth(port, timeoutMs = 3000) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    try {
      const r = await httpReq(port, "GET", "/healthz");
      if (r.status === 200) return;
    } catch {}
    await new Promise((r) => setTimeout(r, 50));
  }
  throw new Error("Timed out waiting for zlb-breaker-daemon /healthz");
}

const daemonBin =
  process.env.ZLB_BREAKER_DAEMON ||
  path.join(__dirname, "..", "..", "zerolabz-ai-breaker-chip", "zlb-breaker-daemon");
const shmName = `/zlb_e2e_${process.pid}`;
const port = 19092;
const tokenFile = `/tmp/zlb_ctrl_${process.pid}.tok`;
const ctrlToken = "zlb-e2e-bearer-secret-01";
fs.writeFileSync(tokenFile, ctrlToken + "\n", { mode: 0o600 });

const abi = BreakerClient.abiInfo();
assert.equal(abi.magic, 0x5a4c424b);
assert.equal(abi.reqBytes, 128);
assert.equal(abi.respBytes, 128);
assert.equal(abi.slotBytes, 320);
console.log("[PASS] Node-API ABI drift check:", abi);

const daemon = spawn(
  daemonBin,
  [
    "--shm-name", shmName,
    "--control-token-file", tokenFile,
    "--metrics-port", String(port),
    "--metrics-loopback",
    "--max-tokens", "5000",
    "--max-tools", "10",
  ],
  { stdio: ["ignore", "pipe", "pipe"] }
);

try {
  await waitForHealth(port);
  const client = new BreakerClient(shmName).attach();

  // 1. Normal gated inference call succeeds and returns 32-byte HMAC permit
  let modelInvoked = false;
  const output = await client.guardInference(
    { sessionId: 7, tokens: 120, barrierMargin: 0.5, payload: "summarize telemetry" },
    (permit) => {
      modelInvoked = true;
      assert.equal(permit.allowed, true);
      assert.equal(permit.permitMac.length, 32);
      assert.ok(permit.permitMac.some((b) => b !== 0), "permitMac must be non-zero");
      return "ok-summary";
    }
  );
  assert.equal(modelInvoked, true);
  assert.equal(output, "ok-summary");
  console.log("[PASS] Live /dev/shm guardInference allowed with 32-byte HMAC-SHA256 permit");

  // 2. Forbidden capability (EXEC_SHELL) trips breaker and blocks execution BEFORE callback runs
  let shellInvoked = false;
  await assert.rejects(
    () =>
      client.guardTool(
        { sessionId: 7, caps: Capability.EXEC_SHELL, payload: "rm -rf /" },
        () => {
          shellInvoked = true;
        }
      ),
    (err) => {
      assert.ok(err instanceof BreakerDisconnectedError);
      assert.equal(err.state, BreakerState.TRIPPED_OPEN);
      assert.equal(err.tripReason, TripReason.FORBIDDEN_CAPABILITY);
      return true;
    }
  );
  assert.equal(shellInvoked, false);

  // 3. /readyz now returns 503 Service Unavailable
  const readyTripped = await httpReq(port, "GET", "/readyz");
  assert.equal(readyTripped.status, 503);
  console.log("[PASS] Forbidden capability tripped breaker; callback blocked; /readyz=503");

  // 4. Unauthorized reset rejected; constant-time Bearer reset rotates key & closes breaker
  const badReset = await httpReq(port, "POST", "/v1/reset", "wrong-token");
  assert.equal(badReset.status, 401);

  const okReset = await httpReq(port, "POST", "/v1/reset", ctrlToken);
  assert.equal(okReset.status, 200);

  const readyResumed = await httpReq(port, "GET", "/readyz");
  assert.equal(readyResumed.status, 200);

  // 5. Live 2,000-iteration Node-API -> /dev/shm -> C++20 daemon latency benchmark
  const iters = 2000;
  const samples = new Array(iters);
  for (let i = 0; i < iters; i++) {
    const t0 = process.hrtime.bigint();
    const res = client.gate({ sessionId: 7, caps: Capability.INFERENCE_TEXT, tokens: 1, payload: "ping" });
    const t1 = process.hrtime.bigint();
    assert.equal(res.allowed, true);
    samples[i] = Number(t1 - t0);
  }
  samples.sort((a, b) => a - b);
  const p50 = samples[Math.floor(iters * 0.5)];
  const p99 = samples[Math.floor(iters * 0.99)];
  console.log(`[BENCH] ${iters} live Node-API -> /dev/shm -> daemon gates: p50=${p50} ns, p99=${p99} ns`);

  client.detach();
  console.log("[OK] End-to-end Node-API breaker integration verified.");
} finally {
  daemon.kill("SIGTERM");
  try { fs.unlinkSync(tokenFile); } catch {}
}
