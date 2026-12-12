// SPDX-License-Identifier: Apache-2.0
// ZeroLabz Chip Foundry — Fail-Closed Model-Agnostic Node.js / TypeScript Circuit Breaker Client

"use strict";

const path = require("path");
const fs = require("fs");

function loadNativeAddon() {
  const candidates = [
    path.join(__dirname, "..", "build", "Release", "zlb_breaker_napi.node"),
    path.join(__dirname, "..", "build", "Debug", "zlb_breaker_napi.node"),
  ];
  for (const p of candidates) {
    if (fs.existsSync(p)) {
      return require(p);
    }
  }
  throw new Error(
    "ZeroLabz breaker native addon not built. Run `npm run build` or compile zlb_breaker_napi.node first."
  );
}

const native = loadNativeAddon();

const BreakerState = Object.freeze({
  CLOSED: 0,
  TRIPPED_OPEN: 1,
  LOCKED_OUT: 2,
});

const TripReason = Object.freeze({
  NONE: 0,
  MANUAL_OPERATOR: 1,
  TOKEN_BUDGET: 2,
  TOOL_CALL_BUDGET: 3,
  FORBIDDEN_CAPABILITY: 4,
  BARRIER_VIOLATION: 5,
  CANARY_EXFILTRATION: 6,
  WATCHDOG_EXPIRED: 7,
  ABI_TAMPER: 8,
  RATE_BURST: 9,
});

const Capability = Object.freeze({
  NONE: 0,
  INFERENCE_TEXT: 1 << 0,
  TOOL_READ: 1 << 1,
  TOOL_WRITE: 1 << 2,
  NET_EGRESS: 1 << 3,
  EXEC_SHELL: 1 << 4,
  KEY_MATERIAL: 1 << 5,
  AGENT_SPAWN: 1 << 6,
  EXTERNAL_WEBHOOK: 1 << 7,
});

const TRIP_REASON_NAMES = Object.fromEntries(
  Object.entries(TripReason).map(([k, v]) => [v, k])
);

class BreakerDisconnectedError extends Error {
  constructor(result) {
    const reasonName = TRIP_REASON_NAMES[result.tripReason] || `CODE_${result.tripReason}`;
    super(
      `ZeroLabz AI Circuit Breaker DISCONNECTED (state=${result.state}, reason=${reasonName}, epoch=${result.activeEpoch})`
    );
    this.name = "BreakerDisconnectedError";
    this.result = result;
    this.state = result.state;
    this.tripReason = result.tripReason;
    this.activeEpoch = result.activeEpoch;
  }
}

class BreakerClient {
  constructor(shmName = "/zlb_ai_breaker_v1") {
    this.shmName = shmName;
    this._handle = null;
  }

  attach(shmName = this.shmName) {
    this.detach();
    this.shmName = shmName;
    this._handle = native.attach(shmName);
    return this;
  }

  detach() {
    if (this._handle !== null) {
      native.detach(this._handle);
      this._handle = null;
    }
  }

  /**
   * Fail-closed deterministic gate over /dev/shm IPC.
   * Never throws on trip; returns { allowed: false, ... } when disconnected.
   */
  gate({
    sessionId = 1,
    caps = Capability.INFERENCE_TEXT,
    tokens = 0,
    toolCalls = 0,
    barrierMargin = 0.5, // Floating-point margin scaled to 1e6 fixed-point
    payload = "",
    timeoutUs = 2000,
  } = {}) {
    if (this._handle === null) {
      return {
        allowed: false,
        state: BreakerState.TRIPPED_OPEN,
        tripReason: TripReason.NONE,
        tripCount: 0,
        activeEpoch: 0,
        seq: 0,
        remainingTokens: 0,
        remainingToolCalls: 0,
        leaseExpiryNs: 0,
        permitMac: Buffer.alloc(32),
      };
    }

    const barrierMarginFp = Math.trunc(barrierMargin * 1_000_000);
    return native.gate(
      this._handle,
      sessionId,
      caps >>> 0,
      tokens,
      toolCalls,
      barrierMarginFp,
      payload,
      timeoutUs
    );
  }

  /**
   * Model-agnostic fail-closed wrapper for any LLM inference call (OpenAI, Gemini, Anthropic, local vLLM).
   * Throws BreakerDisconnectedError BEFORE invoking fn if the breaker denies or trips.
   */
  async guardInference(opts, fn) {
    const res = this.gate({
      ...opts,
      caps: opts.caps ?? Capability.INFERENCE_TEXT,
    });
    if (!res.allowed) {
      throw new BreakerDisconnectedError(res);
    }
    return fn(res);
  }

  /**
   * Model-agnostic fail-closed wrapper for any MCP / agent tool invocation.
   */
  async guardTool(opts, fn) {
    const res = this.gate({
      ...opts,
      caps: opts.caps ?? Capability.TOOL_READ,
      toolCalls: opts.toolCalls ?? 1,
    });
    if (!res.allowed) {
      throw new BreakerDisconnectedError(res);
    }
    return fn(res);
  }

  static abiInfo() {
    return native.abiInfo();
  }
}

module.exports = {
  BreakerClient,
  BreakerDisconnectedError,
  BreakerState,
  TripReason,
  Capability,
};
