// SPDX-License-Identifier: Apache-2.0

export declare const BreakerState: {
  readonly CLOSED: 0;
  readonly TRIPPED_OPEN: 1;
  readonly LOCKED_OUT: 2;
};

export declare const TripReason: {
  readonly NONE: 0;
  readonly MANUAL_OPERATOR: 1;
  readonly TOKEN_BUDGET: 2;
  readonly TOOL_CALL_BUDGET: 3;
  readonly FORBIDDEN_CAPABILITY: 4;
  readonly BARRIER_VIOLATION: 5;
  readonly CANARY_EXFILTRATION: 6;
  readonly WATCHDOG_EXPIRED: 7;
  readonly ABI_TAMPER: 8;
  readonly RATE_BURST: 9;
};

export declare const Capability: {
  readonly NONE: 0;
  readonly INFERENCE_TEXT: 1;
  readonly TOOL_READ: 2;
  readonly TOOL_WRITE: 4;
  readonly NET_EGRESS: 8;
  readonly EXEC_SHELL: 16;
  readonly KEY_MATERIAL: 32;
  readonly AGENT_SPAWN: 64;
  readonly EXTERNAL_WEBHOOK: 128;
};

export interface GateOptions {
  sessionId?: number | bigint;
  caps?: number;
  tokens?: number;
  toolCalls?: number;
  barrierMargin?: number;
  payload?: Buffer | string;
  timeoutUs?: number;
}

export interface GateResult {
  allowed: boolean;
  state: number;
  tripReason: number;
  tripCount: number;
  activeEpoch: number;
  seq: number;
  remainingTokens: number;
  remainingToolCalls: number;
  leaseExpiryNs: number;
  permitMac: Buffer;
}

export interface AbiInfo {
  magic: number;
  version: number;
  reqBytes: number;
  respBytes: number;
  slotBytes: number;
}

export declare class BreakerDisconnectedError extends Error {
  readonly result: GateResult;
  readonly state: number;
  readonly tripReason: number;
  readonly activeEpoch: number;
  constructor(result: GateResult);
}

export declare class BreakerClient {
  shmName: string;
  constructor(shmName?: string);
  attach(shmName?: string): this;
  detach(): void;
  gate(opts?: GateOptions): GateResult;
  guardInference<T>(opts: GateOptions, fn: (permit: GateResult) => Promise<T> | T): Promise<T>;
  guardTool<T>(opts: GateOptions, fn: (permit: GateResult) => Promise<T> | T): Promise<T>;
  static abiInfo(): AbiInfo;
}
