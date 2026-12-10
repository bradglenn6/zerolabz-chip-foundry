export declare const WIRE02_AAD_LEN: 812;
export declare const AEAD_TAG_LEN: 16;
export declare const MLKEM512_PUBLIC_KEY_LEN: 800;
export declare const MLKEM512_CIPHERTEXT_LEN: 768;

export declare const ChipSuite: {
  readonly UNSPECIFIED: 0;
  readonly MLKEM512_CHACHA20POLY1305: 1;
  readonly MLKEM768_CHACHA20POLY1305: 2;
  readonly MLKEM1024_MLDSA87: 3;
};

export declare const ChipOpcode: {
  readonly NOOP: 0;
  readonly SEAL_1RTT: 1;
  readonly OPEN_1RTT: 2;
  readonly ENCAPSULATE: 3;
  readonly DECAPSULATE: 4;
  readonly VERIFY_BARRIER: 5;
  readonly PROJECT_VECTOR: 6;
};

export declare const ChipStatus: {
  readonly OK: 0;
  readonly ERR_INVALID_ARG: -1;
  readonly ERR_BAD_MAGIC: -2;
  readonly ERR_UNSUPPORTED_SUITE: -3;
  readonly ERR_UNSUPPORTED_OP: -4;
  readonly ERR_OOB_OFFSET: -5;
  readonly ERR_BAD_AAD_LEN: -6;
  readonly ERR_AUTH_FAILED: -7;
  readonly ERR_REPLAY_DETECTED: -8;
  readonly ERR_SESSION_NOT_FOUND: -9;
  readonly ERR_MEMLOCK_EXCEEDED: -10;
  readonly ERR_INTERNAL: -11;
};

export declare const ChipFlags: {
  readonly NONE: 0;
  readonly IN_PLACE: 1;
  readonly STRICT_AAD_812: 2;
};

export declare class ChipError extends Error {
  readonly status: number;
  readonly code: string;
  constructor(status: number, opName: string);
}

export interface ChipClientInfo {
  connected: boolean;
  arenaSize: number;
  clientId: number;
}

export interface RawFrameRequest {
  opcode: number;
  cipherSuite?: number;
  sessionId?: number;
  flags?: number;
  seqNo?: number | bigint;
  payload?: Uint8Array | null;
  aad?: Uint8Array | null;
  outCap?: number;
}

export interface RawFrameResult {
  status: number;
  sessionId: number;
  epochId: number;
  out: Uint8Array;
}

export interface EncapsulateResult {
  sessionId: number;
  epochId: number;
  ciphertext: Uint8Array;
}

export interface DecapsulateResult {
  sessionId: number;
  epochId: number;
}

export interface Wire1RttOptions {
  strictAad?: boolean;
  cipherSuite?: number;
}

export declare class ChipClient {
  static connectShm(shmName?: string): ChipClient;
  static connectUnix(sockPath?: string): ChipClient;
  readonly info: ChipClientInfo;
  close(): void;
  submitRaw(req: RawFrameRequest): RawFrameResult;
  encapsulate(peerPublicKey: Uint8Array, cipherSuite?: number): EncapsulateResult;
  decapsulate(ciphertext: Uint8Array, sessionId?: number, cipherSuite?: number): DecapsulateResult;
  seal1Rtt(
    sessionId: number,
    seqNo: number | bigint,
    plaintext: Uint8Array,
    aad: Uint8Array,
    opts?: Wire1RttOptions
  ): Uint8Array;
  open1Rtt(
    sessionId: number,
    seqNo: number | bigint,
    ciphertext: Uint8Array,
    aad: Uint8Array,
    opts?: Wire1RttOptions
  ): Uint8Array;
}

export interface ChipMetricsSnapshot {
  raw: string;
  values: Record<string, number>;
}

export declare class ChipControlClient {
  constructor(baseUrl?: string);
  healthz(): Promise<boolean>;
  readyz(): Promise<boolean>;
  rotateEpoch(): Promise<{ active_epoch: number }>;
  metrics(): Promise<ChipMetricsSnapshot>;
}
