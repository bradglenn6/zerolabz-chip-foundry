import { createRequire } from "node:module";
import http from "node:http";
import { fileURLToPath } from "node:url";
import path from "node:path";

const require = createRequire(import.meta.url);
const __dirname = path.dirname(fileURLToPath(import.meta.url));

function loadNativeBinding() {
  const candidates = [
    path.join(__dirname, "build", "Release", "zerolabz_chip_ipc.node"),
    path.join(__dirname, "build", "Debug", "zerolabz_chip_ipc.node"),
  ];
  let lastErr;
  for (const candidate of candidates) {
    try {
      return require(candidate);
    } catch (err) {
      lastErr = err;
    }
  }
  throw new Error(
    `Unable to load @zerolabz/chip-client native IPC addon. Run "npm run build" on Linux. (${lastErr?.message ?? "not built"})`
  );
}

export const WIRE02_AAD_LEN = 812;
export const AEAD_TAG_LEN = 16;
export const MLKEM512_PUBLIC_KEY_LEN = 800;
export const MLKEM512_CIPHERTEXT_LEN = 768;

export const ChipSuite = Object.freeze({
  UNSPECIFIED: 0x0000,
  MLKEM512_CHACHA20POLY1305: 0x0001,
  MLKEM768_CHACHA20POLY1305: 0x0002,
  MLKEM1024_MLDSA87: 0x0003,
});

export const ChipOpcode = Object.freeze({
  NOOP: 0x0000,
  SEAL_1RTT: 0x0001,
  OPEN_1RTT: 0x0002,
  ENCAPSULATE: 0x0003,
  DECAPSULATE: 0x0004,
  VERIFY_BARRIER: 0x0005,
  PROJECT_VECTOR: 0x0006,
});

export const ChipStatus = Object.freeze({
  OK: 0,
  ERR_INVALID_ARG: -1,
  ERR_BAD_MAGIC: -2,
  ERR_UNSUPPORTED_SUITE: -3,
  ERR_UNSUPPORTED_OP: -4,
  ERR_OOB_OFFSET: -5,
  ERR_BAD_AAD_LEN: -6,
  ERR_AUTH_FAILED: -7,
  ERR_REPLAY_DETECTED: -8,
  ERR_SESSION_NOT_FOUND: -9,
  ERR_MEMLOCK_EXCEEDED: -10,
  ERR_INTERNAL: -11,
});

export const ChipFlags = Object.freeze({
  NONE: 0,
  IN_PLACE: 1 << 0,
  STRICT_AAD_812: 1 << 1,
});

const STATUS_NAMES = Object.fromEntries(
  Object.entries(ChipStatus).map(([k, v]) => [v, k])
);

export class ChipError extends Error {
  constructor(status, opName) {
    const code = STATUS_NAMES[status] ?? `ERR_UNKNOWN_${status}`;
    super(`ZeroLabz chip ${opName} failed: ${code} (${status})`);
    this.name = "ChipError";
    this.status = status;
    this.code = code;
  }
}

export class ChipClient {
  #addon;
  #handle;

  constructor(addon, handle) {
    this.#addon = addon;
    this.#handle = handle;
  }

  /**
   * Phase 1 Pod Sidecar: connect over POSIX /dev/shm SPSC ring.
   * @param {string} shmName e.g. "/zerolabz-lattice-chip0"
   */
  static connectShm(shmName = process.env.LATTICE_CHIP_SHM || "/zerolabz-lattice-chip0") {
    const addon = loadNativeBinding();
    const handle = addon.connectShm(shmName);
    return new ChipClient(addon, handle);
  }

  /**
   * Phase 2 Node DaemonSet: connect over Unix domain socket and receive
   * an isolated, size-sealed memfd ring via SCM_RIGHTS.
   * @param {string} sockPath e.g. "/run/zerolabz/chip.sock"
   */
  static connectUnix(sockPath = process.env.LATTICE_CHIP_SOCK || "/run/zerolabz/chip.sock") {
    const addon = loadNativeBinding();
    const handle = addon.connectUnix(sockPath);
    return new ChipClient(addon, handle);
  }

  get info() {
    return this.#addon.info(this.#handle);
  }

  close() {
    if (this.#handle) {
      this.#addon.close(this.#handle);
      this.#handle = null;
    }
  }

  /**
   * Low-level synchronous ring descriptor submission.
   */
  submitRaw({
    opcode,
    cipherSuite = ChipSuite.MLKEM512_CHACHA20POLY1305,
    sessionId = 0,
    flags = ChipFlags.NONE,
    seqNo = 0n,
    payload = null,
    aad = null,
    outCap = 0,
  }) {
    if (!this.#handle) throw new Error("ChipClient is closed");
    return this.#addon.submitFrame(
      this.#handle,
      opcode,
      cipherSuite,
      sessionId >>> 0,
      flags >>> 0,
      BigInt(seqNo),
      payload,
      aad,
      outCap >>> 0
    );
  }

  /**
   * ML-KEM-512 encapsulate against an 800-byte peer public key.
   * Secret session key stays strictly inside the chip's mlock'd address space.
   */
  encapsulate(peerPublicKey, cipherSuite = ChipSuite.MLKEM512_CHACHA20POLY1305) {
    if (!(peerPublicKey instanceof Uint8Array) || peerPublicKey.byteLength !== MLKEM512_PUBLIC_KEY_LEN) {
      throw new TypeError(`peerPublicKey must be a ${MLKEM512_PUBLIC_KEY_LEN}-byte Uint8Array`);
    }
    const res = this.submitRaw({
      opcode: ChipOpcode.ENCAPSULATE,
      cipherSuite,
      payload: peerPublicKey,
      outCap: MLKEM512_CIPHERTEXT_LEN,
    });
    if (res.status !== ChipStatus.OK) throw new ChipError(res.status, "encapsulate");
    return {
      sessionId: res.sessionId,
      epochId: res.epochId,
      ciphertext: res.out,
    };
  }

  /**
   * ML-KEM-512 decapsulate a 768-byte peer ciphertext into a chip-local session slot.
   */
  decapsulate(ciphertext, sessionId = 0, cipherSuite = ChipSuite.MLKEM512_CHACHA20POLY1305) {
    if (!(ciphertext instanceof Uint8Array) || ciphertext.byteLength !== MLKEM512_CIPHERTEXT_LEN) {
      throw new TypeError(`ciphertext must be a ${MLKEM512_CIPHERTEXT_LEN}-byte Uint8Array`);
    }
    const res = this.submitRaw({
      opcode: ChipOpcode.DECAPSULATE,
      cipherSuite,
      sessionId,
      payload: ciphertext,
      outCap: 0,
    });
    if (res.status !== ChipStatus.OK) throw new ChipError(res.status, "decapsulate");
    return {
      sessionId: res.sessionId,
      epochId: res.epochId,
    };
  }

  /**
   * Seal a 1-RTT frame with ChaCha20-Poly1305 + 812-byte SPEC-LATTICE-WIRE-02 AAD.
   */
  seal1Rtt(sessionId, seqNo, plaintext, aad, opts = {}) {
    const strictAad = opts.strictAad !== false;
    const flags = strictAad ? ChipFlags.STRICT_AAD_812 : ChipFlags.NONE;
    const res = this.submitRaw({
      opcode: ChipOpcode.SEAL_1RTT,
      cipherSuite: opts.cipherSuite ?? ChipSuite.MLKEM512_CHACHA20POLY1305,
      sessionId,
      flags,
      seqNo: BigInt(seqNo),
      payload: plaintext,
      aad,
      outCap: plaintext.byteLength + AEAD_TAG_LEN,
    });
    if (res.status !== ChipStatus.OK) throw new ChipError(res.status, "seal1Rtt");
    return res.out;
  }

  /**
   * Open and verify a 1-RTT frame with two-phase anti-replay protection.
   */
  open1Rtt(sessionId, seqNo, ciphertext, aad, opts = {}) {
    const strictAad = opts.strictAad !== false;
    const flags = strictAad ? ChipFlags.STRICT_AAD_812 : ChipFlags.NONE;
    const outCap = ciphertext.byteLength;
    const res = this.submitRaw({
      opcode: ChipOpcode.OPEN_1RTT,
      cipherSuite: opts.cipherSuite ?? ChipSuite.MLKEM512_CHACHA20POLY1305,
      sessionId,
      flags,
      seqNo: BigInt(seqNo),
      payload: ciphertext,
      aad,
      outCap,
    });
    if (res.status !== ChipStatus.OK) throw new ChipError(res.status, "open1Rtt");
    return res.out;
  }
}

/**
 * Pure-Node HTTP control & observability client for the chip's --metrics-port server.
 */
export class ChipControlClient {
  #baseUrl;

  constructor(baseUrl = "http://127.0.0.1:9091") {
    this.#baseUrl = baseUrl.replace(/\/+$/, "");
  }

  #request(method, endpoint) {
    return new Promise((resolve, reject) => {
      const url = new URL(endpoint, this.#baseUrl);
      const req = http.request(
        {
          hostname: url.hostname,
          port: url.port || 80,
          path: url.pathname + url.search,
          method,
          headers: method === "POST" ? { "Content-Length": "0" } : {},
        },
        (res) => {
          const chunks = [];
          res.on("data", (c) => chunks.push(c));
          res.on("end", () => {
            resolve({
              statusCode: res.statusCode ?? 0,
              body: Buffer.concat(chunks).toString("utf8"),
            });
          });
        }
      );
      req.on("error", reject);
      req.end();
    });
  }

  async healthz() {
    const { statusCode, body } = await this.#request("GET", "/healthz");
    return statusCode === 200 && body.trim() === "ok";
  }

  async readyz() {
    const { statusCode, body } = await this.#request("GET", "/readyz");
    return statusCode === 200 && body.trim() === "ready";
  }

  async rotateEpoch() {
    const { statusCode, body } = await this.#request("POST", "/v1/rotate-epoch");
    if (statusCode !== 200) {
      throw new Error(`rotateEpoch failed (${statusCode}): ${body.trim()}`);
    }
    return JSON.parse(body);
  }

  async metrics() {
    const { statusCode, body } = await this.#request("GET", "/metrics");
    if (statusCode !== 200) {
      throw new Error(`metrics failed (${statusCode}): ${body.trim()}`);
    }
    const values = {};
    for (const line of body.split("\n")) {
      if (!line || line.startsWith("#")) continue;
      const match = /^([a-zA-Z0-9_]+)(?:\{[^}]*\})?\s+([0-9.eE+-]+)$/.exec(line.trim());
      if (match) {
        values[match[1]] = Number(match[2]);
      }
    }
    return { raw: body, values };
  }
}
