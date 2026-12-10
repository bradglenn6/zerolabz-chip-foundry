import test from "node:test";
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import fs from "node:fs";
import {
  ChipClient,
  ChipControlClient,
  ChipError,
  ChipStatus,
  MLKEM512_PUBLIC_KEY_LEN,
  WIRE02_AAD_LEN,
} from "../index.mjs";

const CHIP_SHELL_BIN = process.env.CHIP_SHELL_BIN || "/tmp/lattice-chip-shell";
const DAEMON_SHELL_BIN = process.env.DAEMON_SHELL_BIN || "/tmp/lattice-daemon-shell";

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

test("Phase 1 Sidecar (/dev/shm): encapsulate -> seal1Rtt -> open1Rtt + anti-replay + tamper + control HTTP", async () => {
  const shmName = `/zl-node-test-${process.pid}`;
  const metricsPort = 19191;
  const proc = spawn(CHIP_SHELL_BIN, [
    "--shm",
    shmName,
    "--arena-mb",
    "4",
    "--metrics-port",
    String(metricsPort),
    "--metrics-loopback",
  ]);

  try {
    await sleep(300);

    const ctrl = new ChipControlClient(`http://127.0.0.1:${metricsPort}`);
    assert.equal(await ctrl.healthz(), true);
    assert.equal(await ctrl.readyz(), true);

    const client = ChipClient.connectShm(shmName);
    try {
      assert.equal(client.info.connected, true);
      assert.ok(client.info.arenaSize >= 4 * 1024 * 1024);

      const peerPublicKey = new Uint8Array(MLKEM512_PUBLIC_KEY_LEN).fill(0x42);
      const { sessionId, epochId, ciphertext } = client.encapsulate(peerPublicKey);
      assert.ok(sessionId > 0);
      assert.equal(epochId, 1);
      assert.equal(ciphertext.byteLength, 768);

      const aad = new Uint8Array(WIRE02_AAD_LEN).fill(0x5a);
      const plaintext = new TextEncoder().encode("ZeroLabz post-quantum zero-copy IPC payload");

      const sealed = client.seal1Rtt(sessionId, 1n, plaintext, aad);
      assert.equal(sealed.byteLength, plaintext.byteLength + 16);

      const opened = client.open1Rtt(sessionId, 1n, sealed, aad);
      assert.deepEqual(opened, plaintext);

      // Replay of seq_no=1 must be rejected
      assert.throws(
        () => client.open1Rtt(sessionId, 1n, sealed, aad),
        (err) => err instanceof ChipError && err.status === ChipStatus.ERR_REPLAY_DETECTED
      );

      // Tampered ciphertext on fresh seq_no=2 must fail authentication
      const sealed2 = client.seal1Rtt(sessionId, 2n, plaintext, aad);
      sealed2[sealed2.length - 1] ^= 0xff;
      assert.throws(
        () => client.open1Rtt(sessionId, 2n, sealed2, aad),
        (err) => err instanceof ChipError && err.status === ChipStatus.ERR_AUTH_FAILED
      );

      // Live ML-KEM epoch rotation + OpenMetrics verification
      const rot = await ctrl.rotateEpoch();
      assert.equal(rot.active_epoch, 2);

      const snap = await ctrl.metrics();
      assert.equal(snap.values.zerolabz_chip_active_epoch, 2);
      assert.ok(snap.values.zerolabz_chip_frames_processed_total >= 4);
      assert.ok(snap.values.zerolabz_chip_frames_replay_dropped_total >= 1);
      assert.ok(snap.values.zerolabz_chip_frames_auth_failed_total >= 1);
    } finally {
      client.close();
    }
  } finally {
    proc.kill("SIGTERM");
    await sleep(150);
  }
});

test("Phase 2 DaemonSet (UDS + sealed memfd SCM_RIGHTS): encapsulate -> seal1Rtt -> open1Rtt + control HTTP", async () => {
  const sockPath = `/tmp/zl-node-daemon-${process.pid}.sock`;
  const metricsPort = 19192;
  if (fs.existsSync(sockPath)) fs.unlinkSync(sockPath);

  const proc = spawn(DAEMON_SHELL_BIN, [
    "--sock",
    sockPath,
    "--arena-mb",
    "4",
    "--metrics-port",
    String(metricsPort),
    "--metrics-loopback",
  ]);

  try {
    await sleep(300);

    const ctrl = new ChipControlClient(`http://127.0.0.1:${metricsPort}`);
    assert.equal(await ctrl.healthz(), true);
    assert.equal(await ctrl.readyz(), true);

    const client = ChipClient.connectUnix(sockPath);
    try {
      assert.equal(client.info.connected, true);
      assert.ok(client.info.clientId >= 1);

      const peerPublicKey = new Uint8Array(MLKEM512_PUBLIC_KEY_LEN).fill(0x24);
      const { sessionId } = client.encapsulate(peerPublicKey);
      const aad = new Uint8Array(WIRE02_AAD_LEN).fill(0x33);
      const msg = new TextEncoder().encode("Multi-tenant sealed memfd roundtrip");

      const ct = client.seal1Rtt(sessionId, 10n, msg, aad);
      const pt = client.open1Rtt(sessionId, 10n, ct, aad);
      assert.deepEqual(pt, msg);

      assert.throws(
        () => client.open1Rtt(sessionId, 10n, ct, aad),
        (err) => err instanceof ChipError && err.status === ChipStatus.ERR_REPLAY_DETECTED
      );
    } finally {
      client.close();
    }
  } finally {
    proc.kill("SIGTERM");
    await sleep(150);
    if (fs.existsSync(sockPath)) fs.unlinkSync(sockPath);
  }
});
