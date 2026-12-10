/* ============================================================================
 * Two-Process /dev/shm Round-Trip Verification & Latency Benchmark
 *
 * Usage:
 *   1. ./lattice-chip-shell --shm /zerolabz-bench0
 *   2. ./lattice-ipc-bench  --shm /zerolabz-bench0 --iters 10000
 * ============================================================================ */

#include "lattice_ipc.h"

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

int main(int argc, char** argv) {
    std::string shm_name = "/zerolabz-lattice-chip0";
    size_t iters         = 10000;

    for (int i = 1; i < argc; ++i) {
        if (std::strcmp(argv[i], "--shm") == 0 && i + 1 < argc) {
            shm_name = argv[++i];
        } else if (std::strcmp(argv[i], "--iters") == 0 && i + 1 < argc) {
            iters = static_cast<size_t>(std::strtoull(argv[++i], nullptr, 10));
        }
    }

    zerolabz::ipc::ChipClient client;
    if (!client.connect(shm_name)) {
        std::fprintf(stderr, "fatal: failed to attach to %s\n", shm_name.c_str());
        return 1;
    }

    uint8_t* arena = client.arena_base();

    // Arena layout:
    //   [0..811]     : 812-byte SPEC-LATTICE-WIRE-02 AAD
    //   [1024..1823] : 800-byte ML-KEM-512 peer encapsulation key (ek)
    //   [2048..2815] : 768-byte ML-KEM-512 ciphertext output (ct)
    //   [4096..4351] : 256-byte in-place AEAD payload buffer
    std::memset(arena + 0,    0x11, CHIP_SPEC_WIRE02_AAD_LEN);
    std::memset(arena + 1024, 0x22, 800);

    // 1. Establish ML-KEM-512 session inside the chip's private mlock'd memory
    chip_frame_desc_t enc{};
    enc.magic          = CHIP_FRAME_MAGIC;
    enc.opcode         = CHIP_OP_ENCAPSULATE;
    enc.cipher_suite   = CHIP_SUITE_MLKEM512_CHACHA20POLY1305;
    enc.payload_offset = 1024;
    enc.payload_len    = 800;
    enc.out_offset     = 2048;
    enc.out_cap        = 768;

    if (client.submit_sync(enc) != CHIP_OK || enc.out_len != 768 || enc.session_id == 0) {
        std::fprintf(stderr, "fatal: ENCAPSULATE failed (status=%d)\n", enc.status);
        return 1;
    }
    const uint32_t sid = enc.session_id;

    // 2. Verify Seal -> Open round-trip + anti-replay rejection
    const char* msg = "ZeroLabz-Software-Chip-PQC-ZTA";
    const uint32_t msg_len = static_cast<uint32_t>(std::strlen(msg));
    std::memcpy(arena + 4096, msg, msg_len);

    chip_frame_desc_t seal{};
    seal.magic          = CHIP_FRAME_MAGIC;
    seal.opcode         = CHIP_OP_SEAL_1RTT;
    seal.cipher_suite   = CHIP_SUITE_MLKEM512_CHACHA20POLY1305;
    seal.session_id     = sid;
    seal.flags          = CHIP_FLAG_IN_PLACE | CHIP_FLAG_STRICT_AAD_812;
    seal.seq_no         = 1;
    seal.payload_offset = 4096;
    seal.payload_len    = msg_len;
    seal.aad_offset     = 0;
    seal.aad_len        = CHIP_SPEC_WIRE02_AAD_LEN;
    seal.out_offset     = 4096;
    seal.out_cap        = 256;

    if (client.submit_sync(seal) != CHIP_OK || seal.out_len != msg_len + 16) {
        std::fprintf(stderr, "fatal: SEAL_1RTT failed (status=%d)\n", seal.status);
        return 1;
    }

    chip_frame_desc_t open = seal;
    open.opcode      = CHIP_OP_OPEN_1RTT;
    open.payload_len = seal.out_len;
    if (client.submit_sync(open) != CHIP_OK || open.out_len != msg_len ||
        std::memcmp(arena + 4096, msg, msg_len) != 0) {
        std::fprintf(stderr, "fatal: OPEN_1RTT verify failed (status=%d)\n", open.status);
        return 1;
    }

    // Replaying seq_no=1 must be rejected
    chip_frame_desc_t replay = open;
    replay.payload_len = msg_len + 16;
    if (client.submit_sync(replay) != CHIP_ERR_REPLAY_DETECTED) {
        std::fprintf(stderr, "fatal: expected replay rejection, got %d\n", replay.status);
        return 1;
    }

    // 3. Measure per-frame synchronous IPC round-trip latency
    std::vector<int64_t> samples_ns;
    samples_ns.reserve(iters);

    for (size_t i = 0; i < iters; ++i) {
        chip_frame_desc_t f = seal;
        f.seq_no            = 2 + i;
        f.payload_len       = 64;

        const auto t0 = std::chrono::steady_clock::now();
        const int32_t rc = client.submit_sync(f);
        const auto t1 = std::chrono::steady_clock::now();

        if (rc != CHIP_OK) {
            std::fprintf(stderr, "fatal: bench iter %zu failed (%d)\n", i, rc);
            return 1;
        }
        samples_ns.push_back(
            std::chrono::duration_cast<std::chrono::nanoseconds>(t1 - t0).count());
    }

    std::sort(samples_ns.begin(), samples_ns.end());
    const int64_t p50 = samples_ns[iters * 50 / 100];
    const int64_t p95 = samples_ns[iters * 95 / 100];
    const int64_t p99 = samples_ns[iters * 99 / 100];

    std::printf("[ipc-bench] session=%u iters=%zu roundtrip=PASS replay_guard=PASS | p50=%lld ns p95=%lld ns p99=%lld ns\n",
                sid, iters,
                static_cast<long long>(p50),
                static_cast<long long>(p95),
                static_cast<long long>(p99));
    return 0;
}