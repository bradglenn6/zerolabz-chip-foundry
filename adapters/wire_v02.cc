/* ============================================================================
 * Out-of-Tree Chip Adapter for @zerolabz/wire (SPEC-LATTICE-WIRE-02, v0.2.2)
 *
 * Compiles directly against bradglenn6/lattice-wire-native core C++20 sources
 * without Node-API (addon.cpp) or any modifications to the upstream repository.
 *
 * Real upstream primitives wired when -DZEROLABZ_WIRE_SRC_DIR is set:
 *   - lattice_wire::MlKem512 (ACVP FIPS 203 ML-KEM-512)
 *   - lattice_wire::AeadEncrypt / AeadDecryptInPlace (Monocypher ChaCha20-Poly1305)
 *   - lattice_wire::OneRttState / BuildOneRttNonce / OneRttReplayInspect / Commit
 *   - allocate_secure_memory / clear_secure_memory (mlock + MADV_DONTDUMP / VirtualLock)
 * ============================================================================ */

#include "chip_abi.h"

#include <array>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <memory>
#include <mutex>
#include <shared_mutex>
#include <span>
#include <unordered_map>

#ifdef ZEROLABZ_WIRE_NATIVE_HEADERS
#include "aead_chacha20poly1305.h"
#include "mlkem512_wrapper.h"
#include "one_rtt_native.h"
#include "secure_alloc.h"
#endif

namespace {

constexpr size_t kPoly1305TagBytes = 16;
constexpr size_t kMlKem512EkBytes  = 800; /* NIST FIPS 203 ML-KEM-512 encapsulation key */
constexpr size_t kMlKem512CtBytes  = 768; /* NIST FIPS 203 ML-KEM-512 ciphertext */

inline void local_crypto_wipe(void* ptr, size_t len) noexcept {
    volatile uint8_t* p = static_cast<volatile uint8_t*>(ptr);
    while (len--) *p++ = 0;
}

enum class SessionResult { Ok, AuthFailed, ReplayDetected, BufferTooSmall };

#ifdef ZEROLABZ_WIRE_NATIVE_HEADERS

class NativeOneRttSession {
public:
    explicit NativeOneRttSession(const uint8_t shared_secret[32]) noexcept {
        if (allocate_secure_memory(lattice_wire::kAeadKeySize, &key_alloc_) == SECURE_ALLOC_OK) {
            std::memcpy(key_alloc_.data, shared_secret, lattice_wire::kAeadKeySize);
            valid_ = true;
        }
        // Derive deterministic 12-byte base nonce from shared secret (caller seq_no XORed per frame)
        for (size_t i = 0; i < lattice_wire::kAeadNonceSize; ++i) {
            rtt_.base_nonce[i] = static_cast<uint8_t>(shared_secret[i] ^ shared_secret[i + 16]);
        }
    }

    ~NativeOneRttSession() {
        if (valid_) {
            clear_secure_memory(&key_alloc_);
        }
        local_crypto_wipe(&rtt_, sizeof(rtt_));
    }

    bool valid() const noexcept { return valid_; }
    size_t locked_bytes() const noexcept { return valid_ ? key_alloc_.mapped_size : 0; }

    SessionResult seal_in_place(uint64_t seq_no,
                                const uint8_t* aad, size_t aad_len,
                                uint8_t* buf, size_t pt_len,
                                size_t buf_cap, size_t& out_len) noexcept {
        if (!valid_ || buf_cap < pt_len + lattice_wire::kAeadTagSize) {
            return SessionResult::BufferTooSmall;
        }
        uint8_t nonce[lattice_wire::kAeadNonceSize]{};
        lattice_wire::BuildOneRttNonce(nonce, rtt_.base_nonce, seq_no);

        const std::span<const uint8_t, lattice_wire::kAeadKeySize> key_span(
            key_alloc_.data, lattice_wire::kAeadKeySize);
        const std::span<const uint8_t, lattice_wire::kAeadNonceSize> nonce_span(
            nonce, lattice_wire::kAeadNonceSize);
        const std::span<const uint8_t> aad_span(aad, aad_len);
        const std::span<const uint8_t> pt_span(buf, pt_len);
        const std::span<uint8_t> ct_span(buf, pt_len);
        const std::span<uint8_t, lattice_wire::kAeadTagSize> tag_span(
            buf + pt_len, lattice_wire::kAeadTagSize);

        const bool ok = lattice_wire::AeadEncrypt(
            key_span, nonce_span, aad_span, pt_span, ct_span, tag_span);
        if (!ok) return SessionResult::AuthFailed;

        out_len = pt_len + lattice_wire::kAeadTagSize;
        return SessionResult::Ok;
    }

    SessionResult open_in_place(uint64_t seq_no,
                                const uint8_t* aad, size_t aad_len,
                                uint8_t* buf, size_t ct_len,
                                size_t& out_len) noexcept {
        if (!valid_ || ct_len < lattice_wire::kAeadTagSize) {
            return SessionResult::AuthFailed;
        }
        // Phase 1: Inspect anti-replay window before touching AEAD state
        if (!lattice_wire::OneRttReplayInspect(rtt_, seq_no)) {
            return SessionResult::ReplayDetected;
        }

        const size_t pt_len = ct_len - lattice_wire::kAeadTagSize;
        uint8_t nonce[lattice_wire::kAeadNonceSize]{};
        lattice_wire::BuildOneRttNonce(nonce, rtt_.base_nonce, seq_no);

        const std::span<const uint8_t, lattice_wire::kAeadKeySize> key_span(
            key_alloc_.data, lattice_wire::kAeadKeySize);
        const std::span<const uint8_t, lattice_wire::kAeadNonceSize> nonce_span(
            nonce, lattice_wire::kAeadNonceSize);
        const std::span<const uint8_t> aad_span(aad, aad_len);
        const std::span<uint8_t> ct_span(buf, pt_len);
        const std::span<const uint8_t, lattice_wire::kAeadTagSize> tag_span(
            buf + pt_len, lattice_wire::kAeadTagSize);

        if (!lattice_wire::AeadDecryptInPlace(
                key_span, nonce_span, aad_span, ct_span, tag_span)) {
            return SessionResult::AuthFailed;
        }

        // Phase 2: Commit anti-replay watermark strictly after authentication succeeds
        lattice_wire::OneRttReplayCommit(rtt_, seq_no);
        out_len = pt_len;
        return SessionResult::Ok;
    }

private:
    secure_alloc_t            key_alloc_{};
    lattice_wire::OneRttState rtt_{};
    bool                      valid_{false};
};

class NativeEpochKeyManager {
public:
    explicit NativeEpochKeyManager(size_t mlock_budget_bytes)
        : budget_(mlock_budget_bytes) {
        if (allocate_secure_memory(lattice_wire::MlKem512::kSecretKeySize, &sk_alloc_) == SECURE_ALLOC_OK) {
            valid_ = generate_keypair();
        }
    }

    ~NativeEpochKeyManager() {
        if (sk_alloc_.data) {
            clear_secure_memory(&sk_alloc_);
        }
        local_crypto_wipe(pk_.data(), pk_.size());
    }

    bool valid() const noexcept { return valid_; }

    bool rotate(uint32_t& new_epoch_id) noexcept {
        if (!sk_alloc_.data || !generate_keypair()) return false;
        new_epoch_id = ++current_epoch_;
        return true;
    }

    bool encapsulate(const uint8_t* ek, size_t ek_len,
                     uint8_t* ct_out, size_t ct_cap,
                     uint8_t ss_out[32]) const noexcept {
        if (!ek || ek_len != lattice_wire::MlKem512::kPublicKeySize ||
            !ct_out || ct_cap < lattice_wire::MlKem512::kCiphertextSize) {
            return false;
        }
        return lattice_wire::MlKem512::Encapsulate(
            std::span<const uint8_t, lattice_wire::MlKem512::kPublicKeySize>(ek, ek_len),
            std::span<uint8_t, lattice_wire::MlKem512::kCiphertextSize>(
                ct_out, lattice_wire::MlKem512::kCiphertextSize),
            std::span<uint8_t, lattice_wire::MlKem512::kSharedSecretSize>(ss_out, 32));
    }

    bool decapsulate(const uint8_t* ct, size_t ct_len,
                     uint8_t ss_out[32]) const noexcept {
        if (!valid_ || !ct || ct_len != lattice_wire::MlKem512::kCiphertextSize) {
            return false;
        }
        return lattice_wire::MlKem512::Decapsulate(
            std::span<const uint8_t, lattice_wire::MlKem512::kCiphertextSize>(ct, ct_len),
            std::span<uint8_t, lattice_wire::MlKem512::kSecretKeySize>(
                sk_alloc_.data, lattice_wire::MlKem512::kSecretKeySize),
            std::span<uint8_t, lattice_wire::MlKem512::kSharedSecretSize>(ss_out, 32));
    }

    uint32_t active_epoch() const noexcept { return current_epoch_; }
    size_t   locked_bytes() const noexcept { return sk_alloc_.mapped_size; }
    size_t   budget() const noexcept { return budget_; }

private:
    bool generate_keypair() noexcept {
        return lattice_wire::MlKem512::Keypair(
            std::span<uint8_t, lattice_wire::MlKem512::kPublicKeySize>(pk_.data(), pk_.size()),
            std::span<uint8_t, lattice_wire::MlKem512::kSecretKeySize>(
                sk_alloc_.data, lattice_wire::MlKem512::kSecretKeySize));
    }

    size_t                                               budget_{0};
    secure_alloc_t                                       sk_alloc_{};
    std::array<uint8_t, lattice_wire::MlKem512::kPublicKeySize> pk_{};
    uint32_t                                             current_epoch_{1};
    bool                                                 valid_{false};
};

using OneRttSessionImpl   = NativeOneRttSession;
using EpochKeyManagerImpl = NativeEpochKeyManager;

#else

// Contract stubs used when ZEROLABZ_WIRE_SRC_DIR is not provided at CMake configure time.
class StubOneRttSession {
public:
    explicit StubOneRttSession(const uint8_t shared_secret[32]) noexcept {
        std::memcpy(key_, shared_secret, 32);
    }
    ~StubOneRttSession() { local_crypto_wipe(key_, sizeof(key_)); }

    bool   valid() const noexcept { return true; }
    size_t locked_bytes() const noexcept { return 4096; }

    SessionResult seal_in_place(uint64_t seq_no,
                                const uint8_t* /*aad*/, size_t /*aad_len*/,
                                uint8_t* buf, size_t pt_len,
                                size_t buf_cap, size_t& out_len) noexcept {
        if (buf_cap < pt_len + 16) return SessionResult::BufferTooSmall;
        for (size_t i = 0; i < pt_len; ++i) buf[i] ^= key_[i & 31u];
        std::memset(buf + pt_len, static_cast<int>(seq_no & 0xFFu), 16);
        out_len = pt_len + 16;
        return SessionResult::Ok;
    }

    SessionResult open_in_place(uint64_t seq_no,
                                const uint8_t* /*aad*/, size_t /*aad_len*/,
                                uint8_t* buf, size_t ct_len,
                                size_t& out_len) noexcept {
        if (ct_len < 16) return SessionResult::AuthFailed;
        if (has_seen_ && seq_no <= last_seq_) return SessionResult::ReplayDetected;

        const size_t pt_len = ct_len - 16;
        const uint8_t expected_tag = static_cast<uint8_t>(seq_no & 0xFFu);
        for (size_t i = 0; i < 16; ++i) {
            if (buf[pt_len + i] != expected_tag) return SessionResult::AuthFailed;
        }
        for (size_t i = 0; i < pt_len; ++i) buf[i] ^= key_[i & 31u];
        has_seen_ = true;
        last_seq_ = seq_no;
        out_len   = pt_len;
        return SessionResult::Ok;
    }

private:
    uint8_t  key_[32]{};
    uint64_t last_seq_{0};
    bool     has_seen_{false};
};

class StubEpochKeyManager {
public:
    explicit StubEpochKeyManager(size_t mlock_budget_bytes)
        : budget_(mlock_budget_bytes) {}

    bool valid() const noexcept { return true; }
    bool rotate(uint32_t& new_epoch_id) noexcept {
        new_epoch_id = ++current_epoch_;
        return true;
    }

    bool encapsulate(const uint8_t* ek, size_t ek_len,
                     uint8_t* ct_out, size_t ct_cap,
                     uint8_t ss_out[32]) const noexcept {
        if (!ek || ek_len != 800 || !ct_out || ct_cap < 768) return false;
        std::memset(ct_out, 0xA5, 768);
        for (size_t i = 0; i < 32; ++i) ss_out[i] = static_cast<uint8_t>(ek[i] ^ 0x5Au);
        return true;
    }

    bool decapsulate(const uint8_t* ct, size_t ct_len,
                     uint8_t ss_out[32]) const noexcept {
        if (!ct || ct_len != 768) return false;
        for (size_t i = 0; i < 32; ++i) ss_out[i] = static_cast<uint8_t>(ct[i] ^ 0x5Au);
        return true;
    }

    uint32_t active_epoch() const noexcept { return current_epoch_; }
    size_t   locked_bytes() const noexcept { return 4096; }
    size_t   budget() const noexcept { return budget_; }

private:
    size_t   budget_{0};
    uint32_t current_epoch_{1};
};

using OneRttSessionImpl   = StubOneRttSession;
using EpochKeyManagerImpl = StubEpochKeyManager;

#endif

inline bool check_arena_slice(const chip_arena_view_t* arena,
                              uint32_t offset,
                              uint32_t len) noexcept {
    if (!arena || !arena->base) return false;
    const size_t off = static_cast<size_t>(offset);
    const size_t n   = static_cast<size_t>(len);
    return off <= arena->size && n <= (arena->size - off);
}

struct WireChipState {
    chip_config_t cfg{};

    std::unique_ptr<EpochKeyManagerImpl> epoch_mgr;
    mutable std::shared_mutex session_mu;
    std::unordered_map<uint32_t, std::unique_ptr<OneRttSessionImpl>> sessions;
    std::atomic<uint32_t> next_session_id{1};

    std::atomic<uint64_t> frames_processed{0};
    std::atomic<uint64_t> frames_auth_failed{0};
    std::atomic<uint64_t> frames_replay_dropped{0};
    std::atomic<uint64_t> frames_oob_rejected{0};
    std::atomic<uint64_t> epoch_rotations{0};
};

inline WireChipState* unwrap(chip_instance_t* inst) noexcept {
    return reinterpret_cast<WireChipState*>(inst);
}

inline const WireChipState* unwrap(const chip_instance_t* inst) noexcept {
    return reinterpret_cast<const WireChipState*>(inst);
}

int32_t wire_init(const chip_config_t* cfg, chip_instance_t** out_inst) {
    if (!cfg || !out_inst || cfg->abi_version != CHIP_ABI_VERSION) {
        return CHIP_ERR_INVALID_ARG;
    }
    if (cfg->default_suite != CHIP_SUITE_MLKEM512_CHACHA20POLY1305) {
        return CHIP_ERR_UNSUPPORTED_SUITE;
    }

    auto state = std::make_unique<WireChipState>();
    state->cfg = *cfg;
    state->epoch_mgr = std::make_unique<EpochKeyManagerImpl>(cfg->mlock_budget_bytes);

    if (!state->epoch_mgr->valid()) {
        return CHIP_ERR_MEMLOCK_EXCEEDED;
    }
    if (state->epoch_mgr->locked_bytes() > cfg->mlock_budget_bytes) {
        return CHIP_ERR_MEMLOCK_EXCEEDED;
    }

    *out_inst = reinterpret_cast<chip_instance_t*>(state.release());
    return CHIP_OK;
}

int32_t handle_encapsulate(WireChipState* state,
                           const uint8_t* ek_ptr,
                           uint32_t ek_len,
                           uint8_t* ct_out,
                           chip_frame_desc_t& desc) {
    if (ek_len != kMlKem512EkBytes || desc.out_cap < kMlKem512CtBytes) {
        return CHIP_ERR_INVALID_ARG;
    }

    uint8_t ss[32]{};
    const bool ok = state->epoch_mgr->encapsulate(ek_ptr, ek_len, ct_out, desc.out_cap, ss);
    if (!ok) {
        local_crypto_wipe(ss, sizeof(ss));
        return CHIP_ERR_INTERNAL;
    }

    auto session = std::make_unique<OneRttSessionImpl>(ss);
    local_crypto_wipe(ss, sizeof(ss));
    if (!session->valid()) {
        return CHIP_ERR_MEMLOCK_EXCEEDED;
    }

    std::unique_lock<std::shared_mutex> lock(state->session_mu);
    if (state->sessions.size() >= state->cfg.max_sessions) {
        return CHIP_ERR_MEMLOCK_EXCEEDED;
    }
    const uint32_t sid = state->next_session_id.fetch_add(1, std::memory_order_relaxed);
    state->sessions.emplace(sid, std::move(session));

    desc.session_id = sid;
    desc.out_len    = static_cast<uint32_t>(kMlKem512CtBytes);
    desc.epoch_id   = state->epoch_mgr->active_epoch();
    state->frames_processed.fetch_add(1, std::memory_order_relaxed);
    return CHIP_OK;
}

int32_t handle_decapsulate(WireChipState* state,
                           const uint8_t* ct_ptr,
                           uint32_t ct_len,
                           chip_frame_desc_t& desc) {
    if (ct_len != kMlKem512CtBytes) {
        return CHIP_ERR_INVALID_ARG;
    }

    uint8_t ss[32]{};
    const bool ok = state->epoch_mgr->decapsulate(ct_ptr, ct_len, ss);
    if (!ok) {
        local_crypto_wipe(ss, sizeof(ss));
        return CHIP_ERR_AUTH_FAILED;
    }

    auto session = std::make_unique<OneRttSessionImpl>(ss);
    local_crypto_wipe(ss, sizeof(ss));
    if (!session->valid()) {
        return CHIP_ERR_MEMLOCK_EXCEEDED;
    }

    std::unique_lock<std::shared_mutex> lock(state->session_mu);
    if (state->sessions.size() >= state->cfg.max_sessions) {
        return CHIP_ERR_MEMLOCK_EXCEEDED;
    }
    const uint32_t sid = state->next_session_id.fetch_add(1, std::memory_order_relaxed);
    state->sessions.emplace(sid, std::move(session));

    desc.session_id = sid;
    desc.out_len    = 0;
    desc.epoch_id   = state->epoch_mgr->active_epoch();
    state->frames_processed.fetch_add(1, std::memory_order_relaxed);
    return CHIP_OK;
}

int32_t wire_process_one(WireChipState* state,
                         const chip_arena_view_t* arena,
                         chip_frame_desc_t& desc) {
    if (desc.magic != CHIP_FRAME_MAGIC) {
        return CHIP_ERR_BAD_MAGIC;
    }
    if (desc.cipher_suite != CHIP_SUITE_MLKEM512_CHACHA20POLY1305) {
        return CHIP_ERR_UNSUPPORTED_SUITE;
    }

    if (!check_arena_slice(arena, desc.payload_offset, desc.payload_len) ||
        !check_arena_slice(arena, desc.aad_offset, desc.aad_len) ||
        !check_arena_slice(arena, desc.out_offset, desc.out_cap)) {
        state->frames_oob_rejected.fetch_add(1, std::memory_order_relaxed);
        return CHIP_ERR_OOB_OFFSET;
    }

    uint8_t*       in_ptr  = arena->base + desc.payload_offset;
    const uint8_t* aad_ptr = arena->base + desc.aad_offset;
    uint8_t*       out_ptr = arena->base + desc.out_offset;

    if (desc.opcode == CHIP_OP_ENCAPSULATE) {
        return handle_encapsulate(state, in_ptr, desc.payload_len, out_ptr, desc);
    }
    if (desc.opcode == CHIP_OP_DECAPSULATE) {
        return handle_decapsulate(state, in_ptr, desc.payload_len, desc);
    }

    const bool strict_aad =
        state->cfg.enforce_strict_aad || (desc.flags & CHIP_FLAG_STRICT_AAD_812);

    if ((desc.opcode == CHIP_OP_SEAL_1RTT || desc.opcode == CHIP_OP_OPEN_1RTT) &&
        strict_aad && desc.aad_len != CHIP_SPEC_WIRE02_AAD_LEN) {
        return CHIP_ERR_BAD_AAD_LEN;
    }

    std::shared_lock<std::shared_mutex> lock(state->session_mu);
    auto it = state->sessions.find(desc.session_id);
    if (it == state->sessions.end()) {
        return CHIP_ERR_SESSION_NOT_FOUND;
    }

    auto& session = *(it->second);
    size_t produced = 0;

    switch (desc.opcode) {
        case CHIP_OP_SEAL_1RTT: {
            if (desc.out_cap < desc.payload_len + kPoly1305TagBytes) {
                return CHIP_ERR_OOB_OFFSET;
            }
            if (out_ptr != in_ptr) {
                std::memmove(out_ptr, in_ptr, desc.payload_len);
            }
            auto res = session.seal_in_place(desc.seq_no,
                                             aad_ptr, desc.aad_len,
                                             out_ptr, desc.payload_len,
                                             desc.out_cap, produced);
            if (res != SessionResult::Ok) {
                return CHIP_ERR_INTERNAL;
            }
            desc.out_len  = static_cast<uint32_t>(produced);
            desc.epoch_id = state->epoch_mgr->active_epoch();
            state->frames_processed.fetch_add(1, std::memory_order_relaxed);
            return CHIP_OK;
        }

        case CHIP_OP_OPEN_1RTT: {
            if (desc.payload_len < kPoly1305TagBytes) {
                state->frames_auth_failed.fetch_add(1, std::memory_order_relaxed);
                return CHIP_ERR_AUTH_FAILED;
            }
            if (out_ptr != in_ptr) {
                if (desc.out_cap < desc.payload_len) {
                    return CHIP_ERR_OOB_OFFSET;
                }
                std::memmove(out_ptr, in_ptr, desc.payload_len);
            }
            auto res = session.open_in_place(desc.seq_no,
                                             aad_ptr, desc.aad_len,
                                             out_ptr, desc.payload_len,
                                             produced);
            if (res == SessionResult::ReplayDetected) {
                state->frames_replay_dropped.fetch_add(1, std::memory_order_relaxed);
                return CHIP_ERR_REPLAY_DETECTED;
            }
            if (res != SessionResult::Ok) {
                state->frames_auth_failed.fetch_add(1, std::memory_order_relaxed);
                return CHIP_ERR_AUTH_FAILED;
            }
            desc.out_len  = static_cast<uint32_t>(produced);
            desc.epoch_id = state->epoch_mgr->active_epoch();
            state->frames_processed.fetch_add(1, std::memory_order_relaxed);
            return CHIP_OK;
        }

        default:
            return CHIP_ERR_UNSUPPORTED_OP;
    }
}

int32_t wire_process_batch(chip_instance_t*         inst,
                           const chip_arena_view_t* arena,
                           chip_frame_desc_t*       descs,
                           size_t                   count) {
    if (!inst || !arena || (!descs && count > 0)) {
        return CHIP_ERR_INVALID_ARG;
    }

    WireChipState* state = unwrap(inst);
    int32_t first_err = CHIP_OK;

    for (size_t i = 0; i < count; ++i) {
        const int32_t rc = wire_process_one(state, arena, descs[i]);
        descs[i].status = rc;
        if (rc != CHIP_OK && first_err == CHIP_OK) {
            first_err = rc;
        }
    }
    return first_err;
}

int32_t wire_rotate_epoch(chip_instance_t* inst, uint32_t* out_new_epoch_id) {
    if (!inst) return CHIP_ERR_INVALID_ARG;
    WireChipState* state = unwrap(inst);

    std::unique_lock<std::shared_mutex> lock(state->session_mu);
    uint32_t next_epoch = 0;
    if (!state->epoch_mgr->rotate(next_epoch)) {
        return CHIP_ERR_INTERNAL;
    }
    state->epoch_rotations.fetch_add(1, std::memory_order_relaxed);
    if (out_new_epoch_id) {
        *out_new_epoch_id = next_epoch;
    }
    return CHIP_OK;
}

int32_t wire_metrics(const chip_instance_t* inst, chip_metrics_t* out_metrics) {
    if (!inst || !out_metrics) return CHIP_ERR_INVALID_ARG;
    const WireChipState* state = unwrap(inst);

    std::shared_lock<std::shared_mutex> lock(state->session_mu);
    out_metrics->frames_processed      = state->frames_processed.load(std::memory_order_relaxed);
    out_metrics->frames_auth_failed    = state->frames_auth_failed.load(std::memory_order_relaxed);
    out_metrics->frames_replay_dropped = state->frames_replay_dropped.load(std::memory_order_relaxed);
    out_metrics->frames_oob_rejected   = state->frames_oob_rejected.load(std::memory_order_relaxed);
    out_metrics->epoch_rotations       = state->epoch_rotations.load(std::memory_order_relaxed);
    out_metrics->active_epoch_id       = state->epoch_mgr->active_epoch();
    out_metrics->active_sessions       = static_cast<uint32_t>(state->sessions.size());
    out_metrics->locked_secret_bytes   = state->epoch_mgr->locked_bytes();
    return CHIP_OK;
}

void wire_shutdown(chip_instance_t* inst) {
    if (!inst) return;
    WireChipState* state = unwrap(inst);
    {
        std::unique_lock<std::shared_mutex> lock(state->session_mu);
        state->sessions.clear();
        state->epoch_mgr.reset();
    }
    local_crypto_wipe(&state->cfg, sizeof(state->cfg));
    delete state;
}

const chip_vtable_t kWireVtable = {
    CHIP_ABI_VERSION,
    "zerolabz-wire-chip",
    "0.2.2",
    wire_init,
    wire_process_batch,
    wire_rotate_epoch,
    wire_metrics,
    wire_shutdown,
};

} // namespace

extern "C" const chip_vtable_t* zerolabz_chip_entry(void) {
    return &kWireVtable;
}